//! Getting a model's files onto disk and proving they are the ones the config names.
//!
//! The SHA-256 in the config is what makes a file trusted, not where it came from. Every file is
//! hashed on every start, whether it was just downloaded or has sat in the directory for months,
//! and a file that does not match stops the model from loading. A file already present is never
//! overwritten: a mismatch is the operator's to look at, not marshal's to "repair" by fetching
//! again from a source that may be the reason it changed.
//!
//! Downloads come from one pinned commit (`resolve/<40-hex>/`), so the bytes behind a path cannot
//! move under the digest. They are written to a temporary name beside the target and renamed into
//! place only after the digest matches, so a partial or substituted file never sits under a name
//! the runtime would load.

use std::path::{Path, PathBuf};

use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use marshal_config::decision::{DecisionDownload, DecisionModel, is_contained_path};
use marshal_http::Endpoint;
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;

/// Larger than any checkpoint file (the biggest, an fp32 encoder sidecar, is under 2 GB), so a
/// server that never stops sending is cut off.
const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Hugging Face answers `resolve/` with a redirect to its storage host, and that host may
/// redirect once more. Anything longer is a loop.
const MAX_REDIRECTS: usize = 5;

#[derive(Debug, thiserror::Error)]
pub enum ArtifactError {
    #[error("{path}: not a path inside the model directory")]
    Path { path: String },
    #[error("{path}: missing, and no download is configured")]
    Missing { path: String },
    #[error("{path}: SHA-256 is {actual}, but the config says {expected}")]
    Mismatch { path: String, expected: String, actual: String },
    #[error("{path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("{path}: download failed: {reason}")]
    Download { path: String, reason: String },
}

/// Make sure every file `model.files` names is present in `dir` with its digest, downloading
/// missing ones when the model allows it. Returns the directory, ready to load.
pub async fn prepare(
    dir: &Path,
    model: &DecisionModel,
    token: Option<&str>,
) -> Result<PathBuf, ArtifactError> {
    tokio::fs::create_dir_all(dir)
        .await
        .map_err(|source| ArtifactError::Io { path: dir.display().to_string(), source })?;
    for (path, expected) in &model.files {
        if !is_contained_path(path) {
            return Err(ArtifactError::Path { path: path.clone() });
        }
        let target = dir.join(path);
        let present = match tokio::fs::symlink_metadata(&target).await {
            Ok(meta) => {
                // A symlink would let the digest check read one file while a later open reads
                // another, or read outside the model directory altogether.
                if !meta.file_type().is_file() {
                    return Err(ArtifactError::Io {
                        path: path.clone(),
                        source: std::io::Error::other("not a regular file"),
                    });
                }
                true
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(source) => return Err(ArtifactError::Io { path: path.clone(), source }),
        };
        if present {
            let actual = hash_file(&target)
                .await
                .map_err(|source| ArtifactError::Io { path: path.clone(), source })?;
            check(path, expected, &actual)?;
            continue;
        }
        let Some(download) = &model.download else {
            return Err(ArtifactError::Missing { path: path.clone() });
        };
        fetch(download, path, expected, &target, token).await?;
        tracing::info!(file = %path, "decision model file downloaded and verified");
    }
    Ok(dir.to_path_buf())
}

fn check(path: &str, expected: &str, actual: &str) -> Result<(), ArtifactError> {
    if expected.eq_ignore_ascii_case(actual) {
        Ok(())
    } else {
        Err(ArtifactError::Mismatch {
            path: path.to_owned(),
            expected: expected.to_ascii_lowercase(),
            actual: actual.to_owned(),
        })
    }
}

pub async fn hash_file(path: &Path) -> std::io::Result<String> {
    use tokio::io::AsyncReadExt;
    let mut file = tokio::fs::File::open(path).await?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex(&hasher.finalize()))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The address of `path` at the pinned commit.
pub fn resolve_url(download: &DecisionDownload, path: &str) -> String {
    let base = download.base_url.trim_end_matches('/');
    let folder = download
        .subfolder
        .as_deref()
        .map(|s| s.trim_matches('/'))
        .filter(|s| !s.is_empty())
        .map(|s| format!("{s}/"))
        .unwrap_or_default();
    format!("{base}/{}/resolve/{}/{folder}{path}", download.repo, download.revision)
}

async fn fetch(
    download: &DecisionDownload,
    path: &str,
    expected: &str,
    target: &Path,
    token: Option<&str>,
) -> Result<(), ArtifactError> {
    let fail = |reason: String| ArtifactError::Download { path: path.to_owned(), reason };
    if let Some(parent) = target.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|source| ArtifactError::Io { path: path.to_owned(), source })?;
    }
    let partial = target.with_file_name(format!(
        ".{}.partial",
        target.file_name().and_then(|n| n.to_str()).unwrap_or("download")
    ));
    let result = async {
        let actual =
            get_to_file(&resolve_url(download, path), token, &partial).await.map_err(fail)?;
        check(path, expected, &actual)?;
        tokio::fs::rename(&partial, target)
            .await
            .map_err(|source| ArtifactError::Io { path: path.to_owned(), source })
    }
    .await;
    if result.is_err() {
        let _ = tokio::fs::remove_file(&partial).await;
    }
    result
}

/// GET `url`, following redirects, into `dest`. Returns the SHA-256 of what was written.
///
/// The token goes only to the first host: a redirect to a storage host gets a signed address of
/// its own, and forwarding a bearer token across hosts would hand it to whoever runs the next
/// one. Only `https` is followed, except that a loopback `http` address is allowed so the
/// download can be tested against a local server.
async fn get_to_file(url: &str, token: Option<&str>, dest: &Path) -> Result<String, String> {
    let tls = marshal_http::default_tls_config();
    let mut url = url.to_owned();
    let first = Endpoint::parse_with_path(&url).map_err(|e| e.to_string())?.0;
    for _ in 0..=MAX_REDIRECTS {
        let (endpoint, path) = Endpoint::parse_with_path(&url).map_err(|e| e.to_string())?;
        allowed(&url, &endpoint)?;
        let same_host = endpoint.host == first.host;
        let mut builder = http::Request::get(path.clone())
            .header(http::header::HOST, endpoint.host_header())
            .header(http::header::USER_AGENT, "bot-marshal");
        if let (Some(token), true) = (token, same_host) {
            builder = builder.header(http::header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let req = builder.body(Empty::<Bytes>::new()).map_err(|e| e.to_string())?;
        let conn = endpoint.connect(&tls, None).await.map_err(|e| e.to_string())?;
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(conn))
                .await
                .map_err(|e| e.to_string())?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = sender.send_request(req).await.map_err(|e| e.to_string())?;
        let status = resp.status();
        if status.is_redirection() {
            let location = resp
                .headers()
                .get(http::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| format!("{status} without a Location"))?;
            url = absolute(&endpoint, location);
            continue;
        }
        if !status.is_success() {
            // The body of an error from a hub can echo the request; it is not shown.
            return Err(format!("returned {status}"));
        }
        return write_body(resp.into_body(), dest).await;
    }
    Err(format!("more than {MAX_REDIRECTS} redirects"))
}

fn allowed(url: &str, endpoint: &Endpoint) -> Result<(), String> {
    if url.starts_with("https://") {
        return Ok(());
    }
    let host = endpoint.host.trim_start_matches('[').trim_end_matches(']');
    let loopback = host.eq_ignore_ascii_case("localhost")
        || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback());
    if url.starts_with("http://") && loopback {
        Ok(())
    } else {
        Err("only https addresses are fetched".into())
    }
}

fn absolute(endpoint: &Endpoint, location: &str) -> String {
    if location.starts_with("https://") || location.starts_with("http://") {
        location.to_owned()
    } else {
        // `Endpoint::uri` gives `scheme://authority/`-joined paths.
        endpoint.uri(location)
    }
}

async fn write_body(mut body: hyper::body::Incoming, dest: &Path) -> Result<String, String> {
    let mut file = tokio::fs::File::create(dest).await.map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    let mut written: u64 = 0;
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|e| e.to_string())?;
        if let Some(data) = frame.data_ref() {
            written += data.len() as u64;
            if written > MAX_FILE_BYTES {
                return Err(format!("larger than {MAX_FILE_BYTES} bytes"));
            }
            hasher.update(data);
            file.write_all(data).await.map_err(|e| e.to_string())?;
        }
    }
    file.flush().await.map_err(|e| e.to_string())?;
    file.sync_all().await.map_err(|e| e.to_string())?;
    Ok(hex(&hasher.finalize()))
}

/// Shared so the download host check above is unit-testable without a network.
#[doc(hidden)]
pub fn is_allowed_url(url: &str) -> bool {
    Endpoint::parse_with_path(url).is_ok_and(|(endpoint, _)| allowed(url, &endpoint).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn download() -> DecisionDownload {
        DecisionDownload {
            repo: "convaiinnovations/laya".into(),
            revision: "55cf4c4ebb4ebe31b2550e8bdf3bd21b99753851".into(),
            subfolder: None,
            token_env: None,
            base_url: "https://huggingface.co".into(),
        }
    }

    #[test]
    fn resolves_files_at_the_pinned_commit() {
        assert_eq!(
            resolve_url(&download(), "tokenizer/tokenizer.json"),
            "https://huggingface.co/convaiinnovations/laya/resolve/\
             55cf4c4ebb4ebe31b2550e8bdf3bd21b99753851/tokenizer/tokenizer.json"
        );
        let mut sub = download();
        sub.subfolder = Some("/laya-multilingual/".into());
        assert!(
            resolve_url(&sub, "rl_agent_config.json")
                .ends_with("/resolve/55cf4c4ebb4ebe31b2550e8bdf3bd21b99753851/laya-multilingual/rl_agent_config.json")
        );
    }

    #[test]
    fn only_https_or_loopback_http_is_fetched() {
        assert!(is_allowed_url("https://huggingface.co/x"));
        assert!(is_allowed_url("http://127.0.0.1:8080/x"));
        assert!(!is_allowed_url("http://huggingface.co/x"));
        assert!(!is_allowed_url("http://10.0.0.1/x"));
    }
}
