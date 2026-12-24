//! The embedded model end to end, on a real ONNX Runtime session.
//!
//! Needs an ONNX Runtime shared library, named by `MARSHAL_TEST_ORT_DYLIB` (CI installs one).
//! Without it every test here says so and passes, because the build itself loads no library.
//! The model is `tests/fixtures/tiny-laya`, which answers yes when the state contains `xyzzy`.
//!
//! ONNX Runtime allows one environment per process, so every test shares the one this file
//! loads first.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use marshal_config::decision::{
    DecisionConfig, DecisionDevice, DecisionDownload, DecisionModel, DecisionRuntime, DecisionServe,
};
use marshal_core::{DecisionError, DecisionService};
use marshal_decide::artifacts::{self, ArtifactError, hash_file};
use serde_json::{Value, json};

fn ort_library() -> Option<String> {
    let lib = std::env::var("MARSHAL_TEST_ORT_DYLIB").ok().filter(|v| !v.trim().is_empty());
    if lib.is_none() {
        eprintln!("skip: MARSHAL_TEST_ORT_DYLIB is not set");
    }
    lib
}

fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/tiny-laya")
}

const FILES: [&str; 5] = [
    "model.onnx",
    "model.onnx.data",
    "rl_agent_config.json",
    "tokenizer/tokenizer.json",
    "tokenizer/tokenizer_config.json",
];

async fn digests() -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for file in FILES {
        out.insert(file.to_owned(), hash_file(&fixture().join(file)).await.unwrap());
    }
    out
}

fn model(dir: &Path, files: BTreeMap<String, String>) -> DecisionModel {
    DecisionModel {
        dir: dir.display().to_string(),
        files,
        download: None,
        timeout: Duration::from_secs(20),
        concurrency: 2,
        max_state_chars: 2_000,
    }
}

async fn config(lib: &str) -> DecisionConfig {
    DecisionConfig {
        runtime: DecisionRuntime {
            library: Some(lib.to_owned()),
            device: DecisionDevice::Cpu,
            threads: None,
        },
        models: BTreeMap::from([("tiny".to_owned(), model(&fixture(), digests().await))]),
        serve: Some(DecisionServe {
            listen: None,
            api_key_env: None,
            proxy_hosts: vec!["systemone.marshal.internal".into()],
            models: BTreeMap::from([("laya".to_owned(), "tiny".to_owned())]),
            max_request_bytes: 64 * 1024,
        }),
    }
}

fn ask(model: &str, subject: &str) -> Value {
    json!({
        "model": model,
        "state": {"from": "a@example.com", "subject": subject, "text": subject},
        "questions": {
            "flagged": {"type": "noul", "instructions": "Is this message flagged?"},
            "kind": {"type": "choice", "instructions": "Which kind?", "criteria": ["plain", "flagged"]},
        },
    })
}

#[tokio::test]
async fn answers_in_the_strict_wire_format() {
    let Some(lib) = ort_library() else { return };
    let loaded = marshal_decide::load(&config(&lib).await, Path::new("/")).await.unwrap();

    let yes = loaded.models.decide(ask("tiny", "your xyzzy code")).await.unwrap();
    let no = loaded.models.decide(ask("tiny", "lunch on friday")).await.unwrap();
    assert!(yes["answers"]["flagged"]["noul"].as_f64().unwrap() > 0.8, "{yes}");
    assert!(no["answers"]["flagged"]["noul"].as_f64().unwrap() < 0.2, "{no}");
    assert_eq!(yes["answers"]["kind"]["choice"], "flagged");
    assert_eq!(no["answers"]["kind"]["choice"], "plain");

    // Exactly the contracted fields: a strict client must accept this.
    let keys = |v: &Value| {
        let mut keys = v.as_object().unwrap().keys().cloned().collect::<Vec<_>>();
        keys.sort();
        keys
    };
    assert_eq!(keys(&yes), ["answers", "model", "usage"]);
    assert_eq!(yes["answers"]["flagged"].as_object().unwrap().len(), 2, "{yes}");
    assert_eq!(keys(&yes["answers"]["kind"]), ["choice", "confidence", "probabilities", "type"]);
    assert_eq!(yes["model"], "tiny");
    assert_eq!(yes["usage"]["output_tokens"], 0);

    // The served set answers under the name `serve.models` gives it, and only that name.
    let served = loaded.served.clone().unwrap();
    assert_eq!(served.models(), ["laya"]);
    let answer = served.decide(ask("laya", "your xyzzy code")).await.unwrap();
    assert_eq!(answer["model"], "laya");
    assert!(matches!(
        served.decide(ask("tiny", "x")).await,
        Err(DecisionError::Invalid(m)) if m.contains("unknown model")
    ));
}

#[tokio::test]
async fn a_long_state_is_read_in_windows_not_truncated() {
    let Some(lib) = ort_library() else { return };
    let loaded = marshal_decide::load(&config(&lib).await, Path::new("/")).await.unwrap();
    // The fixture reads 128 tokens at a time; the trigger sits well past the first window.
    let text = format!("{} xyzzy", "hello lunch friday meeting ".repeat(60));
    let body = json!({
        "model": "tiny",
        "state": text,
        "questions": {"flagged": {"type": "noul", "instructions": "Is this message flagged?"}},
    });
    let answer = loaded.models.decide(body).await.unwrap();
    assert!(answer["answers"]["flagged"]["noul"].as_f64().unwrap() > 0.8, "{answer}");

    // Past `max_state_chars` the state is refused, not cut.
    let body = json!({
        "model": "tiny",
        "state": "hello ".repeat(1_000),
        "questions": {"flagged": {"type": "noul", "instructions": "?"}},
    });
    assert!(matches!(loaded.models.decide(body).await, Err(DecisionError::TooLong(_))));
}

#[tokio::test]
async fn a_file_that_does_not_match_its_digest_is_never_loaded() {
    let dir = tempdir("mismatch");
    for file in FILES {
        copy(&fixture().join(file), &dir.join(file));
    }
    let mut files = digests().await;
    files.insert("model.onnx".into(), "0".repeat(64));
    let err = artifacts::prepare(&dir, &model(&dir, files), None).await.unwrap_err();
    assert!(
        matches!(err, ArtifactError::Mismatch { ref path, .. } if path == "model.onnx"),
        "{err}"
    );

    // Missing, with nowhere to fetch it from.
    std::fs::remove_file(dir.join("rl_agent_config.json")).unwrap();
    let err = artifacts::prepare(&dir, &model(&dir, digests().await), None).await.unwrap_err();
    assert!(matches!(err, ArtifactError::Missing { .. }), "{err}");

    // A symlink is refused even when it points at the right bytes.
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(
            fixture().join("rl_agent_config.json"),
            dir.join("rl_agent_config.json"),
        )
        .unwrap();
        let err = artifacts::prepare(&dir, &model(&dir, digests().await), None).await.unwrap_err();
        assert!(err.to_string().contains("not a regular file"), "{err}");
    }
}

#[tokio::test]
async fn missing_files_are_fetched_from_the_pinned_commit_and_verified() {
    let revision = "55cf4c4ebb4ebe31b2550e8bdf3bd21b99753851";
    let (base, requests) = hub(revision).await;
    let dir = tempdir("download");
    let mut m = model(&dir, digests().await);
    m.download = Some(DecisionDownload {
        repo: "convaiinnovations/laya".into(),
        revision: revision.into(),
        subfolder: None,
        token_env: None,
        base_url: base.clone(),
    });
    artifacts::prepare(&dir, &m, Some("hub-token")).await.unwrap();
    for file in FILES {
        assert_eq!(
            std::fs::read(dir.join(file)).unwrap(),
            std::fs::read(fixture().join(file)).unwrap()
        );
    }
    let seen = requests.lock().unwrap().clone();
    assert!(
        seen.iter().any(|(path, auth)| path.contains(&format!("/resolve/{revision}/model.onnx"))
            && auth.as_deref() == Some("Bearer hub-token"))
    );

    // Present files are checked, never fetched again.
    let before = requests.lock().unwrap().len();
    artifacts::prepare(&dir, &m, None).await.unwrap();
    assert_eq!(requests.lock().unwrap().len(), before);

    // A download whose bytes do not match is discarded, leaving nothing under the real name
    // and no partial file behind.
    let dir = tempdir("download-bad");
    let mut bad = m.clone();
    bad.dir = dir.display().to_string();
    bad.files.insert("rl_agent_config.json".into(), "1".repeat(64));
    let err = artifacts::prepare(&dir, &bad, None).await.unwrap_err();
    assert!(matches!(err, ArtifactError::Mismatch { .. }), "{err}");
    let leftovers: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.contains("rl_agent_config"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

#[tokio::test]
async fn the_local_endpoint_answers_and_checks_its_token() {
    let Some(lib) = ort_library() else { return };
    let loaded = marshal_decide::load(&config(&lib).await, Path::new("/")).await.unwrap();
    let served = loaded.served.unwrap();
    let listener = marshal_decide::Listener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(
        marshal_decide::Listener::new(served, Some("local-token".into()), 64 * 1024)
            .serve(listener),
    );

    let (status, body) = post(addr, Some("local-token"), &ask("laya", "your xyzzy code")).await;
    assert_eq!(status, 200, "{body}");
    assert!(body["answers"]["flagged"]["noul"].as_f64().unwrap() > 0.8);

    let (status, _) = post(addr, Some("wrong-token"), &ask("laya", "x")).await;
    assert_eq!(status, 401);
    let (status, _) = post(addr, None, &ask("laya", "x")).await;
    assert_eq!(status, 401);
    let (status, body) = post(addr, Some("local-token"), &json!({"model": "laya"})).await;
    assert_eq!(status, 400, "{body}");
    assert!(marshal_decide::Listener::bind("0.0.0.0:0").await.unwrap_err().contains("loopback"));
}

#[tokio::test]
async fn the_proxy_endpoint_answers_its_hosts_and_nothing_else() {
    use marshal_core::{
        Authority, BodyHandle, Evidence, Identity, IngressMode, Phase, RequestContext,
        RequestResponder, RequestTransform,
    };
    let Some(lib) = ort_library() else { return };
    let loaded = marshal_decide::load(&config(&lib).await, Path::new("/")).await.unwrap();
    let endpoint = marshal_decide::ProxyEndpoint::new(
        vec!["systemone.marshal.internal".into()],
        loaded.served.unwrap(),
        64 * 1024,
    );
    let cx = |host: &str, method: http::Method, path: &str, body: &Value| RequestContext {
        identity: Identity::new("agent"),
        profile: Arc::from("agent"),
        ingress: IngressMode::Explicit,
        phase: Phase::Request,
        client_addr: "127.0.0.1:1234".parse().unwrap(),
        authority: Authority { host: host.into(), port: 443 },
        method,
        uri: path.parse().unwrap(),
        headers: http::HeaderMap::new(),
        body: BodyHandle::Buffered(bytes::Bytes::from(body.to_string())),
        evidence: Evidence::new(),
        llm_route: None,
    };
    assert!(endpoint.defers_connect("SystemOne.Marshal.Internal."));
    assert!(!endpoint.defers_connect("example.com"));

    let mut c = cx(
        "systemone.marshal.internal",
        http::Method::POST,
        "/v1/systemone",
        &ask("laya", "your xyzzy code"),
    );
    let synth = endpoint.respond(&mut c).await.unwrap().unwrap();
    assert_eq!(synth.status, 200);
    let body: Value = serde_json::from_slice(&synth.body).unwrap();
    assert!(body["answers"]["flagged"]["noul"].as_f64().unwrap() > 0.8);
    assert!(!synth.message.contains("xyzzy"), "the audit line must not carry the state");

    let mut c = cx("systemone.marshal.internal", http::Method::GET, "/anything", &json!({}));
    assert_eq!(endpoint.respond(&mut c).await.unwrap().unwrap().status, 404);
    let mut c = cx("example.com", http::Method::POST, "/v1/systemone", &ask("laya", "x"));
    assert!(endpoint.respond(&mut c).await.unwrap().is_none());
}

#[tokio::test]
async fn the_mail_filter_withholds_on_an_embedded_answer() {
    use marshal_config::mail::MailFilterConfig;
    use marshal_mail::{MailFilter, Outcome};
    let Some(lib) = ort_library() else { return };
    let loaded = marshal_decide::load(&config(&lib).await, Path::new("/")).await.unwrap();
    let filter_config: MailFilterConfig = marshal_config::from_yaml(
        "classifier: { dialect: embedded, model: tiny }\n\
         rules: { builtin: false }\n\
         categories:\n  - { name: flagged, question: Is this message flagged? }\n",
    )
    .unwrap();
    let service = Arc::clone(&loaded.models) as Arc<dyn DecisionService>;
    let filter =
        MailFilter::with_decisions(filter_config.clone(), Some((service, Duration::from_secs(30))))
            .unwrap();
    let mail = |subject: &str| {
        format!(
            "From: a@example.com\r\nTo: b@example.com\r\nSubject: {subject}\r\n\r\n{subject}\r\n"
        )
    };
    assert_eq!(filter.decide(mail("your xyzzy code").as_bytes()).await.outcome, Outcome::Block);
    assert_eq!(filter.decide(mail("lunch on friday").as_bytes()).await.outcome, Outcome::Allow);

    // Without the models, an embedded classifier is a configuration error, not a pass.
    assert!(MailFilter::new(filter_config).is_err());
}

// --- helpers ---------------------------------------------------------------------------------

fn tempdir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("marshal-decide-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn copy(from: &Path, to: &Path) {
    std::fs::create_dir_all(to.parent().unwrap()).unwrap();
    std::fs::copy(from, to).unwrap();
}

type Seen = Arc<std::sync::Mutex<Vec<(String, Option<String>)>>>;

/// A stand-in hub on loopback: `resolve/<revision>/<file>` redirects to `/blob/<file>`, which
/// serves the fixture's bytes. Records each request's path and authorization.
async fn hub(revision: &str) -> (String, Seen) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let seen: Seen = Arc::default();
    let (seen_task, prefix) =
        (Arc::clone(&seen), format!("/convaiinnovations/laya/resolve/{revision}/"));
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (seen, prefix) = (Arc::clone(&seen_task), prefix.clone());
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap();
                let head = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = head.split_whitespace().nth(1).unwrap_or("").to_owned();
                let auth = head
                    .lines()
                    .find_map(|l| {
                        l.strip_prefix("authorization: ")
                            .or_else(|| l.strip_prefix("Authorization: "))
                    })
                    .map(str::to_owned);
                seen.lock().unwrap().push((path.clone(), auth));
                let response = if let Some(file) = path.strip_prefix(&prefix) {
                    format!("HTTP/1.1 302 Found\r\nLocation: /blob/{file}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").into_bytes()
                } else if let Some(file) = path.strip_prefix("/blob/") {
                    let bytes = std::fs::read(fixture().join(file)).unwrap();
                    let mut r = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        bytes.len()
                    )
                    .into_bytes();
                    r.extend(bytes);
                    r
                } else {
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_vec()
                };
                let _ = stream.write_all(&response).await;
            });
        }
    });
    (base, seen)
}

async fn post(addr: std::net::SocketAddr, token: Option<&str>, body: &Value) -> (u16, Value) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let body = body.to_string();
    let auth = token.map(|t| format!("Authorization: Bearer {t}\r\n")).unwrap_or_default();
    let req = format!(
        "POST /v1/systemone HTTP/1.1\r\nHost: localhost\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    stream.read_to_end(&mut out).await.unwrap();
    let text = String::from_utf8_lossy(&out);
    let status = text.split_whitespace().nth(1).unwrap().parse().unwrap();
    let json = text.split("\r\n\r\n").nth(1).unwrap_or("");
    (status, serde_json::from_str(json).unwrap_or(Value::Null))
}
