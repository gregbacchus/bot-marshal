//! M3 acceptance: the real credential is injected at the boundary, unconditionally, and the
//! audit trail contains no trace of it.

mod support;

use std::sync::Arc;

use http_body_util::BodyExt;
use marshal_audit::JsonSink;
use marshal_config::model::Config;
use marshal_core::{AuditSink, DenyingDecider, RequestTransform};
use marshal_policy::{HostMatcher, build_chain};
use marshal_proxy::mitm::TlsEngine;
use marshal_proxy::{Server, ServerConfig, UpstreamGuard};
use marshal_secrets::{Injection, ScopeRule, SecretInjector, SecretSwap};
use support::*;

/// The real credential. Deliberately shaped like a GitHub token so the DLP tests can use the
/// same value and prove the two layers do not fight each other.
const REAL_SECRET: &str = "ghp_realsecretvalue0000000000000000000000";

const ALLOW_LOOPBACK: &str = r#"
profile:
  default_action: deny
  policy:
    - layer: allowlist
      allow: { cidrs: ["127.0.0.0/8"] }
      on_match: allow
      on_miss: pass
"#;

/// A source that yields a fixed value, so the test does not depend on process environment.
#[derive(Debug)]
struct FixedSecret(&'static str);

#[async_trait::async_trait]
impl marshal_core::SecretSource for FixedSecret {
    fn name(&self) -> &str {
        "TEST_SECRET"
    }
    async fn resolve(&self) -> marshal_core::Result<marshal_core::SecretValue> {
        Ok(marshal_core::SecretValue::new(self.0))
    }
}

struct Harness {
    proxy: std::net::SocketAddr,
    upstream: std::net::SocketAddr,
    proxy_ca_pem: String,
    /// Everything the audit sink wrote, for the "no secret anywhere" assertion.
    audit: Arc<AuditBuffer>,
}

/// Collects raw audit bytes so a test can search them the way an operator would.
#[derive(Debug, Default)]
struct AuditBuffer(std::sync::Mutex<Vec<u8>>);

impl AuditBuffer {
    fn contents(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

impl std::io::Write for &AuditBuffer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

async fn harness(yaml: &str, swaps: Vec<SecretSwap>, redact: &[&str]) -> Harness {
    let pki = test_pki();
    let upstream = start_tls_upstream(&pki).await;

    let generated = marshal_tls::CertificateAuthority::generate("test proxy CA", 30).unwrap();
    let proxy_ca_pem = generated.cert_pem.clone();
    let ca = marshal_tls::CertificateAuthority::from_pem(&generated.cert_pem, &generated.key_pem)
        .unwrap();
    let minter = Arc::new(marshal_tls::LeafMinter::new(Arc::new(ca), 64, 72));
    let engine =
        Arc::new(TlsEngine::with_extra_roots(minter, std::slice::from_ref(&pki.ca_pem)).unwrap());

    let cfg: Config = marshal_config::from_yaml(yaml).unwrap();
    let chain = build_chain(&cfg, "p", &cfg.profile, Arc::new(DenyingDecider)).unwrap();

    let buffer = Arc::new(AuditBuffer::default());
    let sink = {
        let buffer = Arc::clone(&buffer);
        let writer = SharedWriter(buffer);
        JsonSink::new(writer)
            .redacting(marshal_core::Redactor::new(redact.iter().map(|s| s.to_string())))
    };
    let audit_sink: Arc<dyn AuditSink> = Arc::new(sink);

    let mut transforms: Vec<Arc<dyn RequestTransform>> = Vec::new();
    if !swaps.is_empty() {
        transforms.push(Arc::new(SecretInjector::new(swaps)));
    }

    let server = Server::new(
        ServerConfig { listen: vec!["127.0.0.1:0".into()], unix_socket: None },
        handle(runtime_with(chain, engine, HostMatcher::default(), transforms, Vec::new())),
        Arc::new(UpstreamGuard::new(Vec::<String>::new(), true).unwrap()),
        audit_sink,
    );

    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let mut tx = Some(tx);
        let _ = server
            .run(move |a| {
                let _ = tx.take().unwrap().send(a);
            })
            .await;
    });

    Harness { proxy: rx.await.unwrap(), upstream, proxy_ca_pem, audit: buffer }
}

/// Adapts the shared buffer to the async writer the sink expects.
struct SharedWriter(Arc<AuditBuffer>);

impl tokio::io::AsyncWrite for SharedWriter {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        use std::io::Write;
        let mut w = &*self.0;
        std::task::Poll::Ready(w.write(buf))
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

impl std::fmt::Debug for SharedWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SharedWriter")
    }
}

/// A [`FixedSecret`] source yielding [`REAL_SECRET`], for constructing an `Injection` variant.
fn fixed_source() -> Arc<dyn marshal_core::SecretSource> {
    Arc::new(FixedSecret(REAL_SECRET))
}

fn swap(injection: Injection) -> SecretSwap {
    SecretSwap {
        name: "TEST_SECRET".into(),
        injection,
        rules: vec![ScopeRule::new(
            HostMatcher::new(Vec::<&str>::new(), ["127.0.0.0/8"]).unwrap(),
            None,
        )],
    }
}

async fn reflect(
    h: &Harness,
    build: impl FnOnce(hyper::http::request::Builder) -> hyper::Request<TestBody>,
) -> serde_json::Value {
    let mut sender = connect_through_proxy(h.proxy, h.upstream, &h.proxy_ca_pem).await;
    let req = build(
        hyper::Request::builder()
            .uri(format!("https://{}/reflect", h.upstream))
            .header("host", h.upstream.to_string()),
    );
    let resp = sender.send_request(req).await.unwrap();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&body).unwrap()
}

mod base64_test_helper {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    /// Minimal standard base64 encoder, so this test file does not need a dependency to
    /// construct the exact wire format `Authorization: Basic` uses.
    pub fn b64(input: &str) -> String {
        let input = input.as_bytes();
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        for chunk in input.chunks(3) {
            let b0 = chunk[0];
            let b1 = chunk.get(1).copied().unwrap_or(0);
            let b2 = chunk.get(2).copied().unwrap_or(0);
            out.push(ALPHABET[(b0 >> 2) as usize] as char);
            out.push(ALPHABET[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            out.push(if chunk.len() > 1 {
                ALPHABET[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 { ALPHABET[(b2 & 0x3f) as usize] as char } else { '=' });
        }
        out
    }
}

#[tokio::test]
async fn basic_injection_sets_the_header_the_client_never_sent_at_all() {
    // The defining property: the client presents nothing related to authentication — no
    // header at all — and the credential appears anyway, because config named the host.
    let h = harness(
        ALLOW_LOOPBACK,
        vec![swap(Injection::Basic { username: "x-access-token".into(), source: fixed_source() })],
        &[REAL_SECRET],
    )
    .await;

    let seen = reflect(&h, |b| b.body(empty()).unwrap()).await;

    use base64_test_helper::b64;
    let expected = format!("Basic {}", b64(&format!("x-access-token:{REAL_SECRET}")));
    assert_eq!(seen["authorization"], expected);
}

#[tokio::test]
async fn bearer_injection_sets_the_header_the_client_never_sent_at_all() {
    let h = harness(
        ALLOW_LOOPBACK,
        vec![swap(Injection::Bearer { source: fixed_source() })],
        &[REAL_SECRET],
    )
    .await;

    let seen = reflect(&h, |b| b.body(empty()).unwrap()).await;

    assert_eq!(seen["authorization"], format!("Bearer {REAL_SECRET}"));
}

#[tokio::test]
async fn header_injection_sets_an_arbitrary_header_the_client_never_sent_at_all() {
    let h = harness(
        ALLOW_LOOPBACK,
        vec![swap(Injection::Header {
            name: http::header::HeaderName::from_static("x-api-key"),
            source: fixed_source(),
        })],
        &[REAL_SECRET],
    )
    .await;

    let seen = reflect(&h, |b| b.body(empty()).unwrap()).await;

    assert_eq!(seen["x-api-key"], REAL_SECRET);
    // Unrelated to Authorization — this injection kind never touches it.
    assert_eq!(seen["authorization"], "");
}

#[tokio::test]
async fn query_injection_appends_a_parameter_the_client_never_sent_at_all() {
    let h = harness(
        ALLOW_LOOPBACK,
        vec![swap(Injection::Query { name: "api_key".into(), source: fixed_source() })],
        &[REAL_SECRET],
    )
    .await;

    let seen = reflect(&h, |b| b.body(empty()).unwrap()).await;

    assert_eq!(seen["query"], format!("api_key={REAL_SECRET}"));
    assert_eq!(seen["authorization"], "");
}

#[tokio::test]
async fn query_injection_preserves_a_query_the_client_already_sent() {
    let h = harness(
        ALLOW_LOOPBACK,
        vec![swap(Injection::Query { name: "api_key".into(), source: fixed_source() })],
        &[REAL_SECRET],
    )
    .await;

    let mut sender = connect_through_proxy(h.proxy, h.upstream, &h.proxy_ca_pem).await;
    let req = hyper::Request::builder()
        .uri(format!("https://{}/reflect?limit=10", h.upstream))
        .header("host", h.upstream.to_string())
        .body(empty())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let seen: serde_json::Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(seen["query"], format!("limit=10&api_key={REAL_SECRET}"));
}

#[tokio::test]
async fn sigv4_injection_signs_the_request_the_client_never_touched_at_all() {
    let h = harness(
        ALLOW_LOOPBACK,
        vec![swap(Injection::SigV4 {
            access_key_id: Arc::new(FixedSecret("AKIAIOSFODNN7EXAMPLE")),
            secret_access_key: fixed_source(),
            session_token: None,
            region: "us-east-1".into(),
            service: "s3".into(),
            body_cap: 65536,
        })],
        &[REAL_SECRET],
    )
    .await;

    let seen = reflect(&h, |b| b.body(empty()).unwrap()).await;

    let auth = seen["authorization"].as_str().unwrap();
    assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/"), "{auth}");
    assert!(auth.contains("/us-east-1/s3/aws4_request, "), "{auth}");
    assert!(auth.contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date, "), "{auth}");
    assert!(auth.contains("Signature="), "{auth}");
    // The secret access key itself never appears anywhere in what the upstream — or the
    // audit trail — sees, only the derived signature.
    assert!(!auth.contains(REAL_SECRET));
}

#[tokio::test]
async fn injection_overwrites_whatever_authorization_the_client_did_send() {
    // If a client sends its own (irrelevant) Authorization header, injection replaces it —
    // the configured credential is authoritative for this host, not a fallback.
    let h = harness(
        ALLOW_LOOPBACK,
        vec![swap(Injection::Basic { username: "x-access-token".into(), source: fixed_source() })],
        &[REAL_SECRET],
    )
    .await;

    let seen = reflect(&h, |b| {
        b.header("authorization", "Bearer something-unrelated").body(empty()).unwrap()
    })
    .await;

    use base64_test_helper::b64;
    let expected = format!("Basic {}", b64(&format!("x-access-token:{REAL_SECRET}")));
    assert_eq!(seen["authorization"], expected);
}

#[tokio::test]
async fn an_injected_credential_is_named_in_the_audit_record() {
    // The injector records `secrets.injected.<name>` as evidence. Until the two halves of the
    // evidence were merged, that fact was recorded into the request context and then dropped:
    // the chain accumulates into a clone, and only the clone reached the record. Every
    // transform breadcrumb, every DLP pattern name and every MCP tool name went the same way.
    let h = harness(
        ALLOW_LOOPBACK,
        vec![swap(Injection::Bearer { source: fixed_source() })],
        &[REAL_SECRET],
    )
    .await;

    reflect(&h, |b| b.body(empty()).unwrap()).await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let audit = h.audit.contents();
    assert!(!audit.is_empty(), "the audit sink recorded nothing, so this proves nothing");
    assert!(
        audit.contains("secrets.injected.TEST_SECRET"),
        "the audit record does not say a credential was injected: {audit}"
    );
    // The name, never the value — the whole point of naming it in the trail.
    assert!(!audit.contains(REAL_SECRET), "the secret leaked into the audit trail");
}

#[tokio::test]
async fn the_real_secret_never_appears_in_the_audit_trail() {
    // The plan's acceptance criterion, tested the way an operator would check it: search the
    // entire audit output for the literal value.
    let h = harness(
        ALLOW_LOOPBACK,
        vec![swap(Injection::Bearer { source: fixed_source() })],
        &[REAL_SECRET],
    )
    .await;

    reflect(&h, |b| b.body(empty()).unwrap()).await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let audit = h.audit.contents();
    assert!(!audit.is_empty(), "the audit sink recorded nothing, so this proves nothing");
    assert!(
        !audit.contains(REAL_SECRET),
        "the real credential leaked into the audit trail:\n{audit}"
    );
    assert!(audit.contains("\"host\""), "records are still structured: {audit}");
}

#[tokio::test]
async fn requests_to_other_hosts_are_not_touched() {
    // The swap is scoped by host. A request to a host the swap does not name must not be
    // authenticated with a credential meant for somewhere else.
    let mut s = swap(Injection::Bearer { source: fixed_source() });
    s.rules = vec![ScopeRule::new(
        HostMatcher::new(["only.example.com"], Vec::<&str>::new()).unwrap(),
        None,
    )];
    let h = harness(ALLOW_LOOPBACK, vec![s], &[REAL_SECRET]).await;

    let seen = reflect(&h, |b| b.body(empty()).unwrap()).await;

    assert_eq!(seen["authorization"], "", "an unrelated host must not gain a credential");
}

const WITH_DLP: &str = r#"
profile:
  default_action: deny
  policy:
    - layer: allowlist
      allow: { cidrs: ["127.0.0.0/8"] }
      on_match: pass
      on_miss: deny
    - layer: dlp
      scan_request: true
      patterns: ["github-pat", "aws-access-key", "private-key-pem"]
      on_match: deny
      max_body_bytes: 1024
      on_oversize: deny
    - layer: rules
      expressions:
        - when: 'req.method in ["GET", "POST"]'
          verdict: allow
"#;

#[tokio::test]
async fn dlp_blocks_a_real_credential_leaving_in_a_header() {
    let h = harness(WITH_DLP, vec![], &[]).await;
    let mut sender = connect_through_proxy(h.proxy, h.upstream, &h.proxy_ca_pem).await;

    let req = hyper::Request::builder()
        .uri(format!("https://{}/reflect", h.upstream))
        .header("host", h.upstream.to_string())
        .header("x-forwarded-token", REAL_SECRET)
        .body(empty())
        .unwrap();

    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), 403);

    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let doc: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(doc["reason"]["layer"], "dlp");
    assert_eq!(doc["reason"]["code"], "credential_in_request");
    // The finding names the pattern and the location, never the matched value — writing it
    // out would be the exfiltration this layer exists to prevent.
    let message = doc["reason"]["message"].as_str().unwrap();
    assert!(message.contains("github-pat"), "{message}");
    assert!(!message.contains(REAL_SECRET), "the finding quoted the credential: {message}");
}

#[tokio::test]
async fn dlp_blocks_a_credential_in_the_body() {
    let h = harness(WITH_DLP, vec![], &[]).await;
    let mut sender = connect_through_proxy(h.proxy, h.upstream, &h.proxy_ca_pem).await;

    let req = hyper::Request::builder()
        .method("POST")
        .uri(format!("https://{}/reflect", h.upstream))
        .header("host", h.upstream.to_string())
        .body(full(format!(r#"{{"note":"key is {REAL_SECRET}"}}"#).into_bytes()))
        .unwrap();

    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), 403);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let doc: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(doc["reason"]["layer"], "dlp");
}

#[tokio::test]
async fn dlp_lets_ordinary_traffic_through() {
    // False positives are the failure mode that gets a security layer switched off.
    let h = harness(WITH_DLP, vec![], &[]).await;
    let mut sender = connect_through_proxy(h.proxy, h.upstream, &h.proxy_ca_pem).await;

    let req = hyper::Request::builder()
        .method("POST")
        .uri(format!("https://{}/reflect", h.upstream))
        .header("host", h.upstream.to_string())
        .header("authorization", "Bearer some-ordinary-session-token")
        .body(full(br#"{"title":"Fix the AKIA prefix parser","sha":"abc123"}"#.to_vec()))
        .unwrap();

    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), 200, "ordinary content must not trip the scanner");
}

#[tokio::test]
async fn a_body_too_large_to_scan_is_refused_rather_than_passed_unscanned() {
    // An unscanned body is exactly where a credential would hide, so the default is to
    // refuse. The alternative is configurable, but it must be a choice.
    let h = harness(WITH_DLP, vec![], &[]).await;
    let mut sender = connect_through_proxy(h.proxy, h.upstream, &h.proxy_ca_pem).await;

    let req = hyper::Request::builder()
        .method("POST")
        .uri(format!("https://{}/reflect", h.upstream))
        .header("host", h.upstream.to_string())
        .body(full(vec![b'x'; 4096]))
        .unwrap();

    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), 403);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let doc: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(doc["reason"]["code"], "body_too_large_to_scan");
}

#[tokio::test]
async fn rules_can_refuse_a_method_inside_an_allowed_host() {
    // The thing a tunnel-only proxy could never do: allow a host but refuse an operation.
    let yaml = r#"
profile:
  default_action: deny
  policy:
    - layer: allowlist
      allow: { cidrs: ["127.0.0.0/8"] }
      on_match: pass
      on_miss: deny
    - layer: rules
      expressions:
        - when: 'req.method == "DELETE"'
          verdict: deny
        - when: 'req.path.startsWith("/reflect")'
          verdict: allow
"#;
    let h = harness(yaml, vec![], &[]).await;

    let mut sender = connect_through_proxy(h.proxy, h.upstream, &h.proxy_ca_pem).await;
    let resp = sender.send_request(request(h.upstream, "/reflect")).await.unwrap();
    assert_eq!(resp.status(), 200);

    let mut sender = connect_through_proxy(h.proxy, h.upstream, &h.proxy_ca_pem).await;
    let req = hyper::Request::builder()
        .method("DELETE")
        .uri(format!("https://{}/reflect", h.upstream))
        .header("host", h.upstream.to_string())
        .body(empty())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), 403);

    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let doc: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(doc["reason"]["layer"], "rules");
    assert_eq!(doc["reason"]["rule"], r#"req.method == "DELETE""#);
}

#[tokio::test]
async fn rules_can_read_evidence_left_by_an_earlier_layer() {
    // The chain's whole justification: a cheap layer records a fact, a later one acts on it.
    let yaml = r#"
profile:
  default_action: deny
  policy:
    - layer: allowlist
      allow: { cidrs: ["127.0.0.0/8"] }
      on_match: pass
      on_miss: deny
    - layer: rules
      expressions:
        - when: 'ev.facts["allowlist.matched"] == "127.0.0.0/8"'
          verdict: allow
"#;
    let h = harness(yaml, vec![], &[]).await;
    let mut sender = connect_through_proxy(h.proxy, h.upstream, &h.proxy_ca_pem).await;
    let resp = sender.send_request(request(h.upstream, "/reflect")).await.unwrap();
    assert_eq!(resp.status(), 200, "the rule could not see the allowlist's fact");
}
