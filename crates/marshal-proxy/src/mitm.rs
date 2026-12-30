//! TLS interception: terminate the client's TLS, evaluate policy against the real request,
//! and re-originate to the upstream.
//!
//! # Streaming is the constraint that shapes this module
//!
//! Bodies are never collected. Both directions forward `hyper::body::Incoming` straight
//! through, so a chunked upload streams, an SSE response arrives event by event, and a
//! WebSocket upgrade becomes a raw relay. It is very easy to write this module in a way that
//! passes every functional test and still buffers — the symptom is not an error, it is an
//! agent whose streaming endpoint delivers everything at once when the response finally ends.
//!
//! # ALPN
//!
//! Both sides negotiate HTTP/1.1 only, deliberately. Offering h2 to the client while speaking
//! HTTP/1.1 upstream (or the reverse) means translating between framing layers, and h2's
//! multiplexing does not survive that translation cleanly. HTTP/2 is a later milestone; until
//! then the downgrade is explicit and stated rather than an accident of configuration.

use rustls::pki_types::pem::PemObject;
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper::body::Incoming;
use hyper::{Request, Response, StatusCode};
use marshal_core::{
    Action, AuditRecord, AuditSink, Authority, BodyHandle, BodyRequirement, Evidence, Identity,
    IngressMode, Reason, RequestContext, RequestTransform, ResponseParts, ResponseTransform,
    SseRewriter,
};
use marshal_http::UpstreamGuard;
use marshal_policy::Chain;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};

/// The body type flowing through the proxy. Boxed so an upstream response and a locally
/// generated denial can share one signature; still streaming underneath.
pub type ProxyBody = BoxBody<Bytes, hyper::Error>;

/// JSON-RPC error code for a policy refusal. Inside the reserved implementation-defined
/// server-error range.
pub const MCP_DENIED_CODE: i64 = -32001;

#[derive(Debug, thiserror::Error)]
pub enum MitmError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("tls: {0}")]
    Tls(#[from] rustls::Error),
    #[error("http: {0}")]
    Http(#[from] hyper::Error),
    #[error("invalid upstream name `{0}`")]
    InvalidServerName(String),
    #[error("upstream guard: {0}")]
    Guard(String),
}

/// Everything the interception path needs, built once at startup.
pub struct TlsEngine {
    minter: Arc<marshal_tls::LeafMinter>,
    client_config: Arc<rustls::ClientConfig>,
}

impl std::fmt::Debug for TlsEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsEngine").finish_non_exhaustive()
    }
}

impl TlsEngine {
    pub fn new(minter: Arc<marshal_tls::LeafMinter>) -> Result<Self, MitmError> {
        Self::with_extra_roots(minter, &[])
    }

    /// As [`TlsEngine::new`], additionally trusting `extra_root_pems` when verifying
    /// upstreams. Needed wherever an agent legitimately talks to a service behind an internal
    /// CA; the public roots are still trusted, so this widens rather than replaces.
    pub fn with_extra_roots(
        minter: Arc<marshal_tls::LeafMinter>,
        extra_root_pems: &[String],
    ) -> Result<Self, MitmError> {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

        for pem in extra_root_pems {
            for cert in rustls::pki_types::CertificateDer::pem_slice_iter(pem.as_bytes()) {
                let cert = cert.map_err(std::io::Error::other)?;
                roots.add(cert).map_err(MitmError::Tls)?;
            }
        }

        // Upstream verification stays on. Interception exists to inspect what the agent
        // sends, not to weaken what it connects to: an agent behind a proxy that skipped
        // verification would be strictly worse off than one with no proxy at all.
        let mut client_config =
            rustls::ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
        client_config.alpn_protocols = vec![b"http/1.1".to_vec()];

        Ok(Self { minter, client_config: Arc::new(client_config) })
    }

    /// Server config that mints a certificate for whatever name the client asks for.
    fn server_config(&self, fallback_name: &str) -> Arc<rustls::ServerConfig> {
        let resolver =
            Arc::new(marshal_tls::MintingResolver::new(Arc::clone(&self.minter), fallback_name));
        let mut cfg =
            rustls::ServerConfig::builder().with_no_client_auth().with_cert_resolver(resolver);
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(cfg)
    }
}

/// Per-connection state for an intercepted tunnel.
pub struct MitmHandler {
    pub chain: Arc<Chain>,
    pub audit: Arc<dyn AuditSink>,
    pub authority: Authority,
    /// How the tunnel this handler decrypts was captured. Recorded on every request inside
    /// it, so an intercepted transparent connection doesn't audit as explicit traffic.
    pub ingress: IngressMode,
    pub identity: Identity,
    pub profile: Arc<str>,
    pub client_addr: std::net::SocketAddr,
    /// Applied after the chain allows. Rewriting is not deciding.
    pub request_transforms: Vec<Arc<dyn RequestTransform>>,
    /// Consulted last, on the finished request: something here may answer it instead of
    /// forwarding it. See [`marshal_core::RequestResponder`].
    pub responders: Vec<Arc<dyn marshal_core::RequestResponder>>,
    /// Applied to the response on its way back to the agent.
    pub response_transforms: Vec<Arc<dyn ResponseTransform>>,
    /// Counters. Intercepted requests must be recorded here too: once TLS is terminated a
    /// single CONNECT carries many requests, and counting only tunnels understates an agent's
    /// activity by whatever its connection reuse happens to be.
    pub stats: Arc<crate::stats::IdentityStats>,
    /// Whether a resolver matched. Recorded so an unattributed request never looks
    /// attributed in the audit trail.
    pub attributed: bool,
    pub resolver: Option<String>,
    /// Used when a request transform retargets the origin, so intercept can open a new
    /// checked connection rather than reuse the CONNECT peer.
    pub guard: Arc<UpstreamGuard>,
    pub tls: Arc<TlsEngine>,
}

impl MitmHandler {
    /// The strongest body requirement across the chain and the transforms.
    fn body_requirement(&self, uri: &http::Uri) -> BodyRequirement {
        self.request_transforms
            .iter()
            .map(|t| t.body_requirement_for(&self.authority, uri))
            .chain(self.responders.iter().map(|r| r.body_requirement()))
            .fold(self.chain.body_requirement(), |acc, r| acc.combine(r))
    }

    /// What the response side needs. Kept separate from the request side so a transform that
    /// rewrites responses does not force request bodies to be buffered as well.
    fn response_body_requirement(&self, cx: &RequestContext) -> BodyRequirement {
        self.response_transforms
            .iter()
            .map(|t| t.body_requirement_for(cx))
            .fold(BodyRequirement::Streaming, |acc, r| acc.combine(r))
    }
}

impl std::fmt::Debug for MitmHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MitmHandler").field("authority", &self.authority).finish_non_exhaustive()
    }
}

type OriginSender = hyper::client::conn::http1::SendRequest<ProxyBody>;

struct OriginSlot {
    authority: Authority,
    sender: OriginSender,
}

/// Connections to the origin this tunnel actually talks to — the CONNECT peer, or a mapped
/// host after the LLM router rewrites `cx.authority`.
struct OriginPool {
    slot: tokio::sync::Mutex<Option<OriginSlot>>,
}

impl OriginPool {
    fn new() -> Arc<Self> {
        Arc::new(Self { slot: tokio::sync::Mutex::new(None) })
    }

    async fn send(
        &self,
        handler: &MitmHandler,
        authority: &Authority,
        req: Request<ProxyBody>,
    ) -> Result<Response<hyper::body::Incoming>, MitmError> {
        {
            let mut slot = self.slot.lock().await;
            if let Some(existing) = slot.as_mut()
                && existing.authority == *authority
                && existing.sender.is_ready()
            {
                return existing.sender.send_request(req).await.map_err(MitmError::Http);
            }
        }
        let sender = handshake_origin(&handler.tls, handler.guard.as_ref(), authority).await?;
        let mut slot = self.slot.lock().await;
        *slot = Some(OriginSlot { authority: authority.clone(), sender });
        slot.as_mut()
            .expect("just inserted")
            .sender
            .send_request(req)
            .await
            .map_err(MitmError::Http)
    }
}

async fn handshake_origin(
    engine: &TlsEngine,
    guard: &UpstreamGuard,
    authority: &Authority,
) -> Result<OriginSender, MitmError> {
    let tcp = guard.connect(authority).await.map_err(|e| MitmError::Guard(e.to_string()))?;
    handshake_tcp(engine, &authority.host, tcp).await
}

async fn handshake_tcp(
    engine: &TlsEngine,
    host: &str,
    tcp: TcpStream,
) -> Result<OriginSender, MitmError> {
    let server_name = ServerName::try_from(host.to_owned())
        .map_err(|_| MitmError::InvalidServerName(host.to_owned()))?;
    let connector = TlsConnector::from(Arc::clone(&engine.client_config));
    let upstream_tls = connector.connect(server_name, tcp).await?;
    let (sender, conn) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(upstream_tls)).await?;
    tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });
    Ok(sender)
}

/// Whether any request transform may send this CONNECT host somewhere else, so the tunnel
/// must not TCP-connect to the CONNECT name yet.
pub(crate) fn defers_connect(transforms: &[Arc<dyn RequestTransform>], host: &str) -> bool {
    transforms.iter().any(|t| t.defers_connect(host))
}

/// Intercept one CONNECT tunnel.
///
/// `upstream` is `Some` when the guard already opened a socket to the CONNECT host. `None`
/// when a transform may retarget: origin TLS waits until the first forwarded request names
/// the real authority.
pub async fn intercept<C>(
    client: C,
    upstream: Option<TcpStream>,
    engine: Arc<TlsEngine>,
    handler: Arc<MitmHandler>,
) -> Result<(), MitmError>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let host = handler.authority.host.clone();

    // Client side first: its ClientHello names the certificate we must mint.
    let acceptor = TlsAcceptor::from(engine.server_config(&host));
    let client_tls = acceptor.accept(client).await?;

    let pool = OriginPool::new();
    if let Some(tcp) = upstream {
        let sender = handshake_tcp(&engine, &host, tcp).await?;
        *pool.slot.lock().await = Some(OriginSlot { authority: handler.authority.clone(), sender });
    }

    let service = hyper::service::service_fn(move |req: Request<Incoming>| {
        let handler = Arc::clone(&handler);
        let pool = Arc::clone(&pool);
        async move { handle_request(req, handler, pool).await }
    });

    if let Err(e) = hyper::server::conn::http1::Builder::new()
        .serve_connection(hyper_util::rt::TokioIo::new(client_tls), service)
        .with_upgrades()
        .await
    {
        tracing::debug!(error = %e, "client connection ended");
    }
    Ok(())
}

async fn handle_request(
    req: Request<Incoming>,
    handler: Arc<MitmHandler>,
    pool: Arc<OriginPool>,
) -> Result<Response<ProxyBody>, MitmError> {
    let started = std::time::Instant::now();

    let mut req = req;
    let is_upgrade = req.headers().contains_key(hyper::header::UPGRADE);

    // The upgrade handle must be taken from the client request *before* it is forwarded,
    // because sending consumes it. The future resolves only once we return a 101, so taking
    // it this early is safe and is the intended proxy pattern.
    let client_upgrade = is_upgrade.then(|| hyper::upgrade::on(&mut req));

    let (mut parts, incoming) = req.into_parts();

    // Buffer only if something actually asks for it. Buffering by default would quietly stop
    // uploads streaming, and an upgrade has no body to buffer in the first place.
    let requirement =
        if is_upgrade { BodyRequirement::Streaming } else { handler.body_requirement(&parts.uri) };
    let (body_handle, forward_body) = materialise(incoming, requirement).await?;

    // Whether this is a JSON-RPC call is a property of the request, so it is read here rather
    // than taken from layer evidence. That matters twice over: a layer returning `Deny`
    // contributes no evidence, and a refusal from *any* layer — allowlist, dlp, rules — should
    // still reach an MCP client as a protocol error rather than a transport failure.
    let jsonrpc_id = match &body_handle {
        BodyHandle::Buffered(bytes) => {
            marshal_policy::jsonrpc::parse_request(bytes).map(|m| match m {
                marshal_policy::jsonrpc::Message::ToolsCall(c) => c.id,
                marshal_policy::jsonrpc::Message::ToolsList { id } => id,
                marshal_policy::jsonrpc::Message::Other { id, .. } => id,
            })
        }
        _ => None,
    };

    // Policy now sees the real request, not just the tunnel destination.
    let mut cx = RequestContext {
        identity: handler.identity.clone(),
        profile: Arc::clone(&handler.profile),
        ingress: handler.ingress,
        phase: marshal_core::Phase::Request,
        client_addr: handler.client_addr,
        authority: handler.authority.clone(),
        method: parts.method.clone(),
        uri: parts.uri.clone(),
        headers: parts.headers.clone(),
        body: body_handle,
        evidence: Evidence::new(),
        llm_route: None,
    };

    let outcome = handler.chain.evaluate(&cx).await;
    let would_deny = outcome.would_deny;
    if outcome.action == Action::Deny {
        emit(
            &handler,
            &cx,
            &outcome.reason,
            Action::Deny,
            outcome.evidence,
            None,
            started,
            false,
            None,
        )
        .await;
        return Ok(denial_response(&outcome.reason, &cx, jsonrpc_id));
    }

    // Transforms run only once the chain has allowed.
    for transform in &handler.request_transforms {
        if let Err(e) = transform.apply(&mut cx).await {
            // A transform that cannot do its job must not be skipped: a request forwarded
            // without its credential swap would leak the placeholder upstream and fail in a
            // way that looks like an upstream problem.
            let reason = Reason::new(transform.name(), "transform_failed", e.to_string());
            emit(
                &handler,
                &cx,
                &reason,
                Action::Deny,
                outcome.evidence,
                None,
                started,
                false,
                None,
            )
            .await;
            return Ok(denial_response(&reason, &cx, jsonrpc_id));
        }
    }

    // Last, on the finished request: a responder may answer it rather than let it go
    // upstream. After the transforms on purpose — "what would the upstream have been asked?"
    // is only a well-formed question once every rewrite has been applied.
    for responder in &handler.responders {
        match responder.respond(&mut cx).await {
            Ok(Some(synth)) => {
                let reason =
                    Reason::new(responder.name(), synth.code.clone(), synth.message.clone());
                let synth_headers: http::HeaderMap = synth
                    .headers
                    .iter()
                    .filter_map(|(k, v)| {
                        Some((
                            http::HeaderName::try_from(k).ok()?,
                            http::HeaderValue::try_from(v.as_str()).ok()?,
                        ))
                    })
                    .collect();
                emit(
                    &handler,
                    &cx,
                    &reason,
                    Action::Allow,
                    outcome.evidence,
                    Some(synth.status),
                    started,
                    would_deny,
                    Some(&synth_headers),
                )
                .await;
                return Ok(synthesized_response(synth));
            }
            Ok(None) => {}
            Err(e) => {
                // Same rule as a transform: something that could not do its job must not be
                // silently skipped, because the request it would have answered is one the
                // upstream must not see.
                let reason = Reason::new(responder.name(), "responder_failed", e.to_string());
                emit(
                    &handler,
                    &cx,
                    &reason,
                    Action::Deny,
                    outcome.evidence,
                    None,
                    started,
                    false,
                    None,
                )
                .await;
                return Ok(denial_response(&reason, &cx, jsonrpc_id));
            }
        }
    }

    parts.uri = origin_form(&cx.uri);
    parts.headers = cx.headers.clone();
    set_host_header(&mut parts.headers, &cx.authority);
    strip_hop_by_hop(&mut parts.headers, is_upgrade);

    // A transform may have rewritten a buffered body; if so, send what it produced.
    let forward_body = match &cx.body {
        BodyHandle::Buffered(bytes) => {
            if let Some(len) = parts.headers.get(hyper::header::CONTENT_LENGTH)
                && len.to_str().ok().and_then(|v| v.parse::<usize>().ok()) != Some(bytes.len())
            {
                // A swap changes the byte count; a stale Content-Length would desynchronise
                // the upstream connection.
                parts.headers.insert(
                    hyper::header::CONTENT_LENGTH,
                    hyper::header::HeaderValue::from(bytes.len()),
                );
            }
            Full::new(bytes.clone()).map_err(|e: std::convert::Infallible| match e {}).boxed()
        }
        _ => forward_body,
    };

    let upstream_req = Request::from_parts(parts, forward_body);

    let mut response = match pool.send(&handler, &cx.authority, upstream_req).await {
        Ok(r) => r,
        Err(MitmError::Guard(message)) => {
            let reason = Reason::new("upstream_guard", "upstream_unreachable", message);
            emit(
                &handler,
                &cx,
                &reason,
                Action::Deny,
                outcome.evidence,
                None,
                started,
                false,
                None,
            )
            .await;
            return Ok(upstream_failure_response(&reason));
        }
        Err(e) => return Err(e),
    };

    let status = response.status();
    emit(
        &handler,
        &cx,
        &outcome.reason,
        Action::Allow,
        outcome.evidence,
        Some(status.as_u16()),
        started,
        would_deny,
        Some(response.headers()),
    )
    .await;

    if status == StatusCode::SWITCHING_PROTOCOLS
        && let Some(client_upgrade) = client_upgrade
    {
        let upstream_upgrade = hyper::upgrade::on(&mut response);
        tokio::spawn(async move {
            match tokio::try_join!(client_upgrade, upstream_upgrade) {
                Ok((c, u)) => {
                    // Past this point the proxy has no view of the traffic: an upgraded
                    // connection is whatever protocol the two ends agreed on.
                    let mut c = hyper_util::rt::TokioIo::new(c);
                    let mut u = hyper_util::rt::TokioIo::new(u);
                    if let Err(e) = tokio::io::copy_bidirectional(&mut c, &mut u).await {
                        tracing::debug!(error = %e, "upgraded stream ended");
                    }
                }
                Err(e) => tracing::warn!(error = %e, "upgrade handshake failed"),
            }
        });

        // Return the upstream's 101 verbatim so the client sees the handshake it expects.
        let (parts, _) = response.into_parts();
        return Ok(Response::from_parts(parts, empty_body()));
    }

    let (mut parts, body) = response.into_parts();
    strip_hop_by_hop(&mut parts.headers, false);

    if handler.response_transforms.is_empty() {
        // `Incoming` straight through: the response streams, and Content-Encoding is
        // untouched because nothing here decodes it.
        return Ok(Response::from_parts(parts, body.boxed()));
    }

    // An SSE response is filtered event by event rather than buffered, because buffering it
    // would undo the streaming the rest of the proxy guarantees. Anything else is
    // materialised up to the declared cap.
    if is_event_stream(&parts.headers) {
        if let Some(transform) =
            handler.response_transforms.iter().find(|transform| !transform.supports_streaming())
        {
            return Ok(response_transform_failure(
                transform.name(),
                "cannot apply a buffering response transform to a streaming response; scope \
                 the transform away from SSE endpoints",
            ));
        }
        // Rewriting changes the length, and a stale Content-Length makes hyper tear the
        // connection down mid-body. Dropping it moves the response to chunked encoding,
        // which is what a stream of unknown length needs anyway.
        parts.headers.remove(hyper::header::CONTENT_LENGTH);
        let filtered = filter_event_stream(body, Arc::clone(&handler), &cx);
        return Ok(Response::from_parts(parts, filtered));
    }

    let (body_handle, forward) = materialise(body, handler.response_body_requirement(&cx)).await?;
    let mut resp =
        ResponseParts { status: parts.status, headers: parts.headers, body: body_handle };

    for transform in &handler.response_transforms {
        if let Err(e) = transform.apply(&cx, &mut resp).await {
            // A response transform that cannot run must not be skipped: a `tools/list` that
            // slipped past the filter advertises tools the agent is not allowed to call.
            tracing::error!(transform = transform.name(), error = %e, "response transform failed");
            return Ok(response_transform_failure(transform.name(), &e.to_string()));
        }
    }

    parts.status = resp.status;
    parts.headers = resp.headers;
    let out = match resp.body {
        BodyHandle::Buffered(bytes) => {
            Full::new(bytes).map_err(|e: std::convert::Infallible| match e {}).boxed()
        }
        _ => forward,
    };
    Ok(Response::from_parts(parts, out))
}

fn response_transform_failure(transform: &str, message: &str) -> Response<ProxyBody> {
    let body = bytes::Bytes::from(
        serde_json::to_vec(&serde_json::json!({
            "error": "response_transform_failed",
            "proxy": "bot-marshal",
            "transform": transform,
            "message": message,
        }))
        .unwrap_or_default(),
    );
    Response::builder()
        .status(StatusCode::BAD_GATEWAY)
        .header(http::header::CONTENT_TYPE, "application/json")
        .header("proxy-agent", "bot-marshal")
        .body(Full::new(body).map_err(|e: std::convert::Infallible| match e {}).boxed())
        .expect("a static transform failure response is always valid")
}

fn is_event_stream(headers: &hyper::HeaderMap) -> bool {
    headers
        .get(hyper::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("text/event-stream"))
}

/// Cap on `pending` in [`filter_event_stream`], independent of any configured
/// `response_transforms.body` limit — which cannot apply to SSE at all, since a limit
/// transform needs to buffer the whole body and this must keep streaming. Without this, an
/// upstream that never sends a blank-line event terminator (accidentally, or as a deliberate
/// resource-exhaustion attempt against the proxy) grows `pending` without bound. When the cap
/// is hit the accumulated bytes are flushed as one chunk and filtering resumes on a fresh
/// buffer, so a single pathological "event" degrades to passing through unfiltered rather
/// than consuming unbounded memory.
const MAX_PENDING_SSE_EVENT_BYTES: usize = 1024 * 1024;

/// Rewrite an SSE body chunk by chunk, so it keeps streaming.
///
/// A chunk boundary can fall mid-event, so a partial trailing event is held back until the
/// rest of it arrives rather than being parsed as truncated JSON. Whatever is still held when
/// the stream ends is flushed unmodified — a stream that stops mid-event is the upstream's
/// business, and dropping those bytes would silently truncate the response.
fn filter_event_stream(
    body: Incoming,
    handler: Arc<MitmHandler>,
    cx: &RequestContext,
) -> ProxyBody {
    use http_body_util::BodyStream;

    enum Step {
        Session(Box<dyn SseRewriter>),
        Chunk(Arc<dyn ResponseTransform>),
    }

    let host = handler.authority.host.clone();
    let mut steps: Vec<Step> = Vec::new();
    for transform in &handler.response_transforms {
        match transform.stream_session(cx) {
            Some(session) => steps.push(Step::Session(session)),
            None => steps.push(Step::Chunk(Arc::clone(transform))),
        }
    }

    struct State {
        stream: BodyStream<Incoming>,
        pending: String,
        done: bool,
        steps: Vec<Step>,
    }

    let state = State { stream: BodyStream::new(body), pending: String::new(), done: false, steps };

    let stream = futures::stream::unfold(state, move |mut state| {
        let host = host.clone();
        async move {
            use futures::StreamExt;

            loop {
                if state.done {
                    return None;
                }

                match state.stream.next().await {
                    Some(Err(e)) => {
                        state.done = true;
                        return Some((Err(e), state));
                    }
                    Some(Ok(frame)) => {
                        let Ok(data) = frame.into_data() else { continue };
                        state.pending.push_str(&String::from_utf8_lossy(&data));

                        let Some(ready) =
                            next_sse_chunk(&mut state.pending, MAX_PENDING_SSE_EVENT_BYTES)
                        else {
                            continue;
                        };
                        let mut out = ready;
                        for step in &mut state.steps {
                            match step {
                                Step::Session(session) => out = session.rewrite(&out),
                                Step::Chunk(transform) => {
                                    if let Some(rewritten) = transform.rewrite_chunk(&host, &out) {
                                        out = rewritten;
                                    }
                                }
                            }
                        }
                        return Some((Ok(hyper::body::Frame::data(Bytes::from(out))), state));
                    }
                    None => {
                        state.done = true;
                        if state.pending.is_empty() {
                            return None;
                        }
                        let tail = std::mem::take(&mut state.pending);
                        return Some((Ok(hyper::body::Frame::data(Bytes::from(tail))), state));
                    }
                }
            }
        }
    });

    BodyExt::boxed(http_body_util::StreamBody::new(stream))
}

/// Decide what, if anything, is ready to emit from `pending` after new bytes were appended to
/// it: everything up to the last blank-line event terminator (batching multiple events that
/// arrived in one read), or — once `pending` has grown past `cap` with no terminator in
/// sight — everything held so far, flushed unfiltered. `None` means keep accumulating.
///
/// Pulled out of `filter_event_stream` as a pure function specifically so the cap can be unit
/// tested without a real hyper body or network connection.
fn next_sse_chunk(pending: &mut String, cap: usize) -> Option<String> {
    if let Some(end) = pending.rfind("\n\n").map(|i| i + 2) {
        return Some(pending.drain(..end).collect());
    }
    if pending.len() > cap {
        tracing::warn!(
            bytes = pending.len(),
            cap,
            "SSE event exceeded the buffering cap with no terminator; flushing unfiltered \
             rather than growing further"
        );
        return Some(std::mem::take(pending));
    }
    None
}

pub(crate) fn set_host_header(headers: &mut hyper::HeaderMap, authority: &Authority) {
    let value = if authority.port == 443 || authority.port == 80 {
        authority.host.clone()
    } else {
        format!("{}:{}", authority.host, authority.port)
    };
    if let Ok(v) = hyper::header::HeaderValue::from_str(&value) {
        headers.insert(hyper::header::HOST, v);
    }
}

/// Turn an incoming body into what policy sees plus what gets forwarded.
///
/// When buffering is asked for, the body is collected up to the cap. If it exceeds the cap,
/// policy is told the body is still streaming — so a layer like DLP applies its own oversize
/// rule rather than silently scanning a truncated prefix — while the bytes already read are
/// put back in front of the remainder so nothing is lost or reordered.
async fn materialise(
    incoming: Incoming,
    requirement: BodyRequirement,
) -> Result<(BodyHandle, ProxyBody), MitmError> {
    let BodyRequirement::Buffered { cap } = requirement else {
        return Ok((BodyHandle::Streaming, incoming.boxed()));
    };

    use futures::StreamExt;
    use http_body_util::BodyStream;

    let mut stream = BodyStream::new(incoming);
    let mut collected: Vec<hyper::body::Frame<Bytes>> = Vec::new();
    let mut total = 0usize;
    let mut overflowed = false;

    while let Some(frame) = stream.next().await {
        let frame = frame?;
        if let Some(d) = frame.data_ref() {
            total += d.len();
        }
        collected.push(frame);
        if total > cap {
            overflowed = true;
            break;
        }
    }

    if overflowed {
        let mut bounded = bytes::BytesMut::with_capacity(cap);
        for frame in &collected {
            if let Some(data) = frame.data_ref() {
                let take = (cap - bounded.len()).min(data.len());
                bounded.extend_from_slice(&data[..take]);
                if bounded.len() == cap {
                    break;
                }
            }
        }
        let prefix = futures::stream::iter(collected.into_iter().map(Ok));
        let rejoined = http_body_util::StreamBody::new(prefix.chain(stream));
        return Ok((
            BodyHandle::OverLimit { prefix: bounded.freeze(), limit: cap, observed: total },
            BodyExt::boxed(rejoined),
        ));
    }

    let mut bytes = bytes::BytesMut::with_capacity(total);
    for frame in &collected {
        if let Some(d) = frame.data_ref() {
            bytes.extend_from_slice(d);
        }
    }
    let bytes = bytes.freeze();

    let forward =
        Full::new(bytes.clone()).map_err(|e: std::convert::Infallible| match e {}).boxed();
    Ok((BodyHandle::Buffered(bytes), forward))
}

fn origin_form(uri: &hyper::Uri) -> hyper::Uri {
    let path = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
    path.parse().unwrap_or_else(|_| hyper::Uri::from_static("/"))
}

/// Remove headers that describe *this* hop and must not be forwarded.
///
/// `Connection` and `Upgrade` are kept for an upgrade request: stripping them turns a
/// WebSocket handshake into an ordinary GET that the upstream answers with 200, and the
/// client then waits forever for a 101 that will never come.
pub(crate) fn strip_hop_by_hop(headers: &mut hyper::HeaderMap, keep_upgrade: bool) {
    const HOP_BY_HOP: &[&str] = &[
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
    ];
    for h in HOP_BY_HOP {
        headers.remove(*h);
    }
    if !keep_upgrade {
        headers.remove("connection");
        headers.remove("upgrade");
    }
}

fn empty_body() -> ProxyBody {
    Full::new(Bytes::new()).map_err(|e: std::convert::Infallible| match e {}).boxed()
}

fn denial_response(
    reason: &Reason,
    cx: &RequestContext,
    jsonrpc: Option<Option<serde_json::Value>>,
) -> Response<ProxyBody> {
    // A denied JSON-RPC call comes back as a JSON-RPC error, not an HTTP 403. The client is
    // an MCP implementation: a transport-level failure reads as "the server is down" and
    // produces reconnects, whereas a protocol error is something the agent can act on.
    if let Some(id) = jsonrpc {
        let doc = marshal_policy::jsonrpc::error_response(
            id,
            MCP_DENIED_CODE,
            &format!("{} [{}]", reason.message, reason.code),
        );
        let bytes = Bytes::from(serde_json::to_vec(&doc).unwrap_or_default());
        return Response::builder()
            // 200 with a JSON-RPC error, which is what the protocol expects; the refusal is
            // in the payload, not the status line.
            .status(StatusCode::OK)
            .header("content-type", "application/json")
            .header("proxy-agent", "bot-marshal")
            .body(Full::new(bytes).map_err(|e: std::convert::Infallible| match e {}).boxed())
            .expect("a static denial response is always valid");
    }

    let body = serde_json::json!({
        "error": "egress_denied",
        "proxy": "bot-marshal",
        "identity": cx.identity.to_string(),
        "profile": cx.profile.to_string(),
        "reason": reason.for_agent(),
    });
    let bytes = Bytes::from(serde_json::to_vec_pretty(&body).unwrap_or_default());

    Response::builder()
        .status(StatusCode::FORBIDDEN)
        .header("content-type", "application/json")
        .header("proxy-agent", "bot-marshal")
        .body(Full::new(bytes).map_err(|e: std::convert::Infallible| match e {}).boxed())
        .expect("a static denial response is always valid")
}

fn upstream_failure_response(reason: &Reason) -> Response<ProxyBody> {
    let bytes = Bytes::from(
        serde_json::to_vec_pretty(&serde_json::json!({
            "error": "upstream_unreachable",
            "proxy": "bot-marshal",
            "reason": reason,
        }))
        .unwrap_or_default(),
    );
    Response::builder()
        .status(StatusCode::BAD_GATEWAY)
        .header("content-type", "application/json")
        .header("proxy-agent", "bot-marshal")
        .body(Full::new(bytes).map_err(|e: std::convert::Infallible| match e {}).boxed())
        .expect("a static upstream failure response is always valid")
}

/// Turn a responder's answer into a response for the client.
fn synthesized_response(synth: marshal_core::SynthesizedResponse) -> Response<ProxyBody> {
    let mut builder = Response::builder()
        .status(StatusCode::from_u16(synth.status).unwrap_or(StatusCode::OK))
        // Marked, always. A client debugging a response it did not get from the server it
        // addressed should be able to see that from the response itself.
        .header("proxy-agent", "bot-marshal");
    for (name, value) in &synth.headers {
        builder = builder.header(name, value);
    }
    builder
        .header(hyper::header::CONTENT_LENGTH, synth.body.len())
        .body(Full::new(synth.body).map_err(|e: std::convert::Infallible| match e {}).boxed())
        .unwrap_or_else(|_| {
            // A responder that produced an unbuildable response is a bug, not a client error;
            // refusing is the only safe thing left, since forwarding is no longer an option.
            Response::builder()
                .status(StatusCode::BAD_GATEWAY)
                .header("proxy-agent", "bot-marshal")
                .body(
                    Full::new(Bytes::from_static(
                        b"{\"error\":\"responder_produced_invalid_response\"}",
                    ))
                    .map_err(|e: std::convert::Infallible| match e {})
                    .boxed(),
                )
                .expect("a static response is always valid")
        })
}

#[allow(clippy::too_many_arguments)]
async fn emit(
    handler: &MitmHandler,
    cx: &RequestContext,
    reason: &Reason,
    action: Action,
    mut evidence: Evidence,
    status_code: Option<u16>,
    started: std::time::Instant,
    would_deny: bool,
    response_headers: Option<&http::HeaderMap>,
) {
    // Two halves. The chain accumulates into a clone of the context's evidence, because layers
    // see it read-only; transforms and responders mutate the context's own afterwards. Folding
    // them here rather than at each call site means a new emit path cannot silently drop half
    // the trail — which is exactly how the transform breadcrumbs went missing.
    evidence.absorb(cx.evidence.clone());

    handler.stats.record(&cx.identity, &cx.profile, action == Action::Allow, would_deny);
    handler
        .audit
        .emit(AuditRecord {
            identity: cx.identity.to_string(),
            attributed: handler.attributed,
            resolver: handler.resolver.clone(),
            profile: cx.profile.to_string(),
            ingress: match cx.ingress {
                IngressMode::Explicit => "explicit",
                IngressMode::Dns => "dns",
            }
            .into(),
            host: cx.authority.host.clone(),
            method: cx.method.to_string(),
            path: cx.uri.path().to_string(),
            action,
            reason: reason.clone(),
            would_deny,
            trail: evidence.trail,
            facts: evidence.facts,
            flags: evidence.flags,
            status_code,
            duration_ms: started.elapsed().as_millis() as u64,
            request_headers: marshal_core::redact_headers(&cx.headers),
            response_headers: response_headers
                .map(marshal_core::redact_headers)
                .unwrap_or_default(),
        })
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_sse_chunk_waits_for_a_terminator() {
        let mut pending = "data: partial".to_string();
        assert_eq!(next_sse_chunk(&mut pending, 1024), None);
        assert_eq!(pending, "data: partial", "nothing should be consumed while waiting");
    }

    #[test]
    fn next_sse_chunk_emits_a_complete_event() {
        let mut pending = "data: hello\n\n".to_string();
        assert_eq!(next_sse_chunk(&mut pending, 1024), Some("data: hello\n\n".to_string()));
        assert_eq!(pending, "", "the emitted bytes must be drained");
    }

    #[test]
    fn next_sse_chunk_batches_multiple_ready_events_in_one_read() {
        let mut pending = "data: a\n\ndata: b\n\ndata: partial".to_string();
        let ready = next_sse_chunk(&mut pending, 1024).unwrap();
        assert_eq!(ready, "data: a\n\ndata: b\n\n");
        assert_eq!(pending, "data: partial", "the trailing partial event stays held");
    }

    #[test]
    fn next_sse_chunk_flushes_once_the_cap_is_exceeded_with_no_terminator() {
        // The exact property finding 5 is about: an upstream that never sends a blank line
        // must not be able to grow this buffer without bound.
        let mut pending = "x".repeat(100);
        assert_eq!(next_sse_chunk(&mut pending, 100), None, "exactly at the cap: keep waiting");

        pending.push('x');
        let flushed = next_sse_chunk(&mut pending, 100).unwrap();
        assert_eq!(flushed.len(), 101, "everything held must be flushed, not truncated");
        assert_eq!(pending, "", "the buffer must actually be cleared, not just read");
    }

    #[test]
    fn hop_by_hop_headers_are_stripped() {
        let mut h = hyper::HeaderMap::new();
        h.insert("transfer-encoding", "chunked".parse().unwrap());
        h.insert("proxy-authorization", "Basic x".parse().unwrap());
        h.insert("connection", "keep-alive".parse().unwrap());
        h.insert("content-type", "application/json".parse().unwrap());

        strip_hop_by_hop(&mut h, false);
        assert!(!h.contains_key("transfer-encoding"));
        assert!(!h.contains_key("proxy-authorization"));
        assert!(!h.contains_key("connection"));
        assert!(h.contains_key("content-type"), "end-to-end headers must survive");
    }

    #[test]
    fn upgrade_headers_survive_for_an_upgrade_request() {
        // Stripping these turns a WebSocket handshake into a plain GET; the upstream answers
        // 200 and the client waits forever for a 101.
        let mut h = hyper::HeaderMap::new();
        h.insert("connection", "Upgrade".parse().unwrap());
        h.insert("upgrade", "websocket".parse().unwrap());
        h.insert("proxy-connection", "keep-alive".parse().unwrap());

        strip_hop_by_hop(&mut h, true);
        assert_eq!(h.get("connection").unwrap(), "Upgrade");
        assert_eq!(h.get("upgrade").unwrap(), "websocket");
        assert!(!h.contains_key("proxy-connection"));
    }

    #[test]
    fn absolute_uris_become_origin_form() {
        let u: hyper::Uri = "https://api.github.com/repos/x?y=1".parse().unwrap();
        assert_eq!(origin_form(&u).to_string(), "/repos/x?y=1");
        let u: hyper::Uri = "/already".parse().unwrap();
        assert_eq!(origin_form(&u).to_string(), "/already");
    }

    #[test]
    fn mapped_origin_connection_failure_is_a_bad_gateway_not_a_policy_denial() {
        let reason = Reason::new("upstream_guard", "upstream_unreachable", "connection refused");
        let response = upstream_failure_response(&reason);
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(response.headers()["proxy-agent"], "bot-marshal");
    }
}
