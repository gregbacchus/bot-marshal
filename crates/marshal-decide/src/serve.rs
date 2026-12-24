//! Answering `/v1/systemone` for programs other than marshal: on a loopback port, and to agents
//! through the proxy.
//!
//! Both paths share [`answer`], so a local program and an agent get the same validation, the same
//! errors and the same answers. Request bodies are state the caller wants judged — possibly an
//! email, possibly a secret — so they are never logged, and error messages describe a request's
//! shape, never its content.

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use http::StatusCode;
use http_body_util::{BodyExt, Full, Limited};
use marshal_core::{
    Authority, BodyHandle, BodyRequirement, DecisionError, DecisionService, RequestContext,
    RequestResponder, RequestTransform, SynthesizedResponse,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;

use crate::engine::Decisions;
use crate::wire;

pub const PATH: &str = "/v1/systemone";

/// Answer one request body. Returns the status and JSON body to send.
pub async fn answer(decisions: &Decisions, body: &[u8]) -> (StatusCode, Value) {
    let request: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                wire::error("invalid_request_error", "the body is not JSON"),
            );
        }
    };
    match decisions.decide(request).await {
        Ok(response) => (StatusCode::OK, response),
        Err(err) => {
            let (status, kind) = match &err {
                DecisionError::Invalid(m) if m.starts_with("unknown model") => {
                    (StatusCode::NOT_FOUND, "not_found_error")
                }
                DecisionError::Invalid(_) => (StatusCode::BAD_REQUEST, "invalid_request_error"),
                // The state is well formed but more than the model will read; not truncated.
                DecisionError::TooLong(_) => {
                    (StatusCode::UNPROCESSABLE_ENTITY, "invalid_request_error")
                }
                DecisionError::Timeout => (StatusCode::GATEWAY_TIMEOUT, "timeout_error"),
                DecisionError::Model(_) => (StatusCode::INTERNAL_SERVER_ERROR, "api_error"),
            };
            if matches!(err, DecisionError::Model(_)) {
                tracing::warn!(error = %err, "decision model failed");
            }
            (status, wire::error(kind, &err.to_string()))
        }
    }
}

fn models_list(decisions: &Decisions) -> Value {
    let data: Vec<Value> = decisions
        .models()
        .into_iter()
        .map(|id| json!({"id": id, "object": "model", "owned_by": "bot-marshal"}))
        .collect();
    json!({"object": "list", "data": data})
}

/// Compare without leaking how much of the token matched through timing.
fn same_token(given: &[u8], expected: &[u8]) -> bool {
    if given.len() != expected.len() {
        return false;
    }
    given.iter().zip(expected).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
}

/// The loopback listener for local programs.
#[derive(Debug, Clone)]
pub struct Listener {
    decisions: Arc<Decisions>,
    api_key: Option<Arc<str>>,
    max_request_bytes: usize,
}

impl Listener {
    pub fn new(
        decisions: Arc<Decisions>,
        api_key: Option<String>,
        max_request_bytes: usize,
    ) -> Self {
        Self { decisions, api_key: api_key.map(Arc::from), max_request_bytes }
    }

    /// Bind `listen`, which must be a loopback address: the listener speaks plain HTTP and
    /// answers about whatever state it is sent.
    pub async fn bind(listen: &str) -> Result<TcpListener, String> {
        let addr: SocketAddr =
            listen.parse().map_err(|_| format!("{listen} is not an ip:port address"))?;
        if !addr.ip().is_loopback() {
            return Err(format!("{listen} is not a loopback address"));
        }
        TcpListener::bind(addr).await.map_err(|e| format!("{listen}: {e}"))
    }

    pub async fn serve(self, listener: TcpListener) -> std::io::Result<()> {
        loop {
            let (stream, _) = listener.accept().await?;
            let this = self.clone();
            tokio::spawn(async move {
                let service = hyper::service::service_fn(move |req| {
                    let this = this.clone();
                    async move { Ok::<_, std::convert::Infallible>(this.handle(req).await) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                    .await;
            });
        }
    }

    async fn handle(
        &self,
        req: http::Request<hyper::body::Incoming>,
    ) -> http::Response<Full<Bytes>> {
        if let Some(key) = &self.api_key {
            let given = req
                .headers()
                .get(http::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer "))
                .unwrap_or("");
            if !same_token(given.as_bytes(), key.as_bytes()) {
                return reply(
                    StatusCode::UNAUTHORIZED,
                    &wire::error("authentication_error", "a valid bearer token is required"),
                );
            }
        }
        match (req.method(), req.uri().path()) {
            (&http::Method::GET, "/v1/models") => {
                reply(StatusCode::OK, &models_list(&self.decisions))
            }
            (&http::Method::POST, PATH) => {
                let body =
                    match Limited::new(req.into_body(), self.max_request_bytes).collect().await {
                        Ok(collected) => collected.to_bytes(),
                        Err(_) => {
                            return reply(
                                StatusCode::PAYLOAD_TOO_LARGE,
                                &wire::error(
                                    "invalid_request_error",
                                    &format!(
                                        "the body is larger than {} bytes",
                                        self.max_request_bytes
                                    ),
                                ),
                            );
                        }
                    };
                let (status, value) = answer(&self.decisions, &body).await;
                reply(status, &value)
            }
            _ => reply(StatusCode::NOT_FOUND, &wire::error("not_found_error", "no such endpoint")),
        }
    }
}

fn reply(status: StatusCode, body: &Value) -> http::Response<Full<Bytes>> {
    let mut response = http::Response::new(Full::new(Bytes::from(body.to_string())));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(http::header::CONTENT_TYPE, http::HeaderValue::from_static("application/json"));
    response
}

/// The same endpoint for agents, at host names they reach through the proxy.
///
/// Two halves on one value, as the LLM router has. As a [`RequestTransform`] it changes nothing,
/// but tells the proxy not to connect onward for these hosts (there is nothing behind them) and
/// to buffer the endpoint's request body. As a [`RequestResponder`] it answers every request to
/// these hosts: the endpoint itself, the model list, and a 404 for anything else, so no request
/// to a decision host ever leaves the machine. It runs last, after policy has allowed the
/// request, so which agents may ask is decided where every other host is.
#[derive(Debug)]
pub struct ProxyEndpoint {
    hosts: Vec<String>,
    decisions: Arc<Decisions>,
    max_request_bytes: usize,
}

impl ProxyEndpoint {
    pub fn new(hosts: Vec<String>, decisions: Arc<Decisions>, max_request_bytes: usize) -> Self {
        Self { hosts, decisions, max_request_bytes }
    }

    fn serves(&self, host: &str) -> bool {
        let host = host.trim_end_matches('.');
        self.hosts.iter().any(|h| h.trim_end_matches('.').eq_ignore_ascii_case(host))
    }

    fn synthesized(
        status: StatusCode,
        body: &Value,
        code: &str,
        message: &str,
    ) -> SynthesizedResponse {
        SynthesizedResponse {
            status: status.as_u16(),
            headers: vec![("content-type".into(), "application/json".into())],
            body: Bytes::from(body.to_string()),
            code: code.into(),
            message: message.into(),
        }
    }
}

#[async_trait::async_trait]
impl RequestTransform for ProxyEndpoint {
    fn name(&self) -> &str {
        "system_one"
    }

    fn body_requirement(&self) -> BodyRequirement {
        BodyRequirement::Streaming
    }

    fn body_requirement_for(&self, authority: &Authority, uri: &http::Uri) -> BodyRequirement {
        if self.serves(&authority.host) && uri.path() == PATH {
            BodyRequirement::Buffered { cap: self.max_request_bytes }
        } else {
            BodyRequirement::Streaming
        }
    }

    fn defers_connect(&self, host: &str) -> bool {
        self.serves(host)
    }

    async fn apply(&self, _cx: &mut RequestContext) -> marshal_core::Result<()> {
        Ok(())
    }
}

#[async_trait::async_trait]
impl RequestResponder for ProxyEndpoint {
    fn name(&self) -> &str {
        "system_one"
    }

    async fn respond(
        &self,
        cx: &mut RequestContext,
    ) -> marshal_core::Result<Option<SynthesizedResponse>> {
        if !self.serves(&cx.authority.host) {
            return Ok(None);
        }
        let path = cx.uri.path().to_owned();
        if cx.method == http::Method::GET && path == "/v1/models" {
            return Ok(Some(Self::synthesized(
                StatusCode::OK,
                &models_list(&self.decisions),
                "decision_models",
                "listed the decision models marshal serves",
            )));
        }
        if cx.method != http::Method::POST || path != PATH {
            return Ok(Some(Self::synthesized(
                StatusCode::NOT_FOUND,
                &wire::error("not_found_error", "no such endpoint"),
                "decision_not_found",
                "no such endpoint on the decision host",
            )));
        }
        let body = match &cx.body {
            BodyHandle::Buffered(bytes) => bytes.clone(),
            BodyHandle::OverLimit { .. } => {
                return Ok(Some(Self::synthesized(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    &wire::error(
                        "invalid_request_error",
                        &format!("the body is larger than {} bytes", self.max_request_bytes),
                    ),
                    "decision_too_large",
                    "decision request body over the limit",
                )));
            }
            BodyHandle::Empty | BodyHandle::Streaming => Bytes::new(),
        };
        let (status, value) = answer(&self.decisions, &body).await;
        let model = value.get("model").and_then(Value::as_str).unwrap_or("").to_owned();
        if status == StatusCode::OK {
            cx.evidence.record("system_one.model", model);
        }
        // The audit line names the outcome, never the state or the answers.
        Ok(Some(Self::synthesized(
            status,
            &value,
            if status == StatusCode::OK { "decision_answered" } else { "decision_refused" },
            &format!("answered by marshal's decision model ({status})"),
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_comparison_needs_the_whole_token() {
        assert!(same_token(b"secret-token", b"secret-token"));
        assert!(!same_token(b"secret-toke", b"secret-token"));
        assert!(!same_token(b"secret-tokem", b"secret-token"));
        assert!(!same_token(b"", b"secret-token"));
    }

    #[tokio::test]
    async fn malformed_requests_are_refused_without_a_model() {
        let decisions = Decisions::default();
        let (status, body) = answer(&decisions, b"not json").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"]["type"], "invalid_request_error");
        let req = json!({"model": "nope", "state": "x", "questions": {"a": {"type": "noul", "instructions": "?"}}});
        let (status, _) = answer(&decisions, req.to_string().as_bytes()).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
}
