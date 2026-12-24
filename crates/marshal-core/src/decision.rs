//! A System One decision service marshal runs itself.
//!
//! The trait speaks the wire format — a `POST /v1/systemone` request body in, its response body
//! out — rather than typed questions and answers. That is deliberate: every caller of a decision
//! model in marshal (the mail filter today) already builds and validates exactly those bodies
//! for a service over HTTP, so an in-process model behind the same JSON is a change of transport
//! and nothing else. The parsing and the fail-closed checks stay in one place.

use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DecisionError {
    /// The request is not one this service can answer: malformed, an unknown model, a question
    /// type it does not support. Retrying the same request gives the same error.
    #[error("invalid decision request: {0}")]
    Invalid(String),
    /// The state is longer than this service will read. Withheld rather than truncated.
    #[error("decision state is too long: {0}")]
    TooLong(String),
    /// The model did not answer within its time limit.
    #[error("decision model did not answer within its time limit")]
    Timeout,
    /// The model failed: the runtime, the session, anything not caused by the request.
    #[error("decision model failed: {0}")]
    Model(String),
}

#[async_trait::async_trait]
pub trait DecisionService: Send + Sync + std::fmt::Debug {
    /// Answer one System One request body (`{"model", "state", "questions"}`) with the
    /// response body a `/v1/systemone` endpoint would return (`{"model", "answers", "usage"}`).
    async fn decide(&self, request: Value) -> Result<Value, DecisionError>;

    /// The model names `decide` accepts in the request's `model` field.
    fn models(&self) -> Vec<String>;
}
