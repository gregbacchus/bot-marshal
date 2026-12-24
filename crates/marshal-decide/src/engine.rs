//! One loaded model, and the set of models a caller can name.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use laya::{LayaEngine, LayaOptions, LayaResult, LongOptions, QuestionSet};
use marshal_config::decision::DecisionModel;
use marshal_core::{DecisionError, DecisionService};
use serde_json::Value;
use tokio::sync::Semaphore;

use crate::runtime::Runtime;
use crate::wire;

/// A model loaded into an ONNX Runtime session.
pub struct Model {
    name: String,
    engine: Arc<LayaEngine>,
    permits: Arc<Semaphore>,
    timeout: Duration,
    max_state_chars: usize,
}

impl std::fmt::Debug for Model {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Model")
            .field("name", &self.name)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl Model {
    /// Load from a directory whose files [`crate::artifacts::prepare`] has already verified.
    /// The same digests are handed to the engine, which checks them again as it opens each file,
    /// so nothing swapped in between the two checks is loaded either.
    pub fn load(
        name: &str,
        dir: &Path,
        config: &DecisionModel,
        runtime: &Runtime,
    ) -> Result<Self, String> {
        if config.concurrency == 0 {
            return Err("concurrency must be at least 1".into());
        }
        let options = LayaOptions {
            model_directory: Some(dir.to_path_buf()),
            environment: Some(runtime.environment.clone()),
            allow_download: false,
            expected_sha256: Some(config.files.clone().into_iter().collect()),
            ..Default::default()
        };
        let engine = LayaEngine::create(options).map_err(|e| e.to_string())?;
        Ok(Self {
            name: name.to_owned(),
            engine: Arc::new(engine),
            permits: Arc::new(Semaphore::new(config.concurrency)),
            timeout: config.timeout,
            max_state_chars: config.max_state_chars,
        })
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Answer `questions` about `state`.
    ///
    /// A long state is read as overlapping windows and every window is scored (`predict_long`),
    /// so nothing past the model's context length is silently dropped. A yes/no answer is the
    /// highest probability over the windows: one window that looks like a password reset is
    /// enough.
    ///
    /// The time limit covers waiting for a free slot as well as the inference. An inference
    /// that outlives it keeps its slot until it finishes, so a slow model cannot be made to run
    /// more answers at once than `concurrency` by callers that time out and retry.
    pub async fn answer(
        &self,
        state: Value,
        questions: QuestionSet,
    ) -> Result<LayaResult, DecisionError> {
        let chars = match &state {
            Value::String(s) => s.chars().count(),
            other => other.to_string().chars().count(),
        };
        if chars > self.max_state_chars {
            return Err(DecisionError::TooLong(format!(
                "{chars} characters; this model reads at most {}",
                self.max_state_chars
            )));
        }
        let engine = Arc::clone(&self.engine);
        let permits = Arc::clone(&self.permits);
        let work = async move {
            let permit =
                permits.acquire_owned().await.map_err(|_| DecisionError::Model("closed".into()))?;
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                engine.predict_long(state, &questions, &LongOptions::new())
            })
            .await
            .map_err(|e| DecisionError::Model(format!("inference task failed: {e}")))?
            .map_err(|e| DecisionError::Model(e.to_string()))
        };
        tokio::time::timeout(self.timeout, work).await.map_err(|_| DecisionError::Timeout)?
    }
}

/// Models by the name callers use for them.
#[derive(Debug, Clone, Default)]
pub struct Decisions {
    by_name: BTreeMap<String, Arc<Model>>,
}

impl Decisions {
    pub fn new(by_name: BTreeMap<String, Arc<Model>>) -> Self {
        Self { by_name }
    }

    pub fn get(&self, name: &str) -> Option<&Arc<Model>> {
        self.by_name.get(name)
    }

    pub fn is_empty(&self) -> bool {
        self.by_name.is_empty()
    }
}

#[async_trait::async_trait]
impl DecisionService for Decisions {
    async fn decide(&self, request: Value) -> Result<Value, DecisionError> {
        let request = wire::parse(&request).map_err(DecisionError::Invalid)?;
        let model = self
            .by_name
            .get(&request.model)
            .ok_or_else(|| DecisionError::Invalid(format!("unknown model `{}`", request.model)))?;
        let result = model.answer(request.state, request.questions).await?;
        Ok(wire::response(&request.model, &result))
    }

    fn models(&self) -> Vec<String> {
        self.by_name.keys().cloned().collect()
    }
}
