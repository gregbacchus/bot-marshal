//! System One decision models that marshal runs itself.
//!
//! A model is a Laya checkpoint exported to ONNX, run on ONNX Runtime in marshal's own process.
//! Nothing about a decision leaves the machine, and there is no model server to run beside
//! marshal. The pieces:
//!
//! - [`artifacts`]: the files on disk, each checked against the SHA-256 in the config, missing
//!   ones fetched from one pinned commit.
//! - [`runtime`]: loading ONNX Runtime from a shared library and choosing CPU, GPU or NPU.
//! - [`engine`]: a loaded model, and [`engine::Decisions`], the set a caller names by model.
//! - [`wire`]: the `/v1/systemone` request and response format.
//! - [`serve`]: that endpoint for local programs (a loopback port) and for agents (through
//!   the proxy).
//!
//! Inside marshal a model is reached through [`marshal_core::DecisionService`], the same JSON a
//! remote decision service is sent, so the mail filter treats an embedded model and a remote one
//! identically, down to failing closed on an answer it cannot validate.

pub mod artifacts;
pub mod engine;
pub mod runtime;
pub mod serve;
pub mod wire;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use marshal_config::decision::DecisionConfig;

pub use engine::{Decisions, Model};
pub use serve::{Listener, ProxyEndpoint};

#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    #[error("decision.runtime: {0}")]
    Runtime(#[from] runtime::RuntimeError),
    #[error("decision.models.{model}: {source}")]
    Artifact {
        model: String,
        #[source]
        source: artifacts::ArtifactError,
    },
    #[error("decision.models.{model}: {reason}")]
    Model { model: String, reason: String },
    #[error("decision.serve.models.{name}: no model named {model}")]
    UnknownServed { name: String, model: String },
}

/// Every configured model, loaded.
#[derive(Debug, Clone)]
pub struct Loaded {
    /// Models by their own names, for marshal's own use (the mail filter).
    pub models: Arc<Decisions>,
    /// Models by the names `decision.serve` offers them under, when it is configured.
    pub served: Option<Arc<Decisions>>,
}

/// Resolve a configured directory: `~/` against `$HOME`, relative against `base` (the
/// config file's directory).
pub fn resolve_dir(dir: &str, base: &Path) -> PathBuf {
    if let Some(rest) = dir.strip_prefix("~/")
        && let Some(home) = marshal_core::env::var("HOME")
    {
        return PathBuf::from(home).join(rest);
    }
    let path = PathBuf::from(dir);
    if path.is_absolute() { path } else { base.join(path) }
}

/// Fetch and verify every model's files, load ONNX Runtime, and load every model. `base` is the
/// directory of the config file, for relative paths.
pub async fn load(config: &DecisionConfig, base: &Path) -> Result<Loaded, LoadError> {
    let runtime = runtime::load(&config.runtime, base)?;
    let mut models = BTreeMap::new();
    for (name, model) in &config.models {
        let token = model
            .download
            .as_ref()
            .and_then(|d| d.token_env.as_deref())
            .and_then(marshal_core::env::var);
        let dir = artifacts::prepare(&resolve_dir(&model.dir, base), model, token.as_deref())
            .await
            .map_err(|source| LoadError::Artifact { model: name.clone(), source })?;
        let (loaded_name, config_model, rt) = (name.clone(), model.clone(), runtime.clone());
        // Building a session parses and optimises the whole graph: seconds of CPU work that
        // must not stall the async runtime the proxy is already serving on.
        let loaded = tokio::task::spawn_blocking(move || {
            Model::load(&loaded_name, &dir, &config_model, &rt)
        })
        .await
        .map_err(|e| LoadError::Model { model: name.clone(), reason: e.to_string() })?
        .map_err(|reason| LoadError::Model { model: name.clone(), reason })?;
        tracing::info!(model = %name, device = runtime.device.as_str(), "decision model loaded");
        models.insert(name.clone(), Arc::new(loaded));
    }
    let served = match &config.serve {
        Some(serve) => {
            let mut by_name = BTreeMap::new();
            for (client, model) in serve.served_models(config) {
                let loaded = models.get(model).ok_or_else(|| LoadError::UnknownServed {
                    name: client.to_owned(),
                    model: model.to_owned(),
                })?;
                by_name.insert(client.to_owned(), Arc::clone(loaded));
            }
            Some(Arc::new(Decisions::new(by_name)))
        }
        None => None,
    };
    Ok(Loaded { models: Arc::new(Decisions::new(models)), served })
}

/// The configured models by name, not loaded. Lets `config check` build everything that names a
/// model without loading ONNX Runtime or reading a checkpoint; asking it anything fails.
#[derive(Debug)]
pub struct Unloaded(Vec<String>);

impl Unloaded {
    pub fn new(config: &DecisionConfig) -> Self {
        Self(config.models.keys().cloned().collect())
    }
}

#[async_trait::async_trait]
impl marshal_core::DecisionService for Unloaded {
    async fn decide(
        &self,
        _request: serde_json::Value,
    ) -> Result<serde_json::Value, marshal_core::DecisionError> {
        Err(marshal_core::DecisionError::Model("the model is not loaded".into()))
    }

    fn models(&self) -> Vec<String> {
        self.0.clone()
    }
}
