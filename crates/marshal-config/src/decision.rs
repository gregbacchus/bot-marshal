//! `decision:` — System One decision models that marshal runs in its own process.
//!
//! This is the schema only; `marshal-decide` loads and runs the models. A model here is a Laya
//! checkpoint exported to ONNX and run on ONNX Runtime, so a decision never leaves the machine
//! and no separate model server is needed.
//!
//! Every file a model reads is named with its SHA-256, and marshal refuses to load a file that
//! does not match. A download, when configured, is from one pinned commit of one repository; the
//! digest, not the download, is what makes a file trusted.

use std::collections::BTreeMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionConfig {
    #[serde(default)]
    pub runtime: DecisionRuntime,
    /// Models by the name the rest of the config uses for them. May be left out only where the
    /// image bundles a model (see [`crate::bundled`]).
    #[serde(default)]
    pub models: BTreeMap<String, DecisionModel>,
    /// Answering System One requests from other programs and from agents. Unset means the
    /// models are only used inside marshal (by the mail filter).
    #[serde(default)]
    pub serve: Option<DecisionServe>,
}

/// The ONNX Runtime library and the hardware it runs on. One per process: ONNX Runtime allows a
/// single environment, so every model shares these settings.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionRuntime {
    /// The ONNX Runtime shared library (`libonnxruntime.so`, `libonnxruntime.dylib` or
    /// `onnxruntime.dll`). Unset means `ORT_DYLIB_PATH`, else that file name on the platform's
    /// library search path. Relative paths are relative to this config file.
    #[serde(default)]
    pub library: Option<String>,
    #[serde(default)]
    pub device: DecisionDevice,
    /// Threads one inference may use. Unset lets ONNX Runtime choose (one per core).
    #[serde(default)]
    pub threads: Option<usize>,
}

/// Where inference runs. `auto` takes the first accelerator the loaded ONNX Runtime library
/// offers (CUDA, CoreML, DirectML, QNN, OpenVINO, in that order) and falls back to the CPU. A
/// named device that the library does not offer is a startup error, not a silent fallback.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionDevice {
    #[default]
    Auto,
    Cpu,
    Cuda,
    Coreml,
    Directml,
    Qnn,
    Openvino,
}

impl DecisionDevice {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Cpu => "cpu",
            Self::Cuda => "cuda",
            Self::Coreml => "coreml",
            Self::Directml => "directml",
            Self::Qnn => "qnn",
            Self::Openvino => "openvino",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionModel {
    /// The checkpoint directory: `model.onnx` and its `model.onnx.data`,
    /// `rl_agent_config.json`, and `tokenizer/`. Relative paths are relative to this config
    /// file; `~/` expands against `$HOME`. An entry under a bundled model's name may leave
    /// this and `files` out together.
    #[serde(default)]
    pub dir: String,
    /// Every file the model reads, as a path relative to `dir`, with its SHA-256 in hex. A
    /// missing or mismatched file stops marshal from starting; a file not listed here is
    /// never read.
    #[serde(default)]
    pub files: BTreeMap<String, String>,
    /// Fetch files that are missing from `dir`. Files already present are checked, never
    /// replaced.
    #[serde(default)]
    pub download: Option<DecisionDownload>,
    /// One answer, including queueing for the model, must finish within this.
    #[serde(default = "default_timeout", with = "crate::duration")]
    pub timeout: Duration,
    /// Answers computed at once. Each holds its own activations, so this bounds memory.
    #[serde(default = "one")]
    pub concurrency: usize,
    /// A state longer than this many characters is refused rather than read. The model reads a
    /// long state as overlapping windows of a few hundred tokens each, so this bounds the work
    /// one request can ask for.
    #[serde(default = "default_max_state_chars")]
    pub max_state_chars: usize,
}

/// One pinned commit of a Hugging Face repository.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionDownload {
    /// `owner/name`, e.g. `convaiinnovations/laya`.
    pub repo: String,
    /// A full 40-character commit hash. Branch and tag names move, so they are refused.
    pub revision: String,
    /// A directory inside the repository that holds the checkpoint.
    #[serde(default)]
    pub subfolder: Option<String>,
    /// Variable holding a Hugging Face token, for a private repository.
    #[serde(default)]
    pub token_env: Option<String>,
    #[serde(default = "default_hub")]
    pub base_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionServe {
    /// A loopback `host:port` where other programs on this machine can `POST /v1/systemone`.
    /// Plain HTTP, so only loopback addresses are accepted.
    #[serde(default)]
    pub listen: Option<String>,
    /// Variable holding a bearer token that callers of `listen` must send. Unset means any
    /// local program may ask.
    #[serde(default)]
    pub api_key_env: Option<String>,
    /// Host names an agent reaches through the proxy, e.g. `systemone.marshal.internal`.
    /// marshal answers `/v1/systemone` there itself and never connects onward. Policy still
    /// decides which agents may reach the host, exactly as for any other.
    #[serde(default)]
    pub proxy_hosts: Vec<String>,
    /// The names callers use in a request's `model` field, each mapped to a model above. Empty
    /// means every model under its own name.
    #[serde(default)]
    pub models: BTreeMap<String, String>,
    #[serde(default = "default_max_request_bytes")]
    pub max_request_bytes: usize,
}

impl Default for DecisionServe {
    fn default() -> Self {
        Self {
            listen: None,
            api_key_env: None,
            proxy_hosts: Vec::new(),
            models: BTreeMap::new(),
            max_request_bytes: default_max_request_bytes(),
        }
    }
}

impl DecisionServe {
    /// Client-facing name to model name, with the empty-map default applied.
    pub fn served_models<'a>(&'a self, config: &'a DecisionConfig) -> BTreeMap<&'a str, &'a str> {
        if self.models.is_empty() {
            config.models.keys().map(|name| (name.as_str(), name.as_str())).collect()
        } else {
            self.models.iter().map(|(client, model)| (client.as_str(), model.as_str())).collect()
        }
    }
}

fn default_timeout() -> Duration {
    Duration::from_secs(30)
}
fn one() -> usize {
    1
}
fn default_max_state_chars() -> usize {
    64 * 1024
}
fn default_hub() -> String {
    "https://huggingface.co".into()
}
fn default_max_request_bytes() -> usize {
    256 * 1024
}

/// A 40-character lowercase or uppercase hex commit hash.
pub fn is_commit(revision: &str) -> bool {
    revision.len() == 40 && revision.chars().all(|c| c.is_ascii_hexdigit())
}

/// A 64-character hex SHA-256 digest.
pub fn is_sha256(digest: &str) -> bool {
    digest.len() == 64 && digest.chars().all(|c| c.is_ascii_hexdigit())
}

/// A path that stays inside the model directory: relative, `/`-separated, no `.` or `..`
/// segments, no empty segments, no backslashes.
pub fn is_contained_path(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path.contains('\\')
        && !path.contains(':')
        && path.split('/').all(|segment| !segment.is_empty() && segment != "." && segment != "..")
}
