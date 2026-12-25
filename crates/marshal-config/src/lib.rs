//! Layered YAML configuration for bot-marshal.
//!
//! A config is a mandatory embedded `profile:` (the unnamed fallback for unattributed
//! traffic) plus, by convention, one *named* profile per file under a sibling `profiles/`
//! directory, one bundle per file under `bundles/`, and one transform bundle per file under
//! `transforms/` — see [`load`].

pub mod bundled;
pub mod decision;
pub mod duration;
pub mod env_file;
pub mod layer;
pub mod load;
pub mod mail;
pub mod model;
pub mod validate;
mod yaml;

pub use env_file::EnvFileError;
pub use load::{LoadError, load, resolve_dir};
pub use model::{
    BindGroup, BodyTransform, Config, EnvFileSetting, LlmDialect, LlmListen, LlmModelTarget,
    LlmRouterConfig, LlmUnmapped, Profile, RequestTransforms, ResponseTransforms, Sandbox,
};
pub use validate::{Diagnostic, Severity, validate};
pub use yaml::{YamlError, from_yaml};
