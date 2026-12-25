//! Decision models that ship beside marshal, in a container image.
//!
//! An image that carries a model names its manifest in [`MANIFEST_VAR`], and every config loaded
//! there gets the model without listing it: the `decision.models` entry, plus a `decision.serve`
//! that offers it to agents at [`PROXY_HOST`]. The config says only what it wants different.
//! Policy is untouched: an agent reaches the host only if its profile allows it. See ADR-0048.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::decision::{DecisionConfig, DecisionModel, DecisionServe};
use crate::load::LoadError;

/// The path of a YAML file holding `decision.models` entries. Unset or empty means there is no
/// bundled model, and a config is exactly what it says.
pub const MANIFEST_VAR: &str = "MARSHAL_DECISION_MODELS";

/// Where agents reach a bundled model through the proxy, unless `decision.serve` says otherwise.
pub const PROXY_HOST: &str = "systemone.marshal.internal";

pub(crate) fn manifest_path() -> Option<PathBuf> {
    std::env::var_os(MANIFEST_VAR).filter(|v| !v.is_empty()).map(PathBuf::from)
}

/// Fill in `decision` from the manifest at `manifest`. `serve_given` is whether the config wrote
/// a `decision.serve` key at all, so that `serve: null` turns the default endpoint off.
///
/// The bundled models apply when the config lists no model of its own, or lists one by a bundled
/// name. A config that names its own models and no bundled one is left alone: it may point at the
/// same files under another name, and loading them twice costs hundreds of megabytes.
pub(crate) fn apply(
    decision: &mut Option<DecisionConfig>,
    serve_given: bool,
    manifest: &Path,
) -> Result<(), LoadError> {
    let bundled: BTreeMap<String, DecisionModel> = crate::load::read_one(manifest)
        .map_err(|source| LoadError::Manifest { var: MANIFEST_VAR, source: Box::new(source) })?;

    let decision = decision.get_or_insert_with(DecisionConfig::default);
    if decision.models.is_empty() {
        decision.models = bundled;
    } else {
        let mut applies = false;
        for (name, shipped) in bundled {
            let Some(model) = decision.models.get_mut(&name) else { continue };
            applies = true;
            // Both or neither: a directory of the operator's own with the image's digests, or the
            // reverse, is a mistake, and validation names whichever is missing.
            if model.dir.is_empty() && model.files.is_empty() {
                model.dir = shipped.dir;
                model.files = shipped.files;
            }
        }
        if !applies {
            return Ok(());
        }
    }

    if !serve_given {
        decision.serve = Some(DecisionServe {
            proxy_hosts: vec![PROXY_HOST.to_owned()],
            ..DecisionServe::default()
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest() -> (tempdir::Dir, PathBuf) {
        let dir = tempdir::Dir::new();
        let path = dir.0.join("laya-q8.yaml");
        let digest = "a".repeat(64);
        std::fs::write(
            &path,
            format!("laya-q8:\n  dir: /models/laya-q8\n  files:\n    model.onnx: {digest}\n"),
        )
        .unwrap();
        (dir, path)
    }

    fn applied(yaml: Option<&str>, serve_given: bool) -> Option<DecisionConfig> {
        let (_dir, path) = manifest();
        let mut decision = yaml.map(|y| crate::from_yaml(y).unwrap());
        apply(&mut decision, serve_given, &path).unwrap();
        decision
    }

    #[test]
    fn no_decision_block_gets_the_model_and_the_proxy_host() {
        let d = applied(None, false).unwrap();
        assert_eq!(d.models["laya-q8"].dir, "/models/laya-q8");
        assert_eq!(d.serve.unwrap().proxy_hosts, [PROXY_HOST]);
    }

    #[test]
    fn a_runtime_override_keeps_the_bundled_model() {
        let d = applied(Some("runtime: { threads: 2 }"), false).unwrap();
        assert_eq!(d.runtime.threads, Some(2));
        assert!(d.models.contains_key("laya-q8"));
    }

    #[test]
    fn a_partial_entry_is_filled_from_the_manifest() {
        let d = applied(Some("models: { laya-q8: { concurrency: 3 } }"), false).unwrap();
        let model = &d.models["laya-q8"];
        assert_eq!((model.concurrency, model.dir.as_str()), (3, "/models/laya-q8"));
        assert!(model.files.contains_key("model.onnx"));
    }

    #[test]
    fn a_directory_of_ones_own_does_not_borrow_the_digests() {
        let d = applied(Some("models: { laya-q8: { dir: mine } }"), false).unwrap();
        assert!(d.models["laya-q8"].files.is_empty());
    }

    #[test]
    fn models_under_other_names_are_left_alone() {
        let d = applied(Some("models: { laya: { dir: mine } }"), false).unwrap();
        assert_eq!(d.models.keys().collect::<Vec<_>>(), ["laya"]);
        assert!(d.serve.is_none());
    }

    #[test]
    fn a_written_serve_replaces_the_default() {
        let d = applied(Some("serve: { listen: '127.0.0.1:11435' }"), true).unwrap();
        assert!(d.serve.unwrap().proxy_hosts.is_empty());
        assert!(applied(Some("serve: null"), true).unwrap().serve.is_none());
    }

    #[test]
    fn a_manifest_that_cannot_be_read_names_the_variable() {
        let err = apply(&mut None, false, Path::new("/nonexistent/models.yaml")).unwrap_err();
        assert!(err.to_string().starts_with(MANIFEST_VAR), "{err}");
    }

    mod tempdir {
        use std::sync::atomic::{AtomicUsize, Ordering};

        pub struct Dir(pub std::path::PathBuf);

        impl Dir {
            pub fn new() -> Self {
                static N: AtomicUsize = AtomicUsize::new(0);
                let path = std::env::temp_dir().join(format!(
                    "marshal-bundled-{}-{}",
                    std::process::id(),
                    N.fetch_add(1, Ordering::Relaxed)
                ));
                std::fs::create_dir_all(&path).unwrap();
                Self(path)
            }
        }

        impl Drop for Dir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
    }
}
