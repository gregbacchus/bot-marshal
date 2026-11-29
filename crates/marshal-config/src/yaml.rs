use serde::Deserialize;
use serde_saphyr::{DuplicateKeyPolicy, MergeKeyPolicy, NonFiniteFloatPolicy};

/// A YAML diagnostic that does not retain input text, keys or values.
#[derive(Debug, thiserror::Error)]
#[error("{message}{position}")]
pub struct YamlError {
    message: &'static str,
    position: String,
}

/// Parse one configuration document using Marshal's YAML settings.
pub fn from_yaml<'de, T: Deserialize<'de>>(input: &'de str) -> Result<T, YamlError> {
    let options = serde_saphyr::options! {
        strict_booleans: true,
        leading_zero_numbers_as_strings: true,
        underscored_numbers_as_strings: true,
        merge_keys: MergeKeyPolicy::AsOrdinary,
        non_finite_float_policy: NonFiniteFloatPolicy::PassThrough,
        duplicate_keys: DuplicateKeyPolicy::Error,
        reject_unsupported_tags: true,
        with_snippet: false,
    };
    serde_saphyr::from_str_with_options(input, options).map_err(|error| {
        // Even without snippets, Serde messages may quote the rejected scalar.
        let message = if matches!(error, serde_saphyr::Error::DuplicateMappingKey { .. }) {
            "duplicate mapping key"
        } else {
            "invalid YAML or configuration value"
        };
        let position = error.location().map_or_else(String::new, |location| {
            format!(" at line {}, column {}", location.line(), location.column())
        });
        YamlError { message, position }
    })
}
