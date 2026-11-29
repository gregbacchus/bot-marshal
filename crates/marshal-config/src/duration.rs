//! Fixed-length durations parsed from Jiff's friendly or ISO 8601 syntax.

use std::time::Duration;

use serde::{Deserialize, Deserializer, Serializer, de::Error};

/// Parse a nonnegative duration. Calendar units use the fixed lengths formerly used by
/// humantime, because timeouts and cache lifetimes are elapsed time, not calendar dates.
pub fn parse_duration(input: &str) -> Result<Duration, String> {
    if input.trim() == "0" {
        return Ok(Duration::ZERO);
    }
    let span: jiff::Span = input.parse().map_err(|e: jiff::Error| e.to_string())?;
    let parts: [(i128, i128); 10] = [
        (span.get_years().into(), 31_557_600_000_000_000),
        (span.get_months().into(), 2_630_016_000_000_000),
        (span.get_weeks().into(), 604_800_000_000_000),
        (span.get_days().into(), 86_400_000_000_000),
        (span.get_hours().into(), 3_600_000_000_000),
        (span.get_minutes().into(), 60_000_000_000),
        (span.get_seconds().into(), 1_000_000_000),
        (span.get_milliseconds().into(), 1_000_000),
        (span.get_microseconds().into(), 1_000),
        (span.get_nanoseconds().into(), 1),
    ];
    let nanos = parts
        .into_iter()
        .try_fold(0_i128, |sum, (value, factor)| {
            value.checked_mul(factor).and_then(|part| sum.checked_add(part))
        })
        .ok_or("duration overflow")?;
    let nanos = u128::try_from(nanos).map_err(|_| "duration must not be negative")?;
    let secs = u64::try_from(nanos / 1_000_000_000).map_err(|_| "duration overflow")?;
    Ok(Duration::new(secs, (nanos % 1_000_000_000) as u32))
}

/// Render a duration as seconds without losing nanosecond precision.
pub fn format_duration(duration: Duration) -> String {
    if duration.subsec_nanos() == 0 {
        format!("{}s", duration.as_secs())
    } else {
        format!("{}.{:09}s", duration.as_secs(), duration.subsec_nanos())
    }
}

/// Deserialize a required duration string.
pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Duration, D::Error> {
    let input = String::deserialize(deserializer)?;
    parse_duration(&input).map_err(D::Error::custom)
}

/// Serialize a duration as a string.
pub fn serialize<S: Serializer>(duration: &Duration, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&format_duration(*duration))
}

/// Serde support for optional duration strings.
pub mod option {
    use super::*;

    /// Deserialize a nullable duration string.
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Duration>, D::Error> {
        Option::<String>::deserialize(deserializer)?
            .map(|s| parse_duration(&s).map_err(D::Error::custom))
            .transpose()
    }

    /// Serialize an optional duration as a string or null.
    pub fn serialize<S: Serializer>(
        duration: &Option<Duration>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match duration {
            Some(d) => serializer.serialize_some(&format_duration(*d)),
            None => serializer.serialize_none(),
        }
    }
}
