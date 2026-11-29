use std::time::Duration;

use marshal_config::duration::parse_duration;
use serde::{Deserialize, Serialize};

#[test]
fn parses_fixed_and_iso_durations() {
    for (input, seconds) in [
        ("0", 0),
        ("15m", 900),
        ("1h 30m", 5400),
        ("1.5h", 5400),
        ("1day", 86400),
        ("1month", 2_630_016),
        ("365h 16m 48s", 1_315_008),
        ("1year", 31_557_600),
        ("PT1H30M", 5400),
        ("P1DT2H", 93600),
    ] {
        assert_eq!(parse_duration(input).unwrap(), Duration::from_secs(seconds), "{input}");
    }
    assert_eq!(parse_duration("5µs").unwrap(), Duration::from_micros(5));
}

#[test]
fn rejects_unsupported_negative_and_overflow() {
    for input in
        ["1M", "0.5day", "0.5month", "1s 1s", "-1s", "99999999999999999999999h", "1s garbage"]
    {
        assert!(parse_duration(input).is_err(), "{input}");
    }
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
struct Durations {
    #[serde(with = "marshal_config::duration")]
    required: Duration,
    #[serde(default, with = "marshal_config::duration::option")]
    optional: Option<Duration>,
}

#[test]
fn serde_round_trips_required_and_optional_durations() {
    for input in [
        r#"{"required":"PT1H","optional":"2m"}"#,
        r#"{"required":"0s","optional":null}"#,
        r#"{"required":"3s"}"#,
    ] {
        let parsed: Durations = serde_json::from_str(input).unwrap();
        let output = serde_json::to_string(&parsed).unwrap();
        assert_eq!(serde_json::from_str::<Durations>(&output).unwrap(), parsed);
    }
}
