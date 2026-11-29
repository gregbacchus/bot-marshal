use marshal_config::{Config, from_yaml};
use serde_json::{Value, json};

#[test]
fn duplicate_keys_in_nested_maps_are_rejected() {
    let input = "policy: {owner: alice, owner: bob}";
    assert!(from_yaml::<Value>(input).unwrap_err().to_string().contains("duplicate mapping key"));
}

#[test]
fn policy_scalars_and_literal_merge_keys_keep_their_meaning() {
    let input =
        "values: [yes, off, 01, 1_000, 18446744073709551615, .nan]\nmap: {<<: {owner: alice}}";
    assert_eq!(
        from_yaml::<Value>(input).unwrap(),
        json!({
            "values": ["yes", "off", "01", "1_000", u64::MAX, null],
            "map": {"<<": {"owner": "alice"}},
        })
    );
}

#[test]
fn rejects_multiple_documents_and_unsupported_tags() {
    for input in ["value: 1\n---\nvalue: 2", "value: !custom hello"] {
        assert!(from_yaml::<Value>(input).is_err());
    }
}

#[test]
fn parse_errors_do_not_echo_config_values() {
    let secret = "example-secret-must-not-appear";
    let input = format!("profile:\n  default_action: {secret}\n");
    let err = from_yaml::<Config>(&input).unwrap_err();
    let diagnostic = format!("{err}\n{err:?}");
    assert!(!diagnostic.contains(secret));
    assert!(diagnostic.contains("line 2"), "{diagnostic}");
}
