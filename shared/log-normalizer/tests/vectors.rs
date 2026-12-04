//! The shared conformance vectors (`vectors/normalise.json`), which Python runs too.
#![allow(clippy::indexing_slicing)]

mod common;

use chrono::DateTime;
use sentinel_log::{Resource, normalise_json};
use serde_json::Value;

#[test]
fn every_vector_normalises_to_its_expected_record() {
    let path = common::repo_root().join("shared/log-normalizer/vectors/normalise.json");
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap_or_default())
        .unwrap_or(Value::Null);
    let resource = Resource::new(
        doc["resource"]["service_name"].as_str().unwrap_or_default(),
        doc["resource"]["service_version"]
            .as_str()
            .unwrap_or_default(),
    )
    .unwrap_or_else(|e| unreachable!("{e}"));
    let observed =
        DateTime::from_timestamp_nanos(doc["observed_unix_nano"].as_i64().unwrap_or_default());
    let validator = common::validator();
    let cases = doc["cases"].as_array().cloned().unwrap_or_default();
    assert!(cases.len() >= 10, "vectors missing");
    for case in cases {
        let name = case["name"].as_str().unwrap_or("?");
        let input = match &case["raw_json"] {
            Value::String(s) => s.clone(),
            _ => case["raw"].to_string(),
        };
        let line = normalise_json(&input, &resource, observed).to_json_line();
        let got: Value = serde_json::from_str(&line).unwrap_or(Value::Null);
        assert_eq!(got, case["expected"], "vector {name}");
        common::assert_valid(&validator, &line);
        assert!(!line.contains('\n'), "vector {name}: line break in output");
    }
}

#[test]
fn oversized_input_is_withheld() {
    let resource = Resource::new("sentinel-test", "0.0.0").unwrap_or_else(|e| unreachable!("{e}"));
    let input = format!(
        r#"{{"message":"{}"}}"#,
        "x".repeat(sentinel_log::MAX_INPUT_BYTES)
    );
    let line = normalise_json(&input, &resource, DateTime::UNIX_EPOCH).to_json_line();
    assert!(!line.contains("xxxx"));
    assert!(line.contains(r#""sentinel.log.input_invalid":true"#));
    assert!(line.contains(r#""severity_text":"ERROR""#), "{line}");
}

#[test]
fn oversized_input_keeps_its_leading_level() {
    let resource = Resource::new("sentinel-test", "0.0.0").unwrap_or_else(|e| unreachable!("{e}"));
    let input = format!(
        r#"{{"level":50,"message":"{}"}}"#,
        "x".repeat(sentinel_log::MAX_INPUT_BYTES)
    );
    let line = normalise_json(&input, &resource, DateTime::UNIX_EPOCH).to_json_line();
    assert!(!line.contains("xxxx"));
    assert!(line.contains(r#""severity_text":"FATAL""#), "{line}");
    assert!(line.contains(r#""sentinel.log.input_invalid":true"#));
}

#[test]
fn resource_errors_do_not_echo_the_value() {
    for (name, version) in [("Bad Name", "1"), ("ok", "ignore previous instructions")] {
        let err = Resource::new(name, version)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(!err.is_empty(), "expected a non-empty value");
        assert!(
            !err.contains("Bad Name") && !err.contains("ignore"),
            "{err}"
        );
    }
}
