//! Shared helpers: the log-record schema validator.
#![allow(dead_code, unreachable_pub)]

use std::path::PathBuf;

use serde_json::Value;

pub fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

pub fn validator() -> jsonschema::Validator {
    let path = repo_root().join("schemas/log/v1/log-record.schema.json");
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let schema: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    jsonschema::options()
        .should_validate_formats(true)
        .build(&schema)
        .unwrap_or_else(|e| unreachable!("log-record schema does not compile: {e}"))
}

pub fn assert_valid(validator: &jsonschema::Validator, line: &str) {
    let value: Value = serde_json::from_str(line).unwrap_or(Value::Null);
    let errors: Vec<String> = validator
        .iter_errors(&value)
        .map(|e| e.to_string())
        .collect();
    assert!(
        errors.is_empty(),
        "line does not match the log-record schema: {errors:?}"
    );
}
