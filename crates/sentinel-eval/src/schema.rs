//! The UDM schema, embedded at build time, compiled once per `$defs` type.

use std::collections::HashMap;

use jsonschema::Validator;
use serde_json::Value;

use crate::EvalError;

/// `schemas/udm/v1/udm.schema.json`, embedded so the binary validates without the repo.
pub const SCHEMA_JSON: &str = include_str!("../../../schemas/udm/v1/udm.schema.json");

/// Types the harness validates against.
pub const TYPES: [&str; 9] = [
    "LogEvent",
    "Event",
    "Entity",
    "Finding",
    "Incident",
    "WireIncident",
    "AnalysisNote",
    "Indicator",
    "Scenario",
];

/// Compiled validators, one per type in [`TYPES`], with format validation on.
pub struct UdmSchema {
    validators: HashMap<&'static str, Validator>,
}

impl std::fmt::Debug for UdmSchema {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut types: Vec<&str> = self.validators.keys().copied().collect();
        types.sort_unstable();
        f.debug_struct("UdmSchema").field("types", &types).finish()
    }
}

impl UdmSchema {
    /// Compile the embedded schema.
    pub fn load() -> Result<Self, EvalError> {
        let bundle: Value =
            serde_json::from_str(SCHEMA_JSON).map_err(|e| EvalError::Schema(e.to_string()))?;
        let mut validators = HashMap::new();
        for def in TYPES {
            if bundle.pointer(&format!("/$defs/{def}")).is_none() {
                return Err(EvalError::Schema(format!("missing $defs/{def}")));
            }
            // Validate against {"$ref": "#/$defs/<def>"} with the whole bundle in scope.
            let mut rooted = bundle.clone();
            if let Value::Object(map) = &mut rooted {
                map.insert("$ref".into(), Value::String(format!("#/$defs/{def}")));
            }
            let validator = jsonschema::options()
                .should_validate_formats(true)
                .build(&rooted)
                .map_err(|e| EvalError::Schema(format!("$defs/{def}: {e}")))?;
            validators.insert(def, validator);
        }
        Ok(Self { validators })
    }

    /// Every schema error for `value` as `def`, as `<instance path>: <message>`.
    ///
    /// Messages are masked: they never echo the (attacker-controlled) instance value.
    #[must_use]
    pub fn errors(&self, def: &str, value: &Value) -> Vec<String> {
        let Some(validator) = self.validators.get(def) else {
            return vec![format!("no schema type {def}")];
        };
        validator
            .iter_errors(value)
            .map(|e| {
                let path = e.instance_path().to_string();
                let path = if path.is_empty() {
                    "/".to_owned()
                } else {
                    path
                };
                format!("{path}: {}", e.masked())
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiles_and_masks_values() {
        let schema = UdmSchema::load().unwrap();
        let errors = schema.errors("Entity", &serde_json::json!({"id": "ent--\u{1b}evil"}));
        assert!(!errors.is_empty());
        assert!(errors.iter().all(|e| !e.contains("evil")), "{errors:?}");
    }
}
