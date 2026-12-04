//! The canonical-model schema (UDM v2), embedded at build time, compiled once per `$defs` type.

use std::collections::HashMap;

use jsonschema::Validator;
use serde_json::Value;

use sentinel_core::udm::ObjectKind;

use crate::EvalError;

/// `schemas/udm/v2/udm.schema.json`, embedded so the binary validates without the repo.
pub const SCHEMA_JSON: &str = include_str!("../../../schemas/udm/v2/udm.schema.json");

/// The wire form of a bundle: what the connector publishes (forwarded severities only).
pub const WIRE_INCIDENT_BUNDLE: &str = "WireIncidentBundle";

/// Types the harness validates against: every [`ObjectKind`] plus [`WIRE_INCIDENT_BUNDLE`].
pub const TYPES: [&str; 11] = [
    ObjectKind::RawRecord.schema_def(),
    ObjectKind::IncidentMessage.schema_def(),
    ObjectKind::Event.schema_def(),
    ObjectKind::DetectionFinding.schema_def(),
    ObjectKind::IncidentFinding.schema_def(),
    ObjectKind::Indicator.schema_def(),
    ObjectKind::IncidentBundle.schema_def(),
    ObjectKind::Entity.schema_def(),
    ObjectKind::AnalysisNote.schema_def(),
    ObjectKind::Scenario.schema_def(),
    WIRE_INCIDENT_BUNDLE,
];

/// Compiled validators, one per type in [`TYPES`] and per `ocsf.Event` class, with format
/// validation on.
pub struct UdmSchema {
    validators: HashMap<String, Validator>,
    /// `class_uid` → the `ocsf.Event` member class `$defs` name, read from the schema's `oneOf`.
    event_classes: HashMap<u64, String>,
}

impl std::fmt::Debug for UdmSchema {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut types: Vec<&str> = self.validators.keys().map(String::as_str).collect();
        types.sort_unstable();
        f.debug_struct("UdmSchema")
            .field("types", &types)
            .field("event_classes", &self.event_classes)
            .finish()
    }
}

const EVENT: &str = ObjectKind::Event.schema_def();

/// The member classes of `ocsf.Event` (`oneOf` of `$ref`s), by their `class_uid` const.
fn event_classes(bundle: &Value) -> Result<HashMap<u64, String>, EvalError> {
    let schema_err = |m: &str| EvalError::Schema(format!("$defs/{EVENT}: {m}"));
    let members = bundle
        .pointer(&format!("/$defs/{EVENT}/oneOf"))
        .and_then(Value::as_array)
        .ok_or_else(|| schema_err("no oneOf"))?;
    let mut classes = HashMap::new();
    for member in members {
        let def = member
            .get("$ref")
            .and_then(Value::as_str)
            .and_then(|r| r.strip_prefix("#/$defs/"))
            .ok_or_else(|| schema_err("a oneOf member is not a local $ref"))?;
        // The class pins class_uid in one of its allOf parts.
        let class_uid = bundle
            .pointer(&format!("/$defs/{def}/allOf"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .find_map(|part| part.pointer("/properties/class_uid/const")?.as_u64())
            .ok_or_else(|| schema_err("a member class does not pin class_uid"))?;
        classes.insert(class_uid, def.to_owned());
    }
    Ok(classes)
}

fn compile(bundle: &Value, def: &str) -> Result<Validator, EvalError> {
    if bundle.pointer(&format!("/$defs/{def}")).is_none() {
        return Err(EvalError::Schema(format!("missing $defs/{def}")));
    }
    // Validate against {"$ref": "#/$defs/<def>"} with the whole bundle in scope.
    let mut rooted = bundle.clone();
    if let Value::Object(map) = &mut rooted {
        map.insert("$ref".into(), Value::String(format!("#/$defs/{def}")));
    }
    jsonschema::options()
        .should_validate_formats(true)
        .build(&rooted)
        .map_err(|e| EvalError::Schema(format!("$defs/{def}: {e}")))
}

impl UdmSchema {
    /// Compile the embedded schema.
    pub fn load() -> Result<Self, EvalError> {
        let bundle: Value =
            serde_json::from_str(SCHEMA_JSON).map_err(|e| EvalError::Schema(e.to_string()))?;
        let event_classes = event_classes(&bundle)?;
        let mut validators = HashMap::new();
        for def in TYPES
            .iter()
            .copied()
            .chain(event_classes.values().map(String::as_str))
        {
            validators.insert(def.to_owned(), compile(&bundle, def)?);
        }
        Ok(Self {
            validators,
            event_classes,
        })
    }

    /// Every schema error for `value` as `def`, as `<instance path>: <message>`.
    ///
    /// An `ocsf.Event` that fails is re-checked against its own class (by `class_uid`), so
    /// the errors name the failing attribute rather than the `oneOf`. Messages are masked:
    /// they never echo the (attacker-controlled) instance value.
    #[must_use]
    pub fn errors(&self, def: &str, value: &Value) -> Vec<String> {
        let errors = self.raw_errors(def, value);
        if errors.is_empty() || def != EVENT {
            return errors;
        }
        let class = value
            .get("class_uid")
            .and_then(Value::as_u64)
            .and_then(|uid| self.event_classes.get(&uid));
        match class {
            Some(class) => {
                let detailed = self.raw_errors(class, value);
                if detailed.is_empty() {
                    // Valid as its class yet not as ocsf.Event: report the oneOf failure.
                    errors
                } else {
                    detailed
                        .into_iter()
                        .map(|e| format!("({class}) {e}"))
                        .collect()
                }
            }
            None => vec!["/class_uid: not a class in ocsf.Event".to_owned()],
        }
    }

    fn raw_errors(&self, def: &str, value: &Value) -> Vec<String> {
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
    fn event_errors_name_the_failing_attribute() {
        let schema = UdmSchema::load().unwrap();
        // The schema's ocsf.Event classes are exactly the ones the Rust mirror dispatches on.
        let mut classes: Vec<u64> = schema.event_classes.keys().copied().collect();
        classes.sort_unstable();
        let mut rust: Vec<u64> = sentinel_core::udm::OcsfEvent::CLASS_UIDS
            .iter()
            .map(|&uid| u64::from(uid))
            .collect();
        rust.sort_unstable();
        assert_eq!(classes, rust);
        let errors = schema.errors(
            EVENT,
            &serde_json::json!({"class_uid": 1007, "severity_id": 42}),
        );
        assert!(
            errors
                .iter()
                .any(|e| e.starts_with("(ocsf.ProcessActivity) /severity_id: ")),
            "{errors:?}"
        );
        let errors = schema.errors(EVENT, &serde_json::json!({"class_uid": 9999}));
        assert_eq!(errors, ["/class_uid: not a class in ocsf.Event"]);
    }

    #[test]
    fn every_object_kind_has_a_validator() {
        let schema = UdmSchema::load().unwrap();
        for kind in ObjectKind::ALL {
            assert!(TYPES.contains(&kind.schema_def()), "{kind:?}");
            assert!(
                schema.validators.contains_key(kind.schema_def()),
                "{kind:?}"
            );
        }
    }

    #[test]
    fn compiles_and_masks_values() {
        let schema = UdmSchema::load().unwrap();
        let errors = schema.errors("Entity", &serde_json::json!({"id": "ent--\u{1b}evil"}));
        assert!(!errors.is_empty(), "expected schema errors, got none");
        assert!(errors.iter().all(|e| !e.contains("evil")), "{errors:?}");
    }
}
