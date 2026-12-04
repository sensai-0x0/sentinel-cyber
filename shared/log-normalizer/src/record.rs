//! The normalised log record (`schemas/log/v1/log-record.schema.json`): OpenTelemetry Logs Data
//! Model field names in `snake_case`, serialised as one JSON line with a stable field order.

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::Value;

/// `log_version` of every record this crate writes.
pub const LOG_VERSION: u8 = 1;

/// The service that wrote the log (OpenTelemetry resource attributes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Resource {
    #[serde(rename = "service.name")]
    service_name: String,
    #[serde(rename = "service.version")]
    service_version: String,
}

/// Why a [`Resource`] was refused. The message never repeats the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ResourceError {
    #[error("service name must be lowercase words joined by '-', at most 64 characters")]
    ServiceName,
    #[error("service version must be 1 to 64 of [0-9A-Za-z.+-]")]
    ServiceVersion,
}

impl Resource {
    /// A service name like `sentineld` or `sentinel-cti`, and a version like `0.1.0`.
    pub fn new(service_name: &str, service_version: &str) -> Result<Self, ResourceError> {
        let name_ok = service_name.len() <= 64
            && !service_name.is_empty()
            && service_name.split('-').all(|w| {
                !w.is_empty()
                    && w.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            });
        if !name_ok {
            return Err(ResourceError::ServiceName);
        }
        let version_ok = (1..=64).contains(&service_version.len())
            && service_version
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-'));
        if !version_ok {
            return Err(ResourceError::ServiceVersion);
        }
        Ok(Self {
            service_name: service_name.to_owned(),
            service_version: service_version.to_owned(),
        })
    }

    #[must_use]
    pub fn service_name(&self) -> &str {
        &self.service_name
    }
}

/// OpenTelemetry severity: the first `SeverityNumber` of each range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
    Fatal,
}

impl Severity {
    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Self::Trace => 1,
            Self::Debug => 5,
            Self::Info => 9,
            Self::Warn => 13,
            Self::Error => 17,
            Self::Fatal => 21,
        }
    }

    #[must_use]
    pub const fn text(self) -> &'static str {
        match self {
            Self::Trace => "TRACE",
            Self::Debug => "DEBUG",
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
            Self::Fatal => "FATAL",
        }
    }

    /// A level name (any case: `trace`, `debug`, `info`, `warn`/`warning`, `error`,
    /// `fatal`/`critical`) or a Python level number (`DEBUG` 10 … `CRITICAL` 50; values between
    /// levels round down). Every number maps: below 0 is TRACE, and 50 or more, including numbers
    /// beyond 64 bits, is FATAL, so an odd level never lowers severity. `None` for anything else.
    #[must_use]
    pub fn from_level(level: &Value) -> Option<Self> {
        match level {
            Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
                "trace" => Some(Self::Trace),
                "debug" => Some(Self::Debug),
                "info" => Some(Self::Info),
                "warn" | "warning" => Some(Self::Warn),
                "error" => Some(Self::Error),
                "fatal" | "critical" => Some(Self::Fatal),
                _ => None,
            },
            Value::Number(n) => Some(match (n.as_i64(), n.as_f64()) {
                (Some(i), _) => Self::from_python(i),
                // Above i64 (a u64, or a big integer read as a float) or a fraction.
                (None, Some(f)) if f >= 50.0 => Self::Fatal,
                (None, Some(f)) if f < 0.0 => Self::Trace,
                // In [0, 50): the integer part, which is exact and in range.
                #[allow(clippy::cast_possible_truncation)]
                (None, Some(f)) => Self::from_python(f as i64),
                (None, None) => Self::Fatal,
            }),
            _ => None,
        }
    }

    const fn from_python(level: i64) -> Self {
        match level {
            ..10 => Self::Trace,
            10..20 => Self::Debug,
            20..30 => Self::Info,
            30..40 => Self::Warn,
            40..50 => Self::Error,
            _ => Self::Fatal,
        }
    }
}

/// One normalised log line. Field order is the serialisation order.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LogRecord {
    pub log_version: u8,
    pub timestamp: String,
    pub observed_timestamp: String,
    pub severity_number: u8,
    pub severity_text: &'static str,
    pub body: String,
    pub scope: String,
    pub resource: Resource,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub span_id: Option<String>,
    /// Sorted by key, so the same record always serialises to the same bytes.
    pub attributes: BTreeMap<String, Value>,
}

/// Written only if even the JSON value of [`LogRecord::fallback_line`] fails to serialise, which
/// `serde_json` cannot do. Not schema-valid: it has no time or resource to report.
const FALLBACK_LINE: &str =
    r#"{"log_version":1,"severity_text":"ERROR","body":"log record could not be serialised"}"#;

impl LogRecord {
    /// The record as one line of JSON, without the trailing newline. JSON escaping means no input
    /// can start a new line.
    #[must_use]
    pub fn to_json_line(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| self.fallback_line())
    }

    /// Written if the record ever fails to serialise (it cannot: every value is a plain JSON
    /// scalar). A schema-valid ERROR line from the fields that were checked when the record was
    /// built (times, resource); the body, scope and attributes are not reused. A `Value` always
    /// serialises; [`FALLBACK_LINE`] is there only for the type system.
    fn fallback_line(&self) -> String {
        let line = serde_json::json!({
            "log_version": self.log_version,
            "timestamp": self.timestamp,
            "observed_timestamp": self.observed_timestamp,
            "severity_number": Severity::Error.number(),
            "severity_text": Severity::Error.text(),
            "body": "log record could not be serialised",
            "scope": "sentinel_log",
            "resource": {
                "service.name": self.resource.service_name,
                "service.version": self.resource.service_version,
            },
            "attributes": {},
        });
        serde_json::to_string(&line).unwrap_or_else(|_| FALLBACK_LINE.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Info (re-review): the line written if a record failed to serialise is itself a valid log
    /// record, so a reader that checks the schema does not drop the one line saying so.
    #[test]
    fn the_serialisation_fallback_is_schema_valid() {
        let schema: Value = serde_json::from_str(include_str!(
            "../../../schemas/log/v1/log-record.schema.json"
        ))
        .unwrap();
        let validator = jsonschema::options()
            .should_validate_formats(true)
            .build(&schema)
            .unwrap();
        let record = LogRecord {
            log_version: crate::LOG_VERSION,
            timestamp: "2026-12-04T00:00:00.000000Z".into(),
            observed_timestamp: "2026-12-04T00:00:01.000000Z".into(),
            severity_number: Severity::Info.number(),
            severity_text: Severity::Info.text(),
            body: "m".into(),
            scope: "s".into(),
            resource: Resource::new("sentinel-test", "0.0.0").unwrap(),
            trace_id: None,
            span_id: None,
            attributes: BTreeMap::new(),
        };
        let line: Value = serde_json::from_str(&record.fallback_line()).unwrap();
        let errors: Vec<String> = validator
            .iter_errors(&line)
            .map(|e| e.to_string())
            .collect();
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(line["severity_text"], "ERROR");
        assert_eq!(line["resource"]["service.name"], "sentinel-test");
        assert_eq!(line["timestamp"], "2026-12-04T00:00:00.000000Z");
    }
}
