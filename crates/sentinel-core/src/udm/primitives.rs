//! Small value types shared by every UDM object.

use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};

use chrono::{DateTime, SecondsFormat, Utc};
use serde::de::{self, Unexpected};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Number, Value};

use super::UDM_VERSION;
use crate::Severity;

/// The `udm_version` field. Only [`UDM_VERSION`] deserialises.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct UdmVersion;

impl Serialize for UdmVersion {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(UDM_VERSION)
    }
}

impl<'de> Deserialize<'de> for UdmVersion {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let version = String::deserialize(deserializer)?;
        if version == UDM_VERSION {
            Ok(Self)
        } else {
            Err(de::Error::invalid_value(
                Unexpected::Str(&version),
                &"udm_version \"1\"",
            ))
        }
    }
}

/// Why a string is not a UDM timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TimestampError {
    #[error("timestamp must be UTC with a `Z` suffix")]
    NotUtc,
    #[error("timestamp is not RFC 3339 (`YYYY-MM-DDTHH:MM:SS[.fff]Z`)")]
    Malformed,
}

/// An RFC 3339 UTC instant with a `Z` suffix.
///
/// Keeps the original text so that serialisation round-trips byte for byte, while
/// equality, ordering and hashing use the instant (`…:03.5Z` == `…:03.500Z`).
#[derive(Clone)]
pub struct Timestamp {
    instant: DateTime<Utc>,
    text: String,
}

impl Timestamp {
    #[must_use]
    pub fn instant(&self) -> DateTime<Utc> {
        self.instant
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }
}

impl From<DateTime<Utc>> for Timestamp {
    fn from(instant: DateTime<Utc>) -> Self {
        Self {
            instant,
            text: instant.to_rfc3339_opts(SecondsFormat::AutoSi, true),
        }
    }
}

impl TryFrom<String> for Timestamp {
    type Error = TimestampError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        if !text.ends_with('Z') {
            return Err(TimestampError::NotUtc);
        }
        // chrono also accepts a space separator; RFC 3339 `date-time` does not.
        if !matches!(text.as_bytes().get(10), Some(b'T' | b't')) {
            return Err(TimestampError::Malformed);
        }
        let parsed = DateTime::parse_from_rfc3339(&text).map_err(|_| TimestampError::Malformed)?;
        Ok(Self {
            instant: parsed.with_timezone(&Utc),
            text,
        })
    }
}

impl TryFrom<&str> for Timestamp {
    type Error = TimestampError;

    fn try_from(text: &str) -> Result<Self, Self::Error> {
        Self::try_from(text.to_owned())
    }
}

impl PartialEq for Timestamp {
    fn eq(&self, other: &Self) -> bool {
        self.instant == other.instant
    }
}

impl Eq for Timestamp {}

impl PartialOrd for Timestamp {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Timestamp {
    fn cmp(&self, other: &Self) -> Ordering {
        self.instant.cmp(&other.instant)
    }
}

impl Hash for Timestamp {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.instant.hash(state);
    }
}

impl fmt::Debug for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Timestamp").field(&self.text).finish()
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl Serialize for Timestamp {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.text)
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::try_from(text).map_err(de::Error::custom)
    }
}

/// Confidence was not a finite number in `[0, 1]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("confidence must be a number in [0, 1]")]
pub struct ConfidenceError;

/// A confidence in `[0, 1]`.
///
/// Keeps the JSON number as written so `1` does not come back as `1.0`.
#[derive(Clone)]
pub struct Confidence {
    value: f64,
    json: Number,
}

impl Confidence {
    #[must_use]
    pub fn value(&self) -> f64 {
        self.value
    }
}

impl TryFrom<Number> for Confidence {
    type Error = ConfidenceError;

    fn try_from(json: Number) -> Result<Self, Self::Error> {
        match json.as_f64() {
            Some(value) if (0.0..=1.0).contains(&value) => Ok(Self { value, json }),
            _ => Err(ConfidenceError),
        }
    }
}

impl TryFrom<f64> for Confidence {
    type Error = ConfidenceError;

    fn try_from(value: f64) -> Result<Self, Self::Error> {
        Number::from_f64(value)
            .ok_or(ConfidenceError)
            .and_then(Self::try_from)
    }
}

impl PartialEq for Confidence {
    fn eq(&self, other: &Self) -> bool {
        self.value == other.value
    }
}

impl PartialOrd for Confidence {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        self.value.partial_cmp(&other.value)
    }
}

impl fmt::Debug for Confidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Confidence").field(&self.value).finish()
    }
}

impl Serialize for Confidence {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.json.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Confidence {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let json = Number::deserialize(deserializer)?;
        Self::try_from(json).map_err(de::Error::custom)
    }
}

/// Where the data came from. Synthetic data must never reach a production OpenCTI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Origin {
    Synthetic,
    Production,
    Replay,
}

/// Traffic Light Protocol marking. Defaults to `TLP:AMBER` (rules/security.md).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Tlp {
    #[serde(rename = "TLP:CLEAR")]
    Clear,
    #[serde(rename = "TLP:GREEN")]
    Green,
    #[default]
    #[serde(rename = "TLP:AMBER")]
    Amber,
    #[serde(rename = "TLP:AMBER+STRICT")]
    AmberStrict,
    #[serde(rename = "TLP:RED")]
    Red,
}

/// The component (and version) that produced an object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Producer {
    pub component: String,
    pub version: String,
}

/// A severity that may cross the wire: `high` or `critical`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ForwardedSeverity {
    High,
    Critical,
}

impl From<ForwardedSeverity> for Severity {
    fn from(severity: ForwardedSeverity) -> Self {
        match severity {
            ForwardedSeverity::High => Self::High,
            ForwardedSeverity::Critical => Self::Critical,
        }
    }
}

impl TryFrom<Severity> for ForwardedSeverity {
    type Error = Severity;

    fn try_from(severity: Severity) -> Result<Self, Self::Error> {
        match severity {
            Severity::High => Ok(Self::High),
            Severity::Critical => Ok(Self::Critical),
            other @ (Severity::Informational | Severity::Low | Severity::Medium) => Err(other),
        }
    }
}

/// A JSON object or a plain string (raw log payloads, hunt queries).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ObjectOrString {
    Object(Map<String, Value>),
    Text(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamp_round_trips_text_and_compares_instants() {
        let a: Timestamp = serde_json::from_str("\"2026-11-20T09:12:03.5Z\"").unwrap();
        let b = Timestamp::try_from("2026-11-20T09:12:03.500Z").unwrap();
        assert_eq!(a, b);
        assert_eq!(
            serde_json::to_string(&a).unwrap(),
            "\"2026-11-20T09:12:03.5Z\""
        );
        assert!(Timestamp::try_from("2026-11-20T09:12:04Z").unwrap() > a);
    }

    #[test]
    fn timestamp_requires_utc_z() {
        assert_eq!(
            Timestamp::try_from("2026-11-20T09:12:03+00:00"),
            Err(TimestampError::NotUtc)
        );
        assert_eq!(
            Timestamp::try_from("2026-11-20 09:12:03Z"),
            Err(TimestampError::Malformed)
        );
        assert_eq!(
            Timestamp::try_from("yesterdayZ"),
            Err(TimestampError::Malformed)
        );
    }

    #[test]
    fn timestamp_from_datetime_is_canonical() {
        let t = Timestamp::try_from("2026-11-20T09:12:03Z").unwrap();
        assert_eq!(
            Timestamp::from(t.instant()).as_str(),
            "2026-11-20T09:12:03Z"
        );
    }

    #[test]
    fn confidence_keeps_json_number_and_bounds() {
        let one: Confidence = serde_json::from_str("1").unwrap();
        assert_eq!(serde_json::to_string(&one).unwrap(), "1");
        assert!(serde_json::from_str::<Confidence>("1.01").is_err());
        assert!(serde_json::from_str::<Confidence>("-0.1").is_err());
        assert!(Confidence::try_from(f64::NAN).is_err());
        assert!((Confidence::try_from(0.9).unwrap().value() - 0.9).abs() < f64::EPSILON);
    }

    #[test]
    fn udm_version_is_const() {
        assert_eq!(serde_json::to_string(&UdmVersion).unwrap(), "\"1\"");
        assert!(serde_json::from_str::<UdmVersion>("\"2\"").is_err());
    }

    #[test]
    fn tlp_defaults_to_amber() {
        assert_eq!(
            serde_json::to_string(&Tlp::default()).unwrap(),
            "\"TLP:AMBER\""
        );
        assert_eq!(
            serde_json::to_string(&Tlp::AmberStrict).unwrap(),
            "\"TLP:AMBER+STRICT\""
        );
    }

    #[test]
    fn forwarded_severity_only_high_and_critical() {
        assert!(serde_json::from_str::<ForwardedSeverity>("\"medium\"").is_err());
        assert_eq!(
            Severity::from(ForwardedSeverity::Critical),
            Severity::Critical
        );
        assert_eq!(
            ForwardedSeverity::try_from(Severity::Low),
            Err(Severity::Low)
        );
    }
}
