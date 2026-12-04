//! Small value types shared by every canonical-model object.

use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};

use chrono::{DateTime, SecondsFormat, Timelike, Utc};
use serde::de::{self, Unexpected};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Number, Value};

use super::{OCSF_VERSION, UDM_VERSION};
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
                &"udm_version \"2\"",
            ))
        }
    }
}

/// Why a string is not a UDM timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TimestampError {
    #[error("timestamp must be UTC with a `Z` suffix")]
    NotUtc,
    #[error(
        "timestamp is not `YYYY-MM-DDTHH:MM:SS[.ffffff]Z` (uppercase T and Z, at most 6 fraction \
         digits, no leap seconds)"
    )]
    Malformed,
}

/// An RFC 3339 UTC instant in the schema's `Timestamp` form:
/// `^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\.[0-9]{1,6})?Z$`,
/// and a real calendar date.
///
/// Keeps the original text so that serialisation round-trips byte for byte, while
/// equality, ordering and hashing use the instant (`…:03.5Z` == `…:03.500Z`). At most six
/// fraction digits means instants compare at microsecond precision, as Python's `datetime`
/// does.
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
    /// Truncates to microseconds; a leap second becomes the last microsecond of its minute.
    fn from(instant: DateTime<Utc>) -> Self {
        let micros = (instant.nanosecond() / 1_000).min(999_999);
        let instant = instant.with_nanosecond(micros * 1_000).unwrap_or(instant);
        Self {
            instant,
            text: instant.to_rfc3339_opts(SecondsFormat::AutoSi, true),
        }
    }
}

/// The schema's `Timestamp` pattern, checked byte by byte.
fn is_timestamp_form(text: &str) -> bool {
    let b = text.as_bytes();
    let digit = |i: usize| {
        b.get(i)
            .copied()
            .filter(u8::is_ascii_digit)
            .map(|d| d - b'0')
    };
    let at = |i: usize, c: u8| b.get(i) == Some(&c);
    let two = |i: usize, lo: u8, hi: u8| -> bool {
        matches!((digit(i), digit(i + 1)), (Some(t), Some(u)) if (lo..=hi).contains(&(t * 10 + u)))
    };
    let shape = (0..4).all(|i| digit(i).is_some())
        && at(4, b'-')
        && two(5, 1, 12)
        && at(7, b'-')
        && two(8, 1, 31)
        && at(10, b'T')
        && two(11, 0, 23)
        && at(13, b':')
        && two(14, 0, 59)
        && at(16, b':')
        && two(17, 0, 59);
    if !shape {
        return false;
    }
    match b.get(19..) {
        Some(b"Z") => true,
        Some([b'.', fraction @ .., b'Z']) => {
            (1..=6).contains(&fraction.len()) && fraction.iter().all(u8::is_ascii_digit)
        }
        _ => false,
    }
}

impl TryFrom<String> for Timestamp {
    type Error = TimestampError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        if !text.ends_with('Z') {
            return Err(TimestampError::NotUtc);
        }
        if !is_timestamp_form(&text) {
            return Err(TimestampError::Malformed);
        }
        // The pattern admits 31 February; chrono checks the calendar.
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

impl Origin {
    /// The wire name, e.g. `synthetic`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Synthetic => "synthetic",
            Self::Production => "production",
            Self::Replay => "replay",
        }
    }

    /// The `origin:<value>` label carried in OCSF `metadata.labels` and STIX `labels`.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Synthetic => "origin:synthetic",
            Self::Production => "origin:production",
            Self::Replay => "origin:replay",
        }
    }
}

/// Prefix of every origin label (`origin:<value>`).
pub const ORIGIN_LABEL_PREFIX: &str = "origin:";

/// The OCSF `metadata.version`. Only [`OCSF_VERSION`] deserialises.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct OcsfVersion;

impl Serialize for OcsfVersion {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(OCSF_VERSION)
    }
}

impl<'de> Deserialize<'de> for OcsfVersion {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let version = String::deserialize(deserializer)?;
        if version == OCSF_VERSION {
            Ok(Self)
        } else {
            Err(de::Error::invalid_value(
                Unexpected::Str(&version),
                &"OCSF version \"1.10.0\"",
            ))
        }
    }
}

/// An integer that must equal `N`: OCSF `class_uid` and `category_uid` of a fixed class.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct ConstInt<const N: u32>;

impl<const N: u32> ConstInt<N> {
    pub const VALUE: u32 = N;

    /// [`Self::VALUE`], read through an instance.
    #[must_use]
    pub const fn value(self) -> u32 {
        N
    }
}

impl<const N: u32> fmt::Debug for ConstInt<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{N}")
    }
}

impl<const N: u32> Serialize for ConstInt<N> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u32(N)
    }
}

impl<'de, const N: u32> Deserialize<'de> for ConstInt<N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = u64::deserialize(deserializer)?;
        if value == u64::from(N) {
            Ok(Self)
        } else {
            Err(de::Error::invalid_value(
                Unexpected::Unsigned(value),
                &ExpectedConst(N),
            ))
        }
    }
}

struct ExpectedConst(u32);

impl de::Expected for ExpectedConst {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the constant {}", self.0)
    }
}

/// OCSF `severity_id`.
///
/// `0` Unknown and `99` Other carry no order; [`SeverityId::rank`] treats them as the lowest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
pub enum SeverityId {
    Unknown,
    Informational,
    Low,
    Medium,
    High,
    Critical,
    Fatal,
    Other,
}

/// Not an OCSF `severity_id` (0–6 or 99).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("severity_id must be 0-6 or 99")]
pub struct SeverityIdError;

impl SeverityId {
    pub const ALL: [Self; 8] = [
        Self::Unknown,
        Self::Informational,
        Self::Low,
        Self::Medium,
        Self::High,
        Self::Critical,
        Self::Fatal,
        Self::Other,
    ];

    /// The OCSF integer.
    #[must_use]
    pub const fn id(self) -> u8 {
        match self {
            Self::Unknown => 0,
            Self::Informational => 1,
            Self::Low => 2,
            Self::Medium => 3,
            Self::High => 4,
            Self::Critical => 5,
            Self::Fatal => 6,
            Self::Other => 99,
        }
    }

    /// The OCSF caption, e.g. `Critical`.
    #[must_use]
    pub const fn caption(self) -> &'static str {
        match self {
            Self::Unknown => "Unknown",
            Self::Informational => "Informational",
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
            Self::Critical => "Critical",
            Self::Fatal => "Fatal",
            Self::Other => "Other",
        }
    }

    /// Order for monotonicity checks (invariant 5): Unknown and Other rank 0, then 1–6.
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Unknown | Self::Other => 0,
            other => other.id(),
        }
    }

    /// Whether an incident at this severity is published to OpenCTI (High or Critical).
    #[must_use]
    pub const fn is_forwarded(self) -> bool {
        matches!(self, Self::High | Self::Critical)
    }

    /// The triage scale equivalent, for the five levels Sentinel assigns.
    #[must_use]
    pub const fn severity(self) -> Option<Severity> {
        match self {
            Self::Informational => Some(Severity::Informational),
            Self::Low => Some(Severity::Low),
            Self::Medium => Some(Severity::Medium),
            Self::High => Some(Severity::High),
            Self::Critical => Some(Severity::Critical),
            Self::Unknown | Self::Fatal | Self::Other => None,
        }
    }
}

impl TryFrom<u8> for SeverityId {
    type Error = SeverityIdError;

    fn try_from(id: u8) -> Result<Self, Self::Error> {
        Self::ALL
            .into_iter()
            .find(|s| s.id() == id)
            .ok_or(SeverityIdError)
    }
}

impl From<SeverityId> for u8 {
    fn from(severity: SeverityId) -> Self {
        severity.id()
    }
}

impl From<Severity> for SeverityId {
    fn from(severity: Severity) -> Self {
        match severity {
            Severity::Informational => Self::Informational,
            Severity::Low => Self::Low,
            Severity::Medium => Self::Medium,
            Severity::High => Self::High,
            Severity::Critical => Self::Critical,
        }
    }
}

impl fmt::Display for SeverityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.id(), self.caption())
    }
}

/// A severity that may be forwarded to OpenCTI: High (4) or Critical (5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
pub enum ForwardedSeverityId {
    High,
    Critical,
}

impl From<ForwardedSeverityId> for SeverityId {
    fn from(severity: ForwardedSeverityId) -> Self {
        match severity {
            ForwardedSeverityId::High => Self::High,
            ForwardedSeverityId::Critical => Self::Critical,
        }
    }
}

impl From<ForwardedSeverityId> for u8 {
    fn from(severity: ForwardedSeverityId) -> Self {
        SeverityId::from(severity).id()
    }
}

impl TryFrom<u8> for ForwardedSeverityId {
    type Error = SeverityIdError;

    fn try_from(id: u8) -> Result<Self, Self::Error> {
        match id {
            4 => Ok(Self::High),
            5 => Ok(Self::Critical),
            _ => Err(SeverityIdError),
        }
    }
}

impl TryFrom<SeverityId> for ForwardedSeverityId {
    type Error = SeverityId;

    fn try_from(severity: SeverityId) -> Result<Self, Self::Error> {
        match severity {
            SeverityId::High => Ok(Self::High),
            SeverityId::Critical => Ok(Self::Critical),
            other => Err(other),
        }
    }
}

/// The severity Sentinel assigns to findings and incidents (`SentinelSeverityId`): OCSF
/// `severity_id` without 6 Fatal. Sentinel never assigns Fatal, so nothing it produces ranks
/// above Critical yet is unforwardable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
pub enum SentinelSeverityId {
    Unknown,
    Informational,
    Low,
    Medium,
    High,
    Critical,
    Other,
}

impl SentinelSeverityId {
    pub const ALL: [Self; 7] = [
        Self::Unknown,
        Self::Informational,
        Self::Low,
        Self::Medium,
        Self::High,
        Self::Critical,
        Self::Other,
    ];

    /// The OCSF severity.
    #[must_use]
    pub const fn ocsf(self) -> SeverityId {
        match self {
            Self::Unknown => SeverityId::Unknown,
            Self::Informational => SeverityId::Informational,
            Self::Low => SeverityId::Low,
            Self::Medium => SeverityId::Medium,
            Self::High => SeverityId::High,
            Self::Critical => SeverityId::Critical,
            Self::Other => SeverityId::Other,
        }
    }

    #[must_use]
    pub const fn id(self) -> u8 {
        self.ocsf().id()
    }

    #[must_use]
    pub const fn caption(self) -> &'static str {
        self.ocsf().caption()
    }

    /// See [`SeverityId::rank`].
    #[must_use]
    pub const fn rank(self) -> u8 {
        self.ocsf().rank()
    }

    /// High or Critical: published to OpenCTI. Every severity that ranks High or above is.
    #[must_use]
    pub const fn is_forwarded(self) -> bool {
        self.ocsf().is_forwarded()
    }
}

/// Not a severity Sentinel assigns (0–5 or 99).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("severity_id must be 0-5 or 99 (Sentinel never assigns 6 Fatal)")]
pub struct SentinelSeverityIdError;

impl TryFrom<SeverityId> for SentinelSeverityId {
    type Error = SentinelSeverityIdError;

    fn try_from(severity: SeverityId) -> Result<Self, Self::Error> {
        Self::ALL
            .into_iter()
            .find(|s| s.ocsf() == severity)
            .ok_or(SentinelSeverityIdError)
    }
}

impl TryFrom<u8> for SentinelSeverityId {
    type Error = SentinelSeverityIdError;

    fn try_from(id: u8) -> Result<Self, Self::Error> {
        Self::ALL
            .into_iter()
            .find(|s| s.id() == id)
            .ok_or(SentinelSeverityIdError)
    }
}

impl From<SentinelSeverityId> for SeverityId {
    fn from(severity: SentinelSeverityId) -> Self {
        severity.ocsf()
    }
}

impl From<SentinelSeverityId> for u8 {
    fn from(severity: SentinelSeverityId) -> Self {
        severity.id()
    }
}

impl From<ForwardedSeverityId> for SentinelSeverityId {
    fn from(severity: ForwardedSeverityId) -> Self {
        match severity {
            ForwardedSeverityId::High => Self::High,
            ForwardedSeverityId::Critical => Self::Critical,
        }
    }
}

impl From<Severity> for SentinelSeverityId {
    fn from(severity: Severity) -> Self {
        match severity {
            Severity::Informational => Self::Informational,
            Severity::Low => Self::Low,
            Severity::Medium => Self::Medium,
            Severity::High => Self::High,
            Severity::Critical => Self::Critical,
        }
    }
}

impl fmt::Display for SentinelSeverityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.ocsf().fmt(f)
    }
}

/// A source type key, e.g. `windows-security`: `^[a-z0-9]+(-[a-z0-9]+)*$`, the alphabet of
/// the `RawRecord` `type` segment, at most [`SourceType::MAX_LEN`] bytes.
///
/// Safe to embed in a routing key or a dead-letter reason: it cannot carry control or
/// routing-wildcard characters, and it is short enough for an AMQP header.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SourceType(String);

/// Not a valid source type key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "source type must match ^[a-z0-9]+(-[a-z0-9]+)*$ and be at most {} bytes",
    SourceType::MAX_LEN
)]
pub struct SourceTypeError;

impl SourceType {
    /// The longest source type, in bytes (the schema's `maxLength`). The key is attacker-chosen
    /// and is echoed in routing keys and dead-letter reasons, so it must stay small.
    pub const MAX_LEN: usize = 64;

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether `s` is a valid source type key.
    #[must_use]
    pub fn is_valid(s: &str) -> bool {
        if s.len() > Self::MAX_LEN {
            return false;
        }
        let word = |w: &str| {
            !w.is_empty()
                && w.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        };
        s.split('-').all(word)
    }
}

impl TryFrom<String> for SourceType {
    type Error = SourceTypeError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if Self::is_valid(&value) {
            Ok(Self(value))
        } else {
            Err(SourceTypeError)
        }
    }
}

impl TryFrom<&str> for SourceType {
    type Error = SourceTypeError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from(value.to_owned())
    }
}

impl From<SourceType> for String {
    fn from(value: SourceType) -> Self {
        value.0
    }
}

impl fmt::Debug for SourceType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SourceType").field(&self.0).finish()
    }
}

impl fmt::Display for SourceType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A string field that must hold exactly one value (`specversion`, STIX `type`, …).
macro_rules! const_str {
    ($(#[$doc:meta])* $name:ident, $value:literal) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
        pub struct $name;

        impl $name {
            pub const VALUE: &'static str = $value;
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str($value)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let value = std::borrow::Cow::<'de, str>::deserialize(deserializer)?;
                if value == $value {
                    Ok(Self)
                } else {
                    Err(de::Error::invalid_value(
                        Unexpected::Other("another string"),
                        &concat!("\"", $value, "\""),
                    ))
                }
            }
        }
    };
}

const_str!(
    /// CloudEvents `specversion`: `1.0`.
    SpecVersion,
    "1.0"
);
const_str!(
    /// `datacontenttype` of an [`IncidentMessage`](super::IncidentMessage): `application/json`.
    JsonContentType,
    "application/json"
);
const_str!(
    /// STIX `type` of an indicator.
    IndicatorType,
    "indicator"
);
const_str!(
    /// STIX `spec_version`: `2.1`.
    StixSpecVersion,
    "2.1"
);

/// A W3C Trace Context `traceparent`: `00-<32 hex>-<16 hex>-<2 hex>`, lowercase.
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct TraceParent(String);

/// Not a version-00 W3C `traceparent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("traceparent must be 00-<32 hex>-<16 hex>-<2 hex>, lowercase")]
pub struct TraceParentError;

impl TraceParent {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn is_valid(s: &str) -> bool {
        let hex = |p: &str, n: usize| {
            p.len() == n
                && p.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        };
        let parts: Vec<&str> = s.split('-').collect();
        matches!(parts.as_slice(), ["00", trace, span, flags]
            if hex(trace, 32) && hex(span, 16) && hex(flags, 2))
    }
}

impl TryFrom<String> for TraceParent {
    type Error = TraceParentError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if Self::is_valid(&value) {
            Ok(Self(value))
        } else {
            Err(TraceParentError)
        }
    }
}

impl From<TraceParent> for String {
    fn from(value: TraceParent) -> Self {
        value.0
    }
}

impl fmt::Debug for TraceParent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("TraceParent").field(&self.0).finish()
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
    fn timestamp_follows_the_schema_pattern() {
        for ok in [
            "2026-11-20T09:12:03Z",
            "2026-11-20T09:12:03.1Z",
            "2026-11-20T09:12:03.123456Z",
            "2024-02-29T23:59:59Z",
        ] {
            assert!(Timestamp::try_from(ok).is_ok(), "{ok}");
        }
        for bad in [
            "2026-11-20t09:12:03Z",
            "2026-11-20T09:12:03z",
            "2026-11-20T09:12:03.1234567Z",
            "2026-11-20T09:12:03.Z",
            "2016-12-31T23:59:60Z",
            "2026-11-20T24:00:00Z",
            "2026-13-20T09:12:03Z",
            "2026-11-00T09:12:03Z",
            "2026-02-30T09:12:03Z",
            "2026-11-20T09:12Z",
            "+2026-11-20T09:12:03Z",
            "2026-11-20T09:12:03+00:00Z",
            "２026-11-20T09:12:03Z",
        ] {
            assert!(Timestamp::try_from(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn timestamps_compare_at_microsecond_precision() {
        let a = Timestamp::try_from("2026-11-20T09:12:03.000001Z").unwrap();
        let b = Timestamp::try_from("2026-11-20T09:12:03.000002Z").unwrap();
        assert!(a < b);
        assert_eq!(
            Timestamp::try_from("2026-11-20T09:12:03.00001Z").unwrap(),
            Timestamp::try_from("2026-11-20T09:12:03.000010Z").unwrap()
        );
        let nanos = DateTime::parse_from_rfc3339("2026-11-20T09:12:03.123456789Z")
            .unwrap()
            .with_timezone(&Utc);
        let t = Timestamp::from(nanos);
        assert_eq!(t.as_str(), "2026-11-20T09:12:03.123456Z");
        assert!(Timestamp::try_from(t.as_str()).is_ok());
    }

    #[test]
    fn sentinel_severity_ids_exclude_fatal() {
        assert!(serde_json::from_str::<SentinelSeverityId>("6").is_err());
        for s in SentinelSeverityId::ALL {
            let json = serde_json::to_value(s).unwrap();
            assert_eq!(
                serde_json::from_value::<SentinelSeverityId>(json).unwrap(),
                s
            );
            assert_eq!(SentinelSeverityId::try_from(s.ocsf()), Ok(s));
            // Ranked High or above means forwarded: no unforwardable top severity exists.
            assert_eq!(s.rank() >= SeverityId::High.rank(), s.is_forwarded(), "{s}");
        }
        assert!(SentinelSeverityId::try_from(SeverityId::Fatal).is_err());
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
        assert_eq!(serde_json::to_string(&UdmVersion).unwrap(), "\"2\"");
        assert!(serde_json::from_str::<UdmVersion>("\"1\"").is_err());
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
    fn severity_ids_round_trip_and_rank() {
        for s in SeverityId::ALL {
            let json = serde_json::to_value(s).unwrap();
            assert_eq!(json, u64::from(s.id()));
            assert_eq!(serde_json::from_value::<SeverityId>(json).unwrap(), s);
        }
        assert!(serde_json::from_str::<SeverityId>("7").is_err());
        assert!(serde_json::from_str::<SeverityId>("\"5\"").is_err());
        assert!(SeverityId::Other.rank() < SeverityId::Informational.rank());
        assert!(SeverityId::Critical.rank() > SeverityId::High.rank());
        let forwarded: Vec<_> = SeverityId::ALL
            .into_iter()
            .filter(|s| s.is_forwarded())
            .collect();
        assert_eq!(forwarded, [SeverityId::High, SeverityId::Critical]);
        assert_eq!(
            SeverityId::from(Severity::Critical).severity(),
            Some(Severity::Critical)
        );
    }

    #[test]
    fn forwarded_severity_id_only_high_and_critical() {
        assert!(serde_json::from_str::<ForwardedSeverityId>("3").is_err());
        assert_eq!(
            serde_json::from_str::<ForwardedSeverityId>("5").unwrap(),
            ForwardedSeverityId::Critical
        );
        assert_eq!(
            serde_json::to_string(&ForwardedSeverityId::High).unwrap(),
            "4"
        );
        assert_eq!(
            ForwardedSeverityId::try_from(SeverityId::Medium),
            Err(SeverityId::Medium)
        );
    }

    #[test]
    fn const_ints_and_versions() {
        assert!(serde_json::from_str::<ConstInt<1007>>("1007").is_ok());
        assert!(serde_json::from_str::<ConstInt<1007>>("1001").is_err());
        assert_eq!(serde_json::to_string(&ConstInt::<2004>).unwrap(), "2004");
        assert!(serde_json::from_str::<OcsfVersion>("\"1.10.0\"").is_ok());
        assert!(serde_json::from_str::<OcsfVersion>("\"1.9.0\"").is_err());
    }

    #[test]
    fn source_types() {
        for ok in ["sysmon", "windows-security", "aws-cloudtrail", "a1-b2-c3"] {
            assert!(SourceType::try_from(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "Sysmon",
            "a--b",
            "-a",
            "a-",
            "raw.#",
            "a*",
            "a b",
            "a\nb",
            "aws.cloudtrail",
            "a1_b2",
        ] {
            assert!(SourceType::try_from(bad).is_err(), "{bad:?}");
        }
    }

    /// A source type is embedded in routing keys and dead-letter reasons, so it is bounded:
    /// 64 bytes, as in the schema (`maxLength`).
    #[test]
    fn source_types_are_at_most_64_bytes() {
        assert_eq!(SourceType::MAX_LEN, 64);
        // The error states the bound the check uses.
        assert!(
            SourceTypeError
                .to_string()
                .ends_with(&format!("at most {} bytes", SourceType::MAX_LEN)),
            "{SourceTypeError}"
        );
        let longest = "a".repeat(64);
        assert!(SourceType::try_from(longest.as_str()).is_ok());
        let hyphenated = format!("{}-b", "a".repeat(63));
        assert_eq!(hyphenated.len(), 65);
        for bad in ["a".repeat(65), hyphenated, "a-".repeat(100_000) + "a"] {
            assert!(!SourceType::is_valid(&bad), "{} bytes", bad.len());
            assert!(SourceType::try_from(bad).is_err());
        }
    }

    #[test]
    fn const_strings_and_traceparent() {
        assert!(serde_json::from_str::<SpecVersion>("\"1.0\"").is_ok());
        assert!(serde_json::from_str::<SpecVersion>("\"0.3\"").is_err());
        assert_eq!(
            serde_json::to_string(&IndicatorType).unwrap(),
            "\"indicator\""
        );
        let ok = "00-e8a4ec13ac3e50caa4ee85d40968972d-10ff69776f555081-01";
        assert!(TraceParent::try_from(ok.to_owned()).is_ok());
        for bad in [
            "01-e8a4ec13ac3e50caa4ee85d40968972d-10ff69776f555081-01",
            "00-E8A4EC13AC3E50CAA4EE85D40968972D-10ff69776f555081-01",
            "00-e8a4ec13ac3e50caa4ee85d40968972d-10ff69776f555081-01-00",
            "00-e8a4ec13-10ff69776f555081-01",
        ] {
            assert!(TraceParent::try_from(bad.to_owned()).is_err(), "{bad}");
        }
    }

    #[test]
    fn origin_labels() {
        assert_eq!(Origin::Synthetic.label(), "origin:synthetic");
        assert!(Origin::Replay.label().starts_with(ORIGIN_LABEL_PREFIX));
    }
}
