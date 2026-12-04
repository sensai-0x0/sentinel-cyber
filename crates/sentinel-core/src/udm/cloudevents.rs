//! CloudEvents 1.0 envelopes (structured mode): every bus message and every raw record at
//! rest (ADR 0006, layer 1).

use std::fmt;

use serde::{Deserialize, Serialize};

use super::{
    IncidentBundle, IncidentId, JsonContentType, LogId, ObjectOrString, Origin, SourceType,
    SpecVersion, Timestamp, TraceParent,
};

/// Prefix of every Sentinel CloudEvents `type`.
pub const CE_TYPE_PREFIX: &str = "com.github.sensai-0x0.sentinel";

/// `datacontenttype` of a [`RawRecord`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DataContentType {
    #[serde(rename = "application/json")]
    Json,
    #[serde(rename = "text/plain")]
    Text,
}

/// The `type` of a raw record: `com.github.sensai-0x0.sentinel.raw.<source>.v2`.
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct RawEventType(String);

/// Not a raw-record CloudEvents `type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "raw record type must be com.github.sensai-0x0.sentinel.raw.<source type>.v2, the source \
     type matching ^[a-z0-9]+(-[a-z0-9]+)*$ and at most {} bytes",
    SourceType::MAX_LEN
)]
pub struct RawEventTypeError;

impl RawEventType {
    /// The type for a source type key, e.g. `…raw.sysmon.v2`. A [`SourceType`] uses only the
    /// type segment's alphabet, so this cannot fail.
    #[must_use]
    pub fn for_source(source_type: &SourceType) -> Self {
        let mut text = String::with_capacity(CE_TYPE_PREFIX.len() + source_type.as_str().len() + 8);
        text.push_str(CE_TYPE_PREFIX);
        text.push_str(".raw.");
        text.push_str(source_type.as_str());
        text.push_str(".v2");
        Self(text)
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The source type segment: `sysmon` in `…raw.sysmon.v2`.
    #[must_use]
    pub fn source_type(&self) -> &str {
        Self::segment(&self.0).unwrap_or_default()
    }

    /// Whether this type names `source_type`: a raw record's `type` segment must equal its
    /// `sentinelsourcetype` (contract review F5; JSON Schema cannot compare the two).
    #[must_use]
    pub fn names(&self, source_type: &SourceType) -> bool {
        self.source_type() == source_type.as_str()
    }

    fn segment(s: &str) -> Option<&str> {
        s.strip_prefix(CE_TYPE_PREFIX)
            .and_then(|r| r.strip_prefix(".raw."))
            .and_then(|r| r.strip_suffix(".v2"))
    }

    /// The segment has [`SourceType`]'s form and bound (contract review F5).
    fn is_valid(s: &str) -> bool {
        Self::segment(s).is_some_and(SourceType::is_valid)
    }
}

impl TryFrom<String> for RawEventType {
    type Error = RawEventTypeError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if Self::is_valid(&value) {
            Ok(Self(value))
        } else {
            Err(RawEventTypeError)
        }
    }
}

impl From<RawEventType> for String {
    fn from(value: RawEventType) -> Self {
        value.0
    }
}

impl fmt::Debug for RawEventType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("RawEventType").field(&self.0).finish()
    }
}

/// A source-native log record as emitted (simulator → `sentinel.raw`) or read (OpenSearch).
///
/// `subject` is `<index>/<document id>`; `data` is the original record (an object for JSON
/// sources, a string otherwise). `data` is attacker-controlled. Parsing refuses a record whose
/// `type` does not name its `sentinelsourcetype` ([`RawEventType::names`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawRecordFields")]
pub struct RawRecord {
    pub specversion: SpecVersion,
    pub id: LogId,
    pub source: String,
    #[serde(rename = "type")]
    pub event_type: RawEventType,
    pub time: Timestamp,
    pub subject: String,
    pub datacontenttype: DataContentType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dataschema: Option<String>,
    pub sentinelorigin: Origin,
    pub sentinelsourcetype: SourceType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traceparent: Option<TraceParent>,
    pub data: ObjectOrString,
}

/// The `type` of a raw record does not name its `sentinelsourcetype`. Neither is echoed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("RawRecord type does not name its sentinelsourcetype")]
pub struct RawRecordTypeMismatch;

/// [`RawRecord`] as parsed, before the check JSON Schema cannot make.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRecordFields {
    specversion: SpecVersion,
    id: LogId,
    source: String,
    #[serde(rename = "type")]
    event_type: RawEventType,
    time: Timestamp,
    subject: String,
    datacontenttype: DataContentType,
    #[serde(default)]
    dataschema: Option<String>,
    sentinelorigin: Origin,
    sentinelsourcetype: SourceType,
    #[serde(default)]
    traceparent: Option<TraceParent>,
    data: ObjectOrString,
}

impl TryFrom<RawRecordFields> for RawRecord {
    type Error = RawRecordTypeMismatch;

    fn try_from(f: RawRecordFields) -> Result<Self, Self::Error> {
        if !f.event_type.names(&f.sentinelsourcetype) {
            return Err(RawRecordTypeMismatch);
        }
        Ok(Self {
            specversion: f.specversion,
            id: f.id,
            source: f.source,
            event_type: f.event_type,
            time: f.time,
            subject: f.subject,
            datacontenttype: f.datacontenttype,
            dataschema: f.dataschema,
            sentinelorigin: f.sentinelorigin,
            sentinelsourcetype: f.sentinelsourcetype,
            traceparent: f.traceparent,
            data: f.data,
        })
    }
}

impl RawRecord {
    /// The source index: `subject` up to the first `/`.
    #[must_use]
    pub fn index(&self) -> &str {
        self.subject
            .split_once('/')
            .map_or(self.subject.as_str(), |(index, _)| index)
    }
}

/// Which stage published an [`IncidentMessage`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IncidentMessageType {
    /// From the correlator, on `sentinel.incidents`.
    #[serde(rename = "com.github.sensai-0x0.sentinel.incident.correlated.v2")]
    Correlated,
    /// From the agent network, on `sentinel.analysed`.
    #[serde(rename = "com.github.sensai-0x0.sentinel.incident.analysed.v2")]
    Analysed,
}

/// An incident bundle on `sentinel.incidents` or `sentinel.analysed`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IncidentMessage {
    pub specversion: SpecVersion,
    pub id: IncidentId,
    pub source: String,
    #[serde(rename = "type")]
    pub event_type: IncidentMessageType,
    pub time: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    pub datacontenttype: JsonContentType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dataschema: Option<String>,
    pub sentinelorigin: Origin,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sentinelsourcetype: Option<SourceType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traceparent: Option<TraceParent>,
    pub data: Box<IncidentBundle>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_event_types() {
        let ok = "com.github.sensai-0x0.sentinel.raw.windows-security.v2";
        assert!(RawEventType::try_from(ok.to_owned()).is_ok());
        for bad in [
            "com.github.sensai-0x0.sentinel.raw..v2",
            "com.github.sensai-0x0.sentinel.raw.Sysmon.v2",
            "com.github.sensai-0x0.sentinel.raw.sysmon.v1",
            "com.github.sensai-0x0.sentinel.incident.correlated.v2",
        ] {
            assert!(RawEventType::try_from(bad.to_owned()).is_err(), "{bad}");
        }
        let sysmon = SourceType::try_from("sysmon").unwrap();
        assert_eq!(
            RawEventType::for_source(&sysmon).as_str(),
            "com.github.sensai-0x0.sentinel.raw.sysmon.v2"
        );
        let hyphenated = SourceType::try_from("windows-security").unwrap();
        let t = RawEventType::for_source(&hyphenated);
        assert!(RawEventType::try_from(t.as_str().to_owned()).is_ok());
    }
}
