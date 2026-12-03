//! Raw records as they arrived from a source (incoming SIEM data).

use serde::{Deserialize, Serialize};

use super::{LogId, ObjectOrString, Origin, Timestamp, UdmVersion};

/// Wire format of the original payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum LogFormat {
    Json,
    Syslog,
    Cef,
    Leef,
    Kv,
    Csv,
    Text,
}

/// Where a [`LogEvent`] came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogSource {
    /// Source type key, e.g. `sysmon`; selects `siem/config/mappings/<type>.yaml`.
    #[serde(rename = "type")]
    pub source_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    pub index: String,
    pub document_id: String,
}

/// A raw record. Its ID is UUIDv5 of `log:<index>/<document_id>`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogEvent {
    pub id: LogId,
    pub udm_version: UdmVersion,
    pub origin: Origin,
    pub source: LogSource,
    pub received_at: Timestamp,
    pub format: LogFormat,
    /// Original payload: an object for `json`, else the original string. Attacker-controlled.
    pub raw: ObjectOrString,
}
