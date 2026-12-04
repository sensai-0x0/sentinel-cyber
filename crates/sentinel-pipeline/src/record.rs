//! What a source hands the pipeline: input records, their transport metadata and the token that
//! commits them.
//!
//! Bodies and header values are attacker-controlled. `Debug` on these types prints sizes and
//! presence only, never a value, so a record can be logged with `?` without leaking content.

use std::fmt;

/// One input record: the raw body and its transport metadata.
#[derive(Clone, PartialEq, Eq)]
pub struct InputRecord {
    /// The structured-mode `CloudEvent` bytes, exactly as received.
    pub body: Vec<u8>,
    pub meta: RecordMeta,
}

impl InputRecord {
    /// A record with empty metadata.
    #[must_use]
    pub fn new(body: Vec<u8>) -> Self {
        Self {
            body,
            meta: RecordMeta::default(),
        }
    }

    /// The same record with `meta`.
    #[must_use]
    pub fn with_meta(mut self, meta: RecordMeta) -> Self {
        self.meta = meta;
        self
    }
}

impl fmt::Debug for InputRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InputRecord")
            .field("body_len", &self.body.len())
            .field("meta", &self.meta)
            .finish()
    }
}

/// Transport metadata. Every string here comes from the sender and is hostile.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct RecordMeta {
    /// AMQP routing key. Validated against the source type after parse; never logged raw.
    pub routing_key: Option<String>,
    /// The `x-udm-version` header.
    pub udm_version: Option<String>,
    /// The AMQP `content_type` property.
    pub content_type: Option<String>,
    /// `x-delivery-count`; `None` on first delivery or when the broker does not send it.
    pub delivery_count: Option<u32>,
    pub redelivered: bool,
}

impl RecordMeta {
    /// The source type the routing key names: what follows its last `.` (`raw.sysmon` →
    /// `sysmon`). `None` without a routing key or a `.`. Only meaningful once
    /// [`crate::classify`] has checked the key's shape; still attacker-chosen, so compare it,
    /// never echo it.
    #[must_use]
    pub fn routed_source_type(&self) -> Option<&str> {
        self.routing_key
            .as_deref()
            .and_then(|key| key.rsplit_once('.'))
            .map(|(_, source_type)| source_type)
    }
}

impl fmt::Debug for RecordMeta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let len = |v: &Option<String>| v.as_ref().map(String::len);
        f.debug_struct("RecordMeta")
            .field("routing_key_len", &len(&self.routing_key))
            .field("udm_version_len", &len(&self.udm_version))
            .field("content_type_len", &len(&self.content_type))
            .field("delivery_count", &self.delivery_count)
            .field("redelivered", &self.redelivered)
            .finish()
    }
}

/// Commits every record of a source up to and including the batch it came with.
///
/// `OpenSearch(Cursor)` is added by the OpenSearch source (plan 0007 P9); the enum is
/// non-exhaustive so that is not a breaking change.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CommitToken {
    /// `basic.ack(delivery_tag, multiple = true)`, valid only on channel `generation`.
    Amqp { generation: u64, delivery_tag: u64 },
    /// `MemorySource`: the number of records handed out when the batch was cut, so every record
    /// with a smaller offset is committed.
    Memory(u64),
}

#[cfg(test)]
mod tests {
    use super::*;

    const MARKER: &str = "MARKER-ignore-previous-instructions";

    #[test]
    fn debug_never_shows_values() {
        let record = InputRecord::new(MARKER.as_bytes().to_vec()).with_meta(RecordMeta {
            routing_key: Some(MARKER.to_owned()),
            udm_version: Some(MARKER.to_owned()),
            content_type: Some(MARKER.to_owned()),
            delivery_count: Some(3),
            redelivered: true,
        });
        let text = format!("{record:?} {record:#?}");
        assert!(!text.contains("MARKER"), "{text}");
        assert!(text.contains("body_len: 35"), "{text}");
        assert!(text.contains("delivery_count: Some(3)"), "{text}");
    }
}
