//! `sentinel-normalise`: source-native records to OCSF 1.10.0 events (ADR 0006, plan 0002).
//!
//! The normaliser is the only code that understands source-native formats; everything
//! downstream speaks OCSF. Input is a CloudEvents [`RawRecord`](sentinel_core::udm::RawRecord)
//! (an AMQP body from `sentinel.raw`, or a record read from OpenSearch); output is an
//! [`OcsfEvent`].
//!
//! - [`Registry`] dispatches on (`sentinelsourcetype`, `winlog.event_id`) to a
//!   [`Normaliser`]. An unknown source or event is [`DeadLetterKind::Unsupported`]; a record
//!   that does not parse or lacks a field the mapping needs is [`DeadLetterKind::Malformed`].
//!   A record over the registry's `max_record_bytes` (default 4 MiB) is
//!   [`DeadLetterKind::Oversized`] and is not parsed. None of these panics: the caller
//!   dead-letters the record with the error text as the reason.
//! - Nothing is discarded (invariant 3): `raw_data` is the compact JSON of `data` with the
//!   source key order, and `unmapped` holds every `winlog.event_data` field the mapping did
//!   not consume (as `winlog.event_data.<name>`), plus `winlog.channel` and `winlog.record_id`.
//!   A consumed value the mapping cannot represent (a lookup that falls back to Other, an
//!   invalid IP address, a dropped hash) is kept there too. Such a value never becomes an
//!   entity, and neither does an empty key.
//!
//! `scripts/synthetic/reference_scenario.py` is the executable specification; the golden test
//! normalises its `raw.ndjson` and compares with its `events.ndjson`. Event content is hostile
//! data: it is copied, never interpreted, and never echoed in error messages.

mod error;
mod raw;
mod sysmon;
mod time;
mod windows_security;
mod winlog;

use std::collections::HashMap;
use std::fmt;

use sentinel_core::udm::OcsfEvent;

pub use error::{
    DeadLetterKind, FieldPath, FieldProblem, JsonProblem, JsonProblemKind, NormaliseError,
};
pub use raw::{CowStr, IpField, RawObject, RawRecordRef, compact_json};
pub use sysmon::{NetworkConnect, ProcessAccess, ProcessCreate, Sysmon1, Sysmon3, Sysmon10};
pub use time::{NaiveZone, source_time};
pub use windows_security::{
    Logon, Security4624, Security5140, Security7045, ServiceInstalled, ShareAccess,
};
pub use winlog::WinlogRecord;

/// `sentinelsourcetype` of Sysmon records.
pub const SOURCE_SYSMON: &str = "sysmon";
/// `sentinelsourcetype` of Windows Security auditing records.
pub const SOURCE_WINDOWS_SECURITY: &str = "windows-security";

/// Maps one (source type, event ID) to OCSF.
pub trait Normaliser: Send + Sync + fmt::Debug {
    /// The `sentinelsourcetype` this normaliser reads.
    fn source_type(&self) -> &'static str;

    /// The `winlog.event_id` this normaliser reads.
    fn event_id(&self) -> u32;

    /// Map one record. Must not panic on any input.
    fn normalise(&self, record: &WinlogRecord<'_, '_>) -> Result<OcsfEvent, NormaliseError>;
}

/// Normalisers by source type, then event ID, and the largest record they will parse.
#[derive(Debug)]
pub struct Registry {
    by_source: HashMap<&'static str, HashMap<u32, Box<dyn Normaliser>>>,
    max_record_bytes: usize,
}

impl Default for Registry {
    fn default() -> Self {
        Self {
            by_source: HashMap::new(),
            max_record_bytes: Self::DEFAULT_MAX_RECORD_BYTES,
        }
    }
}

impl Registry {
    /// The default `max_record_bytes`: 4 MiB, room for a 1 MB command line several times over.
    pub const DEFAULT_MAX_RECORD_BYTES: usize = 4 << 20;

    /// An empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the largest record (bytes of the whole `CloudEvent`; of `data` for
    /// [`Registry::normalise`]) to parse. Larger records are [`NormaliseError::TooLarge`],
    /// checked before any parsing.
    #[must_use]
    pub fn with_max_record_bytes(mut self, max: usize) -> Self {
        self.max_record_bytes = max;
        self
    }

    /// The largest record this registry parses.
    #[must_use]
    pub fn max_record_bytes(&self) -> usize {
        self.max_record_bytes
    }

    fn check_size(&self, len: usize) -> Result<(), NormaliseError> {
        if len > self.max_record_bytes {
            return Err(NormaliseError::TooLarge {
                len,
                max: self.max_record_bytes,
            });
        }
        Ok(())
    }

    /// The reference mappings: Sysmon 1, 3, 10 and Windows Security 4624, 5140, 7045.
    #[must_use]
    pub fn with_defaults() -> Self {
        let mut registry = Self::new();
        let defaults: [Box<dyn Normaliser>; 6] = [
            Box::new(Sysmon1),
            Box::new(Sysmon3),
            Box::new(Sysmon10),
            Box::new(Security4624),
            Box::new(Security5140),
            Box::new(Security7045),
        ];
        for normaliser in defaults {
            registry.register(normaliser);
        }
        registry
    }

    /// Add a normaliser, returning the one it replaces for the same key, if any.
    pub fn register(&mut self, normaliser: Box<dyn Normaliser>) -> Option<Box<dyn Normaliser>> {
        self.by_source
            .entry(normaliser.source_type())
            .or_default()
            .insert(normaliser.event_id(), normaliser)
    }

    /// Whether a normaliser exists for this key.
    #[must_use]
    pub fn supports(&self, source_type: &str, event_id: u32) -> bool {
        self.by_source
            .get(source_type)
            .is_some_and(|m| m.contains_key(&event_id))
    }

    /// Every registered (source type, event ID), sorted.
    #[must_use]
    pub fn keys(&self) -> Vec<(&'static str, u32)> {
        let mut keys: Vec<(&'static str, u32)> = self
            .by_source
            .iter()
            .flat_map(|(source, events)| events.keys().map(move |id| (*source, *id)))
            .collect();
        keys.sort_unstable();
        keys
    }

    /// Normalise one structured-mode `CloudEvents` event (an NDJSON line or a UTF-8 AMQP body).
    pub fn normalise_str(&self, text: &str) -> Result<OcsfEvent, NormaliseError> {
        self.check_size(text.len())?;
        let record = RawRecordRef::parse(text)?;
        self.normalise(&record)
    }

    /// Normalise an AMQP body. Invalid UTF-8 is malformed.
    pub fn normalise_slice(&self, body: &[u8]) -> Result<OcsfEvent, NormaliseError> {
        self.check_size(body.len())?;
        let record = RawRecordRef::parse_slice(body)?;
        self.normalise(&record)
    }

    /// Normalise an AMQP body that the transport routed as source type `routed_as`
    /// (`raw.<source type>`). After the envelope parse and before any normaliser runs, a record
    /// whose `sentinelsourcetype` differs is [`NormaliseError::SourceTypeMismatch`]. `None`: the
    /// source built the envelope itself, so there is no routing to check.
    pub fn normalise_slice_routed(
        &self,
        body: &[u8],
        routed_as: Option<&str>,
    ) -> Result<OcsfEvent, NormaliseError> {
        self.check_size(body.len())?;
        let record = RawRecordRef::parse_slice(body)?;
        if routed_as.is_some_and(|routed| routed != record.sentinelsourcetype.as_str()) {
            return Err(NormaliseError::SourceTypeMismatch);
        }
        self.normalise(&record)
    }

    /// Normalise a parsed record. Its `data` must be within `max_record_bytes`.
    pub fn normalise(&self, record: &RawRecordRef<'_>) -> Result<OcsfEvent, NormaliseError> {
        self.check_size(record.data.get().len())?;
        let source_type = &record.sentinelsourcetype;
        let Some(events) = self.by_source.get(source_type.as_str()) else {
            return Err(NormaliseError::UnsupportedSource {
                source_type: source_type.clone(),
            });
        };
        let winlog = WinlogRecord::parse(record)?;
        let normaliser =
            events
                .get(&winlog.event_id)
                .ok_or_else(|| NormaliseError::UnsupportedEvent {
                    source_type: source_type.clone(),
                    event_id: winlog.event_id,
                })?;
        normaliser.normalise(&winlog)
    }
}
