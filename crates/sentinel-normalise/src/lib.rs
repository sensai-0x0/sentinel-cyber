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
//!   Neither panics: the caller dead-letters the record with the error text as the reason.
//! - Nothing is discarded (invariant 3): `raw_data` is the compact JSON of `data` with the
//!   source key order, and `unmapped` holds every `winlog.event_data` field the mapping did
//!   not consume (as `winlog.event_data.<name>`), plus `winlog.channel` and `winlog.record_id`.
//!
//! `scripts/synthetic/reference_scenario.py` is the executable specification; the golden test
//! normalises its `raw.ndjson` and compares with its `events.ndjson`. Event content is hostile
//! data: it is copied, never interpreted, and never echoed in error messages.

mod error;
mod raw;
mod sysmon;
mod windows_security;
mod winlog;

use std::collections::HashMap;
use std::fmt;

use sentinel_core::udm::OcsfEvent;

pub use error::{DeadLetterKind, FieldPath, FieldProblem, Masked, NormaliseError};
pub use raw::{CowStr, RawObject, RawRecordRef, compact_json};
pub use sysmon::{NetworkConnect, ProcessAccess, ProcessCreate, Sysmon1, Sysmon3, Sysmon10};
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

/// Normalisers by source type, then event ID.
#[derive(Debug, Default)]
pub struct Registry {
    by_source: HashMap<&'static str, HashMap<u32, Box<dyn Normaliser>>>,
}

impl Registry {
    /// An empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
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
        let record = RawRecordRef::parse(text)?;
        self.normalise(&record)
    }

    /// Normalise an AMQP body. Invalid UTF-8 is malformed.
    pub fn normalise_slice(&self, body: &[u8]) -> Result<OcsfEvent, NormaliseError> {
        let record: RawRecordRef<'_> =
            serde_json::from_slice(body).map_err(NormaliseError::Envelope)?;
        // Same post-parse checks as `RawRecordRef::parse`.
        for (field, value) in [("source", &record.source), ("subject", &record.subject)] {
            if value.is_empty() {
                return Err(NormaliseError::EmptyEnvelopeField { field });
            }
        }
        self.normalise(&record)
    }

    /// Normalise a parsed record.
    pub fn normalise(&self, record: &RawRecordRef<'_>) -> Result<OcsfEvent, NormaliseError> {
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
