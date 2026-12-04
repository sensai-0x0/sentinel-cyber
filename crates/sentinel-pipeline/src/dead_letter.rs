//! Dead letters: a record the pipeline cannot process, with a typed, content-free reason
//! (plan 0007 §5.1, ADR 0009 §6).
//!
//! Reasons name kinds, header names, sizes, field paths and validated keys. They never echo a
//! body, a header value or a panic payload, so they are safe in a dead-letter header, a log
//! line or a metric label.

use std::fmt;

use sentinel_normalise::NormaliseError;

use crate::record::InputRecord;

/// Why a record was dead-lettered, as the value of `x-sentinel-dead-letter-kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum DeadLetterKind {
    /// No normaliser for the source type or record kind. Replayable once one exists.
    Unsupported,
    /// `x-udm-version` absent or not the current version. Replayable once a reader exists.
    UnsupportedVersion,
    /// Envelope, data, field, UTF-8, content type or routing key wrong. Inspect.
    Malformed,
    /// Over `max_record_bytes`; never parsed.
    Oversized,
    /// A suspect record (its last delivery) failed in isolation. Inspect.
    Poison,
    /// A caught panic while processing this record. Replayable after a fix.
    InternalError,
}

impl DeadLetterKind {
    /// Every kind, in metric order.
    pub const ALL: [Self; 6] = [
        Self::Unsupported,
        Self::UnsupportedVersion,
        Self::Malformed,
        Self::Oversized,
        Self::Poison,
        Self::InternalError,
    ];

    /// The header and metric label value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unsupported => "unsupported",
            Self::UnsupportedVersion => "unsupported_version",
            Self::Malformed => "malformed",
            Self::Oversized => "oversized",
            Self::Poison => "poison",
            Self::InternalError => "internal_error",
        }
    }

    /// Position in [`DeadLetterKind::ALL`].
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::Unsupported => 0,
            Self::UnsupportedVersion => 1,
            Self::Malformed => 2,
            Self::Oversized => 3,
            Self::Poison => 4,
            Self::InternalError => 5,
        }
    }
}

impl From<sentinel_normalise::DeadLetterKind> for DeadLetterKind {
    fn from(kind: sentinel_normalise::DeadLetterKind) -> Self {
        match kind {
            sentinel_normalise::DeadLetterKind::Unsupported => Self::Unsupported,
            sentinel_normalise::DeadLetterKind::Malformed => Self::Malformed,
            sentinel_normalise::DeadLetterKind::Oversized => Self::Oversized,
        }
    }
}

impl fmt::Display for DeadLetterKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The pipeline stage that rejected a record, as the value of `x-sentinel-stage`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Stage {
    /// Header and size checks before any parse ([`crate::classify`]).
    Classify,
    /// The normaliser.
    Normalise,
    /// The per-event function as a whole (a caught panic).
    Worker,
}

impl Stage {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Classify => "classify",
            Self::Normalise => "normalise",
            Self::Worker => "worker",
        }
    }
}

impl fmt::Display for Stage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why a record cannot be processed. `Display` is the content-free reason text.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DeadLetterReason {
    /// The normaliser refused the record. [`NormaliseError`]'s text is content-free (tested in
    /// `sentinel-normalise`); it may name a validated source-type key.
    #[error(transparent)]
    Normalise(NormaliseError),
    #[error("x-udm-version header is missing")]
    MissingUdmVersion,
    /// The value is not echoed.
    #[error("x-udm-version header is not {expected}")]
    UnsupportedUdmVersion { expected: &'static str },
    #[error("content type is missing")]
    MissingContentType,
    /// The value is not echoed.
    #[error("content type is not {expected}")]
    WrongContentType { expected: &'static str },
    #[error("record is {len} bytes, over the {max}-byte limit")]
    Oversized { len: usize, max: usize },
    #[error("routing key does not match source type")]
    RoutingKeyMismatch,
    /// A caught panic. The payload is dropped: it may quote the record.
    #[error("panic in the {stage} stage")]
    Panic { stage: Stage },
    /// A caught panic on a suspect record (its last delivery), processed in isolation.
    #[error("panic in the {stage} stage on the last delivery (delivery count {delivery_count})")]
    Poison { stage: Stage, delivery_count: u32 },
}

impl DeadLetterReason {
    #[must_use]
    pub fn kind(&self) -> DeadLetterKind {
        match self {
            Self::Normalise(e) => e.dead_letter_kind().into(),
            Self::MissingUdmVersion | Self::UnsupportedUdmVersion { .. } => {
                DeadLetterKind::UnsupportedVersion
            }
            Self::MissingContentType | Self::WrongContentType { .. } | Self::RoutingKeyMismatch => {
                DeadLetterKind::Malformed
            }
            Self::Oversized { .. } => DeadLetterKind::Oversized,
            Self::Panic { .. } => DeadLetterKind::InternalError,
            Self::Poison { .. } => DeadLetterKind::Poison,
        }
    }

    #[must_use]
    pub fn stage(&self) -> Stage {
        match self {
            Self::Normalise(_) => Stage::Normalise,
            Self::MissingUdmVersion
            | Self::UnsupportedUdmVersion { .. }
            | Self::MissingContentType
            | Self::WrongContentType { .. }
            | Self::Oversized { .. }
            | Self::RoutingKeyMismatch => Stage::Classify,
            Self::Panic { stage } | Self::Poison { stage, .. } => *stage,
        }
    }

    /// `<kind>: <reason>`, the value of `x-sentinel-dead-letter-reason`.
    #[must_use]
    pub fn text(&self) -> String {
        format!("{}: {self}", self.kind())
    }
}

/// A record and why it was rejected. The record is kept whole: the dead-letter publish carries
/// the original body (ADR 0009 §6).
#[derive(Debug)]
pub struct DeadLetter {
    /// The record as received. Its `Debug` hides content.
    pub record: InputRecord,
    pub reason: DeadLetterReason,
}

impl DeadLetter {
    #[must_use]
    pub fn kind(&self) -> DeadLetterKind {
        self.reason.kind()
    }

    #[must_use]
    pub fn stage(&self) -> Stage {
        self.reason.stage()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_are_indexed_in_order() {
        for (i, kind) in DeadLetterKind::ALL.iter().enumerate() {
            assert_eq!(kind.index(), i);
        }
        let names: Vec<&str> = DeadLetterKind::ALL.iter().map(|k| k.as_str()).collect();
        assert_eq!(
            names,
            [
                "unsupported",
                "unsupported_version",
                "malformed",
                "oversized",
                "poison",
                "internal_error"
            ]
        );
    }

    #[test]
    fn wraps_the_normaliser_kinds() {
        let e = NormaliseError::TooLarge { len: 10, max: 9 };
        let reason = DeadLetterReason::Normalise(e);
        assert_eq!(reason.kind(), DeadLetterKind::Oversized);
        assert_eq!(reason.stage(), Stage::Normalise);
        assert_eq!(
            reason.text(),
            "oversized: record is 10 bytes, over the 9-byte limit"
        );
    }

    #[test]
    fn reasons_have_kinds_and_stages() {
        let cases = [
            (
                DeadLetterReason::MissingUdmVersion,
                DeadLetterKind::UnsupportedVersion,
                Stage::Classify,
            ),
            (
                DeadLetterReason::WrongContentType { expected: "x" },
                DeadLetterKind::Malformed,
                Stage::Classify,
            ),
            (
                DeadLetterReason::RoutingKeyMismatch,
                DeadLetterKind::Malformed,
                Stage::Classify,
            ),
            (
                DeadLetterReason::Panic {
                    stage: Stage::Worker,
                },
                DeadLetterKind::InternalError,
                Stage::Worker,
            ),
            (
                DeadLetterReason::Poison {
                    stage: Stage::Worker,
                    delivery_count: 4,
                },
                DeadLetterKind::Poison,
                Stage::Worker,
            ),
        ];
        for (reason, kind, stage) in cases {
            assert_eq!(reason.kind(), kind, "{reason}");
            assert_eq!(reason.stage(), stage, "{reason}");
            assert!(reason.text().starts_with(kind.as_str()));
        }
    }
}
