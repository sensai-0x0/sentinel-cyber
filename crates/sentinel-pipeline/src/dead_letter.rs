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
    /// The last resort: the sink could never publish this record's dead letter with its full
    /// reason, so it went out with fixed, minimal headers naming only the original kind.
    /// Inspect.
    Unpublishable,
}

impl DeadLetterKind {
    /// Every kind, in metric order.
    pub const ALL: [Self; 7] = [
        Self::Unsupported,
        Self::UnsupportedVersion,
        Self::Malformed,
        Self::Oversized,
        Self::Poison,
        Self::InternalError,
        Self::Unpublishable,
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
            Self::Unpublishable => "unpublishable",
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
            Self::Unpublishable => 6,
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
    /// Every stage, in pipeline order. `sentinel_bus::DEAD_LETTER_STAGES` lists the same values.
    pub const ALL: [Self; 3] = [Self::Classify, Self::Normalise, Self::Worker];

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
    /// The sink could never publish the dead letter with its reason; it is republished with
    /// fixed, minimal headers: this reason names only the original kind, and the stage is kept.
    #[error("{original}")]
    Unpublishable {
        original: DeadLetterKind,
        stage: Stage,
    },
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
            Self::Unpublishable { .. } => DeadLetterKind::Unpublishable,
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
            Self::Panic { stage }
            | Self::Poison { stage, .. }
            | Self::Unpublishable { stage, .. } => *stage,
        }
    }

    /// `<kind>: <reason>`, the value of `x-sentinel-dead-letter-reason`, at most
    /// [`MAX_REASON_BYTES`] bytes (cut on a character boundary), so it always fits a header.
    #[must_use]
    pub fn text(&self) -> String {
        bounded(format!("{}: {self}", self.kind()))
    }
}

/// The longest reason text, in bytes. Every reason is content-free and far shorter; the bound is
/// a second line of defence, so a header can never outgrow an AMQP frame.
pub const MAX_REASON_BYTES: usize = 256;

/// `text` cut to at most [`MAX_REASON_BYTES`] bytes on a character boundary.
pub(crate) fn bounded(mut text: String) -> String {
    if text.len() > MAX_REASON_BYTES {
        let mut end = MAX_REASON_BYTES;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    text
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

    /// Replace the reason with the last-resort [`DeadLetterReason::Unpublishable`], keeping the
    /// record, the original kind and the stage. `false` if it already was: there is nothing
    /// smaller to fall back to.
    pub fn fall_back_to_unpublishable(&mut self) -> bool {
        if self.kind() == DeadLetterKind::Unpublishable {
            return false;
        }
        self.reason = DeadLetterReason::Unpublishable {
            original: self.kind(),
            stage: self.stage(),
        };
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `Stage::ALL` lists every variant once, in order: the match has no wildcard, so a new
    /// variant fails to compile here until it is placed in `ALL`.
    #[test]
    fn stage_all_is_every_stage_in_order() {
        let position = |stage: Stage| match stage {
            Stage::Classify => 0,
            Stage::Normalise => 1,
            Stage::Worker => 2,
        };
        for (i, stage) in Stage::ALL.iter().enumerate() {
            assert_eq!(position(*stage), i);
        }
        let names: Vec<&str> = Stage::ALL.iter().map(|s| s.as_str()).collect();
        assert_eq!(names, ["classify", "normalise", "worker"]);
    }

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
                "internal_error",
                "unpublishable"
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

    /// H2 (security review of plan 0007 P1): the reason header is bounded, so it always fits an
    /// AMQP header frame, and it is cut on a character boundary, so it stays valid UTF-8.
    #[test]
    fn reason_text_is_bounded_on_a_char_boundary() {
        assert_eq!(MAX_REASON_BYTES, 256);
        let short = "malformed: x".to_owned();
        assert_eq!(bounded(short.clone()), short);
        let ascii = bounded("a".repeat(10_000));
        assert_eq!(ascii.len(), MAX_REASON_BYTES);
        // Two-byte characters straddle the limit at an odd offset.
        let text = format!("x{}", "é".repeat(500));
        let cut = bounded(text.clone());
        assert!(cut.len() <= MAX_REASON_BYTES && cut.len() >= MAX_REASON_BYTES - 1);
        assert!(text.starts_with(&cut));
        let four = bounded("\u{1F600}".repeat(100));
        assert_eq!(four.len(), 256);
        assert!(four.chars().all(|c| c == '\u{1F600}'));
    }

    #[test]
    fn every_reason_text_is_within_the_bound() {
        let reasons = [
            DeadLetterReason::Normalise(NormaliseError::TooLarge {
                len: usize::MAX,
                max: usize::MAX,
            }),
            DeadLetterReason::Oversized {
                len: usize::MAX,
                max: usize::MAX,
            },
            DeadLetterReason::Poison {
                stage: Stage::Worker,
                delivery_count: u32::MAX,
            },
            DeadLetterReason::UnsupportedUdmVersion { expected: "2" },
        ];
        for reason in reasons {
            assert!(reason.text().len() <= MAX_REASON_BYTES, "{reason}");
        }
    }

    #[test]
    fn the_unpublishable_fallback_keeps_kind_and_stage_once() {
        let mut letter = DeadLetter {
            record: InputRecord::new(b"body".to_vec()),
            reason: DeadLetterReason::MissingUdmVersion,
        };
        assert!(letter.fall_back_to_unpublishable());
        assert_eq!(letter.kind(), DeadLetterKind::Unpublishable);
        assert_eq!(letter.stage(), Stage::Classify);
        assert_eq!(letter.reason.text(), "unpublishable: unsupported_version");
        assert_eq!(letter.record.body, b"body");
        assert!(!letter.fall_back_to_unpublishable(), "no second fallback");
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
