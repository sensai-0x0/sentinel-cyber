//! The dead-letter header values in the topology contract (`sentinel_bus`) equal what the
//! pipeline produces (`sentinel_pipeline::dead_letter`), so a kind, stage or reason bound added on
//! one side only fails here (ADR 0009 §6, plan 0007 P6a).

use sentinel_bus::{
    DEAD_LETTER_KINDS, DEAD_LETTER_REASON_FORMAT, DEAD_LETTER_REASON_MAX_BYTES, DEAD_LETTER_STAGES,
};
use sentinel_pipeline::{DeadLetterKind, DeadLetterReason, MAX_REASON_BYTES, Stage};

/// The reason header is `<kind>: <text>`, `<text>` being the reason's `Display`. For
/// `unpublishable` the text is the original kind.
#[test]
fn reason_text_follows_the_contract_format() {
    let reasons = [
        DeadLetterReason::MissingUdmVersion,
        DeadLetterReason::Oversized { len: 10, max: 9 },
        DeadLetterReason::Panic {
            stage: Stage::Worker,
        },
        DeadLetterReason::Poison {
            stage: Stage::Normalise,
            delivery_count: 4,
        },
        DeadLetterReason::Unpublishable {
            original: DeadLetterKind::Malformed,
            stage: Stage::Classify,
        },
    ];
    for reason in &reasons {
        let expected = DEAD_LETTER_REASON_FORMAT
            .replace("<kind>", reason.kind().as_str())
            .replace("<text>", &reason.to_string());
        assert_eq!(reason.text(), expected);
    }
    let unpublishable = DeadLetterReason::Unpublishable {
        original: DeadLetterKind::Malformed,
        stage: Stage::Classify,
    };
    assert_eq!(unpublishable.text(), "unpublishable: malformed");
}

#[test]
fn kinds_equal_the_pipeline_kinds() {
    let pipeline: Vec<&str> = DeadLetterKind::ALL.iter().map(|k| k.as_str()).collect();
    assert_eq!(pipeline, DEAD_LETTER_KINDS);
}

#[test]
fn stages_equal_the_pipeline_stages() {
    let pipeline: Vec<&str> = Stage::ALL.iter().map(|s| s.as_str()).collect();
    assert_eq!(pipeline, DEAD_LETTER_STAGES);
}

#[test]
fn reason_bound_equals_the_pipeline_bound() {
    assert_eq!(MAX_REASON_BYTES, DEAD_LETTER_REASON_MAX_BYTES);
}
