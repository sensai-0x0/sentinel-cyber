//! The worker stage (plan 0007 §3.1, §4.1, §5.2): per record, [`classify`] it, then run the
//! pluggable per-event function under `catch_unwind`. A record becomes exactly one
//! [`RecordOutcome`]: an output, no hit, or a dead letter. Nothing here panics or blocks on the
//! async runtime; workers are plain threads.

use std::panic::{AssertUnwindSafe, catch_unwind};

use sentinel_core::udm::OcsfEvent;
use sentinel_normalise::{NormaliseError, Registry};

use crate::classify::{Admission, ClassifyPolicy, classify};
use crate::dead_letter::{DeadLetter, DeadLetterReason, Stage};
use crate::record::InputRecord;

/// The per-event function a worker runs on every admitted record.
///
/// `Ok(Some(_))` is a signal for the next stage, `Ok(None)` a record that needs no output (it
/// is still committed), `Err(_)` a dead letter. It is shared by every worker thread, so it takes
/// `&self`; a panic is caught per record, so it must not leave shared state half-updated.
///
/// Closures `Fn(&InputRecord) -> Result<Option<O>, DeadLetterReason>` implement it.
pub trait EventFn: Send + Sync + 'static {
    type Output: Send + 'static;

    fn apply(&self, record: &InputRecord) -> Result<Option<Self::Output>, DeadLetterReason>;
}

impl<F, O> EventFn for F
where
    F: Fn(&InputRecord) -> Result<Option<O>, DeadLetterReason> + Send + Sync + 'static,
    O: Send + 'static,
{
    type Output = O;

    fn apply(&self, record: &InputRecord) -> Result<Option<O>, DeadLetterReason> {
        self(record)
    }
}

/// What became of one record.
#[derive(Debug)]
pub enum RecordOutcome<O> {
    Output(O),
    NoHit,
    DeadLetter(DeadLetter),
}

/// Classify one record and apply `f` to it. Total: every record gets an outcome, and a panic in
/// `f` becomes [`DeadLetterReason::Panic`] (or [`DeadLetterReason::Poison`] for a suspect
/// record). The panic payload is dropped, since it may quote the record.
pub fn process_record<F: EventFn>(
    f: &F,
    policy: &ClassifyPolicy,
    record: InputRecord,
) -> RecordOutcome<F::Output> {
    match decide(f, policy, &record) {
        Ok(Some(output)) => RecordOutcome::Output(output),
        Ok(None) => RecordOutcome::NoHit,
        Err(reason) => RecordOutcome::DeadLetter(DeadLetter { record, reason }),
    }
}

/// [`process_record`] by reference: the record stays with the caller, so a batch can still be
/// dead-lettered whole if something outside this function panics.
pub(crate) fn decide<F: EventFn>(
    f: &F,
    policy: &ClassifyPolicy,
    record: &InputRecord,
) -> Result<Option<F::Output>, DeadLetterReason> {
    let admission = classify(policy, &record.meta, record.body.len())?;
    match catch_unwind(AssertUnwindSafe(|| f.apply(record))) {
        Ok(result) => result,
        Err(_payload) => {
            let stage = Stage::Worker;
            Err(match admission {
                Admission::Normal => DeadLetterReason::Panic { stage },
                Admission::Suspect { delivery_count } => DeadLetterReason::Poison {
                    stage,
                    delivery_count,
                },
            })
        }
    }
}

/// The pipeline's view of the normaliser (plan 0007 §4.1). Plan 0006's dispatch change touches
/// only the `Registry` impl.
pub trait Normalise: Send + Sync {
    /// Normalise one structured-mode `CloudEvent` body that the transport routed as source type
    /// `routed_as` (`None` for source-built records). A body whose `sentinelsourcetype` is not
    /// `routed_as` must be refused before any normaliser runs
    /// ([`NormaliseError::SourceTypeMismatch`]).
    fn normalise(&self, body: &[u8], routed_as: Option<&str>) -> Result<OcsfEvent, NormaliseError>;
}

impl Normalise for Registry {
    fn normalise(&self, body: &[u8], routed_as: Option<&str>) -> Result<OcsfEvent, NormaliseError> {
        self.normalise_slice_routed(body, routed_as)
    }
}

/// The P1 per-event function: normalise, and pass every event on. Fingerprinting (P2) narrows
/// the output to events with hits.
#[derive(Debug)]
pub struct NormaliseStage<N>(pub N);

impl<N: Normalise + 'static> EventFn for NormaliseStage<N> {
    type Output = OcsfEvent;

    fn apply(&self, record: &InputRecord) -> Result<Option<OcsfEvent>, DeadLetterReason> {
        self.0
            .normalise(&record.body, record.meta.routed_source_type())
            .map(Some)
            .map_err(DeadLetterReason::Normalise)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dead_letter::DeadLetterKind;
    use crate::record::RecordMeta;

    const RAW: &str = "siem/incoming/synthetic/scenarios/ws-to-dc-credential-theft/raw.ndjson";

    fn policy() -> ClassifyPolicy {
        ClassifyPolicy::bus("ct", "raw.", 1 << 20, 5)
    }

    fn record(body: &[u8], delivery_count: Option<u32>) -> InputRecord {
        // Every reference record is Sysmon or Windows Security; the routing key is set per test.
        InputRecord::new(body.to_vec()).with_meta(RecordMeta {
            routing_key: Some(format!("raw.{}", source_type_of(body))),
            udm_version: Some("2".to_owned()),
            content_type: Some("ct".to_owned()),
            delivery_count,
            redelivered: delivery_count.is_some(),
        })
    }

    fn dead_kind<O>(outcome: RecordOutcome<O>) -> Option<DeadLetterKind> {
        match outcome {
            RecordOutcome::DeadLetter(d) => Some(d.kind()),
            _ => None,
        }
    }

    #[test]
    fn classification_failures_never_reach_the_function() {
        let f = |_: &InputRecord| -> Result<Option<()>, DeadLetterReason> {
            unreachable!("classify must reject first")
        };
        let mut r = record(b"{}", None);
        r.meta.udm_version = None;
        assert_eq!(
            dead_kind(process_record(&f, &policy(), r)),
            Some(DeadLetterKind::UnsupportedVersion)
        );
    }

    #[test]
    fn a_panic_is_internal_error_and_drops_the_payload() {
        let f = |r: &InputRecord| -> Result<Option<()>, DeadLetterReason> {
            panic!("boom {}", String::from_utf8_lossy(&r.body))
        };
        let outcome = process_record(&f, &policy(), record(b"MARKER", None));
        let RecordOutcome::DeadLetter(d) = outcome else {
            panic!("expected a dead letter");
        };
        assert_eq!(d.kind(), DeadLetterKind::InternalError);
        assert_eq!(d.reason.text(), "internal_error: panic in the worker stage");
        assert_eq!(
            d.record.body, b"MARKER",
            "the original body is kept for the DLX"
        );
        assert!(!format!("{d:?}").contains("MARKER"));
    }

    #[test]
    fn a_panic_on_the_last_delivery_is_poison() {
        let f = |_: &InputRecord| -> Result<Option<()>, DeadLetterReason> { panic!("boom") };
        let outcome = process_record(&f, &policy(), record(b"{}", Some(4)));
        assert_eq!(dead_kind(outcome), Some(DeadLetterKind::Poison));
        // A suspect record that succeeds continues normally.
        let ok = |_: &InputRecord| -> Result<Option<u8>, DeadLetterReason> { Ok(Some(1)) };
        assert!(matches!(
            process_record(&ok, &policy(), record(b"{}", Some(4))),
            RecordOutcome::Output(1)
        ));
    }

    /// The record's `sentinelsourcetype`, or `sysmon` when the body is not a record.
    fn source_type_of(body: &[u8]) -> String {
        serde_json::from_slice::<serde_json::Value>(body)
            .ok()
            .and_then(|v| v["sentinelsourcetype"].as_str().map(str::to_owned))
            .unwrap_or_else(|| "sysmon".to_owned())
    }

    /// H2 (5): a body whose source type is not the one it was routed as is malformed, before
    /// the normaliser runs.
    #[test]
    fn normalise_stage_checks_the_routed_source_type() {
        struct Routed;
        impl Normalise for Routed {
            fn normalise(
                &self,
                body: &[u8],
                routed_as: Option<&str>,
            ) -> Result<OcsfEvent, NormaliseError> {
                Registry::with_defaults().normalise_slice_routed(body, routed_as)
            }
        }
        let text = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../..")
                .join(RAW),
        )
        .unwrap();
        let line = text.lines().next().unwrap().as_bytes();
        let mut r = record(line, None);
        assert!(matches!(
            process_record(&NormaliseStage(Routed), &policy(), r.clone()),
            RecordOutcome::Output(_)
        ));
        let other = if source_type_of(line) == "sysmon" {
            "windows-security"
        } else {
            "sysmon"
        };
        r.meta.routing_key = Some(format!("raw.{other}"));
        let outcome = process_record(&NormaliseStage(Routed), &policy(), r);
        let RecordOutcome::DeadLetter(d) = outcome else {
            panic!("expected a dead letter");
        };
        assert_eq!(d.kind(), DeadLetterKind::Malformed);
        assert_eq!(
            d.reason.text(),
            "malformed: routing key does not match source type"
        );
    }

    #[test]
    fn normalise_stage_maps_the_registry() {
        let text = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../..")
                .join(RAW),
        )
        .unwrap();
        let stage = NormaliseStage(Registry::with_defaults());
        for line in text.lines() {
            let outcome = process_record(&stage, &policy(), record(line.as_bytes(), None));
            assert!(matches!(outcome, RecordOutcome::Output(_)), "{outcome:?}");
        }
        let outcome = process_record(&stage, &policy(), record(b"{not json", None));
        assert_eq!(dead_kind(outcome), Some(DeadLetterKind::Malformed));
    }

    #[test]
    fn a_panicking_normaliser_is_internal_error() {
        struct Panics;
        impl Normalise for Panics {
            fn normalise(&self, _: &[u8], _: Option<&str>) -> Result<OcsfEvent, NormaliseError> {
                panic!("normaliser bug")
            }
        }
        let outcome = process_record(&NormaliseStage(Panics), &policy(), record(b"{}", None));
        assert_eq!(dead_kind(outcome), Some(DeadLetterKind::InternalError));
    }
}
