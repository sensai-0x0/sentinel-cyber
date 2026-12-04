//! `classify`: header and size checks on a record before any parse (plan 0007 §2.2, §4.1).
//!
//! Pure: no I/O, no clock. The wire constants (content type, delivery limit) come in through
//! [`ClassifyPolicy`] because they live in `sentinel-bus`, which depends on this crate.

use sentinel_core::udm::UDM_VERSION;

use crate::dead_letter::DeadLetterReason;
use crate::record::RecordMeta;

/// Which transport headers a source's records must carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HeaderPolicy {
    /// Bus records: `x-udm-version` must be present and current, and the content type must be
    /// exactly `content_type` (`sentinel_bus::CONTENT_TYPE`).
    Bus { content_type: &'static str },
    /// The source builds the envelope itself (OpenSearch, replay files), so there are no
    /// transport headers to check.
    SourceBuilt,
}

/// The checks [`classify`] applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClassifyPolicy {
    pub headers: HeaderPolicy,
    /// Larger bodies are [`DeadLetterReason::Oversized`] and never parsed.
    pub max_record_bytes: usize,
    /// The broker's delivery limit (`sentinel_bus::DELIVERY_LIMIT`). A record on delivery
    /// `limit − 1` or later is [`Admission::Suspect`]. `None`: the source does not redeliver.
    pub delivery_limit: Option<u32>,
}

impl ClassifyPolicy {
    /// The policy for bus records.
    #[must_use]
    pub const fn bus(
        content_type: &'static str,
        max_record_bytes: usize,
        delivery_limit: u32,
    ) -> Self {
        Self {
            headers: HeaderPolicy::Bus { content_type },
            max_record_bytes,
            delivery_limit: Some(delivery_limit),
        }
    }

    /// The policy for records whose envelope the source built.
    #[must_use]
    pub const fn source_built(max_record_bytes: usize) -> Self {
        Self {
            headers: HeaderPolicy::SourceBuilt,
            max_record_bytes,
            delivery_limit: None,
        }
    }
}

/// A record that passed [`classify`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    Normal,
    /// The last delivery before the broker dead-letters it itself. A failure is
    /// [`DeadLetterReason::Poison`], not an internal error (plan 0007 §5.3).
    Suspect {
        delivery_count: u32,
    },
}

/// Check a record's headers and size, in this order: UDM version, content type, size, delivery
/// count. Never reads the body, never echoes a header value.
pub fn classify(
    policy: &ClassifyPolicy,
    meta: &RecordMeta,
    body_len: usize,
) -> Result<Admission, DeadLetterReason> {
    if let HeaderPolicy::Bus { content_type } = policy.headers {
        match meta.udm_version.as_deref() {
            None => return Err(DeadLetterReason::MissingUdmVersion),
            Some(v) if v != UDM_VERSION => {
                return Err(DeadLetterReason::UnsupportedUdmVersion {
                    expected: UDM_VERSION,
                });
            }
            Some(_) => {}
        }
        match meta.content_type.as_deref() {
            None => return Err(DeadLetterReason::MissingContentType),
            Some(c) if c != content_type => {
                return Err(DeadLetterReason::WrongContentType {
                    expected: content_type,
                });
            }
            Some(_) => {}
        }
    }
    if body_len > policy.max_record_bytes {
        return Err(DeadLetterReason::Oversized {
            len: body_len,
            max: policy.max_record_bytes,
        });
    }
    match (policy.delivery_limit, meta.delivery_count) {
        (Some(limit), Some(count)) if count >= limit.saturating_sub(1) => Ok(Admission::Suspect {
            delivery_count: count,
        }),
        _ => Ok(Admission::Normal),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::dead_letter::DeadLetterKind;

    const CT: &str = "application/cloudevents+json; charset=utf-8";
    const BUS: ClassifyPolicy = ClassifyPolicy::bus(CT, 100, 5);

    fn good() -> RecordMeta {
        RecordMeta {
            routing_key: Some("raw.sysmon".to_owned()),
            udm_version: Some("2".to_owned()),
            content_type: Some(CT.to_owned()),
            delivery_count: None,
            redelivered: false,
        }
    }

    fn kind(policy: &ClassifyPolicy, meta: &RecordMeta, len: usize) -> Option<DeadLetterKind> {
        classify(policy, meta, len).err().map(|r| r.kind())
    }

    #[test]
    fn accepts_a_good_bus_record() {
        assert_eq!(classify(&BUS, &good(), 100).unwrap(), Admission::Normal);
    }

    #[test]
    fn udm_version_absent_or_wrong_is_unsupported_version() {
        let mut meta = good();
        meta.udm_version = None;
        assert_eq!(
            kind(&BUS, &meta, 1),
            Some(DeadLetterKind::UnsupportedVersion)
        );
        for v in ["1", "3", "", " 2", "2 "] {
            meta.udm_version = Some(v.to_owned());
            assert_eq!(
                kind(&BUS, &meta, 1),
                Some(DeadLetterKind::UnsupportedVersion),
                "{v:?}"
            );
        }
    }

    #[test]
    fn content_type_absent_or_wrong_is_malformed() {
        let mut meta = good();
        meta.content_type = None;
        assert_eq!(kind(&BUS, &meta, 1), Some(DeadLetterKind::Malformed));
        for c in ["application/json", "application/cloudevents+json", ""] {
            meta.content_type = Some(c.to_owned());
            assert_eq!(
                kind(&BUS, &meta, 1),
                Some(DeadLetterKind::Malformed),
                "{c:?}"
            );
        }
    }

    #[test]
    fn version_is_checked_before_content_type_and_size() {
        let meta = RecordMeta::default();
        assert_eq!(
            kind(&BUS, &meta, 1_000),
            Some(DeadLetterKind::UnsupportedVersion)
        );
        let mut meta = good();
        meta.content_type = None;
        assert_eq!(kind(&BUS, &meta, 1_000), Some(DeadLetterKind::Malformed));
    }

    #[test]
    fn oversized_is_checked_on_the_length_alone() {
        let err = classify(&BUS, &good(), 101).unwrap_err();
        assert_eq!(err.kind(), DeadLetterKind::Oversized);
        assert_eq!(
            err.to_string(),
            "record is 101 bytes, over the 100-byte limit"
        );
        assert_eq!(classify(&BUS, &good(), 100).unwrap(), Admission::Normal);
    }

    #[test]
    fn last_delivery_is_suspect() {
        let mut meta = good();
        for (count, expected) in [
            (None, Admission::Normal),
            (Some(0), Admission::Normal),
            (Some(3), Admission::Normal),
            (Some(4), Admission::Suspect { delivery_count: 4 }),
            (Some(9), Admission::Suspect { delivery_count: 9 }),
        ] {
            meta.delivery_count = count;
            assert_eq!(classify(&BUS, &meta, 1).unwrap(), expected, "{count:?}");
        }
    }

    #[test]
    fn source_built_records_skip_header_checks() {
        let policy = ClassifyPolicy::source_built(10);
        let meta = RecordMeta {
            delivery_count: Some(99),
            ..RecordMeta::default()
        };
        assert_eq!(classify(&policy, &meta, 10).unwrap(), Admission::Normal);
        assert_eq!(kind(&policy, &meta, 11), Some(DeadLetterKind::Oversized));
    }

    proptest! {
        /// Total over arbitrary headers: never panics, and a rejection never quotes a header.
        /// Header values start with `Zq`, which no fixed reason text contains.
        #[test]
        fn never_echoes_headers(
            version in proptest::option::of(prop_oneof!["2", "Zq[a-zA-Z0-9 ]{0,12}"]),
            content_type in proptest::option::of(prop_oneof![Just(CT.to_owned()), "Zq[a-zA-Z0-9 /;=+-]{0,40}"]),
            count in proptest::option::of(any::<u32>()),
            len in 0usize..200,
        ) {
            let meta = RecordMeta {
                routing_key: None,
                udm_version: version.clone(),
                content_type: content_type.clone(),
                delivery_count: count,
                redelivered: false,
            };
            if let Err(reason) = classify(&BUS, &meta, len) {
                let text = format!("{} {reason:?}", reason.text());
                prop_assert!(!text.contains("Zq"), "{text}");
            }
        }
    }
}
