//! Source timestamps to the canonical UTC form.
//!
//! Every time Sentinel writes is UTC (`time` in epoch milliseconds, `time_dt` in RFC 3339 with `Z`).
//! Sources disagree: Winlogbeat writes `Z`, an offset is legal RFC 3339, `pgaudit` writes a zone
//! name, and the Microsoft 365 audit log writes no zone at all (its documentation says UTC). Each
//! normaliser hands its source's timestamp to [`source_time`] with that source's documented rule
//! for a missing zone, and gets a canonical UTC [`Timestamp`] back. A missing zone is never
//! guessed: unless the source documents one, the record is dead-lettered.

use chrono::{DateTime, NaiveDateTime, SecondsFormat, Utc};
use sentinel_core::udm::Timestamp;

use crate::error::FieldProblem;

/// What a source's documentation says a timestamp without a zone means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NaiveZone {
    /// No documented zone: a timestamp without one is malformed.
    Reject,
    /// The source documents zone-less timestamps as UTC (e.g. the M365 `CreationTime`).
    Utc,
}

/// Zone names accepted after a space, as the `log_timezone = 'UTC'` writes them.
const UTC_NAMES: [&str; 2] = [" UTC", " GMT"];
const NAIVE_FORMATS: [&str; 2] = ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%d %H:%M:%S%.f"];

/// Parse a source timestamp and convert it to UTC.
///
/// - Already canonical (`2026-12-01T09:00:00.000Z`): returned unchanged, text included.
/// - RFC 3339 with an offset (`2026-12-01T20:00:00+11:00`): converted to UTC.
/// - A UTC zone name (`2026-12-01 09:00:00.000 UTC`): read as UTC.
/// - No zone (`2026-12-01T09:00:00`): UTC if `naive` says so, otherwise [`FieldProblem::NoTimeZone`].
///
/// Converted text has millisecond precision. Errors never carry the input.
pub fn source_time(text: &str, naive: NaiveZone) -> Result<Timestamp, FieldProblem> {
    if let Ok(canonical) = Timestamp::try_from(text) {
        return Ok(canonical);
    }
    let instant = if let Ok(parsed) = DateTime::parse_from_rfc3339(text) {
        parsed.with_timezone(&Utc)
    } else if let Some(local) = UTC_NAMES.iter().find_map(|name| text.strip_suffix(name)) {
        naive_datetime(local)
            .ok_or(FieldProblem::NotTimestamp)?
            .and_utc()
    } else {
        let local = naive_datetime(text).ok_or(FieldProblem::NotTimestamp)?;
        match naive {
            NaiveZone::Utc => local.and_utc(),
            NaiveZone::Reject => return Err(FieldProblem::NoTimeZone),
        }
    };
    Timestamp::try_from(instant.to_rfc3339_opts(SecondsFormat::Millis, true))
        .map_err(|_| FieldProblem::NotTimestamp)
}

fn naive_datetime(text: &str) -> Option<NaiveDateTime> {
    NAIVE_FORMATS
        .iter()
        .find_map(|format| NaiveDateTime::parse_from_str(text, format).ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn utc(text: &str, naive: NaiveZone) -> Result<String, FieldProblem> {
        source_time(text, naive).map(|t| t.as_str().to_owned())
    }

    #[test]
    fn canonical_text_is_kept_verbatim() {
        for text in ["2026-12-01T09:00:00Z", "2026-12-01T09:00:00.123456Z"] {
            assert_eq!(utc(text, NaiveZone::Reject).as_deref(), Ok(text));
        }
    }

    #[test]
    fn offsets_are_converted_to_utc() {
        let cases = [
            ("2026-12-01T20:00:00+11:00", "2026-12-01T09:00:00.000Z"),
            ("2026-12-01T04:00:00.250-05:00", "2026-12-01T09:00:00.250Z"),
            ("2026-12-01T09:00:00+00:00", "2026-12-01T09:00:00.000Z"),
            // Across midnight and a year boundary.
            ("2027-01-01T08:30:00+11:00", "2026-12-31T21:30:00.000Z"),
            // Lower-case designators are legal RFC 3339.
            ("2026-12-01t09:00:00z", "2026-12-01T09:00:00.000Z"),
        ];
        for (given, expected) in cases {
            assert_eq!(
                utc(given, NaiveZone::Reject).as_deref(),
                Ok(expected),
                "{given}"
            );
        }
    }

    #[test]
    fn utc_zone_names_are_read_as_utc() {
        assert_eq!(
            utc("2026-12-01 09:00:00.123 UTC", NaiveZone::Reject).as_deref(),
            Ok("2026-12-01T09:00:00.123Z")
        );
        assert_eq!(
            utc("2026-12-01 09:00:00 GMT", NaiveZone::Reject).as_deref(),
            Ok("2026-12-01T09:00:00.000Z")
        );
    }

    #[test]
    fn a_missing_zone_follows_the_source_rule() {
        assert_eq!(
            utc("2026-12-01T09:00:00", NaiveZone::Reject),
            Err(FieldProblem::NoTimeZone)
        );
        assert_eq!(
            utc("2026-12-01T09:00:00.1234567", NaiveZone::Utc).as_deref(),
            Ok("2026-12-01T09:00:00.123Z")
        );
    }

    #[test]
    fn garbage_is_not_a_timestamp() {
        for text in [
            "",
            "yesterday",
            "2026-13-01T09:00:00Z",
            "2026-12-01 09:00 AEDT",
            "1733043600",
        ] {
            assert_eq!(
                utc(text, NaiveZone::Utc),
                Err(FieldProblem::NotTimestamp),
                "{text}"
            );
        }
    }

    proptest! {
        /// Any offset of the same instant normalises to the same UTC time.
        #[test]
        fn every_offset_of_an_instant_agrees(seconds in 0i64..4_102_444_800, minutes in -840i32..=840) {
            let instant = DateTime::from_timestamp(seconds, 0).unwrap();
            let zone = chrono::FixedOffset::east_opt(minutes * 60).unwrap();
            let text = instant.with_timezone(&zone).to_rfc3339_opts(SecondsFormat::Secs, false);
            let parsed = source_time(&text, NaiveZone::Reject).unwrap();
            prop_assert_eq!(parsed.instant(), instant);
            prop_assert!(parsed.as_str().ends_with('Z'));
        }

        /// Arbitrary text never panics.
        #[test]
        fn never_panics(text in ".{0,64}") {
            let _ = source_time(&text, NaiveZone::Utc);
        }
    }
}
