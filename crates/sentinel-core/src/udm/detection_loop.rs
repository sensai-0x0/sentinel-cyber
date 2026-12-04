//! The detection loops (ADR 0010): the time horizon a component serves.
//!
//! A *stage* (S0–S3, ADR 0008) is a compute tier, chosen by cost. A *loop* is a feedback cycle,
//! named by its horizon and by what it may change. One loop uses several stages, and stage S2
//! serves two loops.

use std::fmt;

use serde::de::{self, Deserializer};
use serde::{Deserialize, Serialize};

/// The loop a component serves. Wire values are `"inner"`, `"middle"` and `"outer"`, equal to the
/// schema's `DetectionLoop` enum and to Python `sentinel_udm.DetectionLoop`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum DetectionLoop {
    /// Per event, microseconds to seconds: stages S0, S1, and S2 on new incidents. May create
    /// incidents, set severity and forward High and Critical.
    Inner,
    /// The recent past, minutes to hours: correlation state (late members, merge, rollover) and
    /// S2 chain reasoning. May add members and evidence and raise severity.
    Middle,
    /// Hours to days: S3 learning and intel feedback. Only proposes fingerprints, models and
    /// intel, each through its gate.
    Outer,
}

impl DetectionLoop {
    /// Every loop, innermost first (the schema's order).
    pub const ALL: [Self; 3] = [Self::Inner, Self::Middle, Self::Outer];

    /// The wire value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Inner => "inner",
            Self::Middle => "middle",
            Self::Outer => "outer",
        }
    }

    /// Whether this loop may write an [`super::AnalysisNote`] on an incident. The outer loop never
    /// does: it proposes changes through gates instead (ADR 0010).
    #[must_use]
    pub const fn may_annotate_incidents(self) -> bool {
        matches!(self, Self::Inner | Self::Middle)
    }
}

impl fmt::Display for DetectionLoop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Deserialise an optional note loop, refusing a loop that may not annotate incidents (the schema
/// limits `AnalysisNote.detection_loop` to `inner` and `middle`).
pub(super) fn deserialize_note_loop<'de, D>(
    deserializer: D,
) -> Result<Option<DetectionLoop>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = DetectionLoop::deserialize(deserializer)?;
    if value.may_annotate_incidents() {
        Ok(Some(value))
    } else {
        Err(de::Error::custom(format_args!(
            "the {value} loop never annotates an incident (ADR 0010)"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::DetectionLoop;

    #[test]
    fn wire_values_are_lowercase_names() {
        let names: Vec<&str> = DetectionLoop::ALL.iter().map(|l| l.as_str()).collect();
        assert_eq!(names, ["inner", "middle", "outer"]);
    }

    #[test]
    fn loops_order_from_inner_to_outer() {
        assert!(DetectionLoop::Inner < DetectionLoop::Middle);
        assert!(DetectionLoop::Middle < DetectionLoop::Outer);
    }

    #[test]
    fn an_unknown_loop_is_refused() {
        for bad in ["Inner", "fast", "Outer ", ""] {
            let parsed = serde_json::from_value::<DetectionLoop>(serde_json::json!(bad));
            assert!(parsed.is_err(), "accepted {bad:?}");
        }
    }
}
