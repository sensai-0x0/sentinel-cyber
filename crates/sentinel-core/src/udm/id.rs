//! Identifier newtypes: `<prefix>--<lowercase hyphenated uuid>`.
//!
//! Parse, don't validate: an ID with the wrong prefix or a malformed UUID cannot be
//! constructed, including through deserialisation.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize, Serializer};
use uuid::Uuid;

/// Why a string is not a valid UDM identifier or ATT&CK technique ID.
///
/// The offending value is deliberately not echoed: it is attacker-controlled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum IdError {
    #[error("expected `{expected}--<lowercase hyphenated uuid>`")]
    Malformed { expected: &'static str },
    #[error("expected an evidence reference (an evt--, ent--, fnd-- or ind-- identifier)")]
    NotEvidence,
    #[error("expected an ATT&CK technique ID like T1003 or T1003.001")]
    Technique,
}

/// The eight kinds of UDM identifier, one per top-level object type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum IdKind {
    Log,
    Event,
    Entity,
    Finding,
    Incident,
    Analysis,
    Indicator,
    Scenario,
}

impl IdKind {
    pub const ALL: [Self; 8] = [
        Self::Log,
        Self::Event,
        Self::Entity,
        Self::Finding,
        Self::Incident,
        Self::Analysis,
        Self::Indicator,
        Self::Scenario,
    ];

    /// The ID prefix, without the `--` separator.
    #[must_use]
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Log => "log",
            Self::Event => "evt",
            Self::Entity => "ent",
            Self::Finding => "fnd",
            Self::Incident => "inc",
            Self::Analysis => "ana",
            Self::Indicator => "ind",
            Self::Scenario => "scn",
        }
    }

    /// The schema `$defs` name of the object this ID identifies.
    #[must_use]
    pub const fn object_type(self) -> &'static str {
        match self {
            Self::Log => "LogEvent",
            Self::Event => "Event",
            Self::Entity => "Entity",
            Self::Finding => "Finding",
            Self::Incident => "Incident",
            Self::Analysis => "AnalysisNote",
            Self::Indicator => "Indicator",
            Self::Scenario => "Scenario",
        }
    }

    /// The kind an ID claims by its `<prefix>--`, without validating the UUID part.
    #[must_use]
    pub fn of(id: &str) -> Option<Self> {
        let (prefix, _) = id.split_once("--")?;
        Self::ALL.into_iter().find(|kind| kind.prefix() == prefix)
    }

    /// Whether `id` is exactly `<prefix>--<lowercase hyphenated uuid>` for this kind.
    #[must_use]
    pub fn is_well_formed(self, id: &str) -> bool {
        id.strip_prefix(self.prefix())
            .and_then(|rest| rest.strip_prefix("--"))
            .is_some_and(is_lowercase_hyphenated_uuid)
    }
}

fn is_lowercase_hyphenated_uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_digit() || (b'a'..=b'f').contains(&b),
        })
}

macro_rules! udm_id {
    ($(#[$doc:meta])* $name:ident, $kind:expr) => {
        $(#[$doc])*
        #[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Deserialize)]
        #[serde(try_from = "String")]
        pub struct $name(String);

        impl $name {
            pub const KIND: IdKind = $kind;

            /// Build the ID for a UUID. Always well formed.
            #[must_use]
            pub fn from_uuid(uuid: Uuid) -> Self {
                Self(format!("{}--{}", Self::KIND.prefix(), uuid.hyphenated()))
            }

            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl TryFrom<String> for $name {
            type Error = IdError;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                if Self::KIND.is_well_formed(&value) {
                    Ok(Self(value))
                } else {
                    Err(IdError::Malformed {
                        expected: Self::KIND.prefix(),
                    })
                }
            }
        }

        impl TryFrom<&str> for $name {
            type Error = IdError;

            fn try_from(value: &str) -> Result<Self, Self::Error> {
                Self::try_from(value.to_owned())
            }
        }

        impl FromStr for $name {
            type Err = IdError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::try_from(s)
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl From<$name> for String {
            fn from(id: $name) -> Self {
                id.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_tuple(stringify!($name)).field(&self.0).finish()
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&self.0)
            }
        }
    };
}

udm_id!(
    /// `log--…`: a raw [`LogEvent`](super::LogEvent).
    LogId,
    IdKind::Log
);
udm_id!(
    /// `evt--…`: a normalised [`Event`](super::Event).
    EventId,
    IdKind::Event
);
udm_id!(
    /// `ent--…`: an [`Entity`](super::Entity).
    EntityId,
    IdKind::Entity
);
udm_id!(
    /// `fnd--…`: a [`Finding`](super::Finding).
    FindingId,
    IdKind::Finding
);
udm_id!(
    /// `inc--…`: an [`Incident`](super::Incident).
    IncidentId,
    IdKind::Incident
);
udm_id!(
    /// `ana--…`: an [`AnalysisNote`](super::AnalysisNote).
    AnalysisId,
    IdKind::Analysis
);
udm_id!(
    /// `ind--…`: an [`Indicator`](super::Indicator).
    IndicatorId,
    IdKind::Indicator
);
udm_id!(
    /// `scn--…`: a [`Scenario`](super::Scenario).
    ScenarioId,
    IdKind::Scenario
);

/// Anything an analysis claim may cite as evidence.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Deserialize)]
#[serde(try_from = "String")]
pub enum EvidenceRef {
    Event(EventId),
    Entity(EntityId),
    Finding(FindingId),
    Indicator(IndicatorId),
}

impl EvidenceRef {
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Event(id) => id.as_str(),
            Self::Entity(id) => id.as_str(),
            Self::Finding(id) => id.as_str(),
            Self::Indicator(id) => id.as_str(),
        }
    }
}

impl TryFrom<String> for EvidenceRef {
    type Error = IdError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match IdKind::of(&value) {
            Some(IdKind::Event) => EventId::try_from(value).map(Self::Event),
            Some(IdKind::Entity) => EntityId::try_from(value).map(Self::Entity),
            Some(IdKind::Finding) => FindingId::try_from(value).map(Self::Finding),
            Some(IdKind::Indicator) => IndicatorId::try_from(value).map(Self::Indicator),
            _ => Err(IdError::NotEvidence),
        }
    }
}

impl From<EventId> for EvidenceRef {
    fn from(id: EventId) -> Self {
        Self::Event(id)
    }
}

impl From<EntityId> for EvidenceRef {
    fn from(id: EntityId) -> Self {
        Self::Entity(id)
    }
}

impl From<FindingId> for EvidenceRef {
    fn from(id: FindingId) -> Self {
        Self::Finding(id)
    }
}

impl From<IndicatorId> for EvidenceRef {
    fn from(id: IndicatorId) -> Self {
        Self::Indicator(id)
    }
}

impl fmt::Display for EvidenceRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for EvidenceRef {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// A MITRE ATT&CK technique or sub-technique ID: `T1234` or `T1234.567`.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Deserialize)]
#[serde(try_from = "String")]
pub struct TechniqueId(String);

impl TechniqueId {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn is_valid(s: &str) -> bool {
        let Some(rest) = s.strip_prefix('T') else {
            return false;
        };
        let (technique, sub) = match rest.split_once('.') {
            Some((technique, sub)) => (technique, Some(sub)),
            None => (rest, None),
        };
        let digits =
            |part: &str, len: usize| part.len() == len && part.bytes().all(|b| b.is_ascii_digit());
        digits(technique, 4) && sub.is_none_or(|sub| digits(sub, 3))
    }
}

impl TryFrom<String> for TechniqueId {
    type Error = IdError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if Self::is_valid(&value) {
            Ok(Self(value))
        } else {
            Err(IdError::Technique)
        }
    }
}

impl TryFrom<&str> for TechniqueId {
    type Error = IdError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from(value.to_owned())
    }
}

impl FromStr for TechniqueId {
    type Err = IdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_from(s)
    }
}

impl fmt::Display for TechniqueId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for TechniqueId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("TechniqueId").field(&self.0).finish()
    }
}

impl Serialize for TechniqueId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EVT: &str = "evt--9e321644-213a-567a-b8af-4a0736790246";

    #[test]
    fn accepts_well_formed_ids() {
        let id: EventId = EVT.parse().unwrap();
        assert_eq!(id.as_str(), EVT);
        assert_eq!(IdKind::of(EVT), Some(IdKind::Event));
    }

    #[test]
    fn rejects_wrong_prefix_case_and_shape() {
        for bad in [
            "ent--9e321644-213a-567a-b8af-4a0736790246",
            "evt--9E321644-213A-567A-B8AF-4A0736790246",
            "evt-9e321644-213a-567a-b8af-4a0736790246",
            "evt--9e321644213a567ab8af4a0736790246",
            "evt--9e321644-213a-567a-b8af-4a0736790246 ",
            "evt--{9e321644-213a-567a-b8af-4a0736790246}",
            "",
        ] {
            assert!(EventId::try_from(bad).is_err(), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn deserialisation_validates() {
        assert!(serde_json::from_str::<EventId>(&format!("\"{EVT}\"")).is_ok());
        assert!(serde_json::from_str::<EventId>("\"evt--nope\"").is_err());
    }

    #[test]
    fn evidence_ref_dispatches_on_prefix() {
        let r = EvidenceRef::try_from(EVT.to_owned()).unwrap();
        assert!(matches!(r, EvidenceRef::Event(_)));
        assert_eq!(serde_json::to_value(&r).unwrap(), EVT);
        let inc = "inc--61353a6a-ee30-5717-8af6-1d1bc7bc7e72".to_owned();
        assert_eq!(EvidenceRef::try_from(inc), Err(IdError::NotEvidence));
    }

    #[test]
    fn technique_ids() {
        for ok in ["T1003", "T1003.001"] {
            assert!(TechniqueId::try_from(ok).is_ok(), "{ok}");
        }
        for bad in [
            "T100",
            "T1003.01",
            "t1003",
            "T1003.",
            "TA0001",
            "T1003.0011",
            "T１００３",
        ] {
            assert!(TechniqueId::try_from(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn from_uuid_is_well_formed() {
        let id = FindingId::from_uuid(Uuid::nil());
        assert_eq!(id.as_str(), "fnd--00000000-0000-0000-0000-000000000000");
        assert!(FindingId::try_from(id.as_str()).is_ok());
    }
}
