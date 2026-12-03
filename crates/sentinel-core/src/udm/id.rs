//! Identifier newtypes: `<prefix>--<lowercase hyphenated uuid>` (UDM v2, ADR 0006).
//!
//! Sentinel IDs use short prefixes (`evt--`, `fnd--`, …); intel uses the STIX 2.1 form
//! `indicator--<uuid>`.
//!
//! Parse, don't validate: an ID with the wrong prefix or a malformed UUID cannot be
//! constructed, including through deserialisation.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize, Serializer};
use uuid::Uuid;

/// Why a string is not a valid canonical-model identifier or ATT&CK technique ID.
///
/// The offending value is deliberately not echoed: it is attacker-controlled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum IdError {
    #[error("expected `{expected}--<lowercase hyphenated uuid>`")]
    Malformed { expected: &'static str },
    #[error("expected an evidence reference (an evt--, ent--, fnd-- or indicator-- identifier)")]
    NotEvidence,
    #[error("expected an ATT&CK or ATLAS technique ID like T1003.001 or AML.T0051.001")]
    Technique,
    #[error("expected an ATT&CK or ATLAS tactic ID like TA0006 or AML.TA0005")]
    Tactic,
    #[error("expected a base technique ID without a sub-technique, like T1003 or AML.T0051")]
    BaseTechnique,
    #[error("expected a sub-technique ID like T1003.001 or AML.T0051.001")]
    SubTechnique,
    #[error("expected an ATT&CK or ATLAS mitigation ID like M1040 or AML.M0020")]
    Mitigation,
}

/// The eight kinds of identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum IdKind {
    Log,
    Event,
    Entity,
    Finding,
    Incident,
    Analysis,
    StixIndicator,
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
        Self::StixIndicator,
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
            Self::StixIndicator => "indicator",
            Self::Scenario => "scn",
        }
    }

    /// The schema `$defs` name of the object this ID identifies.
    #[must_use]
    pub const fn object_type(self) -> &'static str {
        match self {
            Self::Log => "RawRecord",
            Self::Event => "ocsf.Event",
            Self::Entity => "Entity",
            Self::Finding => "ocsf.DetectionFinding",
            Self::Incident => "IncidentBundle",
            Self::Analysis => "AnalysisNote",
            Self::StixIndicator => "stix.Indicator",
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
    /// `log--…`: a [`RawRecord`](super::RawRecord).
    LogId,
    IdKind::Log
);
udm_id!(
    /// `evt--…`: a normalised OCSF event ([`OcsfEvent`](super::OcsfEvent)), by `metadata.uid`.
    EventId,
    IdKind::Event
);
udm_id!(
    /// `ent--…`: an [`Entity`](super::Entity).
    EntityId,
    IdKind::Entity
);
udm_id!(
    /// `fnd--…`: a [`DetectionFinding`](super::DetectionFinding), by `metadata.uid`.
    FindingId,
    IdKind::Finding
);
udm_id!(
    /// `inc--…`: an [`IncidentBundle`](super::IncidentBundle) and its incident finding.
    IncidentId,
    IdKind::Incident
);
udm_id!(
    /// `ana--…`: an [`AnalysisNote`](super::AnalysisNote).
    AnalysisId,
    IdKind::Analysis
);
udm_id!(
    /// `indicator--…`: a STIX 2.1 [`Indicator`](super::Indicator).
    StixIndicatorId,
    IdKind::StixIndicator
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
    Indicator(StixIndicatorId),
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
            Some(IdKind::StixIndicator) => StixIndicatorId::try_from(value).map(Self::Indicator),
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

impl From<StixIndicatorId> for EvidenceRef {
    fn from(id: StixIndicatorId) -> Self {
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

/// The matrix family prefix: MITRE ATLAS IDs are the ATT&CK form behind `AML.`.
const ATLAS_PREFIX: &str = "AML.";

fn digits(part: &str, len: usize) -> bool {
    part.len() == len && part.bytes().all(|b| b.is_ascii_digit())
}

/// `T1234`, `T1234.567`, `AML.T0051` or `AML.T0051.001`.
fn is_technique(s: &str) -> bool {
    let s = s.strip_prefix(ATLAS_PREFIX).unwrap_or(s);
    let Some(rest) = s.strip_prefix('T') else {
        return false;
    };
    match rest.split_once('.') {
        Some((technique, sub)) => digits(technique, 4) && digits(sub, 3),
        None => digits(rest, 4),
    }
}

/// `T1234` or `AML.T0051`: a technique without a sub-technique part.
fn is_base_technique(s: &str) -> bool {
    is_technique(s) && !s.strip_prefix(ATLAS_PREFIX).unwrap_or(s).contains('.')
}

/// `T1234.567` or `AML.T0051.001`.
fn is_sub_technique(s: &str) -> bool {
    is_technique(s) && s.strip_prefix(ATLAS_PREFIX).unwrap_or(s).contains('.')
}

/// `M1234` or `AML.M0020`.
fn is_mitigation(s: &str) -> bool {
    let s = s.strip_prefix(ATLAS_PREFIX).unwrap_or(s);
    s.strip_prefix('M').is_some_and(|rest| digits(rest, 4))
}

/// `TA1234` or `AML.TA0005`.
fn is_tactic(s: &str) -> bool {
    let s = s.strip_prefix(ATLAS_PREFIX).unwrap_or(s);
    s.strip_prefix("TA").is_some_and(|rest| digits(rest, 4))
}

macro_rules! matrix_id {
    ($(#[$doc:meta])* $name:ident, $valid:path, $error:expr) => {
        $(#[$doc])*
        #[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Deserialize)]
        #[serde(try_from = "String")]
        pub struct $name(String);

        impl $name {
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }

            /// Whether this is a MITRE ATLAS (`AML.`) rather than ATT&CK ID.
            #[must_use]
            pub fn is_atlas(&self) -> bool {
                self.0.starts_with(ATLAS_PREFIX)
            }
        }

        impl TryFrom<String> for $name {
            type Error = IdError;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                if $valid(&value) {
                    Ok(Self(value))
                } else {
                    Err($error)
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

matrix_id!(
    /// A MITRE ATT&CK or ATLAS technique or sub-technique ID: `T1234`, `T1234.567`,
    /// `AML.T0051` or `AML.T0051.001`.
    TechniqueId,
    is_technique,
    IdError::Technique
);
matrix_id!(
    /// A MITRE ATT&CK or ATLAS tactic ID: `TA0006` or `AML.TA0005`.
    TacticId,
    is_tactic,
    IdError::Tactic
);
matrix_id!(
    /// OCSF `technique.uid`: a base technique without a sub-technique part, `T1003` or
    /// `AML.T0051`.
    BaseTechniqueId,
    is_base_technique,
    IdError::BaseTechnique
);
matrix_id!(
    /// OCSF `sub_technique.uid`: `T1003.001` or `AML.T0051.001`.
    SubTechniqueId,
    is_sub_technique,
    IdError::SubTechnique
);
matrix_id!(
    /// A MITRE ATT&CK or ATLAS mitigation ID: `M1040` or `AML.M0020`.
    MitigationId,
    is_mitigation,
    IdError::Mitigation
);

impl From<BaseTechniqueId> for TechniqueId {
    fn from(id: BaseTechniqueId) -> Self {
        Self(id.0)
    }
}

impl From<SubTechniqueId> for TechniqueId {
    fn from(id: SubTechniqueId) -> Self {
        Self(id.0)
    }
}

impl SubTechniqueId {
    /// The parent technique: `T1003` of `T1003.001`.
    #[must_use]
    pub fn base(&self) -> BaseTechniqueId {
        let end = self.0.rfind('.').unwrap_or(self.0.len());
        BaseTechniqueId(self.0.get(..end).unwrap_or_default().to_owned())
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
        for ok in ["T1003", "T1003.001", "AML.T0051", "AML.T0051.001"] {
            let id = TechniqueId::try_from(ok).unwrap();
            assert_eq!(id.is_atlas(), ok.starts_with("AML."), "{ok}");
        }
        for bad in [
            "T100",
            "T1003.01",
            "t1003",
            "T1003.",
            "TA0001",
            "T1003.0011",
            "T\u{ff11}\u{ff10}\u{ff10}\u{ff13}",
            "AML.T51",
            "aml.T0051",
            "XAML.T0051",
            "AML.",
            "AML.AML.T0051",
            "AMLT0051",
            "AML.TA0005",
            " T1003",
        ] {
            assert!(TechniqueId::try_from(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn tactic_ids() {
        for ok in ["TA0006", "AML.TA0005"] {
            assert!(TacticId::try_from(ok).is_ok(), "{ok}");
        }
        for bad in [
            "TA06",
            "ta0006",
            "AML.TA05",
            "aml.TA0005",
            "XAML.TA0005",
            "T0006",
            "AML.T0051",
        ] {
            assert!(TacticId::try_from(bad).is_err(), "{bad}");
        }
        assert!(serde_json::from_str::<TacticId>("\"AML.TA0005\"").is_ok());
    }

    #[test]
    fn base_sub_technique_and_mitigation_ids() {
        for ok in ["T1059", "AML.T0051"] {
            assert!(BaseTechniqueId::try_from(ok).is_ok(), "{ok}");
            assert!(SubTechniqueId::try_from(ok).is_err(), "{ok}");
        }
        for ok in ["T1059.001", "AML.T0051.001"] {
            assert!(SubTechniqueId::try_from(ok).is_ok(), "{ok}");
            assert!(BaseTechniqueId::try_from(ok).is_err(), "{ok}");
        }
        for bad in ["T59", "TA0001", "aml.T0051", "T1059.1", ""] {
            assert!(BaseTechniqueId::try_from(bad).is_err(), "{bad}");
            assert!(SubTechniqueId::try_from(bad).is_err(), "{bad}");
        }
        for ok in ["M1040", "AML.M0020"] {
            assert!(MitigationId::try_from(ok).is_ok(), "{ok}");
        }
        for bad in [
            "aml.M0020",
            "M20",
            "XAML.M0020",
            "AML.M0020.001",
            "T1040",
            "m1040",
        ] {
            assert!(MitigationId::try_from(bad).is_err(), "{bad}");
        }
        let sub = SubTechniqueId::try_from("AML.T0051.001").unwrap();
        assert_eq!(sub.base().as_str(), "AML.T0051");
        assert_eq!(TechniqueId::from(sub).as_str(), "AML.T0051.001");
    }

    #[test]
    fn stix_indicator_ids() {
        let id = "indicator--ea041832-7ba2-5fe8-bba7-e21c33a5c993";
        assert_eq!(IdKind::of(id), Some(IdKind::StixIndicator));
        let r = EvidenceRef::try_from(id.to_owned()).unwrap();
        assert!(matches!(r, EvidenceRef::Indicator(_)));
        assert!(StixIndicatorId::try_from("ind--ea041832-7ba2-5fe8-bba7-e21c33a5c993").is_err());
        assert_eq!(
            IdKind::of("ind--ea041832-7ba2-5fe8-bba7-e21c33a5c993"),
            None
        );
    }

    #[test]
    fn from_uuid_is_well_formed() {
        let id = FindingId::from_uuid(Uuid::nil());
        assert_eq!(id.as_str(), "fnd--00000000-0000-0000-0000-000000000000");
        assert!(FindingId::try_from(id.as_str()).is_ok());
    }
}
