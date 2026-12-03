//! Entities: the registry that OCSF observables resolve to (ADR 0006).

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::{EntityId, NonEmptyString, UdmVersion};

/// What kind of thing an [`Entity`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum EntityType {
    Host,
    User,
    Process,
    File,
    Ip,
    Domain,
    Url,
    EmailAddress,
    CloudResource,
    RegistryKey,
    Service,
}

impl EntityType {
    /// The wire name, as used in deterministic ID names (`entity:<type>:<key>`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::User => "user",
            Self::Process => "process",
            Self::File => "file",
            Self::Ip => "ip",
            Self::Domain => "domain",
            Self::Url => "url",
            Self::EmailAddress => "email_address",
            Self::CloudResource => "cloud_resource",
            Self::RegistryKey => "registry_key",
            Self::Service => "service",
        }
    }

    /// The OCSF observable `(type_id, type)` the normaliser uses for this entity type, where
    /// the reference scenario pins one (`scripts/synthetic/reference_scenario.py`).
    #[must_use]
    pub const fn observable_type(self) -> Option<(i64, &'static str)> {
        match self {
            Self::Host => Some((1, "Hostname")),
            Self::Ip => Some((2, "IP Address")),
            Self::User => Some((4, "User Name")),
            Self::File => Some((8, "Hash")),
            Self::Service => Some((10, "Resource UID")),
            Self::Process => Some((25, "Process")),
            Self::Domain
            | Self::Url
            | Self::EmailAddress
            | Self::CloudResource
            | Self::RegistryKey => None,
        }
    }
}

/// Asset tier. `tier0` = identity/control plane (DCs, IdP, PKI); `tier3` = least critical.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Criticality {
    Tier0,
    Tier1,
    Tier2,
    Tier3,
    Unknown,
}

/// A registry entry. Its ID is UUIDv5 of `entity:<type>:<normalised key>`; an OCSF observable
/// resolves to it when the observable's `type_id` is [`Self::observable_type_id`] and its
/// `value` is [`Self::key`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entity {
    pub id: EntityId,
    pub udm_version: UdmVersion,
    #[serde(rename = "type")]
    pub entity_type: EntityType,
    /// Normalised natural key; see [`super::ids::normalise_key`].
    pub key: NonEmptyString,
    pub observable_type_id: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub criticality: Option<Criticality>,
    /// Type-specific detail (enrichment from the inventory).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attributes: Option<Map<String, Value>>,
}
