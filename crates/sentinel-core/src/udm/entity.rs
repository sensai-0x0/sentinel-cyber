//! Entities: hosts, users, processes, files, addresses… with deterministic IDs.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::{EntityId, Timestamp, UdmVersion};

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
}

/// The part an entity plays in an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum EntityRole {
    Actor,
    Target,
    Source,
    Destination,
    Host,
    Process,
    ParentProcess,
    File,
    Related,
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

/// A thing that events involve. Its ID is UUIDv5 of `entity:<type>:<normalised key>`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entity {
    pub id: EntityId,
    pub udm_version: UdmVersion,
    #[serde(rename = "type")]
    pub entity_type: EntityType,
    /// Normalised natural key; see [`super::ids::normalise_key`].
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub criticality: Option<Criticality>,
    /// Type-specific detail, ECS-shaped where possible.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attributes: Option<Map<String, Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_seen: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<Timestamp>,
}

/// A reference from an event to an entity, with the entity's role.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntityLink {
    #[serde(rename = "ref")]
    pub entity: EntityId,
    pub role: EntityRole,
}
