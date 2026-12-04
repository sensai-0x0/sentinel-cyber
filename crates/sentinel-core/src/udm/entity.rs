//! Entities: the registry that OCSF observables resolve to (ADR 0006).

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::ocsf::Observable;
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
    /// Every entity type, in the schema's `EntityType` enum order.
    pub const ALL: [Self; 11] = [
        Self::Host,
        Self::User,
        Self::Process,
        Self::File,
        Self::Ip,
        Self::Domain,
        Self::Url,
        Self::EmailAddress,
        Self::CloudResource,
        Self::RegistryKey,
        Self::Service,
    ];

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

    /// The OCSF observable `(type_id, type)` the normaliser uses for this entity type: its row
    /// in [`OBSERVABLE_TYPES`]. `None` for an entity type with no row yet (`email_address`,
    /// `registry_key`).
    #[must_use]
    pub fn observable_type(self) -> Option<(i64, &'static str)> {
        OBSERVABLE_TYPES
            .iter()
            .find(|row| row.entity_type == self)
            .map(|row| (row.type_id, row.caption))
    }
}

/// One row of `schemas/udm/v2/entity-observable-types.json` (ADR 0012 §1, §3, §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObservableTypeRow {
    pub entity_type: EntityType,
    /// OCSF 1.10.0 observable `type_id`.
    pub type_id: i64,
    /// Its OCSF caption, written as the observable's `type`.
    pub caption: &'static str,
    /// The observable names (attribute paths, verbatim from the data-model v1 mappings) that
    /// select this entity type. Listed only where entity types share `type_id`; empty otherwise.
    pub names: &'static [&'static str],
}

/// The observable type of each entity type: the Rust copy of
/// `schemas/udm/v2/entity-observable-types.json`. `tests/udm_contract.rs` fails when only one
/// side changes; a change goes through `/contract-change`.
pub const OBSERVABLE_TYPES: [ObservableTypeRow; 9] = [
    ObservableTypeRow {
        entity_type: EntityType::Host,
        type_id: 1,
        caption: "Hostname",
        names: &["device.hostname", "dst_endpoint.hostname"],
    },
    ObservableTypeRow {
        entity_type: EntityType::Domain,
        type_id: 1,
        caption: "Hostname",
        names: &["query.hostname", "http_request.url.hostname"],
    },
    ObservableTypeRow {
        entity_type: EntityType::Ip,
        type_id: 2,
        caption: "IP Address",
        names: &[],
    },
    ObservableTypeRow {
        entity_type: EntityType::User,
        type_id: 4,
        caption: "User Name",
        names: &[],
    },
    ObservableTypeRow {
        entity_type: EntityType::Url,
        type_id: 6,
        caption: "URL String",
        names: &[],
    },
    ObservableTypeRow {
        entity_type: EntityType::File,
        type_id: 8,
        caption: "Hash",
        names: &[],
    },
    ObservableTypeRow {
        entity_type: EntityType::Service,
        type_id: 10,
        caption: "Resource UID",
        names: &["win_service.name"],
    },
    ObservableTypeRow {
        entity_type: EntityType::CloudResource,
        type_id: 10,
        caption: "Resource UID",
        names: &["resources[0].uid"],
    },
    ObservableTypeRow {
        entity_type: EntityType::Process,
        type_id: 25,
        caption: "Process",
        names: &[],
    },
];

/// The entity type an OCSF observable stands for, from its `name` and `type_id` (ADR 0012 §4):
/// 1. take the rows whose `type_id` it is;
/// 2. exactly one: that entity type, and `name` is not read;
/// 3. several: the one whose `names` contains `name` (exact match);
/// 4. otherwise `None`.
///
/// `name` is attacker-controlled event content: it is only compared, never echoed.
#[must_use]
pub fn entity_type_of_observable(name: &str, type_id: i64) -> Option<EntityType> {
    let mut rows = OBSERVABLE_TYPES.iter().filter(|row| row.type_id == type_id);
    let first = rows.next()?;
    if rows.clone().next().is_none() {
        return Some(first.entity_type);
    }
    std::iter::once(first)
        .chain(rows)
        .find(|row| row.names.contains(&name))
        .map(|row| row.entity_type)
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

/// What an event observable resolves on, and an entity is found by (ADR 0012 §4): the entity
/// type, the OCSF observable `type_id` and the key.
pub type ResolutionKey<'a> = (EntityType, i64, &'a str);

impl Observable {
    /// Its entity type, derived from (`name`, `type_id`) by [`entity_type_of_observable`].
    #[must_use]
    pub fn entity_type(&self) -> Option<EntityType> {
        entity_type_of_observable(self.name.as_str(), self.type_id)
    }

    /// The [`Entity::resolution_key`] this observable resolves to: its derived entity type,
    /// its `type_id` and its `value`. `None` when no entity type derives: it resolves to
    /// nothing.
    #[must_use]
    pub fn resolution_key(&self) -> Option<ResolutionKey<'_>> {
        self.entity_type()
            .map(|t| (t, self.type_id, self.value.as_str()))
    }
}

/// A registry entry. Its ID is UUIDv5 of `entity:<type>:<normalised key>`; an OCSF observable
/// resolves to it when the two [`ResolutionKey`]s are equal (ADR 0012 §4): the observable's
/// entity type, derived from (`name`, `type_id`), is [`Self::entity_type`], its `type_id` is
/// [`Self::observable_type_id`] and its `value` is [`Self::key`].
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

impl Entity {
    /// What an event observable must match to resolve to this entity: (`type`,
    /// `observable_type_id`, `key`). See [`Observable::resolution_key`].
    #[must_use]
    pub fn resolution_key(&self) -> ResolutionKey<'_> {
        (self.entity_type, self.observable_type_id, self.key.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_hostname_derives_domain() {
        assert_eq!(
            entity_type_of_observable("query.hostname", 1),
            Some(EntityType::Domain)
        );
        assert_eq!(
            entity_type_of_observable("http_request.url.hostname", 1),
            Some(EntityType::Domain)
        );
    }

    #[test]
    fn device_hostname_derives_host() {
        assert_eq!(
            entity_type_of_observable("device.hostname", 1),
            Some(EntityType::Host)
        );
        assert_eq!(
            entity_type_of_observable("dst_endpoint.hostname", 1),
            Some(EntityType::Host)
        );
    }

    #[test]
    fn resources_uid_derives_cloud_resource() {
        assert_eq!(
            entity_type_of_observable("resources[0].uid", 10),
            Some(EntityType::CloudResource)
        );
        assert_eq!(
            entity_type_of_observable("win_service.name", 10),
            Some(EntityType::Service)
        );
    }

    fn observable(name: &str, type_id: i64, value: &str) -> Observable {
        serde_json::from_value(
            serde_json::json!({"name": name, "type_id": type_id, "value": value}),
        )
        .unwrap()
    }

    #[test]
    fn observable_and_entity_resolution_keys_meet_on_the_derived_type() {
        let query = observable("query.hostname", 1, "a.example");
        assert_eq!(
            query.resolution_key(),
            Some((EntityType::Domain, 1, "a.example"))
        );
        let entity: Entity = serde_json::from_value(serde_json::json!({
            "id": super::super::ids::entity_id(EntityType::Domain, "a.example"),
            "udm_version": "2",
            "type": "domain",
            "key": "a.example",
            "observable_type_id": 1,
        }))
        .unwrap();
        assert_eq!(query.resolution_key(), Some(entity.resolution_key()));
        // A single-row type_id ignores the name; a shared one with an unlisted name derives none.
        assert_eq!(
            observable("anything", 2, "192.0.2.1").resolution_key(),
            Some((EntityType::Ip, 2, "192.0.2.1"))
        );
        assert_eq!(
            observable("src_endpoint.hostname", 1, "a.example").resolution_key(),
            None
        );
        assert_eq!(observable("x", 99, "v").entity_type(), None);
    }

    #[test]
    fn unlisted_name_on_a_shared_type_derives_none() {
        assert_eq!(entity_type_of_observable("src_endpoint.hostname", 1), None);
        assert_eq!(entity_type_of_observable("", 1), None);
        // The old example name: not in the table, so nothing derives from it.
        assert_eq!(entity_type_of_observable("resources.uid", 10), None);
        // Exact match only: no case folding, no trimming, no prefix match.
        assert_eq!(entity_type_of_observable("Query.Hostname", 1), None);
        assert_eq!(entity_type_of_observable("query.hostname ", 1), None);
        assert_eq!(entity_type_of_observable("query", 1), None);
    }

    #[test]
    fn an_unshared_type_derives_its_entity_without_reading_the_name() {
        for (type_id, expected) in [
            (2, EntityType::Ip),
            (4, EntityType::User),
            (6, EntityType::Url),
            (8, EntityType::File),
            (25, EntityType::Process),
        ] {
            assert_eq!(
                entity_type_of_observable("anything", type_id),
                Some(expected)
            );
            assert_eq!(entity_type_of_observable("", type_id), Some(expected));
        }
    }

    #[test]
    fn a_type_no_entity_uses_derives_none() {
        for type_id in [0, 3, 5, 7, 20, 21, 23, 99, -1, i64::MAX] {
            assert_eq!(entity_type_of_observable("query.hostname", type_id), None);
        }
    }

    #[test]
    fn observable_type_follows_the_table() {
        assert_eq!(EntityType::Domain.observable_type(), Some((1, "Hostname")));
        assert_eq!(EntityType::Url.observable_type(), Some((6, "URL String")));
        assert_eq!(
            EntityType::CloudResource.observable_type(),
            Some((10, "Resource UID"))
        );
        assert_eq!(EntityType::Host.observable_type(), Some((1, "Hostname")));
        assert_eq!(
            EntityType::Service.observable_type(),
            Some((10, "Resource UID"))
        );
        assert_eq!(EntityType::EmailAddress.observable_type(), None);
        assert_eq!(EntityType::RegistryKey.observable_type(), None);
    }

    #[test]
    fn table_is_well_formed() {
        for (i, row) in OBSERVABLE_TYPES.iter().enumerate() {
            assert!(
                OBSERVABLE_TYPES[..i]
                    .iter()
                    .all(|r| r.entity_type != row.entity_type),
                "{:?} has two rows",
                row.entity_type
            );
            let sharers: Vec<&ObservableTypeRow> = OBSERVABLE_TYPES
                .iter()
                .filter(|r| r.type_id == row.type_id)
                .collect();
            // Names exactly where the type_id is shared, and one caption per type_id.
            assert_eq!(
                sharers.len() > 1,
                !row.names.is_empty(),
                "{:?}: names must be listed exactly when type_id {} is shared",
                row.entity_type,
                row.type_id
            );
            assert!(sharers.iter().all(|r| r.caption == row.caption));
            // Names are disjoint between the entity types that share a type_id.
            for other in sharers.iter().filter(|r| r.entity_type != row.entity_type) {
                assert!(
                    row.names.iter().all(|n| !other.names.contains(n)),
                    "{:?} and {:?} share a name",
                    row.entity_type,
                    other.entity_type
                );
            }
            // Every listed name derives back to its own entity type.
            for name in row.names {
                assert_eq!(
                    entity_type_of_observable(name, row.type_id),
                    Some(row.entity_type)
                );
            }
        }
    }

    #[test]
    fn all_lists_every_entity_type_once_in_wire_order() {
        let names: Vec<&str> = EntityType::ALL.iter().map(|t| t.as_str()).collect();
        assert_eq!(
            names,
            [
                "host",
                "user",
                "process",
                "file",
                "ip",
                "domain",
                "url",
                "email_address",
                "cloud_resource",
                "registry_key",
                "service"
            ]
        );
        for t in EntityType::ALL {
            assert_eq!(serde_json::to_value(t).unwrap(), Value::from(t.as_str()));
        }
    }
}
