//! OCSF 1.10.0 activity events: the normalised record (ADR 0006, layer 2).
//!
//! [`OcsfEvent`] is one enum over the six supported activity classes, dispatched on
//! `class_uid`. Each class pins its `class_uid` and `category_uid` in the type
//! ([`ConstInt`]), so a Process Activity cannot be read as an Authentication.

use serde::de::{self, Deserializer};
use serde::{Deserialize, Serialize, Serializer};
use serde_json::{Map, Value};

use super::ocsf::{
    Actor, ConnectionInfo, Device, Extra, File, Metadata, NetworkEndpoint, Observable, Process,
    User, WinService,
};
use super::{ActivityId, ConstInt, EventId, SeverityId, Timestamp};

/// The attributes every OCSF event, finding and incident shares (`base_event`), with the
/// Sentinel profile. `U` is the type of `metadata.uid`; `S` of `severity_id`
/// ([`SentinelSeverityId`](super::SentinelSeverityId) on findings and incidents, which
/// cannot be Fatal).
///
/// `class_uid`, `category_uid`, `activity_id` and `status_id` live on the class struct,
/// which knows their enums; `start_time`/`end_time` are modelled only where the profile
/// requires them (the incident finding) and are otherwise kept in [`Self::extra`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BaseEvent<U, S = SeverityId> {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activity_name: Option<String>,
    /// `class_uid * 100 + activity_id`; checked by [`integrity`](super::integrity).
    pub type_uid: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub type_name: Option<String>,
    /// Epoch milliseconds.
    pub time: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_dt: Option<Timestamp>,
    pub severity_id: S,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    pub metadata: Metadata<U>,
    pub observables: Vec<Observable>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<Device>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<Actor>,
    /// The original record, verbatim. Attacker-controlled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_data: Option<String>,
    /// Every source field not mapped to an OCSF attribute, keyed by dotted source path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unmapped: Option<Map<String, Value>>,
    #[serde(flatten)]
    pub extra: Extra,
}

/// File System Activity (1001).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileActivity {
    pub class_uid: ConstInt<1001>,
    pub category_uid: ConstInt<1>,
    #[serde(flatten)]
    pub base: BaseEvent<EventId>,
    /// `0..=14` or 99.
    pub activity_id: ActivityId<14>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_id: Option<i64>,
    pub file: File,
}

/// Process Activity (1007).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessActivity {
    pub class_uid: ConstInt<1007>,
    pub category_uid: ConstInt<1>,
    #[serde(flatten)]
    pub base: BaseEvent<EventId>,
    /// `0..=5` or 99.
    pub activity_id: ActivityId<5>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_id: Option<i64>,
    pub process: Process,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_permissions: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual_permissions: Option<i64>,
}

/// Authentication (3002).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Authentication {
    pub class_uid: ConstInt<3002>,
    pub category_uid: ConstInt<3>,
    #[serde(flatten)]
    pub base: BaseEvent<EventId>,
    /// `0..=7` or 99.
    pub activity_id: ActivityId<7>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_id: Option<i64>,
    pub user: User,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_endpoint: Option<NetworkEndpoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_endpoint: Option<NetworkEndpoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logon_type_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logon_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_protocol_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_protocol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_remote: Option<bool>,
}

/// Network Activity (4001).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetworkActivity {
    pub class_uid: ConstInt<4001>,
    pub category_uid: ConstInt<4>,
    #[serde(flatten)]
    pub base: BaseEvent<EventId>,
    /// `0..=7` or 99.
    pub activity_id: ActivityId<7>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_id: Option<i64>,
    pub src_endpoint: NetworkEndpoint,
    pub dst_endpoint: NetworkEndpoint,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_info: Option<ConnectionInfo>,
}

/// SMB Activity (4006).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SmbActivity {
    pub class_uid: ConstInt<4006>,
    pub category_uid: ConstInt<4>,
    #[serde(flatten)]
    pub base: BaseEvent<EventId>,
    /// `0..=6` or 99.
    pub activity_id: ActivityId<6>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_id: Option<i64>,
    pub share: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share_type_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_endpoint: Option<NetworkEndpoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_endpoint: Option<NetworkEndpoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<File>,
}

/// Windows Service Activity (201004).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WindowsServiceActivity {
    pub class_uid: ConstInt<201_004>,
    pub category_uid: ConstInt<1>,
    #[serde(flatten)]
    pub base: BaseEvent<EventId>,
    /// `0..=7` or 99.
    pub activity_id: ActivityId<7>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_id: Option<i64>,
    pub win_service: WinService,
}

/// Any supported normalised OCSF activity event (`#/$defs/ocsf.Event`).
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum OcsfEvent {
    File(FileActivity),
    Process(ProcessActivity),
    Authentication(Authentication),
    Network(NetworkActivity),
    Smb(SmbActivity),
    WindowsService(WindowsServiceActivity),
}

impl OcsfEvent {
    /// The `class_uid`s this enum dispatches on.
    pub const CLASS_UIDS: [u32; 6] = [1001, 1007, 3002, 4001, 4006, 201_004];

    #[must_use]
    pub fn base(&self) -> &BaseEvent<EventId> {
        match self {
            Self::File(e) => &e.base,
            Self::Process(e) => &e.base,
            Self::Authentication(e) => &e.base,
            Self::Network(e) => &e.base,
            Self::Smb(e) => &e.base,
            Self::WindowsService(e) => &e.base,
        }
    }

    pub fn base_mut(&mut self) -> &mut BaseEvent<EventId> {
        match self {
            Self::File(e) => &mut e.base,
            Self::Process(e) => &mut e.base,
            Self::Authentication(e) => &mut e.base,
            Self::Network(e) => &mut e.base,
            Self::Smb(e) => &mut e.base,
            Self::WindowsService(e) => &mut e.base,
        }
    }

    #[must_use]
    pub fn class_uid(&self) -> u32 {
        match self {
            Self::File(_) => ConstInt::<1001>::VALUE,
            Self::Process(_) => ConstInt::<1007>::VALUE,
            Self::Authentication(_) => ConstInt::<3002>::VALUE,
            Self::Network(_) => ConstInt::<4001>::VALUE,
            Self::Smb(_) => ConstInt::<4006>::VALUE,
            Self::WindowsService(_) => ConstInt::<201_004>::VALUE,
        }
    }

    /// `activity_id`, valid for the class.
    #[must_use]
    pub fn activity_id(&self) -> u8 {
        match self {
            Self::File(e) => e.activity_id.id(),
            Self::Process(e) => e.activity_id.id(),
            Self::Authentication(e) => e.activity_id.id(),
            Self::Network(e) => e.activity_id.id(),
            Self::Smb(e) => e.activity_id.id(),
            Self::WindowsService(e) => e.activity_id.id(),
        }
    }

    /// `metadata.uid`.
    #[must_use]
    pub fn uid(&self) -> &EventId {
        &self.base().metadata.uid
    }
}

impl Serialize for OcsfEvent {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::File(e) => e.serialize(serializer),
            Self::Process(e) => e.serialize(serializer),
            Self::Authentication(e) => e.serialize(serializer),
            Self::Network(e) => e.serialize(serializer),
            Self::Smb(e) => e.serialize(serializer),
            Self::WindowsService(e) => e.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for OcsfEvent {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = Value::deserialize(deserializer)?;
        let class_uid = value
            .get("class_uid")
            .ok_or_else(|| de::Error::missing_field("class_uid"))?
            .as_u64()
            .ok_or_else(|| de::Error::custom("class_uid must be a non-negative integer"))?;
        let event = match class_uid {
            1001 => FileActivity::deserialize(value).map(Self::File),
            1007 => ProcessActivity::deserialize(value).map(Self::Process),
            3002 => Authentication::deserialize(value).map(Self::Authentication),
            4001 => NetworkActivity::deserialize(value).map(Self::Network),
            4006 => SmbActivity::deserialize(value).map(Self::Smb),
            201_004 => WindowsServiceActivity::deserialize(value).map(Self::WindowsService),
            other => {
                return Err(de::Error::custom(format_args!(
                    "unsupported OCSF event class_uid {other}"
                )));
            }
        };
        event.map_err(de::Error::custom)
    }
}

impl From<FileActivity> for OcsfEvent {
    fn from(e: FileActivity) -> Self {
        Self::File(e)
    }
}

impl From<ProcessActivity> for OcsfEvent {
    fn from(e: ProcessActivity) -> Self {
        Self::Process(e)
    }
}

impl From<Authentication> for OcsfEvent {
    fn from(e: Authentication) -> Self {
        Self::Authentication(e)
    }
}

impl From<NetworkActivity> for OcsfEvent {
    fn from(e: NetworkActivity) -> Self {
        Self::Network(e)
    }
}

impl From<SmbActivity> for OcsfEvent {
    fn from(e: SmbActivity) -> Self {
        Self::Smb(e)
    }
}

impl From<WindowsServiceActivity> for OcsfEvent {
    fn from(e: WindowsServiceActivity) -> Self {
        Self::WindowsService(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LAUNCH: &str =
        include_str!("../../../../schemas/udm/v2/examples/event-process-launch.json");

    #[test]
    fn dispatches_on_class_uid_and_keeps_unknown_attributes() {
        let mut v: Value = serde_json::from_str(LAUNCH).unwrap();
        v["future_top_level"] = Value::from(7);
        v["metadata"]["tenant_uid"] = Value::from("t-1");
        let e: OcsfEvent = serde_json::from_value(v.clone()).unwrap();
        assert!(matches!(e, OcsfEvent::Process(_)));
        assert_eq!(e.class_uid(), 1007);
        assert_eq!(e.base().extra["future_top_level"], 7);
        assert_eq!(serde_json::to_value(&e).unwrap(), v);
    }

    #[test]
    fn rejects_unsupported_and_mismatched_classes() {
        let mut v: Value = serde_json::from_str(LAUNCH).unwrap();
        v["class_uid"] = Value::from(9999);
        assert!(serde_json::from_value::<OcsfEvent>(v.clone()).is_err());
        v["class_uid"] = Value::from(1007);
        v["category_uid"] = Value::from(3);
        assert!(serde_json::from_value::<OcsfEvent>(v.clone()).is_err());
        v["category_uid"] = Value::from(1);
        v["activity_id"] = Value::from(6);
        assert!(
            serde_json::from_value::<OcsfEvent>(v.clone()).is_err(),
            "Process Activity has no activity 6"
        );
        v["activity_id"] = Value::from(99);
        assert!(serde_json::from_value::<OcsfEvent>(v.clone()).is_ok());
        v.as_object_mut().unwrap().remove("class_uid");
        assert!(serde_json::from_value::<OcsfEvent>(v).is_err());
    }
}
