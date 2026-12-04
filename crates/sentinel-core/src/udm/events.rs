//! OCSF 1.10.0 activity events: the normalised record (ADR 0006, layer 2).
//!
//! [`OcsfEvent`] is one enum over the supported activity classes, dispatched on
//! `class_uid`. Each class pins its `class_uid` and `category_uid` in the type
//! ([`ConstInt`]), so a Process Activity cannot be read as an Authentication.

use serde::de::{self, Deserializer};
use serde::{Deserialize, Serialize, Serializer};
use serde_json::{Map, Value};

use super::ocsf::{
    Actor, Api, ConnectionInfo, Database, Device, DnsAnswer, DnsQuery, Extra, File, HttpRequest,
    HttpResponse, Metadata, NetworkEndpoint, NetworkTraffic, Observable, Process, QueryInfo,
    ResourceDetails, Service, Session, Table, User, WinService,
};
use super::{ActivityId, ConstInt, DnsActivityId, EventId, SeverityId, Timestamp};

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
    /// The source's own result code, e.g. `50126`, `0xc000006d`, `42501`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<String>,
    /// The source's failure reason or result detail. Attacker-influenced text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_detail: Option<String>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_mfa: Option<bool>,
    /// The application or service authenticated to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<Service>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<Session>,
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

/// HTTP Activity (4002): a web proxy request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HttpActivity {
    pub class_uid: ConstInt<4002>,
    pub category_uid: ConstInt<4>,
    #[serde(flatten)]
    pub base: BaseEvent<EventId>,
    /// `0..=40` or 99 (the HTTP method; 99 for one OCSF does not list).
    pub activity_id: ActivityId<40>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_id: Option<i64>,
    /// Boxed: the request (with its URL) is the largest part of any event class, and boxing it
    /// keeps [`OcsfEvent`]'s variants a similar size (`clippy::large_enum_variant`).
    pub http_request: Box<HttpRequest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_response: Option<HttpResponse>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_endpoint: Option<NetworkEndpoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_endpoint: Option<NetworkEndpoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_info: Option<ConnectionInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic: Option<NetworkTraffic>,
    /// Security control profile: 1 Allowed, 2 Denied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    /// Security control profile: 1 Allowed, 2 Blocked, ….
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disposition_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disposition: Option<String>,
}

/// DNS Activity (4003).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DnsActivity {
    pub class_uid: ConstInt<4003>,
    pub category_uid: ConstInt<4>,
    #[serde(flatten)]
    pub base: BaseEvent<EventId>,
    /// 0, 1 Query, 2 Response, 6 Traffic or 99.
    pub activity_id: DnsActivityId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_id: Option<i64>,
    pub query: DnsQuery,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answers: Option<Vec<DnsAnswer>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rcode_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rcode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_endpoint: Option<NetworkEndpoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_endpoint: Option<NetworkEndpoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_info: Option<ConnectionInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query_time: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_time: Option<u64>,
}

/// API Activity (6003): a control-plane or application API call (Azure Activity Log,
/// Microsoft 365 Exchange and Teams, workflow audit). `actor` is required (checked by
/// [`OcsfEvent`]'s deserialiser, as it lives in the base).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApiActivity {
    pub class_uid: ConstInt<6003>,
    pub category_uid: ConstInt<6>,
    #[serde(flatten)]
    pub base: BaseEvent<EventId>,
    /// `0..=5` or 99 (Create, Read, Update, Delete, List).
    pub activity_id: ActivityId<5>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_id: Option<i64>,
    pub api: Api,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<Vec<ResourceDetails>>,
    pub src_endpoint: NetworkEndpoint,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_endpoint: Option<NetworkEndpoint>,
}

/// Datastore Activity (6005): a database operation (pgaudit). `actor` is required (checked by
/// [`OcsfEvent`]'s deserialiser).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DatastoreActivity {
    pub class_uid: ConstInt<6005>,
    pub category_uid: ConstInt<6>,
    #[serde(flatten)]
    pub base: BaseEvent<EventId>,
    /// `0..=10` or 99.
    pub activity_id: ActivityId<10>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_id: Option<i64>,
    /// The datastore type: 1 Database, 2 Databucket, 3 Table.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub type_id: Option<i64>,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub type_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<Database>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table: Option<Table>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query_info: Option<QueryInfo>,
    pub src_endpoint: NetworkEndpoint,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_endpoint: Option<NetworkEndpoint>,
}

/// File Hosting Activity (6006): a file operation in a hosted store (`SharePoint`, `OneDrive`).
/// `actor` is required (checked by [`OcsfEvent`]'s deserialiser).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileHostingActivity {
    pub class_uid: ConstInt<6006>,
    pub category_uid: ConstInt<6>,
    #[serde(flatten)]
    pub base: BaseEvent<EventId>,
    /// `0..=17` or 99.
    pub activity_id: ActivityId<17>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_id: Option<i64>,
    pub file: File,
    pub src_endpoint: NetworkEndpoint,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_endpoint: Option<NetworkEndpoint>,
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
    Http(HttpActivity),
    Dns(DnsActivity),
    Api(ApiActivity),
    Datastore(DatastoreActivity),
    FileHosting(FileHostingActivity),
}

/// Applies `$body` to the class struct inside any [`OcsfEvent`] variant.
macro_rules! each_class {
    ($event:expr, $e:ident => $body:expr) => {
        match $event {
            OcsfEvent::File($e) => $body,
            OcsfEvent::Process($e) => $body,
            OcsfEvent::Authentication($e) => $body,
            OcsfEvent::Network($e) => $body,
            OcsfEvent::Smb($e) => $body,
            OcsfEvent::WindowsService($e) => $body,
            OcsfEvent::Http($e) => $body,
            OcsfEvent::Dns($e) => $body,
            OcsfEvent::Api($e) => $body,
            OcsfEvent::Datastore($e) => $body,
            OcsfEvent::FileHosting($e) => $body,
        }
    };
}

impl OcsfEvent {
    /// The `class_uid`s this enum dispatches on.
    pub const CLASS_UIDS: [u32; 11] = [
        1001, 1007, 3002, 4001, 4002, 4003, 4006, 6003, 6005, 6006, 201_004,
    ];

    #[must_use]
    pub fn base(&self) -> &BaseEvent<EventId> {
        each_class!(self, e => &e.base)
    }

    pub fn base_mut(&mut self) -> &mut BaseEvent<EventId> {
        each_class!(self, e => &mut e.base)
    }

    #[must_use]
    pub fn class_uid(&self) -> u32 {
        each_class!(self, e => e.class_uid.value())
    }

    /// `activity_id`, valid for the class.
    #[must_use]
    pub fn activity_id(&self) -> u8 {
        each_class!(self, e => e.activity_id.id())
    }

    /// A base attribute the schema requires for this class that is absent. [`BaseEvent`] holds
    /// `device` and `actor` as optional because most classes do, so the class check is here.
    fn missing_required_base(&self) -> Option<&'static str> {
        let base = self.base();
        match self {
            Self::Process(_) | Self::WindowsService(_) if base.device.is_none() => Some("device"),
            Self::Api(_) | Self::Datastore(_) | Self::FileHosting(_) if base.actor.is_none() => {
                Some("actor")
            }
            _ => None,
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
        each_class!(self, e => e.serialize(serializer))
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
            4002 => HttpActivity::deserialize(value).map(Self::Http),
            4003 => DnsActivity::deserialize(value).map(Self::Dns),
            4006 => SmbActivity::deserialize(value).map(Self::Smb),
            6003 => ApiActivity::deserialize(value).map(Self::Api),
            6005 => DatastoreActivity::deserialize(value).map(Self::Datastore),
            6006 => FileHostingActivity::deserialize(value).map(Self::FileHosting),
            201_004 => WindowsServiceActivity::deserialize(value).map(Self::WindowsService),
            other => {
                return Err(de::Error::custom(format_args!(
                    "unsupported OCSF event class_uid {other}"
                )));
            }
        }
        .map_err(de::Error::custom)?;
        match event.missing_required_base() {
            Some(field) => Err(de::Error::missing_field(field)),
            None => Ok(event),
        }
    }
}

macro_rules! from_class {
    ($($class:ident => $variant:ident),+ $(,)?) => {
        $(
            impl From<$class> for OcsfEvent {
                fn from(e: $class) -> Self {
                    Self::$variant(e)
                }
            }
        )+
    };
}

from_class! {
    FileActivity => File,
    ProcessActivity => Process,
    Authentication => Authentication,
    NetworkActivity => Network,
    SmbActivity => Smb,
    WindowsServiceActivity => WindowsService,
    HttpActivity => Http,
    DnsActivity => Dns,
    ApiActivity => Api,
    DatastoreActivity => Datastore,
    FileHostingActivity => FileHosting,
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

    const HTTP: &str = include_str!("../../../../schemas/udm/v2/examples/event-http.json");
    const DNS: &str = include_str!("../../../../schemas/udm/v2/examples/event-dns.json");
    const API: &str = include_str!("../../../../schemas/udm/v2/examples/event-api-activity.json");
    const DATASTORE: &str =
        include_str!("../../../../schemas/udm/v2/examples/event-datastore.json");
    const FILE_HOSTING: &str =
        include_str!("../../../../schemas/udm/v2/examples/event-file-hosting.json");
    const ENTRA: &str =
        include_str!("../../../../schemas/udm/v2/examples/event-authentication-entra.json");

    fn parse(text: &str) -> OcsfEvent {
        serde_json::from_str(text).unwrap()
    }

    #[test]
    fn source_normalisation_classes_dispatch_and_expose_their_attributes() {
        let OcsfEvent::Http(http) = parse(HTTP) else {
            panic!("4002 is HTTP Activity")
        };
        assert_eq!(http.activity_id.id(), 3);
        assert_eq!(http.http_request.http_method.as_deref(), Some("GET"));
        assert_eq!(http.http_response.as_ref().map(|r| r.code), Some(200));
        assert_eq!(http.traffic.as_ref().and_then(|t| t.bytes_in), Some(48_211));

        let OcsfEvent::Dns(dns) = parse(DNS) else {
            panic!("4003 is DNS Activity")
        };
        // Sysmon 22 is Traffic (6): the query and its results in one record (sysmon.yaml).
        assert_eq!(dns.activity_id, DnsActivityId::TRAFFIC);
        assert_eq!(dns.query.hostname, "updates.vendor.example");
        assert_eq!(dns.answers.as_deref().map(<[_]>::len), Some(1));

        let OcsfEvent::Api(api) = parse(API) else {
            panic!("6003 is API Activity")
        };
        assert_eq!(api.activity_id.id(), 1);
        assert!(api.api.operation.ends_with("/ROLEASSIGNMENTS/WRITE"));
        assert_eq!(api.base.status_code.as_deref(), Some("Succeeded"));

        let OcsfEvent::Datastore(db) = parse(DATASTORE) else {
            panic!("6005 is Datastore Activity")
        };
        assert_eq!(db.status_id, Some(2));
        assert_eq!(db.database.as_ref().map(|d| d.type_id), Some(1));
        let actor = db.base.actor.as_ref().unwrap();
        assert_eq!(actor.app_name.as_deref(), Some("psql"));
        assert!(
            actor
                .session
                .as_ref()
                .and_then(|s| s.uid.as_ref())
                .is_some()
        );

        let OcsfEvent::FileHosting(fh) = parse(FILE_HOSTING) else {
            panic!("6006 is File Hosting Activity")
        };
        assert_eq!(fh.activity_id.id(), 2);
        assert_eq!(fh.file.name, "payroll-2026.xlsx");

        let OcsfEvent::Authentication(auth) = parse(ENTRA) else {
            panic!("3002 is Authentication")
        };
        assert_eq!(auth.is_mfa, Some(true));
        assert_eq!(auth.status_id, Some(2));
        assert_eq!(auth.base.status_code.as_deref(), Some("500121"));
        assert!(auth.service.as_ref().and_then(|s| s.uid.as_ref()).is_some());
        let location = auth.src_endpoint.as_ref().and_then(|e| e.location.as_ref());
        assert_eq!(location.and_then(|l| l.country.as_deref()), Some("AU"));
    }

    #[test]
    fn source_normalisation_classes_round_trip_with_unknown_attributes() {
        for text in [HTTP, DNS, API, DATASTORE, FILE_HOSTING, ENTRA] {
            let mut v: Value = serde_json::from_str(text).unwrap();
            v["future_top_level"] = Value::from(1);
            v["src_endpoint"]["future_nested"] = Value::from("kept");
            let e: OcsfEvent = serde_json::from_value(v.clone()).unwrap();
            assert_eq!(serde_json::to_value(&e).unwrap(), v);
            assert_eq!(
                i64::from(e.class_uid()) * 100 + i64::from(e.activity_id()),
                e.base().type_uid
            );
        }
    }

    /// The schema requires `actor` (API, Datastore, File Hosting) and `device` (Process,
    /// Windows Service) on classes where the attribute lives in the shared base.
    #[test]
    fn base_attributes_a_class_requires_are_required() {
        for (text, key) in [
            (API, "actor"),
            (DATASTORE, "actor"),
            (FILE_HOSTING, "actor"),
            (LAUNCH, "device"),
        ] {
            let mut v: Value = serde_json::from_str(text).unwrap();
            assert!(serde_json::from_value::<OcsfEvent>(v.clone()).is_ok());
            v.as_object_mut().unwrap().remove(key);
            let err = serde_json::from_value::<OcsfEvent>(v).unwrap_err();
            assert!(err.to_string().contains(key), "{err}");
        }
        // Optional where OCSF and the profile say so.
        let mut v: Value = serde_json::from_str(HTTP).unwrap();
        v.as_object_mut().unwrap().remove("actor");
        assert!(serde_json::from_value::<OcsfEvent>(v).is_ok());
    }
}
