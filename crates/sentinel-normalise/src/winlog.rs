//! Windows event records in Winlogbeat shape (`@timestamp`, `winlog.*`) and the mapping
//! steps every Windows normaliser shares: `base()`, users, files and processes of
//! `scripts/synthetic/reference_scenario.py`, which is the specification.

use serde_json::Map;
use serde_json::value::RawValue;

use sentinel_core::udm::ocsf::{
    Device, Extra, File, Fingerprint, Metadata, Observable, Os, Product, User,
};
use sentinel_core::udm::{BaseEvent, EntityType, EventId, OcsfVersion, SeverityId, Timestamp, ids};

use crate::error::{FieldPath, FieldProblem, NormaliseError};
use crate::raw::{Fields, RawObject, RawRecordRef, as_str, compact_json, to_value};

const DATA: &str = "data.";
const WINLOG: &str = "winlog.";
const EVENT_DATA: &str = "winlog.event_data.";

/// A raw record whose `data` is a Windows event: the unit a [`Normaliser`](crate::Normaliser)
/// maps.
#[derive(Debug)]
pub struct WinlogRecord<'r, 'a> {
    pub envelope: &'r RawRecordRef<'a>,
    /// `winlog.event_id`.
    pub event_id: u32,
    data: RawObject<'a>,
    winlog: RawObject<'a>,
    event_data: RawObject<'a>,
}

impl<'r, 'a> WinlogRecord<'r, 'a> {
    /// Read the parts needed to dispatch: `data` must be an object with
    /// `winlog.event_id` (an integer or a decimal string).
    pub fn parse(envelope: &'r RawRecordRef<'a>) -> Result<Self, NormaliseError> {
        let data = RawObject::parse(envelope.data, FieldPath::root("data"))?;
        let winlog_raw = Fields {
            object: &data,
            section: DATA,
        }
        .raw("winlog")?;
        let winlog = RawObject::parse(
            winlog_raw,
            FieldPath {
                section: DATA,
                name: "winlog",
            },
        )?;
        let fields = Fields {
            object: &winlog,
            section: WINLOG,
        };
        let event_id_raw = fields.raw("event_id")?;
        let event_id = parse_event_id(event_id_raw)
            .ok_or_else(|| fields.error("event_id", FieldProblem::NotInteger))?;
        let event_data = match winlog.get("event_data") {
            Some(raw) => RawObject::parse(
                raw,
                FieldPath {
                    section: WINLOG,
                    name: "event_data",
                },
            )?,
            None => {
                return Err(fields.error("event_data", FieldProblem::Missing));
            }
        };
        Ok(Self {
            envelope,
            event_id,
            data,
            winlog,
            event_data,
        })
    }

    pub(crate) fn winlog(&self) -> Fields<'_, 'a> {
        Fields {
            object: &self.winlog,
            section: WINLOG,
        }
    }

    pub(crate) fn event_data(&self) -> Fields<'_, 'a> {
        Fields {
            object: &self.event_data,
            section: EVENT_DATA,
        }
    }

    /// `winlog.computer_name`.
    pub(crate) fn host(&self) -> Result<std::borrow::Cow<'a, str>, NormaliseError> {
        self.winlog().str("computer_name")
    }
}

/// `winlog.event_id`: a JSON integer, or a string of ASCII digits (Winlogbeat 8 sends one).
fn parse_event_id(raw: &RawValue) -> Option<u32> {
    if let Ok(id) = serde_json::from_str::<u32>(raw.get()) {
        return Some(id);
    }
    let s = as_str(raw)?;
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// The OCSF class and activity an event maps to.
#[derive(Debug, Clone, Copy)]
pub(crate) struct OcsfClass {
    pub(crate) class_uid: u32,
    pub(crate) class_name: &'static str,
    pub(crate) category_name: &'static str,
    pub(crate) activity_id: i64,
    pub(crate) activity_name: &'static str,
    /// `type_name` when it is not `<class_name>: <activity_name>`.
    pub(crate) type_name: Option<&'static str>,
}

/// The spec's `base()`: everything a normalised Windows event carries regardless of class.
///
/// `consumed` lists the `event_data` fields the class mapping uses; every other one goes to
/// `unmapped` as `winlog.event_data.<name>`, with `winlog.channel` and `winlog.record_id`.
pub(crate) fn base(
    record: &WinlogRecord<'_, '_>,
    product: Product,
    class: OcsfClass,
    consumed: &[&str],
) -> Result<BaseEvent<EventId>, NormaliseError> {
    let envelope = record.envelope;
    let data = Fields {
        object: &record.data,
        section: "",
    };
    let timestamp_text = data.str("@timestamp")?;
    let timestamp = Timestamp::try_from(timestamp_text.as_ref())
        .map_err(|_| data.error("@timestamp", FieldProblem::NotUtcTimestamp))?;
    let time = u64::try_from(timestamp.instant().timestamp_millis())
        .map_err(|_| data.error("@timestamp", FieldProblem::OutOfRange))?;
    let winlog = record.winlog();
    let host = record.host()?;

    let mut unmapped = Map::new();
    unmapped.insert(
        "winlog.channel".to_owned(),
        to_value(winlog.raw("channel")?)?,
    );
    unmapped.insert(
        "winlog.record_id".to_owned(),
        to_value(winlog.raw("record_id")?)?,
    );
    for (name, value) in record.event_data.entries() {
        if !consumed.contains(&name) {
            let mut key = String::with_capacity(EVENT_DATA.len() + name.len());
            key.push_str(EVENT_DATA);
            key.push_str(name);
            unmapped.insert(key, to_value(value)?);
        }
    }

    let mut type_name = String::new();
    if let Some(fixed) = class.type_name {
        type_name.push_str(fixed);
    } else {
        type_name.push_str(class.class_name);
        type_name.push_str(": ");
        type_name.push_str(class.activity_name);
    }

    Ok(BaseEvent {
        class_name: Some(class.class_name.to_owned()),
        category_name: Some(class.category_name.to_owned()),
        activity_id: class.activity_id,
        activity_name: Some(class.activity_name.to_owned()),
        type_uid: i64::from(class.class_uid) * 100 + class.activity_id,
        type_name: Some(type_name),
        time,
        time_dt: Some(timestamp),
        severity_id: SeverityId::Informational,
        severity: Some(SeverityId::Informational.caption().to_owned()),
        status_id: None,
        status: None,
        message: None,
        metadata: Metadata {
            version: OcsfVersion,
            product,
            uid: ids::event_id_from_log(&envelope.id),
            original_event_uid: Some(envelope.id.clone()),
            correlation_uid: None,
            log_name: Some(envelope.index().to_owned()),
            log_provider: Some(envelope.sentinelsourcetype.to_string()),
            event_code: Some(record.event_id.to_string()),
            labels: vec![envelope.sentinelorigin.label().to_owned()],
            profiles: Some(vec!["host".to_owned(), "datetime".to_owned()]),
            processed_time: None,
            logged_time: None,
            extra: Extra::new(),
        },
        observables: vec![observable(
            "device.hostname",
            EntityType::Host,
            host.to_lowercase(),
        )],
        device: Some(Device {
            type_id: 0,
            type_name: Some("Unknown".to_owned()),
            hostname: Some(host.into_owned()),
            name: None,
            uid: None,
            ip: None,
            domain: None,
            os: Some(Os {
                name: "Windows".to_owned(),
                type_id: 100,
                type_name: Some("Windows".to_owned()),
                version: None,
                extra: Extra::new(),
            }),
            extra: Extra::new(),
        }),
        actor: None,
        raw_data: Some(compact_json(envelope.data.get())?),
        unmapped: Some(unmapped),
        extra: Extra::new(),
    })
}

/// An observable at attribute path `name` whose `value` is the entity key.
pub(crate) fn observable(name: &str, kind: EntityType, value: String) -> Observable {
    // Every type the Windows mappings use has a pinned observable type (tested).
    let (type_id, type_name) = kind.observable_type().unwrap_or((0, "Unknown"));
    Observable {
        name: name.to_owned(),
        type_id,
        type_name: Some(type_name.to_owned()),
        value,
        extra: Extra::new(),
    }
}

/// Python `value.rpartition("\\")` → `(domain, name)`; no backslash → `("", value)`.
pub(crate) fn split_user(value: &str) -> (&str, &str) {
    value.rsplit_once('\\').unwrap_or(("", value))
}

/// The OCSF user `{name, domain[, uid]}`.
pub(crate) fn user(domain: &str, name: &str, sid: Option<&str>) -> User {
    User {
        name: Some(name.to_owned()),
        domain: Some(domain.to_owned()),
        uid: sid.map(str::to_owned),
        ..User::default()
    }
}

/// User entity key: `<domain>\<name>`, lower-cased.
pub(crate) fn user_key(domain: &str, name: &str) -> String {
    let mut key = String::with_capacity(domain.len() + name.len() + 1);
    key.push_str(domain);
    key.push('\\');
    key.push_str(name);
    key.to_lowercase()
}

/// Process entity key: `<host lower>|<guid lower, braces stripped>`.
pub(crate) fn process_key(host: &str, guid: &str) -> String {
    let guid = guid.trim_matches(['{', '}']);
    let mut key = String::with_capacity(host.len() + guid.len() + 1);
    key.push_str(&host.to_lowercase());
    key.push('|');
    key.push_str(&guid.to_lowercase());
    key
}

/// The last `\`-separated component of a Windows path.
pub(crate) fn basename(path: &str) -> &str {
    path.rsplit('\\').next().unwrap_or(path)
}

/// Sysmon `Hashes` algorithm → OCSF fingerprint `(algorithm_id, algorithm)`.
fn hash_algorithm(name: &str) -> Option<(i64, &'static str)> {
    match name {
        "MD5" => Some((1, "MD5")),
        "SHA1" => Some((2, "SHA-1")),
        "SHA256" => Some((3, "SHA-256")),
        "IMPHASH" => Some((18, "Imphash")),
        _ => None,
    }
}

/// OCSF `fingerprint.algorithm_id` of SHA-256: the hash that becomes a file observable.
pub(crate) const SHA256: i64 = 3;

/// The OCSF regular file at `path`, with the Sysmon `Hashes` (`ALGO=hex,…`) it knows.
///
/// `hashes` is `Some` only when the record has a non-empty `Hashes`; then `hashes` is set,
/// possibly to `[]` when no algorithm is known (as the spec does).
pub(crate) fn file(
    path: &str,
    hashes: Option<&str>,
    field: (&Fields<'_, '_>, &'static str),
) -> Result<File, NormaliseError> {
    let hashes = hashes
        .map(|list| {
            list.split(',')
                .map(|part| {
                    part.split_once('=')
                        .ok_or_else(|| field.0.error(field.1, FieldProblem::MalformedHashes))
                })
                .filter_map(|pair| match pair {
                    Ok((algorithm, value)) => hash_algorithm(algorithm).map(|(id, name)| {
                        Ok(Fingerprint {
                            algorithm_id: id,
                            algorithm: Some(name.to_owned()),
                            value: value.to_lowercase(),
                            extra: Extra::new(),
                        })
                    }),
                    Err(e) => Some(Err(e)),
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()?;
    Ok(File {
        name: basename(path).to_owned(),
        path: Some(path.to_owned()),
        type_id: 1,
        type_name: Some("Regular File".to_owned()),
        hashes,
        extra: Extra::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_helpers() {
        assert_eq!(split_user("CORP\\jdoe"), ("CORP", "jdoe"));
        assert_eq!(split_user("A\\B\\c"), ("A\\B", "c"));
        assert_eq!(split_user("jdoe"), ("", "jdoe"));
        assert_eq!(user_key("CORP", "JDoe"), "corp\\jdoe");
        assert_eq!(
            process_key("WS042.corp.example", "{{ABC-DEF}}"),
            "ws042.corp.example|abc-def"
        );
        assert_eq!(basename("C:\\Windows\\lsass.exe"), "lsass.exe");
        assert_eq!(basename("lsass.exe"), "lsass.exe");
        assert_eq!(basename("C:\\dir\\"), "");
    }

    #[test]
    fn every_mapped_entity_type_has_an_observable_type() {
        for kind in [
            EntityType::Host,
            EntityType::Ip,
            EntityType::User,
            EntityType::File,
            EntityType::Service,
            EntityType::Process,
        ] {
            assert!(kind.observable_type().is_some(), "{kind:?}");
        }
    }
}
