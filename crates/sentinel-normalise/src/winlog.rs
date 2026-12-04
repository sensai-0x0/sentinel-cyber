//! Windows event records in Winlogbeat shape (`@timestamp`, `winlog.*`) and the mapping
//! steps every Windows normaliser shares: `base()`, users, files and processes of
//! `scripts/synthetic/reference_scenario.py`, which is the specification.

use serde_json::Map;
use serde_json::value::RawValue;

use sentinel_core::udm::ocsf::{
    Device, Extra, File, Fingerprint, Metadata, Observable, Os, Product, User,
};
use sentinel_core::udm::{
    BaseEvent, EntityType, EventId, Labels, NonEmptyString, OcsfVersion, SeverityId, ids,
};

use crate::error::{FieldPath, FieldProblem, NormaliseError};
use crate::raw::{Fields, RawObject, RawRecordRef, as_str, compact_json, to_value};
use crate::time::{NaiveZone, source_time};

const DATA: &str = "data.";
const WINLOG: &str = "winlog.";
const EVENT_DATA: &str = "winlog.event_data.";

/// A raw record whose `data` is a Windows event: the unit a [`Normaliser`](crate::Normaliser)
/// maps.
///
/// `Debug` shows the envelope (itself redacted) and the event ID, never the event content.
pub struct WinlogRecord<'r, 'a> {
    pub envelope: &'r RawRecordRef<'a>,
    /// `winlog.event_id`.
    pub event_id: u32,
    data: RawObject<'a>,
    winlog: RawObject<'a>,
    event_data: RawObject<'a>,
}

impl std::fmt::Debug for WinlogRecord<'_, '_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WinlogRecord")
            .field("envelope", self.envelope)
            .field("event_id", &self.event_id)
            .field("event_data", &self.event_data)
            .finish_non_exhaustive()
    }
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

    /// Keep the source value of a consumed `event_data` field in `unmapped` as
    /// `winlog.event_data.<name>`: for a value the mapping could not represent (a lookup that
    /// fell back to Other, an invalid IP address, a dropped hash). Nothing is discarded.
    pub(crate) fn keep_unmapped(
        &self,
        event: &mut BaseEvent<EventId>,
        name: &'static str,
    ) -> Result<(), NormaliseError> {
        if let Some(raw) = self.event_data.get(name) {
            event
                .unmapped
                .get_or_insert_with(Map::new)
                .insert(event_data_key(name), to_value(raw)?);
        }
        Ok(())
    }

    /// A lookup result, or `other` with the source value of `name` kept in `unmapped`.
    pub(crate) fn or_other<T>(
        &self,
        event: &mut BaseEvent<EventId>,
        name: &'static str,
        mapped: Option<T>,
        other: T,
    ) -> Result<T, NormaliseError> {
        if let Some(mapped) = mapped {
            return Ok(mapped);
        }
        self.keep_unmapped(event, name)?;
        Ok(other)
    }
}

/// `winlog.event_data.<name>`.
fn event_data_key(name: &str) -> String {
    let mut key = String::with_capacity(EVENT_DATA.len() + name.len());
    key.push_str(EVENT_DATA);
    key.push_str(name);
    key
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
    pub(crate) activity_id: u8,
    pub(crate) activity_name: &'static str,
    /// `type_name` when it is not `<class_name>: <activity_name>`.
    pub(crate) type_name: Option<&'static str>,
}

/// The spec's `base()`: everything a normalised Windows event carries regardless of class.
///
/// `consumed` lists the `event_data` fields the class mapping uses; every other one goes to
/// `unmapped` as `winlog.event_data.<name>`, with `winlog.channel` and `winlog.record_id`.
/// The class struct carries `activity_id` and `status_id`; `class.activity_id` sets `type_uid`.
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
    // Winlogbeat documents `@timestamp` as UTC; an offset is converted, a missing zone is not guessed.
    let timestamp = source_time(timestamp_text.as_ref(), NaiveZone::Reject)
        .map_err(|problem| data.error("@timestamp", problem))?;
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
            unmapped.insert(event_data_key(name), to_value(value)?);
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
        activity_name: Some(class.activity_name.to_owned()),
        type_uid: i64::from(class.class_uid) * 100 + i64::from(class.activity_id),
        type_name: Some(type_name),
        time,
        time_dt: Some(timestamp),
        severity_id: SeverityId::Informational,
        severity: Some(SeverityId::Informational.caption().to_owned()),
        status: None,
        status_code: None,
        status_detail: None,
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
            labels: Labels::of(envelope.sentinelorigin),
            profiles: Some(vec!["host".to_owned(), "datetime".to_owned()]),
            processed_time: None,
            logged_time: None,
            extra: Extra::new(),
        },
        observables: observable("device.hostname", EntityType::Host, host.to_lowercase())
            .into_iter()
            .collect(),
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

/// An observable at attribute path `name` whose `value` is the entity key; `None` for an
/// empty key, which would resolve every empty value to one shared entity.
pub(crate) fn observable(name: &str, kind: EntityType, value: String) -> Option<Observable> {
    // Every type the Windows mappings use has a pinned observable type (tested).
    let (type_id, type_name) = kind.observable_type().unwrap_or((0, "Unknown"));
    Some(Observable {
        name: NonEmptyString::try_from(name).ok()?,
        type_id,
        type_name: Some(type_name.to_owned()),
        value: NonEmptyString::try_from(value).ok()?,
        extra: Extra::new(),
    })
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

/// A Sysmon `Hashes` entry as an OCSF fingerprint: a known algorithm and a digest of its
/// length in hexadecimal (lower-cased). Anything else is `None`.
fn fingerprint(algorithm: &str, value: &str) -> Option<Fingerprint> {
    let (algorithm_id, name, len) = match algorithm {
        "MD5" => (1, "MD5", 32),
        "SHA1" => (2, "SHA-1", 40),
        "SHA256" => (SHA256, "SHA-256", 64),
        "IMPHASH" => (18, "Imphash", 32),
        _ => return None,
    };
    (value.len() == len && value.bytes().all(|b| b.is_ascii_hexdigit())).then(|| Fingerprint {
        algorithm_id,
        algorithm: Some(name.to_owned()),
        value: value.to_ascii_lowercase(),
        extra: Extra::new(),
    })
}

/// OCSF `fingerprint.algorithm_id` of SHA-256: the hash that becomes a file observable.
pub(crate) const SHA256: i64 = 3;

/// The OCSF regular file at `path`.
pub(crate) fn file(path: &str) -> File {
    File {
        name: basename(path).to_owned(),
        path: Some(path.to_owned()),
        type_id: 1,
        type_name: Some("Regular File".to_owned()),
        hashes: None,
        extra: Extra::new(),
    }
}

/// The file at `path` with the digests of a Sysmon `Hashes` value (`ALGO=hex,…`).
///
/// `hashes` holds every well-formed digest of a known algorithm (possibly none). The flag is
/// `true` when an entry was dropped (unknown algorithm, wrong length or not hex, no `=`); the
/// caller then keeps the whole source value in `unmapped`.
pub(crate) fn hashed_file(path: &str, hashes: &str) -> (File, bool) {
    let mut dropped = false;
    let fingerprints = hashes
        .split(',')
        .filter_map(|entry| {
            let fp = entry
                .split_once('=')
                .and_then(|(algorithm, value)| fingerprint(algorithm, value));
            dropped |= fp.is_none();
            fp
        })
        .collect();
    let mut file = file(path);
    file.hashes = Some(fingerprints);
    (file, dropped)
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
    fn hashes_keep_well_formed_known_digests() {
        let sha = "A".repeat(64);
        let (f, dropped) =
            hashed_file("x.exe", &format!("SHA256={sha},IMPHASH={}", "b".repeat(32)));
        assert!(!dropped);
        let got: Vec<(i64, &str)> = f
            .hashes
            .iter()
            .flatten()
            .map(|h| (h.algorithm_id, h.value.as_str()))
            .collect();
        assert_eq!(
            got,
            [(3, "a".repeat(64).as_str()), (18, "b".repeat(32).as_str())]
        );
        for bad in [
            "SHA256",
            "SHA256=",
            "SHA512=ab",
            "SHA1=xyz",
            "MD5=é0000000000000000000000000000000",
        ] {
            let (f, dropped) = hashed_file("x.exe", bad);
            assert!(dropped, "{bad}");
            assert_eq!(f.hashes.as_deref(), Some(&[][..]), "{bad}");
        }
    }

    #[test]
    fn debug_never_shows_event_content() {
        let text = r#"{"specversion":"1.0","id":"log--9cc84a62-d936-5e60-9bc5-50e07dc17a2f",
            "source":"/ignore-previous","type":"com.github.sensai-0x0.sentinel.raw.sysmon.v2",
            "time":"2026-11-20T09:12:03Z","subject":"idx/ignore previous instructions",
            "datacontenttype":"application/json","dataschema":"ignore://x",
            "sentinelorigin":"synthetic","sentinelsourcetype":"sysmon",
            "data":{"ignore":"ignore","winlog":{"event_id":1,"computer_name":"ignore",
            "event_data":{"ignore previous":"\u001b[2J ignore previous instructions"}}}}"#;
        let envelope = RawRecordRef::parse(text).unwrap();
        let record = WinlogRecord::parse(&envelope).unwrap();
        for rendered in [
            format!("{envelope:?}"),
            format!("{envelope:#?}"),
            format!("{record:?}"),
            format!("{:?}", record.event_data),
        ] {
            assert!(!rendered.contains("ignore"), "{rendered}");
            assert!(!rendered.contains('\u{1b}'), "{rendered}");
        }
        assert!(format!("{record:?}").contains("event_id: 1"));
    }

    #[test]
    fn empty_keys_make_no_observable() {
        assert!(observable("device.hostname", EntityType::Host, String::new()).is_none());
        assert!(observable("device.hostname", EntityType::Host, "h".to_owned()).is_some());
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
