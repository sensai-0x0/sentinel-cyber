//! Windows Security auditing (`sentinelsourcetype` `windows-security`): events 4624, 5140
//! and 7045.
//!
//! Mirrors `winsec_4624`, `winsec_5140` and `winsec_7045` in
//! `scripts/synthetic/reference_scenario.py`.

use std::borrow::Cow;

use sentinel_core::udm::ocsf::{Actor, Extra, NetworkEndpoint, Product, WinService};
use sentinel_core::udm::{
    ActivityId, Authentication, ConstInt, EntityType, OcsfEvent, SmbActivity,
    WindowsServiceActivity,
};

use crate::error::NormaliseError;
use crate::raw::{IpField, redacted_debug};
use crate::winlog::{OcsfClass, WinlogRecord, base, observable, user, user_key};

redacted_debug!(Logon, ShareAccess, ServiceInstalled);
use crate::{Normaliser, SOURCE_WINDOWS_SECURITY};

fn product() -> Product {
    Product {
        name: "Windows Security Auditing".to_owned(),
        vendor_name: "Microsoft".to_owned(),
        version: None,
        uid: None,
        extra: Extra::new(),
    }
}

// ---- 4624: successful logon → Authentication: Logon ---------------------------------------

/// OCSF `logon_type_id` and caption for a Windows `LogonType`; `None` for others, which map
/// to Other (99) with the source value kept in `unmapped`.
fn logon_type(logon_type: Option<i64>) -> Option<(i64, &'static str)> {
    Some(match logon_type? {
        2 => (2, "Interactive"),
        3 => (3, "Network"),
        4 => (4, "Batch"),
        5 => (5, "OS Service"),
        7 => (7, "Unlock"),
        8 => (8, "Network Cleartext"),
        9 => (9, "New Credentials"),
        10 => (10, "Remote Interactive"),
        11 => (11, "Cached Interactive"),
        12 => (12, "Cached Remote Interactive"),
        13 => (13, "Cached Unlock"),
        _ => return None,
    })
}

/// OCSF `auth_protocol_id` and caption for `AuthenticationPackageName`; `None` for others
/// (Other, 99, with the source value kept in `unmapped`).
fn auth_protocol(package: Option<&str>) -> Option<(i64, &'static str)> {
    match package? {
        "NTLM" => Some((1, "NTLM")),
        "Kerberos" => Some((2, "Kerberos")),
        _ => None,
    }
}

/// Other (99), the fallback of every lookup.
const OTHER: (i64, &str) = (99, "Other");

/// Security event 4624, as the mapping reads it.
pub struct Logon<'a> {
    /// `None` when the value is not an integer (maps to Other).
    pub logon_type: Option<i64>,
    pub target_user_name: Cow<'a, str>,
    pub target_domain_name: Cow<'a, str>,
    pub target_user_sid: Option<Cow<'a, str>>,
    /// `None` for `-`, which Windows writes when there is no source address.
    pub ip_address: Option<IpField<'a>>,
    /// `None` for `-`.
    pub ip_port: Option<u16>,
    /// A `NetBIOS` name: mapped to `src_endpoint.hostname`, not resolved to a host entity.
    pub workstation_name: Cow<'a, str>,
    /// `None` when the field is not a string (maps to Other).
    pub authentication_package_name: Option<Cow<'a, str>>,
}

impl<'a> Logon<'a> {
    pub const CONSUMED: [&'static str; 8] = [
        "LogonType",
        "TargetUserName",
        "TargetDomainName",
        "TargetUserSid",
        "IpAddress",
        "IpPort",
        "WorkstationName",
        "AuthenticationPackageName",
    ];

    pub fn read(record: &WinlogRecord<'_, 'a>) -> Result<Self, NormaliseError> {
        let ed = record.event_data();
        Ok(Self {
            logon_type: ed.opt_int_coerced("LogonType")?,
            target_user_name: ed.str("TargetUserName")?,
            target_domain_name: ed.str("TargetDomainName")?,
            target_user_sid: ed.truthy_str("TargetUserSid")?,
            ip_address: if ed.is_dash("IpAddress")? {
                None
            } else {
                Some(ed.ip("IpAddress")?)
            },
            ip_port: if ed.is_dash("IpPort")? {
                None
            } else {
                Some(ed.port_coerced("IpPort")?)
            },
            workstation_name: ed.str("WorkstationName")?,
            authentication_package_name: ed.str_or_other("AuthenticationPackageName")?,
        })
    }
}

/// Security 4624 → OCSF Authentication (3002), Logon (1).
#[derive(Debug, Clone, Copy, Default)]
pub struct Security4624;

impl Normaliser for Security4624 {
    fn source_type(&self) -> &'static str {
        SOURCE_WINDOWS_SECURITY
    }

    fn event_id(&self) -> u32 {
        4624
    }

    fn normalise(&self, record: &WinlogRecord<'_, '_>) -> Result<OcsfEvent, NormaliseError> {
        let raw = Logon::read(record)?;
        let host = record.host()?;
        let activity_id = ActivityId::known::<1>();
        let mut base = base(
            record,
            product(),
            OcsfClass {
                class_uid: 3002,
                class_name: "Authentication",
                category_name: "Identity & Access Management",
                activity_id: activity_id.id(),
                activity_name: "Logon",
                type_name: None,
            },
            &Logon::CONSUMED,
        )?;
        base.status = Some("Success".to_owned());
        let (domain, name) = (&raw.target_domain_name, &raw.target_user_name);
        base.observables
            .extend(observable("user", EntityType::User, user_key(domain, name)));
        let ip = match &raw.ip_address {
            Some(IpField::Valid(ip)) => Some(ip.clone().into_owned()),
            Some(IpField::Invalid) => {
                record.keep_unmapped(&mut base, "IpAddress")?;
                None
            }
            None => None,
        };
        if let Some(ip) = &ip {
            base.observables
                .extend(observable("src_endpoint.ip", EntityType::Ip, ip.clone()));
        }
        let (logon_type_id, logon_type) =
            record.or_other(&mut base, "LogonType", logon_type(raw.logon_type), OTHER)?;
        let (auth_protocol_id, auth_protocol) = record.or_other(
            &mut base,
            "AuthenticationPackageName",
            auth_protocol(raw.authentication_package_name.as_deref()),
            OTHER,
        )?;
        Ok(Authentication {
            class_uid: ConstInt,
            category_uid: ConstInt,
            base,
            activity_id,
            status_id: Some(1),
            user: user(domain, name, raw.target_user_sid.as_deref()),
            src_endpoint: Some(NetworkEndpoint {
                ip,
                port: raw.ip_port,
                hostname: Some(raw.workstation_name.into_owned()),
                ..NetworkEndpoint::default()
            }),
            dst_endpoint: Some(NetworkEndpoint {
                hostname: Some(host.into_owned()),
                ..NetworkEndpoint::default()
            }),
            logon_type_id: Some(logon_type_id),
            logon_type: Some(logon_type.to_owned()),
            auth_protocol_id: Some(auth_protocol_id),
            auth_protocol: Some(auth_protocol.to_owned()),
            is_remote: Some(matches!(raw.logon_type, Some(3 | 8 | 10 | 12))),
            is_mfa: None,
            service: None,
            session: None,
        }
        .into())
    }
}

// ---- 5140: network share accessed → SMB Activity: Other ("Share Access") ------------------

/// Security event 5140, as the mapping reads it.
pub struct ShareAccess<'a> {
    pub share_name: Cow<'a, str>,
    pub subject_user_name: Cow<'a, str>,
    pub subject_domain_name: Cow<'a, str>,
    pub subject_user_sid: Option<Cow<'a, str>>,
    pub ip_address: IpField<'a>,
    pub ip_port: u16,
}

impl<'a> ShareAccess<'a> {
    pub const CONSUMED: [&'static str; 6] = [
        "ShareName",
        "SubjectUserName",
        "SubjectDomainName",
        "SubjectUserSid",
        "IpAddress",
        "IpPort",
    ];

    pub fn read(record: &WinlogRecord<'_, 'a>) -> Result<Self, NormaliseError> {
        let ed = record.event_data();
        Ok(Self {
            share_name: ed.str("ShareName")?,
            subject_user_name: ed.str("SubjectUserName")?,
            subject_domain_name: ed.str("SubjectDomainName")?,
            subject_user_sid: ed.truthy_str("SubjectUserSid")?,
            ip_address: ed.ip("IpAddress")?,
            ip_port: ed.port_coerced("IpPort")?,
        })
    }
}

/// Security 5140 → OCSF SMB Activity (4006), Other (99), `activity_name` "Share Access".
///
/// OCSF 1.10.0 SMB activities are file operations; a share connect has none, so it is
/// Other rather than a misleading File Open (plan 0002).
#[derive(Debug, Clone, Copy, Default)]
pub struct Security5140;

impl Normaliser for Security5140 {
    fn source_type(&self) -> &'static str {
        SOURCE_WINDOWS_SECURITY
    }

    fn event_id(&self) -> u32 {
        5140
    }

    fn normalise(&self, record: &WinlogRecord<'_, '_>) -> Result<OcsfEvent, NormaliseError> {
        let raw = ShareAccess::read(record)?;
        let activity_id = ActivityId::OTHER;
        let mut base = base(
            record,
            product(),
            OcsfClass {
                class_uid: 4006,
                class_name: "SMB Activity",
                category_name: "Network Activity",
                activity_id: activity_id.id(),
                activity_name: "Share Access",
                type_name: Some("SMB Activity: Other"),
            },
            &ShareAccess::CONSUMED,
        )?;
        let (domain, name) = (&raw.subject_domain_name, &raw.subject_user_name);
        base.actor = Some(Actor {
            user: Some(user(domain, name, raw.subject_user_sid.as_deref())),
            process: None,
            app_name: None,
            session: None,
            extra: Extra::new(),
        });
        base.observables.extend(observable(
            "actor.user",
            EntityType::User,
            user_key(domain, name),
        ));
        match raw.ip_address.valid() {
            Some(ip) => base.observables.extend(observable(
                "src_endpoint.ip",
                EntityType::Ip,
                ip.to_owned(),
            )),
            None => record.keep_unmapped(&mut base, "IpAddress")?,
        }
        Ok(SmbActivity {
            class_uid: ConstInt,
            category_uid: ConstInt,
            base,
            activity_id,
            status_id: None,
            share: raw.share_name.into_owned(),
            share_type_id: Some(1),
            share_type: Some("File".to_owned()),
            src_endpoint: Some(NetworkEndpoint {
                ip: raw.ip_address.into_valid().map(Cow::into_owned),
                port: Some(raw.ip_port),
                ..NetworkEndpoint::default()
            }),
            dst_endpoint: None,
            file: None,
        }
        .into())
    }
}

// ---- 7045: service installed → Windows Service Activity: Create ---------------------------

/// OCSF `service_start_type_id` for a 7045 `StartType`; `None` for others (Other, 99).
fn start_type(start_type: Option<&str>) -> Option<i64> {
    match start_type? {
        "boot start" => Some(1),
        "system start" => Some(2),
        "auto start" => Some(3),
        "demand start" => Some(4),
        "disabled" => Some(5),
        _ => None,
    }
}

/// OCSF `service_type_id` for a 7045 `ServiceType`; `None` for others (Other, 99).
fn service_type(service_type: Option<&str>) -> Option<i64> {
    match service_type? {
        "kernel mode driver" => Some(1),
        "file system driver" => Some(2),
        "user mode service" => Some(3),
        _ => None,
    }
}

/// System event 7045, as the mapping reads it.
pub struct ServiceInstalled<'a> {
    pub service_name: Cow<'a, str>,
    pub image_path: Cow<'a, str>,
    /// `None` when the field is not a string (maps to Other).
    pub service_type: Option<Cow<'a, str>>,
    /// `None` when the field is not a string (maps to Other).
    pub start_type: Option<Cow<'a, str>>,
    pub account_name: Cow<'a, str>,
}

impl<'a> ServiceInstalled<'a> {
    pub const CONSUMED: [&'static str; 5] = [
        "ServiceName",
        "ImagePath",
        "ServiceType",
        "StartType",
        "AccountName",
    ];

    pub fn read(record: &WinlogRecord<'_, 'a>) -> Result<Self, NormaliseError> {
        let ed = record.event_data();
        Ok(Self {
            service_name: ed.str("ServiceName")?,
            image_path: ed.str("ImagePath")?,
            service_type: ed.str_or_other("ServiceType")?,
            start_type: ed.str_or_other("StartType")?,
            account_name: ed.str("AccountName")?,
        })
    }
}

/// 7045 → OCSF Windows Service Activity (201004), Create (1).
#[derive(Debug, Clone, Copy, Default)]
pub struct Security7045;

impl Normaliser for Security7045 {
    fn source_type(&self) -> &'static str {
        SOURCE_WINDOWS_SECURITY
    }

    fn event_id(&self) -> u32 {
        7045
    }

    fn normalise(&self, record: &WinlogRecord<'_, '_>) -> Result<OcsfEvent, NormaliseError> {
        let raw = ServiceInstalled::read(record)?;
        let host = record.host()?;
        let activity_id = ActivityId::known::<1>();
        let mut base = base(
            record,
            product(),
            OcsfClass {
                class_uid: 201_004,
                class_name: "Windows Service Activity",
                category_name: "System Activity",
                activity_id: activity_id.id(),
                activity_name: "Create",
                type_name: None,
            },
            &ServiceInstalled::CONSUMED,
        )?;
        let mut key = host.to_lowercase();
        key.push('|');
        key.push_str(&raw.service_name.to_lowercase());
        base.observables
            .extend(observable("win_service.name", EntityType::Service, key));
        let service_start_type_id = record.or_other(
            &mut base,
            "StartType",
            start_type(raw.start_type.as_deref()),
            OTHER.0,
        )?;
        let service_type_id = record.or_other(
            &mut base,
            "ServiceType",
            service_type(raw.service_type.as_deref()),
            OTHER.0,
        )?;
        Ok(WindowsServiceActivity {
            class_uid: ConstInt,
            category_uid: ConstInt,
            base,
            activity_id,
            status_id: None,
            win_service: WinService {
                name: raw.service_name.into_owned(),
                cmd_line: Some(raw.image_path.into_owned()),
                service_start_type_id: Some(service_start_type_id),
                service_type_id: Some(service_type_id),
                service_start_name: Some(raw.account_name.into_owned()),
                extra: Extra::new(),
            },
        }
        .into())
    }
}
