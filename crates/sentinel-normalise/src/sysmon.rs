//! Sysmon (`sentinelsourcetype` `sysmon`): events 1, 3 and 10.
//!
//! Mirrors `sysmon_1`, `sysmon_3` and `sysmon_10` in `scripts/synthetic/reference_scenario.py`.

use std::borrow::Cow;

use sentinel_core::udm::ocsf::{Actor, ConnectionInfo, Extra, NetworkEndpoint, Process, Product};
use sentinel_core::udm::{ConstInt, EntityType, NetworkActivity, OcsfEvent, ProcessActivity};

use crate::error::{FieldProblem, NormaliseError};
use crate::winlog::{
    OcsfClass, SHA256, WinlogRecord, base, basename, file, observable, process_key, split_user,
    user, user_key,
};
use crate::{Normaliser, SOURCE_SYSMON};

fn product() -> Product {
    Product {
        name: "Sysmon".to_owned(),
        vendor_name: "Microsoft".to_owned(),
        version: None,
        uid: None,
        extra: Extra::new(),
    }
}

const PROCESS_ACTIVITY: (u32, &str, &str) = (1007, "Process Activity", "System Activity");

// ---- Event 1: process create → Process Activity: Launch -----------------------------------

/// Sysmon event 1, as the mapping reads it.
#[derive(Debug)]
pub struct ProcessCreate<'a> {
    pub image: Cow<'a, str>,
    pub command_line: Cow<'a, str>,
    pub process_id: i64,
    pub process_guid: Cow<'a, str>,
    pub parent_image: Cow<'a, str>,
    pub parent_process_id: i64,
    pub parent_process_guid: Cow<'a, str>,
    pub parent_command_line: Option<Cow<'a, str>>,
    pub user: Cow<'a, str>,
    pub hashes: Option<Cow<'a, str>>,
}

impl<'a> ProcessCreate<'a> {
    /// `event_data` fields the mapping consumes; every other one is `unmapped`.
    pub const CONSUMED: [&'static str; 10] = [
        "Image",
        "CommandLine",
        "ProcessId",
        "ProcessGuid",
        "ParentImage",
        "ParentProcessId",
        "ParentProcessGuid",
        "ParentCommandLine",
        "User",
        "Hashes",
    ];

    pub fn read(record: &WinlogRecord<'_, 'a>) -> Result<Self, NormaliseError> {
        let ed = record.event_data();
        Ok(Self {
            image: ed.str("Image")?,
            command_line: ed.str("CommandLine")?,
            process_id: ed.int("ProcessId")?,
            process_guid: ed.str("ProcessGuid")?,
            parent_image: ed.str("ParentImage")?,
            parent_process_id: ed.int("ParentProcessId")?,
            parent_process_guid: ed.str("ParentProcessGuid")?,
            parent_command_line: ed.opt_str("ParentCommandLine")?,
            user: ed.str("User")?,
            hashes: ed.truthy_str("Hashes")?,
        })
    }
}

/// Sysmon 1 → OCSF Process Activity (1007), Launch (1).
#[derive(Debug, Clone, Copy, Default)]
pub struct Sysmon1;

impl Normaliser for Sysmon1 {
    fn source_type(&self) -> &'static str {
        SOURCE_SYSMON
    }

    fn event_id(&self) -> u32 {
        1
    }

    fn normalise(&self, record: &WinlogRecord<'_, '_>) -> Result<OcsfEvent, NormaliseError> {
        let raw = ProcessCreate::read(record)?;
        let host = record.host()?;
        let (class_uid, class_name, category_name) = PROCESS_ACTIVITY;
        let mut base = base(
            record,
            product(),
            OcsfClass {
                class_uid,
                class_name,
                category_name,
                activity_id: 1,
                activity_name: "Launch",
                type_name: None,
            },
            &ProcessCreate::CONSUMED,
        )?;
        let (domain, name) = split_user(&raw.user);
        let user = user(domain, name, None);
        let ed = record.event_data();
        let process_file = file(&raw.image, raw.hashes.as_deref(), (&ed, "Hashes"))?;
        let parent = Process {
            pid: Some(raw.parent_process_id),
            uid: Some(raw.parent_process_guid.clone().into_owned()),
            name: Some(basename(&raw.parent_image).to_owned()),
            cmd_line: raw.parent_command_line.map(Cow::into_owned),
            file: Some(file(&raw.parent_image, None, (&ed, "ParentImage"))?),
            ..Process::default()
        };
        let sha256: Vec<String> = process_file
            .hashes
            .iter()
            .flatten()
            .filter(|h| h.algorithm_id == SHA256)
            .map(|h| h.value.clone())
            .collect();
        let process = Process {
            pid: Some(raw.process_id),
            uid: Some(raw.process_guid.clone().into_owned()),
            name: Some(basename(&raw.image).to_owned()),
            cmd_line: Some(raw.command_line.into_owned()),
            created_time: Some(base.time),
            file: Some(process_file),
            user: Some(user.clone()),
            parent_process: Some(Box::new(parent.clone())),
            extra: Extra::new(),
        };
        base.actor = Some(Actor {
            user: Some(user),
            process: Some(parent),
            extra: Extra::new(),
        });
        base.observables.extend([
            observable("actor.user", EntityType::User, user_key(domain, name)),
            observable(
                "process",
                EntityType::Process,
                process_key(&host, &raw.process_guid),
            ),
            observable(
                "actor.process",
                EntityType::Process,
                process_key(&host, &raw.parent_process_guid),
            ),
        ]);
        base.observables.extend(
            sha256
                .into_iter()
                .map(|h| observable("process.file.hashes", EntityType::File, h)),
        );
        Ok(ProcessActivity {
            class_uid: ConstInt,
            category_uid: ConstInt,
            base,
            process,
            requested_permissions: None,
            actual_permissions: None,
        }
        .into())
    }
}

// ---- Event 3: network connection → Network Activity: Open ---------------------------------

/// Sysmon event 3, as the mapping reads it.
#[derive(Debug)]
pub struct NetworkConnect<'a> {
    pub image: Cow<'a, str>,
    pub process_id: i64,
    pub process_guid: Cow<'a, str>,
    pub user: Cow<'a, str>,
    pub protocol: Cow<'a, str>,
    pub protocol_num: i64,
    pub initiated: bool,
    pub source_ip: Cow<'a, str>,
    pub source_port: u16,
    pub destination_ip: Cow<'a, str>,
    pub destination_port: u16,
}

impl<'a> NetworkConnect<'a> {
    pub const CONSUMED: [&'static str; 10] = [
        "Image",
        "ProcessId",
        "ProcessGuid",
        "User",
        "Protocol",
        "Initiated",
        "SourceIp",
        "SourcePort",
        "DestinationIp",
        "DestinationPort",
    ];

    pub fn read(record: &WinlogRecord<'_, 'a>) -> Result<Self, NormaliseError> {
        let ed = record.event_data();
        let protocol = ed.str("Protocol")?;
        let protocol_num = match protocol.as_ref() {
            "tcp" => 6,
            "udp" => 17,
            _ => return Err(ed.error("Protocol", FieldProblem::Unsupported)),
        };
        Ok(Self {
            image: ed.str("Image")?,
            process_id: ed.int("ProcessId")?,
            process_guid: ed.str("ProcessGuid")?,
            user: ed.str("User")?,
            protocol,
            protocol_num,
            initiated: ed.is_true("Initiated")?,
            source_ip: ed.str("SourceIp")?,
            source_port: ed.port("SourcePort")?,
            destination_ip: ed.str("DestinationIp")?,
            destination_port: ed.port("DestinationPort")?,
        })
    }
}

/// Sysmon 3 → OCSF Network Activity (4001), Open (1).
#[derive(Debug, Clone, Copy, Default)]
pub struct Sysmon3;

impl Normaliser for Sysmon3 {
    fn source_type(&self) -> &'static str {
        SOURCE_SYSMON
    }

    fn event_id(&self) -> u32 {
        3
    }

    fn normalise(&self, record: &WinlogRecord<'_, '_>) -> Result<OcsfEvent, NormaliseError> {
        let raw = NetworkConnect::read(record)?;
        let host = record.host()?;
        let mut base = base(
            record,
            product(),
            OcsfClass {
                class_uid: 4001,
                class_name: "Network Activity",
                category_name: "Network Activity",
                activity_id: 1,
                activity_name: "Open",
                type_name: None,
            },
            &NetworkConnect::CONSUMED,
        )?;
        let ed = record.event_data();
        let (domain, name) = split_user(&raw.user);
        base.actor = Some(Actor {
            user: Some(user(domain, name, None)),
            process: Some(Process {
                pid: Some(raw.process_id),
                uid: Some(raw.process_guid.clone().into_owned()),
                name: Some(basename(&raw.image).to_owned()),
                file: Some(file(&raw.image, None, (&ed, "Image"))?),
                ..Process::default()
            }),
            extra: Extra::new(),
        });
        base.observables.extend([
            observable("actor.user", EntityType::User, user_key(domain, name)),
            observable(
                "actor.process",
                EntityType::Process,
                process_key(&host, &raw.process_guid),
            ),
            observable(
                "src_endpoint.ip",
                EntityType::Ip,
                raw.source_ip.clone().into_owned(),
            ),
            observable(
                "dst_endpoint.ip",
                EntityType::Ip,
                raw.destination_ip.clone().into_owned(),
            ),
        ]);
        let (direction_id, direction) = if raw.initiated {
            (2, "Outbound")
        } else {
            (1, "Inbound")
        };
        Ok(NetworkActivity {
            class_uid: ConstInt,
            category_uid: ConstInt,
            base,
            src_endpoint: NetworkEndpoint {
                ip: Some(raw.source_ip.into_owned()),
                port: Some(raw.source_port),
                ..NetworkEndpoint::default()
            },
            dst_endpoint: NetworkEndpoint {
                ip: Some(raw.destination_ip.into_owned()),
                port: Some(raw.destination_port),
                ..NetworkEndpoint::default()
            },
            connection_info: Some(ConnectionInfo {
                protocol_name: Some(raw.protocol.into_owned()),
                protocol_num: Some(raw.protocol_num),
                direction_id: Some(direction_id),
                direction: Some(direction.to_owned()),
                extra: Extra::new(),
            }),
        }
        .into())
    }
}

// ---- Event 10: process access → Process Activity: Open ------------------------------------

/// Sysmon event 10, as the mapping reads it.
#[derive(Debug)]
pub struct ProcessAccess<'a> {
    pub source_image: Cow<'a, str>,
    pub source_process_id: i64,
    pub source_process_guid: Cow<'a, str>,
    pub source_user: Cow<'a, str>,
    pub target_image: Cow<'a, str>,
    pub target_process_id: i64,
    pub target_process_guid: Cow<'a, str>,
    /// `GrantedAccess`, the access mask the handle was granted.
    pub granted_access: i64,
}

impl<'a> ProcessAccess<'a> {
    pub const CONSUMED: [&'static str; 8] = [
        "SourceImage",
        "SourceProcessId",
        "SourceProcessGUID",
        "SourceUser",
        "TargetImage",
        "TargetProcessId",
        "TargetProcessGUID",
        "GrantedAccess",
    ];

    pub fn read(record: &WinlogRecord<'_, 'a>) -> Result<Self, NormaliseError> {
        let ed = record.event_data();
        Ok(Self {
            source_image: ed.str("SourceImage")?,
            source_process_id: ed.int("SourceProcessId")?,
            source_process_guid: ed.str("SourceProcessGUID")?,
            source_user: ed.str("SourceUser")?,
            target_image: ed.str("TargetImage")?,
            target_process_id: ed.int("TargetProcessId")?,
            target_process_guid: ed.str("TargetProcessGUID")?,
            granted_access: ed.hex_int("GrantedAccess")?,
        })
    }
}

/// Sysmon 10 → OCSF Process Activity (1007), Open (3); `actual_permissions` = `GrantedAccess`.
#[derive(Debug, Clone, Copy, Default)]
pub struct Sysmon10;

impl Normaliser for Sysmon10 {
    fn source_type(&self) -> &'static str {
        SOURCE_SYSMON
    }

    fn event_id(&self) -> u32 {
        10
    }

    fn normalise(&self, record: &WinlogRecord<'_, '_>) -> Result<OcsfEvent, NormaliseError> {
        let raw = ProcessAccess::read(record)?;
        let host = record.host()?;
        let (class_uid, class_name, category_name) = PROCESS_ACTIVITY;
        let mut base = base(
            record,
            product(),
            OcsfClass {
                class_uid,
                class_name,
                category_name,
                activity_id: 3,
                activity_name: "Open",
                type_name: None,
            },
            &ProcessAccess::CONSUMED,
        )?;
        let ed = record.event_data();
        let (domain, name) = split_user(&raw.source_user);
        base.actor = Some(Actor {
            user: Some(user(domain, name, None)),
            process: Some(Process {
                pid: Some(raw.source_process_id),
                uid: Some(raw.source_process_guid.clone().into_owned()),
                name: Some(basename(&raw.source_image).to_owned()),
                file: Some(file(&raw.source_image, None, (&ed, "SourceImage"))?),
                ..Process::default()
            }),
            extra: Extra::new(),
        });
        base.observables.extend([
            observable("actor.user", EntityType::User, user_key(domain, name)),
            observable(
                "actor.process",
                EntityType::Process,
                process_key(&host, &raw.source_process_guid),
            ),
            observable(
                "process",
                EntityType::Process,
                process_key(&host, &raw.target_process_guid),
            ),
        ]);
        Ok(ProcessActivity {
            class_uid: ConstInt,
            category_uid: ConstInt,
            base,
            process: Process {
                pid: Some(raw.target_process_id),
                uid: Some(raw.target_process_guid.into_owned()),
                name: Some(basename(&raw.target_image).to_owned()),
                file: Some(file(&raw.target_image, None, (&ed, "TargetImage"))?),
                ..Process::default()
            },
            requested_permissions: None,
            actual_permissions: Some(raw.granted_access),
        }
        .into())
    }
}
