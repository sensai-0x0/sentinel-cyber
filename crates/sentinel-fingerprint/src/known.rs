//! Known threats: the catalogue (`schemas/threats/known-threats.v1.json`) as a Rust enum, with one
//! detection **stub** per threat.
//!
//! A stub is a fixed, typed predicate over one normalised OCSF event. It runs where S0 will run:
//! after ingest and normalisation, on the [`OcsfEvent`] the normaliser produced, never on raw source
//! text. Each stub is replaced by the JSON fingerprint with the same id when plan 0007 P0 and P2
//! land; until then it names the threat, its ATT&CK mapping and its severity floor, and returns a
//! [`StubHit`] that says which condition matched.
//!
//! Stubs never allocate, never echo event content (a hit's `reason` is a static string), and are
//! deliberately simple: they are placeholders for coverage, not tuned detections. Expect false
//! positives on look-alikes (the catalogue entry's `stub` text says exactly what is matched).

use sentinel_core::udm::ocsf::Process;
use sentinel_core::udm::{Authentication, EventId, HttpActivity, OcsfEvent, ProcessActivity};

use crate::text::{basename, contains_ci, ends_with_ci, eq_ci};

/// A known threat Sentinel has a detection (today, a stub) for.
///
/// The variant order is the catalogue order. Adding a variant means adding the catalogue entry, the
/// [`ThreatInfo`], the stub, the Python member (`sentinel_udm.threats.KnownThreat`) and tests: the
/// parity tests on both sides fail until all of them agree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum KnownThreat {
    /// T1003.001: LSASS memory read (Sysmon 10).
    LsassMemoryAccess,
    /// T1059.001, T1027.010: PowerShell with `-EncodedCommand` (Sysmon 1).
    PowershellEncodedCommand,
    /// T1543.003, T1569.002: a service whose image runs a shell or lives somewhere odd (Security 7045).
    SuspiciousServiceInstall,
    /// T1021.002: `ADMIN$` or a drive share opened (Security 5140).
    AdminShareAccess,
    /// T1550.002: network logon over NTLM (Security 4624).
    NtlmNetworkLogon,
    /// T1071.004: DNS name with a very long label (Sysmon 22).
    DnsLongLabel,
    /// T1105: executable or script fetched over HTTP (proxy).
    ToolDownload,
    /// T1567.002: upload to file sharing or personal storage (proxy).
    UploadToFileSharing,
    /// T1114.003: mailbox inbox rule created or changed (M365).
    InboxRuleChange,
    /// T1098.003: Azure role assignment written (Azure Activity).
    CloudRoleAssignment,
    /// T1059.004: `PostgreSQL` `COPY … PROGRAM` (pgAudit).
    DatabaseCopyProgram,
    /// T1543.001: launch agent plist created (macOS Endpoint Security).
    MacosLaunchAgent,
}

/// The lowest severity a hit can have (plan 0007 §4.4 `severity_floor`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SeverityFloor {
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

impl SeverityFloor {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Informational => "informational",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// The OCSF `severity_id` (1 Informational … 5 Critical).
    #[must_use]
    pub const fn ocsf_severity_id(self) -> u8 {
        match self {
            Self::Informational => 1,
            Self::Low => 2,
            Self::Medium => 3,
            Self::High => 4,
            Self::Critical => 5,
        }
    }
}

/// One ATT&CK technique under one tactic (ATT&CK v20.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttackRef {
    pub technique: &'static str,
    pub tactic: &'static str,
}

/// A source record that carries the evidence: `sentinelsourcetype` and its event code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceRef {
    pub source_type: &'static str,
    pub event_code: &'static str,
}

/// A catalogue entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThreatInfo {
    /// The fingerprint id the JSON rule will use: stable forever.
    pub id: &'static str,
    pub title: &'static str,
    pub attack: &'static [AttackRef],
    pub severity_floor: SeverityFloor,
    /// The OCSF class the stub reads.
    pub class_uid: u32,
    /// The OCSF activities the stub reads; empty means any.
    pub activity_ids: &'static [u8],
    pub sources: &'static [SourceRef],
    /// Whether the Rust normaliser handles the source today (otherwise plan 0006 step C).
    pub rust_normaliser: bool,
    /// What the stub matches, in words.
    pub stub: &'static str,
}

/// A stub matched one event. Content-free: `reason` is static text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StubHit<'e> {
    pub threat: KnownThreat,
    /// The normalised event that matched (`metadata.uid`).
    pub event_id: &'e EventId,
    /// Which condition matched.
    pub reason: &'static str,
}

// Macros, not `const fn`s: a struct literal inside `&[...]` is promoted to `'static`, a call is not.
macro_rules! a {
    ($technique:literal, $tactic:literal $(,)?) => {
        AttackRef {
            technique: $technique,
            tactic: $tactic,
        }
    };
}

macro_rules! s {
    ($source_type:literal, $event_code:literal $(,)?) => {
        SourceRef {
            source_type: $source_type,
            event_code: $event_code,
        }
    };
}

impl KnownThreat {
    /// Every known threat, in catalogue order.
    pub const ALL: [Self; 12] = [
        Self::LsassMemoryAccess,
        Self::PowershellEncodedCommand,
        Self::SuspiciousServiceInstall,
        Self::AdminShareAccess,
        Self::NtlmNetworkLogon,
        Self::DnsLongLabel,
        Self::ToolDownload,
        Self::UploadToFileSharing,
        Self::InboxRuleChange,
        Self::CloudRoleAssignment,
        Self::DatabaseCopyProgram,
        Self::MacosLaunchAgent,
    ];

    /// The catalogue entry.
    #[must_use]
    #[allow(clippy::too_many_lines)] // one entry per threat, mirroring the JSON catalogue
    pub const fn info(self) -> &'static ThreatInfo {
        match self {
            Self::LsassMemoryAccess => &ThreatInfo {
                id: "fp-cred-lsass-memory-access",
                title: "LSASS process memory opened for reading",
                attack: &[a!("T1003.001", "TA0006")],
                severity_floor: SeverityFloor::High,
                class_uid: 1007,
                activity_ids: &[3],
                sources: &[s!("sysmon", "10")],
                rust_normaliser: true,
                stub: "The target image is lsass.exe and the granted access includes PROCESS_VM_READ (0x0010).",
            },
            Self::PowershellEncodedCommand => &ThreatInfo {
                id: "fp-exec-powershell-encoded-command",
                title: "PowerShell started with an encoded command",
                attack: &[a!("T1059.001", "TA0002"), a!("T1027.010", "TA0005")],
                severity_floor: SeverityFloor::Medium,
                class_uid: 1007,
                activity_ids: &[1],
                sources: &[s!("sysmon", "1")],
                rust_normaliser: true,
                stub: "The image is powershell.exe or pwsh.exe and a switch (after -, /, or a Unicode dash) is a prefix of EncodedCommand, or is ec.",
            },
            Self::SuspiciousServiceInstall => &ThreatInfo {
                id: "fp-pers-suspicious-service-install",
                title: "Service installed with a suspicious image path",
                attack: &[
                    a!("T1543.003", "TA0003"),
                    a!("T1543.003", "TA0004"),
                    a!("T1569.002", "TA0002"),
                ],
                severity_floor: SeverityFloor::High,
                class_uid: 201_004,
                activity_ids: &[1],
                sources: &[s!("windows-security", "7045")],
                rust_normaliser: true,
                stub: "The service image path runs a shell or script host, or lives in a user-writable or admin-share path.",
            },
            Self::AdminShareAccess => &ThreatInfo {
                id: "fp-lat-admin-share-access",
                title: "Administrative share accessed over SMB",
                attack: &[a!("T1021.002", "TA0008")],
                severity_floor: SeverityFloor::Medium,
                class_uid: 4006,
                activity_ids: &[99],
                sources: &[s!("windows-security", "5140")],
                rust_normaliser: true,
                stub: "The share name is ADMIN$ or a drive share (C$, D$, ...).",
            },
            Self::NtlmNetworkLogon => &ThreatInfo {
                id: "fp-lat-ntlm-network-logon",
                title: "Network logon authenticated with NTLM",
                attack: &[a!("T1550.002", "TA0008")],
                severity_floor: SeverityFloor::Low,
                class_uid: 3002,
                activity_ids: &[1],
                sources: &[s!("windows-security", "4624")],
                rust_normaliser: true,
                stub: "Logon type Network (3) with protocol NTLM, by a user that is neither anonymous nor a machine account.",
            },
            Self::DnsLongLabel => &ThreatInfo {
                id: "fp-c2-dns-long-label",
                title: "DNS query with an unusually long name",
                attack: &[a!("T1071.004", "TA0011")],
                severity_floor: SeverityFloor::Medium,
                class_uid: 4003,
                activity_ids: &[1, 2, 6],
                sources: &[s!("sysmon", "22")],
                rust_normaliser: false,
                stub: "A label of 50 or more characters, or a hostname of 150 or more.",
            },
            Self::ToolDownload => &ThreatInfo {
                id: "fp-c2-tool-download",
                title: "Executable or script downloaded over HTTP",
                attack: &[a!("T1105", "TA0011")],
                severity_floor: SeverityFloor::Low,
                class_uid: 4002,
                activity_ids: &[3],
                sources: &[s!("web-proxy", "GET")],
                rust_normaliser: false,
                stub: "A GET whose URL path ends in an executable or script extension (.exe, .dll, .ps1, .hta, .vbs, .js, .bat, .cmd, .scr, .msi, .lnk).",
            },
            Self::UploadToFileSharing => &ThreatInfo {
                id: "fp-exfil-upload-to-file-sharing",
                title: "Upload to a file-sharing or personal-storage site",
                attack: &[a!("T1567.002", "TA0010")],
                severity_floor: SeverityFloor::Medium,
                class_uid: 4002,
                activity_ids: &[6, 7],
                sources: &[s!("web-proxy", "POST"), s!("web-proxy", "PUT")],
                rust_normaliser: false,
                stub: "A POST or PUT to a URL the proxy categorises as file sharing, online storage or personal storage.",
            },
            Self::InboxRuleChange => &ThreatInfo {
                id: "fp-coll-inbox-rule-change",
                title: "Mailbox inbox rule created or changed",
                attack: &[a!("T1114.003", "TA0009")],
                severity_floor: SeverityFloor::Medium,
                class_uid: 6003,
                activity_ids: &[],
                sources: &[
                    s!("m365-audit", "New-InboxRule"),
                    s!("m365-audit", "Set-InboxRule"),
                    s!("m365-audit", "UpdateInboxRules"),
                ],
                rust_normaliser: false,
                stub: "The operation is New-InboxRule, Set-InboxRule or UpdateInboxRules.",
            },
            Self::CloudRoleAssignment => &ThreatInfo {
                id: "fp-priv-cloud-role-assignment",
                title: "Azure role assignment written",
                attack: &[a!("T1098.003", "TA0003"), a!("T1098.003", "TA0004")],
                severity_floor: SeverityFloor::High,
                class_uid: 6003,
                activity_ids: &[],
                sources: &[s!(
                    "azure-activity",
                    "Microsoft.Authorization/roleAssignments/write",
                )],
                rust_normaliser: false,
                stub: "The operation is Microsoft.Authorization/roleAssignments/write (any case).",
            },
            Self::DatabaseCopyProgram => &ThreatInfo {
                id: "fp-exec-database-copy-program",
                title: "Database ran a shell command through COPY ... PROGRAM",
                attack: &[a!("T1059.004", "TA0002")],
                severity_floor: SeverityFloor::High,
                class_uid: 6005,
                activity_ids: &[],
                sources: &[s!("pgaudit", "COPY")],
                rust_normaliser: false,
                stub: "The statement is a COPY with TO PROGRAM or FROM PROGRAM (any case and spacing).",
            },
            Self::MacosLaunchAgent => &ThreatInfo {
                id: "fp-pers-macos-launch-agent",
                title: "Launch agent property list created",
                attack: &[a!("T1543.001", "TA0003"), a!("T1543.001", "TA0004")],
                severity_floor: SeverityFloor::Medium,
                class_uid: 1001,
                activity_ids: &[1],
                sources: &[s!("macos-eslogger", "create")],
                rust_normaliser: false,
                stub: "A file created under a Library/LaunchAgents directory with a .plist name.",
            },
        }
    }

    /// The fingerprint id (`fp-…`).
    #[must_use]
    pub const fn id(self) -> &'static str {
        self.info().id
    }

    /// The threat with this fingerprint id.
    #[must_use]
    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.id() == id)
    }

    /// Run this threat's stub on one normalised event.
    ///
    /// The event's OCSF class and activity are checked against the catalogue entry first, so a stub
    /// never runs on an event its entry does not name.
    #[must_use]
    pub fn stub_match(self, event: &OcsfEvent) -> Option<StubHit<'_>> {
        let info = self.info();
        if event.class_uid() != info.class_uid
            || !(info.activity_ids.is_empty() || info.activity_ids.contains(&event.activity_id()))
        {
            return None;
        }
        let reason = match (self, event) {
            (Self::LsassMemoryAccess, OcsfEvent::Process(e)) => lsass_memory_access(e),
            (Self::PowershellEncodedCommand, OcsfEvent::Process(e)) => powershell_encoded(e),
            (Self::SuspiciousServiceInstall, OcsfEvent::WindowsService(e)) => e
                .win_service
                .cmd_line
                .as_deref()
                .and_then(suspicious_service_image),
            (Self::AdminShareAccess, OcsfEvent::Smb(e)) => {
                is_admin_share(&e.share).then_some("administrative share opened")
            }
            (Self::NtlmNetworkLogon, OcsfEvent::Authentication(e)) => ntlm_network_logon(e),
            (Self::DnsLongLabel, OcsfEvent::Dns(e)) => dns_long_label(&e.query.hostname),
            (Self::ToolDownload, OcsfEvent::Http(e)) => tool_download(e),
            (Self::UploadToFileSharing, OcsfEvent::Http(e)) => upload_to_file_sharing(e),
            (Self::InboxRuleChange, OcsfEvent::Api(e)) => {
                let op = e.api.operation.as_str();
                (eq_ci(op, "New-InboxRule")
                    || eq_ci(op, "Set-InboxRule")
                    || eq_ci(op, "UpdateInboxRules"))
                .then_some("inbox rule created or changed")
            }
            (Self::CloudRoleAssignment, OcsfEvent::Api(e)) => eq_ci(
                &e.api.operation,
                "Microsoft.Authorization/roleAssignments/write",
            )
            .then_some("Azure role assignment written"),
            (Self::DatabaseCopyProgram, OcsfEvent::Datastore(e)) => e
                .query_info
                .as_ref()
                .is_some_and(|q| is_copy_program(&q.query_string))
                .then_some("COPY ... PROGRAM statement"),
            (Self::MacosLaunchAgent, OcsfEvent::File(e)) => {
                let path = e.file.path.as_deref().unwrap_or(e.file.name.as_str());
                (contains_ci(path, "/Library/LaunchAgents/") && ends_with_ci(path, ".plist"))
                    .then_some("plist created in a LaunchAgents directory")
            }
            _ => None,
        }?;
        Some(StubHit {
            threat: self,
            event_id: &event.base().metadata.uid,
            reason,
        })
    }
}

/// Every stub that matches one normalised event, in catalogue order.
pub fn stub_matches(event: &OcsfEvent) -> impl Iterator<Item = StubHit<'_>> {
    KnownThreat::ALL
        .into_iter()
        .filter_map(move |t| t.stub_match(event))
}

/// The process image: the file name if the normaliser set one, else the process name.
fn image(process: &Process) -> Option<&str> {
    process
        .file
        .as_ref()
        .map(|f| f.name.as_str())
        .or(process.name.as_deref())
}

fn lsass_memory_access(e: &ProcessActivity) -> Option<&'static str> {
    // PROCESS_VM_READ: the right needed to read another process's memory.
    const PROCESS_VM_READ: i64 = 0x0010;
    let lsass = image(&e.process).is_some_and(|t| eq_ci(basename(t), "lsass.exe"));
    let vm_read = e
        .actual_permissions
        .is_some_and(|mask| mask & PROCESS_VM_READ != 0);
    (lsass && vm_read).then_some("target lsass.exe opened with PROCESS_VM_READ")
}

fn powershell_encoded(e: &ProcessActivity) -> Option<&'static str> {
    let is_ps = image(&e.process).is_some_and(|i| {
        let name = basename(i);
        eq_ci(name, "powershell.exe") || eq_ci(name, "pwsh.exe")
    });
    let encoded = e
        .process
        .cmd_line
        .as_deref()
        .is_some_and(has_encoded_command_switch);
    (is_ps && encoded).then_some("powershell launched with -EncodedCommand")
}

fn ntlm_network_logon(e: &Authentication) -> Option<&'static str> {
    // OCSF: logon_type_id 3 = Network, auth_protocol_id 1 = NTLM.
    let user_ok = e
        .user
        .name
        .as_deref()
        .is_some_and(|n| !n.is_empty() && !n.ends_with('$') && !eq_ci(n, "ANONYMOUS LOGON"));
    (e.logon_type_id == Some(3) && e.auth_protocol_id == Some(1) && user_ok)
        .then_some("network logon (type 3) over NTLM")
}

fn dns_long_label(hostname: &str) -> Option<&'static str> {
    let host = hostname.trim_end_matches('.');
    let long_label = host.split('.').any(|label| label.len() >= 50);
    (long_label || host.len() >= 150)
        .then_some("DNS name with a label of 50+ or a total of 150+ characters")
}

fn tool_download(e: &HttpActivity) -> Option<&'static str> {
    const EXTENSIONS: [&str; 11] = [
        ".exe", ".dll", ".ps1", ".hta", ".vbs", ".js", ".bat", ".cmd", ".scr", ".msi", ".lnk",
    ];
    let url = e.http_request.url.as_ref()?;
    let path = url.path.as_deref().or_else(|| {
        url.url_string
            .as_deref()
            .map(|u| u.split(['?', '#']).next().unwrap_or(u))
    })?;
    EXTENSIONS
        .iter()
        .any(|ext| ends_with_ci(path, ext))
        .then_some("GET of an executable or script file")
}

fn upload_to_file_sharing(e: &HttpActivity) -> Option<&'static str> {
    const CATEGORIES: [&str; 4] = [
        "file shar",
        "online storage",
        "personal storage",
        "cloud storage",
    ];
    let categories = e.http_request.url.as_ref()?.categories.as_deref()?;
    categories
        .iter()
        .any(|c| CATEGORIES.iter().any(|want| contains_ci(c, want)))
        .then_some("upload to a file-sharing or storage category")
}

/// PowerShell accepts any unambiguous prefix of `-EncodedCommand` (down to `-e`) and the alias
/// `-ec`, introduced by `-`, `/` or a Unicode dash (en, em, horizontal bar).
fn has_encoded_command_switch(cmd_line: &str) -> bool {
    const FULL: &str = "encodedcommand";
    cmd_line.split_whitespace().any(|token| {
        let Some(first) = token.chars().next() else {
            return false;
        };
        if !matches!(first, '-' | '/' | '\u{2013}' | '\u{2014}' | '\u{2015}') {
            return false;
        }
        let switch = token.get(first.len_utf8()..).unwrap_or_default();
        let switch = switch.split(':').next().unwrap_or(switch);
        eq_ci(switch, "ec")
            || (!switch.is_empty()
                && switch.len() <= FULL.len()
                && FULL
                    .as_bytes()
                    .get(..switch.len())
                    .is_some_and(|p| p.eq_ignore_ascii_case(switch.as_bytes())))
    })
}

/// Why a service image path is suspicious, if it is.
fn suspicious_service_image(image: &str) -> Option<&'static str> {
    const HOSTS: [&str; 10] = [
        "cmd.exe",
        "cmd /c",
        "%comspec%",
        "powershell",
        "pwsh",
        "mshta",
        "rundll32",
        "regsvr32",
        "wscript",
        "cscript",
    ];
    const PLACES: [&str; 5] = [
        "\\temp\\",
        "\\appdata\\",
        "\\users\\public\\",
        "admin$",
        "\\\\127.0.0.1\\",
    ];
    if HOSTS.iter().any(|h| contains_ci(image, h)) {
        Some("service image runs a shell or script host")
    } else if PLACES.iter().any(|p| contains_ci(image, p)) {
        Some("service image in a user-writable or admin-share path")
    } else {
        None
    }
}

/// `ADMIN$` or a one-letter drive share, after any `\\server\` prefix.
fn is_admin_share(share: &str) -> bool {
    let name = basename(share);
    let bytes = name.as_bytes();
    eq_ci(name, "ADMIN$")
        || (bytes.len() == 2
            && bytes.first().is_some_and(u8::is_ascii_alphabetic)
            && bytes.get(1) == Some(&b'$'))
}

/// A `COPY` statement with `TO PROGRAM` or `FROM PROGRAM`, in any case and spacing.
fn is_copy_program(query: &str) -> bool {
    let mut words = query.split_ascii_whitespace();
    if !words.next().is_some_and(|w| eq_ci(w, "copy")) {
        return false;
    }
    let mut previous = "";
    for word in words {
        if eq_ci(word, "program") && (eq_ci(previous, "to") || eq_ci(previous, "from")) {
            return true;
        }
        previous = word;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoded_command_switches() {
        for cmd in [
            "powershell -enc SQBFAFgA",
            "powershell.exe -NoP -e SQBFAFgA",
            "pwsh /EncodedCommand SQBFAFgA",
            "powershell \u{2013}ec SQBFAFgA",
            "powershell -EncodedCommand:SQBFAFgA",
        ] {
            assert!(has_encoded_command_switch(cmd), "{cmd}");
        }
        for cmd in [
            "powershell -ExecutionPolicy Bypass -File a.ps1",
            "powershell -ep bypass",
            "powershell -",
            "x -encodedcommandx",
        ] {
            assert!(!has_encoded_command_switch(cmd), "{cmd}");
        }
    }

    #[test]
    fn admin_shares() {
        assert!(is_admin_share("\\\\*\\ADMIN$"));
        assert!(is_admin_share("\\\\*\\c$"));
        assert!(!is_admin_share("\\\\*\\IPC$"));
        assert!(!is_admin_share("\\\\*\\SYSVOL"));
    }

    #[test]
    fn copy_program() {
        assert!(is_copy_program("COPY t TO PROGRAM 'id'"));
        assert!(is_copy_program("copy (select 1)\n  from\tprogram 'curl x'"));
        assert!(!is_copy_program("COPY t TO '/tmp/out.csv'"));
        assert!(!is_copy_program("SELECT 'copy to program'"));
    }

    #[test]
    fn ids_are_unique_and_round_trip() {
        for t in KnownThreat::ALL {
            assert_eq!(KnownThreat::from_id(t.id()), Some(t));
        }
        let mut ids: Vec<_> = KnownThreat::ALL.iter().map(|t| t.id()).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), KnownThreat::ALL.len());
    }
}
