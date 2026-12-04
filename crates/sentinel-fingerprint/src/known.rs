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

use crate::text::{
    basename, contains_ci, contains_folded, ends_with_ci, eq_ci, fold_path, fold_words,
};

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
    /// T1114.003, T1564.008: mailbox inbox rule created or changed (M365).
    InboxRuleChange,
    /// T1098.003: Azure role assignment written (Azure Activity).
    CloudRoleAssignment,
    /// T1059.004: `PostgreSQL` `COPY … PROGRAM` (pgAudit).
    DatabaseCopyProgram,
    /// T1543.001: launch agent plist written (macOS Endpoint Security).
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
                stub: "The image is powershell.exe or pwsh.exe and a switch (after -, /, or a Unicode dash, with any surrounding double quotes removed) is a prefix of EncodedCommand, or is ec.",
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
                stub: "Any token of the service image names a shell or script host (cmd, %COMSPEC%, powershell, pwsh, mshta, rundll32, regsvr32, wscript, cscript; by file name, so wrappers and 8.3 names count), or the image is on a UNC or administrative share, or in a temp, AppData or Public path (including %TEMP%-style variables).",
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
                stub: "A GET whose URL file name, percent-decoded and without trailing slashes or ;params, ends in an executable or script extension (.exe, .dll, .ps1, .hta, .vbs, .bat, .cmd, .scr, .msi, .lnk).",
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
                stub: "A POST or PUT to a URL the proxy categorises as file sharing, file storage, file hosting, online storage, personal storage or cloud storage, with -, _ and / read as spaces (fileshare also counts).",
            },
            Self::InboxRuleChange => &ThreatInfo {
                id: "fp-coll-inbox-rule-change",
                title: "Mailbox inbox rule created or changed",
                attack: &[a!("T1114.003", "TA0009"), a!("T1564.008", "TA0005")],
                severity_floor: SeverityFloor::Medium,
                class_uid: 6003,
                activity_ids: &[],
                sources: &[
                    s!("m365-audit", "New-InboxRule"),
                    s!("m365-audit", "Set-InboxRule"),
                    s!("m365-audit", "UpdateInboxRules"),
                ],
                rust_normaliser: false,
                stub: "The operation is New-InboxRule, Set-InboxRule or UpdateInboxRules. Forwarding (T1114.003) and hiding (T1564.008) rules are not told apart yet; Set-Mailbox forwarding and transport rules are not matched.",
            },
            Self::CloudRoleAssignment => &ThreatInfo {
                id: "fp-priv-cloud-role-assignment",
                title: "Azure role assignment written",
                attack: &[a!("T1098.003", "TA0003"), a!("T1098.003", "TA0004")],
                severity_floor: SeverityFloor::Medium,
                class_uid: 6003,
                activity_ids: &[],
                sources: &[s!(
                    "azure-activity",
                    "Microsoft.Authorization/roleAssignments/write",
                )],
                rust_normaliser: false,
                stub: "The operation is Microsoft.Authorization/roleAssignments/write (any case). Azure Activity logs a Start and a Success event per operation, so one write can match twice; the role is not checked yet.",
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
                stub: "A COPY with TO PROGRAM or FROM PROGRAM in the logged text, found by a lexed scan (comments, quoted text, statements) or a raw word scan that quoting cannot hide; text that only mentions the words also matches.",
            },
            Self::MacosLaunchAgent => &ThreatInfo {
                id: "fp-pers-macos-launch-agent",
                title: "Launch agent property list written",
                attack: &[a!("T1543.001", "TA0003"), a!("T1543.001", "TA0004")],
                severity_floor: SeverityFloor::Medium,
                class_uid: 1001,
                activity_ids: &[1, 3, 5],
                sources: &[s!("macos-eslogger", "create")],
                rust_normaliser: false,
                stub: "A .plist file created, updated or renamed directly into a Library/LaunchAgents directory (any separators, no '..'). For a rename, the profile carries one file, so this matches when that file is the destination.",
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
                is_launch_agent_plist(path).then_some("plist written in a LaunchAgents directory")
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
    // `.js` is left out on purpose: every page load fetches scripts (detection audit M4).
    const EXTENSIONS: [&[u8]; 10] = [
        b".exe", b".dll", b".ps1", b".hta", b".vbs", b".bat", b".cmd", b".scr", b".msi", b".lnk",
    ];
    let url = e.http_request.url.as_ref()?;
    let path = url.path.as_deref().or_else(|| {
        url.url_string
            .as_deref()
            .map(|u| u.split(['?', '#']).next().unwrap_or(u))
    })?;
    let (tail, len) = decoded_file_tail(path);
    let tail = tail.get(..len).unwrap_or_default();
    EXTENSIONS
        .iter()
        .any(|ext| {
            tail.len() >= ext.len()
                && tail
                    .get(tail.len() - ext.len()..)
                    .is_some_and(|t| t.eq_ignore_ascii_case(ext))
        })
        .then_some("GET of an executable or script file")
}

/// The last bytes of a URL path's file name, percent-decoded, after dropping trailing `/` and any
/// `;params` of the last segment, so `/a.exe/`, `/a.ex%65` and `/a.exe;jsessionid=1` all end in
/// `.exe`. Fixed buffer, no allocation; only the last `TAIL` decoded bytes are kept.
fn decoded_file_tail(path: &str) -> ([u8; TAIL], usize) {
    let path = path.trim_end_matches('/');
    let segment_start = path.rfind('/').map_or(0, |i| i + 1);
    let segment = path.get(segment_start..).unwrap_or_default();
    let segment = segment.split(';').next().unwrap_or(segment);
    let mut out = [0_u8; TAIL];
    let mut len = 0;
    let bytes = segment.as_bytes();
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        let decoded = match (b, bytes.get(i + 1), bytes.get(i + 2)) {
            (b'%', Some(&h), Some(&l)) if h.is_ascii_hexdigit() && l.is_ascii_hexdigit() => {
                i += 3;
                hex(h) * 16 + hex(l)
            }
            _ => {
                i += 1;
                b
            }
        };
        if len == TAIL {
            out.copy_within(1.., 0);
            len -= 1;
        }
        if let Some(slot) = out.get_mut(len) {
            *slot = decoded;
            len += 1;
        }
    }
    (out, len)
}

const TAIL: usize = 16;

fn hex(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        _ => b.to_ascii_lowercase().wrapping_sub(b'a').wrapping_add(10),
    }
}

fn upload_to_file_sharing(e: &HttpActivity) -> Option<&'static str> {
    // Compared with `fold_words`, so `online-storage-and-backup` (PAN-OS), `File Storage/Sharing`
    // (Blue Coat) and `FILE_HOST` (Zscaler) all match.
    const CATEGORIES: [&str; 7] = [
        "file shar",
        "fileshar",
        "file stor",
        "file host",
        "online storage",
        "personal storage",
        "cloud storage",
    ];
    let categories = e.http_request.url.as_ref()?.categories.as_deref()?;
    categories
        .iter()
        .any(|c| {
            CATEGORIES
                .iter()
                .any(|want| contains_folded(c, want, fold_words))
        })
        .then_some("upload to a file-sharing or storage category")
}

/// A plist directly in a `Library/LaunchAgents` directory (the only place launchd loads agents
/// from), whatever the separators (`Library//LaunchAgents`). A path with `..` never matches.
fn is_launch_agent_plist(path: &str) -> bool {
    let (mut grandparent, mut parent, mut last) = ("", "", "");
    for part in path.split(['/', '\\']).filter(|p| !p.is_empty()) {
        if part == ".." {
            return false;
        }
        (grandparent, parent, last) = (parent, last, part);
    }
    eq_ci(grandparent, "Library") && eq_ci(parent, "LaunchAgents") && ends_with_ci(last, ".plist")
}

/// PowerShell accepts any unambiguous prefix of `-EncodedCommand` (down to `-e`) and the alias
/// `-ec`, introduced by `-`, `/` or a Unicode dash (en, em, horizontal bar). Windows argument
/// parsing removes double quotes, so `"-enc"` counts too. Caret escapes are not handled because
/// cmd.exe removes them before the process starts, so the process event never carries them.
fn has_encoded_command_switch(cmd_line: &str) -> bool {
    const FULL: &str = "encodedcommand";
    cmd_line.split_whitespace().any(|token| {
        let token = token.trim_matches('"');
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
///
/// Every whitespace token (quotes removed) is reduced to program names: its last path segment
/// on `\` or `/`, and, when that segment has no `.`, also every `/`-separated piece of the last
/// `\` segment, so an attached `/switch` (`cmd/c`) and a forward-slash path with no extension
/// (`C:/Windows/System32/cmd`) both count. Any token with a name that, without `.exe`, is a shell or
/// script host counts, so wrappers (`conhost.exe --headless powershell`) and 8.3 names
/// (`POWERS~1`, `POWERS~2`) count, but `svcmd.exe` and `...\pwshagent\agent.exe` do not. A shell named as a plain argument also counts (accepted false
/// positive). Paths are compared with `/` read as `\`.
fn suspicious_service_image(image: &str) -> Option<&'static str> {
    const HOSTS: [&str; 8] = [
        "cmd",
        "powershell",
        "pwsh",
        "mshta",
        "rundll32",
        "regsvr32",
        "wscript",
        "cscript",
    ];
    const PLACES: [&str; 8] = [
        "\\temp\\",
        "\\appdata\\",
        "\\users\\public\\",
        "%temp%",
        "%tmp%",
        "%public%",
        "%appdata%",
        "%localappdata%",
    ];
    let program = first_token(image);
    let shell = eq_ci(program, "%comspec%")
        || image.split_whitespace().any(|token| {
            any_program_stem(token.trim_matches('"'), |stem| {
                HOSTS.iter().any(|h| eq_ci(stem, h)) || is_powershell_short_name(stem)
            })
        });
    if shell {
        Some("service image runs a shell or script host")
    } else if is_unc(program) || has_admin_share(image) {
        Some("service image on a remote or administrative share")
    } else if PLACES.iter().any(|p| contains_folded(image, p, fold_path)) {
        Some("service image in a user-writable path")
    } else {
        None
    }
}

/// Whether `pred` holds for any program name of a token, each without `.exe`: see
/// [`suspicious_service_image`].
fn any_program_stem(token: &str, pred: impl Fn(&str) -> bool) -> bool {
    let stem = |name: &str| -> bool {
        let name = if ends_with_ci(name, ".exe") {
            name.get(..name.len() - 4).unwrap_or(name)
        } else {
            name
        };
        pred(name)
    };
    let last = token.rsplit(['\\', '/']).next().unwrap_or(token);
    if stem(last) {
        return true;
    }
    if last.contains('.') || !token.contains('/') {
        return false;
    }
    let windows_last = token.rsplit('\\').next().unwrap_or(token);
    windows_last.split('/').any(stem)
}

/// The 8.3 short name of `powershell.exe`: `POWERS~` and a digit run (`POWERS~1`, `POWERS~12`).
fn is_powershell_short_name(stem: &str) -> bool {
    stem.get(..7).is_some_and(|head| eq_ci(head, "powers~"))
        && stem.len() > 7
        && stem.bytes().skip(7).all(|b| b.is_ascii_digit())
}

/// The first token of a command line: up to the closing quote if it starts with one, else up to
/// the first whitespace.
fn first_token(cmd: &str) -> &str {
    let cmd = cmd.trim_start();
    if let Some(rest) = cmd.strip_prefix('"') {
        rest.split('"').next().unwrap_or(rest)
    } else {
        cmd.split_whitespace().next().unwrap_or(cmd)
    }
}

/// A UNC path (`\\host\...`, or `\\?\UNC\host\...`), but not the local device namespaces
/// `\\?\C:` and `\\.\`.
fn is_unc(path: &str) -> bool {
    let b = path.as_bytes();
    let starts_unc = matches!(b.first(), Some(b'\\' | b'/'))
        && matches!(b.get(1), Some(b'\\' | b'/'))
        && !matches!(b.get(2), Some(b'?' | b'.'));
    let long_unc = b.len() >= 8
        && b.get(..8).is_some_and(|p| {
            p.iter()
                .map(|c| fold_path(*c))
                .eq(b"\\\\?\\unc\\".iter().copied())
        });
    starts_unc || long_unc
}

/// `ADMIN$`, or a drive share as its own path segment (`\C$\`), anywhere in the text. A `$` at
/// the end of a longer name (`backup$`, `Cache$`) is not a drive share.
fn has_admin_share(text: &str) -> bool {
    contains_ci(text, "admin$")
        || text.as_bytes().windows(4).any(|w| {
            matches!(w.first(), Some(b'\\' | b'/'))
                && w.get(1).is_some_and(u8::is_ascii_alphabetic)
                && w.get(2) == Some(&b'$')
                && matches!(w.get(3), Some(b'\\' | b'/'))
        })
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

/// A `COPY ... TO PROGRAM` or `COPY ... FROM PROGRAM` statement in the logged text.
///
/// Two scans, and either is enough. The lexed scan skips comments and quoted text and splits
/// statements at `;`, which handles `COPY t FROM -- note` + newline + `PROGRAM`. The raw scan reads
/// every word, quoted or not, because `PostgreSQL` lexing the attacker can steer (`E'\''`,
/// `$$...$$`, nested `/* */`, `standard_conforming_strings`) can make a stray quote hide the real
/// statement from the lexed scan. The cost is a false positive on text that merely mentions the
/// words (`SELECT 'copy to program'`), which is the right side to err on at a High floor.
fn is_copy_program(query: &str) -> bool {
    is_copy_program_lexed(query) || is_copy_program_raw(query)
}

/// `copy`, then later `to` or `from` immediately followed by `program`, over every word.
fn is_copy_program_raw(query: &str) -> bool {
    let mut seen_copy = false;
    let mut previous = "";
    for word in query
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|w| !w.is_empty())
    {
        if eq_ci(word, "copy") {
            seen_copy = true;
        } else if seen_copy
            && eq_ci(word, "program")
            && (eq_ci(previous, "to") || eq_ci(previous, "from"))
        {
            return true;
        }
        previous = word;
    }
    false
}

/// The lexed scan: words are runs of letters, digits and `_`; everything else separates them, so
/// `COPY(SELECT 1)` and `PROGRAM'id'` split correctly. `/* */` and `--` comments and quoted strings
/// and identifiers are skipped, and `;` starts a new statement.
fn is_copy_program_lexed(query: &str) -> bool {
    let b = query.as_bytes();
    let mut i = 0;
    let mut in_copy = false;
    let mut previous: &[u8] = b"";
    while let Some(&c) = b.get(i) {
        match c {
            b'-' if b.get(i + 1) == Some(&b'-') => {
                i = find_from(b, i + 2, b"\n").map_or(b.len(), |j| j + 1);
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                i = find_from(b, i + 2, b"*/").map_or(b.len(), |j| j + 2);
            }
            b'\'' | b'"' => {
                i = find_from(b, i + 1, &[c]).map_or(b.len(), |j| j + 1);
                previous = b"";
            }
            b';' => {
                in_copy = false;
                previous = b"";
                i += 1;
            }
            c if c.is_ascii_alphanumeric() || c == b'_' => {
                let start = i;
                while b
                    .get(i)
                    .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
                {
                    i += 1;
                }
                let word = b.get(start..i).unwrap_or_default();
                if word.eq_ignore_ascii_case(b"copy") {
                    in_copy = true;
                } else if in_copy
                    && word.eq_ignore_ascii_case(b"program")
                    && (previous.eq_ignore_ascii_case(b"to")
                        || previous.eq_ignore_ascii_case(b"from"))
                {
                    return true;
                }
                previous = word;
            }
            _ => i += 1,
        }
    }
    false
}

/// The index of the first `needle` in `hay` at or after `from`.
fn find_from(hay: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    hay.get(from..)?
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + from)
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
            "powershell.exe \"-enc\" SQBFAFgA",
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
        // Detection audit M1: punctuation, comments and multi-statement text.
        for q in [
            "COPY(SELECT 1) TO PROGRAM 'id'",
            "COPY t FROM PROGRAM'id'",
            "/* x */ COPY t FROM PROGRAM 'id'",
            "COPY t FROM /**/ PROGRAM 'id'",
            "SELECT 1; COPY t FROM PROGRAM 'id'",
            "copy t from -- note\n program 'id'",
        ] {
            assert!(is_copy_program(q), "{q}");
        }
        // Re-check N1: PostgreSQL lexing that puts a simple tokenizer out of step.
        for q in [
            r"SELECT E'\''; COPY t FROM PROGRAM 'id'",
            "SELECT $$'$$; COPY t FROM PROGRAM 'id'",
            "SELECT $q$'$q$; COPY t TO PROGRAM 'id'",
            "/* /* */ ' */ COPY t FROM PROGRAM 'id'",
            r"SET standard_conforming_strings=off; SELECT '\''; COPY t FROM PROGRAM 'id'",
        ] {
            assert!(
                !is_copy_program_lexed(q),
                "the lexed scan alone misses: {q}"
            );
            assert!(is_copy_program(q), "{q}");
        }
        for q in [
            "COPY t TO '/tmp/program'",
            "COPY t TO STDOUT",
            "COPY public.salaries TO '/var/lib/postgresql/export.csv' CSV",
            "SELECT program FROM t",
            "",
            "'unterminated COPY t TO",
        ] {
            assert!(!is_copy_program(q), "{q}");
        }
        // Accepted false positives of the raw scan: text that only mentions the words.
        for q in [
            "SELECT 'copy to program'",
            "SELECT 1 /* COPY t TO PROGRAM 'id' */",
        ] {
            assert!(!is_copy_program_lexed(q), "{q}");
            assert!(is_copy_program(q), "{q}");
        }
    }

    #[test]
    fn service_images() {
        // Detection audit M2: these evaded the substring version.
        for image in [
            "C:\\Windows\\system32\\cmd /Q /c whoami",
            "cmd/c whoami",
            "\"C:\\Windows\\System32\\cmd.exe\" /c echo",
            "%COMSPEC% /Q /c echo",
            "\\\\localhost\\c$\\x.exe",
            "\\\\DC01.corp.example\\C$\\Windows\\x.exe",
            "C:/Windows/Temp/x.exe",
            "C:\\Users\\Public\\svc.exe",
            "rundll32.exe C:\\x.dll,Start",
            // Re-check N3: `/` paths, wrappers and 8.3 names.
            "C:/Windows/System32/cmd.exe /c whoami",
            r"C:\Windows\System32/cmd.exe /c whoami",
            r"C:\Windows\System32\conhost.exe --headless powershell -c x",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\POWERS~1.EXE -nop -c x",
            // Environment-variable paths (ImagePath is REG_EXPAND_SZ) and long-form UNC.
            r"%TEMP%\x.exe",
            r"%Public%\x.exe",
            r"\\?\UNC\198.51.100.7\tools\x.exe",
        ] {
            assert!(suspicious_service_image(image).is_some(), "{image}");
        }
        // Known false positives of the substring version, and ordinary services.
        for image in [
            "C:\\Program Files\\Acme\\pwshagent\\agent.exe",
            "C:\\Program Files\\Vendor\\svcmd.exe",
            "\"C:\\Program Files\\Backup\\backup-client.exe\" --service",
            "C:\\Windows\\System32\\svchost.exe -k netsvcs",
            "\\\\?\\C:\\Windows\\System32\\drivers\\x.sys",
            "",
            // Re-check N2: hidden shares and `$` directories are not drive shares.
            r#""C:\Program Files\Veeam\agent.exe" --repo \\nas01.corp.example\backup$\veeam"#,
            r"C:\Program Files\Vendor\Cache$\svc.exe",
        ] {
            assert!(suspicious_service_image(image).is_none(), "{image}");
        }
    }

    #[test]
    fn launch_agent_paths() {
        assert!(is_launch_agent_plist(
            "/Users/j/Library/LaunchAgents/com.x.plist"
        ));
        assert!(is_launch_agent_plist(
            "/Users/j/Library//LaunchAgents/com.x.PLIST"
        ));
        assert!(is_launch_agent_plist("/Library/LaunchAgents/com.x.plist"));
        assert!(!is_launch_agent_plist(
            "/Users/j/Library/Preferences/com.x.plist"
        ));
        assert!(!is_launch_agent_plist("/Users/j/Library/LaunchAgents"));
        assert!(!is_launch_agent_plist("/Users/j/LaunchAgents/com.x.plist"));
        assert!(!is_launch_agent_plist(
            "/Users/j/Library/LaunchAgents/readme.txt"
        ));
        // launchd loads only the directory itself.
        assert!(!is_launch_agent_plist(
            "/Users/j/Library/LaunchAgents/sub/x.plist"
        ));
        assert!(!is_launch_agent_plist(
            "/Users/j/Library/LaunchAgents/../Preferences/x.plist"
        ));
    }

    #[test]
    fn url_file_tails() {
        let ends_exe = |p: &str| {
            let (tail, len) = decoded_file_tail(p);
            tail.get(..len)
                .unwrap_or_default()
                .to_ascii_lowercase()
                .ends_with(b".exe")
        };
        // Detection audit L3.
        for p in [
            "/a.exe",
            "/a.exe/",
            "/a.ex%65",
            "/dl/a.exe;jsessionid=1",
            "/x/A.EXE//",
        ] {
            assert!(ends_exe(p), "{p}");
        }
        for p in [
            "/a.exe/readme",
            "/download",
            "/a;b.exe/c",
            "/",
            "",
            "/%",
            "/a.ex%6",
        ] {
            assert!(!ends_exe(p), "{p}");
        }
        // A long name keeps only its tail.
        assert!(ends_exe(&format!("/{}.exe", "a".repeat(5000))));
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
