"""Known threats: the catalogue ``schemas/threats/known-threats.v1.json`` as a Python enum.

The Rust enum ``sentinel_fingerprint::KnownThreat`` is the detection side: it holds a stub matcher
per threat and runs on normalised OCSF events in stage S0. This module is the naming side, so that
the analysis agents and the OpenCTI connector refer to the same threats with the same ids, ATT&CK
techniques and severity floors. It does no matching. Both sides are tested against the JSON file.

A member's value is its fingerprint id (``fp-...``), the id a detection finding carries, so
``KnownThreat(finding_id)`` resolves a finding to its threat (and raises on an unknown id).
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType

__all__ = [
    "CATALOGUE",
    "AttackRef",
    "KnownThreat",
    "SeverityFloor",
    "SourceRef",
    "ThreatInfo",
]


class SeverityFloor(StrEnum):
    """The lowest severity a hit can have (plan 0007 section 4.4 ``severity_floor``)."""

    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def ocsf_severity_id(self) -> int:
        """OCSF ``severity_id``: 1 Informational to 5 Critical."""
        return _SEVERITY_IDS[self]


_SEVERITY_IDS: dict[SeverityFloor, int] = {
    SeverityFloor.INFORMATIONAL: 1,
    SeverityFloor.LOW: 2,
    SeverityFloor.MEDIUM: 3,
    SeverityFloor.HIGH: 4,
    SeverityFloor.CRITICAL: 5,
}


class KnownThreat(StrEnum):
    """A known threat Sentinel has a detection (today, a stub) for, in catalogue order."""

    LSASS_MEMORY_ACCESS = "fp-cred-lsass-memory-access"
    POWERSHELL_ENCODED_COMMAND = "fp-exec-powershell-encoded-command"
    SUSPICIOUS_SERVICE_INSTALL = "fp-pers-suspicious-service-install"
    ADMIN_SHARE_ACCESS = "fp-lat-admin-share-access"
    NTLM_NETWORK_LOGON = "fp-lat-ntlm-network-logon"
    DNS_LONG_LABEL = "fp-c2-dns-long-label"
    TOOL_DOWNLOAD = "fp-c2-tool-download"
    UPLOAD_TO_FILE_SHARING = "fp-exfil-upload-to-file-sharing"
    INBOX_RULE_CHANGE = "fp-coll-inbox-rule-change"
    CLOUD_ROLE_ASSIGNMENT = "fp-priv-cloud-role-assignment"
    DATABASE_COPY_PROGRAM = "fp-exec-database-copy-program"
    MACOS_LAUNCH_AGENT = "fp-pers-macos-launch-agent"

    @property
    def info(self) -> ThreatInfo:
        """The catalogue entry."""
        return CATALOGUE[self]


@dataclass(frozen=True, slots=True)
class AttackRef:
    """One ATT&CK v20.1 technique in one tactic."""

    technique: str
    tactic: str


@dataclass(frozen=True, slots=True)
class SourceRef:
    """A source type and the event code (event id, operation or method) that carries the threat."""

    source_type: str
    event_code: str


@dataclass(frozen=True, slots=True)
class ThreatInfo:
    """A catalogue entry. ``activity_ids`` empty means any activity of the class."""

    title: str
    attack: tuple[AttackRef, ...]
    severity_floor: SeverityFloor
    class_uid: int
    activity_ids: tuple[int, ...]
    sources: tuple[SourceRef, ...]
    rust_normaliser: bool
    stub: str

    @property
    def techniques(self) -> tuple[str, ...]:
        """The distinct technique ids, in catalogue order."""
        return tuple(dict.fromkeys(a.technique for a in self.attack))


def _a(technique: str, tactic: str) -> AttackRef:
    return AttackRef(technique, tactic)


def _s(source_type: str, event_code: str) -> SourceRef:
    return SourceRef(source_type, event_code)


_T = KnownThreat
_F = SeverityFloor

CATALOGUE: MappingProxyType[KnownThreat, ThreatInfo] = MappingProxyType(
    {
        _T.LSASS_MEMORY_ACCESS: ThreatInfo(
            title="LSASS process memory opened for reading",
            attack=(_a("T1003.001", "TA0006"),),
            severity_floor=_F.HIGH,
            class_uid=1007,
            activity_ids=(3,),
            sources=(_s("sysmon", "10"),),
            rust_normaliser=True,
            stub=(
                "The target image is lsass.exe and the granted access includes PROCESS_VM_READ "
                "(0x0010)."
            ),
        ),
        _T.POWERSHELL_ENCODED_COMMAND: ThreatInfo(
            title="PowerShell started with an encoded command",
            attack=(_a("T1059.001", "TA0002"), _a("T1027.010", "TA0005")),
            severity_floor=_F.MEDIUM,
            class_uid=1007,
            activity_ids=(1,),
            sources=(_s("sysmon", "1"),),
            rust_normaliser=True,
            stub=(
                "The image is powershell.exe or pwsh.exe and a switch (after -, /, or a Unicode "
                "dash, with any surrounding double quotes removed) is a prefix of EncodedCommand, "
                "or is ec."
            ),
        ),
        _T.SUSPICIOUS_SERVICE_INSTALL: ThreatInfo(
            title="Service installed with a suspicious image path",
            attack=(
                _a("T1543.003", "TA0003"),
                _a("T1543.003", "TA0004"),
                _a("T1569.002", "TA0002"),
            ),
            severity_floor=_F.HIGH,
            class_uid=201004,
            activity_ids=(1,),
            sources=(_s("windows-security", "7045"),),
            rust_normaliser=True,
            stub=(
                "Any token of the service image names a shell or script host (cmd, %COMSPEC%, "
                "powershell, pwsh, mshta, rundll32, regsvr32, wscript, cscript; by file name, so "
                "wrappers and 8.3 names count), or the image is on a UNC or administrative share, "
                "or in a temp, AppData or Public path (including %TEMP%-style variables)."
            ),
        ),
        _T.ADMIN_SHARE_ACCESS: ThreatInfo(
            title="Administrative share accessed over SMB",
            attack=(_a("T1021.002", "TA0008"),),
            severity_floor=_F.MEDIUM,
            class_uid=4006,
            activity_ids=(99,),
            sources=(_s("windows-security", "5140"),),
            rust_normaliser=True,
            stub="The share name is ADMIN$ or a drive share (C$, D$, ...).",
        ),
        _T.NTLM_NETWORK_LOGON: ThreatInfo(
            title="Network logon authenticated with NTLM",
            attack=(_a("T1550.002", "TA0008"),),
            severity_floor=_F.LOW,
            class_uid=3002,
            activity_ids=(1,),
            sources=(_s("windows-security", "4624"),),
            rust_normaliser=True,
            stub=(
                "Logon type Network (3) with protocol NTLM, by a user that is neither anonymous "
                "nor a machine account."
            ),
        ),
        _T.DNS_LONG_LABEL: ThreatInfo(
            title="DNS query with an unusually long name",
            attack=(_a("T1071.004", "TA0011"),),
            severity_floor=_F.MEDIUM,
            class_uid=4003,
            activity_ids=(1, 2, 6),
            sources=(_s("sysmon", "22"),),
            rust_normaliser=False,
            stub="A label of 50 or more characters, or a hostname of 150 or more.",
        ),
        _T.TOOL_DOWNLOAD: ThreatInfo(
            title="Executable or script downloaded over HTTP",
            attack=(_a("T1105", "TA0011"),),
            severity_floor=_F.LOW,
            class_uid=4002,
            activity_ids=(3,),
            sources=(_s("web-proxy", "GET"),),
            rust_normaliser=False,
            stub=(
                "A GET whose URL file name, percent-decoded and without trailing slashes or "
                ";params, ends in an executable or script extension (.exe, .dll, .ps1, .hta, .vbs,"
                " .bat, .cmd, .scr, .msi, .lnk)."
            ),
        ),
        _T.UPLOAD_TO_FILE_SHARING: ThreatInfo(
            title="Upload to a file-sharing or personal-storage site",
            attack=(_a("T1567.002", "TA0010"),),
            severity_floor=_F.MEDIUM,
            class_uid=4002,
            activity_ids=(6, 7),
            sources=(_s("web-proxy", "POST"), _s("web-proxy", "PUT")),
            rust_normaliser=False,
            stub=(
                "A POST or PUT to a URL the proxy categorises as file sharing, file storage, file "
                "hosting, online storage, personal storage or cloud storage, with -, _ and / read "
                "as spaces (fileshare also counts)."
            ),
        ),
        _T.INBOX_RULE_CHANGE: ThreatInfo(
            title="Mailbox inbox rule created or changed",
            attack=(_a("T1114.003", "TA0009"), _a("T1564.008", "TA0005")),
            severity_floor=_F.MEDIUM,
            class_uid=6003,
            activity_ids=(),
            sources=(
                _s("m365-audit", "New-InboxRule"),
                _s("m365-audit", "Set-InboxRule"),
                _s("m365-audit", "UpdateInboxRules"),
            ),
            rust_normaliser=False,
            stub=(
                "The operation is New-InboxRule, Set-InboxRule or UpdateInboxRules. Forwarding "
                "(T1114.003) and hiding (T1564.008) rules are not told apart yet; Set-Mailbox "
                "forwarding and transport rules are not matched."
            ),
        ),
        _T.CLOUD_ROLE_ASSIGNMENT: ThreatInfo(
            title="Azure role assignment written",
            attack=(_a("T1098.003", "TA0003"), _a("T1098.003", "TA0004")),
            severity_floor=_F.MEDIUM,
            class_uid=6003,
            activity_ids=(),
            sources=(_s("azure-activity", "Microsoft.Authorization/roleAssignments/write"),),
            rust_normaliser=False,
            stub=(
                "The operation is Microsoft.Authorization/roleAssignments/write (any case). Azure "
                "Activity logs a Start and a Success event per operation, so one write can match "
                "twice; the role is not checked yet."
            ),
        ),
        _T.DATABASE_COPY_PROGRAM: ThreatInfo(
            title="Database ran a shell command through COPY ... PROGRAM",
            attack=(_a("T1059.004", "TA0002"),),
            severity_floor=_F.HIGH,
            class_uid=6005,
            activity_ids=(),
            sources=(_s("pgaudit", "COPY"),),
            rust_normaliser=False,
            stub=(
                "A COPY with TO PROGRAM or FROM PROGRAM in the logged text, found by a lexed scan "
                "(comments, quoted text, statements) or a raw word scan that quoting cannot hide; "
                "text that only mentions the words also matches."
            ),
        ),
        _T.MACOS_LAUNCH_AGENT: ThreatInfo(
            title="Launch agent property list written",
            attack=(_a("T1543.001", "TA0003"), _a("T1543.001", "TA0004")),
            severity_floor=_F.MEDIUM,
            class_uid=1001,
            activity_ids=(1, 3, 5),
            sources=(_s("macos-eslogger", "create"),),
            rust_normaliser=False,
            stub=(
                "A .plist file created, updated or renamed directly into a Library/LaunchAgents "
                "directory (any separators, no '..'). For a rename, the profile carries one file, "
                "so this matches when that file is the destination."
            ),
        ),
    }
)
