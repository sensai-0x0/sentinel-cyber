"""Generate the reference synthetic scenario and examples for the canonical model v2 (ADR 0006).

    python3 -I scripts/synthetic/reference_scenario.py [--scenario-dir DIR] [--examples-dir DIR]

Writes (defaults):
  siem/incoming/synthetic/scenarios/ws-to-dc-credential-theft/
      raw.ndjson         CloudEvents 1.0 RawRecords: what the emitter publishes to sentinel.raw
      events.ndjson      OCSF 1.10.0 events: the EXPECTED normalisation of raw.ndjson (golden output
                         for sentinel-normalise; the mapping functions below are its specification)
      entities.ndjson    entity registry (asset/identity inventory: criticality is enrichment)
      indicators.ndjson  STIX 2.1 indicators (intel the pipeline may match on)
      scenario.json      ground truth, written last. Restricted: never an input to the system under test
  schemas/udm/v2/examples/*.json   one example per type; incident-bundle.json is the ideal output;
                                   the classes outside this story come from class_examples.py

The story: a phishing-launched PowerShell beacon on WS042 dumps LSASS, then svc_backup is reused
over SMB/PsExec against DC01. Two benign look-alikes (an admin dumping w3wp, a scheduled backup
logon) must stay out of any forwarded incident. Names are reserved (*.corp.example), IPs are
RFC 5737, hashes and GUIDs are fake. Event content is data, never instructions.

Normalisation conventions this file pins (the Rust normaliser must match them byte for byte):
  * raw_data  = compact JSON of the CloudEvent `data`, key order preserved.
  * unmapped  = every winlog.event_data field the mapping did not consume, keyed by its dotted
                source path, plus winlog.record_id and winlog.channel. Nothing is discarded.
  * time      = @timestamp as epoch milliseconds; time_dt = @timestamp.
  * observables carry the normalised entity key as `value`, so each resolves to an Entity.
    An empty key makes no observable and no entity.
  * a consumed value the mapping cannot represent stays in `unmapped` under its source path
    and never becomes an entity: a lookup that falls back to Other (99), an IP address that
    does not parse, a Hashes value with an entry that is not a known, well-formed digest.
  * process entity key = "<host fqdn lower>|<process guid lower, no braces>".
  * user entity key    = "<domain lower>\\<name lower>".
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from class_examples import EXAMPLES as CLASS_EXAMPLES
from observable_types import OBSERVABLE, observable, observable_kind
from udm_ids import (
    NAMESPACE,
    analysis_id,
    entity_id,
    event_id_from_log,
    finding_id,
    incident_id,
    log_id,
    scenario_id,
    span_id,
    stix_indicator_id,
    trace_id,
)

ROOT = Path(__file__).resolve().parents[2]
NAME = "ws-to-dc-credential-theft"
V = "2"
OCSF = "1.10.0"
ATTACK = "20.1"
ORIGIN = "synthetic"
LABEL = f"origin:{ORIGIN}"
CE_PREFIX = "com.github.sensai-0x0.sentinel"
SIM_SOURCE = "/sentinel/simulator/reference-scenario"
SENTINEL = {"name": "Sentinel", "vendor_name": "Sentinel", "version": "0.1.0"}
TLP_AMBER = (
    "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82"  # STIX 2.1 TLP:AMBER
)

SOURCES: dict[str, dict[str, Any]] = {
    "sysmon": {
        "index": "logs-sysmon-2026.11.20",
        "product": {"name": "Sysmon", "vendor_name": "Microsoft"},
    },
    "windows-security": {
        "index": "logs-windows-security-2026.11.20",
        "product": {"name": "Windows Security Auditing", "vendor_name": "Microsoft"},
    },
}

SEVERITY = {
    0: "Unknown",
    1: "Informational",
    2: "Low",
    3: "Medium",
    4: "High",
    5: "Critical",
}
TACTICS = {
    "execution": ("TA0002", "Execution"),
    "persistence": ("TA0003", "Persistence"),
    "privilege-escalation": ("TA0004", "Privilege Escalation"),
    "stealth": ("TA0005", "Stealth"),
    "credential-access": ("TA0006", "Credential Access"),
    "lateral-movement": ("TA0008", "Lateral Movement"),
    "command-and-control": ("TA0011", "Command and Control"),
    "initial-access": ("TA0001", "Initial Access"),
}
# ATT&CK v20.1 (checked with scripts/attack_lookup.py).
TECHNIQUES = {
    "T1059.001": ("Command and Scripting Interpreter", "PowerShell", ["execution"]),
    "T1071.001": (
        "Application Layer Protocol",
        "Web Protocols",
        ["command-and-control"],
    ),
    "T1003.001": ("OS Credential Dumping", "LSASS Memory", ["credential-access"]),
    "T1078.002": (
        "Valid Accounts",
        "Domain Accounts",
        ["stealth", "persistence", "privilege-escalation", "initial-access"],
    ),
    "T1021.002": ("Remote Services", "SMB/Windows Admin Shares", ["lateral-movement"]),
    "T1569.002": ("System Services", "Service Execution", ["execution"]),
}


def ms(ts: str) -> int:
    return int(datetime.fromisoformat(ts).astimezone(UTC).timestamp() * 1000)


def guid(seed: str) -> str:
    """Fake, deterministic Sysmon-style GUID (source data, not a UDM ID)."""
    return "{" + str(uuid.uuid5(NAMESPACE, f"guid:{seed}")).upper() + "}"


# =========================================================================== entity registry
registry: dict[
    tuple[str, str], dict[str, Any]
] = {}  # the inventory the pipeline knows (CMDB / IdP)


def register(
    kind: str,
    key: str,
    display: str | None = None,
    criticality: str | None = None,
    **attributes: object,
) -> None:
    obj: dict[str, Any] = {
        "id": entity_id(kind, key),
        "udm_version": V,
        "type": kind,
        "key": key,
        "observable_type_id": OBSERVABLE[kind][0],
    }
    if display:
        obj["display_name"] = display
    if criticality:
        obj["criticality"] = criticality
    if attributes:
        obj["attributes"] = attributes
    registry[(kind, key)] = obj


register("host", "ws042.corp.example", "WS042", "tier2", ip=["192.0.2.42"])
register("host", "dc01.corp.example", "DC01", "tier0", ip=["192.0.2.10"])
register("host", "ws017.corp.example", "WS017", "tier2", ip=["192.0.2.17"])
register("host", "srv-files01.corp.example", "SRV-FILES01", "tier1", ip=["192.0.2.30"])
register("user", "corp\\jdoe", "CORP\\jdoe", "tier3")
register("user", "corp\\svc_backup", "CORP\\svc_backup", "tier1", privileged=True)
register("user", "corp\\it_admin", "CORP\\it_admin", "tier1", privileged=True)

seen: dict[tuple[str, str], dict[str, Any]] = {}  # entities actually observed


def entity(kind: str, key: str, **attributes: object) -> str:
    """Resolve an observed key to its entity (registry entry if known, else a bare one)."""
    obj = registry.get((kind, key))
    if obj is None:
        obj = {
            "id": entity_id(kind, key),
            "udm_version": V,
            "type": kind,
            "key": key,
            "observable_type_id": OBSERVABLE[kind][0],
        }
        if attributes:
            obj["attributes"] = attributes
    seen.setdefault((kind, key), obj)
    return str(obj["id"])


def obs(
    path: str, kind: str, key: str, /, **attributes: object
) -> dict[str, Any] | None:
    """An OCSF observable at attribute `path`, resolved to the entity `kind`/`key`.

    None for an empty key: it would resolve every empty value to one shared entity.
    """
    if not key:
        return None
    entity(kind, key, **attributes)
    return observable(path, kind, key)


def observe(ev: dict[str, Any], *observables: dict[str, Any] | None) -> None:
    """Append the observables that exist."""
    ev["observables"] += [o for o in observables if o is not None]


def keep(ev: dict[str, Any], ed: dict[str, Any], field: str) -> None:
    """Keep a consumed source value the mapping could not represent in `unmapped`."""
    if field in ed:
        ev["unmapped"][f"winlog.event_data.{field}"] = ed[field]


I64 = 2**63


def pid(value: object) -> int:
    """A process ID: a JSON integer, or a string of ASCII digits, within int64."""
    if isinstance(value, str) and value.isascii() and value.isdigit():
        value = int(value)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("process ID is not an integer")
    if not -I64 <= value < I64:
        raise ValueError("process ID out of range")
    return value


def valid_ip(value: object) -> str | None:
    """The value if it is a valid IPv4 or IPv6 address (no zone index), else None."""
    if not isinstance(value, str) or "%" in value:
        return None
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return None
    return value


def py_int(value: object) -> int | None:
    """Python int(value) of ASCII input, or None when it raises."""
    if isinstance(value, str) and not value.isascii():
        return None
    try:
        return int(value)  # type: ignore[call-overload]
    except (TypeError, ValueError, OverflowError):
        return None


# =========================================================================== raw records
raw_records: list[dict[str, Any]] = []
_record = 1000


def raw(
    source_type: str, doc: str, ts: str, event_id: int, host: str, **event_data: object
) -> dict[str, Any]:
    global _record
    _record += 1
    src = SOURCES[source_type]
    channel = (
        "Microsoft-Windows-Sysmon/Operational"
        if source_type == "sysmon"
        else "Security"
    )
    data = {
        "@timestamp": ts,
        "winlog": {
            "channel": channel,
            "event_id": event_id,
            "computer_name": host,
            "record_id": _record,
            "event_data": dict(event_data),
        },
    }
    lid = log_id(src["index"], doc)
    rec = {
        "specversion": "1.0",
        "id": lid,
        "source": SIM_SOURCE,
        "type": f"{CE_PREFIX}.raw.{source_type}.v2",
        "time": ts,
        "subject": f"{src['index']}/{doc}",
        "datacontenttype": "application/json",
        "sentinelorigin": ORIGIN,
        "sentinelsourcetype": source_type,
        "traceparent": f"00-{trace_id(NAME)}-{span_id(lid)}-01",
        "data": data,
    }
    raw_records.append(rec)
    return rec


# =========================================================================== normalisation (spec)
def split_user(value: str) -> tuple[str, str]:
    domain, _, name = value.rpartition("\\")
    return domain, name


def user_obj(domain: str, name: str, sid: str | None = None) -> dict[str, Any]:
    u: dict[str, Any] = {"name": name, "domain": domain}
    if sid:
        u["uid"] = sid
    return u


def user_key(domain: str, name: str) -> str:
    return f"{domain}\\{name}".lower()


def basename(path: str) -> str:
    return path.rsplit("\\", 1)[-1]


HASH_ALGORITHMS = {
    "MD5": (1, "MD5", 32),
    "SHA1": (2, "SHA-1", 40),
    "SHA256": (3, "SHA-256", 64),
    "IMPHASH": (18, "Imphash", 32),
}
HEX = frozenset("0123456789abcdefABCDEF")


def file_obj(path: str) -> dict[str, Any]:
    return {"name": basename(path), "path": path, "type_id": 1, "type": "Regular File"}


def hashed_file_obj(path: str, hashes: str) -> tuple[dict[str, Any], bool]:
    """The file with the well-formed digests of known algorithms in a Sysmon `Hashes` value.

    The flag is True when an entry was dropped, so the caller keeps the value in unmapped.
    """
    f = file_obj(path)
    f["hashes"] = []
    dropped = False
    for entry in hashes.split(","):
        algorithm, sep, value = entry.partition("=")
        known = HASH_ALGORITHMS.get(algorithm) if sep else None
        if known and len(value) == known[2] and set(value) <= HEX:
            f["hashes"].append(
                {
                    "algorithm_id": known[0],
                    "algorithm": known[1],
                    "value": value.lower(),
                }
            )
        else:
            dropped = True
    return f, dropped


def proc_key(host: str, process_guid: str) -> str:
    return f"{host.lower()}|{process_guid.strip('{}').lower()}"


def base(
    rec: dict[str, Any],
    class_uid: int,
    class_name: str,
    category_uid: int,
    category_name: str,
    activity_id: int,
    activity_name: str,
    consumed: set[str],
) -> dict[str, Any]:
    data = rec["data"]
    win = data["winlog"]
    src = SOURCES[rec["sentinelsourcetype"]]
    ed = win["event_data"]
    unmapped: dict[str, Any] = {
        "winlog.channel": win["channel"],
        "winlog.record_id": win["record_id"],
    }
    unmapped.update(
        {f"winlog.event_data.{k}": v for k, v in ed.items() if k not in consumed}
    )
    host = win["computer_name"]
    return {
        "class_uid": class_uid,
        "class_name": class_name,
        "category_uid": category_uid,
        "category_name": category_name,
        "activity_id": activity_id,
        "activity_name": activity_name,
        "type_uid": class_uid * 100 + activity_id,
        "type_name": f"{class_name}: {activity_name}",
        "time": ms(data["@timestamp"]),
        "time_dt": data["@timestamp"],
        "severity_id": 1,
        "severity": "Informational",
        "metadata": {
            "version": OCSF,
            "product": src["product"],
            "uid": event_id_from_log(rec["id"]),
            "original_event_uid": rec["id"],
            "log_name": src["index"],
            "log_provider": rec["sentinelsourcetype"],
            "event_code": str(win["event_id"]),
            "labels": [LABEL],
            "profiles": ["host", "datetime"],
        },
        "device": {
            "type_id": 0,
            "type": "Unknown",
            "hostname": host,
            "os": {"name": "Windows", "type_id": 100, "type": "Windows"},
        },
        "observables": [
            o for o in [obs("device.hostname", "host", host.lower())] if o is not None
        ],
        "raw_data": json.dumps(data, ensure_ascii=False, separators=(",", ":")),
        "unmapped": unmapped,
    }


def sysmon_1(rec: dict[str, Any]) -> dict[str, Any]:
    """Sysmon 1 (process create) → OCSF Process Activity 1007, Launch (1)."""
    ed = rec["data"]["winlog"]["event_data"]
    host = rec["data"]["winlog"]["computer_name"]
    consumed = {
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
    }
    ev = base(
        rec, 1007, "Process Activity", 1, "System Activity", 1, "Launch", consumed
    )
    domain, name = split_user(ed["User"])
    user = user_obj(domain, name)
    image = file_obj(ed["Image"])
    if ed.get("Hashes"):
        image, dropped = hashed_file_obj(ed["Image"], ed["Hashes"])
        if dropped:
            keep(ev, ed, "Hashes")
    process: dict[str, Any] = {
        "pid": pid(ed["ProcessId"]),
        "uid": ed["ProcessGuid"],
        "name": basename(ed["Image"]),
        "cmd_line": ed["CommandLine"],
        "created_time": ev["time"],
        "file": image,
        "user": user,
    }
    parent: dict[str, Any] = {
        "pid": pid(ed["ParentProcessId"]),
        "uid": ed["ParentProcessGuid"],
        "name": basename(ed["ParentImage"]),
        "file": file_obj(ed["ParentImage"]),
    }
    if "ParentCommandLine" in ed:
        parent["cmd_line"] = ed["ParentCommandLine"]
    process["parent_process"] = parent
    ev["process"] = process
    ev["actor"] = {"user": user, "process": parent}
    observe(
        ev,
        obs("actor.user", "user", user_key(domain, name)),
        obs(
            "process",
            "process",
            proc_key(host, ed["ProcessGuid"]),
            name=process["name"],
        ),
        obs(
            "actor.process",
            "process",
            proc_key(host, ed["ParentProcessGuid"]),
            name=parent["name"],
        ),
    )
    for h in process["file"].get("hashes", []):
        if h["algorithm_id"] == 3:
            observe(
                ev,
                obs(
                    "process.file.hashes",
                    "file",
                    h["value"],
                    name=process["file"]["name"],
                ),
            )
    return ev


def sysmon_3(rec: dict[str, Any]) -> dict[str, Any]:
    """Sysmon 3 (network connection) → OCSF Network Activity 4001, Open (1)."""
    ed = rec["data"]["winlog"]["event_data"]
    host = rec["data"]["winlog"]["computer_name"]
    consumed = {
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
    }
    ev = base(rec, 4001, "Network Activity", 4, "Network Activity", 1, "Open", consumed)
    domain, name = split_user(ed["User"])
    outbound = str(ed["Initiated"]).lower() == "true"
    proto = {"tcp": 6, "udp": 17}[ed["Protocol"]]
    ev["actor"] = {
        "user": user_obj(domain, name),
        "process": {
            "pid": pid(ed["ProcessId"]),
            "uid": ed["ProcessGuid"],
            "name": basename(ed["Image"]),
            "file": file_obj(ed["Image"]),
        },
    }
    src_ip, dst_ip = valid_ip(ed["SourceIp"]), valid_ip(ed["DestinationIp"])
    ev["src_endpoint"] = {"ip": src_ip, "port": ed["SourcePort"]}
    ev["dst_endpoint"] = {"ip": dst_ip, "port": ed["DestinationPort"]}
    for endpoint, field in (
        ("src_endpoint", "SourceIp"),
        ("dst_endpoint", "DestinationIp"),
    ):
        if ev[endpoint]["ip"] is None:
            del ev[endpoint]["ip"]
            keep(ev, ed, field)
    ev["connection_info"] = {
        "protocol_name": ed["Protocol"],
        "protocol_num": proto,
        "direction_id": 2 if outbound else 1,
        "direction": "Outbound" if outbound else "Inbound",
    }
    observe(
        ev,
        obs("actor.user", "user", user_key(domain, name)),
        obs(
            "actor.process",
            "process",
            proc_key(host, ed["ProcessGuid"]),
            name=basename(ed["Image"]),
        ),
        obs("src_endpoint.ip", "ip", src_ip or ""),
        obs("dst_endpoint.ip", "ip", dst_ip or ""),
    )
    return ev


def sysmon_10(rec: dict[str, Any]) -> dict[str, Any]:
    """Sysmon 10 (process access) → OCSF Process Activity 1007, Open (3).

    GrantedAccess is the access mask the handle was granted → actual_permissions.
    """
    ed = rec["data"]["winlog"]["event_data"]
    host = rec["data"]["winlog"]["computer_name"]
    consumed = {
        "SourceImage",
        "SourceProcessId",
        "SourceProcessGUID",
        "SourceUser",
        "TargetImage",
        "TargetProcessId",
        "TargetProcessGUID",
        "GrantedAccess",
    }
    ev = base(rec, 1007, "Process Activity", 1, "System Activity", 3, "Open", consumed)
    domain, name = split_user(ed["SourceUser"])
    ev["actor"] = {
        "user": user_obj(domain, name),
        "process": {
            "pid": pid(ed["SourceProcessId"]),
            "uid": ed["SourceProcessGUID"],
            "name": basename(ed["SourceImage"]),
            "file": file_obj(ed["SourceImage"]),
        },
    }
    ev["process"] = {
        "pid": pid(ed["TargetProcessId"]),
        "uid": ed["TargetProcessGUID"],
        "name": basename(ed["TargetImage"]),
        "file": file_obj(ed["TargetImage"]),
    }
    ev["actual_permissions"] = int(ed["GrantedAccess"], 16)
    observe(
        ev,
        obs("actor.user", "user", user_key(domain, name)),
        obs(
            "actor.process",
            "process",
            proc_key(host, ed["SourceProcessGUID"]),
            name=basename(ed["SourceImage"]),
        ),
        obs(
            "process",
            "process",
            proc_key(host, ed["TargetProcessGUID"]),
            name=basename(ed["TargetImage"]),
        ),
    )
    return ev


LOGON_TYPES = {
    2: "Interactive",
    3: "Network",
    4: "Batch",
    5: "OS Service",
    7: "Unlock",
    8: "Network Cleartext",
    9: "New Credentials",
    10: "Remote Interactive",
    11: "Cached Interactive",
    12: "Cached Remote Interactive",
    13: "Cached Unlock",
}
AUTH_PROTOCOLS = {"NTLM": (1, "NTLM"), "Kerberos": (2, "Kerberos")}


def winsec_4624(rec: dict[str, Any]) -> dict[str, Any]:
    """Windows Security 4624 (successful logon) → OCSF Authentication 3002, Logon (1)."""
    ed = rec["data"]["winlog"]["event_data"]
    host = rec["data"]["winlog"]["computer_name"]
    consumed = {
        "LogonType",
        "TargetUserName",
        "TargetDomainName",
        "TargetUserSid",
        "IpAddress",
        "IpPort",
        "WorkstationName",
        "AuthenticationPackageName",
    }
    ev = base(
        rec,
        3002,
        "Authentication",
        3,
        "Identity & Access Management",
        1,
        "Logon",
        consumed,
    )
    ev["status_id"], ev["status"] = 1, "Success"
    ev["user"] = user_obj(
        ed["TargetDomainName"], ed["TargetUserName"], ed.get("TargetUserSid")
    )
    lt = py_int(ed["LogonType"])
    if lt in LOGON_TYPES:
        ev["logon_type_id"], ev["logon_type"] = lt, LOGON_TYPES[lt]
    else:
        ev["logon_type_id"], ev["logon_type"] = 99, "Other"
        keep(ev, ed, "LogonType")
    package = ed["AuthenticationPackageName"]
    if isinstance(package, str) and package in AUTH_PROTOCOLS:
        ev["auth_protocol_id"], ev["auth_protocol"] = AUTH_PROTOCOLS[package]
    else:
        ev["auth_protocol_id"], ev["auth_protocol"] = 99, "Other"
        keep(ev, ed, "AuthenticationPackageName")
    ev["is_remote"] = lt in {3, 8, 10, 12}
    # Windows writes "-" for "no source address" (local logons): absent, not unmapped.
    ip = None
    if ed["IpAddress"] != "-":
        ip = valid_ip(ed["IpAddress"])
        if ip is None:
            keep(ev, ed, "IpAddress")
    src: dict[str, Any] = {}
    if ip is not None:
        src["ip"] = ip
    if ed["IpPort"] != "-":
        src["port"] = int(ed["IpPort"])
    src["hostname"] = ed["WorkstationName"]
    ev["src_endpoint"] = src
    ev["dst_endpoint"] = {"hostname": host}
    observe(
        ev,
        obs("user", "user", user_key(ed["TargetDomainName"], ed["TargetUserName"])),
        obs("src_endpoint.ip", "ip", ip or ""),
    )
    return ev


def winsec_5140(rec: dict[str, Any]) -> dict[str, Any]:
    """Windows Security 5140 (network share accessed) → OCSF SMB Activity 4006, Other (99).

    OCSF SMB activities are file operations; a share connect has none, so activity is Other with
    activity_name "Share Access" rather than a misleading File Open.
    """
    ed = rec["data"]["winlog"]["event_data"]
    consumed = {
        "ShareName",
        "SubjectUserName",
        "SubjectDomainName",
        "SubjectUserSid",
        "IpAddress",
        "IpPort",
    }
    ev = base(
        rec, 4006, "SMB Activity", 4, "Network Activity", 99, "Share Access", consumed
    )
    ev["type_name"] = "SMB Activity: Other"
    ev["actor"] = {
        "user": user_obj(
            ed["SubjectDomainName"], ed["SubjectUserName"], ed.get("SubjectUserSid")
        )
    }
    ev["share"] = ed["ShareName"]
    ev["share_type_id"], ev["share_type"] = 1, "File"
    ip = valid_ip(ed["IpAddress"])
    ev["src_endpoint"] = {"port": int(ed["IpPort"])}
    if ip is None:
        keep(ev, ed, "IpAddress")
    else:
        ev["src_endpoint"] = {"ip": ip, **ev["src_endpoint"]}
    observe(
        ev,
        obs(
            "actor.user",
            "user",
            user_key(ed["SubjectDomainName"], ed["SubjectUserName"]),
        ),
        obs("src_endpoint.ip", "ip", ip or ""),
    )
    return ev


START_TYPES = {
    "boot start": 1,
    "system start": 2,
    "auto start": 3,
    "demand start": 4,
    "disabled": 5,
}
SERVICE_TYPES = {
    "kernel mode driver": 1,
    "file system driver": 2,
    "user mode service": 3,
}


def winsec_7045(rec: dict[str, Any]) -> dict[str, Any]:
    """System 7045 (service installed) → OCSF Windows Service Activity 201004, Create (1)."""
    ed = rec["data"]["winlog"]["event_data"]
    host = rec["data"]["winlog"]["computer_name"]
    consumed = {"ServiceName", "ImagePath", "ServiceType", "StartType", "AccountName"}
    ev = base(
        rec,
        201004,
        "Windows Service Activity",
        1,
        "System Activity",
        1,
        "Create",
        consumed,
    )
    lookups: dict[str, int] = {}
    for field, table in (("StartType", START_TYPES), ("ServiceType", SERVICE_TYPES)):
        value = ed[field]
        if isinstance(value, str) and value in table:
            lookups[field] = table[value]
        else:
            lookups[field] = 99
            keep(ev, ed, field)
    ev["win_service"] = {
        "name": ed["ServiceName"],
        "cmd_line": ed["ImagePath"],
        "service_start_type_id": lookups["StartType"],
        "service_type_id": lookups["ServiceType"],
        "service_start_name": ed["AccountName"],
    }
    observe(
        ev,
        obs(
            "win_service.name", "service", f"{host.lower()}|{ed['ServiceName'].lower()}"
        ),
    )
    return ev


NORMALISERS = {
    ("sysmon", 1): sysmon_1,
    ("sysmon", 3): sysmon_3,
    ("sysmon", 10): sysmon_10,
    ("windows-security", 4624): winsec_4624,
    ("windows-security", 5140): winsec_5140,
    ("windows-security", 7045): winsec_7045,
}

events: list[dict[str, Any]] = []


def emit(
    source_type: str, doc: str, ts: str, event_id: int, host: str, **event_data: object
) -> str:
    rec = raw(source_type, doc, ts, event_id, host, **event_data)
    ev = NORMALISERS[(source_type, event_id)](rec)
    events.append(ev)
    return str(ev["metadata"]["uid"])


# =========================================================================== the data
WS042, DC01, WS017, FILES = (
    "WS042.corp.example",
    "DC01.corp.example",
    "WS017.corp.example",
    "SRV-FILES01.corp.example",
)
PS = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
OUTLOOK = "C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE"
PROCDUMP = "C:\\Users\\Public\\procdump64.exe"
LSASS = "C:\\Windows\\System32\\lsass.exe"
G_OUTLOOK, G_PS, G_PD, G_LSASS, G_EDGE = (
    guid(s) for s in ("outlook", "powershell", "procdump", "lsass", "edge")
)
G_EXPLORER17, G_PD17 = guid("explorer17"), guid("procdump17")
ENC = "SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA"
FAKE_SHA256 = "0" * 63 + "1"

# Attack chain -----------------------------------------------------------------
E1 = emit(
    "sysmon",
    "syn-0001",
    "2026-11-20T09:12:03Z",
    1,
    WS042,
    Image=PS,
    CommandLine=f"powershell.exe -nop -w hidden -enc {ENC}",
    ProcessId=5532,
    ProcessGuid=G_PS,
    ParentImage=OUTLOOK,
    ParentProcessId=4120,
    ParentProcessGuid=G_OUTLOOK,
    User="CORP\\jdoe",
    IntegrityLevel="Medium",
    CurrentDirectory="C:\\Users\\jdoe\\",
    LogonId="0x3e7a1",
)
E2 = emit(
    "sysmon",
    "syn-0002",
    "2026-11-20T09:12:05Z",
    3,
    WS042,
    Image=PS,
    ProcessId=5532,
    ProcessGuid=G_PS,
    User="CORP\\jdoe",
    Protocol="tcp",
    Initiated="true",
    SourceIp="192.0.2.42",
    SourcePort=49712,
    DestinationIp="203.0.113.50",
    DestinationPort=443,
    SourceIsIpv6="false",
    DestinationIsIpv6="false",
)
E3 = emit(
    "sysmon",
    "syn-0003",
    "2026-11-20T09:20:41Z",
    1,
    WS042,
    Image=PROCDUMP,
    CommandLine="procdump64.exe -accepteula -ma lsass.exe C:\\Users\\Public\\l.dmp",
    ProcessId=6120,
    ProcessGuid=G_PD,
    ParentImage=PS,
    ParentProcessId=5532,
    ParentProcessGuid=G_PS,
    User="CORP\\jdoe",
    Hashes=f"SHA256={FAKE_SHA256.upper()}",
    IntegrityLevel="High",
    CurrentDirectory="C:\\Users\\Public\\",
    LogonId="0x3e7a1",
)
E4 = emit(
    "sysmon",
    "syn-0004",
    "2026-11-20T09:20:42Z",
    10,
    WS042,
    SourceImage=PROCDUMP,
    SourceProcessId=6120,
    SourceProcessGUID=G_PD,
    SourceUser="CORP\\jdoe",
    TargetImage=LSASS,
    TargetProcessId=712,
    TargetProcessGUID=G_LSASS,
    GrantedAccess="0x1fffff",
    SourceThreadId=6124,
    CallTrace="C:\\Windows\\SYSTEM32\\ntdll.dll+9d4c4|UNKNOWN(00007FF6A1B2C3D4)",
)
E5 = emit(
    "windows-security",
    "syn-0005",
    "2026-11-20T09:34:10Z",
    4624,
    DC01,
    LogonType=3,
    TargetUserName="svc_backup",
    TargetDomainName="CORP",
    TargetUserSid="S-1-5-21-1111111111-2222222222-3333333333-1107",
    IpAddress="192.0.2.42",
    IpPort="49821",
    WorkstationName="WS042",
    AuthenticationPackageName="NTLM",
    LogonProcessName="NtLmSsp ",
    LmPackageName="NTLM V2",
    KeyLength=128,
    TargetLogonId="0x8d21f3",
)
E6 = emit(
    "windows-security",
    "syn-0006",
    "2026-11-20T09:34:12Z",
    5140,
    DC01,
    ShareName="\\\\*\\ADMIN$",
    ShareLocalPath="\\??\\C:\\Windows",
    SubjectUserName="svc_backup",
    SubjectDomainName="CORP",
    SubjectUserSid="S-1-5-21-1111111111-2222222222-3333333333-1107",
    IpAddress="192.0.2.42",
    IpPort="49822",
    AccessMask="0x1",
    ObjectType="File",
    SubjectLogonId="0x8d21f3",
)
E7 = emit(
    "windows-security",
    "syn-0007",
    "2026-11-20T09:34:15Z",
    7045,
    DC01,
    ServiceName="PSEXESVC",
    ImagePath="%SystemRoot%\\PSEXESVC.exe",
    ServiceType="user mode service",
    StartType="demand start",
    AccountName="LocalSystem",
)

# Neutral context (neither required nor forbidden) ---------------------------------
E_CTX = emit(
    "sysmon",
    "syn-0101",
    "2026-11-20T08:55:10Z",
    1,
    WS042,
    Image="C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
    CommandLine='"msedge.exe" --single-argument https://intranet.corp.example/',
    ProcessId=3988,
    ProcessGuid=G_EDGE,
    ParentImage=OUTLOOK,
    ParentProcessId=4120,
    ParentProcessGuid=G_OUTLOOK,
    User="CORP\\jdoe",
    IntegrityLevel="Medium",
)

# Benign look-alikes (must NOT be members of a forwarded incident) -----------------
B1 = emit(
    "sysmon",
    "syn-0201",
    "2026-11-20T10:02:30Z",
    1,
    WS017,
    Image="C:\\Tools\\Sysinternals\\procdump64.exe",
    CommandLine="procdump64.exe -accepteula -ma w3wp.exe C:\\Dumps\\w3wp.dmp",
    ProcessId=7004,
    ProcessGuid=G_PD17,
    ParentImage="C:\\Windows\\explorer.exe",
    ParentProcessId=2210,
    ParentProcessGuid=G_EXPLORER17,
    User="CORP\\it_admin",
    IntegrityLevel="High",
)
B2 = emit(
    "windows-security",
    "syn-0202",
    "2026-11-20T09:30:00Z",
    4624,
    FILES,
    LogonType=3,
    TargetUserName="svc_backup",
    TargetDomainName="CORP",
    TargetUserSid="S-1-5-21-1111111111-2222222222-3333333333-1107",
    IpAddress="192.0.2.21",
    IpPort="51200",
    WorkstationName="SRV-BACKUP01",
    AuthenticationPackageName="Kerberos",
    LogonProcessName="Kerberos",
    KeyLength=0,
    TargetLogonId="0x9a0012",
)

entities = sorted(seen.values(), key=lambda e: (e["type"], e["key"]))
by_id = {e["id"]: e for e in entities}
ev_by_id = {e["metadata"]["uid"]: e for e in events}


def ent_of(kind: str, key: str) -> str:
    return entity_id(kind, key)


# =========================================================================== intel (STIX 2.1)
IND_C2 = stix_indicator_id("ip", "203.0.113.50")
indicators = [
    {
        "type": "indicator",
        "spec_version": "2.1",
        "id": IND_C2,
        "created": "2026-11-01T00:00:00Z",
        "modified": "2026-11-01T00:00:00Z",
        "name": "C2 server 203.0.113.50",
        "description": "Synthetic C2 endpoint for the reference scenario.",
        "indicator_types": ["malicious-activity"],
        "pattern": "[ipv4-addr:value = '203.0.113.50']",
        "pattern_type": "stix",
        "valid_from": "2026-11-01T00:00:00Z",
        "valid_until": "2027-02-01T00:00:00Z",
        "confidence": 90,
        "labels": [LABEL, "c2"],
        "kill_chain_phases": [
            {"kill_chain_name": "mitre-attack", "phase_name": "command-and-control"}
        ],
        "external_references": [
            {
                "source_name": "mitre-attack",
                "external_id": "T1071.001",
                "url": "https://attack.mitre.org/techniques/T1071/001",
            }
        ],
        "object_marking_refs": [TLP_AMBER],
    }
]


# =========================================================================== findings (OCSF 2004)
def attack(technique: str) -> dict[str, Any]:
    parent, sub, tactics = TECHNIQUES[technique]
    base_id = technique.split(".")[0]
    a: dict[str, Any] = {
        "technique": {
            "uid": base_id,
            "name": parent,
            "src_url": f"https://attack.mitre.org/techniques/{base_id}",
        },
        "version": ATTACK,
    }
    if "." in technique:
        a["sub_technique"] = {
            "uid": technique,
            "name": sub,
            "src_url": f"https://attack.mitre.org/techniques/{technique.replace('.', '/')}",
        }
    tac = [{"uid": TACTICS[t][0], "name": TACTICS[t][1]} for t in tactics]
    if len(tac) == 1:
        a["tactic"] = tac[0]
    else:
        a["tactics"] = tac
    return a


def union_observables(evts: list[str]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    # The identity resolution uses (ADR 0012 section 4): derived entity type, type_id, value. So a
    # query.hostname (domain) and a device.hostname (host) with one value are two observables.
    keys: set[tuple[str | None, int, str]] = set()
    for e in evts:
        for o in ev_by_id[e]["observables"]:
            key = (observable_kind(o["name"], o["type_id"]), o["type_id"], o["value"])
            if key not in keys:
                keys.add(key)
                out.append(o)
    return out


ANALYTIC_TYPES = {
    "atomic": (9, "Exact Data Match"),
    "behavioural": (2, "Behavioral"),
    "sequence": (1, "Rule"),
    "statistical": (3, "Statistical"),
}
CONFIDENCE_IDS = ((80, 3, "High"), (50, 2, "Medium"), (0, 1, "Low"))


def finding(
    fp: str,
    title: str,
    layer: str,
    techniques: list[str],
    confidence: int,
    severity_id: int,
    evts: list[str],
    evidence: list[str],
    osint: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    fid = finding_id(fp, 1, evts)
    times = sorted(ev_by_id[e]["time"] for e in evts)
    conf_id, conf_name = next(
        (i, n) for floor, i, n in CONFIDENCE_IDS if confidence >= floor
    )
    a_type, a_name = ANALYTIC_TYPES[layer]
    f: dict[str, Any] = {
        "class_uid": 2004,
        "class_name": "Detection Finding",
        "category_uid": 2,
        "category_name": "Findings",
        "activity_id": 1,
        "activity_name": "Create",
        "type_uid": 200401,
        "type_name": "Detection Finding: Create",
        "time": times[-1],
        "time_dt": datetime.fromtimestamp(times[-1] / 1000, UTC).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        ),
        "severity_id": severity_id,
        "severity": SEVERITY[severity_id],
        "status_id": 1,
        "status": "New",
        "is_alert": True,
        "confidence_score": confidence,
        "confidence_id": conf_id,
        "confidence": conf_name,
        "message": title,
        "metadata": {
            "version": OCSF,
            "product": SENTINEL,
            "uid": fid,
            "labels": [LABEL],
            "profiles": ["datetime", "osint"] if osint else ["datetime"],
        },
        "finding_info": {
            "uid": fid,
            "title": title,
            "desc": "; ".join(evidence),
            "analytic": {
                "uid": fp,
                "name": fp,
                "type_id": a_type,
                "type": a_name,
                "version": "1",
            },
            "attacks": [attack(t) for t in techniques],
            "related_events": [
                {
                    "uid": e,
                    "type_uid": ev_by_id[e]["type_uid"],
                    "type_id": 1,
                    "severity_id": ev_by_id[e]["severity_id"],
                }
                for e in evts
            ],
            "types": [layer],
            "created_time": times[-1],
            "first_seen_time": times[0],
            "last_seen_time": times[-1],
        },
        "observables": union_observables(evts),
    }
    if osint:
        f["osint"] = osint
    return f


F1 = finding(
    "fp-exec-office-encoded-powershell",
    "Encoded PowerShell launched by an Office application",
    "behavioural",
    ["T1059.001"],
    80,
    3,
    [E1],
    ["powershell -enc with -w hidden", "parent OUTLOOK.EXE"],
)
F2 = finding(
    "fp-c2-indicator-ip",
    "Connection to a known C2 address",
    "atomic",
    ["T1071.001"],
    90,
    4,
    [E2],
    ["destination 203.0.113.50 matches indicator"],
    osint=[
        {
            "uid": IND_C2,
            "type_id": 1,
            "type": "IP Address",
            "value": "203.0.113.50",
            "confidence_id": 3,
            "tlp": "AMBER",
        }
    ],
)
F3 = finding(
    "fp-cred-lsass-dump",
    "LSASS memory dumped",
    "behavioural",
    ["T1003.001"],
    95,
    4,
    [E3, E4],
    ["procdump -ma lsass.exe", "GrantedAccess 0x1fffff on lsass.exe"],
)
F4 = finding(
    "fp-lateral-admin-share-psexec",
    "Service account PsExec to a tier0 host over ADMIN$",
    "sequence",
    ["T1078.002", "T1021.002", "T1569.002"],
    90,
    5,
    [E5, E6, E7],
    [
        "svc_backup network logon from a workstation to tier0",
        "ADMIN$ access",
        "PSEXESVC installed",
    ],
)
findings = [F1, F2, F3, F4]
INC = incident_id(F1["metadata"]["uid"])
ATTACK_EVENTS = [E1, E2, E3, E4, E5, E6, E7]


def iso(ms_: int) -> str:
    return datetime.fromtimestamp(ms_ / 1000, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def step(technique: str, f: dict[str, Any]) -> dict[str, Any]:
    times = [ev_by_id[r["uid"]]["time"] for r in f["finding_info"]["related_events"]]
    s: dict[str, Any] = {
        "technique": technique,
        "first_seen": iso(min(times)),
        "last_seen": iso(max(times)),
        "finding_refs": [f["metadata"]["uid"]],
    }
    tactics = TECHNIQUES[technique][2]
    if len(tactics) == 1:
        s["tactic"] = {"uid": TACTICS[tactics[0]][0], "name": TACTICS[tactics[0]][1]}
    return s


member_events = [ev_by_id[e] for e in ATTACK_EVENTS]


def obs_kind(o: dict[str, Any]) -> str:
    """The entity type of an event observable, from its (name, type_id) (ADR 0012 §4)."""
    kind = observable_kind(o["name"], o["type_id"])
    if kind is None:
        raise ValueError(
            f"observable {o['name']!r} (type_id {o['type_id']}) derives no entity type"
        )
    return kind


member_entity_ids = sorted(
    {
        ent_of(obs_kind(o), o["value"])
        for e in member_events
        for o in e["observables"]
    }
)
triage_reasons = [
    "sequence fp-lateral-admin-share-psexec reached tier0 host DC01 (critical)",
    "kill-chain progression: execution → credential-access → lateral-movement",
    "C2 indicator corroboration (203.0.113.50)",
]
start, end = member_events[0]["time"], max(e["time"] for e in member_events)
incident_finding = {
    "class_uid": 2005,
    "class_name": "Incident Finding",
    "category_uid": 2,
    "category_name": "Findings",
    "activity_id": 1,
    "activity_name": "Create",
    "type_uid": 200501,
    "type_name": "Incident Finding: Create",
    "time": end,
    "time_dt": iso(end),
    "start_time": start,
    "end_time": end,
    "severity_id": 5,
    "severity": "Critical",
    "status_id": 1,
    "status": "New",
    "priority_id": 4,
    "priority": "Critical",
    "confidence_score": 90,
    "is_suspected_breach": True,
    "desc": "\n".join(f"- {r}" for r in triage_reasons),
    "metadata": {
        "version": OCSF,
        "product": SENTINEL,
        "uid": INC,
        "labels": [LABEL],
        "profiles": ["datetime"],
    },
    "finding_info_list": [f["finding_info"] for f in findings],
    "attacks": [attack(t) for t in TECHNIQUES],
    "observables": union_observables(ATTACK_EVENTS),
}
analysis = [
    {
        "id": analysis_id(INC, "analyst-agent:hypothesis", 1),
        "udm_version": V,
        "incident_ref": INC,
        "analyst": {
            "kind": "agent",
            "name": "analyst-agent:hypothesis",
            "version": "0.1.0",
            "model": "example-model",
        },
        "created_at": "2026-11-20T09:36:00Z",
        "summary": "Credentials harvested on WS042 were reused within 14 minutes to execute on DC01; "
        "treat svc_backup as compromised.",
        "claims": [
            {
                "statement": "svc_backup credentials were likely obtained from the LSASS dump on WS042.",
                "evidence_refs": [
                    F3["metadata"]["uid"],
                    E5,
                    ent_of("user", "corp\\svc_backup"),
                ],
                "confidence": 0.8,
            }
        ],
        "severity_proposal_id": 5,
        "hunt_queries": [
            {
                "purpose": "Other hosts svc_backup logged on to from WS042 after the dump",
                "language": "opensearch-dsl",
                "expected_technique": "T1021.002",
                "query": {
                    "bool": {
                        "filter": [
                            {
                                "term": {
                                    "winlog.event_data.TargetUserName": "svc_backup"
                                }
                            },
                            {"term": {"winlog.event_data.IpAddress": "192.0.2.42"}},
                            {"range": {"@timestamp": {"gte": "2026-11-20T09:20:41Z"}}},
                        ]
                    }
                },
            }
        ],
        # ADR 0010: chain reasoning across hosts over the recent past is the middle loop.
        "detection_loop": "middle",
    }
]
bundle = {
    "udm_version": V,
    "id": INC,
    "origin": ORIGIN,
    "tlp": "TLP:AMBER",
    "title": "Credential theft on WS042 followed by PsExec to DC01 as svc_backup",
    "triage_reasons": triage_reasons,
    "incident": incident_finding,
    "findings": findings,
    "events": member_events,
    "entities": [by_id[i] for i in member_entity_ids],
    "chain": [
        step("T1059.001", F1),
        step("T1071.001", F2),
        step("T1003.001", F3),
        step("T1078.002", F4),
        step("T1021.002", F4),
        step("T1569.002", F4),
    ],
    "indicators": indicators,
    "analysis": analysis,
    "producer": {"component": "sentinel-correlate", "version": "0.1.0"},
}
incident_message = {
    "specversion": "1.0",
    "id": INC,
    "source": "/sentinel/correlate",
    "type": f"{CE_PREFIX}.incident.analysed.v2",
    "time": "2026-11-20T09:36:01Z",
    "subject": INC,
    "datacontenttype": "application/json",
    "dataschema": "https://sentinel-cyber/schemas/udm/v2/udm.schema.json#/$defs/IncidentBundle",
    "sentinelorigin": ORIGIN,
    "traceparent": f"00-{trace_id(NAME)}-{span_id(INC)}-01",
    "data": bundle,
}

# =========================================================================== ground truth
scenario = {
    "id": scenario_id(NAME),
    "udm_version": V,
    "origin": "synthetic",
    "name": NAME,
    "description": "Phishing-launched PowerShell beacon on WS042 dumps LSASS, then svc_backup is reused "
    "over SMB/PsExec against DC01. Two benign look-alikes must stay out.",
    "kind": "mixed",
    "author": "sentinel reference generator",
    "attack_version": ATTACK,
    "ocsf_version": OCSF,
    "files": {
        "raw": "raw.ndjson",
        "events": "events.ndjson",
        "entities": "entities.ndjson",
        "indicators": "indicators.ndjson",
    },
    "expected_incidents": [
        {
            "label": "ws042-to-dc01-credential-theft",
            "min_severity_id": 5,
            "techniques": list(TECHNIQUES),
            "ordered": True,
            "event_refs": ATTACK_EVENTS,
            "raw_refs": [
                ev_by_id[e]["metadata"]["original_event_uid"] for e in ATTACK_EVENTS
            ],
            "entity_refs": member_entity_ids,
        }
    ],
    "benign_refs": [B1, B2],
}


# =========================================================================== write
def write_ndjson(path: Path, rows: list[dict[str, Any]]) -> None:
    path.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows))


def write_json(path: Path, obj: dict[str, Any]) -> None:
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n")


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    p.add_argument(
        "--scenario-dir",
        type=Path,
        default=ROOT / "siem/incoming/synthetic/scenarios" / NAME,
    )
    p.add_argument(
        "--examples-dir", type=Path, default=ROOT / "schemas/udm/v2/examples"
    )
    a = p.parse_args()
    a.scenario_dir.mkdir(parents=True, exist_ok=True)
    a.examples_dir.mkdir(parents=True, exist_ok=True)
    write_ndjson(a.scenario_dir / "raw.ndjson", raw_records)
    write_ndjson(a.scenario_dir / "events.ndjson", events)
    write_ndjson(a.scenario_dir / "entities.ndjson", entities)
    write_ndjson(a.scenario_dir / "indicators.ndjson", indicators)
    write_json(
        a.scenario_dir / "scenario.json", scenario
    )  # last: the hook checks the whole directory
    ex = a.examples_dir
    write_json(ex / "raw-record.json", raw_records[0])
    for name, ev_id in (
        ("event-process-launch.json", E1),
        ("event-network-open.json", E2),
        ("event-process-open.json", E4),
        ("event-authentication.json", E5),
        ("event-smb.json", E6),
        ("event-windows-service.json", E7),
    ):
        write_json(ex / name, ev_by_id[ev_id])
    write_json(ex / "entity.json", by_id[ent_of("host", "dc01.corp.example")])
    write_json(ex / "stix-indicator.json", indicators[0])
    write_json(ex / "detection-finding.json", F2)
    write_json(ex / "incident-finding.json", incident_finding)
    write_json(ex / "analysis-note.json", analysis[0])
    write_json(ex / "incident-bundle.json", bundle)
    write_json(ex / "incident-message.json", incident_message)
    write_json(ex / "scenario.json", scenario)
    for name, example in CLASS_EXAMPLES.items():  # classes outside the story (plan 0006)
        write_json(ex / name, example)
    print(
        f"{len(raw_records)} raw, {len(events)} events, {len(entities)} entities, {len(findings)} findings "
        f"→ {a.scenario_dir}"
    )


if __name__ == "__main__":
    main()
