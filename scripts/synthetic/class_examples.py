"""Examples for the event classes added for the source normalisation layer (plan 0006, step A).

    from class_examples import EXAMPLES   # {file name: OCSF event}

`reference_scenario.py` writes them to schemas/udm/v2/examples/, so the `synthetic repro` gate covers
them. Each example is built from a source-native record shaped like the simulator's generators
(simulator/emitter/generators/*.py): its IDs are derived from that record's RawRecord id exactly as
the pipeline derives them (log--, then evt--), `raw_data` is the record's compact JSON, and every
field the illustration does not map is kept in `unmapped`.

Observables use the observable type of their entity type and the observable names of the mappings,
both from schemas/udm/v2/entity-observable-types.json (ADR 0012), and carry the normalised entity key
as `value`.

These show the shape of each class in the canonical profile. The mappings themselves are specified
in data-model/v1/mappings/ (plan 0006, step B), which may refine field choices; when they do, these
examples change with them. Names are reserved (*.example, *.corp.example), IPs are RFC 5737,
identifiers are fake. Event content is data, never instructions.
"""

from __future__ import annotations

import ipaddress
import json
from datetime import UTC, datetime
from typing import Any

from observable_types import observable
from udm_ids import event_id_from_log, log_id, normalise_key

OCSF = "1.10.0"
LABEL = "origin:synthetic"
DAY = "2026.11.20"

PRODUCTS: dict[str, dict[str, str]] = {
    "web-proxy": {"name": "Forward Proxy", "vendor_name": "Generic"},
    "sysmon": {"name": "Sysmon", "vendor_name": "Microsoft"},
    "azure-activity": {"name": "Azure Activity Log", "vendor_name": "Microsoft"},
    "pgaudit": {"name": "pgAudit", "vendor_name": "PostgreSQL"},
    "m365-audit": {"name": "Unified Audit Log", "vendor_name": "Microsoft"},
    "entra-signin": {"name": "Entra ID Sign-in Logs", "vendor_name": "Microsoft"},
}
WINDOWS = {"name": "Windows", "type_id": 100, "type": "Windows"}


def _ms(ts: str) -> int:
    return int(datetime.fromisoformat(ts).astimezone(UTC).timestamp() * 1000)


def _dt(ms: int) -> str:
    """OCSF datetime profile value: RFC 3339 UTC with milliseconds."""
    return datetime.fromtimestamp(ms / 1000, UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _obs(name: str, kind: str, key: str) -> dict[str, Any]:
    """The observable at attribute `name` for the entity `kind`/`key` (ADR 0012 §2, §3)."""
    return observable(name, kind, normalise_key(kind, key))


def _sysmon_query_results(text: str) -> list[dict[str, str]]:
    """`sysmon_query_results` (data-model/v1/mappings/sysmon.yaml): `;`-separated entries."""
    rr_types = {"1": "A", "2": "NS", "5": "CNAME", "6": "SOA", "12": "PTR", "15": "MX"}
    rr_types |= {"16": "TXT", "28": "AAAA", "33": "SRV"}
    answers: list[dict[str, str]] = []
    for raw in text.split(";"):
        entry = raw.strip()
        if not entry:
            continue
        mapped = entry.removeprefix("::ffff:")
        if mapped != entry and _is_ipv4(mapped):
            answers.append({"rdata": mapped, "type": "A"})
            continue
        try:
            ipaddress.IPv6Address(entry)
        except ValueError:
            pass
        else:
            answers.append({"rdata": entry, "type": "AAAA"})
            continue
        if entry.startswith("type:"):
            code, _, value = entry.removeprefix("type:").strip().partition(" ")
            answer = {"rdata": value.strip()}
            if code in rr_types:
                answer["type"] = rr_types[code]
            answers.append(answer)
            continue
        answers.append({"rdata": entry})
    return answers


def _is_ipv4(text: str) -> bool:
    try:
        ipaddress.IPv4Address(text)
    except ValueError:
        return False
    return True


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def _event(
    source: str,
    doc: str,
    data: dict[str, Any],
    *,
    time_ms: int,
    cls: tuple[int, str, int, str],
    activity: tuple[int, str],
    profiles: list[str],
    unmapped: dict[str, Any],
    **attributes: Any,
) -> dict[str, Any]:
    class_uid, class_name, category_uid, category_name = cls
    activity_id, activity_name = activity
    index = f"logs-{source}-{DAY}"
    lid = log_id(index, doc)
    ev: dict[str, Any] = {
        "class_uid": class_uid,
        "class_name": class_name,
        "category_uid": category_uid,
        "category_name": category_name,
        "activity_id": activity_id,
        "activity_name": activity_name,
        "type_uid": class_uid * 100 + activity_id,
        "type_name": f"{class_name}: {activity_name}",
        "time": time_ms,
        "time_dt": _dt(time_ms),
        "severity_id": 1,
        "severity": "Informational",
        "metadata": {
            "version": OCSF,
            "product": PRODUCTS[source],
            "uid": event_id_from_log(lid),
            "original_event_uid": lid,
            "log_name": index,
            "log_provider": source,
            "labels": [LABEL],
            "profiles": profiles,
        },
    }
    ev.update(attributes)
    ev["raw_data"] = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    if unmapped:
        ev["unmapped"] = unmapped
    return ev


# --------------------------------------------------------------------------- web-proxy → 4002
_proxy = {
    "timestamp": "2026-11-20T08:41:07.215Z",
    "request_id": "proxy-7f3a2c41",
    "client_ip": "192.0.2.42",
    "user": "jdoe@corp.example",
    "device": "WS042",
    "method": "GET",
    "url": "https://updates.vendor.example/agent/check?channel=stable",
    "host": "updates.vendor.example",
    "dest_ip": "203.0.113.25",
    "dest_port": 443,
    "status": 200,
    "bytes_out": 912,
    "bytes_in": 48211,
    "action": "allowed",
    "category": "business",
}
HTTP = _event(
    "web-proxy",
    _proxy["request_id"],
    _proxy,
    time_ms=_ms(_proxy["timestamp"]),
    cls=(4002, "HTTP Activity", 4, "Network Activity"),
    activity=(3, "Get"),
    profiles=["datetime", "security_control"],
    unmapped={},
    observables=[
        _obs("actor.user", "user", _proxy["user"]),
        _obs("src_endpoint.ip", "ip", _proxy["client_ip"]),
        _obs("dst_endpoint.ip", "ip", _proxy["dest_ip"]),
        _obs("http_request.url.hostname", "domain", _proxy["host"]),
        _obs("http_request.url.url_string", "url", _proxy["url"]),
    ],
    actor={"user": {"name": "jdoe@corp.example"}},
    http_request={
        "http_method": "GET",
        "uid": "proxy-7f3a2c41",
        "url": {
            "url_string": _proxy["url"],
            "scheme": "https",
            "hostname": "updates.vendor.example",
            "path": "/agent/check",
            "query_string": "channel=stable",
            "categories": ["business"],
            "category_ids": [21],
        },
    },
    http_response={"code": 200},
    src_endpoint={"ip": "192.0.2.42", "hostname": "WS042"},
    dst_endpoint={"ip": "203.0.113.25", "port": 443},
    traffic={"bytes_in": 48211, "bytes_out": 912},
    action_id=1,
    action="Allowed",
    disposition_id=1,
    disposition="Allowed",
)

# --------------------------------------------------------------------------- sysmon 22 → 4003
_dns_ts = "2026-11-20T08:41:06.998Z"
_dns = {
    "@timestamp": _dns_ts,
    "winlog": {
        "channel": "Microsoft-Windows-Sysmon/Operational",
        "provider_name": "Microsoft-Windows-Sysmon",
        "event_id": 22,
        "record_id": 5104,
        "computer_name": "ws042.corp.example",
        "event_data": {
            "UtcTime": _dns_ts,
            "ProcessId": 4312,
            "Image": "C:\\Program Files\\Vendor\\Agent\\agent.exe",
            "QueryName": "updates.vendor.example",
            "QueryStatus": "0",
            "QueryResults": "::ffff:203.0.113.25;",
        },
    },
}
# Follows sysmon.yaml `dns_query` in full (plan 0006 A8): activity 6 Traffic; src_endpoint.hostname
# from winlog.computer_name (ADR 0011 §2); answers from sysmon_query_results; status and rcode from
# QueryStatus; winlog.provider_name consumed by device.os (lookup sysmon_os), so not in unmapped.
_dns_ed = _dns["winlog"]["event_data"]
_dns_answers = _sysmon_query_results(_dns_ed["QueryResults"])
DNS = _event(
    "sysmon",
    "sysmon-ws042-5104",
    _dns,
    time_ms=_ms(_dns_ts),
    cls=(4003, "DNS Activity", 4, "Network Activity"),
    activity=(6, "Traffic"),
    profiles=["host", "datetime"],
    unmapped={
        "winlog.channel": "Microsoft-Windows-Sysmon/Operational",
        "winlog.record_id": 5104,
        "winlog.event_data.UtcTime": _dns_ts,
    },
    observables=[
        _obs("device.hostname", "host", _dns["winlog"]["computer_name"]),
        _obs("query.hostname", "domain", _dns_ed["QueryName"]),
        *(_obs("answers.rdata", "ip", a["rdata"]) for a in _dns_answers if _is_ip(a["rdata"])),
    ],
    device={"type_id": 0, "type": "Unknown", "hostname": "ws042.corp.example", "os": WINDOWS},
    src_endpoint={"hostname": _dns["winlog"]["computer_name"]},
    actor={
        "process": {
            "pid": 4312,
            "name": "agent.exe",
            "file": {
                "name": "agent.exe",
                "path": "C:\\Program Files\\Vendor\\Agent\\agent.exe",
                "type_id": 1,
                "type": "Regular File",
            },
        }
    },
    query={"hostname": _dns_ed["QueryName"]},
    answers=_dns_answers,
    rcode_id=0,
    rcode="NoError",
    status_id=1,
    status="Success",
)
DNS["metadata"]["event_code"] = "22"

# --------------------------------------------------------------------------- azure-activity → 6003
_resource = (
    "/SUBSCRIPTIONS/0B5E7A1C-0000-4000-8000-00000000C0DE/RESOURCEGROUPS/RG-PAYROLL/PROVIDERS"
    "/MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/6F1D2C3B-0000-4000-8000-0000000000A1"
)
_upn_oid = "a1b2c3d4-0000-4000-8000-000000000042"
_azure = {
    "time": "2026-11-20T09:05:12.481Z",
    "resourceId": _resource,
    "operationName": "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE",
    "category": "Administrative",
    "resultType": "Succeeded",
    "resultSignature": "Succeeded.OK",
    "level": "Informational",
    "callerIpAddress": "198.51.100.23",
    "correlationId": "azure-3c9e01d2",
    "identity": {
        "claims": {
            "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": "jdoe@corp.example",
            "http://schemas.microsoft.com/identity/claims/objectidentifier": _upn_oid,
        },
        "authorization": {
            "action": "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE",
            "scope": _resource.lower(),
        },
    },
    "properties": {
        "eventCategory": "Administrative",
        "entity": _resource.lower(),
        "hierarchy": "corp",
    },
}
API = _event(
    "azure-activity",
    _azure["correlationId"],
    _azure,
    time_ms=_ms(_azure["time"]),
    cls=(6003, "API Activity", 6, "Application Activity"),
    activity=(1, "Create"),
    profiles=["datetime"],
    unmapped={
        "category": "Administrative",
        "level": "Informational",
        "identity.authorization.action": _azure["identity"]["authorization"]["action"],
        "identity.authorization.scope": _azure["identity"]["authorization"]["scope"],
        "properties.eventCategory": "Administrative",
        "properties.entity": _resource.lower(),
        "properties.hierarchy": "corp",
    },
    observables=[
        _obs("actor.user", "user", "jdoe@corp.example"),
        _obs("src_endpoint.ip", "ip", _azure["callerIpAddress"]),
        _obs("resources[0].uid", "cloud_resource", _resource.lower()),
    ],
    actor={"user": {"name": "jdoe@corp.example", "uid": _upn_oid}},
    api={
        "operation": "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE",
        "service": {"name": "MICROSOFT.AUTHORIZATION"},
    },
    resources=[{"uid": _resource, "type": "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS"}],
    src_endpoint={"ip": "198.51.100.23"},
    status_id=1,
    status="Success",
    status_code="Succeeded",
    status_detail="Succeeded.OK",
)
API["metadata"]["correlation_uid"] = "azure-3c9e01d2"

# --------------------------------------------------------------------------- pgaudit → 6005
_pg = {
    "timestamp": "2026-11-20 09:02:44.120 UTC",
    "user": "jdoe@corp.example",
    "dbname": "payroll",
    "pid": 22817,
    "remote_host": "192.0.2.42",
    "session_id": "pg-5e1f0c2a-1",
    "application_name": "psql",
    "backend_type": "client backend",
    "server": "db01.corp.example",
    "error_severity": "ERROR",
    "state_code": "42501",
    "message": "permission denied for table salaries",
    "statement": "SELECT * FROM public.salaries WHERE employee_id = $1",
}
DATASTORE = _event(
    "pgaudit",
    "pg-5e1f0c2a-1b7",
    _pg,
    time_ms=_ms("2026-11-20T09:02:44.120+00:00"),
    cls=(6005, "Datastore Activity", 6, "Application Activity"),
    activity=(4, "Query"),
    profiles=["datetime"],
    unmapped={"pid": 22817, "backend_type": "client backend", "error_severity": "ERROR"},
    observables=[
        _obs("actor.user", "user", "jdoe@corp.example"),
        _obs("src_endpoint.ip", "ip", "192.0.2.42"),
        _obs("dst_endpoint.hostname", "host", "db01.corp.example"),
    ],
    actor={
        "user": {"name": "jdoe@corp.example"},
        "session": {"uid": "pg-5e1f0c2a-1"},
        "app_name": "psql",
    },
    type_id=1,
    type="Database",
    database={"name": "payroll", "type_id": 1, "type": "Relational"},
    table={"name": "salaries"},
    query_info={"query_string": "SELECT * FROM public.salaries WHERE employee_id = $1"},
    src_endpoint={"ip": "192.0.2.42"},
    dst_endpoint={"hostname": "db01.corp.example"},
    status_id=2,
    status="Failure",
    status_code="42501",
    status_detail="permission denied for table salaries",
)

# --------------------------------------------------------------------------- m365-audit → 6006
_object = "https://corp.sharepoint.example/sites/finance/Shared Documents/payroll-2026.xlsx"
_m365 = {
    "CreationTime": "2026-11-20T09:15:31.004",
    "Id": "m365-8d2b6f01",
    "Operation": "FileDownloaded",
    "OrganizationId": "corp",
    "RecordType": 6,
    "ResultStatus": "Succeeded",
    "UserKey": _upn_oid,
    "UserType": 0,
    "Workload": "SharePoint",
    "ClientIP": "198.51.100.23",
    "UserId": "jdoe@corp.example",
    "ObjectId": _object,
}
FILE_HOSTING = _event(
    "m365-audit",
    _m365["Id"],
    _m365,
    time_ms=_ms(_m365["CreationTime"] + "+00:00"),
    cls=(6006, "File Hosting Activity", 6, "Application Activity"),
    activity=(2, "Download"),
    profiles=["datetime"],
    unmapped={
        "Id": "m365-8d2b6f01",
        "OrganizationId": "corp",
        "RecordType": 6,
        "UserType": 0,
        "Workload": "SharePoint",
    },
    observables=[
        _obs("actor.user", "user", _m365["UserId"]),
        _obs("src_endpoint.ip", "ip", _m365["ClientIP"]),
        _obs("file.uri", "url", _m365["ObjectId"]),
    ],
    actor={"user": {"name": "jdoe@corp.example", "uid": _upn_oid}},
    file={"name": "payroll-2026.xlsx", "uri": _object, "type_id": 1, "type": "Regular File"},
    src_endpoint={"ip": "198.51.100.23"},
    status_id=1,
    status="Success",
    status_code="Succeeded",
)

# --------------------------------------------------------------------------- entra-signin → 3002
_failure = "Authentication failed during strong authentication request."
_app_id = "00000000-0000-4000-8000-0000000000a1"
_device_id = "4e0c1d2a-0000-4000-8000-000000000042"
_entra = {
    "time": "2026-11-20T07:58:40.733Z",
    "resourceId": "/tenants/corp/providers/Microsoft.aadiam",
    "operationName": "Sign-in activity",
    "category": "SignInLogs",
    "resultType": "500121",
    "resultDescription": _failure,
    "callerIpAddress": "203.0.113.77",
    "correlationId": "correlation-5b7e2a90",
    "identity": "jdoe@corp.example",
    "properties": {
        "id": "signin-9f4c1e27",
        "createdDateTime": "2026-11-20T07:58:40.733Z",
        "userPrincipalName": "jdoe@corp.example",
        "userId": _upn_oid,
        "appDisplayName": "Office 365 Exchange Online",
        "appId": _app_id,
        "ipAddress": "203.0.113.77",
        "clientAppUsed": "Browser",
        "isInteractive": True,
        "conditionalAccessStatus": "notApplied",
        "authenticationRequirement": "multiFactorAuthentication",
        "status": {"errorCode": 500121, "failureReason": _failure},
        "deviceDetail": {
            "deviceId": _device_id,
            "displayName": "WS042",
            "operatingSystem": "Windows",
            "isCompliant": True,
            "trustType": "Azure AD joined",
        },
        "location": {"countryOrRegion": "AU"},
        "riskLevelDuringSignIn": "none",
    },
}
ENTRA = _event(
    "entra-signin",
    "signin-9f4c1e27",
    _entra,
    time_ms=_ms(_entra["time"]),
    cls=(3002, "Authentication", 3, "Identity & Access Management"),
    activity=(1, "Logon"),
    profiles=["host", "datetime"],
    unmapped={
        "resourceId": "/tenants/corp/providers/Microsoft.aadiam",
        "operationName": "Sign-in activity",
        "category": "SignInLogs",
        "properties.id": "signin-9f4c1e27",
        "properties.clientAppUsed": "Browser",
        "properties.isInteractive": True,
        "properties.conditionalAccessStatus": "notApplied",
        "properties.deviceDetail.isCompliant": True,
        "properties.deviceDetail.trustType": "Azure AD joined",
        "properties.riskLevelDuringSignIn": "none",
    },
    observables=[
        _obs("user", "user", "jdoe@corp.example"),
        _obs("src_endpoint.ip", "ip", "203.0.113.77"),
    ],
    device={
        "type_id": 0,
        "type": "Unknown",
        "hostname": "WS042",
        "uid": _device_id,
        "os": WINDOWS,
    },
    user={"name": "jdoe@corp.example", "uid": _upn_oid},
    is_mfa=True,
    service={"name": "Office 365 Exchange Online", "uid": _app_id},
    src_endpoint={"ip": "203.0.113.77", "location": {"country": "AU"}},
    status_id=2,
    status="Failure",
    status_code="500121",
    status_detail=_failure,
)
ENTRA["metadata"]["correlation_uid"] = "correlation-5b7e2a90"

# --------------------------------------------------------------------------- sysmon 11 → 1001
# File System Activity had no example; Sysmon 11 and eslogger `create` map to activity 1 Create.
_create_ts = "2026-11-20T08:43:19.502Z"
_target = "C:\\Users\\jdoe\\Documents\\quarterly-report.docx"
_word = "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE"
_create = {
    "@timestamp": _create_ts,
    "winlog": {
        "channel": "Microsoft-Windows-Sysmon/Operational",
        "provider_name": "Microsoft-Windows-Sysmon",
        "event_id": 11,
        "record_id": 5131,
        "computer_name": "ws042.corp.example",
        "event_data": {
            "UtcTime": _create_ts,
            "ProcessId": 6120,
            "Image": _word,
            "TargetFilename": _target,
            "User": "CORP\\jdoe",
        },
    },
}
FILE_CREATE = _event(
    "sysmon",
    "sysmon-ws042-5131",
    _create,
    time_ms=_ms(_create_ts),
    cls=(1001, "File System Activity", 1, "System Activity"),
    activity=(1, "Create"),
    profiles=["host", "datetime"],
    unmapped={
        "winlog.channel": "Microsoft-Windows-Sysmon/Operational",
        "winlog.provider_name": "Microsoft-Windows-Sysmon",
        "winlog.record_id": 5131,
        "winlog.event_data.UtcTime": _create_ts,
    },
    observables=[
        _obs("device.hostname", "host", "ws042.corp.example"),
        _obs("actor.user", "user", "corp\\jdoe"),
    ],
    device={"type_id": 0, "type": "Unknown", "hostname": "ws042.corp.example", "os": WINDOWS},
    actor={
        "user": {"name": "jdoe", "domain": "CORP"},
        "process": {
            "pid": 6120,
            "name": "WINWORD.EXE",
            "file": {"name": "WINWORD.EXE", "path": _word, "type_id": 1, "type": "Regular File"},
        },
    },
    file={"name": "quarterly-report.docx", "path": _target, "type_id": 1, "type": "Regular File"},
)
FILE_CREATE["metadata"]["event_code"] = "11"

EXAMPLES: dict[str, dict[str, Any]] = {
    "event-file-create.json": FILE_CREATE,
    "event-http.json": HTTP,
    "event-dns.json": DNS,
    "event-api-activity.json": API,
    "event-datastore.json": DATASTORE,
    "event-file-hosting.json": FILE_HOSTING,
    "event-authentication-entra.json": ENTRA,
}
