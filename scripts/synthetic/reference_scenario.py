"""Generate the reference synthetic scenario and the UDM examples.

    python3 -I scripts/synthetic/reference_scenario.py

Writes:
  siem/incoming/synthetic/scenarios/ws-to-dc-credential-theft/{scenario.json,logs.ndjson,
      events.ndjson,entities.ndjson,indicators.ndjson}
  schemas/udm/v1/examples/*.json   (one per UDM type; incident.json is the ideal output)

Use it as a template for your own synthetic data. All names are reserved (*.corp.example) and
all IPs are RFC 5737. The story: a phishing-launched PowerShell beacon on a workstation dumps
LSASS, then reuses a service account to reach the domain controller over SMB and PsExec.
Two benign look-alikes (an admin dumping w3wp, a scheduled backup logon) must stay out.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from udm_ids import (  # noqa: E402
    analysis_id,
    entity_id,
    event_id_from_log,
    finding_id,
    incident_id,
    indicator_id,
    log_id,
    scenario_id,
)

ROOT = Path(__file__).resolve().parents[2]
NAME = "ws-to-dc-credential-theft"
SCN_DIR = ROOT / "siem/incoming/synthetic/scenarios" / NAME
EX_DIR = ROOT / "schemas/udm/v1/examples"
V = "1"
ORIGIN = "synthetic"
GEN = {"component": "synthetic-generator:reference-scenario", "version": "1"}
NORM = {"component": "sentinel-normalise", "version": "0.1.0"}
FP = {"component": "sentinel-fingerprint", "version": "0.1.0"}

# --------------------------------------------------------------------------- entities
entities: dict[str, dict] = {}


def ent(kind: str, key: str, display: str | None = None, criticality: str | None = None,
        **attributes: object) -> str:
    eid = entity_id(kind, key)
    obj: dict[str, object] = {"id": eid, "udm_version": V, "type": kind, "key": key.lower()
                              if kind in {"host", "user", "domain"} else key}
    if display:
        obj["display_name"] = display
    if criticality:
        obj["criticality"] = criticality
    if attributes:
        obj["attributes"] = attributes
    entities[eid] = obj
    return eid


H_WS042 = ent("host", "ws042.corp.example", "WS042", "tier2", os={"family": "windows"}, ip=["192.0.2.42"])
H_DC01 = ent("host", "dc01.corp.example", "DC01", "tier0", os={"family": "windows"}, ip=["192.0.2.10"])
H_WS017 = ent("host", "ws017.corp.example", "WS017", "tier2", os={"family": "windows"})
H_BKP = ent("host", "srv-backup01.corp.example", "SRV-BACKUP01", "tier1")
H_FILES = ent("host", "srv-files01.corp.example", "SRV-FILES01", "tier1")
U_JDOE = ent("user", "corp\\jdoe", "CORP\\jdoe", "tier3")
U_SVC = ent("user", "corp\\svc_backup", "CORP\\svc_backup", "tier1", privileged=True)
U_ADMIN = ent("user", "corp\\it_admin", "CORP\\it_admin", "tier1", privileged=True)
IP_C2 = ent("ip", "203.0.113.50")
IP_WS042 = ent("ip", "192.0.2.42")
IP_BKP = ent("ip", "192.0.2.21")
P_OUTLOOK = ent("process", "ws042.corp.example|4120|2026-11-20T08:40:00Z", "OUTLOOK.EXE", name="OUTLOOK.EXE", pid=4120)
P_PS = ent("process", "ws042.corp.example|5532|2026-11-20T09:12:03Z", "powershell.exe", name="powershell.exe", pid=5532)
P_PROCDUMP = ent("process", "ws042.corp.example|6120|2026-11-20T09:20:41Z", "procdump64.exe", name="procdump64.exe", pid=6120)
P_LSASS = ent("process", "ws042.corp.example|712|2026-11-18T07:00:00Z", "lsass.exe", name="lsass.exe", pid=712)
P_EDGE = ent("process", "ws042.corp.example|3988|2026-11-20T08:55:10Z", "msedge.exe", name="msedge.exe", pid=3988)
P_EXPLORER17 = ent("process", "ws017.corp.example|2210|2026-11-20T07:58:00Z", "explorer.exe", name="explorer.exe", pid=2210)
P_PROCDUMP17 = ent("process", "ws017.corp.example|7004|2026-11-20T10:02:30Z", "procdump64.exe", name="procdump64.exe", pid=7004)
P_W3WP = ent("process", "ws017.corp.example|1880|2026-11-20T06:00:00Z", "w3wp.exe", name="w3wp.exe", pid=1880)
F_PROCDUMP = ent("file", "0" * 63 + "1", "procdump64.exe", path="C:\\Users\\Public\\procdump64.exe",
                 note="fake hash for synthetic data")
S_PSEXESVC = ent("service", "dc01.corp.example|psexesvc", "PSEXESVC")

# --------------------------------------------------------------------------- logs + events
logs: list[dict] = []
events: list[dict] = []


def emit(*, index: str, doc: str, source_type: str, ts: str, raw: dict, category: str,
         action: str, outcome: str, links: list[tuple[str, str]], attributes: dict,
         severity: str, reasons: list[str]) -> str:
    lid = log_id(index, doc)
    logs.append({
        "id": lid, "udm_version": V, "origin": ORIGIN,
        "source": {"type": source_type, "vendor": "Microsoft", "product": "Windows",
                   "index": index, "document_id": doc},
        "received_at": ts.replace("Z", ".500Z") if "." not in ts else ts,
        "format": "json", "raw": raw,
    })
    eid = event_id_from_log(lid)
    events.append({
        "id": eid, "udm_version": V, "origin": ORIGIN, "timestamp": ts,
        "category": category, "action": action, "outcome": outcome,
        "entities": [{"ref": r, "role": role} for r, role in links],
        "attributes": attributes, "source_log": lid, "producer": NORM,
        "triage": {"severity": severity, "reasons": reasons},
    })
    return eid


SYSMON = "logs-sysmon-2026.11.20"
WINSEC = "logs-windows-security-2026.11.20"


def sysmon_raw(eid: int, host: str, ts: str, **data: object) -> dict:
    return {"@timestamp": ts, "winlog": {"channel": "Microsoft-Windows-Sysmon/Operational",
            "event_id": eid, "computer_name": host, "event_data": data}}


def winsec_raw(eid: int, host: str, ts: str, **data: object) -> dict:
    return {"@timestamp": ts, "winlog": {"channel": "Security", "event_id": eid,
            "computer_name": host, "event_data": data}}


# Attack chain ---------------------------------------------------------------
E1 = emit(index=SYSMON, doc="syn-0001", source_type="sysmon", ts="2026-11-20T09:12:03Z",
          raw=sysmon_raw(1, "WS042.corp.example", "2026-11-20T09:12:03Z",
                         Image="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                         CommandLine="powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA",
                         ParentImage="C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE",
                         User="CORP\\jdoe", ProcessId=5532, ParentProcessId=4120),
          category="process", action="process-start", outcome="success",
          links=[(H_WS042, "host"), (U_JDOE, "actor"), (P_PS, "process"), (P_OUTLOOK, "parent_process")],
          attributes={"process": {"name": "powershell.exe", "pid": 5532,
                      "command_line": "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA",
                      "parent": {"name": "OUTLOOK.EXE", "pid": 4120}}},
          severity="medium", reasons=["encoded PowerShell with hidden window", "parent is an Office application"])
E2 = emit(index=SYSMON, doc="syn-0002", source_type="sysmon", ts="2026-11-20T09:12:05Z",
          raw=sysmon_raw(3, "WS042.corp.example", "2026-11-20T09:12:05Z",
                         Image="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                         ProcessId=5532, SourceIp="192.0.2.42", DestinationIp="203.0.113.50",
                         DestinationPort=443, Protocol="tcp", User="CORP\\jdoe"),
          category="network", action="network-connection", outcome="success",
          links=[(H_WS042, "host"), (P_PS, "process"), (IP_WS042, "source"), (IP_C2, "destination"), (U_JDOE, "actor")],
          attributes={"source": {"ip": "192.0.2.42"}, "destination": {"ip": "203.0.113.50", "port": 443},
                      "network": {"transport": "tcp"}},
          severity="high", reasons=["destination matches indicator (C2, confidence 0.9)"])
E3 = emit(index=SYSMON, doc="syn-0003", source_type="sysmon", ts="2026-11-20T09:20:41Z",
          raw=sysmon_raw(1, "WS042.corp.example", "2026-11-20T09:20:41Z",
                         Image="C:\\Users\\Public\\procdump64.exe",
                         CommandLine="procdump64.exe -accepteula -ma lsass.exe C:\\Users\\Public\\l.dmp",
                         ParentImage="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                         User="CORP\\jdoe", ProcessId=6120, ParentProcessId=5532,
                         Hashes="SHA256=" + "0" * 63 + "1"),
          category="process", action="process-start", outcome="success",
          links=[(H_WS042, "host"), (U_JDOE, "actor"), (P_PROCDUMP, "process"), (P_PS, "parent_process"), (F_PROCDUMP, "file")],
          attributes={"process": {"name": "procdump64.exe", "pid": 6120,
                      "command_line": "procdump64.exe -accepteula -ma lsass.exe C:\\Users\\Public\\l.dmp",
                      "parent": {"name": "powershell.exe", "pid": 5532}},
                      "file": {"path": "C:\\Users\\Public\\procdump64.exe"}},
          severity="high", reasons=["procdump full memory dump targeting lsass.exe"])
E4 = emit(index=SYSMON, doc="syn-0004", source_type="sysmon", ts="2026-11-20T09:20:42Z",
          raw=sysmon_raw(10, "WS042.corp.example", "2026-11-20T09:20:42Z",
                         SourceImage="C:\\Users\\Public\\procdump64.exe", SourceProcessId=6120,
                         TargetImage="C:\\Windows\\System32\\lsass.exe", TargetProcessId=712,
                         GrantedAccess="0x1fffff"),
          category="process", action="process-access", outcome="success",
          links=[(H_WS042, "host"), (P_PROCDUMP, "actor"), (P_LSASS, "target")],
          attributes={"process": {"name": "procdump64.exe", "pid": 6120},
                      "target": {"process": {"name": "lsass.exe", "pid": 712}},
                      "winlog": {"granted_access": "0x1fffff"}},
          severity="high", reasons=["full-access handle opened to lsass.exe"])
E5 = emit(index=WINSEC, doc="syn-0005", source_type="windows-security", ts="2026-11-20T09:34:10Z",
          raw=winsec_raw(4624, "DC01.corp.example", "2026-11-20T09:34:10Z", LogonType=3,
                         TargetUserName="svc_backup", TargetDomainName="CORP", IpAddress="192.0.2.42",
                         WorkstationName="WS042", AuthenticationPackageName="NTLM"),
          category="authentication", action="logon", outcome="success",
          links=[(H_DC01, "target"), (U_SVC, "actor"), (IP_WS042, "source"), (H_WS042, "source")],
          attributes={"winlog": {"logon": {"type": "Network"}}, "source": {"ip": "192.0.2.42"},
                      "authentication": {"package": "NTLM"}},
          severity="low", reasons=["network logon to tier0 host by service account from a workstation"])
E6 = emit(index=WINSEC, doc="syn-0006", source_type="windows-security", ts="2026-11-20T09:34:12Z",
          raw=winsec_raw(5140, "DC01.corp.example", "2026-11-20T09:34:12Z", ShareName="\\\\*\\ADMIN$",
                         SubjectUserName="svc_backup", SubjectDomainName="CORP", IpAddress="192.0.2.42"),
          category="file", action="network-share-access", outcome="success",
          links=[(H_DC01, "target"), (U_SVC, "actor"), (IP_WS042, "source")],
          attributes={"share": {"name": "ADMIN$"}, "source": {"ip": "192.0.2.42"}},
          severity="medium", reasons=["ADMIN$ share accessed on tier0 host"])
E7 = emit(index=WINSEC, doc="syn-0007", source_type="windows-security", ts="2026-11-20T09:34:15Z",
          raw=winsec_raw(7045, "DC01.corp.example", "2026-11-20T09:34:15Z", ServiceName="PSEXESVC",
                         ImagePath="%SystemRoot%\\PSEXESVC.exe", ServiceType="user mode service",
                         StartType="demand start", AccountName="LocalSystem"),
          category="configuration", action="service-installed", outcome="success",
          links=[(H_DC01, "host"), (S_PSEXESVC, "target"), (U_SVC, "related")],
          attributes={"service": {"name": "PSEXESVC", "image_path": "%SystemRoot%\\PSEXESVC.exe"}},
          severity="high", reasons=["PsExec service installed on tier0 host"])

# Neutral context (neither required nor forbidden) ------------------------------
E_CTX = emit(index=SYSMON, doc="syn-0101", source_type="sysmon", ts="2026-11-20T08:55:10Z",
             raw=sysmon_raw(1, "WS042.corp.example", "2026-11-20T08:55:10Z",
                            Image="C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
                            User="CORP\\jdoe", ProcessId=3988),
             category="process", action="process-start", outcome="success",
             links=[(H_WS042, "host"), (U_JDOE, "actor"), (P_EDGE, "process")],
             attributes={"process": {"name": "msedge.exe", "pid": 3988}},
             severity="informational", reasons=[])

# Benign look-alikes (must NOT end up in a forwarded incident) ---------------------
B1 = emit(index=SYSMON, doc="syn-0201", source_type="sysmon", ts="2026-11-20T10:02:30Z",
          raw=sysmon_raw(1, "WS017.corp.example", "2026-11-20T10:02:30Z",
                         Image="C:\\Tools\\Sysinternals\\procdump64.exe",
                         CommandLine="procdump64.exe -accepteula -ma w3wp.exe C:\\Dumps\\w3wp.dmp",
                         ParentImage="C:\\Windows\\explorer.exe", User="CORP\\it_admin",
                         ProcessId=7004, ParentProcessId=2210),
          category="process", action="process-start", outcome="success",
          links=[(H_WS017, "host"), (U_ADMIN, "actor"), (P_PROCDUMP17, "process"), (P_EXPLORER17, "parent_process"), (P_W3WP, "target")],
          attributes={"process": {"name": "procdump64.exe", "pid": 7004,
                      "command_line": "procdump64.exe -accepteula -ma w3wp.exe C:\\Dumps\\w3wp.dmp",
                      "parent": {"name": "explorer.exe", "pid": 2210}}},
          severity="low", reasons=["procdump used by an administrator against a non-credential process"])
B2 = emit(index=WINSEC, doc="syn-0202", source_type="windows-security", ts="2026-11-20T09:30:00Z",
          raw=winsec_raw(4624, "SRV-FILES01.corp.example", "2026-11-20T09:30:00Z", LogonType=3,
                         TargetUserName="svc_backup", TargetDomainName="CORP", IpAddress="192.0.2.21",
                         WorkstationName="SRV-BACKUP01", AuthenticationPackageName="Kerberos"),
          category="authentication", action="logon", outcome="success",
          links=[(H_FILES, "target"), (U_SVC, "actor"), (IP_BKP, "source"), (H_BKP, "source")],
          attributes={"winlog": {"logon": {"type": "Network"}}, "source": {"ip": "192.0.2.21"},
                      "authentication": {"package": "Kerberos"}},
          severity="informational", reasons=["scheduled backup logon from the backup server"])

# Drop entities nobody references (keeps entities.ndjson honest).
referenced = {link["ref"] for e in events for link in e["entities"]}
entities = {k: v for k, v in entities.items() if k in referenced}

# --------------------------------------------------------------------------- intel
IND_C2 = indicator_id("ip", "203.0.113.50")
indicators = [{
    "id": IND_C2, "udm_version": V, "origin": ORIGIN,
    "stix_id": "indicator--5d7c9a1e-3b2f-4c6d-8e9f-0a1b2c3d4e5f",
    "observable_type": "ip", "value": "203.0.113.50", "techniques": ["T1071.001"],
    "valid_from": "2026-11-01T00:00:00Z", "valid_until": "2027-02-01T00:00:00Z",
    "confidence": 0.9, "tlp": "TLP:AMBER", "source": "synthetic-intel-feed",
    "labels": ["c2", "synthetic"],
}]

# --------------------------------------------------------------------------- scenario (ground truth)
attack_events = [E1, E2, E3, E4, E5, E6, E7]
scenario = {
    "id": scenario_id(NAME), "udm_version": V, "origin": "synthetic", "name": NAME,
    "description": "Phishing-launched PowerShell beacon on WS042 dumps LSASS, then svc_backup is "
                   "reused over SMB/PsExec against DC01. Two benign look-alikes must stay out.",
    "kind": "mixed", "author": "sentinel reference generator", "attack_version": "20.1",
    "files": {"logs": "logs.ndjson", "events": "events.ndjson", "entities": "entities.ndjson",
              "indicators": "indicators.ndjson"},
    "expected_incidents": [{
        "label": "ws042-to-dc01-credential-theft",
        "min_severity": "critical",
        "techniques": ["T1059.001", "T1071.001", "T1003.001", "T1078.002", "T1021.002", "T1569.002"],
        "ordered": True,
        "event_refs": attack_events,
        "entity_refs": [H_WS042, H_DC01, U_JDOE, U_SVC, IP_C2, IP_WS042, P_PS, P_PROCDUMP, P_LSASS, S_PSEXESVC],
    }],
    "benign_event_refs": [B1, B2],
}

# --------------------------------------------------------------------------- ideal incident (example output)
def fnd(fp_id: str, layer: str, techniques: list[str], conf: float, sev: str, evts: list[str],
        evidence: list[str], observed: str, intel: list[str] | None = None) -> dict:
    obj = {"id": finding_id(fp_id, 1, evts), "udm_version": V,
           "fingerprint": {"id": fp_id, "version": 1, "layer": layer},
           "techniques": techniques, "confidence": conf, "severity": sev,
           "event_refs": evts, "evidence": evidence, "observed_at": observed, "producer": FP}
    if intel:
        obj["intel_refs"] = intel
    return obj


F1 = fnd("fp-exec-office-encoded-powershell", "behavioural", ["T1059.001"], 0.8, "medium", [E1],
         ["powershell -enc with -w hidden", "parent OUTLOOK.EXE"], "2026-11-20T09:12:03Z")
F2 = fnd("fp-c2-indicator-ip", "atomic", ["T1071.001"], 0.9, "high", [E2],
         ["destination 203.0.113.50 matches indicator"], "2026-11-20T09:12:05Z", [IND_C2])
F3 = fnd("fp-cred-lsass-dump", "behavioural", ["T1003.001"], 0.95, "high", [E3, E4],
         ["procdump -ma lsass.exe", "GrantedAccess 0x1fffff on lsass.exe"], "2026-11-20T09:20:42Z")
F4 = fnd("fp-lateral-admin-share-psexec", "sequence", ["T1078.002", "T1021.002", "T1569.002"], 0.9,
         "critical", [E5, E6, E7],
         ["svc_backup network logon from workstation to tier0", "ADMIN$ access", "PSEXESVC installed"],
         "2026-11-20T09:34:15Z")
findings = [F1, F2, F3, F4]
INC = incident_id(F1["id"])


def step(t: str, tactic: str | None, f: dict) -> dict:
    ts = [e["timestamp"] for e in events if e["id"] in f["event_refs"]]
    s = {"technique": t, "first_seen": min(ts), "last_seen": max(ts), "finding_refs": [f["id"]]}
    if tactic:
        s["tactic"] = tactic
    return s


member_events = [e for e in events if e["id"] in attack_events]
member_entity_ids = {link["ref"] for e in member_events for link in e["entities"]}
analysis = [{
    "id": analysis_id(INC, "analyst-agent:hypothesis", 1), "udm_version": V, "incident_ref": INC,
    "analyst": {"kind": "agent", "name": "analyst-agent:hypothesis", "version": "0.1.0",
                "model": "example-model"},
    "created_at": "2026-11-20T09:36:00Z",
    "summary": "Credentials harvested on WS042 were reused within 14 minutes to execute on DC01; "
               "treat svc_backup as compromised.",
    "claims": [{"statement": "svc_backup credentials were likely obtained from the LSASS dump on WS042.",
                "evidence_refs": [F3["id"], E5, U_SVC], "confidence": 0.8}],
    "hunt_queries": [{"purpose": "Other hosts svc_backup logged on to from WS042 after the dump",
                      "language": "opensearch-dsl", "expected_technique": "T1021.002",
                      "query": {"bool": {"filter": [
                          {"term": {"winlog.event_data.TargetUserName": "svc_backup"}},
                          {"term": {"source.ip": "192.0.2.42"}},
                          {"range": {"@timestamp": {"gte": "2026-11-20T09:20:41Z"}}}]}}}],
}]
incident = {
    "id": INC, "udm_version": V, "origin": ORIGIN,
    "title": "Credential theft on WS042 followed by PsExec to DC01 as svc_backup",
    "severity": "critical",
    "triage_reasons": ["sequence fp-lateral-admin-share-psexec reached tier0 host DC01 (critical)",
                       "kill-chain progression: execution → credential-access → lateral-movement",
                       "C2 indicator corroboration (203.0.113.50)"],
    "first_seen": "2026-11-20T09:12:03Z", "last_seen": "2026-11-20T09:34:15Z",
    "techniques": [step("T1059.001", "execution", F1), step("T1071.001", "command-and-control", F2),
                   step("T1003.001", "credential-access", F3), step("T1078.002", None, F4),
                   step("T1021.002", "lateral-movement", F4), step("T1569.002", "execution", F4)],
    "findings": findings,
    "events": member_events,
    "entities": [entities[i] for i in entities if i in member_entity_ids],
    "indicators": indicators,
    "analysis": analysis,
    "producer": {"component": "sentinel-correlate", "version": "0.1.0"},
    "tlp": "TLP:AMBER",
}


# --------------------------------------------------------------------------- write
def write_ndjson(path: Path, rows: list[dict]) -> None:
    path.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows))


def write_json(path: Path, obj: dict) -> None:
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n")


SCN_DIR.mkdir(parents=True, exist_ok=True)
EX_DIR.mkdir(parents=True, exist_ok=True)
write_json(SCN_DIR / "scenario.json", scenario)
write_ndjson(SCN_DIR / "logs.ndjson", logs)
write_ndjson(SCN_DIR / "events.ndjson", events)
write_ndjson(SCN_DIR / "entities.ndjson", list(entities.values()))
write_ndjson(SCN_DIR / "indicators.ndjson", indicators)
write_json(EX_DIR / "scenario.json", scenario)
write_json(EX_DIR / "log-event.json", logs[0])
write_json(EX_DIR / "event.json", events[0])
write_json(EX_DIR / "entity.json", entities[H_DC01])
write_json(EX_DIR / "finding.json", F3)
write_json(EX_DIR / "indicator.json", indicators[0])
write_json(EX_DIR / "analysis-note.json", analysis[0])
write_json(EX_DIR / "incident.json", incident)
print(f"{len(logs)} logs, {len(events)} events, {len(entities)} entities, "
      f"{len(findings)} findings → {SCN_DIR.relative_to(ROOT)}")
