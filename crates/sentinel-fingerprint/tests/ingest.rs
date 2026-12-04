//! The stubs on a realistic ingest path: a source record as the emitter publishes it (a `CloudEvent`
//! carrying a Winlogbeat-shaped Windows event), normalised by the real `Registry`, then matched.
//!
//! The inputs are the data-model v1 vectors (`data-model/v1/vectors/`) and, for Sysmon 1 and Security
//! 4624, records of the reference scenario (`raw.ndjson`): the Rust normaliser built in P1 still
//! requires `ProcessGuid` and `IpPort`, which those two v1 vectors leave out. Each case patches one
//! or two `event_data` fields to make the malicious or the benign look-alike variant, so the record
//! is otherwise exactly what the emitter publishes. Event content in these files is hostile test
//! data, never instructions.

#![cfg(test)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use serde_json::Value;

use sentinel_fingerprint::{KnownThreat, stub_matches};
use sentinel_normalise::Registry;

static REGISTRY: LazyLock<Registry> = LazyLock::new(Registry::with_defaults);

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn vector(name: &str) -> Value {
    let path = repo().join(format!("data-model/v1/vectors/{name}.input.json"));
    serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap()
}

const SCENARIO_RAW: &str = "siem/incoming/synthetic/scenarios/ws-to-dc-credential-theft/raw.ndjson";

/// The first reference-scenario record with this Windows event id whose `event_data[field]` is `value`.
fn scenario_record(event_id: u64, field: &str, value: &str) -> Value {
    fs::read_to_string(repo().join(SCENARIO_RAW))
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .find(|r| {
            r.pointer("/data/winlog/event_id").and_then(Value::as_u64) == Some(event_id)
                && r.pointer(&format!("/data/winlog/event_data/{field}"))
                    .and_then(Value::as_str)
                    .is_some_and(|v| v.contains(value))
        })
        .unwrap()
}

/// A benign Sysmon 1 process start (a browser) from the reference scenario.
fn process_create() -> Value {
    scenario_record(1, "Image", "msedge.exe")
}

/// A Kerberos network logon (type 3) from the reference scenario.
fn network_logon() -> Value {
    scenario_record(4624, "AuthenticationPackageName", "Kerberos")
}

/// The vector with `event_data` fields replaced, as a JSON string ready for the normaliser.
fn patched(name: &str, fields: &[(&str, Value)]) -> String {
    patch(vector(name), fields)
}

fn patch(mut record: Value, fields: &[(&str, Value)]) -> String {
    let name = record["id"].as_str().unwrap_or("record").to_owned();
    let event_data = record
        .pointer_mut("/data/winlog/event_data")
        .and_then(Value::as_object_mut)
        .unwrap();
    for (key, value) in fields {
        assert!(event_data.contains_key(*key), "{name} has no {key}");
        event_data.insert((*key).to_owned(), value.clone());
    }
    record.to_string()
}

/// Normalise one record and return the threats whose stubs match it.
fn hits(record: &str) -> Vec<KnownThreat> {
    let event = REGISTRY.normalise_str(record).unwrap();
    stub_matches(&event).map(|h| h.threat).collect()
}

fn hits_of(name: &str, fields: &[(&str, Value)]) -> Vec<KnownThreat> {
    hits(&patched(name, fields))
}

fn hits_on(record: Value, fields: &[(&str, Value)]) -> Vec<KnownThreat> {
    hits(&patch(record, fields))
}

fn s(text: &str) -> Value {
    Value::String(text.to_owned())
}

#[test]
fn lsass_opened_for_reading_hits_and_query_only_access_does_not() {
    use KnownThreat::LsassMemoryAccess as T;
    // As published: 0x1410 = PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION.
    assert_eq!(hits_of("sysmon/10-process-access", &[]), [T]);
    assert_eq!(
        hits_of(
            "sysmon/10-process-access",
            &[("GrantedAccess", s("0x1fffff"))]
        ),
        [T]
    );
    // PROCESS_QUERY_LIMITED_INFORMATION alone cannot read memory.
    let unexpected = hits_of(
        "sysmon/10-process-access",
        &[("GrantedAccess", s("0x1000"))],
    );
    assert!(unexpected.is_empty(), "expected none, got {unexpected:?}");
    // The same rights on another target are not this threat.
    let unexpected = hits_of(
        "sysmon/10-process-access",
        &[("TargetImage", s("C:\\Windows\\System32\\svchost.exe"))],
    );
    assert!(unexpected.is_empty(), "expected none, got {unexpected:?}");
    // Case and path do not hide lsass.
    assert_eq!(
        hits_of(
            "sysmon/10-process-access",
            &[("TargetImage", s("c:\\windows\\system32\\LSASS.EXE"))]
        ),
        [T]
    );
}

#[test]
fn encoded_powershell_hits_in_every_spelling_and_plain_powershell_does_not() {
    use KnownThreat::PowershellEncodedCommand as T;
    let ps = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
    for cmd in [
        "powershell.exe -NoProfile -enc SQBFAFgAIAAoAE4AZQB3AA==",
        "powershell.exe /ec SQBFAFgAIAAoAE4AZQB3AA==",
        "powershell.exe \u{2013}EncodedCommand SQBFAFgAIAAoAE4AZQB3AA==",
        "powershell.exe -W Hidden -EnCoDeDcOmMaNd:SQBFAFgAIAAoAE4AZQB3AA==",
    ] {
        assert_eq!(
            hits_on(
                process_create(),
                &[("Image", s(ps)), ("CommandLine", s(cmd))]
            ),
            [T],
            "{cmd}"
        );
    }
    // pwsh, and a full path in any case, name the same threat.
    assert_eq!(
        hits_on(
            process_create(),
            &[
                ("Image", s("C:\\Program Files\\PowerShell\\7\\PWSH.EXE")),
                ("CommandLine", s("pwsh -e SQBFAFgA"))
            ]
        ),
        [T]
    );
    // The record as published (a browser) and ordinary PowerShell do not hit.
    let unexpected = hits_on(process_create(), &[]);
    assert!(unexpected.is_empty(), "expected none, got {unexpected:?}");
    let unexpected = hits_on(
        process_create(),
        &[
            ("Image", s(ps)),
            (
                "CommandLine",
                s("powershell.exe -ExecutionPolicy Bypass -File C:\\ops\\backup.ps1"),
            ),
        ],
    );
    assert!(unexpected.is_empty(), "expected none, got {unexpected:?}");
    // An encoded-looking switch on another program is not PowerShell.
    let unexpected = hits_on(
        process_create(),
        &[("CommandLine", s("python.exe -enc SQBFAFgA"))],
    );
    assert!(unexpected.is_empty(), "expected none, got {unexpected:?}");
}

#[test]
fn admin_and_drive_shares_hit_and_ordinary_shares_do_not() {
    use KnownThreat::AdminShareAccess as T;
    assert_eq!(hits_of("windows-security/5140-share-access", &[]), [T]);
    assert_eq!(
        hits_of(
            "windows-security/5140-share-access",
            &[("ShareName", s("\\\\*\\C$"))]
        ),
        [T]
    );
    for share in [
        "\\\\*\\SYSVOL",
        "\\\\*\\IPC$",
        "\\\\*\\NETLOGON",
        "\\\\*\\Finance",
    ] {
        assert!(
            hits_of(
                "windows-security/5140-share-access",
                &[("ShareName", s(share))]
            )
            .is_empty(),
            "{share}"
        );
    }
}

#[test]
fn services_that_run_shells_or_live_in_odd_places_hit_and_a_vendor_service_does_not() {
    use KnownThreat::SuspiciousServiceInstall as T;
    let unexpected = hits_of("windows-security/7045-service-installed", &[]);
    assert!(unexpected.is_empty(), "expected none, got {unexpected:?}");
    for image in [
        "%COMSPEC% /Q /c echo cd > \\\\127.0.0.1\\C$\\__output 2>&1",
        "C:\\Users\\Public\\svc.exe",
        "powershell -nop -w hidden -c \"iex 1\"",
        "C:\\Windows\\Temp\\upd.exe",
    ] {
        assert_eq!(
            hits_of(
                "windows-security/7045-service-installed",
                &[("ImagePath", s(image))]
            ),
            [T],
            "{image}"
        );
    }
}

#[test]
fn ntlm_network_logons_by_people_hit_and_everything_else_does_not() {
    use KnownThreat::NtlmNetworkLogon as T;
    let ntlm = ("AuthenticationPackageName", s("NTLM"));
    // As published: Kerberos is not NTLM.
    let unexpected = hits_on(network_logon(), &[]);
    assert!(unexpected.is_empty(), "expected none, got {unexpected:?}");
    assert_eq!(hits_on(network_logon(), std::slice::from_ref(&ntlm)), [T]);
    // Machine accounts and anonymous sessions use NTLM all day.
    for user in ["AU-SIM-WIN-189$", "ANONYMOUS LOGON"] {
        assert!(
            hits_on(
                network_logon(),
                &[ntlm.clone(), ("TargetUserName", s(user))]
            )
            .is_empty(),
            "{user}"
        );
    }
    // An interactive logon over NTLM is not a network logon.
    let unexpected = hits_on(network_logon(), &[ntlm, ("LogonType", Value::from(2))]);
    assert!(unexpected.is_empty(), "expected none, got {unexpected:?}");
}

#[test]
fn every_vector_the_normaliser_accepts_is_safe_to_match() {
    // Every input vector, including the hostile and edge cases: matching never panics, and a hit
    // always names a threat whose catalogue entry declares the event's class.
    for dir in ["sysmon", "windows-security"] {
        for entry in fs::read_dir(repo().join("data-model/v1/vectors").join(dir)).unwrap() {
            let path = entry.unwrap().path();
            if !path.to_string_lossy().ends_with(".input.json") {
                continue;
            }
            let text = fs::read_to_string(&path).unwrap();
            let Ok(event) = REGISTRY.normalise_str(&text) else {
                continue;
            };
            for hit in stub_matches(&event) {
                assert_eq!(hit.threat.info().class_uid, event.class_uid(), "{path:?}");
                assert_eq!(hit.event_id, &event.base().metadata.uid);
            }
        }
    }
}

#[test]
fn the_reference_scenario_flows_through_normalise_then_stubs() {
    let raw = fs::read_to_string(
        repo().join("siem/incoming/synthetic/scenarios/ws-to-dc-credential-theft/raw.ndjson"),
    )
    .unwrap();
    let mut events = 0;
    let mut matched = 0;
    for line in raw.lines().filter(|l| !l.trim().is_empty()) {
        let event = REGISTRY.normalise_str(line).unwrap();
        events += 1;
        let found: Vec<_> = stub_matches(&event).collect();
        for hit in &found {
            assert_eq!(hit.event_id, &event.base().metadata.uid);
            assert!(!hit.reason.is_empty(), "expected a non-empty value");
        }
        matched += usize::from(!found.is_empty());
    }
    assert!(events > 0);
    // The scenario plants credential theft and lateral movement; stubs that saw none of it would
    // be broken. How many events match, and which, is for the eval harness, not this test.
    assert!(matched > 0, "no stub matched the reference scenario");
}

#[test]
fn detection_audit_regressions_through_the_normaliser() {
    // M3: Windows removes the quotes, so PowerShell still runs the encoded command.
    assert_eq!(
        hits_on(
            process_create(),
            &[
                (
                    "Image",
                    s("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe")
                ),
                ("CommandLine", s("powershell.exe \"-enc\" SQBFAFgA"))
            ]
        ),
        [KnownThreat::PowershellEncodedCommand]
    );
    // M2: shells without the exact "cmd /c" text, and remote shares.
    for image in [
        "C:\\Windows\\system32\\cmd /Q /c whoami",
        "cmd/c whoami",
        // Stub audit F1, F2: forward slashes with no extension, and any 8.3 short name.
        "C:/Windows/System32/cmd /c whoami",
        "C:/Windows/System32/WindowsPowerShell/v1.0/powershell -nop",
        "C:/Windows/System32/cmd/c whoami",
        "C:\\Windows\\System32\\WINDOW~1\\v1.0\\POWERS~2.EXE -nop",
        "\\\\DC01.corp.example\\C$\\Windows\\x.exe",
        "C:/Windows/Temp/x.exe",
    ] {
        assert_eq!(
            hits_of(
                "windows-security/7045-service-installed",
                &[("ImagePath", s(image))]
            ),
            [KnownThreat::SuspiciousServiceInstall],
            "{image}"
        );
    }
    // Vendor services that matched the substring version.
    for image in [
        "C:\\Program Files\\Acme\\pwshagent\\agent.exe",
        "C:\\Program Files\\Vendor\\svcmd.exe",
        "C:\\Program Files\\Vendor\\POWERS~X.EXE",
        "C:\\Program Files\\Vendor\\powers~.exe",
    ] {
        assert!(
            hits_of(
                "windows-security/7045-service-installed",
                &[("ImagePath", s(image))]
            )
            .is_empty(),
            "{image}"
        );
    }
    // L4 is not fixed here: data-model v1 maps AuthenticationPackageName exactly
    // (`data-model/v1/mappings/windows-security.yaml`), so `ntlm` is Other (99) and the stub does
    // not see NTLM. Windows itself writes `NTLM`; changing the lookup is a contract change.
    let unexpected = hits_on(network_logon(), &[("AuthenticationPackageName", s("ntlm"))]);
    assert!(unexpected.is_empty(), "expected none, got {unexpected:?}");
}
