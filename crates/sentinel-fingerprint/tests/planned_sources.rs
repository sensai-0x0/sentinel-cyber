//! Stubs for sources the Rust normaliser does not handle yet (DNS, web proxy, M365, Azure, pgAudit,
//! macOS). Their records reach the stubs after plan 0006 step C; until then each case starts from the
//! canonical example event in `schemas/udm/v2/examples/`, changes the fields a real record of that
//! source would carry, and deserialises it through the model's own `OcsfEvent` — the same typed
//! event a normaliser will produce.

#![cfg(test)]

use std::fs;
use std::path::Path;

use serde_json::{Value, json};

use sentinel_core::udm::OcsfEvent;
use sentinel_fingerprint::{KnownThreat, stub_matches};

fn example(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/udm/v2/examples")
        .join(name);
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

/// The example with JSON-pointer fields set, as a typed event, and the threats whose stubs match.
fn hits(name: &str, set: &[(&str, Value)]) -> Vec<KnownThreat> {
    let mut value = example(name);
    for (pointer, new) in set {
        *value
            .pointer_mut(pointer)
            .unwrap_or_else(|| panic!("{name} has no {pointer}")) = new.clone();
    }
    let event: OcsfEvent = serde_json::from_value(value).unwrap();
    stub_matches(&event).map(|h| h.threat).collect()
}

#[test]
fn dns_names_with_a_long_label_hit() {
    use KnownThreat::DnsLongLabel as T;
    let unexpected = hits("event-dns.json", &[]);
    assert!(unexpected.is_empty(), "expected none, got {unexpected:?}");
    let tunnel = format!("{}.t.c2.example", "a1b2c3d4".repeat(8));
    assert_eq!(
        hits("event-dns.json", &[("/query/hostname", json!(tunnel))]),
        [T]
    );
    // Activity Query (1) and Response (2) too, not only Traffic (6).
    assert_eq!(
        hits(
            "event-dns.json",
            &[
                ("/query/hostname", json!(tunnel)),
                ("/activity_id", json!(1))
            ]
        ),
        [T]
    );
    assert_eq!(
        hits(
            "event-dns.json",
            &[
                ("/query/hostname", json!(tunnel)),
                ("/activity_id", json!(2))
            ]
        ),
        [T]
    );
    // Many short labels add up.
    let long = vec!["abcdefghij"; 15].join(".") + ".example";
    assert_eq!(
        hits("event-dns.json", &[("/query/hostname", json!(long))]),
        [T]
    );
}

#[test]
fn executables_fetched_over_http_hit_and_a_page_does_not() {
    use KnownThreat::ToolDownload as T;
    let unexpected = hits("event-http.json", &[]);
    assert!(unexpected.is_empty(), "expected none, got {unexpected:?}");
    assert_eq!(
        hits(
            "event-http.json",
            &[("/http_request/url/path", json!("/files/Update.EXE"))]
        ),
        [T]
    );
    // A POST of the same path is not a download.
    let unexpected = hits(
        "event-http.json",
        &[
            ("/http_request/url/path", json!("/files/update.exe")),
            ("/activity_id", json!(6)),
        ],
    );
    assert!(unexpected.is_empty(), "expected none, got {unexpected:?}");
    // The query string does not count: `/download?file=a.exe` is a page.
    let unexpected = hits(
        "event-http.json",
        &[
            ("/http_request/url/path", json!("/download")),
            ("/http_request/url/query_string", json!("file=a.exe")),
            (
                "/http_request/url/url_string",
                json!("https://updates.vendor.example/download?file=a.exe"),
            ),
        ],
    );
    assert!(unexpected.is_empty(), "expected none, got {unexpected:?}");
}

#[test]
fn uploads_to_storage_categories_hit() {
    use KnownThreat::UploadToFileSharing as T;
    for (activity, method) in [(6, "POST"), (7, "PUT")] {
        assert_eq!(
            hits(
                "event-http.json",
                &[
                    ("/activity_id", json!(activity)),
                    ("/http_request/http_method", json!(method)),
                    (
                        "/http_request/url/categories",
                        json!(["Online Storage and Backup"])
                    )
                ]
            ),
            [T]
        );
    }
    // A POST to a business site is ordinary.
    let unexpected = hits(
        "event-http.json",
        &[
            ("/activity_id", json!(6)),
            ("/http_request/http_method", json!("POST")),
        ],
    );
    assert!(unexpected.is_empty(), "expected none, got {unexpected:?}");
}

#[test]
fn api_operations_name_their_threats() {
    // The example is an Azure role-assignment write, upper-cased as Azure Activity logs send it.
    assert_eq!(
        hits("event-api-activity.json", &[]),
        [KnownThreat::CloudRoleAssignment]
    );
    for op in ["New-InboxRule", "Set-InboxRule", "UpdateInboxRules"] {
        assert_eq!(
            hits("event-api-activity.json", &[("/api/operation", json!(op))]),
            [KnownThreat::InboxRuleChange],
            "{op}"
        );
    }
    for op in [
        "Microsoft.Authorization/roleAssignments/read",
        "Get-InboxRule",
        "MailItemsAccessed",
    ] {
        assert!(
            hits("event-api-activity.json", &[("/api/operation", json!(op))]).is_empty(),
            "{op}"
        );
    }
}

#[test]
fn copy_to_program_hits_and_ordinary_queries_do_not() {
    use KnownThreat::DatabaseCopyProgram as T;
    let unexpected = hits("event-datastore.json", &[]);
    assert!(unexpected.is_empty(), "expected none, got {unexpected:?}");
    assert_eq!(
        hits(
            "event-datastore.json",
            &[(
                "/query_info/query_string",
                json!("COPY cmd_out FROM PROGRAM 'id'")
            )]
        ),
        [T]
    );
    let unexpected = hits(
        "event-datastore.json",
        &[(
            "/query_info/query_string",
            json!("COPY public.salaries TO '/var/lib/postgresql/export.csv' CSV"),
        )],
    );
    assert!(unexpected.is_empty(), "expected none, got {unexpected:?}");
}

#[test]
fn launch_agent_plists_hit_and_documents_do_not() {
    use KnownThreat::MacosLaunchAgent as T;
    let unexpected = hits("event-file-create.json", &[]);
    assert!(unexpected.is_empty(), "expected none, got {unexpected:?}");
    assert_eq!(
        hits(
            "event-file-create.json",
            &[
                ("/file/name", json!("com.apple.updater.plist")),
                (
                    "/file/path",
                    json!("/Users/jdoe/Library/LaunchAgents/com.apple.updater.plist")
                )
            ]
        ),
        [T]
    );
    // A plist elsewhere is configuration, not persistence.
    let unexpected = hits(
        "event-file-create.json",
        &[(
            "/file/path",
            json!("/Users/jdoe/Library/Preferences/com.example.app.plist"),
        )],
    );
    assert!(unexpected.is_empty(), "expected none, got {unexpected:?}");
}

#[test]
fn detection_audit_regressions_on_planned_sources() {
    // M4: page scripts are not tool downloads.
    let unexpected = hits(
        "event-http.json",
        &[("/http_request/url/path", json!("/static/js/jquery.min.js"))],
    );
    assert!(unexpected.is_empty(), "expected none, got {unexpected:?}");
    // L3: path tricks still end in .exe.
    for path in ["/a.exe/", "/a.ex%65", "/dl/a.exe;jsessionid=1"] {
        assert_eq!(
            hits(
                "event-http.json",
                &[("/http_request/url/path", json!(path))]
            ),
            [KnownThreat::ToolDownload],
            "{path}"
        );
    }
    // L2: vendor spellings of storage categories.
    for category in [
        "online-storage-and-backup",
        "File Storage/Sharing",
        "FILE_HOST",
    ] {
        assert_eq!(
            hits(
                "event-http.json",
                &[
                    ("/activity_id", json!(6)),
                    ("/http_request/http_method", json!("POST")),
                    ("/http_request/url/categories", json!([category]))
                ]
            ),
            [KnownThreat::UploadToFileSharing],
            "{category}"
        );
    }
    // M5: plists written by update (3) or rename (5), and doubled separators.
    for activity in [1, 3, 5] {
        assert_eq!(
            hits(
                "event-file-create.json",
                &[
                    ("/activity_id", json!(activity)),
                    ("/file/name", json!("com.x.plist")),
                    (
                        "/file/path",
                        json!("/Users/j/Library//LaunchAgents/com.x.plist")
                    )
                ]
            ),
            [KnownThreat::MacosLaunchAgent],
            "activity {activity}"
        );
    }
    // A read (2) of the same plist is not persistence.
    let unexpected = hits(
        "event-file-create.json",
        &[
            ("/activity_id", json!(2)),
            (
                "/file/path",
                json!("/Users/j/Library/LaunchAgents/com.x.plist"),
            ),
        ],
    );
    assert!(unexpected.is_empty(), "expected none, got {unexpected:?}");
    // M1: a multi-statement pgAudit string.
    assert_eq!(
        hits(
            "event-datastore.json",
            &[(
                "/query_info/query_string",
                json!("SELECT 1; /* x */ COPY(SELECT 1) TO PROGRAM'id'")
            )]
        ),
        [KnownThreat::DatabaseCopyProgram]
    );
}
