//! Parity with packages/sentinel-config (plan 0008 C4) on rules the shared vectors do not pin:
//! duplicates, requirement targets in error or not owned, Unicode casing, and line escaping.
//! Test-only flag names are composed at run time: the flags gate scans Rust literals.

// Integration tests always build with cfg(test); saying so lets clippy.toml's test allowances cover helpers.
#![cfg(test)]

mod common;

use common::FakeFs;
use sentinel_config::{Input, Registry, Service, Snapshot, evaluate};

fn name(rest: &str) -> String {
    format!("{}_{rest}", "SENTINEL")
}

fn findings(
    registry: &Registry,
    service: Service,
    env: &str,
    pairs: &[(String, String)],
) -> Vec<String> {
    let mut all = vec![(registry.environment_flag().to_owned(), env.to_owned())];
    all.extend(pairs.iter().cloned());
    let snapshot = Snapshot::from_pairs(all, true);
    let fs = FakeFs::default();
    evaluate(registry, &Input::new(service, &snapshot, &fs))
        .findings()
        .iter()
        .map(|f| {
            let (l, c, n, r) = f.as_tuple();
            format!("{l} {c} {n} {}", r.unwrap_or("-"))
        })
        .collect()
}

fn pair(n: &str, v: &str) -> (String, String) {
    (n.to_owned(), v.to_owned())
}

#[test]
fn a_duplicated_name_gets_duplicate_env_and_nothing_else() {
    let registry = Registry::embedded().unwrap();
    let got = findings(
        registry,
        Service::SentinelAnalysis,
        "prod",
        &[
            pair("HTTPS_PROXY", "a"),
            pair("HTTPS_PROXY", "b"),
            pair("OPENCTI_TOKEN", "x"),
            pair("OPENCTI_TOKEN", "x"),
        ],
    );
    assert_eq!(
        got,
        [
            "error duplicate_env HTTPS_PROXY -",
            "error duplicate_env OPENCTI_TOKEN -"
        ]
    );
}

fn with_feature(target_owner: &str, requirement: &str) -> Registry {
    let (feature, key) = (name("PARITY_FEATURE"), name("PARITY_KEY"));
    let extra = format!(
        r#"[
        {{"name":"{feature}","type":"bool","owners":["sentinel-analysis"],"secret":false,
          "env":{{"dev":{{}},"test":{{"default":false,"requires":[{requirement}]}},"prod":{{}}}},
          "status":"active","description":"t"}},
        {{"name":"{key}","type":"string","owners":["{target_owner}"],"secret":true,
          "env":{{"dev":{{}},"test":{{}},"prod":{{}}}},"status":"active","description":"t"}}
    ]"#
    );
    Registry::embedded()
        .unwrap()
        .with_extra_json(&extra)
        .unwrap()
}

#[test]
fn a_requirement_target_in_error_adds_no_requires_unmet() {
    let key = name("PARITY_KEY");
    let registry = with_feature(
        "sentinel-analysis",
        &format!(r#"{{"flag":"{key}","source":"file"}}"#),
    );
    // The file does not exist: secret_file_unsafe on the key, and no second finding for it.
    let got = findings(
        &registry,
        Service::SentinelAnalysis,
        "test",
        &[
            pair(&name("PARITY_FEATURE"), "true"),
            pair(&format!("{key}_FILE"), "/run/secrets/absent"),
        ],
    );
    assert_eq!(got, [format!("error secret_file_unsafe {key} -")]);
}

#[test]
fn a_requirement_target_the_service_does_not_own_is_unmet() {
    let key = name("PARITY_KEY");
    let feature = name("PARITY_FEATURE");
    let registry = with_feature("sentinel-cti", &format!(r#""{key}""#));
    let got = findings(
        &registry,
        Service::SentinelAnalysis,
        "test",
        &[pair(&feature, "true"), pair(&key, "placeholder")],
    );
    assert!(
        got.contains(&format!("error requires_unmet {feature} {key}")),
        "{got:?}"
    );
}

#[test]
fn casing_follows_unicode_upper_case_as_python_does() {
    let registry = Registry::embedded().unwrap();
    // U+017F (long s) upper-cases to S, so this name carries a registered prefix.
    let long_s = "\u{17f}entinel_x";
    let got = findings(
        registry,
        Service::SentinelAnalysis,
        "test",
        &[pair(long_s, "v")],
    );
    assert_eq!(got, [format!("error unknown_prefixed {long_s} -")]);
}

#[test]
fn a_finding_line_escapes_everything_but_printable_ascii() {
    let registry = Registry::embedded().unwrap();
    let hostile = format!("{}\u{e9}\u{202e}\n", name("X"));
    let snapshot = Snapshot::from_pairs(
        [
            (registry.environment_flag().to_owned(), "dev".to_owned()),
            (hostile, "v".to_owned()),
        ],
        true,
    );
    let fs = FakeFs::default();
    let evaluation = evaluate(
        registry,
        &Input::new(Service::SentinelAnalysis, &snapshot, &fs),
    );
    let line = evaluation.findings()[0].to_string();
    assert!(line.is_ascii() && !line.contains('\n'), "{line}");
    assert!(line.contains("X\\u{e9}\\u{202e}\\u{a}:"), "{line}");
    assert!(line.ends_with("=dev)"), "{line}");
    assert!(
        evaluation
            .summary_line()
            .unwrap()
            .starts_with("config summary [config_hash] ")
    );
}
