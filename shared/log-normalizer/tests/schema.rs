//! The log-record schema refuses every character the normaliser neutralises (review M7), so a
//! line that carries one did not come from the normaliser.

mod common;

use serde_json::{Value, json};

/// One representative of every range the normaliser replaces (controls, line separators, bidi
/// and zero-width characters, every other format character, invisible fillers, tag characters).
const UNSAFE: &[char] = &[
    '\u{0000}',
    '\u{001B}',
    '\u{007F}',
    '\u{0085}',
    '\u{009F}',
    '\u{00AD}',
    '\u{034F}',
    '\u{0600}',
    '\u{0605}',
    '\u{061C}',
    '\u{06DD}',
    '\u{070F}',
    '\u{0890}',
    '\u{08E2}',
    '\u{115F}',
    '\u{1160}',
    '\u{17B4}',
    '\u{180B}',
    '\u{180E}',
    '\u{200B}',
    '\u{200F}',
    '\u{2028}',
    '\u{2029}',
    '\u{202A}',
    '\u{202E}',
    '\u{2060}',
    '\u{2064}',
    '\u{2066}',
    '\u{2069}',
    '\u{206F}',
    '\u{3164}',
    '\u{FEFF}',
    '\u{FFA0}',
    '\u{FFF9}',
    '\u{FFFB}',
    '\u{110BD}',
    '\u{110CD}',
    '\u{13430}',
    '\u{1BCA0}',
    '\u{1D173}',
    '\u{1D17A}',
    '\u{E0000}',
    '\u{E0001}',
    '\u{E0041}',
    '\u{E007F}',
];

fn record(text: &str) -> Value {
    json!({
        "log_version": 1,
        "timestamp": "2026-12-04T00:00:00.000000Z",
        "observed_timestamp": "2026-12-04T00:00:00.000000Z",
        "severity_number": 9,
        "severity_text": "INFO",
        "body": text,
        "scope": "s",
        "resource": {"service.name": "sentinel-test", "service.version": "0.0.0"},
        "attributes": {"note": text},
    })
}

#[test]
fn safe_text_refuses_every_neutralised_character() {
    let validator = common::validator();
    assert!(validator.is_valid(&record("caf\u{e9} \u{4e2d} \u{1F600} \u{FFFD}")));
    for c in UNSAFE {
        let text = format!("a{c}b");
        assert!(
            !validator.is_valid(&record(&text)),
            "U+{:04X} accepted by the schema",
            u32::from(*c)
        );
    }
}

/// Every `Default_Ignorable_Code_Point`, read from the Unicode tables of `regex-syntax`: an oracle
/// that does not share the normaliser's own list (review M-1: variation selectors and the
/// unassigned default-ignorable ranges were missing from both lists).
fn default_ignorables() -> Vec<char> {
    let hir = regex_syntax::Parser::new()
        .parse(r"\p{Default_Ignorable_Code_Point}")
        .unwrap_or_else(|e| unreachable!("property name: {e}"));
    let regex_syntax::hir::HirKind::Class(regex_syntax::hir::Class::Unicode(class)) = hir.kind()
    else {
        unreachable!("a property is a Unicode class")
    };
    class
        .ranges()
        .iter()
        .flat_map(|r| r.start()..=r.end())
        .collect()
}

#[test]
fn every_default_ignorable_is_neutralised_and_refused() {
    let validator = common::validator();
    let resource = sentinel_log::Resource::new("sentinel-test", "0.0.0")
        .unwrap_or_else(|e| unreachable!("{e}"));
    let ignorables = default_ignorables();
    assert!(ignorables.len() > 4000, "oracle table missing");
    assert!(ignorables.contains(&'\u{FE0F}') && ignorables.contains(&'\u{E0FFF}'));
    for c in ignorables {
        let text = format!("a{c}b");
        assert!(
            !validator.is_valid(&record(&text)),
            "U+{:04X} accepted by the schema",
            u32::from(c)
        );
        let input = json!({"message": text, "attributes": {"note": text}}).to_string();
        let line = sentinel_log::normalise_json(&input, &resource, chrono::DateTime::UNIX_EPOCH)
            .to_json_line();
        assert!(
            !line.contains(c),
            "U+{:04X} survives normalisation",
            u32::from(c)
        );
        assert!(line.contains(r#""sentinel.log.sanitised":true"#), "{line}");
    }
}
