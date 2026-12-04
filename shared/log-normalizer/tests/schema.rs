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
