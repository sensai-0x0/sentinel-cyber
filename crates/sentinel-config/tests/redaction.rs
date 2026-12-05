//! Marker tests (plan 0008 C3, ADR 0015 §1, §4, invariant 7): no finding line, no `Debug` output
//! and no summary holds an input secret, and no finding line or `Debug` output holds any input
//! value, whatever the snapshot. Every value carries a random marker; the outputs are searched
//! for it.

// Integration tests always build with cfg(test); saying so lets clippy.toml's test allowances cover helpers.
#![cfg(test)]

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io;
use std::path::Path;

use proptest::prelude::*;
use sentinel_config::{
    Environment, FileId, FileKind, FileOpener, FileOwner, FileStat, Input, OpenedFile, Registry,
    Resolved, Service, Snapshot, evaluate, read_secret_file,
};

/// An in-memory file system: path -> (mode, bytes). Every file is regular and owned by the
/// effective uid.
#[derive(Debug, Default)]
struct MemFs(BTreeMap<String, (u32, Vec<u8>)>);

impl FileOpener for MemFs {
    fn open(&self, path: &Path) -> io::Result<Box<dyn OpenedFile + '_>> {
        let key = path.to_str().ok_or(io::ErrorKind::NotFound)?;
        let (mode, bytes) = self.0.get(key).ok_or(io::ErrorKind::NotFound)?;
        Ok(Box::new(MemFile(*mode, bytes.clone())))
    }

    fn resolve(&self, path: &Path) -> Resolved {
        Resolved {
            under_restricted: false,
            id: path.to_str().and_then(|k| self.0.get(k)).map(|_| MEM_ID),
        }
    }
}

#[derive(Debug)]
struct MemFile(u32, Vec<u8>);

impl OpenedFile for MemFile {
    fn stat(&self) -> io::Result<FileStat> {
        Ok(FileStat {
            id: MEM_ID,
            kind: FileKind::Regular,
            mode: self.0,
            owner: FileOwner::EffectiveUid,
        })
    }

    fn read_at_most(&mut self, limit: usize) -> io::Result<Vec<u8>> {
        Ok(self.1.iter().copied().take(limit).collect())
    }
}

/// Every in-memory file shares one identity: nothing here swaps a link.
const MEM_ID: FileId = FileId { dev: 1, ino: 1 };

const SERVICES: [Service; 5] = [
    Service::Sentineld,
    Service::SentinelCti,
    Service::SentinelAnalysis,
    Service::Simulator,
    Service::Harness,
];

/// A value built around `marker` in one of several shapes, most of which are refused, so findings
/// are produced for the flag that holds it.
fn shaped(marker: &str, shape: usize) -> String {
    match shape % 8 {
        0 => marker.to_owned(),
        1 => format!("x=TRACE{marker}"),
        2 => {
            // Userinfo built apart, so no literal here is shaped like a URL with a credential.
            let userinfo = ["user", marker].join(":");
            format!("https://{userinfo}@egress-proxy:3128/?q={marker}")
        }
        3 => format!("/data/restricted_ground_truth/{marker}"),
        4 => format!("{marker},{marker}"),
        5 => format!("\t{marker}"),
        6 => format!("{marker}.example"),
        _ => format!("amqp://{marker}@127.0.0.1/"),
    }
}

struct Case {
    snapshot: Snapshot,
    fs: MemFs,
    /// Every marker placed anywhere in the input.
    values: Vec<String>,
    /// Markers that are secret: never in the summary either.
    secrets: Vec<String>,
}

fn build(markers: &[String], shapes: &[usize], env_pick: usize) -> Case {
    let registry = Registry::embedded().unwrap();
    let mut pairs: Vec<(OsString, OsString)> = Vec::new();
    let mut fs = MemFs::default();
    let mut values = Vec::new();
    let mut secrets = Vec::new();
    let env_marker = format!("qz{}{:03}", markers[0], 999);
    let env_value = match env_pick % 4 {
        0 => "dev".to_owned(),
        1 => "test".to_owned(),
        2 => "prod".to_owned(),
        _ => {
            values.push(env_marker.clone());
            secrets.push(env_marker.clone()); // an invalid environment value is never echoed
            env_marker
        }
    };
    pairs.push((registry.environment_flag().into(), env_value.into()));
    for (i, name) in registry.flag_names().enumerate() {
        if name == registry.environment_flag() {
            continue;
        }
        // Unique per flag (fixed-width index), so no marker is shared or contained in another.
        let marker = format!("qz{}{i:03}", markers[(i + 1) % markers.len()]);
        let shape = shapes[i % shapes.len()];
        let secret = registry.flag(name).is_some_and(|f| f.is_secret());
        values.push(marker.clone());
        if secret {
            secrets.push(marker.clone());
            if shape.is_multiple_of(2) {
                pairs.push((name.into(), marker.clone().into()));
            } else {
                let path = format!("/run/secrets/{marker}");
                let content = if shape % 4 == 1 {
                    format!("{marker}\n")
                } else {
                    format!("{marker}\x01")
                };
                fs.0.insert(path.clone(), (0o400, content.into_bytes()));
                pairs.push((format!("{name}_FILE").into(), path.into()));
            }
        } else {
            pairs.push((name.into(), shaped(&marker, shape).into()));
        }
    }
    // Unknown prefixed (any casing; lower case keeps it out of the flags gate's name shape) and
    // ambient names, whose values are never read but must not leak either.
    for (i, name) in ["sentinel_not_registered_x", "https_proxy", "VENDOR_API_KEY"]
        .iter()
        .enumerate()
    {
        let marker = format!("qz{}{:03}", markers[(i + 7) % markers.len()], 900 + i);
        values.push(marker.clone());
        secrets.push(marker.clone());
        pairs.push(((*name).into(), marker.into()));
    }
    Case {
        snapshot: Snapshot::from_pairs(pairs, true),
        fs,
        values,
        secrets,
    }
}

fn leaks<'a>(text: &str, markers: &'a [String]) -> Vec<&'a str> {
    markers
        .iter()
        .filter(|m| text.contains(m.as_str()))
        .map(String::as_str)
        .collect()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    #[test]
    fn no_finding_debug_or_summary_holds_an_input_secret(
        markers in prop::collection::vec("[a-z0-9]{12}", 8..24),
        shapes in prop::collection::vec(0usize..8, 8..40),
        env_pick in 0usize..4,
        service_pick in 0usize..5,
    ) {
        let case = build(&markers, &shapes, env_pick);
        let registry = Registry::embedded().unwrap();
        let input = Input::new(SERVICES[service_pick], &case.snapshot, &case.fs);
        let evaluation = evaluate(registry, &input);

        for finding in evaluation.findings() {
            let line = finding.to_string();
            prop_assert!(leaks(&line, &case.values).is_empty(), "finding line leaks: {line}");
            let debug = format!("{finding:?}");
            prop_assert!(leaks(&debug, &case.values).is_empty(), "finding Debug leaks: {debug}");
        }
        let debug = format!("{evaluation:?}");
        prop_assert!(leaks(&debug, &case.values).is_empty(), "Evaluation Debug leaks");
        let debug = format!("{:?}", evaluation.summary());
        prop_assert!(leaks(&debug, &case.values).is_empty(), "Summary Debug leaks");
        let debug = format!("{:?}", case.snapshot);
        prop_assert!(leaks(&debug, &case.values).is_empty(), "Snapshot Debug leaks");
        let debug = format!("{input:?}");
        prop_assert!(leaks(&debug, &case.values).is_empty(), "Input Debug leaks");
        let summary = evaluation.summary().canonical_json().unwrap();
        prop_assert!(leaks(&summary, &case.secrets).is_empty(), "summary leaks a secret");
        for name in registry.flag_names() {
            if let Some(secret) = evaluation.secret(name) {
                let debug = format!("{secret:?}");
                prop_assert!(leaks(&debug, &case.values).is_empty(), "Secret Debug leaks");
            }
        }
    }
}

#[test]
fn a_secret_read_from_a_file_is_usable_but_never_printed() {
    let marker = "qzmarker0000000";
    let mut fs = MemFs::default();
    fs.0.insert(
        "/run/secrets/token".into(),
        (0o400, format!("{marker}\n").into_bytes()),
    );
    let secret = read_secret_file(&fs, Path::new("/run/secrets/token"), Environment::Prod).unwrap();
    assert_eq!(secret.expose(), marker, "one trailing newline is stripped");
    assert_eq!(format!("{secret:?}"), "Secret(<redacted>)");
}

#[test]
fn an_evaluated_secret_is_available_to_its_service() {
    let registry = Registry::embedded().unwrap();
    let token = registry
        .flag_names()
        .find(|n| {
            registry.flag(n).is_some_and(|f| {
                f.is_secret() && f.is_owned_by(Service::SentinelCti) && n.ends_with("_TOKEN")
            })
        })
        .unwrap();
    let mut fs = MemFs::default();
    fs.0.insert("/run/secrets/t".into(), (0o440, b"qzvalue\n".to_vec()));
    let snapshot = Snapshot::from_pairs(
        [
            (registry.environment_flag().to_owned(), "dev".to_owned()),
            (format!("{token}_FILE"), "/run/secrets/t".to_owned()),
        ],
        true,
    );
    let evaluation = evaluate(registry, &Input::new(Service::SentinelCti, &snapshot, &fs));
    assert_eq!(
        evaluation
            .secret(token)
            .map(sentinel_config::Secret::expose),
        Some("qzvalue")
    );
}
