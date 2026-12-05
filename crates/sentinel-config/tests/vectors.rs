//! The parity vectors (`schemas/config/v1/vectors.json`, ADR 0015 §6.3, §8, §9): every vector is
//! evaluated, and its sorted findings, exit code and, where present, summary and `config_hash`
//! must match exactly. The Python library runs the same file.

// Integration tests always build with cfg(test); saying so lets clippy.toml's test allowances cover helpers.
#![cfg(test)]

mod common;

use std::collections::BTreeMap;

use common::{FakeFs, Vector, load_vectors};
use sentinel_config::{Input, Registry, Service, Snapshot, evaluate};

fn registry_for(vector: &Vector) -> Registry {
    let embedded = Registry::embedded().unwrap().clone();
    match &vector.input.registry_extra {
        None => embedded,
        Some(extra) => embedded
            .with_extra_json(&serde_json::to_string(extra).unwrap())
            .unwrap(),
    }
}

/// Every difference between what the vector expects and what the library produced.
fn run(vector: &Vector) -> Vec<String> {
    let registry = registry_for(vector);
    let pairs = vector.input.snapshot.vars.iter().map(common::Pair::os_pair);
    let snapshot = Snapshot::from_pairs(pairs, vector.input.snapshot.raw_block);
    let fs = FakeFs::new(&vector.input.files);
    let service: Service = vector.input.service.parse().unwrap();
    let mut input = Input::new(service, &snapshot, &fs);
    for (name, text) in &vector.input.config_files {
        input = input.config_file(name, text.as_bytes()).unwrap();
    }
    for name in &vector.input.requests {
        input = input.request(name);
    }
    let evaluation = evaluate(&registry, &input);

    let mut problems = Vec::new();
    let got: Vec<(String, String, String, Option<String>)> = evaluation
        .findings()
        .iter()
        .map(|f| {
            let (level, code, name, related) = f.as_tuple();
            (
                level.to_owned(),
                code.to_owned(),
                name.to_owned(),
                related.map(str::to_owned),
            )
        })
        .collect();
    if got != vector.expected.findings {
        problems.push(format!(
            "findings\n      expected {:?}\n      got      {:?}",
            vector.expected.findings, got
        ));
    }
    if evaluation.exit_code() != vector.expected.exit {
        problems.push(format!(
            "exit: expected {}, got {}",
            vector.expected.exit,
            evaluation.exit_code()
        ));
    }
    if let Some(summary) = &vector.expected.summary {
        let canonical = evaluation.summary().canonical_json().unwrap();
        let got: serde_json::Value = serde_json::from_str(&canonical).unwrap();
        if &got != summary {
            problems.push(format!(
                "summary\n      expected {summary}\n      got      {got}"
            ));
        }
    }
    if let Some(lines) = &vector.expected.lines {
        let got: Vec<String> = evaluation
            .findings()
            .iter()
            .map(ToString::to_string)
            .collect();
        if &got != lines {
            problems.push(format!(
                "lines\n      expected {lines:?}\n      got      {got:?}"
            ));
        }
    }
    if let Some(hash) = &vector.expected.config_hash {
        let got = evaluation.summary().config_hash().unwrap();
        if &got != hash {
            problems.push(format!("config_hash: expected {hash}, got {got}"));
        }
    }
    problems
}

#[test]
fn every_vector_passes() {
    let file = load_vectors();
    assert_eq!(file.registry_version, 1);
    let total = file.vectors.len();
    let mut failed: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for vector in &file.vectors {
        let problems = run(vector);
        if !problems.is_empty() {
            failed.insert(&vector.id, problems);
        }
    }
    let report: Vec<String> = failed
        .iter()
        .map(|(id, problems)| format!("  {id}:\n    {}", problems.join("\n    ")))
        .collect();
    assert!(
        failed.is_empty(),
        "{} of {total} vectors failed:\n{}",
        failed.len(),
        report.join("\n")
    );
    eprintln!("config vectors: {total} of {total} passed");
}

#[test]
fn vectors_cover_every_code_and_environment() {
    let file = load_vectors();
    let codes: std::collections::BTreeSet<&str> = file
        .vectors
        .iter()
        .flat_map(|v| v.expected.findings.iter().map(|f| f.1.as_str()))
        .collect();
    assert_eq!(codes.len(), 26, "22 error codes and 4 warning-only codes");
}

/// Compact JSON with keys sorted at every level, whatever order the map keeps: the test oracle for
/// RFC 8785 here (ASCII keys, no floats), written independently of the library.
fn sorted_json(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let body: Vec<String> = keys
                .into_iter()
                .map(|k| {
                    format!(
                        "{}:{}",
                        serde_json::to_string(k).unwrap(),
                        sorted_json(&map[k])
                    )
                })
                .collect();
            format!("{{{}}}", body.join(","))
        }
        serde_json::Value::Array(items) => {
            let body: Vec<String> = items.iter().map(sorted_json).collect();
            format!("[{}]", body.join(","))
        }
        scalar => serde_json::to_string(scalar).unwrap(),
    }
}

#[test]
fn a_summary_hash_is_the_sha256_of_its_canonical_form() {
    // The vectors' hashes are over Python's compact sorted-key json.dumps; re-hash each expected
    // summary through an independent sorted serialiser and the library's hash function.
    for vector in load_vectors().vectors {
        if let (Some(summary), Some(hash)) =
            (&vector.expected.summary, &vector.expected.config_hash)
        {
            let canonical = sorted_json(summary);
            assert_eq!(
                &sentinel_config::sha256_hex(canonical.as_bytes()),
                hash,
                "{}",
                vector.id
            );
        }
    }
}
