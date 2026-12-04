//! Plan 0007 P1 proving test (c), §3.1: no unbounded channel anywhere under `crates/`.
//! Back-pressure only works if every hand-off is bounded (rules/rust.md).

#![cfg(test)]

use std::fs;
use std::path::{Path, PathBuf};

/// Unbounded channel APIs, split so this file does not match itself.
const FORBIDDEN: [&str; 6] = [
    concat!("unbounded", "_channel"),
    concat!("Unbounded", "Sender"),
    concat!("Unbounded", "Receiver"),
    // std's `channel()` is unbounded; `sync_channel` is not, but the pipeline uses tokio only.
    concat!("std::sync::", "mpsc"),
    concat!("crossbeam_channel::", "unbounded"),
    concat!("mpsc::", "unbounded"),
];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            if path.file_name().is_some_and(|n| n == "target") {
                continue;
            }
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// `(file, line number, token)` for every forbidden token in `text`.
fn violations(file: &str, text: &str) -> Vec<(String, usize, &'static str)> {
    let mut found = Vec::new();
    for (i, line) in text.lines().enumerate() {
        // Collapse `std :: sync` spacing so formatting cannot hide a use.
        let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
        for token in FORBIDDEN {
            if compact.contains(token) {
                found.push((file.to_owned(), i + 1, token));
            }
        }
    }
    found
}

#[test]
fn no_unbounded_channel_in_any_crate() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    rust_files(&crates, &mut files);
    assert!(
        files.len() > 20,
        "the scan must see the workspace: {}",
        files.len()
    );
    // This file holds the forbidden forms as test data; nothing else is exempt.
    let this = Path::new(file!()).file_name().unwrap();
    let found: Vec<_> = files
        .iter()
        .filter(|f| f.file_name() != Some(this))
        .flat_map(|f| violations(&f.display().to_string(), &fs::read_to_string(f).unwrap()))
        .collect();
    assert!(found.is_empty(), "unbounded channels: {found:#?}");
}

#[test]
fn the_scan_catches_each_form() {
    let samples = [
        "let (tx, rx) = tokio::sync::mpsc::unbounded_channel();",
        "fn f(tx: UnboundedSender<u8>) {}",
        "use std::sync::mpsc;",
        "use std :: sync :: mpsc :: channel;",
        "let (s, r) = crossbeam_channel::unbounded();",
        "let (s, r) = futures::channel::mpsc::unbounded();",
    ];
    for sample in samples {
        let text = sample.replace("unbounded_channel", FORBIDDEN[0]);
        assert!(!violations("sample", &text).is_empty(), "{sample}");
    }
    let unexpected = violations("ok", "let (tx, rx) = tokio::sync::mpsc::channel(8);");
    assert!(unexpected.is_empty(), "expected none, got {unexpected:?}");
}
