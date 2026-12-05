//! Shared test support: the parity-vector model (`schemas/config/v1/vectors.json`), base64 for its
//! non-UTF-8 fields, and a fake file system that serves the vectors' `files` metadata.
//!
//! Flag names never appear here as literals: the flags gate scans Rust strings in `crates/`, and
//! several names are `reserved`. Every name comes from the vectors file or the embedded registry.

#![allow(
    dead_code,
    reason = "each integration test binary uses a different part of this shared module"
)]

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io;
use std::os::unix::ffi::OsStringExt as _;
use std::path::{Path, PathBuf};

use sentinel_config::{FileId, FileKind, FileOpener, FileOwner, FileStat, OpenedFile, Resolved};
use serde::Deserialize;

pub(crate) fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VectorFile {
    #[serde(rename = "$comment")]
    pub(crate) comment: Option<String>,
    pub(crate) registry_version: u32,
    pub(crate) vectors: Vec<Vector>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Vector {
    pub(crate) id: String,
    pub(crate) description: String,
    pub(crate) input: VectorInput,
    pub(crate) expected: Expected,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VectorInput {
    pub(crate) service: String,
    pub(crate) snapshot: VectorSnapshot,
    #[serde(default)]
    pub(crate) files: BTreeMap<String, FileMeta>,
    #[serde(default)]
    pub(crate) config_files: BTreeMap<String, String>,
    #[serde(default)]
    pub(crate) requests: Vec<String>,
    pub(crate) registry_extra: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VectorSnapshot {
    pub(crate) raw_block: bool,
    pub(crate) vars: Vec<Pair>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Pair {
    pub(crate) name: Option<String>,
    pub(crate) name_base64: Option<String>,
    pub(crate) value: Option<String>,
    pub(crate) value_base64: Option<String>,
}

impl Pair {
    pub(crate) fn os_pair(&self) -> (OsString, OsString) {
        (
            os(self.name.as_deref(), self.name_base64.as_deref()),
            os(self.value.as_deref(), self.value_base64.as_deref()),
        )
    }
}

fn os(text: Option<&str>, b64: Option<&str>) -> OsString {
    match (text, b64) {
        (Some(t), None) => OsString::from(t),
        (None, Some(b)) => OsString::from_vec(base64(b)),
        _ => panic!("a vector pair has exactly one of the text and base64 forms"),
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FileMeta {
    pub(crate) kind: String,
    pub(crate) target: Option<String>,
    pub(crate) mode: Option<String>,
    pub(crate) owner: Option<String>,
    pub(crate) size: Option<u64>,
    pub(crate) content: Option<String>,
    pub(crate) resolves_under_restricted: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Expected {
    pub(crate) exit: u8,
    pub(crate) findings: Vec<(String, String, String, Option<String>)>,
    pub(crate) summary: Option<serde_json::Value>,
    pub(crate) config_hash: Option<String>,
    /// The exact finding lines (ADR 0015 §1), one per finding, in the findings' order.
    pub(crate) lines: Option<Vec<String>>,
}

pub(crate) fn load_vectors() -> VectorFile {
    let path = repo().join("schemas/config/v1/vectors.json");
    let text = std::fs::read_to_string(&path).unwrap();
    serde_json::from_str(&text).unwrap()
}

/// Standard base64 with padding, as the vectors schema allows.
pub(crate) fn base64(text: &str) -> Vec<u8> {
    fn sextet(c: u8) -> u32 {
        u32::from(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => panic!("not base64: {c}"),
        })
    }
    let bytes = text.as_bytes();
    assert_eq!(bytes.len() % 4, 0, "base64 is padded to whole quads");
    let mut out = Vec::new();
    for quad in bytes.chunks(4) {
        let pads = bytecount_eq(quad, b'=');
        let mut n = 0u32;
        for &c in quad {
            n = (n << 6) | if c == b'=' { 0 } else { sextet(c) };
        }
        let three = n.to_be_bytes();
        out.extend_from_slice(&three[1..4 - pads]);
    }
    out
}

/// What the fake opener serves: the vectors' `files`, where `kind` is what fstat sees after
/// following symlinks, except `symlink`, which the opener follows to `target`.
#[derive(Debug, Default, Clone)]
pub(crate) struct FakeFs {
    pub(crate) files: BTreeMap<String, FileMeta>,
}

impl FakeFs {
    pub(crate) fn new(files: &BTreeMap<String, FileMeta>) -> Self {
        Self {
            files: files.clone(),
        }
    }

    /// The file a path names once symlinks are followed, with its identity (its index here).
    fn follow(&self, path: &str) -> Option<(FileId, &FileMeta)> {
        let mut current = path.to_owned();
        for _ in 0..8 {
            let meta = self.files.get(&current)?;
            if meta.kind != "symlink" {
                let index = self.files.keys().position(|k| *k == current)?;
                let ino = u64::try_from(index).unwrap() + 1;
                return Some((FileId { dev: 1, ino }, meta));
            }
            current = meta.target.clone()?;
        }
        None
    }
}

impl FileOpener for FakeFs {
    fn open(&self, path: &Path) -> io::Result<Box<dyn OpenedFile + '_>> {
        let key = path.to_str().ok_or(io::ErrorKind::NotFound)?;
        let (id, meta) = self.follow(key).ok_or(io::ErrorKind::NotFound)?;
        Ok(Box::new(FakeFile {
            id,
            meta: meta.clone(),
        }))
    }

    fn resolve(&self, path: &Path) -> Resolved {
        let key = path.to_str().unwrap_or_default();
        Resolved {
            under_restricted: self
                .files
                .get(key)
                .and_then(|meta| meta.resolves_under_restricted)
                .unwrap_or(false),
            id: self.follow(key).map(|(id, _)| id),
        }
    }
}

#[derive(Debug)]
struct FakeFile {
    id: FileId,
    meta: FileMeta,
}

impl OpenedFile for FakeFile {
    fn stat(&self) -> io::Result<FileStat> {
        let kind = match self.meta.kind.as_str() {
            "regular" => FileKind::Regular,
            "fifo" => FileKind::Fifo,
            "dir" => FileKind::Directory,
            "char_device" => FileKind::CharDevice,
            other => panic!("unexpected kind after following symlinks: {other}"),
        };
        let mode = self
            .meta
            .mode
            .as_deref()
            .map_or(0o400, |m| u32::from_str_radix(m, 8).unwrap());
        let owner = match self.meta.owner.as_deref() {
            None | Some("root") => FileOwner::Root,
            Some("effective_uid") => FileOwner::EffectiveUid,
            Some(_) => FileOwner::Other,
        };
        Ok(FileStat {
            id: self.id,
            kind,
            mode,
            owner,
        })
    }

    fn read_at_most(&mut self, limit: usize) -> io::Result<Vec<u8>> {
        let size = usize::try_from(self.meta.size.unwrap_or(0)).unwrap();
        let mut bytes = match self.meta.content.as_deref() {
            Some("empty") => Vec::new(),
            Some("newline_only") => b"\n".to_vec(),
            Some("not_utf8") => vec![0xff; size.max(1)],
            Some("nul") => b"abc\0def".to_vec(),
            Some("control_char") => b"abc\x01def".to_vec(),
            _ => {
                // valid: `size` bytes of text that parses as a string, one trailing newline.
                let mut v = vec![b'a'; size.saturating_sub(1)];
                if size > 0 {
                    v.push(b'\n');
                }
                v
            }
        };
        bytes.truncate(limit);
        Ok(bytes)
    }
}

fn bytecount_eq(bytes: &[u8], byte: u8) -> usize {
    bytes.iter().fold(0, |n, &c| n + usize::from(c == byte))
}
