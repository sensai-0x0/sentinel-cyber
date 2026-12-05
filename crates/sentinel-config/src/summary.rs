//! The startup summary and the config hash (ADR 0015 §8).
//!
//! The summary is typed structs and `BTreeMap`s, never `serde_json::Value`, so no serde feature
//! (`preserve_order`) can change the order. Struct fields are declared in sorted order, every map
//! is a `BTreeMap` with ASCII keys, there are no floats, and values hold no control characters, so
//! `serde_json`'s compact output is the RFC 8785 (JCS) form: sorted keys, no whitespace, raw UTF-8,
//! and only `"` and `\` escaped.

use std::collections::BTreeMap;
use std::fmt;

use serde::Serialize;
use sha2::{Digest as _, Sha256};

use crate::profile::{Environment, EnvironmentSource, Service};
use crate::value::FlagValue;

/// How a secret was given. The summary records only this, never the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SecretSource {
    Env,
    File,
    Unset,
}

/// `snapshot: {raw_block}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SnapshotSummary {
    pub raw_block: bool,
}

/// `stages: {S1, S2, S3}`: the effective value of each stage flag the service owns, else null.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Stages {
    #[serde(rename = "S1")]
    pub s1: Option<String>,
    #[serde(rename = "S2")]
    pub s2: Option<String>,
    #[serde(rename = "S3")]
    pub s3: Option<String>,
}

/// The effective configuration (ADR 0015 §8). Fields are declared in key order: serialisation
/// order is declaration order.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct Summary {
    pub environment: Environment,
    pub environment_source: EnvironmentSource,
    /// Logical config file name -> lowercase hex SHA-256 of its raw bytes.
    pub files: BTreeMap<String, String>,
    /// The service's non-secret flags after defaults; null when unset without a default, or in error.
    pub flags: BTreeMap<String, Option<FlagValue>>,
    pub registry_version: u32,
    pub secrets: BTreeMap<String, SecretSource>,
    pub service: Service,
    pub snapshot: SnapshotSummary,
    pub stages: Stages,
}

/// The summary could not be serialised (it cannot happen with these types; it is not hidden).
#[derive(Debug, thiserror::Error)]
#[error("the summary could not be serialised: {0}")]
pub struct SummaryError(#[from] serde_json::Error);

impl Summary {
    /// The RFC 8785 canonical form: what the hash covers and what `check-config` prints.
    pub fn canonical_json(&self) -> Result<String, SummaryError> {
        Ok(serde_json::to_string(self)?)
    }

    /// The lowercase hex SHA-256 of [`Summary::canonical_json`] in UTF-8.
    pub fn config_hash(&self) -> Result<String, SummaryError> {
        Ok(sha256_hex(self.canonical_json()?.as_bytes()))
    }
}

/// Values are logged in the startup line and nowhere else: `Debug` shows names and sources only.
impl fmt::Debug for Summary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Summary")
            .field("environment", &self.environment)
            .field("environment_source", &self.environment_source)
            .field("files", &self.files.keys().collect::<Vec<_>>())
            .field("flags", &self.flags.keys().collect::<Vec<_>>())
            .field("registry_version", &self.registry_version)
            .field("secrets", &self.secrets)
            .field("service", &self.service)
            .field("snapshot", &self.snapshot)
            .finish_non_exhaustive()
    }
}

/// Lowercase hex SHA-256.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    use fmt::Write as _;
    Sha256::digest(bytes)
        .iter()
        .fold(String::with_capacity(64), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summary(flags: BTreeMap<String, Option<FlagValue>>) -> Summary {
        Summary {
            environment: Environment::Dev,
            environment_source: EnvironmentSource::Env,
            files: BTreeMap::new(),
            flags,
            registry_version: 1,
            secrets: BTreeMap::from([("B_SECRET".into(), SecretSource::File)]),
            service: Service::SentinelAnalysis,
            snapshot: SnapshotSummary { raw_block: true },
            stages: Stages {
                s1: None,
                s2: Some("off".into()),
                s3: None,
            },
        }
    }

    #[test]
    fn the_canonical_form_is_sorted_compact_raw_utf8_with_only_quote_and_backslash_escaped() {
        let flags = BTreeMap::from([
            (
                "Z_LIST".to_owned(),
                Some(FlagValue::List(vec!["a".into(), "b".into()])),
            ),
            (
                "A_TEXT".to_owned(),
                Some(FlagValue::Str("ü \"q\" \\ \u{7f}".into())),
            ),
            (
                "M_INT".to_owned(),
                Some(FlagValue::Int(-9_007_199_254_740_991)),
            ),
            ("N_NULL".to_owned(), None),
            ("B_BOOL".to_owned(), Some(FlagValue::Bool(true))),
        ]);
        assert_eq!(
            summary(flags).canonical_json().unwrap(),
            concat!(
                r#"{"environment":"dev","environment_source":"env","files":{},"#,
                r#""flags":{"A_TEXT":"ü \"q\" \\ "#,
                "\u{7f}",
                r#"","B_BOOL":true,"M_INT":-9007199254740991,"N_NULL":null,"Z_LIST":["a","b"]},"#,
                r#""registry_version":1,"secrets":{"B_SECRET":"file"},"service":"sentinel-analysis","#,
                r#""snapshot":{"raw_block":true},"stages":{"S1":null,"S2":"off","S3":null}}"#
            )
        );
    }

    #[test]
    fn the_hash_is_lowercase_hex_sha256() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn debug_shows_no_value() {
        let flags = BTreeMap::from([("A".to_owned(), Some(FlagValue::Str("marker".into())))]);
        assert!(!format!("{:?}", summary(flags)).contains("marker"));
    }
}
