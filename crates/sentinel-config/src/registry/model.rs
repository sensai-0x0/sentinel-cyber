//! The typed shape of `schemas/config/v1/flags.json` (`flags.schema.json`). Closed at every level,
//! as the schema is: an unknown field is a parse error, never ignored.

use std::collections::BTreeMap;

use serde::Deserialize;

use crate::profile::{Environment, Service};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawRegistry {
    #[serde(rename = "$comment")]
    pub(crate) _comment: Option<String>,
    pub(crate) registry_version: u32,
    pub(crate) services: BTreeMap<Service, ServiceRule>,
    pub(crate) ambient: Ambient,
    pub(crate) egress_proxy_hosts: Vec<String>,
    pub(crate) exemptions: Vec<Exemption>,
    pub(crate) flags: Vec<FlagEntry>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ServiceRule {
    pub(crate) environments: Vec<Environment>,
}

/// The ambient denylist (ADR 0015 §5).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Ambient {
    pub(crate) exact: Vec<String>,
    pub(crate) any_case: Vec<String>,
    pub(crate) prefixes: Vec<String>,
    pub(crate) suffixes_unregistered: Vec<String>,
}

/// A named, time-boxed exception. Parsed so the registry stays closed; evaluation checks only that
/// it is a deprecation and that an `env_access` exemption names a registered flag.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(
    dead_code,
    reason = "id, readers, paths, remove_after and description are for the gate and the doc, not the evaluation"
)]
pub(crate) struct Exemption {
    pub(crate) id: String,
    pub(crate) scope: String,
    pub(crate) flag: Option<String>,
    pub(crate) readers: Option<Vec<String>>,
    pub(crate) paths: Option<Vec<String>>,
    pub(crate) status: String,
    pub(crate) remove_after: String,
    pub(crate) description: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum FlagType {
    Bool,
    Int,
    DurationMs,
    String,
    Enum,
    Url,
    Path,
    List,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Check {
    CaFile,
    LogFilter,
    Sha256Hex,
    EgressProxy,
    Hostname,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ReadBy {
    Sentinel,
    ThirdParty,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Status {
    Active,
    Reserved,
    Deprecated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
pub(crate) enum Stage {
    S1,
    S2,
    S3,
}

/// A typed JSON literal from the registry: a default, an allowed value or a `not_values` item.
/// Floats do not exist; a float fails to parse.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub(crate) enum Literal {
    Bool(bool),
    Int(i64),
    Str(String),
    List(Vec<String>),
}

/// The only `source` a requirement may name (Amendment 1, A1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RequiredSource {
    File,
}

/// One `requires` item: the four forms of ADR 0015 §6.2 and Amendment 1.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub(crate) enum Requirement {
    /// Unmet when that flag is unset and has no default.
    Name(String),
    /// Unmet when that flag's effective value is listed.
    NotValues(NotValues),
    /// Met only by a value present in the snapshot; unmet is `required_missing` on that flag.
    Explicit(Explicit),
    /// Met only when that secret was given through `<NAME>_FILE` and read without error.
    Source(SourceFile),
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NotValues {
    pub(crate) flag: String,
    pub(crate) not_values: Vec<Literal>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Explicit {
    pub(crate) flag: String,
    pub(crate) explicit: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SourceFile {
    pub(crate) flag: String,
    pub(crate) source: RequiredSource,
}

impl Requirement {
    pub(crate) fn flag(&self) -> &str {
        match self {
            Self::Name(flag) => flag,
            Self::NotValues(r) => &r.flag,
            Self::Explicit(r) => &r.flag,
            Self::Source(r) => &r.flag,
        }
    }
}

/// The rules of one environment (`EnvRule`).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EnvRule {
    pub(crate) default: Option<Literal>,
    #[serde(default)]
    pub(crate) required: bool,
    #[serde(default)]
    pub(crate) forbidden: bool,
    pub(crate) allowed_values: Option<Vec<Literal>>,
    #[serde(default)]
    pub(crate) requires: Vec<Requirement>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EnvRules {
    pub(crate) dev: EnvRule,
    pub(crate) test: EnvRule,
    pub(crate) prod: EnvRule,
}

impl EnvRules {
    pub(crate) const fn get(&self, env: Environment) -> &EnvRule {
        match env {
            Environment::Dev => &self.dev,
            Environment::Test => &self.test,
            Environment::Prod => &self.prod,
        }
    }
}

/// One registry entry (`Flag`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FlagEntry {
    pub(crate) name: String,
    #[serde(rename = "type")]
    pub(crate) kind: FlagType,
    pub(crate) values: Option<Vec<String>>,
    pub(crate) schemes: Option<Vec<String>>,
    pub(crate) insecure_schemes: Option<Vec<String>>,
    pub(crate) check: Option<Check>,
    pub(crate) minimum: Option<i64>,
    pub(crate) maximum: Option<i64>,
    pub(crate) owners: Vec<Service>,
    pub(crate) secret: bool,
    pub(crate) read_by: Option<ReadBy>,
    pub(crate) env: EnvRules,
    pub(crate) status: Status,
    pub(crate) replaced_by: Option<String>,
    pub(crate) remove_after: Option<String>,
    pub(crate) stage: Option<Stage>,
    pub(crate) description: String,
}
