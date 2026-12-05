//! Sentinel's environment profile and flag registry (ADR 0015, plan 0008 C3).
//!
//! Every Rust service reads its configuration through this crate, and only through it:
//! - [`Snapshot`] takes the raw environment block once, as ordered pairs, so a name given twice is
//!   seen;
//! - [`Registry`] is `schemas/config/v1/flags.json`, embedded at build time;
//! - [`evaluate`] applies ADR 0015 §6.3 and Amendment 1 to the snapshot for one service and returns
//!   an [`Evaluation`]: the sorted [`Finding`]s, the exit code (78 on any error), the typed values,
//!   the [`Secret`]s and the startup [`Summary`] with its `config_hash`.
//!
//! Secrets come from `<NAME>_FILE` through [`read_secret_file`], which opens each file once,
//! without blocking, and checks it on that handle. No finding, no `Debug` output and no summary
//! holds a secret, and no finding or `Debug` output holds any value.
//!
//! The crate does no network I/O, and `sentinel-core` never depends on it.

mod evaluate;
mod finding;
mod profile;
mod registry;
mod secret;
mod snapshot;
mod summary;
mod value;

use std::collections::BTreeMap;
use std::fmt;

pub use evaluate::evaluate;
pub use finding::{Code, Finding, Level, WHOLE_SNAPSHOT};
pub use profile::{Environment, EnvironmentSource, Service, UnknownService};
pub use registry::{Flag, REGISTRY_VERSION, Registry, RegistryError};
#[cfg(unix)]
pub use secret::OsFileOpener;
pub use secret::{
    FileId, FileKind, FileOpener, FileOwner, FileStat, MAX_SECRET_BYTES, OpenedFile,
    RESTRICTED_DIR, Resolved, Secret, SecretFileError, is_restricted, read_secret_file,
};
pub use snapshot::Snapshot;
pub use summary::{SecretSource, SnapshotSummary, Stages, Summary, SummaryError, sha256_hex};
pub use value::{FlagValue, MAX_DURATION_MS, MAX_SAFE_INT};

/// The exit code of a refused start: `EX_CONFIG` from `sysexits.h` (ADR 0015 §1).
pub const EX_CONFIG: u8 = 78;

/// A logical config file name is `^[a-z0-9._-]+$`, at most 64 characters (ADR 0015 §8).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("a logical config file name is 1 to 64 of a-z, 0-9, '.', '_' and '-'")]
pub struct ConfigFileNameError;

/// What one evaluation looks at: the service, the snapshot, the file system, the config files it
/// loaded (for the summary) and the names it asks for beyond its registry entries.
pub struct Input<'a> {
    pub(crate) service: Service,
    pub(crate) snapshot: &'a Snapshot,
    pub(crate) opener: &'a dyn FileOpener,
    pub(crate) config_files: BTreeMap<String, Vec<u8>>,
    pub(crate) requests: Vec<String>,
}

impl<'a> Input<'a> {
    #[must_use]
    pub fn new(service: Service, snapshot: &'a Snapshot, opener: &'a dyn FileOpener) -> Self {
        Self {
            service,
            snapshot,
            opener,
            config_files: BTreeMap::new(),
            requests: Vec::new(),
        }
    }

    /// A config file the service loaded (the `sentineld` JSON, `agents.yaml`, `opencti.yaml`): the
    /// summary records the SHA-256 of its raw bytes under `name`.
    pub fn config_file(mut self, name: &str, bytes: &[u8]) -> Result<Self, ConfigFileNameError> {
        let valid = (1..=64).contains(&name.len())
            && name
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-".contains(&c));
        if !valid {
            return Err(ConfigFileNameError);
        }
        self.config_files.insert(name.to_owned(), bytes.to_vec());
        Ok(self)
    }

    /// A name the service will read: one the registry does not give the service is `unregistered`.
    #[must_use]
    pub fn request(mut self, name: &str) -> Self {
        self.requests.push(name.to_owned());
        self
    }
}

impl fmt::Debug for Input<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Input")
            .field("service", &self.service)
            .field("snapshot", self.snapshot)
            .field(
                "config_files",
                &self.config_files.keys().collect::<Vec<_>>(),
            )
            .field("requests", &self.requests)
            .finish_non_exhaustive()
    }
}

/// The result of [`evaluate`]: findings, exit code, typed values, secrets and the summary.
pub struct Evaluation {
    pub(crate) findings: Vec<Finding>,
    pub(crate) summary: Summary,
    pub(crate) values: BTreeMap<String, FlagValue>,
    pub(crate) secrets: BTreeMap<String, Secret>,
}

impl Evaluation {
    /// Every finding, sorted by (level, code, name, related) and without duplicates.
    #[must_use]
    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }

    #[must_use]
    pub fn has_errors(&self) -> bool {
        self.findings.iter().any(|f| f.level() == Level::Error)
    }

    /// 78 (`EX_CONFIG`) when any finding is an error, else 0.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        if self.has_errors() { EX_CONFIG } else { 0 }
    }

    #[must_use]
    pub const fn summary(&self) -> &Summary {
        &self.summary
    }

    /// The effective value of one of the service's non-secret flags (its default when unset);
    /// `None` when it has no value, is in error, or is not the service's.
    #[must_use]
    pub fn value(&self, name: &str) -> Option<&FlagValue> {
        self.values.get(name)
    }

    /// One of the service's secrets, when it was given and passed every check.
    #[must_use]
    pub fn secret(&self, name: &str) -> Option<&Secret> {
        self.secrets.get(name)
    }
}

impl Evaluation {
    /// The last line `check-config` writes to stderr after the finding lines:
    /// `config summary [config_hash] <hex> (exit <code>)`.
    pub fn summary_line(&self) -> Result<String, SummaryError> {
        Ok(format!(
            "config summary [config_hash] {} (exit {})",
            self.summary.config_hash()?,
            self.exit_code()
        ))
    }
}

impl fmt::Debug for Evaluation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Evaluation")
            .field("exit_code", &self.exit_code())
            .field("findings", &self.findings)
            .field("summary", &self.summary)
            .field("values", &self.values.keys().collect::<Vec<_>>())
            .field("secrets", &self.secrets.keys().collect::<Vec<_>>())
            .finish()
    }
}

/// Evaluate the process environment for `service` against the embedded registry, on the real file
/// system. Call it before opening any connection; print every finding and exit with
/// [`Evaluation::exit_code`] when it is not 0.
#[cfg(unix)]
pub fn check(service: Service) -> Result<Evaluation, &'static RegistryError> {
    let registry = Registry::embedded()?;
    let snapshot = Snapshot::from_process();
    Ok(evaluate(
        registry,
        &Input::new(service, &snapshot, &OsFileOpener),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_file_names_are_checked() {
        let snapshot = Snapshot::from_pairs::<[(&str, &str); 0], _, _>([], true);
        let input = Input::new(Service::Sentineld, &snapshot, &OsFileOpener);
        assert!(input.config_file("agents.yaml", b"x").is_ok());
        let input = Input::new(Service::Sentineld, &snapshot, &OsFileOpener);
        assert_eq!(
            input.config_file("Agents.yaml", b"x").err(),
            Some(ConfigFileNameError)
        );
        let input = Input::new(Service::Sentineld, &snapshot, &OsFileOpener);
        assert_eq!(input.config_file("", b"x").err(), Some(ConfigFileNameError));
    }
}
