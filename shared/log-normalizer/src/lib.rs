//! Sentinel's shared log normaliser.
//!
//! Every service, Rust or Python, writes the same log line: one JSON object per line in the shape
//! of `schemas/log/v1/log-record.schema.json` (OpenTelemetry Logs Data Model field names), with
//! UTC timestamps, OpenTelemetry severities, and attributes that have been checked:
//!
//! - unsafe characters (controls, line separators and every invisible format character) are
//!   replaced, and long text is cut, so a log line can never be forged or hide text;
//! - keys that name a secret, event content or label material, and values that hold a credential
//!   anywhere, are replaced with `[redacted]`; a credential in the body is replaced in place;
//! - nested values are replaced and invalid keys dropped, and every such change is flagged with a
//!   `sentinel.log.*` attribute so it is visible, never silent.
//!
//! Rust services call [`init`] once (it installs [`SentinelLayer`] and the content-free panic
//! hook) and log with the `tracing` macros. Python services call `sentinel_log.configure()`, whose
//! `logging` handler sends each record through this same code via the `python` feature.
//!
//! The normaliser is a safety net, not a licence: log identifiers, counts and codes, never event
//! content (rules/security.md).

mod layer;
mod normalise;
mod panic;
#[cfg(feature = "python")]
mod python;
mod record;
mod secrets;

use tracing::Level;
use tracing_subscriber::Layer as _;
use tracing_subscriber::filter::Targets;
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;

pub use layer::{LineSink, MemorySink, SentinelLayer, Stderr};
pub use normalise::{
    MAX_ATTRIBUTES, MAX_BODY_CHARS, MAX_INPUT_BYTES, MAX_KEY_LEN, MAX_SCOPE_LEN, MAX_VALUE_CHARS,
    REDACTED, RawLog, SECRET_SCAN_SLACK, STRUCTURED, flag, normalise, normalise_json,
    normalise_json_line,
};
pub use panic::{PANICS_PER_SECOND, install_panic_hook, suppressed_panics};
pub use record::{LOG_VERSION, LogRecord, Resource, ResourceError, Severity};

/// The environment variable holding the filter, in `tracing` `Targets` syntax:
/// `info`, or `warn,sentinel_pipeline=debug`. Default `info`.
pub const FILTER_ENV: &str = "SENTINEL_LOG";

#[derive(Debug, thiserror::Error)]
pub enum InitError {
    #[error(transparent)]
    Resource(#[from] ResourceError),
    #[error("a global tracing subscriber is already installed")]
    AlreadyInitialised,
}

/// Install the Sentinel layer (to stderr) as the global subscriber and the content-free panic
/// hook. Call once, first thing in `main`. An unreadable `SENTINEL_LOG` falls back to `info` and
/// says so in the first line logged.
pub fn init(service_name: &str, service_version: &str) -> Result<(), InitError> {
    let resource = Resource::new(service_name, service_version)?;
    let configured = std::env::var(FILTER_ENV).ok();
    let parsed = configured.as_deref().map(str::parse::<Targets>);
    let filter = match &parsed {
        Some(Ok(targets)) => targets.clone(),
        _ => Targets::new().with_default(Level::INFO),
    };
    tracing_subscriber::registry()
        .with(SentinelLayer::new(resource, Stderr).with_filter(filter))
        .try_init()
        .map_err(|_| InitError::AlreadyInitialised)?;
    install_panic_hook();
    if matches!(parsed, Some(Err(_))) {
        tracing::warn!(target: "sentinel_log", env = FILTER_ENV, "log filter unreadable; using info");
    }
    Ok(())
}
