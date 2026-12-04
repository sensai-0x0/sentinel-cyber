//! The Python binding, `sentinel_log._native` (built by maturin with the `python` feature).
//!
//! Python's `logging` handler serialises each `LogRecord` to a JSON [`RawLog`] and calls
//! [`Normaliser::line`], so Python and Rust services share one normaliser byte for byte.
//!
//! A Rust panic must never reach Python: `PyO3` would raise it as `PanicException`, a
//! `BaseException` that escapes `except Exception`, and the default panic hook would print its
//! payload (which can quote the record) to stderr. So the module installs the content-free panic
//! hook when it is imported, and [`Normaliser::line`] catches any panic and returns a content-free
//! ERROR line instead ([`normalise_json_line`]).
//!
//! [`RawLog`]: crate::RawLog

use chrono::DateTime;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;

use crate::normalise::{
    MAX_ATTRIBUTES, MAX_BODY_CHARS, MAX_INPUT_BYTES, MAX_KEY_LEN, MAX_SCOPE_LEN, MAX_VALUE_CHARS,
    SECRET_SCAN_SLACK, normalise_json_line,
};
use crate::panic::install_panic_hook;
use crate::record::{LOG_VERSION, Resource};

/// Normalises log records for one service.
#[pyclass(frozen, module = "sentinel_log._native")]
#[derive(Debug)]
struct Normaliser {
    resource: Resource,
}

#[pymethods]
impl Normaliser {
    #[new]
    fn new(service_name: &str, service_version: &str) -> PyResult<Self> {
        Resource::new(service_name, service_version)
            .map(|resource| Self { resource })
            .map_err(|e| PyValueError::new_err(e.to_string()))
    }

    /// One JSON line (no newline) for a JSON-encoded raw record. Never raises for bad input:
    /// that yields an ERROR line saying the record could not be read, and a panic yields an ERROR
    /// line flagged `sentinel.log.panicked`.
    fn line(&self, raw_json: &str, observed_unix_nano: i64) -> String {
        let observed = DateTime::from_timestamp_nanos(observed_unix_nano.max(0));
        normalise_json_line(raw_json, &self.resource, observed)
    }
}

#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    // This extension links its own copy of std, so the hook covers this module's panics only.
    install_panic_hook();
    m.add_class::<Normaliser>()?;
    m.add("LOG_VERSION", LOG_VERSION)?;
    // The limits, so the Python handler cuts its input to the same sizes and never exceeds the cap.
    m.add("MAX_INPUT_BYTES", MAX_INPUT_BYTES)?;
    m.add("MAX_BODY_CHARS", MAX_BODY_CHARS)?;
    m.add("MAX_VALUE_CHARS", MAX_VALUE_CHARS)?;
    m.add("MAX_ATTRIBUTES", MAX_ATTRIBUTES)?;
    m.add("MAX_KEY_LEN", MAX_KEY_LEN)?;
    m.add("MAX_SCOPE_LEN", MAX_SCOPE_LEN)?;
    m.add("SECRET_SCAN_SLACK", SECRET_SCAN_SLACK)?;
    Ok(())
}
