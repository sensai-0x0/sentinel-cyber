//! The Python binding, `sentinel_log._native` (built by maturin with the `python` feature).
//!
//! Python's `logging` handler serialises each `LogRecord` to a JSON [`RawLog`] and calls
//! [`Normaliser::line`], so Python and Rust services share one normaliser byte for byte.

use chrono::DateTime;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;

use crate::normalise::normalise_json;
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
    /// that yields an ERROR line saying the record could not be read.
    fn line(&self, raw_json: &str, observed_unix_nano: i64) -> String {
        let observed = DateTime::from_timestamp_nanos(observed_unix_nano.max(0));
        normalise_json(raw_json, &self.resource, observed).to_json_line()
    }
}

#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Normaliser>()?;
    m.add("LOG_VERSION", LOG_VERSION)?;
    Ok(())
}
