//! Domain model for the Sentinel pipeline.
//!
//! This crate is pure: no I/O, no async, no network clients and no clock reads. Every
//! other crate depends on it. The [`udm`] module mirrors `schemas/udm/v1/udm.schema.json`,
//! the single source of truth for every object Sentinel reads, produces or sends; the
//! [`udm::Incident`] (as `WireIncident`) is the payload that crosses the bus (ADR 0003).

pub mod severity;
pub mod udm;

pub use severity::Severity;
pub use udm::UDM_VERSION;
