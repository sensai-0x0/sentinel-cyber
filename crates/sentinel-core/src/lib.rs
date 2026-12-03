//! Domain model for the Sentinel pipeline.
//!
//! This crate is pure: no I/O, no async, no network clients and no clock reads. Every
//! other crate depends on it. The [`udm`] module mirrors `schemas/udm/v2/udm.schema.json`,
//! the single source of truth for every object Sentinel reads, produces or sends (ADR 0006);
//! the [`udm::IncidentBundle`], inside a CloudEvents [`udm::IncidentMessage`], is the payload
//! that crosses the bus after correlation.

pub mod severity;
pub mod udm;

pub use severity::Severity;
pub use udm::{OCSF_VERSION, UDM_VERSION};
