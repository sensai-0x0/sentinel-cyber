//! Domain model for the Sentinel pipeline.
//!
//! This crate is pure: no I/O, no async, no network clients. Every other crate
//! depends on it, and the JSON it serialises is the wire contract described in
//! `schemas/triaged-alert.v1.schema.json`.

pub mod alert;
pub mod severity;

pub use alert::{CONTRACT_VERSION, FingerprintMatch, TriagedAlert};
pub use severity::Severity;
