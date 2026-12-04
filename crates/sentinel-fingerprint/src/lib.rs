//! `sentinel-fingerprint`: stage S0 detection (ADR 0008, plan 0007 §4.4).
//!
//! Today this crate holds the **known-threat stubs** only: [`KnownThreat`] names each threat in
//! `schemas/threats/known-threats.v1.json` (ATT&CK v20.1 techniques, a severity floor, the OCSF
//! class and the source that produces it) and gives it a stub matcher over normalised OCSF events.
//! The JSON fingerprint engine (plan 0007 P2) replaces each stub with the fingerprint of the same id.
//!
//! The crate is pure: it reads an [`sentinel_core::udm::events::OcsfEvent`] that the normaliser
//! already produced, and does no I/O, no clock reads and no allocation on the match path.

mod known;
mod text;

pub use known::{
    AttackRef, KnownThreat, SeverityFloor, SourceRef, StubHit, ThreatInfo, stub_matches,
};
