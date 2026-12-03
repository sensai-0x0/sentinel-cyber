//! `sentinel-eval`: the deterministic test harness (plan 0001).
//!
//! - [`validate`]: schema-validate UDM files (type inferred from the ID prefix), run the
//!   integrity checker on incidents, and check referential integrity inside scenario
//!   directories.
//! - [`score`]: match predicted incidents to a scenario's expected incidents and report
//!   detection quality, completeness, benign leakage, integrity and gates.
//!
//! There is no detector here. Predictions only ever come from a file; the harness never
//! fabricates a detection, and it never feeds ground truth to the system under test.
//!
//! Data files are attacker-controlled: nothing from them is executed, and every string that
//! reaches the terminal goes through [`text::sanitise`].

pub mod error;
mod load;
pub mod render;
pub mod schema;
pub mod score;
pub mod text;
pub mod validate;

pub use error::EvalError;
pub use schema::UdmSchema;
