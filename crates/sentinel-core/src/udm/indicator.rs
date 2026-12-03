//! Threat intelligence indicators, typically pulled back from OpenCTI.

use serde::{Deserialize, Serialize};

use super::{Confidence, EntityType, IndicatorId, Origin, TechniqueId, Timestamp, Tlp, UdmVersion};

/// An indicator. `value` is normalised like `Entity.key`, so an atomic match is equality.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Indicator {
    pub id: IndicatorId,
    pub udm_version: UdmVersion,
    pub origin: Origin,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stix_id: Option<String>,
    pub observable_type: EntityType,
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub techniques: Option<Vec<TechniqueId>>,
    pub valid_from: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<Timestamp>,
    pub confidence: Confidence,
    pub tlp: Tlp,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub labels: Option<Vec<String>>,
}
