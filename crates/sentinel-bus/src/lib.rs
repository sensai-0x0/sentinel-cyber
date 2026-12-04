//! RabbitMQ topology v2 (ADR 0005, ADR 0006): three stage exchanges, each with its own
//! dead-letter exchange and queue.
//!
//! ```text
//! simulator ─► sentinel.raw ─► pipeline ─► sentinel.incidents ─► analysis ─► sentinel.analysed ─► connector
//! ```
//!
//! Messages are CloudEvents 1.0 in structured mode. `schemas/bus-topology.v2.json` is the
//! source of truth; this crate and the Python mirror `sentinel_udm.bus`
//! (`packages/sentinel-udm`, used by the agents in `analysis/agents` and the connector in
//! `threat-intel/connector`) both test that they agree with it. Quorum-queue arguments cannot
//! change in place, so a change here needs a migration plan.

use lapin::{
    Channel, ExchangeKind,
    options::{ExchangeDeclareOptions, QueueBindOptions, QueueDeclareOptions},
    types::{AMQPValue, FieldTable},
};

use sentinel_core::udm::{SentinelSeverityId, SourceType};

/// Dedicated vhost. Never share OpenCTI's own vhost.
pub const VHOST: &str = "sentinel";
/// Body content type: a structured-mode `CloudEvents` event.
pub const CONTENT_TYPE: &str = "application/cloudevents+json; charset=utf-8";
/// Header carrying [`sentinel_core::UDM_VERSION`] on every message.
pub const HEADER_UDM_VERSION: &str = "x-udm-version";
/// W3C Trace Context headers.
pub const HEADER_TRACEPARENT: &str = "traceparent";
pub const HEADER_TRACESTATE: &str = "tracestate";
/// Queue type of every queue.
pub const QUEUE_TYPE: &str = "quorum";
/// Redeliveries before a poison message is dead-lettered.
pub const DELIVERY_LIMIT: i64 = 5;

/// A durable quorum queue on a stage exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueueSpec {
    pub name: &'static str,
    /// Binding patterns from the stage exchange.
    pub bindings: &'static [&'static str],
}

/// One stage of the pipeline: a topic exchange, its queues and its dead-letter path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stage {
    pub name: &'static str,
    /// Topic exchange the stage's producer publishes to.
    pub exchange: &'static str,
    pub queues: &'static [QueueSpec],
    /// Fanout dead-letter exchange for the stage's queues.
    pub dead_letter_exchange: &'static str,
    /// Dead-letter queue, inspected by humans.
    pub dead_letter_queue: &'static str,
}

/// `sentinel.raw`: the simulator publishes `RawRecord`s, routing key `raw.<source_type>`.
pub const RAW: Stage = Stage {
    name: "raw",
    exchange: "sentinel.raw",
    queues: &[QueueSpec {
        name: "sentinel.raw.normalise",
        bindings: &["raw.#"],
    }],
    dead_letter_exchange: "sentinel.raw.dlx",
    dead_letter_queue: "sentinel.raw.dead",
};

/// `sentinel.incidents`: the pipeline publishes correlated `IncidentMessage`s,
/// routing key `incident.<severity>`.
pub const INCIDENTS: Stage = Stage {
    name: "incidents",
    exchange: "sentinel.incidents",
    queues: &[QueueSpec {
        name: "sentinel.incidents.analysis",
        bindings: &["incident.*"],
    }],
    dead_letter_exchange: "sentinel.incidents.dlx",
    dead_letter_queue: "sentinel.incidents.dead",
};

/// `sentinel.analysed`: the agent network publishes analysed `IncidentMessage`s; only High
/// and Critical are bound to the OpenCTI connector's queue.
pub const ANALYSED: Stage = Stage {
    name: "analysed",
    exchange: "sentinel.analysed",
    queues: &[QueueSpec {
        name: "sentinel.analysed.opencti",
        bindings: &["incident.high", "incident.critical"],
    }],
    dead_letter_exchange: "sentinel.analysed.dlx",
    dead_letter_queue: "sentinel.analysed.dead",
};

/// Every stage, in pipeline order.
pub const STAGES: [Stage; 3] = [RAW, INCIDENTS, ANALYSED];

/// Exchange type of every stage's dead-letter exchange.
pub const DEAD_LETTER_EXCHANGE_TYPE: &str = "fanout";

/// The exchange the pipeline publishes its own dead letters to (ADR 0009 §6): [`RAW`]'s
/// dead-letter exchange, with the original body and the `HEADER_DEAD_LETTER_*` headers.
///
/// When the broker dead-letters a message itself it keeps every original header and property,
/// including any `x-sentinel-*` header a producer set, and only adds [`HEADER_X_DEATH`] and
/// `x-first-death-*`/`x-last-death-*`. Read the dead-letter headers only when
/// [`dead_letter_headers_authoritative`] holds.
pub const PIPELINE_DEAD_LETTER_EXCHANGE: &str = RAW.dead_letter_exchange;
/// Header naming why the pipeline dead-lettered a record: one of [`DEAD_LETTER_KINDS`].
pub const HEADER_DEAD_LETTER_KIND: &str = "x-sentinel-dead-letter-kind";
/// Header carrying the reason, [`DEAD_LETTER_REASON_FORMAT`], at most
/// [`DEAD_LETTER_REASON_MAX_BYTES`]. It names kinds, header names, sizes, field paths and
/// validated keys (such as a source-type key), and numbers such as an event id; it never echoes
/// a body, a header value or a panic payload.
pub const HEADER_DEAD_LETTER_REASON: &str = "x-sentinel-dead-letter-reason";
/// Header naming the pipeline stage that rejected the record: one of [`DEAD_LETTER_STAGES`].
/// Named `x-sentinel-stage` until the P6a review, before any producer existed.
pub const HEADER_DEAD_LETTER_STAGE: &str = "x-sentinel-dead-letter-stage";
/// The header the broker adds when it dead-letters a message itself.
pub const HEADER_X_DEATH: &str = "x-death";
/// The AMQP `user_id` property a message needs for its dead-letter headers to count. RabbitMQ
/// rejects a publish whose `user_id` is not the connection's user.
pub const DEAD_LETTER_AUTHORITATIVE_USER_ID: &str = PIPELINE.name;
/// The [`HEADER_DEAD_LETTER_REASON`] value: `<kind>` is the [`HEADER_DEAD_LETTER_KIND`] value
/// and `<text>` the reason's `Display` (for `unpublishable`, the original kind).
pub const DEAD_LETTER_REASON_FORMAT: &str = "<kind>: <text>";
/// Every value of [`HEADER_DEAD_LETTER_KIND`], in `sentinel_pipeline::DeadLetterKind::ALL` order.
pub const DEAD_LETTER_KINDS: [&str; 7] = [
    "unsupported",
    "unsupported_version",
    "malformed",
    "oversized",
    "poison",
    "internal_error",
    "unpublishable",
];
/// Every value of [`HEADER_DEAD_LETTER_STAGE`], in `sentinel_pipeline::Stage::ALL` order. These
/// are stages inside the pipeline process, not bus [`Stage`]s.
pub const DEAD_LETTER_STAGES: [&str; 3] = ["classify", "normalise", "worker"];
/// The longest [`HEADER_DEAD_LETTER_REASON`] value, in bytes of UTF-8.
pub const DEAD_LETTER_REASON_MAX_BYTES: usize = 256;

/// Whether a dead letter's `x-sentinel-dead-letter-*` headers can be trusted: only when its
/// AMQP `user_id` is exactly [`DEAD_LETTER_AUTHORITATIVE_USER_ID`] (the pipeline published it)
/// and it has no [`HEADER_X_DEATH`] (the broker did not dead-letter it). Otherwise any such
/// header was set by some other producer and is untrusted.
#[must_use]
pub fn dead_letter_headers_authoritative(user_id: Option<&str>, has_x_death: bool) -> bool {
    !has_x_death && user_id == Some(DEAD_LETTER_AUTHORITATIVE_USER_ID)
}

/// A service user's broker permissions on the [`VHOST`]: least privilege.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct User {
    pub name: &'static str,
    /// Exchanges the user may publish to.
    pub publish: &'static [&'static str],
    /// Queues the user may consume from.
    pub consume: &'static [&'static str],
}

pub const SIMULATOR: User = User {
    name: "simulator",
    publish: &[RAW.exchange],
    consume: &[],
};

/// Publishes incidents, and its own dead letters to [`PIPELINE_DEAD_LETTER_EXCHANGE`].
pub const PIPELINE: User = User {
    name: "pipeline",
    publish: &[INCIDENTS.exchange, PIPELINE_DEAD_LETTER_EXCHANGE],
    consume: &["sentinel.raw.normalise"],
};

pub const ANALYSIS: User = User {
    name: "analysis",
    publish: &[ANALYSED.exchange],
    consume: &["sentinel.incidents.analysis"],
};

pub const CONNECTOR: User = User {
    name: "connector",
    publish: &[],
    consume: &["sentinel.analysed.opencti"],
};

/// Every service user.
pub const USERS: [User; 4] = [SIMULATOR, PIPELINE, ANALYSIS, CONNECTOR];

/// Prefix of raw-stage routing keys.
pub const RAW_ROUTING_PREFIX: &str = "raw.";
/// Incident routing keys (both incident stages).
pub const ROUTING_KEY_MEDIUM: &str = "incident.medium";
pub const ROUTING_KEY_HIGH: &str = "incident.high";
pub const ROUTING_KEY_CRITICAL: &str = "incident.critical";

/// Routing key on [`RAW`]: `raw.<source_type>`. A [`SourceType`] is validated, so it cannot
/// carry AMQP wildcards (`*`, `#`) or empty segments.
#[must_use]
pub fn raw_routing_key(source_type: &SourceType) -> String {
    let mut key = String::with_capacity(RAW_ROUTING_PREFIX.len() + source_type.as_str().len());
    key.push_str(RAW_ROUTING_PREFIX);
    key.push_str(source_type.as_str());
    key
}

/// Routing key `incident.<severity>` on both incident stages. `None` means the incident must
/// not be published (rules/rust.md). Medium is routed so agents can escalate it; only High and
/// Critical are bound to the OpenCTI queue on [`ANALYSED`].
///
/// Takes a [`SentinelSeverityId`]: incidents cannot be Fatal, so every severity that ranks
/// High or above has a key.
#[must_use]
pub fn routing_key(severity: SentinelSeverityId) -> Option<&'static str> {
    match severity {
        SentinelSeverityId::Critical => Some(ROUTING_KEY_CRITICAL),
        SentinelSeverityId::High => Some(ROUTING_KEY_HIGH),
        SentinelSeverityId::Medium => Some(ROUTING_KEY_MEDIUM),
        SentinelSeverityId::Unknown
        | SentinelSeverityId::Informational
        | SentinelSeverityId::Low
        | SentinelSeverityId::Other => None,
    }
}

/// Routing key on [`INCIDENTS`] for an incident's severity. Medium is published so agents
/// can escalate; `None` means the incident must not be published.
#[must_use]
pub fn incidents_routing_key(severity: SentinelSeverityId) -> Option<&'static str> {
    routing_key(severity)
}

/// Routing key on [`ANALYSED`] for an incident's (possibly raised) severity. Only High and
/// Critical reach the OpenCTI queue; `None` means the incident must not be published.
#[must_use]
pub fn analysed_routing_key(severity: SentinelSeverityId) -> Option<&'static str> {
    routing_key(severity)
}

#[derive(Debug, thiserror::Error)]
pub enum BusError {
    #[error("RabbitMQ topology declaration failed for {object}")]
    Declare {
        object: &'static str,
        #[source]
        source: lapin::Error,
    },
}

fn declare_err(object: &'static str) -> impl FnOnce(lapin::Error) -> BusError {
    move |source| BusError::Declare { object, source }
}

/// The queue arguments every stage queue is declared with.
#[must_use]
pub fn queue_arguments(stage: &Stage) -> FieldTable {
    let mut args = quorum();
    args.insert(
        "x-dead-letter-exchange".into(),
        AMQPValue::LongString(stage.dead_letter_exchange.into()),
    );
    args.insert(
        "x-delivery-limit".into(),
        AMQPValue::LongLongInt(DELIVERY_LIMIT),
    );
    args
}

fn quorum() -> FieldTable {
    let mut args = FieldTable::default();
    args.insert(
        "x-queue-type".into(),
        AMQPValue::LongString(QUEUE_TYPE.into()),
    );
    args
}

/// Idempotently declare one stage: its exchange, dead-letter exchange and queue, and its
/// queues with their bindings.
///
/// Callers wrap this in a timeout (rules/rust.md); lapin's own awaits have none.
pub async fn declare_stage(channel: &Channel, stage: &Stage) -> Result<(), BusError> {
    let durable_exchange = ExchangeDeclareOptions {
        durable: true,
        ..ExchangeDeclareOptions::default()
    };
    let durable_queue = QueueDeclareOptions {
        durable: true,
        ..QueueDeclareOptions::default()
    };

    channel
        .exchange_declare(
            stage.exchange.into(),
            ExchangeKind::Topic,
            durable_exchange,
            FieldTable::default(),
        )
        .await
        .map_err(declare_err(stage.exchange))?;
    channel
        .exchange_declare(
            stage.dead_letter_exchange.into(),
            dead_letter_exchange_kind(),
            durable_exchange,
            FieldTable::default(),
        )
        .await
        .map_err(declare_err(stage.dead_letter_exchange))?;
    channel
        .queue_declare(stage.dead_letter_queue.into(), durable_queue, quorum())
        .await
        .map_err(declare_err(stage.dead_letter_queue))?;
    channel
        .queue_bind(
            stage.dead_letter_queue.into(),
            stage.dead_letter_exchange.into(),
            "".into(),
            QueueBindOptions::default(),
            FieldTable::default(),
        )
        .await
        .map_err(declare_err(stage.dead_letter_queue))?;

    for queue in stage.queues {
        channel
            .queue_declare(queue.name.into(), durable_queue, queue_arguments(stage))
            .await
            .map_err(declare_err(queue.name))?;
        for binding in queue.bindings {
            channel
                .queue_bind(
                    queue.name.into(),
                    stage.exchange.into(),
                    (*binding).into(),
                    QueueBindOptions::default(),
                    FieldTable::default(),
                )
                .await
                .map_err(declare_err(queue.name))?;
        }
    }
    Ok(())
}

/// The lapin kind of [`DEAD_LETTER_EXCHANGE_TYPE`]; a test pins the pair.
fn dead_letter_exchange_kind() -> ExchangeKind {
    ExchangeKind::Fanout
}

/// Idempotently declare all three stages.
///
/// Under least privilege the services have no configure permission, so the topology is declared
/// by broker definitions or a bootstrap user (and by tests). Services declare passively, to check
/// that it exists, and never create it.
pub async fn declare_topology(channel: &Channel) -> Result<(), BusError> {
    for stage in &STAGES {
        declare_stage(channel, stage).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    const TOPOLOGY: &str = include_str!("../../../schemas/bus-topology.v2.json");

    fn topology() -> Value {
        serde_json::from_str(TOPOLOGY).unwrap()
    }

    #[test]
    fn constants_match_shared_topology() {
        let t = topology();
        assert_eq!(t["topology_version"], "2");
        assert_eq!(t["vhost"], VHOST);
        assert_eq!(t["content_type"], CONTENT_TYPE);
        assert_eq!(t["headers"]["udm_version"], HEADER_UDM_VERSION);
        assert_eq!(t["headers"]["traceparent"], HEADER_TRACEPARENT);
        assert_eq!(t["headers"]["tracestate"], HEADER_TRACESTATE);
        assert_eq!(t["queue_defaults"]["type"], QUEUE_TYPE);
        assert_eq!(t["queue_defaults"]["delivery_limit"], DELIVERY_LIMIT);
    }

    /// Exactly these top-level keys: a key added to the file alone fails here (and in
    /// `test_bus.py`).
    #[test]
    fn top_level_keys_match_shared_topology() {
        let t = topology();
        let mut keys: Vec<&str> = t
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .filter(|k| !k.starts_with('$'))
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "content_type",
                "dead_letter_headers",
                "headers",
                "queue_defaults",
                "stages",
                "topology_version",
                "users",
                "vhost",
            ]
        );
    }

    #[test]
    fn stages_match_shared_topology() {
        let t = topology();
        let stages = t["stages"].as_array().unwrap();
        assert_eq!(stages.len(), STAGES.len());
        for (json, stage) in stages.iter().zip(STAGES) {
            assert_eq!(json["name"], stage.name);
            assert_eq!(json["exchange"]["name"], stage.exchange);
            assert_eq!(json["exchange"]["type"], "topic");
            assert_eq!(json["dead_letter"]["exchange"], stage.dead_letter_exchange);
            assert_eq!(json["dead_letter"]["type"], DEAD_LETTER_EXCHANGE_TYPE);
            assert_eq!(json["dead_letter"]["queue"], stage.dead_letter_queue);
            assert_eq!(json["dead_letter"].as_object().unwrap().len(), 3);
            let queues = json["queues"].as_array().unwrap();
            assert_eq!(queues.len(), stage.queues.len(), "{}", stage.name);
            for (q, spec) in queues.iter().zip(stage.queues) {
                assert_eq!(q["name"], spec.name);
                let bindings: Vec<&str> = q["bindings"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|b| b.as_str().unwrap())
                    .collect();
                assert_eq!(bindings, spec.bindings, "{}", spec.name);
            }
        }
    }

    #[test]
    fn routing_keys_match_shared_topology() {
        let t = topology();
        for stage in ["incidents", "analysed"] {
            let json = t["stages"]
                .as_array()
                .unwrap()
                .iter()
                .find(|s| s["name"] == stage)
                .unwrap();
            assert_eq!(json["routing_keys"]["medium"], ROUTING_KEY_MEDIUM);
            assert_eq!(json["routing_keys"]["high"], ROUTING_KEY_HIGH);
            assert_eq!(json["routing_keys"]["critical"], ROUTING_KEY_CRITICAL);
            assert_eq!(json["routing_key"], "incident.<severity>");
        }
        assert_eq!(t["stages"][0]["routing_key"], "raw.<source_type>");
    }

    #[test]
    fn users_match_shared_topology() {
        let t = topology();
        let json = t["users"].as_object().unwrap();
        assert_eq!(json.len(), USERS.len());
        for user in USERS {
            let perms = &json[user.name];
            assert_eq!(
                perms["publish"],
                serde_json::json!(user.publish),
                "{}",
                user.name
            );
            assert_eq!(
                perms["consume"],
                serde_json::json!(user.consume),
                "{}",
                user.name
            );
        }
    }

    #[test]
    fn dead_letter_headers_match_shared_topology() {
        let t = topology();
        // Exactly these keys and values: a key added to the file alone fails here.
        let mut json = t["dead_letter_headers"].clone();
        json.as_object_mut()
            .unwrap()
            .retain(|k, _| !k.starts_with('$'));
        assert_eq!(
            json,
            serde_json::json!({
                "exchange": PIPELINE_DEAD_LETTER_EXCHANGE,
                "authoritative_when": {
                    "user_id": DEAD_LETTER_AUTHORITATIVE_USER_ID,
                    "header_absent": HEADER_X_DEATH,
                },
                "kind": { "header": HEADER_DEAD_LETTER_KIND, "values": DEAD_LETTER_KINDS },
                "reason": {
                    "header": HEADER_DEAD_LETTER_REASON,
                    "format": DEAD_LETTER_REASON_FORMAT,
                    "max_bytes": DEAD_LETTER_REASON_MAX_BYTES,
                },
                "stage": { "header": HEADER_DEAD_LETTER_STAGE, "values": DEAD_LETTER_STAGES },
            })
        );
    }

    /// The trust rule: the broker keeps every original header when it dead-letters a message
    /// itself, so `x-sentinel-*` headers count only on a message the pipeline published (the
    /// broker validates `user_id` against the connection user) that the broker never
    /// dead-lettered (no `x-death`).
    #[test]
    fn dead_letter_headers_are_authoritative_only_from_the_pipeline_without_x_death() {
        assert_eq!(DEAD_LETTER_AUTHORITATIVE_USER_ID, PIPELINE.name);
        assert!(dead_letter_headers_authoritative(Some("pipeline"), false));
        for (user_id, has_x_death) in [
            (Some("pipeline"), true),
            (None, false),
            (None, true),
            (Some("simulator"), false),
            (Some("Pipeline"), false),
            (Some("pipeline "), false),
            (Some(""), false),
        ] {
            assert!(
                !dead_letter_headers_authoritative(user_id, has_x_death),
                "{user_id:?} {has_x_death}"
            );
        }
    }

    #[test]
    fn dead_letter_exchanges_are_declared_with_the_contract_type() {
        // lapin's own type name for each kind is crate-private, so the pair is pinned here: a
        // change to the contract type or to the declared kind alone fails.
        assert_eq!(DEAD_LETTER_EXCHANGE_TYPE, "fanout");
        assert_eq!(dead_letter_exchange_kind(), ExchangeKind::Fanout);
    }

    /// ADR 0009 §6: the pipeline publishes its own dead letters to the raw stage's dead-letter
    /// exchange, and it is the only user that publishes to any dead-letter exchange.
    #[test]
    fn only_the_pipeline_publishes_dead_letters_and_only_to_the_raw_dlx() {
        assert_eq!(PIPELINE_DEAD_LETTER_EXCHANGE, RAW.dead_letter_exchange);
        assert_eq!(RAW.queues[0].name, PIPELINE.consume[0]);
        assert!(PIPELINE.publish.contains(&PIPELINE_DEAD_LETTER_EXCHANGE));
        for user in USERS {
            for stage in STAGES {
                let publishes = user.publish.contains(&stage.dead_letter_exchange);
                let expected = user.name == PIPELINE.name && stage.name == RAW.name;
                assert_eq!(publishes, expected, "{} on {}", user.name, stage.name);
            }
        }
    }

    #[test]
    fn dead_letter_header_names_are_distinct_and_sentinel_owned() {
        let names = [
            HEADER_DEAD_LETTER_KIND,
            HEADER_DEAD_LETTER_REASON,
            HEADER_DEAD_LETTER_STAGE,
        ];
        for (i, name) in names.iter().enumerate() {
            assert!(name.starts_with("x-sentinel-dead-letter-"), "{name}");
            assert!(!names[i + 1..].contains(name), "{name} repeated");
            assert_ne!(*name, HEADER_UDM_VERSION);
        }
    }

    #[test]
    fn raw_routing_key_is_raw_dot_source_type() {
        let source = SourceType::try_from("windows-security").unwrap();
        assert_eq!(raw_routing_key(&source), "raw.windows-security");
    }

    #[test]
    fn incident_routing_keys_by_severity() {
        let expected = [
            (SentinelSeverityId::Unknown, None),
            (SentinelSeverityId::Informational, None),
            (SentinelSeverityId::Low, None),
            (SentinelSeverityId::Medium, Some(ROUTING_KEY_MEDIUM)),
            (SentinelSeverityId::High, Some(ROUTING_KEY_HIGH)),
            (SentinelSeverityId::Critical, Some(ROUTING_KEY_CRITICAL)),
            (SentinelSeverityId::Other, None),
        ];
        assert_eq!(expected.len(), SentinelSeverityId::ALL.len());
        for (severity, key) in expected {
            assert_eq!(routing_key(severity), key, "{severity}");
            assert_eq!(incidents_routing_key(severity), key, "{severity}");
            assert_eq!(analysed_routing_key(severity), key, "{severity}");
        }
    }

    #[test]
    fn only_forwarded_severities_reach_the_opencti_queue() {
        let bindings = ANALYSED.queues[0].bindings;
        for severity in SentinelSeverityId::ALL {
            let routed = analysed_routing_key(severity).is_some_and(|k| bindings.contains(&k));
            assert_eq!(routed, severity.is_forwarded(), "{severity}");
        }
    }

    /// Invariant 1: no severity Sentinel can assign ranks High or above yet is unroutable or
    /// unforwardable (the Fatal gap: OCSF Fatal outranks Critical but is not forwarded, so it
    /// is not a Sentinel severity).
    #[test]
    fn every_severity_ranked_high_or_above_is_routed_and_forwardable() {
        let high = SentinelSeverityId::High.rank();
        let bindings = ANALYSED.queues[0].bindings;
        for severity in SentinelSeverityId::ALL
            .into_iter()
            .filter(|s| s.rank() >= high)
        {
            let incidents = incidents_routing_key(severity);
            let analysed = analysed_routing_key(severity);
            assert!(incidents.is_some(), "{severity} has no incidents key");
            assert!(
                analysed.is_some_and(|k| bindings.contains(&k)),
                "{severity} does not reach the OpenCTI queue"
            );
            assert!(severity.is_forwarded(), "{severity} is not forwardable");
        }
    }

    #[test]
    fn queue_arguments_dead_letter_to_their_stage() {
        for stage in STAGES {
            let args = queue_arguments(&stage);
            let inner = args.inner();
            assert_eq!(
                inner.get("x-dead-letter-exchange"),
                Some(&AMQPValue::LongString(stage.dead_letter_exchange.into()))
            );
            assert_eq!(
                inner.get("x-delivery-limit"),
                Some(&AMQPValue::LongLongInt(DELIVERY_LIMIT))
            );
            assert_eq!(
                inner.get("x-queue-type"),
                Some(&AMQPValue::LongString(QUEUE_TYPE.into()))
            );
        }
    }
}
