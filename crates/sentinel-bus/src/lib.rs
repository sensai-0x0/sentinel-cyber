//! RabbitMQ hand-off between the Rust triage engine and the Python OpenCTI publisher.
//!
//! The topology is mirrored in `schemas/bus-topology.v1.json` and in
//! `python/src/sentinel_cti/bus.py`; the tests on both sides check they agree.
//! See `docs/adr/0002-rabbitmq-message-bus.md` for why RabbitMQ.

use sentinel_core::Severity;

use lapin::{
    Channel, ExchangeKind,
    options::{ExchangeDeclareOptions, QueueBindOptions, QueueDeclareOptions},
    types::{AMQPValue, FieldTable},
};

/// Dedicated vhost. Never share OpenCTI's own vhost.
pub const VHOST: &str = "sentinel";
/// Topic exchange the producer publishes to.
pub const EXCHANGE: &str = "sentinel.alerts";
/// Routing key for `high` incidents.
pub const ROUTING_KEY_HIGH: &str = "alert.high";
/// Routing key for `critical` incidents.
pub const ROUTING_KEY_CRITICAL: &str = "alert.critical";
/// Durable quorum queue the OpenCTI publisher consumes.
pub const QUEUE: &str = "sentinel.alerts.opencti";
/// Binding pattern from [`EXCHANGE`] to [`QUEUE`].
pub const QUEUE_BINDING: &str = "alert.*";
/// Redeliveries before a poison message is dead-lettered.
pub const DELIVERY_LIMIT: i64 = 5;
/// Dead-letter exchange.
pub const DLX: &str = "sentinel.alerts.dlx";
/// Dead-letter queue, inspected by humans.
pub const DEAD_LETTER_QUEUE: &str = "sentinel.alerts.dead";
/// Header carrying [`sentinel_core::UDM_VERSION`] on every published `WireIncident`.
pub const HEADER_UDM_VERSION: &str = "x-udm-version";
/// Body content type.
pub const CONTENT_TYPE: &str = "application/json";

/// Routing key for an incident's severity, or `None` if that severity must not leave Rust.
#[must_use]
pub fn routing_key(severity: Severity) -> Option<&'static str> {
    match severity {
        Severity::Critical => Some(ROUTING_KEY_CRITICAL),
        Severity::High => Some(ROUTING_KEY_HIGH),
        Severity::Medium | Severity::Low | Severity::Informational => None,
    }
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

/// Idempotently declare the exchange, queues and bindings.
///
/// Safe to call from every producer and consumer on start-up.
pub async fn declare_topology(channel: &Channel) -> Result<(), BusError> {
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
            EXCHANGE.into(),
            ExchangeKind::Topic,
            durable_exchange,
            FieldTable::default(),
        )
        .await
        .map_err(|source| BusError::Declare {
            object: EXCHANGE,
            source,
        })?;
    channel
        .exchange_declare(
            DLX.into(),
            ExchangeKind::Fanout,
            durable_exchange,
            FieldTable::default(),
        )
        .await
        .map_err(|source| BusError::Declare {
            object: DLX,
            source,
        })?;

    let mut quorum = FieldTable::default();
    quorum.insert(
        "x-queue-type".into(),
        AMQPValue::LongString("quorum".into()),
    );
    channel
        .queue_declare(DEAD_LETTER_QUEUE.into(), durable_queue, quorum.clone())
        .await
        .map_err(|source| BusError::Declare {
            object: DEAD_LETTER_QUEUE,
            source,
        })?;
    channel
        .queue_bind(
            DEAD_LETTER_QUEUE.into(),
            DLX.into(),
            "".into(),
            QueueBindOptions::default(),
            FieldTable::default(),
        )
        .await
        .map_err(|source| BusError::Declare {
            object: DEAD_LETTER_QUEUE,
            source,
        })?;

    let mut main = quorum;
    main.insert(
        "x-dead-letter-exchange".into(),
        AMQPValue::LongString(DLX.into()),
    );
    main.insert(
        "x-delivery-limit".into(),
        AMQPValue::LongLongInt(DELIVERY_LIMIT),
    );
    channel
        .queue_declare(QUEUE.into(), durable_queue, main)
        .await
        .map_err(|source| BusError::Declare {
            object: QUEUE,
            source,
        })?;
    channel
        .queue_bind(
            QUEUE.into(),
            EXCHANGE.into(),
            QUEUE_BINDING.into(),
            QueueBindOptions::default(),
            FieldTable::default(),
        )
        .await
        .map_err(|source| BusError::Declare {
            object: QUEUE,
            source,
        })?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_forwarded_severities_have_routing_keys() {
        for severity in [
            Severity::Informational,
            Severity::Low,
            Severity::Medium,
            Severity::High,
            Severity::Critical,
        ] {
            assert_eq!(routing_key(severity).is_some(), severity.is_forwarded());
        }
    }

    const TOPOLOGY: &str = include_str!("../../../schemas/bus-topology.v1.json");

    #[test]
    fn constants_match_shared_topology() {
        let t: serde_json::Value = serde_json::from_str(TOPOLOGY).unwrap();
        assert_eq!(t["vhost"], VHOST);
        assert_eq!(t["exchange"]["name"], EXCHANGE);
        assert_eq!(t["exchange"]["type"], "topic");
        assert_eq!(t["routing_keys"]["high"], ROUTING_KEY_HIGH);
        assert_eq!(t["routing_keys"]["critical"], ROUTING_KEY_CRITICAL);
        assert_eq!(t["queue"]["name"], QUEUE);
        assert_eq!(t["queue"]["binding"], QUEUE_BINDING);
        assert_eq!(t["queue"]["type"], "quorum");
        assert_eq!(t["queue"]["delivery_limit"], DELIVERY_LIMIT);
        assert_eq!(t["dead_letter"]["exchange"], DLX);
        assert_eq!(t["dead_letter"]["queue"], DEAD_LETTER_QUEUE);
        assert_eq!(t["headers"]["udm_version"], HEADER_UDM_VERSION);
        assert_eq!(t["content_type"], CONTENT_TYPE);
    }
}
