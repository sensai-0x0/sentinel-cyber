"""Open a blocking pika connection to the ``sentinel`` virtual host.

With TLS the context verifies the certificate and the host name, against ``RABBITMQ_CA_CERT`` when
it is set, else the system trust store. Connection tuning is code, not configuration.
"""

from __future__ import annotations

import ssl
from typing import TYPE_CHECKING, Any, Final

import pika

from sentinel_udm import bus

if TYPE_CHECKING:
    from sentinel_amqp.settings import AmqpSettings

HEARTBEAT_SECS: Final = 30
BLOCKED_TIMEOUT_SECS: Final = 60.0


def parameters(settings: AmqpSettings, *, connection_name: str = "sentinel") -> Any:  # noqa: ANN401
    credentials = pika.PlainCredentials(settings.username, settings.secret().get_secret_value())
    ssl_options = None
    if settings.use_tls:
        context = ssl.create_default_context(
            cafile=str(settings.ca_cert) if settings.ca_cert else None
        )
        ssl_options = pika.SSLOptions(context, server_hostname=settings.host)
    return pika.ConnectionParameters(
        host=settings.host,
        port=settings.port,
        virtual_host=bus.VHOST,
        credentials=credentials,
        ssl_options=ssl_options,
        heartbeat=HEARTBEAT_SECS,
        blocked_connection_timeout=BLOCKED_TIMEOUT_SECS,
        client_properties={"connection_name": connection_name},
    )


def connect(settings: AmqpSettings, *, connection_name: str = "sentinel") -> Any:  # noqa: ANN401
    """A ``pika.BlockingConnection``. Raises ``pika.exceptions.AMQPConnectionError``."""
    return pika.BlockingConnection(parameters(settings, connection_name=connection_name))
