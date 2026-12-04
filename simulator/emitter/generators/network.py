"""Network telemetry: Sysmon DNS (22) and network connections (3), plus a forward web proxy."""

from __future__ import annotations

from datetime import datetime

from emitter.envelope import iso_ms
from emitter.generators.base import Actor, Context, Emission
from emitter.generators.endpoint import Process, sysmon_record
from emitter.world.endpoints import OperatingSystem

WEB_PROXY = "web-proxy"


def dns_query(
    ctx: Context, at: datetime, actor: Actor, process: Process, domain: str, answer: str
) -> Emission | None:
    """Sysmon 22 exists on Windows only; other platforms surface DNS through the proxy."""
    if actor.device.os is not OperatingSystem.WINDOWS:
        return None
    return sysmon_record(
        ctx,
        at,
        actor,
        22,
        {
            "ProcessId": process.pid,
            "Image": process.image,
            "QueryName": domain,
            "QueryStatus": "0",
            "QueryResults": f"::ffff:{answer};",
        },
    )


def network_connect(
    ctx: Context, at: datetime, actor: Actor, process: Process, destination: str, port: int
) -> Emission | None:
    if actor.device.os is OperatingSystem.MACOS:
        return None
    emission = sysmon_record(
        ctx,
        at,
        actor,
        3,
        {
            "ProcessId": process.pid,
            "Image": process.image,
            "Protocol": "tcp",
            "Initiated": "true",
            "SourceIp": actor.ip,
            "SourcePort": ctx.rng.randrange(49152, 65535),
            "DestinationIp": destination,
            "DestinationPort": port,
        },
    )
    entities = (*emission.entities, ("ip", destination))
    return Emission(
        emission.time, emission.source_type, emission.subject, emission.data, emission.key, entities
    )


def proxy_request(
    ctx: Context,
    at: datetime,
    actor: Actor,
    *,
    domain: str,
    destination: str,
    path: str = "/",
    method: str = "GET",
    status: int = 200,
) -> Emission:
    record_id = ctx.native_id("proxy", actor.identity.id)
    data = {
        "timestamp": iso_ms(at),
        "request_id": record_id,
        "client_ip": actor.ip,
        "user": actor.identity.upn,
        "device": actor.device.hostname,
        "method": method,
        "url": f"https://{domain}{path}",
        "host": domain,
        "dest_ip": destination,
        "dest_port": 443,
        "status": status,
        "bytes_out": ctx.rng.randrange(400, 4000),
        "bytes_in": ctx.rng.randrange(2000, 250000),
        "action": "allowed",
        "category": "business" if domain.endswith(".example") else "uncategorised",
    }
    entities = (*actor.entities(), ("domain", domain), ("ip", destination))
    return Emission(at, WEB_PROXY, actor.device.fqdn, data, record_id, entities)
