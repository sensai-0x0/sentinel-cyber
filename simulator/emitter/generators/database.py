"""Business-data access: PostgreSQL jsonlog with pgaudit (Entra-authenticated roles = UPN)."""

from __future__ import annotations

from datetime import UTC, datetime

from emitter.generators.base import Actor, Context, Emission
from emitter.world.resources import Database

PGAUDIT = "pgaudit"
PERMISSION_DENIED = "42501"


def _pg_time(at: datetime) -> str:
    return at.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S.") + f"{at.microsecond // 1000:03d} UTC"


def select_row(
    ctx: Context,
    at: datetime,
    actor: Actor,
    database: Database,
    table: str,
    key_column: str,
    key: str,
    *,
    application: str,
    denied: bool = False,
) -> Emission:
    record_id = ctx.native_id("pg", database.name)
    # Table and column come from the world model, never from event content; $1 is the value.
    statement = f"SELECT * FROM public.{table} WHERE {key_column} = $1"  # noqa: S608
    data: dict[str, object] = {
        "timestamp": _pg_time(at),
        "user": actor.identity.upn,
        "dbname": database.name,
        "pid": ctx.pid(),
        "remote_host": actor.ip,
        "session_id": record_id[:13],
        "application_name": application,
        "backend_type": "client backend",
        "server": database.host,
    }
    if denied:
        data |= {
            "error_severity": "ERROR",
            "state_code": PERMISSION_DENIED,
            "message": f"permission denied for table {table}",
            "statement": statement,
        }
    else:
        data |= {
            "error_severity": "LOG",
            "state_code": "00000",
            "message": (f'AUDIT: SESSION,1,1,READ,SELECT,TABLE,public.{table},"{statement}",{key}'),
        }
    entities = (*actor.entities(), ("host", database.host))
    return Emission(at, PGAUDIT, database.host, data, record_id, entities)
