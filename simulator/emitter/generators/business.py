"""Collaboration and business applications: Microsoft 365 Unified Audit Log, workflow audit."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum

from emitter.envelope import iso_ms
from emitter.generators.base import Actor, Context, Emission

M365_AUDIT = "m365-audit"
WORKFLOW_AUDIT = "workflow-audit"


class Workload(StrEnum):
    EXCHANGE = "Exchange"
    SHAREPOINT = "SharePoint"
    ONEDRIVE = "OneDrive"
    TEAMS = "MicrosoftTeams"


_RECORD_TYPES = {
    Workload.EXCHANGE: 50,
    Workload.SHAREPOINT: 6,
    Workload.ONEDRIVE: 6,
    Workload.TEAMS: 25,
}


def m365(
    ctx: Context, at: datetime, actor: Actor, workload: Workload, operation: str, object_id: str
) -> Emission:
    record_id = ctx.native_id("m365", actor.identity.id)
    data = {
        "CreationTime": iso_ms(at).removesuffix("Z"),
        "Id": record_id,
        "Operation": operation,
        "OrganizationId": "corp",
        "RecordType": _RECORD_TYPES[workload],
        "ResultStatus": "Succeeded",
        "UserKey": actor.identity.object_id,
        "UserType": 0,
        "Workload": workload.value,
        "ClientIP": actor.ip,
        "UserId": actor.identity.upn,
        "ObjectId": object_id,
    }
    return Emission(at, M365_AUDIT, actor.identity.upn, data, record_id, actor.entities())


def workflow(
    ctx: Context,
    at: datetime,
    actor: Actor,
    action: str,
    object_type: str,
    object_id: str,
    *,
    application: str = "enterprise-workflow",
) -> Emission:
    record_id = ctx.native_id("workflow", actor.identity.id)
    data = {
        "timestamp": iso_ms(at),
        "audit_id": record_id,
        "application": application,
        "action": action,
        "actor": actor.identity.upn,
        "actor_department": actor.identity.department,
        "object_type": object_type,
        "object_id": object_id,
        "client_ip": actor.ip,
        "outcome": "success",
    }
    return Emission(at, WORKFLOW_AUDIT, actor.identity.upn, data, record_id, actor.entities())
