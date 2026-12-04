"""Azure control plane: Activity Log (Administrative category), diagnostic-export shape."""

from __future__ import annotations

from datetime import datetime

from emitter.envelope import iso_ms
from emitter.generators.base import Actor, Context, Emission

AZURE_ACTIVITY = "azure-activity"

READ_GROUP = "MICROSOFT.RESOURCES/SUBSCRIPTIONS/RESOURCEGROUPS/READ"
LIST_RESOURCES = "MICROSOFT.RESOURCES/SUBSCRIPTIONS/RESOURCES/READ"
READ_DEPLOYMENT = "MICROSOFT.RESOURCES/DEPLOYMENTS/READ"
READ_CONFIG = "MICROSOFT.WEB/SITES/CONFIG/READ"
WRITE_ROLE_ASSIGNMENT = "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE"
READ_SECRET = "MICROSOFT.KEYVAULT/VAULTS/SECRETS/READ"  # noqa: S105 - an operation name, not a credential
LIST_KEYVAULTS = "MICROSOFT.KEYVAULT/VAULTS/READ"


def activity(
    ctx: Context,
    at: datetime,
    actor: Actor,
    operation: str,
    resource_id: str,
    *,
    status: str = "Succeeded",
) -> Emission:
    record_id = ctx.native_id("azure", actor.identity.id)
    identity = actor.identity
    data = {
        "time": iso_ms(at),
        "resourceId": resource_id.upper(),
        "operationName": operation,
        "category": "Administrative",
        "resultType": status,
        "resultSignature": "Succeeded.OK" if status == "Succeeded" else "Failed.Forbidden",
        "level": "Informational",
        "callerIpAddress": actor.ip,
        "correlationId": record_id,
        "identity": {
            "claims": {
                "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": identity.upn,
                "http://schemas.microsoft.com/identity/claims/objectidentifier": identity.object_id,
            },
            "authorization": {"action": operation, "scope": resource_id},
        },
        "properties": {
            "eventCategory": "Administrative",
            "entity": resource_id,
            "hierarchy": "corp",
        },
    }
    entities = (*actor.entities(), ("cloud_resource", resource_id.lower()))
    return Emission(at, AZURE_ACTIVITY, identity.upn, data, record_id, entities)
