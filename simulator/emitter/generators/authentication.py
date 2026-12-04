"""Identity telemetry: Microsoft Entra ID sign-in logs and Windows Security logon events.

Shapes follow the Azure Monitor diagnostic export (`SignInLogs`, `NonInteractiveUserSignInLogs`,
`ManagedIdentitySignInLogs`) and the Windows Security channel as shipped by Winlogbeat (`winlog.*`),
which is what `siem/config/mappings/windows-security.yaml` reads.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import IntEnum, StrEnum
from typing import Any

from emitter.envelope import iso_ms
from emitter.generators.base import Actor, Context, Emission
from emitter.world.applications import Application

ENTRA = "entra-signin"
WINDOWS_SECURITY = "windows-security"


class SignInCategory(StrEnum):
    INTERACTIVE = "SignInLogs"
    NON_INTERACTIVE = "NonInteractiveUserSignInLogs"
    MANAGED_IDENTITY = "ManagedIdentitySignInLogs"


class SignInError(IntEnum):
    OK = 0
    INVALID_PASSWORD = 50126
    MFA_REQUIRED = 50074
    MFA_DENIED = 500121


_DESCRIPTIONS = {
    SignInError.OK: "",
    SignInError.INVALID_PASSWORD: (
        "Invalid username or password or Invalid on-premise username or password."
    ),
    SignInError.MFA_REQUIRED: "Strong Authentication is required.",
    SignInError.MFA_DENIED: "Authentication failed during strong authentication request.",
}


class LogonType(IntEnum):
    INTERACTIVE = 2
    NETWORK = 3
    UNLOCK = 7
    CACHED_INTERACTIVE = 11


@dataclass(frozen=True, slots=True)
class SignIn:
    app: Application
    category: SignInCategory = SignInCategory.INTERACTIVE
    error: SignInError = SignInError.OK
    mfa: bool = False
    country: str = "AU"


def entra_sign_in(ctx: Context, at: datetime, actor: Actor, sign_in: SignIn) -> Emission:
    identity = actor.identity
    record_id = ctx.native_id("signin", identity.id)
    success = sign_in.error is SignInError.OK
    properties: dict[str, Any] = {
        "id": record_id,
        "createdDateTime": iso_ms(at),
        "userPrincipalName": identity.upn,
        "userId": identity.object_id,
        "appDisplayName": sign_in.app.app.value,
        "appId": sign_in.app.app_id,
        "ipAddress": actor.ip,
        "clientAppUsed": "Browser"
        if sign_in.category is SignInCategory.INTERACTIVE
        else "Mobile Apps and Desktop clients",
        "isInteractive": sign_in.category is SignInCategory.INTERACTIVE,
        "conditionalAccessStatus": "success" if success else "notApplied",
        "authenticationRequirement": "multiFactorAuthentication"
        if sign_in.mfa
        else "singleFactorAuthentication",
        "status": {
            "errorCode": int(sign_in.error),
            "failureReason": _DESCRIPTIONS[sign_in.error] or None,
        },
        "deviceDetail": {
            "deviceId": actor.device.device_id,
            "displayName": actor.device.hostname,
            "operatingSystem": actor.device.os.value.capitalize(),
            "isCompliant": True,
            "trustType": "Azure AD joined",
        },
        "location": {"countryOrRegion": sign_in.country},
        "riskLevelDuringSignIn": "none",
    }
    if sign_in.category is SignInCategory.MANAGED_IDENTITY:
        properties["servicePrincipalName"] = identity.upn
        properties["servicePrincipalId"] = identity.object_id
    data = {
        "time": iso_ms(at),
        "resourceId": "/tenants/corp/providers/Microsoft.aadiam",
        "operationName": "Sign-in activity",
        "category": sign_in.category.value,
        "resultType": str(int(sign_in.error)),
        "resultDescription": _DESCRIPTIONS[sign_in.error],
        "callerIpAddress": actor.ip,
        "correlationId": ctx.native_id("correlation", identity.id),
        "identity": identity.upn,
        "properties": properties,
    }
    return Emission(at, ENTRA, identity.upn, data, record_id, actor.entities())


def _winlog(
    ctx: Context, at: datetime, actor: Actor, event_id: int, event_data: dict[str, Any]
) -> Emission:
    record_id = ctx.native_id("winsec", actor.device.hostname)
    data = {
        "@timestamp": iso_ms(at),
        "winlog": {
            "channel": "Security",
            "provider_name": "Microsoft-Windows-Security-Auditing",
            "event_id": event_id,
            "record_id": record_id,
            "computer_name": actor.device.fqdn,
            "event_data": event_data,
        },
    }
    return Emission(at, WINDOWS_SECURITY, actor.device.fqdn, data, record_id, actor.entities())


def windows_logon(
    ctx: Context, at: datetime, actor: Actor, logon_type: LogonType, netbios: str
) -> Emission:
    return _winlog(
        ctx,
        at,
        actor,
        4624,
        {
            "TargetUserName": actor.identity.sam,
            "TargetDomainName": netbios,
            "TargetLogonId": hex(ctx.rng.getrandbits(32)),
            "LogonType": int(logon_type),
            "IpAddress": actor.ip if logon_type is LogonType.NETWORK else "127.0.0.1",
            "WorkstationName": actor.device.hostname.upper(),
            "AuthenticationPackageName": "Negotiate",
            "LogonProcessName": "User32" if logon_type is not LogonType.NETWORK else "NtLmSsp",
        },
    )


def windows_logon_failure(ctx: Context, at: datetime, actor: Actor, netbios: str) -> Emission:
    return _winlog(
        ctx,
        at,
        actor,
        4625,
        {
            "TargetUserName": actor.identity.sam,
            "TargetDomainName": netbios,
            "LogonType": int(LogonType.INTERACTIVE),
            "Status": "0xc000006d",
            "SubStatus": "0xc000006a",
            "IpAddress": "127.0.0.1",
            "WorkstationName": actor.device.hostname.upper(),
            "AuthenticationPackageName": "Negotiate",
        },
    )


def windows_logoff(ctx: Context, at: datetime, actor: Actor, netbios: str) -> Emission:
    return _winlog(
        ctx,
        at,
        actor,
        4634,
        {
            "TargetUserName": actor.identity.sam,
            "TargetDomainName": netbios,
            "LogonType": int(LogonType.INTERACTIVE),
        },
    )
