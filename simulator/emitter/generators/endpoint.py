"""Endpoint telemetry: Sysmon (Windows and Sysmon for Linux) and macOS Endpoint Security (eslogger).

Sysmon follows the Winlogbeat shape read by `siem/config/mappings/sysmon.yaml`.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from emitter.envelope import iso_ms
from emitter.generators.base import Actor, Context, Emission
from emitter.world.endpoints import OperatingSystem

SYSMON = "sysmon"
MACOS_ES = "macos-eslogger"

ES_NOTIFY_EXEC = 9
ES_NOTIFY_CREATE = 13
ES_NOTIFY_EXIT = 32

_IMAGES: dict[str, dict[OperatingSystem, str]] = {
    "browser": {
        OperatingSystem.WINDOWS: r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        OperatingSystem.MACOS: "/Applications/Safari.app/Contents/MacOS/Safari",
        OperatingSystem.LINUX: "/usr/bin/firefox",
    },
    "office-suite": {
        OperatingSystem.WINDOWS: r"C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE",
        OperatingSystem.MACOS: (
            "/Applications/Microsoft Outlook.app/Contents/MacOS/Microsoft Outlook"
        ),
        OperatingSystem.LINUX: "/usr/bin/libreoffice",
    },
    "teams": {
        OperatingSystem.WINDOWS: r"C:\Program Files\WindowsApps\MSTeams\ms-teams.exe",
        OperatingSystem.MACOS: "/Applications/Microsoft Teams.app/Contents/MacOS/MSTeams",
        OperatingSystem.LINUX: "/usr/bin/teams-for-linux",
    },
    "code-editor": {
        OperatingSystem.WINDOWS: r"C:\Program Files\Microsoft VS Code\Code.exe",
        OperatingSystem.MACOS: "/Applications/Visual Studio Code.app/Contents/MacOS/Electron",
        OperatingSystem.LINUX: "/usr/share/code/code",
    },
    "terminal": {
        OperatingSystem.WINDOWS: (
            r"C:\Program Files\WindowsApps\WindowsTerminal\WindowsTerminal.exe"
        ),
        OperatingSystem.MACOS: (
            "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal"
        ),
        OperatingSystem.LINUX: "/usr/bin/bash",
    },
    "git": {
        OperatingSystem.WINDOWS: r"C:\Program Files\Git\cmd\git.exe",
        OperatingSystem.MACOS: "/usr/bin/git",
        OperatingSystem.LINUX: "/usr/bin/git",
    },
    "endpoint-agent": {
        OperatingSystem.WINDOWS: r"C:\Program Files\Sentinel Endpoint\agent.exe",
        OperatingSystem.MACOS: "/Library/Sentinel Endpoint/agent",
        OperatingSystem.LINUX: "/opt/sentinel-endpoint/agent",
    },
    "backup-client": {
        OperatingSystem.WINDOWS: r"C:\Program Files\Backup\backup-client.exe",
        OperatingSystem.MACOS: "/Library/Backup/backup-client",
        OperatingSystem.LINUX: "/usr/bin/restic",
    },
    "python": {
        OperatingSystem.WINDOWS: r"C:\Program Files\Python313\python.exe",
        OperatingSystem.MACOS: "/usr/bin/python3",
        OperatingSystem.LINUX: "/usr/bin/python3",
    },
}

_PARENTS = {
    OperatingSystem.WINDOWS: r"C:\Windows\explorer.exe",
    OperatingSystem.MACOS: "/sbin/launchd",
    OperatingSystem.LINUX: "/usr/lib/systemd/systemd",
}


@dataclass(frozen=True, slots=True)
class Process:
    pid: int
    image: str
    command_line: str


def image_for(app: str, os_: OperatingSystem) -> str:
    return _IMAGES[app][os_]


def _user(actor: Actor, netbios: str) -> str:
    sam = actor.identity.sam
    return f"{netbios}\\{sam}" if actor.device.os is OperatingSystem.WINDOWS else sam


def sysmon_record(
    ctx: Context, at: datetime, actor: Actor, event_id: int, event_data: dict[str, Any]
) -> Emission:
    record_id = ctx.native_id("sysmon", actor.device.hostname)
    linux = actor.device.os is OperatingSystem.LINUX
    data = {
        "@timestamp": iso_ms(at),
        "winlog": {
            "channel": "Linux-Sysmon/Operational"
            if linux
            else "Microsoft-Windows-Sysmon/Operational",
            "provider_name": "Linux-Sysmon" if linux else "Microsoft-Windows-Sysmon",
            "event_id": event_id,
            "record_id": record_id,
            "computer_name": actor.device.fqdn,
            "event_data": {"UtcTime": iso_ms(at), **event_data},
        },
    }
    return Emission(at, SYSMON, actor.device.fqdn, data, record_id, actor.entities())


def _eslogger(
    ctx: Context,
    at: datetime,
    actor: Actor,
    event_type: int,
    event: dict[str, Any],
    pid: int,
    image: str,
) -> Emission:
    record_id = ctx.native_id("es", actor.device.hostname)
    data = {
        "time": iso_ms(at),
        "global_seq_num": record_id,
        "event_type": event_type,
        "event": event,
        "process": {
            "audit_token": {"pid": pid, "euid": 501},
            "executable": {"path": image},
            "signing_id": image.rsplit("/", 1)[-1].lower(),
        },
        "host": {"hostname": actor.device.fqdn, "user": actor.identity.sam},
    }
    return Emission(at, MACOS_ES, actor.device.fqdn, data, record_id, actor.entities())


def process_start(
    ctx: Context, at: datetime, actor: Actor, app: str, args: str, netbios: str
) -> tuple[Emission, Process]:
    os_ = actor.device.os
    image = image_for(app, os_)
    process = Process(ctx.pid(), image, f'"{image}" {args}'.strip())
    if os_ is OperatingSystem.MACOS:
        exec_event = {
            "exec": {"target": {"executable": {"path": image}}, "args": [image, *args.split()]}
        }
        return _eslogger(ctx, at, actor, ES_NOTIFY_EXEC, exec_event, process.pid, image), process
    emission = sysmon_record(
        ctx,
        at,
        actor,
        1,
        {
            "ProcessId": process.pid,
            "Image": image,
            "CommandLine": process.command_line,
            "ParentImage": _PARENTS[os_],
            "User": _user(actor, netbios),
            "IntegrityLevel": "Medium",
        },
    )
    return emission, process


def process_end(
    ctx: Context, at: datetime, actor: Actor, process: Process, netbios: str
) -> Emission:
    if actor.device.os is OperatingSystem.MACOS:
        return _eslogger(
            ctx, at, actor, ES_NOTIFY_EXIT, {"exit": {"stat": 0}}, process.pid, process.image
        )
    return sysmon_record(
        ctx,
        at,
        actor,
        5,
        {"ProcessId": process.pid, "Image": process.image, "User": _user(actor, netbios)},
    )


def file_create(
    ctx: Context, at: datetime, actor: Actor, process: Process, path: str, netbios: str
) -> Emission:
    if actor.device.os is OperatingSystem.MACOS:
        create = {"create": {"destination": {"existing_file": {"path": path}}}}
        return _eslogger(ctx, at, actor, ES_NOTIFY_CREATE, create, process.pid, process.image)
    return sysmon_record(
        ctx,
        at,
        actor,
        11,
        {
            "ProcessId": process.pid,
            "Image": process.image,
            "TargetFilename": path,
            "User": _user(actor, netbios),
        },
    )


def user_document(actor: Actor, name: str) -> str:
    sam = actor.identity.sam
    match actor.device.os:
        case OperatingSystem.WINDOWS:
            return f"C:\\Users\\{sam}\\Documents\\{name}"
        case OperatingSystem.MACOS:
            return f"/Users/{sam}/Documents/{name}"
        case OperatingSystem.LINUX:
            return f"/home/{sam}/{name}"
