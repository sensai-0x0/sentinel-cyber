"""Devices and addressing. Reserved documentation ranges only (RFC 5737).

| Range                     | Use                                                    |
|---------------------------|--------------------------------------------------------|
| 192.0.2.1   - 192.0.2.75  | Linux servers (static)                                 |
| 192.0.2.76  - 192.0.2.254 | Office DHCP pool, leased per day to on-site devices    |
| 203.0.113.1 - .199        | Home broadband egress of remote workers (stable/user)  |
| 203.0.113.200 - .254      | Corporate VPN egress for the global teams              |
| 198.51.100.0/24           | Internet destinations (SaaS front doors, intel fixtures)|
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from ipaddress import IPv4Address

from emitter.ids import stable_uuid

SERVER_NET = IPv4Address("192.0.2.1")
SERVER_CAPACITY = 75
OFFICE_POOL_START = IPv4Address("192.0.2.76")
OFFICE_POOL_SIZE = 179
HOME_EGRESS_START = IPv4Address("203.0.113.1")
HOME_EGRESS_SIZE = 199
VPN_EGRESS_START = IPv4Address("203.0.113.200")
VPN_EGRESS_SIZE = 55
INTERNET_START = IPv4Address("198.51.100.1")
INTERNET_SIZE = 254


class OperatingSystem(StrEnum):
    WINDOWS = "windows"
    MACOS = "macos"
    LINUX = "linux"


_HOST_TAG = {
    OperatingSystem.WINDOWS: "win",
    OperatingSystem.MACOS: "mac",
    OperatingSystem.LINUX: "lin",
}


@dataclass(frozen=True, slots=True)
class Endpoint:
    id: str
    hostname: str
    fqdn: str
    os: OperatingSystem
    device_id: str
    static_ip: str | None

    @property
    def is_server(self) -> bool:
        return self.os is OperatingSystem.LINUX


def build_endpoints(windows: int, macos: int, linux: int, domain: str) -> tuple[Endpoint, ...]:
    """Number endpoints 1..N in the order windows, macos, linux, as the reference dataset does."""
    if linux > SERVER_CAPACITY:
        raise ValueError(f"at most {SERVER_CAPACITY} linux servers fit the server range")
    plan = (
        [OperatingSystem.WINDOWS] * windows
        + [OperatingSystem.MACOS] * macos
        + [OperatingSystem.LINUX] * linux
    )
    endpoints: list[Endpoint] = []
    servers = 0
    for number, os_ in enumerate(plan, start=1):
        hostname = f"au-sim-{_HOST_TAG[os_]}-{number:03d}"
        static_ip = None
        if os_ is OperatingSystem.LINUX:
            static_ip = str(SERVER_NET + servers)
            servers += 1
        endpoints.append(
            Endpoint(
                id=f"endpoint_{number:04d}",
                hostname=hostname,
                fqdn=f"{hostname}.{domain}",
                os=os_,
                device_id=stable_uuid("device", hostname),
                static_ip=static_ip,
            )
        )
    return tuple(endpoints)


def office_lease(slot: int) -> str:
    if not 0 <= slot < OFFICE_POOL_SIZE:
        raise ValueError("office DHCP pool exhausted")
    return str(OFFICE_POOL_START + slot)


def home_egress(slot: int) -> str:
    return str(HOME_EGRESS_START + slot % HOME_EGRESS_SIZE)


def vpn_egress(slot: int) -> str:
    return str(VPN_EGRESS_START + slot % VPN_EGRESS_SIZE)


def internet_address(slot: int) -> str:
    return str(INTERNET_START + slot % INTERNET_SIZE)
