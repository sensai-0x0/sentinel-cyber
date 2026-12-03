"""Thin factory around ``pycti.OpenCTIApiClient``.

All OpenCTI access goes through here so that tests can substitute a fake and so that
the token is only ever unwrapped at the last possible moment.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from pycti import OpenCTIApiClient

if TYPE_CHECKING:
    from sentinel_cti.settings import OpenCTISettings


def build_client(settings: OpenCTISettings) -> OpenCTIApiClient:
    return OpenCTIApiClient(
        url=str(settings.url),
        token=settings.token.get_secret_value(),
        ssl_verify=settings.ssl_verify,
        log_level="warning",
    )
