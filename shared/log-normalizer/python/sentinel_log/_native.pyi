"""Type stubs for the Rust extension (shared/log-normalizer/src/python.rs)."""

from typing import Final, final

LOG_VERSION: Final[int]
MAX_INPUT_BYTES: Final[int]
MAX_BODY_CHARS: Final[int]
MAX_VALUE_CHARS: Final[int]
MAX_ATTRIBUTES: Final[int]
MAX_KEY_LEN: Final[int]
MAX_SCOPE_LEN: Final[int]
SECRET_SCAN_SLACK: Final[int]

@final
class Normaliser:
    def __init__(self, service_name: str, service_version: str) -> None: ...
    def line(self, raw_json: str, observed_unix_nano: int) -> str: ...
