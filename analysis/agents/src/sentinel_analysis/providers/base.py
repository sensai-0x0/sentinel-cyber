"""The provider protocol. An analyst sends one system prompt and one user turn (the data block)
and gets one JSON text back, constrained by ``schema``. There are no tools and no conversation."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol


@dataclass(frozen=True, slots=True)
class Completion:
    text: str
    input_tokens: int
    output_tokens: int
    model: str
    stop_reason: str


class ProviderError(RuntimeError):
    """A provider call failed. ``code`` is a fixed token; the message never carries content."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


class ModelClient(Protocol):
    @property
    def model_id(self) -> str: ...

    async def complete(
        self, *, system: str, user: str, max_tokens: int, schema: dict[str, Any]
    ) -> Completion: ...
