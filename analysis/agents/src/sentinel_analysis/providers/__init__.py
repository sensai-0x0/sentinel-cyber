"""Model providers behind one protocol: the configured Anthropic client and a fake for evals."""

from __future__ import annotations

from sentinel_analysis.providers.base import Completion, ModelClient, ProviderError

__all__ = ["Completion", "ModelClient", "ProviderError"]
