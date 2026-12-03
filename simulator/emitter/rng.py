"""Seeded random streams.

One seed drives everything (simulator/AGENTS.md). Each consumer derives its own independent
stream from the seed and a label, so adding a generator or a scenario never perturbs the others
and a run reproduces exactly.
"""

from __future__ import annotations

import hashlib
import random


def derive(seed: int, *labels: object) -> random.Random:
    """An independent `random.Random` for (seed, labels). Same inputs give the same stream."""
    material = ":".join([str(seed), *(str(label) for label in labels)]).encode()
    digest = hashlib.sha256(material).digest()
    return random.Random(int.from_bytes(digest[:8], "big"))


def weighted_choice[T](rng: random.Random, weights: dict[T, float]) -> T:
    """Pick a key with probability proportional to its weight."""
    if not weights:
        raise ValueError("weighted_choice needs at least one option")
    keys = list(weights)
    return rng.choices(keys, weights=[weights[key] for key in keys], k=1)[0]
