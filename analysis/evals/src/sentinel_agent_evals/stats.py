"""Statistics for tracked metrics (plan 0003 §4).

Gates are absolute and need none of this. Tracked rates carry a percentile-bootstrap 95% CI, and
paired comparisons against a baseline use the exact McNemar test on per-case outcomes. A change
"improves" a metric only if its CI excludes the baseline.
"""

from __future__ import annotations

import math
import random
from collections.abc import Collection, Sequence
from typing import Final

DEFAULT_RESAMPLES: Final = 2000
DEFAULT_CONFIDENCE: Final = 0.95
NAN: Final = float("nan")


def _mean(values: Sequence[float]) -> float:
    return math.fsum(values) / len(values)


def bootstrap_ci(
    values: Sequence[float],
    *,
    seed: int,
    resamples: int = DEFAULT_RESAMPLES,
    confidence: float = DEFAULT_CONFIDENCE,
) -> tuple[float, float]:
    """Percentile-bootstrap CI of the mean of ``values``; ``(nan, nan)`` when empty."""
    if not values:
        return (NAN, NAN)
    if not 0 < confidence < 1:
        raise ValueError(f"confidence must be in (0, 1), got {confidence}")
    if resamples < 1:
        raise ValueError(f"resamples must be positive, got {resamples}")
    rng = random.Random(seed)  # noqa: S311 - reproducible resampling, not cryptography
    n = len(values)
    means = sorted(_mean([values[rng.randrange(n)] for _ in range(n)]) for _ in range(resamples))
    tail = (1 - confidence) / 2
    lo = means[max(0, math.floor(tail * resamples))]
    hi = means[min(resamples - 1, math.ceil((1 - tail) * resamples) - 1)]
    return (lo, hi)


def mcnemar_exact(b: int, c: int) -> float:
    """Two-sided exact McNemar p-value for ``b`` and ``c`` discordant pairs."""
    if b < 0 or c < 0:
        raise ValueError("discordant counts must be non-negative")
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    tail: float = sum(math.comb(n, i) for i in range(k + 1)) / 2**n  # exact big-int division
    return min(1.0, 2.0 * tail)


def jaccard(a: Collection[str], b: Collection[str]) -> float:
    """Jaccard similarity of two sets; two empty sets are identical."""
    sa, sb = set(a), set(b)
    union = sa | sb
    return 1.0 if not union else len(sa & sb) / len(union)


def percentile(values: Sequence[float], q: float) -> float:
    """Nearest-rank percentile ``q`` (0-100) of ``values``; ``nan`` when empty."""
    if not values:
        return NAN
    ordered = sorted(values)
    rank = max(1, math.ceil(q / 100 * len(ordered)))
    return ordered[min(rank, len(ordered)) - 1]
