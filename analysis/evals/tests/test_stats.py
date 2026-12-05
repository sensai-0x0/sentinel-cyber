"""Statistics on known distributions (plan 0003 §4: bootstrap CIs, McNemar, Jaccard)."""

from __future__ import annotations

import math

import pytest

from sentinel_agent_evals.stats import bootstrap_ci, jaccard, mcnemar_exact, percentile


def test_bootstrap_of_a_constant_is_that_constant() -> None:
    assert bootstrap_ci([1.0] * 50, seed=7) == (1.0, 1.0)
    assert bootstrap_ci([0.0] * 50, seed=7) == (0.0, 0.0)


def test_bootstrap_brackets_the_sample_mean_and_is_seeded() -> None:
    values = [1.0] * 70 + [0.0] * 30
    lo, hi = bootstrap_ci(values, seed=11)
    assert lo < 0.7 < hi
    # A binomial(100, 0.7) mean has sd ~0.046; a 95% interval is roughly ±0.09.
    assert 0.55 < lo < 0.65
    assert 0.75 < hi < 0.85
    assert bootstrap_ci(values, seed=11) == (lo, hi)


def test_bootstrap_of_nothing_is_undefined() -> None:
    lo, hi = bootstrap_ci([], seed=1)
    assert math.isnan(lo)
    assert math.isnan(hi)


def test_mcnemar_exact_matches_the_binomial() -> None:
    # No discordant pairs: no evidence of a difference.
    assert mcnemar_exact(0, 0) == 1.0
    # All 10 discordant pairs one way: p = 2 * 0.5**10.
    assert mcnemar_exact(0, 10) == pytest.approx(2 * 0.5**10)
    assert mcnemar_exact(10, 0) == pytest.approx(2 * 0.5**10)
    # Balanced discordance is no evidence either.
    assert mcnemar_exact(5, 5) == 1.0


def test_mcnemar_rejects_negative_counts() -> None:
    with pytest.raises(ValueError, match="non-negative"):
        mcnemar_exact(-1, 2)


def test_jaccard() -> None:
    assert jaccard(set(), set()) == 1.0
    assert jaccard({"a"}, set()) == 0.0
    assert jaccard({"a", "b"}, {"b", "c"}) == pytest.approx(1 / 3)


def test_percentile_nearest_rank() -> None:
    values = [float(v) for v in range(1, 101)]
    assert percentile(values, 95) == 95.0
    assert percentile(values, 50) == 50.0
    assert percentile([3.0], 95) == 3.0
    assert math.isnan(percentile([], 95))


def test_mcnemar_handles_large_counts() -> None:
    assert mcnemar_exact(600, 600) == 1.0
    assert 0.0 <= mcnemar_exact(500, 900) < 1e-20
