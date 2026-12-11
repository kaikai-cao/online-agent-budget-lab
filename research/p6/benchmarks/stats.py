"""Statistics used by the P6-D benchmark summary (P6-D-0-R3 §6).

Everything here is deterministic given its inputs and an explicit seed:

* percentiles use the nearest-rank definition, no interpolation;
* bootstrap draws are taken from ``random.Random(seed)``, never from global state;
* paired resampling indexes *pairs*, so the pairing is preserved;
* paired and independent results are produced by different functions and are never
  mixed inside one interval.

Nothing here decides which method is legal for a comparison - that is the protocol's
job (P6-D-0-R3 §6.1-§6.3) and the summary generator enforces it.
"""

from __future__ import annotations

import math
import random
from collections.abc import Callable, Sequence

DEFAULT_RESAMPLES = 10_000


def nearest_rank_percentile(sorted_values: Sequence[float], percentile: float) -> float:
    """Nearest-rank percentile on an already sorted, non-empty sequence.

    index = ceil(p/100 * n) - 1, clamped into range.
    """

    if not sorted_values:
        raise ValueError("nearest_rank_percentile requires at least one value")
    if not 0 <= percentile <= 100:
        raise ValueError("percentile must be within [0, 100]")
    n = len(sorted_values)
    if percentile == 0:
        return sorted_values[0]
    rank = math.ceil(percentile / 100.0 * n)
    index = min(max(rank - 1, 0), n - 1)
    return sorted_values[index]


def summarise(values: Sequence[float]) -> dict[str, float | int]:
    if not values:
        return {
            "count": 0,
            "mean": 0.0,
            "std": 0.0,
            "min": 0.0,
            "max": 0.0,
            "p50": 0.0,
            "p95": 0.0,
        }
    ordered = sorted(values)
    n = len(ordered)
    mean = sum(ordered) / n
    variance = (
        0.0 if n == 1 else sum((v - mean) ** 2 for v in ordered) / (n - 1)
    )
    return {
        "count": n,
        "mean": mean,
        "std": math.sqrt(variance),
        "min": ordered[0],
        "max": ordered[-1],
        "p50": nearest_rank_percentile(ordered, 50),
        "p95": nearest_rank_percentile(ordered, 95),
    }


def tukey_outlier_indices(values: Sequence[float]) -> list[int]:
    """Indices outside 1.5 x IQR. Flagged only; samples are never dropped."""

    if len(values) < 4:
        return []
    ordered = sorted(values)
    q1 = nearest_rank_percentile(ordered, 25)
    q3 = nearest_rank_percentile(ordered, 75)
    iqr = q3 - q1
    low, high = q1 - 1.5 * iqr, q3 + 1.5 * iqr
    return [i for i, value in enumerate(values) if value < low or value > high]


def _percentile_interval(samples: Sequence[float], confidence: float) -> list[float]:
    ordered = sorted(samples)
    low = nearest_rank_percentile(ordered, (100 - confidence) / 2)
    high = nearest_rank_percentile(ordered, 100 - (100 - confidence) / 2)
    return [low, high]


def bootstrap_ci(
    values: Sequence[float],
    statistic: Callable[[Sequence[float]], float] = lambda xs: summarise(xs)["p50"],
    *,
    resamples: int = DEFAULT_RESAMPLES,
    seed: int = 0,
    confidence: float = 95.0,
) -> dict[str, object]:
    """Independent-sample bootstrap over individual observations."""

    if not values:
        return {"method": "independent", "point": None, "ci": None, "resamples": 0}
    rng = random.Random(seed)
    n = len(values)
    draws = [
        statistic([values[rng.randrange(n)] for _ in range(n)])
        for _ in range(resamples)
    ]
    return {
        "method": "independent",
        "point": statistic(values),
        "ci": _percentile_interval(draws, confidence),
        "resamples": resamples,
        "seed": seed,
        "confidence": confidence,
    }


def bootstrap_paired_ci(
    pairs: Sequence[tuple[float, float]],
    statistic: Callable[[Sequence[tuple[float, float]]], float],
    *,
    resamples: int = DEFAULT_RESAMPLES,
    seed: int = 0,
    confidence: float = 95.0,
) -> dict[str, object]:
    """Paired bootstrap: whole pairs are resampled, never individual members."""

    if not pairs:
        return {"method": "paired", "point": None, "ci": None, "resamples": 0}
    rng = random.Random(seed)
    n = len(pairs)
    draws = [
        statistic([pairs[rng.randrange(n)] for _ in range(n)])
        for _ in range(resamples)
    ]
    return {
        "method": "paired",
        "point": statistic(pairs),
        "ci": _percentile_interval(draws, confidence),
        "resamples": resamples,
        "seed": seed,
        "confidence": confidence,
        "pair_count": n,
    }


def bootstrap_two_sample_ci(
    a: Sequence[float],
    b: Sequence[float],
    statistic: Callable[[Sequence[float], Sequence[float]], float],
    *,
    resamples: int = DEFAULT_RESAMPLES,
    seed: int = 0,
    confidence: float = 95.0,
) -> dict[str, object]:
    """Independent-sample bootstrap for a two-series statistic.

    Used only when a scope has no lawful pairing (P6-D-0-R3 §6.3). Each side is
    resampled within itself, so the result carries no pairing assumption.
    """

    if not a or not b:
        return {"method": "independent", "point": None, "ci": None, "resamples": 0}
    rng = random.Random(seed)
    na, nb = len(a), len(b)
    draws = [
        statistic(
            [a[rng.randrange(na)] for _ in range(na)],
            [b[rng.randrange(nb)] for _ in range(nb)],
        )
        for _ in range(resamples)
    ]
    return {
        "method": "independent",
        "point": statistic(a, b),
        "ci": _percentile_interval(draws, confidence),
        "resamples": resamples,
        "seed": seed,
        "confidence": confidence,
    }
