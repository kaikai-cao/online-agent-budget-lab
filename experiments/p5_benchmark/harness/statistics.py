"""Statistics helpers for the P5 benchmark harness (stdlib only)."""

from __future__ import annotations

import math
import random
from typing import Callable, Iterable

BOOTSTRAP_ITERATIONS = 10_000
BOOTSTRAP_SEED = 20261211


def percentile_nearest_rank(values: Iterable[float], p: float) -> float:
    ordered = sorted(values)
    if not ordered:
        raise ValueError("percentile of empty sample")
    if not 0 < p <= 100:
        raise ValueError("p must be in (0, 100]")
    rank = max(1, math.ceil(p / 100.0 * len(ordered)))
    return ordered[rank - 1]


def _bootstrap_ci(
    values: list[float],
    statistic: Callable[[list[float]], float],
    iterations: int,
    seed: int,
) -> tuple[float, float]:
    rng = random.Random(seed)
    n = len(values)
    samples = []
    for _ in range(iterations):
        draw = [values[rng.randrange(n)] for _ in range(n)]
        samples.append(statistic(draw))
    samples.sort()
    low = samples[max(0, int(0.025 * iterations) - 1)]
    high = samples[min(iterations - 1, int(0.975 * iterations))]
    return low, high


def summarize(
    values: Iterable[float],
    *,
    iterations: int = BOOTSTRAP_ITERATIONS,
    seed: int = BOOTSTRAP_SEED,
) -> dict:
    data = [float(value) for value in values]
    if not data:
        raise ValueError("cannot summarize an empty sample")
    n = len(data)
    mean = sum(data) / n
    sd = math.sqrt(sum((value - mean) ** 2 for value in data) / (n - 1)) if n > 1 else 0.0
    p50 = percentile_nearest_rank(data, 50)
    p95 = percentile_nearest_rank(data, 95)
    p50_low, p50_high = _bootstrap_ci(
        data, lambda draw: percentile_nearest_rank(draw, 50), iterations, seed
    )
    p95_low, p95_high = _bootstrap_ci(
        data, lambda draw: percentile_nearest_rank(draw, 95), iterations, seed
    )
    return {
        "n": n,
        "mean_us": round(mean, 3),
        "sd_us": round(sd, 3),
        "min_us": round(min(data), 3),
        "max_us": round(max(data), 3),
        "p50_us": round(p50, 3),
        "p95_us": round(p95, 3),
        "p50_ci95_us": [round(p50_low, 3), round(p50_high, 3)],
        "p95_ci95_us": [round(p95_low, 3), round(p95_high, 3)],
    }
