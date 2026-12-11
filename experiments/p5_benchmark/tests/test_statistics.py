from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import statistics as bench_stats


class StatisticsTests(unittest.TestCase):
    def test_nearest_rank_known_values(self) -> None:
        values = list(range(1, 11))
        self.assertEqual(bench_stats.percentile_nearest_rank(values, 50), 5)
        self.assertEqual(bench_stats.percentile_nearest_rank(values, 95), 10)
        self.assertEqual(bench_stats.percentile_nearest_rank([42.0], 50), 42.0)

    def test_summary_shape_and_determinism(self) -> None:
        values = [10.0, 12.0, 11.0, 30.0, 9.0]
        first = bench_stats.summarize(values, iterations=200, seed=7)
        second = bench_stats.summarize(values, iterations=200, seed=7)
        self.assertEqual(first, second)
        self.assertEqual(first["n"], 5)
        self.assertLessEqual(first["min_us"], first["p50_us"])
        self.assertLessEqual(first["p50_us"], first["p95_us"])
        self.assertLessEqual(first["p95_us"], first["max_us"])
        low, high = first["p50_ci95_us"]
        self.assertLessEqual(low, high)

    def test_empty_sample_rejected(self) -> None:
        with self.assertRaises(ValueError):
            bench_stats.summarize([])

    def test_bootstrap_ci_brackets_percentile(self) -> None:
        values = [float(value) for value in range(1, 41)]
        result = bench_stats.summarize(values, iterations=500, seed=3)
        low, high = result["p50_ci95_us"]
        self.assertLessEqual(low, result["p50_us"])
        self.assertGreaterEqual(high, result["p50_us"])


if __name__ == "__main__":
    unittest.main()
