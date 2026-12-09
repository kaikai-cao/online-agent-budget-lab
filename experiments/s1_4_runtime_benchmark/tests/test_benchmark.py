#!/usr/bin/env python3
"""Unit and smoke tests for the S1.4-P1 benchmark package."""
from __future__ import annotations

import csv
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve()
EXPERIMENT_DIR = HERE.parents[1]
if str(EXPERIMENT_DIR) not in sys.path:
    sys.path.insert(0, str(EXPERIMENT_DIR))

import benchmark  # noqa: E402


class StatisticsTests(unittest.TestCase):
    def test_p95_nearest_rank(self) -> None:
        self.assertEqual(benchmark.p95_nearest_rank(list(range(1, 201))), 190)
        self.assertEqual(benchmark.p95_nearest_rank([5]), 5)
        self.assertEqual(benchmark.p95_nearest_rank([1, 2, 3, 4]), 4)

    def test_p50_nearest_rank(self) -> None:
        self.assertEqual(benchmark.p50_nearest_rank([3, 1, 2]), 2)
        self.assertEqual(benchmark.p50_nearest_rank([4, 2]), 2)

    def test_describe_sample_statistics(self) -> None:
        stats = benchmark.describe([1, 2, 3, 4])
        self.assertEqual(stats["n"], 4)
        self.assertAlmostEqual(stats["median_ms"], 2.5e-6)
        self.assertAlmostEqual(stats["min_ms"], 1e-6)
        self.assertAlmostEqual(stats["max_ms"], 4e-6)
        self.assertAlmostEqual(stats["range_ms"], 3e-6)
        self.assertAlmostEqual(stats["stddev_ms_sample"], 1.2909944487358056e-6)
        self.assertAlmostEqual(stats["iqr_ms"], 1.5e-6)
        self.assertGreater(stats["p95_ms"], stats["p50_ms"])


class FixtureTests(unittest.TestCase):
    def test_fixtures_are_deterministic_and_public_only(self) -> None:
        with tempfile.TemporaryDirectory() as first, tempfile.TemporaryDirectory() as second:
            one = benchmark.build_fixture_bundle(Path(first))
            two = benchmark.build_fixture_bundle(Path(second))
            self.assertEqual(one.manifest["files"], two.manifest["files"])
            self.assertEqual(one.registry_wire, two.registry_wire)
            self.assertEqual(one.delegation_wire, two.delegation_wire)
            for path in (Path(first) / "fixtures").iterdir():
                data = path.read_bytes()
                self.assertNotIn(b"PRIVATE", data.upper())
            config = json.loads(
                (Path(first) / "fixtures" / "parent_delegation_config.json").read_text()
            )
            self.assertEqual(set(config), {
                "registry_wire_path", "state_dir", "authority_key_pins"
            })
            self.assertNotIn("private", json.dumps(config).lower())


class NegativeControlTests(unittest.TestCase):
    def test_all_six_negative_controls_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            bundle = benchmark.build_fixture_bundle(Path(root))
            result = benchmark.run_negative_controls(bundle)
        cases = {case["case"]: case for case in result["cases"]}
        expected = {
            "BAD_PARENT_SIGNATURE",
            "SCOPE_VIOLATION",
            "COST_EXCEEDED",
            "PI2_MISMATCH",
            "PI7_MISMATCH",
            "PI16_MISMATCH",
        }
        self.assertEqual(set(cases), expected)
        for name, case in cases.items():
            self.assertTrue(case["passed"], name)
            self.assertTrue(case["rejected"], name)
            if case["expected_location"] == "ParentDelegation Preflight":
                self.assertFalse(case["prepared_task_returned"], name)
                self.assertFalse(case["runtime_components_initialized"], name)
            else:
                self.assertEqual(case["verifier_invocations"], 0, name)
                self.assertEqual(case["coordinator_consume_calls"], 0, name)
                self.assertEqual(case["executor_dispatch_calls"], 0, name)
        positive = result["positive_control"]
        self.assertTrue(positive["passed"])
        self.assertEqual(positive["verifier_invocations"], 1)
        self.assertEqual(positive["coordinator_consume_calls"], 1)
        self.assertEqual(positive["executor_dispatch_calls"], 1)


class BenchmarkSmokeTests(unittest.TestCase):
    def test_smoke_run_produces_complete_raw_data(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            outcome = benchmark.run_benchmark(
                run_root=root / "run",
                results_dir=root / "results",
                warmup=1,
                measured=5,
                keep_fixtures=False,
            )
            results = root / "results"
            with (results / "prepare_task_raw.csv").open(newline="") as handle:
                prepare_rows = list(csv.DictReader(handle))
            self.assertEqual(len(prepare_rows), 10)
            self.assertEqual({row["group"] for row in prepare_rows}, {"DIRECT", "DELEGATED"})
            self.assertEqual(len({row["timestamp_ns"] for row in prepare_rows}), 10)
            with (results / "parent_preflight_raw.csv").open(newline="") as handle:
                self.assertEqual(len(list(csv.DictReader(handle))), 5)
            with (results / "proof_gate_host_raw.csv").open(newline="") as handle:
                self.assertEqual(len(list(csv.DictReader(handle))), 10)
            summary = json.loads((results / "summary.json").read_text())
            self.assertEqual(summary["prepare_task_direct"]["n"], 5)
            self.assertEqual(summary["prepare_task_delegated"]["n"], 5)
            self.assertEqual(summary["parent_preflight"]["n"], 5)
            self.assertEqual(summary["proof_gate_direct"]["n"], 5)
            self.assertEqual(summary["proof_gate_delegated"]["n"], 5)
            self.assertIn("HOST_GATE_ONLY", summary["notes"][1])
            negative = json.loads((results / "negative_controls.json").read_text())
            self.assertTrue(all(case["passed"] for case in negative["cases"]))
            environment = json.loads((results / "environment.json").read_text())
            self.assertEqual(environment["random_seed"], benchmark.SEED_DEFAULT)
            self.assertEqual(environment["measured_count"], 5)
            self.assertTrue(environment["fixture_hashes"])
            self.assertTrue((results / "SHA256SUMS.txt").exists())
            self.assertTrue((results / "REPORT.md").exists())
            self.assertTrue(outcome["summary"]["cold_component_init_ms"] >= 0)
            # No state leaked outside the dedicated run directory.
            self.assertFalse((benchmark.REPO_ROOT / "runtime").exists())


if __name__ == "__main__":
    unittest.main()
