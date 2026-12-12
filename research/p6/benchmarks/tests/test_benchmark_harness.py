"""Tests for the P6-D-1 benchmark harness and summary generator.

These tests exercise the *protocol constraints*, not real timings: no proof is
generated, no experiment is executed, and no raw result is written into the
repository. The one test that needs the real Rust CLI skips with an explicit
BLOCKED reason when the binary and fixture are absent.
"""

from __future__ import annotations

import json
import os
import random
import sys
import tempfile
import time
import unittest
from dataclasses import replace
from pathlib import Path

BENCH = Path(__file__).resolve().parents[1]
if str(BENCH) not in sys.path:
    sys.path.insert(0, str(BENCH))

import fixture as fixture_module  # noqa: E402
import harness as harness_module  # noqa: E402
import stats as stats_module  # noqa: E402
import summarize as summarize_module  # noqa: E402
from harness import (  # noqa: E402
    EXPERIMENTS,
    MODE_FIRST_CALL,
    MODE_WARM,
    STATUS_HARNESS_ERROR,
    STATUS_OK,
    STATUS_UNEXPECTED,
    SCOPE_D01_D02,
    SCOPE_D06_D01,
    Harness,
    HarnessConfigError,
    Measurement,
    MeasurementSpec,
    RecordWriter,
    group_probe,
    wire_error_probe,
)


class FakeRunner:
    """Stands in for ProofCliRunner, counting calls instead of spawning."""

    def __init__(self, outcome: str = "VALID") -> None:
        self.outcome = outcome
        self.calls = 0

    def verify(self, payload, request_id):
        self.calls += 1
        return type("Result", (), {"outcome": self.outcome})()


class RaisingRunner:
    def __init__(self, exc: Exception) -> None:
        self.exc = exc
        self.calls = 0

    def verify(self, payload, request_id):
        self.calls += 1
        raise self.exc


def make_fixture(root: Path, bundles: bool = True) -> Path:
    (root / "config_a").mkdir(parents=True, exist_ok=True)
    (root / "state_a").mkdir(parents=True, exist_ok=True)
    (root / "config_b").mkdir(parents=True, exist_ok=True)
    (root / "state_b").mkdir(parents=True, exist_ok=True)
    if bundles:
        (root / "bundle_a.json").write_text(json.dumps({"proof": "a"}), encoding="utf-8")
        (root / "bundle_b.json").write_text(json.dumps({"proof": "b"}), encoding="utf-8")
    return root


def build_harness(tmp: Path, clock=None) -> Harness:
    return Harness(
        run_id="test-run",
        fixture_id="p6d-bench-v1-test",
        fixture_sha256="0" * 64,
        harness_sha="1" * 40,
        host={"os": "test"},
        writer=RecordWriter(tmp / "raw.jsonl"),
        clock=clock or (lambda: 0),
        wall_clock=lambda: "2026-01-01T00:00:00Z",
    )


class CountingClock:
    """Deterministic clock: each measurement consumes two ticks one unit apart."""

    def __init__(self, step: int = 1_000) -> None:
        self.value = 0
        self.step = step

    def __call__(self) -> int:
        current = self.value
        self.value += self.step
        return current


class FixtureIntegrityTests(unittest.TestCase):
    def test_digest_is_order_independent_and_content_sensitive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = make_fixture(Path(tmp) / "fx")
            first = fixture_module.fixture_digest(root)
            self.assertEqual(first, fixture_module.fixture_digest(root))
            (root / "bundle_b.json").write_text(json.dumps({"proof": "tampered"}), encoding="utf-8")
            self.assertNotEqual(first, fixture_module.fixture_digest(root))

    def test_mismatched_digest_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = make_fixture(Path(tmp) / "fx")
            with self.assertRaises(fixture_module.FixtureHashMismatch) as raised:
                fixture_module.load_fixture(root, "f" * 64)
            self.assertEqual(raised.exception.expected, "f" * 64)

    def test_matching_digest_loads_bundles(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = make_fixture(Path(tmp) / "fx")
            digest = fixture_module.fixture_digest(root)
            loaded = fixture_module.load_fixture(root, digest)
            self.assertEqual(sorted(loaded.bundles), ["child_a", "child_b"])
            self.assertTrue(loaded.fixture_id.startswith("p6d-bench-v1-"))

    def test_missing_bundles_are_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = make_fixture(Path(tmp) / "fx", bundles=False)
            with self.assertRaises(fixture_module.FixtureIncomplete):
                fixture_module.load_fixture(root, None)


class MatrixConformanceTests(unittest.TestCase):
    def test_cli_invocation_counts_match_the_frozen_matrix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            harness = build_harness(Path(tmp))
            for experiment, expected in EXPERIMENTS.items():
                with self.subTest(experiment=experiment):
                    measurement = harness.measure(
                        MeasurementSpec(
                            experiment,
                            lambda e=expected: Measurement(
                                duration_ns=1,
                                outcome=e["expect_outcome"],
                                cli_invocations=e["cli_invocations"],
                                proofs_verified=e["proofs_verified"],
                                spawn_observed=e["cli_invocations"] > 0,
                            ),
                        )
                    )
                    self.assertEqual(measurement.status, STATUS_OK)

    def test_wrong_proof_count_is_a_harness_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            harness = build_harness(Path(tmp))
            measurement = harness.measure(
                MeasurementSpec(
                    "D-02",
                    lambda: Measurement(
                        duration_ns=1,
                        cli_invocations=1,
                        proofs_verified=3,
                        spawn_observed=True,
                    ),
                )
            )
            self.assertEqual(measurement.status, STATUS_HARNESS_ERROR)
            self.assertIn("cli_invocations", measurement.outcome)

    def test_group_probe_reports_one_call_and_three_proofs(self) -> None:
        runner = FakeRunner()
        measurement = group_probe(runner, b"{}", "req")
        self.assertEqual(runner.calls, 1)
        self.assertEqual(measurement.cli_invocations, 1)
        self.assertEqual(measurement.proofs_verified, 3)
        self.assertTrue(measurement.spawn_observed)
        self.assertEqual(measurement.status, STATUS_OK)


class WireErrorDiagnosticTests(unittest.TestCase):
    def test_wire_error_with_spawn_is_accepted(self) -> None:
        runner = FakeRunner(outcome="WIRE_ERROR")
        measurement = wire_error_probe(runner, b"{}", "req")
        self.assertEqual(measurement.outcome, "WIRE_ERROR")
        self.assertTrue(measurement.spawn_observed)
        self.assertEqual(measurement.proofs_verified, 0)

    def test_pre_spawn_rejection_is_not_a_measurement(self) -> None:
        runner = RaisingRunner(RuntimeError("CLI request must be one UTF-8 JSON object"))
        measurement = wire_error_probe(runner, b"{", "req")
        self.assertEqual(measurement.status, STATUS_HARNESS_ERROR)
        self.assertFalse(measurement.spawn_observed)

    def test_non_wire_error_outcome_is_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            harness = build_harness(Path(tmp))
            measurement = harness.verify_d07(
                Measurement(
                    duration_ns=1,
                    outcome="VALID",
                    cli_invocations=1,
                    spawn_observed=True,
                )
            )
            self.assertEqual(measurement.status, STATUS_UNEXPECTED)

    def test_no_spawn_is_flagged_even_with_status_ok(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            harness = build_harness(Path(tmp))
            measurement = harness.verify_d07(
                Measurement(duration_ns=1, outcome="WIRE_ERROR", spawn_observed=False)
            )
            self.assertEqual(measurement.status, STATUS_HARNESS_ERROR)


class ScheduleTests(unittest.TestCase):
    def _run(self, tmp: Path, scope: str, *, counted: int = 4, warmup: int = 2, stop_after=None):
        harness = build_harness(tmp, clock=CountingClock())
        probes = {
            "D-01": lambda: Measurement(duration_ns=100, outcome="VALID", cli_invocations=1, proofs_verified=3, spawn_observed=True),
            "D-02": lambda: Measurement(duration_ns=300, outcome="VALID", cli_invocations=2, proofs_verified=6, spawn_observed=True),
            "D-06": lambda: Measurement(duration_ns=400, outcome="ACCEPT", cli_invocations=2, proofs_verified=6, spawn_observed=True),
        }
        plan = harness.run_block(
            scope, probes, counted=counted, warmup=warmup, stop_after=stop_after
        )
        rows = [
            json.loads(line)
            for line in (tmp / "raw.jsonl").read_text(encoding="utf-8").splitlines()
        ]
        return plan, rows

    def test_iteration_order_is_first_call_then_warmup_then_counted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plan, rows = self._run(Path(tmp), SCOPE_D01_D02)
            self.assertEqual(plan["iterations"], 1 + 2 + 4)
            first = [row for row in rows if row["iteration"] == 1]
            self.assertTrue(all(row["mode"] == MODE_FIRST_CALL for row in first))
            warm = [row for row in rows if 2 <= row["iteration"] <= 3]
            self.assertTrue(all(row["warmup"] for row in warm))
            self.assertTrue(all(row["mode"] == MODE_WARM for row in warm))
            counted = [row for row in rows if row["iteration"] >= 4]
            self.assertTrue(all(not row["warmup"] for row in counted))

    def test_first_call_and_warmup_carry_no_pair(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, rows = self._run(Path(tmp), SCOPE_D01_D02)
            excluded = [row for row in rows if row["warmup"] or row["mode"] == MODE_FIRST_CALL]
            self.assertTrue(excluded)
            self.assertTrue(all(row["pair_id"] is None for row in excluded))
            self.assertTrue(all(row["pair_scope"] is None for row in excluded))

    def test_counted_iterations_are_paired_within_the_scope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plan, rows = self._run(Path(tmp), SCOPE_D01_D02)
            self.assertEqual(plan["pairing_used"], "paired")
            paired = [row for row in rows if row["pair_id"]]
            self.assertTrue(paired)
            self.assertTrue(all(row["pair_scope"] == SCOPE_D01_D02 for row in paired))
            summarize_module.validate_pairing(rows)

    def test_interrupted_block_drops_pairing_for_the_whole_scope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plan, rows = self._run(Path(tmp), SCOPE_D01_D02, stop_after=4)
            self.assertTrue(plan["interrupted"])
            self.assertEqual(plan["pairing_used"], "independent")
            self.assertTrue(all(row["pair_id"] is None for row in rows))
            self.assertTrue(all(row["pair_scope"] is None for row in rows))

    def test_the_two_scopes_use_separate_d01_baselines(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            clock = CountingClock()
            harness = build_harness(root, clock=clock)
            probes = {
                "D-01": lambda: Measurement(duration_ns=100, outcome="VALID", cli_invocations=1, proofs_verified=3, spawn_observed=True),
                "D-02": lambda: Measurement(duration_ns=200, outcome="VALID", cli_invocations=2, proofs_verified=6, spawn_observed=True),
                "D-06": lambda: Measurement(duration_ns=300, outcome="ACCEPT", cli_invocations=2, proofs_verified=6, spawn_observed=True),
            }
            harness.run_block(SCOPE_D01_D02, probes, counted=2, warmup=1)
            harness.run_block(SCOPE_D06_D01, probes, counted=2, warmup=1)
            rows = [
                json.loads(line)
                for line in (root / "raw.jsonl").read_text(encoding="utf-8").splitlines()
            ]
            baseline = [row for row in rows if row["experiment"] == "D-01"]
            scopes = {row["pair_scope"] for row in baseline if row["pair_scope"]}
            self.assertEqual(scopes, {SCOPE_D01_D02, SCOPE_D06_D01})
            ids_by_scope: dict[str, set[str]] = {}
            for row in baseline:
                if row["pair_id"]:
                    ids_by_scope.setdefault(row["pair_scope"], set()).add(row["pair_id"])
            self.assertFalse(
                ids_by_scope[SCOPE_D01_D02] & ids_by_scope[SCOPE_D06_D01],
                "a pair id must belong to exactly one scope",
            )
            summarize_module.validate_pairing(rows)


class PairingValidationTests(unittest.TestCase):
    def _record(self, **overrides):
        base = {
            "experiment": "D-01",
            "iteration": 7,
            "warmup": False,
            "mode": "warm_process",
            "status": "ok",
            "duration_ns": 100,
            "pair_id": "p1",
            "pair_scope": SCOPE_D01_D02,
        }
        base.update(overrides)
        return base

    def test_pair_id_without_scope_is_rejected(self) -> None:
        rows = [self._record(pair_id="p1", pair_scope=None)]
        with self.assertRaises(summarize_module.RawDataError):
            summarize_module.validate_pairing(rows)

    def test_pair_with_wrong_members_is_rejected(self) -> None:
        rows = [
            self._record(experiment="D-01"),
            self._record(experiment="D-06"),
        ]
        with self.assertRaises(summarize_module.RawDataError):
            summarize_module.validate_pairing(rows)

    def test_pair_with_duplicate_members_is_rejected(self) -> None:
        rows = [
            self._record(experiment="D-01"),
            self._record(experiment="D-02"),
            self._record(experiment="D-02", iteration=8),
        ]
        with self.assertRaises(summarize_module.RawDataError):
            summarize_module.validate_pairing(rows)

    def test_unknown_scope_is_rejected(self) -> None:
        rows = [self._record(pair_scope="D99_D98")]
        with self.assertRaises(summarize_module.RawDataError):
            summarize_module.validate_pairing(rows)


class StatsTests(unittest.TestCase):
    def test_nearest_rank_matches_hand_computation(self) -> None:
        values = sorted([10, 20, 30, 40, 50])
        self.assertEqual(stats_module.nearest_rank_percentile(values, 50), 30)
        self.assertEqual(stats_module.nearest_rank_percentile(values, 95), 50)
        self.assertEqual(stats_module.nearest_rank_percentile(values, 0), 10)
        self.assertEqual(stats_module.nearest_rank_percentile([7], 99), 7)

    def test_bootstrap_is_deterministic_for_a_seed(self) -> None:
        values = [100, 120, 140, 160, 180]
        first = stats_module.bootstrap_ci(values, seed=7, resamples=200)
        second = stats_module.bootstrap_ci(values, seed=7, resamples=200)
        self.assertEqual(first, second)
        self.assertEqual(first["method"], "independent")
        self.assertEqual(first["seed"], 7)
        self.assertEqual(first["resamples"], 200)

    def test_paired_bootstrap_resamples_pairs(self) -> None:
        pairs = [(100, 400), (110, 410), (120, 420)]
        result = stats_module.bootstrap_paired_ci(
            pairs, lambda ps: sum(b for _, b in ps) / sum(a for a, _ in ps),
            resamples=100,
            seed=1,
        )
        self.assertEqual(result["method"], "paired")
        self.assertEqual(result["pair_count"], 3)
        self.assertAlmostEqual(result["point"], 1230 / 330)

    def test_outliers_are_flagged_not_removed(self) -> None:
        values = [100, 101, 102, 103, 10_000]
        self.assertIn(4, stats_module.tukey_outlier_indices(values))
        self.assertEqual(len(values), 5)


class SummaryTests(unittest.TestCase):
    def _rows(self):
        rows = []
        for scope, members, base in (
            (SCOPE_D01_D02, ("D-01", "D-02"), (100, 300)),
            (SCOPE_D06_D01, ("D-01", "D-06"), (100, 400)),
        ):
            for iteration in range(1, 6):
                pair_id = f"{scope}-{iteration}" if iteration > 1 else None
                for experiment, duration in zip(members, base):
                    rows.append(
                        {
                            "experiment": experiment,
                            "iteration": iteration,
                            "mode": MODE_FIRST_CALL if iteration == 1 else MODE_WARM,
                            "warmup": iteration == 1,
                            "status": "ok",
                            "duration_ns": duration + iteration,
                            "pair_id": pair_id,
                            "pair_scope": scope if pair_id else None,
                        }
                    )
        for experiment, duration, count in (("D-03", 50, 5), ("D-04", 70, 5), ("D-05", 30, 5)):
            for iteration in range(2, 2 + count):
                rows.append(
                    {
                        "experiment": experiment,
                        "iteration": iteration,
                        "mode": MODE_WARM,
                        "warmup": False,
                        "status": "ok",
                        "duration_ns": duration,
                        "pair_id": None,
                        "pair_scope": None,
                    }
                )
        return rows

    def test_summary_excludes_first_call_and_warmup(self) -> None:
        summary = summarize_module.summarise_records(self._rows(), resamples=50, seed=3)
        # D-01 appears in both pairing scopes: 5 iterations each, 4 counted each.
        self.assertEqual(summary["experiments"]["D-01"]["count"], 8)
        self.assertEqual(summary["experiments"]["D-01"]["attempted"], 8)
        self.assertEqual(summary["experiments"]["D-01"]["excluded_records"], 2)

    def test_summary_is_deterministic(self) -> None:
        first = summarize_module.summarise_records(self._rows(), resamples=50, seed=3)
        second = summarize_module.summarise_records(self._rows(), resamples=50, seed=3)
        self.assertEqual(first, second)

    def test_summary_can_be_rebuilt_from_raw_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raw = Path(tmp) / "raw.jsonl"
            raw.write_text(
                "\n".join(json.dumps(row) for row in self._rows()) + "\n",
                encoding="utf-8",
            )
            loaded = summarize_module.load_raw([raw])
            from_file = summarize_module.summarise_records(loaded, resamples=50, seed=3)
            from_memory = summarize_module.summarise_records(self._rows(), resamples=50, seed=3)
            self.assertEqual(from_file, from_memory)

    def test_paired_scopes_report_the_right_numerator(self) -> None:
        summary = summarize_module.summarise_records(self._rows(), resamples=50, seed=3)
        self.assertEqual(summary["pairing"][SCOPE_D06_D01]["numerator"], "D-06")
        self.assertEqual(summary["pairing"][SCOPE_D06_D01]["denominator"], "D-01")
        self.assertEqual(summary["pairing"][SCOPE_D01_D02]["numerator"], "D-02")

    def test_component_sum_adds_authority_twice_only(self) -> None:
        summary = summarize_module.summarise_records(self._rows(), resamples=50, seed=3)
        block = summary["measured_component_sum_ns"]
        self.assertEqual(block["authority_calls"], 2)
        expected = 50 + 2 * 70 + 30
        self.assertAlmostEqual(block["total_ns"], expected)

    def test_nested_authority_lookup_is_never_added_again(self) -> None:
        summary = summarize_module.summarise_records(self._rows(), resamples=50, seed=3)
        before = summary["measured_component_sum_ns"]["total_ns"]
        summary["experiments"]["D-04"]["lookup_p50"] = 999
        after = summarize_module.measured_component_sum(summary["experiments"])["total_ns"]
        self.assertEqual(before, after)

    def test_unpaired_scope_falls_back_to_independent(self) -> None:
        rows = [row for row in self._rows() if not (row["pair_scope"] == SCOPE_D06_D01)]
        summary = summarize_module.summarise_records(rows, resamples=50, seed=3)
        scope = summary["pairing"][SCOPE_D06_D01]
        self.assertEqual(scope["pairing_used"], "independent")
        self.assertEqual(scope["ratio"]["method"], "independent")


class MeasurementValidityTests(unittest.TestCase):
    def test_d07_measurement_rejects_proof_invalid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            harness = build_harness(Path(tmp))
            measurement = harness.run_experiment(
                "D-07",
                lambda: Measurement(
                    duration_ns=1,
                    outcome="PROOF_INVALID",
                    cli_invocations=1,
                    spawn_observed=True,
                ),
            )
            self.assertEqual(measurement.status, STATUS_UNEXPECTED)
            self.assertIn("WIRE_ERROR", measurement.outcome)

    def test_d07_measurement_rejects_valid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            harness = build_harness(Path(tmp))
            measurement = harness.run_experiment(
                "D-07",
                lambda: Measurement(
                    duration_ns=1,
                    outcome="VALID",
                    cli_invocations=1,
                    spawn_observed=True,
                ),
            )
            self.assertEqual(measurement.status, STATUS_UNEXPECTED)

    def test_group_measurement_rejects_a_returned_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            harness = build_harness(Path(tmp))
            measurement = harness.run_experiment(
                "D-01",
                lambda: Measurement(
                    duration_ns=1,
                    outcome="REJECTED",
                    cli_invocations=1,
                    proofs_verified=3,
                    spawn_observed=True,
                ),
            )
            self.assertEqual(measurement.status, STATUS_UNEXPECTED)
            self.assertIn("VALID", measurement.outcome)

    def test_group_measurement_accepts_valid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            harness = build_harness(Path(tmp))
            measurement = harness.run_experiment(
                "D-01",
                lambda: Measurement(
                    duration_ns=1,
                    outcome="VALID",
                    cli_invocations=1,
                    proofs_verified=3,
                    spawn_observed=True,
                ),
            )
            self.assertEqual(measurement.status, STATUS_OK)

    def test_component_experiments_expect_ok_not_valid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            harness = build_harness(Path(tmp))
            measurement = harness.run_experiment(
                "D-03",
                lambda: Measurement(duration_ns=1, outcome="VALID"),
            )
            self.assertEqual(measurement.status, STATUS_UNEXPECTED)


class CompositionOutcomeTests(unittest.TestCase):
    """D-01/D-02 report CLI-level VALID; D-06 reports composition-level ACCEPT."""

    def test_matrix_keeps_group_outcomes_as_valid(self) -> None:
        for experiment in ("D-01", "D-02"):
            with self.subTest(experiment=experiment):
                self.assertEqual(EXPERIMENTS[experiment]["expect_outcome"], "VALID")

    def test_matrix_expects_accept_for_composition(self) -> None:
        self.assertEqual(EXPERIMENTS["D-06"]["expect_outcome"], "ACCEPT")

    def test_d06_accepts_accept(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            harness = build_harness(Path(tmp))
            measurement = harness.run_experiment(
                "D-06",
                lambda: Measurement(
                    duration_ns=1,
                    outcome="ACCEPT",
                    cli_invocations=2,
                    proofs_verified=6,
                    spawn_observed=True,
                ),
            )
            self.assertEqual(measurement.status, STATUS_OK)

    def test_d06_rejects_valid_as_success(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            harness = build_harness(Path(tmp))
            measurement = harness.run_experiment(
                "D-06",
                lambda: Measurement(
                    duration_ns=1,
                    outcome="VALID",
                    cli_invocations=2,
                    proofs_verified=6,
                    spawn_observed=True,
                ),
            )
            self.assertEqual(measurement.status, STATUS_UNEXPECTED)
            self.assertIn("ACCEPT", measurement.outcome)

    def test_d06_rejects_reject(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            harness = build_harness(Path(tmp))
            measurement = harness.run_experiment(
                "D-06",
                lambda: Measurement(
                    duration_ns=1,
                    outcome="REJECT",
                    cli_invocations=2,
                    proofs_verified=6,
                    spawn_observed=True,
                ),
            )
            self.assertEqual(measurement.status, STATUS_UNEXPECTED)

    def test_d01_still_rejects_accept(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            harness = build_harness(Path(tmp))
            measurement = harness.run_experiment(
                "D-01",
                lambda: Measurement(
                    duration_ns=1,
                    outcome="ACCEPT",
                    cli_invocations=1,
                    proofs_verified=3,
                    spawn_observed=True,
                ),
            )
            self.assertEqual(measurement.status, STATUS_UNEXPECTED)


class SuccessRateTests(unittest.TestCase):
    def _row(self, experiment, iteration, mode, warmup, status, duration=100, pair_id=None, scope=None):
        return {
            "experiment": experiment,
            "iteration": iteration,
            "mode": mode,
            "warmup": warmup,
            "status": status,
            "duration_ns": duration,
            "pair_id": pair_id,
            "pair_scope": scope if pair_id else None,
        }

    def test_success_rate_uses_counted_attempts_only(self) -> None:
        rows = [
            self._row("D-03", 1, MODE_FIRST_CALL, False, "ok"),
            self._row("D-03", 2, MODE_WARM, True, "ok"),
            self._row("D-03", 3, MODE_WARM, False, "ok", 100),
            self._row("D-03", 4, MODE_WARM, False, "ok", 200),
            self._row("D-03", 5, MODE_WARM, False, "timeout", 50),
            self._row("D-03", 6, MODE_WARM, False, "process_error", 60),
        ]
        summary = summarize_module.summarise_records(rows, resamples=20, seed=1)
        block = summary["experiments"]["D-03"]
        self.assertEqual(block["attempted"], 4)
        self.assertEqual(block["succeeded"], 2)
        self.assertEqual(block["excluded_records"], 2)
        self.assertEqual(block["success_rate"], 0.5)
        self.assertEqual(block["count"], 2)
        self.assertEqual(block["statuses"], {"ok": 2, "process_error": 1, "timeout": 1})

    def test_sensitivity_keeping_full_sample_statistics(self) -> None:
        rows = [
            self._row("D-03", 1, MODE_FIRST_CALL, False, "ok"),
            *[
                self._row("D-03", 2 + index, MODE_WARM, False, "ok", 100 + index)
                for index in range(8)
            ],
            self._row("D-03", 20, MODE_WARM, False, "ok", 100_000),
        ]
        summary = summarize_module.summarise_records(rows, resamples=20, seed=1)
        block = summary["experiments"]["D-03"]
        self.assertGreaterEqual(block["sensitivity_excluding_outliers"]["removed"], 1)
        # The authoritative block keeps every counted sample.
        self.assertEqual(block["count"], 9)
        self.assertEqual(block["max"], 100_000)
        self.assertEqual(block["sensitivity_excluding_outliers"]["count"], block["count"] - block["sensitivity_excluding_outliers"]["removed"])
        self.assertLess(
            block["sensitivity_excluding_outliers"]["max"], block["max"]
        )


class PairingRobustnessTests(unittest.TestCase):
    def test_failed_pair_member_forces_independent(self) -> None:
        rows = []
        for iteration in range(2, 6):
            pair_id = f"p{iteration}"
            rows.append(
                {
                    "experiment": "D-01",
                    "iteration": iteration,
                    "mode": MODE_WARM,
                    "warmup": False,
                    "status": "ok",
                    "duration_ns": 100,
                    "pair_id": pair_id,
                    "pair_scope": SCOPE_D06_D01,
                }
            )
            rows.append(
                {
                    "experiment": "D-06",
                    "iteration": iteration,
                    "mode": MODE_WARM,
                    "warmup": False,
                    "status": "process_error" if iteration == 4 else "ok",
                    "duration_ns": 300,
                    "pair_id": pair_id,
                    "pair_scope": SCOPE_D06_D01,
                }
            )
        summary = summarize_module.summarise_records(rows, resamples=20, seed=1)
        scope = summary["pairing"][SCOPE_D06_D01]
        self.assertEqual(scope["pairing_used"], "independent")
        self.assertEqual(scope["attempted_pairs"], 4)
        self.assertEqual(scope["usable_pairs"], 3)
        self.assertEqual(scope["ratio"]["method"], "independent")

    def test_all_pairs_successful_stays_paired(self) -> None:
        rows = []
        for iteration in range(2, 6):
            pair_id = f"p{iteration}"
            for experiment, duration in (("D-01", 100), ("D-06", 300)):
                rows.append(
                    {
                        "experiment": experiment,
                        "iteration": iteration,
                        "mode": MODE_WARM,
                        "warmup": False,
                        "status": "ok",
                        "duration_ns": duration,
                        "pair_id": pair_id,
                        "pair_scope": SCOPE_D06_D01,
                    }
                )
        summary = summarize_module.summarise_records(rows, resamples=20, seed=1)
        scope = summary["pairing"][SCOPE_D06_D01]
        self.assertEqual(scope["pairing_used"], "paired")
        self.assertEqual(scope["pair_count"], 4)
        self.assertEqual(scope["ratio"]["method"], "paired")


class ProductionWiringTests(unittest.TestCase):
    def test_missing_prerequisites_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(HarnessConfigError) as raised:
                harness_module.build_production_components(
                    Path(tmp) / "absent", Path(tmp) / "prov", None
                )
            message = str(raised.exception)
            self.assertIn("--cli-executable", message)
            self.assertIn("fixture item missing", message)

    def test_bundles_without_executable_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = make_fixture(Path(tmp) / "fx")
            with self.assertRaises(HarnessConfigError) as raised:
                harness_module.build_production_components(root, Path(tmp) / "prov", None)
            self.assertIn("--cli-executable", str(raised.exception))


class CountingRunnerTests(unittest.TestCase):
    """Call count and spawn evidence are separate observations."""

    def _observed(self, inner):
        runner = harness_module.CountingRunner(inner)
        measurement = harness_module.group_probe(runner, b"{}", "req")
        return harness_module._observed(measurement, runner.calls, runner.responses)

    def test_a_returned_result_is_spawn_evidence(self) -> None:
        class Returning:
            def verify(self, payload, request_id):
                return type("Result", (), {"outcome": "VALID"})()

        measurement = self._observed(Returning())
        self.assertEqual(measurement.status, STATUS_OK)
        self.assertEqual(measurement.cli_invocations, 1)
        self.assertEqual(measurement.proofs_verified, 3)
        self.assertTrue(measurement.spawn_observed)

    def test_a_pre_spawn_rejection_is_not_a_spawn(self) -> None:
        class Rejecting:
            def verify(self, payload, request_id):
                raise RuntimeError("rejected before Popen")

        measurement = self._observed(Rejecting())
        self.assertEqual(measurement.status, "process_error")
        self.assertEqual(measurement.cli_invocations, 1)
        self.assertEqual(measurement.proofs_verified, 0)
        self.assertFalse(
            measurement.spawn_observed,
            "an exception before Popen must not be recorded as a spawn",
        )


class ManifestProbeTests(unittest.TestCase):
    """D-03 accepts only a fully verified manifest."""

    class _Rejected(Exception):
        def __init__(self, code: str, detail: str = "") -> None:
            super().__init__(code)
            self.code = code
            self.detail = detail

    def _verify(self, error: Exception | None):
        class FakeVerifier:
            def _verify_manifest(self, wire, signature):
                if error is not None:
                    raise error
                return object(), "digest"

        return harness_module.manifest_probe(FakeVerifier(), {}, "00" * 64)

    def test_a_verified_manifest_is_ok(self) -> None:
        measurement = self._verify(None)
        self.assertEqual(measurement.status, STATUS_OK)
        self.assertEqual(measurement.outcome, "OK")
        self.assertGreater(measurement.duration_ns, 0)
        self.assertFalse(measurement.spawn_observed)

    def test_a_rejection_carries_the_production_reason_code(self) -> None:
        measurement = self._verify(self._Rejected("MANIFEST_SIGNATURE"))
        self.assertEqual(measurement.status, STATUS_UNEXPECTED)
        self.assertIn("MANIFEST_SIGNATURE", measurement.outcome)

    def test_an_expired_manifest_is_not_ok(self) -> None:
        measurement = self._verify(
            self._Rejected("MANIFEST_OUTSIDE_VALIDITY_WINDOW", "now=1")
        )
        self.assertEqual(measurement.status, STATUS_UNEXPECTED)
        self.assertIn("MANIFEST_OUTSIDE_VALIDITY_WINDOW", measurement.outcome)

    def test_a_malformed_manifest_is_not_ok(self) -> None:
        measurement = self._verify(self._Rejected("MANIFEST_MALFORMED", "missing field"))
        self.assertEqual(measurement.status, STATUS_UNEXPECTED)


class AuthorityProbeTests(unittest.TestCase):
    """D-04 observes the lookup that verify_proof_pi2 performs itself."""

    COMMIT = "ab" * 32

    def _authority(self, **kwargs):
        commit = kwargs.get("commit", self.COMMIT)
        verify_error = kwargs.get("verify_error")
        lookup_error = kwargs.get("lookup_error")
        lookup_delay = kwargs.get("lookup_delay", 0.0)
        after_lookup_error = kwargs.get("after_lookup_error")
        state = kwargs.setdefault("state", {"lookups": 0})

        class FakeAuthority:
            def verify_proof_pi2(self, ref, root_task_commit):
                if verify_error is not None:
                    raise verify_error
                view = self.lookup(ref)
                if view.root_task_commit != root_task_commit:
                    raise RuntimeError("ROOT_TASK_PIN_MISMATCH")
                if after_lookup_error is not None:
                    raise after_lookup_error

            def lookup(self, ref):
                state["lookups"] += 1
                if lookup_error is not None:
                    raise lookup_error
                if lookup_delay:
                    time.sleep(lookup_delay)
                return type("View", (), {"root_task_commit": commit})()

        return FakeAuthority()

    def test_the_composed_operation_is_ok_and_lookup_is_recorded(self) -> None:
        measurement = harness_module.authority_probe(
            self._authority(), "ref", self.COMMIT
        )
        self.assertEqual(measurement.status, STATUS_OK)
        self.assertGreater(measurement.duration_ns, 0)
        self.assertIn("t_authority_lookup", measurement.components_ns)
        self.assertEqual(measurement.components_ns["lookup_calls"], 1)

    def test_a_delay_inside_the_internal_lookup_is_inside_the_operation(self) -> None:
        measurement = harness_module.authority_probe(
            self._authority(lookup_delay=0.08), "ref", self.COMMIT
        )
        self.assertEqual(measurement.status, STATUS_OK)
        self.assertGreaterEqual(measurement.components_ns["t_authority_lookup"], 70_000_000)
        self.assertGreaterEqual(
            measurement.duration_ns,
            measurement.components_ns["t_authority_lookup"],
            "the lookup happens inside verify_proof_pi2, so t_authority contains it",
        )

    def test_exactly_one_lookup_happens_inside_the_operation(self) -> None:
        state = {"lookups": 0}
        harness_module.authority_probe(
            self._authority(state=state), "ref", self.COMMIT
        )
        self.assertEqual(
            state["lookups"], 1, "no second lookup may be issued after the operation"
        )

    def test_the_original_lookup_is_restored_after_success(self) -> None:
        authority = self._authority()
        harness_module.authority_probe(authority, "ref", self.COMMIT)
        self.assertNotIn("lookup", authority.__dict__)
        self.assertTrue(callable(authority.lookup))

    def test_a_rejected_proof_is_not_ok(self) -> None:
        measurement = harness_module.authority_probe(
            self._authority(verify_error=RuntimeError("INVALID_FR_HEX")), "ref", self.COMMIT
        )
        self.assertEqual(measurement.status, STATUS_UNEXPECTED)
        self.assertIn("INVALID_FR_HEX", measurement.outcome)
        self.assertEqual(measurement.components_ns["lookup_calls"], 0)

    def test_a_failed_lookup_is_not_ok(self) -> None:
        measurement = harness_module.authority_probe(
            self._authority(lookup_error=RuntimeError("db closed")), "ref", self.COMMIT
        )
        self.assertEqual(measurement.status, STATUS_UNEXPECTED)
        self.assertIn("db closed", measurement.outcome)

    def test_a_lookup_that_returns_another_commit_is_not_ok(self) -> None:
        measurement = harness_module.authority_probe(
            self._authority(commit="cd" * 32), "ref", self.COMMIT
        )
        self.assertEqual(measurement.status, STATUS_UNEXPECTED)

    def test_the_original_lookup_is_restored_after_a_rejection(self) -> None:
        authority = self._authority(
            after_lookup_error=RuntimeError("ROOT_TASK_PIN_MISMATCH")
        )
        measurement = harness_module.authority_probe(authority, "ref", self.COMMIT)
        self.assertEqual(measurement.status, STATUS_UNEXPECTED)
        self.assertEqual(measurement.components_ns["lookup_calls"], 1)
        self.assertNotIn("lookup", authority.__dict__)
        self.assertTrue(callable(authority.lookup))


class RealAuthorityLookupTests(unittest.TestCase):
    """D-04 against the real Authority, with no fixture or CLI required.

    The delay test subclasses the production class only to slow its own `lookup`
    down: the sleep happens inside the real `verify_proof_pi2` call path, which is the
    only place the nested observation can be proven to come from.
    """

    def setUp(self) -> None:
        root = Path(__file__).resolve().parents[4]
        for entry in (str(root / "src"), str(root)):
            if entry not in sys.path:
                sys.path.insert(0, entry)

        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from online_budget.root_task_mapping_authority import (
            RootTaskDescription,
            RootTaskMappingAuthority,
            root_task_commit_from_commitment,
            web_root_task_commitment,
        )

        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.db_path = Path(directory.name) / "authority.sqlite3"
        self.description = RootTaskDescription(
            root_task_ref="3f2b9c14-7d51-4a0e-9b62-1c8de5f40a71",
            op="Collaborate",
            target="ledger://acme/settlement",
            resource="acct-0001",
            role=None,
            requested_cost=100,
            arguments_digest="0f" * 32,
            created_at="2026-12-11T00:00:00Z",
        )
        self.commit = root_task_commit_from_commitment(
            web_root_task_commitment(self.description)
        )
        key = Ed25519PrivateKey.generate()
        self.key = key
        self.authority_class = RootTaskMappingAuthority
        self.authority = self._build()
        self.authority.issue(self.description, provenance="p6-d-2-r2:test")

    def _build(self):
        return self.authority_class(
            self.db_path,
            issuer_key_id="r2-test-issuer",
            signing_key=self.key,
            trusted_issuer_keys={"r2-test-issuer": self.key.public_key()},
        )

    def test_the_operation_captures_its_own_lookup(self) -> None:
        measurement = harness_module.authority_probe(
            self.authority, self.description.root_task_ref, self.commit
        )
        self.assertEqual(measurement.status, STATUS_OK)
        self.assertEqual(measurement.components_ns["lookup_calls"], 1)
        self.assertGreater(measurement.components_ns["t_authority_lookup"], 0)
        self.assertGreaterEqual(
            measurement.duration_ns, measurement.components_ns["t_authority_lookup"]
        )

    def test_a_delay_inside_the_real_lookup_is_captured(self) -> None:
        base = self.authority_class

        class SlowAuthority(base):
            def lookup(self, root_task_ref):
                time.sleep(0.08)
                return super().lookup(root_task_ref)

        slow = SlowAuthority(
            self.db_path,
            issuer_key_id="r2-test-issuer",
            signing_key=self.key,
            trusted_issuer_keys={"r2-test-issuer": self.key.public_key()},
        )
        measurement = harness_module.authority_probe(
            slow, self.description.root_task_ref, self.commit
        )
        self.assertEqual(measurement.status, STATUS_OK)
        self.assertEqual(measurement.components_ns["lookup_calls"], 1)
        self.assertGreaterEqual(measurement.components_ns["t_authority_lookup"], 70_000_000)
        self.assertGreaterEqual(
            measurement.duration_ns,
            measurement.components_ns["t_authority_lookup"],
            "the delayed lookup is inside verify_proof_pi2, so t_authority contains it",
        )

    def test_the_original_lookup_is_restored_after_success(self) -> None:
        harness_module.authority_probe(
            self.authority, self.description.root_task_ref, self.commit
        )
        self.assertNotIn("lookup", self.authority.__dict__)

    def test_a_mismatched_commit_still_restores_lookup(self) -> None:
        measurement = harness_module.authority_probe(
            self.authority, self.description.root_task_ref, "cd" * 32
        )
        self.assertEqual(measurement.status, STATUS_UNEXPECTED)
        self.assertEqual(measurement.components_ns["lookup_calls"], 1)
        self.assertNotIn("lookup", self.authority.__dict__)
        recovered = harness_module.authority_probe(
            self.authority, self.description.root_task_ref, self.commit
        )
        self.assertEqual(recovered.status, STATUS_OK)


class BindingProbeTests(unittest.TestCase):
    """D-05 compares each child with the manifest, not with the other child."""

    REQUESTS = {
        "child_a": {
            "authorization_request_id": "11111111-1111-4111-8111-111111111111",
            "value": 1,
        },
        "child_b": {
            "authorization_request_id": "22222222-2222-4222-8222-222222222222",
            "value": 2,
        },
    }

    def _production(self):
        from online_budget.collaboration_composition import (
            child_request_fingerprint,
            child_request_operation_id,
        )

        return child_request_operation_id, child_request_fingerprint

    def _binding(self, operation_ids, fingerprints):
        binding = type("Binding", (), {})()
        binding.child_operation_ids = tuple(operation_ids)
        binding.child_request_fingerprints = tuple(fingerprints)
        return type("Manifest", (), {"execution_binding": binding})()

    def _real_binding(self):
        operation_id, fingerprint = self._production()
        return (
            [operation_id(self.REQUESTS[child]) for child in ("child_a", "child_b")],
            [fingerprint(self.REQUESTS[child]) for child in ("child_a", "child_b")],
        )

    def test_a_matching_binding_is_ok(self) -> None:
        operations, fingerprints = self._real_binding()
        measurement = harness_module.binding_probe(
            self._binding(operations, fingerprints), self.REQUESTS
        )
        self.assertEqual(measurement.status, STATUS_OK)
        self.assertGreater(measurement.duration_ns, 0)
        self.assertIn("t_binding_compare", measurement.components_ns)

    def test_a_child_a_operation_id_mismatch_is_rejected(self) -> None:
        operations, fingerprints = self._real_binding()
        operations[0] = "33333333-3333-4333-8333-333333333333"
        measurement = harness_module.binding_probe(
            self._binding(operations, fingerprints), self.REQUESTS
        )
        self.assertEqual(measurement.status, STATUS_UNEXPECTED)
        self.assertIn("child_a operation id", measurement.outcome)

    def test_a_child_b_fingerprint_mismatch_is_rejected(self) -> None:
        operations, fingerprints = self._real_binding()
        fingerprints[1] = "0" * 64
        measurement = harness_module.binding_probe(
            self._binding(operations, fingerprints), self.REQUESTS
        )
        self.assertEqual(measurement.status, STATUS_UNEXPECTED)
        self.assertIn("child_b fingerprint", measurement.outcome)

    def test_children_that_differ_but_do_not_match_the_manifest_are_rejected(self) -> None:
        operations, fingerprints = self._real_binding()
        self.assertNotEqual(operations[0], operations[1])
        self.assertNotEqual(fingerprints[0], fingerprints[1])
        swapped = self._binding(
            [operations[1], operations[0]], [fingerprints[1], fingerprints[0]]
        )
        measurement = harness_module.binding_probe(swapped, self.REQUESTS)
        self.assertEqual(
            measurement.status,
            STATUS_UNEXPECTED,
            "distinct children are not the same as children bound to the manifest",
        )
        self.assertIn("child_a", measurement.outcome)


class RealProductionWiringTests(unittest.TestCase):
    """Wires D-01…D-07 to the real components, then measures each one.

    Skipped with an explicit BLOCKED reason when the real fixture, the provisioning
    directory or the Rust CLI binary is unavailable. Nothing here is mocked.
    """

    ENV = ("P6_D_FIXTURE_DIR", "P6_D_PROVISION_DIR", "WEB_PROOF_CLI_EXECUTABLE")

    @classmethod
    def setUpClass(cls) -> None:
        missing = [name for name in cls.ENV if not os.environ.get(name)]
        if missing:
            raise unittest.SkipTest(f"BLOCKED: real environment unavailable: {missing}")
        root = Path(__file__).resolve().parents[4]
        for entry in (str(root / "src"), str(root)):
            if entry not in sys.path:
                sys.path.insert(0, entry)
        cls.fixture_dir = Path(os.environ["P6_D_FIXTURE_DIR"])
        cls.provision_dir = Path(os.environ["P6_D_PROVISION_DIR"])
        cls.executable = Path(os.environ["WEB_PROOF_CLI_EXECUTABLE"])
        cls.wiring = harness_module.build_production_wiring(
            cls.fixture_dir, cls.provision_dir, cls.executable
        )
        cls.probes = cls.wiring.probes

    def _measure(self, experiment: str):
        with tempfile.TemporaryDirectory() as tmp:
            harness = build_harness(Path(tmp))
            return harness.run_experiment(experiment, self.probes[experiment])

    def test_all_seven_experiments_are_wired(self) -> None:
        self.assertEqual(
            sorted(self.probes), ["D-01", "D-02", "D-03", "D-04", "D-05", "D-06", "D-07"]
        )

    def test_d01_real_three_proof_group_is_valid(self) -> None:
        measurement = self._measure("D-01")
        self.assertEqual(measurement.status, STATUS_OK)
        self.assertEqual(measurement.outcome, "VALID")
        self.assertEqual(measurement.cli_invocations, 1)
        self.assertEqual(measurement.proofs_verified, 3)

    def test_d02_real_six_proof_groups_are_valid(self) -> None:
        measurement = self._measure("D-02")
        self.assertEqual(measurement.status, STATUS_OK)
        self.assertEqual(measurement.outcome, "VALID")
        self.assertEqual(measurement.cli_invocations, 2)
        self.assertEqual(measurement.proofs_verified, 6)

    def test_d03_manifest_signature_verifies_against_the_pinned_key(self) -> None:
        measurement = self._measure("D-03")
        self.assertEqual(measurement.status, STATUS_OK)
        self.assertEqual(measurement.outcome, "OK")
        self.assertFalse(measurement.spawn_observed)

    def test_d03_rejects_a_tampered_signature(self) -> None:
        signature = self.wiring.manifest_signature
        flipped = ("1" if signature[-1] == "0" else "0")
        measurement = harness_module.manifest_probe(
            self.wiring.verifier, self.wiring.manifest_wire, signature[:-1] + flipped
        )
        self.assertEqual(measurement.status, STATUS_UNEXPECTED)
        self.assertIn("MANIFEST_SIGNATURE", measurement.outcome)

    def test_d03_rejects_a_malformed_manifest(self) -> None:
        wire = json.loads(json.dumps(self.wiring.manifest_wire))
        wire.pop("participants")
        measurement = harness_module.manifest_probe(
            self.wiring.verifier, wire, self.wiring.manifest_signature
        )
        self.assertEqual(measurement.status, STATUS_UNEXPECTED)
        self.assertIn("MANIFEST_MALFORMED", measurement.outcome)

    def test_d03_rejects_an_expired_manifest(self) -> None:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from online_budget.collaboration_composition import (
            manifest_signed_bytes,
            parse_manifest,
        )

        wire = json.loads(json.dumps(self.wiring.manifest_wire))
        now = int(time.time())
        wire["not_before"] = now - 7200
        wire["expires_at"] = now - 3600
        key_hex = self.wiring.environment.signer_key_path().read_text(encoding="utf-8").strip()
        key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(key_hex))
        signature = key.sign(manifest_signed_bytes(parse_manifest(wire))).hex()
        measurement = harness_module.manifest_probe(self.wiring.verifier, wire, signature)
        self.assertEqual(measurement.status, STATUS_UNEXPECTED)
        self.assertIn("MANIFEST_OUTSIDE_VALIDITY_WINDOW", measurement.outcome)

    def test_d04_authority_accepts_the_real_mapping(self) -> None:
        measurement = self._measure("D-04")
        self.assertEqual(measurement.status, STATUS_OK)

    def test_d04_records_the_nested_lookup(self) -> None:
        measurement = self._measure("D-04")
        self.assertGreater(measurement.duration_ns, 0)
        self.assertIn("t_authority_lookup", measurement.components_ns)
        self.assertGreater(measurement.components_ns["t_authority_lookup"], 0)
        self.assertEqual(
            measurement.components_ns["lookup_calls"],
            1,
            "verify_proof_pi2 performs exactly one lookup and no extra query is issued",
        )

    def test_d05_binding_matches_the_signed_manifest(self) -> None:
        measurement = self._measure("D-05")
        self.assertEqual(measurement.status, STATUS_OK)
        self.assertEqual(measurement.outcome, "OK")

    def test_d05_rejects_a_manifest_binding_that_does_not_match(self) -> None:
        tampered = replace(
            self.wiring.manifest,
            execution_binding=replace(
                self.wiring.manifest.execution_binding,
                child_request_fingerprints=(
                    "0" * 64,
                    self.wiring.manifest.execution_binding.child_request_fingerprints[1],
                ),
            ),
        )
        measurement = harness_module.binding_probe(tampered, self.wiring.requests)
        self.assertEqual(measurement.status, STATUS_UNEXPECTED)
        self.assertIn("child_a fingerprint", measurement.outcome)

    def test_d06_real_composition_is_accepted(self) -> None:
        measurement = self._measure("D-06")
        self.assertEqual(measurement.status, STATUS_OK)
        self.assertEqual(measurement.outcome, "ACCEPT")

    def test_d07_real_cli_returns_wire_error(self) -> None:
        measurement = self._measure("D-07")
        self.assertEqual(measurement.status, STATUS_OK)
        self.assertEqual(measurement.outcome, "WIRE_ERROR")
        self.assertTrue(measurement.spawn_observed)

    def test_provisioning_document_records_what_was_measured(self) -> None:
        document = json.loads(
            (self.provision_dir / "provision.json").read_text(encoding="utf-8")
        )
        import provision as provision_module

        expected = fixture_module.fixture_digest(self.fixture_dir)
        self.assertEqual(document["fixture_digest"], expected)
        self.assertEqual(document["signer_key_id"], provision_module.SIGNER_KEY_ID)
        self.assertEqual(document["issuer_key_id"], provision_module.ISSUER_KEY_ID)
        self.assertNotEqual(
            document["request_ids"]["child_a"], document["request_ids"]["child_b"]
        )
        self.assertEqual(
            document["root_task_commit"],
            document["manifest"]["root_task_commit"],
        )

    def test_repository_contains_no_benchmark_result(self) -> None:
        root = Path(__file__).resolve().parents[4]
        raw = root / "research" / "p6" / "benchmarks" / "raw"
        self.assertFalse(raw.exists(), "raw timing data must not be committed")


class RealCliDiagnosticTests(unittest.TestCase):
    """D-07 against the real Rust CLI. Skipped, not faked, when unavailable."""

    ENV = (
        "WEB_PROOF_CLI_EXECUTABLE",
        "WEB_PROOF_CLI_CONFIG_DIR_A",
        "WEB_PROOF_CLI_STATE_DIR_A",
        "WEB_PROOF_CLI_SIGNER_PUBKEY_HEX",
        "P6_C_2_2_BUNDLE_A",
    )

    def setUp(self) -> None:
        missing = [name for name in self.ENV if not os.environ.get(name)]
        if missing:
            raise unittest.SkipTest(f"BLOCKED: real CLI fixture unavailable: {missing}")
        root = Path(__file__).resolve().parents[4]
        src = root / "src"
        for entry in (str(src), str(root)):
            if entry not in sys.path:
                sys.path.insert(0, entry)
        from web.proof_cli import ProofCliConfig, ProofCliRunner

        state = Path(tempfile.mkdtemp()) / "state"
        import shutil

        shutil.copytree(os.environ["WEB_PROOF_CLI_STATE_DIR_A"], state)
        self.runner = ProofCliRunner(
            ProofCliConfig(
                executable=Path(os.environ["WEB_PROOF_CLI_EXECUTABLE"]),
                config_dir=Path(os.environ["WEB_PROOF_CLI_CONFIG_DIR_A"]),
                state_dir=state,
                signer_public_key_hex=os.environ["WEB_PROOF_CLI_SIGNER_PUBKEY_HEX"],
            )
        )

    def test_real_cli_rejects_a_wire_invalid_object_after_spawning(self) -> None:
        payload = json.dumps({"not": "a valid proof bundle"}).encode("utf-8")
        measurement = wire_error_probe(self.runner, payload, "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d")
        self.assertTrue(measurement.spawn_observed)
        self.assertEqual(measurement.outcome, "WIRE_ERROR")
        # The same probe must be rejected by the validated entry point too.
        with tempfile.TemporaryDirectory() as tmp:
            harness = build_harness(Path(tmp))
            validated = harness.run_experiment(
                "D-07",
                lambda: wire_error_probe(
                    self.runner,
                    payload,
                    "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d",
                ),
            )
            self.assertEqual(validated.status, STATUS_OK)

    def test_real_cli_python_side_rejection_never_spawns(self) -> None:
        measurement = wire_error_probe(self.runner, b"{", "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d")
        self.assertEqual(measurement.status, STATUS_HARNESS_ERROR)
        self.assertFalse(measurement.spawn_observed)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
