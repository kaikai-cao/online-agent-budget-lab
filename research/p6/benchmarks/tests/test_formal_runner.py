"""Tests for the P6-D-3 formal runner.

These tests exercise the scheduling, refusal and rendering logic only. No proof is
generated, no CLI is spawned, and no formal data is produced: the experiment itself
runs outside the repository.
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

BENCH = Path(__file__).resolve().parents[1]
if str(BENCH) not in sys.path:
    sys.path.insert(0, str(BENCH))

import run_formal as formal  # noqa: E402
from harness import Harness, Measurement, RecordWriter  # noqa: E402


def _harness(tmp: Path) -> Harness:
    return Harness(
        run_id="test-run",
        fixture_id="fixture-test",
        fixture_sha256="0" * 64,
        harness_sha="1" * 40,
        host={"os": "test"},
        writer=RecordWriter(tmp / "raw.jsonl"),
        clock=lambda: 0,
    )


def _record(experiment: str, iteration: int, duration_ns: int, **overrides) -> dict:
    record = {
        "experiment": experiment,
        "iteration": iteration,
        "mode": "warm_process",
        "warmup": False,
        "status": "ok",
        "outcome": "OK",
        "duration_ns": duration_ns,
        "components_ns": {},
        "cli_invocations": 0,
        "proofs_verified": 0,
        "spawn_observed": False,
        "pair_id": None,
        "pair_scope": None,
    }
    record.update(overrides)
    return record


def _series_probe(experiment: str):
    """A probe that satisfies the matrix expectation for `experiment`."""

    def probe() -> Measurement:
        if experiment == "D-07":
            return Measurement(
                duration_ns=1_000,
                outcome="WIRE_ERROR",
                cli_invocations=1,
                spawn_observed=True,
            )
        return Measurement(duration_ns=1_000, outcome="OK")

    return probe


class ArgumentTests(unittest.TestCase):
    def test_protocol_defaults(self) -> None:
        args = formal.build_parser().parse_args([])
        self.assertEqual(args.counted, 100)
        self.assertEqual(args.warmup, 5)
        self.assertEqual(args.mode, "run")

    def test_report_mode_requires_paths(self) -> None:
        with self.assertRaises(SystemExit):
            formal.main(["--mode", "report"])

    def test_run_mode_requires_inputs(self) -> None:
        with self.assertRaises(SystemExit):
            formal.main(["--mode", "run"])


class RefusalTests(unittest.TestCase):
    def _namespace(self, tmp: Path, **overrides):
        values = {
            "fixture": str(tmp / "fixture"),
            "fixture_sha256": None,
            "provision": str(tmp / "provision"),
            "cli_executable": str(tmp / "cli.exe"),
            "raw_dir": str(tmp / "raw"),
            "run_id": "run-1",
            "counted": 100,
            "warmup": 5,
            "background_load": "not recorded",
            "force": False,
            "results": None,
            "report": None,
            "seed": 0,
            "mode": "run",
        }
        values.update(overrides)
        return type("Args", (), values)()

    def test_below_minimum_sample_size_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            args = self._namespace(Path(tmp), counted=5)
            with self.assertRaises(formal.FormalRunError) as raised:
                formal.run_formal(args)
            self.assertIn("protocol minimum", str(raised.exception))

    def test_existing_raw_files_are_not_overwritten(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("fixture", "provision"):
                (root / name).mkdir()
            (root / "cli.exe").write_bytes(b"stub")
            raw = root / "raw"
            raw.mkdir()
            (raw / formal.SERIES_FILE).write_text("{}\n", encoding="utf-8")
            with self.assertRaises(formal.FormalRunError) as raised:
                formal.run_formal(self._namespace(root))
            self.assertIn("--force", str(raised.exception))

    def test_digest_mismatch_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("fixture", "provision"):
                (root / name).mkdir()
            (root / "cli.exe").write_bytes(b"stub")
            with self.assertRaises(formal.FormalRunError) as raised:
                formal.run_formal(
                    self._namespace(root, fixture_sha256="f" * 64)
                )
            self.assertIn("digest mismatch", str(raised.exception))


class SeriesTests(unittest.TestCase):
    def test_series_writes_every_iteration(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            harness = _harness(root)
            plan = formal.run_series(
                harness,
                "D-03",
                lambda: Measurement(duration_ns=1_000, outcome="OK"),
                counted=4,
                warmup=2,
            )
            records = formal._read_records(root / "raw.jsonl")
            self.assertEqual(len(records), 7)
            self.assertEqual(records[0]["mode"], "first_call")
            self.assertEqual(records[1]["warmup"], True)
            self.assertEqual(records[3]["warmup"], False)
            self.assertTrue(all(record["pair_id"] is None for record in records))
            self.assertTrue(all(record["pair_scope"] is None for record in records))
            self.assertEqual(plan["counted"], 4)
            self.assertEqual(plan["failed_counted"], 0)

    def test_a_failed_attempt_is_written_not_dropped(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            harness = _harness(root)
            plan = formal.run_series(
                harness,
                "D-03",
                lambda: Measurement(
                    duration_ns=1, status="harness_error", outcome="broken"
                ),
                counted=3,
                warmup=1,
            )
            records = formal._read_records(root / "raw.jsonl")
            self.assertEqual(len(records), 5)
            self.assertEqual(
                [record["status"] for record in records],
                ["harness_error"] * 5,
                "a failed series is preserved as evidence, never silently rerun",
            )
            self.assertEqual(plan["harness_errors"], 3)
            self.assertEqual(plan["failed_counted"], 3)


class InterruptTests(unittest.TestCase):
    """An interrupt must leave the finished attempts on disk and stop the run."""

    def _interrupting(self, after: int):
        calls = {"n": 0}

        def probe():
            calls["n"] += 1
            if calls["n"] > after:
                raise KeyboardInterrupt
            return Measurement(duration_ns=1_000, outcome="OK")

        return probe

    def test_an_interrupted_block_keeps_rows_and_drops_pairing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            harness = _harness(root)
            calls = {"n": 0}

            def probe():
                calls["n"] += 1
                if calls["n"] > 7:
                    raise KeyboardInterrupt
                return Measurement(duration_ns=1_000, outcome="OK")

            plan = formal.run_block_durable(
                harness,
                formal.SCOPE_D01_D02,
                {"D-01": probe, "D-02": probe},
                counted=20,
                warmup=1,
            )
            records = formal._read_records(root / "raw.jsonl")
            self.assertTrue(plan["interrupted"])
            self.assertEqual(plan["pairing_used"], "independent")
            self.assertEqual(
                len(records),
                7,
                "the finished attempts stay on disk, including the partial iteration",
            )
            self.assertTrue(
                all(record["pair_scope"] is None for record in records),
                "a partial block must not look like a complete paired block",
            )
            self.assertTrue(all(record["pair_id"] is None for record in records))

    def test_an_interrupted_series_keeps_rows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            harness = _harness(root)
            plan = formal.run_series(
                harness,
                "D-03",
                self._interrupting(3),
                counted=20,
                warmup=1,
            )
            records = formal._read_records(root / "raw.jsonl")
            self.assertTrue(plan["interrupted"])
            self.assertEqual(len(records), 3)
            self.assertLess(plan["counted"], 20)

    def test_an_interrupt_makes_the_run_status_non_zero(self) -> None:
        self.assertEqual(formal.run_status({}, True), 2)
        self.assertEqual(formal.run_status({"D-03": {"harness_errors": 1}}, False), 2)
        self.assertEqual(formal.run_status({}, False), 0)


class SeriesIsolationTests(unittest.TestCase):
    """Four series share one file; each plan must count only its own records."""

    def test_each_plan_counts_only_its_own_series(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            harness = _harness(root)
            plans = {}
            for experiment in formal.SERIES_EXPERIMENTS:
                plans[experiment] = formal.run_series(
                    harness,
                    experiment,
                    _series_probe(experiment),
                    counted=3,
                    warmup=1,
                )
            for experiment in formal.SERIES_EXPERIMENTS:
                plan = plans[experiment]
                self.assertEqual(plan["experiment"], experiment)
                self.assertEqual(plan["iterations"], 5)
                self.assertEqual(plan["counted"], 3)
                self.assertEqual(plan["failed_counted"], 0)
            records = formal._read_records(root / "raw.jsonl")
            self.assertEqual(len(records), 5 * len(formal.SERIES_EXPERIMENTS))

    def test_an_interrupted_series_does_not_inherit_its_predecessor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            harness = _harness(root)
            formal.run_series(
                harness,
                "D-03",
                lambda: Measurement(duration_ns=1_000, outcome="OK"),
                counted=4,
                warmup=1,
            )
            calls = {"n": 0}

            def interrupt_after_three():
                calls["n"] += 1
                if calls["n"] > 3:
                    raise KeyboardInterrupt
                return Measurement(duration_ns=1_000, outcome="OK")

            plan = formal.run_series(
                harness,
                "D-04",
                interrupt_after_three,
                counted=4,
                warmup=1,
            )
            self.assertTrue(plan["interrupted"])
            self.assertEqual(
                plan["iterations"], 3, "only the interrupted series' own rows count"
            )
            self.assertEqual(plan["counted"], 1)
            self.assertEqual(plan["statuses"], {"ok": 1})


class SummaryTests(unittest.TestCase):
    def _results(self, root: Path) -> Path:
        raw = root / "raw"
        raw.mkdir(parents=True)
        rows = {
            "D01_D02.jsonl": [
                _record("D-01", i, 1_000_000) for i in range(1, 9)
            ]
            + [_record("D-02", i, 2_000_000) for i in range(1, 9)],
            "D06_D01.jsonl": [
                _record("D-01", i, 1_200_000) for i in range(1, 9)
            ]
            + [_record("D-06", i, 5_000_000) for i in range(1, 9)],
            formal.SERIES_FILE: [
                _record("D-03", i, 200_000) for i in range(1, 9)
            ]
            + [_record("D-04", i, 400_000) for i in range(1, 9)]
            + [_record("D-05", i, 100_000) for i in range(1, 9)]
            + [_record("D-07", i, 900_000) for i in range(1, 9)],
        }
        for name, records in rows.items():
            (raw / name).write_text(
                "\n".join(json.dumps(record) for record in records) + "\n",
                encoding="utf-8",
            )
        return root

    def test_component_sum_uses_only_the_measured_components(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            results = self._results(Path(tmp))
            summaries = formal.build_summaries(results)
            summary = summaries["benchmark_summary"]
            component = summary["measured_component_sum_ns"]
            self.assertEqual(
                component["total_ns"],
                summary["experiments"]["D-03"]["p50"]
                + 2 * summary["experiments"]["D-04"]["p50"]
                + summary["experiments"]["D-05"]["p50"],
            )
            self.assertNotIn("D-07", component["components_ns"])
            self.assertNotIn("t_authority_lookup", component["components_ns"])

    def test_per_block_summaries_keep_the_baselines_apart(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            results = self._results(Path(tmp))
            summaries = formal.build_summaries(results)
            self.assertEqual(summaries["block_D01_D02"]["experiments"]["D-01"]["p50"], 1_000_000)
            self.assertEqual(summaries["block_D06_D01"]["experiments"]["D-01"]["p50"], 1_200_000)


class EnvironmentTests(unittest.TestCase):
    def test_environment_records_the_binary_digest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cli = root / "cli.exe"
            cli.write_bytes(b"binary-content")
            environment = formal.collect_environment(
                run_id="run-1",
                repo=root,
                cli_executable=cli,
                fixture_dir=root,
                fixture_digest="a" * 64,
                background_load="idle",
                started_at="2026-12-12T00:00:00Z",
            )
            self.assertEqual(environment["release_build"]["sha256"], formal.sha256_file(cli))
            self.assertEqual(
                environment["runner_source"]["sha256"],
                formal.sha256_file(Path(formal.__file__).resolve()),
                "the executed runner source must identify itself",
            )
            for key in (
                "cpu",
                "ram_bytes",
                "os",
                "python_version",
                "sqlite_version",
                "power_mode",
                "harness_commit",
                "run_id",
            ):
                self.assertIn(key, environment)


class ReportTests(unittest.TestCase):
    def _artefacts(self, root: Path) -> Path:
        results = root / "results"
        (results / "raw").mkdir(parents=True)
        (results / "environment").mkdir()
        (results / "manifest").mkdir()
        (results / "summaries").mkdir()
        (results / "raw" / formal.SERIES_FILE).write_text("{}\n", encoding="utf-8")
        summary = {
            "experiments": {
                "D-03": {
                    "count": 3,
                    "mean": 1_000_000.0,
                    "std": 1_000.0,
                    "min": 900_000.0,
                    "max": 1_100_000.0,
                    "p50": 1_000_000.0,
                    "p95": 1_100_000.0,
                    "success_rate": 1.0,
                    "attempted": 3,
                    "succeeded": 3,
                    "excluded_records": 0,
                    "statuses": {"ok": 3},
                    "outlier_indices": [],
                    "sensitivity_excluding_outliers": {
                        "removed": 0,
                        "count": 3,
                        "mean": 1_000_000.0,
                        "std": 1_000.0,
                        "min": 900_000.0,
                        "max": 1_100_000.0,
                        "p50": 1_000_000.0,
                        "p95": 1_100_000.0,
                    },
                }
            },
            "pairing": {
                "D01_D02": {
                    "scope": "D01_D02",
                    "numerator": "D-02",
                    "denominator": "D-01",
                    "pairing_used": "paired",
                    "pair_count": 3,
                    "ratio": {"method": "paired", "point": 1.5, "ci": [1.3, 1.7], "resamples": 10},
                    "multiagent_extra_ns": {
                        "method": "paired",
                        "point": 500_000.0,
                        "ci": [400_000.0, 600_000.0],
                        "resamples": 10,
                    },
                },
                "D06_D01": {
                    "scope": "D06_D01",
                    "numerator": "D-06",
                    "denominator": "D-01",
                    "pairing_used": "independent",
                    "reason": "no complete iteration block",
                    "ratio": {"method": "independent", "point": None, "ci": None},
                    "multiagent_extra_ns": {"method": "independent", "point": None, "ci": None},
                },
            },
            "measured_component_sum_ns": {
                "components_ns": {"D-03": 1_000_000.0, "D-04": 2_000_000.0, "D-05": 500_000.0},
                "total_ns": 5_500_000.0,
                "authority_calls": 2,
            },
        }
        (results / "summaries" / "benchmark_summary.json").write_text(
            json.dumps(summary), encoding="utf-8"
        )
        (results / "summaries" / "block_D01_D02.json").write_text(
            json.dumps({"experiments": {"D-01": summary["experiments"]["D-03"]}}),
            encoding="utf-8",
        )
        (results / "environment" / "benchmark_environment.json").write_text(
            json.dumps(
                {
                    "run_id": "run-1",
                    "started_at": "2026-12-12T00:00:00Z",
                    "cpu": "test cpu",
                    "cpu_count": 8,
                    "ram_bytes": 8 * 1024**3,
                    "os": "test os",
                    "python_version": "3.x",
                    "rust_version": "rustc 1.0",
                    "sqlite_version": "3.x",
                    "power_mode": "balanced",
                    "background_load": "idle",
                    "harness_commit": "a" * 40,
                    "fixture_sha256": "b" * 64,
                    "release_build": {
                        "sha256": "c" * 64,
                        "path": "cli.exe",
                        "modified_at": "2026-12-12T00:00:00Z",
                    },
                }
            ),
            encoding="utf-8",
        )
        (results / "manifest" / "run_manifest.json").write_text(
            json.dumps(
                {
                    "plans": {
                        "D01_D02": {
                            "scope": "D01_D02",
                            "iterations": 6,
                            "counted_per_experiment": 4,
                            "statuses": {"ok": 8},
                            "pairing_used": "paired",
                        }
                    },
                    "counted_target": 4,
                    "warmup": 1,
                    "sample_scale": "minimum",
                }
            ),
            encoding="utf-8",
        )
        return results

    def test_report_values_come_from_the_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            results = self._artefacts(Path(tmp))
            summary = json.loads(
                (results / "summaries" / "benchmark_summary.json").read_text(encoding="utf-8")
            )
            text = formal.render_report(
                summary_path=results / "summaries" / "benchmark_summary.json",
                environment=json.loads(
                    (results / "environment" / "benchmark_environment.json").read_text(
                        encoding="utf-8"
                    )
                ),
                manifest=json.loads(
                    (results / "manifest" / "run_manifest.json").read_text(encoding="utf-8")
                ),
                results_dir=results,
                scope_summaries={
                    "D01_D02": json.loads(
                        (results / "summaries" / "block_D01_D02.json").read_text(
                            encoding="utf-8"
                        )
                    )
                },
            )
            self.assertIn(formal._us(summary["experiments"]["D-03"]["p50"]), text)
            self.assertIn("1.5000", text)
            self.assertIn(formal._us(summary["measured_component_sum_ns"]["total_ns"]), text)
            self.assertIn("不在", text)
            self.assertIn("D-07", text)
            self.assertIn("t_authority_lookup", text)

    def test_report_mode_writes_the_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            results = self._artefacts(Path(tmp))
            destination = Path(tmp) / "REPORT.md"
            status = formal.main(
                [
                    "--mode",
                    "report",
                    "--results",
                    str(results),
                    "--report",
                    str(destination),
                ]
            )
            self.assertEqual(status, 0)
            self.assertTrue(destination.is_file())
            self.assertIn("P6-D-3", destination.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
