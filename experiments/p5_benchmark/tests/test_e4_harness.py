from __future__ import annotations

import csv
import hashlib
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

HARNESS = Path(__file__).resolve().parents[1] / "harness"
sys.path.insert(0, str(HARNESS))

import e4_support
import statistics
import validate_results


def _write_csv(path: Path, rows: list[dict], fieldnames: list[str]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def _summarize(values: list[float]) -> dict:
    return statistics.summarize(values) if values else {"n": 0}


def build_e4_run(run_dir: Path, c: int = 2, ops: int = 2) -> None:
    """Synthetic but schema-complete E4 run used only by validation tests."""
    db_dir = run_dir / "db"
    db_dir.mkdir(parents=True)
    executions = db_dir / "executions.db"
    connection = sqlite3.connect(executions)
    connection.executescript(
        """
        CREATE TABLE p252_executions (
            operation_id TEXT PRIMARY KEY,
            nullifier TEXT NOT NULL UNIQUE,
            tool_id INTEGER NOT NULL,
            schema_id INTEGER NOT NULL,
            invocation_commit TEXT NOT NULL,
            proof_digest TEXT NOT NULL,
            admitted_at INTEGER NOT NULL,
            state TEXT NOT NULL,
            failure_code TEXT
        );
        CREATE TABLE p252_budget_state (
            delegation_commit TEXT PRIMARY KEY,
            quota INTEGER NOT NULL,
            consumed INTEGER NOT NULL,
            updated_at INTEGER NOT NULL
        );
        """
    )
    connection.commit()
    connection.close()
    workers_dir = run_dir / "workers"
    workers_dir.mkdir()
    batch_dir = run_dir / "artifacts" / "batch"
    batch_dir.mkdir(parents=True)
    (batch_dir / "verification_key.bin").write_bytes(b"vk")
    (batch_dir / "manifest.json").write_text(
        json.dumps({"generator_version": "p5-b-e4-v1", "count": c * ops, "quota": 1000, "cost": 5}),
        encoding="utf-8",
    )
    (run_dir / "plan.json").write_text(json.dumps({"c": c}), encoding="utf-8")

    total = c * ops
    base_epoch = 1_000_000_000_000_000_000
    rows: list[dict] = []
    for process_index in range(c):
        subset = []
        for slot in range(ops):
            index = process_index * ops + slot
            start = base_epoch + index * 1_000_000
            row = {
                "c": str(c),
                "run_id": "synthetic",
                "run_index": "1",
                "process_index": str(process_index),
                "pid": str(1000 + process_index),
                "op_index": str(index),
                "op_slot": str(slot),
                "operation_id": f"{index:032x}",
                "category": "success",
                "accepted": "true",
                "elapsed_us": f"{1000.0 + index:.3f}",
                "start_epoch_ns": str(start),
                "end_epoch_ns": str(start + 1_000_000),
                "verify_us": f"{500.0 + index:.3f}",
                "reserve_us": f"{300.0 + index:.3f}",
                "complete_us": f"{150.0 + index:.3f}",
                "wal_peak_bytes": str(4096 + index),
                "lock_domain": "",
                "error_code": "",
                "error_message": "",
            }
            subset.append(row)
            rows.append(row)
        _write_csv(workers_dir / f"worker_{process_index}.csv", subset, e4_support.E4_COLUMNS)
    _write_csv(run_dir / "raw_e4.csv", rows, e4_support.E4_COLUMNS)

    starts = [int(row["start_epoch_ns"]) for row in rows]
    ends = [int(row["end_epoch_ns"]) for row in rows]
    window = (max(ends) - min(starts)) / 1e9
    samples = [{"epoch_ns": str(starts[0]), "wal_bytes": "4096"}, {"epoch_ns": str(ends[-1]), "wal_bytes": "8192"}]
    _write_csv(run_dir / "wal_samples.csv", samples, ["epoch_ns", "wal_bytes"])

    connection = sqlite3.connect(executions)
    for row in rows:
        connection.execute(
            "INSERT INTO p252_executions VALUES (?, ?, 7, 9, '1', ?, 0, 'SUCCEEDED', NULL)",
            (row["operation_id"], row["op_index"], "sha256:" + "0" * 64),
        )
    connection.execute("INSERT INTO p252_budget_state VALUES ('1', 1000, ?, 0)", (5 * total,))
    connection.commit()
    connection.close()

    summary = {
        "run_id": "synthetic",
        "c": c,
        "run_index": 1,
        "ops_per_process": ops,
        "total_operations": total,
        "counts": {
            "total": total,
            **{category: (total if category == "success" else 0) for category in e4_support.E4_CATEGORIES},
            "lock_error_flagged": 0,
            "lock_domain_counts": {"executions": 0, "clock_store": 0, "unknown": 0},
        },
        "metrics": {
            metric: _summarize([float(row[field]) for row in rows])
            for metric, field in validate_results.E4_METRIC_FIELDS.items()
        },
        "metrics_success": {
            metric: _summarize([float(row[field]) for row in rows])
            for metric, field in validate_results.E4_METRIC_FIELDS.items()
        },
        "timing": {
            "first_start_epoch_ns": min(starts),
            "last_end_epoch_ns": max(ends),
            "active_window_s": round(window, 6),
            "parent_go_epoch_ns": min(starts),
            "parent_end_epoch_ns": max(ends),
            "parent_wall_s": round(window, 6),
            "start_skew_ms": 0.0,
        },
        "throughput": {
            "ops_per_second_active_window": round(total / window, 3),
            "ops_per_second_parent_wall": round(total / window, 3),
        },
        "per_process": [
            {
                "process_index": process_index,
                "pid": 1000 + process_index,
                "operations": ops,
                "success": ops,
                "first_start_epoch_ns": starts[process_index * ops],
                "last_end_epoch_ns": ends[process_index * ops + ops - 1],
                "active_window_s": round((ends[process_index * ops + ops - 1] - starts[process_index * ops]) / 1e9, 6),
                "ops_per_second": round(ops / ((ends[process_index * ops + ops - 1] - starts[process_index * ops]) / 1e9), 3),
            }
            for process_index in range(c)
        ],
        "database": {
            "db_bytes_before_run": 0,
            "db_dir_bytes_before_run": 0,
            "db_bytes_run_end": executions.stat().st_size,
            "db_dir_bytes_run_end": executions.stat().st_size,
            "wal_bytes_before_run": 0,
            "wal_bytes_run_end": 0,
            "wal_peak_bytes_max": max(int(row["wal_peak_bytes"]) for row in rows),
            "wal_sampler_peak_bytes": 8192,
            "wal_samples": len(samples),
            "db_files_run_end": ["executions.db"],
        },
        "batch": {"quota": 1000, "cost": 5, "count": total, "tag_offset": 0, "verification_key_sha256": "0" * 64},
        "state_consistency": {
            "execution_rows": total,
            "state_counts": {"IN_PROGRESS": 0, "SUCCEEDED": total, "FAILED": 0},
            "distinct_operation_ids": total,
            "distinct_nullifiers": total,
            "budget_rows": 1,
            "budget_consumed_total": 5 * total,
            "budget_quota_min": 1000,
            "budget_quota_max": 1000,
            "expected_consumed": 5 * total,
            "consistent": True,
        },
        "worker_exit_codes": {str(process_index): 0 for process_index in range(c)},
    }
    (run_dir / "summary.json").write_text(json.dumps(summary), encoding="utf-8")
    (run_dir / "env.yaml").write_text('cpu: "synthetic"\n', encoding="utf-8")
    manifest = {
        "git_sha": "0" * 40,
        "branch": "synthetic",
        "generated_at_utc": "2026-12-11T00:00:00+00:00",
        "experiment": "E4_CONCURRENCY",
        "measured": {"operations": total, "processes": c},
        "deviations": ["synthetic"],
        "c": c,
        "run_index": 1,
        "ops_per_process": ops,
        "total_operations": total,
        "harness_source_sha256": {"harness/run_e4.py": "0" * 64},
        "verification_key_sha256": "0" * 64,
        "batch_manifest_sha256": "0" * 64,
        "process_model": "spawn (independent OS processes); no thread simulation",
        "key_derivation": "sha256(label)",
        "worker_exit_codes": {str(process_index): 0 for process_index in range(c)},
    }
    (run_dir / "run_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    lines = []
    for path in sorted(run_dir.rglob("*")):
        if path.is_file() and path.name != "SHA256SUMS.txt":
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            lines.append(f"{digest}  {path.relative_to(run_dir).as_posix()}")
    (run_dir / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


class E4SchemaTests(unittest.TestCase):
    def test_constants_match_support_module(self) -> None:
        self.assertEqual(validate_results.E4_COLUMNS, e4_support.E4_COLUMNS)
        self.assertEqual(validate_results.E4_CATEGORIES, e4_support.E4_CATEGORIES)
        self.assertEqual(validate_results.E4_METRIC_FIELDS["T_e2e_inc"], "elapsed_us")

    def test_synthetic_run_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp)
            build_e4_run(run_dir)
            self.assertEqual(validate_results.validate_run(run_dir), [])

    def test_row_count_checked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp)
            build_e4_run(run_dir)
            raw = run_dir / "raw_e4.csv"
            lines = raw.read_text(encoding="utf-8").splitlines()
            raw.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8", newline="\n")
            errors = validate_results.validate_run(run_dir)
            self.assertTrue(any("raw_e4.csv has" in error for error in errors))

    def test_duplicate_operation_id_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp)
            build_e4_run(run_dir)
            rows = validate_results.read_rows(run_dir / "raw_e4.csv")
            rows[1]["operation_id"] = rows[0]["operation_id"]
            man = json.loads((run_dir / "run_manifest.json").read_text(encoding="utf-8"))
            errors = validate_results.validate_e4_rows(rows, man)
            self.assertTrue(any("duplicate operation_id" in error for error in errors))

    def test_unknown_category_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp)
            build_e4_run(run_dir)
            rows = validate_results.read_rows(run_dir / "raw_e4.csv")
            rows[0]["category"] = "system_error"
            man = json.loads((run_dir / "run_manifest.json").read_text(encoding="utf-8"))
            errors = validate_results.validate_e4_rows(rows, man)
            self.assertTrue(any("unknown category" in error for error in errors))

    def test_success_must_be_accepted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp)
            build_e4_run(run_dir)
            rows = validate_results.read_rows(run_dir / "raw_e4.csv")
            rows[0]["accepted"] = "false"
            man = json.loads((run_dir / "run_manifest.json").read_text(encoding="utf-8"))
            errors = validate_results.validate_e4_rows(rows, man)
            self.assertTrue(any("accepted=false" in error for error in errors))

    def test_nonzero_worker_exit_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp)
            build_e4_run(run_dir)
            manifest_path = run_dir / "run_manifest.json"
            man = json.loads(manifest_path.read_text(encoding="utf-8"))
            man["worker_exit_codes"]["1"] = 3
            manifest_path.write_text(json.dumps(man), encoding="utf-8")
            errors = validate_results.validate_e4_run(run_dir, man, [])
            self.assertTrue(any("worker 1 exited with 3" in error for error in errors))

    def test_summary_percentile_tamper_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp)
            build_e4_run(run_dir)
            summary_path = run_dir / "summary.json"
            summary = json.loads(summary_path.read_text(encoding="utf-8"))
            summary["metrics"]["T_e2e_inc"]["p50_us"] = 1.0
            summary_path.write_text(json.dumps(summary), encoding="utf-8")
            errors = validate_results.validate_run(run_dir)
            self.assertTrue(any("T_e2e_inc.p50_us" in error for error in errors))

    def test_db_size_tamper_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp)
            build_e4_run(run_dir)
            summary_path = run_dir / "summary.json"
            summary = json.loads(summary_path.read_text(encoding="utf-8"))
            summary["database"]["db_bytes_run_end"] = 1
            summary_path.write_text(json.dumps(summary), encoding="utf-8")
            errors = validate_results.validate_run(run_dir)
            self.assertTrue(any("db_bytes_run_end" in error for error in errors))


class E4ClassificationTests(unittest.TestCase):
    def test_success_path_has_no_category_helper(self) -> None:
        counts = e4_support.category_counts([{"category": "success", "lock_domain": ""}])
        self.assertEqual(counts["success"], 1)
        self.assertEqual(counts["unexpected_failure"], 0)

    def test_lock_error_is_busy_category(self) -> None:
        outcome = e4_support.classify_failure(
            "EXECUTION_STATE_FAILURE", "reserve failed: database is locked", 10_000.0
        )
        self.assertEqual(outcome["category"], "sqlite_busy_lock")
        self.assertEqual(outcome["lock_domain"], "executions")

    def test_busy_timeout_budget_is_timeout(self) -> None:
        outcome = e4_support.classify_failure(
            "EXECUTION_STATE_FAILURE", "cannot start transaction: database is locked", 5_200_000.0
        )
        self.assertEqual(outcome["category"], "timeout")

    def test_clock_store_lock_is_attributed_separately(self) -> None:
        outcome = e4_support.classify_failure("CLOCK_STORE_CORRUPT", "clock state write failed: database is locked", 1_000.0)
        self.assertEqual(outcome["category"], "sqlite_busy_lock")
        self.assertEqual(outcome["lock_domain"], "clock_store")

    def test_plain_failure_is_unexpected(self) -> None:
        outcome = e4_support.classify_failure("ADMISSION_REJECTED", "admission rejected: PUBLIC_INPUT_MISMATCH", 500.0)
        self.assertEqual(outcome["category"], "unexpected_failure")
        self.assertEqual(outcome["lock_domain"], "")

    def test_no_expected_reject_codes_in_main_runs(self) -> None:
        self.assertEqual(e4_support.E4_EXPECTED_REJECT_CODES, ())


if __name__ == "__main__":
    unittest.main()
