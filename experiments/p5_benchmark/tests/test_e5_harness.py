from __future__ import annotations

import hashlib
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

HARNESS = Path(__file__).resolve().parents[1] / "harness"
sys.path.insert(0, str(HARNESS))

import e5_support
import validate_e5
from online_budget.p252_dispatch import P252ToolRegistry, P252ToolRuntime


class E5StoreTests(unittest.TestCase):
    def test_null_store_satisfies_runtime_type_check(self) -> None:
        store = e5_support.NullExecutionStore()
        runtime = P252ToolRuntime(P252ToolRegistry([]), store)
        self.assertIsInstance(runtime, P252ToolRuntime)
        self.assertEqual(store.counters()["reserve_calls"], 0)

    def test_null_store_never_creates_database(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "executions.db"
            store = e5_support.NullExecutionStore()
            store.reserve(
                operation_id="0" * 32,
                nullifier=1,
                tool_id=7,
                schema_id=9,
                invocation_commit=2,
                proof_digest="sha256:" + "0" * 64,
                admitted_at=3,
                delegation_commit=4,
                cost=9,
                quota=1000,
            )
            store.complete("0" * 32, final_state="SUCCEEDED")
            self.assertFalse(db.exists())
            self.assertEqual(store.counters()["reserve_calls"], 1)
            self.assertEqual(store.counters()["complete_calls"], 1)

    def test_null_store_rejects_duplicate_nullifier(self) -> None:
        store = e5_support.NullExecutionStore()
        kwargs = dict(
            tool_id=7, schema_id=9, invocation_commit=2,
            proof_digest="sha256:" + "0" * 64, admitted_at=3,
            delegation_commit=4, cost=9, quota=1000,
        )
        store.reserve(operation_id="1" * 32, nullifier=11, **kwargs)
        with self.assertRaises(ValueError):
            store.reserve(operation_id="2" * 32, nullifier=11, **kwargs)

    def test_timing_store_uses_try_finally_on_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = e5_support.TimingExecutionStore(Path(tmp) / "executions.db")
            with self.assertRaises(Exception):
                store.reserve(
                    operation_id="bad",
                    nullifier=1,
                    tool_id=7,
                    schema_id=9,
                    invocation_commit=2,
                    proof_digest="sha256:" + "0" * 64,
                    admitted_at=3,
                    delegation_commit=4,
                    cost=9,
                    quota=1000,
                )
            self.assertEqual(len(store.timings["reserve_excl"]), 1)


class E5ConfigTests(unittest.TestCase):
    def test_arm_orders_rotate(self) -> None:
        self.assertEqual(e5_support.E5_ARM_ORDER[1], ("A0", "A1", "A2"))
        self.assertEqual(e5_support.E5_ARM_ORDER[2], ("A1", "A2", "A0"))
        self.assertEqual(e5_support.E5_ARM_ORDER[3], ("A2", "A0", "A1"))

    def test_budget_math_matches_frozen_config(self) -> None:
        self.assertEqual(e5_support.E5_BATCH_COUNT, e5_support.E5_WARMUP + e5_support.E5_SAMPLES)
        self.assertLessEqual(e5_support.E5_BATCH_COUNT * e5_support.E5_COST, e5_support.E5_QUOTA)
        self.assertEqual(e5_support.E5_MATCHED_RUNS * 3 * e5_support.E5_SAMPLES, 900)

    def test_batch_proof_hash_mismatch_fails_closed(self) -> None:
        operation = {"index": 0, "operation_id": "0" * 32, "operation_tag": "0x0", "proof_sha256": "0" * 64}
        with self.assertRaises(RuntimeError):
            e5_support.verify_key(operation, b"proof", tuple(str(i) for i in range(9)))


class E5ValidationTests(unittest.TestCase):
    def test_manifest_requires_matched_arms(self) -> None:
        manifest = {
            "experiment": "E5_STORAGE", "run_index": 1, "arm_order": ["A0", "A1", "A2"],
            "warmup": e5_support.E5_WARMUP, "samples_per_arm": e5_support.E5_SAMPLES,
            "measured_total": 300, "quota": e5_support.E5_QUOTA, "cost": e5_support.E5_COST,
            "batch_count": e5_support.E5_BATCH_COUNT, "harness_source_sha256": {},
            "verification_key_sha256": "a" * 64, "batch_manifest_sha256": "b" * 64,
            "frozen_relation_id": "p2-5-2-private-invocation-v1",
            "arms": {"A0": {}, "A1": {}, "A2": {}}, "deviations": [],
        }
        self.assertEqual(validate_e5.validate_manifest(manifest), [])
        manifest["frozen_relation_id"] = "other-relation"
        self.assertTrue(any("frozen relation_id mismatch" in error for error in validate_e5.validate_manifest(manifest)))

    def test_hash_check_detects_tamper(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            target = directory / "raw_e5.csv"
            target.write_text("a,b\n1,2\n", encoding="utf-8")
            digest = hashlib.sha256(target.read_bytes()).hexdigest()
            (directory / "SHA256SUMS.txt").write_text(f"{digest}  raw_e5.csv\n", encoding="utf-8")
            self.assertEqual(validate_e5.validate_hashes(directory), [])
            target.write_text("a,b\n1,3\n", encoding="utf-8")
            self.assertTrue(any("sha256 mismatch" in error for error in validate_e5.validate_hashes(directory)))


class E5R1ValidationTests(unittest.TestCase):
    @staticmethod
    def _aggregate(tmp: str) -> Path:
        directory = Path(tmp)
        summary = {
            "experiment": "E5_STORAGE",
            "aggregate_schema_version": "e5-r1-storage-metadata",
            "source_parent_commit": "3ed47627669829de561aa786dc88dacfdf59966a",
            "warmup_disclosure": {
                "recorded_rows_per_arm": 5,
                "unrecorded_verifier_calls_per_arm": 5,
                "total_verifier_calls_per_arm": 10,
                "applies_to_arms": ["A0", "A1", "A2"],
            },
            "storage_measurement_semantics": {
                "before_measured_snapshot_collected": False,
                "measured_window_db_growth_conclusion": "NOT_AVAILABLE",
                "per_op_growth_reported": False,
            },
        }
        (directory / "summary.json").write_text(
            json.dumps(summary, ensure_ascii=False), encoding="utf-8"
        )
        fields = [
            "run_index", "arm", "db_bytes_at_worker_start", "db_bytes_at_worker_end",
            "db_growth_bytes_worker_total", "wal_peak_bytes_worker_window",
            "wal_bytes_at_worker_end", "before_measured_snapshot_collected",
            "measured_window_db_growth_conclusion", "state_consistent",
        ]
        lines = [",".join(fields)]
        for run_index in (1, 2, 3):
            for arm in ("A0", "A1", "A2"):
                lines.append(
                    f"{run_index},{arm},0,0,0,0,0,false,NOT_AVAILABLE,true"
                )
        (directory / "e5_storage.csv").write_text(
            "\n".join(lines) + "\n", encoding="utf-8"
        )
        return directory

    def test_r1_aggregate_accepts_corrected_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(validate_e5.validate_r1_aggregate(self._aggregate(tmp)), [])

    def test_r1_aggregate_rejects_unsupported_db_fields(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            directory = self._aggregate(tmp)
            path = directory / "e5_storage.csv"
            text = path.read_text(encoding="utf-8").replace(
                "before_measured_snapshot_collected",
                "before_measured_snapshot_collected,db_growth_bytes_per_op",
                1,
            )
            lines = text.splitlines()
            lines[1] = lines[1] + ",696.32"
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            errors = validate_e5.validate_r1_aggregate(directory)
            self.assertTrue(any("unsupported field" in error for error in errors))


if __name__ == "__main__":
    unittest.main()
