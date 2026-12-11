"""Independent-style validation for E5 matched runs and aggregate output."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sqlite3
import sys
from pathlib import Path

HARNESS = Path(__file__).resolve().parent
sys.path.insert(0, str(HARNESS))

import e5_support
import statistics as stats

E5_R1_SCHEMA = "e5-r1-storage-metadata"
E5_PARENT_COMMIT = "3ed47627669829de561aa786dc88dacfdf59966a"


def read_rows(path: Path) -> list[dict]:
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def validate_hashes(directory: Path) -> list[str]:
    errors = []
    sums = directory / "SHA256SUMS.txt"
    if not sums.is_file():
        return ["SHA256SUMS.txt missing"]
    for line in sums.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        digest, name = line.split("  ", 1)
        path = directory / name
        if not path.is_file():
            errors.append(f"missing hashed file: {name}")
            continue
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual != digest:
            errors.append(f"sha256 mismatch: {name}")
    return errors


def validate_manifest(manifest: dict) -> list[str]:
    errors = []
    required = (
        "experiment", "run_index", "arm_order", "warmup", "samples_per_arm",
        "measured_total",         "quota", "cost", "batch_count", "harness_source_sha256",
        "verification_key_sha256", "batch_manifest_sha256", "frozen_relation_id",
        "arms", "deviations",
    )
    for key in required:
        if key not in manifest:
            errors.append(f"manifest missing {key}")
    if manifest.get("experiment") != "E5_STORAGE":
        errors.append("experiment is not E5_STORAGE")
    if manifest.get("arm_order") != list(e5_support.E5_ARM_ORDER[int(manifest.get("run_index", 0))]):
        errors.append("arm_order mismatch")
    if manifest.get("warmup") != e5_support.E5_WARMUP:
        errors.append("warmup mismatch")
    if manifest.get("samples_per_arm") != e5_support.E5_SAMPLES:
        errors.append("samples_per_arm mismatch")
    if manifest.get("measured_total") != 3 * e5_support.E5_SAMPLES:
        errors.append("measured_total mismatch")
    if manifest.get("quota") != e5_support.E5_QUOTA or manifest.get("cost") != e5_support.E5_COST:
        errors.append("quota/cost mismatch")
    if set(manifest.get("arms", {})) != set(e5_support.E5_ARMS):
        errors.append("arms block missing an arm")
    if manifest.get("frozen_relation_id") != "p2-5-2-private-invocation-v1":
        errors.append("frozen relation_id mismatch")
    return errors


def validate_rows(run_dir: Path, manifest: dict) -> list[str]:
    errors = []
    path = run_dir / "raw_e5.csv"
    if not path.is_file():
        return ["raw_e5.csv missing"]
    rows = read_rows(path)
    if rows and list(rows[0]) != e5_support.E5_COLUMNS:
        errors.append("raw_e5.csv columns mismatch")
    expected = 3 * e5_support.E5_TOTAL_CALLS_PER_ARM
    if len(rows) != expected:
        errors.append(f"raw_e5.csv has {len(rows)} rows, expected {expected}")
    for arm in e5_support.E5_ARMS:
        arm_rows = [row for row in rows if row["arm"] == arm]
        warm = [row for row in arm_rows if row["phase"] == "warmup"]
        measured = [row for row in arm_rows if row["phase"] == "measured"]
        if len(warm) != e5_support.E5_WARMUP:
            errors.append(f"{arm}: warmup rows {len(warm)}")
        if len(measured) != e5_support.E5_SAMPLES:
            errors.append(f"{arm}: measured rows {len(measured)}")
        if any(row["category"] != "success" or row["accepted"] != "true" for row in arm_rows):
            errors.append(f"{arm}: non-success row")
        ids = [row["operation_id"] for row in measured]
        if len(set(ids)) != len(ids):
            errors.append(f"{arm}: duplicate operation_id")
        if any(row["operation_id"] == "" for row in measured):
            errors.append(f"{arm}: measured operation_id missing")
        if len(ids) != e5_support.E5_SAMPLES:
            errors.append(f"{arm}: measured operation count mismatch")
        if any(row["operation_id"] or row["reserve_us"] or row["complete_us"] for row in warm):
            errors.append(f"{arm}: warm-up touched runtime/store/operation_id")
        positions = {int(row["arm_order_position"]) for row in arm_rows}
        expected_position = int(manifest["arm_order"].index(arm)) + 1
        if positions != {expected_position}:
            errors.append(f"{arm}: arm_order_position mismatch")
        if arm == "A1":
            for row in measured:
                if row["reserve_us"] == "" or row["complete_us"] == "":
                    errors.append(f"A1 sample {row['sample']}: missing store timing")
        else:
            for row in measured:
                if row["reserve_us"] != "" or row["complete_us"] != "":
                    errors.append(f"{arm} sample {row['sample']}: unexpected store timing")
        for row in measured:
            if float(row["elapsed_us"]) <= 0:
                errors.append(f"{arm} sample {row['sample']}: non-positive elapsed_us")
    a0 = {row["operation_id"] for row in rows if row["arm"] == "A0"}
    a1 = {row["operation_id"] for row in rows if row["arm"] == "A1"}
    a2 = {row["operation_id"] for row in rows if row["arm"] == "A2"}
    if not (a0 == a1 == a2):
        errors.append("operation_id sets are not matched across arms")
    return errors


def validate_execution_state(run_dir: Path, manifest: dict) -> list[str]:
    errors = []
    for arm in e5_support.E5_ARMS:
        arm_dir = run_dir / "arms" / arm
        db = arm_dir / "db" / "executions.db"
        wal = Path(str(db) + "-wal")
        if arm == "A0":
            if db.exists() or wal.exists():
                errors.append("A0 created executions.db or WAL")
            continue
        if not db.is_file():
            errors.append(f"{arm}: executions.db missing")
            continue
        connection = sqlite3.connect(f"file:{db.as_posix()}?mode=ro&immutable=1", uri=True)
        try:
            states = {
                state: int(count)
                for state, count in connection.execute(
                    "SELECT state, COUNT(*) FROM p252_executions GROUP BY state"
                ).fetchall()
            }
            operation_ids, nullifiers = connection.execute(
                "SELECT COUNT(DISTINCT operation_id), COUNT(DISTINCT nullifier) FROM p252_executions"
            ).fetchone()
            budget_rows, consumed, quota_min, quota_max = connection.execute(
                "SELECT COUNT(*), COALESCE(SUM(consumed), 0), COALESCE(MIN(quota), 0), "
                "COALESCE(MAX(quota), 0) FROM p252_budget_state"
            ).fetchone()
        finally:
            connection.close()
        expected = e5_support.E5_SAMPLES
        expected_consumed = expected * e5_support.E5_COST
        if states.get("SUCCEEDED", 0) != expected or states.get("IN_PROGRESS", 0) != 0:
            errors.append(f"{arm}: execution state counts mismatch")
        if operation_ids != expected or nullifiers != expected:
            errors.append(f"{arm}: operation/nullifier uniqueness mismatch")
        if budget_rows != 1 or consumed != expected_consumed:
            errors.append(f"{arm}: budget state mismatch")
        if quota_min != e5_support.E5_QUOTA or quota_max != e5_support.E5_QUOTA:
            errors.append(f"{arm}: quota mismatch")
        summary_arm = manifest["arms"][arm]
        if not summary_arm["state_consistency"]["consistent"]:
            errors.append(f"{arm}: summary state_consistency not consistent")
    return errors


def validate_summary(run_dir: Path, manifest: dict) -> list[str]:
    errors = []
    rows = read_rows(run_dir / "raw_e5.csv")
    measured = [row for row in rows if row["phase"] == "measured"]
    for arm in e5_support.E5_ARMS:
        subset = [float(row["elapsed_us"]) for row in measured if row["arm"] == arm]
        recorded = manifest["arms"][arm]["metrics"]["T_e2e_inc"]
        expected = {
            "n": len(subset),
            "mean_us": round(sum(subset) / len(subset), 3),
            "p50_us": round(stats.percentile_nearest_rank(subset, 50), 3),
            "p95_us": round(stats.percentile_nearest_rank(subset, 95), 3),
            "min_us": round(min(subset), 3),
            "max_us": round(max(subset), 3),
        }
        for key, value in expected.items():
            if abs(float(recorded.get(key, 0)) - value) > 0.01:
                errors.append(f"{arm}.T_e2e_inc.{key} mismatch")
    if manifest["arms"]["A0"]["database"]["after_measured"]["db_exists"]:
        errors.append("A0 summary says executions.db exists")
    for arm in ("A1", "A2"):
        if not manifest["arms"][arm]["state_consistency"]["consistent"]:
            errors.append(f"{arm} summary inconsistent")
    return errors


def validate_run(run_dir: Path) -> list[str]:
    manifest_path = run_dir / "run_manifest.json"
    if not manifest_path.is_file():
        return ["run_manifest.json missing"]
    manifest = load_json(manifest_path)
    errors = validate_manifest(manifest)
    for name in ("env.yaml", "command_history.txt", "plan.json", "raw_e5.csv", "SHA256SUMS.txt"):
        if not (run_dir / name).is_file():
            errors.append(f"{name} missing")
    batch_dir = run_dir / "artifacts" / "batch"
    for name in ("manifest.json", "verification_key.bin"):
        if not (batch_dir / name).is_file():
            errors.append(f"artifacts/batch/{name} missing")
    errors.extend(validate_rows(run_dir, manifest))
    errors.extend(validate_execution_state(run_dir, manifest))
    errors.extend(validate_summary(run_dir, manifest))
    errors.extend(validate_hashes(run_dir))
    return errors


def collect_runs() -> list[Path]:
    results = HARNESS.parents[2] / "results" / "p5"
    runs = []
    for path in sorted(results.iterdir()):
        if not path.is_dir():
            continue
        manifest = path / "run_manifest.json"
        if manifest.is_file() and load_json(manifest).get("experiment") == "E5_STORAGE":
            runs.append(path)
    return runs


def validate_aggregate() -> list[str]:
    aggregates = []
    results = HARNESS.parents[2] / "results" / "p5"
    for path in sorted(results.iterdir()):
        if path.is_dir() and (path / "inputs_sha256.json").is_file() and (path / "summary.json").is_file():
            summary = load_json(path / "summary.json")
            if summary.get("experiment") == "E5_STORAGE":
                aggregates.append(path)
    if not aggregates:
        return ["no E5 aggregate directory found"]
    errors = []
    for aggregate in aggregates:
        errors.extend(validate_hashes(aggregate))
        summary = load_json(aggregate / "summary.json")
        if summary.get("runs") != 3:
            errors.append("aggregate runs != 3")
        paired = summary.get("paired_persistence_increment", {})
        if int(paired.get("n", 0)) != 300:
            errors.append("paired delta n != 300")
        errors.extend(validate_r1_aggregate(aggregate))
    return errors


def validate_r1_aggregate(aggregate: Path) -> list[str]:
    summary = load_json(aggregate / "summary.json")
    if summary.get("aggregate_schema_version") != E5_R1_SCHEMA:
        return []
    errors = []
    if summary.get("source_parent_commit") != E5_PARENT_COMMIT:
        errors.append("R1 aggregate source_parent_commit mismatch")

    warmup = summary.get("warmup_disclosure", {})
    expected_warmup = {
        "recorded_rows_per_arm": e5_support.E5_WARMUP,
        "unrecorded_verifier_calls_per_arm": e5_support.E5_WARMUP,
        "total_verifier_calls_per_arm": 2 * e5_support.E5_WARMUP,
        "applies_to_arms": list(e5_support.E5_ARMS),
    }
    for key, expected in expected_warmup.items():
        if warmup.get(key) != expected:
            errors.append(f"R1 warmup_disclosure.{key} mismatch")

    semantics = summary.get("storage_measurement_semantics", {})
    if semantics.get("before_measured_snapshot_collected") is not False:
        errors.append("R1 semantics claims a before-measured snapshot")
    if semantics.get("measured_window_db_growth_conclusion") != "NOT_AVAILABLE":
        errors.append("R1 semantics does not disclaim measured-window DB growth")
    if semantics.get("per_op_growth_reported") is not False:
        errors.append("R1 semantics reports unsupported per-op DB growth")

    path = aggregate / "e5_storage.csv"
    if not path.is_file():
        return errors + ["R1 e5_storage.csv missing"]
    with path.open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        header = reader.fieldnames or []
        rows = list(reader)
    forbidden = {
        "db_bytes_before_measured", "db_growth_bytes", "db_growth_bytes_per_op",
        "db_bytes_after", "wal_peak_bytes", "wal_bytes_after",
    }
    required = {
        "db_bytes_at_worker_start", "db_bytes_at_worker_end",
        "db_growth_bytes_worker_total", "wal_peak_bytes_worker_window",
        "wal_bytes_at_worker_end", "before_measured_snapshot_collected",
        "measured_window_db_growth_conclusion",
    }
    for field in sorted(forbidden & set(header)):
        errors.append(f"R1 e5_storage.csv uses unsupported field {field}")
    for field in sorted(required - set(header)):
        errors.append(f"R1 e5_storage.csv missing field {field}")
    if len(rows) != 3 * e5_support.E5_MATCHED_RUNS:
        errors.append("R1 e5_storage.csv row count mismatch")
    for row in rows:
        if row.get("before_measured_snapshot_collected") != "false":
            errors.append("R1 e5_storage.csv marks before-measured snapshot as collected")
        if row.get("measured_window_db_growth_conclusion") != "NOT_AVAILABLE":
            errors.append("R1 e5_storage.csv claims measured-window DB growth")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--all", action="store_true")
    parser.add_argument("--run-dir", action="append", default=[])
    args = parser.parse_args()
    if not args.all and not args.run_dir:
        parser.error("provide --all or --run-dir")
    runs = collect_runs()
    errors = []
    if args.all:
        if len(runs) != 3:
            errors.append(f"found {len(runs)} E5 runs, expected 3")
        errors.extend(validate_aggregate())
    selected = runs if args.all else [Path(item) for item in args.run_dir]
    for run_dir in selected:
        for error in validate_run(run_dir):
            errors.append(f"{run_dir.name}: {error}")
    if errors:
        for error in errors:
            print(f"FAIL: {error}")
        return 1
    print(f"OK: {len(selected)} E5 runs validated")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
