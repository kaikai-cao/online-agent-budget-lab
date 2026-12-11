"""Validate a P5 benchmark run directory against the frozen protocol."""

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

import statistics

E1_MIN = {
    "T_setup": 10,
    "T_prove": 30,
    "T_verify_core": 30,
    "T_verify_cli": 30,
}
E3_RUNTIME_MIN = {
    "T_e2e_inc": 100,
    "T_verify_cli": 100,
    "T_reserve": 100,
    "T_complete": 100,
}
E3_PROVE_MIN = {"T_prove": 100}
E2_MIN = {
    "T_e2e_inc": 100,
    "T_admission_inc": 100,
    "T_verify_cli": 100,
    "T_reserve": 100,
    "T_handler": 100,
    "T_complete": 100,
    # Reference-only micro-benchmark performed outside the Admission call path.
    "T_commit_standalone": 100,
    "T_glue_derived": 100,
}
# T_admission_excl is NOT_MEASURED: the harness has no in-path commit probe, so the
# validator must not require T_admission_excl_derived (see P5_B_R1_REVIEW_CORRECTIONS.md).


def read_rows(path: Path) -> list[dict]:
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def validate_rows(rows: list[dict], minimums: dict[str, int], require_operation_ids: bool) -> list[str]:
    errors = []
    grouped: dict[str, list[dict]] = {}
    for row in rows:
        if not row.get("metric") or not row.get("value_us"):
            errors.append("row missing metric or value_us")
            continue
        grouped.setdefault(row["metric"], []).append(row)
    for metric, minimum in minimums.items():
        count = len(grouped.get(metric, []))
        if count < minimum:
            errors.append(f"{metric}: {count} samples, expected >= {minimum}")
    for metric, items in grouped.items():
        indices = sorted(int(item["sample"]) for item in items)
        if indices != list(range(len(indices))):
            errors.append(f"{metric}: sample indices are not contiguous from 0")
    if require_operation_ids:
        for metric in minimums:
            ids = {item["operation_id"] for item in grouped.get(metric, [])}
            if "" in ids:
                errors.append(f"{metric}: missing operation_id")
            if len(ids) != len(grouped.get(metric, [])):
                errors.append(f"{metric}: duplicate operation_id within metric")
        e2e = grouped.get("T_e2e_inc", [])
        ids = [item["operation_id"] for item in e2e]
        if len(set(ids)) != len(ids):
            errors.append("T_e2e_inc: duplicate operation_id across samples")
    return errors


def validate_summary(run_dir: Path, rows: list[dict]) -> list[str]:
    errors = []
    summary_path = run_dir / "summary.json"
    if not summary_path.is_file():
        return ["summary.json missing"]
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    grouped: dict[str, list[float]] = {}
    for row in rows:
        grouped.setdefault(row["metric"], []).append(float(row["value_us"]))
    for metric, values in grouped.items():
        if metric not in summary.get("metrics", {}):
            errors.append(f"{metric}: missing from summary.metrics")
            continue
        recomputed = statistics.summarize(values)
        recorded = summary["metrics"][metric]
        for key in ("n", "mean_us", "p50_us", "p95_us", "min_us", "max_us"):
            if abs(float(recorded.get(key, 0)) - float(recomputed[key])) > 0.01:
                errors.append(f"{metric}.{key}: summary {recorded.get(key)} != recomputed {recomputed[key]}")
    return errors


def validate_hashes(run_dir: Path) -> list[str]:
    errors = []
    sums = run_dir / "SHA256SUMS.txt"
    if not sums.is_file():
        return ["SHA256SUMS.txt missing"]
    for line in sums.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        digest, name = line.split("  ", 1)
        path = run_dir / name
        if not path.is_file():
            errors.append(f"missing hashed file: {name}")
            continue
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual != digest:
            errors.append(f"sha256 mismatch: {name}")
    return errors


def load_summary(run_dir: Path) -> dict | None:
    path = run_dir / "summary.json"
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def validate_cumulative(run_dir: Path, rows: list[dict], metric: str, total_key: str, slope_key: str) -> list[str]:
    errors = []
    total = sum(float(row["value_us"]) for row in rows if row["metric"] == metric)
    summary = load_summary(run_dir)
    if summary is None:
        return ["summary.json missing"]
    cumulative = summary.get("cumulative", {})
    recorded = cumulative.get(total_key)
    if recorded is None:
        errors.append(f"summary.cumulative.{total_key} missing")
    elif abs(float(recorded) - total) > 0.5:
        errors.append(f"summary.cumulative.{total_key} != recomputed {total}")
    if slope_key not in cumulative:
        errors.append(f"summary.cumulative.{slope_key} missing")
    return errors


def validate_e3_sizes(run_dir: Path, rows: list[dict]) -> list[str]:
    errors = []
    path = run_dir / "raw_e3_sizes.csv"
    if not path.is_file():
        return ["raw_e3_sizes.csv missing"]
    sizes = read_rows(path)
    e2e_rows = [row for row in rows if row["metric"] == "T_e2e_inc"]
    if len(sizes) != len(e2e_rows):
        errors.append(f"raw_e3_sizes.csv has {len(sizes)} rows, expected {len(e2e_rows)}")
    indices = [int(item["sample"]) for item in sizes]
    if indices != list(range(len(indices))):
        errors.append("raw_e3_sizes.csv sample indices are not contiguous from 0")
    per_metric: dict[str, dict[int, float]] = {}
    for row in rows:
        if row["metric"] in ("T_verify_cli", "T_e2e_inc"):
            per_metric.setdefault(row["metric"], {})[int(row["sample"])] = float(row["value_us"])
    cum_verify = 0.0
    cum_e2e = 0.0
    for item in sizes:
        index = int(item["sample"])
        cum_verify += per_metric.get("T_verify_cli", {}).get(index, 0.0)
        cum_e2e += per_metric.get("T_e2e_inc", {}).get(index, 0.0)
        tolerance = 0.01 + 0.001 * (index + 1)
        if abs(float(item["cum_verify_us"]) - cum_verify) > tolerance:
            errors.append(f"raw_e3_sizes.csv[{index}].cum_verify_us mismatch")
        if abs(float(item["cum_e2e_us"]) - cum_e2e) > tolerance:
            errors.append(f"raw_e3_sizes.csv[{index}].cum_e2e_us mismatch")
    if sizes and int(sizes[-1]["db_bytes"]) <= 0:
        errors.append("raw_e3_sizes.csv database size never recorded")
    summary = load_summary(run_dir)
    if summary is None:
        errors.append("summary.json missing")
    else:
        recorded = summary.get("cumulative", {}).get("verify_us_total")
        if recorded is None:
            errors.append("summary.cumulative.verify_us_total missing")
        elif abs(float(recorded) - cum_verify) > 0.5:
            errors.append("summary.cumulative.verify_us_total mismatch")
        checks = summary.get("checks", {})
        if int(checks.get("accepted_calls", -1)) != len(e2e_rows):
            errors.append("summary.checks.accepted_calls mismatch")
    return errors


def validate_e3_run(run_dir: Path, manifest: dict, experiment: str, errors: list[str]) -> list[str]:
    for key in ("k", "run_index", "harness_source_sha256"):
        if key not in manifest:
            errors.append(f"E3 manifest missing {key}")
    csv_name = "raw_e3_runtime.csv" if experiment == "E3_RUNTIME" else "raw_e3_prove.csv"
    csv_path = run_dir / csv_name
    if csv_path.is_file():
        rows = read_rows(csv_path)
        if experiment == "E3_RUNTIME":
            errors.extend(validate_rows(rows, E3_RUNTIME_MIN, True))
            errors.extend(validate_e3_sizes(run_dir, rows))
            errors.extend(
                validate_cumulative(run_dir, rows, "T_verify_cli", "verify_us_total", "verify_slope_us_per_call")
            )
        else:
            errors.extend(validate_rows(rows, E3_PROVE_MIN, False))
            errors.extend(
                validate_cumulative(run_dir, rows, "T_prove", "prove_us_total", "prove_slope_us_per_sample")
            )
        errors.extend(validate_summary(run_dir, rows))
    else:
        errors.append(f"{csv_name} missing")
    errors.extend(validate_hashes(run_dir))
    return errors


E4_COLUMNS = [
    "c",
    "run_id",
    "run_index",
    "process_index",
    "pid",
    "op_index",
    "op_slot",
    "operation_id",
    "category",
    "accepted",
    "elapsed_us",
    "start_epoch_ns",
    "end_epoch_ns",
    "verify_us",
    "reserve_us",
    "complete_us",
    "wal_peak_bytes",
    "lock_domain",
    "error_code",
    "error_message",
]
E4_CATEGORIES = (
    "success",
    "expected_reject",
    "unexpected_failure",
    "timeout",
    "sqlite_busy_lock",
)
E4_METRIC_FIELDS = {
    "T_e2e_inc": "elapsed_us",
    "T_verify_cli": "verify_us",
    "T_reserve": "reserve_us",
    "T_complete": "complete_us",
}


def _e4_metric_values(rows: list[dict], metric: str, success_only: bool) -> list[float]:
    field = E4_METRIC_FIELDS[metric]
    values = []
    for row in rows:
        if success_only and row["category"] != "success":
            continue
        raw = row.get(field, "")
        if raw == "":
            continue
        values.append(float(raw))
    return values


def _e4_describe(values: list[float]) -> dict:
    if not values:
        return {"n": 0}
    return statistics.summarize(values)


def _read_execution_state(executions: Path, cost: int, success_count: int) -> dict:
    connection = sqlite3.connect(f"file:{executions.as_posix()}?mode=ro&immutable=1", uri=True)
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
    execution_rows = sum(states.values())
    record = {
        "execution_rows": execution_rows,
        "state_counts": {
            state: states.get(state, 0) for state in ("IN_PROGRESS", "SUCCEEDED", "FAILED")
        },
        "distinct_operation_ids": int(operation_ids),
        "distinct_nullifiers": int(nullifiers),
        "budget_rows": int(budget_rows),
        "budget_consumed_total": int(consumed),
        "budget_quota_min": int(quota_min),
        "budget_quota_max": int(quota_max),
        "expected_consumed": cost * success_count,
    }
    record["consistent"] = (
        record["state_counts"]["IN_PROGRESS"] == 0
        and record["state_counts"]["SUCCEEDED"] == success_count
        and record["execution_rows"] == success_count
        and record["distinct_operation_ids"] == execution_rows
        and record["distinct_nullifiers"] == execution_rows
        and record["budget_consumed_total"] == record["expected_consumed"]
    )
    return record


def validate_e4_rows(rows: list[dict], manifest: dict) -> list[str]:
    """Schema and main-path checks for one E4 concurrency run."""
    errors: list[str] = []
    c = int(manifest["c"])
    ops = int(manifest["ops_per_process"])
    total = ops * c
    if not rows:
        return ["raw_e4.csv is empty"]
    missing = [name for name in E4_COLUMNS if name not in rows[0]]
    if missing:
        errors.append(f"raw_e4.csv missing columns: {missing}")
        return errors
    if len(rows) != total:
        errors.append(f"raw_e4.csv has {len(rows)} rows, expected {total}")
    indices = sorted(int(row["op_index"]) for row in rows)
    if indices != list(range(total)):
        errors.append("raw_e4.csv op_index is not contiguous from 0")
    per_process: dict[int, int] = {}
    for row in rows:
        if int(row["c"]) != c:
            errors.append(f"op {row['op_index']}: c mismatch")
        if int(row["run_index"]) != int(manifest["run_index"]):
            errors.append(f"op {row['op_index']}: run_index mismatch")
        per_process[int(row["process_index"])] = per_process.get(int(row["process_index"]), 0) + 1
        operation_id = row["operation_id"]
        if len(operation_id) != 32 or any(ch not in "0123456789abcdef" for ch in operation_id):
            errors.append(f"op {row['op_index']}: operation_id is not 32 lowercase hex")
        if row["category"] not in E4_CATEGORIES:
            errors.append(f"op {row['op_index']}: unknown category {row['category']!r}")
        expected_accepted = "true" if row["category"] == "success" else "false"
        if row["accepted"] != expected_accepted:
            errors.append(f"op {row['op_index']}: accepted={row['accepted']} for category {row['category']}")
        if float(row["elapsed_us"]) <= 0:
            errors.append(f"op {row['op_index']}: non-positive elapsed_us")
        if int(row["end_epoch_ns"]) <= int(row["start_epoch_ns"]):
            errors.append(f"op {row['op_index']}: end_epoch_ns is not after start_epoch_ns")
        if int(row["wal_peak_bytes"]) < 0:
            errors.append(f"op {row['op_index']}: negative wal_peak_bytes")
        if row["category"] == "success":
            for field in ("verify_us", "reserve_us", "complete_us"):
                if row[field] == "":
                    errors.append(f"op {row['op_index']}: success without {field}")
    for process_index in range(c):
        count = per_process.get(process_index, 0)
        if count != ops:
            errors.append(f"process {process_index}: {count} operations, expected {ops}")
    operation_ids = [row["operation_id"] for row in rows]
    if len(set(operation_ids)) != len(operation_ids):
        errors.append("raw_e4.csv: duplicate operation_id")
    for process_index, code in manifest.get("worker_exit_codes", {}).items():
        if int(code) != 0:
            errors.append(f"worker {process_index} exited with {code}")
    return errors


def validate_e4_workers(run_dir: Path, rows: list[dict], manifest: dict) -> list[str]:
    """Every worker CSV must be the exact per-process slice of the merged file."""
    errors: list[str] = []
    c = int(manifest["c"])
    for process_index in range(c):
        path = run_dir / "workers" / f"worker_{process_index}.csv"
        if not path.is_file():
            errors.append(f"workers/worker_{process_index}.csv missing")
            continue
        subset = read_rows(path)
        expected = [row for row in rows if int(row["process_index"]) == process_index]
        if [row["operation_id"] for row in subset] != [row["operation_id"] for row in expected]:
            errors.append(f"worker {process_index} csv does not match raw_e4.csv")
        if [row["op_index"] for row in subset] != [row["op_index"] for row in expected]:
            errors.append(f"worker {process_index} op_index order does not match raw_e4.csv")
    return errors


def validate_e4_summary(run_dir: Path, rows: list[dict], manifest: dict) -> list[str]:
    errors: list[str] = []
    summary_path = run_dir / "summary.json"
    if not summary_path.is_file():
        return ["summary.json missing"]
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    c = int(manifest["c"])
    total = int(manifest["ops_per_process"]) * c
    if int(summary.get("c", -1)) != c:
        errors.append("summary.c mismatch")
    if int(summary.get("total_operations", -1)) != total:
        errors.append("summary.total_operations mismatch")
    counts = summary.get("counts", {})
    recomputed = {"total": len(rows)}
    for category in E4_CATEGORIES:
        recomputed[category] = sum(1 for row in rows if row["category"] == category)
    recomputed["lock_error_flagged"] = sum(1 for row in rows if row.get("lock_domain"))
    for key, value in recomputed.items():
        if int(counts.get(key, -1)) != value:
            errors.append(f"summary.counts.{key} != recomputed {value}")
    domains = counts.get("lock_domain_counts", {})
    for domain in ("executions", "clock_store", "unknown"):
        expected = sum(1 for row in rows if row.get("lock_domain") == domain)
        if int(domains.get(domain, -1)) != expected:
            errors.append(f"summary.counts.lock_domain_counts.{domain} != recomputed {expected}")

    for block, success_only in (("metrics", False), ("metrics_success", True)):
        recorded = summary.get(block, {})
        for metric in E4_METRIC_FIELDS:
            values = _e4_metric_values(rows, metric, success_only)
            expected = _e4_describe(values)
            item = recorded.get(metric)
            if item is None:
                errors.append(f"summary.{block}.{metric} missing")
                continue
            if int(item.get("n", -1)) != expected["n"]:
                errors.append(f"summary.{block}.{metric}.n mismatch")
                continue
            if not values:
                continue
            for key in ("mean_us", "p50_us", "p95_us", "min_us", "max_us"):
                if abs(float(item.get(key, 0)) - float(expected[key])) > 0.01:
                    errors.append(f"summary.{block}.{metric}.{key} mismatch")

    starts = [int(row["start_epoch_ns"]) for row in rows]
    ends = [int(row["end_epoch_ns"]) for row in rows]
    window = (max(ends) - min(starts)) / 1e9
    timing = summary.get("timing", {})
    if int(timing.get("first_start_epoch_ns", -1)) != min(starts):
        errors.append("summary.timing.first_start_epoch_ns mismatch")
    if int(timing.get("last_end_epoch_ns", -1)) != max(ends):
        errors.append("summary.timing.last_end_epoch_ns mismatch")
    if abs(float(timing.get("active_window_s", 0)) - window) > 1e-5:
        errors.append("summary.timing.active_window_s mismatch")
    throughput = summary.get("throughput", {})
    expected_tp = total / window if window > 0 else 0.0
    if abs(float(throughput.get("ops_per_second_active_window", 0)) - expected_tp) > 0.01:
        errors.append("summary.throughput.ops_per_second_active_window mismatch")
    per_process = summary.get("per_process", [])
    if len(per_process) != c:
        errors.append(f"summary.per_process has {len(per_process)} entries, expected {c}")
    else:
        for entry in per_process:
            process_index = int(entry["process_index"])
            expected = sum(1 for row in rows if int(row["process_index"]) == process_index)
            if int(entry.get("operations", -1)) != expected:
                errors.append(f"summary.per_process[{process_index}].operations mismatch")
    database = summary.get("database", {})
    executions = run_dir / "db" / "executions.db"
    if not executions.is_file():
        errors.append("db/executions.db missing")
    elif int(database.get("db_bytes_run_end", -1)) != executions.stat().st_size:
        errors.append("summary.database.db_bytes_run_end != executions.db size")
    expected_wal = max((int(row["wal_peak_bytes"]) for row in rows), default=0)
    if int(database.get("wal_peak_bytes_max", -1)) != expected_wal:
        errors.append("summary.database.wal_peak_bytes_max mismatch")
    samples_path = run_dir / "wal_samples.csv"
    if not samples_path.is_file():
        errors.append("wal_samples.csv missing")
    else:
        samples = read_rows(samples_path)
        if not samples:
            errors.append("wal_samples.csv is empty")
        if int(database.get("wal_samples", -1)) != len(samples):
            errors.append("summary.database.wal_samples mismatch")
        sampler_peak = max(int(item["wal_bytes"]) for item in samples) if samples else 0
        if int(database.get("wal_sampler_peak_bytes", -1)) != sampler_peak:
            errors.append("summary.database.wal_sampler_peak_bytes mismatch")
    recorded_state = summary.get("state_consistency")
    if recorded_state is None:
        errors.append("summary.state_consistency missing")
    elif executions.is_file():
        cost = int(summary.get("batch", {}).get("cost", 0))
        success_count = sum(1 for row in rows if row["category"] == "success")
        recomputed_state = _read_execution_state(executions, cost, success_count)
        for key in (
            "execution_rows",
            "distinct_operation_ids",
            "distinct_nullifiers",
            "budget_rows",
            "budget_consumed_total",
            "budget_quota_min",
            "budget_quota_max",
            "expected_consumed",
        ):
            if int(recorded_state.get(key, -1)) != recomputed_state[key]:
                errors.append(f"summary.state_consistency.{key} mismatch")
        for state_name, count in recomputed_state["state_counts"].items():
            if int(recorded_state.get("state_counts", {}).get(state_name, -1)) != count:
                errors.append(f"summary.state_consistency.state_counts.{state_name} mismatch")
        if bool(recorded_state.get("consistent")) != recomputed_state["consistent"]:
            errors.append("summary.state_consistency.consistent mismatch")
    return errors


def validate_e4_run(run_dir: Path, manifest: dict, errors: list[str]) -> list[str]:
    for key in (
        "c",
        "run_index",
        "ops_per_process",
        "total_operations",
        "harness_source_sha256",
        "verification_key_sha256",
        "batch_manifest_sha256",
        "process_model",
        "key_derivation",
        "worker_exit_codes",
    ):
        if key not in manifest:
            errors.append(f"E4 manifest missing {key}")
    if "threads" in str(manifest.get("process_model", "")).lower() and "no threads" not in str(
        manifest.get("process_model", "")
    ).lower():
        errors.append("E4 process_model must not simulate processes with threads")
    if int(manifest.get("total_operations", -1)) != int(manifest.get("ops_per_process", 0)) * int(
        manifest.get("c", 0)
    ):
        errors.append("E4 total_operations != ops_per_process * c")
    raw_path = run_dir / "raw_e4.csv"
    if not raw_path.is_file():
        errors.append("raw_e4.csv missing")
        return errors
    rows = read_rows(raw_path)
    errors.extend(validate_e4_rows(rows, manifest))
    errors.extend(validate_e4_workers(run_dir, rows, manifest))
    errors.extend(validate_e4_summary(run_dir, rows, manifest))
    if not (run_dir / "plan.json").is_file():
        errors.append("plan.json missing")
    batch_manifest = run_dir / "artifacts" / "batch" / "manifest.json"
    if not batch_manifest.is_file():
        errors.append("artifacts/batch/manifest.json missing")
    else:
        batch = json.loads(batch_manifest.read_text(encoding="utf-8"))
        if int(batch.get("count", -1)) != int(manifest.get("total_operations", -2)):
            errors.append("batch manifest count != total_operations")
        if batch.get("generator_version") != "p5-b-e4-v1":
            errors.append("batch manifest generator_version is not p5-b-e4-v1")
    errors.extend(validate_hashes(run_dir))
    return errors


def validate_run(run_dir: Path) -> list[str]:
    errors: list[str] = []
    manifest_path = run_dir / "run_manifest.json"
    if not manifest_path.is_file():
        return ["run_manifest.json missing"]
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    for key in ("git_sha", "branch", "generated_at_utc", "experiment", "measured", "deviations"):
        if key not in manifest:
            errors.append(f"manifest missing {key}")
    if not (run_dir / "env.yaml").is_file():
        errors.append("env.yaml missing")
    e1_path = run_dir / "raw_e1.csv"
    e2_path = run_dir / "raw_e2.csv"
    experiment = manifest.get("experiment")
    if experiment in ("E3_RUNTIME", "E3_PROVE"):
        return validate_e3_run(run_dir, manifest, experiment, errors)
    if experiment == "E4_CONCURRENCY":
        return validate_e4_run(run_dir, manifest, errors)
    e1_minimums = dict(E1_MIN)
    if experiment == "E1_SETUP_RETEST":
        e1_minimums = {"T_setup": 10}
        if "harness_source_sha256" not in manifest:
            errors.append("E1_SETUP_RETEST manifest missing harness_source_sha256")
    if e1_path.is_file():
        errors.extend(validate_rows(read_rows(e1_path), e1_minimums, False))
    if e2_path.is_file():
        errors.extend(validate_rows(read_rows(e2_path), E2_MIN, True))
    if not e1_path.is_file() and not e2_path.is_file():
        errors.append("no raw CSV files found")
    combined = []
    for path in (e1_path, e2_path):
        if path.is_file():
            combined.extend(read_rows(path))
    errors.extend(validate_summary(run_dir, combined))
    errors.extend(validate_hashes(run_dir))
    return errors


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-dir", required=True)
    args = parser.parse_args()
    errors = validate_run(Path(args.run_dir))
    if errors:
        for error in errors:
            print(f"FAIL: {error}")
        return 1
    print(f"OK: {args.run_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
