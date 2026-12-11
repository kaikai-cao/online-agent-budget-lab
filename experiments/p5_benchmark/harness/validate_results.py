"""Validate a P5 benchmark run directory against the frozen protocol."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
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
