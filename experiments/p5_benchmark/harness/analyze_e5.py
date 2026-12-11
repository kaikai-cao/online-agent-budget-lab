"""Aggregate P5-B-E5 matched runs without mixing arms or dropping samples."""

from __future__ import annotations

import argparse
import csv
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

HARNESS = Path(__file__).resolve().parent
REPO = HARNESS.parents[2]
sys.path.insert(0, str(HARNESS))

import e5_support
import statistics as stats
from common import RESULTS_ROOT, git_branch, git_sha, new_run_id, sha256_file, write_sha256sums

E5_R1_SCHEMA = "e5-r1-storage-metadata"
E5_PARENT_COMMIT = "3ed47627669829de561aa786dc88dacfdf59966a"


def read_rows(path: Path) -> list[dict]:
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def collect() -> list[Path]:
    runs = []
    for path in sorted(RESULTS_ROOT.iterdir()):
        if not path.is_dir():
            continue
        manifest_path = path / "run_manifest.json"
        if not manifest_path.is_file():
            continue
        manifest = load_json(manifest_path)
        if manifest.get("experiment") == "E5_STORAGE":
            runs.append(path)
    runs.sort(key=lambda item: int(load_json(item / "run_manifest.json")["run_index"]))
    return runs


def _sd(values: list[float]) -> float:
    if len(values) < 2:
        return 0.0
    mean = sum(values) / len(values)
    return (sum((value - mean) ** 2 for value in values) / (len(values) - 1)) ** 0.5


def describe(values: list[float]) -> dict:
    if not values:
        return {"n": 0}
    result = {
        "n": len(values),
        "mean_us": round(sum(values) / len(values), 3),
        "sd_us": round(_sd(values), 3),
        "min_us": round(min(values), 3),
        "max_us": round(max(values), 3),
        "p50_us": round(stats.percentile_nearest_rank(values, 50), 3),
        "p95_us": round(stats.percentile_nearest_rank(values, 95), 3),
        "p99_us": round(stats.percentile_nearest_rank(values, 99), 3),
    }
    if len(values) >= 2:
        summary = stats.summarize(values)
        result["p50_ci95_us"] = summary["p50_ci95_us"]
        result["p95_ci95_us"] = summary["p95_ci95_us"]
    return result


def values(rows: list[dict], field: str) -> list[float]:
    return [float(row[field]) for row in rows if row.get(field) != ""]


def write_csv(path: Path, rows: list[dict], fieldnames: list[str]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out-dir", default=None)
    args = parser.parse_args()
    out_dir = Path(args.out_dir) if args.out_dir else RESULTS_ROOT / f"{new_run_id()}-e5-r1-aggregate"
    out_dir.mkdir(parents=True, exist_ok=False)

    runs = collect()
    if len(run := runs) != e5_support.E5_MATCHED_RUNS:
        raise SystemExit(f"need {e5_support.E5_MATCHED_RUNS} E5 matched runs, found {len(runs)}")

    per_arm_rows: list[dict] = []
    pooled_rows: list[dict] = []
    paired_rows: list[dict] = []
    storage_rows: list[dict] = []
    by_arm: dict[str, dict[str, list[float]]] = {
        arm: {metric: [] for metric in ("T_e2e_inc", "T_reserve_excl", "T_complete_excl")}
        for arm in e5_support.E5_ARMS
    }
    run_summaries = {}

    for run_dir in runs:
        manifest = load_json(run_dir / "run_manifest.json")
        run_index = int(manifest["run_index"])
        all_rows = read_rows(run_dir / "raw_e5.csv")
        measured = [row for row in all_rows if row["phase"] == "measured" and row["category"] == "success"]
        if len(measured) != 3 * e5_support.E5_SAMPLES:
            raise SystemExit(f"run {run_index}: expected 300 measured successes, found {len(measured)}")
        maps = {}
        for arm in e5_support.E5_ARMS:
            rows = [row for row in measured if row["arm"] == arm]
            if len(rows) != e5_support.E5_SAMPLES:
                raise SystemExit(f"run {run_index} arm {arm}: expected 100 samples")
            maps[arm] = {row["operation_id"]: row for row in rows}
            if len(maps[arm]) != e5_support.E5_SAMPLES:
                raise SystemExit(f"run {run_index} arm {arm}: duplicate operation_id")
        if any(set(maps["A0"]) != set(maps[arm]) for arm in ("A1", "A2")):
            raise SystemExit(f"run {run_index}: arm operation_id sets are not matched")
        pairs = []
        for operation_id in sorted(maps["A0"]):
            a0 = float(maps["A0"][operation_id]["elapsed_us"])
            a2 = float(maps["A2"][operation_id]["elapsed_us"])
            pairs.append((operation_id, a2 - a0))
        paired_deltas = [delta for _, delta in pairs]
        for operation_id, delta in pairs:
            paired_rows.append(
                {
                    "run_index": run_index,
                    "operation_id": operation_id,
                    "A0_elapsed_us": f"{float(maps['A0'][operation_id]['elapsed_us']):.3f}",
                    "A2_elapsed_us": f"{float(maps['A2'][operation_id]['elapsed_us']):.3f}",
                    "A2_minus_A0_us": f"{delta:.3f}",
                }
            )

        for arm in e5_support.E5_ARMS:
            rows = [row for row in measured if row["arm"] == arm]
            values_by_metric = {
                "T_e2e_inc": values(rows, "elapsed_us"),
                "T_reserve_excl": values(rows, "reserve_us"),
                "T_complete_excl": values(rows, "complete_us"),
            }
            for metric, values_ in values_by_metric.items():
                if metric == "T_reserve_excl" and arm != "A1":
                    continue
                if metric == "T_complete_excl" and arm != "A1":
                    continue
                if len(values_) != e5_support.E5_SAMPLES:
                    raise SystemExit(f"run {run_index} {arm} {metric}: sample count != 100")
                described = describe(values_)
                per_arm_rows.append(
                    {"run_index": run_index, "arm": arm, "metric": metric, **described}
                )
                if metric in by_arm[arm]:
                    by_arm[arm][metric].extend(values_)
        def storage_row(arm: str) -> dict:
            arm_manifest = manifest["arms"][arm]
            database = arm_manifest["database"]
            worker_start = database["before_warmup"]
            worker_end = database["after_measured"]
            return {
                "run_index": run_index,
                "arm": arm,
                "execution_db_exists_at_worker_end": bool(worker_end["db_exists"]),
                "execution_wal_exists_at_worker_end": bool(worker_end["wal_exists"]),
                "db_bytes_at_worker_start": int(worker_start["db_bytes"]),
                "db_bytes_at_worker_end": int(worker_end["db_bytes"]),
                "db_growth_bytes_worker_total": int(worker_end["db_bytes"]) - int(worker_start["db_bytes"]),
                "wal_peak_bytes_worker_window": int(database["wal_peak_bytes"]),
                "wal_bytes_at_worker_end": int(database["wal_bytes_after"]),
                "before_measured_snapshot_collected": "false",
                "measured_window_db_growth_conclusion": "NOT_AVAILABLE",
                "state_consistent": bool(arm_manifest["state_consistency"]["consistent"]),
            }

        storage_rows.extend(storage_row(arm) for arm in e5_support.E5_ARMS)
        run_summaries[str(run_index)] = {
            "run_id": run_dir.name,
            "arm_order": list(manifest["arm_order"]),
            "measured_success": len(measured),
            "paired_delta_A2_minus_A0": describe(paired_deltas),
            "arm_e2e": {arm: describe(values([row for row in measured if row["arm"] == arm], "elapsed_us")) for arm in e5_support.E5_ARMS},
        }

    pooled_rows.append({"arm": "A0", "metric": "T_e2e_inc", "scope": "measured", **describe(by_arm["A0"]["T_e2e_inc"])})
    pooled_rows.append({"arm": "A1", "metric": "T_e2e_inc", "scope": "measured", **describe(by_arm["A1"]["T_e2e_inc"])})
    pooled_rows.append({"arm": "A2", "metric": "T_e2e_inc", "scope": "measured", **describe(by_arm["A2"]["T_e2e_inc"])})
    pooled_rows.append({"arm": "A1", "metric": "T_reserve_excl", "scope": "measured", **describe(by_arm["A1"]["T_reserve_excl"])})
    pooled_rows.append({"arm": "A1", "metric": "T_complete_excl", "scope": "measured", **describe(by_arm["A1"]["T_complete_excl"])})

    paired_all = []
    for path in runs:
        rows = read_rows(path / "raw_e5.csv")
        measured = [row for row in rows if row["phase"] == "measured" and row["category"] == "success"]
        a0 = {row["operation_id"]: float(row["elapsed_us"]) for row in measured if row["arm"] == "A0"}
        a2 = {row["operation_id"]: float(row["elapsed_us"]) for row in measured if row["arm"] == "A2"}
        if set(a0) != set(a2) or len(a0) != e5_support.E5_SAMPLES:
            raise SystemExit(f"{path.name}: A0/A2 pair mismatch")
        paired_all.extend(a2[key] - a0[key] for key in a0)

    payload = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "git_sha": git_sha(),
        "branch": git_branch(),
        "experiment": "E5_STORAGE",
        "revision": "P5-B-E5-R1",
        "aggregate_schema_version": E5_R1_SCHEMA,
        "source_parent_commit": E5_PARENT_COMMIT,
        "scope": "metadata correction only; no experiment rerun; original E5 runs and aggregate are unchanged",
        "runs": len(collect()),
        "protocol": {
            "arms": list(e5_support.E5_ARMS),
            "recorded_warmup_rows_per_arm": e5_support.E5_WARMUP,
            "samples_per_arm": e5_support.E5_SAMPLES,
            "measured_total": 3 * e5_support.E5_SAMPLES,
            "persistence_increment": "T_A2 - T_A0, paired by operation_id; not A2 - A1",
        },
        "warmup_disclosure": {
            "recorded_rows_per_arm": e5_support.E5_WARMUP,
            "unrecorded_verifier_calls_per_arm": e5_support.E5_WARMUP,
            "total_verifier_calls_per_arm": 2 * e5_support.E5_WARMUP,
            "applies_to_arms": list(e5_support.E5_ARMS),
            "description": (
                "e5_worker.py executes one unrecorded verifier warm-up loop of "
                "args.warmup calls, then a second loop whose args.warmup calls are "
                "written to raw_e5.csv as phase=warmup rows. Both loops call the "
                "real Rust verifier only; neither enters Runtime/Store, consumes "
                "budget, nor uses a measured operation_id."
            ),
        },
        "storage_measurement_semantics": {
            "db_start_snapshot": "before_warmup in the original run_manifest.json, taken before subprocess.run()",
            "db_end_snapshot": "after_measured in the original run_manifest.json, taken after subprocess.run() returns",
            "wal_peak_window": "entire worker process, including verifier warm-up and measured Runtime calls",
            "before_measured_snapshot_collected": False,
            "measured_window_db_growth_conclusion": "NOT_AVAILABLE",
            "per_op_growth_reported": False,
            "note": (
                "The original before_measured field was written after the worker "
                "finished and is not an independent pre-measurement snapshot. "
                "The corrected e5_storage.csv reports only worker-level DB sizes "
                "and worker-window WAL peak; it does not report DB growth per "
                "operation or growth during the formal measurement window."
            ),
        },
        "by_run": run_summaries,
        "pooled": {row["arm"] + "." + row["metric"]: row for row in pooled_rows},
        "paired_persistence_increment": describe(paired_all),
        "interpretation_limits": [
            "A0 retains AdmissionClock and CredentialRevocationStore SQLite behavior; it removes only ExecutionStore persistence.",
            "A2 minus A0 is the ExecutionStore persistence-path total increment, not a SQL-specific or disk-write-specific attribution.",
            "Database logical growth and WAL peak are observability metrics, not physical write amplification.",
            "A1 and A2 share the same business path; A2 minus A1 is not reported as Store cost.",
            "Each arm performed 10 real verifier warm-up calls; 5 were written to CSV and 5 were unrecorded.",
            "No independent database snapshot was collected immediately before the formal measurement window; measured-window DB growth is not concluded.",
        ],
    }
    (out_dir / "summary.json").write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n"
    )

    def csv_write(name: str, rows: list[dict], fields: list[str]) -> None:
        with (out_dir / name).open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=fields, lineterminator="\n")
            writer.writeheader()
            for row in rows:
                writer.writerow(row)

    csv_write(
        "e5_arms.csv",
        per_arm_rows,
        ["run_index", "arm", "metric", "n", "mean_us", "sd_us", "min_us", "max_us", "p50_us", "p95_us", "p99_us", "p50_ci95_us", "p95_ci95_us"],
    )
    csv_write(
        "e5_pooled.csv",
        pooled_rows,
        ["arm", "metric", "scope", "n", "mean_us", "sd_us", "min_us", "max_us", "p50_us", "p95_us", "p99_us", "p50_ci95_us", "p95_ci95_us"],
    )
    csv_write("e5_paired_delta.csv", paired_rows, ["run_index", "operation_id", "A0_elapsed_us", "A2_elapsed_us", "A2_minus_A0_us"])
    csv_write(
        "e5_storage.csv",
        storage_rows,
        [
            "run_index", "arm", "execution_db_exists_at_worker_end",
            "execution_wal_exists_at_worker_end", "db_bytes_at_worker_start",
            "db_bytes_at_worker_end", "db_growth_bytes_worker_total",
            "wal_peak_bytes_worker_window", "wal_bytes_at_worker_end",
            "before_measured_snapshot_collected", "measured_window_db_growth_conclusion",
            "state_consistent",
        ],
    )
    inputs = {}
    for path in runs:
        for name in ("raw_e5.csv", "summary.json", "run_manifest.json", "plan.json", "env.yaml", "command_history.txt"):
            candidate = path / name
            if candidate.is_file():
                inputs[f"{path.name}/{name}"] = sha256_file(candidate)
    (out_dir / "inputs_sha256.json").write_text(
        json.dumps(inputs, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n"
    )
    write_sha256sums(out_dir)
    print(str(out_dir))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
