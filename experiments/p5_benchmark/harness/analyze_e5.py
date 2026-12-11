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
    out_dir = Path(args.out_dir) if args.out_dir else RESULTS_ROOT / f"{new_run_id()}-e5-aggregate"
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
        a0 = manifest["arms"]["A0"]
        a1 = manifest["arms"]["A1"]
        a2 = manifest["arms"]["A2"]
        storage_rows.extend([
            {"run_index": run_index, "arm": "A0", "execution_db_exists": a0["database"]["before_warmup"]["db_exists"], "execution_wal_exists": a0["database"]["before_warmup"]["wal_exists"], "db_bytes_before_warmup": 0, "db_bytes_before_measured": 0, "db_bytes_after": 0, "db_growth_bytes": 0, "db_growth_bytes_per_op": 0.0, "wal_peak_bytes": 0, "wal_bytes_after": 0, "state_consistent": bool(a0["state_consistency"]["consistent"])},
            {"run_index": run_index, "arm": "A1", "execution_db_exists": a1["database"]["after_measured"]["db_exists"], "execution_wal_exists": a1["database"]["after_measured"]["wal_exists"], "db_bytes_before_warmup": a1["database"]["before_warmup"]["db_bytes"], "db_bytes_before_measured": a1["database"]["before_measured"]["db_bytes"], "db_bytes_after": a1["database"]["after_measured"]["db_bytes"], "db_growth_bytes": a1["database"]["db_growth_bytes"], "db_growth_bytes_per_op": a1["database"]["db_growth_bytes_per_op"], "wal_peak_bytes": a1["database"]["wal_peak_bytes"], "wal_bytes_after": a1["database"]["wal_bytes_after"], "state_consistent": bool(a1["state_consistency"]["consistent"])},
            {"run_index": run_index, "arm": "A2", "execution_db_exists": a2["database"]["after_measured"]["db_exists"], "execution_wal_exists": a2["database"]["after_measured"]["wal_exists"], "db_bytes_before_warmup": a2["database"]["before_warmup"]["db_bytes"], "db_bytes_before_measured": a2["database"]["before_measured"]["db_bytes"], "db_bytes_after": a2["database"]["after_measured"]["db_bytes"], "db_growth_bytes": a2["database"]["db_growth_bytes"], "db_growth_bytes_per_op": a2["database"]["db_growth_bytes_per_op"], "wal_peak_bytes": a2["database"]["wal_peak_bytes"], "wal_bytes_after": a2["database"]["wal_bytes_after"], "state_consistent": bool(a2["state_consistency"]["consistent"])},
        ])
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
        "runs": len(collect()),
        "protocol": {
            "arms": list(e5_support.E5_ARMS),
            "warmup_per_arm": e5_support.E5_WARMUP,
            "samples_per_arm": e5_support.E5_SAMPLES,
            "measured_total": 3 * e5_support.E5_SAMPLES,
            "persistence_increment": "T_A2 - T_A0, paired by operation_id; not A2 - A1",
        },
        "by_run": run_summaries,
        "pooled": {row["arm"] + "." + row["metric"]: row for row in pooled_rows},
        "paired_persistence_increment": describe(paired_all),
        "interpretation_limits": [
            "A0 retains AdmissionClock and CredentialRevocationStore SQLite behavior; it removes only ExecutionStore persistence.",
            "A2 minus A0 is the ExecutionStore persistence-path total increment, not a SQL-specific or disk-write-specific attribution.",
            "Database logical growth and WAL peak are observability metrics, not physical write amplification.",
            "A1 and A2 share the same business path; A2 minus A1 is not reported as Store cost.",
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
        ["run_index", "arm", "execution_db_exists", "execution_wal_exists", "db_bytes_before_warmup", "db_bytes_before_measured", "db_bytes_after", "db_growth_bytes", "db_growth_bytes_per_op", "wal_peak_bytes", "wal_bytes_after", "state_consistent"],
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
