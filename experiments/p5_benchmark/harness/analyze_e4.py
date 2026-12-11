"""Aggregate P5-B-E4 concurrency run directories into per-concurrency statistics.

Every value is recomputed from the per-operation CSVs; nothing is copied from a
hand-written table. Latency statistics use the frozen P5-A protocol
(nearest-rank percentiles, 10,000-iteration percentile bootstrap, seed 20261211)
and no sample is dropped.
"""

from __future__ import annotations

import argparse
import csv
import json
import random
import sys
from datetime import datetime, timezone
from pathlib import Path

HARNESS = Path(__file__).resolve().parent
REPO = HARNESS.parents[2]
sys.path.insert(0, str(HARNESS))

import statistics as stats
from common import RESULTS_ROOT, git_branch, git_sha, new_run_id, sha256_file, write_sha256sums

RUNTIME_METRICS = ["T_e2e_inc", "T_verify_cli", "T_reserve", "T_complete"]
METRIC_FIELDS = {
    "T_e2e_inc": "elapsed_us",
    "T_verify_cli": "verify_us",
    "T_reserve": "reserve_us",
    "T_complete": "complete_us",
}
CATEGORIES = ("success", "expected_reject", "unexpected_failure", "timeout", "sqlite_busy_lock")


def read_rows(path: Path) -> list[dict]:
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def load_manifest(run_dir: Path) -> dict | None:
    path = run_dir / "run_manifest.json"
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def collect(experiment: str = "E4_CONCURRENCY") -> dict[int, list[Path]]:
    groups: dict[int, list[Path]] = {}
    for path in sorted(RESULTS_ROOT.iterdir()):
        if not path.is_dir():
            continue
        manifest = load_manifest(path)
        if not manifest or manifest.get("experiment") != experiment:
            continue
        c = int(manifest["c"])
        groups.setdefault(c, []).append(path)
    for c in groups:
        groups[c].sort(key=lambda item: int(load_manifest(item)["run_index"]))
    return groups


def _sd(values: list[float]) -> float:
    if len(values) < 2:
        return 0.0
    mean = sum(values) / len(values)
    return (sum((value - mean) ** 2 for value in values) / (len(values) - 1)) ** 0.5


def describe(values: list[float], use_bootstrap: bool = True) -> dict:
    if not values:
        return {"n": 0}
    summary = stats.summarize(values) if use_bootstrap else {}
    return {
        "n": len(values),
        "mean_us": round(sum(values) / len(values), 3),
        "sd_us": summary.get("sd_us", round(_sd(values), 3)),
        "min_us": round(min(values), 3),
        "max_us": round(max(values), 3),
        "p50_us": round(stats.percentile_nearest_rank(values, 50), 3),
        "p95_us": round(stats.percentile_nearest_rank(values, 95), 3),
        "p99_us": round(stats.percentile_nearest_rank(values, 99), 3),
        "p50_ci95_us": summary.get("p50_ci95_us", []),
        "p95_ci95_us": summary.get("p95_ci95_us", []),
    }


def metric_values(rows: list[dict], metric: str, success_only: bool = True) -> list[float]:
    field = METRIC_FIELDS[metric]
    values = []
    for row in rows:
        if success_only and row["category"] != "success":
            continue
        raw = row.get(field, "")
        if raw == "":
            continue
        values.append(float(raw))
    return values


def bootstrap_mean_ci(values: list[float], iterations: int = stats.BOOTSTRAP_ITERATIONS, seed: int = stats.BOOTSTRAP_SEED) -> list[float]:
    """Run-level bootstrap over the per-run values (n = runs, small-sample caveat)."""
    if len(values) < 2:
        return [round(values[0], 3), round(values[0], 3)] if values else []
    rng = random.Random(seed)
    draws = []
    for _ in range(iterations):
        draw = [values[rng.randrange(len(values))] for _ in values]
        draws.append(sum(draw) / len(draw))
    draws.sort()
    low = draws[max(0, int(0.025 * iterations) - 1)]
    high = draws[min(iterations - 1, int(0.975 * iterations))]
    return [round(low, 3), round(high, 3)]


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

    out_dir = Path(args.out_dir) if args.out_dir else RESULTS_ROOT / f"{new_run_id()}-e4-aggregate"
    out_dir.mkdir(parents=True, exist_ok=False)

    groups = collect()
    if not groups:
        raise SystemExit("no E4_CONCURRENCY run directories found under results/p5")
    concurrencies = sorted(groups)
    for c in concurrencies:
        if len(groups[c]) < 3:
            raise SystemExit(f"c={c}: need >= 3 runs, found {len(groups[c])}")

    run_rows: list[dict] = []
    pooled_rows: list[dict] = []
    throughput_rows: list[dict] = []
    failure_rows: list[dict] = []
    database_rows: list[dict] = []
    summary: dict[str, dict] = {}

    for c in concurrencies:
        pooled: dict[str, list[float]] = {metric: [] for metric in RUNTIME_METRICS}
        pooled_all: dict[str, list[float]] = {metric: [] for metric in RUNTIME_METRICS}
        run_p50: dict[str, list[float]] = {metric: [] for metric in RUNTIME_METRICS}
        run_p95: dict[str, list[float]] = {metric: [] for metric in RUNTIME_METRICS}
        throughputs: list[float] = []
        parent_throughputs: list[float] = []
        counts_total = {category: 0 for category in CATEGORIES}
        counts_total["total"] = 0
        lock_domains = {"executions": 0, "clock_store": 0, "unknown": 0}
        windows: list[float] = []
        db_bytes: list[int] = []
        wal_peaks: list[int] = []
        state_consistency: list[dict] = []
        for run_dir in groups[c]:
            manifest = load_manifest(run_dir) or {}
            run_summary = json.loads((run_dir / "summary.json").read_text(encoding="utf-8"))
            rows = read_rows(run_dir / "raw_e4.csv")
            state = run_summary.get("state_consistency", {})
            counts = run_summary["counts"]
            for category in CATEGORIES:
                counts_total[category] += int(counts.get(category, 0))
            counts_total["total"] += int(counts["total"])
            for domain, value in counts.get("lock_domain_counts", {}).items():
                lock_domains[domain] = lock_domains.get(domain, 0) + int(value)
            throughputs.append(float(run_summary["throughput"]["ops_per_second_active_window"]))
            parent_throughputs.append(float(run_summary["throughput"]["ops_per_second_parent_wall"]))
            windows.append(float(run_summary["timing"]["active_window_s"]))
            db_bytes.append(int(run_summary["database"]["db_bytes_run_end"]))
            wal_peaks.append(int(run_summary["database"]["wal_peak_bytes_max"]))
            for metric in RUNTIME_METRICS:
                values = metric_values(rows, metric, True)
                pooled[metric].extend(values)
                pooled_all[metric].extend(metric_values(rows, metric, False))
                described = describe(values)
                run_p50[metric].append(described["p50_us"])
                run_p95[metric].append(described["p95_us"])
                run_rows.append(
                    {
                        "c": c,
                        "run_index": manifest.get("run_index"),
                        "run_id": run_dir.name,
                        "metric": metric,
                        **described,
                    }
                )
            throughput_rows.append(
                {
                    "c": c,
                    "run_index": manifest.get("run_index"),
                    "run_id": run_dir.name,
                    "operations": counts["total"],
                    "active_window_s": round(float(run_summary["timing"]["active_window_s"]), 6),
                    "ops_per_second_active_window": round(
                        float(run_summary["throughput"]["ops_per_second_active_window"]), 3
                    ),
                    "ops_per_second_parent_wall": round(
                        float(run_summary["throughput"]["ops_per_second_parent_wall"]), 3
                    ),
                    "start_skew_ms": run_summary["timing"]["start_skew_ms"],
                }
            )
            failure_rows.append(
                {
                    "c": c,
                    "run_index": manifest.get("run_index"),
                    "run_id": run_dir.name,
                    "total": counts["total"],
                    **{category: counts.get(category, 0) for category in CATEGORIES},
                    "lock_executions": counts.get("lock_domain_counts", {}).get("executions", 0),
                    "lock_clock_store": counts.get("lock_domain_counts", {}).get("clock_store", 0),
                    "execution_rows": int(state.get("execution_rows", -1)),
                    "succeeded_rows": int(state.get("state_counts", {}).get("SUCCEEDED", -1)),
                    "in_progress_rows": int(state.get("state_counts", {}).get("IN_PROGRESS", -1)),
                    "failed_rows": int(state.get("state_counts", {}).get("FAILED", -1)),
                    "budget_consumed_total": int(state.get("budget_consumed_total", -1)),
                    "expected_consumed": int(state.get("expected_consumed", -1)),
                    "state_consistent": bool(state.get("consistent")),
                    "db_bytes_run_end": int(run_summary["database"]["db_bytes_run_end"]),
                    "wal_peak_bytes_max": int(run_summary["database"]["wal_peak_bytes_max"]),
                    "wal_sampler_peak_bytes": int(run_summary["database"]["wal_sampler_peak_bytes"]),
                    "wal_bytes_run_end": int(run_summary["database"]["wal_bytes_run_end"]),
                }
            )
            state_consistency.append(
                {
                    "run_index": manifest.get("run_index"),
                    "consistent": bool(state.get("consistent")),
                    "execution_rows": int(state.get("execution_rows", -1)),
                    "budget_consumed_total": int(state.get("budget_consumed_total", -1)),
                    "expected_consumed": int(state.get("expected_consumed", -1)),
                    "in_progress_rows": int(state.get("state_counts", {}).get("IN_PROGRESS", -1)),
                }
            )
            database_rows.append(
                {
                    "c": c,
                    "run_index": manifest.get("run_index"),
                    "run_id": run_dir.name,
                    "db_bytes_before_run": int(run_summary["database"]["db_bytes_before_run"]),
                    "db_bytes_run_end": int(run_summary["database"]["db_bytes_run_end"]),
                    "db_dir_bytes_run_end": int(run_summary["database"]["db_dir_bytes_run_end"]),
                    "wal_peak_bytes_max": int(run_summary["database"]["wal_peak_bytes_max"]),
                    "wal_sampler_peak_bytes": int(run_summary["database"]["wal_sampler_peak_bytes"]),
                    "wal_bytes_run_end": int(run_summary["database"]["wal_bytes_run_end"]),
                }
            )
        for metric in RUNTIME_METRICS:
            pooled_rows.append({"c": c, "metric": metric, "scope": "success", **describe(pooled[metric])})
            pooled_rows.append({"c": c, "metric": metric, "scope": "all", **describe(pooled_all[metric])})
        mean_tp = sum(throughputs) / len(throughputs)
        summary[str(c)] = {
            "runs": [path.name for path in groups[c]],
            "operations_total": counts_total["total"],
            "counts": counts_total,
            "lock_domain_counts": lock_domains,
            "pooled_success": {metric: describe(pooled[metric]) for metric in RUNTIME_METRICS},
            "pooled_all_operations": {metric: describe(pooled_all[metric]) for metric in RUNTIME_METRICS},
            "run_p50_us": {metric: run_p50[metric] for metric in RUNTIME_METRICS},
            "run_p95_us": {metric: run_p95[metric] for metric in RUNTIME_METRICS},
            "run_p50_cv_pct": {
                metric: round(100 * _sd(run_p50[metric]) / (sum(run_p50[metric]) / len(run_p50[metric])), 3)
                for metric in RUNTIME_METRICS
            },
            "throughput": {
                "per_run_ops_per_second": [round(value, 3) for value in throughputs],
                "mean_ops_per_second": round(mean_tp, 3),
                "sd_ops_per_second": round(_sd(throughputs), 3),
                "min_ops_per_second": round(min(throughputs), 3),
                "max_ops_per_second": round(max(throughputs), 3),
                "mean_bootstrap_ci95": bootstrap_mean_ci(throughputs),
                "run_cv_pct": round(100 * _sd(throughputs) / mean_tp, 3),
                "per_run_parent_wall_ops_per_second": [round(value, 3) for value in parent_throughputs],
                "active_window_s": [round(value, 6) for value in windows],
            },
            "database": {
                "db_bytes_run_end": db_bytes,
                "wal_peak_bytes_max": wal_peaks,
            },
            "state_consistency": {
                "all_runs_consistent": all(item["consistent"] for item in state_consistency),
                "per_run": state_consistency,
                "budget_consumed_total": sum(item["budget_consumed_total"] for item in state_consistency),
                "expected_consumed_total": sum(item["expected_consumed"] for item in state_consistency),
            },
        }

    baseline = summary[str(concurrencies[0])]["throughput"]["mean_ops_per_second"]
    baseline_p50 = summary[str(concurrencies[0])]["pooled_success"]["T_e2e_inc"]["p50_us"]
    baseline_p95 = summary[str(concurrencies[0])]["pooled_success"]["T_e2e_inc"]["p95_us"]
    baseline_p99 = summary[str(concurrencies[0])]["pooled_success"]["T_e2e_inc"]["p99_us"]
    baseline_reserve_p95 = summary[str(concurrencies[0])]["pooled_success"]["T_reserve"]["p95_us"]
    scaling = {}
    for c in concurrencies:
        item = summary[str(c)]
        tp = item["throughput"]["mean_ops_per_second"]
        scaling[str(c)] = {
            "throughput_ratio_vs_c1": round(tp / baseline, 3),
            "throughput_efficiency_vs_c1": round(tp / (c * baseline), 3),
            "e2e_p50_ratio_vs_c1": round(item["pooled_success"]["T_e2e_inc"]["p50_us"] / baseline_p50, 3),
            "e2e_p95_ratio_vs_c1": round(item["pooled_success"]["T_e2e_inc"]["p95_us"] / baseline_p95, 3),
            "e2e_p99_ratio_vs_c1": round(item["pooled_success"]["T_e2e_inc"]["p99_us"] / baseline_p99, 3),
            "reserve_p95_ratio_vs_c1": round(item["pooled_success"]["T_reserve"]["p95_us"] / baseline_reserve_p95, 3),
        }

    payload = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "git_sha": git_sha(),
        "branch": git_branch(),
        "experiment": "E4_CONCURRENCY",
        "bootstrap": {
            "iterations": stats.BOOTSTRAP_ITERATIONS,
            "seed": stats.BOOTSTRAP_SEED,
            "method": "nearest-rank percentiles; percentile bootstrap; 95% CI",
        },
        "concurrencies": concurrencies,
        "by_concurrency": summary,
        "scaling_vs_c1": scaling,
        "notes": {
            "throughput": (
                "ops_per_second_active_window = operations / (last operation end - first operation start) "
                "within the run; parent_wall variants include process startup and interpreter shutdown."
            ),
            "run_level_ci": (
                "Throughput CIs resample the three per-run values (n=3); they describe run-to-run spread "
                "and are not a precise population interval."
            ),
            "categories": (
                "success / expected_reject / unexpected_failure / timeout / sqlite_busy_lock are mutually "
                "exclusive; expected rejects are never counted as system anomalies."
            ),
        },
    }
    (out_dir / "summary.json").write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n"
    )

    write_csv(
        out_dir / "e4_runs.csv",
        run_rows,
        ["c", "run_index", "run_id", "metric", "n", "mean_us", "sd_us", "min_us", "p50_us", "p95_us", "p99_us", "max_us", "p50_ci95_us", "p95_ci95_us"],
    )
    write_csv(
        out_dir / "e4_pooled.csv",
        pooled_rows,
        ["c", "metric", "scope", "n", "mean_us", "sd_us", "min_us", "p50_us", "p95_us", "p99_us", "max_us", "p50_ci95_us", "p95_ci95_us"],
    )
    write_csv(
        out_dir / "e4_throughput.csv",
        throughput_rows,
        ["c", "run_index", "run_id", "operations", "active_window_s", "ops_per_second_active_window", "ops_per_second_parent_wall", "start_skew_ms"],
    )
    write_csv(
        out_dir / "e4_failures.csv",
        failure_rows,
        [
            "c", "run_index", "run_id", "total", *CATEGORIES, "lock_executions", "lock_clock_store",
            "execution_rows", "succeeded_rows", "in_progress_rows", "failed_rows",
            "budget_consumed_total", "expected_consumed", "state_consistent",
            "db_bytes_run_end", "wal_peak_bytes_max", "wal_sampler_peak_bytes", "wal_bytes_run_end",
        ],
    )
    write_csv(
        out_dir / "e4_database.csv",
        database_rows,
        ["c", "run_index", "run_id", "db_bytes_before_run", "db_bytes_run_end", "db_dir_bytes_run_end", "wal_peak_bytes_max", "wal_sampler_peak_bytes", "wal_bytes_run_end"],
    )

    inputs = {}
    for paths in groups.values():
        for path in paths:
            for name in ("raw_e4.csv", "summary.json", "run_manifest.json", "wal_samples.csv", "plan.json"):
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
