"""Aggregate E3 runtime/prove run directories into k-level statistics.

Runtime and Prove series are aggregated independently; nothing here mixes the
two measurement paths. All numbers are recomputed from the raw per-call CSVs.
"""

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

import statistics as stats
from common import RESULTS_ROOT, git_branch, git_sha, new_run_id, sha256_file, write_sha256sums

RUNTIME_METRICS = ["T_e2e_inc", "T_verify_cli", "T_reserve", "T_complete"]
PROVE_METRICS = ["T_prove"]


def read_rows(path: Path) -> list[dict]:
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def load_manifest(run_dir: Path) -> dict | None:
    path = run_dir / "run_manifest.json"
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def collect(experiment: str) -> dict[int, list[Path]]:
    groups: dict[int, list[Path]] = {}
    for path in sorted(RESULTS_ROOT.iterdir()):
        if not path.is_dir():
            continue
        manifest = load_manifest(path)
        if not manifest or manifest.get("experiment") != experiment:
            continue
        k = int(manifest["k"])
        groups.setdefault(k, []).append(path)
    for k in groups:
        groups[k].sort(key=lambda item: int(load_manifest(item)["run_index"]))
    return groups


def describe(values: list[float], use_bootstrap: bool = True) -> dict:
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


def _sd(values: list[float]) -> float:
    if len(values) < 2:
        return 0.0
    mean = sum(values) / len(values)
    return (sum((value - mean) ** 2 for value in values) / (len(values) - 1)) ** 0.5


def slope_per_sample(values: list[float]) -> float:
    n = len(values)
    if n < 2:
        return 0.0
    mean_x = (n - 1) / 2
    mean_y = sum(values) / n
    numerator = sum((index - mean_x) * (value - mean_y) for index, value in enumerate(values))
    denominator = sum((index - mean_x) ** 2 for index in range(n))
    return numerator / denominator


def fit(points: list[tuple[float, float]]) -> dict:
    n = len(points)
    mean_x = sum(point[0] for point in points) / n
    mean_y = sum(point[1] for point in points) / n
    sxx = sum((point[0] - mean_x) ** 2 for point in points)
    sxy = sum((point[0] - mean_x) * (point[1] - mean_y) for point in points)
    slope = sxy / sxx
    intercept = mean_y - slope * mean_x
    residuals = [point[1] - (intercept + slope * point[0]) for point in points]
    ss_res = sum(value**2 for value in residuals)
    ss_tot = sum((point[1] - mean_y) ** 2 for point in points)
    return {
        "slope_us_per_k": round(slope, 3),
        "intercept_us": round(intercept, 3),
        "r2": round(1 - ss_res / ss_tot, 6) if ss_tot else 0.0,
        "points": [{"k": point[0], "value_us": point[1]} for point in points],
    }


def series_semantics() -> dict:
    """State what the k axis means for each series (P5-B-E3-R1 correction)."""
    return {
        "runtime_k": (
            "k is the consecutive-call sequence length. Calls are grouped into sequences of k in "
            "runtime_cumulative.csv and the cumulative verify cost is reset at each sequence boundary. "
            "The per-call code path is identical for every k, so the k axis measures grouping, not workload."
        ),
        "prove_k": (
            "k is a collection-block label only. Each block is an independent time window holding 3 runs x "
            "100 prove samples; the Prove workload, the setup and the proving key are identical in every "
            "block. Prove cost does not depend on k and no k-effect fit is reported."
        ),
    }


def build_fits(runtime_k_summary: dict, ks: list[int]) -> dict:
    """Runtime-only fits; the Prove series intentionally has no k-effect fit."""
    return {
        "runtime_e2e_p50_vs_sequence_length": fit(
            [(k, runtime_k_summary[str(k)]["pooled"]["T_e2e_inc"]["p50_us"]) for k in ks]
        ),
        "runtime_verify_p50_vs_sequence_length": fit(
            [(k, runtime_k_summary[str(k)]["pooled"]["T_verify_cli"]["p50_us"]) for k in ks]
        ),
        "runtime_reserve_p50_vs_sequence_length": fit(
            [(k, runtime_k_summary[str(k)]["pooled"]["T_reserve"]["p50_us"]) for k in ks]
        ),
        "note": (
            "These slopes are a no-trend diagnostic over sequence lengths, not a causal k effect. "
            "E3-Prove has no equivalent fit: its k values are collection-block labels."
        ),
    }


def build_prove_block_spread(prove_k_summary: dict, ks: list[int]) -> dict:
    """Between-block variation for E3-Prove, without any k-slope interpretation."""
    by_block = {str(k): prove_k_summary[str(k)]["pooled"]["p50_us"] for k in ks}
    values = [by_block[str(k)] for k in ks]
    mean = sum(values) / len(values)
    return {
        "blocks": ks,
        "p50_us_by_block": by_block,
        "max_minus_min_us": round(max(values) - min(values), 3),
        "spread_pct_of_mean": round(100 * (max(values) - min(values)) / mean, 3),
        "cv_pct_across_blocks": round(100 * _sd(values) / mean, 3),
        "note": (
            "k is a collection-block label; the spread describes time-window to time-window variation "
            "(shared desktop, no isolation) and must not be read as a k effect."
        ),
    }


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

    out_dir = Path(args.out_dir) if args.out_dir else RESULTS_ROOT / f"{new_run_id()}-e3-aggregate"
    out_dir.mkdir(parents=True, exist_ok=False)

    runtime_groups = collect("E3_RUNTIME")
    prove_groups = collect("E3_PROVE")
    ks = sorted(set(runtime_groups) | set(prove_groups))
    for k in ks:
        if len(runtime_groups.get(k, [])) < 3:
            raise SystemExit(f"k={k}: runtime needs >= 3 runs, found {len(runtime_groups.get(k, []))}")
        if len(prove_groups.get(k, [])) < 3:
            raise SystemExit(f"k={k}: prove needs >= 3 runs, found {len(prove_groups.get(k, []))}")

    runtime_rows: list[dict] = []
    runtime_pooled: list[dict] = []
    runtime_cumulative: list[dict] = []
    runtime_k_summary: dict[str, dict] = {}
    for k in ks:
        pooled: dict[str, list[float]] = {metric: [] for metric in RUNTIME_METRICS}
        run_p50: dict[str, list[float]] = {metric: [] for metric in RUNTIME_METRICS}
        slopes: list[float] = []
        sequence_means: list[float] = []
        for run_dir in runtime_groups.get(k, []):
            manifest = load_manifest(run_dir) or {}
            summary = json.loads((run_dir / "summary.json").read_text(encoding="utf-8"))
            rows = read_rows(run_dir / "raw_e3_runtime.csv")
            sizes = read_rows(run_dir / "raw_e3_sizes.csv")
            for metric in RUNTIME_METRICS:
                values = [float(row["value_us"]) for row in rows if row["metric"] == metric]
                pooled[metric].extend(values)
                described = describe(values)
                run_p50[metric].append(described["p50_us"])
                runtime_rows.append({"k": k, "run_index": manifest.get("run_index"), "run_id": run_dir.name, "metric": metric, **described})
            slack = summary["cumulative"]
            slope = slope_per_sample([float(item["cum_verify_us"]) for item in sizes])
            slopes.append(slope)
            sequence = summary["sequence"]
            sequence_means.append(sequence["verify_us_per_sequence_mean"])
            runtime_rows.append(
                {
                    "k": k,
                    "run_index": manifest.get("run_index"),
                    "run_id": run_dir.name,
                    "metric": "CUMULATIVE",
                    "n": len(sizes),
                    "mean_us": slack["verify_us_total"],
                    "sd_us": "",
                    "min_us": "",
                    "max_us": "",
                    "p50_us": "",
                    "p95_us": "",
                    "p99_us": "",
                    "p50_ci95_us": "",
                    "p95_ci95_us": "",
                    "verify_us_total": slack["verify_us_total"],
                    "verify_slope_us_per_call": round(slope, 3),
                    "e2e_us_total": slack["e2e_us_total"],
                    "db_bytes_first": summary["database"]["db_bytes_first"],
                    "db_bytes_last": summary["database"]["db_bytes_last"],
                    "db_dir_bytes_last": summary["database"]["db_dir_bytes_last"],
                    "wal_peak_bytes_max": summary["database"]["wal_peak_bytes_max"],
                    "sequence_count": sequence["count"],
                    "sequence_verify_mean_us": sequence["verify_us_per_sequence_mean"],
                }
            )
            for item in sizes:
                runtime_cumulative.append(
                    {
                        "k": k,
                        "run_index": manifest.get("run_index"),
                        "sample": item["sample"],
                        "sequence": item["sequence"],
                        "position": item["position"],
                        "db_bytes": item["db_bytes"],
                        "db_dir_bytes": item["db_dir_bytes"],
                        "wal_peak_bytes": item["wal_peak_bytes"],
                        "cum_verify_us": item["cum_verify_us"],
                        "seq_cum_verify_us": item["seq_cum_verify_us"],
                        "cum_e2e_us": item["cum_e2e_us"],
                    }
                )
        for metric in RUNTIME_METRICS:
            runtime_pooled.append({"k": k, "metric": metric, **describe(pooled[metric])})
        runtime_k_summary[str(k)] = {
            "runs": [path.name for path in runtime_groups[k]],
            "pooled": {metric: describe(pooled[metric]) for metric in RUNTIME_METRICS},
            "run_p50_us": {metric: run_p50[metric] for metric in RUNTIME_METRICS},
            "run_p50_cv_pct": {
                metric: round(100 * _sd(run_p50[metric]) / (sum(run_p50[metric]) / len(run_p50[metric])), 3)
                for metric in RUNTIME_METRICS
            },
            "verify_slope_us_per_call_mean": round(sum(slopes) / len(slopes), 3),
            "verify_slope_us_per_call_runs": [round(value, 3) for value in slopes],
            "sequence_verify_mean_us": round(sum(sequence_means) / len(sequence_means), 3),
        }

    prove_rows: list[dict] = []
    prove_pooled: list[dict] = []
    prove_cumulative: list[dict] = []
    prove_k_summary: dict[str, dict] = {}
    for k in ks:
        pooled = []
        run_p50 = []
        slopes = []
        for run_dir in prove_groups.get(k, []):
            manifest = load_manifest(run_dir) or {}
            rows = read_rows(run_dir / "raw_e3_prove.csv")
            values = [float(row["value_us"]) for row in rows]
            pooled.extend(values)
            described = describe(values)
            run_p50.append(described["p50_us"])
            prove_rows.append({"k": k, "run_index": manifest.get("run_index"), "run_id": run_dir.name, "metric": "T_prove", **described})
            cumulative = []
            running = 0.0
            for index, value in enumerate(values):
                running += value
                cumulative.append(running)
                prove_cumulative.append({"k": k, "run_index": manifest.get("run_index"), "sample": index, "cum_prove_us": round(running, 3)})
            slopes.append(slope_per_sample(cumulative))
        described = describe(pooled)
        prove_pooled.append({"k": k, "metric": "T_prove", **described})
        prove_k_summary[str(k)] = {
            "runs": [path.name for path in prove_groups[k]],
            "pooled": described,
            "run_p50_us": run_p50,
            "run_p50_cv_pct": round(100 * _sd(run_p50) / (sum(run_p50) / len(run_p50)), 3),
            "prove_slope_us_per_sample_mean": round(sum(slopes) / len(slopes), 3),
            "prove_slope_us_per_sample_runs": [round(value, 3) for value in slopes],
        }

    write_csv(
        out_dir / "runtime_runs.csv",
        runtime_rows,
        [
            "k", "run_index", "run_id", "metric", "n", "mean_us", "sd_us", "min_us", "p50_us", "p95_us",
            "p99_us", "max_us", "p50_ci95_us", "p95_ci95_us", "verify_us_total",
            "verify_slope_us_per_call", "e2e_us_total", "db_bytes_first", "db_bytes_last",
            "db_dir_bytes_last", "wal_peak_bytes_max", "sequence_count", "sequence_verify_mean_us",
        ],
    )
    write_csv(
        out_dir / "runtime_pooled.csv",
        runtime_pooled,
        ["k", "metric", "n", "mean_us", "sd_us", "min_us", "p50_us", "p95_us", "p99_us", "max_us", "p50_ci95_us", "p95_ci95_us"],
    )
    write_csv(
        out_dir / "runtime_cumulative.csv",
        runtime_cumulative,
        ["k", "run_index", "sample", "sequence", "position", "db_bytes", "db_dir_bytes", "wal_peak_bytes", "cum_verify_us", "seq_cum_verify_us", "cum_e2e_us"],
    )
    write_csv(
        out_dir / "prove_runs.csv",
        prove_rows,
        ["k", "run_index", "run_id", "metric", "n", "mean_us", "sd_us", "min_us", "p50_us", "p95_us", "p99_us", "max_us", "p50_ci95_us", "p95_ci95_us"],
    )
    write_csv(
        out_dir / "prove_pooled.csv",
        prove_pooled,
        ["k", "metric", "n", "mean_us", "sd_us", "min_us", "p50_us", "p95_us", "p99_us", "max_us", "p50_ci95_us", "p95_ci95_us"],
    )
    write_csv(
        out_dir / "prove_cumulative.csv",
        prove_cumulative,
        ["k", "run_index", "sample", "cum_prove_us"],
    )

    summary = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "git_sha": git_sha(),
        "branch": git_branch(),
        "bootstrap": {"iterations": stats.BOOTSTRAP_ITERATIONS, "seed": stats.BOOTSTRAP_SEED, "method": "nearest-rank, percentile bootstrap"},
        "ks": ks,
        "series_semantics": series_semantics(),
        "runtime": runtime_k_summary,
        "prove": prove_k_summary,
        "fits": build_fits(runtime_k_summary, ks),
        "prove_block_spread": build_prove_block_spread(prove_k_summary, ks),
    }
    (out_dir / "summary.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n"
    )
    inputs = {}
    for group in (runtime_groups, prove_groups):
        for paths in group.values():
            for path in paths:
                for name in ("raw_e3_runtime.csv", "raw_e3_prove.csv", "raw_e3_sizes.csv", "summary.json", "run_manifest.json"):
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
