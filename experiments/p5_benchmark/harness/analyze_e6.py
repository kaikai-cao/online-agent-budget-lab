"""Read-only P5-B-E6 bottleneck decomposition over frozen E1/E2/E4 data."""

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

import statistics as stats  # noqa: E402
from common import (  # noqa: E402
    RESULTS_ROOT,
    git_branch,
    git_sha,
    new_run_id,
    sha256_file,
    write_sha256sums,
)

E1_DIR = RESULTS_ROOT / "20261211T034544Z-c33599e"
E2_DIR = RESULTS_ROOT / "20261211T034629Z-c33599e"
E4_AGG_DIR = RESULTS_ROOT / "20261211T064314Z-3c836d1-e4-aggregate"

E6_PARENT_COMMIT = "31d5e0a29b6960f9828d282d717598b7947a144b"
E6_MODE = "A"
E2_SAMPLES = 100
E2_RAW_METRICS = (
    "T_e2e_inc",
    "T_admission_inc",
    "T_verify_cli",
    "T_commit_standalone",
    "T_reserve",
    "T_handler",
    "T_complete",
)
E6_LEAF_ORDER = (
    "T_commit",
    "T_verify_cli",
    "T_admission_excl",
    "T_reserve_excl",
    "T_handler",
    "T_complete_excl",
    "T_glue",
)
E4_CONCURRENCIES = (1, 2, 4, 8)
E4_METRICS = ("T_e2e_inc", "T_verify_cli", "T_reserve", "T_complete")


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def load_rows(path: Path) -> list[dict]:
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def _mean(values: list[float]) -> float:
    return sum(values) / len(values)


def describe(values: list[float]) -> dict:
    data = [float(value) for value in values]
    if not data:
        raise ValueError("cannot describe an empty sample")
    mean = _mean(data)
    sd = (
        (sum((value - mean) ** 2 for value in data) / (len(data) - 1)) ** 0.5
        if len(data) > 1
        else 0.0
    )
    return {
        "n": len(data),
        "mean_us": round(mean, 3),
        "sd_us": round(sd, 3),
        "min_us": round(min(data), 3),
        "max_us": round(max(data), 3),
        "p50_us": round(stats.percentile_nearest_rank(data, 50), 3),
        "p95_us": round(stats.percentile_nearest_rank(data, 95), 3),
        "p99_us": round(stats.percentile_nearest_rank(data, 99), 3),
    }


def pivot_e2() -> dict[str, list[float]]:
    rows = load_rows(E2_DIR / "raw_e2.csv")
    by_metric: dict[str, dict[int, float]] = {}
    operation_by_key: dict[tuple[str, int], str] = {}
    for row in rows:
        metric = row["metric"]
        sample = int(row["sample"])
        key = (metric, sample)
        value = float(row["value_us"])
        operation_id = row["operation_id"]
        if key in by_metric.get(metric, {}):
            raise RuntimeError(f"duplicate E2 sample {key}")
        if key in operation_by_key and operation_by_key[key] != operation_id:
            raise RuntimeError(f"E2 operation_id mismatch for {key}")
        operation_by_key[key] = operation_id
        by_metric.setdefault(metric, {})[sample] = value

    for metric in E2_RAW_METRICS:
        if metric not in by_metric:
            raise RuntimeError(f"E2 metric missing: {metric}")
    sample_sets = [set(by_metric[metric]) for metric in E2_RAW_METRICS]
    if any(samples != sample_sets[0] for samples in sample_sets):
        raise RuntimeError("E2 metric sample sets are not aligned")
    if len(sample_sets[0]) != E2_SAMPLES:
        raise RuntimeError("E2 sample count is not 100")
    operation_ids = {
        operation_by_key[("T_e2e_inc", sample)] for sample in sample_sets[0]
    }
    if len(operation_ids) != E2_SAMPLES:
        raise RuntimeError("E2 operation_id values are not unique")
    ordered = sorted(sample_sets[0])
    return {
        metric: [by_metric[metric][sample] for sample in ordered]
        for metric in E2_RAW_METRICS
    }


def derive_e2_leaves(e2: dict[str, list[float]]) -> dict[str, list[float]]:
    n = len(e2["T_e2e_inc"])
    admission_excl = [
        e2["T_admission_inc"][i] - e2["T_commit_standalone"][i] - e2["T_verify_cli"][i]
        for i in range(n)
    ]
    glue = [
        e2["T_e2e_inc"][i]
        - e2["T_admission_inc"][i]
        - e2["T_reserve"][i]
        - e2["T_handler"][i]
        - e2["T_complete"][i]
        for i in range(n)
    ]
    leaves = {
        "T_commit": list(e2["T_commit_standalone"]),
        "T_verify_cli": list(e2["T_verify_cli"]),
        "T_admission_excl": admission_excl,
        "T_reserve_excl": list(e2["T_reserve"]),
        "T_handler": list(e2["T_handler"]),
        "T_complete_excl": list(e2["T_complete"]),
        "T_glue": glue,
    }
    if any(len(values) != n for values in leaves.values()):
        raise RuntimeError("E2 leaf sample count mismatch")
    return leaves


def compute_single_agent() -> dict:
    pivot = pivot_e2()
    leaves = derive_e2_leaves(pivot)
    e2e = pivot["T_e2e_inc"]
    e2e_mean = _mean(e2e)
    described = {name: describe(values) for name, values in leaves.items()}
    shares = {
        name: round(_mean(values) / e2e_mean * 100.0, 3)
        for name, values in leaves.items()
    }
    leaf_mean_sum = sum(_mean(values) for values in leaves.values())
    share_sum = round(sum(shares.values()), 3)

    max_sample_error = 0.0
    for index in range(len(e2e)):
        reconstructed = sum(values[index] for values in leaves.values())
        max_sample_error = max(max_sample_error, abs(reconstructed - e2e[index]))
    if max_sample_error > 0.001:
        raise RuntimeError(f"E2 decomposition mismatch: {max_sample_error}")
    if abs(leaf_mean_sum - e2e_mean) > 0.001:
        raise RuntimeError("E2 leaf mean sum does not match T_e2e_inc mean")
    if abs(share_sum - 100.0) > 0.01:
        raise RuntimeError(f"E2 leaf share sum is {share_sum}, not 100")

    negative_admission = [
        {"sample": index, "value_us": round(value, 3)}
        for index, value in enumerate(leaves["T_admission_excl"])
        if value < 0
    ]
    if len(negative_admission) != 2:
        raise RuntimeError("expected exactly two negative derived admission samples")

    summary = load_json(E2_DIR / "summary.json")
    reported_samples = summary.get("samples", 0)
    if isinstance(reported_samples, dict):
        reported_samples = reported_samples.get("T_e2e_inc", 0)
    if int(reported_samples or 0) != len(e2e):
        raise RuntimeError("E2 summary sample count mismatch")
    for metric in E2_RAW_METRICS:
        reported = summary["metrics"][metric]["mean_us"]
        if abs(float(reported) - _mean(pivot[metric])) > 0.01:
            raise RuntimeError(f"E2 summary mean mismatch for {metric}")

    return {
        "experiment": "E2_SINGLE_AGENT",
        "mode": E6_MODE,
        "samples": len(e2e),
        "e2e": describe(e2e),
        "leaf_nodes": described,
        "share_pct": shares,
        "leaf_mean_sum_us": round(leaf_mean_sum, 3),
        "share_sum_pct": share_sum,
        "decomposition_check": {
            "max_sample_abs_error_us": round(max_sample_error, 6),
            "leaf_mean_sum_minus_e2e_us": round(leaf_mean_sum - e2e_mean, 6),
            "share_sum_pct": share_sum,
        },
        "negative_admission_excl": {
            "count": len(negative_admission),
            "samples": negative_admission,
            "min_us": round(min(leaves["T_admission_excl"]), 3),
            "policy": "retained; no clamping and no outlier removal",
        },
    }


def compute_concurrency() -> dict:
    summary = load_json(E4_AGG_DIR / "summary.json")
    if list(summary.get("concurrencies", [])) != list(E4_CONCURRENCIES):
        raise RuntimeError("E4 concurrency matrix is not c=1/2/4/8")
    base = summary["by_concurrency"]["1"]
    base_throughput = float(base["throughput"]["mean_ops_per_second"])
    base_metrics = {
        metric: base["pooled_success"][metric] for metric in E4_METRICS
    }

    by_c: dict[str, dict] = {}
    csv_rows: list[dict] = []
    for c in E4_CONCURRENCIES:
        block = summary["by_concurrency"][str(c)]
        operations_total = int(block["operations_total"])
        if operations_total != c * 20 * 3:
            raise RuntimeError(f"E4 c={c} operation total mismatch")
        counts = block["counts"]
        if int(counts["success"]) != operations_total:
            raise RuntimeError(f"E4 c={c} success count mismatch")
        if int(counts["total"]) != operations_total:
            raise RuntimeError(f"E4 c={c} total count mismatch")
        throughput = block["throughput"]
        throughput_mean = float(throughput["mean_ops_per_second"])
        entry = {
            "c": c,
            "operations_total": operations_total,
            "success": int(counts["success"]),
            "throughput": {
                "mean_ops_per_second": round(throughput_mean, 3),
                "sd_ops_per_second": round(float(throughput["sd_ops_per_second"]), 3),
                "min_ops_per_second": round(float(throughput["min_ops_per_second"]), 3),
                "max_ops_per_second": round(float(throughput["max_ops_per_second"]), 3),
                "ratio_vs_c1": round(throughput_mean / base_throughput, 3),
                "efficiency_vs_c1": round(throughput_mean / (c * base_throughput), 3),
            },
            "metrics": {},
        }
        for metric in E4_METRICS:
            pooled = block["pooled_success"][metric]
            base_pooled = base_metrics[metric]
            item = {
                "n": int(pooled["n"]),
                "mean_us": round(float(pooled["mean_us"]), 3),
                "p50_us": round(float(pooled["p50_us"]), 3),
                "p95_us": round(float(pooled["p95_us"]), 3),
                "p99_us": round(float(pooled["p99_us"]), 3),
            }
            for percentile in ("p50_us", "p95_us", "p99_us"):
                item[f"{percentile}_ratio_vs_c1"] = round(
                    float(pooled[percentile]) / float(base_pooled[percentile]), 3
                )
            entry["metrics"][metric] = item
            csv_rows.append({
                "experiment": "E4_CONCURRENCY",
                "c": c,
                "operations_total": operations_total,
                "success": int(counts["success"]),
                "throughput_mean_ops_per_second": entry["throughput"]["mean_ops_per_second"],
                "throughput_ratio_vs_c1": entry["throughput"]["ratio_vs_c1"],
                "metric": metric,
                "n": item["n"],
                "mean_us": item["mean_us"],
                "p50_us": item["p50_us"],
                "p95_us": item["p95_us"],
                "p99_us": item["p99_us"],
                "p50_ratio_vs_c1": item["p50_us_ratio_vs_c1"],
                "p95_ratio_vs_c1": item["p95_us_ratio_vs_c1"],
                "p99_ratio_vs_c1": item["p99_us_ratio_vs_c1"],
            })
        by_c[str(c)] = entry

    return {
        "experiment": "E4_CONCURRENCY",
        "source": E4_AGG_DIR.relative_to(REPO).as_posix(),
        "concurrencies": list(E4_CONCURRENCIES),
        "by_c": by_c,
        "csv_rows": csv_rows,
        "unclassified_overhead": (
            "E4 records only T_e2e_inc, T_verify_cli, T_reserve and T_complete. "
            "It has no T_commit, T_admission_excl or T_handler leaves, so no full "
            "concurrency percentage decomposition is reported."
        ),
    }


def compute_e1_reference() -> dict:
    summary = load_json(E1_DIR / "summary.json")
    metrics = {
        name: {
            key: value.get(key)
            for key in ("n", "mean_us", "sd_us", "min_us", "p50_us", "p95_us", "max_us")
        }
        for name, value in summary["metrics"].items()
    }
    return {
        "experiment": "E1_CRYPTO_REFERENCE",
        "source": E1_DIR.relative_to(REPO).as_posix(),
        "metrics": metrics,
        "usage": "context only; not added to E2 leaves and not pooled with E4",
    }


def collect_input_hashes() -> dict[str, str]:
    inputs = {}
    for directory in (E1_DIR, E2_DIR, E4_AGG_DIR):
        for path in sorted(directory.rglob("*")):
            if path.is_file():
                inputs[path.relative_to(REPO).as_posix()] = sha256_file(path)
    return inputs


def write_csv(path: Path, rows: list[dict], fields: list[str]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out-dir", default=None)
    args = parser.parse_args()
    out_dir = Path(args.out_dir) if args.out_dir else RESULTS_ROOT / f"{new_run_id()}-e6-aggregate"
    out_dir.mkdir(parents=True, exist_ok=False)

    single = compute_single_agent()
    concurrency = compute_concurrency()
    e1_reference = compute_e1_reference()
    csv_rows = concurrency.pop("csv_rows")

    breakdown_rows = []
    for metric in ("T_e2e_inc", *E6_LEAF_ORDER):
        source = single["e2e"] if metric == "T_e2e_inc" else single["leaf_nodes"][metric]
        breakdown_rows.append({
            "metric": metric,
            "role": "denominator" if metric == "T_e2e_inc" else "exclusive_leaf",
            "n": source["n"],
            "mean_us": source["mean_us"],
            "sd_us": source["sd_us"],
            "min_us": source["min_us"],
            "max_us": source["max_us"],
            "p50_us": source["p50_us"],
            "p95_us": source["p95_us"],
            "p99_us": source["p99_us"],
            "share_pct": 100.0 if metric == "T_e2e_inc" else single["share_pct"][metric],
        })

    write_csv(
        out_dir / "e6_single_agent_breakdown.csv",
        breakdown_rows,
        [
            "metric", "role", "n", "mean_us", "sd_us", "min_us", "max_us",
            "p50_us", "p95_us", "p99_us", "share_pct",
        ],
    )
    write_csv(
        out_dir / "e6_concurrency.csv",
        csv_rows,
        [
            "experiment", "c", "operations_total", "success",
            "throughput_mean_ops_per_second", "throughput_ratio_vs_c1",
            "metric", "n", "mean_us", "p50_us", "p95_us", "p99_us",
            "p50_ratio_vs_c1", "p95_ratio_vs_c1", "p99_ratio_vs_c1",
        ],
    )

    summary = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "experiment": "E6_BOTTLENECK_DECOMPOSITION",
        "parent_commit": E6_PARENT_COMMIT,
        "git_sha": git_sha(),
        "branch": git_branch(),
        "mode": E6_MODE,
        "experiment_type": "read_only_data_aggregation",
        "scope": "No benchmark rerun; no Runtime, Store, protocol, E1-E5 data or report modification.",
        "single_agent": single,
        "concurrency": concurrency,
        "e1_reference_only": e1_reference,
        "separation": {
            "e2_and_e4_statistics_merged": False,
            "e5_persistence_increment_merged_into_e2_shares": False,
            "verify_core_added_to_mode_a_leaf_set": False,
            "process_start_or_protocol_io_added_to_mode_a_leaf_set": False,
        },
        "interpretation_limits": [
            "Mode A treats T_verify_cli as one complete leaf including subprocess startup and protocol IO; it is not the pure Groth16 math core.",
            "Setup and Prove occur outside Runtime T_e2e_inc.",
            "T_admission_excl is a derived value; two negative samples are retained without clamping.",
            "E4 lacks Commit, Admission and Handler leaves; no full concurrency percentage decomposition is claimed.",
            "The association between persistence-path tail growth and E2E tail growth is evidence of a bottleneck locus, not proof of SQLite internal lock-wait or fsync root cause.",
            "E2 and E4 use different workloads; cross-experiment comparisons are mechanism explanations only.",
        ],
    }
    (out_dir / "e6_summary.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8", newline="\n",
    )

    inputs = collect_input_hashes()
    (out_dir / "inputs_sha256.json").write_text(
        json.dumps(inputs, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8", newline="\n",
    )
    commands = [
        "python -m pytest experiments/p5_benchmark/tests -q",
        "python -m pytest experiments/p5_benchmark/tests/test_e6_harness.py -q",
        "python experiments/p5_benchmark/harness/validate_e6.py --all",
        "python experiments/p5_benchmark/harness/analyze_e6.py",
        "git diff --check",
        "git status --short",
    ]
    (out_dir / "command_history.txt").write_text(
        "\n".join(commands) + "\n", encoding="utf-8", newline="\n"
    )
    write_sha256sums(out_dir)
    print(str(out_dir))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
