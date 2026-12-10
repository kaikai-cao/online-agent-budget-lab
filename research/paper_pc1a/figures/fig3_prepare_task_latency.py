"""Figure 3: prepare_task latency distribution from the raw S1.4 samples.

Reads only the frozen benchmark artifacts and regenerates the SVG.
No samples are dropped, clipped or synthesised.
"""

import csv
import json
import math
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parents[3]
RAW = ROOT / "experiments/s1_4_runtime_benchmark/results/prepare_task_raw.csv"
SUMMARY = ROOT / "experiments/s1_4_runtime_benchmark/results/summary.json"
OUT = Path(__file__).resolve().with_name("fig3_prepare_task_latency.svg")


def load_groups():
    groups = {"direct": [], "delegated": []}
    with RAW.open(newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            groups[row["group"].strip().lower()].append(float(row["elapsed_ns"]) / 1e6)
    return groups


def percentile_linear(values, q):
    ordered = sorted(values)
    k = q * (len(ordered) - 1)
    lo = int(math.floor(k))
    hi = min(lo + 1, len(ordered) - 1)
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (k - lo)


def percentile_nearest_rank(values, q):
    ordered = sorted(values)
    return ordered[max(0, math.ceil(q * len(ordered)) - 1)]


def load_summary():
    with SUMMARY.open(encoding="utf-8") as handle:
        return json.load(handle)


def find_value(node, wanted, tol=5e-3):
    if isinstance(node, dict):
        for value in node.values():
            if find_value(value, wanted, tol):
                return True
    elif isinstance(node, list):
        return any(find_value(value, wanted, tol) for value in node)
    elif isinstance(node, (int, float)):
        return abs(float(node) - wanted) <= tol
    return False


def main():
    groups = load_groups()
    summary = load_summary()
    stats = {}
    for name in ("direct", "delegated"):
        values = groups[name]
        stats[name] = {
            "n": len(values),
            "median": percentile_linear(values, 0.50),
            "p95_linear": percentile_linear(values, 0.95),
            "p95_nearest": percentile_nearest_rank(values, 0.95),
        }
        if len(values) != 200:
            raise SystemExit(f"{name}: expected 200 samples, found {len(values)}")

    for name in ("direct", "delegated"):
        p95 = stats[name]["p95_linear"]
        if not find_value(summary, p95) and not find_value(
            summary, stats[name]["p95_nearest"]
        ):
            raise SystemExit(f"{name}: p95 does not match summary.json")
        if not find_value(summary, stats[name]["median"]):
            raise SystemExit(f"{name}: median does not match summary.json")

    print("direct    n=%d median=%.4f ms p95=%.4f ms" % (
        stats["direct"]["n"], stats["direct"]["median"], stats["direct"]["p95_linear"]))
    print("delegated n=%d median=%.4f ms p95=%.4f ms" % (
        stats["delegated"]["n"], stats["delegated"]["median"], stats["delegated"]["p95_linear"]))
    print("checked against", SUMMARY.relative_to(ROOT))

    frozen = {
        "direct": summary["prepare_task_direct"],
        "delegated": summary["prepare_task_delegated"],
    }
    for name in ("direct", "delegated"):
        record = frozen[name]
        if abs(record["median_ms"] - stats[name]["median"]) > 0.001:
            raise SystemExit(f"{name}: median deviates from summary.json")
        if abs(record["p95_ms"] - stats[name]["p95_linear"]) > 0.01:
            raise SystemExit(f"{name}: p95 deviates from summary.json")

    fig, ax = plt.subplots(figsize=(8.0, 5.0), dpi=110)
    colors = {"direct": "#1f4e79", "delegated": "#c55a11"}
    labels = {"direct": "Direct prepare_task", "delegated": "Delegated prepare_task"}
    for name in ("direct", "delegated"):
        values = sorted(groups[name])
        ys = [(i + 1) / len(values) for i in range(len(values))]
        ax.step(values, ys, where="post", color=colors[name], linewidth=1.8,
                label="%s (n=%d)" % (labels[name], len(values)))
        ax.plot(values, ys, linestyle="none", marker=".", markersize=1.6,
                color=colors[name], alpha=0.55)
        median = frozen[name]["median_ms"]
        p95 = frozen[name]["p95_ms"]
        ax.axvline(median, color=colors[name], linestyle="--", linewidth=0.9, alpha=0.8)
        ax.axvline(p95, color=colors[name], linestyle=":", linewidth=0.9, alpha=0.8)
        ax.annotate("median %.4f ms\np95 %.4f ms" % (median, p95),
                    xy=(median, 0.5), xytext=(median * 1.35, 0.24 + 0.1 * (name == "direct")),
                    fontsize=8, color=colors[name])

    ax.set_xscale("log")
    ax.set_xlabel("prepare_task latency per sample (ms, log scale)")
    ax.set_ylabel("empirical CDF over raw samples")
    ax.set_title("Direct vs delegated prepare_task, 400 raw samples (200 per group)")
    ax.set_ylim(0.0, 1.02)
    ax.grid(True, which="both", linewidth=0.4, alpha=0.35)
    ax.legend(loc="lower right", fontsize=8.5, frameon=True)
    fig.text(0.01, 0.012,
             "Warm-up iterations excluded; single host, single build; host-side preparation only, "
             "not proof verification or dispatch latency.",
             fontsize=7, color="#555")
    fig.tight_layout(rect=(0, 0.03, 1, 1))
    fig.savefig(OUT, format="svg")
    print("wrote", OUT.relative_to(ROOT))


if __name__ == "__main__":
    main()
