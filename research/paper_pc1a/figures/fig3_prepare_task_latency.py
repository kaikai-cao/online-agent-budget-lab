"""Figure 3: prepare_task latency distribution from the raw S1.4 samples.

Reads only the frozen benchmark artifacts and regenerates the SVG.
No samples are dropped, clipped or synthesised.

Statistics are asserted against explicit fields of `summary.json`:
  summary["prepare_task_direct"]["median_ms"] / ["p95_ms"]
  summary["prepare_task_delegated"]["median_ms"] / ["p95_ms"]
Median is the arithmetic middle of the sorted samples; p95 uses the nearest-rank
definition, ordered[ceil(0.95 * n) - 1], which reproduces the frozen values in
summary.json. Linear interpolation is not used for p95.
"""

import csv
import json
import math
import statistics
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parents[3]
RAW = ROOT / "experiments/s1_4_runtime_benchmark/results/prepare_task_raw.csv"
SUMMARY = ROOT / "experiments/s1_4_runtime_benchmark/results/summary.json"
OUT = Path(__file__).resolve().with_name("fig3_prepare_task_latency.svg")

FROZEN_KEYS = {
    "direct": "prepare_task_direct",
    "delegated": "prepare_task_delegated",
}
TOLERANCE_MS = 1e-4


def load_groups():
    groups = {"direct": [], "delegated": []}
    with RAW.open(newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            groups[row["group"].strip().lower()].append(float(row["elapsed_ns"]) / 1e6)
    return groups


def nearest_rank(values, q):
    ordered = sorted(values)
    return ordered[max(0, math.ceil(q * len(ordered)) - 1)]


def main():
    groups = load_groups()
    with SUMMARY.open(encoding="utf-8") as handle:
        summary = json.load(handle)

    for name in ("direct", "delegated"):
        if len(groups[name]) != 200:
            raise SystemExit(f"{name}: expected 200 samples, found {len(groups[name])}")

    computed = {}
    for name in ("direct", "delegated"):
        computed[name] = {
            "n": len(groups[name]),
            "median": statistics.median(groups[name]),
            "p95_nearest_rank": nearest_rank(groups[name], 0.95),
        }
        record = summary[FROZEN_KEYS[name]]
        if abs(record["median_ms"] - computed[name]["median"]) > TOLERANCE_MS:
            raise SystemExit(
                f"{name}: median {computed[name]['median']:.5f} ms deviates from "
                f"summary[{FROZEN_KEYS[name]}]['median_ms'] = {record['median_ms']}"
            )
        if abs(record["p95_ms"] - computed[name]["p95_nearest_rank"]) > TOLERANCE_MS:
            raise SystemExit(
                f"{name}: nearest-rank p95 {computed[name]['p95_nearest_rank']:.5f} ms "
                f"deviates from summary[{FROZEN_KEYS[name]}]['p95_ms'] = {record['p95_ms']}"
            )

    for name in ("direct", "delegated"):
        record = summary[FROZEN_KEYS[name]]
        print(
            "%s n=%d median=%.5f ms (frozen %.5f) p95=%.5f ms (frozen %.5f, nearest-rank)"
            % (
                name,
                computed[name]["n"],
                computed[name]["median"],
                record["median_ms"],
                computed[name]["p95_nearest_rank"],
                record["p95_ms"],
            )
        )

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
        median = summary[FROZEN_KEYS[name]]["median_ms"]
        p95 = summary[FROZEN_KEYS[name]]["p95_ms"]
        ax.axvline(median, color=colors[name], linestyle="--", linewidth=0.9, alpha=0.8)
        ax.axvline(p95, color=colors[name], linestyle=":", linewidth=0.9, alpha=0.8)
        if name == "delegated":
            label_xy, align = (median * 0.97, 0.80), "right"
        else:
            label_xy, align = (median * 1.35, 0.34), "left"
        ax.annotate("median %.5f ms\np95 %.4f ms (nearest-rank)" % (median, p95),
                    xy=(median, 0.5), xytext=label_xy, ha=align,
                    fontsize=8, color=colors[name])

    ax.set_xscale("log")
    ax.set_xticks([0.1, 0.2, 0.5, 1.0, 2.0, 5.0, 10.0])
    ax.set_xticklabels(["0.1", "0.2", "0.5", "1", "2", "5", "10"])
    ax.xaxis.set_minor_formatter(matplotlib.ticker.NullFormatter())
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
    cleaned = "\n".join(line.rstrip() for line in OUT.read_text(encoding="utf-8").splitlines())
    OUT.write_text(cleaned + "\n", encoding="utf-8")
    print("wrote", OUT.relative_to(ROOT))


if __name__ == "__main__":
    main()
