#!/usr/bin/env python3
"""Generate figure 5: verification-time distribution of the two proof backends.

Input : experiments/p6_e1_o2_fairness/results/raw/samples_interleaved.jsonl
        (committed interleaved-run records; kind == "sample",
         metric == "verify_from_bytes_ns", 30 formal samples per backend)
Output: raw_samples.csv, five_number_summary.csv, figure_05.svg, figure_05.png

Frozen decision (submission inventory, option B): the box plot is kept and the quartiles are
recomputed from the committed interleaved samples with numpy.quantile(method="linear").
Quartiles are never back-derived from the mean, the standard deviation or P95.
No new experiment is run and the sample set is not resampled.

Estimator note: the manuscript reports its P50 and P95 with a nearest-rank estimator
(rank = ceil(q * n)), which reproduces the published 2.8132 / 3.1452 and 2.0832 / 2.7346 ms
values exactly. Those two statistics are therefore computed with the same estimator here, so
the figure and Table 19 agree; Q1 and Q3 have no published counterpart and use linear
interpolation, as recorded in the README.
"""

import json
import math
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]
RAW = REPO / "experiments/p6_e1_o2_fairness/results/raw"
SOURCE = RAW / "samples_interleaved.jsonl"

plt.rcParams["font.sans-serif"] = ["SimHei", "Microsoft YaHei"]
plt.rcParams["axes.unicode_minus"] = False
plt.rcParams["svg.fonttype"] = "path"

BACKENDS = [
    ("groth16", "格罗特16", "#1f3a5f"),
    ("halo2", "Halo2 派生实现", "#2f6b4f"),
]
METRIC = "verify_from_bytes_ns"

# Published values used only as a cross-check that the same cohort and estimator are used.
EXPECTED = {
    "groth16": {"n": 30, "mean": 2.8478, "p50": 2.8132, "p95": 3.1452},
    "halo2": {"n": 30, "mean": 2.1323, "p50": 2.0832, "p95": 2.7346},
}


def strip_trailing_whitespace(path):
    """Keep the generated SVG free of trailing whitespace so `git diff --check` stays clean."""
    lines = path.read_text(encoding="utf-8").splitlines()
    path.write_text("\n".join(line.rstrip() for line in lines) + "\n", encoding="utf-8")


def nearest_rank(values, quantile):
    ordered = sorted(values)
    rank = max(1, math.ceil(quantile * len(ordered)))
    return ordered[rank - 1]


def load_samples():
    grouped = {key: [] for key, _label, _color in BACKENDS}
    with SOURCE.open(encoding="utf-8") as handle:
        for line in handle:
            record = json.loads(line)
            backend = record.get("backend")
            if backend not in grouped:
                continue
            if record.get("kind") != "sample" or record.get("metric") != METRIC:
                continue
            if not record.get("success"):
                continue
            grouped[backend].append(record["value_ns"] / 1e6)
    return grouped


def main():
    grouped = load_samples()
    data = []
    for key, label, color in BACKENDS:
        values = sorted(grouped[key])
        if len(values) != 30:
            raise SystemExit(f"{label}: expected 30 formal samples, found {len(values)}")
        array = np.asarray(values, dtype=float)
        summary = {
            "backend": label,
            "n": len(values),
            "min": float(np.min(array)),
            "q1": float(np.quantile(array, 0.25, method="linear")),
            "median": nearest_rank(values, 0.50),
            "q3": float(np.quantile(array, 0.75, method="linear")),
            "max": float(np.max(array)),
            "mean": float(np.mean(array)),
            "std": float(np.std(array, ddof=1)),
            "p95": nearest_rank(values, 0.95),
        }
        summary["tail_ratio"] = summary["p95"] / summary["median"]
        expected = EXPECTED[key]
        if summary["n"] != expected["n"]:
            raise SystemExit(f"{label}: sample count mismatch")
        for field in ("mean", "median", "p95"):
            reference = expected["p50"] if field == "median" else expected[field]
            if abs(summary[field] - reference) > 5e-4:
                raise SystemExit(
                    f"{label}: {field} {summary[field]:.4f} does not reproduce {reference:.4f}"
                )
        data.append((key, label, color, array, summary))

    with (HERE / "raw_samples.csv").open("w", encoding="utf-8", newline="") as handle:
        handle.write("backend,index,verify_ms\n")
        for _key, label, _color, array, _summary in data:
            for index, value in enumerate(array, start=1):
                handle.write(f"{label},{index},{value:.6f}\n")

    with (HERE / "five_number_summary.csv").open("w", encoding="utf-8", newline="") as handle:
        handle.write(
            "backend,n,min_ms,q1_ms,median_ms,q3_ms,max_ms,mean_ms,std_ms,p95_ms,"
            "tail_ratio_p95_over_median,q1_q3_estimator,median_p95_estimator,source_file\n"
        )
        for _key, label, _color, _array, summary in data:
            handle.write(
                f"{label},{summary['n']},{summary['min']:.6f},{summary['q1']:.6f},"
                f"{summary['median']:.6f},{summary['q3']:.6f},{summary['max']:.6f},"
                f"{summary['mean']:.6f},{summary['std']:.6f},{summary['p95']:.6f},"
                f"{summary['tail_ratio']:.4f},linear,nearest-rank,{SOURCE.name}\n"
            )

    fig, ax = plt.subplots(figsize=(6.6, 5.4), dpi=300)
    positions = [1, 2]
    stats = []
    for _key, label, _color, _array, summary in data:
        stats.append(
            {
                "label": label,
                "med": summary["median"],
                "q1": summary["q1"],
                "q3": summary["q3"],
                "whislo": summary["min"],
                "whishi": summary["max"],
                "fliers": [],
            }
        )

    artists = ax.bxp(
        stats,
        positions=positions,
        widths=0.42,
        patch_artist=True,
        showfliers=False,
        medianprops={"color": "#222222", "linewidth": 1.4},
        whiskerprops={"color": "#666666", "linewidth": 1.0},
        capprops={"color": "#666666", "linewidth": 1.0},
    )
    for patch, item in zip(artists["boxes"], data):
        patch.set_facecolor(item[2])
        patch.set_alpha(0.28)
        patch.set_edgecolor(item[2])
    for whisker, item in zip(artists["whiskers"], data):
        whisker.set_color(item[2])

    for position, item in zip(positions, data):
        summary = item[4]
        ax.plot(
            [position],
            [summary["mean"]],
            marker="D",
            markersize=6,
            color="#ffffff",
            markeredgecolor=item[2],
            markeredgewidth=1.4,
            zorder=5,
        )
        ax.annotate(
            f"中位数 {summary['median']:.3f}\nP95 {summary['p95']:.3f}\n尾部倍数 {summary['tail_ratio']:.3f}",
            xy=(position, summary["max"]),
            xytext=(0, 12),
            textcoords="offset points",
            ha="center",
            fontsize=7.6,
            color="#333333",
        )
        ax.annotate(
            f"均值 {summary['mean']:.3f}",
            xy=(position + 0.23, summary["mean"]),
            fontsize=7.2,
            color=item[2],
            va="center",
        )

    ax.set_xticks(positions)
    ax.set_xticklabels([item[1] for item in data], fontsize=9)
    ax.set_ylabel("单次验证耗时（毫秒）", fontsize=9.5)
    ax.set_ylim(1.6, 3.9)
    ax.set_xlim(0.55, 2.45)
    ax.grid(axis="y", color="#e6e6e6", linewidth=0.8)
    ax.set_axisbelow(True)
    for spine in ("top", "right"):
        ax.spines[spine].set_visible(False)
    ax.set_title("两种后端的验证耗时分布与尾部特征", fontsize=10.5, pad=10)

    fig.text(
        0.01,
        0.012,
        "数据来源：交错实验已提交的原始样本，每后端 30 个正式样本；箱体由原始样本重算（四分位线性插值，\n"
        "中位数与 P95 采用最近秩，与正文表 19 一致），菱形为均值。两侧验证接口的测量边界不同：\n"
        "格罗特16 侧每次验证包含验证密钥预处理，Halo2 派生实现侧相关参数在验证前已准备。\n"
        "尾部倍数只描述各自分布，不构成性能优劣或尾部收窄的比较结论。",
        fontsize=6.4,
        color="#444444",
    )

    fig.tight_layout(rect=(0, 0.115, 1, 1))
    fig.savefig(HERE / "figure_05.svg")
    fig.savefig(HERE / "figure_05.png", dpi=300)
    strip_trailing_whitespace(HERE / "figure_05.svg")

    for _key, label, _color, _array, summary in data:
        print(
            f"{label}: n={summary['n']} min={summary['min']:.4f} q1={summary['q1']:.4f} "
            f"median={summary['median']:.4f} q3={summary['q3']:.4f} max={summary['max']:.4f} "
            f"mean={summary['mean']:.4f} p95={summary['p95']:.4f} tail={summary['tail_ratio']:.4f}"
        )


if __name__ == "__main__":
    main()
