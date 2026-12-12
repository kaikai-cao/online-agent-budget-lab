#!/usr/bin/env python3
"""Generate figure 4: measurement boundary and magnitude of each verification stage.

Input : data_figure_04.csv (P50 values of the seven scenarios in Table 17 of chapter 6)
Output: figure_04.svg, figure_04.png

Design rules frozen in the submission inventory:
  * horizontal log axis, one row per scenario, no grouping by magnitude band;
  * the two proof-group scenarios and the full-composition scenario are drawn separately;
  * the invalid-message round trip is an explicitly labelled diagnostic measurement that runs
    no proof verification, and is never merged with any proof-verification scenario;
  * no stacked bars, no waterfall, no component-to-total decomposition arrow.
"""

import csv
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = Path(__file__).resolve().parent
plt.rcParams["font.sans-serif"] = ["SimHei", "Microsoft YaHei"]
plt.rcParams["axes.unicode_minus"] = False
plt.rcParams["svg.fonttype"] = "path"

MS_PER_UNIT = {"ms": 1.0, "us": 1e-3}


def load_rows():
    rows = []
    with (HERE / "data_figure_04.csv").open(encoding="utf-8-sig", newline="") as handle:
        for row in csv.DictReader(handle):
            factor = MS_PER_UNIT[row["单位"].strip()]
            rows.append(
                {
                    "scene": row["场景"].strip(),
                    "value": float(row["数值"]) * factor,
                    "unit": row["单位"].strip(),
                    "boundary": row["测量边界"].strip(),
                    "kind": row["类别"].strip(),
                }
            )
    return rows


def strip_trailing_whitespace(path):
    """Keep the generated SVG free of trailing whitespace so `git diff --check` stays clean."""
    lines = path.read_text(encoding="utf-8").splitlines()
    path.write_text("\n".join(line.rstrip() for line in lines) + "\n", encoding="utf-8")


def main():
    rows = load_rows()

    colors = {
        "组验证": "#1f3a5f",
        "组合": "#2f6b4f",
        "组件": "#5b7fa6",
        "诊断测量": "#a33a3a",
    }

    fig, ax = plt.subplots(figsize=(9.2, 5.9), dpi=300)
    # Keep the frozen scene order of the CSV: the first row is drawn at the top.
    ys = list(range(len(rows)))[::-1]
    ax.set_ylim(-0.9, len(rows) - 0.35)

    for y, row in zip(ys, rows):
        color = colors[row["kind"]]
        ax.plot([row["value"]], [y], marker="o", markersize=8, color=color, zorder=3)
        ax.plot([0.02, row["value"]], [y, y], color=color, linewidth=1.2, alpha=0.45, zorder=2)
        value_text = (
            f'{row["value"] * 1000:.1f}'.rstrip("0").rstrip(".") + " μs"
            if row["unit"] == "us"
            else f'{row["value"]:.3f} ms'
        )
        ax.annotate(
            value_text,
            xy=(row["value"], y),
            xytext=(8, 0),
            textcoords="offset points",
            va="center",
            fontsize=8.5,
            color=color,
        )
        ax.annotate(
            row["boundary"],
            xy=(0.022, y),
            xytext=(0, -13),
            textcoords="offset points",
            va="center",
            fontsize=7.2,
            color="#555555",
        )

    labels = []
    for row in rows:
        if row["kind"] == "诊断测量":
            labels.append(row["scene"] + "\n（诊断测量，不执行证明验证）")
        else:
            labels.append(row["scene"])

    ax.set_yticks(ys)
    ax.set_yticklabels(labels, fontsize=9)
    for tick, row in zip(ax.get_yticklabels(), rows):
        if row["kind"] == "诊断测量":
            tick.set_color("#a33a3a")

    ax.set_xscale("log")
    ax.set_xlim(0.02, 200)
    ax.set_xticks([0.03, 0.1, 0.3, 1, 3, 10, 30, 100])
    ax.set_xticklabels(["0.03", "0.1", "0.3", "1", "3", "10", "30", "100"])
    ax.minorticks_off()
    ax.set_xlabel("单次调用耗时（毫秒，对数刻度；统一取 P50）", fontsize=9.5)
    ax.grid(axis="x", which="major", color="#dddddd", linewidth=0.8, zorder=0)
    ax.set_axisbelow(True)
    for spine in ("top", "right"):
        ax.spines[spine].set_visible(False)

    ax.set_title(
        "各环节的单次调用耗时与其测量边界（不同测量边界之间不做加减）",
        fontsize=10.5,
        pad=10,
    )
    fig.text(
        0.01,
        0.015,
        "数据来源：第 6 章表 17（P50）。灰色文字为各环节自身的测量边界；"
        "各环节测量对象不同，不得相加后与组合总量比较；红色行为诊断测量，不执行证明验证。",
        fontsize=7.4,
        color="#444444",
    )

    fig.tight_layout(rect=(0, 0.045, 1, 1))
    fig.savefig(HERE / "figure_04.svg")
    fig.savefig(HERE / "figure_04.png", dpi=300)
    strip_trailing_whitespace(HERE / "figure_04.svg")
    print("figure_04.svg / figure_04.png written")


if __name__ == "__main__":
    main()
