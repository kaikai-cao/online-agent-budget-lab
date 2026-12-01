"""Summarize P2.4.2 raw performance measurements.

Usage:
    python results/plonk/summarize_performance.py \
        results/plonk/performance_raw.json \
        results/plonk/build_times_raw.csv \
        results/plonk/performance_summary.json \
        results/plonk/performance_summary.csv

Definitions:
- median: sorted middle value; even n uses the arithmetic mean of the two middles.
- Q1/Q3: linear interpolation at ranks (n-1)*0.25 and (n-1)*0.75.
- sample stddev: sqrt(sum((x-mean)^2)/(n-1)).
- IQR: Q3-Q1.
"""

from __future__ import annotations

import csv
import json
import math
import statistics
import sys
from pathlib import Path


def quantile(values: list[float], q: float) -> float:
    s = sorted(values)
    if len(s) == 1:
        return s[0]
    pos = (len(s) - 1) * q
    lo = math.floor(pos)
    hi = math.ceil(pos)
    if lo == hi:
        return s[lo]
    return s[lo] + (s[hi] - s[lo]) * (pos - lo)


def stats(values: list[float]) -> dict[str, float]:
    return {
        "min": min(values),
        "q1": quantile(values, 0.25),
        "median": statistics.median(values),
        "q3": quantile(values, 0.75),
        "max": max(values),
        "range": max(values) - min(values),
        "sample_stddev": statistics.stdev(values),
        "iqr": quantile(values, 0.75) - quantile(values, 0.25),
    }


def main() -> None:
    raw_path = Path(sys.argv[1])
    build_path = Path(sys.argv[2])
    out_json = Path(sys.argv[3])
    out_csv = Path(sys.argv[4])

    raw = json.loads(raw_path.read_text(encoding="utf-8"))
    runs = raw["runs"]

    with build_path.open(newline="", encoding="utf-8") as f:
        build_values = [int(row["wall_ns"]) for row in csv.DictReader(f)]

    metrics = {
        "incremental_build_ns": build_values,
        "circuit_build_ns": [r["circuit_build_ns"] for r in runs],
        "srs_setup_ns": [r["srs_setup_ns"] for r in runs],
        "preprocess_ns": [r["preprocess_ns"] for r in runs],
        "prove_ns": [r["prove_ns"] for r in runs],
        "verify_ns": [r["verify_ns"] for r in runs],
        "srs_ceremony_text_bytes": [r["srs_ceremony_text_bytes"] for r in runs],
        "vk_compressed_bytes": [r["vk_compressed_bytes"] for r in runs],
        "proof_bytes": [r["proof_bytes"] for r in runs],
    }

    summary = {
        "schema": "P2_4_2_PLONK_PERFORMANCE_SUMMARY_V1",
        "source_raw": str(raw_path),
        "source_build": str(build_path),
        "sample_count": len(runs),
        "definitions": {
            "q1_q3": "linear interpolation at ranks (n-1)*0.25 and (n-1)*0.75",
            "sample_stddev": "n-1 denominator",
            "iqr": "q3 - q1",
        },
        "constants": {
            "gates": runs[0]["gates"],
            "variables": runs[0]["variables"],
            "public_inputs": runs[0]["public_inputs"],
            "required_srs_degree": runs[0]["required_srs_degree"],
        },
        "metrics": {},
    }
    for name, values in metrics.items():
        if len(values) != 5:
            raise ValueError(f"{name} must have exactly 5 samples, got {len(values)}")
        summary["metrics"][name] = {"samples": values, **stats(values)}

    out_json.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    with out_csv.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(
            ["metric", "unit", "min", "q1", "median", "q3", "max", "range", "sample_stddev", "iqr"]
        )
        for name, data in summary["metrics"].items():
            unit = "ns" if name.endswith("_ns") else "bytes"
            writer.writerow(
                [
                    name,
                    unit,
                    *[f"{data[k]:.6f}" for k in ("min", "q1", "median", "q3", "max", "range", "sample_stddev", "iqr")],
                ]
            )

    print(f"P2_4_2_PERFORMANCE_SUMMARY_JSON={out_json}")
    print(f"P2_4_2_PERFORMANCE_SUMMARY_CSV={out_csv}")


if __name__ == "__main__":
    main()
