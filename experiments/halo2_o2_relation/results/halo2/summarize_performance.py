import csv
import json
import math
import statistics
import sys
from pathlib import Path


def quantile(values, q):
    ordered = sorted(values)
    if len(ordered) == 1:
        return float(ordered[0])
    position = (len(ordered) - 1) * q
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return float(ordered[lower])
    weight = position - lower
    return float(ordered[lower]) * (1.0 - weight) + float(ordered[upper]) * weight


def summarize(values):
    if not values:
        raise ValueError("empty metric")
    nums = [float(v) for v in values]
    q1 = quantile(nums, 0.25)
    q3 = quantile(nums, 0.75)
    return {
        "sample_count": len(nums),
        "median": statistics.median(nums),
        "min": min(nums),
        "max": max(nums),
        "range": max(nums) - min(nums),
        "sample_stddev": statistics.stdev(nums) if len(nums) > 1 else 0.0,
        "IQR": q3 - q1,
        "q1": q1,
        "q3": q3,
    }


def main():
    raw_path = Path(sys.argv[1])
    json_out = Path(sys.argv[2])
    csv_out = Path(sys.argv[3])
    raw = json.loads(raw_path.read_text(encoding="utf-8"))
    metric_names = [key for key, value in raw.items() if isinstance(value, list) and value]
    summary = {
        "relation_id": raw.get("relation_id"),
        "backend_classification": raw.get("backend_classification"),
        "backend_commit": raw.get("backend_commit"),
        "k": raw.get("k"),
        "domain_size": raw.get("domain_size"),
        "peak_memory": raw.get("peak_memory"),
        "srs_note": raw.get("srs_note"),
        "metrics": {name: summarize(raw[name]) for name in metric_names},
    }
    json_out.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    with csv_out.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow([
            "metric",
            "sample_count",
            "median",
            "min",
            "max",
            "range",
            "sample_stddev",
            "IQR",
            "q1",
            "q3",
        ])
        for name in metric_names:
            values = summary["metrics"][name]
            writer.writerow([
                name,
                values["sample_count"],
                f"{values['median']:.6f}",
                f"{values['min']:.6f}",
                f"{values['max']:.6f}",
                f"{values['range']:.6f}",
                f"{values['sample_stddev']:.6f}",
                f"{values['IQR']:.6f}",
                f"{values['q1']:.6f}",
                f"{values['q3']:.6f}",
            ])


if __name__ == "__main__":
    main()
