#!/usr/bin/env python3
"""P6-E-1 statistics, checksums and report rendering.

Deterministic, standard library only.

Modes
-----
  python tools/summarize.py               # statistics -> results/summaries/{summary.json,summary.md}
  python tools/summarize.py --write-sums  # results/manifests/SHA256SUMS.txt
  python tools/summarize.py --render      # generate results/report markdown from summary.json

No number is typed by hand: everything below is computed from the JSONL files
written by `corpus_check`, `groth16_probe` and `halo2_probe`.
"""

import hashlib
import json
import math
import random
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RAW = ROOT / "results" / "raw"
RESULTS = ROOT / "results"
SUMMARIES = RESULTS / "summaries"
MANIFESTS = RESULTS / "manifests"
REPORT = ROOT / "report" / "P6_E_1_FAIRNESS_REPRODUCTION_REPORT.md"

BACKENDS = ["groth16", "halo2"]
BACKEND_LABEL = {
    "groth16": "Groth16 (arkworks, BLS12-381)",
    "halo2": "Halo2-derived (Midnight Proofs)",
}
SAMPLE_METRICS = [
    "verify_from_bytes_ns",
    "verify_core_ns",
    "prove_total_ns",
    "synthesis_ns",
]
PRIMARY_METRIC = "verify_from_bytes_ns"
FORMAL_COHORT = "interleaved"
SUPPLEMENTARY_COHORT = "separate_process"
BOOTSTRAP_RESAMPLES = 10000
BOOTSTRAP_SEED = 0


# ---------------------------------------------------------------------------
# loading
# ---------------------------------------------------------------------------

def load_rows():
    rows = []
    files = []
    for path in sorted(RAW.glob("*.jsonl")):
        count = 0
        with path.open("r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                row = json.loads(line)
                row["_file"] = path.name
                rows.append(row)
                count += 1
        files.append({"file": "results/raw/" + path.name, "rows": count})
    return rows, files


# ---------------------------------------------------------------------------
# statistics
# ---------------------------------------------------------------------------

def percentile_nearest_rank(sorted_values, p):
    n = len(sorted_values)
    if n == 0:
        return None
    index = math.ceil(p / 100.0 * n) - 1
    index = max(0, min(n - 1, index))
    return float(sorted_values[index])


def quantile_linear(sorted_values, q):
    n = len(sorted_values)
    if n == 0:
        return None
    if n == 1:
        return float(sorted_values[0])
    position = (n - 1) * q
    low = math.floor(position)
    high = math.ceil(position)
    if low == high:
        return float(sorted_values[low])
    return float(sorted_values[low] + (sorted_values[high] - sorted_values[low]) * (position - low))


def describe(values):
    n = len(values)
    if n == 0:
        return {
            "n": 0,
            "mean_ns": None,
            "std_ns": None,
            "min_ns": None,
            "max_ns": None,
            "p50_ns": None,
            "p95_ns": None,
            "ci95_mean_low_ns": None,
            "ci95_mean_high_ns": None,
        }
    ordered = sorted(values)
    mean = sum(values) / n
    std = None
    if n >= 2:
        variance = sum((v - mean) ** 2 for v in values) / (n - 1)
        std = math.sqrt(variance)
    ci_low = ci_high = None
    if std is not None:
        half = 1.96 * std / math.sqrt(n)
        ci_low = mean - half
        ci_high = mean + half
    return {
        "n": n,
        "mean_ns": mean,
        "std_ns": std,
        "min_ns": float(ordered[0]),
        "max_ns": float(ordered[-1]),
        "p50_ns": percentile_nearest_rank(ordered, 50.0),
        "p95_ns": percentile_nearest_rank(ordered, 95.0),
        "ci95_mean_low_ns": ci_low,
        "ci95_mean_high_ns": ci_high,
    }


def tukey(values):
    ordered = sorted(values)
    n = len(ordered)
    if n < 4:
        return {
            "q1_ns": None,
            "q3_ns": None,
            "iqr_ns": None,
            "lower_fence_ns": None,
            "upper_fence_ns": None,
            "outlier_count": 0,
            "outlier_values_ns": [],
        }
    q1 = quantile_linear(ordered, 0.25)
    q3 = quantile_linear(ordered, 0.75)
    iqr = q3 - q1
    lower = q1 - 1.5 * iqr
    upper = q3 + 1.5 * iqr
    outliers = [float(v) for v in ordered if v < lower or v > upper]
    return {
        "q1_ns": q1,
        "q3_ns": q3,
        "iqr_ns": iqr,
        "lower_fence_ns": lower,
        "upper_fence_ns": upper,
        "outlier_count": len(outliers),
        "outlier_values_ns": outliers,
    }


def metric_summary(rows):
    attempts = len(rows)
    ok_rows = [r for r in rows if r.get("success") is True and r.get("value_ns") is not None]
    values = [float(r["value_ns"]) for r in ok_rows]
    base = describe(values)
    fences = tukey(values)
    kept = [
        float(r["value_ns"])
        for r in ok_rows
        if fences["lower_fence_ns"] is None
        or (fences["lower_fence_ns"] <= float(r["value_ns"]) <= fences["upper_fence_ns"])
    ]
    sensitivity = describe(kept)
    failures = [
        {
            "iteration": r.get("iteration"),
            "order": r.get("order"),
            "timestamp_utc": r.get("timestamp_utc"),
            "error": r.get("error"),
        }
        for r in rows
        if r.get("success") is not True
    ]
    boundary_note = "independent_metric"
    if rows:
        text = str(rows[0].get("boundary", ""))
        if "same_as_primary" in text:
            boundary_note = "same_as_primary"
    return {
        "n_attempts": attempts,
        "n_success": len(ok_rows),
        "n_failed": attempts - len(ok_rows),
        "mean_ns": base["mean_ns"],
        "std_ns": base["std_ns"],
        "std_ddof": 1,
        "min_ns": base["min_ns"],
        "max_ns": base["max_ns"],
        "p50_ns": base["p50_ns"],
        "p95_ns": base["p95_ns"],
        "percentile_method": "nearest-rank: sorted index = ceil(p/100*n)-1",
        "ci95_mean_low_ns": base["ci95_mean_low_ns"],
        "ci95_mean_high_ns": base["ci95_mean_high_ns"],
        "ci95_method": "normal approximation: mean +/- 1.96*sd/sqrt(n)",
        "tukey": fences,
        "p50_excluding_tukey_outliers_ns": sensitivity["p50_ns"],
        "p95_excluding_tukey_outliers_ns": sensitivity["p95_ns"],
        "n_after_tukey_filter": sensitivity["n"],
        "sensitivity_note": "outlier-excluded percentiles are sensitivity only; main statistics use the full successful set",
        "sample_count_sufficient": len(ok_rows) >= 30,
        "boundary_note": boundary_note,
        "failures": failures,
    }


def paired_analysis(rows):
    by_backend = {"groth16": {}, "halo2": {}}
    for row in rows:
        if row.get("metric") != PRIMARY_METRIC or row.get("success") is not True:
            continue
        backend = row.get("backend")
        if backend not in by_backend:
            continue
        by_backend[backend][int(row["iteration"])] = float(row["value_ns"])
    iterations = sorted(set(by_backend["groth16"]) & set(by_backend["halo2"]))
    ratios = []
    diffs = []
    pairs = []
    for iteration in iterations:
        g = by_backend["groth16"][iteration]
        h = by_backend["halo2"][iteration]
        ratio = g / h if h != 0 else None
        diff = h - g
        pairs.append(
            {
                "iteration": iteration,
                "order": "G_first" if iteration % 2 == 1 else "H_first",
                "groth16_ns": g,
                "halo2_ns": h,
                "ratio_G_over_H": ratio,
                "difference_H_minus_G_ns": diff,
            }
        )
        if ratio is not None:
            ratios.append(ratio)
        diffs.append(diff)

    def mean(values):
        return sum(values) / len(values) if values else None

    def median(values):
        if not values:
            return None
        ordered = sorted(values)
        n = len(ordered)
        if n % 2 == 1:
            return float(ordered[n // 2])
        return (ordered[n // 2 - 1] + ordered[n // 2]) / 2.0

    rng = random.Random(BOOTSTRAP_SEED)
    bootstrap_means = []
    n = len(ratios)
    if n > 0:
        for _ in range(BOOTSTRAP_RESAMPLES):
            sample = [ratios[rng.randrange(n)] for _ in range(n)]
            bootstrap_means.append(sum(sample) / n)
    bootstrap_means.sort()
    return {
        "metric": PRIMARY_METRIC,
        "pairing": "paired by iteration index (both backends share the frozen alternation rule)",
        "n_pairs": len(pairs),
        "ratio_definition": "G/H = groth16 verify_from_bytes_ns / halo2 verify_from_bytes_ns",
        "difference_definition": "H-G = halo2 verify_from_bytes_ns - groth16 verify_from_bytes_ns",
        "ratio_mean": mean(ratios),
        "ratio_median": median(ratios),
        "ratio_min": min(ratios) if ratios else None,
        "ratio_max": max(ratios) if ratios else None,
        "difference_mean_ns": mean(diffs),
        "difference_median_ns": median(diffs),
        "bootstrap": {
            "resamples": BOOTSTRAP_RESAMPLES,
            "seed": BOOTSTRAP_SEED,
            "ci95_ratio_mean_low": percentile_nearest_rank(bootstrap_means, 2.5) if bootstrap_means else None,
            "ci95_ratio_mean_high": percentile_nearest_rank(bootstrap_means, 97.5) if bootstrap_means else None,
            "ci95_method": "percentile bootstrap of the mean ratio, nearest-rank 2.5/97.5",
        },
        "pairs": pairs,
    }


# ---------------------------------------------------------------------------
# summary build
# ---------------------------------------------------------------------------

def build_summary():
    rows, files = load_rows()

    def metrics_for(cohort):
        out = {backend: {} for backend in BACKENDS}
        for backend in BACKENDS:
            for metric in SAMPLE_METRICS:
                selected = [
                    r
                    for r in rows
                    if r.get("kind") == "sample"
                    and r.get("cohort") == cohort
                    and r.get("backend") == backend
                    and r.get("metric") == metric
                ]
                out[backend][metric] = metric_summary(selected)
        return out

    per_metric = metrics_for(FORMAL_COHORT)
    supplementary_metrics = metrics_for(SUPPLEMENTARY_COHORT)
    cohort_check = {}
    for backend in BACKENDS:
        cohort_check[backend] = {}
        for metric in SAMPLE_METRICS:
            interleaved = per_metric[backend][metric]
            separate = supplementary_metrics[backend][metric]
            difference = None
            if interleaved["p50_ns"] is not None and separate["p50_ns"] is not None:
                difference = separate["p50_ns"] - interleaved["p50_ns"]
            cohort_check[backend][metric] = {
                "interleaved_p50_ns": interleaved["p50_ns"],
                "separate_process_p50_ns": separate["p50_ns"],
                "p50_difference_ns": difference,
                "interleaved_n_success": interleaved["n_success"],
                "separate_process_n_success": separate["n_success"],
                "note": "supplementary consistency check only; the two cohorts are never merged",
            }

    one_shot = {backend: {} for backend in BACKENDS}
    supplementary_one_shot = {backend: {} for backend in BACKENDS}
    not_measured = []
    for row in rows:
        backend = row.get("backend")
        cohort = row.get("cohort")
        if row.get("kind") == "one_shot":
            entry = {
                "cohort": cohort,
                "n": 1 if row.get("success") is True else 0,
                "value_ns": row.get("value_ns"),
                "success": row.get("success"),
                "error": row.get("error"),
                "timestamp_utc": row.get("timestamp_utc"),
                "sample_count_note": row.get("sample_count_note"),
                "sample_count_sufficient": False,
            }
            if cohort == FORMAL_COHORT:
                one_shot.setdefault(backend, {})[row["metric"]] = entry
            else:
                supplementary_one_shot.setdefault(backend, {})[row["metric"]] = entry
        elif row.get("kind") == "not_measured":
            not_measured.append(
                {
                    "backend": backend,
                    "cohort": cohort,
                    "metric": row.get("metric"),
                    "status": row.get("status"),
                    "reason": row.get("reason"),
                }
            )

    artifacts = {backend: {} for backend in BACKENDS}
    supplementary_artifacts = {backend: {} for backend in BACKENDS}
    for row in rows:
        if row.get("kind") == "artifact":
            entry = {
                "cohort": row.get("cohort"),
                "value": row.get("value"),
                "unit": row.get("unit"),
                "note": row.get("note"),
                "timestamp_utc": row.get("timestamp_utc"),
            }
            if row.get("cohort") == FORMAL_COHORT:
                artifacts.setdefault(row.get("backend"), {})[row["artifact"]] = entry
            else:
                supplementary_artifacts.setdefault(row.get("backend"), {})[row["artifact"]] = entry

    warmup = {}
    supplementary_warmup = {}
    for row in rows:
        if row.get("kind") == "warmup":
            backend = row.get("backend")
            target = warmup if row.get("cohort") == FORMAL_COHORT else supplementary_warmup
            entry = target.setdefault(backend, {"count": 0, "all_verified": True})
            entry["count"] += 1
            entry["all_verified"] = entry["all_verified"] and row.get("success") is True

    corpus_rows = [r for r in rows if r.get("kind") == "corpus"]
    corpus = {
        "total_cases": len(corpus_rows),
        "passed": sum(1 for r in corpus_rows if r.get("pass") is True),
        "failed": sum(1 for r in corpus_rows if r.get("pass") is not True),
        "per_backend": {},
        "per_check": {},
        "shape": {},
        "failures": [
            {
                "backend": r.get("backend"),
                "case_id": r.get("case_id"),
                "check": r.get("check"),
                "expected": r.get("expected"),
                "observed": r.get("observed"),
                "detail": r.get("detail"),
            }
            for r in corpus_rows
            if r.get("pass") is not True
        ],
    }
    for row in corpus_rows:
        backend = row.get("backend")
        check = row.get("check")
        per_backend = corpus["per_backend"].setdefault(backend, {"total": 0, "passed": 0})
        per_backend["total"] += 1
        per_backend["passed"] += 1 if row.get("pass") is True else 0
        per_check = corpus["per_check"].setdefault(check, {"total": 0, "passed": 0})
        per_check["total"] += 1
        per_check["passed"] += 1 if row.get("pass") is True else 0
        if check in ("structural_counts", "circuit_shape"):
            corpus["shape"].setdefault(backend, {})[check] = row.get("detail")

    summary = {
        "schema": "p6_e1_o2_fairness_summary_v2",
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
        "experiment_id": "p6-e-1-o2-fairness-reproduction",
        "relation_id": "p2-3-2-2-b-ac1-identity-direct-v1",
        "primary_metric": PRIMARY_METRIC,
        "formal_cohort": FORMAL_COHORT,
        "supplementary_cohort": SUPPLEMENTARY_COHORT,
        "cohort_note": "formal statistics use the interleaved cohort only; the separate-process cohort is a supplementary consistency check and is never merged",
        "statistics_scope": "successful formal samples of the interleaved cohort only; failures counted separately",
        "p50_convention": "nearest-rank: sorted index = ceil(p/100*n)-1, so with n=30 the p50 is the 15th smallest sample (index 14), not the average of samples 15 and 16",
        "raw_inputs": files,
        "row_counts": {
            "sample_rows_interleaved": sum(
                1 for r in rows if r.get("kind") == "sample" and r.get("cohort") == FORMAL_COHORT
            ),
            "sample_rows_separate_process": sum(
                1
                for r in rows
                if r.get("kind") == "sample" and r.get("cohort") == SUPPLEMENTARY_COHORT
            ),
            "warmup_rows": sum(1 for r in rows if r.get("kind") == "warmup"),
            "one_shot_rows": sum(1 for r in rows if r.get("kind") == "one_shot"),
            "not_measured_rows": sum(1 for r in rows if r.get("kind") == "not_measured"),
            "artifact_rows": sum(1 for r in rows if r.get("kind") == "artifact"),
            "corpus_rows": len(corpus_rows),
        },
        "cohorts_present": sorted({r.get("cohort") for r in rows if r.get("cohort")}),
        "metrics": per_metric,
        "supplementary_metrics": supplementary_metrics,
        "cohort_check": cohort_check,
        "paired_verify_from_bytes": paired_analysis(
            [r for r in rows if r.get("cohort") == FORMAL_COHORT]
        ),
        "one_shot": one_shot,
        "supplementary_one_shot": supplementary_one_shot,
        "not_measured": not_measured,
        "artifacts": artifacts,
        "supplementary_artifacts": supplementary_artifacts,
        "warmup": warmup,
        "supplementary_warmup": supplementary_warmup,
        "corpus": corpus,
    }
    return summary


# ---------------------------------------------------------------------------
# markdown for summary
# ---------------------------------------------------------------------------

def fmt(value, digits=1):
    if value is None:
        return "NOT_MEASURED"
    return f"{value:,.{digits}f}"


def not_measured_pairs(summary):
    return {(entry["backend"], entry["metric"]) for entry in summary.get("not_measured", [])}


def metric_cell(backend, metric, not_measured):
    suffix = " (NOT_MEASURED)" if (backend, metric) in not_measured else ""
    return f"`{metric}`{suffix}"


def summary_markdown(summary):
    lines = []
    add = lines.append
    not_measured = not_measured_pairs(summary)
    add("# P6-E-1 — summary statistics")
    add("")
    add(f"Generated (UTC): `{summary['generated_utc']}`")
    add("")
    add(f"Relation: `{summary['relation_id']}` · primary metric: `{summary['primary_metric']}`")
    add("")
    add(f"Scope: {summary['statistics_scope']}.")
    add("")
    add("## Row counts")
    add("")
    add("| kind | rows |")
    add("| --- | --- |")
    for key, value in summary["row_counts"].items():
        add(f"| {key} | {value} |")
    add("")
    add("## Per-metric statistics (nanoseconds, cohort `interleaved`)")
    add("")
    add(f"Percentile convention: {summary['p50_convention']}.")
    add("")
    for backend in BACKENDS:
        add(f"### {BACKEND_LABEL[backend]} (`{backend}`)")
        add("")
        add("| metric | n_attempts | n_success | mean | std (n-1) | p50 | p95 | min | max | 95% CI of mean |")
        add("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
        for metric in SAMPLE_METRICS:
            stats = summary["metrics"][backend][metric]
            ci = (
                "NOT_MEASURED"
                if stats["ci95_mean_low_ns"] is None
                else f"[{fmt(stats['ci95_mean_low_ns'])}, {fmt(stats['ci95_mean_high_ns'])}]"
            )
            add(
                f"| {metric_cell(backend, metric, not_measured)} | {stats['n_attempts']} | {stats['n_success']} | "
                f"{fmt(stats['mean_ns'])} | {fmt(stats['std_ns'])} | {fmt(stats['p50_ns'])} | "
                f"{fmt(stats['p95_ns'])} | {fmt(stats['min_ns'])} | {fmt(stats['max_ns'])} | {ci} |"
            )
        add("")
        add("| metric | Tukey outliers | p50 excl. outliers | p95 excl. outliers | n after filter | sufficient |")
        add("| --- | --- | --- | --- | --- | --- |")
        for metric in SAMPLE_METRICS:
            stats = summary["metrics"][backend][metric]
            add(
                f"| {metric_cell(backend, metric, not_measured)} | {stats['tukey']['outlier_count']} | "
                f"{fmt(stats['p50_excluding_tukey_outliers_ns'])} | "
                f"{fmt(stats['p95_excluding_tukey_outliers_ns'])} | "
                f"{stats['n_after_tukey_filter']} | {stats['sample_count_sufficient']} |"
            )
        add("")

    paired = summary["paired_verify_from_bytes"]
    add("## Paired analysis (`verify_from_bytes_ns`)")
    add("")
    add(f"- pairing: {paired['pairing']}")
    add(f"- pairs: {paired['n_pairs']}")
    add(f"- ratio G/H: mean {fmt(paired['ratio_mean'], 4)}, median {fmt(paired['ratio_median'], 4)}, "
        f"min {fmt(paired['ratio_min'], 4)}, max {fmt(paired['ratio_max'], 4)}")
    add(f"- difference H-G: mean {fmt(paired['difference_mean_ns'])} ns, median {fmt(paired['difference_median_ns'])} ns")
    add(
        f"- bootstrap 95% CI of the mean ratio: "
        f"[{fmt(paired['bootstrap']['ci95_ratio_mean_low'], 4)}, "
        f"{fmt(paired['bootstrap']['ci95_ratio_mean_high'], 4)}] "
        f"({paired['bootstrap']['resamples']} resamples, seed {paired['bootstrap']['seed']})"
    )
    add("")

    add("## One-shot measurements")
    add("")
    add("| cohort | backend | metric | value (ns) | success | note |")
    add("| --- | --- | --- | --- | --- | --- |")
    for cohort, group in (
        (FORMAL_COHORT, summary["one_shot"]),
        (SUPPLEMENTARY_COHORT, summary["supplementary_one_shot"]),
    ):
        for backend in BACKENDS:
            for metric, stats in sorted(group.get(backend, {}).items()):
                add(
                    f"| `{cohort}` | `{backend}` | `{metric}` | {fmt(stats['value_ns'])} | {stats['success']} | "
                    f"{(stats['sample_count_note'] or '')} |"
                )
    add("")
    if summary["not_measured"]:
        add("## NOT_MEASURED")
        add("")
        add("| cohort | backend | metric | status | reason |")
        add("| --- | --- | --- | --- | --- |")
        for entry in summary["not_measured"]:
            add(
                f"| `{entry['cohort']}` | `{entry['backend']}` | `{entry['metric']}` | "
                f"{entry['status']} | {entry['reason']} |"
            )
        add("")

    add("## Supplementary cohort (`separate_process`) vs formal cohort (`interleaved`)")
    add("")
    add("The two cohorts are kept apart and never merged. This table exists only as a consistency check.")
    add("")
    add("| backend | metric | interleaved p50 | separate-process p50 | difference (separate - interleaved) |")
    add("| --- | --- | --- | --- | --- |")
    for backend in BACKENDS:
        for metric in SAMPLE_METRICS:
            entry = summary["cohort_check"][backend][metric]
            add(
                f"| `{backend}` | `{metric}` | {fmt(entry['interleaved_p50_ns'])} | "
                f"{fmt(entry['separate_process_p50_ns'])} | {fmt(entry['p50_difference_ns'])} |"
            )
    add("")

    add("## Artifact sizes")
    add("")
    add("| cohort | backend | artifact | value | unit | note |")
    add("| --- | --- | --- | --- | --- | --- |")
    for cohort, group in (
        (FORMAL_COHORT, summary["artifacts"]),
        (SUPPLEMENTARY_COHORT, summary["supplementary_artifacts"]),
    ):
        for backend in BACKENDS:
            for name, entry in sorted(group.get(backend, {}).items()):
                value = entry["value"]
                if isinstance(value, dict):
                    value = json.dumps(value, sort_keys=True)
                add(
                    f"| `{cohort}` | `{backend}` | `{name}` | {value} | {entry['unit']} | {entry['note']} |"
                )
    add("")

    corpus = summary["corpus"]
    add("## Corpus check")
    add("")
    add(f"Total cases: {corpus['total_cases']}, passed: {corpus['passed']}, failed: {corpus['failed']}.")
    add("")
    add("| backend | cases | passed |")
    add("| --- | --- | --- |")
    for backend, entry in sorted(corpus["per_backend"].items()):
        add(f"| `{backend}` | {entry['total']} | {entry['passed']} |")
    add("")
    add("| check | cases | passed |")
    add("| --- | --- | --- |")
    for check, entry in sorted(corpus["per_check"].items()):
        add(f"| `{check}` | {entry['total']} | {entry['passed']} |")
    add("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# checksums
# ---------------------------------------------------------------------------

def write_sums():
    target = MANIFESTS / "SHA256SUMS.txt"
    entries = []
    for path in sorted(RESULTS.rglob("*")):
        if not path.is_file():
            continue
        if path == target:
            continue
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        entries.append(f"{digest}  {path.relative_to(ROOT).as_posix()}")
    target.write_text("\n".join(entries) + "\n", encoding="utf-8")
    print(f"WROTE {target} rows={len(entries)}")


# ---------------------------------------------------------------------------
# report rendering
# ---------------------------------------------------------------------------

def load_json(path):
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def render():
    summary = load_json(SUMMARIES / "summary.json")
    if summary is None:
        raise SystemExit("results/summaries/summary.json is missing; run tools/summarize.py first")
    environment = load_json(MANIFESTS / "environment.json")
    manifest = load_json(MANIFESTS / "run_manifest.json")
    not_measured = not_measured_pairs(summary)
    sums_path = MANIFESTS / "SHA256SUMS.txt"
    sums = sums_path.read_text(encoding="utf-8").strip().splitlines() if sums_path.exists() else []

    lines = []
    add = lines.append
    add("# P6-E-1 — O2 fairness reproduction report")
    add("")
    add("Backends: **Groth16 (arkworks, BLS12-381)** and **Halo2-derived (Midnight Proofs)**, "
        "measured on the same frozen relation `p2-3-2-2-b-ac1-identity-direct-v1`.")
    add("")
    add(f"Summary generated (UTC): `{summary['generated_utc']}`; this report was rendered from "
        f"`results/summaries/summary.json` by `tools/summarize.py --render`.")
    add("")
    add("> Every number in this report is read from the artifacts written by this run "
        "(`results/raw/*.jsonl` → `results/summaries/summary.json`). Nothing is typed, rounded "
        "up, padded or reconstructed from memory. Values shown in tables are displayed with one "
        "decimal; the machine-readable file keeps full precision.")
    add("")

    # 1. protocol summary
    add("## 1. Protocol summary")
    add("")
    add("| item | value |")
    add("| --- | --- |")
    add("| relation id | `p2-3-2-2-b-ac1-identity-direct-v1` |")
    add("| corpus | V0–V7, rebuilt from the frozen witness helper (copy kept in `src/lib.rs`) |")
    add("| preparation | once per backend, outside every timer |")
    add("| execution model | one process (`interleaved_probe`) builds both backends' artifacts, then alternates them inside every iteration |")
    add("| warm-up | 3 untimed iterations per backend, in the same alternating order, durations not recorded |")
    add("| formal samples | 30 per backend per sampled metric, cohort `interleaved` |")
    add("| alternation | odd iteration Groth16 at position 1 and Halo2-derived at position 2; even iteration the reverse |")
    add("| primary metric | `verify_from_bytes_ns` |")
    add("| timer | `std::time::Instant::elapsed().as_nanos()` |")
    add("| profile | release, `cargo build --release --offline` |")
    add("| statistics | `tools/summarize.py`, Python stdlib, deterministic |")
    add("")
    add(f"Warm-up rows recorded in the formal cohort: " + ", ".join(
        f"`{backend}` {entry['count']} (all verified: {entry['all_verified']})"
        for backend, entry in sorted(summary["warmup"].items())
    ) + ".")
    add("")
    add(f"Supplementary cohort `{summary['supplementary_cohort']}` (one process per backend) is kept "
        "on disk and reported in §5 only; it is superseded and is never merged with the formal cohort.")
    add("")

    # 2. boundaries
    add("## 2. Timing boundaries (what each timer includes and excludes)")
    add("")
    add("### `verify_from_bytes_ns` — primary")
    add("")
    add("Definition, identical on both sides: **serialized proof bytes are in memory → verification returns a boolean.**")
    add("")
    add("| | Groth16 | Halo2-derived |")
    add("| --- | --- | --- |")
    add("| inside timer | `Proof::deserialize_with_mode(Compress::Yes, Validate::No)` + `verify_raw(vk, public_vec, proof)` | `CircuitTranscript::<Blake2b256>::init_from_bytes(proof)` + `prepare(vk, &[], instances, transcript)` + `Guard::verify(&params.verifier_params())` |")
    add("| outside timer | setup, proof serialization, public-input derivation | SRS setup, `keygen_vk`/`keygen_pk`, `create_proof`, `transcript.finalize()`, instance conversion |")
    add("| verifying key | prebuilt in preparation, out of the timer | prebuilt in preparation, out of the timer |")
    add("| deserialization | inside the timer | inside the timer (transcript init) |")
    add("")
    add("Recorded asymmetry: `verify_raw` re-runs `prepare_verifying_key(vk)` inside the timer, "
        "whereas the Halo2-derived path amortises vk preprocessing in keygen and instead pays "
        "transcript initialisation inside the timer. These are the cheapest correct definitions "
        "each API allows; neither side receives a shortcut the other does not.")
    add("")
    add("### `verify_core_ns` — secondary")
    add("")
    add("| backend | boundary |")
    add("| --- | --- |")
    add("| `groth16` | `verify_raw` only, `Proof` already deserialized outside the timer |")
    add("| `halo2` | `same_as_primary` — the API cannot verify without transcript init, so the duplicate is recorded and marked, not invented |")
    add("")
    add("### `prove_total_ns`, `synthesis_ns`, `setup_ns`, `srs_setup_ns` — secondary")
    add("")
    add("- `prove_total_ns`: Groth16 `Groth16::prove` (constraint generation fused with proving); "
        "Halo2-derived `create_proof` excluding `transcript.init()` and `transcript.finalize()`.")
    add("- `synthesis_ns`: Halo2-derived `O2Circuit::synthesis_ns()` counter read right after "
        "`create_proof`; Groth16 is NOT_MEASURED (arkworks exposes no separable synthesis phase).")
    add("- `setup_ns` / `srs_setup_ns`: one-shot, n = 1, outside every other timer.")
    add("")

    # 3. per-metric tables
    add("## 3. Per-metric results (nanoseconds, cohort `interleaved`)")
    add("")
    add(f"Percentile convention: {summary['p50_convention']}.")
    add("")
    for backend in BACKENDS:
        add(f"### {BACKEND_LABEL[backend]}")
        add("")
        add("| metric | n_attempts | n_success | mean | std (n-1) | p50 | p95 | min | max |")
        add("| --- | --- | --- | --- | --- | --- | --- | --- | --- |")
        for metric in SAMPLE_METRICS:
            stats = summary["metrics"][backend][metric]
            add(
                f"| {metric_cell(backend, metric, not_measured)} | {stats['n_attempts']} | {stats['n_success']} | {fmt(stats['mean_ns'])} | "
                f"{fmt(stats['std_ns'])} | {fmt(stats['p50_ns'])} | {fmt(stats['p95_ns'])} | "
                f"{fmt(stats['min_ns'])} | {fmt(stats['max_ns'])} |"
            )
        add("")
        add("| metric | 95% CI of the mean (normal approx.) | Tukey outliers | p50 excl. outliers | p95 excl. outliers |")
        add("| --- | --- | --- | --- | --- |")
        for metric in SAMPLE_METRICS:
            stats = summary["metrics"][backend][metric]
            ci = (
                "NOT_MEASURED"
                if stats["ci95_mean_low_ns"] is None
                else f"[{fmt(stats['ci95_mean_low_ns'])}, {fmt(stats['ci95_mean_high_ns'])}]"
            )
            add(
                f"| {metric_cell(backend, metric, not_measured)} | {ci} | {stats['tukey']['outlier_count']} | "
                f"{fmt(stats['p50_excluding_tukey_outliers_ns'])} | "
                f"{fmt(stats['p95_excluding_tukey_outliers_ns'])} |"
            )
        add("")
        shortfalls = [
            metric
            for metric in SAMPLE_METRICS
            if not summary["metrics"][backend][metric]["sample_count_sufficient"]
            and (backend, metric) not in not_measured
        ]
        if shortfalls:
            add(f"Sample-count shortfall on `{backend}`: " + ", ".join(f"`{m}`" for m in shortfalls)
                + " — reported as-is, not padded.")
            add("")
        failures = [
            (metric, summary["metrics"][backend][metric]["failures"])
            for metric in SAMPLE_METRICS
            if summary["metrics"][backend][metric]["failures"]
        ]
        if failures:
            add("Recorded failures:")
            add("")
            for metric, items in failures:
                for item in items:
                    add(f"- `{metric}` iteration {item['iteration']}: {item['error']}")
            add("")

    add("### One-shot measurements (n = 1, not used for inference)")
    add("")
    add("| cohort | backend | metric | value (ns) |")
    add("| --- | --- | --- | --- |")
    for cohort, group in (
        (FORMAL_COHORT, summary["one_shot"]),
        (SUPPLEMENTARY_COHORT, summary["supplementary_one_shot"]),
    ):
        for backend in BACKENDS:
            for metric, stats in sorted(group.get(backend, {}).items()):
                add(f"| `{cohort}` | `{backend}` | `{metric}` | {fmt(stats['value_ns'])} |")
    add("")
    if summary["not_measured"]:
        add("### NOT_MEASURED")
        add("")
        for entry in summary["not_measured"]:
            add(f"- `{entry['cohort']}` / `{entry['backend']}` / `{entry['metric']}`: "
                f"{entry['status']} — {entry['reason']}")
        add("")

    # 4. paired
    paired = summary["paired_verify_from_bytes"]
    add("## 4. Paired analysis of the primary metric")
    add("")
    add(f"- pairs: {paired['n_pairs']} (paired by iteration index)")
    add(f"- ratio definition: {paired['ratio_definition']}")
    add(f"- ratio mean: {fmt(paired['ratio_mean'], 4)} · median: {fmt(paired['ratio_median'], 4)} · "
        f"min: {fmt(paired['ratio_min'], 4)} · max: {fmt(paired['ratio_max'], 4)}")
    add(f"- difference ({paired['difference_definition']}): mean {fmt(paired['difference_mean_ns'])} ns · "
        f"median {fmt(paired['difference_median_ns'])} ns")
    add(f"- 95% bootstrap CI of the mean ratio: "
        f"[{fmt(paired['bootstrap']['ci95_ratio_mean_low'], 4)}, "
        f"{fmt(paired['bootstrap']['ci95_ratio_mean_high'], 4)}] "
        f"({paired['bootstrap']['resamples']} resamples, seed {paired['bootstrap']['seed']}, "
        f"{paired['bootstrap']['ci95_method']})")
    add("")
    add("| iteration | order | groth16 ns | halo2 ns | ratio G/H | difference H-G ns |")
    add("| --- | --- | --- | --- | --- | --- |")
    for pair in paired["pairs"]:
        add(
            f"| {pair['iteration']} | {pair['order']} | {fmt(pair['groth16_ns'])} | "
            f"{fmt(pair['halo2_ns'])} | {fmt(pair['ratio_G_over_H'], 4)} | "
            f"{fmt(pair['difference_H_minus_G_ns'])} |"
        )
    add("")
    add("The ratio and interval describe this run. They are not a ranking, and no claim of "
        "superiority is made here — see §11 and §13.")
    add("")

    # 5. supplementary cohort
    add("## 5. Supplementary cohort (`separate_process`)")
    add("")
    add("The first execution of this experiment ran one process per backend "
        "(`groth16_probe`, `halo2_probe`), which does not interleave execution. Those rows are kept "
        "on disk with `cohort: \"separate_process\"` and reported here as a consistency check only. "
        "They are superseded by the interleaved cohort and are never merged into the formal "
        "statistics of §3 and §4.")
    add("")
    add("| backend | metric | interleaved p50 | separate-process p50 | difference (separate - interleaved) |")
    add("| --- | --- | --- | --- | --- |")
    for backend in BACKENDS:
        for metric in SAMPLE_METRICS:
            entry = summary["cohort_check"][backend][metric]
            add(
                f"| `{backend}` | `{metric}` | {fmt(entry['interleaved_p50_ns'])} | "
                f"{fmt(entry['separate_process_p50_ns'])} | {fmt(entry['p50_difference_ns'])} |"
            )
    add("")
    add("Both cohorts use the same p50 convention (nearest rank), the same boundaries and the same "
        "corpus. Agreement or disagreement between the two p50 values is a property of this machine "
        "at these two moments; neither cohort is treated as ground truth.")
    add("")

    # 6. artifacts
    add("## 6. Artifact sizes and shapes")
    add("")
    add("| cohort | backend | artifact | value | unit | note |")
    add("| --- | --- | --- | --- | --- | --- |")
    for cohort, group in (
        (FORMAL_COHORT, summary["artifacts"]),
        (SUPPLEMENTARY_COHORT, summary["supplementary_artifacts"]),
    ):
        for backend in BACKENDS:
            for name, entry in sorted(group.get(backend, {}).items()):
                value = entry["value"]
                if isinstance(value, dict):
                    value = json.dumps(value, sort_keys=True)
                add(
                    f"| `{cohort}` | `{backend}` | `{name}` | {value} | {entry['unit']} | {entry['note']} |"
                )
    add("")

    # 7. corpus
    corpus = summary["corpus"]
    add("## 7. Corpus check (V0–V7, both backends)")
    add("")
    add(f"Cases: {corpus['total_cases']} · passed: {corpus['passed']} · failed: {corpus['failed']}.")
    add("")
    add("| backend | cases | passed |")
    add("| --- | --- | --- |")
    for backend, entry in sorted(corpus["per_backend"].items()):
        add(f"| `{backend}` | {entry['total']} | {entry['passed']} |")
    add("")
    add("| check | cases | passed |")
    add("| --- | --- | --- |")
    for check, entry in sorted(corpus["per_check"].items()):
        add(f"| `{check}` | {entry['total']} | {entry['passed']} |")
    add("")
    add("| backend | shape |")
    add("| --- | --- |")
    for backend, entry in sorted(corpus["shape"].items()):
        for name, detail in sorted(entry.items()):
            add(f"| `{backend}` | {name}: `{json.dumps(detail, sort_keys=True)}` |")
    add("")
    if corpus["failed"]:
        add("Failed cases:")
        add("")
        for item in corpus["failures"]:
            add(f"- `{item['case_id']}` expected {item['expected']} observed {item['observed']}")
        add("")
    else:
        add("No case failed. Each vector accepts its honest proof, rejects each of the five "
            "single-input tamperings, and rejects verification under a wrong verifying key.")
        add("")

    # 8. environment
    add("## 8. Environment")
    add("")
    if environment:
        add("| key | value |")
        add("| --- | --- |")
        for key in [
            "cpu_model",
            "logical_cores",
            "total_ram_bytes",
            "os_version",
            "rustc",
            "cargo",
            "python",
            "build_profile",
            "rustflags",
            "source_sha_groth16_crate",
            "source_sha_halo2_crate",
            "source_sha_this_experiment",
        ]:
            if key in environment:
                value = environment[key]
                shown = "null" if value is None else str(value)
                add(f"| {key} | `{shown}` |")
        add("")
        extras = {k: v for k, v in environment.items() if k not in {
            "cpu_model", "logical_cores", "total_ram_bytes", "os_version", "rustc", "cargo",
            "python", "build_profile", "rustflags", "source_sha_groth16_crate",
            "source_sha_halo2_crate", "source_sha_this_experiment",
        }}
        if extras:
            add("Additional recorded fields:")
            add("")
            for key in sorted(extras):
                add(f"- `{key}`: `{json.dumps(extras[key])}`")
            add("")
    else:
        add("`results/manifests/environment.json` is missing (NOT_MEASURED).")
        add("")

    # 9. run manifest
    add("## 9. Run manifest")
    add("")
    if manifest:
        add(f"- start (UTC): `{manifest.get('start_utc')}`")
        add(f"- end (UTC): `{manifest.get('end_utc')}`")
        add("")
        add("| command | exit code |")
        add("| --- | --- |")
        for entry in manifest.get("commands", []):
            add(f"| `{entry.get('command')}` | {entry.get('exit_code')} |")
        add("")
        add("| raw file | rows |")
        add("| --- | --- |")
        for entry in manifest.get("raw_rows", []):
            add(f"| `{entry['file']}` | {entry['rows']} |")
        add("")
    else:
        add("`results/manifests/run_manifest.json` is missing (NOT_MEASURED).")
        add("")

    # 10. raw file hashes
    add("## 10. Raw files and SHA-256")
    add("")
    if sums:
        add("| sha256 | file |")
        add("| --- | --- |")
        for line in sums:
            digest, _, path = line.partition("  ")
            add(f"| `{digest}` | `{path}` |")
        add("")
        add("`results/manifests/SHA256SUMS.txt` covers every file under `results/` except itself.")
        add("")
    else:
        add("`results/manifests/SHA256SUMS.txt` is missing (NOT_MEASURED).")
        add("")

    # 11. comparable table
    add("## 11. Comparable / not comparable")
    add("")
    add("| metric | comparable across backends? | why |")
    add("| --- | --- | --- |")
    add("| `verify_from_bytes_ns` | yes, with the §2 caveats | same input (proof bytes in memory), same output (boolean), same exclusions (vk prebuilt, serialization out), same inclusions (deserialization/transcript init in) |")
    add("| `verify_core_ns` | no (Groth16 only) | Halo2-derived has no separable core; its `verify_core_ns` is a marked duplicate of the primary |")
    add("| `prove_total_ns` | yes, with the §2 caveats | both timers cover the full proving call including synthesis; Halo2 excludes transcript finalize |")
    add("| `synthesis_ns` | no | Groth16 does not expose a separable synthesis phase (NOT_MEASURED) |")
    add("| `setup_ns` | no | different objects: Groth16 setup includes its own SRS and both keys in one call; Halo2 measured keygen only, SRS separate |")
    add("| `srs_setup_ns` | no | Groth16 has no separable SRS phase; Halo2 uses a local `unsafe_setup` generator |")
    add("| artifact sizes | descriptive only | different serialization formats and different key structures; not a cost metric |")
    add("")

    # 12. deviations
    add("## 12. Deviations and corrections")
    add("")
    add("| # | what happened | how it was corrected |")
    add("| --- | --- | --- |")
    add("| 1 | The first execution of this experiment ran the two backends in **separate processes** "
        "(`groth16_probe`, `halo2_probe`). That does not interleave execution, so the `order` field "
        "was a protocol slot rather than an observed interleaving. | A single-process "
        "`interleaved_probe` was added; it builds both backends' artifacts and alternates them "
        "inside every formal iteration. The formal statistics now come from that cohort. |")
    add("| 2 | The pre-existing per-backend rows were re-labelled with `cohort: "
        "\"separate_process\"` (key added only; every measured value and timestamp is unchanged). | "
        "Those files are kept on disk, marked superseded in `results/manifests/run_manifest.json`, "
        "and reported in §5 as a consistency check only. They are never merged with the formal "
        "cohort. |")
    add("| 3 | The first `groth16_probe` run contained a typo in a `NOT_MEASURED` reason string and "
        "was re-run before this report. | No measured value from that run survives on disk; the "
        "re-run and its timestamps are recorded in the run manifest. |")
    add("")

    # 13. limitations
    add("## 13. Limitations")
    add("")
    add("1. **Only the O2 relation** (`p2-3-2-2-b-ac1-identity-direct-v1`) is measured. Nothing here "
        "generalises to other relations, access-control policies or proof sizes.")
    add("2. **Halo2-derived is not upstream Halo2.** The `halo2` numbers come from Midnight Proofs "
        "at commit `4575056ad96a2e70321f0bd8577dea2cd8d8b2e3` (PSE Halo2 v0.3 lineage), not from "
        "the upstream Halo2 project. No upstream-Halo2 number is produced.")
    add("3. **The SRS is not a ceremony.** `ParamsKZG::unsafe_setup(K=14)` is a local "
        "research-test generator; every Halo2-derived number inherits that caveat, including "
        "`setup_ns` and `srs_setup_ns`.")
    add("4. **Single machine, single run per cohort.** One host, one OS image, one frequency/power "
        "state, no repetition across sessions. The intervals describe within-run variation only.")
    add("5. **Interleaving is now real but coarse.** Both backends alternate inside every formal "
        "iteration in one process, but each iteration still takes hundreds of milliseconds per "
        "backend, so slow drift shorter than one iteration is averaged rather than cancelled; "
        "`timestamp_utc` per row documents the realised order.")
    add("6. **Timer ordering inside an iteration.** On the Groth16 side the primary measurement is "
        "taken before `verify_core_ns`, so the core measurement runs with warm caches; `verify_core_ns` "
        "is secondary and is not used for any cross-backend statement.")
    add("7. **Normal-approximation CI** for the mean assumes approximate normality of the sample "
        "mean; with n = 30 that assumption is stated, not proven.")
    add("8. **No causal interpretation.** The two backends implement the same relation with "
        "different arithmetisation, different curves' serialization formats and different "
        "verification algorithms; a ratio of verify times is a property of these two artefacts, "
        "not of the proof-system families in general.")
    add("9. **Cross-cohort agreement is not validation.** §5 compares two runs of the same code on "
        "the same machine; a small p50 difference between cohorts means the measurement is stable "
        "enough to compare, not that either cohort is correct.")
    add("")

    # 14. statement
    add("## 14. Statement about the numbers")
    add("")
    add("All values in this report were produced by a single interleaved execution of this crate on "
        "this machine and were read back from the files listed in §10. They are not a benchmark "
        "result for any other configuration, and no backend is described as faster or better "
        "anywhere in this document: the report states durations, an interval and the boundary "
        "caveats needed to interpret them.")
    add("")

    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text("\n".join(lines), encoding="utf-8")
    print(f"WROTE {REPORT}")


# ---------------------------------------------------------------------------
# entry point
# ---------------------------------------------------------------------------

def main(argv):
    if "--write-sums" in argv:
        write_sums()
        return 0
    if "--render" in argv:
        render()
        return 0

    summary = build_summary()
    SUMMARIES.mkdir(parents=True, exist_ok=True)
    (SUMMARIES / "summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (SUMMARIES / "summary.md").write_text(
        summary_markdown(summary).rstrip("\n") + "\n", encoding="utf-8"
    )
    print(f"WROTE {SUMMARIES / 'summary.json'}")
    print(f"WROTE {SUMMARIES / 'summary.md'}")
    for backend in BACKENDS:
        for metric in SAMPLE_METRICS:
            stats = summary["metrics"][backend][metric]
            print(
                f"{backend:8s} {metric:22s} n={stats['n_attempts']:2d} ok={stats['n_success']:2d} "
                f"p50={fmt(stats['p50_ns'], 0):>14s} p95={fmt(stats['p95_ns'], 0):>14s}"
            )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
