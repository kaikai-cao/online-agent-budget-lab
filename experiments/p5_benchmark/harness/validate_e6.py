"""Independent-style validation for P5-B-E6 read-only aggregation."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

HARNESS = Path(__file__).resolve().parent
REPO = HARNESS.parents[2]
sys.path.insert(0, str(HARNESS))

import analyze_e6  # noqa: E402
from common import sha256_file  # noqa: E402

E6_PARENT_COMMIT = "31d5e0a29b6960f9828d282d717598b7947a144b"
FORBIDDEN_MODE_A_LEAVES = {"T_verify_core", "T_process_start", "T_protocol_io"}
EXPECTED_LEAVES = set(analyze_e6.E6_LEAF_ORDER)
EXPECTED_CONCURRENCY = {1: 60, 2: 120, 4: 240, 8: 480}


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def validate_hashes(directory: Path) -> list[str]:
    sums = directory / "SHA256SUMS.txt"
    if not sums.is_file():
        return ["SHA256SUMS.txt missing"]
    errors = []
    listed = set()
    for line in sums.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        if "  " not in line:
            errors.append(f"malformed SHA256SUMS line: {line}")
            continue
        digest, name = line.split("  ", 1)
        listed.add(name)
        path = directory / name
        if not path.is_file():
            errors.append(f"missing hashed file: {name}")
            continue
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual != digest:
            errors.append(f"sha256 mismatch: {name}")
    for path in sorted(directory.iterdir()):
        if path.is_file() and path.name != "SHA256SUMS.txt" and path.name not in listed:
            errors.append(f"unhashed aggregate file: {path.name}")
    return errors


def validate_input_hashes(
    expected: dict[str, str],
    root: Path,
    *,
    extra_dirs: tuple[Path, ...] = (),
) -> list[str]:
    errors = []
    for name, digest in sorted(expected.items()):
        path = root / name
        if not path.is_file():
            errors.append(f"input file missing: {name}")
        elif sha256_file(path) != digest:
            errors.append(f"input sha256 mismatch: {name}")
    for directory in extra_dirs:
        for path in sorted(directory.rglob("*")):
            if not path.is_file():
                continue
            name = path.relative_to(root).as_posix()
            if name not in expected:
                errors.append(f"input file not hashed: {name}")
    return errors


def validate_e2_input() -> list[str]:
    errors = []
    try:
        pivot = analyze_e6.pivot_e2()
        leaves = analyze_e6.derive_e2_leaves(pivot)
    except Exception as exc:  # noqa: BLE001 - preserve the validation failure
        return [f"E2 input failed: {exc}"]
    for metric in analyze_e6.E2_RAW_METRICS:
        if metric not in pivot:
            errors.append(f"E2 metric missing: {metric}")
        elif len(pivot[metric]) != 100:
            errors.append(f"E2 metric {metric} sample count != 100")
    if set(leaves) != EXPECTED_LEAVES:
        errors.append("E2 leaf set mismatch")
    admission = leaves.get("T_admission_excl", [])
    negatives = [value for value in admission if value < 0]
    if len(negatives) != 2:
        errors.append(f"E2 negative admission count {len(negatives)} != 2")
    if negatives and min(negatives) >= 0:
        errors.append("E2 derived admission minimum is not negative")
    return errors


def validate_decomposition(single: dict) -> list[str]:
    errors = []
    if single.get("mode") != "A":
        errors.append("single-agent decomposition is not Mode A")
    if set(single.get("leaf_nodes", {})) != EXPECTED_LEAVES:
        errors.append("single-agent leaf set mismatch")
    if set(single.get("share_pct", {})) != EXPECTED_LEAVES:
        errors.append("single-agent share set mismatch")
    if FORBIDDEN_MODE_A_LEAVES & set(single.get("leaf_nodes", {})):
        errors.append("Mode A includes a split verify leaf")
    check = single.get("decomposition_check", {})
    if abs(float(check.get("max_sample_abs_error_us", 1.0)) - 0.0) > 0.001:
        errors.append("E2 decomposition sample reconstruction mismatch")
    if abs(float(check.get("leaf_mean_sum_minus_e2e_us", 1.0))) > 0.001:
        errors.append("E2 leaf mean sum != E2E mean")
    if abs(float(check.get("share_sum_pct", 0.0)) - 100.0) > 0.01:
        errors.append("E2 share sum is not approximately 100")
    negative = single.get("negative_admission_excl", {})
    if int(negative.get("count", 0)) != 2 or float(negative.get("min_us", 0.0)) >= 0:
        errors.append("E2 negative derived admission samples not preserved")
    return errors


def validate_e4_matrix(concurrency: dict) -> list[str]:
    errors = []
    if list(concurrency.get("concurrencies", [])) != [1, 2, 4, 8]:
        errors.append("E4 concurrency matrix is not c=1/2/4/8")
    by_c = concurrency.get("by_c", {})
    if set(by_c) != {"1", "2", "4", "8"}:
        errors.append("E4 by_c keys mismatch")
        return errors
    for c, expected_n in EXPECTED_CONCURRENCY.items():
        block = by_c[str(c)]
        if int(block.get("operations_total", 0)) != expected_n:
            errors.append(f"E4 c={c} operations_total mismatch")
        if int(block.get("success", 0)) != expected_n:
            errors.append(f"E4 c={c} success mismatch")
        metrics = set(block.get("metrics", {}))
        if metrics != set(analyze_e6.E4_METRICS):
            errors.append(f"E4 c={c} metric set mismatch")
        if FORBIDDEN_MODE_A_LEAVES & metrics or "T_admission_excl" in metrics:
            errors.append(f"E4 c={c} claims unmeasured leaves")
    return errors


def validate_aggregate(aggregate: Path) -> list[str]:
    errors = []
    required = (
        "e6_summary.json", "e6_single_agent_breakdown.csv", "e6_concurrency.csv",
        "inputs_sha256.json", "command_history.txt", "SHA256SUMS.txt",
    )
    for name in required:
        if not (aggregate / name).is_file():
            errors.append(f"{aggregate.name}: missing {name}")
    if errors:
        return errors

    errors.extend(f"{aggregate.name}: {error}" for error in validate_hashes(aggregate))
    summary = load_json(aggregate / "e6_summary.json")
    if summary.get("experiment") != "E6_BOTTLENECK_DECOMPOSITION":
        errors.append(f"{aggregate.name}: experiment label mismatch")
    if summary.get("parent_commit") != E6_PARENT_COMMIT:
        errors.append(f"{aggregate.name}: parent commit mismatch")
    if summary.get("mode") != "A":
        errors.append(f"{aggregate.name}: mode != A")

    separation = summary.get("separation", {})
    for key in (
        "e2_and_e4_statistics_merged",
        "e5_persistence_increment_merged_into_e2_shares",
        "verify_core_added_to_mode_a_leaf_set",
        "process_start_or_protocol_io_added_to_mode_a_leaf_set",
    ):
        if separation.get(key) is not False:
            errors.append(f"{aggregate.name}: separation flag {key} is not false")

    errors.extend(
        f"{aggregate.name}: {error}"
        for error in validate_decomposition(summary.get("single_agent", {}))
    )
    errors.extend(
        f"{aggregate.name}: {error}"
        for error in validate_e4_matrix(summary.get("concurrency", {}))
    )

    expected_inputs = load_json(aggregate / "inputs_sha256.json")
    errors.extend(
        f"{aggregate.name}: {error}"
        for error in validate_input_hashes(
            expected_inputs,
            REPO,
            extra_dirs=(analyze_e6.E1_DIR, analyze_e6.E2_DIR, analyze_e6.E4_AGG_DIR),
        )
    )

    breakdown_rows = analyze_e6.load_rows(aggregate / "e6_single_agent_breakdown.csv")
    breakdown_metrics = {row["metric"] for row in breakdown_rows}
    expected_breakdown = {"T_e2e_inc", *EXPECTED_LEAVES}
    if breakdown_metrics != expected_breakdown:
        errors.append(f"{aggregate.name}: breakdown metric set mismatch")
    if FORBIDDEN_MODE_A_LEAVES & breakdown_metrics:
        errors.append(f"{aggregate.name}: breakdown contains split verify leaf")

    concurrency_rows = analyze_e6.load_rows(aggregate / "e6_concurrency.csv")
    if len(concurrency_rows) != 16:
        errors.append(f"{aggregate.name}: concurrency CSV row count != 16")
    if any(row["experiment"] != "E4_CONCURRENCY" for row in concurrency_rows):
        errors.append(f"{aggregate.name}: concurrency CSV mixes experiments")
    if {int(row["c"]) for row in concurrency_rows} != {1, 2, 4, 8}:
        errors.append(f"{aggregate.name}: concurrency CSV c values mismatch")

    history = (aggregate / "command_history.txt").read_text(encoding="utf-8")
    for command in (
        "validate_e6.py --all", "analyze_e6.py", "pytest", "git diff --check",
    ):
        if command not in history:
            errors.append(f"{aggregate.name}: command_history missing {command}")
    return errors


def collect_aggregates() -> list[Path]:
    return sorted(
        path for path in analyze_e6.RESULTS_ROOT.iterdir()
        if path.is_dir() and (path / "e6_summary.json").is_file()
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--all", action="store_true")
    parser.add_argument("--aggregate-dir", action="append", default=[])
    args = parser.parse_args()
    if not args.all and not args.aggregate_dir:
        parser.error("provide --all or --aggregate-dir")

    aggregates = collect_aggregates() if args.all else [Path(item) for item in args.aggregate_dir]
    if args.all and not aggregates:
        print("FAIL: no E6 aggregate directory found")
        return 1

    errors = validate_e2_input()
    for aggregate in aggregates:
        errors.extend(validate_aggregate(aggregate))
    if errors:
        for error in errors:
            print(f"FAIL: {error}")
        return 1
    print(f"OK: {len(aggregates)} E6 aggregates validated")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
