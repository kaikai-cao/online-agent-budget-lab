#!/usr/bin/env python3
"""P2.4.5-B gate: execution evidence, statistics, boundaries and committed-byte checksums."""

from __future__ import annotations

import csv
import hashlib
import json
import math
import statistics
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
EXP = HERE
RESULTS = EXP / "results"
REPO = Path(
    subprocess.check_output(
        ["git", "-C", str(EXP), "rev-parse", "--show-toplevel"], text=True
    ).strip()
)
REL_EXP = "experiments/unified_release_benchmark_p2_4_5"
PARENT_COMMIT = "dc01dd4027158abb451325b40661f4a9ae25fd7b"
BUILD_PROBE_DRIVER_PATH = (
    "experiments/unified_release_benchmark_p2_4_5/build_probe/src/main.rs"
)
BUILD_PROBE_DRIVER_SOURCE_COMMIT = (
    "5ee8f39166477df12f57608fcce3577e7a543f8d"
)
BUILD_PROBE_DRIVER_SOURCE_SHA256 = (
    "49ae2b333075ea89ec377826fcce9a3c92f529080c16c45d75f764e505acbd84"
)
B_MEASUREMENT_WORKTREE = (
    r"D:\Research\online-agent-budget-lab-p2-4-5-b-unified-release-benchmark"
)
BUILD_PROBE_ACTUAL_INCLUDES = (
    "Fresh ConstraintSystem allocation and witnessless constraint synthesis "
    "at the same logical boundary as original circuit_build; five independent "
    "process-level measurements completed in P2.4.5-B"
)


def load_json(name: str) -> dict:
    return json.loads((EXP / name).read_text(encoding="utf-8"))


def load_result_json(name: str) -> dict:
    return json.loads((RESULTS / name).read_text(encoding="utf-8"))


def git_show(commit: str, path: str) -> bytes:
    return subprocess.check_output(
        ["git", "-C", str(REPO), "show", f"{commit}:{path}"]
    )


def tukey(values: list[float]) -> dict:
    ordered = sorted(float(v) for v in values)
    n = len(ordered)
    assert n >= 5
    mid = n // 2
    if n % 2 == 1:
        lower = ordered[:mid]
        upper = ordered[mid + 1 :]
    else:
        lower = ordered[:mid]
        upper = ordered[mid:]
    q1 = float(statistics.median(lower))
    q3 = float(statistics.median(upper))
    return {
        "n": n,
        "min": ordered[0],
        "max": ordered[-1],
        "range": ordered[-1] - ordered[0],
        "median": float(statistics.median(ordered)),
        "sample_stddev_n_minus_1": float(statistics.stdev(ordered)),
        "q1_tukey": q1,
        "q3_tukey": q3,
        "iqr_tukey": q3 - q1,
    }


def check_a_gate() -> None:
    completed = subprocess.run(
        [sys.executable, str(EXP / "test_protocol.py")],
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert "P245A_PROTOCOL_GATE=PASS" in completed.stdout, completed.stdout


def check_manifest() -> dict:
    manifest = load_result_json("run_manifest.json")
    assert manifest["schema"] == "P2_4_5_B_RUN_MANIFEST_V1"
    assert manifest["formal_driver_invocations"] == 3
    assert manifest["formal_driver_order"] == [
        "Groth16 O2",
        "PLONK O2",
        "Halo2-derived O2",
    ]
    assert manifest["expected_formal_driver_order"] == manifest["formal_driver_order"]
    events = manifest["events"]
    process_events = [e for e in events if e.get("type") == "process"]
    cooldowns = [e for e in events if e.get("type") == "cooldown"]
    assert all(e["exit_code"] == 0 for e in process_events)
    assert all(e["configured_seconds"] == 10 for e in cooldowns)
    for event_id in (
        "build_groth16",
        "build_plonk",
        "build_halo2",
        "build_groth16_setup",
        "build_build_probe",
        "groth16_warmup",
        "groth16_formal",
        "plonk_warmup",
        "plonk_formal",
        "halo2_warmup",
        "halo2_formal",
        "groth16_setup",
        "groth16_build_probe_warmup",
    ):
        assert any(e["event_id"] == event_id for e in process_events), event_id
    for i in range(1, 6):
        assert any(
            e["event_id"] == f"groth16_build_probe_s{i}" for e in process_events
        ), i
    return manifest


def check_records() -> tuple[list[dict], dict]:
    groth16 = load_result_json("groth16/raw.json")["records"]
    groth16_setup = load_result_json("groth16/setup_raw.json")["records"]
    plonk = load_result_json("plonk/raw.json")["records"]
    halo2 = load_result_json("halo2/raw.json")["records"]
    probe = load_result_json("build_probe/raw.json")["records"]

    def by_metric(records: list[dict], metric: str) -> list[dict]:
        return [r for r in records if r["metric"] == metric]

    assert len(by_metric(groth16, "prove_api")) == 5
    assert len(by_metric(groth16, "verify_api")) == 5
    assert len(by_metric(plonk, "prove_api")) == 5
    assert len(by_metric(plonk, "srs_setup")) == 5
    assert len(by_metric(halo2, "prove_total")) == 5
    assert len(by_metric(halo2, "srs_setup")) == 5
    assert len(probe) == 5

    for record in groth16 + plonk + halo2:
        assert record["verify_ok"] is True, record
    for record in groth16 + groth16_setup + plonk + halo2 + probe:
        assert record["relation_id"] == "p2-3-2-2-b-ac1-identity-direct-v1"
        assert record["vector"] == "V0"
        assert record["public_inputs"] == 5
        assert record["raw_value_ms"] > 0
        assert record["process_order"] > 0
        assert record["timestamp"]

    driver_blob = git_show(BUILD_PROBE_DRIVER_SOURCE_COMMIT, BUILD_PROBE_DRIVER_PATH)
    assert hashlib.sha256(driver_blob).hexdigest() == BUILD_PROBE_DRIVER_SOURCE_SHA256
    for record in probe:
        assert record["metric"] == "circuit_build_probe"
        assert record["commit"] == "cf4e271534ad334643079fcfaf6983772e87e2ad"
        assert record["classification"] == "RAW_OBSERVATION", record
        assert record["comparable_with"] == "NOT_DIRECTLY_COMPARABLE across systems"
        assert "frozen CSV is unchanged" in record["classification_note"]
        assert record["driver"] == BUILD_PROBE_DRIVER_PATH, record
        assert record["driver_source_commit"] == BUILD_PROBE_DRIVER_SOURCE_COMMIT
        assert record["driver_source_sha256"] == BUILD_PROBE_DRIVER_SOURCE_SHA256
        assert record["includes"] == BUILD_PROBE_ACTUAL_INCLUDES, record
        assert "planned" not in record["includes"].lower(), record
        assert "five independent process-level measurements completed" in (
            record["includes"]
        ), record
        assert int(record["timer_stop_unix_ns"]) > int(record["timer_start_unix_ns"])

    for i in range(1, 6):
        sample_id = f"s{i}"
        parent_record = json.loads(
            git_show(
                PARENT_COMMIT,
                f"{REL_EXP}/results/build_probe/{sample_id}.json",
            )
        )
        expected_ns = int(parent_record["elapsed_ns"])
        matching = [
            record
            for record in probe
            if record["sample_id"] == f"groth16_build_probe_{sample_id}"
        ]
        assert len(matching) == 1, sample_id
        assert int(matching[0]["raw_value"]) == expected_ns, sample_id
        assert math.isclose(
            matching[0]["raw_value_ms"], expected_ns / 1_000_000.0, rel_tol=1e-12
        ), sample_id

    with (RESULTS / "groth16" / "setup_raw.csv").open(newline="", encoding="utf-8") as handle:
        setup_rows = list(csv.DictReader(handle))
    assert len(setup_rows) == 5
    assert {row["variant"] for row in setup_rows} == {"o2"}
    assert len({row["seed"] for row in setup_rows}) == 5
    assert all(int(row["setup_ms"]) > 0 for row in setup_rows)

    metadata = load_result_json("groth16/setup_run_manifest.json")
    assert metadata["variant_order"] == ["old", "ac1_original", "o1", "o2"]
    assert metadata["o2_variant_position"] == 4
    assert metadata["o2_global_run_indices"] == [16, 17, 18, 19, 20]

    all_records = groth16 + groth16_setup + plonk + halo2 + probe
    return all_records, metadata


def check_summary(all_records: list[dict]) -> dict:
    summary = load_json("results/summary_by_metric.json")
    assert summary["schema"] == "P2_4_5_B_SUMMARY_BY_METRIC_V1"
    assert summary["formal_driver_invocations"] == 3
    assert summary["statistical_method"]["quarters"] == "Tukey median-of-halves"
    assert summary["statistical_method"]["sample_stddev_denominator"] == "n-1"
    probe_summary = summary["metrics"]["Groth16 O2"]["circuit_build_probe"]
    assert probe_summary["classification"] == "RAW_OBSERVATION"
    assert "frozen CSV is unchanged" in probe_summary["classification_note"]

    boundary_path = f"{REL_EXP}/TIMING_BOUNDARIES.csv"
    assert subprocess.check_output(
        ["git", "-C", str(REPO), "show", f":{boundary_path}"]
    ) == git_show(PARENT_COMMIT, boundary_path)

    with (EXP / "comparability_matrix.csv").open(newline="", encoding="utf-8") as handle:
        matrix_rows = list(csv.DictReader(handle))
    matrix_probe = [
        row
        for row in matrix_rows
        if row["system"] == "Groth16 O2" and row["metric"] == "circuit_build_probe"
    ]
    assert len(matrix_probe) == 1
    assert matrix_probe[0]["classification"] == "RAW_OBSERVATION"
    assert int(matrix_probe[0]["measured_samples"]) == 5

    grouped: dict[tuple[str, str], list[float]] = {}
    for record in all_records:
        grouped.setdefault((record["system"], record["metric"]), []).append(
            record["raw_value_ms"]
        )
    for (system, metric), values in grouped.items():
        assert metric in summary["metrics"][system], (system, metric)
        entry = summary["metrics"][system][metric]
        expected = tukey(values)
        assert entry["statistics"]["n"] == expected["n"]
        for key, value in expected.items():
            if key == "n":
                continue
            assert math.isclose(
                float(entry["statistics"][key]), float(value), rel_tol=1e-9, abs_tol=1e-9
            ), (system, metric, key, entry["statistics"][key], value)

    text = (EXP / "BENCHMARK_REPORT.md").read_text(encoding="utf-8")
    assert f"- B worktree：`{B_MEASUREMENT_WORKTREE}`" in text, text
    assert "p2-4-5-b-evidence-metadata-fix" not in text, text
    matrix = (EXP / "comparability_matrix.csv").read_text(encoding="utf-8")
    summary_text = json.dumps(summary, ensure_ascii=False)
    for forbidden in ("performance_winner", "fastest_system", "best_system"):
        assert forbidden not in text, forbidden
        assert forbidden not in matrix, forbidden
        assert forbidden not in summary_text, forbidden
    return summary


def check_checksum_b() -> int:
    relative = f"{REL_EXP}/SHA256SUMS_B.txt"
    lines = [
        line for line in (EXP / "SHA256SUMS_B.txt").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    recorded: dict[str, str] = {}
    for line in lines:
        parts = line.split("  ", 1)
        assert len(parts) == 2, line
        digest, path = parts
        assert len(digest) == 64 and all(c in "0123456789abcdef" for c in digest)
        assert path not in recorded, path
        recorded[path] = digest

    tracked = subprocess.check_output(
        ["git", "-C", str(REPO), "ls-files", REL_EXP], text=True
    ).splitlines()
    expected = set(tracked)
    expected.discard(relative)
    assert set(recorded) == expected, set(recorded) ^ expected

    for path, digest in recorded.items():
        data = subprocess.check_output(["git", "-C", str(REPO), "show", f":{path}"])
        actual = hashlib.sha256(data).hexdigest()
        assert actual == digest, (path, digest, actual)
    return len(recorded)


def main() -> None:
    check_a_gate()
    manifest = check_manifest()
    all_records, setup_meta = check_records()
    check_summary(all_records)
    checksum_entries = check_checksum_b()
    print(
        "P245B_GATE=PASS "
        f"formal_drivers={manifest['formal_driver_invocations']} "
        f"records={len(all_records)} "
        f"setup_o2_position={setup_meta['o2_variant_position']} "
        f"sha256_entries={checksum_entries}"
    )


if __name__ == "__main__":
    main()
