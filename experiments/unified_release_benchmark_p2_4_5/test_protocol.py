#!/usr/bin/env python3
"""P2.4.5-A protocol gate: source pins, vector sources and timing boundaries."""

from __future__ import annotations

import csv
import hashlib
import json
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
REPO = Path(
    subprocess.check_output(
        ["git", "-C", str(HERE), "rev-parse", "--show-toplevel"], text=True
    ).strip()
)

BASELINE = "e7dea9f805cb5e8033eca881f6bb38664529f8a1"
RELATION_ID = "p2-3-2-2-b-ac1-identity-direct-v1"
EXPECTED = {
    "groth16": "cf4e271534ad334643079fcfaf6983772e87e2ad",
    "plonk": "69fc1943555264b27e4e36ce04d4e99243cf4893",
    "halo2": "7c3945c9ef1105eb6aa610a4f77701151d7ad371",
}
GROTH16_SETUP_COMMIT = "66cede059bd0e9569afb6e1133c256afc321a2a8"
CRATE_PATHS = {
    "groth16": "experiments/agent_iam_zkp_ac1_perf/",
    "plonk": "experiments/plonk_o2_relation/",
    "halo2": "experiments/halo2_o2_relation/",
}
VECTOR_PATHS = {
    "experiments/agent_iam_zkp_ac1/src/ac1_witness.rs",
    "experiments/agent_iam_zkp_ac1/src/ac1_public_inputs.rs",
    "experiments/agent_iam_zkp_ac1_perf/src/opt_identity_direct.rs",
    "experiments/agent_iam_zkp/src/relation.rs",
}
ALLOWED_CLASSIFICATIONS = {
    "RAW_OBSERVATION",
    "COMPARABLE_WITH_CAVEAT",
    "NOT_DIRECTLY_COMPARABLE",
    "NOT_MEASURED",
}


def git_blob(commit: str, path: str) -> bytes:
    return subprocess.check_output(
        ["git", "-C", str(REPO), "show", f"{commit}:{path}"]
    )


def git_index_blob(path: str) -> bytes:
    return subprocess.check_output(
        ["git", "-C", str(REPO), "show", f":{path}"]
    )


def check_entry(entry: dict) -> None:
    assert isinstance(entry, dict), entry
    for key in ("path", "commit", "bytes", "sha256"):
        assert key in entry, (key, entry)
    data = git_blob(entry["commit"], entry["path"])
    assert len(data) == entry["bytes"], entry["path"]
    assert hashlib.sha256(data).hexdigest() == entry["sha256"], entry["path"]


def load_json(name: str) -> dict:
    return json.loads((HERE / name).read_text(encoding="utf-8"))


def load_csv(name: str) -> list[dict[str, str]]:
    with (HERE / name).open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def check_manifest(manifest: dict) -> None:
    assert manifest["schema"] == "P2_4_5_A_SOURCE_PIN_MANIFEST_V1"
    assert manifest["baseline_commit"] == BASELINE
    assert manifest["relation_id"] == RELATION_ID
    assert manifest["scope"] == "SOURCE_AUDIT_AND_PROTOCOL_DESIGN_ONLY_NO_FORMAL_BENCHMARK"
    assert "no default-branch content" in manifest["read_method"]
    assert set(manifest["systems"]) == set(EXPECTED)

    for system, commit in EXPECTED.items():
        record = manifest["systems"][system]
        assert record["commit"] == commit, system
        assert record["crate_path"] == CRATE_PATHS[system], system
        assert record["cargo_lock_present"] is True, system
        assert record["required_unified_profile"] == "release", system

        pinned = record["pinned_files"]
        paths = [entry["path"] for entry in pinned]
        cargo_toml = f"{CRATE_PATHS[system]}Cargo.toml"
        cargo_lock = f"{CRATE_PATHS[system]}Cargo.lock"
        assert cargo_toml in paths, cargo_toml
        assert cargo_lock in paths, cargo_lock
        for entry in pinned:
            assert entry["commit"] == commit, entry
            check_entry(entry)

        for driver in record["benchmark_drivers"]:
            assert driver["commit"] == commit, driver
            check_entry(driver)
        assert len(record["benchmark_drivers"]) == 1, system

        for source in record["vector_sources"]:
            assert source["commit"] == commit, source
            check_entry(source)
        assert {source["path"] for source in record["vector_sources"]} == VECTOR_PATHS

        assert record["environment_evidence"], system
        for evidence in record["environment_evidence"]:
            check_entry(evidence)

    groth16 = manifest["systems"]["groth16"]
    assert groth16["git_dependencies"] == []
    assert groth16["setup_driver_commit"] == GROTH16_SETUP_COMMIT
    check_entry(groth16["setup_driver"])
    assert groth16["setup_driver"]["commit"] == GROTH16_SETUP_COMMIT
    for entry in groth16["setup_driver_crate_files"]:
        assert entry["commit"] == GROTH16_SETUP_COMMIT
        check_entry(entry)
    assert any(
        entry["path"].endswith("src/bin/setup_benchmark.rs")
        for entry in groth16["setup_driver_crate_files"]
    )

    plonk_deps = manifest["systems"]["plonk"]["git_dependencies"]
    assert len(plonk_deps) == 1
    assert plonk_deps[0]["name"] == "plonk"
    assert plonk_deps[0]["rev"] == "b4a219942e904b56d617b42720f19a3adf48f943"

    halo2_deps = manifest["systems"]["halo2"]["git_dependencies"]
    assert {dep["name"] for dep in halo2_deps} == {"midnight-curves", "midnight-proofs"}
    assert all(
        dep["rev"] == "4575056ad96a2e70321f0bd8577dea2cd8d8b2e3" for dep in halo2_deps
    )

    comparison = manifest["shared_vector_source_comparison"]
    assert {item["path"] for item in comparison} == VECTOR_PATHS
    for item in comparison:
        assert item["identical_across_all_three"] is True, item
        assert set(item["sha256_by_system"]) == set(EXPECTED)
        assert len(set(item["sha256_by_system"].values())) == 1
    assert manifest["shared_vector_conclusion"].startswith("V0 uses the same valid_witness()")


def check_timing(rows: list[dict[str, str]]) -> None:
    expected_columns = {
        "system", "metric", "source_commit", "driver_path", "timer_start", "timer_stop",
        "includes", "excludes", "classification", "comparable_with", "notes",
    }
    assert set(rows[0]) == expected_columns
    assert {row["system"] for row in rows} == {
        "Groth16 O2", "PLONK O2", "Halo2-derived O2",
    }
    for row in rows:
        assert row["classification"] in ALLOWED_CLASSIFICATIONS, row
        assert row["timer_start"].strip() and row["timer_stop"].strip(), row
        assert row["includes"].strip() and row["excludes"].strip(), row

    by_pair = {(row["system"], row["metric"]): row for row in rows}
    for key in (
        ("Groth16 O2", "circuit_build"),
        ("Groth16 O2", "circuit_build_probe"),
        ("Groth16 O2", "setup"),
        ("Groth16 O2", "prove_api"),
        ("Groth16 O2", "verify_api"),
        ("Groth16 O2", "independent_setup"),
        ("PLONK O2", "circuit_build"),
        ("PLONK O2", "srs_setup"),
        ("PLONK O2", "circuit_specific_preprocess"),
        ("PLONK O2", "prove_api"),
        ("PLONK O2", "verify_api"),
        ("Halo2-derived O2", "srs_setup"),
        ("Halo2-derived O2", "vk_generation_total"),
        ("Halo2-derived O2", "pk_generation_total"),
        ("Halo2-derived O2", "prove_total"),
        ("Halo2-derived O2", "verify_api"),
    ):
        assert key in by_pair, key

    g_prove = by_pair[("Groth16 O2", "prove_api")]
    assert "generate_constraints" in g_prove["includes"]
    assert "ark-groth16 0.5.0 prover.rs" in g_prove["notes"]
    assert g_prove["classification"] == "NOT_DIRECTLY_COMPARABLE"

    g_build = by_pair[("Groth16 O2", "circuit_build")]
    assert "Only one real timing" in g_build["notes"]
    assert "same o2_build_ms value is reused in all five" in g_build["notes"]

    g_probe = by_pair[("Groth16 O2", "circuit_build_probe")]
    assert g_probe["classification"] == "NOT_MEASURED"
    assert g_probe["source_commit"].startswith("NOT_YET_PINNED")
    assert "five independent process-level runs planned" in g_probe["includes"]
    assert "never overwrite" in g_probe["notes"]

    g_setup = by_pair[("Groth16 O2", "independent_setup")]
    assert g_setup["source_commit"] == GROTH16_SETUP_COMMIT
    assert "five distinct seeds" in g_setup["includes"]

    p_prove = by_pair[("PLONK O2", "prove_api")]
    assert "Circuit build" in p_prove["excludes"]

    h_prove = by_pair[("Halo2-derived O2", "prove_total")]
    assert "internal witness assignment and circuit synthesis" in h_prove["includes"]


def check_documents() -> None:
    protocol = (HERE / "BENCHMARK_PROTOCOL.md").read_text(encoding="utf-8")
    for token in (
        "PHASE=P2.4.5-A",
        "FORMAL_BENCHMARK=NOT_RUN",
        "--release",
        "warmup",
        "Tukey median-of-halves",
        "n-1",
        "Groth16 prove 重新执行约束综合",
        "NOT_DIRECTLY_COMPARABLE",
        "正式 proof/verify driver 调用总数为 3",
        "Groth16 → PLONK → Halo2-derived",
        "不代表逐样本交错",
        "circuit_build_probe",
    ):
        assert token in protocol, f"protocol token missing: {token}"

    preflight = (HERE / "P2_4_5_A_PREFLIGHT.md").read_text(encoding="utf-8")
    for token in (
        "P2_4_5_A_PREFLIGHT=PASS",
        "P2_4_5_B_READINESS=CONDITIONAL_GO",
        "FORMAL_BENCHMARK=NOT_RUN",
        "BYTE_IDENTICAL_SHARED_SOURCE_FOR_V0",
        "ark-groth16-0.5.0/src/prover.rs",
        "A.1 闭合后的唯一采样模型",
        "五次独立进程级运行",
        "CONDITIONAL_GO-7",
    ):
        assert token in preflight, f"preflight token missing: {token}"


def check_checksum_list() -> None:
    expected_paths = {
        "experiments/unified_release_benchmark_p2_4_5/BENCHMARK_PROTOCOL.md",
        "experiments/unified_release_benchmark_p2_4_5/SOURCE_PIN_MANIFEST.json",
        "experiments/unified_release_benchmark_p2_4_5/TIMING_BOUNDARIES.csv",
        "experiments/unified_release_benchmark_p2_4_5/P2_4_5_A_PREFLIGHT.md",
        "experiments/unified_release_benchmark_p2_4_5/test_protocol.py",
    }
    lines = [
        line for line in (HERE / "SHA256SUMS.txt").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(lines) == len(expected_paths), len(lines)

    recorded: dict[str, str] = {}
    for line in lines:
        parts = line.split("  ", 1)
        assert len(parts) == 2, line
        digest, relative_path = parts
        digest = digest.lower()
        assert len(digest) == 64, line
        assert all(char in "0123456789abcdef" for char in digest), line
        assert relative_path in expected_paths, relative_path
        assert relative_path not in recorded, relative_path
        recorded[relative_path] = digest

    assert set(recorded) == expected_paths, set(recorded) ^ expected_paths
    for relative_path, digest in recorded.items():
        actual = hashlib.sha256(git_index_blob(relative_path)).hexdigest()
        assert actual == digest, (relative_path, digest, actual)


def main() -> None:
    manifest = load_json("SOURCE_PIN_MANIFEST.json")
    timing = load_csv("TIMING_BOUNDARIES.csv")
    check_manifest(manifest)
    check_timing(timing)
    check_documents()
    check_checksum_list()
    print(
        "P245A_PROTOCOL_GATE=PASS "
        f"systems={len(manifest['systems'])} "
        f"pinned={sum(len(s['pinned_files']) for s in manifest['systems'].values())} "
        f"timing_rows={len(timing)}"
    )


if __name__ == "__main__":
    main()
