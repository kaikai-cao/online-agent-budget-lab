#!/usr/bin/env python3
"""Automated checks for P2.4.4 comparison artifacts."""

from __future__ import annotations

import csv
import importlib.util
import json
import statistics
import sys
from pathlib import Path

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("rebuild_comparison", HERE / "rebuild_comparison.py")
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("cannot load rebuild_comparison.py")
rebuild = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(rebuild)

ALLOWED_CLASSIFICATIONS = {
    "RAW_OBSERVATION",
    "COMPARABLE_WITH_CAVEAT",
    "NOT_DIRECTLY_COMPARABLE",
    "NOT_MEASURED",
}
SECURITY_CATEGORIES = {"V0_V7", "F1", "F2", "F3", "F4", "randomization"}


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def load_csv(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def check_source_manifest(manifest: dict) -> None:
    assert manifest["schema"] == "P2_4_4_SOURCE_MANIFEST_V1"
    assert manifest["relation_id"] == rebuild.RELATION_ID
    for source in manifest["sources"]:
        data = rebuild.git_blob(source["commit"], source["path"])
        assert len(data) == source["bytes"], source["key"]
        assert rebuild.sha256_bytes(data) == source["sha256"], source["key"]
    assert len(manifest["sources"]) == len(rebuild.SOURCES)
    keys = {source["key"] for source in manifest["sources"]}
    for key in (
        "groth16_f4_report",
        "groth16_f4_test_output",
        "groth16_f4_runner",
        "groth16_f4_bridge",
        "groth16_f4_recovery_impl",
    ):
        assert key in keys, key


def check_tukey_summary(entry: dict) -> None:
    samples = [float(value) for value in entry["samples"]]
    assert entry["sample_count"] == len(samples)
    q1, q3 = rebuild.tukey_quarters(samples)
    expected = {
        "median": statistics.median(samples),
        "min": min(samples),
        "max": max(samples),
        "range": max(samples) - min(samples),
        "sample_stddev": statistics.stdev(samples) if len(samples) > 1 else 0.0,
        "q1": q1,
        "q3": q3,
        "iqr": q3 - q1,
    }
    for key, value in expected.items():
        assert abs(float(entry[key]) - value) <= 2e-6, (key, entry[key], value)


def check_setup_metadata(perf: dict) -> None:
    metadata = perf.get("setup_metadata")
    assert isinstance(metadata, dict)
    assert set(metadata) == {"groth16", "plonk", "halo2"}
    for system, values in metadata.items():
        assert set(values) == set(rebuild.SETUP_FIELDS), system
        for field, value in values.items():
            assert isinstance(value, str) and value.strip(), (system, field)
    assert metadata["groth16"]["polynomial_commitment_scheme"] == "NOT_APPLICABLE"
    assert metadata["groth16"]["setup_model"] == "circuit-specific setup"
    assert "65541" in metadata["plonk"]["srs_size_or_degree"]
    assert "K=14" in metadata["halo2"]["srs_size_or_degree"]
    assert "unsafe_setup" in metadata["halo2"]["srs_source"]


def check_performance(perf: dict) -> None:
    assert perf["schema"] == "P2_4_4_PERFORMANCE_COMPARISON_V1"
    assert perf["relation_id"] == rebuild.RELATION_ID
    assert perf["relation_status"] == "RELATION_EQUIVALENT"
    assert perf["scope"] == "TESTED_CORPUS_ONLY"
    assert perf["comparison_statistical_method"] == "Tukey_median_of_halves"
    assert perf["sample_stddev_denominator"] == "n-1"
    assert set(perf["systems"]) == {"groth16", "plonk", "halo2"}

    # Groth16: B primary has 5 prove/verify observations; B.1.1 has 5 independent Setup runs.
    g = perf["systems"]["groth16"]["metrics"]
    for key in ("prove_ms", "verify_ms", "setup_ms", "setup_ms_repeated_observation"):
        check_tukey_summary(g[key])
    for key in ("prove_ms", "verify_ms", "setup_ms"):
        expected = round(statistics.median(g[key]["samples"]), 6)
        assert abs(g[key]["median"] - expected) <= 2e-6, (key, g[key]["median"], expected)
    assert g["setup_ms"]["source"] == "groth16_b11_raw"
    assert g["setup_ms"]["classification"] == "COMPARABLE_WITH_CAVEAT"
    assert g["setup_ms"]["median"] == 2594.0
    assert g["setup_ms"]["q1"] == 2560.5
    assert g["setup_ms"]["q3"] == 2622.5
    assert g["setup_ms"]["iqr"] == 62.0
    assert g["setup_ms_repeated_observation"]["classification"] == "NOT_DIRECTLY_COMPARABLE"
    assert len(set(g["setup_ms_repeated_observation"]["samples"])) == 1
    assert g["pk_bytes"]["value"] == 2819664
    assert g["proof_bytes"]["value"] == 192
    assert g["vk_bytes"]["value"] == 632
    assert g["srs_bytes"]["value"] == "NOT_APPLICABLE_CIRCUIT_SPECIFIC"

    # PLONK: five runs and summary medians agree with converted raw medians.
    p = perf["systems"]["plonk"]["metrics"]
    for key in ("prove_ms", "verify_ms", "srs_setup_ms", "preprocess_ms"):
        assert p[key]["sample_count"] == 5, key
        check_tukey_summary(p[key])
        expected = round(statistics.median(p[key]["samples"]), 6)
        assert abs(p[key]["median"] - expected) <= 2e-6, (key, p[key]["median"], expected)
    plonk_summary = json.loads(rebuild.source_text("plonk_summary"))
    for raw_key, metric_key in [
        ("prove_ns", "prove_ms"),
        ("verify_ns", "verify_ms"),
        ("srs_setup_ns", "srs_setup_ms"),
        ("preprocess_ns", "preprocess_ms"),
    ]:
        expected = plonk_summary["metrics"][raw_key]["median"] / 1_000_000.0
        assert abs(p[metric_key]["median"] - expected) <= 2e-6, (raw_key, metric_key)
    assert p["pk_bytes"]["value"] == "NOT_MEASURED"
    assert p["vk_generation_ms"]["value"] == "NOT_SEPARATELY_MEASURABLE_INCLUDED_IN_PREPROCESS"

    # Halo2: five arrays and summary medians agree.
    h = perf["systems"]["halo2"]["metrics"]
    summary_map = {
        "prove_ms": "prove_total_ms",
        "verify_ms": "verify_ms",
        "srs_setup_ms": "srs_setup_ms",
        "vk_generation_ms": "vk_generation_total_ms",
        "pk_generation_ms": "pk_generation_total_ms",
    }
    halo2_summary = json.loads(rebuild.source_text("halo2_summary"))
    for metric_key, summary_key in summary_map.items():
        assert h[metric_key]["sample_count"] == 5, metric_key
        check_tukey_summary(h[metric_key])
        expected_samples = round(statistics.median(h[metric_key]["samples"]), 6)
        assert abs(h[metric_key]["median"] - expected_samples) <= 2e-6, metric_key
        expected_summary = halo2_summary["metrics"][summary_key]["median"]
        assert abs(h[metric_key]["median"] - expected_summary) <= 2e-6, summary_key

    # Cross-system classification labels are closed and no performance winner is emitted.
    for entry in perf["cross_system_comparability"]:
        assert entry["classification"] in ALLOWED_CLASSIFICATIONS, entry
    perf_text = json.dumps(perf, ensure_ascii=False).lower()
    for forbidden in ("performance_winner", "fastest_system", "best_system"):
        assert forbidden not in perf_text, forbidden
    assert perf["decision"]["unified_release_benchmark_required"] is True


def check_classification_values(perf: dict) -> None:
    def walk(value):
        if isinstance(value, dict):
            for key, item in value.items():
                if key in {"classification", "cross_system_classification"}:
                    assert item in ALLOWED_CLASSIFICATIONS, (key, item)
                walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)

    walk(perf)


def check_matrix(matrix: list[dict[str, str]]) -> None:
    assert len(matrix) == 3
    names = {row["system"] for row in matrix}
    assert names == {"Groth16 O2", "PLONK O2", "Halo2-derived O2"}
    for row in matrix:
        assert row["relation_id"] == rebuild.RELATION_ID
        assert row["relation_status"] == "RELATION_EQUIVALENT"
        assert row["scope"] == "TESTED_CORPUS_ONLY"
        assert row["public_inputs"] == "5"
        assert row["private_witnesses"] == "23"
        assert "NOT_DIRECTLY_COMPARABLE" in row["performance_classification"]
        for field in rebuild.SETUP_FIELDS:
            assert row[field].strip(), (row["system"], field)
    plonk = next(row for row in matrix if row["system"] == "PLONK O2")
    assert plonk["pk_bytes"] == "NOT_MEASURED"
    groth16 = next(row for row in matrix if row["system"] == "Groth16 O2")
    assert groth16["srs_bytes"] == "NOT_APPLICABLE_CIRCUIT_SPECIFIC"


def check_security_matrix(rows: list[dict[str, str]]) -> None:
    by_system: dict[str, set[str]] = {}
    for row in rows:
        by_system.setdefault(row["system"], set()).add(row["category"])
        assert row["classification"] in ALLOWED_CLASSIFICATIONS, row
        assert row["evidence_scope"] == rebuild.EVIDENCE_SCOPE[(row["system"], row["category"])]
    assert set(by_system) == {"Groth16 O2", "PLONK O2", "Halo2-derived O2"}
    for system, categories in by_system.items():
        assert categories == SECURITY_CATEGORIES, (system, categories)
    groth16_f4 = next(row for row in rows if row["system"] == "Groth16 O2" and row["category"] == "F4")
    assert groth16_f4["status"] == "PASS_EXECUTION_RECOVERY_INTEGRATION"
    assert groth16_f4["evidence_scope"] == "full_agent_execution_recovery_integration"
    assert "journal.client.get_entry" in groth16_f4["mechanism"]
    assert "recover()" in groth16_f4["mechanism"]
    for system in ("PLONK O2", "Halo2-derived O2"):
        f4 = next(row for row in rows if row["system"] == system and row["category"] == "F4")
        assert f4["status"] == "PASS_INTERFACE_SANITY"
        assert f4["evidence_scope"] == "interface_layer_binding_sanity"
        assert "full recover() path not rerun" in f4["mechanism"]


def main() -> None:
    rebuild.main()
    manifest = load_json(HERE / "SOURCE_MANIFEST.json")
    perf = load_json(HERE / "PERFORMANCE_COMPARISON.json")
    matrix = load_csv(HERE / "COMPARISON_MATRIX.csv")
    security = load_csv(HERE / "SECURITY_TEST_MATRIX.csv")

    check_source_manifest(manifest)
    check_performance(perf)
    check_setup_metadata(perf)
    check_classification_values(perf)
    check_matrix(matrix)
    check_security_matrix(security)

    print(
        "P244_TEST=PASS "
        f"sources={len(manifest['sources'])} "
        f"systems={len(perf['systems'])} "
        f"matrix_rows={len(matrix)} "
        f"security_rows={len(security)}"
    )


if __name__ == "__main__":
    main()
