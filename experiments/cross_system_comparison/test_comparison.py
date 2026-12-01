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


def check_performance(perf: dict) -> None:
    assert perf["schema"] == "P2_4_4_PERFORMANCE_COMPARISON_V1"
    assert perf["relation_id"] == rebuild.RELATION_ID
    assert perf["relation_status"] == "RELATION_EQUIVALENT"
    assert perf["scope"] == "TESTED_CORPUS_ONLY"
    assert set(perf["systems"]) == {"groth16", "plonk", "halo2"}

    # Groth16: B primary has 5 prove/verify observations; B.1.1 has 5 independent Setup runs.
    g = perf["systems"]["groth16"]["metrics"]
    for key in ("prove_ms", "verify_ms", "setup_ms"):
        assert g[key]["sample_count"] == 5, key
        expected = round(statistics.median(g[key]["samples"]), 6)
        assert abs(g[key]["median"] - expected) <= 2e-6, (key, g[key]["median"], expected)
    assert g["setup_ms"]["source"] == "groth16_b11_raw"
    assert g["setup_ms"]["classification"] == "COMPARABLE_WITH_CAVEAT"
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
    plonk = next(row for row in matrix if row["system"] == "PLONK O2")
    assert plonk["pk_bytes"] == "NOT_MEASURED"
    groth16 = next(row for row in matrix if row["system"] == "Groth16 O2")
    assert groth16["srs_bytes"] == "NOT_APPLICABLE_CIRCUIT_SPECIFIC"


def check_security_matrix(rows: list[dict[str, str]]) -> None:
    by_system: dict[str, set[str]] = {}
    for row in rows:
        by_system.setdefault(row["system"], set()).add(row["category"])
        assert row["classification"] in ALLOWED_CLASSIFICATIONS, row
    assert set(by_system) == {"Groth16 O2", "PLONK O2", "Halo2-derived O2"}
    for system, categories in by_system.items():
        assert categories == SECURITY_CATEGORIES, (system, categories)
    groth16_f4 = next(row for row in rows if row["system"] == "Groth16 O2" and row["category"] == "F4")
    assert groth16_f4["status"] == "NOT_MEASURED_IN_FIXED_SOURCE"
    for system in ("PLONK O2", "Halo2-derived O2"):
        f4 = next(row for row in rows if row["system"] == system and row["category"] == "F4")
        assert f4["status"] == "PASS_INTERFACE_SANITY"
        assert "full recover() path not rerun" in f4["mechanism"]


def main() -> None:
    rebuild.main()
    manifest = load_json(HERE / "SOURCE_MANIFEST.json")
    perf = load_json(HERE / "PERFORMANCE_COMPARISON.json")
    matrix = load_csv(HERE / "COMPARISON_MATRIX.csv")
    security = load_csv(HERE / "SECURITY_TEST_MATRIX.csv")

    check_source_manifest(manifest)
    check_performance(perf)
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
