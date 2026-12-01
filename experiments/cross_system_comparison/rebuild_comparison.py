#!/usr/bin/env python3
"""P2.4.4 — rebuild cross-system comparison artifacts from pinned Git blobs.

Only the Python standard library is used. All quantitative inputs are read from
exact commits through `git show`, never from the moving default branch.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import math
import statistics
import subprocess
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO = Path(
    subprocess.check_output(
        ["git", "-C", str(HERE), "rev-parse", "--show-toplevel"], text=True
    ).strip()
)
OUT = HERE

RELATION_ID = "p2-3-2-2-b-ac1-identity-direct-v1"
SCOPE = "TESTED_CORPUS_ONLY"
RELATION_STATUS = "RELATION_EQUIVALENT"

COMMITS = {
    "groth16_b": "cf4e271534ad334643079fcfaf6983772e87e2ad",
    "groth16_b11": "66cede059bd0e9569afb6e1133c256afc321a2a8",
    "plonk": "69fc1943555264b27e4e36ce04d4e99243cf4893",
    "halo2": "7c3945c9ef1105eb6aa610a4f77701151d7ad371",
    "spec": "4f9791b847c44a008e02ed7d976fc0e9d1eddd22",
}

SPEC_FILES = [
    "CROSS_SYSTEM_ACCEPTANCE.md",
    "O2_RELATION_SPEC.md",
    "POLICY_V1.md",
    "POSEIDON_PARAMETERS.md",
    "PUBLIC_PRIVATE_INPUTS.md",
    "SHA256SUMS.txt",
    "TRUST_BOUNDARY.md",
    "source_manifest.sha256",
]

SOURCES: list[dict[str, Any]] = [
    {
        "key": "groth16_b_report",
        "commit": COMMITS["groth16_b"],
        "path": "experiments/agent_iam_zkp_ac1_perf/results/perf/P2_3_2_2_B_REPORT.md",
        "role": "groth16_primary_report",
        "fields": ["dev_profile", "O2 structure", "prove/verify medians", "artifact sizes"],
    },
    {
        "key": "groth16_b_raw",
        "commit": COMMITS["groth16_b"],
        "path": "experiments/agent_iam_zkp_ac1_perf/results/perf/benchmark.csv",
        "role": "groth16_primary_raw",
        "fields": ["variant", "prove_ms", "verify_ms", "proof_bytes", "pk_bytes", "vk_bytes", "num_constraints"],
    },
    {
        "key": "groth16_b11_report",
        "commit": COMMITS["groth16_b11"],
        "path": "experiments/agent_iam_zkp_ac1_b1_1/results/b1_1/P2_3_2_2_B1_1_REPORT.md",
        "role": "groth16_setup_report",
        "fields": ["dev_profile", "pure setup timing boundary", "five independent runs"],
    },
    {
        "key": "groth16_b11_raw",
        "commit": COMMITS["groth16_b11"],
        "path": "experiments/agent_iam_zkp_ac1_b1_1/results/b1_1/setup_benchmark.csv",
        "role": "groth16_setup_raw",
        "fields": ["variant", "run_id", "seed", "setup_ms"],
    },
    {
        "key": "groth16_b11_stats",
        "commit": COMMITS["groth16_b11"],
        "path": "experiments/agent_iam_zkp_ac1_b1_1/results/b1_1/setup_stats.csv",
        "role": "groth16_setup_stats",
        "fields": ["variant", "median_ms", "min_ms", "max_ms", "sample_stddev_ms", "iqr_ms"],
    },
    {
        "key": "plonk_report",
        "commit": COMMITS["plonk"],
        "path": "experiments/plonk_o2_relation/results/plonk/P2_4_2_REPORT.md",
        "role": "plonk_report",
        "fields": ["release profile", "gates", "variables", "F1/F2/F3/F4 coverage"],
    },
    {
        "key": "plonk_raw",
        "commit": COMMITS["plonk"],
        "path": "experiments/plonk_o2_relation/results/plonk/performance_raw.json",
        "role": "plonk_raw",
        "fields": ["runs", "ns timings", "proof_bytes", "vk_compressed_bytes", "srs_ceremony_text_bytes"],
    },
    {
        "key": "plonk_summary",
        "commit": COMMITS["plonk"],
        "path": "experiments/plonk_o2_relation/results/plonk/performance_summary.json",
        "role": "plonk_summary",
        "fields": ["metrics", "median", "min", "max", "sample_stddev", "iqr"],
    },
    {
        "key": "halo2_report",
        "commit": COMMITS["halo2"],
        "path": "experiments/halo2_o2_relation/results/halo2/P2_4_3_REPORT.md",
        "role": "halo2_report",
        "fields": ["release profile", "rows", "domain", "KZG unsafe_setup", "F1/F2/F3/F4 coverage"],
    },
    {
        "key": "halo2_raw",
        "commit": COMMITS["halo2"],
        "path": "experiments/halo2_o2_relation/results/halo2/performance_raw.json",
        "role": "halo2_raw",
        "fields": ["ms timing arrays", "proof_bytes", "vk_bytes", "pk_bytes", "srs_bytes", "rows"],
    },
    {
        "key": "halo2_summary",
        "commit": COMMITS["halo2"],
        "path": "experiments/halo2_o2_relation/results/halo2/performance_summary.json",
        "role": "halo2_summary",
        "fields": ["metrics", "median", "min", "max", "sample_stddev", "IQR"],
    },
    {
        "key": "groth16_f4_report",
        "commit": "29b5b08ee5aea6d173188dc7c101ba4e5b8aa17b",
        "path": "experiments/o2_agent_iam_integration_231/results/e2e/P2_3_2_3_1_REPORT.md",
        "role": "groth16_f4_execution_recovery_report",
        "fields": ["E2E-08b", "E2E-08c", "E2E-08d", "real recover() rejection/success", "journal injection limitation"],
    },
    {
        "key": "groth16_f4_test_output",
        "commit": "29b5b08ee5aea6d173188dc7c101ba4e5b8aa17b",
        "path": "experiments/o2_agent_iam_integration_231/results/e2e/e2e_tests.txt",
        "role": "groth16_f4_execution_recovery_output",
        "fields": ["E2E-08b PASS", "E2E-08c PASS", "E2E-08d PASS"],
    },
    {
        "key": "groth16_f4_runner",
        "commit": "29b5b08ee5aea6d173188dc7c101ba4e5b8aa17b",
        "path": "experiments/o2_agent_iam_integration_231/run_e2e.py",
        "role": "groth16_f4_execution_recovery_runner",
        "fields": ["sign_link_record", "verify_link_record", "journal.client.get_entry replacement", "executor.recover()"],
    },
    {
        "key": "groth16_f4_bridge",
        "commit": "29b5b08ee5aea6d173188dc7c101ba4e5b8aa17b",
        "path": "experiments/o2_agent_iam_integration_231/python/o2_integration_231.py",
        "role": "groth16_f4_integration_bridge",
        "fields": ["P2.3.2.3.1 verifier/anchor bridge context"],
    },
    {
        "key": "groth16_f4_recovery_impl",
        "commit": "29b5b08ee5aea6d173188dc7c101ba4e5b8aa17b",
        "path": "experiments/o2_agent_iam_integration/python/o2_integration.py",
        "role": "groth16_f4_recovery_implementation",
        "fields": ["ExecutionLinkRecord", "recover()", "get_entry RESULT path"],
    },
]
for _spec_name in SPEC_FILES:
    SOURCES.append(
        {
            "key": f"spec_{_spec_name}",
            "commit": COMMITS["spec"],
            "path": f"experiments/cross_proof_system_spec/{_spec_name}",
            "role": "frozen_relation_or_setup_spec",
            "fields": ["relation equivalence", "Setup/PCS separation", "test vector model"],
        }
    )

SOURCE_BY_KEY = {entry["key"]: entry for entry in SOURCES}

SETUP_FIELDS = [
    "proof_system",
    "polynomial_commitment_scheme",
    "setup_model",
    "setup_reusability",
    "trusted_setup_assumption",
    "srs_source",
    "srs_size_or_degree",
    "prover_preprocessing",
    "verification_key_generation",
    "parameter_generation_time",
    "parameter_artifact_size",
]

SETUP_METADATA: dict[str, dict[str, str]] = {
    "groth16": {
        "proof_system": "Arkworks Groth16 0.5",
        "polynomial_commitment_scheme": "NOT_APPLICABLE",
        "setup_model": "circuit-specific setup",
        "setup_reusability": "same circuit can reuse PK/VK; a different circuit relation requires a new setup",
        "trusted_setup_assumption": "circuit-specific trusted setup; local generation is not a multi-party ceremony",
        "srs_source": "NOT_APPLICABLE; local generate_random_parameters_with_reduction",
        "srs_size_or_degree": "NOT_APPLICABLE",
        "prover_preprocessing": "NOT_SEPARATELY_MEASURED",
        "verification_key_generation": "included in circuit-specific setup; not separately measured",
        "parameter_generation_time": "pure Setup median 2594 ms from B.1.1 o2 five independent runs",
        "parameter_artifact_size": "PK 2819664 B; VK 632 B (compressed serialization)",
    },
    "plonk": {
        "proof_system": "catmcgee/rust-plonk, Vanilla PLONK",
        "polynomial_commitment_scheme": "KZG10 over BLS12-381",
        "setup_model": "universal SRS plus circuit-specific preprocess",
        "setup_reusability": "SRS reusable within supported degree; PK/VK are circuit-specific",
        "trusted_setup_assumption": "KZG toxic-waste trusted ceremony assumption; local parameters are research-test only",
        "srs_source": "local Srs::setup(required_degree, rng)",
        "srs_size_or_degree": "required_srs_degree=65541",
        "prover_preprocessing": "preprocess median 1233.7990 ms, includes VK generation",
        "verification_key_generation": "included in preprocess; NOT_SEPARATELY_MEASURABLE_INCLUDED_IN_PREPROCESS",
        "parameter_generation_time": "SRS setup median 5253.4303 ms (local research parameter generation)",
        "parameter_artifact_size": "SRS ceremony text 6357968 B; VK 704 B compressed; PK NOT_MEASURED",
    },
    "halo2": {
        "proof_system": "Midnight Proofs, Halo2-derived (PSE Halo2 v0.3 lineage) PLONK variant",
        "polynomial_commitment_scheme": "KZG over BLS12-381",
        "setup_model": "universal SRS plus circuit-specific VK/PK generation",
        "setup_reusability": "SRS can serve circuits within capacity; VK/PK remain circuit-specific",
        "trusted_setup_assumption": "local unsafe_setup is research-test only, not a trusted ceremony",
        "srs_source": "ParamsKZG::<Bls12>::unsafe_setup(K, OsRng)",
        "srs_size_or_degree": "K=14; domain_size=16384",
        "prover_preprocessing": "NOT_SEPARATELY_MEASURED",
        "verification_key_generation": "VK generation median 197.0501 ms, includes circuit synthesis",
        "parameter_generation_time": "SRS unsafe_setup median 228.4235 ms (local research parameter generation)",
        "parameter_artifact_size": "SRS RawBytes 3146116 B; VK 3170 B; PK 17304814 B",
    },
}


def git_blob(commit: str, path: str) -> bytes:
    return subprocess.check_output(
        ["git", "-C", str(REPO), "show", f"{commit}:{path}"]
    )


def source_text(key: str) -> str:
    entry = SOURCE_BY_KEY[key]
    return git_blob(entry["commit"], entry["path"]).decode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def tukey_quarters(values: list[float]) -> tuple[float, float]:
    """P2.4.1.1 frozen Tukey median-of-halves.

    Odd sample count: remove the overall median before splitting into halves.
    Even sample count: split the ordered samples into two equal halves.
    Q1 and Q3 are the medians of those halves.
    """
    ordered = sorted(values)
    if not ordered:
        raise ValueError("cannot compute Tukey quarters on empty samples")
    if len(ordered) == 1:
        return float(ordered[0]), float(ordered[0])
    mid = len(ordered) // 2
    if len(ordered) % 2 == 1:
        lower = ordered[:mid]
        upper = ordered[mid + 1 :]
    else:
        lower = ordered[:mid]
        upper = ordered[mid:]
    return float(statistics.median(lower)), float(statistics.median(upper))


def summarize(values: list[float]) -> dict[str, Any]:
    q1, q3 = tukey_quarters(values)
    return {
        "sample_count": len(values),
        "median": round(statistics.median(values), 6),
        "min": round(min(values), 6),
        "max": round(max(values), 6),
        "range": round(max(values) - min(values), 6),
        "sample_stddev": round(statistics.stdev(values), 6) if len(values) > 1 else 0.0,
        "q1": round(q1, 6),
        "q3": round(q3, 6),
        "iqr": round(q3 - q1, 6),
    }


def metric(samples: list[float], unit: str, source: str, classification: str, note: str) -> dict[str, Any]:
    return {
        "unit": unit,
        "source": source,
        "classification": classification,
        "note": note,
        "samples": [round(float(v), 6) for v in samples],
        **summarize([float(v) for v in samples]),
    }


def csv_dicts(text: str) -> list[dict[str, str]]:
    return list(csv.DictReader(io.StringIO(text)))


def build_source_manifest() -> dict[str, Any]:
    entries = []
    for source in SOURCES:
        data = git_blob(source["commit"], source["path"])
        entries.append(
            {
                "key": source["key"],
                "commit": source["commit"],
                "path": source["path"],
                "role": source["role"],
                "fields": source["fields"],
                "bytes": len(data),
                "sha256": sha256_bytes(data),
            }
        )
    return {
        "schema": "P2_4_4_SOURCE_MANIFEST_V1",
        "relation_id": RELATION_ID,
        "note": "All entries are read through git show from exact commits; no default-branch content is used.",
        "sources": entries,
    }


def build_performance() -> dict[str, Any]:
    # Groth16 primary: B benchmark.csv, O2 variant only.
    b_rows = [row for row in csv_dicts(source_text("groth16_b_raw")) if row["variant"] == "ac1_identity_direct"]
    if len(b_rows) != 5:
        raise ValueError("Groth16 O2 primary rows must be exactly five")
    g_prove = [float(row["prove_ms"]) for row in b_rows]
    g_verify = [float(row["verify_ms"]) for row in b_rows]
    g_build = [float(row["circuit_build_ms"]) for row in b_rows]
    g_repeated_setup = [float(row["setup_ms"]) for row in b_rows]
    g_proof = int(b_rows[0]["proof_bytes"])
    g_pk = int(b_rows[0]["pk_bytes"])
    g_vk = int(b_rows[0]["vk_bytes"])
    g_constraints = int(b_rows[0]["num_constraints"])

    # Groth16 setup: B.1.1 pure setup, O2 variant, five independent seeds.
    b11_rows = [row for row in csv_dicts(source_text("groth16_b11_raw")) if row["variant"] == "o2"]
    if len(b11_rows) != 5:
        raise ValueError("Groth16 B.1.1 o2 setup rows must be exactly five")
    g_setup = [float(row["setup_ms"]) for row in b11_rows]
    b11_stats = next(row for row in csv_dicts(source_text("groth16_b11_stats")) if row["variant"] == "o2")
    if abs(statistics.median(g_setup) - float(b11_stats["median_ms"])) > 1e-9:
        raise ValueError("Groth16 B.1.1 setup median disagrees with pinned stats")

    # PLONK: five raw runs; summary independently checked by test_comparison.py.
    plonk_raw = json.loads(source_text("plonk_raw"))
    plonk_runs = plonk_raw["runs"]
    if len(plonk_runs) != 5:
        raise ValueError("PLONK O2 runs must be exactly five")
    ns_to_ms = lambda values: [float(v) / 1_000_000.0 for v in values]
    p_srs = ns_to_ms([run["srs_setup_ns"] for run in plonk_runs])
    p_preprocess = ns_to_ms([run["preprocess_ns"] for run in plonk_runs])
    p_prove = ns_to_ms([run["prove_ns"] for run in plonk_runs])
    p_verify = ns_to_ms([run["verify_ns"] for run in plonk_runs])
    p_build = ns_to_ms([run["circuit_build_ns"] for run in plonk_runs])

    # Halo2-derived: five raw arrays.
    h_raw = json.loads(source_text("halo2_raw"))
    h_setup = [float(v) for v in h_raw["srs_setup_ms"]]
    h_prove = [float(v) for v in h_raw["prove_total_ms"]]
    h_verify = [float(v) for v in h_raw["verify_ms"]]
    h_vk_total = [float(v) for v in h_raw["vk_generation_total_ms"]]
    h_pk_total = [float(v) for v in h_raw["pk_generation_total_ms"]]

    raw_note = "Raw observed value under the source experiment profile; not a cross-system ranking."
    caveat_note = "Comparable only after explicitly aligning profile, timing boundary, setup model and serialization format."
    incomparable_note = "Metric is not directly comparable across these systems from the pinned evidence."

    systems = {
        "groth16": {
            "label": "Groth16 O2",
            "backend": "Arkworks Groth16",
            "source_commits": {
                "primary": COMMITS["groth16_b"],
                "setup": COMMITS["groth16_b11"],
            },
            "profile": "dev",
            "structure": {
                "expression": "R1CS",
                "metric": "num_constraints",
                "value": g_constraints,
                "classification": "RAW_OBSERVATION",
            },
            "setup_type": "circuit-specific Groth16 setup",
            "pcs": "NOT_APPLICABLE_IN_FIXED_SOURCE",
            "metrics": {
                "prove_ms": metric(g_prove, "ms", "groth16_b_raw", "RAW_OBSERVATION", raw_note),
                "verify_ms": metric(g_verify, "ms", "groth16_b_raw", "RAW_OBSERVATION", raw_note),
                "circuit_build_ms": metric(g_build, "ms", "groth16_b_raw", "RAW_OBSERVATION", raw_note),
                "setup_ms": metric(
                    g_setup,
                    "ms",
                    "groth16_b11_raw",
                    "COMPARABLE_WITH_CAVEAT",
                    "Five independent pure Setup runs; B benchmark.csv repeats one setup value and is not used here.",
                ),
                "setup_ms_repeated_observation": metric(
                    g_repeated_setup,
                    "ms",
                    "groth16_b_raw",
                    "NOT_DIRECTLY_COMPARABLE",
                    "One setup call copied into five rows; retained only to show why it is not independent.",
                ),
                "proof_bytes": {"value": g_proof, "unit": "bytes", "classification": "RAW_OBSERVATION", "note": raw_note},
                "vk_bytes": {"value": g_vk, "unit": "bytes", "classification": "RAW_OBSERVATION", "note": raw_note},
                "pk_bytes": {"value": g_pk, "unit": "bytes", "classification": "RAW_OBSERVATION", "note": raw_note},
                "srs_bytes": {"value": "NOT_APPLICABLE_CIRCUIT_SPECIFIC", "classification": "NOT_MEASURED"},
                "peak_memory": {"value": "NOT_MEASURED", "classification": "NOT_MEASURED"},
            },
        },
        "plonk": {
            "label": "PLONK O2",
            "backend": "catmcgee/rust-plonk",
            "source_commits": {"primary": COMMITS["plonk"]},
            "profile": "release",
            "structure": {
                "expression": "vanilla PLONK gates",
                "metric": "gates",
                "value": int(plonk_runs[0]["gates"]),
                "variables": int(plonk_runs[0]["variables"]),
                "required_srs_degree": int(plonk_runs[0]["required_srs_degree"]),
                "classification": "RAW_OBSERVATION",
            },
            "setup_type": "universal/local KZG SRS (Srs::setup, research use)",
            "pcs": "KZG10 over BLS12-381",
            "metrics": {
                "srs_setup_ms": metric(p_srs, "ms", "plonk_raw", "RAW_OBSERVATION", "Local tau generated by Srs::setup; not a trusted ceremony."),
                "preprocess_ms": metric(p_preprocess, "ms", "plonk_raw", "RAW_OBSERVATION", raw_note),
                "prove_ms": metric(p_prove, "ms", "plonk_raw", "RAW_OBSERVATION", raw_note),
                "verify_ms": metric(p_verify, "ms", "plonk_raw", "RAW_OBSERVATION", raw_note),
                "circuit_build_ms": metric(p_build, "ms", "plonk_raw", "RAW_OBSERVATION", raw_note),
                "proof_bytes": {"value": int(plonk_runs[0]["proof_bytes"]), "unit": "bytes", "classification": "RAW_OBSERVATION", "note": raw_note},
                "vk_bytes": {"value": int(plonk_runs[0]["vk_compressed_bytes"]), "unit": "bytes", "classification": "RAW_OBSERVATION", "note": "Compressed VK serialization."},
                "pk_bytes": {"value": "NOT_MEASURED", "classification": "NOT_MEASURED"},
                "srs_bytes": {"value": int(plonk_runs[0]["srs_ceremony_text_bytes"]), "unit": "bytes", "classification": "RAW_OBSERVATION", "note": "Local ceremony-text serialization."},
                "peak_memory": {"value": "NOT_MEASURED", "classification": "NOT_MEASURED"},
                "vk_generation_ms": {"value": "NOT_SEPARATELY_MEASURABLE_INCLUDED_IN_PREPROCESS", "classification": "NOT_MEASURED"},
            },
        },
        "halo2": {
            "label": "Halo2-derived O2",
            "backend": "Midnight Proofs",
            "source_commits": {"primary": COMMITS["halo2"]},
            "profile": "release",
            "structure": {
                "expression": "Halo2-derived advice/fixed/instance/selector/copy constraints",
                "metric": "rows",
                "value": int(h_raw["rows"][0]),
                "k": int(h_raw["k"]),
                "domain_size": int(h_raw["domain_size"]),
                "advice_columns": int(h_raw["advice_columns"]),
                "fixed_columns": int(h_raw["fixed_columns"]),
                "selectors": int(h_raw["selectors"]),
                "classification": "RAW_OBSERVATION",
            },
            "setup_type": "universal/local KZG SRS (unsafe_setup, research use)",
            "pcs": "KZG over BLS12-381",
            "metrics": {
                "srs_setup_ms": metric(h_setup, "ms", "halo2_raw", "RAW_OBSERVATION", "unsafe_setup research-test SRS; not a trusted ceremony."),
                "vk_generation_ms": metric(h_vk_total, "ms", "halo2_raw", "COMPARABLE_WITH_CAVEAT", "Full keygen_vk_with_k includes circuit synthesis."),
                "pk_generation_ms": metric(h_pk_total, "ms", "halo2_raw", "COMPARABLE_WITH_CAVEAT", "Full keygen_pk includes circuit synthesis."),
                "prove_ms": metric(h_prove, "ms", "halo2_raw", "RAW_OBSERVATION", raw_note),
                "verify_ms": metric(h_verify, "ms", "halo2_raw", "RAW_OBSERVATION", raw_note),
                "proof_bytes": {"value": int(h_raw["proof_bytes"][0]), "unit": "bytes", "classification": "RAW_OBSERVATION", "note": raw_note},
                "vk_bytes": {"value": int(h_raw["vk_bytes"][0]), "unit": "bytes", "classification": "RAW_OBSERVATION", "note": raw_note},
                "pk_bytes": {"value": int(h_raw["pk_bytes"][0]), "unit": "bytes", "classification": "RAW_OBSERVATION", "note": raw_note},
                "srs_bytes": {"value": int(h_raw["srs_bytes"][0]), "unit": "bytes", "classification": "RAW_OBSERVATION", "note": "RawBytes SRS serialization."},
                "peak_memory": {"value": "NOT_MEASURED", "classification": "NOT_MEASURED"},
            },
        },
    }

    comparability = [
        {
            "metric": "relation_equivalence",
            "classification": "COMPARABLE_WITH_CAVEAT",
            "reason": "Same relation id, field, 5 public inputs, 23 witness fields, Poseidon parameters and Policy v1 in pinned sources; scope is TESTED_CORPUS_ONLY, not formal equivalence.",
        },
        {
            "metric": "prove_time",
            "classification": "NOT_DIRECTLY_COMPARABLE",
            "reason": "Groth16 measurements are dev profile; PLONK and Halo2 are release; timing boundaries also differ.",
        },
        {
            "metric": "verify_time",
            "classification": "NOT_DIRECTLY_COMPARABLE",
            "reason": "Groth16 dev vs release and different verifier/timing boundaries; raw values are retained only as observations.",
        },
        {
            "metric": "setup_time",
            "classification": "NOT_DIRECTLY_COMPARABLE",
            "reason": "Groth16 circuit-specific setup vs universal/local KZG SRS; trust models and generated artifacts differ.",
        },
        {
            "metric": "proof_vk_pk_srs_sizes",
            "classification": "COMPARABLE_WITH_CAVEAT",
            "reason": "Artifact sizes are factual, but serialization formats, security parameters and included data differ; PLONK PK is NOT_MEASURED.",
        },
        {
            "metric": "structure_counts",
            "classification": "NOT_DIRECTLY_COMPARABLE",
            "reason": "R1CS constraints, PLONK gates and Halo2 rows/domain/selectors are different units.",
        },
        {
            "metric": "peak_memory",
            "classification": "NOT_MEASURED",
            "reason": "No comparable peak-memory measurement exists in the pinned sources.",
        },
    ]

    return {
        "schema": "P2_4_4_PERFORMANCE_COMPARISON_V1",
        "relation_id": RELATION_ID,
        "relation_status": RELATION_STATUS,
        "scope": SCOPE,
        "comparison_statistical_method": "Tukey_median_of_halves",
        "sample_stddev_denominator": "n-1",
        "statistical_method_note": (
            "P2.4.4.1 recomputes Q1/Q3/IQR from raw samples using the P2.4.1.1 frozen method. "
            "Historical PLONK and Halo2 summaries keep their native linear-interpolation IQR; "
            "comparison outputs do not assert equality with those historical IQR values."
        ),
        "setup_metadata": SETUP_METADATA,
        "classification_legend": {
            "RAW_OBSERVATION": "Value observed in a pinned source under its native profile and boundary.",
            "COMPARABLE_WITH_CAVEAT": "Comparison is meaningful only with explicit caveats recorded in the reason/note.",
            "NOT_DIRECTLY_COMPARABLE": "Pinned evidence does not support a direct comparison or ranking.",
            "NOT_MEASURED": "No value exists in the pinned evidence; do not infer a number.",
        },
        "cross_system_comparability": comparability,
        "systems": systems,
        "decision": {
            "unified_release_benchmark_required": True,
            "reason": "Existing data supports architecture and engineering-cost comparison, but not a paper-grade performance ranking.",
        },
    }


def build_comparison_matrix(perf: dict[str, Any]) -> list[dict[str, Any]]:
    def m(system: str, key: str) -> str:
        value = perf["systems"][system]["metrics"].get(key, {"value": "NOT_MEASURED"})
        return str(value.get("value", "NOT_MEASURED"))

    def median(system: str, key: str) -> str:
        entry = perf["systems"][system]["metrics"].get(key)
        if not entry or "median" not in entry:
            return "NOT_MEASURED"
        return f"{entry['median']:.4f}"

    rows = [
        {
            "system": "Groth16 O2",
            "relation_id": RELATION_ID,
            "relation_status": RELATION_STATUS,
            "scope": SCOPE,
            "field": "BLS12-381 Fr",
            "public_inputs": "5",
            "private_witnesses": "23",
            "circuit_expression": "R1CS",
            "structure_metric": "num_constraints",
            "structure_value": str(perf["systems"]["groth16"]["structure"]["value"]),
            "setup_type": "circuit-specific",
            "pcs": "NOT_APPLICABLE_IN_FIXED_SOURCE",
            "proof_bytes": m("groth16", "proof_bytes"),
            "vk_bytes": m("groth16", "vk_bytes"),
            "pk_bytes": m("groth16", "pk_bytes"),
            "srs_bytes": "NOT_APPLICABLE_CIRCUIT_SPECIFIC",
            "prove_ms_median": median("groth16", "prove_ms"),
            "verify_ms_median": median("groth16", "verify_ms"),
            "setup_ms_median": median("groth16", "setup_ms"),
            "profile": "dev",
            "performance_classification": "RAW_OBSERVATION_NOT_DIRECTLY_COMPARABLE",
            "notes": "Setup median from B.1.1 pure setup; prove/verify from B dev benchmark; B repeated setup not used.",
        },
        {
            "system": "PLONK O2",
            "relation_id": RELATION_ID,
            "relation_status": RELATION_STATUS,
            "scope": SCOPE,
            "field": "BLS12-381 Fr",
            "public_inputs": "5",
            "private_witnesses": "23",
            "circuit_expression": "vanilla PLONK gates",
            "structure_metric": "gates",
            "structure_value": str(perf["systems"]["plonk"]["structure"]["value"]),
            "setup_type": "universal/local KZG SRS",
            "pcs": "KZG10 over BLS12-381",
            "proof_bytes": m("plonk", "proof_bytes"),
            "vk_bytes": m("plonk", "vk_bytes"),
            "pk_bytes": "NOT_MEASURED",
            "srs_bytes": m("plonk", "srs_bytes"),
            "prove_ms_median": median("plonk", "prove_ms"),
            "verify_ms_median": median("plonk", "verify_ms"),
            "setup_ms_median": median("plonk", "srs_setup_ms"),
            "profile": "release",
            "performance_classification": "RAW_OBSERVATION_NOT_DIRECTLY_COMPARABLE",
            "notes": "VK generation included in preprocess; PK size not measured; local SRS only.",
        },
        {
            "system": "Halo2-derived O2",
            "relation_id": RELATION_ID,
            "relation_status": RELATION_STATUS,
            "scope": SCOPE,
            "field": "BLS12-381 Fr (Midnight Fq bridge)",
            "public_inputs": "5",
            "private_witnesses": "23",
            "circuit_expression": "Halo2-derived advice/fixed/instance/selector/copy constraints",
            "structure_metric": "rows",
            "structure_value": str(perf["systems"]["halo2"]["structure"]["value"]),
            "setup_type": "universal/local KZG SRS",
            "pcs": "KZG over BLS12-381",
            "proof_bytes": m("halo2", "proof_bytes"),
            "vk_bytes": m("halo2", "vk_bytes"),
            "pk_bytes": m("halo2", "pk_bytes"),
            "srs_bytes": m("halo2", "srs_bytes"),
            "prove_ms_median": median("halo2", "prove_ms"),
            "verify_ms_median": median("halo2", "verify_ms"),
            "setup_ms_median": median("halo2", "srs_setup_ms"),
            "profile": "release",
            "performance_classification": "RAW_OBSERVATION_NOT_DIRECTLY_COMPARABLE",
            "notes": "rows/domain k=14/16384 are not comparable to gates/constraints; unsafe_setup is research-only.",
        },
    ]
    setup_key_by_system = {
        "Groth16 O2": "groth16",
        "PLONK O2": "plonk",
        "Halo2-derived O2": "halo2",
    }
    for row in rows:
        setup = SETUP_METADATA[setup_key_by_system[row["system"]]]
        for field in SETUP_FIELDS:
            row[field] = setup[field]
    return rows


SECURITY_ROWS = [
    {
        "system": "Groth16 O2",
        "category": "V0_V7",
        "status": "NOT_MEASURED_UNDER_P2_4_1_LABELS",
        "mechanism": "Pinned B report records three randomization groups and O2 regressions, not the later V0-V7 labels.",
        "failure_layer": "N/A",
        "classification": "NOT_MEASURED",
    },
    {
        "system": "Groth16 O2",
        "category": "F1",
        "status": "PASS",
        "mechanism": "B report: R1CS witness/policy negatives; Groth16::prove aborts via satisfaction assert and tests use catch_unwind.",
        "failure_layer": "prove-time constraint rejection; not a normal verifier rejection",
        "classification": "RAW_OBSERVATION",
    },
    {
        "system": "Groth16 O2",
        "category": "F2",
        "status": "NOT_TRIGGERED",
        "mechanism": "No independent proof-system failure in pinned source.",
        "failure_layer": "N/A",
        "classification": "NOT_MEASURED",
    },
    {
        "system": "Groth16 O2",
        "category": "F3",
        "status": "PASS",
        "mechanism": "B report: public input tamper and old/new VK cross rejection.",
        "failure_layer": "verifier rejection for tampered public inputs/wrong VK",
        "classification": "RAW_OBSERVATION",
    },
    {
        "system": "Groth16 O2",
        "category": "F4",
        "status": "PASS_EXECUTION_RECOVERY_INTEGRATION",
        "mechanism": (
            "P2.3.2.3.1 E2E-08b/08c use validly re-signed LinkRecords with tampered nullifier/op_digest; "
            "real executor.recover() rejects both. E2E-08d normal recover() succeeds. "
            "Tampering is injected by replacing journal.client.get_entry in the test environment, "
            "not by modifying persisted Journal bytes."
        ),
        "failure_layer": "full Agent execution recovery integration",
        "classification": "COMPARABLE_WITH_CAVEAT",
    },
    {
        "system": "Groth16 O2",
        "category": "randomization",
        "status": "PASS",
        "mechanism": "B report records three positive randomization groups.",
        "failure_layer": "positive behavioral check",
        "classification": "RAW_OBSERVATION",
    },
    {
        "system": "PLONK O2",
        "category": "V0_V7",
        "status": "PASS",
        "mechanism": "Eight frozen vectors produce real proofs and verify.",
        "failure_layer": "real proof/verify",
        "classification": "RAW_OBSERVATION",
    },
    {
        "system": "PLONK O2",
        "category": "F1",
        "status": "PASS",
        "mechanism": "Thirteen witness/policy negatives fail circuit satisfaction and prove rejection.",
        "failure_layer": "constraint/prove rejection",
        "classification": "RAW_OBSERVATION",
    },
    {
        "system": "PLONK O2",
        "category": "F2",
        "status": "NOT_TRIGGERED",
        "mechanism": "No independent proof-system failure in pinned source.",
        "failure_layer": "N/A",
        "classification": "NOT_MEASURED",
    },
    {
        "system": "PLONK O2",
        "category": "F3",
        "status": "PASS",
        "mechanism": "Five public-input tampers and wrong VK rejected by verify.",
        "failure_layer": "verifier rejection",
        "classification": "RAW_OBSERVATION",
    },
    {
        "system": "PLONK O2",
        "category": "F4",
        "status": "PASS_INTERFACE_SANITY",
        "mechanism": "execution_link_tag binding sanity only; full recover() path not rerun.",
        "failure_layer": "interface-layer binding",
        "classification": "COMPARABLE_WITH_CAVEAT",
    },
    {
        "system": "PLONK O2",
        "category": "randomization",
        "status": "PASS",
        "mechanism": "Five randomization behaviors match frozen spec.",
        "failure_layer": "positive behavioral check",
        "classification": "RAW_OBSERVATION",
    },
    {
        "system": "Halo2-derived O2",
        "category": "V0_V7",
        "status": "PASS",
        "mechanism": "Eight frozen vectors produce real proofs and verify.",
        "failure_layer": "real proof/verify",
        "classification": "RAW_OBSERVATION",
    },
    {
        "system": "Halo2-derived O2",
        "category": "F1",
        "status": "PASS",
        "mechanism": "Thirteen witness/policy negatives rejected by MockProver constraints.",
        "failure_layer": "constraint rejection in MockProver",
        "classification": "RAW_OBSERVATION",
    },
    {
        "system": "Halo2-derived O2",
        "category": "F2",
        "status": "NOT_TRIGGERED",
        "mechanism": "No independent proof-system failure in pinned source.",
        "failure_layer": "N/A",
        "classification": "NOT_MEASURED",
    },
    {
        "system": "Halo2-derived O2",
        "category": "F3",
        "status": "PASS",
        "mechanism": "Five public-input tampers and wrong VK rejected by verify.",
        "failure_layer": "verifier rejection",
        "classification": "RAW_OBSERVATION",
    },
    {
        "system": "Halo2-derived O2",
        "category": "F4",
        "status": "PASS_INTERFACE_SANITY",
        "mechanism": "execution_link_tag binding sanity only; full recover() path not rerun.",
        "failure_layer": "interface-layer binding",
        "classification": "COMPARABLE_WITH_CAVEAT",
    },
    {
        "system": "Halo2-derived O2",
        "category": "randomization",
        "status": "PASS",
        "mechanism": "Five randomization behaviors match frozen spec.",
        "failure_layer": "positive behavioral check",
        "classification": "RAW_OBSERVATION",
    },
]

EVIDENCE_SCOPE = {
    ("Groth16 O2", "V0_V7"): "NOT_MEASURED_UNDER_P2_4_1_LABELS",
    ("Groth16 O2", "F1"): "backend_circuit_test",
    ("Groth16 O2", "F2"): "not_triggered",
    ("Groth16 O2", "F3"): "backend_circuit_test",
    ("Groth16 O2", "F4"): "full_agent_execution_recovery_integration",
    ("Groth16 O2", "randomization"): "backend_circuit_test",
    ("PLONK O2", "V0_V7"): "backend_circuit_test_real_proof",
    ("PLONK O2", "F1"): "backend_circuit_test",
    ("PLONK O2", "F2"): "not_triggered",
    ("PLONK O2", "F3"): "backend_circuit_test_real_proof",
    ("PLONK O2", "F4"): "interface_layer_binding_sanity",
    ("PLONK O2", "randomization"): "backend_circuit_test_real_proof",
    ("Halo2-derived O2", "V0_V7"): "backend_circuit_test_real_proof",
    ("Halo2-derived O2", "F1"): "backend_circuit_test",
    ("Halo2-derived O2", "F2"): "not_triggered",
    ("Halo2-derived O2", "F3"): "backend_circuit_test_real_proof",
    ("Halo2-derived O2", "F4"): "interface_layer_binding_sanity",
    ("Halo2-derived O2", "randomization"): "backend_circuit_test_real_proof",
}
for _row in SECURITY_ROWS:
    _row["evidence_scope"] = EVIDENCE_SCOPE[(_row["system"], _row["category"])]


def write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    if not rows:
        raise ValueError(f"cannot write empty CSV: {path}")
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def write_json(path: Path, data: Any) -> None:
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    manifest = build_source_manifest()
    perf = build_performance()
    matrix = build_comparison_matrix(perf)
    write_json(OUT / "SOURCE_MANIFEST.json", manifest)
    write_json(OUT / "PERFORMANCE_COMPARISON.json", perf)
    write_csv(OUT / "COMPARISON_MATRIX.csv", matrix)
    write_csv(OUT / "SECURITY_TEST_MATRIX.csv", SECURITY_ROWS)
    print(f"P244_REBUILD=PASS sources={len(manifest['sources'])} systems={len(perf['systems'])}")


if __name__ == "__main__":
    main()
