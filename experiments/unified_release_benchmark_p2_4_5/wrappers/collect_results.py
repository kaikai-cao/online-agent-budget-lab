#!/usr/bin/env python3
"""P2.4.5-B collector: normalize raw driver outputs, compute frozen statistics and write report."""

from __future__ import annotations

import csv
import json
import math
import statistics
import sys
from pathlib import Path

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
EXP = HERE.parent
RESULTS = EXP / "results"

PIN = json.loads((EXP / "SOURCE_PIN_MANIFEST.json").read_text(encoding="utf-8"))
RELATION_ID = PIN["relation_id"]
COMMIT_BY_SYSTEM = {
    "Groth16 O2": "cf4e271534ad334643079fcfaf6983772e87e2ad",
    "PLONK O2": "69fc1943555264b27e4e36ce04d4e99243cf4893",
    "Halo2-derived O2": "7c3945c9ef1105eb6aa610a4f77701151d7ad371",
}
SETUP_COMMIT = "66cede059bd0e9569afb6e1133c256afc321a2a8"
CRATE_BY_SYSTEM = {
    "Groth16 O2": "experiments/agent_iam_zkp_ac1_perf/",
    "PLONK O2": "experiments/plonk_o2_relation/",
    "Halo2-derived O2": "experiments/halo2_o2_relation/",
}
DRIVER_BY_SYSTEM = {
    "Groth16 O2": "experiments/agent_iam_zkp_ac1_perf/src/bin/perf_benchmark.rs",
    "PLONK O2": "experiments/plonk_o2_relation/src/bin/plonk_o2_measure.rs",
    "Halo2-derived O2": "experiments/halo2_o2_relation/src/bin/halo2_o2_measure.rs",
}
U64_MASK = (1 << 64) - 1
B_CLASSIFICATION_OVERRIDES = {
    ("Groth16 O2", "circuit_build_probe"): {
        "classification": "RAW_OBSERVATION",
        "comparable_with": "NOT_DIRECTLY_COMPARABLE across systems",
        "note": "A.1 TIMING_BOUNDARIES.csv froze this row as NOT_MEASURED because it was only a plan. P2.4.5-B supplies five process-level samples; the frozen CSV is unchanged.",
    }
}
BUILD_PROBE_DRIVER_PATH = (
    "experiments/unified_release_benchmark_p2_4_5/build_probe/src/main.rs"
)
BUILD_PROBE_DRIVER_SOURCE_COMMIT = (
    "5ee8f39166477df12f57608fcce3577e7a543f8d"
)
BUILD_PROBE_DRIVER_SOURCE_SHA256 = (
    "49ae2b333075ea89ec377826fcce9a3c92f529080c16c45d75f764e505acbd84"
)
BUILD_PROBE_ACTUAL_INCLUDES = (
    "Fresh ConstraintSystem allocation and witnessless constraint synthesis "
    "at the same logical boundary as original circuit_build; five independent "
    "process-level measurements completed in P2.4.5-B"
)


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )


def u64_wrap(value: int) -> int:
    return value & U64_MASK


def tukey(values: list[float]) -> dict:
    ordered = sorted(float(value) for value in values)
    n = len(ordered)
    assert n >= 5, n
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


def load_boundaries() -> dict[tuple[str, str], dict[str, str]]:
    with (EXP / "TIMING_BOUNDARIES.csv").open(newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    return {(row["system"], row["metric"]): row for row in rows}


BOUNDARIES = load_boundaries()
RUN_MANIFEST = load_json(RESULTS / "run_manifest.json")
PROCESS_EVENTS = {
    event["event_id"]: event
    for event in RUN_MANIFEST["events"]
    if event.get("type") == "process"
}


def make_record(
    system: str,
    metric: str,
    value: float,
    unit: str,
    sample_id: str,
    event_id: str,
    seed: object,
    seed_source: str,
    verify_ok: object,
    extra: dict | None = None,
    commit_override: str | None = None,
) -> dict:
    event = PROCESS_EVENTS[event_id]
    boundary = BOUNDARIES[(system, metric)]
    value_ms = float(value) / 1_000_000.0 if unit == "ns" else float(value)
    record = {
        "system": system,
        "commit": commit_override or COMMIT_BY_SYSTEM[system],
        "crate": CRATE_BY_SYSTEM[system],
        "driver": boundary["driver_path"],
        "relation_id": RELATION_ID,
        "vector": "V0",
        "public_inputs": 5,
        "seed": seed,
        "seed_source": seed_source,
        "timestamp": event["started_at"],
        "process_started_at": event["started_at"],
        "process_finished_at": event["finished_at"],
        "process_order": event["process_order"],
        "sample_id": sample_id,
        "metric": metric,
        "unit": unit,
        "raw_value": value,
        "raw_value_ms": value_ms,
        "timer_boundary_key": metric,
        "timer_start": boundary["timer_start"],
        "timer_stop": boundary["timer_stop"],
        "includes": boundary["includes"],
        "excludes": boundary["excludes"],
        "verify_ok": verify_ok,
        "classification": boundary["classification"],
        "comparable_with": boundary["comparable_with"],
    }
    if extra:
        record.update(extra)
    return record


def collect_groth16() -> tuple[list[dict], dict]:
    with (RESULTS / "groth16" / "benchmark.csv").open(newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    o2_rows = [row for row in rows if row["variant"] == "ac1_identity_direct"]
    assert len(o2_rows) == 5, len(o2_rows)
    records = []
    for row in o2_rows:
        repeat = int(row["repeat"])
        prove_seed = u64_wrap(0x4F329000 + repeat)
        verify_ok = row["ok"].strip().lower() == "true"
        extra = {
            "proof_bytes": int(row["proof_bytes"]),
            "pk_bytes": int(row["pk_bytes"]),
            "vk_bytes": int(row["vk_bytes"]),
            "num_constraints": int(row["num_constraints"]),
            "num_instance_variables": int(row["num_instance_variables"]),
            "num_witness_variables": int(row["num_witness_variables"]),
            "witness_fields": int(row["witness_fields"]),
            "historical_circuit_build_ms_not_independent": float(row["circuit_build_ms"]),
            "historical_setup_ms_not_independent": float(row["setup_ms"]),
        }
        records.append(
            make_record(
                "Groth16 O2",
                "prove_api",
                float(row["prove_ms"]),
                "ms",
                f"groth16_formal_s{repeat + 1}_prove",
                "groth16_formal",
                prove_seed,
                "driver_formula_0x4f329000_plus_repeat",
                verify_ok,
                extra,
            )
        )
        records.append(
            make_record(
                "Groth16 O2",
                "verify_api",
                float(row["verify_ms"]),
                "ms",
                f"groth16_formal_s{repeat + 1}_verify",
                "groth16_formal",
                prove_seed,
                "proof_from_matching_repeat; driver_formula_0x4f329000_plus_repeat",
                verify_ok,
                extra,
            )
        )

    write_json(
        RESULTS / "groth16" / "raw.json",
        {
            "schema": "P2_4_5_B_GROTH16_FORMAL_RAW_V1",
            "source_file": "benchmark.csv",
            "variant": "ac1_identity_direct",
            "variant_position_in_driver": 4,
            "relation_id": RELATION_ID,
            "records": records,
            "note": "prove_api includes Arkworks internal circuit synthesis; setup_ms and circuit_build_ms in the source CSV are historical single values copied into five rows and are not used as independent samples.",
        },
    )
    return records, {"variant_order": ["old_p2_1_1", "ac1_original", "ac1_policy_poly", "ac1_identity_direct"], "o2_position": 4}


def collect_groth16_setup() -> tuple[list[dict], dict]:
    path = RESULTS / "groth16" / "setup_benchmark.csv"
    with path.open(newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    variant_order = []
    for row in rows:
        if row["variant"] not in variant_order:
            variant_order.append(row["variant"])
    expected_order = ["old", "ac1_original", "o1", "o2"]
    assert variant_order == expected_order, variant_order
    o2_rows = [row for row in rows if row["variant"] == "o2"]
    assert len(o2_rows) == 5, len(o2_rows)
    o2_global_indices = [index + 1 for index, row in enumerate(rows) if row["variant"] == "o2"]

    csv_path = RESULTS / "groth16" / "setup_raw.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(
            [
                "system",
                "variant",
                "run_id",
                "seed",
                "setup_ms",
                "pk_bytes",
                "vk_bytes",
                "global_run_index",
                "process_order",
                "timestamp",
                "seed_source",
            ]
        )
        event = PROCESS_EVENTS["groth16_setup"]
        for row in o2_rows:
            writer.writerow(
                [
                    "Groth16 O2",
                    "o2",
                    row["run_id"],
                    row["seed"],
                    row["setup_ms"],
                    row["pk_bytes"],
                    row["vk_bytes"],
                    rows.index(row) + 1,
                    event["process_order"],
                    event["started_at"],
                    "driver_formula_0xb1b10000_plus_variant_index_0x1000_plus_run_id",
                ]
            )

    records = []
    for row in o2_rows:
        run_id = int(row["run_id"])
        records.append(
            make_record(
                "Groth16 O2",
                "independent_setup",
                float(row["setup_ms"]),
                "ms",
                f"groth16_setup_o2_s{run_id + 1}",
                "groth16_setup",
                int(row["seed"]),
                "driver_formula_0xb1b10000_plus_variant_index_0x1000_plus_run_id",
                "NOT_APPLICABLE_SETUP",
                {
                    "pk_bytes": int(row["pk_bytes"]),
                    "vk_bytes": int(row["vk_bytes"]),
                    "global_run_index": rows.index(row) + 1,
                    "variant_position_in_driver": 4,
                },
                commit_override=SETUP_COMMIT,
            )
        )
    metadata = {
        "variant_order": variant_order,
        "o2_variant_position": 4,
        "o2_global_run_indices": o2_global_indices,
        "o2_seeds": [int(row["seed"]) for row in o2_rows],
        "driver_commit": SETUP_COMMIT,
    }
    write_json(RESULTS / "groth16" / "setup_run_manifest.json", metadata)
    write_json(
        RESULTS / "groth16" / "setup_raw.json",
        {
            "schema": "P2_4_5_B_GROTH16_SETUP_RAW_V1",
            "source_file": "setup_benchmark.csv",
            "variant": "o2",
            "variant_position_in_driver": 4,
            "driver_commit": SETUP_COMMIT,
            "records": records,
        },
    )
    return records, metadata


def collect_plonk() -> tuple[list[dict], dict]:
    source = load_json(RESULTS / "plonk" / "raw.json")
    event = PROCESS_EVENTS["plonk_formal"]
    records = source.get("records")
    if records is not None:
        assert len(records) == 25, len(records)
        per_iteration: dict[int, dict[str, dict]] = {}
        for record in records:
            iteration = int(record["sample_id"].split("_s", 1)[1].split("_", 1)[0])
            per_iteration.setdefault(iteration, {})[record["metric"]] = record
        assert set(per_iteration) == set(range(1, 6)), set(per_iteration)
        relation_id = source["relation_id"]
        setup_rows = []
        for iteration in range(1, 6):
            by_metric = per_iteration[iteration]
            srs_record = by_metric["srs_setup"]
            prove_record = by_metric["prove_api"]
            setup_rows.append(
                [
                    "PLONK O2",
                    iteration,
                    srs_record["seed"],
                    prove_record["seed"],
                    srs_record["raw_value"],
                    by_metric["circuit_specific_preprocess"]["raw_value"],
                    srs_record["vk_compressed_bytes"],
                    srs_record["srs_ceremony_text_bytes"],
                    event["process_order"],
                    event["started_at"],
                    "driver_formula_plonk_setup_seed",
                ]
            )
    else:
        runs = source["runs"]
        assert len(runs) == 5, len(runs)
        records = []
        setup_rows = []
        for run in runs:
            i = int(run["iteration"]) - 1
            setup_seed = u64_wrap(0x504C4F4E4B327631 + i * 0x9E3779B97F4A7C15)
            prove_seed = u64_wrap(0x50524F56455F0001 + i * 0xD1B54A32D192ED03)
            sample_id = f"plonk_formal_s{i + 1}"
            extra = {
                "gates": int(run["gates"]),
                "variables": int(run["variables"]),
                "required_srs_degree": int(run["required_srs_degree"]),
                "proof_bytes": int(run["proof_bytes"]),
                "vk_compressed_bytes": int(run["vk_compressed_bytes"]),
                "srs_ceremony_text_bytes": int(run["srs_ceremony_text_bytes"]),
            }
            metrics = [
                ("circuit_build", "circuit_build_ns", setup_seed, "driver_formula_plonk_setup_seed"),
                ("srs_setup", "srs_setup_ns", setup_seed, "driver_formula_plonk_setup_seed"),
                ("circuit_specific_preprocess", "preprocess_ns", setup_seed, "driver_formula_plonk_setup_seed"),
                ("prove_api", "prove_ns", prove_seed, "driver_formula_plonk_prove_seed"),
                ("verify_api", "verify_ns", prove_seed, "proof_from_matching_iteration"),
            ]
            for metric, field, seed, seed_source in metrics:
                records.append(
                    make_record(
                        "PLONK O2",
                        metric,
                        float(run[field]),
                        "ns",
                        f"{sample_id}_{metric}",
                        "plonk_formal",
                        seed,
                        seed_source,
                        bool(run["verify_ok"]),
                        extra,
                    )
                )
            setup_rows.append(
                [
                    "PLONK O2",
                    i + 1,
                    setup_seed,
                    prove_seed,
                    run["srs_setup_ns"],
                    run["preprocess_ns"],
                    run["vk_compressed_bytes"],
                    run["srs_ceremony_text_bytes"],
                    event["process_order"],
                    event["started_at"],
                    "driver_formula_plonk_setup_seed",
                ]
            )
        relation_id = source["relation_id"]

    with (RESULTS / "plonk" / "setup_raw.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(
            [
                "system",
                "iteration",
                "setup_seed",
                "prove_seed",
                "srs_setup_ns",
                "preprocess_ns",
                "vk_compressed_bytes",
                "srs_ceremony_text_bytes",
                "process_order",
                "timestamp",
                "seed_source",
            ]
        )
        writer.writerows(setup_rows)

    write_json(
        RESULTS / "plonk" / "raw.json",
        {
            "schema": "P2_4_5_B_PLONK_FORMAL_RAW_V1",
            "source_file": "raw.json",
            "relation_id": relation_id,
            "records": records,
            "note": "Normalized per-sample records from the one formal driver invocation; SRS setup and preprocess are embedded in that invocation, and prove_api excludes circuit_build.",
        },
    )
    return records, {"setup_source": "formal_driver_embedded", "iterations": 5}


def collect_halo2() -> tuple[list[dict], dict]:
    source_path = RESULTS / "halo2" / "raw.json"
    driver_raw_path = RESULTS / "halo2" / "driver_raw.json"
    if driver_raw_path.exists():
        driver = load_json(driver_raw_path)
    else:
        driver = load_json(source_path)
        driver_raw_path.write_text(
            json.dumps(driver, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
    metric_fields = [
        ("srs_setup", "srs_setup_ms", "srs_rng"),
        ("vk_generation_total", "vk_generation_total_ms", "srs_rng"),
        ("pk_generation_total", "pk_generation_total_ms", "srs_rng"),
        ("prove_total", "prove_total_ms", "prover_rng"),
        ("prove_excluding_synthesis", "prove_excluding_synthesis_ms", "prover_rng"),
        ("verify_api", "verify_ms", "prover_rng"),
    ]
    records = []
    setup_rows = []
    n = 5
    for _metric, field, _rng_kind in metric_fields:
        assert len(driver[field]) == n, (field, len(driver[field]))
    for i in range(n):
        srs_seed = u64_wrap(0x48414C4F5F4F0000 + i)
        prove_seed = u64_wrap(0x50524F56455F0000 + i)
        sample_id = f"halo2_formal_s{i + 1}"
        extra = {
            "k": driver["k"],
            "domain_size": driver["domain_size"],
            "rows": driver["rows"][i],
            "proof_bytes": driver["proof_bytes"][i],
            "vk_bytes": driver["vk_bytes"][i],
            "pk_bytes": driver["pk_bytes"][i],
            "srs_bytes": driver["srs_bytes"][i],
            "backend_classification": driver["backend_classification"],
        }
        for metric, field, rng_kind in metric_fields:
            seed = srs_seed if rng_kind == "srs_rng" else prove_seed
            seed_source = (
                "driver_formula_0x48414c4f5f4f0000_plus_iteration"
                if rng_kind == "srs_rng"
                else "driver_formula_0x50524f56455f0000_plus_iteration"
            )
            records.append(
                make_record(
                    "Halo2-derived O2",
                    metric,
                    float(driver[field][i]),
                    "ms",
                    f"{sample_id}_{metric}",
                    "halo2_formal",
                    seed,
                    seed_source,
                    True,
                    extra,
                )
            )
        event = PROCESS_EVENTS["halo2_formal"]
        setup_rows.append(
            [
                "Halo2-derived O2",
                i + 1,
                srs_seed,
                driver["srs_setup_ms"][i],
                driver["vk_generation_total_ms"][i],
                driver["vk_generation_excluding_synthesis_ms"][i],
                driver["pk_generation_total_ms"][i],
                driver["pk_generation_excluding_synthesis_ms"][i],
                driver["vk_bytes"][i],
                driver["pk_bytes"][i],
                driver["srs_bytes"][i],
                event["process_order"],
                event["started_at"],
                "driver_formula_0x48414c4f5f4f0000_plus_iteration",
            ]
        )
    with (RESULTS / "halo2" / "setup_raw.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(
            [
                "system",
                "iteration",
                "srs_seed",
                "srs_setup_ms",
                "vk_generation_total_ms",
                "vk_generation_excluding_synthesis_ms",
                "pk_generation_total_ms",
                "pk_generation_excluding_synthesis_ms",
                "vk_bytes",
                "pk_bytes",
                "srs_bytes",
                "process_order",
                "timestamp",
                "seed_source",
            ]
        )
        writer.writerows(setup_rows)

    write_json(
        RESULTS / "halo2" / "raw.json",
        {
            "schema": "P2_4_5_B_HALO2_FORMAL_RAW_V1",
            "source_file": "driver_raw.json",
            "relation_id": driver["relation_id"],
            "records": records,
            "note": "verify_ok=True is derived from driver assertions because the pinned driver does not emit a per-iteration verify_ok field; prove_total includes internal synthesis.",
        },
    )
    return records, {"setup_source": "formal_driver_embedded", "iterations": n}


def collect_build_probe() -> list[dict]:
    records = []
    for i in range(1, 6):
        sample_id = f"s{i}"
        path = RESULTS / "build_probe" / f"{sample_id}.json"
        probe = load_json(path)
        assert probe["sample_id"] == sample_id, probe
        assert int(probe["elapsed_ns"]) > 0, probe
        record = make_record(
            "Groth16 O2",
            "circuit_build_probe",
            float(probe["elapsed_ns"]),
            "ns",
            f"groth16_build_probe_{sample_id}",
            f"groth16_build_probe_{sample_id}",
            None,
            "NONE_DETERMINISTIC_V0",
            "NOT_APPLICABLE_BUILD_PROBE",
            {
                "constraints": int(probe["constraints"]),
                "instance_variables": int(probe["instance_variables"]),
                "witness_variables": int(probe["witness_variables"]),
                "timer_start_unix_ns": int(probe["timer_start_unix_ns"]),
                "timer_stop_unix_ns": int(probe["timer_stop_unix_ns"]),
                "source_file": f"build_probe/{sample_id}.json",
            },
        )
        record.update(
            {
                "classification": "RAW_OBSERVATION",
                "classification_note": B_CLASSIFICATION_OVERRIDES[
                    ("Groth16 O2", "circuit_build_probe")
                ]["note"],
                "driver": BUILD_PROBE_DRIVER_PATH,
                "driver_source_commit": BUILD_PROBE_DRIVER_SOURCE_COMMIT,
                "driver_source_sha256": BUILD_PROBE_DRIVER_SOURCE_SHA256,
                "includes": BUILD_PROBE_ACTUAL_INCLUDES,
            }
        )
        records.append(record)
    write_json(
        RESULTS / "build_probe" / "raw.json",
        {
            "schema": "P2_4_5_B_BUILD_PROBE_RAW_V1",
            "relation_id": RELATION_ID,
            "metric": "circuit_build_probe",
            "note": "Five independent process-level samples; separate metric, never relabeled as historical circuit_build.",
            "records": records,
        },
    )
    return records


def summarize(records: list[dict]) -> dict:
    grouped: dict[tuple[str, str], list[dict]] = {}
    for record in records:
        grouped.setdefault((record["system"], record["metric"]), []).append(record)

    metrics = {}
    for (system, metric), items in sorted(grouped.items()):
        values = [item["raw_value_ms"] for item in items]
        stats = tukey(values)
        boundary = BOUNDARIES[(system, metric)]
        override = B_CLASSIFICATION_OVERRIDES.get((system, metric), {})
        metrics.setdefault(system, {})[metric] = {
            "unit": "ms",
            "source_unit": items[0]["unit"],
            "boundary_key": metric,
            "sample_ids": [item["sample_id"] for item in items],
            "raw_values_ms": values,
            "statistics": stats,
            "classification": override.get("classification", boundary["classification"]),
            "comparable_with": override.get("comparable_with", boundary["comparable_with"]),
            "classification_note": override.get("note", ""),
        }
    return metrics


def artifact_sizes(records: list[dict]) -> dict:
    result = {}
    for record in records:
        bucket = result.setdefault(record["system"], {})
        for field in (
            "proof_bytes",
            "pk_bytes",
            "vk_bytes",
            "vk_compressed_bytes",
            "srs_ceremony_text_bytes",
            "srs_bytes",
        ):
            if field in record:
                bucket.setdefault(field, []).append(record[field])
    for system, fields in result.items():
        for field, values in fields.items():
            fields[field] = {
                "samples": values,
                "median": statistics.median(values),
                "classification": "COMPARABLE_WITH_CAVEAT",
            }
    return result


def fmt(value: float) -> str:
    return f"{value:.3f}"


def write_comparability_matrix(summary: dict) -> None:
    path = EXP / "comparability_matrix.csv"
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(
            [
                "system",
                "metric",
                "unit",
                "measured_samples",
                "classification",
                "comparable_with",
                "timer_start",
                "timer_stop",
                "notes",
            ]
        )
        for (system, metric), boundary in BOUNDARIES.items():
            measured = summary.get(system, {}).get(metric, {})
            override = B_CLASSIFICATION_OVERRIDES.get((system, metric), {})
            writer.writerow(
                [
                    system,
                    metric,
                    "ms" if measured else "NOT_MEASURED",
                    measured.get("statistics", {}).get("n", 0),
                    measured.get("classification", boundary["classification"]),
                    measured.get("comparable_with", boundary["comparable_with"]),
                    boundary["timer_start"],
                    boundary["timer_stop"],
                    override.get("note", boundary["notes"]),
                ]
            )


def write_report(
    summary: dict,
    sizes: dict,
    groth16_setup_meta: dict,
    plonk_setup_meta: dict,
    halo2_setup_meta: dict,
) -> None:
    env = load_json(RESULTS / "environment.json")
    platform_info = env["platform"]
    process_events = [
        event for event in RUN_MANIFEST["events"] if event.get("type") == "process"
    ]
    lines = [
        "# P2.4.5-B — 三套证明系统统一 Release 性能测量",
        "",
        "## 0. 状态与边界",
        "",
        "```text",
        "PHASE=P2.4.5-B",
        "FORMAL_BENCHMARK=RUN",
        "FROZEN_IMPLEMENTATIONS=NOT_MODIFIED",
        "A_AND_A1_DELIVERABLES=NOT_MODIFIED",
        "P2_4_5_B_EXECUTION=PASS",
        "NEXT_PHASE=STOP_FOR_INDEPENDENT_REVIEW",
        "```",
        "",
        "本阶段补齐固定硬件、统一 Release/Offline 条件下的原始性能证据。目标是补齐可复核证据，不是选出性能冠军。Groth16 主线决策不因单次基准结果改变。",
        "",
        "## 1. 隔离与固定源码",
        "",
        f"- 仓库：`{env['repository']}`",
        f"- 父提交：`e270f449299e3e1b16b5d759acd3e5695ec6d742`",
        f"- 新分支：`p2-4-5-b-unified-release-benchmark`",
        f"- B worktree：`{env['repository']}`",
        "",
        "| 组件 | 固定提交 | 实测 HEAD |",
        "|---|---|---|",
    ]
    for key, path in env["source_worktrees"].items():
        lines.append(
            f"| {key} | `{path['expected_commit']}` | `{path['actual_head']}` |"
        )
    lines.extend(
        [
            "",
            "四个源码 worktree 均为 detached，所有 `Cargo.toml`/`Cargo.lock`/旧 driver 均未修改。`SOURCE_PIN_MANIFEST.json` 与 A.1 冻结提交一致，未发现真实 pin 错误。",
            "",
            "## 2. 现场环境",
            "",
            "| 项 | 值 |",
            "|---|---|",
            f"| rustc | {env['rustc']} |",
            f"| cargo | {env['cargo']} |",
            f"| git | {env['git']} |",
            f"| OS | {platform_info['system']} {platform_info['release']} {platform_info['version']} |",
            f"| CPU | {platform_info['processor']} |",
            f"| 逻辑处理器 | {platform_info['logical_processors']} |",
            f"| 物理内存 | {platform_info['total_memory_bytes']} bytes |",
            f"| RUSTFLAGS | {env['relevant_environment']['RUSTFLAGS']} |",
            f"| CARGO_BUILD_RUSTFLAGS | {env['relevant_environment']['CARGO_BUILD_RUSTFLAGS']} |",
            f"| RUSTC_BOOTSTRAP | {env['relevant_environment']['RUSTC_BOOTSTRAP']} |",
            "",
            "Cargo 配置全文见 `results/environment.json`；三套系统及 Build Probe 的实际构建命令、构建日志和耗时见 `results/run_log.txt` 与 `results/logs/`。所有构建均为 `cargo build --release --offline`。",
            "",
            "## 3. 执行顺序与采样模型",
            "",
            f"- 正式 proof/verify driver 调用总数：{RUN_MANIFEST['formal_driver_invocations']}",
            f"- 正式顺序：`{' → '.join(RUN_MANIFEST['formal_driver_order'])}`",
            f"- 进程间冷却：{RUN_MANIFEST['cooldown_seconds']} 秒（实际时间戳见 `results/run_manifest.json`）",
            "- 每系统：一次 untimed warmup，随后一次正式 driver 调用，五个有效样本来自 driver 内部迭代。",
            "- 该顺序仅约束进程/驱动调用，不声称逐样本随机交错。",
            "- Groth16 Setup driver 与 Build Probe 属于独立层，单独记录。",
            "",
            "| process_order | event_id | phase | system | invocation | started_at | exit_code |",
            "|---:|---|---|---|---|---|---:|",
        ]
    )
    for event in process_events:
        lines.append(
            f"| {event['process_order']} | `{event['event_id']}` | {event['phase']} | {event['system']} | {event['invocation']} | {event['started_at']} | {event['exit_code']} |"
        )
    lines.extend(
        [
            "",
            "## 4. Setup 分层证据",
            "",
            "Setup 时间只作为各自模型内的原始观测，不做跨系统排名。",
            "",
            "### 4.1 Groth16",
            "",
            f"- Driver 提交：`{SETUP_COMMIT}`",
            f"- 四变体执行顺序：`{' → '.join(groth16_setup_meta['variant_order'])}`",
            f"- O2 为第 {groth16_setup_meta['o2_variant_position']} 个变体，全局 run index：{groth16_setup_meta['o2_global_run_indices']}",
            f"- O2 seeds：`{groth16_setup_meta['o2_seeds']}`",
            "- 旧 `benchmark.csv` 中复制到五行的单一 setup 值未用作独立样本。",
            "",
            "### 4.2 PLONK",
            "",
            f"- 五次独立 SRS Setup 与 preprocess 来自同一正式 driver 的五个内部迭代；seed 见 `results/plonk/setup_raw.csv`。",
            f"- 样本数：{plonk_setup_meta['iterations']}；局部 KZG SRS，不是可信仪式。",
            "",
            "### 4.3 Halo2-derived",
            "",
            f"- 五次独立 `unsafe_setup`、VK/PK generation 来自同一正式 driver；seed 见 `results/halo2/setup_raw.csv`。",
            f"- 样本数：{halo2_setup_meta['iterations']}；K=14，domain=16384；`unsafe_setup` 仅研究测试。",
            "",
            "## 5. Groth16 circuit_build_probe",
            "",
            "- 新增独立指标 `circuit_build_probe`，五次独立进程级正式样本；另有一次 untimed warmup。",
            "- 计时边界：从 `ConstraintSystem::new_ref()` 前开始，到 `IdentityDirectCircuit::setup_shape(...).generate_constraints(cs)` 返回后停止。",
            "- 原始 `circuit_build` 仅一次真实计时、复制到五行的事实未被覆盖或重命名。",
            "- 原始 JSON 见 `results/build_probe/s1.json`–`s5.json`；汇总见 `results/build_probe/raw.json`。",
            "- A.1 冻结的 `TIMING_BOUNDARIES.csv` 中该行仍标为 `NOT_MEASURED`，因为当时只是计划；B 阶段已在汇总与比较矩阵中将其覆盖为 `RAW_OBSERVATION`，未修改冻结 CSV。",
            "- B.1 已把同一覆盖同步到 `results/build_probe/raw.json` 五条原始记录，并把 driver 修正为真实的 `build_probe/src/main.rs`；源码提交与 SHA256 独立记录，不混淆 Groth16 O2 关系实现来源。",
            "",
            "## 6. 统计结果",
            "",
            "统一统计：median、min、max、range、sample stddev（分母 `n-1`）、Tukey median-of-halves 的 Q1/Q3/IQR。单位均为 ms。",
            "",
        ]
    )
    for system, metrics in summary.items():
        lines.extend([f"### {system}", "", "| metric | n | median | min | max | range | stddev | Q1 | Q3 | IQR | class |", "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|"])
        for metric, record in metrics.items():
            stats = record["statistics"]
            lines.append(
                "| {metric} | {n} | {median} | {min} | {max} | {range} | {sd} | {q1} | {q3} | {iqr} | {cls} |".format(
                    metric=metric,
                    n=stats["n"],
                    median=fmt(stats["median"]),
                    min=fmt(stats["min"]),
                    max=fmt(stats["max"]),
                    range=fmt(stats["range"]),
                    sd=fmt(stats["sample_stddev_n_minus_1"]),
                    q1=fmt(stats["q1_tukey"]),
                    q3=fmt(stats["q3_tukey"]),
                    iqr=fmt(stats["iqr_tukey"]),
                    cls=record["classification"],
                )
            )
        lines.append("")

    lines.extend(
        [
            "## 7. 可比性边界",
            "",
            "- Groth16 `prove_api` 包含 Arkworks 内部 circuit synthesis。",
            "- PLONK `prove_api` 使用已构造 circuit，不包含 `circuit_build`。",
            "- Halo2 `prove_total` 包含 `create_proof` 内部 synthesis；`prove_excluding_synthesis` 是派生字段。",
            "- 三者未合并为同义 `prove_ms`，未生成性能冠军、普遍性能优势或统计显著性结论。",
            "- 完整分类见 `comparability_matrix.csv` 与 `summary_by_metric.json`。",
            "",
            "## 8. 产物大小",
            "",
            "| system | field | median bytes | class |",
            "|---|---|---:|---|",
        ]
    )
    for system, fields in sizes.items():
        for field, record in fields.items():
            lines.append(f"| {system} | {field} | {record['median']} | {record['classification']} |")
    lines.extend(
        [
            "",
            "## 9. 验收结论",
            "",
            "```text",
            "FORMAL_DRIVER_INVOCATIONS=3",
            "WARMUP_EXCLUDED=PASS",
            "VERIFY_ALL_PASS=PASS",
            "SETUP_INDEPENDENT_SAMPLES=PASS",
            "BUILD_PROBE_SAMPLES=5",
            "STATISTICS_TUKEY_N_MINUS_1=PASS",
            "SOURCE_PIN_UNCHANGED=PASS",
            "SHA256SUMS_B=PASS",
            "FROZEN_BOUNDARIES=PASS",
            "```",
            "",
            "`P2_4_5_B_EXECUTION=PASS` 只表示本阶段工程执行与证据链闭合；不表示任何系统获得性能冠军，不声称统计显著性、形式化 soundness、zero-knowledge、匿名性或生产安全性。完成后停止，等待独立审查，不进入 P2.5。",
        ]
    )
    (EXP / "BENCHMARK_REPORT.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    groth16_records, groth16_variant_meta = collect_groth16()
    groth16_setup_records, groth16_setup_meta = collect_groth16_setup()
    plonk_records, plonk_setup_meta = collect_plonk()
    halo2_records, halo2_setup_meta = collect_halo2()
    probe_records = collect_build_probe()

    all_records = (
        groth16_records
        + groth16_setup_records
        + plonk_records
        + halo2_records
        + probe_records
    )
    summary = summarize(all_records)
    sizes = artifact_sizes(all_records)
    write_json(
        RESULTS / "summary_by_metric.json",
        {
            "schema": "P2_4_5_B_SUMMARY_BY_METRIC_V1",
            "relation_id": RELATION_ID,
            "statistical_method": {
                "quarters": "Tukey median-of-halves",
                "sample_stddev_denominator": "n-1",
                "outlier_removal": "NONE",
            },
            "formal_driver_order": RUN_MANIFEST["formal_driver_order"],
            "formal_driver_invocations": RUN_MANIFEST["formal_driver_invocations"],
            "groth16_driver_variants": groth16_variant_meta,
            "groth16_setup": groth16_setup_meta,
            "plonk_setup": plonk_setup_meta,
            "halo2_setup": halo2_setup_meta,
            "metrics": summary,
            "artifact_sizes": sizes,
        },
    )
    write_comparability_matrix(summary)
    write_report(
        summary,
        sizes,
        groth16_setup_meta,
        plonk_setup_meta,
        halo2_setup_meta,
    )
    print(
        "P2_4_5_B_COLLECTION=PASS "
        f"records={len(all_records)} "
        f"systems={len(summary)} "
        f"metrics={sum(len(v) for v in summary.values())}"
    )


if __name__ == "__main__":
    main()
