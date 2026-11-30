"""Three-path performance comparison with raw samples.

Path A: original IAM flow (approval verify + provider dispatch + journal/receipt).
Path B: A + Groth16 authorization gate (field binding + P2.1.1 verify).
Path C: B + persistent nullifier store consumption (full P2.2 flow).

All times in milliseconds. Raw per-run samples are kept; no mean-only reporting.
Process-startup overhead of the Rust CLI bridge is measured as part of gate wall
time and is disclosed as a confound.
"""

from __future__ import annotations

import statistics
import time
from typing import Any

from . import integration as ix
from . import zk_gate
from experiments.iam_mutation_recovery.faults import FaultSpec

REPEATS = 10

NOW = ix.NOW


def _final_members(case: ix.Case) -> list[str]:
    with case.store.connection() as con:
        return case.store.read_group(
            con, provider_id=ix.PROVIDER_ID, tenant_id=ix.TENANT_ID, group_id=case.group_id
        )["members"]


def path_a_original() -> dict[str, Any]:
    case = ix.make_case("perf-a")
    try:
        t = time.perf_counter()
        attempt = case.executor.execute(case.approval, case.request, fault=None, now=NOW)
        total_ms = (time.perf_counter() - t) * 1000
        return {
            "path": "A_ORIGINAL_IAM",
            "total_ms": round(total_ms, 3),
            "groth16_verify_ms": None,
            "anchor_issue_ms": None,
            "anchor_verify_ms": None,
            "nullifier_store_ms": None,
            "gate_wall_ms": None,
            "status": attempt.status,
            "provider_dispatch": sum(case.provider.dispatch_counts.values()),
            "state_mutation": sum(case.provider.mutation_counts.values()),
        }
    finally:
        case.close()


def _measure_path_b_or_c(with_nullifier: bool) -> dict[str, Any]:
    case = ix.make_case("perf-b" if not with_nullifier else "perf-c")
    try:
        # Proof generation and setup are excluded from the per-request gate cost.
        ix.issue_proof(case)
        t_all = time.perf_counter()
        t_gate = time.perf_counter()
        gate = ix.authorize(case, skip_consume=not with_nullifier)
        gate_wall_ms = (time.perf_counter() - t_gate) * 1000
        attempt = ix.execute_attempt(case) if gate["decision"] in {"ACCEPT_FIRST", "ACCEPT_VERIFY_ONLY"} else None
        total_ms = (time.perf_counter() - t_all) * 1000
        return {
            "path": "C_GROTH16_PLUS_PERSISTENT_NULLIFIER" if with_nullifier else "B_GROTH16_GATE",
            "total_ms": round(total_ms, 3),
            "groth16_verify_ms": gate["verify_ms"],
            "mapping_ms": gate["mapping_ms"],
            "anchor_issue_ms": round(case.anchor_issue_ms, 3),
            "anchor_verify_ms": gate["anchor_ms"],
            "nullifier_store_ms": gate["store_ms"],
            "gate_wall_ms": round(gate_wall_ms, 3),
            "gate_decision": gate["decision"],
            "status": attempt.status if attempt else None,
            "provider_dispatch": sum(case.provider.dispatch_counts.values()),
            "state_mutation": sum(case.provider.mutation_counts.values()),
            "final_members": _final_members(case),
        }
    finally:
        case.close()


def path_b_groth16() -> dict[str, Any]:
    return _measure_path_b_or_c(with_nullifier=False)


def path_c_full() -> dict[str, Any]:
    return _measure_path_b_or_c(with_nullifier=True)


def _summary(samples: list[dict[str, Any]], key: str) -> dict[str, Any]:
    vals = [float(s[key]) for s in samples if s.get(key) is not None]
    if not vals:
        return {"n": 0, "median_ms": None, "min_ms": None, "max_ms": None}
    return {
        "n": len(vals),
        "median_ms": round(statistics.median(vals), 3),
        "min_ms": round(min(vals), 3),
        "max_ms": round(max(vals), 3),
    }


def crypto_benchmark(repeats: int = 3) -> dict[str, Any]:
    """Raw setup/prove/verify timings for the ZKP gate itself.
    Uses a single case; setup once, prove/verify repeatedly."""
    case = ix.make_case("crypto-bench")
    rows: list[dict[str, Any]] = []
    try:
        t_setup = time.perf_counter()
        # Benchmark setup on separate paths; the case verifier config is bound
        # to its original VK and must not be invalidated by re-setup.
        bench_pk = case.root / "bench_pk.bin"
        bench_vk = case.root / "bench_vk.bin"
        zk_gate.setup(bench_pk, bench_vk)
        setup_ms = (time.perf_counter() - t_setup) * 1000
        t_prove = time.perf_counter()
        proof = ix.issue_proof(case)
        prove_ms = (time.perf_counter() - t_prove) * 1000
        for i in range(repeats):
            g = ix.authorize(case, skip_consume=True)
            rows.append({
                "repeat": i,
                "setup_ms": round(setup_ms, 3),
                "prove_ms": round(prove_ms, 3),
                "verify_ms": g["verify_ms"],
                "mapping_ms": g["mapping_ms"],
                "proof_bytes": proof.proof_bytes,
                "gate_decision": g["decision"],
            })
        return {"schema": "p2-2-crypto-benchmark-v1", "repeats": repeats, "rows": rows}
    finally:
        case.close()


def run_comparison() -> dict[str, Any]:
    a = [path_a_original() for _ in range(REPEATS)]
    b = [path_b_groth16() for _ in range(REPEATS)]
    c = [path_c_full() for _ in range(REPEATS)]
    return {
        "schema": "p2-2-performance-comparison-v1",
        "repeats": REPEATS,
        "raw_samples": {"A": a, "B": b, "C": c},
        "summary": {
            "A_total": _summary(a, "total_ms"),
            "B_gate_wall": _summary(b, "gate_wall_ms"),
            "B_groth16_verify": _summary(b, "groth16_verify_ms"),
            "B_anchor_issue": _summary(b, "anchor_issue_ms"),
            "B_anchor_verify": _summary(b, "anchor_verify_ms"),
            "C_gate_wall": _summary(c, "gate_wall_ms"),
            "C_groth16_verify": _summary(c, "groth16_verify_ms"),
            "C_anchor_issue": _summary(c, "anchor_issue_ms"),
            "C_anchor_verify": _summary(c, "anchor_verify_ms"),
            "C_nullifier_store": _summary(c, "nullifier_store_ms"),
        },
        "notes": [
            "Gate wall time includes Rust CLI process startup; this is a real bridge cost, disclosed as a confound.",
            "Groth16 verify_ms is measured inside the Rust process by P2.1.1 verifier call.",
            "anchor_verify_ms is measured inside the Rust anchor gate; anchor_issue_ms includes the anchor-issue CLI process startup.",
            "Setup and proving are excluded from per-request gate cost; they are measured separately in benchmark.csv.",
            "Three repeats would be too few; 10 per path are kept as raw samples.",
        ],
    }
