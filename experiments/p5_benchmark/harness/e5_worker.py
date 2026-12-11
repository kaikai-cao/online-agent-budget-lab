"""E5 arm worker: one in-process, deterministic, single-operation stream."""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import time
from pathlib import Path

HARNESS = Path(__file__).resolve().parent
BENCH = HARNESS.parent
REPO = BENCH.parents[1]
for _path in (REPO / "src", REPO / "tests", HARNESS):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import e5_support
from p252_helpers import W, make_credential, make_delegation, make_registry, make_request, make_scope, public_bytes
from online_budget.admission_clock import AdmissionClock
from online_budget.p252_credential import CredentialRevocationStore
from online_budget.p252_dispatch import P252DispatchError, P252ToolRegistry, P252ToolRuntime
from online_budget.p252_execution_store import P252ExecutionStore
from online_budget.p252_verifier import RustGroth16Verifier


def adapter_cli() -> Path:
    base = REPO / "experiments" / "p3_a_runtime_proof_admission" / "target" / "release"
    for candidate in (base / "p3-a-runtime-proof-admission.exe", base / "p3-a-runtime-proof-admission"):
        if candidate.is_file():
            return candidate
    raise FileNotFoundError("missing p3-a-runtime-proof-admission release binary")


def arm_runtime(arm: str, executions: Path | None):
    if arm == "A0":
        store = e5_support.NullExecutionStore()
        timings = None
    elif arm == "A1":
        if executions is None:
            raise RuntimeError("A1 needs executions.db path")
        store = e5_support.TimingExecutionStore(executions)
        timings = store.timings
    elif arm == "A2":
        if executions is None:
            raise RuntimeError("A2 needs executions.db path")
        store = P252ExecutionStore(executions)
        timings = None
    else:
        raise RuntimeError(f"unknown arm {arm}")
    runtime = P252ToolRuntime(
        P252ToolRegistry([(7, 9, lambda values: {"accepted": True, "value": sum(values)})]),
        store,
    )
    return runtime, store, timings


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-index", type=int, required=True)
    parser.add_argument("--arm", required=True, choices=e5_support.E5_ARMS)
    parser.add_argument("--arm-order-position", type=int, required=True)
    parser.add_argument("--batch-dir", required=True)
    parser.add_argument("--db-dir", required=True)
    parser.add_argument("--samples", type=int, default=e5_support.E5_SAMPLES)
    parser.add_argument("--warmup", type=int, default=e5_support.E5_WARMUP)
    parser.add_argument("--out-csv", required=True)
    args = parser.parse_args()

    run_index = args.run_index
    arm = args.arm
    batch_dir = Path(args.batch_dir)
    db_dir = Path(args.db_dir)
    db_dir.mkdir(parents=True, exist_ok=True)
    batch = json.loads((batch_dir / "manifest.json").read_text(encoding="utf-8"))
    quota = int(batch["quota"])
    cost = int(batch["cost"])
    if quota != e5_support.E5_QUOTA or cost != e5_support.E5_COST:
        raise RuntimeError("E5 batch quota/cost mismatch")
    operations = batch["operations"]
    if len(operations) != e5_support.E5_TOTAL_CALLS_PER_ARM:
        raise RuntimeError("E5 batch must contain warmup + measured operations")

    label = f"{run_index}-{arm}"
    authority = e5_support.derive_key(f"{label}-authority")
    parent = e5_support.derive_key(f"{label}-parent")
    issuer = e5_support.derive_key(f"{label}-issuer")
    registry_record, authority_pin = make_registry(authority, public_bytes(parent))
    scope = make_scope(parent)
    delegation = make_delegation(parent, quota=quota)
    credential, issuer_pin = make_credential(issuer)
    verifier = RustGroth16Verifier(str(adapter_cli()), str(batch_dir / "verification_key.bin"))

    # Every arm gets independent clock/revocation state files with the same
    # deterministic clock lambda and no revocations. A0 also has these SQLite
    # stores: the null store removes only the ExecutionStore persistence path.
    clock = AdmissionClock(db_dir / "clock.db", clock=lambda: W.now)
    revocations = CredentialRevocationStore(db_dir / "revocations.db")
    executions = None if arm == "A0" else db_dir / "executions.db"
    if executions is not None and executions.exists():
        raise RuntimeError(f"{arm}: executions.db already exists")
    runtime, store, timings = arm_runtime(arm, executions)

    prepared = []
    for operation in operations:
        probe = batch_dir / "operations" / f"operation_{operation['index']}"
        proof = (probe / "proof.bin").read_bytes()
        public_inputs = tuple(
            int(value)
            for value in json.loads((probe / "public_inputs.json").read_text(encoding="utf-8"))[
                "public_inputs"
            ]
        )
        e5_support.verify_key(operation, proof, public_inputs)
        request = make_request(
            operation_id=operation["operation_id"],
            args=tuple(operation["args"]),
            cost=cost,
            proof=proof,
            public_inputs=public_inputs,
        )
        prepared.append((operation, request, proof, public_inputs))

    # Warm-up follows the E4 precedent: only the real Rust verifier is called,
    # so OS loader/file-cache cost is paid without touching the store, budget
    # or operation identifiers. Warm-up rows record the verifier warm-up; only
    # phase=measured rows are Runtime.invoke() e2e samples.
    for _ in range(args.warmup):
        verifier.verify(prepared[0][3], prepared[0][2])

    out_path = Path(args.out_csv)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    rows: list[dict] = []
    with out_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=e5_support.E5_COLUMNS, lineterminator="\n")
        writer.writeheader()
        for warm_sample in range(args.warmup):
            verification_start_epoch_ns = time.time_ns()
            verification_start = time.perf_counter_ns()
            verifier.verify(prepared[0][3], prepared[0][2])
            elapsed_ns = time.perf_counter_ns() - verification_start
            rows.append(
                {
                    "run_index": run_index,
                    "arm": arm,
                    "arm_order_position": args.arm_order_position,
                    "phase": "warmup",
                    "sample": warm_sample,
                    "operation_id": "",
                    "category": "success",
                    "accepted": "true",
                    "elapsed_us": f"{elapsed_ns / 1000.0:.3f}",
                    "verify_us": f"{elapsed_ns / 1000.0:.3f}",
                    "reserve_us": "",
                    "complete_us": "",
                    "start_epoch_ns": verification_start_epoch_ns,
                    "end_epoch_ns": verification_start_epoch_ns + elapsed_ns,
                    "error_code": "",
                    "error_message": "verifier_warmup_only_no_runtime_no_store",
                }
            )
            writer.writerow(rows[-1])
            handle.flush()
        for sample in range(args.samples):
            operation, request, _, _ = prepared[sample]
            if timings is not None:
                timings["reserve_excl"].clear()
                timings["complete_excl"].clear()
            start_epoch_ns = time.time_ns()
            start = time.perf_counter_ns()
            category = "success"
            accepted = True
            error_code = ""
            error_message = ""
            reserve_us = ""
            complete_us = ""
            try:
                result = runtime.invoke(
                    request,
                    registry_record=registry_record,
                    authority_pins=[authority_pin],
                    scope=scope,
                    delegation=delegation,
                    credential=credential,
                    issuer_pins=[issuer_pin],
                    revocations=revocations,
                    clock=clock,
                    verifier=verifier,
                )
                if not result.admission.accepted:
                    category = "unexpected_failure"
                    accepted = False
                    error_code = "ADMISSION_NOT_ACCEPTED"
                    error_message = "runtime returned an unaccepted admission result"
            except P252DispatchError as exc:
                category = "unexpected_failure"
                accepted = False
                error_code = exc.code
                error_message = exc.message[:500]
            except Exception as exc:  # noqa: BLE001 - preserved as raw evidence
                category = "unexpected_failure"
                accepted = False
                error_code = type(exc).__name__
                error_message = str(exc)[:500]
            elapsed_ns = time.perf_counter_ns() - start
            if timings is not None:
                if len(timings["reserve_excl"]) == 1:
                    reserve_us = f"{timings['reserve_excl'][0]:.3f}"
                if len(timings["complete_excl"]) == 1:
                    complete_us = f"{timings['complete_excl'][0]:.3f}"
            row = {
                "run_index": run_index,
                "arm": arm,
                "arm_order_position": args.arm_order_position,
                "phase": "measured",
                "sample": sample,
                "operation_id": operation["operation_id"],
                "category": category,
                "accepted": "true" if accepted else "false",
                "elapsed_us": f"{elapsed_ns / 1000.0:.3f}",
                "verify_us": "",
                "reserve_us": reserve_us,
                "complete_us": complete_us,
                "start_epoch_ns": start_epoch_ns,
                "end_epoch_ns": start_epoch_ns + elapsed_ns,
                "error_code": error_code,
                "error_message": error_message.replace("\n", " "),
            }
            writer.writerow(row)
            handle.flush()
            rows.append(row)

    counters = store.counters() if arm == "A0" else {}
    state = {"counters": counters, "arm": arm, "rows": len(rows)}
    (out_path.parent / "worker_state.json").write_text(
        json.dumps(state, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n"
    )
    failures = sum(1 for row in rows if row["category"] != "success")
    return 0 if failures == 0 else 2


if __name__ == "__main__":
    raise SystemExit(main())
