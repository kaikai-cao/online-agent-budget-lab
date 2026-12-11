"""E4 worker: one OS process issuing operations against a shared executions.db."""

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

import e4_support
from p252_helpers import W, make_credential, make_delegation, make_registry, make_request, make_scope, public_bytes
from online_budget.admission_clock import AdmissionClock
from online_budget.p252_credential import CredentialRevocationStore
from online_budget.p252_dispatch import P252DispatchError, P252ToolRegistry, P252ToolRuntime
from online_budget.p252_execution_store import P252ExecutionStoreError
from online_budget.p252_verifier import RustGroth16Verifier


def adapter_cli() -> Path:
    base = REPO / "experiments" / "p3_a_runtime_proof_admission" / "target" / "release"
    for candidate in (base / "p3-a-runtime-proof-admission.exe", base / "p3-a-runtime-proof-admission"):
        if candidate.is_file():
            return candidate
    raise FileNotFoundError("missing p3-a-runtime-proof-admission release binary")


def wait_for(path: Path, timeout: float) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            return
        time.sleep(0.0005)
    raise TimeoutError(f"timed out waiting for {path}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-dir", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--c", type=int, required=True)
    parser.add_argument("--run-index", type=int, required=True)
    parser.add_argument("--process-index", type=int, required=True)
    parser.add_argument("--ops-per-process", type=int, required=True)
    parser.add_argument("--go-file", required=True)
    parser.add_argument("--ready-file", required=True)
    parser.add_argument("--out-csv", required=True)
    parser.add_argument("--ready-timeout", type=float, default=120.0)
    args = parser.parse_args()

    run_dir = Path(args.run_dir)
    batch_dir = run_dir / "artifacts" / "batch"
    batch = json.loads((batch_dir / "manifest.json").read_text(encoding="utf-8"))
    quota = int(batch["quota"])
    cost = int(batch["cost"])
    operations = batch["operations"]

    start_index = args.process_index * args.ops_per_process
    my_operations = operations[start_index : start_index + args.ops_per_process]
    if len(my_operations) != args.ops_per_process:
        raise RuntimeError(
            f"process {args.process_index} assigned {len(my_operations)} operations, "
            f"expected {args.ops_per_process}"
        )

    label = f"{args.c}-{args.run_index}"
    authority = e4_support.derive_key(f"{label}-authority")
    parent = e4_support.derive_key(f"{label}-parent")
    issuer = e4_support.derive_key(f"{label}-issuer")
    registry_record, authority_pin = make_registry(authority, public_bytes(parent))
    scope = make_scope(parent)
    delegation = make_delegation(parent, quota=quota)
    credential, issuer_pin = make_credential(issuer)
    verifier = RustGroth16Verifier(str(adapter_cli()), str(batch_dir / "verification_key.bin"))

    db_dir = run_dir / "db"
    executions = db_dir / "executions.db"
    clock = AdmissionClock(db_dir / "clock.db", clock=lambda: W.now)
    revocations = CredentialRevocationStore(db_dir / "revocations.db")

    timings: dict[str, list[float]] = {}
    store = e4_support.TimingStore(executions, timings)
    timed_verifier = e4_support.TimedVerifier(verifier, timings)
    runtime = P252ToolRuntime(
        P252ToolRegistry([(7, 9, lambda values: {"accepted": True, "value": sum(values)})]),
        store,
    )

    prepared = []
    for offset, operation in enumerate(my_operations):
        probe = batch_dir / "operations" / f"operation_{operation['index']}"
        proof = (probe / "proof.bin").read_bytes()
        public_inputs = tuple(
            int(value)
            for value in json.loads((probe / "public_inputs.json").read_text(encoding="utf-8"))[
                "public_inputs"
            ]
        )
        prepared.append((offset, operation, proof, public_inputs))

    wal_probes, restore_probe = e4_support.install_wal_probe(executions)

    # Unmeasured verifier warm-up: pays the OS loader / file-cache cost of the
    # Rust verifier once per process. It opens no execution store, consumes no
    # budget and is not written to the measured CSV.
    for _ in range(2):
        verifier.verify(prepared[0][3], prepared[0][2])

    Path(args.ready_file).write_text("ready\n", encoding="utf-8", newline="\n")
    try:
        wait_for(Path(args.go_file), args.ready_timeout)
    except TimeoutError as exc:
        restore_probe()
        print(str(exc), file=sys.stderr)
        return 3

    rows: list[dict] = []
    with Path(args.out_csv).open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=e4_support.E4_COLUMNS, lineterminator="\n")
        writer.writeheader()
        handle.flush()
        for offset, operation, proof, public_inputs in prepared:
            request = make_request(
                operation_id=operation["operation_id"],
                args=tuple(operation["args"]),
                cost=cost,
                proof=proof,
                public_inputs=public_inputs,
            )
            for bucket in timings.values():
                bucket.clear()
            wal_probes.clear()
            start_epoch_ns = time.time_ns()
            start = time.perf_counter_ns()
            category = "success"
            accepted = True
            error_code = ""
            error_message = ""
            lock_domain = ""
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
                    verifier=timed_verifier,
                )
                accepted = bool(result.admission.accepted)
                if not accepted:
                    category = "unexpected_failure"
                    error_code = "ADMISSION_NOT_ACCEPTED"
                    error_message = "runtime returned an unaccepted admission result"
            except P252DispatchError as exc:
                elapsed_us = (time.perf_counter_ns() - start) / 1000.0
                outcome = e4_support.classify_failure(exc.code, exc.message, elapsed_us)
                category = outcome["category"]
                accepted = False
                error_code = outcome["error_code"]
                error_message = outcome["error_message"]
                lock_domain = outcome["lock_domain"]
            except P252ExecutionStoreError as exc:  # defensive: store errors are normally wrapped
                elapsed_us = (time.perf_counter_ns() - start) / 1000.0
                outcome = e4_support.classify_failure(exc.code, exc.message, elapsed_us)
                category = outcome["category"]
                accepted = False
                error_code = outcome["error_code"]
                error_message = outcome["error_message"]
                lock_domain = outcome["lock_domain"]
            except Exception as exc:  # noqa: BLE001 - unexpected infrastructure failure is data
                elapsed_us = (time.perf_counter_ns() - start) / 1000.0
                category = "timeout" if elapsed_us >= e4_support.E4_TIMEOUT_US else "unexpected_failure"
                accepted = False
                error_code = type(exc).__name__
                error_message = str(exc)[:500]
            elapsed_ns = time.perf_counter_ns() - start
            elapsed_us = elapsed_ns / 1000.0
            wal_peak = max(wal_probes) if wal_probes else 0
            row = {
                "c": args.c,
                "run_id": args.run_id,
                "run_index": args.run_index,
                "process_index": args.process_index,
                "pid": os.getpid(),
                "op_index": start_index + offset,
                "op_slot": offset,
                "operation_id": operation["operation_id"],
                "category": category,
                "accepted": "true" if accepted else "false",
                "elapsed_us": f"{elapsed_us:.3f}",
                "start_epoch_ns": start_epoch_ns,
                "end_epoch_ns": start_epoch_ns + elapsed_ns,
                "verify_us": f"{timings['verify_cli'][0]:.3f}" if len(timings.get("verify_cli", [])) == 1 else "",
                "reserve_us": f"{timings['reserve'][0]:.3f}" if len(timings.get("reserve", [])) == 1 else "",
                "complete_us": f"{timings['complete'][0]:.3f}" if len(timings.get("complete", [])) == 1 else "",
                "wal_peak_bytes": wal_peak,
                "lock_domain": lock_domain,
                "error_code": error_code,
                "error_message": error_message.replace("\n", " "),
            }
            writer.writerow(row)
            handle.flush()
            rows.append(row)

    restore_probe()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
