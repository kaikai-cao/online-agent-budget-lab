"""E2 single Agent success-call measurement (P5-A frozen protocol)."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import time
from pathlib import Path

HARNESS = Path(__file__).resolve().parents[1]
REPO = HARNESS.parents[1]
sys.path.insert(0, str(REPO / "src"))
sys.path.insert(0, str(REPO / "tests"))
sys.path.insert(0, str(HARNESS))

import collect_environment
import statistics
from common import (
    BENCH_ROOT,
    REPO_ROOT,
    RESULTS_ROOT,
    new_run_id,
    run_logged,
    sha256_file,
    write_manifest,
    write_rows,
    write_sha256sums,
)

from p252_helpers import W, make_credential, make_delegation, make_registry, make_request, make_scope, public_bytes
from online_budget import p252_dispatch as dispatch_module
from online_budget.admission_clock import AdmissionClock
from online_budget.p252_commitments import P252Commitments
from online_budget.p252_credential import CredentialRevocationStore
from online_budget.p252_dispatch import P252ToolRegistry, P252ToolRuntime
from online_budget.p252_execution_store import P252ExecutionStore
from online_budget.p252_verifier import RustGroth16Verifier

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def release_binary(name: str) -> Path:
    base = BENCH_ROOT / "rust" / "target" / "release"
    for candidate in (base / f"{name}.exe", base / name):
        if candidate.is_file():
            return candidate
    raise FileNotFoundError(f"missing release binary: {name}")


def adapter_cli() -> Path:
    base = REPO_ROOT / "experiments" / "p3_a_runtime_proof_admission" / "target" / "release"
    for candidate in (base / "p3-a-runtime-proof-admission.exe", base / "p3-a-runtime-proof-admission"):
        if candidate.is_file():
            return candidate
    raise FileNotFoundError("missing p3-a-runtime-proof-admission release binary")


class TimingStore(P252ExecutionStore):
    """Real store that records reserve/complete durations."""

    def __init__(self, path: Path, timings: dict) -> None:
        super().__init__(path)
        self.timings = timings

    def reserve(self, *args, **kwargs):  # noqa: ANN002,ANN003
        start = time.perf_counter_ns()
        result = super().reserve(*args, **kwargs)
        self.timings.setdefault("reserve", []).append((time.perf_counter_ns() - start) / 1000.0)
        return result

    def complete(self, *args, **kwargs):  # noqa: ANN002,ANN003
        start = time.perf_counter_ns()
        result = super().complete(*args, **kwargs)
        self.timings.setdefault("complete", []).append((time.perf_counter_ns() - start) / 1000.0)
        return result


class TimedVerifier:
    """Delegates to the real Rust verifier and records the CLI round trip."""

    def __init__(self, inner, timings: dict) -> None:
        self.inner = inner
        self.timings = timings

    def verify(self, public_inputs, proof):  # noqa: ANN001
        start = time.perf_counter_ns()
        verified = self.inner.verify(public_inputs, proof)
        self.timings.setdefault("verify_cli", []).append((time.perf_counter_ns() - start) / 1000.0)
        return verified


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--samples", type=int, default=100)
    parser.add_argument("--warmup", type=int, default=5)
    parser.add_argument("--run-id", default=None)
    args = parser.parse_args()

    run_id = args.run_id or new_run_id()
    run_dir = RESULTS_ROOT / run_id
    if run_dir.exists():
        raise SystemExit(f"run dir already exists: {run_dir}")
    run_dir.mkdir(parents=True)
    logs_dir = run_dir / "logs"
    logs_dir.mkdir()
    artifacts = run_dir / "artifacts" / "e2"
    history = run_dir / "command_history.txt"

    run_logged(
        ["cargo", "build", "--release", "--manifest-path", "experiments/p5_benchmark/rust/Cargo.toml"],
        history,
    )
    run_logged(
        [
            "cargo",
            "build",
            "--release",
            "--manifest-path",
            "experiments/p3_a_runtime_proof_admission/Cargo.toml",
            "--bin",
            "p3-a-runtime-proof-admission",
        ],
        history,
    )
    total = args.warmup + args.samples
    run_logged(
        [str(release_binary("e2_batch")), str(artifacts), str(total + 2)],
        history,
    )
    manifest = json.loads((artifacts / "manifest.json").read_text(encoding="utf-8"))
    operations = manifest["operations"]
    quota = int(manifest["quota"])
    cost = int(manifest["cost"])
    vk_path = artifacts / "verification_key.bin"

    authority = Ed25519PrivateKey.generate()
    parent = Ed25519PrivateKey.generate()
    issuer = Ed25519PrivateKey.generate()
    registry_record, authority_pin = make_registry(authority, public_bytes(parent))
    scope = make_scope(parent)
    delegation = make_delegation(parent, quota=quota)
    credential, issuer_pin = make_credential(issuer)

    db_dir = run_dir / "db"
    db_dir.mkdir()
    clock = AdmissionClock(db_dir / "clock.db", clock=lambda: W.now)
    revocations = CredentialRevocationStore(db_dir / "revocations.db")
    timings: dict[str, list[float]] = {}
    store = TimingStore(db_dir / "executions.db", timings)

    handler_calls: list[tuple] = []

    def handler(values):  # noqa: ANN001
        start = time.perf_counter_ns()
        result = {"accepted": True, "value": sum(values)}
        timings.setdefault("handler", []).append((time.perf_counter_ns() - start) / 1000.0)
        handler_calls.append(values)
        return result

    runtime = P252ToolRuntime(P252ToolRegistry([(7, 9, handler)]), store)
    verifier = TimedVerifier(RustGroth16Verifier(str(adapter_cli()), str(vk_path)), timings)

    original_admit = dispatch_module.admit_authorization

    def timed_admit(*call_args, **call_kwargs):  # noqa: ANN002,ANN003
        start = time.perf_counter_ns()
        result = original_admit(*call_args, **call_kwargs)
        timings.setdefault("admission_inc", []).append((time.perf_counter_ns() - start) / 1000.0)
        return result

    dispatch_module.admit_authorization = timed_admit

    rows: list[dict] = []
    commitments = P252Commitments()
    accepted = 0
    try:
        for index in range(total):
            operation = operations[index]
            probe = artifacts / "operations" / f"operation_{index}"
            proof = (probe / "proof.bin").read_bytes()
            public_inputs = tuple(
                int(value)
                for value in json.loads(
                    (probe / "public_inputs.json").read_text(encoding="utf-8")
                )["public_inputs"]
            )
            request = make_request(
                operation_id=operation["operation_id"],
                args=tuple(operation["args"]),
                cost=cost,
                proof=proof,
                public_inputs=public_inputs,
            )
            for bucket in timings.values():
                bucket.clear()
            start = time.perf_counter_ns()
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
            e2e = (time.perf_counter_ns() - start) / 1000.0
            if not result.admission.accepted:
                raise RuntimeError(f"admission rejected at sample {index}")
            for required in ("admission_inc", "verify_cli", "reserve", "handler", "complete"):
                if len(timings.get(required, [])) != 1:
                    raise RuntimeError(f"probe {required} fired {len(timings.get(required, []))} times")
            if index < args.warmup:
                continue

            commit_start = time.perf_counter_ns()
            scope.commitment(commitments)
            delegation.commitment(commitments)
            credential.commitment(commitments)
            commitments.invocation_commit_fields(
                request.tool_id,
                request.schema_id,
                request.args,
                request.cost,
                int(request.operation_id, 16),
                delegation.commitment(commitments),
            )
            commit_us = (time.perf_counter_ns() - commit_start) / 1000.0

            admission_inc = timings["admission_inc"][0]
            verify_cli = timings["verify_cli"][0]
            reserve_us = timings["reserve"][0]
            handler_us = timings["handler"][0]
            complete_us = timings["complete"][0]
            operation_id = operation["operation_id"]
            sample_index = index - args.warmup
            for metric, value in (
                ("T_e2e_inc", e2e),
                ("T_admission_inc", admission_inc),
                ("T_verify_cli", verify_cli),
                ("T_reserve", reserve_us),
                ("T_handler", handler_us),
                ("T_complete", complete_us),
                ("T_commit_standalone", commit_us),
                ("T_admission_excl_derived", admission_inc - verify_cli - commit_us),
                ("T_glue_derived", e2e - admission_inc - reserve_us - handler_us - complete_us),
            ):
                rows.append({"metric": metric, "sample": sample_index, "value_us": value, "operation_id": operation_id})
            accepted += 1
    finally:
        dispatch_module.admit_authorization = original_admit

    if accepted != args.samples:
        raise RuntimeError(f"expected {args.samples} accepted samples, got {accepted}")

    write_rows(run_dir / "raw_e2.csv", rows)
    grouped: dict[str, list[float]] = {}
    for row in rows:
        grouped.setdefault(row["metric"], []).append(float(row["value_us"]))
    summary = {
        "run_id": run_id,
        "warmup": args.warmup,
        "samples": {metric: len(values) for metric, values in grouped.items()},
        "metrics": {metric: statistics.summarize(values) for metric, values in grouped.items()},
        "checks": {
            "accepted_calls": accepted,
            "handler_calls": len(handler_calls),
            "unique_operation_ids": len({row["operation_id"] for row in rows}),
            "unique_args": len({tuple(handler_calls[i]) for i in range(len(handler_calls))}),
            "final_consumed": store.get_budget_state(public_inputs[3]).consumed,
            "quota": quota,
        },
    }
    (run_dir / "summary.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )

    env = collect_environment.collect(REPO_ROOT)
    collect_environment.write_yaml(run_dir / "env.yaml", env)
    write_manifest(
        run_dir,
        {
            "experiment": "E2",
            "protocol": "reports/P5_A_PERFORMANCE_PROTOCOL.md",
            "measured": {"successful_calls": args.samples, "warmup": args.warmup},
            "verification_key_sha256": sha256_file(vk_path),
            "batch_manifest_sha256": sha256_file(artifacts / "manifest.json"),
            "deviations": [
                "T_admission_inc is measured by a call-site wrapper around p252_dispatch.admit_authorization; production code is untouched.",
                "T_commit_standalone replicates the four commitment recomputations outside the call path (not an in-path probe).",
                "T_admission_excl_derived = T_admission_inc - T_verify_cli - T_commit_standalone and may be noisy or negative.",
                "T_glue_derived = T_e2e_inc - T_admission_inc - T_reserve - T_handler - T_complete.",
                "Probe overhead is included in T_e2e_inc and disclosed here, not hidden.",
                "Test setup is a CSPRNG one-shot setup, not a production trusted setup.",
            ],
        },
    )
    write_sha256sums(run_dir)
    print(str(run_dir))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
