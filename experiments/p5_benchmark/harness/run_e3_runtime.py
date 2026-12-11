"""E3-Runtime: repeated authorization calls with pre-generated proofs."""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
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
    harness_source_hashes,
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
    def __init__(self, inner, timings: dict) -> None:
        self.inner = inner
        self.timings = timings

    def verify(self, public_inputs, proof):  # noqa: ANN001
        start = time.perf_counter_ns()
        verified = self.inner.verify(public_inputs, proof)
        self.timings.setdefault("verify_cli", []).append((time.perf_counter_ns() - start) / 1000.0)
        return verified


def file_size(path: Path) -> int:
    return path.stat().st_size if path.exists() else 0


class WalProbeConnection(sqlite3.Connection):
    """Records the ``-wal`` size right before a connection close checkpoints it.

    The execution store opens one SQLite connection per operation, so SQLite
    checkpoints and removes the WAL file before ``invoke`` returns. A post-call
    stat therefore always reports zero; probing inside ``close()`` captures the
    WAL content that the checkpoint is about to fold into the database.
    """

    sinks: dict[str, list[int]] = {}

    def __init__(self, database, *args, **kwargs):  # noqa: ANN001,ANN002,ANN003
        self._probe_database = str(database)
        super().__init__(database, *args, **kwargs)

    def close(self) -> None:
        sink = WalProbeConnection.sinks.get(self._probe_database)
        if sink is not None:
            sink.append(file_size(Path(self._probe_database + "-wal")))
        super().close()


def slope_per_sample(values: list[float]) -> float:
    n = len(values)
    if n < 2:
        return 0.0
    mean_x = (n - 1) / 2
    mean_y = sum(values) / n
    numerator = sum((index - mean_x) * (value - mean_y) for index, value in enumerate(values))
    denominator = sum((index - mean_x) ** 2 for index in range(n))
    return numerator / denominator


def run_one(k: int, run_index: int, samples: int, warmup: int, offset: int) -> Path:
    run_id = f"{new_run_id()}-e3r-k{k}-run{run_index}"
    run_dir = RESULTS_ROOT / run_id
    run_dir.mkdir(parents=True, exist_ok=False)
    logs = run_dir / "logs"
    logs.mkdir()
    artifacts = run_dir / "artifacts" / "batch"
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
    total = warmup + samples
    run_logged([str(release_binary("e2_batch")), str(artifacts), str(total), str(offset)], history)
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
    executions = db_dir / "executions.db"
    wal_probes: list[int] = []
    WalProbeConnection.sinks[str(executions)] = wal_probes
    original_connect = sqlite3.connect

    def probed_connect(database, *args, **kwargs):  # noqa: ANN001,ANN002,ANN003
        kwargs["factory"] = WalProbeConnection
        return original_connect(database, *args, **kwargs)

    sqlite3.connect = probed_connect
    clock = AdmissionClock(db_dir / "clock.db", clock=lambda: W.now)
    revocations = CredentialRevocationStore(db_dir / "revocations.db")
    timings: dict[str, list[float]] = {}
    store = TimingStore(executions, timings)
    runtime = P252ToolRuntime(P252ToolRegistry([(7, 9, lambda values: {"accepted": True, "value": sum(values)})]), store)
    verifier = TimedVerifier(RustGroth16Verifier(str(adapter_cli()), str(vk_path)), timings)

    original_admit = dispatch_module.admit_authorization

    rows: list[dict] = []
    sizes: list[dict] = []
    cumulative_verify = 0.0
    cumulative_e2e = 0.0
    sequence_verify: list[float] = []
    seq_cumulative = 0.0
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
        wal_probes.clear()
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
        wal_peak = max(wal_probes) if wal_probes else 0
        wal_closes = len(wal_probes)
        if not result.admission.accepted:
            raise RuntimeError(f"admission rejected at {index}")
        for required in ("verify_cli", "reserve", "complete"):
            if len(timings.get(required, [])) != 1:
                raise RuntimeError(f"probe {required} fired {len(timings.get(required, []))} times")
        if index < warmup:
            continue
        sample_index = index - warmup
        verify_us = timings["verify_cli"][0]
        cumulative_verify += verify_us
        cumulative_e2e += e2e
        position = sample_index % k
        if position == 0:
            seq_cumulative = 0.0
        seq_cumulative += verify_us
        if position == k - 1:
            sequence_verify.append(seq_cumulative)
        rows.extend(
            [
                {"metric": "T_e2e_inc", "sample": sample_index, "value_us": e2e, "operation_id": operation["operation_id"]},
                {"metric": "T_verify_cli", "sample": sample_index, "value_us": verify_us, "operation_id": operation["operation_id"]},
                {"metric": "T_reserve", "sample": sample_index, "value_us": timings["reserve"][0], "operation_id": operation["operation_id"]},
                {"metric": "T_complete", "sample": sample_index, "value_us": timings["complete"][0], "operation_id": operation["operation_id"]},
            ]
        )
        sizes.append(
            {
                "sample": sample_index,
                "sequence": sample_index // k,
                "position": position,
                "db_bytes": file_size(executions),
                "db_dir_bytes": sum(file_size(path) for path in db_dir.iterdir()),
                "wal_bytes": file_size(Path(str(executions) + "-wal")),
                "wal_peak_bytes": wal_peak,
                "wal_closes": wal_closes,
                "cum_verify_us": cumulative_verify,
                "seq_cum_verify_us": seq_cumulative,
                "cum_e2e_us": cumulative_e2e,
            }
        )

    dispatch_module.admit_authorization = original_admit
    sqlite3.connect = original_connect
    WalProbeConnection.sinks.pop(str(executions), None)
    write_rows(run_dir / "raw_e3_runtime.csv", rows)
    with (run_dir / "raw_e3_sizes.csv").open("w", encoding="utf-8", newline="") as handle:
        handle.write(
            "sample,sequence,position,db_bytes,db_dir_bytes,wal_bytes,wal_peak_bytes,wal_closes,"
            "cum_verify_us,seq_cum_verify_us,cum_e2e_us\n"
        )
        for item in sizes:
            handle.write(
                f"{item['sample']},{item['sequence']},{item['position']},"
                f"{item['db_bytes']},{item['db_dir_bytes']},"
                f"{item['wal_bytes']},{item['wal_peak_bytes']},{item['wal_closes']},"
                f"{item['cum_verify_us']:.3f},{item['seq_cum_verify_us']:.3f},"
                f"{item['cum_e2e_us']:.3f}\n"
            )

    grouped: dict[str, list[float]] = {}
    for row in rows:
        grouped.setdefault(row["metric"], []).append(float(row["value_us"]))
    summary = {
        "run_id": run_id,
        "k": k,
        "run_index": run_index,
        "samples": {metric: len(values) for metric, values in grouped.items()},
        "metrics": {metric: statistics.summarize(values) for metric, values in grouped.items()},
        "cumulative": {
            "verify_us_total": round(cumulative_verify, 3),
            "e2e_us_total": round(cumulative_e2e, 3),
            "verify_slope_us_per_call": round(slope_per_sample([s["cum_verify_us"] for s in sizes]), 3),
            "e2e_slope_us_per_call": round(slope_per_sample([s["cum_e2e_us"] for s in sizes]), 3),
        },
        "database": {
            "db_bytes_first": sizes[0]["db_bytes"],
            "db_bytes_last": sizes[-1]["db_bytes"],
            "db_dir_bytes_first": sizes[0]["db_dir_bytes"],
            "db_dir_bytes_last": sizes[-1]["db_dir_bytes"],
            "wal_bytes_first": sizes[0]["wal_bytes"],
            "wal_bytes_last": sizes[-1]["wal_bytes"],
            "wal_peak_bytes_max": max(item["wal_peak_bytes"] for item in sizes),
            "wal_closes_mean": round(
                sum(item["wal_closes"] for item in sizes) / len(sizes), 3
            ),
        },
        "sequence": {
            "length": k,
            "count": len(sequence_verify),
            "verify_us_per_sequence_mean": round(sum(sequence_verify) / len(sequence_verify), 3)
            if sequence_verify
            else 0.0,
            "verify_us_per_sequence_first": round(sequence_verify[0], 3) if sequence_verify else 0.0,
            "verify_us_per_sequence_last": round(sequence_verify[-1], 3) if sequence_verify else 0.0,
        },
        "checks": {"accepted_calls": len(grouped["T_e2e_inc"]), "quota": quota, "cost": cost},
    }
    (run_dir / "summary.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n"
    )

    env = collect_environment.collect(REPO_ROOT)
    collect_environment.write_yaml(run_dir / "env.yaml", env)
    write_manifest(
        run_dir,
        {
            "experiment": "E3_RUNTIME",
            "protocol": "reports/P5_A_PERFORMANCE_PROTOCOL.md",
            "k": k,
            "run_index": run_index,
            "measured": {"successful_calls": samples, "warmup": warmup},
            "harness_source_sha256": harness_source_hashes(),
            "verification_key_sha256": sha256_file(vk_path),
            "batch_manifest_sha256": sha256_file(artifacts / "manifest.json"),
            "deviations": [
                "Runtime never executes Groth16 prove; proofs are pre-generated by e2_batch.",
                "T_verify_cli includes process start and JSON IPC (E6 mode A) and is a sub-phase of T_e2e_inc.",
                "T_verify_cli is measured by a wrapper around the injected verifier; no production code is modified.",
                "wal_peak_bytes uses a harness-level sqlite3.connect factory that stats the WAL immediately before the connection close checkpoint; the patch lives only in the harness process and no production source is modified.",
                "wal_closes counts those close probes per call (expected: one per store connection).",
                "Database sizes are sampled after each completed call: the executions store, the whole db directory, and the executions WAL file.",
                "The store opens one SQLite connection per operation, so the WAL file is checkpointed and removed before invoke returns; post-call wal_bytes is therefore 0 and wal_peak_bytes is the WAL size observed by a harness-level connection close probe immediately before the checkpoint.",
                "Consecutive-call sequences of length k are derived from the sample index; the cumulative verify cost is reset at each sequence boundary.",
                "The test setup is a CSPRNG one-shot setup, not a production trusted setup.",
            ],
        },
    )
    write_sha256sums(run_dir)
    return run_dir


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--k", type=int, default=1)
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--samples", type=int, default=100)
    parser.add_argument("--warmup", type=int, default=5)
    args = parser.parse_args()
    for run_index in range(1, args.runs + 1):
        offset = (args.k * 10 + run_index) * 1000
        print(run_one(args.k, run_index, args.samples, args.warmup, offset))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
