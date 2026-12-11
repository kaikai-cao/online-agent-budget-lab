"""Experiment-side support for P5-B-E5 storage-path evaluation.

E5 never modifies production code. NullExecutionStore is a harness subclass
used only by arm A0: it satisfies ``P252ToolRuntime``'s isinstance check but
keeps reservation state in memory and never creates ``executions.db``. A1's
TimingExecutionStore wraps only the complete ``super()`` calls so the recorded
``T_reserve_excl`` / ``T_complete_excl`` are exclusive leaf timings.
"""

from __future__ import annotations

import hashlib
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
for _path in (REPO / "src", REPO / "tests"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from online_budget.p252_execution_store import P252ExecutionStore

E5_ARMS = ("A0", "A1", "A2")
E5_ARM_ORDER = {
    1: ("A0", "A1", "A2"),
    2: ("A1", "A2", "A0"),
    3: ("A2", "A0", "A1"),
}
E5_MATCHED_RUNS = 3
E5_WARMUP = 5
E5_SAMPLES = 100
E5_TOTAL_CALLS_PER_ARM = E5_WARMUP + E5_SAMPLES
E5_QUOTA = 1000
E5_COST = 9
E5_BATCH_COUNT = E5_TOTAL_CALLS_PER_ARM
E5_TAG_OFFSETS = {1: 100_000, 2: 200_000, 3: 300_000}
E5_PERSISTENCE_SPIKE = 20_000.0

E5_COLUMNS = [
    "run_index",
    "arm",
    "arm_order_position",
    "phase",
    "sample",
    "operation_id",
    "category",
    "accepted",
    "elapsed_us",
    "verify_us",
    "reserve_us",
    "complete_us",
    "start_epoch_ns",
    "end_epoch_ns",
    "error_code",
    "error_message",
]


def derive_key(label: str) -> Ed25519PrivateKey:
    """Deterministic throwaway Ed25519 key for reproducible E5 runs."""
    seed = hashlib.sha256(f"p5-b-e5/{label}".encode("utf-8")).digest()
    return Ed25519PrivateKey.from_private_bytes(seed)


class NullExecutionStore(P252ExecutionStore):
    """In-memory no-op store for the A0 lower-bound arm.

    The subclass relationship is required by ``P252ToolRuntime.__init__``.
    No parent initializer runs; therefore no SQLite connection, schema,
    ``executions.db`` or ExecutionStore WAL is created. The store still
    enforces in-memory operation/nullifier uniqueness and budget accounting so
    a bug in the harness cannot silently turn A0 into a different workload.
    """

    def __init__(self) -> None:
        self.operation_ids: set[str] = set()
        self.nullifiers: set[int] = set()
        self.budget: dict[int, tuple[int, int]] = {}
        self.reserve_calls = 0
        self.complete_calls = 0

    def reserve(self, *, operation_id: str, nullifier: int, cost: int, quota: int, **kwargs) -> None:
        self.reserve_calls += 1
        if operation_id in self.operation_ids:
            raise ValueError("REPLAY_DETECTED: operation_id already reserved")
        if nullifier in self.nullifiers:
            raise ValueError("REPLAY_DETECTED: nullifier already consumed")
        if cost > quota:
            raise ValueError("BUDGET_EXCEEDED: invocation cost exceeds quota")
        delegation_commit = int(kwargs["delegation_commit"])
        recorded = self.budget.get(delegation_commit)
        if recorded is None:
            self.budget[delegation_commit] = (quota, cost)
        else:
            recorded_quota, consumed = recorded
            if recorded_quota != quota:
                raise ValueError("BUDGET_STATE_CONFLICT: quota mismatch")
            if consumed + cost > quota:
                raise ValueError("BUDGET_EXCEEDED: delegation budget exhausted")
            self.budget[delegation_commit] = (quota, consumed + cost)
        self.operation_ids.add(operation_id)
        self.nullifiers.add(int(nullifier))

    def complete(self, operation_id: str, *, final_state: str, failure_code: str | None = None) -> None:
        self.complete_calls += 1
        if operation_id not in self.operation_ids:
            raise ValueError("EXECUTION_STATE_CONFLICT: operation was not reserved")

    def counters(self) -> dict[str, int]:
        return {
            "reserve_calls": self.reserve_calls,
            "complete_calls": self.complete_calls,
            "reserved_operations": len(self.operation_ids),
            "budget_rows": len(self.budget),
        }


class TimingExecutionStore(P252ExecutionStore):
    """A1: real store with exclusive timing around each whole super call."""

    def __init__(self, path: Path | str) -> None:
        super().__init__(path)
        self.timings: dict[str, list[float]] = {"reserve_excl": [], "complete_excl": []}

    def reserve(self, *args, **kwargs):  # noqa: ANN002,ANN003
        start = time.perf_counter_ns()
        try:
            return super().reserve(*args, **kwargs)
        finally:
            elapsed_us = (time.perf_counter_ns() - start) / 1000.0
            self.timings["reserve_excl"].append(elapsed_us)

    def complete(self, *args, **kwargs):  # noqa: ANN002,ANN003
        start = time.perf_counter_ns()
        try:
            return super().complete(*args, **kwargs)
        finally:
            elapsed_us = (time.perf_counter_ns() - start) / 1000.0
            self.timings["complete_excl"].append(elapsed_us)


def verify_key(operation: dict, proof: bytes, public_inputs: tuple[int, ...]) -> None:
    """Fail closed if a generated batch is internally inconsistent."""
    hasher = hashlib.sha256(proof)
    if hasher.hexdigest() != operation["proof_sha256"]:
        raise RuntimeError(f"proof hash mismatch for index {operation['index']}")
    operation_id = f"{int(operation['operation_tag'], 16):032x}"
    if operation_id != operation["operation_id"]:
        raise RuntimeError(f"operation id mismatch for index {operation['index']}")
    if len(public_inputs) != 9:
        raise RuntimeError(f"unexpected public input count for index {operation['index']}")
