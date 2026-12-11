"""Shared probes, timing wrappers and failure classification for E4.

The E4 harness measures multi-process concurrency against one shared
``executions.db`` per run. Everything here is experiment-side instrumentation:
no production module, circuit or schema is modified.
"""

from __future__ import annotations

import hashlib
import sqlite3
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
for _path in (REPO / "src", REPO / "tests"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from online_budget.p252_execution_store import P252ExecutionStore

E4_QUOTA = 1000
E4_COST = 5
E4_OPS_PER_PROCESS = 20
E4_CONCURRENCY = (1, 2, 4, 8)
E4_RUNS_PER_CONCURRENCY = 3

# P252ExecutionStore._connection sets PRAGMA busy_timeout=5000. An operation
# that spends that long waiting on a lock is reported as a timeout so that
# "waited until the store gave up" is never folded into a plain lock error.
E4_BUSY_TIMEOUT_MS = 5000
E4_TIMEOUT_US = E4_BUSY_TIMEOUT_MS * 1000

E4_CATEGORIES = (
    "success",
    "expected_reject",
    "unexpected_failure",
    "timeout",
    "sqlite_busy_lock",
)

# The main E4 runs are deliberately kept on the success path: no rejection
# scenario is provoked, so no request is pre-labelled as an expected rejection.
# Budget capacity is 1000 / 5 = 200 operations and the largest run performs 160.
E4_EXPECTED_REJECT_CODES: tuple[str, ...] = ()

E4_LOCK_MARKERS = (
    "database is locked",
    "database table is locked",
    "database is busy",
    "database schema is locked",
)

# Failures raised while probing the shared admission clock store, not the
# execution store under test. They are attributed separately in ``lock_domain``.
E4_CLOCK_CODES = frozenset({"CLOCK_STORE_CORRUPT", "CLOCK_READ_FAILED", "CLOCK_ROLLBACK"})

E4_COLUMNS = [
    "c",
    "run_id",
    "run_index",
    "process_index",
    "pid",
    "op_index",
    "op_slot",
    "operation_id",
    "category",
    "accepted",
    "elapsed_us",
    "start_epoch_ns",
    "end_epoch_ns",
    "verify_us",
    "reserve_us",
    "complete_us",
    "wal_peak_bytes",
    "lock_domain",
    "error_code",
    "error_message",
]


def derive_key(label: str) -> Ed25519PrivateKey:
    """Deterministic throwaway Ed25519 key so a run can be replayed exactly."""
    seed = hashlib.sha256(f"p5-b-e4/{label}".encode("utf-8")).digest()
    return Ed25519PrivateKey.from_private_bytes(seed)


class TimingStore(P252ExecutionStore):
    """Times the two store calls that open a write transaction."""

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
    try:
        return path.stat().st_size
    except OSError:
        return 0


class WalProbeConnection(sqlite3.Connection):
    """Stats ``-wal`` right before a connection close checkpoints it."""

    sinks: dict[str, list[int]] = {}

    def __init__(self, database, *args, **kwargs):  # noqa: ANN001,ANN002,ANN003
        self._probe_database = str(database)
        super().__init__(database, *args, **kwargs)

    def close(self) -> None:
        sink = WalProbeConnection.sinks.get(self._probe_database)
        if sink is not None:
            sink.append(file_size(Path(self._probe_database + "-wal")))
        super().close()


def install_wal_probe(executions: Path) -> tuple[list[int], callable]:
    """Install a process-local sqlite3 factory for one database path only."""
    sink: list[int] = []
    WalProbeConnection.sinks[str(executions)] = sink
    original_connect = sqlite3.connect

    def probed_connect(database, *args, **kwargs):  # noqa: ANN001,ANN002,ANN003
        if str(database) == str(executions):
            kwargs["factory"] = WalProbeConnection
        return original_connect(database, *args, **kwargs)

    sqlite3.connect = probed_connect

    def restore() -> None:
        sqlite3.connect = original_connect
        WalProbeConnection.sinks.pop(str(executions), None)

    return sink, restore


def _lock_domain(error_code: str, message: str) -> str:
    if error_code in E4_CLOCK_CODES or "clock state" in message:
        return "clock_store"
    if message.startswith(("reserve failed", "complete failed", "cannot start transaction")):
        return "executions"
    if message.startswith(("cannot initialise execution store", "execution store")):
        return "executions"
    return "unknown"


def classify_failure(error_code: str, message: str, elapsed_us: float) -> dict:
    """Map one failed operation onto exactly one E4 outcome category.

    Precedence: timeout (the store gave up after its busy_timeout) >
    sqlite_busy_lock (an observable SQLite lock/busy error) > expected_reject
    (only codes the plan pre-labels) > unexpected_failure.
    """
    lowered = message.lower()
    lock_error = any(marker in lowered for marker in E4_LOCK_MARKERS)
    if elapsed_us >= E4_TIMEOUT_US:
        category = "timeout"
    elif lock_error:
        category = "sqlite_busy_lock"
    elif error_code in E4_EXPECTED_REJECT_CODES:
        category = "expected_reject"
    else:
        category = "unexpected_failure"
    return {
        "category": category,
        "lock_domain": _lock_domain(error_code, lowered) if lock_error or error_code in E4_CLOCK_CODES else "",
        "error_code": error_code,
        "error_message": message,
    }


def category_counts(rows: list[dict]) -> dict:
    counts = {"total": len(rows)}
    for category in E4_CATEGORIES:
        counts[category] = sum(1 for row in rows if row["category"] == category)
    counts["lock_error_flagged"] = sum(1 for row in rows if row.get("lock_domain"))
    return counts
