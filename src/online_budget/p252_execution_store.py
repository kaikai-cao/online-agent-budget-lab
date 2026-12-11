"""P3-B.2.1 persistent execution admission and replay guard.

Independent of the legacy ``executor.py`` / ``execution_store.py``. One row per
admitted operation binds ``operation_id`` and the Groth16 nullifier, so the same
authorization cannot be consumed twice in the same database.

This does not provide exactly-once external side effects: the handler runs
outside the SQLite transaction, and ``IN_PROGRESS`` is never released
automatically.
"""

from __future__ import annotations

import re
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

from .p252_commitments import P252Commitments

STATE_IN_PROGRESS = "IN_PROGRESS"
STATE_SUCCEEDED = "SUCCEEDED"
STATE_FAILED = "FAILED"
_STATES = (STATE_IN_PROGRESS, STATE_SUCCEEDED, STATE_FAILED)
_FINAL_STATES = (STATE_SUCCEEDED, STATE_FAILED)

# Fr elements do not fit SQLite's signed 64-bit INTEGER, so they are stored as
# canonical decimal strings.
_FIELD_MODULUS = P252Commitments().p
_OPERATION_ID = re.compile(r"[0-9a-f]{32}")
_PROOF_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_U64_MAX = (1 << 64) - 1

_SCHEMA = """
CREATE TABLE IF NOT EXISTS p252_executions (
    operation_id TEXT PRIMARY KEY,
    nullifier TEXT NOT NULL UNIQUE,
    tool_id INTEGER NOT NULL,
    schema_id INTEGER NOT NULL,
    invocation_commit TEXT NOT NULL,
    proof_digest TEXT NOT NULL,
    admitted_at INTEGER NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('IN_PROGRESS', 'SUCCEEDED', 'FAILED')),
    failure_code TEXT
);
CREATE TABLE IF NOT EXISTS p252_budget_state (
    delegation_commit TEXT PRIMARY KEY,
    quota INTEGER NOT NULL CHECK (quota >= 0),
    consumed INTEGER NOT NULL CHECK (consumed >= 0 AND consumed <= quota),
    updated_at INTEGER NOT NULL
)
"""

_COLUMNS = {
    "operation_id",
    "nullifier",
    "tool_id",
    "schema_id",
    "invocation_commit",
    "proof_digest",
    "admitted_at",
    "state",
    "failure_code",
}

_BUDGET_COLUMNS = {"delegation_commit", "quota", "consumed", "updated_at"}


class P252ExecutionStoreError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class P252ExecutionRecord:
    operation_id: str
    nullifier: str
    tool_id: int
    schema_id: int
    invocation_commit: str
    proof_digest: str
    admitted_at: int
    state: str
    failure_code: str | None


@dataclass(frozen=True)
class P252BudgetState:
    delegation_commit: str
    quota: int
    consumed: int
    updated_at: int


def _invalid(message: str) -> P252ExecutionStoreError:
    return P252ExecutionStoreError("INVALID_FIELD", message)


def _check_operation_id(value: object) -> str:
    if not isinstance(value, str) or not _OPERATION_ID.fullmatch(value):
        raise _invalid("operation_id must be 32 lowercase hex characters")
    return value


def _check_field_element(value: object, name: str) -> int:
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not 0 <= value < _FIELD_MODULUS
    ):
        raise _invalid(f"{name} must be a canonical field element")
    return value


def _check_u64(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= _U64_MAX:
        raise _invalid(f"{name} must be an unsigned 64-bit integer")
    return value


# SQLite INTEGER is signed 64-bit; budget counters are stored in that range.
_I64_MAX = (1 << 63) - 1


def _check_budget_amount(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= _I64_MAX:
        raise _invalid(f"{name} must be a non-negative 64-bit integer")
    return value


def _check_proof_digest(value: object) -> str:
    if not isinstance(value, str) or not _PROOF_DIGEST.fullmatch(value):
        raise _invalid("proof_digest must be 'sha256:' followed by 64 lowercase hex characters")
    return value


class P252ExecutionStore:
    """SQLite-backed reservation of ``operation_id`` and nullifier."""

    def __init__(self, database_path: str | Path) -> None:
        self._path = str(database_path)
        try:
            with self._connection() as connection:
                connection.execute("PRAGMA journal_mode=WAL")
                connection.executescript(_SCHEMA)
                columns = {
                    row[1]
                    for row in connection.execute("PRAGMA table_info(p252_executions)")
                }
                missing = _COLUMNS - columns
                if missing:
                    raise P252ExecutionStoreError(
                        "EXECUTION_STATE_FAILURE",
                        f"p252_executions is missing columns: {sorted(missing)}",
                    )
                budget_columns = {
                    row[1]
                    for row in connection.execute("PRAGMA table_info(p252_budget_state)")
                }
                missing_budget = _BUDGET_COLUMNS - budget_columns
                if missing_budget:
                    raise P252ExecutionStoreError(
                        "EXECUTION_STATE_FAILURE",
                        f"p252_budget_state is missing columns: {sorted(missing_budget)}",
                    )
        except sqlite3.Error as exc:
            raise P252ExecutionStoreError(
                "EXECUTION_STATE_FAILURE", f"cannot initialise execution store: {exc}"
            ) from exc

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self._path, timeout=5.0, isolation_level=None)
        try:
            connection.execute("PRAGMA busy_timeout=5000")
            yield connection
        finally:
            connection.close()

    @staticmethod
    def _rollback(connection: sqlite3.Connection) -> None:
        try:
            connection.execute("ROLLBACK")
        except sqlite3.Error:
            pass

    def reserve(
        self,
        *,
        operation_id: str,
        nullifier: int,
        tool_id: int,
        schema_id: int,
        invocation_commit: int,
        proof_digest: str,
        admitted_at: int,
        delegation_commit: int,
        cost: int,
        quota: int,
    ) -> None:
        """Atomically claim the operation, nullifier and delegation budget.

        The replay checks, the execution insert and the budget update share one
        ``BEGIN IMMEDIATE`` transaction, so a rejected request never leaves a
        consumed budget or an execution row behind.
        """
        operation_id = _check_operation_id(operation_id)
        nullifier_text = str(_check_field_element(nullifier, "nullifier"))
        tool_id = _check_u64(tool_id, "tool_id")
        schema_id = _check_u64(schema_id, "schema_id")
        invocation_commit_text = str(
            _check_field_element(invocation_commit, "invocation_commit")
        )
        proof_digest = _check_proof_digest(proof_digest)
        admitted_at = _check_u64(admitted_at, "admitted_at")
        delegation_commit_text = str(
            _check_field_element(delegation_commit, "delegation_commit")
        )
        cost_value = _check_budget_amount(cost, "cost")
        quota_value = _check_budget_amount(quota, "quota")
        if cost_value > quota_value:
            raise P252ExecutionStoreError(
                "BUDGET_EXCEEDED", "invocation cost exceeds the delegation quota"
            )

        with self._connection() as connection:
            try:
                # Duplicate detection and insertion share one write transaction.
                connection.execute("BEGIN IMMEDIATE")
            except sqlite3.Error as exc:
                raise P252ExecutionStoreError(
                    "EXECUTION_STATE_FAILURE", f"cannot start transaction: {exc}"
                ) from exc
            try:
                if connection.execute(
                    "SELECT 1 FROM p252_executions WHERE operation_id=?",
                    (operation_id,),
                ).fetchone():
                    raise P252ExecutionStoreError(
                        "REPLAY_DETECTED", "operation_id has already been reserved"
                    )
                if connection.execute(
                    "SELECT 1 FROM p252_executions WHERE nullifier=?",
                    (nullifier_text,),
                ).fetchone():
                    raise P252ExecutionStoreError(
                        "REPLAY_DETECTED", "nullifier has already been consumed"
                    )
                # Budget is consumed at admission time and never refunded; the
                # same delegation_commit must always carry the same quota.
                budget = connection.execute(
                    "SELECT quota, consumed FROM p252_budget_state "
                    "WHERE delegation_commit=?",
                    (delegation_commit_text,),
                ).fetchone()
                if budget is None:
                    connection.execute(
                        "INSERT INTO p252_budget_state "
                        "(delegation_commit, quota, consumed, updated_at) "
                        "VALUES (?, ?, ?, ?)",
                        (delegation_commit_text, quota_value, cost_value, admitted_at),
                    )
                else:
                    recorded_quota, consumed = int(budget[0]), int(budget[1])
                    if recorded_quota != quota_value:
                        raise P252ExecutionStoreError(
                            "BUDGET_STATE_CONFLICT",
                            "delegation quota differs from the recorded quota",
                        )
                    if consumed + cost_value > quota_value:
                        raise P252ExecutionStoreError(
                            "BUDGET_EXCEEDED", "delegation budget is exhausted"
                        )
                    connection.execute(
                        "UPDATE p252_budget_state SET consumed=consumed+?, updated_at=? "
                        "WHERE delegation_commit=?",
                        (cost_value, admitted_at, delegation_commit_text),
                    )
                connection.execute(
                    "INSERT INTO p252_executions ("
                    "operation_id, nullifier, tool_id, schema_id, invocation_commit, "
                    "proof_digest, admitted_at, state, failure_code"
                    ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)",
                    (
                        operation_id,
                        nullifier_text,
                        tool_id,
                        schema_id,
                        invocation_commit_text,
                        proof_digest,
                        admitted_at,
                        STATE_IN_PROGRESS,
                    ),
                )
                connection.execute("COMMIT")
            except P252ExecutionStoreError:
                self._rollback(connection)
                raise
            except sqlite3.IntegrityError as exc:
                self._rollback(connection)
                raise P252ExecutionStoreError(
                    "REPLAY_DETECTED", "operation_id or nullifier already reserved"
                ) from exc
            except sqlite3.Error as exc:
                self._rollback(connection)
                raise P252ExecutionStoreError(
                    "EXECUTION_STATE_FAILURE", f"reserve failed: {exc}"
                ) from exc

    def complete(
        self,
        operation_id: str,
        *,
        final_state: str,
        failure_code: str | None = None,
    ) -> None:
        """Move an ``IN_PROGRESS`` execution to a terminal state exactly once."""
        operation_id = _check_operation_id(operation_id)
        if final_state not in _FINAL_STATES:
            raise P252ExecutionStoreError(
                "EXECUTION_STATE_CONFLICT",
                f"final_state must be one of {list(_FINAL_STATES)}",
            )
        if final_state == STATE_SUCCEEDED and failure_code is not None:
            raise P252ExecutionStoreError(
                "EXECUTION_STATE_CONFLICT", "SUCCEEDED must not carry a failure_code"
            )

        with self._connection() as connection:
            try:
                connection.execute("BEGIN IMMEDIATE")
            except sqlite3.Error as exc:
                raise P252ExecutionStoreError(
                    "EXECUTION_STATE_FAILURE", f"cannot start transaction: {exc}"
                ) from exc
            try:
                row = connection.execute(
                    "SELECT state FROM p252_executions WHERE operation_id=?",
                    (operation_id,),
                ).fetchone()
                if row is None:
                    raise P252ExecutionStoreError(
                        "EXECUTION_STATE_CONFLICT", "operation has not been reserved"
                    )
                current = row[0]
                if current != STATE_IN_PROGRESS:
                    raise P252ExecutionStoreError(
                        "EXECUTION_STATE_CONFLICT",
                        f"execution already in state {current}",
                    )
                connection.execute(
                    "UPDATE p252_executions SET state=?, failure_code=? "
                    "WHERE operation_id=?",
                    (final_state, failure_code, operation_id),
                )
                connection.execute("COMMIT")
            except P252ExecutionStoreError:
                self._rollback(connection)
                raise
            except sqlite3.Error as exc:
                self._rollback(connection)
                raise P252ExecutionStoreError(
                    "EXECUTION_STATE_FAILURE", f"complete failed: {exc}"
                ) from exc

    def get_execution(self, operation_id: str) -> P252ExecutionRecord | None:
        operation_id = _check_operation_id(operation_id)
        with self._connection() as connection:
            row = connection.execute(
                "SELECT operation_id, nullifier, tool_id, schema_id, invocation_commit, "
                "proof_digest, admitted_at, state, failure_code "
                "FROM p252_executions WHERE operation_id=?",
                (operation_id,),
            ).fetchone()
        if row is None:
            return None
        return P252ExecutionRecord(*row)

    def get_budget_state(self, delegation_commit: int) -> P252BudgetState | None:
        delegation_commit_text = str(
            _check_field_element(delegation_commit, "delegation_commit")
        )
        with self._connection() as connection:
            row = connection.execute(
                "SELECT delegation_commit, quota, consumed, updated_at "
                "FROM p252_budget_state WHERE delegation_commit=?",
                (delegation_commit_text,),
            ).fetchone()
        if row is None:
            return None
        return P252BudgetState(*row)
