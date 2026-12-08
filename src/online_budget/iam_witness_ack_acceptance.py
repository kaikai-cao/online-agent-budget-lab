"""Stateful WITNESS_ACK acceptance (I1.1-C-IMPL-001).

This module implements the frozen I1.1-C Stateful Acceptance design:

* consumes only ``WitnessAckValidationResult`` produced by the stateless
  nine-step verifier (``iam_pipeline.verify_witness_ack_candidate``);
* persists an ACK acceptance record and the per-witness counter in one
  SQLite transaction (``BEGIN IMMEDIATE``);
* classifies duplicates, counter conflicts and rollbacks;
* never re-implements or bypasses the stateless verification chain.

The module deliberately does not import CCJ / Receipt / COMMIT modules: all
cryptographic and semantic facts arrive as already-verified candidate fields.
It does not perform network or journal side effects inside the transaction.

Counter encoding: SQLite INTEGER cannot represent unsigned 64-bit values, so
``witness_counter``, ``target_ack_sequence`` and ``anchor_commit_sequence`` are
stored as 8-byte big-endian BLOBs and compared via ``int.from_bytes`` exactly.
"""

from __future__ import annotations

import hashlib
import sqlite3
import time
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any

from online_budget.iam_pipeline import (
    VerifiedWitnessAckCandidate,
    WitnessAckValidationResult,
    WitnessAckValidationStatus,
)

MAX_WITNESS_COUNTER = (1 << 64) - 1
_ACK_DIGEST_LEN = 32
_COUNTER_LEN = 8

_COUNTER_STATE_ACTIVE = "ACTIVE"
_COUNTER_STATE_EXHAUSTED = "EXHAUSTED"


class WitnessAckAcceptanceStatus(str, Enum):
    """Final stateful acceptance outcome (never a protocol authorization)."""

    ACCEPTED = "ACCEPTED"
    EXACT_DUPLICATE = "EXACT_DUPLICATE"
    REJECTED = "REJECTED"
    CONFLICT = "CONFLICT"
    UNKNOWN = "UNKNOWN"
    STORAGE_FAILURE = "STORAGE_FAILURE"


class WitnessAckRejectionReason(str, Enum):
    """Machine-readable reason attached to non-accepted outcomes."""

    VALIDATION_GATE_FAILED = "VALIDATION_GATE_FAILED"
    TARGET_SEQUENCE_MISMATCH = "TARGET_SEQUENCE_MISMATCH"
    IDENTITY_BINDING_MISMATCH = "IDENTITY_BINDING_MISMATCH"
    COUNTER_OUT_OF_RANGE = "COUNTER_OUT_OF_RANGE"
    COUNTER_ROLLBACK = "COUNTER_ROLLBACK"
    COUNTER_EXHAUSTED = "COUNTER_EXHAUSTED"
    COUNTER_CONFLICT = "COUNTER_CONFLICT"
    ACK_REPLAY_CONFLICT = "ACK_REPLAY_CONFLICT"
    TRUST_ROOT_SNAPSHOT_DIGEST_UNAVAILABLE = (
        "TRUST_ROOT_SNAPSHOT_DIGEST_UNAVAILABLE"
    )
    STORAGE_UNCERTAIN = "STORAGE_UNCERTAIN"


@dataclass(frozen=True)
class WitnessCounterState:
    """Persisted per-witness counter row (read-only projection)."""

    witness_id: str
    last_counter: int
    last_ack_digest: bytes
    state: str
    last_acceptance_at: int


@dataclass(frozen=True)
class WitnessAckAcceptanceRecord:
    """Persisted acceptance record for exactly one accepted ACK."""

    ack_record_digest: bytes
    witness_id: str
    witness_counter: int
    target_ack_sequence: int
    receipt_digest: bytes
    receipt_bytes: bytes
    witness_key_id: str
    trust_root_snapshot_digest: bytes
    commit_record_digest: bytes
    anchor_commit_sequence: int
    counter_gap: int
    accepted_at: int


@dataclass(frozen=True)
class WitnessAckAcceptanceResult:
    """Immutable stateful acceptance result.

    ``acceptance`` is populated only for ``ACCEPTED`` / ``EXACT_DUPLICATE``;
    every other status is a fail-closed refusal to record an acceptance.
    """

    status: WitnessAckAcceptanceStatus
    reason: WitnessAckRejectionReason | None
    detail: str | None
    counter_state: WitnessCounterState | None
    acceptance: WitnessAckAcceptanceRecord | None
    retryable: bool


# --- canonical encodings -------------------------------------------------------


def encode_u64(value: int) -> bytes:
    """Encode a protocol counter/sequence as exact 8-byte big-endian bytes."""

    if type(value) is not int or value < 0 or value > MAX_WITNESS_COUNTER:
        raise ValueError(f"value must be an unsigned u64 int; got {value!r}")
    return value.to_bytes(_COUNTER_LEN, "big")


def decode_u64(value: bytes) -> int:
    """Decode exact 8-byte big-endian bytes into an int (no truncation)."""

    if type(value) is not bytes or len(value) != _COUNTER_LEN:
        raise ValueError("value must be exact 8-byte bytes")
    return int.from_bytes(value, "big")


def compute_ack_record_digest(
    canonical_witness_id: str,
    witness_counter: int,
    target_ack_sequence: int,
    receipt_bytes: bytes,
) -> bytes:
    """Frozen I1.1-C §3.4 ``ack_record_digest`` (storage-layer identifier)."""

    if type(canonical_witness_id) is not str or not canonical_witness_id:
        raise ValueError("canonical_witness_id must be a non-empty str")
    if type(receipt_bytes) is not bytes:
        raise ValueError("receipt_bytes must be exact bytes")
    material = b"".join(
        (
            canonical_witness_id.encode("utf-8"),
            b"\x00",
            encode_u64(witness_counter),
            b"\x00",
            encode_u64(target_ack_sequence),
            b"\x00",
            hashlib.sha256(receipt_bytes).digest(),
        )
    )
    return hashlib.sha256(material).digest()


def _trust_root_snapshot_digest(snapshot: Any) -> bytes:
    """Read the verifier-produced ``trust_root_digest`` from a snapshot.

    ``VerifiedTrustRootSnapshot`` has no first-class digest field, but its
    embedded ``verification.trust_root`` is the verifier's own evidence and
    carries ``trust_root_digest`` (domain-separated raw32).  That value is the
    only trusted digest source; it is never derived locally and never accepted
    from callers.  Missing/unusable evidence fails closed (UNKNOWN).
    """

    try:
        digest = snapshot.verification.trust_root.trust_root_digest
    except AttributeError as exc:
        raise ValueError(
            "verified trust root snapshot carries no trust_root_digest"
        ) from exc
    if type(digest) is not bytes or len(digest) != _ACK_DIGEST_LEN:
        raise ValueError("trust_root_digest must be exact 32-byte bytes")
    return digest


# --- internal gate context -----------------------------------------------------


@dataclass(frozen=True)
class _AcceptanceContext:
    witness_id: str
    counter: int
    target_ack_sequence: int
    receipt_bytes: bytes
    receipt_digest: bytes
    witness_key_id: str
    trust_root_snapshot_digest: bytes
    commit_record_digest: bytes
    anchor_commit_sequence: int
    ack_record_digest: bytes


class _RowCountError(RuntimeError):
    """Raised when an INSERT/UPDATE did not affect exactly one row."""


_SCHEMA_STATEMENTS = (
    """
    CREATE TABLE IF NOT EXISTS witness_counters (
        witness_id TEXT PRIMARY KEY,
        last_counter BLOB NOT NULL CHECK(length(last_counter) = 8),
        last_ack_digest BLOB NOT NULL CHECK(length(last_ack_digest) = 32),
        state TEXT NOT NULL CHECK(state IN ('ACTIVE', 'EXHAUSTED')),
        last_acceptance_at INTEGER NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS witness_ack_acceptances (
        ack_record_digest BLOB PRIMARY KEY
            CHECK(length(ack_record_digest) = 32),
        witness_id TEXT NOT NULL,
        witness_counter BLOB NOT NULL
            CHECK(length(witness_counter) = 8),
        target_ack_sequence BLOB NOT NULL
            CHECK(length(target_ack_sequence) = 8),
        receipt_digest BLOB NOT NULL
            CHECK(length(receipt_digest) = 32),
        receipt_bytes BLOB NOT NULL,
        witness_key_id TEXT NOT NULL,
        trust_root_snapshot_digest BLOB NOT NULL,
        commit_record_digest BLOB NOT NULL
            CHECK(length(commit_record_digest) = 32),
        anchor_commit_sequence BLOB NOT NULL
            CHECK(length(anchor_commit_sequence) = 8),
        counter_gap BLOB NOT NULL CHECK(length(counter_gap) = 8),
        accepted_at INTEGER NOT NULL,
        UNIQUE(witness_id, witness_counter)
    )
    """,
)

_INSERT_ACCEPTANCE = """
INSERT INTO witness_ack_acceptances (
    ack_record_digest, witness_id, witness_counter, target_ack_sequence,
    receipt_digest, receipt_bytes, witness_key_id, trust_root_snapshot_digest,
    commit_record_digest, anchor_commit_sequence, counter_gap, accepted_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
"""

_INSERT_COUNTER = """
INSERT INTO witness_counters (
    witness_id, last_counter, last_ack_digest, state, last_acceptance_at
) VALUES (?, ?, ?, ?, ?)
"""

_UPDATE_COUNTER = """
UPDATE witness_counters
   SET last_counter = ?, last_ack_digest = ?, state = ?, last_acceptance_at = ?
 WHERE witness_id = ? AND last_counter = ?
"""

_SELECT_COUNTER = """
SELECT last_counter, last_ack_digest, state, last_acceptance_at
  FROM witness_counters WHERE witness_id = ?
"""

_SELECT_BY_DIGEST = """
SELECT ack_record_digest, witness_id, witness_counter, target_ack_sequence,
       receipt_digest, receipt_bytes, witness_key_id, trust_root_snapshot_digest,
       commit_record_digest, anchor_commit_sequence, counter_gap, accepted_at
  FROM witness_ack_acceptances WHERE ack_record_digest = ?
"""

_SELECT_BY_WITNESS_COUNTER = """
SELECT ack_record_digest, witness_id, witness_counter, target_ack_sequence,
       receipt_digest, receipt_bytes, witness_key_id, trust_root_snapshot_digest,
       commit_record_digest, anchor_commit_sequence, counter_gap, accepted_at
  FROM witness_ack_acceptances WHERE witness_id = ? AND witness_counter = ?
"""


def _result(
    status: WitnessAckAcceptanceStatus,
    *,
    reason: WitnessAckRejectionReason | None = None,
    detail: str | None = None,
    counter_state: WitnessCounterState | None = None,
    acceptance: WitnessAckAcceptanceRecord | None = None,
    retryable: bool = False,
) -> WitnessAckAcceptanceResult:
    return WitnessAckAcceptanceResult(
        status=status,
        reason=reason,
        detail=detail,
        counter_state=counter_state,
        acceptance=acceptance,
        retryable=retryable,
    )


class WitnessAckAcceptanceStore:
    """SQLite-backed stateful acceptance store for validated WITNESS_ACKs."""

    def __init__(self, db_path: str | Path) -> None:
        self._db_path = str(db_path)
        self._initialize_schema()

    # --- public API ------------------------------------------------------------

    def accept(
        self,
        validation_result: WitnessAckValidationResult,
    ) -> WitnessAckAcceptanceResult:
        """Apply the stateful acceptance rules to a verified ACK candidate."""

        if type(validation_result) is not WitnessAckValidationResult:
            raise TypeError(
                "validation_result must be a WitnessAckValidationResult; "
                f"got {type(validation_result).__name__}"
            )

        gated = self._gate(validation_result)
        if isinstance(gated, WitnessAckAcceptanceResult):
            return gated

        last_error: sqlite3.Error | None = None
        for attempt in range(2):
            try:
                return self._accept_once(gated)
            except sqlite3.IntegrityError as exc:
                # A concurrent writer won the race; re-read authoritative rows
                # and re-classify instead of parsing driver error text.
                last_error = exc
                if attempt == 0:
                    continue
            except sqlite3.Error as exc:
                return _result(
                    WitnessAckAcceptanceStatus.STORAGE_FAILURE,
                    reason=WitnessAckRejectionReason.STORAGE_UNCERTAIN,
                    detail=f"{type(exc).__name__}: {exc}",
                    retryable=True,
                )
        return _result(
            WitnessAckAcceptanceStatus.STORAGE_FAILURE,
            reason=WitnessAckRejectionReason.STORAGE_UNCERTAIN,
            detail=f"persistent uniqueness conflict: {last_error}",
            retryable=True,
        )

    def get_counter(self, canonical_witness_id: str) -> WitnessCounterState | None:
        """Read the persisted counter row for a canonical witness identity."""

        if type(canonical_witness_id) is not str or not canonical_witness_id:
            raise ValueError("canonical_witness_id must be a non-empty str")
        conn = self._connect()
        try:
            row = conn.execute(_SELECT_COUNTER, (canonical_witness_id,)).fetchone()
        finally:
            conn.close()
        if row is None:
            return None
        return WitnessCounterState(
            witness_id=canonical_witness_id,
            last_counter=decode_u64(row[0]),
            last_ack_digest=bytes(row[1]),
            state=str(row[2]),
            last_acceptance_at=int(row[3]),
        )

    def get_acceptance(
        self, ack_record_digest: bytes
    ) -> WitnessAckAcceptanceRecord | None:
        """Read an acceptance record by its storage digest."""

        if type(ack_record_digest) is not bytes or len(ack_record_digest) != _ACK_DIGEST_LEN:
            raise ValueError("ack_record_digest must be exact 32-byte bytes")
        conn = self._connect()
        try:
            row = conn.execute(_SELECT_BY_DIGEST, (ack_record_digest,)).fetchone()
        finally:
            conn.close()
        return None if row is None else _record_from_row(row)

    # --- gate ------------------------------------------------------------------

    def _gate(
        self, validation_result: WitnessAckValidationResult
    ) -> _AcceptanceContext | WitnessAckAcceptanceResult:
        if validation_result.status is not WitnessAckValidationStatus.VALID:
            return _result(
                WitnessAckAcceptanceStatus.REJECTED,
                reason=WitnessAckRejectionReason.VALIDATION_GATE_FAILED,
                detail=f"stateless status is {validation_result.status.value}",
            )
        candidate = validation_result.candidate
        if candidate is None or type(candidate) is not VerifiedWitnessAckCandidate:
            return _result(
                WitnessAckAcceptanceStatus.REJECTED,
                reason=WitnessAckRejectionReason.VALIDATION_GATE_FAILED,
                detail="VALID result carries no VerifiedWitnessAckCandidate",
            )
        if candidate.target_ack_sequence != validation_result.target_ack_sequence:
            return _result(
                WitnessAckAcceptanceStatus.REJECTED,
                reason=WitnessAckRejectionReason.TARGET_SEQUENCE_MISMATCH,
                detail="candidate target does not match validation target",
            )

        try:
            receipt = candidate.envelope.receipt
            resolution = candidate.receipt_evidence.resolution
            receipt_bytes = candidate.envelope.receipt_bytes
            anchor = candidate.anchor_selection.anchor
            witness_id = resolution.witness_id
            receipt_witness_id = receipt.witness_id
            receipt_key_id = receipt.witness_key_id
            resolution_key_id = resolution.witness_key_id
            counter = receipt.witness_counter
            target = candidate.target_ack_sequence
            commit_digest = bytes(receipt.commit_record_digest)
            anchor_sequence = int(anchor.commit_sequence)
        except (AttributeError, TypeError, ValueError) as exc:
            return _result(
                WitnessAckAcceptanceStatus.REJECTED,
                reason=WitnessAckRejectionReason.VALIDATION_GATE_FAILED,
                detail=f"candidate evidence is incomplete: {type(exc).__name__}",
            )

        try:
            trust_digest = _trust_root_snapshot_digest(
                validation_result.trust_root_snapshot
            )
        except ValueError:
            return _result(
                WitnessAckAcceptanceStatus.UNKNOWN,
                reason=(
                    WitnessAckRejectionReason.TRUST_ROOT_SNAPSHOT_DIGEST_UNAVAILABLE
                ),
                detail="verified trust root snapshot is missing or unusable",
                retryable=True,
            )

        if type(receipt_bytes) is not bytes:
            return _result(
                WitnessAckAcceptanceStatus.REJECTED,
                reason=WitnessAckRejectionReason.VALIDATION_GATE_FAILED,
                detail="receipt_bytes must be exact bytes",
            )
        if (
            type(witness_id) is not str
            or not witness_id
            or type(receipt_witness_id) is not str
            or witness_id != receipt_witness_id
            or type(resolution_key_id) is not str
            or type(receipt_key_id) is not str
            or resolution_key_id != receipt_key_id
        ):
            return _result(
                WitnessAckAcceptanceStatus.REJECTED,
                reason=WitnessAckRejectionReason.IDENTITY_BINDING_MISMATCH,
                detail="resolved witness identity does not match the receipt",
            )
        if type(counter) is not int or not (0 <= counter <= MAX_WITNESS_COUNTER):
            return _result(
                WitnessAckAcceptanceStatus.REJECTED,
                reason=WitnessAckRejectionReason.COUNTER_OUT_OF_RANGE,
                detail="witness_counter is outside u64",
            )
        if type(target) is not int or not (0 <= target <= MAX_WITNESS_COUNTER):
            return _result(
                WitnessAckAcceptanceStatus.REJECTED,
                reason=WitnessAckRejectionReason.COUNTER_OUT_OF_RANGE,
                detail="target_ack_sequence is outside u64",
            )
        if not (0 <= anchor_sequence <= MAX_WITNESS_COUNTER):
            return _result(
                WitnessAckAcceptanceStatus.REJECTED,
                reason=WitnessAckRejectionReason.VALIDATION_GATE_FAILED,
                detail="anchor_commit_sequence is outside u64",
            )
        if len(commit_digest) != _ACK_DIGEST_LEN or len(trust_digest) != _ACK_DIGEST_LEN:
            return _result(
                WitnessAckAcceptanceStatus.REJECTED,
                reason=WitnessAckRejectionReason.VALIDATION_GATE_FAILED,
                detail="digest evidence must be exactly 32 bytes",
            )

        receipt_digest = hashlib.sha256(receipt_bytes).digest()

        return _AcceptanceContext(
            witness_id=witness_id,
            counter=counter,
            target_ack_sequence=target,
            receipt_bytes=receipt_bytes,
            receipt_digest=receipt_digest,
            witness_key_id=resolution_key_id,
            trust_root_snapshot_digest=trust_digest,
            commit_record_digest=commit_digest,
            anchor_commit_sequence=anchor_sequence,
            ack_record_digest=compute_ack_record_digest(
                witness_id, counter, target, receipt_bytes
            ),
        )

    # --- transaction -----------------------------------------------------------

    @staticmethod
    def _commit(conn: sqlite3.Connection) -> None:
        """Single commit seam (kept private; used by fault-injection tests)."""

        conn.execute("COMMIT")

    def _accept_once(self, ctx: _AcceptanceContext) -> WitnessAckAcceptanceResult:
        conn = self._connect()
        committed = False
        try:
            conn.execute("BEGIN IMMEDIATE")
            counter_row = conn.execute(
                _SELECT_COUNTER, (ctx.witness_id,)
            ).fetchone()
            existing_row = conn.execute(
                _SELECT_BY_DIGEST, (ctx.ack_record_digest,)
            ).fetchone()

            if existing_row is not None:
                existing = _record_from_row(existing_row)
                if self._matches(existing, ctx):
                    self._commit(conn)
                    committed = True
                    return _result(
                        WitnessAckAcceptanceStatus.EXACT_DUPLICATE,
                        detail="identical ACK already accepted",
                        counter_state=(
                            None if counter_row is None else _counter_from_row(
                                ctx.witness_id, counter_row
                            )
                        ),
                        acceptance=existing,
                        retryable=True,
                    )
                conn.execute("ROLLBACK")
                return _result(
                    WitnessAckAcceptanceStatus.CONFLICT,
                    reason=WitnessAckRejectionReason.ACK_REPLAY_CONFLICT,
                    detail="ack_record_digest is bound to different ACK fields",
                )

            historical = self._read_historical(conn, ctx)

            if counter_row is None:
                if historical is not None:
                    if self._matches(historical, ctx):
                        self._commit(conn)
                        committed = True
                        return _result(
                            WitnessAckAcceptanceStatus.EXACT_DUPLICATE,
                            detail="identical ACK already accepted (counter row absent)",
                            acceptance=historical,
                            retryable=True,
                        )
                    conn.execute("ROLLBACK")
                    return _result(
                        WitnessAckAcceptanceStatus.CONFLICT,
                        reason=WitnessAckRejectionReason.COUNTER_CONFLICT,
                        detail="counter is already occupied by a different ACK",
                    )
                accepted_at = int(time.time())
                self._insert_acceptance(conn, ctx, 0, accepted_at)
                self._insert_counter(conn, ctx, accepted_at)
                self._commit(conn)
                committed = True
                return _result(
                    WitnessAckAcceptanceStatus.ACCEPTED,
                    counter_state=self._counter_after_accept(ctx, accepted_at),
                    acceptance=self._record_from_context(ctx, 0, accepted_at),
                )

            last_counter = decode_u64(counter_row[0])
            state = str(counter_row[2])
            current = _counter_from_row(ctx.witness_id, counter_row)

            if state == _COUNTER_STATE_EXHAUSTED:
                # Exact duplicates were already handled above; everything else
                # is refused before any rollback/equality classification.
                conn.execute("ROLLBACK")
                return _result(
                    WitnessAckAcceptanceStatus.REJECTED,
                    reason=WitnessAckRejectionReason.COUNTER_EXHAUSTED,
                    detail="witness counter space is exhausted",
                    counter_state=current,
                )

            # A historical entry for this exact counter decides duplicate vs
            # conflict, regardless of whether C equals or is below last_counter.
            if historical is not None:
                if self._matches(historical, ctx):
                    self._commit(conn)
                    committed = True
                    return _result(
                        WitnessAckAcceptanceStatus.EXACT_DUPLICATE,
                        detail="identical ACK already accepted",
                        counter_state=current,
                        acceptance=historical,
                        retryable=True,
                    )
                conn.execute("ROLLBACK")
                return _result(
                    WitnessAckAcceptanceStatus.CONFLICT,
                    reason=WitnessAckRejectionReason.COUNTER_CONFLICT,
                    detail="counter is already occupied by a different ACK",
                    counter_state=current,
                )

            if ctx.counter <= last_counter:
                conn.execute("ROLLBACK")
                return _result(
                    WitnessAckAcceptanceStatus.REJECTED,
                    reason=WitnessAckRejectionReason.COUNTER_ROLLBACK,
                    detail="counter is below the accepted monotonically increasing bound",
                    counter_state=current,
                )

            accepted_at = int(time.time())
            gap = ctx.counter - last_counter - 1
            self._insert_acceptance(conn, ctx, gap, accepted_at)
            self._update_counter(conn, ctx, counter_row[0], accepted_at)
            self._commit(conn)
            committed = True
            return _result(
                WitnessAckAcceptanceStatus.ACCEPTED,
                counter_state=self._counter_after_accept(ctx, accepted_at),
                acceptance=self._record_from_context(ctx, gap, accepted_at),
            )
        except sqlite3.Error:
            if not committed:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
            raise
        except _RowCountError as exc:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            return _result(
                WitnessAckAcceptanceStatus.STORAGE_FAILURE,
                reason=WitnessAckRejectionReason.STORAGE_UNCERTAIN,
                detail=str(exc),
                retryable=True,
            )
        finally:
            conn.close()

    def _insert_acceptance(
        self,
        conn: sqlite3.Connection,
        ctx: _AcceptanceContext,
        gap: int,
        accepted_at: int,
    ) -> None:
        cursor = conn.execute(
            _INSERT_ACCEPTANCE,
            (
                ctx.ack_record_digest,
                ctx.witness_id,
                encode_u64(ctx.counter),
                encode_u64(ctx.target_ack_sequence),
                ctx.receipt_digest,
                ctx.receipt_bytes,
                ctx.witness_key_id,
                ctx.trust_root_snapshot_digest,
                ctx.commit_record_digest,
                encode_u64(ctx.anchor_commit_sequence),
                encode_u64(gap),
                accepted_at,
            ),
        )
        if cursor.rowcount != 1:
            raise _RowCountError("acceptance INSERT did not affect exactly one row")

    @staticmethod
    def _read_historical(
        conn: sqlite3.Connection, ctx: _AcceptanceContext
    ) -> WitnessAckAcceptanceRecord | None:
        row = conn.execute(
            _SELECT_BY_WITNESS_COUNTER,
            (ctx.witness_id, encode_u64(ctx.counter)),
        ).fetchone()
        return None if row is None else _record_from_row(row)

    def _insert_counter(
        self, conn: sqlite3.Connection, ctx: _AcceptanceContext, accepted_at: int
    ) -> None:
        cursor = conn.execute(
            _INSERT_COUNTER,
            (
                ctx.witness_id,
                encode_u64(ctx.counter),
                ctx.ack_record_digest,
                self._state_for(ctx.counter),
                accepted_at,
            ),
        )
        if cursor.rowcount != 1:
            raise _RowCountError("counter INSERT did not affect exactly one row")

    def _update_counter(
        self,
        conn: sqlite3.Connection,
        ctx: _AcceptanceContext,
        observed_counter: bytes,
        accepted_at: int,
    ) -> None:
        cursor = conn.execute(
            _UPDATE_COUNTER,
            (
                encode_u64(ctx.counter),
                ctx.ack_record_digest,
                self._state_for(ctx.counter),
                accepted_at,
                ctx.witness_id,
                observed_counter,
            ),
        )
        if cursor.rowcount != 1:
            raise _RowCountError("counter UPDATE did not affect exactly one row")

    # --- helpers ---------------------------------------------------------------

    @staticmethod
    def _state_for(counter: int) -> str:
        return (
            _COUNTER_STATE_EXHAUSTED
            if counter == MAX_WITNESS_COUNTER
            else _COUNTER_STATE_ACTIVE
        )

    @staticmethod
    def _matches(record: WitnessAckAcceptanceRecord, ctx: _AcceptanceContext) -> bool:
        """Full persisted-binding comparison; digest equality is not enough."""

        return (
            record.ack_record_digest == ctx.ack_record_digest
            and record.witness_id == ctx.witness_id
            and record.witness_counter == ctx.counter
            and record.target_ack_sequence == ctx.target_ack_sequence
            and record.receipt_digest == ctx.receipt_digest
            and record.receipt_bytes == ctx.receipt_bytes
            and record.witness_key_id == ctx.witness_key_id
            and record.trust_root_snapshot_digest
            == ctx.trust_root_snapshot_digest
            and record.commit_record_digest == ctx.commit_record_digest
            and record.anchor_commit_sequence == ctx.anchor_commit_sequence
        )

    @staticmethod
    def _counter_after_accept(
        ctx: _AcceptanceContext, accepted_at: int
    ) -> WitnessCounterState:
        return WitnessCounterState(
            witness_id=ctx.witness_id,
            last_counter=ctx.counter,
            last_ack_digest=ctx.ack_record_digest,
            state=WitnessAckAcceptanceStore._state_for(ctx.counter),
            last_acceptance_at=accepted_at,
        )

    @staticmethod
    def _record_from_context(
        ctx: _AcceptanceContext, gap: int, accepted_at: int
    ) -> WitnessAckAcceptanceRecord:
        return WitnessAckAcceptanceRecord(
            ack_record_digest=ctx.ack_record_digest,
            witness_id=ctx.witness_id,
            witness_counter=ctx.counter,
            target_ack_sequence=ctx.target_ack_sequence,
            receipt_digest=ctx.receipt_digest,
            receipt_bytes=ctx.receipt_bytes,
            witness_key_id=ctx.witness_key_id,
            trust_root_snapshot_digest=ctx.trust_root_snapshot_digest,
            commit_record_digest=ctx.commit_record_digest,
            anchor_commit_sequence=ctx.anchor_commit_sequence,
            counter_gap=gap,
            accepted_at=accepted_at,
        )

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path, isolation_level=None, timeout=30.0)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("PRAGMA busy_timeout=30000")
        return conn

    def _initialize_schema(self) -> None:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            for statement in _SCHEMA_STATEMENTS:
                conn.execute(statement)
            conn.execute("COMMIT")
        except sqlite3.Error:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()


def _counter_from_row(witness_id: str, row: tuple[Any, ...]) -> WitnessCounterState:
    return WitnessCounterState(
        witness_id=witness_id,
        last_counter=decode_u64(row[0]),
        last_ack_digest=bytes(row[1]),
        state=str(row[2]),
        last_acceptance_at=int(row[3]),
    )


def _record_from_row(row: tuple[Any, ...]) -> WitnessAckAcceptanceRecord:
    return WitnessAckAcceptanceRecord(
        ack_record_digest=bytes(row[0]),
        witness_id=str(row[1]),
        witness_counter=decode_u64(row[2]),
        target_ack_sequence=decode_u64(row[3]),
        receipt_digest=bytes(row[4]),
        receipt_bytes=bytes(row[5]),
        witness_key_id=str(row[6]),
        trust_root_snapshot_digest=bytes(row[7]),
        commit_record_digest=bytes(row[8]),
        anchor_commit_sequence=decode_u64(row[9]),
        counter_gap=decode_u64(row[10]),
        accepted_at=int(row[11]),
    )


__all__ = [
    "MAX_WITNESS_COUNTER",
    "WitnessAckAcceptanceRecord",
    "WitnessAckAcceptanceResult",
    "WitnessAckAcceptanceStatus",
    "WitnessAckAcceptanceStore",
    "WitnessAckRejectionReason",
    "WitnessCounterState",
    "compute_ack_record_digest",
    "decode_u64",
    "encode_u64",
]
