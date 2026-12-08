"""Tests for the I1.1-C stateful WITNESS_ACK acceptance store.

All persistence tests use real temporary SQLite files (WAL + FULL sync); no
database mocking is used.  The stateless verifier is not re-exercised here:
acceptance consumes ``WitnessAckValidationResult`` objects carrying the frozen
candidate shape, exactly as produced by ``verify_witness_ack_candidate``.
"""

from __future__ import annotations

import hashlib
import shutil
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from online_budget.iam_pipeline import (
    VerifiedWitnessAckCandidate,
    WitnessAckValidationResult,
    WitnessAckValidationStatus,
)
from online_budget.iam_witness_ack_acceptance import (
    MAX_WITNESS_COUNTER,
    WitnessAckAcceptanceStatus,
    WitnessAckAcceptanceStore,
    WitnessAckRejectionReason,
    compute_ack_record_digest,
    decode_u64,
    encode_u64,
)
from online_budget import iam_witness_ack_acceptance as acceptance_module

DEFAULT_WITNESS_ID = "witness-1"
DEFAULT_KEY_ID = "key-1"
DEFAULT_COUNTER = 1001
DEFAULT_TARGET = 2
DEFAULT_COMMIT_DIGEST = b"\x11" * 32
DEFAULT_RECEIPT_BYTES = b"witness-receipt-v2-bytes"
DEFAULT_ANCHOR_SEQUENCE = 1
DEFAULT_SNAPSHOT_DIGEST = b"\x33" * 32


def make_result(
    *,
    status: WitnessAckValidationStatus = WitnessAckValidationStatus.VALID,
    with_candidate: bool = True,
    witness_id: str = DEFAULT_WITNESS_ID,
    resolution_witness_id: str | None = None,
    key_id: str = DEFAULT_KEY_ID,
    resolution_key_id: str | None = None,
    counter: int = DEFAULT_COUNTER,
    target: int = DEFAULT_TARGET,
    candidate_target: int | None = None,
    commit_digest: bytes = DEFAULT_COMMIT_DIGEST,
    receipt_bytes: bytes = DEFAULT_RECEIPT_BYTES,
    anchor_sequence: int = DEFAULT_ANCHOR_SEQUENCE,
    with_snapshot: bool = True,
    snapshot_digest: bytes = DEFAULT_SNAPSHOT_DIGEST,
    with_snapshot_digest: bool = True,
) -> WitnessAckValidationResult:
    receipt = SimpleNamespace(
        witness_id=witness_id,
        external_witness_id="ext-1",
        witness_key_id=key_id,
        witness_counter=counter,
        commit_record_digest=commit_digest,
    )
    envelope = SimpleNamespace(receipt_bytes=receipt_bytes, receipt=receipt)
    candidate = VerifiedWitnessAckCandidate(
        target_ack_sequence=(
            target if candidate_target is None else candidate_target
        ),
        envelope=envelope,
        receipt_evidence=SimpleNamespace(
            resolution=SimpleNamespace(
                witness_id=(
                    witness_id
                    if resolution_witness_id is None
                    else resolution_witness_id
                ),
                external_witness_id="ext-1",
                witness_key_id=(
                    key_id if resolution_key_id is None else resolution_key_id
                ),
                public_key=b"\x00" * 32,
            ),
            verification=None,
        ),
        anchor_selection=SimpleNamespace(
            anchor=SimpleNamespace(commit_sequence=anchor_sequence)
        ),
        receipt_binding=None,
    )
    snapshot = (
        SimpleNamespace(
            trust_root={
                "schema_version": 1,
                "witnesses": [
                    {
                        "witness_id": witness_id,
                        "external_witness_id": "ext-1",
                        "keys": [{"witness_key_id": key_id, "public_key": "00" * 32}],
                    }
                ],
            },
            verification=SimpleNamespace(
                trust_root=(
                    SimpleNamespace(trust_root_digest=snapshot_digest)
                    if with_snapshot_digest
                    else SimpleNamespace()
                )
            ),
            current_time=1000,
            current_epoch=7,
        )
        if with_snapshot
        else None
    )
    return WitnessAckValidationResult(
        status=status,
        target_ack_sequence=target,
        stages=(),
        candidate=candidate if (with_candidate and status is WitnessAckValidationStatus.VALID) else None,
        trust_root_snapshot=snapshot,
    )


def digest_for(result: WitnessAckValidationResult) -> bytes:
    candidate = result.candidate
    receipt = candidate.envelope.receipt
    return compute_ack_record_digest(
        receipt.witness_id,
        receipt.witness_counter,
        candidate.target_ack_sequence,
        candidate.envelope.receipt_bytes,
    )


class _StoreTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = Path(tempfile.mkdtemp(prefix="iam-ack-acceptance-"))
        self.db_path = self._tmpdir / "acceptance.sqlite3"
        self.store = WitnessAckAcceptanceStore(self.db_path)

    def tearDown(self) -> None:
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def reopen(self) -> WitnessAckAcceptanceStore:
        return WitnessAckAcceptanceStore(self.db_path)

    def count(self, table: str) -> int:
        conn = sqlite3.connect(str(self.db_path))
        try:
            return int(conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
        finally:
            conn.close()

    def scalar(self, sql: str, params: tuple = ()):
        conn = sqlite3.connect(str(self.db_path))
        try:
            return conn.execute(sql, params).fetchone()
        finally:
            conn.close()

    def execute_sql(self, sql: str) -> None:
        conn = sqlite3.connect(str(self.db_path), isolation_level=None)
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(sql)
            conn.execute("COMMIT")
        finally:
            conn.close()

    def seed_acceptance(self, *, result=None, **overrides) -> None:
        """Insert one acceptance row directly to simulate persisted history."""

        result = result or make_result()
        values = {
            "ack_record_digest": digest_for(result),
            "witness_id": DEFAULT_WITNESS_ID,
            "witness_counter": encode_u64(DEFAULT_COUNTER),
            "target_ack_sequence": encode_u64(DEFAULT_TARGET),
            "receipt_digest": hashlib.sha256(DEFAULT_RECEIPT_BYTES).digest(),
            "receipt_bytes": DEFAULT_RECEIPT_BYTES,
            "witness_key_id": DEFAULT_KEY_ID,
            "trust_root_snapshot_digest": DEFAULT_SNAPSHOT_DIGEST,
            "commit_record_digest": DEFAULT_COMMIT_DIGEST,
            "anchor_commit_sequence": encode_u64(DEFAULT_ANCHOR_SEQUENCE),
            "counter_gap": encode_u64(0),
            "accepted_at": 1,
        }
        values.update(overrides)
        columns = ", ".join(values)
        placeholders = ", ".join("?" for _ in values)
        conn = sqlite3.connect(str(self.db_path), isolation_level=None)
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                f"INSERT INTO witness_ack_acceptances ({columns}) "
                f"VALUES ({placeholders})",
                tuple(values.values()),
            )
            conn.execute("COMMIT")
        finally:
            conn.close()

    def stored_row(self, ack_digest: bytes):
        return self.scalar(
            "SELECT witness_id, witness_counter, target_ack_sequence, "
            "receipt_digest, receipt_bytes, witness_key_id, "
            "trust_root_snapshot_digest, commit_record_digest, "
            "anchor_commit_sequence, counter_gap "
            "FROM witness_ack_acceptances WHERE ack_record_digest = ?",
            (ack_digest,),
        )


class TestValidationGate(_StoreTestCase):
    def test_valid_candidate_is_accepted(self) -> None:
        result = self.store.accept(make_result())
        self.assertIs(result.status, WitnessAckAcceptanceStatus.ACCEPTED)
        self.assertIsNotNone(result.acceptance)
        self.assertEqual(self.count("witness_ack_acceptances"), 1)
        self.assertEqual(self.count("witness_counters"), 1)

    def test_non_valid_statuses_never_write(self) -> None:
        for status in (
            WitnessAckValidationStatus.INVALID,
            WitnessAckValidationStatus.UNKNOWN,
            WitnessAckValidationStatus.BLOCKED,
        ):
            result = self.store.accept(make_result(status=status, with_candidate=False))
            self.assertIs(result.status, WitnessAckAcceptanceStatus.REJECTED)
            self.assertIs(
                result.reason, WitnessAckRejectionReason.VALIDATION_GATE_FAILED
            )
            self.assertIsNone(result.acceptance)
        self.assertEqual(self.count("witness_ack_acceptances"), 0)
        self.assertEqual(self.count("witness_counters"), 0)

    def test_valid_without_candidate_never_writes(self) -> None:
        result = self.store.accept(make_result(with_candidate=False))
        self.assertIs(result.status, WitnessAckAcceptanceStatus.REJECTED)
        self.assertIs(result.reason, WitnessAckRejectionReason.VALIDATION_GATE_FAILED)
        self.assertEqual(self.count("witness_ack_acceptances"), 0)

    def test_target_sequence_mismatch_fails_closed(self) -> None:
        result = self.store.accept(make_result(candidate_target=DEFAULT_TARGET + 1))
        self.assertIs(result.status, WitnessAckAcceptanceStatus.REJECTED)
        self.assertIs(
            result.reason, WitnessAckRejectionReason.TARGET_SEQUENCE_MISMATCH
        )
        self.assertEqual(self.count("witness_ack_acceptances"), 0)

    def test_identity_binding_mismatch_fails_closed(self) -> None:
        result = self.store.accept(make_result(resolution_witness_id="witness-2"))
        self.assertIs(result.status, WitnessAckAcceptanceStatus.REJECTED)
        self.assertIs(
            result.reason, WitnessAckRejectionReason.IDENTITY_BINDING_MISMATCH
        )
        self.assertEqual(self.count("witness_ack_acceptances"), 0)

    def test_missing_trust_root_snapshot_is_unknown(self) -> None:
        result = self.store.accept(make_result(with_snapshot=False))
        self.assertIs(result.status, WitnessAckAcceptanceStatus.UNKNOWN)
        self.assertIs(
            result.reason,
            WitnessAckRejectionReason.TRUST_ROOT_SNAPSHOT_DIGEST_UNAVAILABLE,
        )
        self.assertEqual(self.count("witness_ack_acceptances"), 0)


class TestInitAndCounter(_StoreTestCase):
    def test_first_counter_zero_becomes_active(self) -> None:
        result = self.store.accept(make_result(counter=0))
        self.assertIs(result.status, WitnessAckAcceptanceStatus.ACCEPTED)
        state = self.store.get_counter(DEFAULT_WITNESS_ID)
        self.assertIsNotNone(state)
        self.assertEqual(state.last_counter, 0)
        self.assertEqual(state.state, "ACTIVE")

    def test_first_counter_ordinary_becomes_active(self) -> None:
        result = self.store.accept(make_result(counter=42))
        self.assertIs(result.status, WitnessAckAcceptanceStatus.ACCEPTED)
        self.assertEqual(self.store.get_counter(DEFAULT_WITNESS_ID).last_counter, 42)

    def test_first_counter_max_becomes_exhausted(self) -> None:
        result = self.store.accept(make_result(counter=MAX_WITNESS_COUNTER))
        self.assertIs(result.status, WitnessAckAcceptanceStatus.ACCEPTED)
        state = self.store.get_counter(DEFAULT_WITNESS_ID)
        self.assertEqual(state.last_counter, MAX_WITNESS_COUNTER)
        self.assertEqual(state.state, "EXHAUSTED")

    def test_active_advance_to_max_becomes_exhausted(self) -> None:
        self.assertIs(
            self.store.accept(make_result(counter=10)).status,
            WitnessAckAcceptanceStatus.ACCEPTED,
        )
        result = self.store.accept(
            make_result(counter=MAX_WITNESS_COUNTER, receipt_bytes=b"receipt-max")
        )
        self.assertIs(result.status, WitnessAckAcceptanceStatus.ACCEPTED)
        self.assertEqual(self.store.get_counter(DEFAULT_WITNESS_ID).state, "EXHAUSTED")

    def test_gap_advance_is_accepted(self) -> None:
        self.store.accept(make_result(counter=10))
        result = self.store.accept(
            make_result(counter=15, receipt_bytes=b"receipt-15")
        )
        self.assertIs(result.status, WitnessAckAcceptanceStatus.ACCEPTED)
        self.assertEqual(self.store.get_counter(DEFAULT_WITNESS_ID).last_counter, 15)
        self.assertEqual(self.count("witness_ack_acceptances"), 2)

    def test_u64_roundtrip_and_blob_storage(self) -> None:
        self.store.accept(make_result(counter=MAX_WITNESS_COUNTER))
        self.assertEqual(encode_u64(MAX_WITNESS_COUNTER), b"\xff" * 8)
        self.assertEqual(decode_u64(b"\xff" * 8), MAX_WITNESS_COUNTER)
        stored = self.scalar(
            "SELECT witness_counter, target_ack_sequence FROM witness_ack_acceptances"
        )
        self.assertIsInstance(stored[0], bytes)
        self.assertEqual(len(stored[0]), 8)
        self.assertIsInstance(stored[1], bytes)
        self.assertEqual(len(stored[1]), 8)
        self.assertEqual(self.store.get_counter(DEFAULT_WITNESS_ID).last_counter,
                         MAX_WITNESS_COUNTER)

    def test_counter_encoding_rejects_out_of_range(self) -> None:
        for value in (-1, MAX_WITNESS_COUNTER + 1):
            with self.assertRaises(ValueError):
                encode_u64(value)
        with self.assertRaises(ValueError):
            decode_u64(b"\x00" * 7)


class TestDuplicateConflict(_StoreTestCase):
    def test_same_ack_retry_is_exact_duplicate(self) -> None:
        first = self.store.accept(make_result())
        second = self.store.accept(make_result())
        self.assertIs(first.status, WitnessAckAcceptanceStatus.ACCEPTED)
        self.assertIs(second.status, WitnessAckAcceptanceStatus.EXACT_DUPLICATE)
        self.assertEqual(second.acceptance.ack_record_digest,
                         first.acceptance.ack_record_digest)
        self.assertEqual(self.count("witness_ack_acceptances"), 1)
        self.assertEqual(self.store.get_counter(DEFAULT_WITNESS_ID).last_counter,
                         DEFAULT_COUNTER)

    def test_duplicate_survives_store_reopen(self) -> None:
        self.store.accept(make_result())
        reopened = self.reopen()
        result = reopened.accept(make_result())
        self.assertIs(result.status, WitnessAckAcceptanceStatus.EXACT_DUPLICATE)
        self.assertEqual(self.count("witness_ack_acceptances"), 1)

    def test_same_counter_different_ack_is_counter_conflict(self) -> None:
        self.store.accept(make_result())
        result = self.store.accept(make_result(receipt_bytes=b"other-receipt"))
        self.assertIs(result.status, WitnessAckAcceptanceStatus.CONFLICT)
        self.assertIs(result.reason, WitnessAckRejectionReason.COUNTER_CONFLICT)
        self.assertIsNone(result.acceptance)
        self.assertEqual(self.count("witness_ack_acceptances"), 1)

    def test_digest_bound_to_other_identity_is_ack_replay_conflict(self) -> None:
        target = make_result()
        self.seed_acceptance(
            result=target,
            witness_id="witness-other",
            target_ack_sequence=encode_u64(DEFAULT_TARGET + 9),
        )
        result = self.store.accept(target)
        self.assertIs(result.status, WitnessAckAcceptanceStatus.CONFLICT)
        self.assertIs(result.reason, WitnessAckRejectionReason.ACK_REPLAY_CONFLICT)
        self.assertEqual(self.count("witness_ack_acceptances"), 1)

    def test_smaller_counter_hit_is_exact_duplicate(self) -> None:
        self.store.accept(make_result(counter=5, receipt_bytes=b"r5"))
        self.store.accept(make_result(counter=10, receipt_bytes=b"r10"))
        result = self.store.accept(make_result(counter=5, receipt_bytes=b"r5"))
        self.assertIs(result.status, WitnessAckAcceptanceStatus.EXACT_DUPLICATE)
        self.assertEqual(self.store.get_counter(DEFAULT_WITNESS_ID).last_counter, 10)

    def test_smaller_counter_miss_is_rollback(self) -> None:
        self.store.accept(make_result(counter=10))
        result = self.store.accept(make_result(counter=7, receipt_bytes=b"r7"))
        self.assertIs(result.status, WitnessAckAcceptanceStatus.REJECTED)
        self.assertIs(result.reason, WitnessAckRejectionReason.COUNTER_ROLLBACK)
        self.assertIsNone(result.acceptance)
        self.assertEqual(self.count("witness_ack_acceptances"), 1)

    def test_exhausted_exact_duplicate_is_recognized(self) -> None:
        first = self.store.accept(make_result(counter=MAX_WITNESS_COUNTER))
        result = self.store.accept(make_result(counter=MAX_WITNESS_COUNTER))
        self.assertIs(first.status, WitnessAckAcceptanceStatus.ACCEPTED)
        self.assertIs(result.status, WitnessAckAcceptanceStatus.EXACT_DUPLICATE)
        self.assertEqual(result.acceptance.ack_record_digest,
                         first.acceptance.ack_record_digest)

    def test_exhausted_new_ack_is_counter_exhausted(self) -> None:
        self.store.accept(make_result(counter=MAX_WITNESS_COUNTER))
        result = self.store.accept(
            make_result(counter=MAX_WITNESS_COUNTER, receipt_bytes=b"new-max")
        )
        self.assertIs(result.status, WitnessAckAcceptanceStatus.REJECTED)
        self.assertIs(result.reason, WitnessAckRejectionReason.COUNTER_EXHAUSTED)
        self.assertIsNone(result.acceptance)
        self.assertEqual(self.count("witness_ack_acceptances"), 1)

    def test_exhausted_smaller_new_ack_is_counter_exhausted(self) -> None:
        self.store.accept(make_result(counter=MAX_WITNESS_COUNTER))
        result = self.store.accept(make_result(counter=5, receipt_bytes=b"old"))
        self.assertIs(result.status, WitnessAckAcceptanceStatus.REJECTED)
        self.assertIs(result.reason, WitnessAckRejectionReason.COUNTER_EXHAUSTED)


class TestAtomicityRecovery(_StoreTestCase):
    def test_acceptance_insert_failure_leaves_no_rows(self) -> None:
        self.execute_sql(
            "CREATE TRIGGER abort_acceptance BEFORE INSERT ON "
            "witness_ack_acceptances BEGIN SELECT RAISE(ABORT, 'injected'); END"
        )
        result = self.store.accept(make_result())
        self.assertIs(result.status, WitnessAckAcceptanceStatus.STORAGE_FAILURE)
        self.assertEqual(self.count("witness_ack_acceptances"), 0)
        self.assertEqual(self.count("witness_counters"), 0)

    def test_counter_insert_failure_rolls_back_acceptance(self) -> None:
        self.execute_sql(
            "CREATE TRIGGER abort_counter BEFORE INSERT ON witness_counters "
            "BEGIN SELECT RAISE(ABORT, 'injected'); END"
        )
        result = self.store.accept(make_result())
        self.assertIs(result.status, WitnessAckAcceptanceStatus.STORAGE_FAILURE)
        self.assertEqual(self.count("witness_ack_acceptances"), 0)
        self.assertEqual(self.count("witness_counters"), 0)

    def test_counter_update_failure_preserves_previous_state(self) -> None:
        self.store.accept(make_result(counter=5))
        self.execute_sql(
            "CREATE TRIGGER abort_update BEFORE UPDATE ON witness_counters "
            "BEGIN SELECT RAISE(ABORT, 'injected'); END"
        )
        result = self.store.accept(make_result(counter=10, receipt_bytes=b"r10"))
        self.assertIs(result.status, WitnessAckAcceptanceStatus.STORAGE_FAILURE)
        self.assertEqual(self.count("witness_ack_acceptances"), 1)
        self.assertEqual(self.store.get_counter(DEFAULT_WITNESS_ID).last_counter, 5)

    def test_commit_failure_is_storage_failure_and_rolls_back(self) -> None:
        with patch.object(
            self.store, "_commit", side_effect=sqlite3.OperationalError("boom")
        ):
            result = self.store.accept(make_result())
        self.assertIs(result.status, WitnessAckAcceptanceStatus.STORAGE_FAILURE)
        self.assertIsNot(result.status, WitnessAckAcceptanceStatus.ACCEPTED)
        self.assertEqual(self.count("witness_ack_acceptances"), 0)
        self.assertEqual(self.count("witness_counters"), 0)

    def test_retry_after_committed_acceptance_is_duplicate(self) -> None:
        self.store.accept(make_result())
        reopened = self.reopen()
        result = reopened.accept(make_result())
        self.assertIs(result.status, WitnessAckAcceptanceStatus.EXACT_DUPLICATE)
        state = reopened.get_counter(DEFAULT_WITNESS_ID)
        self.assertEqual(state.last_counter, DEFAULT_COUNTER)

    def test_reopen_preserves_counter_and_record(self) -> None:
        accepted = self.store.accept(make_result())
        original_state = self.store.get_counter(DEFAULT_WITNESS_ID)
        original_record = self.store.get_acceptance(accepted.acceptance.ack_record_digest)
        reopened = self.reopen()
        self.assertEqual(reopened.get_counter(DEFAULT_WITNESS_ID), original_state)
        self.assertEqual(
            reopened.get_acceptance(accepted.acceptance.ack_record_digest),
            original_record,
        )

    def test_accepted_record_uses_verifier_snapshot_digest(self) -> None:
        accepted = self.store.accept(
            make_result(snapshot_digest=b"\x44" * 32)
        )
        self.assertIs(accepted.status, WitnessAckAcceptanceStatus.ACCEPTED)
        self.assertEqual(
            accepted.acceptance.trust_root_snapshot_digest, b"\x44" * 32
        )
        stored = self.stored_row(accepted.acceptance.ack_record_digest)
        self.assertEqual(stored[6], b"\x44" * 32)


class TestConcurrency(_StoreTestCase):
    def _run_pair(self, left, right):
        barrier = threading.Barrier(2)
        results: list[object] = [None, None]
        errors: list[BaseException] = []

        def runner(index: int, fn) -> None:
            try:
                barrier.wait(timeout=10)
                results[index] = fn()
            except BaseException as exc:  # pragma: no cover - surfaced below
                errors.append(exc)

        threads = [
            threading.Thread(target=runner, args=(0, left)),
            threading.Thread(target=runner, args=(1, right)),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
        if errors:
            raise errors[0]
        return results

    def test_concurrent_first_accept_same_ack(self) -> None:
        left_store = self.reopen()
        right_store = self.reopen()
        results = self._run_pair(
            lambda: left_store.accept(make_result()),
            lambda: right_store.accept(make_result()),
        )
        statuses = sorted(result.status.value for result in results)
        self.assertEqual(statuses, ["ACCEPTED", "EXACT_DUPLICATE"])
        self.assertEqual(self.count("witness_ack_acceptances"), 1)
        self.assertEqual(self.count("witness_counters"), 1)
        self.assertEqual(self.store.get_counter(DEFAULT_WITNESS_ID).last_counter,
                         DEFAULT_COUNTER)

    def test_concurrent_same_counter_different_ack(self) -> None:
        left_store = self.reopen()
        right_store = self.reopen()
        results = self._run_pair(
            lambda: left_store.accept(make_result(receipt_bytes=b"race-a")),
            lambda: right_store.accept(make_result(receipt_bytes=b"race-b")),
        )
        statuses = sorted(result.status.value for result in results)
        self.assertEqual(statuses, ["ACCEPTED", "CONFLICT"])
        self.assertEqual(self.count("witness_ack_acceptances"), 1)
        self.assertEqual(self.store.get_counter(DEFAULT_WITNESS_ID).last_counter,
                         DEFAULT_COUNTER)

    def test_concurrent_advance_different_counters(self) -> None:
        left_store = self.reopen()
        right_store = self.reopen()
        results = self._run_pair(
            lambda: left_store.accept(make_result(counter=10, receipt_bytes=b"r10")),
            lambda: right_store.accept(make_result(counter=11, receipt_bytes=b"r11")),
        )
        by_counter = {10: results[0], 11: results[1]}
        self.assertIs(
            by_counter[11].status, WitnessAckAcceptanceStatus.ACCEPTED
        )
        self.assertIn(
            by_counter[10].status,
            (
                WitnessAckAcceptanceStatus.ACCEPTED,
                WitnessAckAcceptanceStatus.REJECTED,
            ),
        )
        if by_counter[10].status is WitnessAckAcceptanceStatus.REJECTED:
            self.assertIs(
                by_counter[10].reason, WitnessAckRejectionReason.COUNTER_ROLLBACK
            )
        accepted_count = sum(
            1
            for result in results
            if result.status is WitnessAckAcceptanceStatus.ACCEPTED
        )
        self.assertEqual(self.count("witness_ack_acceptances"), accepted_count)
        self.assertEqual(self.store.get_counter(DEFAULT_WITNESS_ID).last_counter, 11)

    def test_concurrent_duplicate_after_acceptance(self) -> None:
        self.store.accept(make_result())
        left_store = self.reopen()
        right_store = self.reopen()
        results = self._run_pair(
            lambda: left_store.accept(make_result()),
            lambda: right_store.accept(make_result()),
        )
        self.assertEqual(
            [result.status for result in results],
            [
                WitnessAckAcceptanceStatus.EXACT_DUPLICATE,
                WitnessAckAcceptanceStatus.EXACT_DUPLICATE,
            ],
        )
        self.assertEqual(self.count("witness_ack_acceptances"), 1)


class TestTrustRootDigest(_StoreTestCase):
    def test_missing_snapshot_digest_is_unknown_and_never_writes(self) -> None:
        result = self.store.accept(make_result(with_snapshot_digest=False))
        self.assertIs(result.status, WitnessAckAcceptanceStatus.UNKNOWN)
        self.assertIs(
            result.reason,
            WitnessAckRejectionReason.TRUST_ROOT_SNAPSHOT_DIGEST_UNAVAILABLE,
        )
        self.assertIsNone(result.acceptance)
        self.assertIsNone(self.store.get_counter(DEFAULT_WITNESS_ID))
        self.assertEqual(self.count("witness_ack_acceptances"), 0)
        self.assertEqual(self.count("witness_counters"), 0)

        retried = self.store.accept(make_result(with_snapshot_digest=False))
        self.assertIs(retried.status, WitnessAckAcceptanceStatus.UNKNOWN)
        self.assertEqual(self.count("witness_ack_acceptances"), 0)

    def test_missing_snapshot_object_is_unknown(self) -> None:
        result = self.store.accept(make_result(with_snapshot=False))
        self.assertIs(result.status, WitnessAckAcceptanceStatus.UNKNOWN)
        self.assertEqual(self.count("witness_counters"), 0)

    def test_digest_cannot_be_injected_through_accept(self) -> None:
        with self.assertRaises(TypeError):
            self.store.accept(
                make_result(), trust_root_snapshot_digest=b"\x00" * 32
            )

    def test_local_derivation_helper_is_not_exposed(self) -> None:
        self.assertFalse(
            hasattr(acceptance_module, "derive_trust_root_snapshot_digest")
        )


class TestFullBinding(_StoreTestCase):
    def test_each_binding_field_mismatch_is_ack_replay_conflict(self) -> None:
        overrides = {
            "witness_id": "witness-other",
            "witness_counter": encode_u64(DEFAULT_COUNTER + 1),
            "target_ack_sequence": encode_u64(DEFAULT_TARGET + 1),
            "receipt_digest": b"\x55" * 32,
            "receipt_bytes": b"other-receipt-bytes",
            "witness_key_id": "key-other",
            "trust_root_snapshot_digest": b"\x66" * 32,
            "commit_record_digest": b"\x77" * 32,
            "anchor_commit_sequence": encode_u64(DEFAULT_ANCHOR_SEQUENCE + 1),
        }
        for field, value in overrides.items():
            with self.subTest(field=field):
                db_path = self._tmpdir / f"binding-{field}.sqlite3"
                store = WitnessAckAcceptanceStore(db_path)
                digest = digest_for(make_result())
                conn = sqlite3.connect(str(db_path), isolation_level=None)
                try:
                    values = {
                        "ack_record_digest": digest,
                        "witness_id": DEFAULT_WITNESS_ID,
                        "witness_counter": encode_u64(DEFAULT_COUNTER),
                        "target_ack_sequence": encode_u64(DEFAULT_TARGET),
                        "receipt_digest": hashlib.sha256(
                            DEFAULT_RECEIPT_BYTES
                        ).digest(),
                        "receipt_bytes": DEFAULT_RECEIPT_BYTES,
                        "witness_key_id": DEFAULT_KEY_ID,
                        "trust_root_snapshot_digest": DEFAULT_SNAPSHOT_DIGEST,
                        "commit_record_digest": DEFAULT_COMMIT_DIGEST,
                        "anchor_commit_sequence": encode_u64(
                            DEFAULT_ANCHOR_SEQUENCE
                        ),
                        "counter_gap": encode_u64(0),
                        "accepted_at": 1,
                    }
                    values[field] = value
                    columns = ", ".join(values)
                    placeholders = ", ".join("?" for _ in values)
                    conn.execute("BEGIN IMMEDIATE")
                    conn.execute(
                        f"INSERT INTO witness_ack_acceptances ({columns}) "
                        f"VALUES ({placeholders})",
                        tuple(values.values()),
                    )
                    conn.execute("COMMIT")
                    before = conn.execute(
                        "SELECT * FROM witness_ack_acceptances"
                    ).fetchall()
                finally:
                    conn.close()

                result = store.accept(make_result())
                self.assertIs(result.status, WitnessAckAcceptanceStatus.CONFLICT)
                self.assertIs(
                    result.reason, WitnessAckRejectionReason.ACK_REPLAY_CONFLICT
                )
                self.assertIsNone(result.acceptance)

                conn = sqlite3.connect(str(db_path))
                try:
                    after = conn.execute(
                        "SELECT * FROM witness_ack_acceptances"
                    ).fetchall()
                    counters = conn.execute(
                        "SELECT COUNT(*) FROM witness_counters"
                    ).fetchone()[0]
                finally:
                    conn.close()
                self.assertEqual(after, before)
                self.assertEqual(counters, 0)


class TestHistoricalCounter(_StoreTestCase):
    def test_earlier_counter_different_ack_is_counter_conflict(self) -> None:
        self.store.accept(make_result(counter=5, receipt_bytes=b"r5"))
        self.store.accept(make_result(counter=10, receipt_bytes=b"r10"))
        result = self.store.accept(make_result(counter=5, receipt_bytes=b"r5-other"))
        self.assertIs(result.status, WitnessAckAcceptanceStatus.CONFLICT)
        self.assertIs(result.reason, WitnessAckRejectionReason.COUNTER_CONFLICT)
        self.assertEqual(self.count("witness_ack_acceptances"), 2)
        self.assertEqual(self.store.get_counter(DEFAULT_WITNESS_ID).last_counter, 10)

    def test_equal_last_counter_different_ack_is_counter_conflict(self) -> None:
        self.store.accept(make_result(counter=10, receipt_bytes=b"r10"))
        result = self.store.accept(make_result(counter=10, receipt_bytes=b"r10-b"))
        self.assertIs(result.status, WitnessAckAcceptanceStatus.CONFLICT)
        self.assertIs(result.reason, WitnessAckRejectionReason.COUNTER_CONFLICT)

    def test_never_accepted_smaller_counter_is_rollback(self) -> None:
        self.store.accept(make_result(counter=10))
        result = self.store.accept(make_result(counter=8, receipt_bytes=b"r8"))
        self.assertIs(result.status, WitnessAckAcceptanceStatus.REJECTED)
        self.assertIs(result.reason, WitnessAckRejectionReason.COUNTER_ROLLBACK)
        self.assertEqual(self.count("witness_ack_acceptances"), 1)

    def test_two_witnesses_share_counter_independently(self) -> None:
        first = self.store.accept(make_result(witness_id="witness-1", counter=5))
        second = self.store.accept(make_result(witness_id="witness-2", counter=5))
        self.assertIs(first.status, WitnessAckAcceptanceStatus.ACCEPTED)
        self.assertIs(second.status, WitnessAckAcceptanceStatus.ACCEPTED)
        self.assertEqual(self.count("witness_ack_acceptances"), 2)
        self.assertEqual(self.count("witness_counters"), 2)
        self.assertEqual(self.store.get_counter("witness-1").last_counter, 5)
        self.assertEqual(self.store.get_counter("witness-2").last_counter, 5)


class TestGapAudit(_StoreTestCase):
    def test_init_gap_is_zero_and_stored_as_u64_blob(self) -> None:
        accepted = self.store.accept(make_result(counter=0))
        self.assertEqual(accepted.acceptance.counter_gap, 0)
        stored = self.stored_row(accepted.acceptance.ack_record_digest)
        self.assertIsInstance(stored[9], bytes)
        self.assertEqual(len(stored[9]), 8)
        self.assertEqual(decode_u64(stored[9]), 0)

    def test_advance_gap_matches_counter_difference(self) -> None:
        self.store.accept(make_result(counter=10, receipt_bytes=b"r10"))
        accepted = self.store.accept(
            make_result(counter=15, receipt_bytes=b"r15")
        )
        self.assertEqual(accepted.acceptance.counter_gap, 4)
        stored = self.stored_row(accepted.acceptance.ack_record_digest)
        self.assertEqual(decode_u64(stored[9]), 4)

    def test_zero_to_max_gap_is_representable(self) -> None:
        self.store.accept(make_result(counter=0, receipt_bytes=b"r0"))
        accepted = self.store.accept(
            make_result(counter=MAX_WITNESS_COUNTER, receipt_bytes=b"rmax")
        )
        self.assertEqual(accepted.acceptance.counter_gap, MAX_WITNESS_COUNTER - 1)
        stored = self.stored_row(accepted.acceptance.ack_record_digest)
        self.assertEqual(
            decode_u64(stored[9]), MAX_WITNESS_COUNTER - 1
        )
        self.assertEqual(self.store.get_counter(DEFAULT_WITNESS_ID).state, "EXHAUSTED")

    def test_duplicate_does_not_record_new_gap(self) -> None:
        accepted = self.store.accept(make_result(counter=5))
        duplicate = self.store.accept(make_result(counter=5))
        self.assertIs(duplicate.status, WitnessAckAcceptanceStatus.EXACT_DUPLICATE)
        self.assertEqual(duplicate.acceptance.counter_gap, 0)
        self.assertEqual(
            duplicate.acceptance.ack_record_digest,
            accepted.acceptance.ack_record_digest,
        )
        self.assertEqual(self.count("witness_ack_acceptances"), 1)


if __name__ == "__main__":
    unittest.main()
