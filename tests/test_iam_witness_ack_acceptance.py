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
    derive_trust_root_snapshot_digest,
    encode_u64,
)

DEFAULT_WITNESS_ID = "witness-1"
DEFAULT_KEY_ID = "key-1"
DEFAULT_COUNTER = 1001
DEFAULT_TARGET = 2
DEFAULT_COMMIT_DIGEST = b"\x11" * 32
DEFAULT_RECEIPT_BYTES = b"witness-receipt-v2-bytes"
DEFAULT_ANCHOR_SEQUENCE = 1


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
        digest = digest_for(target)
        receipt_digest = hashlib.sha256(DEFAULT_RECEIPT_BYTES).digest()
        trust_digest_hex = (b"\x22" * 32).hex()
        self.execute_sql(
            "INSERT INTO witness_ack_acceptances ("
            "ack_record_digest, witness_id, witness_counter, target_ack_sequence,"
            "receipt_digest, receipt_bytes, witness_key_id,"
            "trust_root_snapshot_digest, commit_record_digest,"
            "anchor_commit_sequence, accepted_at) VALUES ("
            f"x'{digest.hex()}', 'witness-other', "
            f"x'{encode_u64(DEFAULT_COUNTER).hex()}', "
            f"x'{encode_u64(DEFAULT_TARGET + 9).hex()}', "
            f"x'{receipt_digest.hex()}', "
            f"x'{DEFAULT_RECEIPT_BYTES.hex()}', 'key-1', "
            f"x'{trust_digest_hex}', "
            f"x'{DEFAULT_COMMIT_DIGEST.hex()}', "
            f"x'{encode_u64(1).hex()}', 1)"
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

    def test_snapshot_digest_is_deterministic_and_content_bound(self) -> None:
        snapshot = make_result().trust_root_snapshot
        digest = derive_trust_root_snapshot_digest(snapshot)
        self.assertEqual(len(digest), 32)
        self.assertEqual(digest, derive_trust_root_snapshot_digest(snapshot))
        other = make_result(witness_id="witness-2").trust_root_snapshot
        self.assertNotEqual(digest, derive_trust_root_snapshot_digest(other))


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


if __name__ == "__main__":
    unittest.main()
