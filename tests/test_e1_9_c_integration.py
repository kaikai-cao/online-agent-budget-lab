"""E1.9-C / C1 integration tests (Journal Service <-> Executor chain).

Layers, kept strictly separate (E1.9-C task §4):
  * In-process orchestration tests: a stub executor drives a REAL ExecutionStore
    transaction with the frozen ``execute_once`` path (including the
    ``before_store_commit`` RESULT hook), plus a REAL E1.9-B JournalService behind
    InProcessChannel.  These prove C1/C2/C3/C4 ordering, idempotency, recovery,
    G2 three-state, BEHIND replay and fail-closed deterministically and fast.
    InProcessChannel is TEST-ONLY, never a production identity boundary (E0 §9.3).
  * Environment-gated REAL Named Pipe + standalone process test (E1C_REAL_IPC=1):
    cross-process IPC with OS-backed identity, same orchestration object.
  * Environment-gated REAL four-gate test lives in test_e1_9_c_real_gate.py.

E1.9-C.1 (baseline 309e465) correction coverage:
  * C1: RESULT appended (before_store_commit) strictly BEFORE the local
    ExecutionStore insert/commit -- proven by a commit-failure crash hook.
  * C2: A1 write lock is on the REAL ExecutionStore DB (concurrency test).
  * C3: G2 BEHIND performs real seq-by-seq replay with validation; no dispatch.
  * C4: request identity is re-derived from the pending binding payload and
    cross-checked before any INTENT.

Honest boundary: Journal is a trusted recorder, not an execution-proof oracle.
Recovery returns the original signed Receipt; no re-signing.  No G1b / exactly-
once / execution-truth claim.  These tests are not a formal security proof.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any

from online_budget.allocation_receipts import AllocationReceipt
from online_budget.execution_store import ExecutionStore
from online_budget.executor import LocalToolRegistry
from online_budget.journal_backed_executor import (
    _deep_freeze,
    _detached_pending_execution,
    _precompute_journal_evidence,
    E1CFailClosed,
    E1CIntegrityFailure,
    E1CReceiptInvalid,
    E1CRollbackSuspected,
    E1CStateDiverged,
    E1CLocalState,
    JournalBackedExecutor,
    derive_request_identity,
    judge_g2_state,
    recover_result_from_entry,
)
from online_budget.journal_client import JournalClient, JournalClientError
from online_budget.journal_identity import CallerIdentity
from online_budget.journal_ipc import InProcessChannel, NamedPipeClient
from online_budget.journal_service import JournalService

from _e1b_helpers import (
    allocation_receipt_dict, allocation_trust_raw, make_binding_payload, make_config,
    make_identity_binding,
    receipt_v2, receipt_v3, result_envelope, sha, write_service_config_json,
)

EXEC_ID = "exec-c"
RESULT = {"value": 42, "echo": "ok"}
V3_AUTHORIZATION = "sha256:" + "2" * 64
V3_BUDGET_DIGEST = "sha256:" + "5" * 64
V3_METERING = "sha256:" + "3" * 64


class _Pending:
    """Minimal stand-in with a REAL 14-field binding payload for C4."""

    def __init__(self, operation_id: str, *, executor_id: str = EXEC_ID) -> None:
        self.operation_id = operation_id
        self.binding, self.binding_digest_value = make_binding_payload(
            operation_id=operation_id, executor_id=executor_id
        )

    @property
    def binding_digest(self) -> str:
        return self.binding_digest_value


class _StubGateExecutor:
    """Stands in for TrustedToolExecutor's four gates + dispatch + seal.

    It drives a REAL ExecutionStore through ``execute_once`` with the A1
    ``store_con`` and ``before_store_commit`` (RESULT hook), so C1 ordering is
    genuinely exercised.  It returns a REAL Receipt v2 signed by the registered
    executor key, counts dispatches, and supports crash injection at each window.
    """

    def __init__(self, *, key, store: ExecutionStore, executor_id: str = EXEC_ID,
                 v3: bool = False) -> None:
        self.key = key
        self.store = store
        self.executor_id = executor_id
        self.v3 = v3
        self.dispatch_count = 0
        self.fail_gate = False
        self.crash_after_dispatch_before_result = False  # before_store_commit hook raises
        self.crash_after_result_before_local = False     # RESULT appended, local insert raises

    def execute_e1(self, *, pending_execution: Any, store_con=None,
                   before_store_commit=None, **kwargs) -> dict[str, Any]:
        if self.fail_gate:
            raise RuntimeError("test: final gate refused")
        op = getattr(pending_execution, "operation_id")
        binding_digest = getattr(pending_execution, "binding_digest")

        def do_dispatch():
            self.dispatch_count += 1
            return dict(RESULT)

        auth_digest = V3_AUTHORIZATION
        raw_auth = kwargs.get("executor_authorization")
        if raw_auth is not None:
            from online_budget.executor_authorization import ExecutorAuthorization
            auth_obj = (
                raw_auth if isinstance(raw_auth, ExecutorAuthorization)
                else ExecutorAuthorization.from_dict(raw_auth)
            )
            auth_digest = auth_obj.authorization_digest

        def make_receipt(state, result, error, completed_at):
            if self.v3:
                allocation = getattr(pending_execution, "allocation_receipt", None)
                if allocation is None:
                    raise RuntimeError("test: pending has no Allocation Receipt")
                alloc_digest = AllocationReceipt.from_dict(allocation).receipt_digest
                return receipt_v3(
                    executor_id=self.executor_id, operation_id=op,
                    binding_digest=binding_digest, result=result, key=self.key,
                    status=state, allocation_receipt_digest=alloc_digest,
                    executor_authorization_digest=auth_digest,
                    budget_receipt_digest=V3_BUDGET_DIGEST,
                )
            return receipt_v2(
                executor_id=self.executor_id, operation_id=op,
                binding_digest=binding_digest, result=result, key=self.key,
                status=state,
            )

        def before_commit(receipt):
            if self.crash_after_dispatch_before_result:
                raise RuntimeError("test: crash after dispatch before RESULT")
            if before_store_commit is not None:
                before_store_commit(receipt)
            if self.crash_after_result_before_local:
                raise RuntimeError("test: crash after RESULT before local commit")

        _state, _result, _error, execution_receipt, _created = self.store.execute_once(
            operation_id=op, binding_digest=binding_digest,
            binding=dict(getattr(pending_execution, "binding")),
            execute=do_dispatch, make_receipt=make_receipt, now=1_800_000_000,
            con=store_con, before_commit=before_commit,
        )
        return execution_receipt


def _caller() -> CallerIdentity:
    return CallerIdentity(
        sid="S-1-5-99-TEST", account="TESTHOST\\exec_acct",
        via="TEST_SIMULATED", is_os_backed=False,
    )


class _Base(unittest.TestCase):
    def setUp(self) -> None:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        self.dir = Path(tempfile.mkdtemp(prefix="e1c-"))
        self.addCleanup(lambda: shutil.rmtree(self.dir, ignore_errors=True))
        self.exec_key = Ed25519PrivateKey.generate()
        self.journal_key = Ed25519PrivateKey.generate()
        self.config, self.raw = make_config(
            base_dir=self.dir, journal_key=self.journal_key, executor_key=self.exec_key,
            executor_id=EXEC_ID, os_identity=_caller().sid, pipe_name=f"e1c-{os.getpid()}",
        )
        self.service = JournalService(self.config, require_os_backed=False)
        self.service.start()
        self.addCleanup(self.service.stop)
        self.channel = InProcessChannel(self.service, _caller())
        self.client = JournalClient(self.channel, executor_id=EXEC_ID)
        # A1: state and store share ONE database file.
        db = self.dir / "exec-store.sqlite3"
        self.store = ExecutionStore(db)
        self.state = E1CLocalState(db)
        self.gate = _StubGateExecutor(key=self.exec_key, store=self.store)
        self.orch = JournalBackedExecutor(
            executor=self.gate, client=self.client, store=self.store, state=self.state,
            executor_public_key=self.exec_key.public_key(),
            identity_binding=make_identity_binding(EXEC_ID),
        )

    def _op(self, oid: str = "op-c-1") -> _Pending:
        return _Pending(oid)

    def _seed_result_in_journal(self, op: _Pending):
        receipt = receipt_v2(
            executor_id=EXEC_ID, operation_id=op.operation_id,
            binding_digest=op.binding_digest, result=RESULT, key=self.exec_key,
        )
        self.client.append_intent(operation_id=op.operation_id, binding_digest=op.binding_digest)
        self.client.append_result(
            operation_id=op.operation_id, binding_digest=op.binding_digest,
            result_value=RESULT, execution_receipt=receipt,
        )
        return receipt

    def _seed_store_record(self, store: ExecutionStore, op: _Pending, receipt: dict[str, Any],
                           *, result: Any = None, state: str = "SUCCEEDED") -> None:
        """C2-C2 test fixture: pre-commit a COMPLETE, matching ExecutionStore row.

        Recovery under H1' only restores E1CLocalState when such a row already
        exists and reconciles; it never INSERTs one.  ``binding=as_dict()`` makes
        the persisted binding_json the full 15-field form that
        ``ToolCallBinding.from_dict`` can rebuild and self-verify.
        """
        from online_budget.tool_binding import ToolCallBinding
        binding_obj = ToolCallBinding(**dict(op.binding))
        with store.write_transaction() as con:
            store.restore_completed(
                con, operation_id=op.operation_id, binding_digest=op.binding_digest,
                binding=binding_obj.as_dict(), state=state,
                result=RESULT if result is None else result, receipt=receipt,
                now=1_800_000_000,
            )


class C1IPCClientTests(unittest.TestCase):
    """C1: typed client maps the API envelope exactly, fail-closed."""

    def test_I01_client_rejects_error_response(self):
        class Bad:
            def call(self, method, params):
                return {"ok": False, "error": {"code": "EXECUTOR_ID_MISMATCH", "message": "no"}}
        client = JournalClient(Bad(), executor_id=EXEC_ID)
        with self.assertRaises(JournalClientError) as ctx:
            client.append_intent(operation_id="op", binding_digest="sha256:" + "b" * 64)
        self.assertEqual(ctx.exception.code, "EXECUTOR_ID_MISMATCH")

    def test_I02_client_rejects_malformed_response(self):
        class Bad:
            def call(self, method, params):
                return {"unexpected": True}
        client = JournalClient(Bad(), executor_id=EXEC_ID)
        with self.assertRaises(JournalClientError) as ctx:
            client.verify_integrity()
        self.assertEqual(ctx.exception.code, "BAD_RESPONSE")


class C2ExecutionChainTests(_Base):
    """C1/C2: RESULT before local commit, INTENT before dispatch, bound original."""

    def test_E01_full_chain_success_and_dispatch_once(self):
        op = self._op()
        receipt = self.orch.execute_with_journal(
            pending_execution=op, operation_id=op.operation_id,
            binding_digest=op.binding_digest, dispatch_args={},
        )
        self.assertEqual(self.gate.dispatch_count, 1)
        self.assertEqual(receipt["payload"]["status"], "SUCCEEDED")
        intent = self.client.get_entry(operation_id=op.operation_id, phase="INTENT")
        result = self.client.get_entry(operation_id=op.operation_id, phase="RESULT")
        self.assertIsNotNone(intent)
        self.assertIsNotNone(result)
        self.assertLess(intent["seq"], result["seq"])
        self.assertEqual(result["envelope"]["execution_receipt"], receipt)
        self.assertEqual(result["envelope"]["result"], RESULT)
        self.assertEqual(self.store.get_receipt(op.operation_id), receipt)

    def test_E02_retry_returns_original_receipt_no_second_dispatch(self):
        op = self._op()
        first = self.orch.execute_with_journal(
            pending_execution=op, operation_id=op.operation_id,
            binding_digest=op.binding_digest, dispatch_args={},
        )
        second = self.orch.execute_with_journal(
            pending_execution=op, operation_id=op.operation_id,
            binding_digest=op.binding_digest, dispatch_args={},
        )
        self.assertEqual(first, second)
        self.assertEqual(self.gate.dispatch_count, 1)

    def test_E03_gate_refusal_still_records_intent_then_no_result(self):
        op = self._op("op-c-fail")
        self.gate.fail_gate = True
        with self.assertRaises(RuntimeError):
            self.orch.execute_with_journal(
                pending_execution=op, operation_id=op.operation_id,
                binding_digest=op.binding_digest, dispatch_args={},
            )
        self.assertIsNotNone(self.client.get_entry(operation_id=op.operation_id, phase="INTENT"))
        self.assertIsNone(self.client.get_entry(operation_id=op.operation_id, phase="RESULT"))
        self.assertIsNone(self.store.get_receipt(op.operation_id))

    def test_E04_binding_conflict_is_fail_closed(self):
        op = self._op()
        self.orch.execute_with_journal(
            pending_execution=op, operation_id=op.operation_id,
            binding_digest=op.binding_digest, dispatch_args={},
        )
        with self.assertRaises(E1CFailClosed) as ctx:
            self.orch.execute_with_journal(
                pending_execution=op, operation_id=op.operation_id,
                binding_digest="sha256:" + "c" * 64, dispatch_args={},
            )
        self.assertEqual(ctx.exception.code, "REQUEST_BINDING_MISMATCH")
        self.assertEqual(self.gate.dispatch_count, 1)


class C3RecoveryTests(_Base):
    """C3: RESULT-in-Journal recovery without re-dispatch or re-signing."""

    def test_R01_result_in_journal_local_behind_recovers_original_receipt(self):
        op = self._op("op-c-rec")
        original = self._seed_result_in_journal(op)
        db2 = self.dir / "exec-store-2.sqlite3"
        store2 = ExecutionStore(db2)
        state2 = E1CLocalState(db2)
        # C2-C2: H1' requires an EXISTING matching Store row before recovery may
        # restore E1CLocalState.  Pre-commit it (Store committed, state lost).
        self._seed_store_record(store2, op, original)
        orch2 = JournalBackedExecutor(
            executor=self.gate, client=self.client, store=store2, state=state2,
            executor_public_key=self.exec_key.public_key(),
            identity_binding=make_identity_binding(EXEC_ID),
        )
        recovered = orch2.execute_with_journal(
            pending_execution=op, operation_id=op.operation_id,
            binding_digest=op.binding_digest, dispatch_args={},
        )
        self.assertEqual(recovered, original)
        self.assertEqual(self.gate.dispatch_count, 0)
        with state2._db() as con:
            self.assertEqual(state2.get_status(con, op.operation_id)["receipt"], original)
        self.assertEqual(store2.get_receipt(op.operation_id), original)

    def test_R02_recovered_receipt_tampered_is_rejected(self):
        op = self._op("op-c-tamper")
        self._seed_result_in_journal(op)
        env = result_envelope(
            operation_id=op.operation_id, binding_digest=op.binding_digest,
            result={"value": 999}, receipt=receipt_v2(
                executor_id=EXEC_ID, operation_id=op.operation_id,
                binding_digest=op.binding_digest, result=RESULT, key=self.exec_key,
            ),
        )
        from online_budget.e1_encoding import canonical_digest
        fake_entry = {
            "phase": "RESULT", "operation_id": op.operation_id, "envelope": env,
            "payload_digest": canonical_digest("e1-result-envelope-v1", env),
        }
        with self.assertRaises(E1CReceiptInvalid):
            recover_result_from_entry(
                entry=fake_entry, operation_id=op.operation_id,
                binding_digest=op.binding_digest,
                executor_public_key=self.exec_key.public_key(),
            )

    def test_R03_g2_diverged_fails_closed(self):
        self._seed_result_in_journal(self._op("op-c-seed"))
        db2 = self.dir / "exec-diverged.sqlite3"
        store2 = ExecutionStore(db2)
        state2 = E1CLocalState(db2)
        with state2.write_lock() as con:
            state2.set_sync(con, last_applied_seq=1, last_checkpoint_digest="sha256:" + "f" * 64)
        orch2 = JournalBackedExecutor(
            executor=self.gate, client=self.client, store=store2, state=state2,
            executor_public_key=self.exec_key.public_key(),
            identity_binding=make_identity_binding(EXEC_ID),
        )
        newop = self._op("op-c-new")
        with self.assertRaises(E1CStateDiverged):
            orch2.execute_with_journal(
                pending_execution=newop, operation_id=newop.operation_id,
                binding_digest=newop.binding_digest, dispatch_args={},
            )
        self.assertEqual(self.gate.dispatch_count, 0)

    def test_R04_rollback_suspected_fails_closed(self):
        self._seed_result_in_journal(self._op("op-c-seed2"))
        head = self.client.get_head()
        db2 = self.dir / "exec-suspected.sqlite3"
        store2 = ExecutionStore(db2)
        state2 = E1CLocalState(db2)
        with state2.write_lock() as con:
            state2.set_sync(con, last_applied_seq=int(head["seq"]) + 5,
                            last_checkpoint_digest="sha256:" + "a" * 64)
        orch2 = JournalBackedExecutor(
            executor=self.gate, client=self.client, store=store2, state=state2,
            executor_public_key=self.exec_key.public_key(),
            identity_binding=make_identity_binding(EXEC_ID),
        )
        newop = self._op("op-c-new2")
        with self.assertRaises(E1CRollbackSuspected):
            orch2.execute_with_journal(
                pending_execution=newop, operation_id=newop.operation_id,
                binding_digest=newop.binding_digest, dispatch_args={},
            )
        self.assertEqual(self.gate.dispatch_count, 0)

    def test_R05_journal_integrity_failure_fails_closed(self):
        class BadVerify:
            def __init__(self, real):
                self.real = real
            def call(self, method, params):
                if method == "verify_integrity":
                    return {"ok": False, "error": {"code": "INTEGRITY_FAILURE", "message": "tampered"}}
                return self.real.call(method, params)
        bad_client = JournalClient(BadVerify(self.channel), executor_id=EXEC_ID)
        orch = JournalBackedExecutor(
            executor=self.gate, client=bad_client, store=self.store, state=self.state,
            executor_public_key=self.exec_key.public_key(),
            identity_binding=make_identity_binding(EXEC_ID),
        )
        op = self._op("op-c-int")
        with self.assertRaises(E1CIntegrityFailure):
            orch.execute_with_journal(
                pending_execution=op, operation_id=op.operation_id,
                binding_digest=op.binding_digest, dispatch_args={},
            )
        self.assertEqual(self.gate.dispatch_count, 0)

    def test_R06_receipt_validation_failure_refuses_result(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        wrong_key = Ed25519PrivateKey.generate()
        db2 = self.dir / "exec-badsig.sqlite3"
        store2 = ExecutionStore(db2)
        bad_gate = _StubGateExecutor(key=wrong_key, store=store2)
        orch = JournalBackedExecutor(
            executor=bad_gate, client=self.client, store=store2,
            executor_public_key=self.exec_key.public_key(),
            identity_binding=make_identity_binding(EXEC_ID),
        )
        op = self._op("op-c-badsig")
        with self.assertRaises(E1CFailClosed) as ctx:
            orch.execute_with_journal(
                pending_execution=op, operation_id=op.operation_id,
                binding_digest=op.binding_digest, dispatch_args={},
            )
        self.assertIn("RESULT_", ctx.exception.code)
        self.assertIsNone(self.client.get_entry(operation_id=op.operation_id, phase="RESULT"))

    def test_R07_g2_behind_is_not_rollback(self):
        self._seed_result_in_journal(self._op("op-c-a"))
        self._seed_result_in_journal(self._op("op-c-b"))
        cp1 = self.client.get_checkpoint(seq=1)
        head = self.client.get_head()
        self.assertGreater(int(head["seq"]), 1)
        self.assertEqual(
            judge_g2_state(self.client, 1, cp1["checkpoint_digest"]), "LOCAL_STATE_BEHIND"
        )
        self.assertEqual(
            judge_g2_state(self.client, 1, "sha256:" + "d" * 64), "LOCAL_STATE_DIVERGED"
        )


class C4IdentityBindingTests(_Base):
    """C4: request identity re-derived from pending binding before INTENT."""

    def test_B01_operation_id_mismatch_rejected(self):
        op = self._op("op-c-b01")
        with self.assertRaises(E1CFailClosed) as ctx:
            self.orch.execute_with_journal(
                pending_execution=op, operation_id="op-c-OTHER",
                binding_digest=op.binding_digest, dispatch_args={},
            )
        self.assertEqual(ctx.exception.code, "REQUEST_OPERATION_MISMATCH")
        self.assertIsNone(self.client.get_entry(operation_id="op-c-b01", phase="INTENT"))
        self.assertEqual(self.gate.dispatch_count, 0)

    def test_B02_binding_digest_mismatch_rejected(self):
        op = self._op("op-c-b02")
        with self.assertRaises(E1CFailClosed) as ctx:
            self.orch.execute_with_journal(
                pending_execution=op, operation_id=op.operation_id,
                binding_digest="sha256:" + "9" * 64, dispatch_args={},
            )
        self.assertEqual(ctx.exception.code, "REQUEST_BINDING_MISMATCH")
        self.assertIsNone(self.client.get_entry(operation_id="op-c-b02", phase="INTENT"))
        self.assertEqual(self.gate.dispatch_count, 0)

    def test_B03_pending_binding_missing_or_malformed_rejected(self):
        from types import SimpleNamespace
        bad_missing = SimpleNamespace(operation_id="op-c-b03")
        with self.assertRaises(E1CFailClosed) as ctx:
            self.orch.execute_with_journal(
                pending_execution=bad_missing, operation_id="op-c-b03",
                binding_digest="sha256:" + "1" * 64, dispatch_args={},
            )
        self.assertEqual(ctx.exception.code, "BAD_PENDING_BINDING")
        bad_shape = SimpleNamespace(operation_id="op-c-b03b", binding={"operation_id": "op-c-b03b"})
        with self.assertRaises(E1CFailClosed) as ctx:
            self.orch.execute_with_journal(
                pending_execution=bad_shape, operation_id="op-c-b03b",
                binding_digest="sha256:" + "1" * 64, dispatch_args={},
            )
        self.assertEqual(ctx.exception.code, "BAD_PENDING_BINDING")
        self.assertEqual(self.gate.dispatch_count, 0)

    def test_B04_embedded_binding_digest_claim_is_ignored(self):
        op = self._op("op-c-b04")
        op.binding = {**op.binding, "binding_digest": "sha256:" + "0" * 64}
        with self.assertRaises(E1CFailClosed):
            derive_request_identity(op)


class C1CrashWindowTests(_Base):
    """E1.9-C.1 §4 windows 1-4: every recovery records all four artifacts."""

    def _state_of(self, op_id):
        store_row = self.store.get_receipt(op_id)
        intent = self.client.get_entry(operation_id=op_id, phase="INTENT")
        result = self.client.get_entry(operation_id=op_id, phase="RESULT")
        return store_row, intent, result, self.gate.dispatch_count

    def test_W01_intent_written_dispatch_not_run(self):
        op = self._op("op-c-w1")
        self.gate.fail_gate = True
        with self.assertRaises(RuntimeError):
            self.orch.execute_with_journal(
                pending_execution=op, operation_id=op.operation_id,
                binding_digest=op.binding_digest, dispatch_args={},
            )
        store_row, intent, result, dispatched = self._state_of(op.operation_id)
        self.assertIsNone(store_row)
        self.assertIsNotNone(intent)
        self.assertIsNone(result)
        self.assertEqual(dispatched, 0)

    def test_W02_dispatch_done_result_not_written(self):
        op = self._op("op-c-w2")
        self.gate.crash_after_dispatch_before_result = True
        with self.assertRaises(RuntimeError):
            self.orch.execute_with_journal(
                pending_execution=op, operation_id=op.operation_id,
                binding_digest=op.binding_digest, dispatch_args={},
            )
        store_row, intent, result, dispatched = self._state_of(op.operation_id)
        self.assertIsNone(store_row)
        self.assertIsNotNone(intent)
        self.assertIsNone(result)
        self.assertEqual(dispatched, 1)

    def test_W03_result_written_local_commit_not_done_then_retry_fails_closed(self):
        op = self._op("op-c-w3")
        self.gate.crash_after_result_before_local = True
        with self.assertRaises(RuntimeError):
            self.orch.execute_with_journal(
                pending_execution=op, operation_id=op.operation_id,
                binding_digest=op.binding_digest, dispatch_args={},
            )
        store_row, intent, result, dispatched = self._state_of(op.operation_id)
        self.assertIsNone(store_row)
        self.assertIsNotNone(intent)
        self.assertIsNotNone(result)
        self.assertEqual(dispatched, 1)
        # C2-C2 / H1': RESULT is authoritative but no Store row exists.  Retry
        # must NOT auto-INSERT (that would fabricate a completion without a
        # trusted recovery identity); it fails closed and preserves the scene.
        self.gate.crash_after_result_before_local = False
        raw_before = self._raw_meta()
        with self.assertRaises(E1CFailClosed) as ctx:
            self.orch.execute_with_journal(
                pending_execution=op, operation_id=op.operation_id,
                binding_digest=op.binding_digest, dispatch_args={},
            )
        self.assertEqual(ctx.exception.code, "RECOVERY_STORE_MISSING")
        self.assertIsNone(self.store.get_receipt(op.operation_id))
        with self.state._db() as con:
            self.assertIsNone(self.state.get_status(con, op.operation_id))
        self.assertEqual(self._raw_meta(), raw_before)
        self.assertEqual(self.gate.dispatch_count, 1)  # no second dispatch

    def _raw_meta(self):
        import sqlite3
        with sqlite3.connect(str(self.state.path)) as con:
            return {r[0]: r[1] for r in con.execute("SELECT k,v FROM e1c_meta").fetchall()}

    def test_W04_local_commit_failure_retry_fails_closed_until_store_exists(self):
        op = self._op("op-c-w4")
        self.gate.crash_after_result_before_local = True
        with self.assertRaises(RuntimeError):
            self.orch.execute_with_journal(
                pending_execution=op, operation_id=op.operation_id,
                binding_digest=op.binding_digest, dispatch_args={},
            )
        self.gate.crash_after_result_before_local = False
        # Still no Store row: recovery fails closed, no completion fabricated.
        with self.assertRaises(E1CFailClosed) as ctx:
            self.orch.execute_with_journal(
                pending_execution=op, operation_id=op.operation_id,
                binding_digest=op.binding_digest, dispatch_args={},
            )
        self.assertEqual(ctx.exception.code, "RECOVERY_STORE_MISSING")
        self.assertIsNone(self.store.get_receipt(op.operation_id))
        self.assertEqual(self.gate.dispatch_count, 1)
        # Only once a matching Store row exists (legitimate prior commit) does
        # recovery restore the ORIGINAL receipt into E1CLocalState.
        original = self.client.get_entry(
            operation_id=op.operation_id, phase="RESULT"
        )["envelope"]["execution_receipt"]
        self._seed_store_record(self.store, op, original)
        first = self.orch.execute_with_journal(
            pending_execution=op, operation_id=op.operation_id,
            binding_digest=op.binding_digest, dispatch_args={},
        )
        second = self.orch.execute_with_journal(
            pending_execution=op, operation_id=op.operation_id,
            binding_digest=op.binding_digest, dispatch_args={},
        )
        self.assertEqual(first, original)
        self.assertEqual(first, second)
        self.assertEqual(self.gate.dispatch_count, 1)

    def test_W05_behind_multi_entry_replay_recovers_originals(self):
        ops = [self._op(f"op-c-rp-{i}") for i in range(3)]
        originals = [self._seed_result_in_journal(o) for o in ops]
        db2 = self.dir / "exec-replay.sqlite3"
        store2 = ExecutionStore(db2)
        state2 = E1CLocalState(db2)
        # C2-C2 / H1': every replayed RESULT must reconcile against an EXISTING
        # Store row.  Pre-commit matching rows for all replayed ops.
        for o, receipt in zip(ops, originals):
            self._seed_store_record(store2, o, receipt)
        gate2 = _StubGateExecutor(key=self.exec_key, store=store2)
        orch2 = JournalBackedExecutor(
            executor=gate2, client=self.client, store=store2, state=state2,
            executor_public_key=self.exec_key.public_key(),
            identity_binding=make_identity_binding(EXEC_ID),
        )
        with state2.write_lock() as con:
            cp1 = self.client.get_checkpoint(seq=1)
            state2.set_sync(con, last_applied_seq=1, last_checkpoint_digest=cp1["checkpoint_digest"])
        newop = self._op("op-c-rp-new")
        orch2.execute_with_journal(
            pending_execution=newop, operation_id=newop.operation_id,
            binding_digest=newop.binding_digest, dispatch_args={},
        )
        # BEHIND replay restores ORIGINAL receipts into the local sync state
        # (E1CLocalState), which is what drives local idempotency.  It never
        # INSERTs ExecutionStore rows: those must pre-exist and reconcile.
        with state2._db() as con:
            for i, o in enumerate(ops[1:], start=1):
                st = state2.get_status(con, o.operation_id)
                self.assertIsNotNone(st)
                self.assertEqual(st["receipt"], originals[i])
        self.assertEqual(gate2.dispatch_count, 1)

    def test_W06_behind_replay_bad_digest_fails_closed(self):
        ops = [self._op(f"op-c-bad-{i}") for i in range(2)]
        for o in ops:
            self._seed_result_in_journal(o)
        real_channel = self.channel

        class BadReplay:
            def __init__(self, real):
                self.real = real
            def call(self, method, params):
                resp = self.real.call(method, params)
                if method == "get_entries_from" and resp.get("ok"):
                    entries = [dict(e) for e in resp["result"]["entries"]]
                    for e in entries:
                        e["prev_digest"] = "sha256:" + "0" * 64
                    resp = {"ok": True, "result": {"entries": entries}}
                return resp

        bad_client = JournalClient(BadReplay(real_channel), executor_id=EXEC_ID)
        db2 = self.dir / "exec-badreplay.sqlite3"
        store2 = ExecutionStore(db2)
        state2 = E1CLocalState(db2)
        with state2.write_lock() as con:
            cp1 = bad_client.get_checkpoint(seq=1)
            state2.set_sync(con, last_applied_seq=1, last_checkpoint_digest=cp1["checkpoint_digest"])
        gate2 = _StubGateExecutor(key=self.exec_key, store=store2)
        orch2 = JournalBackedExecutor(
            executor=gate2, client=bad_client, store=store2, state=state2,
            executor_public_key=self.exec_key.public_key(),
            identity_binding=make_identity_binding(EXEC_ID),
        )
        newop = self._op("op-c-bad-new")
        with self.assertRaises(E1CStateDiverged):
            orch2.execute_with_journal(
                pending_execution=newop, operation_id=newop.operation_id,
                binding_digest=newop.binding_digest, dispatch_args={},
            )
        self.assertEqual(gate2.dispatch_count, 0)

    def test_W07_no_dispatch_while_behind_incomplete(self):
        self._seed_result_in_journal(self._op("op-c-bh-seed"))
        real_channel = self.channel

        class TruncatedReplay:
            def __init__(self, real):
                self.real = real
            def call(self, method, params):
                resp = self.real.call(method, params)
                if method == "get_entries_from" and resp.get("ok"):
                    resp = {"ok": True, "result": {"entries": []}}
                return resp

        bad_client = JournalClient(TruncatedReplay(real_channel), executor_id=EXEC_ID)
        db2 = self.dir / "exec-trunc.sqlite3"
        store2 = ExecutionStore(db2)
        state2 = E1CLocalState(db2)
        with state2.write_lock() as con:
            cp1 = self.client.get_checkpoint(seq=1)
            state2.set_sync(con, last_applied_seq=1, last_checkpoint_digest=cp1["checkpoint_digest"])
        gate2 = _StubGateExecutor(key=self.exec_key, store=store2)
        orch2 = JournalBackedExecutor(
            executor=gate2, client=bad_client, store=store2, state=state2,
            executor_public_key=self.exec_key.public_key(),
            identity_binding=make_identity_binding(EXEC_ID),
        )
        newop = self._op("op-c-bh-new")
        with self.assertRaises(E1CStateDiverged):
            orch2.execute_with_journal(
                pending_execution=newop, operation_id=newop.operation_id,
                binding_digest=newop.binding_digest, dispatch_args={},
            )
        self.assertEqual(gate2.dispatch_count, 0)

    def test_W08_a1_lock_serializes_two_executors_shared_store(self):
        op = self._op("op-c-a1")
        other_gate = _StubGateExecutor(key=self.exec_key, store=self.store)
        orch2 = JournalBackedExecutor(
            executor=other_gate, client=self.client, store=self.store, state=self.state,
            executor_public_key=self.exec_key.public_key(),
            identity_binding=make_identity_binding(EXEC_ID),
        )
        results: list = []
        barrier = threading.Barrier(2)

        def run(o):
            barrier.wait(timeout=10)
            try:
                results.append(("ok", o.execute_with_journal(
                    pending_execution=op, operation_id=op.operation_id,
                    binding_digest=op.binding_digest, dispatch_args={},
                )))
            except Exception as exc:
                results.append(("err", exc))

        threads = [threading.Thread(target=run, args=(o,)) for o in (self.orch, orch2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
        self.assertFalse(any(t.is_alive() for t in threads))
        self.assertTrue(all(kind == "ok" for kind, _ in results), results)
        self.assertEqual(results[0][1], results[1][1])
        self.assertEqual(self.gate.dispatch_count + other_gate.dispatch_count, 1)
        self.assertIsNotNone(self.store.get_receipt(op.operation_id))


class C4ConcurrencyTests(_Base):
    """C4: shared A1 store concurrency -> dispatch once."""

    def test_X01_two_threads_same_operation_single_dispatch(self):
        op = self._op("op-c-concurrent")
        results: list = []
        barrier = threading.Barrier(2)

        def worker():
            barrier.wait(timeout=10)
            try:
                r = self.orch.execute_with_journal(
                    pending_execution=op, operation_id=op.operation_id,
                    binding_digest=op.binding_digest, dispatch_args={},
                )
                results.append(("ok", r))
            except Exception as exc:
                results.append(("err", exc))

        threads = [threading.Thread(target=worker) for _ in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
        self.assertFalse(any(t.is_alive() for t in threads))
        self.assertEqual(self.gate.dispatch_count, 1)
        self.assertTrue(all(kind == "ok" for kind, _ in results), results)
        self.assertEqual(results[0][1], results[1][1])


@unittest.skipUnless(os.environ.get("E1C_REAL_IPC") == "1", "set E1C_REAL_IPC=1 for real pipe test")
class C4RealProcessTests(unittest.TestCase):
    """Real cross-process IPC with OS-backed identity (environment-gated)."""

    def test_P01_standalone_journal_process_full_chain(self):
        import uuid
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from online_budget.journal_identity import current_process_identity

        d = Path(tempfile.mkdtemp(prefix="e1c-proc-"))
        self.addCleanup(lambda: shutil.rmtree(d, ignore_errors=True))
        exec_key = Ed25519PrivateKey.generate()
        journal_key = Ed25519PrivateKey.generate()
        ident = current_process_identity()
        pipe = f"e1c-proc-{os.getpid()}-{uuid.uuid4().hex[:8]}"
        config, raw = make_config(
            base_dir=d, journal_key=journal_key, executor_key=exec_key,
            executor_id=EXEC_ID, os_identity=ident.sid, pipe_name=pipe,
            allowed_sid=ident.sid,
        )
        cfg_path = d / "service.json"
        write_service_config_json(cfg_path, raw)
        env = dict(os.environ)
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src") + os.pathsep + env.get("PYTHONPATH", "")
        proc = subprocess.Popen(
            [sys.executable, "-m", "online_budget.journal_service_main", "--config", str(cfg_path)],
            env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        def _cleanup_proc(p):
            if p.poll() is None:
                p.terminate()
                p.wait(timeout=10)
            for stream in (p.stdout, p.stderr):
                if stream is not None:
                    stream.close()
        self.addCleanup(_cleanup_proc, proc)

        client = JournalClient(NamedPipeClient(pipe, connect_retries=200), executor_id=EXEC_ID)
        self.assertEqual(client.verify_integrity(), 0)
        db = d / "exec-store.sqlite3"
        store = ExecutionStore(db)
        state = E1CLocalState(db)
        gate = _StubGateExecutor(key=exec_key, store=store)
        orch = JournalBackedExecutor(
            executor=gate, client=client, store=store, state=state,
            executor_public_key=exec_key.public_key(),
        )
        op = _Pending("op-c-proc")
        receipt = orch.execute_with_journal(
            pending_execution=op, operation_id=op.operation_id,
            binding_digest=op.binding_digest, dispatch_args={},
        )
        self.assertEqual(receipt["payload"]["status"], "SUCCEEDED")
        self.assertEqual(gate.dispatch_count, 1)
        proc.terminate(); proc.wait(timeout=10)
        proc2 = subprocess.Popen(
            [sys.executable, "-m", "online_budget.journal_service_main", "--config", str(cfg_path)],
            env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        self.addCleanup(_cleanup_proc, proc2)
        db2 = d / "exec-store-2.sqlite3"
        store2 = ExecutionStore(db2)
        state2 = E1CLocalState(db2)
        orch2 = JournalBackedExecutor(
            executor=gate, client=client, store=store2, state=state2,
            executor_public_key=exec_key.public_key(),
        )
        recovered = orch2.execute_with_journal(
            pending_execution=op, operation_id=op.operation_id,
            binding_digest=op.binding_digest, dispatch_args={},
        )
        self.assertEqual(recovered, receipt)
        self.assertEqual(gate.dispatch_count, 1)


class AllocationV3IntegrationTests(_Base):
    """B1-4.5: real Service + JournalBackedExecutor + ExecutionStore + recovery.

    The executor gate and IPC channel are local test objects; the Journal
    Service, Journal core, Receipt verification, SQLite stores and recovery
    code paths are the production implementations.
    """

    def setUp(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from online_budget.e1_runtime import compute_cross_layer_admission_digest

        super().setUp()
        self.compute_d_e = compute_cross_layer_admission_digest
        self.issuer_key = Ed25519PrivateKey.generate()
        self.coord_key = Ed25519PrivateKey.generate()
        self.coordinator = "coord-v3"
        self.key_id = "coord-v3-key-1"
        from _e1b_helpers import content_snapshot_id
        self.snapshot = content_snapshot_id(
            coordinator_id=self.coordinator, key_id=self.key_id, key=self.coord_key,
        )
        raw_trust = allocation_trust_raw(
            snapshot_id=self.snapshot, coordinator_id=self.coordinator,
            key_id=self.key_id, key=self.coord_key,
        )
        self.trust = {
            self.snapshot: {
                self.coordinator: {"trusted_keys": {self.key_id: self.coord_key.public_key()}},
            },
        }
        self.service.stop()
        self.config, self.raw = make_config(
            base_dir=self.dir, journal_key=self.journal_key, executor_key=self.exec_key,
            executor_id=EXEC_ID, os_identity=_caller().sid,
            pipe_name=f"e1c-v3-{os.getpid()}", allocation_trust_snapshots=raw_trust,
        )
        self.service = JournalService(self.config, require_os_backed=False).start()
        self.channel = InProcessChannel(self.service, _caller())
        self.client = JournalClient(self.channel, executor_id=EXEC_ID)
        self.gate = _StubGateExecutor(key=self.exec_key, store=self.store, v3=True)
        self.orch = JournalBackedExecutor(
            executor=self.gate, client=self.client, store=self.store, state=self.state,
            executor_public_key=self.exec_key.public_key(),
            allocation_trust_snapshots=self.trust,
            identity_binding=make_identity_binding(EXEC_ID),
        )

    def _authorization(self, oid, binding):
        from online_budget.canonical import b64encode, canonical_json_bytes, digest, public_key_bytes
        from online_budget.executor_authorization import ExecutorAuthorization

        now = 1_800_000_000
        payload = {
            "version": 2,
            "issuer_id": "issuer-v3-r1",
            "authorization_id": f"auth-{oid}",
            "lease_id": binding["lease_id"],
            "operation_id": oid,
            "execution_grant_digest": binding["execution_grant_digest"],
            "gateway_id": binding["gateway_id"],
            "coordinator_id": binding["coordinator_id"],
            "global_budget_id": binding["global_budget_id"],
            "context_digest": binding["context_digest"],
            "executor_id": EXEC_ID,
            "executor_public_key_b64": b64encode(public_key_bytes(self.exec_key.public_key())),
            "executor_public_key_digest": digest({"executor_key": EXEC_ID}),
            "tool_name": binding["tool_name"],
            "tool_schema_hash": binding["tool_schema_hash"],
            "issued_at": now - 20,
            "expires_at": now + 600,
            "arguments_digest": binding["arguments_digest"],
            "canonicalization_version": binding["canonicalization_version"],
        }
        signature = b64encode(self.issuer_key.sign(canonical_json_bytes({
            "domain": "test-executor-authorization-v1", "payload": payload,
        })))
        return ExecutorAuthorization(payload, signature)

    def _attestation(self, oid, binding, authorization):
        from online_budget.canonical import b64encode, canonical_json_bytes
        from online_budget.e1_encoding import fp_to_hex
        from online_budget.metering import MeteringAttestation, compute_metering_quote_digest

        now = 1_800_000_000
        payload = {
            "version": 1,
            "executor_id": EXEC_ID,
            "operation_id": oid,
            "canonicalization_version": binding["canonicalization_version"],
            "tool_name": binding["tool_name"],
            "global_budget_id": binding["global_budget_id"],
            "lease_id": binding["lease_id"],
            "binding_digest": self.compute_d_e.__self__ if False else binding.get("binding_digest", ""),
            "executor_authorization_digest": authorization.authorization_digest,
            "arguments_digest": binding["arguments_digest"],
            "tool_schema_hash": binding["tool_schema_hash"],
            "metering_policy_digest": "sha256:" + "f" * 64,
            "budget_id": fp_to_hex(1),
            "period_id": fp_to_hex(2),
            "P": fp_to_hex(11),
            "Q": 100,
            "c": 2,
            "issued_at": now - 10,
            "expires_at": now + 500,
        }
        # ToolCallBinding.payload() excludes binding_digest; derive it from the
        # object used by the orchestrator rather than trusting a pending claim.
        from online_budget.tool_binding import ToolCallBinding
        binding_obj = ToolCallBinding(**binding)
        binding_obj.validate()
        payload["binding_digest"] = binding_obj.binding_digest
        att = MeteringAttestation(payload, b64encode(self.exec_key.sign(canonical_json_bytes({
            "domain": "test-metering-attestation-v1", "payload": payload,
        }))))
        return att.as_dict(), compute_metering_quote_digest(att)

    def _dispatch_args(self, p):
        return {"executor_authorization": p.authorization.as_dict()}

    def _pending(self, oid):
        p = _Pending(oid)
        authorization = self._authorization(oid, p.binding)
        attestation, quote = self._attestation(oid, p.binding, authorization)
        d_e = self.compute_d_e(p.binding_digest, authorization.authorization_digest, quote)
        p.authorization = authorization
        p.metering_attestation = attestation
        p.metering_quote_digest = quote
        p.cross_layer_digest = d_e
        p.allocation_receipt = allocation_receipt_dict(
            coordinator_id=self.coordinator, coordinator_key_id=self.key_id,
            operation_id=oid, request_digest=d_e,
            budget_receipt_digest=V3_BUDGET_DIGEST, config_snapshot_id=self.snapshot,
            key=self.coord_key,
        )
        return p

    def _v3_receipt(self, p, *, allocation=None):
        allocation = allocation if allocation is not None else p.allocation_receipt
        return receipt_v3(
            executor_id=EXEC_ID, operation_id=p.operation_id,
            binding_digest=p.binding_digest, result=RESULT, key=self.exec_key,
            allocation_receipt_digest=AllocationReceipt.from_dict(allocation).receipt_digest,
            executor_authorization_digest=p.authorization.authorization_digest,
            budget_receipt_digest=V3_BUDGET_DIGEST,
        )

    def _seed_in_journal(self, p):
        receipt = self._v3_receipt(p)
        self.client.append_intent(
            operation_id=p.operation_id, binding_digest=p.binding_digest
        )
        self.client.append_result(
            operation_id=p.operation_id, binding_digest=p.binding_digest,
            result_value=RESULT, execution_receipt=receipt,
            allocation_receipt=p.allocation_receipt,
            cross_layer_digest=p.cross_layer_digest,
            metering_quote_digest=p.metering_quote_digest,
        )
        return receipt

    def _fresh_orch(self, suffix, *, trust=None):
        db = self.dir / f"exec-v3-{suffix}.sqlite3"
        store = ExecutionStore(db)
        state = E1CLocalState(db)
        gate = _StubGateExecutor(key=self.exec_key, store=store, v3=True)
        orch = JournalBackedExecutor(
            executor=gate, client=self.client, store=store, state=state,
            executor_public_key=self.exec_key.public_key(),
            allocation_trust_snapshots=self.trust if trust is None else trust,
            identity_binding=make_identity_binding(EXEC_ID),
        )
        return orch, store, state, gate

    def test_AV3_01_full_chain_writes_v2_envelope_and_original_receipt(self):
        p = self._pending("op-v3-chain")
        receipt = self.orch.execute_with_journal(
            pending_execution=p, operation_id=p.operation_id,
            binding_digest=p.binding_digest, dispatch_args=self._dispatch_args(p),
        )
        self.assertEqual(receipt["payload"]["receipt_version"], 3)
        self.assertEqual(self.gate.dispatch_count, 1)
        entry = self.client.get_entry(operation_id=p.operation_id, phase="RESULT")
        env = entry["envelope"]
        self.assertEqual(env["envelope_version"], 2)
        self.assertEqual(env["allocation_receipt"], p.allocation_receipt)
        self.assertEqual(env["cross_layer_digest"], p.cross_layer_digest)
        self.assertEqual(env["metering_quote_digest"], p.metering_quote_digest)
        self.assertEqual(env["execution_receipt"], receipt)
        self.assertEqual(self.store.get_receipt(p.operation_id), receipt)
        again = self.orch.execute_with_journal(
            pending_execution=p, operation_id=p.operation_id,
            binding_digest=p.binding_digest, dispatch_args=self._dispatch_args(p),
        )
        self.assertEqual(again, receipt)
        self.assertEqual(self.gate.dispatch_count, 1)

    def test_AV3_02_result_in_journal_recovery_restores_original(self):
        p = self._pending("op-v3-recover")
        original = self._seed_in_journal(p)
        orch2, store2, state2, gate2 = self._fresh_orch("recover")
        # C2-C2 / H1': pre-commit a matching Store row before recovery.
        self._seed_store_record(store2, p, original)
        recovered = orch2.execute_with_journal(
            pending_execution=p, operation_id=p.operation_id,
            binding_digest=p.binding_digest, dispatch_args=self._dispatch_args(p),
        )
        self.assertEqual(recovered, original)
        self.assertEqual(gate2.dispatch_count, 0)
        self.assertEqual(store2.get_receipt(p.operation_id), original)
        with state2._db() as con:
            self.assertEqual(state2.get_status(con, p.operation_id)["receipt"], original)

    def test_AV3_03_recovery_invalid_allocation_evidence_blocks_restore(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        p = self._pending("op-v3-bad-rec")
        self.client.append_intent(
            operation_id=p.operation_id, binding_digest=p.binding_digest
        )
        wrong = allocation_receipt_dict(
            coordinator_id=self.coordinator, coordinator_key_id=self.key_id,
            operation_id=p.operation_id, request_digest=p.cross_layer_digest,
            budget_receipt_digest=V3_BUDGET_DIGEST, config_snapshot_id=self.snapshot,
            key=Ed25519PrivateKey.generate(),
        )
        env = {
            "envelope_version": 2,
            "operation_id": p.operation_id,
            "binding_digest": p.binding_digest,
            "result": RESULT,
            "execution_receipt": self._v3_receipt(p, allocation=wrong),
            "allocation_receipt": wrong,
            "cross_layer_digest": p.cross_layer_digest,
            "metering_quote_digest": p.metering_quote_digest,
        }
        # Direct Journal-core append injects a signed entry the Service would
        # have refused; recovery must still re-validate the Allocation evidence.
        self.service._journal.append(
            phase="RESULT", operation_id=p.operation_id, envelope=env
        )
        orch2, store2, state2, gate2 = self._fresh_orch("bad-rec")
        with self.assertRaises(E1CReceiptInvalid) as ctx:
            orch2.execute_with_journal(
                pending_execution=p, operation_id=p.operation_id,
                binding_digest=p.binding_digest, dispatch_args=self._dispatch_args(p),
            )
        self.assertIn("ALLOCATION_INVALID", str(ctx.exception))
        self.assertEqual(gate2.dispatch_count, 0)
        self.assertIsNone(store2.get_receipt(p.operation_id))
        with state2._db() as con:
            self.assertIsNone(state2.get_status(con, p.operation_id))
            self.assertEqual(state2.get_sync(con)["last_applied_seq"], 0)

    def test_AV3_04_replay_invalid_allocation_evidence_fails_closed(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        p1 = self._pending("op-v3-replay-a")
        self._seed_in_journal(p1)
        p2 = self._pending("op-v3-replay-b")
        self.client.append_intent(
            operation_id=p2.operation_id, binding_digest=p2.binding_digest
        )
        wrong = allocation_receipt_dict(
            coordinator_id=self.coordinator, coordinator_key_id=self.key_id,
            operation_id=p2.operation_id, request_digest=p2.cross_layer_digest,
            budget_receipt_digest=V3_BUDGET_DIGEST, config_snapshot_id=self.snapshot,
            key=Ed25519PrivateKey.generate(),
        )
        env = {
            "envelope_version": 2,
            "operation_id": p2.operation_id,
            "binding_digest": p2.binding_digest,
            "result": RESULT,
            "execution_receipt": self._v3_receipt(p2, allocation=wrong),
            "allocation_receipt": wrong,
            "cross_layer_digest": p2.cross_layer_digest,
            "metering_quote_digest": p2.metering_quote_digest,
        }
        self.service._journal.append(
            phase="RESULT", operation_id=p2.operation_id, envelope=env
        )
        orch2, store2, state2, gate2 = self._fresh_orch("replay")
        # C2-C2 / H1': the valid prefix RESULT (p1) must reconcile against an
        # existing Store row so replay actually writes p1's state before the
        # p2 allocation failure; the failure must roll that prefix write back.
        p1_receipt = self.client.get_entry(
            operation_id=p1.operation_id, phase="RESULT"
        )["envelope"]["execution_receipt"]
        self._seed_store_record(store2, p1, p1_receipt)
        cp1 = self.client.get_checkpoint(seq=1)
        with state2.write_lock() as con:
            state2.set_sync(con, last_applied_seq=1,
                            last_checkpoint_digest=cp1["checkpoint_digest"])
        with self.assertRaises(E1CReceiptInvalid):
            orch2.execute_with_journal(
                pending_execution=p2, operation_id=p2.operation_id,
                binding_digest=p2.binding_digest, dispatch_args=self._dispatch_args(p2),
            )
        self.assertEqual(gate2.dispatch_count, 0)
        self.assertIsNone(store2.get_receipt(p2.operation_id))
        with state2._db() as con:
            # p1's prefix state write is rolled back with the whole transaction;
            # cursor stays at 1 and no p1 status survives.
            self.assertIsNone(state2.get_status(con, p1.operation_id))
            self.assertIsNone(state2.get_status(con, p2.operation_id))
            self.assertEqual(state2.get_sync(con)["last_applied_seq"], 1)

    def test_AV3_05_incomplete_evidence_is_rejected_before_dispatch(self):
        p = self._pending("op-v3-no-evidence")
        p.cross_layer_digest = None
        with self.assertRaises(E1CFailClosed) as ctx:
            self.orch.execute_with_journal(
                pending_execution=p, operation_id=p.operation_id,
                binding_digest=p.binding_digest, dispatch_args=self._dispatch_args(p),
            )
        self.assertEqual(ctx.exception.code, "PRE_DISPATCH_EVIDENCE_FORMAT")
        self.assertEqual(self.gate.dispatch_count, 0)
        self.assertIsNone(self.client.get_entry(operation_id=p.operation_id, phase="INTENT"))
        self.assertIsNone(self.client.get_entry(operation_id=p.operation_id, phase="RESULT"))
        self.assertIsNone(self.store.get_receipt(p.operation_id))
        with self.state._db() as con:
            self.assertEqual(self.state.get_sync(con)["last_applied_seq"], 0)

    def test_AV3_06_ipc_frame_limit_applies_to_v2_envelope(self):
        from online_budget.journal_ipc import IPCError, MAX_FRAME_BYTES, decode_frame, encode_frame

        p = self._pending("op-v3-frame")
        env = {
            "envelope_version": 2,
            "operation_id": p.operation_id,
            "binding_digest": p.binding_digest,
            "result": RESULT,
            "execution_receipt": self._v3_receipt(p),
            "allocation_receipt": p.allocation_receipt,
            "cross_layer_digest": p.cross_layer_digest,
            "metering_quote_digest": p.metering_quote_digest,
        }
        frame = encode_frame({"method": "append_result", "params": {"envelope": env}})
        self.assertLess(len(frame), MAX_FRAME_BYTES)
        self.assertEqual(decode_frame(frame)["params"]["envelope"], env)
        huge = {"method": "append_result", "params": {"envelope": {"blob": "x" * MAX_FRAME_BYTES}}}
        with self.assertRaises(IPCError) as ctx:
            encode_frame(huge)
        self.assertEqual(ctx.exception.code, "FRAME_TOO_LARGE")

    def test_AV3_07_v2_receipt_envelope_v1_still_compatible(self):
        p = _Pending("op-v2-compat")
        old_receipt = receipt_v2(
            executor_id=EXEC_ID, operation_id=p.operation_id,
            binding_digest=p.binding_digest, result=RESULT, key=self.exec_key,
        )
        self.client.append_intent(
            operation_id=p.operation_id, binding_digest=p.binding_digest
        )
        self.client.append_result(
            operation_id=p.operation_id, binding_digest=p.binding_digest,
            result_value=RESULT, execution_receipt=old_receipt,
        )
        env = self.client.get_entry(operation_id=p.operation_id, phase="RESULT")["envelope"]
        self.assertNotIn("envelope_version", env)
        self.assertEqual(set(env), {"operation_id", "binding_digest", "result", "execution_receipt"})
        self.assertEqual(self.client.verify_integrity(), 2)

    # ------------------------------------------------------------------ R1 //
    def _assert_pre_dispatch_rejected(self, p, code):
        with self.assertRaises(E1CFailClosed) as ctx:
            self.orch.execute_with_journal(
                pending_execution=p, operation_id=p.operation_id,
                binding_digest=p.binding_digest, dispatch_args=self._dispatch_args(p),
            )
        self.assertEqual(ctx.exception.code, code)
        self.assertEqual(self.gate.dispatch_count, 0)
        self.assertIsNone(self.client.get_entry(operation_id=p.operation_id, phase="INTENT"))
        self.assertIsNone(self.client.get_entry(operation_id=p.operation_id, phase="RESULT"))
        self.assertIsNone(self.store.get_receipt(p.operation_id))
        with self.state._db() as con:
            self.assertEqual(self.state.get_sync(con)["last_applied_seq"], 0)

    def test_AV3_08_predispatch_evidence_matches_recomputed_values(self):
        p = self._pending("op-v3-r1-ok")
        expected_alloc_digest = AllocationReceipt.from_dict(p.allocation_receipt).receipt_digest
        receipt = self.orch.execute_with_journal(
            pending_execution=p, operation_id=p.operation_id,
            binding_digest=p.binding_digest, dispatch_args=self._dispatch_args(p),
        )
        self.assertEqual(self.gate.dispatch_count, 1)
        self.assertEqual(receipt["payload"]["receipt_version"], 3)
        self.assertEqual(receipt["payload"]["allocation_receipt_digest"], expected_alloc_digest)
        env = self.client.get_entry(operation_id=p.operation_id, phase="RESULT")["envelope"]
        self.assertEqual(env["cross_layer_digest"], p.cross_layer_digest)
        self.assertEqual(env["metering_quote_digest"], p.metering_quote_digest)
        self.assertEqual(self.store.get_receipt(p.operation_id), receipt)
        with self.state._db() as con:
            self.assertGreater(self.state.get_sync(con)["last_applied_seq"], 0)

    def test_AV3_09_R1_01_missing_cross_layer_digest_rejected_before_dispatch(self):
        p = self._pending("op-v3-r1-01")
        p.cross_layer_digest = None
        self._assert_pre_dispatch_rejected(p, "PRE_DISPATCH_EVIDENCE_FORMAT")

    def test_AV3_10_R1_02_wrong_cross_layer_digest_rejected_before_dispatch(self):
        p = self._pending("op-v3-r1-02")
        p.cross_layer_digest = "sha256:" + "c" * 64
        self._assert_pre_dispatch_rejected(p, "PRE_DISPATCH_CROSS_LAYER_MISMATCH")

    def test_AV3_11_R1_03_wrong_metering_digest_rejected_before_dispatch(self):
        p = self._pending("op-v3-r1-03")
        p.metering_quote_digest = "sha256:" + "e" * 64
        self._assert_pre_dispatch_rejected(p, "PRE_DISPATCH_METERING_MISMATCH")

    def test_AV3_12_R1_04_missing_allocation_receipt_rejected_before_dispatch(self):
        p = self._pending("op-v3-r1-04")
        p.allocation_receipt = None
        self._assert_pre_dispatch_rejected(p, "PRE_DISPATCH_ALLOCATION_RECEIPT_MISSING")

    def test_AV3_13_R1_05_allocation_request_digest_mismatch_rejected_before_dispatch(self):
        p = self._pending("op-v3-r1-05")
        p.allocation_receipt = allocation_receipt_dict(
            coordinator_id=self.coordinator, coordinator_key_id=self.key_id,
            operation_id=p.operation_id, request_digest="sha256:" + "9" * 64,
            budget_receipt_digest=V3_BUDGET_DIGEST, config_snapshot_id=self.snapshot,
            key=self.coord_key,
        )
        self._assert_pre_dispatch_rejected(p, "PRE_DISPATCH_ALLOCATION_REQUEST_MISMATCH")

    def test_AV3_14_R1_06_malformed_allocation_receipt_rejected_before_dispatch(self):
        p = self._pending("op-v3-r1-06")
        p.allocation_receipt = {"payload": {"receipt_version": 1}, "signature_b64": "x"}
        self._assert_pre_dispatch_rejected(p, "PRE_DISPATCH_ALLOCATION_RECEIPT_MALFORMED")

    # --------------------------------------------------------------- R1-R2 //
    def _frozen_evidence(self, p):
        binding = derive_request_identity(p)[2]
        return _precompute_journal_evidence(
            executor=self.gate, pending=p, binding=binding, dispatch_args=self._dispatch_args(p)
        )

    def _assert_deeply_detached(self, frozen, original):
        from collections.abc import Mapping
        from types import MappingProxyType

        if isinstance(original, Mapping):
            self.assertIsInstance(frozen, MappingProxyType)
            self.assertIsNot(frozen, original)
            for key, value in original.items():
                self._assert_deeply_detached(frozen[key], value)
        elif isinstance(original, list):
            self.assertIsInstance(frozen, tuple)
            self.assertIsNot(frozen, original)
            self.assertEqual(len(frozen), len(original))
            for frozen_item, original_item in zip(frozen, original):
                self._assert_deeply_detached(frozen_item, original_item)
        else:
            self.assertEqual(frozen, original)

    def test_AV3_15_R1R2_nested_mutation_does_not_change_snapshot(self):
        p = self._pending("op-v3-r1r2-immutable")
        evidence = self._frozen_evidence(p)
        self.assertIsNotNone(evidence)
        original = p.allocation_receipt
        snapshot = evidence.allocation_receipt
        self.assertIsNot(snapshot, original)
        self.assertIsNot(snapshot["payload"], original["payload"])
        before = dict(snapshot["payload"])

        original["payload"]["operation_id"] = "tampered-after-precheck"
        self.assertEqual(snapshot["payload"]["operation_id"], p.operation_id)
        self.assertEqual(dict(snapshot["payload"]), before)
        with self.assertRaises(TypeError):
            snapshot["payload"]["operation_id"] = "tampered-again"

        envelope_copy = evidence.allocation_receipt_for_envelope()
        self.assertIsInstance(envelope_copy, dict)
        self.assertIsNot(envelope_copy["payload"], original["payload"])
        self.assertEqual(envelope_copy["payload"]["operation_id"], p.operation_id)

    def test_AV3_16_R1R2_all_nested_levels_are_detached(self):
        from types import MappingProxyType

        p = self._pending("op-v3-r1r2-nested")
        evidence = self._frozen_evidence(p)
        self.assertIsNotNone(evidence)
        self._assert_deeply_detached(evidence.allocation_receipt, p.allocation_receipt)

        synthetic = {"payload": {"items": [{"amount": 2}, {"amount": 3}]}}
        frozen = _deep_freeze(synthetic)
        self.assertIsInstance(frozen["payload"]["items"], tuple)
        self.assertIsInstance(frozen["payload"]["items"][0], MappingProxyType)
        self._assert_deeply_detached(frozen, synthetic)
        synthetic["payload"]["items"][0]["amount"] = 99
        self.assertEqual(frozen["payload"]["items"][0]["amount"], 2)

    def test_AV3_17_R1R2_hook_uses_detached_snapshot_and_journal_accepts_it(self):
        p = self._pending("op-v3-r1r2-hook")
        orch, store, state, gate = self._fresh_orch("r1r2-hook")
        capturing = _CapturingJournalBackedExecutor(
            executor=gate, client=self.client, store=store, state=state,
            executor_public_key=self.exec_key.public_key(),
            allocation_trust_snapshots=self.trust,
            identity_binding=make_identity_binding(EXEC_ID),
        )
        receipt = capturing.execute_with_journal(
            pending_execution=p, operation_id=p.operation_id,
            binding_digest=p.binding_digest, dispatch_args=self._dispatch_args(p),
        )
        captured = capturing.hook_allocation_receipt
        self.assertIsNotNone(captured)
        self.assertIsNot(captured, p.allocation_receipt)
        self.assertIsNot(captured["payload"], p.allocation_receipt["payload"])
        self.assertEqual(gate.dispatch_count, 1)
        self.assertEqual(receipt["payload"]["receipt_version"], 3)
        self.assertEqual(
            receipt["payload"]["allocation_receipt_digest"],
            AllocationReceipt.from_dict(p.allocation_receipt).receipt_digest,
        )
        entry = self.client.get_entry(operation_id=p.operation_id, phase="RESULT")
        env = entry["envelope"]
        self.assertEqual(env["allocation_receipt"]["payload"]["operation_id"], p.operation_id)
        self.assertEqual(env["cross_layer_digest"], p.cross_layer_digest)
        self.assertEqual(env["metering_quote_digest"], p.metering_quote_digest)
        self.assertGreaterEqual(self.client.verify_integrity(), 2)

    def test_AV3_18_R1R2R1_plain_pending_copy_is_detached(self):
        p = self._pending("op-v3-r1r2r1-plain")
        evidence = self._frozen_evidence(p)
        self.assertIsNotNone(evidence)
        execution_input = _detached_pending_execution(
            pending=p, allocation_receipt=evidence.allocation_receipt_for_envelope()
        )
        self.assertIsNot(execution_input, p)
        self.assertIsNot(execution_input.allocation_receipt, p.allocation_receipt)
        self.assertIsNot(execution_input.allocation_receipt["payload"], p.allocation_receipt["payload"])
        self.assertIsNot(execution_input.binding, p.binding)
        self.assertIsNot(execution_input.metering_attestation, p.metering_attestation)

        receipt_before = dict(execution_input.allocation_receipt["payload"])
        binding_before = dict(execution_input.binding)
        p.allocation_receipt["payload"]["operation_id"] = "tampered-plain-pending"
        p.binding["__tamper__"] = 1
        p.metering_attestation["__tamper__"] = 1
        self.assertEqual(dict(execution_input.allocation_receipt["payload"]), receipt_before)
        self.assertEqual(execution_input.binding, binding_before)
        self.assertNotIn("__tamper__", execution_input.metering_attestation)
        self.assertEqual(
            execution_input.allocation_receipt["payload"]["operation_id"], p.operation_id
        )


class _CapturingJournalBackedExecutor(JournalBackedExecutor):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.hook_allocation_receipt = None

    def _append_result_hook(self, **kwargs):
        self.hook_allocation_receipt = kwargs.get("allocation_receipt")
        return super()._append_result_hook(**kwargs)


class _TamperOnIntentClient(JournalClient):
    """Mutate the caller-owned PendingExecution at the real append_intent call."""

    def __init__(self, *args, target: Any, tamper_operation_id: str, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.target = target
        self.tamper_operation_id = tamper_operation_id
        self.tampered = False

    def append_intent(self, *, operation_id: str, binding_digest: str) -> dict[str, Any]:
        if not self.tampered:
            self.target.allocation_receipt["payload"]["operation_id"] = self.tamper_operation_id
            self.tampered = True
        return super().append_intent(operation_id=operation_id, binding_digest=binding_digest)


class _CountingLocalRegistry(LocalToolRegistry):
    def __init__(self):
        super().__init__()
        self.dispatch_count = 0

    def dispatch(self, name, arguments):
        self.dispatch_count += 1
        return super().dispatch(name, arguments)


class PreDispatchRealExecutorTests(unittest.TestCase):
    # B1-4.5-R1: real TrustedToolExecutor + real JournalBackedExecutor chain.
    # The D11 receipt is a locally signed Python test object, not a Halo2 proof.

    NOW = 1800000000
    EXECUTOR_ID = "executor-r1-real"
    COORDINATOR = "coordinator-r1-real"
    GATEWAY = "gateway-r1-real"
    BUDGET = "budget-r1-real"
    LEASE = "lease-r1-real"
    ARGS = {"invoice_id": "INV-R1-REAL"}
    ALLOC_KEY_ID = "alloc-r1-real-key"
    D11_KEY_ID = "d11-r1-real-key"

    def setUp(self):
        import hashlib
        import os
        import tempfile

        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from online_budget.canonical import b64encode, canonical_json_bytes, digest
        from online_budget.e1_encoding import fp_to_hex
        from online_budget.e1_receipts import RECEIPT_DOMAIN, RECEIPT_SIGN_DOMAIN
        from online_budget.e1_runtime import PendingExecution, compute_cross_layer_admission_digest
        from online_budget.executor import LocalToolRegistry, TrustedToolExecutor
        from online_budget.executor_authorization import issue_executor_authorization
        from online_budget.grants import ToolPermission, issue_online_lease_grant
        from online_budget.metering import (
            BudgetScope, compute_metering_quote_digest, issue_metering_attestation,
            sign_metering_policy, verify_metering_policy,
        )
        from online_budget.receipts import sign_budget_receipt
        from online_budget.tool_binding import build_tool_call_binding
        from online_budget.allocation_receipts import sign_allocation_receipt
        from _e1b_helpers import allocation_trust_raw, make_config, simulated_caller

        self.tmp = tempfile.TemporaryDirectory(prefix="r1-real-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.issuer = Ed25519PrivateKey.generate()
        self.executor_key = Ed25519PrivateKey.generate()
        self.coord_key = Ed25519PrivateKey.generate()
        self.d11_key = Ed25519PrivateKey.generate()
        self.alloc_key = Ed25519PrivateKey.generate()
        self.journal_key = Ed25519PrivateKey.generate()
        self.registry = _CountingLocalRegistry()
        self.schema_hash = self.registry.schema_hash("invoice_review")
        self.context_digest = digest({"tenant": "tenant-r1-real"})

        self.lease = issue_online_lease_grant(
            self.issuer, issuer_id="issuer-r1-real", grant_id="grant-r1-real",
            lease_id=self.LEASE, nonce="nonce-r1-real", global_budget_id=self.BUDGET,
            quota_limit=10, issued_at=self.NOW - 100, expires_at=self.NOW + 1000,
            coordinator_audience=self.COORDINATOR,
            allowed_gateway_ids=(self.GATEWAY,), subject_id="agent-r1-real",
            context_digest=self.context_digest,
            allowed_tools=(ToolPermission("invoice_review", self.schema_hash),),
        )
        self.execution = self._make_execution()
        self.binding = build_tool_call_binding(
            operation_id="op-r1-real", gateway_id=self.GATEWAY,
            coordinator_id=self.COORDINATOR, online_lease_grant=self.lease,
            execution_grant=self.execution, tool_name="invoice_review",
            tool_schema_hash=self.schema_hash, arguments=self.ARGS,
            executor_id=self.EXECUTOR_ID,
        )
        self.authorization = issue_executor_authorization(
            self.issuer, issuer_id="issuer-r1-real", authorization_id="auth-r1-real",
            online_lease_grant=self.lease, execution_grant=self.execution,
            gateway_id=self.GATEWAY, coordinator_id=self.COORDINATOR,
            executor_id=self.EXECUTOR_ID, executor_public_key=self.executor_key.public_key(),
            tool_name="invoice_review", tool_schema_hash=self.schema_hash,
            issued_at=self.NOW - 50, expires_at=self.NOW + 800, arguments=self.ARGS,
        )
        self.policy = sign_metering_policy(
            self.issuer, issuer_id="issuer-r1-real", policy_version="v-r1-1",
            P=fp_to_hex(11),
            entries=[{"tool_name": "invoice_review", "tool_schema_hash": self.schema_hash, "cost": 2}],
        )
        self.verified_policy = verify_metering_policy(self.policy, self.issuer.public_key())
        self.scope = BudgetScope(
            global_budget_id=self.BUDGET, lease_id=self.LEASE,
            budget_id=fp_to_hex(1), period_id=fp_to_hex(2), Q=10, P=fp_to_hex(11),
        )
        self.attestation = issue_metering_attestation(
            executor_private_key=self.executor_key, executor_id=self.EXECUTOR_ID,
            operation_id="op-r1-real", binding=self.binding, authorization=self.authorization,
            tool_name="invoice_review", tool_schema_hash=self.schema_hash,
            budget_scope=self.scope, verified_policy=self.verified_policy,
            issued_at=self.NOW - 20, expires_at=self.NOW + 600,
        )
        self.quote_digest = compute_metering_quote_digest(self.attestation)
        self.d_e = compute_cross_layer_admission_digest(
            self.binding.binding_digest, self.authorization.authorization_digest, self.quote_digest
        )
        self.budget = sign_budget_receipt(
            {
                "receipt_version": 1, "coordinator_id": self.COORDINATOR,
                "coordinator_key_id": "coord-r1-real-key", "global_budget_id": self.BUDGET,
                "global_sequence": 1, "gateway_id": self.GATEWAY, "lease_id": self.LEASE,
                "global_lease_grant_digest": self.binding.global_lease_grant_digest,
                "execution_grant_digest": self.binding.execution_grant_digest,
                "operation_id": "op-r1-real", "request_digest": self.d_e,
                "lease_used_count": 1, "global_used_count": 1, "committed_at": self.NOW,
            },
            self.coord_key,
        )
        self.d11_receipt = self._make_d11_receipt()
        from _e1b_helpers import content_snapshot_id
        self.snapshot = content_snapshot_id(
            coordinator_id=self.COORDINATOR, key_id=self.ALLOC_KEY_ID, key=self.alloc_key,
        )
        self.allocation = sign_allocation_receipt(
            {
                "receipt_version": 1, "coordinator_id": self.COORDINATOR,
                "coordinator_key_id": self.ALLOC_KEY_ID, "operation_id": "op-r1-real",
                "request_digest": self.d_e,
                "budget_receipt_digest": self.budget.receipt_digest,
                "config_snapshot_id": self.snapshot, "resource_root_id": "root-r1-real",
                "resource_owner_id": "owner-r1-real", "scope_id": "scope-r1-real", "amount": 2,
            },
            self.alloc_key,
        )
        self.pending = PendingExecution(
            operation_id="op-r1-real", tool_name="invoice_review", arguments=dict(self.ARGS),
            binding=self.binding.payload(), metering_attestation=self.attestation.as_dict(),
            metering_quote_digest=self.quote_digest, cross_layer_digest=self.d_e,
            d10_budget_receipt=self.budget.as_dict(), d11_transition_receipt=self.d11_receipt,
            allocation_receipt=self.allocation.as_dict(),
        )
        self.dispatch_args = {
            "online_lease_grant": self.lease,
            "execution_grant": self.execution,
            "executor_authorization": self.authorization,
            "metering_policy": self.policy,
            "budget_scope": self.scope,
        }

        caller = simulated_caller("TESTHOST\\exec_acct")
        raw_trust = allocation_trust_raw(
            snapshot_id=self.snapshot, coordinator_id=self.COORDINATOR,
            key_id=self.ALLOC_KEY_ID, key=self.alloc_key,
        )
        self.config, _raw = make_config(
            base_dir=self.root, journal_key=self.journal_key,
            executor_key=self.executor_key, executor_id=self.EXECUTOR_ID,
            os_identity=caller.sid, pipe_name=f"r1-real-{os.getpid()}",
            allocation_trust_snapshots=raw_trust,
        )
        self.service = JournalService(self.config, require_os_backed=False).start()
        self.addCleanup(self.service.stop)
        self.client = JournalClient(InProcessChannel(self.service, caller), executor_id=self.EXECUTOR_ID)
        self.db = self.root / "exec-real.sqlite3"
        self.store = ExecutionStore(self.db)
        self.state = E1CLocalState(self.db)
        self.executor = TrustedToolExecutor(
            executor_id=self.EXECUTOR_ID, issuer_public_key=self.issuer.public_key(),
            coordinator_public_key=self.coord_key.public_key(),
            executor_private_key=self.executor_key, database_path=self.db,
            registry=self.registry, clock=lambda: self.NOW,
            authorization_policy="authorization_required", e1_required=True,
            d11_coordinator_public_keys={self.D11_KEY_ID: self.d11_key.public_key()},
            allocation_required=True,
            trusted_allocation_keys={self.ALLOC_KEY_ID: self.alloc_key.public_key()},
            trusted_allocation_config_snapshot_id=self.snapshot,
        )
        self.trust = {
            self.snapshot: {
                self.COORDINATOR: {"trusted_keys": {self.ALLOC_KEY_ID: self.alloc_key.public_key()}},
            },
        }
        self.orch = JournalBackedExecutor(
            executor=self.executor, client=self.client, store=self.store, state=self.state,
            executor_public_key=self.executor_key.public_key(),
            allocation_trust_snapshots=self.trust,
            identity_binding=make_identity_binding(self.EXECUTOR_ID),
        )

    def _make_execution(self):
        from online_budget.canonical import b64encode, canonical_json_bytes
        import hashlib

        unsigned = {
            "version": 2, "issuer_id": self.lease.issuer_id, "grant_id": self.lease.grant_id,
            "lease_id": self.lease.lease_id, "subject_id": self.lease.subject_id,
            "audience": self.GATEWAY, "context_digest": self.lease.context_digest,
            "issued_at": self.lease.issued_at, "expires_at": self.lease.expires_at,
            "quota_limit": self.lease.quota_limit, "nonce": self.lease.nonce,
            "allowed_tools": [p.as_dict() for p in self.lease.allowed_tools],
            "parent_authorization_digest": hashlib.sha256(b"r1-real").hexdigest(),
            "parent_authorization_nonce": "parent-r1-real", "operation_id": "op-r1-real",
        }
        return {**unsigned, "signature_b64": b64encode(self.issuer.sign(canonical_json_bytes(unsigned)))}

    def _make_d11_receipt(self):
        from online_budget.canonical import b64encode, canonical_json_bytes
        from online_budget.e1_encoding import canonical_digest, fp_to_hex
        from online_budget.e1_receipts import RECEIPT_DOMAIN, RECEIPT_SIGN_DOMAIN

        unsigned = {
            "operation_id": "op-r1-real", "binding_digest": self.binding.binding_digest,
            "metering_quote_digest": self.quote_digest,
            "budget_id": fp_to_hex(1), "period_id": fp_to_hex(2), "state_version": 1,
            "new_commitment": fp_to_hex(3), "nullifier": fp_to_hex(4),
            "coordinator_key_id": self.D11_KEY_ID,
        }
        transition_digest = canonical_digest(RECEIPT_DOMAIN, unsigned)
        signature = b64encode(self.d11_key.sign(canonical_json_bytes({
            "domain": RECEIPT_SIGN_DOMAIN, "transition_digest": transition_digest,
        })))
        return {**unsigned, "transition_digest": transition_digest, "coordinator_signature": signature}

    def _execute(self):
        return self.orch.execute_with_journal(
            pending_execution=self.pending, operation_id=self.pending.operation_id,
            binding_digest=self.binding.binding_digest, dispatch_args=self.dispatch_args,
        )

    def test_real_chain_valid_v3_dispatches_once_and_persists_recomputed_evidence(self):
        receipt = self._execute()
        self.assertEqual(self.registry.dispatch_count, 1)
        self.assertEqual(receipt["payload"]["receipt_version"], 3)
        self.assertEqual(
            receipt["payload"]["allocation_receipt_digest"], self.allocation.receipt_digest
        )
        env = self.client.get_entry(operation_id=self.pending.operation_id, phase="RESULT")["envelope"]
        self.assertEqual(env["cross_layer_digest"], self.d_e)
        self.assertEqual(env["metering_quote_digest"], self.quote_digest)
        self.assertEqual(self.store.get_receipt(self.pending.operation_id), receipt)
        with self.state._db() as con:
            self.assertGreater(self.state.get_sync(con)["last_applied_seq"], 0)

    def test_real_chain_wrong_cross_layer_digest_is_rejected_before_dispatch(self):
        from dataclasses import replace

        self.pending = replace(self.pending, cross_layer_digest="sha256:" + "d" * 64)
        with self.assertRaises(E1CFailClosed) as ctx:
            self._execute()
        self.assertEqual(ctx.exception.code, "PRE_DISPATCH_CROSS_LAYER_MISMATCH")
        self.assertEqual(self.registry.dispatch_count, 0)
        self.assertIsNone(self.client.get_entry(operation_id=self.pending.operation_id, phase="INTENT"))
        self.assertIsNone(self.client.get_entry(operation_id=self.pending.operation_id, phase="RESULT"))
        self.assertIsNone(self.store.get_receipt(self.pending.operation_id))
        with self.state._db() as con:
            self.assertEqual(self.state.get_sync(con)["last_applied_seq"], 0)


    # ----------------------------------------------------------- R1-R2 //
    def _assert_required_rejected_before_intent(self, code):
        with self.assertRaises(E1CFailClosed) as ctx:
            self._execute()
        self.assertEqual(ctx.exception.code, code)
        self.assertEqual(self.registry.dispatch_count, 0)
        self.assertIsNone(self.client.get_entry(operation_id=self.pending.operation_id, phase="INTENT"))
        self.assertIsNone(self.client.get_entry(operation_id=self.pending.operation_id, phase="RESULT"))
        self.assertIsNone(self.store.get_receipt(self.pending.operation_id))
        with self.state._db() as con:
            self.assertEqual(self.state.get_sync(con)["last_applied_seq"], 0)

    def test_real_chain_R1R2_required_mode_all_evidence_missing_rejected_before_intent(self):
        from dataclasses import replace

        self.pending = replace(
            self.pending,
            allocation_receipt=None, cross_layer_digest=None, metering_quote_digest=None,
        )
        self._assert_required_rejected_before_intent(
            "PRE_DISPATCH_ALLOCATION_EVIDENCE_MISSING_REQUIRED"
        )

    def test_real_chain_R1R2_required_mode_partial_evidence_missing_rejected_before_intent(self):
        from dataclasses import replace

        self.pending = replace(self.pending, allocation_receipt=None)
        self._assert_required_rejected_before_intent(
            "PRE_DISPATCH_ALLOCATION_EVIDENCE_INCOMPLETE_REQUIRED"
        )

    def test_real_chain_R1R2_optional_mode_all_evidence_missing_uses_ordinary_e1(self):
        from dataclasses import replace

        from online_budget.executor import TrustedToolExecutor

        ordinary_executor = TrustedToolExecutor(
            executor_id=self.EXECUTOR_ID, issuer_public_key=self.issuer.public_key(),
            coordinator_public_key=self.coord_key.public_key(),
            executor_private_key=self.executor_key, database_path=self.db,
            registry=self.registry, clock=lambda: self.NOW,
            authorization_policy="authorization_required", e1_required=True,
            d11_coordinator_public_keys={self.D11_KEY_ID: self.d11_key.public_key()},
            allocation_required=False,
        )
        ordinary_orch = JournalBackedExecutor(
            executor=ordinary_executor, client=self.client, store=self.store, state=self.state,
            executor_public_key=self.executor_key.public_key(),
            allocation_trust_snapshots=self.trust,
            identity_binding=make_identity_binding(self.EXECUTOR_ID),
        )
        pending = replace(
            self.pending,
            allocation_receipt=None, cross_layer_digest=None, metering_quote_digest=None,
        )
        receipt = ordinary_orch.execute_with_journal(
            pending_execution=pending, operation_id=pending.operation_id,
            binding_digest=self.binding.binding_digest, dispatch_args=self.dispatch_args,
        )
        self.assertEqual(self.registry.dispatch_count, 1)
        self.assertEqual(receipt["payload"]["receipt_version"], 2)
        self.assertNotIn("allocation_receipt_digest", receipt["payload"])
        entry = self.client.get_entry(operation_id=pending.operation_id, phase="RESULT")
        self.assertEqual(
            set(entry["envelope"]),
            {"operation_id", "binding_digest", "result", "execution_receipt"},
        )
        self.assertEqual(self.store.get_receipt(pending.operation_id), receipt)

    def test_real_chain_R1R2R1_dataclass_pending_copy_is_detached(self):
        from online_budget.journal_backed_executor import _precompute_journal_evidence

        evidence = _precompute_journal_evidence(
            executor=self.executor, pending=self.pending, binding=self.binding,
            dispatch_args=self.dispatch_args,
        )
        self.assertIsNotNone(evidence)
        execution_input = _detached_pending_execution(
            pending=self.pending, allocation_receipt=evidence.allocation_receipt_for_envelope()
        )
        self.assertIsNot(execution_input, self.pending)
        self.assertIsNot(execution_input.allocation_receipt, self.pending.allocation_receipt)
        self.assertIsNot(
            execution_input.allocation_receipt["payload"], self.pending.allocation_receipt["payload"]
        )
        for field in (
            "arguments", "binding", "metering_attestation",
            "d10_budget_receipt", "d11_transition_receipt",
        ):
            self.assertIsNot(
                getattr(execution_input, field), getattr(self.pending, field), field
            )
        receipt_before = dict(execution_input.allocation_receipt["payload"])
        arguments_before = dict(execution_input.arguments)
        self.pending.allocation_receipt["payload"]["operation_id"] = "tampered-dataclass"
        self.pending.arguments["__tamper__"] = 1
        self.assertEqual(dict(execution_input.allocation_receipt["payload"]), receipt_before)
        self.assertEqual(execution_input.arguments, arguments_before)

    def test_real_chain_R1R2R1_original_tampered_at_intent_uses_preflight_snapshot(self):
        tamper_id = "tampered-at-append-intent"
        client = _TamperOnIntentClient(
            self.client._channel, executor_id=self.EXECUTOR_ID,
            target=self.pending, tamper_operation_id=tamper_id,
        )
        orch = JournalBackedExecutor(
            executor=self.executor, client=client, store=self.store, state=self.state,
            executor_public_key=self.executor_key.public_key(),
            allocation_trust_snapshots=self.trust,
            identity_binding=make_identity_binding(self.EXECUTOR_ID),
        )
        receipt = orch.execute_with_journal(
            pending_execution=self.pending, operation_id=self.pending.operation_id,
            binding_digest=self.binding.binding_digest, dispatch_args=self.dispatch_args,
        )

        # The attack window really happened: the caller-owned object was mutated.
        self.assertTrue(client.tampered)
        self.assertEqual(self.pending.allocation_receipt["payload"]["operation_id"], tamper_id)

        # Real Executor still verified the preflight snapshot and dispatched once.
        self.assertEqual(self.registry.dispatch_count, 1)
        self.assertEqual(receipt["payload"]["receipt_version"], 3)
        self.assertEqual(
            receipt["payload"]["allocation_receipt_digest"], self.allocation.receipt_digest
        )

        # Journal RESULT holds the same preflight evidence, not the tampered object.
        entry = client.get_entry(operation_id=self.pending.operation_id, phase="RESULT")
        env = entry["envelope"]
        self.assertEqual(env["allocation_receipt"]["payload"]["operation_id"], self.pending.operation_id)
        self.assertEqual(
            AllocationReceipt.from_dict(env["allocation_receipt"]).receipt_digest,
            self.allocation.receipt_digest,
        )
        self.assertEqual(
            receipt["payload"]["allocation_receipt_digest"],
            AllocationReceipt.from_dict(env["allocation_receipt"]).receipt_digest,
        )
        self.assertEqual(env["cross_layer_digest"], self.d_e)
        self.assertEqual(env["metering_quote_digest"], self.quote_digest)
        self.assertGreaterEqual(client.verify_integrity(), 2)
        self.assertEqual(self.store.get_receipt(self.pending.operation_id), receipt)


class C2C1ReconciliationTests(_Base):
    """C2-C1: full four-field reconciliation at the P-10 idempotency boundary.

    Every negative test tampers real SQLite rows (state and store share one DB),
    then re-enters ``execute_with_journal`` and asserts BOTH the fail-closed code
    and the unchanged on-disk state -- never just the exception type.
    """

    def _exec_ok(self, oid="op-c2c1-1"):
        op = self._op(oid)
        receipt = self.orch.execute_with_journal(
            pending_execution=op, operation_id=op.operation_id,
            binding_digest=op.binding_digest, dispatch_args={},
        )
        return op, receipt

    def _retry(self, op):
        return self.orch.execute_with_journal(
            pending_execution=op, operation_id=op.operation_id,
            binding_digest=op.binding_digest, dispatch_args={},
        )

    def _raw_update(self, table, column, value, op_id):
        import sqlite3
        with sqlite3.connect(str(self.store.path)) as con:
            if value is None:
                con.execute(f"UPDATE {table} SET {column}=NULL WHERE operation_id=?", (op_id,))
            else:
                con.execute(f"UPDATE {table} SET {column}=? WHERE operation_id=?", (value, op_id))

    def _raw_delete_store(self, op_id):
        import sqlite3
        with sqlite3.connect(str(self.store.path)) as con:
            con.execute("DELETE FROM executions WHERE operation_id=?", (op_id,))

    def _result_entry_count(self, op_id):
        return sum(
            1 for e in self.client.get_entries_from(seq=1)
            if e.get("phase") == "RESULT" and e.get("operation_id") == op_id
        )

    def _sync(self):
        with self.state._db() as con:
            return self.state.get_sync(con)

    def test_C1_01_full_match_returns_original_without_redispatch(self):
        op, first = self._exec_ok("op-c2c1-01")
        second = self._retry(op)
        self.assertEqual(first, second)
        self.assertEqual(self.gate.dispatch_count, 1)
        self.assertEqual(self._result_entry_count(op.operation_id), 1)
        self.assertEqual(self.store.get_receipt(op.operation_id), first)

    def test_C1_02_store_binding_digest_conflict_rejected(self):
        op, _ = self._exec_ok("op-c2c1-02")
        self._raw_update("executions", "binding_digest", "sha256:" + "c" * 64, op.operation_id)
        with self.assertRaises(E1CFailClosed) as ctx:
            self._retry(op)
        self.assertEqual(ctx.exception.code, "RECONCILIATION_CONFLICT")
        self.assertEqual(self.gate.dispatch_count, 1)
        self.assertEqual(self._result_entry_count(op.operation_id), 1)

    def test_C1_02b_state_binding_digest_conflict_rejected(self):
        op, _ = self._exec_ok("op-c2c1-02b")
        self._raw_update("e1c_status", "binding_digest", "sha256:" + "c" * 64, op.operation_id)
        with self.assertRaises(E1CFailClosed) as ctx:
            self._retry(op)
        self.assertEqual(ctx.exception.code, "BINDING_CONFLICT")
        self.assertEqual(self.gate.dispatch_count, 1)

    def test_C1_03_store_result_conflict_rejected(self):
        from online_budget.canonical import canonical_json_bytes
        op, _ = self._exec_ok("op-c2c1-03")
        bad = canonical_json_bytes({"value": 999, "echo": "tampered"}).decode("utf-8")
        self._raw_update("executions", "result_json", bad, op.operation_id)
        with self.assertRaises(E1CFailClosed) as ctx:
            self._retry(op)
        self.assertEqual(ctx.exception.code, "RECONCILIATION_CONFLICT")
        self.assertEqual(self.gate.dispatch_count, 1)

    def test_C1_03b_state_result_conflict_rejected(self):
        from online_budget.canonical import canonical_json_bytes
        op, _ = self._exec_ok("op-c2c1-03b")
        bad = canonical_json_bytes({"value": 999, "echo": "tampered"}).decode("utf-8")
        self._raw_update("e1c_status", "result_json", bad, op.operation_id)
        with self.assertRaises(E1CFailClosed) as ctx:
            self._retry(op)
        self.assertEqual(ctx.exception.code, "RECONCILIATION_CONFLICT")
        self.assertEqual(self.gate.dispatch_count, 1)

    def test_C1_04_store_receipt_conflict_rejected(self):
        import json
        from online_budget.canonical import canonical_json_bytes
        op, receipt = self._exec_ok("op-c2c1-04")
        tampered = json.loads(json.dumps(receipt))
        tampered["payload"]["status"] = "FAILED"
        self._raw_update("executions", "receipt_json",
                         canonical_json_bytes(tampered).decode("utf-8"), op.operation_id)
        with self.assertRaises(E1CFailClosed) as ctx:
            self._retry(op)
        self.assertEqual(ctx.exception.code, "RECONCILIATION_CONFLICT")
        self.assertEqual(self.gate.dispatch_count, 1)

    def test_C1_04b_state_receipt_conflict_rejected(self):
        import json
        from online_budget.canonical import canonical_json_bytes
        op, receipt = self._exec_ok("op-c2c1-04b")
        tampered = json.loads(json.dumps(receipt))
        tampered["payload"]["status"] = "FAILED"
        self._raw_update("e1c_status", "receipt_json",
                         canonical_json_bytes(tampered).decode("utf-8"), op.operation_id)
        with self.assertRaises(E1CFailClosed) as ctx:
            self._retry(op)
        self.assertEqual(ctx.exception.code, "RECONCILIATION_CONFLICT")
        self.assertEqual(self.gate.dispatch_count, 1)

    def test_C1_05_store_receipt_json_null_rejected(self):
        op, _ = self._exec_ok("op-c2c1-05")
        self._raw_update("executions", "receipt_json", None, op.operation_id)
        with self.assertRaises(E1CFailClosed) as ctx:
            self._retry(op)
        self.assertEqual(ctx.exception.code, "RECONCILIATION_FIELD_INVALID")
        self.assertEqual(self.gate.dispatch_count, 1)

    def test_C1_06_store_result_unparseable_rejected(self):
        op, _ = self._exec_ok("op-c2c1-06")
        self._raw_update("executions", "result_json", "{not-json", op.operation_id)
        with self.assertRaises(E1CFailClosed) as ctx:
            self._retry(op)
        self.assertEqual(ctx.exception.code, "RECONCILIATION_FIELD_INVALID")
        self.assertEqual(self.gate.dispatch_count, 1)

    def test_C1_06b_store_result_json_null_value_rejected(self):
        op, _ = self._exec_ok("op-c2c1-06b")
        self._raw_update("executions", "result_json", "null", op.operation_id)
        with self.assertRaises(E1CFailClosed) as ctx:
            self._retry(op)
        self.assertEqual(ctx.exception.code, "RECONCILIATION_CONFLICT")
        self.assertEqual(self.gate.dispatch_count, 1)

    def test_C1_07_store_row_missing_fails_closed_no_backfill(self):
        op, _ = self._exec_ok("op-c2c1-07")
        sync_before = self._sync()
        self._raw_delete_store(op.operation_id)
        with self.assertRaises(E1CFailClosed) as ctx:
            self._retry(op)
        self.assertEqual(ctx.exception.code, "RECONCILIATION_STORE_MISSING")
        self.assertIsNone(self.store.get_receipt(op.operation_id))
        self.assertEqual(self.gate.dispatch_count, 1)
        self.assertEqual(self._result_entry_count(op.operation_id), 1)
        self.assertEqual(self._sync(), sync_before)

    def test_C1_08_put_status_existing_result_conflict_rejected(self):
        op = self._op("op-c2c1-08")
        receipt = receipt_v2(
            executor_id=EXEC_ID, operation_id=op.operation_id,
            binding_digest=op.binding_digest, result=RESULT, key=self.exec_key,
        )
        with self.state.write_lock() as con:
            self.state.put_status(
                con, operation_id=op.operation_id, binding_digest=op.binding_digest,
                result=RESULT, receipt=receipt, last_applied_seq=1,
                last_checkpoint_digest="sha256:" + "a" * 64,
            )
        with self.state.write_lock() as con:
            with self.assertRaises(E1CFailClosed) as ctx:
                self.state.put_status(
                    con, operation_id=op.operation_id, binding_digest=op.binding_digest,
                    result={"value": 999}, receipt=receipt, last_applied_seq=1,
                    last_checkpoint_digest="sha256:" + "a" * 64,
                )
            self.assertEqual(ctx.exception.code, "LOCAL_STATE_CONFLICT")
        with self.state._db() as con:
            self.assertEqual(self.state.get_status(con, op.operation_id)["result"], RESULT)

    def test_C1_09_cursor_regression_rejected(self):
        with self.state.write_lock() as con:
            self.state.set_sync(con, last_applied_seq=5, last_checkpoint_digest="sha256:" + "a" * 64)
        with self.state.write_lock() as con:
            with self.assertRaises(E1CFailClosed) as ctx:
                self.state.set_sync(con, last_applied_seq=3, last_checkpoint_digest="sha256:" + "b" * 64)
            self.assertEqual(ctx.exception.code, "CURSOR_REGRESSION")
        self.assertEqual(self._sync()["last_applied_seq"], 5)
        self.assertEqual(self._sync()["last_checkpoint_digest"], "sha256:" + "a" * 64)

    def test_C1_10_same_seq_digest_change_rejected(self):
        with self.state.write_lock() as con:
            self.state.set_sync(con, last_applied_seq=5, last_checkpoint_digest="sha256:" + "a" * 64)
        with self.state.write_lock() as con:
            with self.assertRaises(E1CFailClosed) as ctx:
                self.state.set_sync(con, last_applied_seq=5, last_checkpoint_digest="sha256:" + "b" * 64)
            self.assertEqual(ctx.exception.code, "CHECKPOINT_DIGEST_CONFLICT")
        self.assertEqual(self._sync()["last_checkpoint_digest"], "sha256:" + "a" * 64)

    def test_C1_11_failure_rolls_back_store_state_cursor(self):
        class _FailSetSync(E1CLocalState):
            def set_sync(self, con, *, last_applied_seq, last_checkpoint_digest):
                raise RuntimeError("test: set_sync failure")

        op = self._op("op-c2c1-11")
        db2 = self.dir / "c2c1-rollback.sqlite3"
        store2 = ExecutionStore(db2)
        state2 = _FailSetSync(db2)
        orch2 = JournalBackedExecutor(
            executor=self.gate, client=self.client, store=store2, state=state2,
            executor_public_key=self.exec_key.public_key(),
            identity_binding=make_identity_binding(EXEC_ID),
        )
        with self.assertRaises(RuntimeError):
            orch2.execute_with_journal(
                pending_execution=op, operation_id=op.operation_id,
                binding_digest=op.binding_digest, dispatch_args={},
            )
        self.assertIsNone(store2.get_receipt(op.operation_id))
        with state2._db() as con:
            self.assertIsNone(state2.get_status(con, op.operation_id))
            self.assertEqual(
                state2.get_sync(con),
                {"last_applied_seq": 0, "last_checkpoint_digest": ""},
            )
        self.assertEqual(self.gate.dispatch_count, 1)

    def test_C1_12_repeat_no_new_dispatch_sign_or_result(self):
        op, first = self._exec_ok("op-c2c1-12")
        second = self._retry(op)
        self.assertEqual(first, second)
        self.assertEqual(first.get("signature"), second.get("signature"))
        self.assertEqual(self.gate.dispatch_count, 1)
        self.assertEqual(self._result_entry_count(op.operation_id), 1)

    def test_C1_13_canonical_equivalent_key_order_passes(self):
        import json
        op, _ = self._exec_ok("op-c2c1-13")
        with self.state._db() as con:
            st = self.state.get_status(con, op.operation_id)
        # Different textual key order, identical canonical form: must pass.
        reordered = json.dumps(dict(reversed(list(st["result"].items()))))
        self._raw_update("executions", "result_json", reordered, op.operation_id)
        receipt = self._retry(op)
        self.assertEqual(receipt["payload"]["result"], RESULT)
        self.assertEqual(self.gate.dispatch_count, 1)


class C2C1R1CheckpointDigestBoundaryTests(_Base):
    """C2-C1-R1: ``set_sync`` checkpoint digest immutability boundary.

    State A (seq==0, empty digest) is the virgin state; the real first binding
    happens as the cursor advances 0 -> >=1.  State B (seq>0, empty digest) is
    an already-applied state whose missing digest must NOT authorize a same-seq
    (re)binding.  Every negative test tampers real SQLite rows and asserts the
    on-disk ``e1c_meta`` state is unchanged -- never just the exception type.

    These are deterministic regression tests, not a formal security proof.
    """

    DIG_A = "sha256:" + "a" * 64
    DIG_B = "sha256:" + "b" * 64

    def _raw_meta(self):
        import sqlite3
        with sqlite3.connect(str(self.state.path)) as con:
            return {r[0]: r[1] for r in con.execute("SELECT k,v FROM e1c_meta").fetchall()}

    def _erase_digest_row(self):
        import sqlite3
        with sqlite3.connect(str(self.state.path)) as con:
            con.execute("DELETE FROM e1c_meta WHERE k='last_checkpoint_digest'")

    def _sync(self):
        with self.state._db() as con:
            return self.state.get_sync(con)

    def _call(self, seq, digest):
        with self.state.write_lock() as con:
            self.state.set_sync(con, last_applied_seq=seq, last_checkpoint_digest=digest)

    # ---- State A: virgin / first binding ---------------------------------
    def test_R1_A1_virgin_seq_forward_first_binding(self):
        self.assertEqual(self._sync(), {"last_applied_seq": 0, "last_checkpoint_digest": ""})
        self._call(1, self.DIG_A)
        self.assertEqual(self._sync(), {"last_applied_seq": 1, "last_checkpoint_digest": self.DIG_A})

    def test_R1_A2_virgin_seq0_first_binding_is_limited_initialization(self):
        # R1-R2: the virgin same-seq binding exception is REMOVED.  seq==0 +
        # empty digest may only stay empty at the same seq; binding a non-empty
        # digest here must fail closed.  The method name is kept for R1 history;
        # its expectation is now rejection, not a permitted first binding.
        before = self._raw_meta()
        self.assertEqual(
            self._sync(), {"last_applied_seq": 0, "last_checkpoint_digest": ""}
        )
        with self.assertRaises(E1CFailClosed) as ctx:
            self._call(0, self.DIG_A)
        self.assertEqual(ctx.exception.code, "CHECKPOINT_DIGEST_CONFLICT")
        self.assertEqual(self._raw_meta(), before)
        self.assertEqual(
            self._sync(), {"last_applied_seq": 0, "last_checkpoint_digest": ""}
        )

    # ---- State B: applied seq>0 with missing digest ----------------------
    def test_R1_B1_applied_seq_empty_digest_rebind_rejected(self):
        self._call(5, self.DIG_A)
        self._erase_digest_row()
        before = self._raw_meta()
        self.assertEqual(before, {"last_applied_seq": "5"})
        with self.assertRaises(E1CFailClosed) as ctx:
            self._call(5, self.DIG_B)
        self.assertEqual(ctx.exception.code, "CHECKPOINT_DIGEST_CONFLICT")
        self.assertEqual(self._raw_meta(), before)

    def test_R1_B2_applied_seq_empty_digest_still_empty_rejected(self):
        self._call(5, self.DIG_A)
        self._erase_digest_row()
        before = self._raw_meta()
        with self.assertRaises(E1CFailClosed) as ctx:
            self._call(5, "")
        self.assertEqual(ctx.exception.code, "CHECKPOINT_DIGEST_CONFLICT")
        self.assertEqual(self._raw_meta(), before)

    def test_R1_B3_seq0_binding_does_not_extend_to_positive_seq(self):
        # R1-R2: the virgin seq==0 same-seq binding is no longer permitted, so
        # the applied state is established via the real seq-forward path
        # (0 -> 3) instead.  The core assertion is unchanged and not weakened:
        # an applied seq with a missing digest must not authorize a same-seq
        # (re)binding.  Method name kept for R1 history tracking.
        self._call(3, self.DIG_A)            # normal forward advance 0 -> 3
        self.assertEqual(
            self._sync(), {"last_applied_seq": 3, "last_checkpoint_digest": self.DIG_A}
        )
        self._erase_digest_row()             # now an applied seq with missing digest
        before = self._raw_meta()
        with self.assertRaises(E1CFailClosed) as ctx:
            self._call(3, self.DIG_B)
        self.assertEqual(ctx.exception.code, "CHECKPOINT_DIGEST_CONFLICT")
        self.assertEqual(self._raw_meta(), before)

    # ---- State C: non-empty digest ---------------------------------------
    def test_R1_C1_same_seq_digest_change_rejected(self):
        self._call(5, self.DIG_A)
        before = self._raw_meta()
        with self.assertRaises(E1CFailClosed) as ctx:
            self._call(5, self.DIG_B)
        self.assertEqual(ctx.exception.code, "CHECKPOINT_DIGEST_CONFLICT")
        self.assertEqual(self._raw_meta(), before)

    def test_R1_C2_same_seq_same_digest_idempotent(self):
        self._call(5, self.DIG_A)
        before = self._raw_meta()
        self._call(5, self.DIG_A)
        self.assertEqual(self._raw_meta(), before)

    # ---- State D: seq regression -----------------------------------------
    def test_R1_D_seq_regression_rejected(self):
        self._call(5, self.DIG_A)
        before = self._raw_meta()
        with self.assertRaises(E1CFailClosed) as ctx:
            self._call(3, self.DIG_B)
        self.assertEqual(ctx.exception.code, "CURSOR_REGRESSION")
        self.assertEqual(self._raw_meta(), before)

    # ---- transaction rollback on a REAL fail-closed conflict -------------
    def test_R1_fail_closed_conflict_rolls_back_whole_transaction(self):
        self._call(5, self.DIG_A)
        self._erase_digest_row()
        op = self._op("op-r1-rollback")
        receipt = receipt_v2(
            executor_id=EXEC_ID, operation_id=op.operation_id,
            binding_digest=op.binding_digest, result=RESULT, key=self.exec_key,
        )
        with self.assertRaises(E1CFailClosed) as ctx:
            with self.state.write_lock() as con:
                self.state.put_status(
                    con, operation_id=op.operation_id, binding_digest=op.binding_digest,
                    result=RESULT, receipt=receipt, last_applied_seq=5,
                    last_checkpoint_digest=self.DIG_B,
                )
                self.state.set_sync(con, last_applied_seq=5, last_checkpoint_digest=self.DIG_B)
        self.assertEqual(ctx.exception.code, "CHECKPOINT_DIGEST_CONFLICT")
        with self.state._db() as con:
            self.assertIsNone(self.state.get_status(con, op.operation_id))
        self.assertEqual(self._raw_meta(), {"last_applied_seq": "5"})


class C2C2RecoveryReconciliationTests(_Base):
    """C2-C2: recovery of E1CLocalState requires a fully reconciling EXISTING
    ExecutionStore row.  H1' forbids auto-INSERT when the Store row is missing.

    Negative tests assert error codes AND that raw SQLite (executions /
    e1c_status / e1c_meta) is unchanged before/after -- never just an exception.
    These are deterministic regression tests, not a formal security proof.
    """

    def _raw_tables(self, store: ExecutionStore, state: E1CLocalState):
        import sqlite3
        with sqlite3.connect(str(state.path)) as con:
            executions = sorted(
                tuple(r) for r in con.execute(
                    "SELECT operation_id,binding_digest,binding_json,state,result_json,receipt_json "
                    "FROM executions"
                ).fetchall()
            )
            statuses = sorted(
                tuple(r) for r in con.execute(
                    "SELECT operation_id,binding_digest,result_json,receipt_json,"
                    "last_applied_seq,last_checkpoint_digest FROM e1c_status"
                ).fetchall()
            )
            meta = sorted(tuple(r) for r in con.execute("SELECT k,v FROM e1c_meta").fetchall())
        return executions, statuses, meta

    def _update_store(self, store: ExecutionStore, operation_id: str, column: str, value):
        import sqlite3
        with sqlite3.connect(str(store.path)) as con:
            con.execute(
                f"UPDATE executions SET {column}=? WHERE operation_id=?", (value, operation_id)
            )

    def _setup_result_path(self, oid="op-c2c2-rec"):
        op = self._op(oid)
        original = self._seed_result_in_journal(op)
        db = self.dir / f"exec-c2c2-{oid}.sqlite3"
        store = ExecutionStore(db)
        state = E1CLocalState(db)
        return op, original, store, state

    def _orch(self, store, state, gate=None):
        if gate is None:
            gate = _StubGateExecutor(key=self.exec_key, store=store)
        return JournalBackedExecutor(
            executor=gate, client=self.client, store=store, state=state,
            executor_public_key=self.exec_key.public_key(),
            identity_binding=make_identity_binding(EXEC_ID),
        )

    # ---- RESULT recovery path (entry A) ---------------------------------
    def test_A01_matching_store_restores_state_no_dispatch(self):
        op, original, store, state = self._setup_result_path("op-c2c2-a01")
        self._seed_store_record(store, op, original)
        gate = _StubGateExecutor(key=self.exec_key, store=store)
        orch = self._orch(store, state, gate)
        recovered = orch.execute_with_journal(
            pending_execution=op, operation_id=op.operation_id,
            binding_digest=op.binding_digest, dispatch_args={},
        )
        self.assertEqual(recovered, original)
        self.assertEqual(gate.dispatch_count, 0)
        with state._db() as con:
            self.assertEqual(state.get_status(con, op.operation_id)["receipt"], original)

    def test_A02_store_missing_fails_closed_no_insert_no_partial(self):
        op, _original, store, state = self._setup_result_path("op-c2c2-a02")
        gate = _StubGateExecutor(key=self.exec_key, store=store)
        orch = self._orch(store, state, gate)
        before = self._raw_tables(store, state)
        with self.assertRaises(E1CFailClosed) as ctx:
            orch.execute_with_journal(
                pending_execution=op, operation_id=op.operation_id,
                binding_digest=op.binding_digest, dispatch_args={},
            )
        self.assertEqual(ctx.exception.code, "RECOVERY_STORE_MISSING")
        self.assertEqual(self._raw_tables(store, state), before)  # no INSERT/state/cursor write
        self.assertEqual(gate.dispatch_count, 0)

    def _assert_recovery_conflict(self, oid, mutate, expected_code="RECOVERY_CONFLICT"):
        op, original, store, state = self._setup_result_path(oid)
        self._seed_store_record(store, op, original)
        mutate(op, original, store)
        gate = _StubGateExecutor(key=self.exec_key, store=store)
        orch = self._orch(store, state, gate)
        before = self._raw_tables(store, state)
        with self.assertRaises(E1CFailClosed) as ctx:
            orch.execute_with_journal(
                pending_execution=op, operation_id=op.operation_id,
                binding_digest=op.binding_digest, dispatch_args={},
            )
        self.assertEqual(ctx.exception.code, expected_code)
        self.assertEqual(self._raw_tables(store, state), before)
        self.assertEqual(gate.dispatch_count, 0)
        with state._db() as con:
            self.assertIsNone(state.get_status(con, op.operation_id))

    def test_A03_store_operation_id_tampered_is_not_recoverable(self):
        # load_full_record keys on operation_id: tampering that column makes the
        # row invisible, so recovery fails closed as STORE_MISSING (no row can be
        # reconciled).  Either way no completion is fabricated / no state write.
        self._assert_recovery_conflict(
            "op-c2c2-a03",
            lambda op, r, s: self._update_store(s, op.operation_id, "operation_id", "op-tampered"),
            expected_code="RECOVERY_STORE_MISSING",
        )

    def test_A04_store_binding_digest_conflict_rejected(self):
        self._assert_recovery_conflict(
            "op-c2c2-a04",
            lambda op, r, s: self._update_store(
                s, op.operation_id, "binding_digest", "sha256:" + "d" * 64),
        )

    def test_A05_store_binding_json_conflict_rejected(self):
        from online_budget.canonical import canonical_json_bytes
        from online_budget.tool_binding import ToolCallBinding
        def tamper(op, r, s):
            other = self._op("op-c2c2-a05-other")
            obj = ToolCallBinding(**dict(other.binding))
            self._update_store(
                s, op.operation_id, "binding_json",
                canonical_json_bytes(obj.as_dict()).decode("utf-8"),
            )
        self._assert_recovery_conflict("op-c2c2-a05", tamper)

    def test_A06_store_result_conflict_rejected(self):
        from online_budget.canonical import canonical_json_bytes
        self._assert_recovery_conflict(
            "op-c2c2-a06",
            lambda op, r, s: self._update_store(
                s, op.operation_id, "result_json",
                canonical_json_bytes({"value": 999, "echo": "bad"}).decode("utf-8")),
        )

    def test_A07_store_receipt_conflict_rejected(self):
        from online_budget.canonical import canonical_json_bytes
        def tamper(op, r, s):
            forged = dict(r)
            forged["signature_b64"] = "AAAA"
            self._update_store(
                s, op.operation_id, "receipt_json",
                canonical_json_bytes(forged).decode("utf-8")),
        self._assert_recovery_conflict("op-c2c2-a07", tamper)

    def test_A08_store_receipt_json_null_rejected(self):
        self._assert_recovery_conflict(
            "op-c2c2-a08",
            lambda op, r, s: self._update_store(s, op.operation_id, "receipt_json", None),
            expected_code="RECOVERY_FIELD_INVALID",
        )

    def test_A09_store_result_json_unparseable_rejected(self):
        self._assert_recovery_conflict(
            "op-c2c2-a09",
            lambda op, r, s: self._update_store(s, op.operation_id, "result_json", "{not json"),
            expected_code="RECOVERY_FIELD_INVALID",
        )

    def test_A10_store_binding_json_unparseable_rejected(self):
        self._assert_recovery_conflict(
            "op-c2c2-a10",
            lambda op, r, s: self._update_store(s, op.operation_id, "binding_json", "{not json"),
            expected_code="RECOVERY_FIELD_INVALID",
        )

    # ---- Replay path (entry B) ------------------------------------------
    def _setup_replay(self, count=2, *, store_rows=True, start_seq=1):
        ops = [self._op(f"op-c2c2-rp-{i}") for i in range(count)]
        originals = [self._seed_result_in_journal(o) for o in ops]
        db = self.dir / f"exec-c2c2-replay-{count}-{store_rows}.sqlite3"
        store = ExecutionStore(db)
        state = E1CLocalState(db)
        if store_rows:
            for o, r in zip(ops, originals):
                self._seed_store_record(store, o, r)
        gate = _StubGateExecutor(key=self.exec_key, store=store)
        orch = self._orch(store, state, gate)
        cp = self.client.get_checkpoint(seq=start_seq)
        with state.write_lock() as con:
            state.set_sync(con, last_applied_seq=start_seq,
                           last_checkpoint_digest=cp["checkpoint_digest"])
        return ops, originals, store, state, gate, orch

    def test_B01_replay_with_matching_store_restores_state(self):
        ops, originals, store, state, gate, orch = self._setup_replay(count=2)
        newop = self._op("op-c2c2-rp-new")
        orch.execute_with_journal(
            pending_execution=newop, operation_id=newop.operation_id,
            binding_digest=newop.binding_digest, dispatch_args={},
        )
        with state._db() as con:
            self.assertEqual(state.get_status(con, ops[1].operation_id)["receipt"], originals[1])
        self.assertEqual(gate.dispatch_count, 1)  # only the new op dispatches
        self.assertEqual(store.get_receipt(ops[1].operation_id), originals[1])

    def test_B02_replay_store_missing_fails_closed_whole_transaction(self):
        ops, originals, store, state, gate, orch = self._setup_replay(count=2, store_rows=False)
        newop = self._op("op-c2c2-rp-miss")
        before = self._raw_tables(store, state)
        with self.assertRaises(E1CFailClosed) as ctx:
            orch.execute_with_journal(
                pending_execution=newop, operation_id=newop.operation_id,
                binding_digest=newop.binding_digest, dispatch_args={},
            )
        self.assertEqual(ctx.exception.code, "RECOVERY_STORE_MISSING")
        self.assertEqual(self._raw_tables(store, state), before)  # no partial state/cursor
        self.assertEqual(gate.dispatch_count, 0)  # no dispatch until caught up

    def test_B03_replay_prefix_conflict_rolls_back_earlier_state(self):
        # 3 ops; op[1] has a matching Store row (would be replayed/written first),
        # op[2] has a conflicting Store row.  Replay must roll back op[1]'s write.
        ops = [self._op(f"op-c2c2-rp3-{i}") for i in range(3)]
        originals = [self._seed_result_in_journal(o) for o in ops]
        db = self.dir / "exec-c2c2-replay-prefix.sqlite3"
        store = ExecutionStore(db)
        state = E1CLocalState(db)
        # op[0]'s RESULT is at seq=2 (first replayed after cursor=1); all three
        # must have rows so replay reaches the op[2] conflict.
        for o, r in zip(ops, originals):
            self._seed_store_record(store, o, r)
        from online_budget.canonical import canonical_json_bytes
        self._update_store(
            store, ops[2].operation_id, "result_json",
            canonical_json_bytes({"value": -1, "echo": "conflict"}).decode("utf-8"),
        )
        gate = _StubGateExecutor(key=self.exec_key, store=store)
        orch = self._orch(store, state, gate)
        cp = self.client.get_checkpoint(seq=1)
        with state.write_lock() as con:
            state.set_sync(con, last_applied_seq=1, last_checkpoint_digest=cp["checkpoint_digest"])
        newop = self._op("op-c2c2-rp3-new")
        before = self._raw_tables(store, state)
        with self.assertRaises(E1CFailClosed) as ctx:
            orch.execute_with_journal(
                pending_execution=newop, operation_id=newop.operation_id,
                binding_digest=newop.binding_digest, dispatch_args={},
            )
        self.assertEqual(ctx.exception.code, "RECOVERY_CONFLICT")
        self.assertEqual(self._raw_tables(store, state), before)
        with state._db() as con:
            self.assertIsNone(state.get_status(con, ops[1].operation_id))  # prefix rolled back
            self.assertEqual(state.get_sync(con)["last_applied_seq"], 1)  # cursor not advanced
        self.assertEqual(gate.dispatch_count, 0)

    def test_B04_replay_success_cursor_checkpoint_consistent_no_redispatch(self):
        ops, originals, store, state, gate, orch = self._setup_replay(count=2)
        newop = self._op("op-c2c2-rp-ok")
        orch.execute_with_journal(
            pending_execution=newop, operation_id=newop.operation_id,
            binding_digest=newop.binding_digest, dispatch_args={},
        )
        head = self.client.get_head()
        with state._db() as con:
            sync = state.get_sync(con)
            self.assertEqual(sync["last_applied_seq"], int(head["seq"]))
            self.assertEqual(sync["last_checkpoint_digest"], str(head["checkpoint_digest"]))
        self.assertEqual(store.get_receipt(ops[1].operation_id), originals[1])
        self.assertEqual(gate.dispatch_count, 1)

    # ---- idempotency / regression ---------------------------------------
    def test_C01_retry_no_redispatch_no_resign_no_store_overwrite(self):
        op, original, store, state = self._setup_result_path("op-c2c2-c01")
        self._seed_store_record(store, op, original)
        gate = _StubGateExecutor(key=self.exec_key, store=store)
        orch = self._orch(store, state, gate)
        first = orch.execute_with_journal(
            pending_execution=op, operation_id=op.operation_id,
            binding_digest=op.binding_digest, dispatch_args={},
        )
        store_before = self._raw_tables(store, state)
        second = orch.execute_with_journal(
            pending_execution=op, operation_id=op.operation_id,
            binding_digest=op.binding_digest, dispatch_args={},
        )
        self.assertEqual(first, second)
        self.assertEqual(second["signature_b64"], original["signature_b64"])  # not re-signed
        self.assertEqual(self._raw_tables(store, state), store_before)  # no overwrite
        self.assertEqual(gate.dispatch_count, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
