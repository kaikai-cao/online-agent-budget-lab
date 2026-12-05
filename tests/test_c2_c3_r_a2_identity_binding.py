"""C2-C3-R-A2 -- OS identity bound to executor_id (UNIT tests, simulated identities).

These tests verify the R-A2 logic with INJECTED identity results.  They are NOT
a real Windows multi-account / Named Pipe acceptance test: no claim is made
that cross-account OS isolation has been exercised here.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from online_budget.canonical import b64encode, public_key_bytes
from online_budget.execution_store import ExecutionStore
from online_budget.journal_backed_executor import E1CFailClosed, E1CLocalState, JournalBackedExecutor
from online_budget.journal_client import JournalClient
from online_budget.journal_identity import (
    CallerIdentity,
    CallerIdentityError,
    ExecutorIdentityBinding,
    ExecutorIdentityBindingError,
    IdentityAuthorizer,
    StaticIdentityProvider,
)
from online_budget.journal_ipc import InProcessChannel
from online_budget.journal_service import JournalService, ServiceError, ServiceRequest
from online_budget.journal_service_config import ServiceConfig, ServiceConfigError

from _e1b_helpers import make_config, make_identity_binding, simulated_caller
from test_e1_9_c_integration import (
    EXEC_ID, RESULT, _Pending, _StubGateExecutor, _caller,
)

TEST_SID = "S-1-5-99-TEST"
OTHER_SID = "S-1-5-99-OTHER"
WRONG_EXEC = "exec-OTHER"


def _envelope(operation_id: str, executor_id: str) -> dict:
    return {
        "operation_id": operation_id,
        "binding_digest": "sha256:" + "a" * 64,
        "executor_id": executor_id,
    }


class ConfigCardinalityTests(unittest.TestCase):
    """R-A2.1: SID is the sole primary key and cardinality is code-enforced."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.config, self.raw = make_config(
            base_dir=self.dir,
            journal_key=Ed25519PrivateKey.generate(),
            executor_key=Ed25519PrivateKey.generate(),
        )

    def test_T01_single_sid_single_executor_accepted(self) -> None:
        self.assertEqual(self.config.executor_id_for_sid(TEST_SID), "exec-A")

    def test_T02_unmapped_sid_rejected(self) -> None:
        with self.assertRaises(ServiceConfigError):
            self.config.executor_id_for_sid(OTHER_SID)

    def test_T03_empty_mapping_rejected_at_load(self) -> None:
        self.raw["os_identity_to_executor_ids"][TEST_SID] = []
        with self.assertRaises(ServiceConfigError):
            ServiceConfig.from_dict(self.raw, base_dir=self.dir)

    def test_T04_multi_value_mapping_rejected_at_load(self) -> None:
        self.raw["os_identity_to_executor_ids"][TEST_SID] = ["exec-A", "exec-B"]
        with self.assertRaises(ServiceConfigError):
            ServiceConfig.from_dict(self.raw, base_dir=self.dir)

    def test_T05_account_name_cannot_resolve_identity(self) -> None:
        with self.assertRaises(ServiceConfigError):
            self.config.executor_id_for_sid("TESTHOST\\exec_acct")

    def test_T06_claim_cannot_replace_sid_mapping(self) -> None:
        auth = IdentityAuthorizer(self.config, require_os_backed=False)
        # account looks plausible but SID is unmapped: the claim "exec-A" must not help.
        with self.assertRaises(CallerIdentityError):
            auth.authorize(simulated_caller("TESTHOST\\exec_A", sid=OTHER_SID), "exec-A")

    def test_T07_loaded_mapping_is_immutable(self) -> None:
        with self.assertRaises(TypeError):
            self.config.os_identity_to_executor_ids[TEST_SID] = frozenset({WRONG_EXEC})


class ServiceIdentityTests(unittest.TestCase):
    """R-A2.2: real caller SID resolves to executor_id before any payload is returned."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.jkey = Ed25519PrivateKey.generate()
        self.ekey = Ed25519PrivateKey.generate()
        self.ekey_b = Ed25519PrivateKey.generate()
        self.config, self.raw = make_config(
            base_dir=self.dir, journal_key=self.jkey, executor_key=self.ekey,
            executor_id="exec-A", os_identity=TEST_SID,
        )
        self.raw["os_identity_to_executor_ids"][OTHER_SID] = ["exec-B"]
        self.raw["executor_public_keys"]["exec-B"] = b64encode(
            public_key_bytes(self.ekey_b.public_key())
        )
        self.config = ServiceConfig.from_dict(self.raw, base_dir=self.dir)
        self.service = JournalService(self.config, require_os_backed=False).start()
        self.addCleanup(self.service.stop)
        self.caller_a = simulated_caller("acct-a", sid=TEST_SID)
        self.caller_b = simulated_caller("acct-b", sid=OTHER_SID)

    def _append_intent(self, op: str, executor_id: str, caller) -> None:
        self.service.handle(
            ServiceRequest("append_intent", {
                "operation_id": op,
                "executor_id": executor_id,
                "envelope": _envelope(op, executor_id),
            }),
            caller,
        )

    def test_T08_mapped_sid_with_matching_claim_allowed(self) -> None:
        self._append_intent("op-t08", "exec-A", self.caller_a)
        entry = self.service.handle(
            ServiceRequest("get_entry", {"operation_id": "op-t08", "phase": "INTENT"}),
            self.caller_a,
        )["entry"]
        self.assertEqual(entry["executor_id"], "exec-A")

    def test_T09_claim_mismatch_rejected(self) -> None:
        with self.assertRaises(Exception) as ctx:
            self._append_intent("op-t09", "exec-B", self.caller_a)
        self.assertIn("executor", str(ctx.exception).lower())

    def test_T10_unmapped_sid_rejected(self) -> None:
        intruder = simulated_caller("intruder", sid="S-1-5-99-UNMAPPED")
        with self.assertRaises(Exception):
            self._append_intent("op-t10", "exec-A", intruder)
        with self.assertRaises(Exception):
            self.service.handle(
                ServiceRequest("get_head", {}), intruder
            )

    def test_T11_non_os_backed_identity_rejected_in_production_mode(self) -> None:
        auth = IdentityAuthorizer(self.config, require_os_backed=True)
        with self.assertRaises(CallerIdentityError):
            auth.authorize_read(self.caller_a)

    def test_T12_get_entry_requires_owner_match(self) -> None:
        self._append_intent("op-t12-a", "exec-A", self.caller_a)
        self._append_intent("op-t12-b", "exec-B", self.caller_b)
        with self.assertRaises(ServiceError) as ctx:
            self.service.handle(
                ServiceRequest("get_entry", {"operation_id": "op-t12-b", "phase": "INTENT"}),
                self.caller_a,
            )
        self.assertEqual(ctx.exception.code, "READ_FORBIDDEN")

    def test_T13_foreign_entry_fails_whole_range_read(self) -> None:
        self._append_intent("op-t13-a", "exec-A", self.caller_a)
        self._append_intent("op-t13-b", "exec-B", self.caller_b)
        # M2 rule: a foreign executor entry fails the ENTIRE read; no subset is
        # returned and no cursor may advance past it.
        with self.assertRaises(ServiceError) as ctx:
            self.service.handle(
                ServiceRequest("get_entries_from", {"seq": 1}), self.caller_a
            )
        self.assertEqual(ctx.exception.code, "READ_FORBIDDEN")


class ExecutorIdentityBindingTests(unittest.TestCase):
    """R-A2.3: local binding comes from OS identity, never from a request."""

    @staticmethod
    def _identity(sid: str, *, os_backed: bool = True) -> CallerIdentity:
        return CallerIdentity(
            sid=sid, account="TESTHOST\\exec_acct", via="TEST_SIMULATED_LOCAL",
            is_os_backed=os_backed,
        )

    def test_T14_resolves_injected_sid(self) -> None:
        binding = ExecutorIdentityBinding(
            {TEST_SID: "exec-A"},
            identity_provider=StaticIdentityProvider(self._identity(TEST_SID)),
        )
        self.assertEqual(binding.resolve(), "exec-A")

    def test_T15_missing_local_mapping_fails_closed(self) -> None:
        binding = ExecutorIdentityBinding(
            {OTHER_SID: "exec-A"},
            identity_provider=StaticIdentityProvider(self._identity(TEST_SID)),
        )
        with self.assertRaises(ExecutorIdentityBindingError):
            binding.resolve()

    def test_T16_os_identity_unavailable_fails_closed(self) -> None:
        class BrokenProvider:
            is_os_backed = True

            def authenticate(self):
                raise RuntimeError("OS token unavailable")

        binding = ExecutorIdentityBinding(
            {TEST_SID: "exec-A"}, identity_provider=BrokenProvider()
        )
        with self.assertRaises(ExecutorIdentityBindingError):
            binding.resolve()

    def test_T17_non_os_backed_identity_fails_closed(self) -> None:
        binding = ExecutorIdentityBinding(
            {TEST_SID: "exec-A"},
            identity_provider=StaticIdentityProvider(self._identity(TEST_SID, os_backed=False)),
        )
        with self.assertRaises(ExecutorIdentityBindingError):
            binding.resolve()

    def test_T18_empty_local_mapping_rejected(self) -> None:
        with self.assertRaises(ExecutorIdentityBindingError):
            ExecutorIdentityBinding({})


class ThreePathIdentityTests(unittest.TestCase):
    """R-A2.4: every execution/recovery path binds the local OS identity."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.exec_key = Ed25519PrivateKey.generate()
        self.config, self.raw = make_config(
            base_dir=self.dir, journal_key=Ed25519PrivateKey.generate(),
            executor_key=self.exec_key, executor_id=EXEC_ID,
            os_identity=_caller().sid,
        )
        self.service = JournalService(self.config, require_os_backed=False).start()
        self.addCleanup(self.service.stop)
        self.client = JournalClient(
            InProcessChannel(self.service, _caller()), executor_id=EXEC_ID
        )
        db = self.dir / "exec.sqlite3"
        self.store = ExecutionStore(db)
        self.state = E1CLocalState(db)
        self.gate = _StubGateExecutor(key=self.exec_key, store=self.store)
        self.orch = JournalBackedExecutor(
            executor=self.gate, client=self.client, store=self.store, state=self.state,
            executor_public_key=self.exec_key.public_key(),
            identity_binding=make_identity_binding(EXEC_ID),
        )

    def _bad_orch(self) -> JournalBackedExecutor:
        return JournalBackedExecutor(
            executor=self.gate, client=self.client, store=self.store, state=self.state,
            executor_public_key=self.exec_key.public_key(),
            identity_binding=make_identity_binding(WRONG_EXEC),
        )

    def _run(self, orch, op: _Pending) -> dict:
        return orch.execute_with_journal(
            pending_execution=op, operation_id=op.operation_id,
            binding_digest=op.binding_digest, dispatch_args={},
        )

    def test_T19_path_a_wrong_identity_returns_no_receipt(self) -> None:
        op = _Pending("op-t19")
        first = self._run(self.orch, op)
        self.assertEqual(first["payload"]["result"], RESULT)
        with self.assertRaises(E1CFailClosed) as ctx:
            self._run(self._bad_orch(), op)
        self.assertIn("IDENTITY_INTENT_MISMATCH", ctx.exception.code)
        self.assertEqual(self.gate.dispatch_count, 1)

    def test_T20_path_b_wrong_identity_writes_no_state(self) -> None:
        from _e1b_helpers import receipt_v2

        op = _Pending("op-t20")
        receipt = receipt_v2(
            executor_id=EXEC_ID, operation_id=op.operation_id,
            binding_digest=op.binding_digest, result=RESULT, key=self.exec_key,
        )
        self.client.append_intent(
            operation_id=op.operation_id, binding_digest=op.binding_digest
        )
        self.client.append_result(
            operation_id=op.operation_id, binding_digest=op.binding_digest,
            result_value=RESULT, execution_receipt=receipt,
        )
        with self.assertRaises(E1CFailClosed) as ctx:
            self._run(self._bad_orch(), op)
        self.assertIn("IDENTITY_INTENT_MISMATCH", ctx.exception.code)
        with self.state.write_lock() as con:
            self.assertIsNone(self.state.get_status(con, op.operation_id))

    def test_T21_path_c_replay_preflight_rejects_wrong_identity(self) -> None:
        first = _Pending("op-t21-1")
        self._run(self.orch, first)
        # Fresh local state whose cursor is at seq=1 while the Journal head is
        # already at seq=2: G2 becomes LOCAL_STATE_BEHIND and Replay runs.
        fresh_db = self.dir / "replay-identity.sqlite3"
        fresh_store = ExecutionStore(fresh_db)
        fresh_state = E1CLocalState(fresh_db)
        cp1 = self.client.get_checkpoint(seq=1)
        with fresh_state.write_lock() as con:
            fresh_state.set_sync(
                con, last_applied_seq=1,
                last_checkpoint_digest=str(cp1["checkpoint_digest"]),
            )
        replay_orch = JournalBackedExecutor(
            executor=self.gate, client=self.client, store=fresh_store, state=fresh_state,
            executor_public_key=self.exec_key.public_key(),
            identity_binding=make_identity_binding(WRONG_EXEC),
        )
        next_op = _Pending("op-t21-2")
        with self.assertRaises(E1CFailClosed) as ctx:
            self._run(replay_orch, next_op)
        self.assertTrue(
            "IDENTITY_INTENT_MISMATCH" in ctx.exception.code
            or "LOCAL_IDENTITY" in ctx.exception.code,
            ctx.exception.code,
        )
        self.assertEqual(self.gate.dispatch_count, 1)

    def test_T22_missing_identity_binding_rejected_at_construction(self) -> None:
        with self.assertRaises(E1CFailClosed):
            JournalBackedExecutor(
                executor=self.gate, client=self.client, store=self.store, state=self.state,
                executor_public_key=self.exec_key.public_key(),
            )


if __name__ == "__main__":
    unittest.main()
