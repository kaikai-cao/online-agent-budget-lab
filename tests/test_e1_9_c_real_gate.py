"""E1.9-C REAL four-gate integration (environment-gated, slow).

This is the strongest end-to-end evidence: it reuses the E1.6 real system
harness (real D10 Coordinator + real Rust e1_service + real Halo2 proof + real
D11 commit + real TrustedToolExecutor.execute_e1 four gates) and threads the
E1.9-C JournalBackedExecutor AROUND it:

    INTENT (Journal Service IPC) -> execute_e1 (real 4 gates + dispatch + v2
    Receipt) -> RESULT (Journal Service IPC) -> local state, then recovery from
    the authoritative Journal without a second dispatch.

Set E1C_REAL_GATE=1 to run (needs the built e1_service.exe).  It is skipped in
the normal suite because the harness boots a real prover and two processes.
Single-process stub tests in test_e1_9_c_integration.py cover orchestration
logic; this file proves the orchestration is compatible with the REAL gate.

Honest boundary: this validates implementation consistency, not a formal
security proof. Journal remains a trusted recorder, not an execution oracle.
"""

from __future__ import annotations

import os
import unittest

from online_budget.canonical import digest
from online_budget.journal_backed_executor import E1CLocalState, JournalBackedExecutor
from online_budget.journal_client import JournalClient
from online_budget.journal_identity import current_process_identity
from online_budget.journal_ipc import NamedPipeClient
from online_budget.journal_service_config import ServiceConfig
from online_budget.tool_binding import ToolCallBinding

from _e1b_helpers import make_config, make_identity_binding
from test_e1_system import (
    BINDING_DOMAIN, EXE, _SystemHarness, _CountingRegistry, _binding_from_pending,
)


@unittest.skipUnless(
    os.environ.get("E1C_REAL_GATE") == "1" and EXE.exists(),
    "set E1C_REAL_GATE=1 and build e1_service.exe",
)
class RealFourGateIntegration(unittest.TestCase):
    def _journal_client(self, h: _SystemHarness):
        import shutil
        import tempfile
        from pathlib import Path
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        import uuid

        d = Path(tempfile.mkdtemp(prefix="e1c-realgate-"))
        self.addCleanup(lambda: shutil.rmtree(d, ignore_errors=True))
        jkey = Ed25519PrivateKey.generate()
        ident = current_process_identity()
        pipe = f"e1c-rg-{os.getpid()}-{uuid.uuid4().hex[:8]}"
        # The Executor public key registered in the Journal must be the one
        # that actually signs the Receipt (h.executor_key).
        config, raw = make_config(
            base_dir=d, journal_key=jkey, executor_key=h.executor_key,
            executor_id=h.executor_id, os_identity=ident.sid,
            pipe_name=pipe, allowed_sid=ident.sid,
        )
        from online_budget.journal_service import JournalService
        service = JournalService(config, require_os_backed=False)
        service.start()
        self.addCleanup(service.stop)
        # In-process channel with a simulated caller is used ONLY to keep this
        # test fast; the real Named Pipe + OS identity path is covered by
        # test_e1_9_c_integration.C4RealProcessTests.  Gate semantics here are
        # unaffected (the service still runs the full Receipt v2 verifier).
        from online_budget.journal_identity import CallerIdentity
        from online_budget.journal_ipc import InProcessChannel
        caller = CallerIdentity(sid=ident.sid, account=ident.account,
                                via="TEST_SIMULATED", is_os_backed=False)
        return JournalClient(InProcessChannel(service, caller), executor_id=h.executor_id), d

    def test_G01_real_four_gate_full_chain_with_journal(self):
        h = _SystemHarness(self, registry=_CountingRegistry())
        ex = h.executor()  # real TrustedToolExecutor, e1_required=True
        client, d = self._journal_client(h)
        from online_budget.canonical import private_key_bytes
        from online_budget.canonical import b64encode as _b64
        # Make sure the Journal's registered key equals the executor signing key.
        # (make_config above used h.executor_key already.)
        # A1 boundary: the orchestrator uses the REAL ExecutionStore of the
        # executor, with the sync cursor in the same DB (no separate state DB).
        orch = JournalBackedExecutor(
            executor=ex, client=client, store=ex.store,
            executor_public_key=h.executor_key.public_key(),
            identity_binding=make_identity_binding(h.executor_id),
        )

        pending = h.run(h.op1)  # real D10 admission + real Halo2 + real D11 commit
        binding = _binding_from_pending(pending)
        receipt = orch.execute_with_journal(
            pending_execution=pending,
            operation_id=h.op1.operation_id,
            binding_digest=binding.binding_digest,
            dispatch_args={
                "online_lease_grant": h.lease,
                "execution_grant": h.op1.execution,
                "executor_authorization": h.op1.authorization,
                "metering_policy": h.policy,
                "budget_scope": h.op1.scope,
            },
        )
        self.assertEqual(ex.counter.dispatch_count, 1)
        self.assertEqual(receipt["payload"]["status"], "SUCCEEDED")
        self.assertEqual(receipt["payload"]["receipt_version"], 2)
        # Journal has both phases in order, bound to the original receipt.
        intent = client.get_entry(operation_id=h.op1.operation_id, phase="INTENT")
        result = client.get_entry(operation_id=h.op1.operation_id, phase="RESULT")
        self.assertIsNotNone(intent)
        self.assertIsNotNone(result)
        self.assertLess(intent["seq"], result["seq"])
        self.assertEqual(result["envelope"]["execution_receipt"], receipt)

        # Retry through the orchestrator: original receipt, no second dispatch.
        again = orch.execute_with_journal(
            pending_execution=pending, operation_id=h.op1.operation_id,
            binding_digest=binding.binding_digest, dispatch_args={},
        )
        self.assertEqual(again, receipt)
        self.assertEqual(ex.counter.dispatch_count, 1)

    def test_G02_real_four_gate_recovery_no_redispatch(self):
        from online_budget.execution_store import ExecutionStore

        h = _SystemHarness(self, registry=_CountingRegistry())
        ex = h.executor()
        client, d = self._journal_client(h)
        orch = JournalBackedExecutor(
            executor=ex, client=client, store=ex.store,
            executor_public_key=h.executor_key.public_key(),
            identity_binding=make_identity_binding(h.executor_id),
        )
        pending = h.run(h.op1)
        binding = _binding_from_pending(pending)
        first = orch.execute_with_journal(
            pending_execution=pending, operation_id=h.op1.operation_id,
            binding_digest=binding.binding_digest,
            dispatch_args={
                "online_lease_grant": h.lease,
                "execution_grant": h.op1.execution,
                "executor_authorization": h.op1.authorization,
                "metering_policy": h.policy,
                "budget_scope": h.op1.scope,
            },
        )
        # C2-C2 / H1': a FRESH EMPTY ExecutionStore must NOT auto-INSERT a
        # completion from the Journal RESULT (no trusted recovery identity).
        db2 = d / "missing-store.sqlite3"
        store2 = ExecutionStore(db2)
        orch_missing = JournalBackedExecutor(
            executor=ex, client=client, store=store2,
            executor_public_key=h.executor_key.public_key(),
            identity_binding=make_identity_binding(h.executor_id),
        )
        from online_budget.journal_backed_executor import E1CFailClosed
        with self.assertRaises(E1CFailClosed) as ctx:
            orch_missing.execute_with_journal(
                pending_execution=pending, operation_id=h.op1.operation_id,
                binding_digest=binding.binding_digest, dispatch_args={},
            )
        self.assertEqual(ctx.exception.code, "RECOVERY_STORE_MISSING")
        self.assertIsNone(store2.get_receipt(h.op1.operation_id))
        self.assertEqual(ex.counter.dispatch_count, 1)  # no re-dispatch

        # With the EXISTING committed Store row but a lost local state, recovery
        # restores the ORIGINAL receipt into E1CLocalState with NO four-gate
        # re-run and NO second dispatch (C2-C2 reconciliation).
        # R1: E1CLocalState.__init__ only runs CREATE TABLE IF NOT EXISTS, so
        # constructing a new object does not erase an existing status row.
        # Simulate a REAL state loss by deleting ONLY that row on the SAME
        # ExecutionStore DB connection; keep e1c_meta (cursor + checkpoint
        # digest) untouched so G2 stays OK and the call genuinely enters
        # "local is None + Journal RESULT exists" instead of C2-C1 idempotency.
        with ex.store.write_transaction() as con:
            meta_before = [
                (row["k"], row["v"])
                for row in con.execute("SELECT k,v FROM e1c_meta ORDER BY k").fetchall()
            ]
            self.assertGreater(len(meta_before), 0)
            deleted = con.execute(
                "DELETE FROM e1c_status WHERE operation_id=?",
                (h.op1.operation_id,),
            ).rowcount
            self.assertEqual(deleted, 1)
            meta_after = [
                (row["k"], row["v"])
                for row in con.execute("SELECT k,v FROM e1c_meta ORDER BY k").fetchall()
            ]
            self.assertEqual(meta_after, meta_before)

        fresh_state = E1CLocalState(ex.store.path)
        with fresh_state._db() as con:
            self.assertIsNone(fresh_state.get_status(con, h.op1.operation_id))
            self.assertGreater(fresh_state.get_sync(con)["last_applied_seq"], 0)
        # Store completion and the original signed Receipt survive state loss.
        self.assertEqual(ex.store.get_receipt(h.op1.operation_id), first)

        orch2 = JournalBackedExecutor(
            executor=ex, client=client, store=ex.store, state=fresh_state,
            executor_public_key=h.executor_key.public_key(),
            identity_binding=make_identity_binding(h.executor_id),
        )
        recovered = orch2.execute_with_journal(
            pending_execution=pending, operation_id=h.op1.operation_id,
            binding_digest=binding.binding_digest, dispatch_args={},
        )
        self.assertEqual(recovered, first)
        self.assertEqual(ex.counter.dispatch_count, 1)  # no re-dispatch
        self.assertEqual(ex.store.get_receipt(h.op1.operation_id), first)
        with fresh_state._db() as con:
            restored = fresh_state.get_status(con, h.op1.operation_id)
        self.assertIsNotNone(restored)
        self.assertEqual(restored["binding_digest"], binding.binding_digest)
        self.assertEqual(restored["receipt"], first)


if __name__ == "__main__":
    unittest.main(verbosity=2)
