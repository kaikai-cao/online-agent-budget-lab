"""C2-C3-R-A2-R1-R2 -- config ACL boundary, full SID grammar, replay txn.

R2.1: production-bound config loading must carry a real DACL check (non-empty
allow-list, complete SIDs, no duplicates, mandatory verify_private_file).
R2.2: SIDs are validated with the full Windows SID grammar on production
boundaries and on config load, shared by config SID and runtime Token SID.
R2.3: unknown phase in a REAL execute_with_journal() replay path rolls back
the whole write transaction (status/cursor/store/dispatch/journal unchanged).

All identity results are INJECTED test doubles.  These are NOT real Windows
multi-account / Named Pipe acceptance tests (see E-category gate tests).
"""

from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from online_budget.execution_store import ExecutionStore
from online_budget.journal_backed_executor import E1CFailClosed, E1CLocalState, JournalBackedExecutor
from online_budget.journal_client import JournalClient
from online_budget.journal_fileacl import FileACLError
from online_budget.journal_identity import (
    CallerIdentity,
    ExecutorIdentityBinding,
    ExecutorIdentityBindingError,
    is_valid_sid,
)
from online_budget.journal_ipc import InProcessChannel
from online_budget.journal_service import JournalService

from _e1b_helpers import make_config, make_identity_binding
from test_e1_9_c_integration import EXEC_ID, RESULT, _Pending, _StubGateExecutor, _caller

# Complete, valid Windows SIDs used where the production grammar is enforced.
SVC_SID = "S-1-5-21-100-100-100-100"
EXEC_SID = "S-1-5-21-100-100-100-101"


def _os_identity(sid: str = SVC_SID) -> CallerIdentity:
    return CallerIdentity(sid=sid, account="HOST\\exec", via="WIN32_PROCESS_TOKEN", is_os_backed=True)


class SidGrammarTests(unittest.TestCase):
    """R2.2: is_valid_sid full grammar (platform independent, pure Python)."""

    VALID = (
        "S-1-5-18",
        "S-1-1-0",
        "S-1-5-32-544",
        "S-1-5-21-1000-2000-3000-1001",
        "S-1-5-21-1000-2000-3000-1001-1002-1003",
    )

    INVALID = (
        "S-1-evil",           # non-numeric sub-authority (the task's example)
        "", "   ", " S-1-5-18", "S-1-5-18 ",
        "S-1",                # no authority/sub-authority
        "S-1-5",              # no sub-authority
        "S-1-5-",             # trailing separator / empty segment
        "S-1--5-18",          # empty segment
        "S-1-5-18-",          # trailing separator
        "S-1-5-+18",          # sign
        "S-1-5-0x12",         # hex sub-authority not accepted
        "S-2-5-18",           # wrong revision
        "s-1-5-18",           # lowercase S
        "S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16",  # 16 subs (>15)
        "S-1-5-4294967296",   # sub-authority = 2^32 (out of range)
        "S-1-281474976710656-1",  # authority = 2^48 (out of range)
        "S-1-5-18-extra ",    # whitespace + extra junk
    )

    def test_S01_valid_sids_accepted(self) -> None:
        for sid in self.VALID:
            with self.subTest(sid=sid):
                self.assertTrue(is_valid_sid(sid))

    def test_S02_invalid_sids_rejected(self) -> None:
        for sid in self.INVALID:
            with self.subTest(sid=sid):
                self.assertFalse(is_valid_sid(sid))

    def test_S03_non_string_rejected(self) -> None:
        for value in (None, 123, b"S-1-5-18", ["S-1-5-18"], {"sid": "S-1-5-18"}):
            with self.subTest(value=value):
                self.assertFalse(is_valid_sid(value))

    def test_S04_hex_identifier_authority_within_range(self) -> None:
        # ConvertSidToStringSidW emits 0x... for authority > 2^32-1.
        self.assertTrue(is_valid_sid("S-1-0x100000000-1"))
        self.assertTrue(is_valid_sid("S-1-0Xffffffffffff-1"))
        self.assertFalse(is_valid_sid("S-1-0x1000000000000-1"))  # = 2^48, out of range
        self.assertFalse(is_valid_sid("S-1-0x-1"))

    def test_S05_production_boundary_rejects_malformed_sid_key(self) -> None:
        with self.assertRaises(ExecutorIdentityBindingError) as ctx:
            ExecutorIdentityBinding.for_production({SVC_SID: EXEC_ID, "S-1-evil": "exec-x"})
        self.assertIn("complete Windows SID", str(ctx.exception))

    def test_S06_test_seam_keeps_synthetic_sid(self) -> None:
        # Non-production test seam is intentionally not subject to full grammar.
        binding = make_identity_binding(EXEC_ID)  # default S-1-5-99-TEST
        self.assertFalse(binding.is_production_boundary)
        self.assertEqual(binding.resolve(), EXEC_ID)

    def test_S07_production_runtime_sid_uses_full_grammar(self) -> None:
        # Config SID and runtime Token SID share the same full grammar.
        binding = ExecutorIdentityBinding.for_production({SVC_SID: EXEC_ID})
        forged = CallerIdentity(
            sid="S-1-evil", account="x", via="WIN32_PROCESS_TOKEN", is_os_backed=True
        )
        with mock.patch(
            "online_budget.journal_identity.current_process_identity", return_value=forged
        ):
            with self.assertRaises(ExecutorIdentityBindingError) as ctx:
                binding.resolve()
        self.assertIn("OS_IDENTITY_SID_FORMAT_INVALID", str(ctx.exception))


class ConfigAclBoundaryTests(unittest.TestCase):
    """R2.1: mandatory ACL evidence for production-bound config loading."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def _write(self, payload: object) -> Path:
        path = self.dir / "executor-identity.json"
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    def _good_path(self) -> Path:
        return self._write({"sid_to_executor_id": {SVC_SID: EXEC_ID}})

    def test_ACL01_missing_allowed_sids_rejected(self) -> None:
        path = self._good_path()
        with self.assertRaises(ExecutorIdentityBindingError) as ctx:
            ExecutorIdentityBinding.from_config_file(path, service_sid=SVC_SID)
        self.assertIn("LOCAL_CONFIG_ACL_REQUIRED", str(ctx.exception))

    def test_ACL02_empty_allowed_sids_rejected(self) -> None:
        path = self._good_path()
        with self.assertRaises(ExecutorIdentityBindingError) as ctx:
            ExecutorIdentityBinding.from_config_file(path, service_sid=SVC_SID, allowed_sids=())
        self.assertIn("LOCAL_CONFIG_ACL_REQUIRED", str(ctx.exception))

    def test_ACL03_acl_success_allows_production_load(self) -> None:
        path = self._good_path()
        with mock.patch(
            "online_budget.journal_fileacl.verify_private_file", return_value=None
        ) as acl:
            binding = ExecutorIdentityBinding.from_config_file(
                path, service_sid=SVC_SID, allowed_sids=(SVC_SID,)
            )
        acl.assert_called_once()
        self.assertTrue(binding.is_production_boundary)
        with mock.patch(
            "online_budget.journal_identity.current_process_identity",
            return_value=_os_identity(),
        ):
            self.assertEqual(binding.resolve(), EXEC_ID)

    def test_ACL04_acl_failure_fails_closed(self) -> None:
        path = self._good_path()
        with mock.patch(
            "online_budget.journal_fileacl.verify_private_file",
            side_effect=FileACLError("broad principal allow ACE"),
        ):
            with self.assertRaises(ExecutorIdentityBindingError) as ctx:
                ExecutorIdentityBinding.from_config_file(
                    path, service_sid=SVC_SID, allowed_sids=(SVC_SID,)
                )
        self.assertIn("LOCAL_CONFIG_ACL_UNSAFE", str(ctx.exception))

    def test_ACL05_malformed_allowed_sid_rejected_before_acl(self) -> None:
        path = self._good_path()
        with mock.patch(
            "online_budget.journal_fileacl.verify_private_file", return_value=None
        ) as acl:
            with self.assertRaises(ExecutorIdentityBindingError) as ctx:
                ExecutorIdentityBinding.from_config_file(
                    path, service_sid=SVC_SID, allowed_sids=("S-1-evil",)
                )
        self.assertIn("LOCAL_CONFIG_ACL_SID_INVALID", str(ctx.exception))
        acl.assert_not_called()

    def test_ACL06_duplicate_allowed_sid_rejected_before_acl(self) -> None:
        path = self._good_path()
        with mock.patch(
            "online_budget.journal_fileacl.verify_private_file", return_value=None
        ) as acl:
            with self.assertRaises(ExecutorIdentityBindingError) as ctx:
                ExecutorIdentityBinding.from_config_file(
                    path, service_sid=SVC_SID, allowed_sids=(SVC_SID, SVC_SID)
                )
        self.assertIn("LOCAL_CONFIG_ACL_SID_DUPLICATE", str(ctx.exception))
        acl.assert_not_called()

    def test_ACL07_malformed_config_sid_rejected_before_acl(self) -> None:
        path = self._write({"sid_to_executor_id": {"S-1-evil": EXEC_ID}})
        with mock.patch(
            "online_budget.journal_fileacl.verify_private_file", return_value=None
        ) as acl:
            with self.assertRaises(ExecutorIdentityBindingError) as ctx:
                ExecutorIdentityBinding.from_config_file(
                    path, service_sid=SVC_SID, allowed_sids=(SVC_SID,)
                )
        self.assertIn("LOCAL_CONFIG_SID_INVALID", str(ctx.exception))
        acl.assert_not_called()

    def test_ACL08_malformed_forbidden_write_sid_rejected_before_acl(self) -> None:
        path = self._good_path()
        with mock.patch(
            "online_budget.journal_fileacl.verify_private_file", return_value=None
        ) as acl:
            with self.assertRaises(ExecutorIdentityBindingError) as ctx:
                ExecutorIdentityBinding.from_config_file(
                    path, service_sid=SVC_SID, allowed_sids=(SVC_SID,),
                    forbidden_write_sids=("bad",)
                )
        self.assertIn("LOCAL_CONFIG_ACL_SID_INVALID", str(ctx.exception))
        acl.assert_not_called()

    def test_ACL09_acl_api_unavailable_fails_closed(self) -> None:
        path = self._good_path()
        with mock.patch.dict("sys.modules", {"online_budget.journal_fileacl": None}):
            with self.assertRaises(ExecutorIdentityBindingError) as ctx:
                ExecutorIdentityBinding.from_config_file(
                    path, service_sid=SVC_SID, allowed_sids=(SVC_SID,)
                )
        self.assertIn("LOCAL_CONFIG_ACL_UNAVAILABLE", str(ctx.exception))


class ReplayTransactionTests(unittest.TestCase):
    """R2.3: unknown phase in a real execute_with_journal() replay rolls back."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.exec_key = Ed25519PrivateKey.generate()
        self.config, _ = make_config(
            base_dir=self.dir, journal_key=Ed25519PrivateKey.generate(),
            executor_key=self.exec_key, executor_id=EXEC_ID, os_identity=_caller().sid,
        )
        self.service = JournalService(self.config, require_os_backed=False).start()
        self.addCleanup(self.service.stop)
        self.client = JournalClient(InProcessChannel(self.service, _caller()), executor_id=EXEC_ID)
        self.db = self.dir / "exec.sqlite3"
        self.store = ExecutionStore(self.db)
        self.state = E1CLocalState(self.db)
        self.gate = _StubGateExecutor(key=self.exec_key, store=self.store)
        self.binding = make_identity_binding(EXEC_ID)
        self.orch = JournalBackedExecutor(
            executor=self.gate, client=self.client, store=self.store, state=self.state,
            executor_public_key=self.exec_key.public_key(), identity_binding=self.binding,
        )

    def _run(self, op: _Pending):
        return self.orch.execute_with_journal(
            pending_execution=op, operation_id=op.operation_id,
            binding_digest=op.binding_digest, dispatch_args={},
        )

    @staticmethod
    def _snapshot(db: Path) -> dict:
        con = sqlite3.connect(str(db))
        try:
            status = con.execute(
                "SELECT operation_id,binding_digest,result_json,receipt_json,"
                "last_applied_seq,last_checkpoint_digest FROM e1c_status ORDER BY operation_id"
            ).fetchall()
            meta = con.execute("SELECT k,v FROM e1c_meta ORDER BY k").fetchall()
            store = con.execute(
                "SELECT operation_id,state FROM executions ORDER BY operation_id"
            ).fetchall()
            return {"status": status, "meta": meta, "store": store}
        finally:
            con.close()

    def test_REPLAY01_unknown_phase_rolls_back_real_transaction(self) -> None:
        # (1) Build a real valid prefix: one completed operation -> its signed
        # INTENT/RESULT entries exist in the authoritative journal.
        self._run(_Pending("op-r2-prefix"))

        before = self._snapshot(self.db)
        before_dispatch = self.gate.dispatch_count
        with self.state.write_lock() as con:
            before_sync = self.state.get_sync(con)
        before_entries = self.client.get_entries_from(seq=1)
        self.assertTrue(before_entries, "prefix journal entries must exist")
        self.assertGreater(before_sync["last_applied_seq"], 0)

        prefix_seq = before_sync["last_applied_seq"]
        forged_entries = [
            # A structurally valid prefix entry inside the replay window.
            {"seq": str(prefix_seq + 1), "phase": "INTENT", "executor_id": EXEC_ID,
             "entry_digest": "x", "prev_digest": "x", "operation_id": "op-r2-prefix"},
            # The unknown phase that must trip the read-only preflight.
            {"seq": str(prefix_seq + 2), "phase": "UNKNOWN", "executor_id": EXEC_ID,
             "entry_digest": "x", "prev_digest": "x", "operation_id": "op-r2-unknown"},
        ]
        head = {"seq": str(prefix_seq + 2), "checkpoint_digest": "head-h"}
        cp = {"checkpoint_digest": before_sync["last_checkpoint_digest"],
              "journal_head_digest": "base-h"}

        # Mock ONLY the external Journal read boundary; the real
        # execute_with_journal() -> write_transaction() -> _replay_behind()
        # core and the real SQLite transaction are NOT mocked.
        target_op = _Pending("op-r2-target")
        with mock.patch.object(self.client, "get_head", return_value=head), \
             mock.patch.object(self.client, "get_checkpoint", return_value=cp), \
             mock.patch.object(self.client, "get_entries_from", return_value=forged_entries) as get_entries:
            with self.assertRaises(E1CFailClosed) as ctx:
                self.orch.execute_with_journal(
                    pending_execution=target_op, operation_id=target_op.operation_id,
                    binding_digest=target_op.binding_digest, dispatch_args={},
                )
        # Evidence the real replay path (not just a direct _replay_behind call)
        # consumed the forged window through get_entries_from.
        get_entries.assert_called()
        self.assertIn("UNKNOWN_PHASE_REPLAY_PREFLIGHT", ctx.exception.code)

        # Transaction rolled back: status/cursor/store/dispatch/journal all intact.
        self.assertEqual(self._snapshot(self.db), before)
        with self.state.write_lock() as con:
            after_sync = self.state.get_sync(con)
        self.assertEqual(after_sync, before_sync)
        self.assertEqual(self.gate.dispatch_count, before_dispatch)
        self.assertEqual(self.client.get_entries_from(seq=1), before_entries)

    def test_REPLAY02_unknown_phase_no_new_store_row(self) -> None:
        self._run(_Pending("op-r2-prefix2"))
        before = self._snapshot(self.db)
        before_entries = self.client.get_entries_from(seq=1)
        with self.state.write_lock() as con:
            before_sync = self.state.get_sync(con)
        prefix_seq = before_sync["last_applied_seq"]
        forged = [
            {"seq": str(prefix_seq + 1), "phase": "RESULT", "executor_id": EXEC_ID,
             "entry_digest": "x", "prev_digest": "x", "operation_id": "op-r2-prefix2"},
            {"seq": str(prefix_seq + 2), "phase": "UNKNOWN", "executor_id": EXEC_ID,
             "entry_digest": "x", "prev_digest": "x", "operation_id": "op-r2-unknown2"},
        ]
        head = {"seq": str(prefix_seq + 2), "checkpoint_digest": "head-h2"}
        cp = {"checkpoint_digest": before_sync["last_checkpoint_digest"],
              "journal_head_digest": "base-h2"}
        op = _Pending("op-r2-target2")
        with mock.patch.object(self.client, "get_head", return_value=head), \
             mock.patch.object(self.client, "get_checkpoint", return_value=cp), \
             mock.patch.object(self.client, "get_entries_from", return_value=forged):
            with self.assertRaises(E1CFailClosed) as ctx:
                self.orch.execute_with_journal(
                    pending_execution=op, operation_id=op.operation_id,
                    binding_digest=op.binding_digest, dispatch_args={},
                )
        self.assertIn("UNKNOWN_PHASE_REPLAY_PREFLIGHT", ctx.exception.code)
        # No new Store row, no state/cursor change, no appended Journal Entry.
        after = self._snapshot(self.db)
        self.assertEqual(after["store"], before["store"])
        self.assertEqual(after, before)
        self.assertEqual(self.client.get_entries_from(seq=1), before_entries)


if __name__ == "__main__":
    unittest.main()
