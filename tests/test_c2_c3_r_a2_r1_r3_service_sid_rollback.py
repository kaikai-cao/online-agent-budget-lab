"""C2-C3-R-A2-R1-R3 -- Service SID ACL binding, SID hardening, mid-write rollback.

R3.1: production config loading binds the ACL allow-list to a UNIQUE real
Journal Service SID supplied from the trusted deployment source.  SYSTEM,
Administrators and other broad principals cannot masquerade as the service.
R3.2: is_valid_sid() bounds every numeric field before int(); hostile long
digit runs are rejected deterministically, no ValueError/OverflowError leaks.
R3.3: a NEW, independent replay test where the first valid RESULT entry makes
a REAL e1c_status write inside write_transaction(), a later entry fails a REAL
reconciliation check, and the whole transaction rolls back.  The R2 unknown-
phase preflight tests are left unchanged (they prove a different property).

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

from online_budget.canonical import canonical_json_bytes
from online_budget.execution_store import ExecutionStore
from online_budget.journal_backed_executor import (
    E1CFailClosed,
    E1CLocalState,
    JournalBackedExecutor,
)
from online_budget.journal_client import JournalClient
from online_budget.journal_fileacl import (
    ADMINISTRATORS_SID,
    BROAD_PRINCIPAL_SIDS,
    SYSTEM_SID,
    FileACLError,
    dacl_problems,
)
from online_budget.journal_identity import (
    CallerIdentity,
    ExecutorIdentityBinding,
    ExecutorIdentityBindingError,
    is_valid_sid,
)
from online_budget.journal_ipc import InProcessChannel
from online_budget.journal_service import JournalService
from online_budget.tool_binding import ToolCallBinding

from _e1b_helpers import make_config, make_identity_binding, receipt_v2
from test_e1_9_c_integration import EXEC_ID, RESULT, _Pending, _StubGateExecutor, _caller

# Complete, valid Windows SIDs used where the production grammar is enforced.
SVC_SID = "S-1-5-21-100-100-100-100"
OTHER_SVC_SID = "S-1-5-21-100-100-100-200"
EXEC_SID = "S-1-5-21-100-100-100-101"


def _os_identity(sid: str = SVC_SID) -> CallerIdentity:
    return CallerIdentity(sid=sid, account="HOST\\exec", via="WIN32_PROCESS_TOKEN", is_os_backed=True)


class ServiceSidBindingTests(unittest.TestCase):
    """R3.1: ACL allow-list bound to the unique real Service SID."""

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

    def _acl_ok(self):
        return mock.patch("online_budget.journal_fileacl.verify_private_file", return_value=None)

    def test_SS01_correct_service_sid_allow_passes(self) -> None:
        path = self._good_path()
        with self._acl_ok() as acl:
            binding = ExecutorIdentityBinding.from_config_file(
                path, service_sid=SVC_SID, allowed_sids=(SVC_SID,)
            )
        acl.assert_called_once()
        self.assertTrue(binding.is_production_boundary)
        with mock.patch(
            "online_budget.journal_identity.current_process_identity",
            return_value=_os_identity(SVC_SID),
        ):
            self.assertEqual(binding.resolve(), EXEC_ID)

    def test_SS02_system_sid_alone_cannot_be_service(self) -> None:
        path = self._good_path()
        with self._acl_ok() as acl:
            with self.assertRaises(ExecutorIdentityBindingError) as ctx:
                ExecutorIdentityBinding.from_config_file(
                    path, service_sid=SYSTEM_SID, allowed_sids=(SYSTEM_SID,)
                )
        self.assertIn("LOCAL_CONFIG_SERVICE_SID_NOT_DEDICATED", str(ctx.exception))
        acl.assert_not_called()

    def test_SS03_administrators_sid_cannot_be_service(self) -> None:
        path = self._good_path()
        with self._acl_ok() as acl:
            with self.assertRaises(ExecutorIdentityBindingError) as ctx:
                ExecutorIdentityBinding.from_config_file(
                    path, service_sid=ADMINISTRATORS_SID, allowed_sids=(ADMINISTRATORS_SID,)
                )
        self.assertIn("LOCAL_CONFIG_SERVICE_SID_NOT_DEDICATED", str(ctx.exception))
        acl.assert_not_called()

    def test_SS04_broad_principal_cannot_be_service(self) -> None:
        path = self._good_path()
        for broad in BROAD_PRINCIPAL_SIDS:
            with self.subTest(broad=broad), self._acl_ok() as acl:
                with self.assertRaises(ExecutorIdentityBindingError) as ctx:
                    ExecutorIdentityBinding.from_config_file(
                        path, service_sid=broad, allowed_sids=(broad,)
                    )
                self.assertIn("LOCAL_CONFIG_SERVICE_SID_NOT_DEDICATED", str(ctx.exception))
                acl.assert_not_called()

    def test_SS05_other_legal_sid_cannot_masquerade_as_service(self) -> None:
        # service_sid is SVC_SID; caller supplies a different but legal SID as
        # the allow-list -> must fail closed, never create a production binding.
        path = self._good_path()
        with self._acl_ok() as acl:
            with self.assertRaises(ExecutorIdentityBindingError) as ctx:
                ExecutorIdentityBinding.from_config_file(
                    path, service_sid=SVC_SID, allowed_sids=(OTHER_SVC_SID,)
                )
        self.assertIn("LOCAL_CONFIG_ACL_SERVICE_SID_MISMATCH", str(ctx.exception))
        acl.assert_not_called()

    def test_SS06_missing_service_sid_rejected(self) -> None:
        path = self._good_path()
        with self._acl_ok() as acl:
            with self.assertRaises(ExecutorIdentityBindingError) as ctx:
                ExecutorIdentityBinding.from_config_file(
                    path, allowed_sids=(SVC_SID,)
                )
        self.assertIn("LOCAL_CONFIG_SERVICE_SID_REQUIRED", str(ctx.exception))
        acl.assert_not_called()

    def test_SS07_empty_service_sid_rejected(self) -> None:
        path = self._good_path()
        with self._acl_ok():
            with self.assertRaises(ExecutorIdentityBindingError) as ctx:
                ExecutorIdentityBinding.from_config_file(
                    path, service_sid="", allowed_sids=(SVC_SID,)
                )
        self.assertIn("LOCAL_CONFIG_SERVICE_SID_REQUIRED", str(ctx.exception))

    def test_SS08_verification_unavailable_cannot_act_as_service_source(self) -> None:
        # No API derives a service SID from the DACL itself.  With no explicit
        # trusted source the load fails before any ACL evidence is consulted.
        path = self._good_path()
        with self.assertRaises(ExecutorIdentityBindingError) as ctx:
            ExecutorIdentityBinding.from_config_file(path, allowed_sids=(SVC_SID,))
        self.assertIn("LOCAL_CONFIG_SERVICE_SID_REQUIRED", str(ctx.exception))

    def test_SS09_dacl_layer_rejects_system_as_allowed_service_sid(self) -> None:
        # Even a direct dacl_problems caller cannot name SYSTEM as the service.
        view = {SYSTEM_SID: 0x10000000, SVC_SID: 0x10000000}
        problems = dacl_problems(view, allowed_sids=(SYSTEM_SID,))
        self.assertTrue(any("system/broad principal" in p for p in problems))

    def test_SS10_dacl_layer_good_service_sid_no_problem(self) -> None:
        view = {SVC_SID: 0x10000000, SYSTEM_SID: 0x10000000, ADMINISTRATORS_SID: 0x10000000}
        self.assertEqual(dacl_problems(view, allowed_sids=(SVC_SID,)), [])

    def test_SS11_forbidden_and_broad_still_rejected(self) -> None:
        # Do not relax the pre-existing DACL shape rules.
        good = {SVC_SID: 0x10000000}
        broad = dict(good)
        broad["S-1-1-0"] = 0x10000000
        self.assertTrue(dacl_problems(broad, allowed_sids=(SVC_SID,)))
        forbidden = dict(good)
        forbidden["S-1-5-21-100-100-100-101"] = 0x120116  # WRITE bits
        self.assertTrue(dacl_problems(
            forbidden,
            allowed_sids=(SVC_SID,),
            forbidden_write_sids=("S-1-5-21-100-100-100-101",),
        ))

    def test_SS12_acl_failure_still_fails_closed(self) -> None:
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


class SidHardeningTests(unittest.TestCase):
    """R3.2: bounded numeric fields, no exception leaks on hostile input."""

    def test_SID01_huge_revision_rejected(self) -> None:
        self.assertFalse(is_valid_sid("S-" + "9" * 5000 + "-5-18"))

    def test_SID02_huge_authority_rejected(self) -> None:
        self.assertFalse(is_valid_sid("S-1-" + "9" * 5000 + "-18"))
        self.assertFalse(is_valid_sid("S-1-0x" + "f" * 5000 + "-18"))

    def test_SID03_huge_sub_authority_rejected(self) -> None:
        self.assertFalse(is_valid_sid("S-1-5-" + "9" * 5000))
        self.assertFalse(is_valid_sid("S-1-5-18-" + "9" * 100000))

    def test_SID04_just_over_authority_cap_rejected(self) -> None:
        self.assertFalse(is_valid_sid("S-1-281474976710656-1"))  # 2^48
        self.assertFalse(is_valid_sid("S-1-" + "9" * 16 + "-1"))  # 16 digits

    def test_SID05_just_over_sub_cap_rejected(self) -> None:
        self.assertFalse(is_valid_sid("S-1-5-4294967296"))  # 2^32
        self.assertFalse(is_valid_sid("S-1-5-" + "9" * 11))  # 11 digits

    def test_SID06_empty_blank_extra_separator_rejected(self) -> None:
        for value in ("", "   ", "S-1-5-", "S-1--5-18", "S-1-5-18-", "S-1-5-18-extra"):
            with self.subTest(value=value):
                self.assertFalse(is_valid_sid(value))

    def test_SID07_decimal_authority_accepted(self) -> None:
        self.assertTrue(is_valid_sid("S-1-5-18"))
        self.assertTrue(is_valid_sid("S-1-281474976710655-1"))

    def test_SID08_hex_authority_accepted(self) -> None:
        self.assertTrue(is_valid_sid("S-1-0x100000000-1"))
        self.assertTrue(is_valid_sid("S-1-0Xffffffffffff-1"))
        self.assertFalse(is_valid_sid("S-1-0x1000000000000-1"))

    def test_SID09_no_exception_leaks(self) -> None:
        hostile = [
            "S-" + "9" * 100000 + "-5-18",
            "S-1-" + "9" * 100000 + "-1",
            "S-1-5-" + "1" * 100000,
            "S-1-0x" + "a" * 100000 + "-1",
            None, 123, b"S-1-5-18", "  S-1-5-18", "S-1-evil",
        ]
        for value in hostile:
            with self.subTest(value=str(value)[:30]):
                result = is_valid_sid(value)  # must not raise
                self.assertIsInstance(result, bool)
                self.assertFalse(result)

    def test_SID10_production_boundary_rejects_huge_sid(self) -> None:
        huge = "S-1-5-" + "9" * 5000
        with self.assertRaises(ExecutorIdentityBindingError):
            ExecutorIdentityBinding.for_production({huge: EXEC_ID})


class MidWriteRollbackTests(unittest.TestCase):
    """R3.3: a REAL mid-replay SQLite write is rolled back on later failure.

    Unlike the R2 preflight tests (unknown phase rejected before any write),
    this test drives three real signed INTENT/RESULT pairs into the journal,
    sets the local cursor behind, and makes the SECOND replayed RESULT conflict
    with its ExecutionStore row.  The FIRST replayed RESULT performs a real
    e1c_status INSERT inside write_transaction(); a wraps-based observation
    point (using the SAME connection) proves the row existed in-transaction.
    The later RECOVERY_CONFLICT aborts the transaction and rolls the first
    write back.  No transaction, write logic, replay core or SQLite call is
    mocked -- only an external observation wrapper is installed.
    """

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

    def _op(self, oid: str) -> _Pending:
        return _Pending(oid)

    def _seed_result_in_journal(self, op: _Pending) -> dict:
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

    def _seed_store_record(self, store: ExecutionStore, op: _Pending, receipt: dict) -> None:
        binding_obj = ToolCallBinding(**dict(op.binding))
        with store.write_transaction() as con:
            store.restore_completed(
                con, operation_id=op.operation_id, binding_digest=op.binding_digest,
                binding=binding_obj.as_dict(), state="SUCCEEDED", result=RESULT,
                receipt=receipt, now=1_800_000_000,
            )

    @staticmethod
    def _raw_tables(db: Path):
        con = sqlite3.connect(str(db))
        try:
            statuses = con.execute(
                "SELECT operation_id,binding_digest,result_json,receipt_json,"
                "last_applied_seq,last_checkpoint_digest FROM e1c_status ORDER BY operation_id"
            ).fetchall()
            meta = con.execute("SELECT k,v FROM e1c_meta ORDER BY k").fetchall()
            # R3-F1: snapshot every persisted executions column, not just
            # operation_id/state.  A partial write to binding_digest,
            # binding_json, result_json, error_text, receipt_json, created_at
            # or completed_at must also be detected after rollback.
            executions = con.execute(
                "SELECT * FROM executions ORDER BY operation_id"
            ).fetchall()
            return {"status": statuses, "meta": meta, "store": executions}
        finally:
            con.close()

    def test_MW01_mid_write_then_conflict_rolls_back(self) -> None:
        # (1) Three REAL signed operations in the authoritative journal.
        ops = [self._op(f"op-r3-mw-{i}") for i in range(3)]
        originals = [self._seed_result_in_journal(o) for o in ops]

        db = self.dir / "exec-r3-midwrite.sqlite3"
        store = ExecutionStore(db)
        state = E1CLocalState(db)
        # All three Store rows exist so replay reaches the third op's conflict.
        for o, r in zip(ops, originals):
            self._seed_store_record(store, o, r)
        # Corrupt only the LAST op's stored result -> RECOVERY_CONFLICT when the
        # replay loop reconciles that entry against its ExecutionStore row.
        self._update_result(store, ops[2].operation_id, {"value": -1, "echo": "conflict"})

        gate = _StubGateExecutor(key=self.exec_key, store=store)
        orch = JournalBackedExecutor(
            executor=gate, client=self.client, store=store, state=state,
            executor_public_key=self.exec_key.public_key(),
            identity_binding=make_identity_binding(EXEC_ID),
        )

        # (2) Local cursor sits at seq=1: replay window covers seq 2..6, i.e.
        # ops[0].RESULT(seq=2), ops[1].INTENT/RESULT, ops[2].INTENT/RESULT.
        cp = self.client.get_checkpoint(seq=1)
        with state.write_lock() as con:
            state.set_sync(con, last_applied_seq=1, last_checkpoint_digest=cp["checkpoint_digest"])

        before = self._raw_tables(db)
        before_dispatch = gate.dispatch_count
        before_entries = self.client.get_entries_from(seq=1)

        # (3) Observation point: wrap put_status with the REAL method.  For
        # every call, check on the SAME transaction connection that the row is
        # really present IN-TRANSACTION.  This proves the first write happened,
        # not merely that the final snapshot is unchanged.
        observed: list[tuple[str, bool]] = []
        real_put_status = state.put_status

        def observing_put(con, *, operation_id, binding_digest, result, receipt,
                          last_applied_seq, last_checkpoint_digest):
            real_put_status(
                con, operation_id=operation_id, binding_digest=binding_digest,
                result=result, receipt=receipt, last_applied_seq=last_applied_seq,
                last_checkpoint_digest=last_checkpoint_digest,
            )
            row = con.execute(
                "SELECT operation_id FROM e1c_status WHERE operation_id=?", (operation_id,)
            ).fetchone()
            observed.append((operation_id, row is not None))

        target = self._op("op-r3-mw-target")
        with mock.patch.object(state, "put_status", side_effect=observing_put):
            with self.assertRaises(E1CFailClosed) as ctx:
                orch.execute_with_journal(
                    pending_execution=target, operation_id=target.operation_id,
                    binding_digest=target.binding_digest, dispatch_args={},
                )

        # (4) The failure is a REAL reconciliation conflict from the replay
        # loop, not the R2 unknown-phase preflight.
        self.assertEqual(ctx.exception.code, "RECOVERY_CONFLICT")

        # (5) In-transaction write evidence: the first TWO replayed RESULTs
        # each wrote a visible e1c_status row on the real connection before
        # the third entry conflicted.  More than one distinct write proves a
        # genuine mid-replay write was undone by rollback (not a first-write
        # failure that never committed anything).
        self.assertGreaterEqual(len(observed), 2, "replay must write >=2 entries before conflict")
        self.assertIn(ops[0].operation_id, [oid for oid, _ in observed])
        self.assertIn(ops[1].operation_id, [oid for oid, _ in observed])
        self.assertTrue(all(present for _, present in observed))

        # (6) After the aborted transaction, ALL state is byte-for-byte equal
        # to the pre-call snapshot: earlier writes rolled back, cursor unmoved.
        self.assertEqual(self._raw_tables(db), before)
        self.assertEqual(gate.dispatch_count, before_dispatch)
        self.assertEqual(self.client.get_entries_from(seq=1), before_entries)
        with state.write_lock() as con:
            self.assertEqual(state.get_sync(con), {"last_applied_seq": 1,
                             "last_checkpoint_digest": cp["checkpoint_digest"]})

    def _update_result(self, store: ExecutionStore, operation_id: str, value) -> None:
        con = sqlite3.connect(str(store.path))
        try:
            con.execute(
                "UPDATE executions SET result_json=? WHERE operation_id=?",
                (canonical_json_bytes(value).decode("utf-8"), operation_id),
            )
            con.commit()
        finally:
            con.close()


if __name__ == "__main__":
    unittest.main()
