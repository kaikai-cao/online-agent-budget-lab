"""E1.9-B / B.6 -- recovery & fault tests (unit, simulated identity).

Covers: clean restart, abnormal-stop restart, duplicate requests, same-key
different payload, journal tamper detection, and idempotency-index loss recovery
(append succeeded but fast index lost -> authoritative Journal fallback).
"""

from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from online_budget.journal_service import JournalService, ServiceError, ServiceStartupError
from online_budget.journal_service_config import ServiceConfig

from _e1b_helpers import make_config, receipt_v2, result_envelope, sha, simulated_caller


class RecoveryCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.jkey = Ed25519PrivateKey.generate()
        self.ekey = Ed25519PrivateKey.generate()
        self.config, self.raw = make_config(
            base_dir=self.dir, journal_key=self.jkey, executor_key=self.ekey
        )
        self.caller = simulated_caller("TESTHOST\\exec_acct")
        self.svc = JournalService(self.config, require_os_backed=False).start()

    def tearDown(self) -> None:
        self.svc.stop()
        self.tmp.cleanup()

    @staticmethod
    def _req(method, params):
        from online_budget.journal_service import ServiceRequest
        return ServiceRequest(method=method, params=params)

    def _intent(self, op, binding=sha("a")):
        return {
            "operation_id": op, "executor_id": "exec-A",
            "envelope": {"operation_id": op, "binding_digest": binding, "executor_id": "exec-A"},
        }

    def _result(self, op, binding=sha("a"), value=1):
        rcpt = receipt_v2(
            executor_id="exec-A", operation_id=op, binding_digest=binding,
            result={"value": value}, key=self.ekey,
        )
        return {
            "operation_id": op, "executor_id": "exec-A",
            "envelope": result_envelope(
                operation_id=op, binding_digest=binding, result={"value": value}, receipt=rcpt
            ),
        }

    def test_R01_restart_restores_full_history(self):
        self.svc.handle(self._req("append_intent", self._intent("op-r1")), self.caller)
        self.svc.handle(self._req("append_result", self._result("op-r1")), self.caller)
        self.svc.stop()
        fresh = JournalService(self.config, require_os_backed=False).start()
        vi = fresh.handle(self._req("verify_integrity", {}), self.caller)
        self.assertEqual(vi["verified_entries"], 2)
        entry = fresh.handle(self._req("get_entry", {"operation_id": "op-r1", "phase": "RESULT"}), self.caller)
        self.assertEqual(entry["entry"]["phase"], "RESULT")
        fresh.stop()

    def test_R02_abnormal_stop_then_restart(self):
        self.svc.handle(self._req("append_intent", self._intent("op-r2")), self.caller)
        # simulate abnormal termination: drop reference without stop()
        self.svc = JournalService(self.config, require_os_backed=False).start()
        vi = self.svc.handle(self._req("verify_integrity", {}), self.caller)
        self.assertEqual(vi["verified_entries"], 1)

    def test_R03_duplicate_result_idempotent(self):
        self.svc.handle(self._req("append_intent", self._intent("op-r3")), self.caller)
        r1 = self.svc.handle(self._req("append_result", self._result("op-r3")), self.caller)
        r2 = self.svc.handle(self._req("append_result", self._result("op-r3")), self.caller)
        self.assertTrue(r2["idempotent"])
        self.assertEqual(r1["entry"]["seq"], r2["entry"]["seq"])
        vi = self.svc.handle(self._req("verify_integrity", {}), self.caller)
        self.assertEqual(vi["verified_entries"], 2)

    def test_R04_same_key_different_payload_result_conflict(self):
        self.svc.handle(self._req("append_intent", self._intent("op-r4")), self.caller)
        self.svc.handle(self._req("append_result", self._result("op-r4", value=1)), self.caller)
        with self.assertRaises(ServiceError) as ctx:
            self.svc.handle(self._req("append_result", self._result("op-r4", value=2)), self.caller)
        self.assertEqual(ctx.exception.code, "IDEMPOTENCY_CONFLICT")

    def test_R05_journal_tamper_detected_on_verify(self):
        self.svc.handle(self._req("append_intent", self._intent("op-r5")), self.caller)
        con = sqlite3.connect(self.config.journal_db_path)
        row = con.execute("SELECT entry_json FROM journal_entries WHERE seq=1").fetchone()
        entry = json.loads(row[0])
        entry["payload_digest"] = "sha256:" + "f" * 64
        con.execute("UPDATE journal_entries SET entry_json=? WHERE seq=1", (json.dumps(entry),))
        con.commit()
        con.close()
        with self.assertRaises(ServiceError) as ctx:
            self.svc.handle(self._req("verify_integrity", {}), self.caller)
        self.assertEqual(ctx.exception.code, "INTEGRITY_FAILURE")

    def test_R06_fast_index_loss_recovered_from_signed_journal(self):
        # Append succeeds, then delete the fast index row (simulating a lost
        # idempotency write).  A retry must use the signed Journal fallback and
        # return the original entry, NOT append a duplicate.
        first = self.svc.handle(self._req("append_intent", self._intent("op-r6")), self.caller)
        con = sqlite3.connect(self.config.idempotency_db_path)
        con.execute("DELETE FROM idempotency WHERE operation_id=? AND phase='INTENT'", ("op-r6",))
        con.commit()
        con.close()
        again = self.svc.handle(self._req("append_intent", self._intent("op-r6")), self.caller)
        self.assertTrue(again["idempotent"])
        self.assertEqual(first["entry"]["seq"], again["entry"]["seq"])
        vi = self.svc.handle(self._req("verify_integrity", {}), self.caller)
        self.assertEqual(vi["verified_entries"], 1)

    def test_R07_startup_refuses_tampered_journal(self):
        self.svc.handle(self._req("append_intent", self._intent("op-r7")), self.caller)
        self.svc.stop()
        con = sqlite3.connect(self.config.journal_db_path)
        row = con.execute("SELECT entry_json FROM journal_entries WHERE seq=1").fetchone()
        entry = json.loads(row[0]); entry["entry_digest"] = "sha256:" + "0" * 64
        con.execute("UPDATE journal_entries SET entry_json=? WHERE seq=1", (json.dumps(entry),))
        con.commit(); con.close()
        with self.assertRaises(ServiceStartupError):
            JournalService(self.config, require_os_backed=False).start()



class AllocationV3RecoveryTests(unittest.TestCase):
    """B1-4.5: v3 RESULT survives service restart and re-verification on read."""

    def setUp(self):
        from copy import deepcopy

        from online_budget.allocation_receipts import AllocationReceipt
        from online_budget.e1_runtime import compute_cross_layer_admission_digest
        from online_budget.journal_backed_executor import (
            E1CReceiptInvalid, recover_result_from_entry,
        )

        from _e1b_helpers import (
            allocation_receipt_dict, allocation_trust_raw, receipt_v3, result_envelope_v2,
        )

        self.deepcopy = deepcopy
        self.AllocationReceipt = AllocationReceipt
        self.compute_d_e = compute_cross_layer_admission_digest
        self.recover = recover_result_from_entry
        self.E1CReceiptInvalid = E1CReceiptInvalid
        self.allocation_helper = allocation_receipt_dict
        self.receipt_v3_helper = receipt_v3
        self.envelope_v2_helper = result_envelope_v2
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.jkey = Ed25519PrivateKey.generate()
        self.ekey = Ed25519PrivateKey.generate()
        self.ckey = Ed25519PrivateKey.generate()
        self.exec = "exec-A"
        self.op = "op-rv3"
        self.binding = sha("1")
        self.authorization = sha("2")
        self.metering = sha("3")
        self.d_e = self.compute_d_e(self.binding, self.authorization, self.metering)
        self.coordinator = "coord-v3"
        self.key_id = "coord-v3-key-1"
        from _e1b_helpers import content_snapshot_id
        self.snapshot = content_snapshot_id(
            coordinator_id=self.coordinator, key_id=self.key_id, key=self.ckey,
        )
        self.budget_digest = sha("5")
        self.result = {"value": 7}
        raw_trust = allocation_trust_raw(
            snapshot_id=self.snapshot, coordinator_id=self.coordinator,
            key_id=self.key_id, key=self.ckey,
        )
        self.config, self.raw = make_config(
            base_dir=self.dir, journal_key=self.jkey, executor_key=self.ekey,
            allocation_trust_snapshots=raw_trust,
        )
        self.caller = simulated_caller("TESTHOST\\exec_acct")
        self.svc = JournalService(self.config, require_os_backed=False).start()
        self.trust = {
            self.snapshot: {
                self.coordinator: {"trusted_keys": {self.key_id: self.ckey.public_key()}},
            },
        }

    def tearDown(self):
        self.svc.stop()
        self.tmp.cleanup()

    @staticmethod
    def _req(method, params):
        from online_budget.journal_service import ServiceRequest
        return ServiceRequest(method=method, params=params)

    def _append_v3_pair(self, op):
        alloc = self.allocation_helper(
            coordinator_id=self.coordinator, coordinator_key_id=self.key_id,
            operation_id=op, request_digest=self.d_e,
            budget_receipt_digest=self.budget_digest, config_snapshot_id=self.snapshot,
            key=self.ckey,
        )
        alloc_digest = self.AllocationReceipt.from_dict(alloc).receipt_digest
        receipt = self.receipt_v3_helper(
            executor_id=self.exec, operation_id=op, binding_digest=self.binding,
            result=self.result, key=self.ekey, allocation_receipt_digest=alloc_digest,
            executor_authorization_digest=self.authorization,
            budget_receipt_digest=self.budget_digest,
        )
        envelope = self.envelope_v2_helper(
            operation_id=op, binding_digest=self.binding, result=self.result,
            receipt=receipt, allocation_receipt=alloc,
            cross_layer_digest=self.d_e, metering_quote_digest=self.metering,
        )
        self.svc.handle(self._req("append_intent", {
            "operation_id": op, "executor_id": self.exec,
            "envelope": {"operation_id": op, "binding_digest": self.binding,
                         "executor_id": self.exec},
        }), self.caller)
        self.svc.handle(self._req("append_result", {
            "operation_id": op, "executor_id": self.exec, "envelope": envelope,
        }), self.caller)
        return receipt, envelope

    def test_RV3_01_v3_history_survives_restart(self):
        receipt, envelope = self._append_v3_pair(self.op)
        self.svc.stop()
        fresh = JournalService(self.config, require_os_backed=False).start()
        try:
            self.assertEqual(
                fresh.handle(self._req("verify_integrity", {}), self.caller)["verified_entries"],
                2,
            )
            entry = fresh.handle(
                self._req("get_entry", {"operation_id": self.op, "phase": "RESULT"}),
                self.caller,
            )["entry"]
            env = entry["envelope"]
            self.assertEqual(env["envelope_version"], 2)
            self.assertEqual(env["allocation_receipt"], envelope["allocation_receipt"])
            self.assertEqual(env["execution_receipt"], receipt)
        finally:
            fresh.stop()

    def test_RV3_02_v3_result_idempotent_after_restart(self):
        receipt, envelope = self._append_v3_pair("op-rv3-idem")
        self.svc.stop()
        fresh = JournalService(self.config, require_os_backed=False).start()
        try:
            again = fresh.handle(self._req("append_result", {
                "operation_id": "op-rv3-idem", "executor_id": self.exec,
                "envelope": self.deepcopy(envelope),
            }), self.caller)
            self.assertTrue(again["idempotent"])
            self.assertEqual(again["entry"]["envelope"]["execution_receipt"], receipt)
        finally:
            fresh.stop()

    def test_RV3_03_recover_entry_validates_allocation_again(self):
        _receipt, envelope = self._append_v3_pair("op-rv3-recover")
        entry = self.svc.handle(
            self._req("get_entry", {"operation_id": "op-rv3-recover", "phase": "RESULT"}),
            self.caller,
        )["entry"]
        recovered = self.recover(
            entry=entry, operation_id="op-rv3-recover", binding_digest=self.binding,
            executor_public_key=self.ekey.public_key(),
            allocation_trust_snapshots=self.trust,
        )
        self.assertEqual(recovered["receipt"], envelope["execution_receipt"])
        forged = self.deepcopy(entry)
        forged["envelope"]["allocation_receipt"]["payload"]["amount"] = 99
        with self.assertRaises(self.E1CReceiptInvalid):
            self.recover(
                entry=forged, operation_id="op-rv3-recover", binding_digest=self.binding,
                executor_public_key=self.ekey.public_key(),
                allocation_trust_snapshots=self.trust,
            )

if __name__ == "__main__":
    unittest.main()
