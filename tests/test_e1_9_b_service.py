"""E1.9-B / B.1 + B.4 + B.5 -- Journal Service core tests (unit, simulated ID).

Covers service lifecycle (startup integrity gate, restart recovery), the six
APIs, server-side Receipt v2 rejection paths, and content-sensitive persistent
idempotency.  Simulated identities are accepted via require_os_backed=False;
these are unit tests, NOT real Windows ACL acceptance tests.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from online_budget.journal_service import JournalService, ServiceError, ServiceStartupError
from online_budget.journal_service_config import ServiceConfig

from _e1b_helpers import make_config, receipt_v2, result_envelope, sha, simulated_caller


class ServiceCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.jkey = Ed25519PrivateKey.generate()
        self.ekey = Ed25519PrivateKey.generate()
        self.config, self.raw = make_config(
            base_dir=self.dir, journal_key=self.jkey, executor_key=self.ekey
        )
        self.account = "TESTHOST\\exec_acct"
        self.caller = simulated_caller(self.account)
        self.svc = JournalService(self.config, require_os_backed=False).start()

    def tearDown(self) -> None:
        self.svc.stop()
        self.tmp.cleanup()

    def _intent_params(self, op: str, binding: str | None = None, executor: str = "exec-A"):
        return {
            "operation_id": op,
            "executor_id": executor,
            "envelope": {
                "operation_id": op,
                "binding_digest": binding or sha("a"),
                "executor_id": executor,
            },
        }

    def _result_params(self, op: str, binding: str | None = None, result=None, version=2,
                       executor_id: str = "exec-A", receipt_overrides: dict | None = None):
        b = binding or sha("a")
        r = result if result is not None else {"value": 1}
        rcpt_params = dict(
            executor_id=executor_id, operation_id=op, binding_digest=b,
            result=r, key=self.ekey, version=version,
        )
        rcpt_params.update(receipt_overrides or {})  # may override fields INSIDE the receipt
        rcpt = receipt_v2(**rcpt_params)
        return {
            "operation_id": op,
            "executor_id": executor_id,  # outer claim (authorised via OS identity)
            "envelope": result_envelope(
                operation_id=op, binding_digest=b, result=r, receipt=rcpt
            ),
        }

    def _pair(self, op: str, value: int = 1):
        return (
            self.svc.handle(self._svc_req("append_intent", self._intent_params(op)), self.caller),
            self.svc.handle(self._svc_req("append_result", self._result_params(op, result={"value": value})), self.caller),
        )

    @staticmethod
    def _svc_req(method, params):
        from online_budget.journal_service import ServiceRequest
        return ServiceRequest(method=method, params=params)

    # -- B.1 lifecycle ----------------------------------------------------------
    def test_S01_start_and_head_empty(self):
        self.assertTrue(self.svc.is_running)
        with self.assertRaises(ServiceError) as ctx:
            self.svc.handle(self._svc_req("get_head", {}), self.caller)
        self.assertEqual(ctx.exception.code, "EMPTY_JOURNAL")

    def test_S02_start_integrity_gate_on_tampered_db(self):
        # Append a pair, close, tamper an entry_json, then a fresh service must
        # refuse to start.
        self._pair("op-tamper")
        self.svc.stop()
        import json, sqlite3
        con = sqlite3.connect(self.config.journal_db_path)
        row = con.execute("SELECT entry_json FROM journal_entries WHERE seq=1").fetchone()
        entry = json.loads(row[0])
        entry["entry_digest"] = "sha256:" + "0" * 64  # tamper a signed field value
        con.execute("UPDATE journal_entries SET entry_json=? WHERE seq=1", (json.dumps(entry),))
        con.commit()
        con.close()
        fresh = JournalService(self.config, require_os_backed=False)
        with self.assertRaises(ServiceStartupError):
            fresh.start()

    # -- six APIs ---------------------------------------------------------------
    def test_S03_all_six_apis(self):
        intent, result = self._pair("op-all")
        self.assertEqual(intent["entry"]["phase"], "INTENT")
        self.assertEqual(result["entry"]["phase"], "RESULT")
        get_entry = self.svc.handle(
            self._svc_req("get_entry", {"operation_id": "op-all", "phase": "RESULT"}), self.caller
        )
        self.assertEqual(get_entry["entry"]["seq"], result["entry"]["seq"])
        cp = self.svc.handle(self._svc_req("get_checkpoint", {"seq": 2}), self.caller)
        self.assertEqual(cp["checkpoint"]["seq"], 2)
        head = self.svc.handle(self._svc_req("get_head", {}), self.caller)
        self.assertEqual(head["checkpoint"]["seq"], 2)
        vi = self.svc.handle(self._svc_req("verify_integrity", {}), self.caller)
        self.assertEqual(vi["verified_entries"], 2)

    def test_S04_result_before_intent_rejected(self):
        with self.assertRaises(ServiceError) as ctx:
            self.svc.handle(self._svc_req("append_result", self._result_params("op-orphan")), self.caller)
        self.assertEqual(ctx.exception.code, "NO_INTENT")

    # -- B.4 server-side receipt rejection -------------------------------------
    def test_S05_v1_receipt_rejected_by_service(self):
        self.svc.handle(self._svc_req("append_intent", self._intent_params("op-v1")), self.caller)
        with self.assertRaises(ServiceError) as ctx:
            self.svc.handle(
                self._svc_req("append_result", self._result_params("op-v1", version=1)), self.caller
            )
        self.assertIn(ctx.exception.code, {"RECEIPT_VERSION_UNSUPPORTED", "RECEIPT_FIELDS"})
        # no RESULT appended
        vi = self.svc.handle(self._svc_req("verify_integrity", {}), self.caller)
        self.assertEqual(vi["verified_entries"], 1)

    def test_S06_receipt_executor_mismatch_rejected(self):
        self.svc.handle(self._svc_req("append_intent", self._intent_params("op-em")), self.caller)
        # Outer claim stays exec-A (authorised); the Receipt's internal executor_id
        # is tampered to exec-B -> receipt-vs-INTENT binding must reject.
        params = self._result_params("op-em", receipt_overrides={"executor_id": "exec-B"})
        with self.assertRaises(ServiceError) as ctx:
            self.svc.handle(self._svc_req("append_result", params), self.caller)
        self.assertEqual(ctx.exception.code, "EXECUTOR_ID_MISMATCH")

    def test_S07_unknown_method_rejected(self):
        with self.assertRaises(ServiceError) as ctx:
            self.svc.handle(self._svc_req("drop_all", {}), self.caller)
        self.assertEqual(ctx.exception.code, "UNKNOWN_METHOD")

    def test_S11_result_envelope_mismatch_rejected_no_entry(self):
        """B-F1 service path: a valid Receipt bound to result X cannot be journalled
        under an envelope claiming result Y; reject with no new Entry/Checkpoint.
        """
        self.svc.handle(self._svc_req("append_intent", self._intent_params("op-bf1")), self.caller)
        params = self._result_params("op-bf1", result={"value": 1})
        # Replace ONLY the envelope's result with a different value; the Receipt
        # stays signed/self-consistent over {"value": 1}.
        params["envelope"]["result"] = {"value": 9999}
        with self.assertRaises(ServiceError) as ctx:
            self.svc.handle(self._svc_req("append_result", params), self.caller)
        self.assertEqual(ctx.exception.code, "RESULT_ENVELOPE_MISMATCH")
        vi = self.svc.handle(self._svc_req("verify_integrity", {}), self.caller)
        self.assertEqual(vi["verified_entries"], 1)  # only the INTENT, no RESULT

    # -- B.5 idempotency --------------------------------------------------------
    def test_S08_same_payload_idempotent(self):
        i1 = self.svc.handle(self._svc_req("append_intent", self._intent_params("op-idem")), self.caller)
        i2 = self.svc.handle(self._svc_req("append_intent", self._intent_params("op-idem")), self.caller)
        self.assertTrue(i2["idempotent"])
        self.assertEqual(i1["entry"]["seq"], i2["entry"]["seq"])
        vi = self.svc.handle(self._svc_req("verify_integrity", {}), self.caller)
        self.assertEqual(vi["verified_entries"], 1)

    def test_S09_different_payload_conflict(self):
        self.svc.handle(self._svc_req("append_intent", self._intent_params("op-conf", binding=sha("a"))), self.caller)
        with self.assertRaises(ServiceError) as ctx:
            self.svc.handle(
                self._svc_req("append_intent", self._intent_params("op-conf", binding=sha("b"))), self.caller
            )
        self.assertEqual(ctx.exception.code, "IDEMPOTENCY_CONFLICT")
        vi = self.svc.handle(self._svc_req("verify_integrity", {}), self.caller)
        self.assertEqual(vi["verified_entries"], 1)

    def test_S10_idempotency_persists_after_restart(self):
        first = self.svc.handle(self._svc_req("append_intent", self._intent_params("op-restart")), self.caller)
        self.svc.stop()
        fresh = JournalService(self.config, require_os_backed=False).start()
        again = fresh.handle(self._svc_req("append_intent", self._intent_params("op-restart")), self.caller)
        self.assertTrue(again["idempotent"])
        self.assertEqual(first["entry"]["seq"], again["entry"]["seq"])
        vi = fresh.handle(self._svc_req("verify_integrity", {}), self.caller)
        self.assertEqual(vi["verified_entries"], 1)
        fresh.stop()



class AllocationV3ServiceTests(unittest.TestCase):
    """B1-4.5: real Journal Service write path with signed Allocation evidence."""

    def setUp(self):
        from copy import deepcopy

        from online_budget.allocation_receipts import AllocationReceipt
        from online_budget.e1_runtime import compute_cross_layer_admission_digest

        from _e1b_helpers import (
            allocation_receipt_dict, allocation_trust_raw, receipt_v3, result_envelope_v2,
        )

        self.deepcopy = deepcopy
        self.AllocationReceipt = AllocationReceipt
        self.compute_d_e = compute_cross_layer_admission_digest
        self.allocation_helper = allocation_receipt_dict
        self.envelope_v2_helper = result_envelope_v2
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.jkey = Ed25519PrivateKey.generate()
        self.ekey = Ed25519PrivateKey.generate()
        self.ckey = Ed25519PrivateKey.generate()
        self.other_ckey = Ed25519PrivateKey.generate()
        self.exec = "exec-A"
        self.op = "op-svc-v3"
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
        self.raw_trust = allocation_trust_raw(
            snapshot_id=self.snapshot, coordinator_id=self.coordinator,
            key_id=self.key_id, key=self.ckey,
        )
        self.config, self.raw = make_config(
            base_dir=self.dir, journal_key=self.jkey, executor_key=self.ekey,
            allocation_trust_snapshots=self.raw_trust,
        )
        self.caller = simulated_caller("TESTHOST\\exec_acct")
        self.svc = JournalService(self.config, require_os_backed=False).start()
        self.alloc, self.receipt, self.envelope = self._valid_evidence()

    def tearDown(self):
        self.svc.stop()
        self.tmp.cleanup()

    @staticmethod
    def _req(method, params):
        from online_budget.journal_service import ServiceRequest
        return ServiceRequest(method=method, params=params)

    def _intent_params(self, op):
        return {
            "operation_id": op, "executor_id": self.exec,
            "envelope": {"operation_id": op, "binding_digest": self.binding,
                         "executor_id": self.exec},
        }

    def _valid_evidence(self, *, op=None, alloc_overrides=None, key=None):
        from _e1b_helpers import receipt_v3, result_envelope_v2

        op = op or self.op
        payload = {
            "receipt_version": 1,
            "coordinator_id": self.coordinator,
            "coordinator_key_id": self.key_id,
            "operation_id": op,
            "request_digest": self.d_e,
            "budget_receipt_digest": self.budget_digest,
            "config_snapshot_id": self.snapshot,
            "resource_root_id": "root-1",
            "resource_owner_id": "owner-1",
            "scope_id": "scope-1",
            "amount": 7,
        }
        payload.update(alloc_overrides or {})
        from online_budget.allocation_receipts import sign_allocation_receipt

        alloc = sign_allocation_receipt(payload, key or self.ckey).as_dict()
        alloc_digest = self.AllocationReceipt.from_dict(alloc).receipt_digest
        receipt = receipt_v3(
            executor_id=self.exec, operation_id=op, binding_digest=self.binding,
            result=self.result, key=self.ekey, allocation_receipt_digest=alloc_digest,
            executor_authorization_digest=self.authorization,
            budget_receipt_digest=self.budget_digest,
        )
        env = result_envelope_v2(
            operation_id=op, binding_digest=self.binding, result=self.result,
            receipt=receipt, allocation_receipt=alloc,
            cross_layer_digest=self.d_e, metering_quote_digest=self.metering,
        )
        return alloc, receipt, env

    def _result_params(self, envelope):
        return {
            "operation_id": envelope["operation_id"], "executor_id": self.exec,
            "envelope": self.deepcopy(envelope),
        }

    def _append_pair(self, op, envelope=None):
        self.svc.handle(self._req("append_intent", self._intent_params(op)), self.caller)
        return self.svc.handle(
            self._req("append_result", self._result_params(envelope or self.envelope)),
            self.caller,
        )

    def _expect_rejected(self, envelope, code, op=None):
        op = op or envelope.get("operation_id", self.op)
        before = self.svc.handle(self._req("verify_integrity", {}), self.caller)["verified_entries"]
        self.svc.handle(self._req("append_intent", self._intent_params(op)), self.caller)
        with self.assertRaises(ServiceError) as ctx:
            self.svc.handle(self._req("append_result", self._result_params(envelope)), self.caller)
        self.assertEqual(ctx.exception.code, code)
        vi = self.svc.handle(self._req("verify_integrity", {}), self.caller)
        self.assertEqual(vi["verified_entries"], before + 1)

    def test_SV3_01_valid_v3_result_appended(self):
        res = self._append_pair(self.op)
        self.assertEqual(res["entry"]["phase"], "RESULT")
        env = res["entry"]["envelope"]
        self.assertEqual(env["envelope_version"], 2)
        self.assertEqual(env["allocation_receipt"], self.alloc)
        self.assertEqual(self.svc.handle(self._req("verify_integrity", {}), self.caller)["verified_entries"], 2)

    def test_SV3_02_v3_result_idempotent(self):
        first = self._append_pair(self.op)
        second = self.svc.handle(
            self._req("append_result", self._result_params(self.envelope)), self.caller
        )
        self.assertTrue(second["idempotent"])
        self.assertEqual(first["entry"]["seq"], second["entry"]["seq"])

    def test_SV3_03_missing_allocation_receipt_rejected(self):
        env = self.deepcopy(self.envelope)
        del env["allocation_receipt"]
        self._expect_rejected(env, "BAD_ENVELOPE")

    def test_SV3_04_unknown_snapshot_rejected(self):
        _alloc, _receipt, env = self._valid_evidence(
            alloc_overrides={"config_snapshot_id": sha("9")},
        )
        self._expect_rejected(env, "ALLOCATION_SNAPSHOT_UNKNOWN")

    def test_SV3_05_unknown_key_id_rejected(self):
        _alloc, _receipt, env = self._valid_evidence(
            alloc_overrides={"coordinator_key_id": "unknown-key"},
        )
        self._expect_rejected(env, "ALLOCATION_KEY_ID_UNKNOWN")

    def test_SV3_06_wrong_key_same_key_id_rejected(self):
        _alloc, _receipt, env = self._valid_evidence(key=self.other_ckey)
        self._expect_rejected(env, "ALLOCATION_INVALID")

    def test_SV3_07_wrong_request_digest_with_valid_signature_rejected(self):
        other_d_e = self.compute_d_e(self.binding, self.authorization, sha("a"))
        _alloc, _receipt, env = self._valid_evidence(
            alloc_overrides={"request_digest": other_d_e},
        )
        self._expect_rejected(env, "REQUEST_DIGEST_MISMATCH")

    def test_SV3_08_v3_receipt_with_envelope_v1_rejected(self):
        env = result_envelope(
            operation_id=self.op, binding_digest=self.binding,
            result=self.result, receipt=self.receipt,
        )
        self._expect_rejected(env, "ENVELOPE_VERSION_MISMATCH")

    def test_SV3_09_no_trust_config_rejected(self):
        self.svc.stop()
        config, _ = make_config(
            base_dir=self.dir, journal_key=self.jkey, executor_key=self.ekey,
        )
        self.svc = JournalService(config, require_os_backed=False).start()
        self._expect_rejected(self.envelope, "ALLOCATION_SNAPSHOT_UNKNOWN")

    def test_SV3_10_historical_snapshot_retention(self):
        from _e1b_helpers import content_snapshot_id
        old_snapshot = self.snapshot
        # A genuinely distinct S2: a second enrolled key id yields different
        # canonical content, hence a different content-addressed id.  Reusing
        # S1's content under a fake label would now fail the binding check.
        from online_budget.canonical import b64encode, public_key_bytes
        new_coord = {self.coordinator: {"trusted_keys": {
            "coord-v3-key-2": b64encode(public_key_bytes(self.other_ckey.public_key())),
        }}}
        new_snapshot = content_snapshot_id(
            coordinator_id=self.coordinator, key_id="coord-v3-key-2", key=self.other_ckey,
        )
        retained = self.deepcopy(self.raw_trust)
        retained[new_snapshot] = {"allowed_coordinators": new_coord}
        self.svc.stop()
        config, _ = make_config(
            base_dir=self.dir, journal_key=self.jkey, executor_key=self.ekey,
            allocation_trust_snapshots=retained,
        )
        self.svc = JournalService(config, require_os_backed=False).start()
        _old_alloc, _old_receipt, old_env = self._valid_evidence(op="op-old-snapshot")
        self._append_pair("op-old-snapshot", old_env)
        _alloc, _receipt, new_env = self._valid_evidence(
            op="op-new-snapshot",
            alloc_overrides={
                "config_snapshot_id": new_snapshot,
                "coordinator_key_id": "coord-v3-key-2",
            },
            key=self.other_ckey,
        )
        self._append_pair("op-new-snapshot", new_env)
        del retained[old_snapshot]
        self.svc.stop()
        config2, _ = make_config(
            base_dir=self.dir, journal_key=self.jkey, executor_key=self.ekey,
            allocation_trust_snapshots=retained,
        )
        self.svc = JournalService(config2, require_os_backed=False).start()
        _alloc2, _receipt2, old_env = self._valid_evidence(op="op-old-removed")
        self._expect_rejected(old_env, "ALLOCATION_SNAPSHOT_UNKNOWN", op="op-old-removed")

if __name__ == "__main__":
    unittest.main()
