"""E1.9-B / B.4 -- Receipt v2 server-side validation tests (unit).

Verifies the B2.2 binding corrections: forced v2 (v1 rejected), exact field set,
signature with registry key, and executor_id/operation_id/binding_digest/result
four-way binding.  A forged-but-self-consistent Receipt is EXPECTED to pass the
structural checks -- the honest boundary is asserted in the report, not hidden.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from online_budget.journal_receipt_validator import ReceiptValidationError, validate_result_receipt

from _e1b_helpers import receipt_v2, result_envelope, sha


class ReceiptCase(unittest.TestCase):
    def setUp(self) -> None:
        self.ekey = Ed25519PrivateKey.generate()
        self.other = Ed25519PrivateKey.generate()
        self.exec = "exec-A"
        self.op = "op-r1"
        self.binding = sha("a")
        self.result = {"value": 42}

    def _receipt(self, **overrides):
        params = dict(
            executor_id=self.exec, operation_id=self.op,
            binding_digest=self.binding, result=self.result, key=self.ekey,
            version=overrides.pop("version", 2),
        )
        params.update(overrides)  # executor_id/operation_id/binding_digest overrides land here
        return receipt_v2(**params)

    def _envelope(self, receipt=None, **overrides):
        return result_envelope(
            operation_id=self.op, binding_digest=self.binding,
            result=self.result, receipt=receipt or self._receipt(), **overrides
        )

    def _validate(self, *, receipt=None, envelope=None, intent_exec=None, intent_binding=None, key=None):
        validate_result_receipt(
            receipt=receipt if receipt is not None else self._receipt(),
            envelope=envelope if envelope is not None else self._envelope(receipt=receipt),
            intent_executor_id=intent_exec or self.exec,
            intent_binding_digest=intent_binding or self.binding,
            executor_public_key=key or self.ekey.public_key(),
        )

    def test_V01_valid_v2_passes(self):
        self._validate()

    def test_V02_v1_rejected(self):
        from online_budget.execution_receipts import RECEIPT_FIELDS_V1, sign_execution_receipt
        payload = {
            "receipt_version": 1, "executor_id": self.exec, "coordinator_id": "c",
            "global_budget_id": "g", "gateway_id": "gw", "lease_id": "l",
            "operation_id": self.op, "binding_digest": self.binding,
            "budget_receipt_digest": sha("b"), "tool_name": "t",
            "tool_schema_hash": sha("s"), "arguments_digest": sha("g"),
            "status": "SUCCEEDED",
            "result_digest": __import__("online_budget.canonical", fromlist=["digest"]).digest(
                {"domain": "agent-tool-result-v1", "result": self.result}),
            "result": self.result, "completed_at": 1,
        }
        self.assertEqual(set(payload), RECEIPT_FIELDS_V1)
        v1 = sign_execution_receipt(payload, self.ekey).as_dict()
        with self.assertRaises(ReceiptValidationError) as ctx:
            self._validate(receipt=v1, envelope=self._envelope(receipt=v1))
        self.assertEqual(ctx.exception.code, "RECEIPT_VERSION_UNSUPPORTED")

    def test_V03_version_missing_rejected(self):
        r = self._receipt()
        del r["payload"]["receipt_version"]
        with self.assertRaises(ReceiptValidationError) as ctx:
            self._validate(receipt=r, envelope=self._envelope(receipt=r))
        self.assertEqual(ctx.exception.code, "RECEIPT_VERSION_MISSING")

    def test_V04_wrong_signature_key_rejected(self):
        with self.assertRaises(ReceiptValidationError) as ctx:
            self._validate(key=self.other.public_key())
        self.assertEqual(ctx.exception.code, "RECEIPT_SIGNATURE")

    def test_V05_executor_id_mismatch_rejected(self):
        r = self._receipt(executor_id="exec-B")
        # re-sign is done by helper; envelope needs matching receipt object
        with self.assertRaises(ReceiptValidationError) as ctx:
            self._validate(receipt=r, envelope=self._envelope(receipt=r))
        self.assertEqual(ctx.exception.code, "EXECUTOR_ID_MISMATCH")

    def test_V06_operation_id_mismatch_rejected(self):
        r = self._receipt(operation_id="op-other")
        with self.assertRaises(ReceiptValidationError) as ctx:
            self._validate(receipt=r, envelope=self._envelope(receipt=r))
        self.assertEqual(ctx.exception.code, "OPERATION_ID_MISMATCH")

    def test_V07_binding_digest_mismatch_rejected(self):
        r = self._receipt(binding_digest=sha("z"))
        with self.assertRaises(ReceiptValidationError) as ctx:
            self._validate(receipt=r, envelope=self._envelope(receipt=r))
        self.assertEqual(ctx.exception.code, "BINDING_DIGEST_MISMATCH")

    def test_V08_result_digest_recompute_rejected(self):
        r = self._receipt(result_digest=sha("wrong"))
        with self.assertRaises(ReceiptValidationError) as ctx:
            self._validate(receipt=r, envelope=self._envelope(receipt=r))
        self.assertEqual(ctx.exception.code, "RESULT_DIGEST_MISMATCH")

    def test_V09_intent_binding_mismatch_rejected(self):
        with self.assertRaises(ReceiptValidationError) as ctx:
            self._validate(intent_binding=sha("different"))
        self.assertEqual(ctx.exception.code, "INTENT_BINDING_MISMATCH")

    def test_V10_tampered_payload_rejected(self):
        r = self._receipt()
        r["payload"]["result"] = {"value": 999}  # break signature
        with self.assertRaises(ReceiptValidationError) as ctx:
            self._validate(receipt=r, envelope=self._envelope(receipt=r))
        self.assertIn(ctx.exception.code, {"RECEIPT_SIGNATURE", "RESULT_DIGEST_MISMATCH"})

    def test_V11_receipt_result_vs_envelope_result_binding(self):
        """B-F1: a valid Receipt over result X must not pair with an envelope carrying result Y.

        The Receipt itself is fully valid: correct v2 fields, self-consistent
        result_digest, and a correct signature by the registry key.  Only the
        envelope's ``result`` differs.  Before B-F1 this combination was
        accepted, letting the Journal record a result the Executor never signed.
        """
        receipt = self._receipt(result=self.result)  # signed over {"value": 42}
        rogue_envelope = result_envelope(
            operation_id=self.op,
            binding_digest=self.binding,
            result={"value": 9999},  # envelope claims a DIFFERENT result
            receipt=receipt,
        )
        with self.assertRaises(ReceiptValidationError) as ctx:
            self._validate(receipt=receipt, envelope=rogue_envelope)
        self.assertEqual(ctx.exception.code, "RESULT_ENVELOPE_MISMATCH")

    def test_V12_matching_receipt_and_envelope_result_passes(self):
        """B-F1 control: identical (non-trivial) results on both sides still pass."""
        rich = {"value": 42, " echoed": ["a", "b"], "nested": {"k": 1}}
        receipt = self._receipt(result=rich)
        envelope = result_envelope(
            operation_id=self.op, binding_digest=self.binding, result=rich, receipt=receipt
        )
        self._validate(receipt=receipt, envelope=envelope)



class AllocationV3ValidationTests(unittest.TestCase):
    """B1-4.5: envelope v2 + signed Allocation Receipt + recomputed D_E.

    Negative cases re-sign modified credentials where the point is a valid
    signature over wrong business data; tampered-signature cases are labelled
    separately.
    """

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
        self.alloc_helper = allocation_receipt_dict
        self.envelope_v2_helper = result_envelope_v2
        self.ekey = Ed25519PrivateKey.generate()
        self.ckey = Ed25519PrivateKey.generate()
        self.other_ckey = Ed25519PrivateKey.generate()
        self.exec = "exec-v3"
        self.op = "op-v3"
        self.binding = sha("1")
        self.authorization = sha("2")
        self.metering = sha("3")
        self.d_e = self.compute_d_e(self.binding, self.authorization, self.metering)
        self.snapshot = sha("4")
        self.coordinator = "coord-v3"
        self.key_id = "coord-v3-key-1"
        self.budget_digest = sha("5")
        self.result = {"value": 7}

        self.alloc = allocation_receipt_dict(
            coordinator_id=self.coordinator, coordinator_key_id=self.key_id,
            operation_id=self.op, request_digest=self.d_e,
            budget_receipt_digest=self.budget_digest, config_snapshot_id=self.snapshot,
            key=self.ckey,
        )
        alloc_digest = AllocationReceipt.from_dict(self.alloc).receipt_digest
        self.receipt = receipt_v3(
            executor_id=self.exec, operation_id=self.op, binding_digest=self.binding,
            result=self.result, key=self.ekey, allocation_receipt_digest=alloc_digest,
            executor_authorization_digest=self.authorization,
            budget_receipt_digest=self.budget_digest,
        )
        self.envelope = result_envelope_v2(
            operation_id=self.op, binding_digest=self.binding, result=self.result,
            receipt=self.receipt, allocation_receipt=self.alloc,
            cross_layer_digest=self.d_e, metering_quote_digest=self.metering,
        )
        self.trust = {
            self.snapshot: {
                self.coordinator: {"trusted_keys": {self.key_id: self.ckey.public_key()}},
            },
        }

    def _validate(self, *, envelope=None, receipt=None, trust=None,
                  intent_executor_id=None, intent_binding=None):
        env = self.deepcopy(envelope if envelope is not None else self.envelope)
        if receipt is None:
            receipt = env.get("execution_receipt", self.receipt)
        validate_result_receipt(
            receipt=self.deepcopy(receipt),
            envelope=env,
            intent_executor_id=intent_executor_id or self.exec,
            intent_binding_digest=intent_binding or self.binding,
            executor_public_key=self.ekey.public_key(),
            allocation_trust_snapshots=self.trust if trust is None else trust,
        )

    def _expect(self, code, **kwargs):
        with self.assertRaises(ReceiptValidationError) as ctx:
            self._validate(**kwargs)
        self.assertEqual(ctx.exception.code, code)

    def _rebuild(self, *, alloc_overrides=None, alloc_key=None, envelope_overrides=None,
                 receipt_overrides=None):
        """Re-sign an Allocation Receipt and the Execution Receipt digest chain."""
        from online_budget.allocation_receipts import sign_allocation_receipt
        from online_budget.execution_receipts import sign_execution_receipt

        alloc_payload = self.deepcopy(self.alloc["payload"])
        alloc_payload.update(alloc_overrides or {})
        new_alloc = sign_allocation_receipt(alloc_payload, alloc_key or self.ckey).as_dict()
        alloc_digest = self.AllocationReceipt.from_dict(new_alloc).receipt_digest
        r_overrides = dict(receipt_overrides or {})
        r_overrides["allocation_receipt_digest"] = alloc_digest
        payload = self.deepcopy(self.receipt["payload"])
        payload.update(r_overrides)
        new_receipt = sign_execution_receipt(payload, self.ekey).as_dict()
        env = self.deepcopy(self.envelope)
        env["execution_receipt"] = new_receipt
        env["allocation_receipt"] = new_alloc
        env["cross_layer_digest"] = self.compute_d_e(
            new_receipt["payload"]["binding_digest"],
            new_receipt["payload"]["executor_authorization_digest"],
            env["metering_quote_digest"],
        )
        env.update(envelope_overrides or {})
        return new_alloc, new_receipt, env

    def test_V3_01_valid_proof_chain_passes(self):
        self._validate()

    def test_V3_02_missing_allocation_receipt_rejected(self):
        env = self.deepcopy(self.envelope)
        del env["allocation_receipt"]
        self._expect("ENVELOPE_FIELDS", envelope=env)

    def test_V3_03_tampered_allocation_signature_rejected(self):
        alloc = self.deepcopy(self.alloc)
        alloc["signature_b64"] = self.alloc["signature_b64"][:-2] + "AA"
        env = self.deepcopy(self.envelope)
        env["allocation_receipt"] = alloc
        self._expect("ALLOCATION_RECEIPT_DIGEST_MISMATCH", envelope=env)

    def test_V3_04_wrong_key_same_key_id_rejected(self):
        _alloc, _receipt, env = self._rebuild(alloc_key=self.other_ckey)
        self._expect("ALLOCATION_INVALID", envelope=env)

    def test_V3_05_unknown_key_id_rejected(self):
        _alloc, _receipt, env = self._rebuild(
            alloc_overrides={"coordinator_key_id": "unknown-key"},
        )
        self._expect("ALLOCATION_KEY_ID_UNKNOWN", envelope=env)

    def test_V3_06_unregistered_coordinator_rejected(self):
        _alloc, _receipt, env = self._rebuild(
            alloc_overrides={"coordinator_id": "coord-other"},
        )
        self._expect("ALLOCATION_COORDINATOR_UNKNOWN", envelope=env)

    def test_V3_07_unregistered_snapshot_rejected(self):
        _alloc, _receipt, env = self._rebuild(
            alloc_overrides={"config_snapshot_id": sha("9")},
        )
        self._expect("ALLOCATION_SNAPSHOT_UNKNOWN", envelope=env)

    def test_V3_08_allocation_digest_mismatch_rejected(self):
        other = self.alloc_helper(
            coordinator_id=self.coordinator, coordinator_key_id=self.key_id,
            operation_id=self.op, request_digest=self.d_e,
            budget_receipt_digest=sha("6"), config_snapshot_id=self.snapshot,
            key=self.ckey, amount=8,
        )
        env = self.deepcopy(self.envelope)
        env["allocation_receipt"] = other
        self._expect("ALLOCATION_RECEIPT_DIGEST_MISMATCH", envelope=env)

    def test_V3_09_operation_id_mismatch_with_valid_signature_rejected(self):
        _alloc, _receipt, env = self._rebuild(
            alloc_overrides={"operation_id": "op-other"},
        )
        self._expect("ALLOCATION_OPERATION_ID_MISMATCH", envelope=env)

    def test_V3_10_binding_digest_mismatch_rejected(self):
        env = self.deepcopy(self.envelope)
        env["binding_digest"] = sha("7")
        self._expect("BINDING_DIGEST_MISMATCH", envelope=env, intent_binding=sha("7"))

    def test_V3_11_budget_receipt_digest_mismatch_rejected(self):
        _alloc, _receipt, env = self._rebuild(
            alloc_overrides={"budget_receipt_digest": sha("8")},
        )
        self._expect("BUDGET_RECEIPT_DIGEST_MISMATCH", envelope=env)

    def test_V3_12_cross_layer_digest_mismatch_rejected(self):
        env = self.deepcopy(self.envelope)
        env["cross_layer_digest"] = self.compute_d_e(self.binding, self.authorization, sha("a"))
        self._expect("CROSS_LAYER_DIGEST_MISMATCH", envelope=env)

    def test_V3_13_metering_quote_digest_mismatch_rejected(self):
        env = self.deepcopy(self.envelope)
        env["metering_quote_digest"] = sha("a")
        self._expect("CROSS_LAYER_DIGEST_MISMATCH", envelope=env)

    def test_V3_14_valid_signature_wrong_request_digest_rejected(self):
        other_d_e = self.compute_d_e(self.binding, self.authorization, sha("a"))
        _alloc, _receipt, env = self._rebuild(
            alloc_overrides={"request_digest": other_d_e},
        )
        self._expect("REQUEST_DIGEST_MISMATCH", envelope=env)

    def test_V3_15_v3_receipt_with_envelope_v1_rejected(self):
        env = {
            "operation_id": self.op, "binding_digest": self.binding,
            "result": self.result, "execution_receipt": self.receipt,
        }
        self._expect("ENVELOPE_VERSION_MISMATCH", envelope=env)

    def test_V3_16_v2_receipt_with_envelope_v2_rejected(self):
        from _e1b_helpers import receipt_v2

        receipt = receipt_v2(
            executor_id=self.exec, operation_id=self.op, binding_digest=self.binding,
            result=self.result, key=self.ekey,
        )
        env = self.deepcopy(self.envelope)
        env["execution_receipt"] = receipt
        self._expect("ENVELOPE_VERSION_MISMATCH", envelope=env, receipt=receipt)

    def test_V3_17_missing_trust_config_rejected(self):
        self._expect("ALLOCATION_SNAPSHOT_UNKNOWN", trust={})

    def test_V3_18_envelope_extra_field_rejected(self):
        env = self.deepcopy(self.envelope)
        env["unexpected"] = 1
        self._expect("ENVELOPE_FIELDS", envelope=env)

    def test_V3_19_historical_snapshot_retention_and_removal(self):
        old_snapshot = self.snapshot
        new_snapshot = sha("b")
        retained = self.deepcopy(self.trust)
        retained[new_snapshot] = self.deepcopy(retained[old_snapshot])
        self._validate(trust=retained)
        _alloc, _receipt, new_env = self._rebuild(
            alloc_overrides={"config_snapshot_id": new_snapshot},
        )
        self._validate(envelope=new_env, trust=retained)
        removed = self.deepcopy(retained)
        del removed[old_snapshot]
        self._expect("ALLOCATION_SNAPSHOT_UNKNOWN", trust=removed)

    def test_V3_20_snapshot_specific_key_mapping(self):
        """Same key-id under a different snapshot must use that snapshot key."""
        new_snapshot = sha("b")
        mixed = self.deepcopy(self.trust)
        mixed[new_snapshot] = {
            self.coordinator: {"trusted_keys": {self.key_id: self.other_ckey.public_key()}},
        }
        self._validate(trust=mixed)
        _alloc, _receipt, new_env = self._rebuild(
            alloc_overrides={"config_snapshot_id": new_snapshot},
        )
        self._expect("ALLOCATION_INVALID", envelope=new_env, trust=mixed)

if __name__ == "__main__":
    unittest.main()
