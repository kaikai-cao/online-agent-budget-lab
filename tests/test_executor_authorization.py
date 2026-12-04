from __future__ import annotations

import hashlib
import sqlite3
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from online_budget import ToolPermission, issue_online_lease_grant
from online_budget.allocation_receipts import sign_allocation_receipt
from online_budget.canonical import b64encode, canonical_json_bytes, digest, public_key_bytes
from online_budget.e1_encoding import canonical_digest, fp_to_hex
from online_budget.e1_receipts import RECEIPT_DOMAIN, RECEIPT_SIGN_DOMAIN
from online_budget.e1_runtime import PendingExecution, compute_cross_layer_admission_digest
from online_budget.executor import LocalToolRegistry, ToolExecutionDenied, TrustedToolExecutor
from online_budget.executor_authorization import issue_executor_authorization
from online_budget.metering import (
    BudgetScope, compute_metering_quote_digest, issue_metering_attestation,
    sign_metering_policy, verify_metering_policy,
)
from online_budget.receipts import sign_budget_receipt
from online_budget.tool_binding import build_tool_call_binding
from online_budget.grants import ToolPermission, issue_online_lease_grant
from online_budget.executor_authorization import (
    ExecutorAuthorization,
    ExecutorAuthorizationError,
    issue_executor_authorization,
    verify_executor_authorization,
)


class ExecutorAuthorizationTests(unittest.TestCase):
    NOW = 1_800_000_000
    ISSUER_ID = "issuer-auth-test"
    GATEWAY_ID = "gateway-auth-test"
    COORDINATOR_ID = "coordinator-auth-test"
    EXECUTOR_ID = "executor-auth-test"

    def setUp(self):
        self.issuer_key = Ed25519PrivateKey.generate()
        self.executor_key = Ed25519PrivateKey.generate()
        self.schema_hash = digest({"tool": "invoice_review", "schema_version": 1})
        self.context_digest = digest({"tenant": "tenant-auth-test"})

        self.lease = issue_online_lease_grant(
            self.issuer_key,
            issuer_id=self.ISSUER_ID,
            grant_id="grant-auth-test",
            lease_id="lease-auth-test",
            nonce="nonce-auth-test",
            global_budget_id="budget-auth-test",
            quota_limit=5,
            issued_at=self.NOW - 100,
            expires_at=self.NOW + 1000,
            coordinator_audience=self.COORDINATOR_ID,
            allowed_gateway_ids=(self.GATEWAY_ID,),
            subject_id="agent-auth-test",
            context_digest=self.context_digest,
            allowed_tools=(ToolPermission("invoice_review", self.schema_hash),),
        )
        self.execution = self._make_execution("operation-auth-test")
        self.authorization = self._issue()

    def _make_execution(self, operation_id):
        unsigned = {
            "version": 2,
            "issuer_id": self.lease.issuer_id,
            "grant_id": self.lease.grant_id,
            "lease_id": self.lease.lease_id,
            "subject_id": self.lease.subject_id,
            "audience": self.GATEWAY_ID,
            "context_digest": self.lease.context_digest,
            "issued_at": self.lease.issued_at,
            "expires_at": self.lease.expires_at,
            "quota_limit": self.lease.quota_limit,
            "nonce": self.lease.nonce,
            "allowed_tools": [p.as_dict() for p in self.lease.allowed_tools],
            "parent_authorization_digest": hashlib.sha256(
                operation_id.encode()
            ).hexdigest(),
            "parent_authorization_nonce": "parent-" + operation_id,
            "operation_id": operation_id,
        }
        return {
            **unsigned,
            "signature_b64": b64encode(
                self.issuer_key.sign(canonical_json_bytes(unsigned))
            ),
        }

    def _issue(self, execution=None):
        return issue_executor_authorization(
            self.issuer_key,
            issuer_id=self.ISSUER_ID,
            authorization_id="authorization-auth-test",
            online_lease_grant=self.lease,
            execution_grant=execution or self.execution,
            gateway_id=self.GATEWAY_ID,
            coordinator_id=self.COORDINATOR_ID,
            executor_id=self.EXECUTOR_ID,
            executor_public_key=self.executor_key.public_key(),
            tool_name="invoice_review",
            tool_schema_hash=self.schema_hash,
            issued_at=self.NOW - 10,
            expires_at=self.NOW + 100,
        )

    def _verify(self, authorization=None, execution=None, **overrides):
        args = {
            "online_lease_grant": self.lease,
            "execution_grant": execution or self.execution,
            "gateway_id": self.GATEWAY_ID,
            "coordinator_id": self.COORDINATOR_ID,
            "executor_id": self.EXECUTOR_ID,
            "tool_name": "invoice_review",
            "tool_schema_hash": self.schema_hash,
            "now": self.NOW,
        }
        args.update(overrides)
        return verify_executor_authorization(
            authorization or self.authorization,
            self.issuer_key.public_key(),
            **args,
        )

    def test_valid_authorization_verifies_executor_public_key(self):
        actual = self._verify()
        self.assertEqual(public_key_bytes(actual), public_key_bytes(self.executor_key.public_key()))

    def test_authorization_round_trip(self):
        parsed = ExecutorAuthorization.from_dict(self.authorization.as_dict())
        self.assertEqual(parsed.authorization_digest, self.authorization.authorization_digest)
        self.assertEqual(public_key_bytes(self._verify(parsed)), public_key_bytes(self.executor_key.public_key()))

    def test_tampered_signature_is_rejected(self):
        tampered = ExecutorAuthorization(
            self.authorization.payload,
            b64encode(b"x" * 64),
        )
        with self.assertRaises(ExecutorAuthorizationError):
            self._verify(tampered)

    def test_tampered_payload_is_rejected(self):
        payload = dict(self.authorization.payload)
        payload["executor_id"] = "executor-attacker"
        tampered = ExecutorAuthorization(payload, self.authorization.signature_b64)
        with self.assertRaises(ExecutorAuthorizationError):
            self._verify(tampered)

    def test_wrong_operation_grant_is_rejected(self):
        other_execution = self._make_execution("operation-other")
        with self.assertRaises(ExecutorAuthorizationError):
            self._verify(execution=other_execution)

    def test_wrong_executor_identity_is_rejected(self):
        with self.assertRaises(ExecutorAuthorizationError):
            self._verify(executor_id="executor-other")

    def test_wrong_tool_or_schema_is_rejected(self):
        with self.assertRaises(ExecutorAuthorizationError):
            self._verify(tool_name="other_tool")
        with self.assertRaises(ExecutorAuthorizationError):
            self._verify(tool_schema_hash=digest({"schema": "different"}))

    def test_expired_authorization_is_rejected(self):
        with self.assertRaises(ExecutorAuthorizationError):
            self._verify(now=self.authorization.payload["expires_at"])

    def test_not_yet_valid_authorization_is_rejected(self):
        with self.assertRaises(ExecutorAuthorizationError):
            self._verify(now=self.authorization.payload["issued_at"] - 1)

    def test_boolean_version_is_rejected(self):
        payload = dict(self.authorization.payload)
        payload["version"] = True
        malformed = ExecutorAuthorization(payload, self.authorization.signature_b64)
        with self.assertRaises(ExecutorAuthorizationError):
            self._verify(malformed)

    def test_malformed_hash_is_rejected(self):
        payload = dict(self.authorization.payload)
        payload["tool_schema_hash"] = "not-a-digest"
        malformed = ExecutorAuthorization(payload, self.authorization.signature_b64)
        with self.assertRaises(ExecutorAuthorizationError):
            self._verify(malformed)



class _CountingRegistry(LocalToolRegistry):
    def __init__(self):
        super().__init__()
        self.dispatch_count = 0

    def dispatch(self, name, arguments):
        self.dispatch_count += 1
        return super().dispatch(name, arguments)


class ExecutionReceiptV3ExecutorTests(unittest.TestCase):
    """Executor final-boundary Allocation verification and v3 sealing.

    Real Executor gates, real Ed25519 signatures and real ExecutionStore are
    used. The D11 Transition Receipt is a locally signed test object with the
    frozen Python-side schema; it is not a real Halo2 proof.
    """

    NOW = 1_800_000_000
    OP = "op-e1-v3"
    GLOBAL = "budget-e1-v3"
    LEASE = "lease-e1-v3"
    GATEWAY = "gateway-e1-v3"
    COORDINATOR = "coordinator-e1-v3"
    EXECUTOR = "executor-e1-v3"
    ARGS = {"invoice_id": "INV-E1V3"}
    D11_KEY_ID = "d11-e1-v3-key"
    ALLOC_KEY_ID = "alloc-e1-v3-key"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="exec-v3-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.issuer = Ed25519PrivateKey.generate()
        self.executor_key = Ed25519PrivateKey.generate()
        self.coord_key = Ed25519PrivateKey.generate()
        self.d11_key = Ed25519PrivateKey.generate()
        self.alloc_key = Ed25519PrivateKey.generate()
        self.registry = _CountingRegistry()
        self.schema_hash = self.registry.schema_hash("invoice_review")
        self.context_digest = digest({"tenant": "tenant-e1-v3"})

        self.lease = issue_online_lease_grant(
            self.issuer, issuer_id="issuer-e1-v3", grant_id="grant-e1-v3",
            lease_id=self.LEASE, nonce="nonce-e1-v3", global_budget_id=self.GLOBAL,
            quota_limit=10, issued_at=self.NOW - 100, expires_at=self.NOW + 1000,
            coordinator_audience=self.COORDINATOR,
            allowed_gateway_ids=(self.GATEWAY,), subject_id="agent-e1-v3",
            context_digest=self.context_digest,
            allowed_tools=(ToolPermission("invoice_review", self.schema_hash),),
        )
        self.execution = self._make_execution()
        self.binding = build_tool_call_binding(
            operation_id=self.OP, gateway_id=self.GATEWAY, coordinator_id=self.COORDINATOR,
            online_lease_grant=self.lease, execution_grant=self.execution,
            tool_name="invoice_review", tool_schema_hash=self.schema_hash,
            arguments=self.ARGS, executor_id=self.EXECUTOR,
        )
        self.authorization = issue_executor_authorization(
            self.issuer, issuer_id="issuer-e1-v3", authorization_id="auth-e1-v3",
            online_lease_grant=self.lease, execution_grant=self.execution,
            gateway_id=self.GATEWAY, coordinator_id=self.COORDINATOR,
            executor_id=self.EXECUTOR, executor_public_key=self.executor_key.public_key(),
            tool_name="invoice_review", tool_schema_hash=self.schema_hash,
            issued_at=self.NOW - 50, expires_at=self.NOW + 800, arguments=self.ARGS,
        )
        self.policy = sign_metering_policy(
            self.issuer, issuer_id="issuer-e1-v3", policy_version="v-e1v3-1",
            P=fp_to_hex(11),
            entries=[{"tool_name": "invoice_review", "tool_schema_hash": self.schema_hash, "cost": 2}],
        )
        self.verified_policy = verify_metering_policy(self.policy, self.issuer.public_key())
        self.scope = BudgetScope(
            global_budget_id=self.GLOBAL, lease_id=self.LEASE,
            budget_id=fp_to_hex(1), period_id=fp_to_hex(2), Q=10, P=fp_to_hex(11),
        )
        self.attestation = issue_metering_attestation(
            executor_private_key=self.executor_key, executor_id=self.EXECUTOR,
            operation_id=self.OP, binding=self.binding, authorization=self.authorization,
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
                "coordinator_key_id": "coord-e1-v3-key", "global_budget_id": self.GLOBAL,
                "global_sequence": 1, "gateway_id": self.GATEWAY, "lease_id": self.LEASE,
                "global_lease_grant_digest": self.binding.global_lease_grant_digest,
                "execution_grant_digest": self.binding.execution_grant_digest,
                "operation_id": self.OP, "request_digest": self.d_e,
                "lease_used_count": 1, "global_used_count": 1, "committed_at": self.NOW,
            },
            self.coord_key,
        )
        self.d11_receipt = self._make_d11_receipt()
        self.snapshot = digest({"allocation_config": "e1-v3"})
        self.allocation = sign_allocation_receipt(
            {
                "receipt_version": 1, "coordinator_id": self.COORDINATOR,
                "coordinator_key_id": self.ALLOC_KEY_ID, "operation_id": self.OP,
                "request_digest": self.d_e,
                "budget_receipt_digest": self.budget.receipt_digest,
                "config_snapshot_id": self.snapshot, "resource_root_id": "root-e1-v3",
                "resource_owner_id": "owner-e1-v3", "scope_id": "scope-e1-v3", "amount": 2,
            },
            self.alloc_key,
        )
        self.pending = self._make_pending(self.allocation.as_dict())

    def _make_execution(self):
        unsigned = {
            "version": 2, "issuer_id": self.lease.issuer_id, "grant_id": self.lease.grant_id,
            "lease_id": self.lease.lease_id, "subject_id": self.lease.subject_id,
            "audience": self.GATEWAY, "context_digest": self.lease.context_digest,
            "issued_at": self.lease.issued_at, "expires_at": self.lease.expires_at,
            "quota_limit": self.lease.quota_limit, "nonce": self.lease.nonce,
            "allowed_tools": [p.as_dict() for p in self.lease.allowed_tools],
            "parent_authorization_digest": hashlib.sha256(b"e1-v3").hexdigest(),
            "parent_authorization_nonce": "parent-e1-v3", "operation_id": self.OP,
        }
        return {**unsigned, "signature_b64": b64encode(self.issuer.sign(canonical_json_bytes(unsigned)))}

    def _make_d11_receipt(self):
        unsigned = {
            "operation_id": self.OP, "binding_digest": self.binding.binding_digest,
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

    def _make_pending(self, allocation_receipt):
        return PendingExecution(
            operation_id=self.OP, tool_name="invoice_review", arguments=dict(self.ARGS),
            binding=self.binding.payload(),
            metering_attestation=self.attestation.as_dict(),
            metering_quote_digest=self.quote_digest, cross_layer_digest=self.d_e,
            d10_budget_receipt=self.budget.as_dict(), d11_transition_receipt=self.d11_receipt,
            allocation_receipt=allocation_receipt,
        )

    def _resign(self, *, key=None, key_id=None, **changes):
        payload = dict(self.allocation.payload)
        if key_id is not None:
            payload["coordinator_key_id"] = key_id
        payload.update(changes)
        return sign_allocation_receipt(payload, key or self.alloc_key).as_dict()

    def _executor(self, *, allocation_required, keys=None, snapshot=None, registry=None):
        reg = registry or _CountingRegistry()
        return TrustedToolExecutor(
            executor_id=self.EXECUTOR, issuer_public_key=self.issuer.public_key(),
            coordinator_public_key=self.coord_key.public_key(),
            executor_private_key=self.executor_key,
            database_path=self.root / f"exec-{id(reg)}.sqlite3", registry=reg,
            clock=lambda: self.NOW, authorization_policy="authorization_required",
            e1_required=True,
            d11_coordinator_public_keys={self.D11_KEY_ID: self.d11_key.public_key()},
            allocation_required=allocation_required,
            trusted_allocation_keys=(
                {self.ALLOC_KEY_ID: self.alloc_key.public_key()} if keys is None else keys
            ),
            trusted_allocation_config_snapshot_id=self.snapshot if snapshot is None else snapshot,
        )

    def _run(self, ex, pending=None):
        return ex.execute_e1(
            pending_execution=self.pending if pending is None else pending,
            online_lease_grant=self.lease, execution_grant=self.execution,
            executor_authorization=self.authorization, metering_policy=self.policy,
            budget_scope=self.scope,
        )

    def _store_rows(self, ex):
        con = sqlite3.connect(ex.store.path)
        try:
            return con.execute("SELECT COUNT(*) FROM executions").fetchone()[0]
        finally:
            con.close()

    def _assert_denied(self, ex, pending=None):
        with self.assertRaises(ToolExecutionDenied):
            self._run(ex, pending)
        self.assertEqual(ex.registry.dispatch_count, 0)
        self.assertEqual(self._store_rows(ex), 0)

    # --------------------------------------------------------------- config //
    def test_config_allocation_requires_e1_keys_and_snapshot(self):
        with self.assertRaises(ValueError):
            TrustedToolExecutor(
                executor_id=self.EXECUTOR, issuer_public_key=self.issuer.public_key(),
                coordinator_public_key=self.coord_key.public_key(),
                executor_private_key=self.executor_key, database_path=self.root / "bad.sqlite3",
                allocation_required=True,
            )
        with self.assertRaises(ValueError):
            TrustedToolExecutor(
                executor_id=self.EXECUTOR, issuer_public_key=self.issuer.public_key(),
                coordinator_public_key=self.coord_key.public_key(),
                executor_private_key=self.executor_key, database_path=self.root / "bad2.sqlite3",
                e1_required=True, authorization_policy="authorization_required",
                allocation_required=True,
                trusted_allocation_keys={self.ALLOC_KEY_ID: self.alloc_key.public_key()},
                trusted_allocation_config_snapshot_id="not-a-sha256",
            )

    # ------------------------------------------------------------ happy path //
    def test_valid_allocation_seals_v3_digest_from_verified_credential(self):
        ex = self._executor(allocation_required=True)
        receipt = self._run(ex)
        self.assertEqual(receipt["payload"]["receipt_version"], 3)
        self.assertEqual(
            receipt["payload"]["allocation_receipt_digest"], self.allocation.receipt_digest
        )
        self.assertEqual(ex.registry.dispatch_count, 1)
        self.assertEqual(self._store_rows(ex), 1)
        self.assertTrue(ex.verify_receipt(receipt, binding=self.binding))

    def test_idempotent_retry_returns_original_v3_receipt(self):
        ex = self._executor(allocation_required=True)
        first = self._run(ex)
        second = self._run(ex)
        self.assertEqual(first, second)
        self.assertEqual(ex.registry.dispatch_count, 1)
        self.assertEqual(self._store_rows(ex), 1)

    # --------------------------------------------------------- negative path //
    def test_missing_allocation_receipt_is_denied(self):
        ex = self._executor(allocation_required=True)
        self._assert_denied(ex, self._make_pending(None))

    def test_unconfigured_key_mapping_is_denied(self):
        ex = self._executor(allocation_required=True)
        ex._trusted_allocation_keys.clear()
        self._assert_denied(ex)

    def test_unknown_key_id_is_denied(self):
        ex = self._executor(allocation_required=True)
        self._assert_denied(
            ex, self._make_pending(self._resign(key=Ed25519PrivateKey.generate(), key_id="unknown-key"))
        )

    def test_receipt_declared_key_id_cannot_create_trust(self):
        ex = self._executor(allocation_required=True)
        self._assert_denied(
            ex, self._make_pending(self._resign(key_id="self-declared-key"))
        )

    def test_wrong_key_with_known_key_id_is_denied(self):
        ex = self._executor(allocation_required=True)
        self._assert_denied(
            ex, self._make_pending(self._resign(key=Ed25519PrivateKey.generate()))
        )

    def test_request_digest_mismatch_is_denied(self):
        ex = self._executor(allocation_required=True)
        self._assert_denied(
            ex, self._make_pending(self._resign(request_digest=digest({"other": "d_e"})))
        )

    def test_budget_receipt_digest_mismatch_is_denied(self):
        ex = self._executor(allocation_required=True)
        self._assert_denied(
            ex, self._make_pending(self._resign(budget_receipt_digest=digest({"other": "budget"})))
        )

    def test_coordinator_id_mismatch_with_valid_signature_is_denied(self):
        ex = self._executor(allocation_required=True)
        mismatched = self._resign(coordinator_id="coordinator-other-e1-v3")
        self._assert_denied(ex, self._make_pending(mismatched))

    def test_operation_id_mismatch_with_valid_signature_is_denied(self):
        ex = self._executor(allocation_required=True)
        mismatched = self._resign(operation_id="op-other-e1-v3")
        self._assert_denied(ex, self._make_pending(mismatched))

    def test_snapshot_mismatch_is_denied(self):
        ex = self._executor(allocation_required=True, snapshot=digest({"config": "other"}))
        self._assert_denied(ex)

    def test_tampered_allocation_signature_is_denied(self):
        ex = self._executor(allocation_required=True)
        tampered = self.allocation.as_dict()
        tampered["signature_b64"] = "tampered"
        self._assert_denied(ex, self._make_pending(tampered))

    # -------------------------------------------------------- downgrade path //
    def test_non_allocation_e1_keeps_v2_and_rejects_carried_allocation_receipt(self):
        ex = self._executor(allocation_required=False)
        plain_pending = replace(self.pending, allocation_receipt=None)
        receipt = self._run(ex, plain_pending)
        self.assertEqual(receipt["payload"]["receipt_version"], 2)
        self.assertEqual(ex.registry.dispatch_count, 1)
        # Credential presence cannot switch an ordinary Executor into Allocation mode.
        downgrade = self._executor(allocation_required=False)
        self._assert_denied(downgrade, self.pending)

if __name__ == "__main__":
    unittest.main()
