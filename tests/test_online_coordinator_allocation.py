from __future__ import annotations

import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from online_budget import OnlineLeaseGrant, ToolPermission, issue_online_lease_grant
from online_budget.allocation_authority import authority_from_mapping, load_allocation_authority
from online_budget.allocation_receipts import (
    AllocationReceipt,
    AllocationReceiptVerification,
    verify_allocation_receipt,
)
from online_budget.canonical import b64encode, canonical_json_bytes, digest
from online_budget.coordinator import OnlineBudgetCoordinator
from online_budget.errors import (
    AllocationAuthorityUnavailable, AllocationBindingConflict,
    AllocationCapacityExceeded, AllocationRootNotRegistered,
    AllocationScopeNotAuthorized, ConfigurationMismatch,
    CoordinatorIndeterminate, OperationBindingConflict,
)


def _authority_config(*, capacity=10):
    return {
        "version": 1,
        "resource_owners": ["owner-1"],
        "resource_roots": [{"resource_root_id": "root-1", "resource_owner_id": "owner-1"}],
        "scopes": [{"scope_id": "scope-1", "resource_root_id": "root-1", "capacity": capacity}],
    }


class AllocationAuthorityTests(unittest.TestCase):
    """配置层 fail closed；不涉及 Coordinator 事务。"""

    def test_authority_snapshot_is_deterministic(self):
        a = authority_from_mapping(_authority_config())
        b = authority_from_mapping(_authority_config())
        self.assertEqual(a.config_snapshot_id, b.config_snapshot_id)
        self.assertTrue(a.config_snapshot_id.startswith("sha256:"))

    def test_load_missing_or_malformed_config_fails_closed(self):
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "missing.json"
            with self.assertRaises(Exception):
                load_allocation_authority(missing)
            bad = Path(td) / "bad.json"
            bad.write_text("{not json", encoding="utf-8")
            with self.assertRaises(Exception):
                load_allocation_authority(bad)

    def test_duplicate_root_scope_and_ambiguous_owner_rejected(self):
        base = _authority_config()
        dup_root = {**base, "resource_roots": base["resource_roots"] * 2}
        with self.assertRaises(ValueError):
            authority_from_mapping(dup_root)
        dup_scope = {**base, "scopes": base["scopes"] * 2}
        with self.assertRaises(ValueError):
            authority_from_mapping(dup_scope)
        bad_owner = {**base, "resource_roots": [{"resource_root_id": "root-1", "resource_owner_id": "nobody"}]}
        with self.assertRaises(ValueError):
            authority_from_mapping(bad_owner)
        bad_relation = {**base, "scopes": [{"scope_id": "scope-1", "resource_root_id": "root-x", "capacity": 10}]}
        with self.assertRaises(ValueError):
            authority_from_mapping(bad_relation)
        bad_capacity = {**base, "scopes": [{"scope_id": "scope-1", "resource_root_id": "root-1", "capacity": 0}]}
        with self.assertRaises(ValueError):
            authority_from_mapping(bad_capacity)
        wrong_snapshot = {**base, "config_snapshot_id": "sha256:" + "0" * 64}
        with self.assertRaises(ValueError):
            authority_from_mapping(wrong_snapshot)


class AllocationIntentCoordinatorTests(unittest.TestCase):
    NOW = 1_800_000_000
    CONTEXT_DIGEST = digest({"tenant": "t"})

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="b11-allocation-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.issuer = Ed25519PrivateKey.generate()
        self.coordinator_private = Ed25519PrivateKey.generate()
        self.gateway_private = Ed25519PrivateKey.generate()
        self.now = [self.NOW]
        self.lease = self.make_lease("lease-1", quota=20)

    def make_lease(self, lease_id, *, quota=20):
        return issue_online_lease_grant(
            self.issuer, issuer_id="issuer", grant_id=f"grant-{lease_id}",
            lease_id=lease_id, nonce=f"nonce-{lease_id}", global_budget_id="budget-1",
            quota_limit=quota, issued_at=self.NOW - 10, expires_at=self.NOW + 3600,
            coordinator_audience="coordinator-1", allowed_gateway_ids=("gateway-A",),
            subject_id="agent-1", context_digest=self.CONTEXT_DIGEST,
            allowed_tools=(ToolPermission("tool", digest({"type": "object"})),),
        )

    def make_execution(self, operation_id):
        unsigned = {
            "version": 2,
            "issuer_id": self.lease.issuer_id,
            "grant_id": self.lease.grant_id,
            "lease_id": self.lease.lease_id,
            "subject_id": self.lease.subject_id,
            "audience": "gateway-A",
            "context_digest": self.lease.context_digest,
            "issued_at": self.lease.issued_at,
            "expires_at": self.lease.expires_at,
            "quota_limit": self.lease.quota_limit,
            "nonce": self.lease.nonce,
            "allowed_tools": [x.as_dict() for x in sorted(self.lease.allowed_tools, key=lambda p: p.tool_name)],
            "parent_authorization_digest": hashlib.sha256(f"parent:{operation_id}".encode()).hexdigest(),
            "parent_authorization_nonce": f"nonce-{operation_id}",
            "operation_id": operation_id,
        }
        return {**unsigned, "signature_b64": b64encode(self.issuer.sign(canonical_json_bytes(unsigned)))}

    def make_coordinator(self, authority=None, *, db_name="coordinator.sqlite3", global_limit=50):
        return OnlineBudgetCoordinator(
            coordinator_id="coordinator-1",
            global_budget_id="budget-1",
            global_quota_limit=global_limit,
            issuer_public_key=self.issuer.public_key(),
            coordinator_private_key=self.coordinator_private,
            coordinator_key_id="coord-key",
            database_path=self.root / db_name,
            gateways={"gateway-A": self.gateway_private.public_key()},
            allocation_authority=authority,
            clock=lambda: self.now[0],
        )

    def ready(self, authority=None, *, capacity=10, db_name="coordinator.sqlite3", global_limit=50):
        if authority is None:
            authority = authority_from_mapping(_authority_config(capacity=capacity))
        c = self.make_coordinator(authority, db_name=db_name, global_limit=global_limit)
        c.register_lease("gateway-A", self.lease)
        return c

    def request_pair(self, c, operation_id, *, amount=1, scope_id="scope-1", root_id="root-1", request_digest=None):
        return c.consume_with_allocation(
            "gateway-A", self.lease, self.make_execution(operation_id),
            operation_id=operation_id,
            request_digest=request_digest or digest({"op": operation_id}),
            resource_root_id=root_id, scope_id=scope_id, amount=amount,
        )

    def request(self, c, operation_id, *, amount=1, scope_id="scope-1", root_id="root-1", request_digest=None):
        return self.request_pair(
            c, operation_id, amount=amount, scope_id=scope_id,
            root_id=root_id, request_digest=request_digest,
        ).budget_receipt

    def rows(self, c, table):
        con = sqlite3.connect(c.database_path)
        try:
            con.row_factory = sqlite3.Row
            return [dict(r) for r in con.execute(f"SELECT * FROM {table}").fetchall()]
        finally:
            con.close()

    def test_01_legal_request_succeeds_and_persists_intent(self):
        c = self.ready()
        receipt = self.request(c, "op-1", amount=4)
        self.assertEqual(int(self.rows(c, "allocation_scopes")[0]["allocated"]), 4)
        intents = self.rows(c, "allocation_intents")
        self.assertEqual(len(intents), 1)
        self.assertEqual(intents[0]["amount"], 4)
        self.assertEqual(intents[0]["scope_id"], "scope-1")
        self.assertEqual(intents[0]["config_snapshot_id"], c.allocation_authority.config_snapshot_id)
        self.assertEqual(len(self.rows(c, "operations")), 1)
        self.assertEqual(len(self.rows(c, "receipts")), 1)
        c.assert_invariants()

    def test_02_unregistered_root_rejected(self):
        c = self.ready()
        with self.assertRaises(AllocationRootNotRegistered):
            self.request(c, "op-root", root_id="root-unknown")

    def test_03_unauthorized_scope_rejected(self):
        c = self.ready()
        with self.assertRaises(AllocationScopeNotAuthorized):
            self.request(c, "op-scope", scope_id="scope-unknown")

    def test_04_over_capacity_rejected(self):
        c = self.ready(capacity=3)
        with self.assertRaises(AllocationCapacityExceeded):
            self.request(c, "op-big", amount=4)
        self.assertEqual(self.rows(c, "allocation_intents"), [])
        self.assertEqual(self.rows(c, "operations"), [])
        self.assertEqual(int(self.rows(c, "allocation_scopes")[0]["allocated"]), 0)

    def test_05_validation_failure_has_no_budget_consumption(self):
        c = self.ready()
        with self.assertRaises(AllocationRootNotRegistered):
            self.request(c, "op-fail", root_id="root-unknown")
        self.assertEqual(int(self.rows(c, "budget_meta")[0]["global_used_count"]), 0)
        self.assertEqual(int(self.rows(c, "leases")[0]["used_count"]), 0)

    def test_06_intent_write_failure_rolls_back_operation_and_receipt(self):
        c = self.ready()
        # 用真实 SQLite 触发器在事务内制造 Intent 写入失败（非 mock），
        # 验证 Operation / Receipt / 预算计数 / 占用额度一并回滚。
        con = sqlite3.connect(c.database_path)
        try:
            con.execute(
                "CREATE TRIGGER fail_intent BEFORE INSERT ON allocation_intents "
                "BEGIN SELECT RAISE(ABORT, 'simulated intent write failure'); END"
            )
            con.commit()
        finally:
            con.close()
        with self.assertRaises(sqlite3.IntegrityError):
            self.request(c, "op-rollback", amount=2)
        self.assertEqual(self.rows(c, "operations"), [])
        self.assertEqual(self.rows(c, "receipts"), [])
        self.assertEqual(self.rows(c, "allocation_intents"), [])
        self.assertEqual(int(self.rows(c, "allocation_scopes")[0]["allocated"]), 0)
        self.assertEqual(int(self.rows(c, "budget_meta")[0]["global_used_count"]), 0)
        self.assertEqual(int(self.rows(c, "leases")[0]["used_count"]), 0)

    def test_07_same_operation_same_binding_is_idempotent(self):
        c = self.ready()
        first = self.request(c, "op-idem", amount=2)
        second = self.request(c, "op-idem", amount=2)
        self.assertEqual(first.receipt_digest, second.receipt_digest)
        self.assertEqual(len(self.rows(c, "allocation_intents")), 1)
        self.assertEqual(int(self.rows(c, "allocation_scopes")[0]["allocated"]), 2)
        self.assertEqual(len(self.rows(c, "operations")), 1)

    def test_08_same_operation_different_binding_rejected(self):
        config = _authority_config()
        config["scopes"] = [
            {"scope_id": "scope-1", "resource_root_id": "root-1", "capacity": 10},
            {"scope_id": "scope-2", "resource_root_id": "root-1", "capacity": 10},
        ]
        c = self.ready(authority_from_mapping(config))
        self.request(c, "op-conflict", amount=2)
        with self.assertRaises(AllocationBindingConflict):
            self.request(c, "op-conflict", amount=3)
        with self.assertRaises(AllocationBindingConflict):
            self.request(c, "op-conflict", amount=2, scope_id="scope-2")
        self.assertEqual(int(self.rows(c, "allocation_scopes")[0]["allocated"]), 2)

    def test_09_commit_before_dispatch_intent_persists(self):
        c = self.ready()
        receipt = self.request(c, "op-crash", amount=5, request_digest=digest({"op": "op-crash"}))
        # 模拟 commit 后进程终止：重建 Coordinator，Intent 必须仍在。
        c2 = self.make_coordinator(c.allocation_authority, db_name="coordinator.sqlite3")
        intents = self.rows(c2, "allocation_intents")
        self.assertEqual(len(intents), 1)
        self.assertEqual(intents[0]["amount"], 5)
        self.assertEqual(intents[0]["operation_id"], "op-crash")
        self.assertEqual(len(self.rows(c2, "operations")), 1)
        self.assertIsNotNone(c2.lookup_operation("gateway-A", "op-crash"))

    def test_10_authority_config_drift_fails_closed(self):
        c = self.ready(capacity=10)
        self.request(c, "op-drift", amount=1)
        with self.assertRaises(ConfigurationMismatch):
            self.make_coordinator(authority_from_mapping(_authority_config(capacity=20)),
                                  db_name="coordinator.sqlite3")
        with self.assertRaises(AllocationAuthorityUnavailable):
            plain = self.make_coordinator(None, db_name="plain.sqlite3")
            self.request(plain, "op-noauth")

    def test_11_concurrent_requests_cannot_exceed_capacity(self):
        from concurrent.futures import ThreadPoolExecutor
        c = self.ready(capacity=4)
        def submit(i):
            try:
                self.request(c, f"op-conc-{i}", amount=2)
                return "ok"
            except AllocationCapacityExceeded:
                return "rejected"
        with ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(submit, range(6)))
        self.assertEqual(results.count("ok"), 2)
        self.assertEqual(results.count("rejected"), 4)
        self.assertEqual(int(self.rows(c, "allocation_scopes")[0]["allocated"]), 4)
        c.assert_invariants()


    def test_12_allocation_receipt_is_signed_verifiable_and_persisted(self):
        c = self.ready()
        request_digest = digest({"op": "op-b143-receipt"})
        budget_receipt, allocation_receipt = self.request_pair(
            c, "op-b143-receipt", amount=4, request_digest=request_digest
        )
        keys = {"coord-key": c.coordinator_public_key}
        status = verify_allocation_receipt(
            allocation_receipt,
            trusted_keys=keys,
            expected={
                "coordinator_id": "coordinator-1",
                "operation_id": "op-b143-receipt",
                "request_digest": request_digest,
                "budget_receipt_digest": budget_receipt.receipt_digest,
                "resource_root_id": "root-1",
                "scope_id": "scope-1",
                "amount": 4,
            },
        )
        self.assertIs(status, AllocationReceiptVerification.VALID)
        p = allocation_receipt.payload
        self.assertEqual(p["resource_owner_id"], "owner-1")
        self.assertEqual(p["config_snapshot_id"], c.allocation_authority.config_snapshot_id)
        self.assertEqual(p["coordinator_key_id"], "coord-key")
        rows = self.rows(c, "allocation_receipts")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["operation_id"], "op-b143-receipt")
        self.assertEqual(rows[0]["receipt_digest"], allocation_receipt.receipt_digest)
        c.assert_invariants()

    def test_13_same_operation_retry_returns_original_double_receipts(self):
        c = self.ready()
        first_budget, first_allocation = self.request_pair(c, "op-b143-idem", amount=2)
        second_budget, second_allocation = self.request_pair(c, "op-b143-idem", amount=2)
        self.assertEqual(first_budget.as_dict(), second_budget.as_dict())
        self.assertEqual(first_allocation.as_dict(), second_allocation.as_dict())
        self.assertEqual(first_allocation.receipt_digest, second_allocation.receipt_digest)
        self.assertEqual(len(self.rows(c, "allocation_receipts")), 1)
        self.assertEqual(len(self.rows(c, "allocation_intents")), 1)
        self.assertEqual(int(self.rows(c, "allocation_scopes")[0]["allocated"]), 2)

    def test_14_tampered_fields_or_signature_are_invalid(self):
        c = self.ready()
        budget, allocation = self.request_pair(c, "op-b143-tamper", amount=2)
        keys = {"coord-key": c.coordinator_public_key}
        self.assertIs(
            verify_allocation_receipt(allocation, trusted_keys=keys),
            AllocationReceiptVerification.VALID,
        )
        for name, value in (
            ("operation_id", "op-other"),
            ("request_digest", digest({"other": 1})),
            ("budget_receipt_digest", digest({"other": 2})),
            ("config_snapshot_id", digest({"other": 3})),
            ("resource_root_id", "root-other"),
            ("resource_owner_id", "owner-other"),
            ("scope_id", "scope-other"),
            ("amount", 5),
        ):
            with self.subTest(field=name):
                payload = dict(allocation.payload)
                payload[name] = value
                tampered = AllocationReceipt(payload, allocation.signature_b64)
                self.assertIs(
                    verify_allocation_receipt(tampered, trusted_keys=keys),
                    AllocationReceiptVerification.INVALID,
                )
        bad_signature = AllocationReceipt(dict(allocation.payload), "tampered")
        self.assertIs(
            verify_allocation_receipt(bad_signature, trusted_keys=keys),
            AllocationReceiptVerification.INVALID,
        )
        self.assertIsNotNone(budget)

    def test_15_cross_binding_expected_values_are_enforced(self):
        c = self.ready()
        budget, allocation = self.request_pair(c, "op-b143-cross", amount=2)
        keys = {"coord-key": c.coordinator_public_key}
        base = {
            "operation_id": "op-b143-cross",
            "request_digest": allocation.payload["request_digest"],
            "budget_receipt_digest": budget.receipt_digest,
            "resource_root_id": "root-1",
            "scope_id": "scope-1",
            "amount": 2,
        }
        for name in list(base):
            with self.subTest(field=name):
                expected = dict(base)
                expected[name] = "cross-bound-value"
                self.assertIs(
                    verify_allocation_receipt(allocation, trusted_keys=keys, expected=expected),
                    AllocationReceiptVerification.INVALID,
                )

    def test_16_allocation_receipt_write_failure_rolls_back_all_state(self):
        c = self.ready()
        con = sqlite3.connect(c.database_path)
        try:
            con.execute(
                "CREATE TRIGGER fail_allocation_receipt BEFORE INSERT ON allocation_receipts "
                "BEGIN SELECT RAISE(ABORT, 'simulated allocation receipt write failure'); END"
            )
            con.commit()
        finally:
            con.close()
        with self.assertRaises(sqlite3.IntegrityError):
            self.request_pair(c, "op-b143-rollback", amount=3)
        self.assertEqual(self.rows(c, "operations"), [])
        self.assertEqual(self.rows(c, "receipts"), [])
        self.assertEqual(self.rows(c, "allocation_intents"), [])
        self.assertEqual(self.rows(c, "allocation_receipts"), [])
        self.assertEqual(int(self.rows(c, "allocation_scopes")[0]["allocated"]), 0)
        self.assertEqual(int(self.rows(c, "budget_meta")[0]["global_used_count"]), 0)
        self.assertEqual(int(self.rows(c, "leases")[0]["used_count"]), 0)

    def test_17_unknown_key_and_missing_inputs_are_never_valid(self):
        c = self.ready()
        _, allocation = self.request_pair(c, "op-b143-unknown-key", amount=1)
        self.assertIs(
            verify_allocation_receipt(allocation, trusted_keys={"other-key": c.coordinator_public_key}),
            AllocationReceiptVerification.UNKNOWN,
        )
        self.assertIs(
            verify_allocation_receipt(allocation, trusted_keys={}),
            AllocationReceiptVerification.UNKNOWN,
        )
        self.assertIs(
            verify_allocation_receipt(None, trusted_keys={"coord-key": c.coordinator_public_key}),
            AllocationReceiptVerification.INCOMPLETE,
        )

    # --- B1-4.3-R1: Coordinator ledger integrity fault injection -----------

    def _seeded_for_integrity(self, *, amount=3):
        c = self.ready()
        self.request_pair(c, "op-r1-integrity", amount=amount)
        c.assert_invariants()
        return c

    def _update(self, c, table, updates, where="operation_id=?"):
        con = sqlite3.connect(c.database_path)
        try:
            assignments = ",".join(f"{name}=?" for name in updates)
            con.execute(
                f"UPDATE {table} SET {assignments} WHERE {where}",
                tuple(updates.values()) + ("op-r1-integrity",),
            )
            con.commit()
        finally:
            con.close()

    def _execute(self, c, statement, params=()):
        con = sqlite3.connect(c.database_path)
        try:
            con.execute(statement, params)
            con.commit()
        finally:
            con.close()

    def _assert_integrity_failure(self, c, *, expected_reason):
        with self.assertRaises(CoordinatorIndeterminate):
            c.assert_invariants()
        state = c.inspect()
        self.assertEqual(state["health"], "INDETERMINATE")
        self.assertEqual(state["health_reason"], expected_reason)

    def test_18_integrity_normal_receipt_and_intent_match(self):
        c = self._seeded_for_integrity()
        state = c.assert_invariants()
        self.assertEqual(state["global_used_count"], 1)
        self.assertEqual(state["receipt_count"], 1)

    def test_19_integrity_detects_intent_amount_change(self):
        c = self._seeded_for_integrity()
        self._update(c, "allocation_intents", {"amount": 9})
        self._assert_integrity_failure(c, expected_reason="allocation ledger invariant violation")

    def test_20_integrity_detects_intent_scope_change(self):
        c = self._seeded_for_integrity()
        self._update(c, "allocation_intents", {"scope_id": "scope-other"})
        self._assert_integrity_failure(c, expected_reason="allocation ledger invariant violation")

    def test_21_integrity_detects_intent_root_change(self):
        c = self._seeded_for_integrity()
        self._update(c, "allocation_intents", {"resource_root_id": "root-other"})
        self._assert_integrity_failure(c, expected_reason="allocation ledger invariant violation")

    def test_22_integrity_detects_intent_owner_change(self):
        c = self._seeded_for_integrity()
        self._update(c, "allocation_intents", {"resource_owner_id": "owner-other"})
        self._assert_integrity_failure(c, expected_reason="allocation ledger invariant violation")

    def test_23_integrity_detects_intent_snapshot_change(self):
        c = self._seeded_for_integrity()
        self._update(c, "allocation_intents", {"config_snapshot_id": "sha256:" + "1" * 64})
        self._assert_integrity_failure(c, expected_reason="allocation ledger invariant violation")

    def test_24_integrity_detects_operation_request_digest_change(self):
        c = self._seeded_for_integrity()
        self._update(c, "operations", {"request_digest": digest({"op": "tampered"})})
        self._assert_integrity_failure(c, expected_reason="online budget accounting invariant violation")

    def test_25_integrity_detects_budget_receipt_record_change(self):
        c = self._seeded_for_integrity()
        row = self.rows(c, "receipts")[0]
        payload = json.loads(row["receipt_json"])
        payload["request_digest"] = digest({"budget": "tampered"})
        self._update(
            c, "receipts",
            {
                "receipt_json": json.dumps(payload, sort_keys=True, separators=(",", ":")),
                "receipt_digest": "sha256:" + "2" * 64,
            },
        )
        self._assert_integrity_failure(c, expected_reason="online budget accounting invariant violation")

    def test_26_integrity_detects_missing_allocation_receipt(self):
        c = self._seeded_for_integrity()
        self._execute(c, "DELETE FROM allocation_receipts WHERE operation_id=?", ("op-r1-integrity",))
        self._assert_integrity_failure(c, expected_reason="allocation ledger invariant violation")

    def test_27_integrity_detects_missing_allocation_intent(self):
        c = self._seeded_for_integrity()
        con = sqlite3.connect(c.database_path)
        try:
            con.execute("PRAGMA foreign_keys=OFF")
            con.execute("DELETE FROM allocation_intents WHERE operation_id=?", ("op-r1-integrity",))
            con.commit()
        finally:
            con.close()
        self._assert_integrity_failure(c, expected_reason="allocation ledger invariant violation")

    def test_28_integrity_detects_tampered_allocation_signature(self):
        c = self._seeded_for_integrity()
        self._update(
            c, "allocation_receipts",
            {"signature_b64": b64encode(b"x" * 64)},
        )
        self._assert_integrity_failure(c, expected_reason="allocation ledger invariant violation")

    def test_29_integrity_detects_stored_allocation_receipt_digest_change(self):
        c = self._seeded_for_integrity()
        self._update(
            c, "allocation_receipts",
            {"receipt_digest": "sha256:" + "3" * 64},
        )
        self._assert_integrity_failure(c, expected_reason="allocation ledger invariant violation")


    # --- B1-4.3-R1-R2: Scope ledger conservation fault injection ---------

    def _update_scope(self, c, updates):
        con = sqlite3.connect(c.database_path)
        try:
            assignments = ",".join(f"{name}=?" for name in updates)
            con.execute(
                f"UPDATE allocation_scopes SET {assignments} WHERE scope_id=?",
                tuple(updates.values()) + ("scope-1",),
            )
            con.commit()
        finally:
            con.close()

    def test_30_r2_integrity_detects_scope_allocated_tampering(self):
        c = self._seeded_for_integrity()
        self._update_scope(c, {"allocated": 7})
        self._assert_integrity_failure(c, expected_reason="allocation ledger invariant violation")

    def test_31_r2_integrity_detects_scope_capacity_tampering(self):
        c = self._seeded_for_integrity()
        self._update_scope(c, {"capacity": 11})
        self._assert_integrity_failure(c, expected_reason="allocation ledger invariant violation")

    def test_32_r2_integrity_detects_scope_resource_root_tampering(self):
        c = self._seeded_for_integrity()
        self._update_scope(c, {"resource_root_id": "root-other"})
        self._assert_integrity_failure(c, expected_reason="allocation ledger invariant violation")

    def test_33_r2_integrity_detects_scope_resource_owner_tampering(self):
        c = self._seeded_for_integrity()
        self._update_scope(c, {"resource_owner_id": "owner-other"})
        self._assert_integrity_failure(c, expected_reason="allocation ledger invariant violation")

    def test_34_r2_integrity_detects_scope_snapshot_tampering(self):
        c = self._seeded_for_integrity()
        self._update_scope(c, {"config_snapshot_id": "sha256:" + "4" * 64})
        self._assert_integrity_failure(c, expected_reason="allocation ledger invariant violation")

    def test_35_r2_integrity_detects_scope_allocated_above_trusted_capacity(self):
        c = self.ready(capacity=10)
        self.request_pair(c, "op-r2-multi-1", amount=5)
        self.request_pair(c, "op-r2-multi-2", amount=5)
        state = c.assert_invariants()
        self.assertEqual(state["global_used_count"], 2)
        self._update_scope(c, {"allocated": 11})
        self._assert_integrity_failure(c, expected_reason="allocation ledger invariant violation")

    def test_36_r2_multiple_intents_sum_matches_scope_allocated(self):
        c = self.ready(capacity=10)
        self.request_pair(c, "op-r2-sum-1", amount=3)
        self.request_pair(c, "op-r2-sum-2", amount=4)
        scope_rows = self.rows(c, "allocation_scopes")
        self.assertEqual(len(scope_rows), 1)
        self.assertEqual(scope_rows[0]["allocated"], 7)
        self.assertEqual(sum(int(r["amount"]) for r in self.rows(c, "allocation_intents")), 7)
        state = c.assert_invariants()
        self.assertEqual(state["global_used_count"], 2)
        self.assertEqual(state["receipt_count"], 2)

if __name__ == "__main__":
    unittest.main()
