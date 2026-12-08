from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from online_budget import (
    CoordinatorHTTPServer, GlobalBudgetExceeded,
    LeaseCapExceeded, LeaseInactive, OnlineBudgetClient, OnlineBudgetCoordinator,
    OnlineBudgetExecutionAdapter, OnlineLeaseGrant, OperationBindingConflict,
    ReservationBindingConflict, ReservationNotFound, ReservationStateConflict,
    ReservationReceipt, ToolPermission, issue_online_lease_grant, issue_revocation,
    verify_budget_receipt, verify_reservation_receipt,
)
from online_budget.allocation_authority import authority_from_mapping
from online_budget.canonical import b64encode, canonical_json_bytes, digest
from online_budget.errors import AllocationCapacityExceeded, CoordinatorIndeterminate

_DEFAULT = object()


def _authority_config(*, capacity: int = 10):
    return {
        "version": 1,
        "resource_owners": ["owner-1"],
        "resource_roots": [{"resource_root_id": "root-1", "resource_owner_id": "owner-1"}],
        "scopes": [{"scope_id": "scope-1", "resource_root_id": "root-1", "capacity": capacity}],
    }


class ReservationProtocolTests(unittest.TestCase):
    NOW = 1_800_000_000
    COORDINATOR_ID = "coordinator-resv-1"
    BUDGET_ID = "online-epoch-resv"
    TOOL_NAME = "invoice_review"
    SCHEMA_HASH = digest({"type": "object", "required": ["invoice_id"]})
    CONTEXT_DIGEST = digest({"tenant": "tenant-1", "purpose": "review"})

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="c004-pre-resv-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.issuer_private = Ed25519PrivateKey.generate()
        self.coordinator_private = Ed25519PrivateKey.generate()
        self.gateway_a_private = Ed25519PrivateKey.generate()
        self.gateway_b_private = Ed25519PrivateKey.generate()
        self.now = [self.NOW]
        self.authority = authority_from_mapping(_authority_config(capacity=10))
        self.db_name = "coordinator.sqlite3"
        self.db_path = self.root / self.db_name
        self.coordinator = self.make_coordinator()
        self.server = CoordinatorHTTPServer(("127.0.0.1", 0), self.coordinator)
        self.thread = threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        self.thread.start()
        self.addCleanup(self.stop_server)
        self.base_url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def stop_server(self):
        if getattr(self, "server", None) is not None:
            self.server.shutdown()
            self.server.server_close()
            self.thread.join(timeout=3)
            self.server = None

    # --- fixtures -------------------------------------------------------
    def make_coordinator(self, *, global_limit: int = 10, db_name: str = "coordinator.sqlite3",
                         authority=_DEFAULT):
        self.db_name = db_name
        self.db_path = self.root / db_name
        return OnlineBudgetCoordinator(
            coordinator_id=self.COORDINATOR_ID,
            global_budget_id=self.BUDGET_ID,
            global_quota_limit=global_limit,
            issuer_public_key=self.issuer_private.public_key(),
            coordinator_private_key=self.coordinator_private,
            coordinator_key_id="coord-key-1",
            database_path=self.db_path,
            gateways={
                "gateway-A": self.gateway_a_private.public_key(),
                "gateway-B": self.gateway_b_private.public_key(),
            },
            allocation_authority=self.authority if authority is _DEFAULT else authority,
            clock=lambda: self.now[0],
        )

    def use_coordinator(self, **kwargs):
        self.coordinator = self.make_coordinator(**kwargs)
        if self.server is not None:
            self.server.coordinator = self.coordinator
        return self.coordinator

    def restart(self, **kwargs):
        return self.use_coordinator(**kwargs)

    def client(self, gateway_id="gateway-A", *, coordinator_key_id=None,
               snapshot_id=None):
        key = self.gateway_a_private if gateway_id == "gateway-A" else self.gateway_b_private
        return OnlineBudgetClient(
            base_url=self.base_url, gateway_id=gateway_id, gateway_private_key=key,
            coordinator_public_key=self.coordinator_private.public_key(),
            coordinator_id=self.COORDINATOR_ID, global_budget_id=self.BUDGET_ID,
            coordinator_key_id=coordinator_key_id,
            trusted_allocation_config_snapshot_id=snapshot_id,
        )

    def make_lease(self, lease_id: str, *, quota: int = 10,
                   allowed=("gateway-A", "gateway-B"), expires_delta=3600):
        return issue_online_lease_grant(
            self.issuer_private,
            issuer_id="issuer-test", grant_id=f"grant-{lease_id}", lease_id=lease_id,
            nonce=f"nonce-{lease_id}", global_budget_id=self.BUDGET_ID,
            quota_limit=quota, issued_at=self.NOW - 10, expires_at=self.NOW + expires_delta,
            coordinator_audience=self.COORDINATOR_ID, allowed_gateway_ids=allowed,
            subject_id=f"agent-{lease_id}", context_digest=self.CONTEXT_DIGEST,
            allowed_tools=(ToolPermission(self.TOOL_NAME, self.SCHEMA_HASH),),
        )

    def make_execution(self, lease: OnlineLeaseGrant, operation_id: str, gateway_id="gateway-A"):
        unsigned = {
            "version": 2,
            "issuer_id": lease.issuer_id,
            "grant_id": lease.grant_id,
            "lease_id": lease.lease_id,
            "subject_id": lease.subject_id,
            "audience": gateway_id,
            "context_digest": lease.context_digest,
            "issued_at": lease.issued_at,
            "expires_at": lease.expires_at,
            "quota_limit": lease.quota_limit,
            "nonce": lease.nonce,
            "allowed_tools": [x.as_dict() for x in sorted(lease.allowed_tools, key=lambda p: p.tool_name)],
            "parent_authorization_digest": hashlib.sha256(f"parent:{operation_id}".encode()).hexdigest(),
            "parent_authorization_nonce": f"parent-nonce-{operation_id}",
            "operation_id": operation_id,
        }
        signature = self.issuer_private.sign(canonical_json_bytes(unsigned))
        return {**unsigned, "signature_b64": b64encode(signature)}

    def register(self, lease, gateway_id="gateway-A"):
        return self.coordinator.register_lease(gateway_id, lease)

    def reserve(self, lease, operation_id, *, gateway_id="gateway-A", request_digest=None,
                allocation=None):
        return self.coordinator.reserve(
            gateway_id, lease, self.make_execution(lease, operation_id, gateway_id),
            operation_id=operation_id,
            request_digest=request_digest or digest({"op": operation_id}),
            **(allocation or {}),
        )

    def commit(self, lease, reservation, *, operation_id=None, gateway_id="gateway-A"):
        return self.coordinator.commit_reservation(
            gateway_id, reservation.payload["reservation_id"], operation_id or reservation.payload["operation_id"]
        )

    def release(self, lease, reservation, *, operation_id=None, gateway_id="gateway-A"):
        return self.coordinator.release_reservation(
            gateway_id, reservation.payload["reservation_id"], operation_id or reservation.payload["operation_id"]
        )

    def lookup(self, *, reservation_id=None, operation_id=None, gateway_id="gateway-A"):
        return self.coordinator.lookup_reservation(
            gateway_id, reservation_id=reservation_id, operation_id=operation_id
        )

    def rows(self, table, db_path=None):
        con = sqlite3.connect(db_path or self.db_path)
        try:
            con.row_factory = sqlite3.Row
            return [dict(row) for row in con.execute(f"SELECT * FROM {table}").fetchall()]
        finally:
            con.close()

    def execute(self, statement, params=(), db_path=None):
        con = sqlite3.connect(db_path or self.db_path)
        try:
            con.execute(statement, params)
            con.commit()
        finally:
            con.close()

    def assert_ledger_clean(self, *, used=0, operations=None, reservations=None):
        state = self.coordinator.assert_invariants()
        self.assertEqual(state["global_used_count"], used)
        if operations is not None:
            self.assertEqual(state["operation_count"], operations)
        if reservations is not None:
            self.assertEqual(state["reservation_count"], reservations)
        return state

    def assert_reservation_receipt(self, receipt, *, state: str, amount_or_unit: int = 1,
                                   operation_id: str | None = None, gateway_id: str = "gateway-A"):
        expected = {
            "coordinator_id": self.COORDINATOR_ID,
            "coordinator_key_id": "coord-key-1",
            "gateway_id": gateway_id,
            "reservation_state": state,
            "amount_or_quota_unit": amount_or_unit,
        }
        if operation_id is not None:
            expected["operation_id"] = operation_id
        self.assertTrue(verify_reservation_receipt(
            receipt, self.coordinator_private.public_key(), expected=expected
        ))

    # --- 6.1 basic transitions -----------------------------------------
    def test_reserve_persists_reserved_state_and_returns_verified_receipt(self):
        lease = self.make_lease("lease-1")
        self.register(lease)
        receipt = self.reserve(lease, "op-1")
        self.assert_reservation_receipt(receipt, state="RESERVED", operation_id="op-1")
        found = self.lookup(operation_id="op-1")
        self.assertTrue(found["found"])
        self.assertEqual(found["reservation_state"], "RESERVED")
        self.assertEqual(found["reservation_receipt"].receipt_digest, receipt.receipt_digest)
        self.assertIsNone(found["budget_receipt"])
        self.assertEqual(len(self.rows("reservations")), 1)
        self.assertEqual(len(self.rows("reservation_receipts")), 1)
        self.assert_ledger_clean(used=0, operations=0, reservations=1)

    def test_commit_records_formal_consumption_exactly_once(self):
        lease = self.make_lease("lease-1")
        self.register(lease)
        reserved = self.reserve(lease, "op-commit")
        result = self.commit(lease, reserved)
        self.assert_reservation_receipt(
            result.reservation_receipt, state="CONSUMED", operation_id="op-commit"
        )
        self.assertTrue(verify_budget_receipt(
            result.budget_receipt, self.coordinator_private.public_key(),
            expected={
                "coordinator_id": self.COORDINATOR_ID,
                "global_budget_id": self.BUDGET_ID,
                "gateway_id": "gateway-A",
                "lease_id": lease.lease_id,
                "operation_id": "op-commit",
            },
        ))
        self.assertIsNone(result.allocation_receipt)
        self.assert_ledger_clean(used=1, operations=1, reservations=1)
        self.assertEqual(self.rows("leases")[0]["used_count"], 1)
        self.assertEqual(self.rows("budget_meta")[0]["global_used_count"], 1)
        replay = self.commit(lease, reserved)
        self.assertEqual(replay.budget_receipt.receipt_digest, result.budget_receipt.receipt_digest)
        self.assertEqual(
            replay.reservation_receipt.receipt_digest, result.reservation_receipt.receipt_digest
        )
        self.assert_ledger_clean(used=1, operations=1, reservations=1)
        found = self.lookup(operation_id="op-commit")
        self.assertEqual(found["reservation_state"], "CONSUMED")
        self.assertEqual(found["budget_receipt"].receipt_digest, result.budget_receipt.receipt_digest)

    def test_release_restores_capacity_and_is_idempotent(self):
        lease = self.make_lease("lease-1")
        self.register(lease)
        reserved = self.reserve(lease, "op-release")
        released = self.release(lease, reserved)
        self.assert_reservation_receipt(released, state="RELEASED", operation_id="op-release")
        self.assert_ledger_clean(used=0, operations=0, reservations=1)
        replay = self.release(lease, reserved)
        self.assertEqual(replay.receipt_digest, released.receipt_digest)
        self.assert_ledger_clean(used=0, operations=0, reservations=1)
        self.assertEqual(len(self.rows("reservation_receipts")), 2)

    def test_consumed_cannot_be_released_and_released_cannot_be_committed(self):
        lease = self.make_lease("lease-1")
        self.register(lease)
        reserved = self.reserve(lease, "op-x")
        self.commit(lease, reserved)
        with self.assertRaises(ReservationStateConflict):
            self.release(lease, reserved)
        reserved2 = self.reserve(lease, "op-y")
        self.release(lease, reserved2)
        with self.assertRaises(ReservationStateConflict):
            self.commit(lease, reserved2)
        self.assert_ledger_clean(used=1, operations=1, reservations=2)

    def test_unknown_reservation_commit_and_release_are_not_found(self):
        with self.assertRaises(ReservationNotFound):
            self.coordinator.commit_reservation("gateway-A", "resv-missing", "op-missing")
        with self.assertRaises(ReservationNotFound):
            self.coordinator.release_reservation("gateway-A", "resv-missing", "op-missing")
        self.assertFalse(self.lookup(reservation_id="resv-missing")["found"])

    def test_commit_or_release_with_wrong_operation_or_gateway_is_rejected(self):
        lease = self.make_lease("lease-1")
        self.register(lease)
        reserved = self.reserve(lease, "op-bind")
        with self.assertRaises(ReservationBindingConflict):
            self.commit(lease, reserved, operation_id="other-op")
        with self.assertRaises(ReservationBindingConflict):
            self.commit(lease, reserved, gateway_id="gateway-B")
        with self.assertRaises(ReservationBindingConflict):
            self.release(lease, reserved, gateway_id="gateway-B")
        with self.assertRaises(ReservationBindingConflict):
            self.lookup(reservation_id=reserved.payload["reservation_id"], gateway_id="gateway-B")
        self.assert_ledger_clean(used=0, operations=0, reservations=1)

    def test_repeated_reserve_returns_original_reserved_credential(self):
        lease = self.make_lease("lease-1")
        self.register(lease)
        first = self.reserve(lease, "op-idem")
        second = self.reserve(lease, "op-idem")
        self.assertEqual(first.receipt_digest, second.receipt_digest)
        self.assertEqual(second.payload["reservation_state"], "RESERVED")
        self.assertEqual(len(self.rows("reservations")), 1)
        self.assertEqual(len(self.rows("reservation_receipts")), 1)
        self.assert_ledger_clean(used=0, operations=0, reservations=1)

    def test_same_operation_with_different_binding_conflicts(self):
        lease_a = self.make_lease("lease-A")
        lease_b = self.make_lease("lease-B")
        self.register(lease_a, "gateway-A")
        self.register(lease_b, "gateway-B")
        self.reserve(lease_a, "op-conflict")
        with self.assertRaises(ReservationBindingConflict):
            self.reserve(lease_a, "op-conflict", request_digest=digest({"other": 1}))
        with self.assertRaises(ReservationBindingConflict):
            self.reserve(lease_b, "op-conflict", gateway_id="gateway-B")
        self.assertEqual(len(self.rows("reservations")), 1)

    def test_old_consume_and_reservation_paths_cannot_collide(self):
        lease = self.make_lease("lease-1")
        self.register(lease)
        self.coordinator.consume(
            "gateway-A", lease, self.make_execution(lease, "op-old"),
            operation_id="op-old", request_digest=digest({"op": "op-old"}),
        )
        with self.assertRaises(OperationBindingConflict):
            self.reserve(lease, "op-old")
        reserved = self.reserve(lease, "op-new")
        with self.assertRaises(OperationBindingConflict):
            self.coordinator.consume(
                "gateway-A", lease, self.make_execution(lease, "op-new"),
                operation_id="op-new", request_digest=digest({"op": "op-new"}),
            )
        self.assert_ledger_clean(used=1, operations=1, reservations=1)
        self.assertEqual(reserved.payload["reservation_state"], "RESERVED")

    def test_old_consume_api_still_works_alongside_reservations(self):
        lease = self.make_lease("lease-1")
        self.register(lease)
        reserved = self.reserve(lease, "op-reserved")
        receipt = self.coordinator.consume(
            "gateway-A", lease, self.make_execution(lease, "op-consumed"),
            operation_id="op-consumed", request_digest=digest({"op": "op-consumed"}),
        )
        self.assertTrue(receipt.receipt_digest.startswith("sha256:"))
        self.assert_ledger_clean(used=1, operations=1, reservations=1)
        self.commit(lease, reserved)
        self.assert_ledger_clean(used=2, operations=2, reservations=1)
        self.assertIsNotNone(self.coordinator.lookup_operation("gateway-A", "op-consumed"))

    # --- 6.2/6.3 capacity & concurrency --------------------------------
    def test_global_capacity_counts_active_reservations(self):
        self.restart(global_limit=2, db_name="global-cap.sqlite3")
        lease = self.make_lease("lease-1", quota=10)
        self.register(lease)
        r1 = self.reserve(lease, "op-1")
        r2 = self.reserve(lease, "op-2")
        with self.assertRaises(GlobalBudgetExceeded):
            self.reserve(lease, "op-3")
        self.release(lease, r1)
        r3 = self.reserve(lease, "op-3")
        with self.assertRaises(GlobalBudgetExceeded):
            self.reserve(lease, "op-4")
        self.commit(lease, r2)
        self.commit(lease, r3)
        self.assert_ledger_clean(used=2, operations=2, reservations=3)

    def test_lease_capacity_counts_active_reservations(self):
        lease = self.make_lease("lease-1", quota=2)
        self.register(lease)
        r1 = self.reserve(lease, "op-1")
        self.reserve(lease, "op-2")
        with self.assertRaises(LeaseCapExceeded):
            self.reserve(lease, "op-3")
        self.release(lease, r1)
        self.reserve(lease, "op-3")
        self.assert_ledger_clean(used=0, operations=0, reservations=3)

    def test_allocation_capacity_accounts_reserved_and_committed_amounts(self):
        self.authority = authority_from_mapping(_authority_config(capacity=4))
        self.restart(db_name="alloc-cap.sqlite3")
        lease = self.make_lease("lease-1", quota=10)
        self.register(lease)
        r1 = self.reserve(lease, "op-a1", allocation={
            "resource_root_id": "root-1", "scope_id": "scope-1", "amount": 2,
        })
        r2 = self.reserve(lease, "op-a2", allocation={
            "resource_root_id": "root-1", "scope_id": "scope-1", "amount": 2,
        })
        with self.assertRaises(AllocationCapacityExceeded):
            self.reserve(lease, "op-a3", allocation={
                "resource_root_id": "root-1", "scope_id": "scope-1", "amount": 1,
            })
        result = self.commit(lease, r1)
        self.assertIsNotNone(result.allocation_receipt)
        self.assertEqual(int(self.rows("allocation_scopes")[0]["allocated"]), 2)
        self.release(lease, r2)
        self.assertEqual(int(self.rows("allocation_scopes")[0]["allocated"]), 2)
        r3 = self.reserve(lease, "op-a3", allocation={
            "resource_root_id": "root-1", "scope_id": "scope-1", "amount": 2,
        })
        self.commit(lease, r3)
        self.assertEqual(int(self.rows("allocation_scopes")[0]["allocated"]), 4)
        self.assertEqual(len(self.rows("allocation_intents")), 2)
        self.assert_ledger_clean(used=2, operations=2, reservations=3)

    def test_committed_allocation_binding_matches_intent_and_receipt(self):
        lease = self.make_lease("lease-1")
        self.register(lease)
        reserved = self.reserve(lease, "op-alloc", allocation={
            "resource_root_id": "root-1", "scope_id": "scope-1", "amount": 3,
        })
        self.assert_reservation_receipt(
            reserved, state="RESERVED", amount_or_unit=3, operation_id="op-alloc"
        )
        result = self.commit(lease, reserved)
        self.assert_reservation_receipt(
            result.reservation_receipt, state="CONSUMED", amount_or_unit=3, operation_id="op-alloc"
        )
        intent = self.rows("allocation_intents")[0]
        self.assertEqual(int(intent["amount"]), 3)
        self.assertEqual(intent["scope_id"], "scope-1")
        self.assertEqual(intent["resource_owner_id"], "owner-1")
        self.assertEqual(
            result.allocation_receipt.payload["budget_receipt_digest"],
            result.budget_receipt.receipt_digest,
        )
        self.assert_ledger_clean(used=1, operations=1, reservations=1)

    def test_concurrent_reservations_never_exceed_global_quota(self):
        self.restart(global_limit=3, db_name="global-conc.sqlite3")
        lease = self.make_lease("lease-1", quota=10)
        self.register(lease)

        def attempt(index):
            try:
                self.reserve(lease, f"op-conc-{index}")
                return "reserved"
            except GlobalBudgetExceeded:
                return "rejected"

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(attempt, range(8)))
        self.assertEqual(results.count("reserved"), 3)
        self.assertEqual(results.count("rejected"), 5)
        self.assert_ledger_clean(used=0, operations=0, reservations=3)

    def test_concurrent_requests_for_final_unit_yield_one_reservation(self):
        self.restart(global_limit=1, db_name="final-unit.sqlite3")
        lease = self.make_lease("lease-1", quota=5)
        self.register(lease)

        def attempt(operation_id):
            try:
                self.reserve(lease, operation_id)
                return "reserved"
            except GlobalBudgetExceeded:
                return "rejected"

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(attempt, ["op-final-A", "op-final-B"]))
        self.assertEqual(sorted(results), ["rejected", "reserved"])
        self.assert_ledger_clean(used=0, operations=0, reservations=1)

    def test_concurrent_allocation_reservations_never_exceed_capacity(self):
        self.authority = authority_from_mapping(_authority_config(capacity=4))
        self.restart(db_name="alloc-conc.sqlite3")
        lease = self.make_lease("lease-1", quota=10)
        self.register(lease)

        def attempt(index):
            try:
                self.reserve(lease, f"op-alloc-conc-{index}", allocation={
                    "resource_root_id": "root-1", "scope_id": "scope-1", "amount": 2,
                })
                return "reserved"
            except AllocationCapacityExceeded:
                return "rejected"

        with ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(attempt, range(6)))
        self.assertEqual(results.count("reserved"), 2)
        self.assertEqual(results.count("rejected"), 4)
        self.assertEqual(int(self.rows("allocation_scopes")[0]["allocated"]), 0)
        self.assert_ledger_clean(used=0, operations=0, reservations=2)

    # --- 6.4 signatures & security -------------------------------------
    def test_tampered_reservation_receipt_fields_fail_verification(self):
        lease = self.make_lease("lease-1")
        self.register(lease)
        receipt = self.reserve(lease, "op-tamper")
        key = self.coordinator_private.public_key()
        self.assertTrue(verify_reservation_receipt(receipt, key))
        for name, value in (
            ("operation_id", "op-other"),
            ("reservation_state", "CONSUMED"),
            ("amount_or_quota_unit", 9),
            ("request_digest", digest({"tampered": 1})),
            ("gateway_id", "gateway-B"),
            ("coordinator_key_id", "other-key"),
        ):
            with self.subTest(field=name):
                payload = dict(receipt.payload)
                payload[name] = value
                tampered = ReservationReceipt(payload, receipt.signature_b64)
                self.assertFalse(verify_reservation_receipt(tampered, key))
        self.assertFalse(verify_reservation_receipt(
            ReservationReceipt(dict(receipt.payload), "tampered"), key
        ))
        other_key = Ed25519PrivateKey.generate().public_key()
        self.assertFalse(verify_reservation_receipt(receipt, other_key))

    def test_budget_receipt_cannot_impersonate_reservation_receipt(self):
        lease = self.make_lease("lease-1")
        self.register(lease)
        reserved = self.reserve(lease, "op-cross-type")
        result = self.commit(lease, reserved)
        budget_as_dict = result.budget_receipt.as_dict()
        from online_budget.reservation_receipts import ReservationReceipt as RR
        self.assertFalse(verify_reservation_receipt(
            RR.from_dict(budget_as_dict), self.coordinator_private.public_key()
        ))

    def test_revoked_lease_blocks_new_reservations_but_existing_ones_settle(self):
        lease = self.make_lease("lease-1")
        self.register(lease)
        reserved = self.reserve(lease, "op-before-revoke")
        revocation = issue_revocation(
            self.issuer_private, issuer_id=lease.issuer_id, global_budget_id=self.BUDGET_ID,
            revocation_id="revocation-1", lease_id=lease.lease_id,
            grant_digest=lease.grant_digest, revoked_at=self.now[0],
        )
        self.coordinator.revoke_lease("gateway-A", revocation)
        with self.assertRaises(LeaseInactive):
            self.reserve(lease, "op-after-revoke")
        committed = self.commit(lease, reserved)
        self.assert_reservation_receipt(
            committed.reservation_receipt, state="CONSUMED", operation_id="op-before-revoke"
        )
        lease2 = self.make_lease("lease-2")
        self.register(lease2)
        held = self.reserve(lease2, "op-release-after-revoke")
        revocation2 = issue_revocation(
            self.issuer_private, issuer_id=lease2.issuer_id, global_budget_id=self.BUDGET_ID,
            revocation_id="revocation-2", lease_id=lease2.lease_id,
            grant_digest=lease2.grant_digest, revoked_at=self.now[0],
        )
        self.coordinator.revoke_lease("gateway-A", revocation2)
        released = self.release(lease2, held)
        self.assert_reservation_receipt(
            released, state="RELEASED", operation_id="op-release-after-revoke"
        )
        self.assert_ledger_clean(used=1, operations=1, reservations=2)

    def test_startup_integrity_covers_reservation_ledger(self):
        c = self.make_coordinator(db_name="tamper.sqlite3")
        lease = self.make_lease("lease-tamper")
        c.register_lease("gateway-A", lease)
        c.reserve(
            "gateway-A", lease, self.make_execution(lease, "op-tamper-ledger"),
            operation_id="op-tamper-ledger", request_digest=digest({"op": "op-tamper-ledger"}),
        )
        c.assert_invariants()
        self.execute(
            "UPDATE reservations SET scope_id='scope-x' WHERE operation_id=?",
            ("op-tamper-ledger",), db_path=self.root / "tamper.sqlite3",
        )
        with self.assertRaises(CoordinatorIndeterminate):
            c.assert_invariants()
        self.assertEqual(c.inspect()["health_reason"], "reservation ledger invariant violation")
        with self.assertRaises(CoordinatorIndeterminate):
            self.make_coordinator(db_name="tamper.sqlite3")

    # --- 6.5 crash injection & restart recovery ------------------------
    def test_reserve_rolls_back_when_reservation_write_fails(self):
        lease = self.make_lease("lease-1")
        self.register(lease)
        self.execute(
            "CREATE TRIGGER fail_reservation BEFORE INSERT ON reservations "
            "BEGIN SELECT RAISE(ABORT, 'simulated reservation write failure'); END"
        )
        with self.assertRaises(sqlite3.IntegrityError):
            self.reserve(lease, "op-crash-reserve")
        self.assertEqual(self.rows("reservations"), [])
        self.assertEqual(self.rows("reservation_receipts"), [])
        self.assert_ledger_clean(used=0, operations=0, reservations=0)
        self.execute("DROP TRIGGER fail_reservation")
        self.reserve(lease, "op-crash-reserve")
        self.assert_ledger_clean(used=0, operations=0, reservations=1)

    def test_commit_rolls_back_when_consumption_write_fails(self):
        lease = self.make_lease("lease-1")
        self.register(lease)
        reserved = self.reserve(lease, "op-crash-commit")
        self.execute(
            "CREATE TRIGGER fail_operation BEFORE INSERT ON operations "
            "BEGIN SELECT RAISE(ABORT, 'simulated operation write failure'); END"
        )
        with self.assertRaises(sqlite3.IntegrityError):
            self.commit(lease, reserved)
        self.assertEqual(self.rows("operations"), [])
        self.assertEqual(self.rows("receipts"), [])
        self.assertEqual(self.rows("reservations")[0]["reservation_state"], "RESERVED")
        self.assert_ledger_clean(used=0, operations=0, reservations=1)
        self.execute("DROP TRIGGER fail_operation")
        self.commit(lease, reserved)
        self.assert_ledger_clean(used=1, operations=1, reservations=1)

    def test_release_rolls_back_when_release_receipt_fails(self):
        lease = self.make_lease("lease-1")
        self.register(lease)
        reserved = self.reserve(lease, "op-crash-release")
        self.execute(
            "CREATE TRIGGER fail_release_receipt BEFORE INSERT ON reservation_receipts "
            "WHEN NEW.reservation_state='RELEASED' "
            "BEGIN SELECT RAISE(ABORT, 'simulated release receipt failure'); END"
        )
        with self.assertRaises(sqlite3.IntegrityError):
            self.release(lease, reserved)
        self.assertEqual(self.rows("reservations")[0]["reservation_state"], "RESERVED")
        self.assert_ledger_clean(used=0, operations=0, reservations=1)
        self.execute("DROP TRIGGER fail_release_receipt")
        self.release(lease, reserved)
        self.assertEqual(self.rows("reservations")[0]["reservation_state"], "RELEASED")

    def test_restart_recovers_reserved_state_after_lost_response(self):
        lease = self.make_lease("lease-1")
        self.register(lease)
        original = self.reserve(lease, "op-lost-response")
        recovered = self.restart()
        found = recovered.lookup_reservation("gateway-A", operation_id="op-lost-response")
        self.assertEqual(found["reservation_state"], "RESERVED")
        retried = recovered.reserve(
            "gateway-A", lease, self.make_execution(lease, "op-lost-response"),
            operation_id="op-lost-response", request_digest=digest({"op": "op-lost-response"}),
        )
        self.assertEqual(retried.receipt_digest, original.receipt_digest)
        recovered.assert_invariants()

    def test_restart_after_commit_returns_original_consumption(self):
        lease = self.make_lease("lease-1")
        self.register(lease)
        reserved = self.reserve(lease, "op-commit-lost")
        first = self.commit(lease, reserved)
        recovered = self.restart()
        found = recovered.lookup_reservation("gateway-A", operation_id="op-commit-lost")
        self.assertEqual(found["reservation_state"], "CONSUMED")
        self.assertEqual(
            found["budget_receipt"].receipt_digest, first.budget_receipt.receipt_digest
        )
        replay = recovered.commit_reservation(
            "gateway-A", reserved.payload["reservation_id"], "op-commit-lost"
        )
        self.assertEqual(replay.budget_receipt.receipt_digest, first.budget_receipt.receipt_digest)
        self.assertEqual(
            replay.reservation_receipt.receipt_digest, first.reservation_receipt.receipt_digest
        )
        self.assertEqual(recovered.assert_invariants()["global_used_count"], 1)

    def test_restart_after_release_returns_original_release_digest(self):
        lease = self.make_lease("lease-1")
        self.register(lease)
        reserved = self.reserve(lease, "op-release-lost")
        first = self.release(lease, reserved)
        recovered = self.restart()
        found = recovered.lookup_reservation("gateway-A", operation_id="op-release-lost")
        self.assertEqual(found["reservation_state"], "RELEASED")
        replay = recovered.release_reservation(
            "gateway-A", reserved.payload["reservation_id"], "op-release-lost"
        )
        self.assertEqual(replay.receipt_digest, first.receipt_digest)
        self.assertEqual(recovered.assert_invariants()["global_used_count"], 0)

    def test_two_concurrent_releases_produce_one_release_receipt(self):
        lease = self.make_lease("lease-1")
        self.register(lease)
        reserved = self.reserve(lease, "op-double-release")
        reservation_id = reserved.payload["reservation_id"]

        def attempt(_):
            return self.coordinator.release_reservation(
                "gateway-A", reservation_id, "op-double-release"
            )

        with ThreadPoolExecutor(max_workers=2) as pool:
            receipts = list(pool.map(attempt, range(2)))
        self.assertEqual(receipts[0].receipt_digest, receipts[1].receipt_digest)
        self.assertEqual(self.rows("reservations")[0]["reservation_state"], "RELEASED")
        self.assertEqual(len(self.rows("reservation_receipts")), 2)
        self.assert_ledger_clean(used=0, operations=0, reservations=1)

    # --- HTTP client + adapter wiring ----------------------------------
    def test_http_client_reserve_lookup_commit_and_release(self):
        lease = self.make_lease("lease-1")
        client = self.client()
        client.register_lease(lease)
        execution = self.make_execution(lease, "op-http")
        reserved = client.reserve(
            lease, execution, operation_id="op-http", request_digest=digest({"op": "op-http"})
        )
        self.assert_reservation_receipt(reserved, state="RESERVED", operation_id="op-http")
        found = client.lookup_reservation(operation_id="op-http")
        self.assertEqual(found["reservation_state"], "RESERVED")
        result = client.commit_reservation(
            reserved.payload["reservation_id"], "op-http"
        )
        self.assertTrue(verify_budget_receipt(
            result.budget_receipt, self.coordinator_private.public_key(),
            expected={"operation_id": "op-http", "gateway_id": "gateway-A"},
        ))
        self.assertEqual(result.reservation_receipt.payload["reservation_state"], "CONSUMED")
        self.assert_ledger_clean(used=1, operations=1, reservations=1)
        self.assertIsNone(client.lookup_reservation(operation_id="unknown-op"))

        execution2 = self.make_execution(lease, "op-http-release")
        reserved2 = client.reserve(
            lease, execution2, operation_id="op-http-release",
            request_digest=digest({"op": "op-http-release"}),
        )
        released = client.release_reservation(
            reserved2.payload["reservation_id"], "op-http-release"
        )
        self.assertEqual(released.payload["reservation_state"], "RELEASED")
        self.assert_ledger_clean(used=1, operations=1, reservations=2)

    def test_http_client_allocation_reservation_commit(self):
        lease = self.make_lease("lease-1")
        client = self.client(
            coordinator_key_id="coord-key-1",
            snapshot_id=self.authority.config_snapshot_id,
        )
        client.register_lease(lease)
        execution = self.make_execution(lease, "op-http-alloc")
        reserved = client.reserve(
            lease, execution, operation_id="op-http-alloc",
            request_digest=digest({"op": "op-http-alloc"}),
            resource_root_id="root-1", scope_id="scope-1", amount=2,
        )
        self.assert_reservation_receipt(
            reserved, state="RESERVED", amount_or_unit=2, operation_id="op-http-alloc"
        )
        result = client.commit_reservation(
            reserved.payload["reservation_id"], "op-http-alloc"
        )
        self.assertIsNotNone(result.allocation_receipt)
        self.assertEqual(result.allocation_receipt.payload["amount"], 2)
        self.assertEqual(int(self.rows("allocation_scopes")[0]["allocated"]), 2)
        self.assert_ledger_clean(used=1, operations=1, reservations=1)

    def test_adapter_reserve_commit_release_round_trip(self):
        lease = self.make_lease("lease-1")
        execution = self.make_execution(lease, "op-adapter")
        adapter = OnlineBudgetExecutionAdapter(
            client=self.client("gateway-A"),
            issuer_public_key=self.issuer_private.public_key(),
            global_budget_id=self.BUDGET_ID, global_quota_limit=10,
            coordinator_id=self.COORDINATOR_ID,
            receipt_cache_path=self.root / "gateway-A-cache.sqlite3",
        )
        adapter.bind_lease(execution, lease)
        reserved = adapter.reserve_for_grant(
            execution, operation_id="op-adapter", request_digest=digest({"op": "op-adapter"})
        )
        self.assert_reservation_receipt(reserved, state="RESERVED", operation_id="op-adapter")
        result = adapter.commit_reserved(
            execution, reservation_id=reserved.payload["reservation_id"],
            operation_id="op-adapter",
        )
        self.assertEqual(result.operation_id, "op-adapter")
        self.assertEqual(result.global_sequence, 1)
        self.assertIsNotNone(adapter.coordinator_receipt_for_operation("op-adapter"))
        self.assert_ledger_clean(used=1, operations=1, reservations=1)

        execution2 = self.make_execution(lease, "op-adapter-release")
        adapter.bind_lease(execution2, lease)
        held = adapter.reserve_for_grant(
            execution2, operation_id="op-adapter-release",
            request_digest=digest({"op": "op-adapter-release"}),
        )
        released = adapter.release_reserved(
            execution2, reservation_id=held.payload["reservation_id"],
            operation_id="op-adapter-release",
        )
        self.assertEqual(released.payload["reservation_state"], "RELEASED")
        found = adapter.lookup_reserved(operation_id="op-adapter-release")
        self.assertEqual(found["reservation_state"], "RELEASED")
        self.assert_ledger_clean(used=1, operations=1, reservations=2)

    # --- R1: old APIs must not consume reserved capacity -----------------
    def test_old_consume_cannot_take_last_global_unit_reserved(self):
        self.restart(global_limit=1, db_name="r1-global.sqlite3")
        lease = self.make_lease("lease-1", quota=5)
        self.register(lease)
        self.reserve(lease, "op-held")
        with self.assertRaises(GlobalBudgetExceeded):
            self.coordinator.consume(
                "gateway-A", lease, self.make_execution(lease, "op-old"),
                operation_id="op-old", request_digest=digest({"op": "op-old"}),
            )
        self.assertEqual(self.rows("operations"), [])
        self.assert_ledger_clean(used=0, operations=0, reservations=1)

    def test_old_consume_cannot_take_last_lease_unit_reserved(self):
        lease = self.make_lease("lease-1", quota=1)
        self.register(lease)
        self.reserve(lease, "op-held")
        with self.assertRaises(LeaseCapExceeded):
            self.coordinator.consume(
                "gateway-A", lease, self.make_execution(lease, "op-old"),
                operation_id="op-old", request_digest=digest({"op": "op-old"}),
            )
        self.assertEqual(self.rows("operations"), [])
        self.assert_ledger_clean(used=0, operations=0, reservations=1)

    def test_old_allocation_consume_cannot_take_reserved_capacity(self):
        self.authority = authority_from_mapping(_authority_config(capacity=2))
        self.restart(db_name="r1-alloc.sqlite3")
        lease = self.make_lease("lease-1", quota=10)
        self.register(lease)
        self.reserve(lease, "op-held", allocation={
            "resource_root_id": "root-1", "scope_id": "scope-1", "amount": 2,
        })
        with self.assertRaises(AllocationCapacityExceeded):
            self.coordinator.consume_with_allocation(
                "gateway-A", lease, self.make_execution(lease, "op-old"),
                operation_id="op-old", request_digest=digest({"op": "op-old"}),
                resource_root_id="root-1", scope_id="scope-1", amount=1,
            )
        self.assertEqual(self.rows("operations"), [])
        self.assertEqual(self.rows("allocation_intents"), [])
        self.assert_ledger_clean(used=0, operations=0, reservations=1)

    def test_old_consume_still_uses_unreserved_remaining_capacity(self):
        self.restart(global_limit=3, db_name="r1-remaining.sqlite3")
        lease = self.make_lease("lease-1", quota=3)
        self.register(lease)
        self.reserve(lease, "op-held")
        for index in (1, 2):
            operation_id = f"op-c{index}"
            self.coordinator.consume(
                "gateway-A", lease, self.make_execution(lease, operation_id),
                operation_id=operation_id, request_digest=digest({"op": operation_id}),
            )
        with self.assertRaises(LeaseCapExceeded):
            self.coordinator.consume(
                "gateway-A", lease, self.make_execution(lease, "op-c3"),
                operation_id="op-c3", request_digest=digest({"op": "op-c3"}),
            )
        self.assert_ledger_clean(used=2, operations=2, reservations=1)

    def test_concurrent_old_consume_and_reserve_share_one_capacity_unit(self):
        self.restart(global_limit=1, db_name="r1-conc.sqlite3")
        lease = self.make_lease("lease-1", quota=5)
        self.register(lease)

        def do_reserve():
            try:
                self.reserve(lease, "op-race-reserve")
                return "reserved"
            except GlobalBudgetExceeded:
                return "reserve_rejected"

        def do_consume():
            try:
                self.coordinator.consume(
                    "gateway-A", lease, self.make_execution(lease, "op-race-consume"),
                    operation_id="op-race-consume",
                    request_digest=digest({"op": "op-race-consume"}),
                )
                return "consumed"
            except GlobalBudgetExceeded:
                return "consume_rejected"

        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(do_reserve), pool.submit(do_consume)]
            outcomes = [future.result(timeout=10) for future in futures]
        self.assertIn(sorted(outcomes), [
            ["consume_rejected", "reserved"],
            ["consumed", "reserve_rejected"],
        ])
        state = self.coordinator.assert_invariants()
        self.assertEqual(state["global_used_count"] + state["reservation_count"], 1)
        self.assertEqual(state["operation_count"], state["global_used_count"])

    def test_reserve_after_commit_is_rejected_without_reserved_credential(self):
        lease = self.make_lease("lease-1")
        self.register(lease)
        reserved = self.reserve(lease, "op-terminal-commit")
        self.commit(lease, reserved)
        with self.assertRaises(ReservationStateConflict):
            self.reserve(lease, "op-terminal-commit")
        self.assertEqual(len(self.rows("reservation_receipts")), 2)
        found = self.lookup(operation_id="op-terminal-commit")
        self.assertEqual(found["reservation_state"], "CONSUMED")
        self.assert_ledger_clean(used=1, operations=1, reservations=1)

    def test_reserve_after_release_is_rejected_without_reserved_credential(self):
        lease = self.make_lease("lease-1")
        self.register(lease)
        reserved = self.reserve(lease, "op-terminal-release")
        self.release(lease, reserved)
        with self.assertRaises(ReservationStateConflict):
            self.reserve(lease, "op-terminal-release")
        self.assertEqual(len(self.rows("reservation_receipts")), 2)
        found = self.lookup(operation_id="op-terminal-release")
        self.assertEqual(found["reservation_state"], "RELEASED")
        self.assert_ledger_clean(used=0, operations=0, reservations=1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
