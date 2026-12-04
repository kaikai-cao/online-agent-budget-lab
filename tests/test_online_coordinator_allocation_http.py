from __future__ import annotations

import hashlib
import json
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from online_budget import (
    CoordinatorHTTPServer, OnlineLeaseGrant, ToolPermission, issue_online_lease_grant,
)
from online_budget.allocation_authority import authority_from_mapping
from online_budget.auth import sign_gateway_envelope
from online_budget.canonical import b64encode, canonical_json_bytes, digest
from online_budget.coordinator import OnlineBudgetCoordinator

PATH = "/v1/allocation/consume"


def _authority_config(*, capacity: int):
    return {
        "version": 1,
        "resource_owners": ["owner-1"],
        "resource_roots": [{"resource_root_id": "root-1", "resource_owner_id": "owner-1"}],
        "scopes": [{"scope_id": "scope-1", "resource_root_id": "root-1", "capacity": capacity}],
    }


class AllocationHTTPTests(unittest.TestCase):
    NOW = 1_800_000_000
    CONTEXT_DIGEST = digest({"tenant": "http"})

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="b11-allocation-http-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.issuer = Ed25519PrivateKey.generate()
        self.coordinator_private = Ed25519PrivateKey.generate()
        self.gateway_private = Ed25519PrivateKey.generate()
        self.lease = self.make_lease()

    def make_lease(self):
        return issue_online_lease_grant(
            self.issuer, issuer_id="issuer", grant_id="grant-http-1",
            lease_id="lease-http-1", nonce="nonce-http-1", global_budget_id="budget-http",
            quota_limit=20, issued_at=self.NOW - 10, expires_at=self.NOW + 3600,
            coordinator_audience="coordinator-http", allowed_gateway_ids=("gateway-A",),
            subject_id="agent-http", context_digest=self.CONTEXT_DIGEST,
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
            "parent_authorization_nonce": f"nonce-http-{operation_id}",
            "operation_id": operation_id,
        }
        return {**unsigned, "signature_b64": b64encode(self.issuer.sign(canonical_json_bytes(unsigned)))}

    def make_coordinator(self, authority, *, db_name):
        coordinator = OnlineBudgetCoordinator(
            coordinator_id="coordinator-http",
            global_budget_id="budget-http",
            global_quota_limit=50,
            issuer_public_key=self.issuer.public_key(),
            coordinator_private_key=self.coordinator_private,
            coordinator_key_id="coord-http",
            database_path=self.root / db_name,
            gateways={"gateway-A": self.gateway_private.public_key()},
            allocation_authority=authority,
            clock=lambda: self.NOW,
        )
        coordinator.register_lease("gateway-A", self.lease)
        return coordinator

    def start_server(self, coordinator):
        server = CoordinatorHTTPServer(("127.0.0.1", 0), coordinator)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        self.addCleanup(self.stop_server, server, thread)
        return f"http://127.0.0.1:{server.server_address[1]}"

    def stop_server(self, server, thread):
        if server is not None:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)

    def post(self, base_url, *, operation_id, amount):
        payload = {
            "online_lease_grant": self.lease.as_dict(),
            "execution_grant": self.make_execution(operation_id),
            "operation_id": operation_id,
            "request_digest": digest({"op": operation_id}),
            "resource_root_id": "root-1",
            "scope_id": "scope-1",
            "amount": amount,
        }
        envelope = sign_gateway_envelope("gateway-A", "POST", PATH, payload, self.gateway_private)
        request = Request(
            base_url + PATH,
            data=canonical_json_bytes(envelope),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urlopen(request, timeout=5) as response:
                return response.status, json.loads(response.read().decode("utf-8"))
        except HTTPError as exc:
            raw = exc.read()
            try:
                return exc.code, json.loads(raw.decode("utf-8"))
            finally:
                exc.close()

    def rows(self, coordinator, table):
        con = sqlite3.connect(coordinator.database_path)
        try:
            con.row_factory = sqlite3.Row
            return [dict(row) for row in con.execute(f"SELECT * FROM {table}").fetchall()]
        finally:
            con.close()

    def test_http_success_returns_200_and_persists_allocation_intent(self):
        authority = authority_from_mapping(_authority_config(capacity=10))
        coordinator = self.make_coordinator(authority, db_name="success.sqlite3")
        base_url = self.start_server(coordinator)

        status, body = self.post(base_url, operation_id="http-op-success", amount=4)

        self.assertEqual(status, 200)
        self.assertTrue(body["ok"])
        self.assertEqual(
            body["result"]["budget_receipt"]["payload"]["operation_id"], "http-op-success"
        )
        self.assertEqual(
            body["result"]["allocation_receipt"]["payload"]["operation_id"], "http-op-success"
        )
        intents = self.rows(coordinator, "allocation_intents")
        self.assertEqual(len(intents), 1)
        self.assertEqual(intents[0]["operation_id"], "http-op-success")
        self.assertEqual(intents[0]["amount"], 4)
        self.assertEqual(intents[0]["scope_id"], "scope-1")
        self.assertEqual(intents[0]["resource_root_id"], "root-1")
        self.assertEqual(intents[0]["config_snapshot_id"], authority.config_snapshot_id)
        self.assertEqual(int(self.rows(coordinator, "allocation_scopes")[0]["allocated"]), 4)
        self.assertEqual(len(self.rows(coordinator, "operations")), 1)
        self.assertEqual(len(self.rows(coordinator, "receipts")), 1)

    def test_http_over_capacity_returns_409_without_persisting_intent(self):
        authority = authority_from_mapping(_authority_config(capacity=1))
        coordinator = self.make_coordinator(authority, db_name="capacity.sqlite3")
        base_url = self.start_server(coordinator)

        status, body = self.post(base_url, operation_id="http-op-capacity", amount=2)

        self.assertEqual(status, 409)
        self.assertFalse(body["ok"])
        self.assertEqual(body["error"]["code"], "ALLOCATION_CAPACITY_EXHAUSTED")
        self.assertEqual(self.rows(coordinator, "allocation_intents"), [])
        self.assertEqual(int(self.rows(coordinator, "allocation_scopes")[0]["allocated"]), 0)
        self.assertEqual(self.rows(coordinator, "operations"), [])
        self.assertEqual(self.rows(coordinator, "receipts"), [])
        self.assertEqual(coordinator.inspect()["global_used_count"], 0)

    def test_http_without_authority_returns_503_without_persisting_intent(self):
        coordinator = self.make_coordinator(None, db_name="no-authority.sqlite3")
        base_url = self.start_server(coordinator)

        status, body = self.post(base_url, operation_id="http-op-no-authority", amount=1)

        self.assertEqual(status, 503)
        self.assertFalse(body["ok"])
        self.assertEqual(body["error"]["code"], "ALLOCATION_AUTHORITY_UNAVAILABLE")
        self.assertEqual(self.rows(coordinator, "allocation_intents"), [])
        self.assertEqual(self.rows(coordinator, "operations"), [])
        self.assertEqual(self.rows(coordinator, "receipts"), [])


if __name__ == "__main__":
    unittest.main()
