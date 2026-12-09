#!/usr/bin/env python3
"""PAPER-PC-1A-T4a-R1: read-only budget lookup independence.

These tests prove that the two Web restart-recovery paths can still read a
historical Coordinator BudgetReceipt after the Parent Key has expired or been
revoked, while every new execution authorization still runs the complete T4a
ParentDelegation preflight.

The Coordinator, its HTTP transport, the Gateway/Coordinator signing keys and
``OnlineBudgetClient.lookup_operation`` verification are real. Only the proof
runner is a counting fake, because this task must prove that no Proof CLI is
ever reached when the Parent Key is no longer valid. Receipts are never
hand-written: every ``FOUND`` lookup is backed by a real Coordinator consume.
"""
from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
import sys
import tempfile
import threading
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
for entry in (ROOT, ROOT / "src"):
    if str(entry) not in sys.path:
        sys.path.insert(0, str(entry))

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from online_budget.client import OnlineBudgetClient  # noqa: E402
from online_budget.coordinator import OnlineBudgetCoordinator  # noqa: E402
from online_budget.executor import LocalToolRegistry  # noqa: E402
from online_budget.grants import ToolPermission, issue_online_lease_grant  # noqa: E402
from online_budget.http_api import CoordinatorHTTPServer  # noqa: E402
from online_budget.parent_delegation import (  # noqa: E402
    ParentDelegation,
    Scope,
    decode_parent_delegation_wire,
    encode_parent_delegation_wire,
    encode_signed_message,
    parent_delegation_digest,
)
from online_budget.parent_delegation_runtime import (  # noqa: E402
    ENV_PARENT_DELEGATION_CONFIG,
    load_parent_delegation_trust_config,
)
from online_budget.parent_registry import (  # noqa: E402
    AgentRecord,
    KeyRecord,
    ParentKeyRegistry,
    encode_registry_signed_bytes,
    encode_registry_wire,
)
from online_budget.runtime_commitments import terminal_exec_agent_commit  # noqa: E402
from online_budget.tool_binding import arguments_digest  # noqa: E402
from web.runtime_execution import (  # noqa: E402
    RuntimeExecutionService,
    RuntimeProfile,
    authorization_payload_digest,
)
from web.server import GatewayConfig, WebGateway, WebGatewayServer  # noqa: E402

NOW = 1_800_000_000
TRUSTED_ROOT_ID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
TRUSTED_VK_SET_ID = "vk-main-rauth17-v1"
SUBJECT_ID = "agent-t4a-r1"
RESOURCE_ID = "resource-t4a-r1"
ARGUMENTS = {"invoice_id": "INV-T4A-R1"}
PROOF_BUNDLE = {"bundle": "t4a-r1-stub"}
REQUESTED_COST = 1

SCOPE_ID = "scope-t4a-r1"
GATEWAY_ID = "gateway-t4a-r1"
COORDINATOR_ID = "coordinator-t4a-r1"
COORDINATOR_KEY_ID = "coordinator-key-t4a-r1"
GLOBAL_BUDGET_ID = "budget-t4a-r1"
TOKEN = "t4ar1-" + uuid.uuid4().hex

PARENT_AGENT_ID = "55555555-5555-4555-8555-555555555555"
PARENT_SUBJECT = "agent-3"
DELEGATION_AUTHORITY_ID = "delegation-authority-t4a-r1"


def _hex_private(key) -> str:
    raw = key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return raw.hex()


def _hex_public(key) -> str:
    raw = key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return raw.hex()


class _CountingVerifier:
    """Counting proof runner fake: the recovery path must never reach it."""

    def __init__(self) -> None:
        self.calls = 0

    def verify(self, payload, request_id):
        self.calls += 1
        raise AssertionError("the Proof CLI must not be invoked on a recovery path")


class _Fixture:
    """One real Coordinator + real Web store + real Runtime execution service."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True)
        self.authority_key = Ed25519PrivateKey.generate()
        self.parent_key = Ed25519PrivateKey.generate()
        self.issuer = Ed25519PrivateKey.generate()
        self.coordinator_key = Ed25519PrivateKey.generate()
        self.gateway_key = Ed25519PrivateKey.generate()
        self.agent_id = str(uuid.uuid4())
        self.parent_commit = terminal_exec_agent_commit(PARENT_SUBJECT)
        self.child_commit = terminal_exec_agent_commit(SUBJECT_ID)
        self.registry_path = self.root / "registry.bin"
        self.state_dir = self.root / "registry-state"
        self.config_path = self.root / "parent-delegation.json"
        self._threads: list[threading.Thread] = []
        self._servers: list[Any] = []
        self.dispatch_calls: list[str] = []
        self.verifier = _CountingVerifier()
        self._lease_registered = False

        self.write_registry(revision=7)
        self._write_trust_config()

        self.coordinator = OnlineBudgetCoordinator(
            coordinator_id=COORDINATOR_ID,
            global_budget_id=GLOBAL_BUDGET_ID,
            global_quota_limit=20,
            issuer_public_key=self.issuer.public_key(),
            coordinator_private_key=self.coordinator_key,
            coordinator_key_id=COORDINATOR_KEY_ID,
            database_path=self.root / "coordinator.sqlite3",
            gateways={GATEWAY_ID: self.gateway_key.public_key()},
            clock=lambda: NOW,
        )
        coordinator_server = CoordinatorHTTPServer(("127.0.0.1", 0), self.coordinator)
        self._start(coordinator_server)
        base_url = f"http://127.0.0.1:{coordinator_server.server_address[1]}"

        self.lease = issue_online_lease_grant(
            self.issuer,
            issuer_id="issuer-t4a-r1",
            grant_id="grant-t4a-r1",
            lease_id="lease-t4a-r1",
            nonce="nonce-t4a-r1",
            global_budget_id=GLOBAL_BUDGET_ID,
            quota_limit=5,
            issued_at=0,
            expires_at=4_102_444_800,
            coordinator_audience=COORDINATOR_ID,
            allowed_gateway_ids=(GATEWAY_ID,),
            subject_id=SUBJECT_ID,
            context_digest="sha256:" + hashlib.sha256(b"ctx-t4a-r1").hexdigest(),
            allowed_tools=(
                ToolPermission(
                    "invoice_review", LocalToolRegistry().schema_hash("invoice_review")
                ),
            ),
        )
        self.profile = RuntimeProfile.from_dict(
            {
                "agent_id": self.agent_id,
                "subject_id": SUBJECT_ID,
                "executor_id": "executor-t4a-r1",
                "root_id": TRUSTED_ROOT_ID,
                "scope_id": SCOPE_ID,
                "resource_id": RESOURCE_ID,
                "vk_set_id": TRUSTED_VK_SET_ID,
                "requested_cost": REQUESTED_COST,
                "allowed_tools": ["invoice_review"],
                "coordinator_url": base_url,
                "coordinator_id": COORDINATOR_ID,
                "coordinator_key_id": COORDINATOR_KEY_ID,
                "global_budget_id": GLOBAL_BUDGET_ID,
                "gateway_id": GATEWAY_ID,
                "gateway_private_key_hex": _hex_private(self.gateway_key),
                "coordinator_public_key_hex": _hex_public(
                    self.coordinator_key.public_key()
                ),
                "issuer_public_key_hex": _hex_public(self.issuer.public_key()),
                "issuer_private_key_hex": _hex_private(self.issuer),
                "executor_private_key_hex": _hex_private(Ed25519PrivateKey.generate()),
                "lease_grant": self.lease.as_dict(),
                "execution_grant": {
                    "issuer_id": "issuer-t4a-r1",
                    "grant_id": "grant-t4a-r1",
                    "context_digest": self.lease.context_digest,
                    "issued_at": 0,
                    "expires_at": 4_102_444_800,
                    "quota_limit": 5,
                    "nonce": self.lease.nonce,
                    "parent_authorization_digest": hashlib.sha256(
                        b"parent-t4a-r1"
                    ).hexdigest(),
                    "parent_authorization_nonce": "parent-nonce-t4a-r1",
                },
                "database_dir": str(self.root / "runtime"),
            },
            base_dir=self.root,
        )
        self.trust = load_parent_delegation_trust_config(
            {ENV_PARENT_DELEGATION_CONFIG: str(self.config_path)}, self.root
        )
        assert self.trust is not None
        self.service = RuntimeExecutionService(
            profiles={self.agent_id: self.profile},
            verifier=self.verifier,
            parent_delegation_trust=self.trust,
            clock=lambda: NOW,
        )
        original_dispatch = self.service.registry.dispatch

        def counting_dispatch(name: str, arguments) -> Any:
            self.dispatch_calls.append(name)
            return original_dispatch(name, arguments)

        self.service.registry.dispatch = counting_dispatch
        self.gateway = WebGateway(
            GatewayConfig(
                token=TOKEN,
                actor_id="actor-t4a-r1",
                db_path=self.root / "gateway.sqlite3",
                app_dir=ROOT / "web" / "app",
                runtime_service=self.service,
            )
        )
        self.store = self.gateway.store
        self.web: WebGatewayServer | None = None
        self._seed_agent()
        self.delegation = self._build_delegation()
        self._seed_credential()

    # ---------- lifecycle ----------

    def _start(self, server) -> threading.Thread:
        thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        thread.start()
        self._servers.append(server)
        self._threads.append(thread)
        return thread

    def close(self) -> None:
        if self.web is not None:
            self.web.shutdown()
            self.web.server_close()
            self.web = None
        for server in self._servers:
            server.shutdown()
            server.server_close()
        for thread in self._threads:
            thread.join(timeout=5)

    # ---------- registry / trust ----------

    def write_registry(
        self, *, revision: int, revoked_at: int | None = None,
        not_after: int = NOW + 100_000,
    ) -> None:
        registry = ParentKeyRegistry(
            revision=revision,
            authority_key_id=DELEGATION_AUTHORITY_ID,
            issued_at=NOW - 10,
            valid_until=NOW + 1_000,
            agents=tuple(
                sorted(
                    (
                        AgentRecord(PARENT_AGENT_ID, PARENT_SUBJECT, self.parent_commit),
                        AgentRecord(self.agent_id, SUBJECT_ID, self.child_commit),
                    ),
                    key=lambda record: record.agent_id.encode("utf-8"),
                )
            ),
            keys=(
                KeyRecord(
                    PARENT_AGENT_ID,
                    "primary",
                    self.parent_key.public_key().public_bytes_raw(),
                    NOW - 1_000,
                    not_after,
                    revoked_at,
                ),
            ),
            revocations=(),
        )
        self.registry_path.write_bytes(
            encode_registry_wire(
                registry,
                self.authority_key.sign(encode_registry_signed_bytes(registry)),
            )
        )

    def _write_trust_config(self) -> None:
        self.config_path.write_text(
            json.dumps(
                {
                    "registry_wire_path": self.registry_path.name,
                    "state_dir": self.state_dir.name,
                    "authority_key_pins": [
                        {
                            "key_id": DELEGATION_AUTHORITY_ID,
                            "public_key_hex": self.authority_key.public_key()
                            .public_bytes_raw()
                            .hex(),
                            "not_after": None,
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )

    def revoke_parent_key(self) -> None:
        self.write_registry(revision=8, revoked_at=NOW - 1)

    def expire_parent_key(self) -> None:
        self.write_registry(revision=8, not_after=NOW - 1)

    # ---------- store seeding ----------

    def _seed_agent(self) -> None:
        with self.store.connection(immediate=True) as connection:
            self.store.insert_agent(
                connection,
                {
                    "id": self.agent_id,
                    "name": SUBJECT_ID,
                    "owner_id": PARENT_AGENT_ID,
                    "public_key_ref": "pk-t4a-r1",
                    "agent_commitment": self.child_commit.hex(),
                    "status": "ACTIVE",
                    "created_at": "2026-01-01T00:00:00Z",
                    "updated_at": "2026-01-01T00:00:00Z",
                },
            )

    def _build_delegation(self) -> dict[str, Any]:
        delegation_id = str(uuid.uuid4())
        envelope = ParentDelegation(
            delegation_id=delegation_id,
            delegation_serial=uuid.uuid4().hex,
            parent_agent_id=PARENT_AGENT_ID,
            parent_agent_commitment=self.parent_commit.hex(),
            parent_key_id="primary",
            child_agent_id=self.agent_id,
            child_agent_commitment=self.child_commit.hex(),
            child_terminal_credential_commitment="02" + "00" * 31,
            root_id=TRUSTED_ROOT_ID,
            root_authorization_commit="03" + "00" * 31,
            scope=Scope(
                op=("invoice_review",),
                target=("invoice",),
                resource=(RESOURCE_ID,),
                role=None,
            ),
            tool_name="invoice_review",
            tool_schema_hash=LocalToolRegistry().schema_hash("invoice_review"),
            policy_version=1,
            path_depth=1,
            max_depth=1,
            remaining_depth=0,
            cost_cap=REQUESTED_COST,
            issued_at=NOW - 10,
            not_before=NOW - 100,
            expires_at=NOW + 1_000,
            credential_nonce=uuid.uuid4().hex,
        )
        wire = encode_parent_delegation_wire(
            envelope, self.parent_key.sign(encode_signed_message(envelope))
        )
        decoded = decode_parent_delegation_wire(wire)
        return {
            "delegation_id": delegation_id,
            "wire": wire,
            "wire_b64": base64.b64encode(wire).decode("ascii"),
            "digest": parent_delegation_digest(decoded.signed_message),
            "commitment": envelope.child_terminal_credential_commitment,
        }

    def _seed_credential(self) -> None:
        envelope = decode_parent_delegation_wire(self.delegation["wire"]).envelope
        with self.store.connection(immediate=True) as connection:
            self.store.insert_delegation_credential(
                connection,
                record={
                    "delegation_id": self.delegation["delegation_id"],
                    "delegation_serial": envelope.delegation_serial,
                    "credential_wire": self.delegation["wire"],
                    "parent_delegation_digest": self.delegation["digest"],
                    "child_terminal_credential_commitment": self.delegation["commitment"],
                },
            )

    def create_task(self, *, delegated: bool = True, task_id: str | None = None) -> str:
        task_id = task_id or str(uuid.uuid4())
        digest = arguments_digest(ARGUMENTS)
        record = {
            "id": task_id,
            "parent_task_id": None,
            "subtask_index": None,
            "root_task_commitment": "aa" * 32,
            "subtask_commitment": None,
            "assignment_commitment": None,
            "task_commitment": "bb" * 32,
            "assigned_agent_id": self.agent_id,
            "op": "invoice_review",
            "target": "invoice",
            "resource": RESOURCE_ID,
            "role": None,
            "requested_cost": REQUESTED_COST,
            "arguments_digest": digest[7:] if digest.startswith("sha256:") else digest,
            "status": "ASSIGNED",
            "created_at": "2026-01-01T00:00:00Z",
            "delegation_id": self.delegation["delegation_id"] if delegated else None,
        }
        with self.store.connection(immediate=True) as connection:
            self.store.insert_task(connection, record)
        return task_id

    def credential_digest(self, task_id: str) -> str | None:
        with self.store.connection() as connection:
            task = self.store.get_task(connection, task_id)
            assert task is not None
            if not task.get("delegation_id"):
                return None
            credential = self.store.get_delegation_credential(
                connection, task["delegation_id"]
            )
            return None if credential is None else credential["parent_delegation_digest"]

    def seed_attempt(
        self, task_id: str, *, state: str = "BUDGET_SUBMITTING",
        budget: str = "INTENT_RECORDED", dispatch: str = "NOT_ATTEMPTED",
        version: int = 2,
    ) -> str:
        with self.store.connection() as connection:
            task = self.store.get_task(connection, task_id)
            assert task is not None
        payload_digest = authorization_payload_digest(
            task=task,
            arguments=ARGUMENTS,
            proof_bundle=PROOF_BUNDLE,
            delegation_id=task.get("delegation_id"),
            credential_digest=self.credential_digest(task_id),
        )
        authorization_id = str(uuid.uuid4())
        with self.store.connection(immediate=True) as connection:
            self.store.insert_authorization_attempt(
                connection,
                record={
                    "task_id": task_id,
                    "authorization_id": authorization_id,
                    "operation_id": task_id,
                    "payload_digest": payload_digest,
                    "attempt_no": 1,
                    "state": state,
                    "state_version": version,
                    "budget_effect_status": budget,
                    "dispatch_effect_status": dispatch,
                    "response_json": None,
                    "last_error_code": None,
                    "created_at": "2026-01-01T00:00:00Z",
                    "updated_at": "2026-01-01T00:00:00Z",
                },
            )
        return authorization_id

    # ---------- real Coordinator effects ----------

    def consume_once(self, task_id: str) -> None:
        client: OnlineBudgetClient = self.service._components(self.profile)[0]
        if not self._lease_registered:
            client.register_lease(self.lease)
            self._lease_registered = True
        grant = self.profile.execution_grant(task_id, registry=self.service.registry)
        client.consume(
            self.lease,
            grant,
            operation_id=task_id,
            request_digest=arguments_digest(ARGUMENTS),
        )

    def budget_used(self) -> int:
        connection = sqlite3.connect(str(self.root / "coordinator.sqlite3"))
        try:
            row = connection.execute(
                "SELECT global_used_count FROM budget_meta"
            ).fetchone()
        finally:
            connection.close()
        return int(row[0])

    # ---------- recovery / HTTP ----------

    def restart(self, *, serve: bool = True) -> WebGatewayServer:
        self.gateway = WebGateway(
            GatewayConfig(
                token=TOKEN,
                actor_id="actor-t4a-r1",
                db_path=self.root / "gateway.sqlite3",
                app_dir=ROOT / "web" / "app",
                runtime_service=self.service,
            )
        )
        self.store = self.gateway.store
        self.web = WebGatewayServer(("127.0.0.1", 0), self.gateway)
        if serve:
            self._start(self.web)
        else:
            self.web.server_close()
            self.web = None
        return self.web

    def recover(self) -> dict[str, int]:
        return self.gateway.recover_pending_authorizations()

    def attempt(self, task_id: str) -> dict[str, Any]:
        with self.store.connection() as connection:
            loaded = self.store.get_authorization_attempt(connection, task_id)
        assert loaded is not None
        return loaded

    def evidence(self, authorization_id: str) -> list[dict[str, Any]]:
        with self.store.connection() as connection:
            return list(
                self.store.list_effect_evidence(connection, authorization_id)
            )

    def authorize(self, task_id: str) -> tuple[int, dict[str, Any]]:
        assert self.web is not None
        host, port = self.web.server_address[:2]
        body = json.dumps(
            {"arguments": ARGUMENTS, "proof_bundle": PROOF_BUNDLE}
        ).encode("utf-8")
        connection = HTTPConnection(host, port, timeout=30)
        connection.request(
            "POST",
            f"/tasks/{task_id}/authorize",
            body=body,
            headers={
                "Authorization": f"Bearer {TOKEN}",
                "Content-Type": "application/json",
                "Idempotency-Key": str(uuid.uuid4()),
            },
        )
        response = connection.getresponse()
        raw = response.read()
        status = response.status
        connection.close()
        return status, json.loads(raw.decode("utf-8"))


class ReadOnlyBudgetLookupRecoveryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="t4a-r1-recovery-")
        self.addCleanup(self.tmp.cleanup)
        self.fixtures: list[_Fixture] = []
        self.fx = self._fixture("scenario")

    def _fixture(self, name: str) -> _Fixture:
        fixture = _Fixture(Path(self.tmp.name) / name)
        self.fixtures.append(fixture)
        return fixture

    def tearDown(self) -> None:
        for fixture in reversed(self.fixtures):
            fixture.close()

    # ---------- C1 ----------

    def test_c1_key_revoked_recovery_uses_read_only_lookup(self) -> None:
        fx = self.fx
        task_id = fx.create_task()
        fx.consume_once(task_id)
        self.assertEqual(fx.budget_used(), 1)
        authorization_id = fx.seed_attempt(task_id)

        # Parent Key revoked AFTER the real consume, with a validly signed,
        # newer-revision, fresh Registry.
        fx.revoke_parent_key()

        fx.restart()
        loaded = fx.attempt(task_id)
        self.assertEqual(loaded["state"], "BUDGET_CONSUMED")
        self.assertEqual(loaded["budget_effect_status"], "CONFIRMED_APPLIED")
        records = fx.evidence(authorization_id)
        lookups = [
            record for record in records
            if record["evidence_kind"] == "LOOKUP_RECEIPT"
        ]
        self.assertEqual(len(lookups), 1)
        self.assertEqual(lookups[0]["verification_status"], "VERIFIED")
        payload = json.loads(lookups[0]["evidence_payload"])
        self.assertTrue(payload["found"])
        self.assertEqual(payload["verification_result"], "VERIFIED")
        self.assertTrue(payload["budget_receipt_digest"])
        # No second consume, no dispatch, no Proof CLI.
        self.assertEqual(fx.budget_used(), 1)
        self.assertEqual(fx.dispatch_calls, [])
        self.assertEqual(fx.verifier.calls, 0)

        # Re-submitting the original authorization must still run the full
        # T4a preflight and be rejected by the revoked Parent Key.
        status, body = fx.authorize(task_id)
        self.assertEqual(status, 403, body)
        self.assertEqual(body["error"]["code"], "EXECUTION_DENIED")
        self.assertIn("PARENT_KEY_REVOKED", body["error"]["message"])
        self.assertEqual(fx.budget_used(), 1)
        self.assertEqual(fx.dispatch_calls, [])
        self.assertEqual(fx.verifier.calls, 0)

    # ---------- C2 ----------

    def test_c2_key_expired_recovery_uses_read_only_lookup(self) -> None:
        fx = self.fx
        task_id = fx.create_task()
        fx.consume_once(task_id)
        self.assertEqual(fx.budget_used(), 1)
        authorization_id = fx.seed_attempt(task_id)

        fx.expire_parent_key()

        fx.restart()
        loaded = fx.attempt(task_id)
        self.assertEqual(loaded["state"], "BUDGET_CONSUMED")
        self.assertEqual(loaded["budget_effect_status"], "CONFIRMED_APPLIED")
        self.assertTrue(
            any(
                record["evidence_kind"] == "LOOKUP_RECEIPT"
                and record["verification_status"] == "VERIFIED"
                for record in fx.evidence(authorization_id)
            )
        )
        self.assertEqual(fx.budget_used(), 1)
        self.assertEqual(fx.dispatch_calls, [])
        self.assertEqual(fx.verifier.calls, 0)

        status, body = fx.authorize(task_id)
        self.assertEqual(status, 403, body)
        self.assertEqual(body["error"]["code"], "EXECUTION_DENIED")
        self.assertIn("PARENT_KEY_EXPIRED", body["error"]["message"])
        self.assertEqual(fx.budget_used(), 1)
        self.assertEqual(fx.dispatch_calls, [])
        self.assertEqual(fx.verifier.calls, 0)

    # ---------- C3 ----------

    def test_c3_historical_effect_is_independent_of_current_authority(self) -> None:
        for variant in ("revoked", "expired"):
            with self.subTest(variant=variant):
                fx = self._fixture(f"c3-{variant}")
                task_id = fx.create_task()
                fx.consume_once(task_id)
                authorization_id = fx.seed_attempt(task_id)
                if variant == "revoked":
                    fx.revoke_parent_key()
                    expected = "PARENT_KEY_REVOKED"
                else:
                    fx.expire_parent_key()
                    expected = "PARENT_KEY_EXPIRED"

                fx.restart()
                loaded = fx.attempt(task_id)
                # The historical effect is still observable...
                self.assertEqual(loaded["state"], "BUDGET_CONSUMED")
                self.assertEqual(loaded["budget_effect_status"], "CONFIRMED_APPLIED")
                self.assertTrue(
                    any(
                        record["evidence_kind"] == "LOOKUP_RECEIPT"
                        for record in fx.evidence(authorization_id)
                    )
                )
                # ...but current authority is still checked for a new execution.
                status, body = fx.authorize(task_id)
                self.assertEqual(status, 403, body)
                self.assertIn(expected, body["error"]["message"])
                self.assertEqual(fx.budget_used(), 1)
                self.assertEqual(fx.dispatch_calls, [])

    # ---------- C4 ----------

    def test_c4_failed_terminal_inspection_is_read_only(self) -> None:
        fx = self.fx
        task_id = fx.create_task()
        fx.consume_once(task_id)
        authorization_id = fx.seed_attempt(
            task_id, state="FAILED_TERMINAL", version=3
        )
        fx.revoke_parent_key()

        fx.restart(serve=False)
        loaded = fx.attempt(task_id)
        self.assertEqual(loaded["state"], "FAILED_TERMINAL")
        self.assertEqual(loaded["state_version"], 3)
        self.assertEqual(loaded["budget_effect_status"], "INTENT_RECORDED")
        records = fx.evidence(authorization_id)
        diagnostic = [
            record for record in records
            if record["evidence_kind"] == "DIAGNOSTIC"
            and json.loads(record["evidence_payload"]).get("event")
            == "FAILED_TERMINAL_LOOKUP_INSPECTION"
        ]
        self.assertEqual(len(diagnostic), 1)
        payload = json.loads(diagnostic[0]["evidence_payload"])
        self.assertTrue(payload["lookup_found"])
        self.assertTrue(payload["conflict"])
        self.assertEqual(diagnostic[0]["verification_status"], "NOT_VERIFIED")
        self.assertEqual(fx.budget_used(), 1)
        self.assertEqual(fx.dispatch_calls, [])
        self.assertEqual(fx.verifier.calls, 0)

    # ---------- C5 ----------

    def test_c5_fresh_authorization_still_requires_full_preflight(self) -> None:
        fx = self.fx
        task_id = fx.create_task()
        fx.revoke_parent_key()
        fx.restart()

        status, body = fx.authorize(task_id)
        self.assertEqual(status, 403, body)
        self.assertEqual(body["error"]["code"], "EXECUTION_DENIED")
        self.assertIn("PARENT_KEY_REVOKED", body["error"]["message"])
        loaded = fx.attempt(task_id)
        self.assertNotIn(loaded["state"], ("COMPLETED", "DISPATCHED", "BUDGET_CONSUMED"))
        self.assertEqual(fx.budget_used(), 0)
        self.assertEqual(fx.dispatch_calls, [])
        self.assertEqual(fx.verifier.calls, 0)

    # ---------- C6 ----------

    def test_c6_lookup_not_found_does_not_infer_no_effect(self) -> None:
        fx = self.fx
        task_id = fx.create_task()
        authorization_id = fx.seed_attempt(task_id)

        fx.recover()

        loaded = fx.attempt(task_id)
        self.assertEqual(loaded["state"], "UNKNOWN")
        self.assertEqual(loaded["budget_effect_status"], "UNKNOWN")
        self.assertNotEqual(loaded["budget_effect_status"], "CONFIRMED_NOT_APPLIED")
        records = fx.evidence(authorization_id)
        self.assertTrue(
            any(record["evidence_kind"] == "LOOKUP_NOT_FOUND" for record in records)
        )
        self.assertEqual(fx.budget_used(), 0)
        self.assertEqual(fx.dispatch_calls, [])
        self.assertEqual(fx.verifier.calls, 0)

    # ---------- C7 ----------

    def test_c7_operation_id_mismatch_is_rejected(self) -> None:
        fx = self.fx
        task_id = fx.create_task()
        other_task_id = fx.create_task()
        fx.consume_once(other_task_id)
        authorization_id = fx.seed_attempt(task_id)

        client: OnlineBudgetClient = fx.service._components(fx.profile)[0]
        foreign_receipt = client.lookup_operation(other_task_id)
        self.assertIsNotNone(foreign_receipt)
        original_lookup = client.lookup_operation

        def returning_other_operation(operation_id: str):
            return foreign_receipt

        client.lookup_operation = returning_other_operation
        try:
            fx.recover()
        finally:
            client.lookup_operation = original_lookup

        loaded = fx.attempt(task_id)
        self.assertEqual(loaded["state"], "UNKNOWN")
        self.assertEqual(loaded["budget_effect_status"], "UNKNOWN")
        records = fx.evidence(authorization_id)
        mismatch = [
            record for record in records
            if json.loads(record["evidence_payload"]).get("error")
            == "LOOKUP_OPERATION_BINDING_MISMATCH"
        ]
        self.assertEqual(len(mismatch), 1)
        self.assertEqual(mismatch[0]["verification_status"], "UNVERIFIABLE")
        self.assertEqual(fx.budget_used(), 1)
        self.assertEqual(fx.dispatch_calls, [])
        self.assertEqual(fx.verifier.calls, 0)

    # ---------- C8 ----------

    def test_c8_non_delegated_task_recovery_still_works(self) -> None:
        fx = self.fx
        task_id = fx.create_task(delegated=False)
        fx.consume_once(task_id)
        authorization_id = fx.seed_attempt(task_id)

        fx.recover()

        loaded = fx.attempt(task_id)
        self.assertEqual(loaded["state"], "BUDGET_CONSUMED")
        self.assertEqual(loaded["budget_effect_status"], "CONFIRMED_APPLIED")
        self.assertTrue(
            any(
                record["evidence_kind"] == "LOOKUP_RECEIPT"
                for record in fx.evidence(authorization_id)
            )
        )
        self.assertEqual(fx.budget_used(), 1)
        self.assertEqual(fx.dispatch_calls, [])

    # ---------- C9 ----------

    def test_c9_recovery_api_has_no_execution_side_effects(self) -> None:
        fx = self.fx
        task_id = fx.create_task()
        fx.consume_once(task_id)
        fx.seed_attempt(task_id)

        import web.runtime_execution as runtime_execution

        counts = {"prepare_task": 0, "verify": 0, "bind": 0, "lookup": 0}
        original_prepare = fx.service.prepare_task

        def spy_prepare(**kwargs):
            counts["prepare_task"] += 1
            return original_prepare(**kwargs)

        original_bind = fx.service.bind_lease

        def spy_bind(prepared):
            counts["bind"] += 1
            return original_bind(prepared)

        original_verify = runtime_execution.verify_parent_delegation_runtime

        def spy_verify(**kwargs):
            counts["verify"] += 1
            return original_verify(**kwargs)

        client: OnlineBudgetClient = fx.service._components(fx.profile)[0]
        original_lookup = client.lookup_operation

        def spy_lookup(operation_id: str):
            counts["lookup"] += 1
            return original_lookup(operation_id)

        fx.service.prepare_task = spy_prepare
        fx.service.bind_lease = spy_bind
        runtime_execution.verify_parent_delegation_runtime = spy_verify
        client.lookup_operation = spy_lookup
        try:
            fx.recover()
        finally:
            client.lookup_operation = original_lookup
            runtime_execution.verify_parent_delegation_runtime = original_verify
            fx.service.bind_lease = original_bind
            fx.service.prepare_task = original_prepare

        self.assertEqual(counts["prepare_task"], 0)
        self.assertEqual(counts["verify"], 0)
        self.assertEqual(counts["bind"], 0)
        self.assertGreaterEqual(counts["lookup"], 1)
        self.assertEqual(fx.budget_used(), 1)
        self.assertEqual(fx.dispatch_calls, [])
        self.assertEqual(fx.verifier.calls, 0)
        self.assertEqual(fx.attempt(task_id)["state"], "BUDGET_CONSUMED")

    # ---------- C10 ----------

    def test_c10_concurrent_recovery_is_idempotent(self) -> None:
        fx = self.fx
        task_id = fx.create_task()
        fx.consume_once(task_id)
        authorization_id = fx.seed_attempt(task_id)

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda _: fx.recover(), range(8)))

        self.assertTrue(all(isinstance(result, dict) for result in results))
        loaded = fx.attempt(task_id)
        self.assertEqual(loaded["state"], "BUDGET_CONSUMED")
        self.assertEqual(loaded["budget_effect_status"], "CONFIRMED_APPLIED")
        records = fx.evidence(authorization_id)
        self.assertGreaterEqual(
            len([r for r in records if r["evidence_kind"] == "LOOKUP_RECEIPT"]), 1
        )
        self.assertEqual(fx.budget_used(), 1)
        self.assertEqual(fx.dispatch_calls, [])
        self.assertEqual(fx.verifier.calls, 0)


if __name__ == "__main__":
    unittest.main()
