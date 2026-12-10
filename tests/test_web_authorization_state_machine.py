#!/usr/bin/env python3
"""PAPER-PC-1A-T3: Web Authorization State Machine acceptance tests.

Covers the R4.2.2 §9.5 / §15 frozen state machine on top of the real WebStore,
WebGatewayServer and (optionally) the real Runtime/Coordinator/Executor path.

Unit-level tests use in-process fake runtime components but the REAL WebStore
SQLite schema, CAS transitions, append-only triggers and HTTP handler. The
opt-in E2E scenario (P2_5_1_WEB_AUTH_E2E=1) drives the real HTTP path with the
official Rust CLI, real Coordinator consumption and a signed ExecutionReceipt.
"""
from __future__ import annotations

import base64
import dataclasses
import hashlib
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import threading
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from http.client import HTTPConnection
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
for entry in (ROOT, ROOT / "src"):
    if str(entry) not in sys.path:
        sys.path.insert(0, str(entry))
if str(ROOT / "tests") not in sys.path:
    sys.path.insert(0, str(ROOT / "tests"))

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from online_budget.parent_delegation import (  # noqa: E402
    Scope, ParentDelegation, encode_parent_delegation_wire,
    sign_parent_delegation, decode_parent_delegation_wire, parent_delegation_digest,
)
from web.runtime_execution import authorization_payload_digest  # noqa: E402
from web.server import GatewayConfig, WebGateway, WebGatewayServer  # noqa: E402
from web.store import AUTHORIZATION_STATES, EFFECT_STATUSES, WebStore  # noqa: E402
from test_web_runtime_http_e2e import (  # noqa: E402
    ARGUMENTS as REAL_ARGUMENTS,
    ENABLE_ENV as REAL_E2E_ENV,
    RealHttpEndToEndTests as _RealHttpE2EBase,
)

TOKEN = "t3-auth-" + uuid.uuid4().hex
AGENT_ID = "11111111-1111-4111-8111-111111111111"
CHILD_AGENT_ID = "33333333-3333-4333-8333-333333333333"
PARENT_AGENT_ID = "22222222-2222-4222-8222-222222222222"


def _hex_private(key) -> str:
    return key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    ).hex()


def _hex_public(key) -> str:
    return key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ).hex()


def _make_envelope(*, delegation_id: str, child_agent_id: str = CHILD_AGENT_ID) -> ParentDelegation:
    return ParentDelegation(
        delegation_id=delegation_id,
        delegation_serial="00112233445566778899aabbccddeeff",
        parent_agent_id=PARENT_AGENT_ID,
        parent_agent_commitment="01" + "00" * 31,
        parent_key_id="parent-key-t3",
        child_agent_id=child_agent_id,
        child_agent_commitment="02" + "00" * 31,
        child_terminal_credential_commitment="03" + "00" * 31,
        root_id="44444444-4444-4444-8444-444444444444",
        root_authorization_commit="04" + "00" * 31,
        scope=Scope(op=("review",), target=("invoice",), resource=("res-1",), role=None),
        tool_name="invoice_review",
        tool_schema_hash="sha256:" + "ab" * 32,
        policy_version=1,
        path_depth=1,
        max_depth=1,
        remaining_depth=0,
        cost_cap=100,
        issued_at=1700000000,
        not_before=1700000000,
        expires_at=4102444800,
        credential_nonce="ffeeddccbbaa99887766554433221100",
    )


def _signed_wire(envelope: ParentDelegation) -> tuple[bytes, str]:
    key = Ed25519PrivateKey.generate()
    signature = sign_parent_delegation(envelope, key)
    wire = encode_parent_delegation_wire(envelope, signature)
    decoded = decode_parent_delegation_wire(wire)
    return wire, parent_delegation_digest(decoded.signed_message)


def _canonical_sha256(value: Any) -> str:
    body = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def _budget_receipt(operation_id: str, **overrides: Any) -> dict[str, Any]:
    payload = {
        "receipt_version": 1,
        "coordinator_id": "coord-t3",
        "coordinator_key_id": "coord-key-t3",
        "global_budget_id": "budget-t3",
        "global_sequence": 1,
        "gateway_id": "gw-t3",
        "lease_id": "lease-t3",
        "global_lease_grant_digest": "sha256:" + "a1" * 32,
        "execution_grant_digest": "sha256:" + "a2" * 32,
        "operation_id": operation_id,
        "request_digest": "sha256:" + "a3" * 32,
        "lease_used_count": 1,
        "global_used_count": 1,
        "committed_at": 1_700_000_000,
    }
    payload.update(overrides)
    receipt: dict[str, Any] = {"payload": payload, "signature_b64": "c2lnbmF0dXJl"}
    receipt.update({k: v for k, v in overrides.items() if k in ("payload", "signature_b64")})
    return receipt


def _lookup_evidence_record(
    *, authorization_id: str, operation_id: str, receipt: dict[str, Any] | None,
    digest_mismatch: bool = False, receipt_digest_mismatch: bool = False,
    evidence_kind: str = "LOOKUP_RECEIPT", verification: str = "VERIFIED",
    effect_status: str = "CONFIRMED_APPLIED",
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "event": "RESTART_BUDGET_LOOKUP",
        "task_id": operation_id,
        "found": receipt is not None,
        "error": None,
        "budget_receipt": receipt,
        "budget_receipt_digest": (
            _canonical_sha256(receipt) if receipt is not None else None
        ),
        "verification_result": verification,
    }
    if receipt_digest_mismatch:
        payload["budget_receipt_digest"] = "00" * 32
    digest = _canonical_sha256(payload)
    if digest_mismatch:
        digest = "ff" * 32
    return {
        "evidence_id": str(uuid.uuid4()),
        "authorization_id": authorization_id,
        "effect_type": "BUDGET",
        "effect_status": effect_status,
        "evidence_kind": evidence_kind,
        "lookup_operation_id": operation_id,
        "evidence_payload": json.dumps(payload, sort_keys=True, separators=(",", ":")),
        "evidence_digest": digest,
        "observed_at": "2026-01-01T00:00:00Z",
        "verification_status": verification,
    }


class _StoreBase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="t3-auth-store-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.db = Path(self.tmp) / "gateway.sqlite3"
        self.store = WebStore(self.db)
        self.store.initialize()
        with self.store.connection(immediate=True) as connection:
            self.store.insert_agent(connection, {
                "id": AGENT_ID, "name": "t3-agent", "owner_id": PARENT_AGENT_ID,
                "public_key_ref": "pk-t3", "agent_commitment": None, "status": "ACTIVE",
                "created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z",
            })

    def _seed_task(self, store: WebStore | None = None, **overrides: Any) -> dict[str, Any]:
        store = store or self.store
        record = {
            "id": str(uuid.uuid4()), "parent_task_id": None, "subtask_index": None,
            "root_task_commitment": "aa" * 32, "subtask_commitment": None,
            "assignment_commitment": None, "task_commitment": "bb" * 32,
            "assigned_agent_id": AGENT_ID, "op": "invoice_review", "target": "invoice",
            "resource": "res-1", "role": None, "requested_cost": 1,
            "arguments_digest": "cc" * 32, "status": "ASSIGNED",
            "created_at": "2026-01-01T00:00:00Z", "delegation_id": None,
        }
        record.update(overrides)
        with store.connection(immediate=True) as connection:
            store.insert_task(connection, record)
        return record

    def _seed_attempt(self, task_id: str, *, state: str = "RECEIVED",
                      authorization_id: str | None = None,
                      payload_digest: str = "sha256:" + "dd" * 32,
                      budget: str = "NOT_ATTEMPTED", dispatch: str = "NOT_ATTEMPTED",
                      version: int = 1, attempt_no: int = 1,
                      response_json: str | None = None) -> dict[str, Any]:
        record = {
            "task_id": task_id,
            "authorization_id": authorization_id or str(uuid.uuid4()),
            "operation_id": task_id,
            "payload_digest": payload_digest,
            "attempt_no": attempt_no,
            "state": state,
            "state_version": version,
            "budget_effect_status": budget,
            "dispatch_effect_status": dispatch,
            "response_json": response_json,
            "last_error_code": None,
            "created_at": "2026-01-01T00:00:00Z",
            "updated_at": "2026-01-01T00:00:00Z",
        }
        with self.store.connection(immediate=True) as connection:
            self.store.insert_authorization_attempt(connection, record=record)
        return record


class SchemaMigrationAndCredentialTests(_StoreBase):
    """§16.1 Schema migration / credential."""

    def test_all_ten_states_are_defined(self) -> None:
        self.assertEqual(len(AUTHORIZATION_STATES), 10)
        for state in ("RECEIVED", "GATE_PASSED", "BUDGET_SUBMITTING", "BUDGET_CONSUMED",
                      "DISPATCH_SUBMITTING", "DISPATCHED", "COMPLETED", "FAILED_RETRYABLE",
                      "FAILED_TERMINAL", "UNKNOWN"):
            self.assertIn(state, AUTHORIZATION_STATES)

    def test_migration_from_legacy_schema_preserves_rows(self) -> None:
        # Build a T2b-era schema manually (no delegation_id, no auth tables).
        legacy = Path(self.tmp) / "legacy.sqlite3"
        con = sqlite3.connect(str(legacy))
        con.executescript("""
            CREATE TABLE agents (id TEXT PRIMARY KEY, name TEXT NOT NULL, owner_id TEXT NOT NULL,
                public_key_ref TEXT NOT NULL, agent_commitment TEXT, status TEXT NOT NULL,
                created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
            CREATE TABLE tasks (id TEXT PRIMARY KEY, parent_task_id TEXT, subtask_index INTEGER,
                root_task_commitment TEXT NOT NULL, subtask_commitment TEXT,
                assignment_commitment TEXT, task_commitment TEXT NOT NULL,
                assigned_agent_id TEXT, op TEXT NOT NULL, target TEXT NOT NULL,
                resource TEXT NOT NULL, role TEXT, requested_cost INTEGER NOT NULL,
                arguments_digest TEXT NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL);
            CREATE TABLE delegations (id TEXT PRIMARY KEY, parent_agent_id TEXT, child_agent_id TEXT,
                credential_id TEXT, parent_credential_commitment TEXT, path_depth INTEGER,
                remaining_depth INTEGER, max_depth INTEGER, expiry TEXT, policy_version INTEGER,
                cost_cap INTEGER, scope_json TEXT, status TEXT, created_at TEXT);
            CREATE TABLE audit_events (id TEXT PRIMARY KEY, actor TEXT, request_id TEXT,
                timestamp TEXT, operation TEXT, entity_id TEXT, result TEXT, details_json TEXT);
            CREATE TABLE web_gateway_schema (schema_key TEXT PRIMARY KEY, schema_value TEXT NOT NULL,
                updated_at TEXT NOT NULL);
            INSERT INTO tasks (id,root_task_commitment,task_commitment,op,target,resource,
                requested_cost,arguments_digest,status,created_at)
                VALUES ('legacy-task','aa','bb','op','t','r',1,'cc','ASSIGNED','2026-01-01T00:00:00Z');
        """)
        con.commit()
        con.close()
        migrated = WebStore(legacy)
        migrated.initialize()  # idempotent migration
        migrated.initialize()  # repeat must be a no-op
        with migrated.connection() as connection:
            row = connection.execute("SELECT id,delegation_id FROM tasks WHERE id='legacy-task'").fetchone()
            self.assertIsNotNone(row)
            self.assertIsNone(row[1])
            for table in ("parent_delegation_credentials", "authorization_attempts",
                          "authorization_effect_evidence"):
                self.assertTrue(migrated._table_exists(connection, table))

    def test_credential_wire_roundtrip_exact_bytes(self) -> None:
        env = _make_envelope(delegation_id=str(uuid.uuid4()))
        wire, digest = _signed_wire(env)
        record = {
            "delegation_id": env.delegation_id,
            "delegation_serial": env.delegation_serial,
            "credential_wire": wire,
            "parent_delegation_digest": digest,
            "child_terminal_credential_commitment": env.child_terminal_credential_commitment,
        }
        with self.store.connection(immediate=True) as connection:
            self.assertTrue(self.store.insert_delegation_credential(connection, record=record))
        with self.store.connection() as connection:
            loaded = self.store.get_delegation_credential(connection, env.delegation_id)
        self.assertEqual(loaded["credential_wire"], wire)
        self.assertEqual(loaded["parent_delegation_digest"], digest)
        decoded = decode_parent_delegation_wire(loaded["credential_wire"])
        self.assertEqual(parent_delegation_digest(decoded.signed_message), digest)

    def test_credential_duplicate_identical_is_noop(self) -> None:
        env = _make_envelope(delegation_id=str(uuid.uuid4()))
        wire, digest = _signed_wire(env)
        record = {
            "delegation_id": env.delegation_id, "delegation_serial": env.delegation_serial,
            "credential_wire": wire, "parent_delegation_digest": digest,
            "child_terminal_credential_commitment": env.child_terminal_credential_commitment,
        }
        with self.store.connection(immediate=True) as connection:
            self.assertTrue(self.store.insert_delegation_credential(connection, record=record))
            self.assertFalse(self.store.insert_delegation_credential(connection, record=record))

    def test_credential_serial_conflict_rejected(self) -> None:
        env = _make_envelope(delegation_id=str(uuid.uuid4()))
        wire, digest = _signed_wire(env)
        record = {
            "delegation_id": env.delegation_id, "delegation_serial": env.delegation_serial,
            "credential_wire": wire, "parent_delegation_digest": digest,
            "child_terminal_credential_commitment": env.child_terminal_credential_commitment,
        }
        other = dict(record)
        other["delegation_id"] = str(uuid.uuid4())
        other["credential_wire"] = b"different"
        with self.store.connection(immediate=True) as connection:
            self.store.insert_delegation_credential(connection, record=record)
            with self.assertRaises(ValueError):
                self.store.insert_delegation_credential(connection, record=other)

    def test_attempt_immutable_fields_cannot_be_overwritten(self) -> None:
        task = self._seed_task()
        attempt = self._seed_attempt(
            task["id"], authorization_id="auth-fixed", payload_digest="sha256:" + "11" * 32)
        with self.store.connection(immediate=True) as connection:
            ok = self.store.transition_authorization(
                connection, task_id=task["id"], expected_state="RECEIVED",
                expected_version=1, new_state="GATE_PASSED")
            self.assertTrue(ok)
            loaded = self.store.get_authorization_attempt(connection, task["id"])
        self.assertEqual(loaded["authorization_id"], "auth-fixed")
        self.assertEqual(loaded["operation_id"], task["id"])
        self.assertEqual(loaded["payload_digest"], "sha256:" + "11" * 32)
        self.assertEqual(loaded["state_version"], 2)

    def test_operation_id_global_unique(self) -> None:
        task = self._seed_task()
        self._seed_attempt(task["id"])
        with self.assertRaises(sqlite3.IntegrityError):
            self._seed_attempt(task["id"])

    def test_payload_digest_stable_and_payload_sensitive(self) -> None:
        task = self._seed_task()
        kwargs = dict(task=task, arguments={"a": 1}, proof_bundle={"p": 2},
                      delegation_id=None, credential_digest=None)
        d1 = authorization_payload_digest(**kwargs)
        d2 = authorization_payload_digest(**kwargs)
        self.assertEqual(d1, d2)
        d3 = authorization_payload_digest(**{**kwargs, "arguments": {"a": 2}})
        self.assertNotEqual(d1, d3)
        self.assertTrue(d1.startswith("sha256:"))

    def test_migration_is_idempotent(self) -> None:
        task = self._seed_task()
        self.store.initialize()
        self.store.initialize()
        with self.store.connection() as connection:
            self.assertIsNotNone(self.store.get_task(connection, task["id"]))
            columns = self.store._table_columns(connection, "tasks")
        self.assertIn("delegation_id", columns)

    def test_credential_rows_are_immutable(self) -> None:
        env = _make_envelope(delegation_id=str(uuid.uuid4()))
        wire, digest = _signed_wire(env)
        with self.store.connection(immediate=True) as connection:
            self.store.insert_delegation_credential(connection, record={
                "delegation_id": env.delegation_id,
                "delegation_serial": env.delegation_serial,
                "credential_wire": wire,
                "parent_delegation_digest": digest,
                "child_terminal_credential_commitment": env.child_terminal_credential_commitment,
            })
        with self.assertRaises(sqlite3.IntegrityError):
            with self.store.connection(immediate=True) as connection:
                connection.execute(
                    "UPDATE parent_delegation_credentials SET parent_delegation_digest=?",
                    ("ff" * 32,),
                )
        with self.assertRaises(sqlite3.IntegrityError):
            with self.store.connection(immediate=True) as connection:
                connection.execute("DELETE FROM parent_delegation_credentials")

    def test_task_delegation_link_is_immutable(self) -> None:
        task = self._seed_task()
        env = _make_envelope(delegation_id=str(uuid.uuid4()))
        wire, digest = _signed_wire(env)
        with self.store.connection(immediate=True) as connection:
            self.store.insert_delegation_credential(connection, record={
                "delegation_id": env.delegation_id,
                "delegation_serial": env.delegation_serial,
                "credential_wire": wire,
                "parent_delegation_digest": digest,
                "child_terminal_credential_commitment": env.child_terminal_credential_commitment,
            })
            self.store.link_task_delegation(
                connection, task_id=task["id"], delegation_id=env.delegation_id)
        with self.assertRaises(ValueError):
            with self.store.connection(immediate=True) as connection:
                self.store.link_task_delegation(
                    connection, task_id=task["id"], delegation_id=str(uuid.uuid4()))


class StateMachineAndEvidenceTests(_StoreBase):
    """§16.2 CAS and §16.3 append-only evidence."""

    def test_all_legal_transitions_persist(self) -> None:
        task = self._seed_task()
        self._seed_attempt(task["id"])
        chain = [
            ("RECEIVED", "GATE_PASSED"),
            ("GATE_PASSED", "BUDGET_SUBMITTING"),
            ("BUDGET_SUBMITTING", "BUDGET_CONSUMED"),
            ("BUDGET_CONSUMED", "DISPATCH_SUBMITTING"),
            ("DISPATCH_SUBMITTING", "DISPATCHED"),
            ("DISPATCHED", "COMPLETED"),
        ]
        version = 1
        for old, new in chain:
            with self.store.connection(immediate=True) as connection:
                ok = self.store.transition_authorization(
                    connection, task_id=task["id"], expected_state=old,
                    expected_version=version, new_state=new)
                self.assertTrue(ok, f"{old}->{new} failed")
                version += 1
        with self.store.connection() as connection:
            self.assertEqual(
                self.store.get_authorization_attempt(connection, task["id"])["state"],
                "COMPLETED",
            )

    def test_cas_conflict_on_stale_version(self) -> None:
        task = self._seed_task()
        self._seed_attempt(task["id"], version=5)
        with self.store.connection(immediate=True) as connection:
            ok = self.store.transition_authorization(
                connection, task_id=task["id"], expected_state="RECEIVED",
                expected_version=4, new_state="GATE_PASSED")
            self.assertFalse(ok)
            with self.assertRaises(ValueError):
                self.store.transition_authorization(
                    connection, task_id=task["id"], expected_state="WRONG",
                    expected_version=5, new_state="GATE_PASSED")

    def test_evidence_append_only_update_delete_rejected(self) -> None:
        task = self._seed_task()
        attempt = self._seed_attempt(task["id"])
        with self.store.connection(immediate=True) as connection:
            self.store.append_effect_evidence(connection, record={
                "evidence_id": str(uuid.uuid4()),
                "authorization_id": attempt["authorization_id"],
                "effect_type": "BUDGET", "effect_status": "INTENT_RECORDED",
                "evidence_kind": "DIAGNOSTIC", "lookup_operation_id": task["id"],
                "evidence_payload": "{}", "evidence_digest": "sha256:" + "00" * 32,
                "observed_at": "2026-01-01T00:00:00Z", "verification_status": "VERIFIED",
            })
        with self.assertRaises(sqlite3.IntegrityError):
            with self.store.connection(immediate=True) as connection:
                connection.execute("UPDATE authorization_effect_evidence SET effect_status='UNKNOWN'")
        with self.assertRaises(sqlite3.IntegrityError):
            with self.store.connection(immediate=True) as connection:
                connection.execute("DELETE FROM authorization_effect_evidence")

    def test_evidence_and_state_atomic(self) -> None:
        task = self._seed_task()
        attempt = self._seed_attempt(task["id"])
        with self.store.connection(immediate=True) as connection:
            ok = self.store.transition_authorization(
                connection, task_id=task["id"], expected_state="RECEIVED",
                expected_version=1, new_state="GATE_PASSED")
            self.assertTrue(ok)
            ok = self.store.transition_authorization(
                connection, task_id=task["id"], expected_state="GATE_PASSED",
                expected_version=2, new_state="BUDGET_SUBMITTING",
                budget_effect_status="INTENT_RECORDED")
            self.assertTrue(ok)
            self.store.append_effect_evidence(connection, record={
                "evidence_id": str(uuid.uuid4()),
                "authorization_id": attempt["authorization_id"],
                "effect_type": "BUDGET", "effect_status": "INTENT_RECORDED",
                "evidence_kind": "DIAGNOSTIC", "lookup_operation_id": task["id"],
                "evidence_payload": '{"event":"BUDGET_INTENT_COMMITTED"}',
                "evidence_digest": "sha256:" + "01" * 32,
                "observed_at": "2026-01-01T00:00:00Z", "verification_status": "VERIFIED",
            })
        with self.store.connection() as connection:
            loaded = self.store.get_authorization_attempt(connection, task["id"])
            evidence = self.store.list_effect_evidence(connection, attempt["authorization_id"])
        self.assertEqual(loaded["state"], "BUDGET_SUBMITTING")
        self.assertEqual(loaded["budget_effect_status"], "INTENT_RECORDED")
        self.assertEqual(len(evidence), 1)

    def test_effect_statuses_distinct(self) -> None:
        self.assertEqual(len(EFFECT_STATUSES), 5)
        for status in ("NOT_ATTEMPTED", "INTENT_RECORDED", "CONFIRMED_APPLIED",
                       "CONFIRMED_NOT_APPLIED", "UNKNOWN"):
            self.assertIn(status, EFFECT_STATUSES)

    def test_illegal_state_cannot_be_persisted(self) -> None:
        task = self._seed_task()
        with self.assertRaises(ValueError):
            self._seed_attempt(task["id"], state="NOT_A_STATE")
        self._seed_attempt(task["id"])
        with self.assertRaises(ValueError):
            with self.store.connection(immediate=True) as connection:
                self.store.transition_authorization(
                    connection, task_id=task["id"], expected_state="RECEIVED",
                    expected_version=1, new_state="NOT_A_STATE")

    def test_evidence_operation_binding_is_enforced(self) -> None:
        task = self._seed_task()
        attempt = self._seed_attempt(task["id"])
        base = {
            "evidence_id": str(uuid.uuid4()),
            "authorization_id": attempt["authorization_id"],
            "effect_type": "BUDGET", "effect_status": "INTENT_RECORDED",
            "evidence_kind": "DIAGNOSTIC", "lookup_operation_id": str(uuid.uuid4()),
            "evidence_payload": "{}", "evidence_digest": "sha256:" + "00" * 32,
            "observed_at": "2026-01-01T00:00:00Z", "verification_status": "VERIFIED",
        }
        with self.assertRaises(sqlite3.IntegrityError):
            with self.store.connection(immediate=True) as connection:
                self.store.append_effect_evidence(connection, record=base)
        with self.assertRaises(sqlite3.IntegrityError):
            with self.store.connection(immediate=True) as connection:
                self.store.append_effect_evidence(connection, record={
                    **base, "evidence_id": str(uuid.uuid4()),
                    "authorization_id": str(uuid.uuid4()),
                    "lookup_operation_id": task["id"],
                })

    def test_confirmed_effect_cannot_be_downgraded(self) -> None:
        task = self._seed_task()
        self._seed_attempt(task["id"], state="BUDGET_CONSUMED",
                           budget="CONFIRMED_APPLIED", version=2)
        with self.assertRaises(sqlite3.IntegrityError):
            with self.store.connection(immediate=True) as connection:
                connection.execute(
                    "UPDATE authorization_attempts SET budget_effect_status='INTENT_RECORDED' "
                    "WHERE task_id=?", (task["id"],),
                )


class StateTransitionGraphTests(_StoreBase):
    """PAPER-PC-1A-T3-R1 R2: graph enforced by Python and SQLite."""

    ILLEGAL_EDGES = (
        ("UNKNOWN", "GATE_PASSED"),
        ("UNKNOWN", "RECEIVED"),
        ("FAILED_TERMINAL", "RECEIVED"),
        ("COMPLETED", "RECEIVED"),
        ("DISPATCH_SUBMITTING", "FAILED_RETRYABLE"),
        ("DISPATCHED", "BUDGET_CONSUMED"),
        ("BUDGET_SUBMITTING", "RECEIVED"),
        ("RECEIVED", "BUDGET_SUBMITTING"),
    )

    def test_python_store_rejects_illegal_edges(self) -> None:
        for old, new in self.ILLEGAL_EDGES:
            with self.subTest(old=old, new=new):
                task = self._seed_task()
                self._seed_attempt(task["id"], state=old, version=7)
                with self.assertRaises(ValueError):
                    with self.store.connection(immediate=True) as connection:
                        self.store.transition_authorization(
                            connection, task_id=task["id"], expected_state=old,
                            expected_version=7, new_state=new,
                        )
                with self.store.connection() as connection:
                    self.assertEqual(
                        self.store.get_authorization_attempt(connection, task["id"])["state"],
                        old,
                    )

    def test_safe_retry_is_the_only_attempt_no_increment(self) -> None:
        task = self._seed_task()
        self._seed_attempt(task["id"], state="FAILED_RETRYABLE",
                           version=4, attempt_no=9)
        with self.store.connection(immediate=True) as connection:
            ok = self.store.transition_authorization(
                connection, task_id=task["id"], expected_state="FAILED_RETRYABLE",
                expected_version=4, new_state="RECEIVED", increment_attempt_no=True,
            )
            self.assertTrue(ok)
            loaded = self.store.get_authorization_attempt(connection, task["id"])
        self.assertEqual(loaded["state"], "RECEIVED")
        self.assertEqual(loaded["attempt_no"], 10)
        self.assertEqual(loaded["state_version"], 5)

    def test_normal_transition_never_increments_attempt_no(self) -> None:
        task = self._seed_task()
        self._seed_attempt(task["id"], attempt_no=3)
        with self.store.connection(immediate=True) as connection:
            self.assertTrue(self.store.transition_authorization(
                connection, task_id=task["id"], expected_state="RECEIVED",
                expected_version=1, new_state="GATE_PASSED",
            ))
        with self.store.connection() as connection:
            self.assertEqual(
                self.store.get_authorization_attempt(connection, task["id"])["attempt_no"], 3)

    def test_direct_sql_illegal_edge_is_rejected_by_trigger(self) -> None:
        for old, new in self.ILLEGAL_EDGES:
            with self.subTest(old=old, new=new):
                task = self._seed_task()
                self._seed_attempt(task["id"], state=old, version=7)
                with self.assertRaises(sqlite3.IntegrityError):
                    with self.store.connection(immediate=True) as connection:
                        connection.execute(
                            "UPDATE authorization_attempts SET state=?, state_version=8 "
                            "WHERE task_id=?", (new, task["id"]),
                        )

    def test_trigger_survives_reopen_and_reinitialization(self) -> None:
        task = self._seed_task()
        attempt = self._seed_attempt(task["id"], state="COMPLETED", version=8)
        self.store.initialize()
        self.store.initialize()
        with self.guard_sqlite() as connection:
            rows = connection.execute(
                "SELECT sql FROM sqlite_master WHERE type='trigger' "
                "AND name='authorization_attempt_state_update_valid'"
            ).fetchall()
        self.assertEqual(len(rows), 1)
        self.assertIn("FAILED_RETRYABLE", rows[0][0])
        self.assertIn("invalid authorization attempt transition", rows[0][0])
        with self.assertRaises(sqlite3.IntegrityError):
            with self.store.connection(immediate=True) as connection:
                connection.execute(
                    "UPDATE authorization_attempts SET state='RECEIVED' WHERE task_id=?",
                    (task["id"],),
                )
        with self.store.connection() as connection:
            self.assertEqual(
                self.store.get_authorization_attempt(connection, task["id"])["authorization_id"],
                attempt["authorization_id"],
            )

    def guard_sqlite(self):
        @contextmanager
        def opened():
            connection = sqlite3.connect(str(self.db))
            try:
                yield connection
            finally:
                connection.close()
        return opened()


class AttemptNoInvariantTests(_StoreBase):
    """PAPER-PC-1A-T3-R1.1: attempt_no is exactly +1 on safe retry only."""

    def _load(self, task_id: str) -> dict[str, Any]:
        with self.store.connection() as connection:
            return self.store.get_authorization_attempt(connection, task_id)

    def guard_sqlite(self):
        @contextmanager
        def opened():
            connection = sqlite3.connect(str(self.db))
            try:
                yield connection
            finally:
                connection.close()
        return opened()

    def _seed_retryable(self, *, attempt_no: int = 5, version: int = 4) -> dict[str, Any]:
        task = self._seed_task()
        attempt = self._seed_attempt(
            task["id"], state="FAILED_RETRYABLE", attempt_no=attempt_no, version=version
        )
        return {"task": task, "attempt": attempt}

    def test_c1_python_rejects_safe_retry_without_increment(self) -> None:
        seeded = self._seed_retryable()
        task_id = seeded["task"]["id"]
        with self.assertRaises(ValueError):
            with self.store.connection(immediate=True) as connection:
                self.store.transition_authorization(
                    connection,
                    task_id=task_id,
                    expected_state="FAILED_RETRYABLE",
                    expected_version=4,
                    new_state="RECEIVED",
                    increment_attempt_no=False,
                )
        row = self._load(task_id)
        self.assertEqual(row["state"], "FAILED_RETRYABLE")
        self.assertEqual(row["attempt_no"], 5)
        self.assertEqual(row["state_version"], 4)

    def test_c2_python_allows_exactly_one_increment(self) -> None:
        seeded = self._seed_retryable()
        task_id = seeded["task"]["id"]
        with self.store.connection(immediate=True) as connection:
            self.assertTrue(
                self.store.transition_authorization(
                    connection,
                    task_id=task_id,
                    expected_state="FAILED_RETRYABLE",
                    expected_version=4,
                    new_state="RECEIVED",
                    increment_attempt_no=True,
                )
            )
        row = self._load(task_id)
        self.assertEqual(row["state"], "RECEIVED")
        self.assertEqual(row["attempt_no"], 6)
        self.assertEqual(row["state_version"], 5)

    def test_c3_python_rejects_increment_on_normal_transition(self) -> None:
        task = self._seed_task()
        self._seed_attempt(task["id"], state="RECEIVED", attempt_no=5, version=4)
        with self.assertRaises(ValueError):
            with self.store.connection(immediate=True) as connection:
                self.store.transition_authorization(
                    connection,
                    task_id=task["id"],
                    expected_state="RECEIVED",
                    expected_version=4,
                    new_state="GATE_PASSED",
                    increment_attempt_no=True,
                )
        row = self._load(task["id"])
        self.assertEqual(row["state"], "RECEIVED")
        self.assertEqual(row["attempt_no"], 5)
        self.assertEqual(row["state_version"], 4)

    def test_c4_direct_sql_safe_retry_without_increment_rejected(self) -> None:
        seeded = self._seed_retryable()
        task_id = seeded["task"]["id"]
        with self.assertRaises(sqlite3.IntegrityError):
            with self.store.connection(immediate=True) as connection:
                connection.execute(
                    "UPDATE authorization_attempts "
                    "SET state='RECEIVED', state_version=state_version+1 "
                    "WHERE task_id=? AND state='FAILED_RETRYABLE'",
                    (task_id,),
                )
        row = self._load(task_id)
        self.assertEqual(row["state"], "FAILED_RETRYABLE")
        self.assertEqual(row["attempt_no"], 5)
        self.assertEqual(row["state_version"], 4)

    def test_c5_direct_sql_safe_retry_jump_rejected(self) -> None:
        seeded = self._seed_retryable()
        task_id = seeded["task"]["id"]
        with self.assertRaises(sqlite3.IntegrityError):
            with self.store.connection(immediate=True) as connection:
                connection.execute(
                    "UPDATE authorization_attempts "
                    "SET state='RECEIVED', state_version=state_version+1, "
                    "attempt_no=attempt_no+2 WHERE task_id=?",
                    (task_id,),
                )
        row = self._load(task_id)
        self.assertEqual(row["state"], "FAILED_RETRYABLE")
        self.assertEqual(row["attempt_no"], 5)

    def test_c6_direct_sql_normal_transition_increment_rejected(self) -> None:
        task = self._seed_task()
        self._seed_attempt(task["id"], state="RECEIVED", attempt_no=5, version=4)
        with self.assertRaises(sqlite3.IntegrityError):
            with self.store.connection(immediate=True) as connection:
                connection.execute(
                    "UPDATE authorization_attempts "
                    "SET state='GATE_PASSED', state_version=state_version+1, "
                    "attempt_no=attempt_no+1 WHERE task_id=?",
                    (task["id"],),
                )
        row = self._load(task["id"])
        self.assertEqual(row["state"], "RECEIVED")
        self.assertEqual(row["attempt_no"], 5)

    def test_c7_direct_sql_legal_safe_retry_passes(self) -> None:
        seeded = self._seed_retryable()
        task_id = seeded["task"]["id"]
        with self.store.connection(immediate=True) as connection:
            connection.execute(
                "UPDATE authorization_attempts "
                "SET state='RECEIVED', state_version=state_version+1, "
                "attempt_no=attempt_no+1 "
                "WHERE task_id=? AND state='FAILED_RETRYABLE'",
                (task_id,),
            )
        row = self._load(task_id)
        self.assertEqual(row["state"], "RECEIVED")
        self.assertEqual(row["attempt_no"], 6)
        self.assertEqual(row["state_version"], 5)

    def test_c8_trigger_survives_reopen_and_preserves_rows(self) -> None:
        task = self._seed_task()
        attempt = self._seed_attempt(
            task["id"], state="RECEIVED", attempt_no=3, version=2
        )
        with self.store.connection(immediate=True) as connection:
            self.store.append_effect_evidence(
                connection,
                record={
                    "evidence_id": str(uuid.uuid4()),
                    "authorization_id": attempt["authorization_id"],
                    "effect_type": "BUDGET",
                    "effect_status": "INTENT_RECORDED",
                    "evidence_kind": "DIAGNOSTIC",
                    "lookup_operation_id": task["id"],
                    "evidence_payload": '{"event":"BUDGET_INTENT_COMMITTED"}',
                    "evidence_digest": "sha256:" + "77" * 32,
                    "observed_at": "2026-01-01T00:00:00Z",
                    "verification_status": "VERIFIED",
                },
            )
        self.store.initialize()
        self.store.initialize()
        reopened = WebStore(self.db)
        reopened.initialize()
        with self.guard_sqlite() as connection:
            triggers = connection.execute(
                "SELECT sql FROM sqlite_master WHERE type='trigger' "
                "AND name='authorization_attempt_state_update_valid'"
            ).fetchall()
            attempts = connection.execute(
                "SELECT COUNT(*) FROM authorization_attempts WHERE task_id=?",
                (task["id"],),
            ).fetchone()[0]
            evidence = connection.execute(
                "SELECT COUNT(*) FROM authorization_effect_evidence "
                "WHERE authorization_id=?",
                (attempt["authorization_id"],),
            ).fetchone()[0]
        self.assertEqual(len(triggers), 1)
        self.assertIn("NEW.attempt_no != OLD.attempt_no + 1", triggers[0][0])
        self.assertEqual(attempts, 1)
        self.assertEqual(evidence, 1)

        retry = self._seed_retryable()
        with self.assertRaises(sqlite3.IntegrityError):
            with reopened.connection(immediate=True) as connection:
                connection.execute(
                    "UPDATE authorization_attempts "
                    "SET state='RECEIVED', state_version=state_version+1 "
                    "WHERE task_id=?",
                    (retry["task"]["id"],),
                )

    def test_c9_attempt_no_is_monotonic(self) -> None:
        cases = (
            ("normal-decrease", "RECEIVED", "GATE_PASSED", -1),
            ("normal-increase", "RECEIVED", "GATE_PASSED", 1),
            ("retry-jump", "FAILED_RETRYABLE", "RECEIVED", 2),
            ("retry-no-increase", "FAILED_RETRYABLE", "RECEIVED", 0),
        )
        for name, old_state, new_state, delta in cases:
            with self.subTest(case=name):
                task = self._seed_task()
                self._seed_attempt(
                    task["id"], state=old_state, attempt_no=5, version=4
                )
                with self.assertRaises(sqlite3.IntegrityError):
                    with self.store.connection(immediate=True) as connection:
                        connection.execute(
                            "UPDATE authorization_attempts "
                            "SET state=?, state_version=state_version+1, "
                            "attempt_no=? WHERE task_id=?",
                            (new_state, 5 + delta, task["id"]),
                        )
                row = self._load(task["id"])
                self.assertEqual(row["state"], old_state)
                self.assertEqual(row["attempt_no"], 5)
                self.assertEqual(row["state_version"], 4)

    def test_c10_existing_state_machine_behaviour_unchanged(self) -> None:
        task = self._seed_task()
        self._seed_attempt(task["id"], state="RECEIVED", attempt_no=5, version=1)
        chain = (
            ("RECEIVED", "GATE_PASSED", 1),
            ("GATE_PASSED", "BUDGET_SUBMITTING", 2),
            ("BUDGET_SUBMITTING", "BUDGET_CONSUMED", 3),
            ("BUDGET_CONSUMED", "DISPATCH_SUBMITTING", 4),
            ("DISPATCH_SUBMITTING", "DISPATCHED", 5),
            ("DISPATCHED", "COMPLETED", 6),
        )
        for expected_state, new_state, version in chain:
            with self.store.connection(immediate=True) as connection:
                self.assertTrue(
                    self.store.transition_authorization(
                        connection,
                        task_id=task["id"],
                        expected_state=expected_state,
                        expected_version=version,
                        new_state=new_state,
                    )
                )
        self.assertEqual(self._load(task["id"])["attempt_no"], 5)

        illegal_task = self._seed_task()
        self._seed_attempt(illegal_task["id"], state="UNKNOWN", version=2)
        with self.assertRaises(ValueError):
            with self.store.connection(immediate=True) as connection:
                self.store.transition_authorization(
                    connection,
                    task_id=illegal_task["id"],
                    expected_state="UNKNOWN",
                    expected_version=2,
                    new_state="RECEIVED",
                )
        with self.assertRaises(sqlite3.IntegrityError):
            with self.store.connection(immediate=True) as connection:
                connection.execute(
                    "UPDATE authorization_attempts SET state='RECEIVED' WHERE task_id=?",
                    (illegal_task["id"],),
                )

        intent = self._seed_retryable()
        with self.store.connection(immediate=True) as connection:
            self.store.append_effect_evidence(
                connection,
                record={
                    "evidence_id": str(uuid.uuid4()),
                    "authorization_id": intent["attempt"]["authorization_id"],
                    "effect_type": "DISPATCH",
                    "effect_status": "INTENT_RECORDED",
                    "evidence_kind": "DIAGNOSTIC",
                    "lookup_operation_id": intent["task"]["id"],
                    "evidence_payload": '{"event":"DISPATCH_INTENT_COMMITTED"}',
                    "evidence_digest": "sha256:" + "88" * 32,
                    "observed_at": "2026-01-01T00:00:00Z",
                    "verification_status": "VERIFIED",
                },
            )
        with self.assertRaises(sqlite3.IntegrityError):
            with self.store.connection(immediate=True) as connection:
                self.store.transition_authorization(
                    connection,
                    task_id=intent["task"]["id"],
                    expected_state="FAILED_RETRYABLE",
                    expected_version=4,
                    new_state="RECEIVED",
                    increment_attempt_no=True,
                )
        self.assertEqual(
            self._load(intent["task"]["id"])["state"], "FAILED_RETRYABLE"
        )

        consumed = self._seed_task()
        self._seed_attempt(
            consumed["id"],
            state="BUDGET_CONSUMED",
            budget="CONFIRMED_APPLIED",
            version=2,
        )
        with self.assertRaises(sqlite3.IntegrityError):
            with self.store.connection(immediate=True) as connection:
                connection.execute(
                    "UPDATE authorization_attempts "
                    "SET budget_effect_status='INTENT_RECORDED' WHERE task_id=?",
                    (consumed["id"],),
                )


class PersistenceConfigurationTests(_StoreBase):
    """PAPER-PC-1A-T3-R1 R3: real SQLite PRAGMA values."""

    def _pragmas(self, *, immediate: bool = False) -> dict[str, Any]:
        with self.store.connection(immediate=immediate) as connection:
            return {
                "journal_mode": str(connection.execute("PRAGMA journal_mode").fetchone()[0]).lower(),
                "synchronous": int(connection.execute("PRAGMA synchronous").fetchone()[0]),
                "foreign_keys": int(connection.execute("PRAGMA foreign_keys").fetchone()[0]),
                "busy_timeout": int(connection.execute("PRAGMA busy_timeout").fetchone()[0]),
            }

    def test_fresh_database_uses_wal_full_and_expected_connection_pragmas(self) -> None:
        actual = self._pragmas()
        self.assertEqual(actual, {
            "journal_mode": "wal", "synchronous": 2,
            "foreign_keys": 1, "busy_timeout": 30000,
        })

    def test_immediate_connection_also_uses_full(self) -> None:
        actual = self._pragmas(immediate=True)
        self.assertEqual(actual["synchronous"], 2)
        self.assertEqual(actual["foreign_keys"], 1)
        self.assertEqual(actual["busy_timeout"], 30000)

    def test_existing_database_migration_restores_wal_and_preserves_rows(self) -> None:
        task = self._seed_task()
        raw = sqlite3.connect(str(self.db))
        try:
            raw.execute("PRAGMA journal_mode=DELETE")
        finally:
            raw.close()
        self.store.initialize()
        self.assertEqual(self._pragmas()["journal_mode"], "wal")
        with self.store.connection() as connection:
            self.assertIsNotNone(self.store.get_task(connection, task["id"]))

    def test_wal_configuration_failure_aborts_initialize(self) -> None:
        from unittest.mock import patch
        failing = Path(self.tmp) / "failing.sqlite3"
        store = WebStore(failing)
        with patch.object(WebStore, "_configure_journal_mode", return_value="delete"):
            with self.assertRaises(RuntimeError):
                store.initialize()
        self.assertTrue(failing.exists())


class DispatchIntentMonotonicityTests(_StoreBase):
    """PAPER-PC-1A-T3-R1 R4: history is append-only and retry-safe."""

    def _seed_dispatch_intent(self, task_id: str, authorization_id: str) -> None:
        with self.store.connection(immediate=True) as connection:
            self.store.append_effect_evidence(connection, record={
                "evidence_id": str(uuid.uuid4()),
                "authorization_id": authorization_id,
                "effect_type": "DISPATCH", "effect_status": "INTENT_RECORDED",
                "evidence_kind": "DIAGNOSTIC", "lookup_operation_id": task_id,
                "evidence_payload": '{"event":"DISPATCH_INTENT_COMMITTED"}',
                "evidence_digest": "sha256:" + "55" * 32,
                "observed_at": "2026-01-01T00:00:00Z",
                "verification_status": "VERIFIED",
            })

    def test_direct_sql_cannot_reset_dispatch_effect_after_intent(self) -> None:
        task = self._seed_task()
        attempt = self._seed_attempt(
            task["id"], state="FAILED_RETRYABLE", version=2,
            dispatch="UNKNOWN",
        )
        self._seed_dispatch_intent(task["id"], attempt["authorization_id"])
        with self.assertRaises(sqlite3.IntegrityError):
            with self.store.connection(immediate=True) as connection:
                connection.execute(
                    "UPDATE authorization_attempts SET dispatch_effect_status='NOT_ATTEMPTED' "
                    "WHERE task_id=?", (task["id"],),
                )
        with self.assertRaises(sqlite3.IntegrityError):
            with self.store.connection(immediate=True) as connection:
                connection.execute(
                    "UPDATE authorization_attempts SET state='RECEIVED', "
                    "dispatch_effect_status='NOT_ATTEMPTED' WHERE task_id=?", (task["id"],),
                )


class _FakeAdapter:
    """Minimal adapter recording the exact consume boundary."""

    def __init__(self, events: list[str], fail_consume: bool = False,
                 receipt_cache: bool = True) -> None:
        self.events = events
        self.fail_consume = fail_consume
        self.receipt_cache = receipt_cache
        self.gateway_id = "gw-t3"
        self.issuer_public_key = object()
        self.coordinator_id = "coord-t3"
        self.client = type("C", (), {"gateway_id": "gw-t3"})()

    def consume_for_grant(self, grant, *, operation_id, request_digest, before_budget_request=None):
        if before_budget_request is not None:
            before_budget_request()
        self.events.append("COORDINATOR_CONSUME_REQUEST")
        if self.fail_consume:
            raise RuntimeError("simulated consume failure")
        self.events.append("BUDGET_RECEIPT_VERIFIED")
        return object()

    def consume_with_allocation(self, grant, *, operation_id, request_digest,
                                resource_root_id, scope_id, amount, before_budget_request=None):
        return self.consume_for_grant(
            grant, operation_id=operation_id, request_digest=request_digest,
            before_budget_request=before_budget_request,
        )

    def coordinator_receipt_for_operation(self, operation_id):
        if not self.receipt_cache:
            return None
        return {"payload": {"operation_id": operation_id}, "receipt_digest": "aa" * 32}


class _FakeRegistry:
    def schema_hash(self, name: str) -> str:
        return "sha256:" + "ab" * 32


class _FakeExecutor:
    def __init__(self, events: list[str], *, fail_dispatch: bool = False) -> None:
        self.events = events
        self.fail_dispatch = fail_dispatch
        self.authorization_policy = "not_required"
        self.clock = lambda: 1700000000
        self.registry = _FakeRegistry()

    def prepare_tool_call(self, *, binding, arguments, online_lease_grant,
                          execution_grant, executor_authorization):
        return arguments

    def execute(self, *, binding, arguments, online_lease_grant, execution_grant,
                budget_receipt, executor_authorization=None):
        self.events.append("EXECUTOR_EXECUTE")
        if self.fail_dispatch:
            from online_budget.executor import ToolExecutionDenied
            raise ToolExecutionDenied("simulated post-budget dispatch denial")
        return {"tool": "invoice_review", "arguments": dict(arguments)}


class LifecycleHookOrderTests(_StoreBase):
    """§16.4 observable event ordering with real AgentToolRuntime."""

    def _build_runtime(self, events, *, fail_consume=False, lifecycle=None,
                       preverified=None):
        from online_budget.agent_runtime import AgentToolRuntime, RuntimeProofGate
        from online_budget.grants import issue_execution_grant_v2, ToolPermission
        adapter = _FakeAdapter(events, fail_consume=fail_consume)
        executor = _FakeExecutor(events)
        issuer = Ed25519PrivateKey.generate()
        grant = issue_execution_grant_v2(
            issuer, issuer_id="issuer", grant_id="grant", lease_id="lease",
            subject_id="subject", audience="gw-t3", context_digest="sha256:" + "00" * 32,
            issued_at=0, expires_at=4102444800, quota_limit=5, nonce="nonce",
            allowed_tools=[ToolPermission("invoice_review", "sha256:" + "ab" * 32)],
            parent_authorization_digest="aa" * 32, parent_authorization_nonce="pn",
            operation_id="op-t3",
        )
        proof_gate = RuntimeProofGate(
            verifier=_AllowVerifier(), resource_id="res-t3",
            requested_cost=1, vk_set_id="vk-t3",
        )
        return AgentToolRuntime(
            gateway_adapter=adapter, executor=executor,
            online_lease_grant=_lease_for_hook_test(),
            execution_grant=grant, executor_id="exec-t3", proof_gate=proof_gate,
            lifecycle=lifecycle, preverified_budget_receipt=preverified,
        )

    @staticmethod
    def _proof_bundle(arguments):
        from online_budget.agent_runtime import (
            terminal_arguments_commit, _canonical_cost_bytes,
        )
        from online_budget.runtime_commitments import (
            terminal_exec_agent_commit, terminal_resource_commit,
        )
        from online_budget.tool_binding import arguments_digest
        ad = arguments_digest(dict(arguments))
        be_values = {
            "terminal_arguments_commit": terminal_arguments_commit(ad),
            "terminal_requested_cost": _canonical_cost_bytes(1),
            "terminal_exec_agent_commit": terminal_exec_agent_commit("subject"),
            "terminal_resource_commit": terminal_resource_commit("res-t3"),
        }
        inputs = {k: v[::-1].hex() for k, v in be_values.items()}  # LE hex
        return {"vk_set_id": "vk-t3", "r_auth_public_inputs": inputs}

    def test_hook_event_order(self) -> None:
        events: list[str] = []

        class Hooks:
            def on_gate_passed(self): events.append("GATE_PASSED")
            def before_budget_request(self): events.append("BUDGET_INTENT_COMMITTED")
            def on_budget_applied(self, r): events.append("BUDGET_SUCCESS_EVIDENCE_COMMITTED")
            def before_dispatch(self): events.append("DISPATCH_INTENT_COMMITTED")
            def after_dispatch(self, r): events.append("DISPATCH_SUCCESS_EVIDENCE_COMMITTED")

        from online_budget.agent_runtime import RuntimeLifecycleHooks
        hooks = RuntimeLifecycleHooks(
            on_gate_passed=Hooks().on_gate_passed,
            before_budget_request=Hooks().before_budget_request,
            on_budget_applied=Hooks().on_budget_applied,
            before_dispatch=Hooks().before_dispatch,
            after_dispatch=Hooks().after_dispatch,
        )
        runtime = self._build_runtime(events, lifecycle=hooks)
        runtime.run_tool_call(
            tool_name="invoice_review", arguments={"a": 1},
            proof_bundle=self._proof_bundle({"a": 1}),
        )
        self.assertIn("GATE_PASSED", events)
        i_gate = events.index("GATE_PASSED")
        i_intent = events.index("BUDGET_INTENT_COMMITTED")
        i_consume = events.index("COORDINATOR_CONSUME_REQUEST")
        i_exec = events.index("EXECUTOR_EXECUTE")
        self.assertLess(i_gate, i_intent)
        self.assertLess(i_intent, i_consume)  # intent committed before consume request
        self.assertLess(i_consume, i_exec)

    def test_exact_effect_boundary_event_order(self) -> None:
        """§16.4 full observable order through the real AgentToolRuntime."""
        events: list[str] = []

        class Hooks:
            def on_gate_passed(self): events.append("GATE_PASSED")
            def before_budget_request(self): events.append("BUDGET_INTENT_COMMITTED")
            def on_budget_applied(self, r): events.append("BUDGET_SUCCESS_EVIDENCE_COMMITTED")
            def before_dispatch(self): events.append("DISPATCH_INTENT_COMMITTED")
            def after_dispatch(self, r): events.append("DISPATCH_SUCCESS_EVIDENCE_COMMITTED")

        from online_budget.agent_runtime import RuntimeLifecycleHooks
        hooks = RuntimeLifecycleHooks(
            on_gate_passed=Hooks().on_gate_passed,
            before_budget_request=Hooks().before_budget_request,
            on_budget_applied=Hooks().on_budget_applied,
            before_dispatch=Hooks().before_dispatch,
            after_dispatch=Hooks().after_dispatch,
        )
        runtime = self._build_runtime(events, lifecycle=hooks)
        runtime.run_tool_call(
            tool_name="invoice_review", arguments={"a": 1},
            proof_bundle=self._proof_bundle({"a": 1}),
        )
        self.assertEqual(events, [
            "GATE_PASSED",
            "BUDGET_INTENT_COMMITTED",
            "COORDINATOR_CONSUME_REQUEST",
            "BUDGET_RECEIPT_VERIFIED",
            "BUDGET_SUCCESS_EVIDENCE_COMMITTED",
            "DISPATCH_INTENT_COMMITTED",
            "EXECUTOR_EXECUTE",
            "DISPATCH_SUCCESS_EVIDENCE_COMMITTED",
        ])

    def test_no_hooks_preserves_behaviour(self) -> None:
        events: list[str] = []
        runtime = self._build_runtime(events)
        result = runtime.run_tool_call(
            tool_name="invoice_review", arguments={}, proof_bundle=self._proof_bundle({}),
        )
        self.assertEqual(result["tool"], "invoice_review")
        self.assertNotIn("BUDGET_INTENT_COMMITTED", events)

    def test_preverified_receipt_skips_consume(self) -> None:
        events: list[str] = []
        receipt = {"payload": {"operation_id": "op-t3"}, "receipt_digest": "aa" * 32}
        runtime = self._build_runtime(events, preverified=receipt)
        runtime.run_tool_call(
            tool_name="invoice_review", arguments={}, proof_bundle=self._proof_bundle({}),
            preverified_budget_receipt=receipt,
        )
        self.assertNotIn("COORDINATOR_CONSUME_REQUEST", events)
        self.assertIn("EXECUTOR_EXECUTE", events)


class _AllowVerifier:
    """Fake proof verifier returning VALID; only for hook-order unit tests."""

    def verify(self, payload, request_id):
        return type("R", (), {"outcome": "VALID"})()


def _lease_for_hook_test():
    from online_budget.grants import issue_online_lease_grant, ToolPermission
    return issue_online_lease_grant(
        Ed25519PrivateKey.generate(),
        issuer_id="issuer", grant_id="grant", lease_id="lease", nonce="nonce",
        global_budget_id="budget", quota_limit=5, issued_at=0, expires_at=4102444800,
        coordinator_audience="coord", allowed_gateway_ids=("gw-t3",),
        subject_id="subject", context_digest="sha256:" + "00" * 32,
        allowed_tools=(ToolPermission("invoice_review", "sha256:" + "ab" * 32),),
    )


class _FakeRuntimeService:
    """Drives the real AgentToolRuntime path with fake adapter/executor, so the
    authorization lifecycle hooks actually fire through real SQLite CAS."""

    def __init__(self, *, events: list[str], lookup_found: bool = True,
                 fail_consume: bool = False, fail_dispatch: bool = False,
                 lookup_error: BaseException | None = None,
                 lookup_operation_id: str | None = None,
                 receipt_cache: bool = True) -> None:
        self.events = events
        self.receipt_cache = receipt_cache
        self.lookup_found = lookup_found
        self.fail_consume = fail_consume
        self.fail_dispatch = fail_dispatch
        self.lookup_error = lookup_error
        self.lookup_operation_id = lookup_operation_id
        self.consume_calls = 0
        self.dispatch_calls = 0
        self.lookup_calls = 0
        self.bind_calls = 0

    def prepare_task(self, *, task, delegation_credential_wire=None):
        # This fake models the T3 Web state machine only; delegation acceptance
        # is covered by the real RuntimeExecutionService tests.
        _ = delegation_credential_wire
        from web.runtime_execution import PreparedTask
        adapter = _FakeAdapter(
            self.events, fail_consume=self.fail_consume,
            receipt_cache=self.receipt_cache,
        )
        real_consume = adapter.consume_for_grant

        def counted_consume(*args, **kwargs):
            self.consume_calls += 1
            return real_consume(*args, **kwargs)

        adapter.consume_for_grant = counted_consume
        executor = _FakeExecutor(self.events, fail_dispatch=self.fail_dispatch)
        executor.dispatch_counter = self
        # Wrap execute to count dispatches.
        real_execute = executor.execute

        def counted_execute(**kwargs):
            self.dispatch_calls += 1
            return real_execute(**kwargs)
        executor.execute = counted_execute
        issuer = Ed25519PrivateKey.generate()
        from online_budget.grants import issue_execution_grant_v2, ToolPermission
        grant = issue_execution_grant_v2(
            issuer, issuer_id="issuer", grant_id="grant", lease_id="lease",
            subject_id="subject", audience="gw-t3", context_digest="sha256:" + "00" * 32,
            issued_at=0, expires_at=4102444800, quota_limit=5, nonce="nonce",
            allowed_tools=[ToolPermission("invoice_review", "sha256:" + "ab" * 32)],
            parent_authorization_digest="aa" * 32, parent_authorization_nonce="pn",
            operation_id=str(task["id"]),
        )
        from online_budget.agent_runtime import RuntimeProofGate
        gate = RuntimeProofGate(
            verifier=_AllowVerifier(), resource_id="res-t3",
            requested_cost=1, vk_set_id="vk-t3",
        )
        profile = type("P", (), {
            "agent_id": "agent", "root_id": "root", "lease": _lease_for_hook_test(),
        })()
        return PreparedTask(
            profile=profile, task=dict(task), operation_id=str(task["id"]),
            execution_grant=grant, adapter=adapter, executor=executor, gate=gate,
        )

    def bind_lease(self, prepared):
        self.bind_calls += 1
        return None

    def _runtime(self, prepared, lifecycle, preverified=None):
        from online_budget.agent_runtime import AgentToolRuntime
        return AgentToolRuntime(
            gateway_adapter=prepared.adapter, executor=prepared.executor,
            online_lease_grant=prepared.profile.lease,
            execution_grant=prepared.execution_grant, executor_id="exec-t3",
            proof_gate=prepared.gate, lifecycle=lifecycle,
            preverified_budget_receipt=preverified,
        )

    def execute_prepared(self, prepared, *, arguments, proof_bundle, lifecycle=None,
                         preverified_budget_receipt=None):
        runtime = self._runtime(prepared, lifecycle, preverified_budget_receipt)
        result = runtime.run_tool_call(
            tool_name="invoice_review", arguments=arguments, proof_bundle=proof_bundle,
            preverified_budget_receipt=preverified_budget_receipt,
        )
        return {"operation_id": prepared.operation_id, "agent_id": "agent",
                "root_id": "root", "tool_name": "invoice_review", "result": result}

    def execute_with_preverified_budget_receipt(self, prepared, *, arguments,
                                                proof_bundle, receipt, lifecycle=None):
        return self.execute_prepared(
            prepared, arguments=arguments, proof_bundle=proof_bundle,
            lifecycle=lifecycle, preverified_budget_receipt=dict(receipt),
        )

    def lookup_budget_receipt(self, prepared):
        self.lookup_calls += 1
        if self.lookup_error is not None:
            raise self.lookup_error
        return (
            {"payload": {"operation_id": (
                self.lookup_operation_id or prepared.operation_id
            )}, "receipt_digest": "bb" * 32}
            if self.lookup_found else None
        )

    def lookup_budget_receipt_for_task(self, task):
        """T4a-R1 read-only interface; keeps this fake's T3 semantics unchanged."""
        prepared = type("P", (), {"operation_id": str(task["id"])})()
        return self.lookup_budget_receipt(prepared)


class HttpAuthorizationTests(_StoreBase):
    """§14 HTTP semantics and §16.7 real HTTP authorization via WebGatewayServer."""

    ARGUMENTS = {"invoice_id": "INV-T3"}

    def setUp(self) -> None:
        super().setUp()
        self.events: list[str] = []
        self.service = _FakeRuntimeService(events=self.events)
        self.gateway = WebGateway(GatewayConfig(
            token=TOKEN, actor_id="actor-t3", db_path=self.db,
            app_dir=ROOT / "web" / "app", runtime_service=self.service,
        ))
        original_transition = self.gateway.store.transition_authorization

        def observed_transition(*args, **kwargs):
            result = original_transition(*args, **kwargs)
            if result and kwargs.get("new_state") == "COMPLETED":
                self.events.append("COMPLETED_RESPONSE_COMMITTED")
            return result

        self.gateway.store.transition_authorization = observed_transition

        from online_budget.agent_runtime import RuntimeLifecycleHooks
        original_build = self.gateway.authorization.build_lifecycle

        def observed_lifecycle(task_id, authorization_id):
            hooks = original_build(task_id, authorization_id)

            def wrap(name, callback):
                def call(*args):
                    self.events.append(name)
                    return callback(*args)
                return call

            return RuntimeLifecycleHooks(
                on_gate_passed=wrap("GATE_PASSED", hooks.on_gate_passed),
                before_budget_request=wrap(
                    "BUDGET_INTENT_COMMITTED", hooks.before_budget_request),
                on_budget_applied=wrap(
                    "BUDGET_SUCCESS_EVIDENCE_COMMITTED", hooks.on_budget_applied),
                before_dispatch=wrap(
                    "DISPATCH_INTENT_COMMITTED", hooks.before_dispatch),
                after_dispatch=wrap(
                    "DISPATCH_SUCCESS_EVIDENCE_COMMITTED", hooks.after_dispatch),
            )

        self.gateway.authorization.build_lifecycle = observed_lifecycle
        self.server = WebGatewayServer(("127.0.0.1", 0), self.gateway)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self._stop_server)
        self.host, self.port = self.server.server_address[:2]

    def _stop_server(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def _request(self, method, path, body=None, *, idem=None):
        conn = HTTPConnection(self.host, self.port, timeout=30)
        headers = {"Authorization": f"Bearer {TOKEN}"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        if idem:
            headers["Idempotency-Key"] = idem
        conn.request(method, path, json.dumps(body) if body is not None else None, headers)
        resp = conn.getresponse()
        raw = resp.read()
        status = resp.status
        conn.close()
        try:
            return status, json.loads(raw)
        except ValueError:
            return status, raw.decode("utf-8", "replace")

    def _create_http_task(self, *, arguments=None, extra=None):
        from online_budget.tool_binding import arguments_digest
        args = arguments or self.ARGUMENTS
        d = arguments_digest(args)
        payload = {
            "parent_task_id": None, "op": "invoice_review", "target": "invoice",
            "resource": "res-t3", "requested_cost": 1,
            "arguments_digest": d[7:] if d.startswith("sha256:") else d,
            "assigned_agent_id": AGENT_ID,
        }
        if extra:
            payload.update(extra)
        status, task = self._request("POST", "/tasks", payload, idem=str(uuid.uuid4()))
        self.assertEqual(status, 201, task)
        return task

    def _authorize(self, task_id, *, arguments=None, proof_bundle=None):
        from unittest.mock import patch
        # Use the same proof bundle builder as hook tests.
        bundle = proof_bundle or LifecycleHookOrderTests._proof_bundle(arguments or self.ARGUMENTS)
        return self._request(
            "POST", f"/tasks/{task_id}/authorize",
            {"arguments": arguments or self.ARGUMENTS, "proof_bundle": bundle},
        )

    def test_full_authorization_reaches_completed_with_ordered_evidence(self) -> None:
        task = self._create_http_task()
        status, body = self._authorize(task["id"])
        self.assertEqual(status, 200, body)
        self.assertEqual(body["state"], "COMPLETED", body)
        self.assertEqual(body["operation_id"], task["id"])
        self.assertIn("authorization_id", body)
        self.assertIn("result", body)
        with self.gateway.store.connection() as connection:
            evidence = self.gateway.store.list_effect_evidence(
                connection, body["authorization_id"])
        kinds = [e["evidence_kind"] for e in evidence]
        self.assertIn("DIAGNOSTIC", kinds)  # gate + intents
        self.assertEqual(sum(1 for e in evidence if e["evidence_kind"] == "SUCCESS_RECEIPT"), 2)
        self.assertLess(self.events.index("COORDINATOR_CONSUME_REQUEST"),
                        self.events.index("EXECUTOR_EXECUTE"))

    def test_repeat_request_returns_saved_result_no_double_effect(self) -> None:
        task = self._create_http_task()
        status1, body1 = self._authorize(task["id"])
        self.assertEqual(status1, 200, body1)
        status2, body2 = self._authorize(task["id"])
        self.assertEqual(status2, 200, body2)
        self.assertTrue(body2.get("replayed"))
        self.assertEqual(self.service.dispatch_calls, 1)

    def test_different_payload_returns_conflict(self) -> None:
        task = self._create_http_task()
        self._authorize(task["id"])
        status, body = self._authorize(
            task["id"], arguments={"invoice_id": "DIFFERENT"})
        self.assertEqual(status, 400, body)  # arguments digest mismatch precedes payload

    def test_credential_bind_and_digest_in_payload(self) -> None:
        env = _make_envelope(delegation_id=str(uuid.uuid4()), child_agent_id=AGENT_ID)
        wire, digest = _signed_wire(env)
        task = self._create_http_task(extra={
            "delegation_id": env.delegation_id,
            "parent_delegation_credential_wire_b64": base64.b64encode(wire).decode("ascii"),
        })
        self.assertEqual(task["delegation_id"], env.delegation_id)
        self.assertNotIn("credential_wire", json.dumps(task))
        with self.gateway.store.connection() as connection:
            cred = self.gateway.store.get_delegation_credential(connection, env.delegation_id)
        self.assertEqual(cred["credential_wire"], wire)
        self.assertEqual(cred["parent_delegation_digest"], digest)
        status, body = self._authorize(task["id"])
        self.assertEqual(status, 200, body)
        self.assertEqual(body["state"], "COMPLETED")

    def test_credential_field_pair_required(self) -> None:
        from online_budget.tool_binding import arguments_digest
        d = arguments_digest(self.ARGUMENTS)
        status, body = self._request("POST", "/tasks", {
            "parent_task_id": None, "op": "invoice_review", "target": "invoice",
            "resource": "res-t3", "requested_cost": 1,
            "arguments_digest": d[7:] if d.startswith("sha256:") else d,
            "assigned_agent_id": AGENT_ID, "delegation_id": str(uuid.uuid4()),
        }, idem=str(uuid.uuid4()))
        self.assertEqual(status, 400, body)

    def test_concurrent_requests_execute_once(self) -> None:
        task = self._create_http_task()

        def fire():
            return self._authorize(task["id"])

        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(lambda _: fire(), range(4)))
        self.assertEqual(self.service.bind_calls, 1)
        self.assertEqual(self.service.consume_calls, 1)
        self.assertEqual(self.service.dispatch_calls, 1)
        completed = sum(1 for s, b in results if s == 200 and b.get("state") == "COMPLETED")
        self.assertGreaterEqual(completed, 1)

    def test_unknown_terminal_rejects_new_side_effects(self) -> None:
        task = self._create_http_task()
        from web.runtime_execution import authorization_payload_digest as apd
        with self.gateway.store.connection() as connection:
            real_task = self.gateway.store.get_task(connection, task["id"])
        digest = apd(task=real_task, arguments=self.ARGUMENTS,
                     proof_bundle=LifecycleHookOrderTests._proof_bundle(self.ARGUMENTS),
                     delegation_id=None, credential_digest=None)
        self._seed_attempt(task["id"], state="UNKNOWN", payload_digest=digest,
                           budget="CONFIRMED_APPLIED")
        status, body = self._authorize(task["id"])
        self.assertEqual(status, 409, body)
        self.assertEqual(body["error"]["state"], "UNKNOWN")
        self.assertEqual(self.service.dispatch_calls, 0)

    def test_http_event_order_includes_response_commit(self) -> None:
        task = self._create_http_task()
        status, body = self._authorize(task["id"])
        self.assertEqual(status, 200, body)
        self.assertEqual(self.events, [
            "GATE_PASSED",
            "BUDGET_INTENT_COMMITTED",
            "COORDINATOR_CONSUME_REQUEST",
            "BUDGET_RECEIPT_VERIFIED",
            "BUDGET_SUCCESS_EVIDENCE_COMMITTED",
            "DISPATCH_INTENT_COMMITTED",
            "EXECUTOR_EXECUTE",
            "DISPATCH_SUCCESS_EVIDENCE_COMMITTED",
            "COMPLETED_RESPONSE_COMMITTED",
        ])
        self.assertEqual(self.service.consume_calls, 1)
        self.assertEqual(self.service.dispatch_calls, 1)

    def test_same_arguments_different_proof_bundle_is_conflict(self) -> None:
        task = self._create_http_task()
        status, body = self._authorize(task["id"])
        self.assertEqual(status, 200, body)
        other = LifecycleHookOrderTests._proof_bundle(self.ARGUMENTS)
        other["vk_set_id"] = "vk-t3-alternate"
        status, conflict = self._authorize(task["id"], proof_bundle=other)
        self.assertEqual(status, 409, conflict)
        self.assertEqual(conflict["error"]["code"], "PAYLOAD_CONFLICT")
        self.assertEqual(self.service.consume_calls, 1)
        self.assertEqual(self.service.dispatch_calls, 1)

    def test_pc35_safe_retry_keeps_identity_and_skips_rebind(self) -> None:
        from web.runtime_execution import authorization_payload_digest as apd
        task = self._create_http_task()
        bundle = LifecycleHookOrderTests._proof_bundle(self.ARGUMENTS)
        with self.gateway.store.connection() as connection:
            stored = self.gateway.store.get_task(connection, task["id"])
        digest = apd(task=stored, arguments=self.ARGUMENTS, proof_bundle=bundle,
                     delegation_id=None, credential_digest=None)
        original = self._seed_attempt(
            task["id"], state="FAILED_RETRYABLE", payload_digest=digest,
            version=2, attempt_no=1,
        )
        status, body = self._authorize(task["id"])
        self.assertEqual(status, 200, body)
        self.assertEqual(body["state"], "COMPLETED")
        self.assertEqual(body["authorization_id"], original["authorization_id"])
        self.assertEqual(body["operation_id"], task["id"])
        self.assertEqual(body["attempt_no"], 2)
        self.assertEqual(self.service.bind_calls, 0)  # no second lease registration
        self.assertEqual(self.service.consume_calls, 1)
        self.assertEqual(self.service.dispatch_calls, 1)

    def test_pc35_retry_with_budget_effect_is_rejected(self) -> None:
        from web.runtime_execution import authorization_payload_digest as apd
        task = self._create_http_task()
        bundle = LifecycleHookOrderTests._proof_bundle(self.ARGUMENTS)
        with self.gateway.store.connection() as connection:
            stored = self.gateway.store.get_task(connection, task["id"])
        digest = apd(task=stored, arguments=self.ARGUMENTS, proof_bundle=bundle,
                     delegation_id=None, credential_digest=None)
        attempt = self._seed_attempt(
            task["id"], state="FAILED_RETRYABLE", payload_digest=digest,
            budget="INTENT_RECORDED", version=2,
        )
        with self.gateway.store.connection(immediate=True) as connection:
            self.gateway.store.append_effect_evidence(connection, record={
                "evidence_id": str(uuid.uuid4()),
                "authorization_id": attempt["authorization_id"],
                "effect_type": "BUDGET", "effect_status": "INTENT_RECORDED",
                "evidence_kind": "DIAGNOSTIC", "lookup_operation_id": task["id"],
                "evidence_payload": "{}", "evidence_digest": "sha256:" + "33" * 32,
                "observed_at": "2026-01-01T00:00:00Z", "verification_status": "VERIFIED",
            })
        status, body = self._authorize(task["id"])
        self.assertEqual(status, 409, body)
        self.assertEqual(body["error"]["code"], "RETRY_NOT_SAFE")
        self.assertEqual(self.service.consume_calls, 0)
        self.assertEqual(self.service.dispatch_calls, 0)

    def test_pc40_post_budget_dispatch_denial_stays_unknown(self) -> None:
        task = self._create_http_task()
        self.service.fail_dispatch = True
        status, body = self._authorize(task["id"])
        self.assertEqual(status, 403, body)
        with self.gateway.store.connection() as connection:
            attempt = self.gateway.store.get_authorization_attempt(connection, task["id"])
            evidence = self.gateway.store.list_effect_evidence(
                connection, body["authorization_id"] if "authorization_id" in body
                else attempt["authorization_id"])
        self.assertEqual(attempt["state"], "UNKNOWN")
        self.assertEqual(attempt["budget_effect_status"], "CONFIRMED_APPLIED")
        self.assertEqual(attempt["dispatch_effect_status"], "UNKNOWN")
        self.assertTrue(any(
            e["effect_type"] == "BUDGET"
            and e["effect_status"] == "CONFIRMED_APPLIED"
            for e in evidence
        ))
        self.assertEqual(self.service.consume_calls, 1)
        self.assertEqual(self.service.dispatch_calls, 1)

    def test_pc23_budget_consumed_resume_dispatches_once_without_reconsume(self) -> None:
        from web.runtime_execution import authorization_payload_digest as apd
        task = self._create_http_task()
        bundle = LifecycleHookOrderTests._proof_bundle(self.ARGUMENTS)
        with self.gateway.store.connection() as connection:
            stored = self.gateway.store.get_task(connection, task["id"])
        digest = apd(task=stored, arguments=self.ARGUMENTS, proof_bundle=bundle,
                     delegation_id=None, credential_digest=None)
        attempt = self._seed_attempt(
            task["id"], state="BUDGET_CONSUMED", payload_digest=digest,
            budget="CONFIRMED_APPLIED", version=3,
        )
        status, body = self._authorize(task["id"])
        self.assertEqual(status, 200, body)
        self.assertEqual(body["state"], "COMPLETED")
        self.assertTrue(body.get("resumed"))
        self.assertEqual(body["authorization_id"], attempt["authorization_id"])
        self.assertEqual(self.service.consume_calls, 0)
        self.assertEqual(self.service.dispatch_calls, 1)
        self.assertNotIn("COORDINATOR_CONSUME_REQUEST", self.events)

    def _seed_budget_consumed_with_receipt(self, *, receipt=None, **evidence_kwargs):
        from web.runtime_execution import authorization_payload_digest as apd
        task = self._create_http_task()
        bundle = LifecycleHookOrderTests._proof_bundle(self.ARGUMENTS)
        with self.gateway.store.connection() as connection:
            stored = self.gateway.store.get_task(connection, task["id"])
        digest = apd(task=stored, arguments=self.ARGUMENTS, proof_bundle=bundle,
                     delegation_id=None, credential_digest=None)
        attempt = self._seed_attempt(
            task["id"], state="BUDGET_CONSUMED", payload_digest=digest,
            budget="CONFIRMED_APPLIED", version=3,
        )
        payload_receipt = receipt if receipt is not None else _budget_receipt(task["id"])
        with self.gateway.store.connection(immediate=True) as connection:
            self.gateway.store.append_effect_evidence(
                connection, record=_lookup_evidence_record(
                    authorization_id=attempt["authorization_id"],
                    operation_id=task["id"], receipt=payload_receipt,
                    **evidence_kwargs,
                ),
            )
        self.service.receipt_cache = False
        return task, bundle, attempt

    def test_r1_evidence_receipt_resumes_dispatch_when_adapter_cache_missing(self) -> None:
        task, _, attempt = self._seed_budget_consumed_with_receipt()
        status, body = self._authorize(task["id"])
        self.assertEqual(status, 200, body)
        self.assertEqual(body["state"], "COMPLETED")
        self.assertEqual(body["budget_receipt_source"], "WEB_EVIDENCE")
        self.assertEqual(body["authorization_id"], attempt["authorization_id"])
        self.assertEqual(body["operation_id"], task["id"])
        self.assertEqual(body["attempt_no"], 1)
        self.assertEqual(self.service.consume_calls, 0)
        self.assertEqual(self.service.dispatch_calls, 1)
        self.assertNotIn("COORDINATOR_CONSUME_REQUEST", self.events)
        with self.gateway.store.connection() as connection:
            loaded = self.gateway.store.get_authorization_attempt(connection, task["id"])
            evidence = self.gateway.store.list_effect_evidence(
                connection, attempt["authorization_id"])
        self.assertEqual(loaded["state"], "COMPLETED")
        self.assertTrue(any(
            e["evidence_kind"] == "DIAGNOSTIC"
            and "BUDGET_RECEIPT_RECOVERED_FROM_WEB_EVIDENCE" in e["evidence_payload"]
            for e in evidence
        ))

    def test_r1_evidence_digest_mismatch_fails_closed(self) -> None:
        task, _, attempt = self._seed_budget_consumed_with_receipt(digest_mismatch=True)
        status, body = self._authorize(task["id"])
        self.assertEqual(status, 409, body)
        self.assertEqual(body["error"]["code"], "BUDGET_RECEIPT_EVIDENCE_INVALID")
        self.assertEqual(self.service.consume_calls, 0)
        self.assertEqual(self.service.dispatch_calls, 0)
        with self.gateway.store.connection() as connection:
            loaded = self.gateway.store.get_authorization_attempt(connection, task["id"])
        self.assertEqual(loaded["state"], "BUDGET_CONSUMED")
        self.assertEqual(loaded["authorization_id"], attempt["authorization_id"])

    def test_r1_receipt_operation_id_mismatch_fails_closed(self) -> None:
        task, _, _ = self._seed_budget_consumed_with_receipt(
            receipt=_budget_receipt(str(uuid.uuid4())))
        status, body = self._authorize(task["id"])
        self.assertEqual(status, 409, body)
        self.assertEqual(body["error"]["code"], "BUDGET_RECEIPT_EVIDENCE_INVALID")
        self.assertEqual(self.service.consume_calls, 0)
        self.assertEqual(self.service.dispatch_calls, 0)

    def test_r1_weak_evidence_never_resumes_dispatch(self) -> None:
        task, _, _ = self._seed_budget_consumed_with_receipt(
            receipt=None, evidence_kind="LOOKUP_NOT_FOUND",
            verification="NOT_VERIFIED", effect_status="INTENT_RECORDED",
        )
        status, body = self._authorize(task["id"])
        self.assertEqual(status, 409, body)
        self.assertEqual(body["error"]["code"], "BUDGET_RECEIPT_EVIDENCE_INVALID")
        self.assertEqual(self.service.consume_calls, 0)
        self.assertEqual(self.service.dispatch_calls, 0)

    def test_r4_historical_dispatch_intent_blocks_safe_retry(self) -> None:
        from web.runtime_execution import authorization_payload_digest as apd
        task = self._create_http_task()
        bundle = LifecycleHookOrderTests._proof_bundle(self.ARGUMENTS)
        with self.gateway.store.connection() as connection:
            stored = self.gateway.store.get_task(connection, task["id"])
        digest = apd(task=stored, arguments=self.ARGUMENTS, proof_bundle=bundle,
                     delegation_id=None, credential_digest=None)
        attempt = self._seed_attempt(
            task["id"], state="FAILED_RETRYABLE", payload_digest=digest,
            version=2, dispatch="NOT_ATTEMPTED",
        )
        with self.gateway.store.connection(immediate=True) as connection:
            self.gateway.store.append_effect_evidence(connection, record={
                "evidence_id": str(uuid.uuid4()),
                "authorization_id": attempt["authorization_id"],
                "effect_type": "DISPATCH", "effect_status": "INTENT_RECORDED",
                "evidence_kind": "DIAGNOSTIC", "lookup_operation_id": task["id"],
                "evidence_payload": '{"event":"DISPATCH_INTENT_COMMITTED"}',
                "evidence_digest": "sha256:" + "66" * 32,
                "observed_at": "2026-01-01T00:00:00Z",
                "verification_status": "VERIFIED",
            })
        status, body = self._authorize(task["id"])
        self.assertEqual(status, 409, body)
        self.assertEqual(body["error"]["code"], "RETRY_NOT_SAFE")
        self.assertEqual(self.service.consume_calls, 0)
        self.assertEqual(self.service.dispatch_calls, 0)

    def test_r4_unknown_with_dispatch_intent_never_redispatches(self) -> None:
        from web.runtime_execution import authorization_payload_digest as apd
        task = self._create_http_task()
        bundle = LifecycleHookOrderTests._proof_bundle(self.ARGUMENTS)
        with self.gateway.store.connection() as connection:
            stored = self.gateway.store.get_task(connection, task["id"])
        digest = apd(task=stored, arguments=self.ARGUMENTS, proof_bundle=bundle,
                     delegation_id=None, credential_digest=None)
        attempt = self._seed_attempt(
            task["id"], state="UNKNOWN", payload_digest=digest,
            version=3, budget="CONFIRMED_APPLIED", dispatch="UNKNOWN",
        )
        with self.gateway.store.connection(immediate=True) as connection:
            self.gateway.store.append_effect_evidence(connection, record={
                "evidence_id": str(uuid.uuid4()),
                "authorization_id": attempt["authorization_id"],
                "effect_type": "DISPATCH", "effect_status": "INTENT_RECORDED",
                "evidence_kind": "DIAGNOSTIC", "lookup_operation_id": task["id"],
                "evidence_payload": '{"event":"DISPATCH_INTENT_COMMITTED"}',
                "evidence_digest": "sha256:" + "77" * 32,
                "observed_at": "2026-01-01T00:00:00Z",
                "verification_status": "VERIFIED",
            })
        status, body = self._authorize(task["id"])
        self.assertEqual(status, 409, body)
        self.assertEqual(body["error"]["code"], "AUTHORIZATION_IN_TERMINAL_STATE")
        self.assertEqual(self.service.consume_calls, 0)
        self.assertEqual(self.service.dispatch_calls, 0)

    def test_credential_transport_rejects_malformed_inputs_and_child_mismatch(self) -> None:
        from online_budget.tool_binding import arguments_digest

        def task_payload(**extra):
            d = arguments_digest(self.ARGUMENTS)
            body = {
                "parent_task_id": None, "op": "invoice_review", "target": "invoice",
                "resource": "res-t3", "requested_cost": 1,
                "arguments_digest": d[7:] if d.startswith("sha256:") else d,
                "assigned_agent_id": AGENT_ID,
            }
            body.update(extra)
            return body

        bad_cases = [
            task_payload(delegation_id=str(uuid.uuid4()),
                         parent_delegation_credential_wire_b64="!!!not-base64!!!"),
            task_payload(delegation_id=str(uuid.uuid4()),
                         parent_delegation_credential_wire_b64=base64.b64encode(b"short").decode()),
        ]
        for body in bad_cases:
            status, result = self._request(
                "POST", "/tasks", body, idem=str(uuid.uuid4()))
            self.assertEqual(status, 400, result)

        mismatch_env = _make_envelope(
            delegation_id=str(uuid.uuid4()), child_agent_id=str(uuid.uuid4()))
        wire, _ = _signed_wire(mismatch_env)
        status, result = self._request("POST", "/tasks", task_payload(
            delegation_id=mismatch_env.delegation_id,
            parent_delegation_credential_wire_b64=base64.b64encode(wire).decode("ascii"),
        ), idem=str(uuid.uuid4()))
        self.assertEqual(status, 400, result)

        wrong_id_env = _make_envelope(delegation_id=str(uuid.uuid4()))
        wire, _ = _signed_wire(wrong_id_env)
        status, result = self._request("POST", "/tasks", task_payload(
            delegation_id=str(uuid.uuid4()),
            parent_delegation_credential_wire_b64=base64.b64encode(wire).decode("ascii"),
        ), idem=str(uuid.uuid4()))
        self.assertEqual(status, 400, result)

    def test_credential_wire_never_leaks_or_becomes_trusted(self) -> None:
        env = _make_envelope(delegation_id=str(uuid.uuid4()), child_agent_id=AGENT_ID)
        wire, _ = _signed_wire(env)
        task = self._create_http_task(extra={
            "delegation_id": env.delegation_id,
            "parent_delegation_credential_wire_b64": base64.b64encode(wire).decode("ascii"),
        })
        status, fetched = self._request("GET", f"/tasks/{task['id']}")
        self.assertEqual(status, 200, fetched)
        status, audit = self._request("GET", "/audit")
        self.assertEqual(status, 200, audit)
        self.assertNotIn(base64.b64encode(wire).decode("ascii"), json.dumps([fetched, audit]))
        self.assertFalse(task.get("cryptographic_authorization_verified", False))


class RecoveryAndLookupTests(_StoreBase):
    """§12 Lookup four cases and §13 restart recovery."""

    def test_budget_submitting_lookup_found_recovers_to_consumed(self) -> None:
        task = self._seed_task()
        att = self._seed_attempt(task["id"], state="BUDGET_SUBMITTING",
                                 budget="INTENT_RECORDED", version=2)
        gateway = WebGateway(GatewayConfig(
            token=TOKEN, db_path=self.db, app_dir=ROOT / "web" / "app",
            runtime_service=_FakeRuntimeService(events=[], lookup_found=True),
        ))
        result = gateway.recover_pending_authorizations()
        self.assertGreater(result["budget_submitting_recovered"], 0)
        with self.store.connection() as connection:
            loaded = self.store.get_authorization_attempt(connection, task["id"])
        self.assertEqual(loaded["state"], "BUDGET_CONSUMED")
        self.assertEqual(loaded["budget_effect_status"], "CONFIRMED_APPLIED")
        with self.store.connection() as connection:
            ev = self.store.list_effect_evidence(connection, att["authorization_id"])
        self.assertTrue(any(e["evidence_kind"] == "LOOKUP_RECEIPT" for e in ev))

    def test_budget_submitting_lookup_not_found_becomes_unknown(self) -> None:
        task = self._seed_task()
        att = self._seed_attempt(task["id"], state="BUDGET_SUBMITTING",
                                 budget="INTENT_RECORDED", version=2)
        gateway = WebGateway(GatewayConfig(
            token=TOKEN, db_path=self.db, app_dir=ROOT / "web" / "app",
            runtime_service=_FakeRuntimeService(events=[], lookup_found=False),
        ))
        gateway.recover_pending_authorizations()
        with self.store.connection() as connection:
            loaded = self.store.get_authorization_attempt(connection, task["id"])
            ev = self.store.list_effect_evidence(connection, att["authorization_id"])
        self.assertEqual(loaded["state"], "UNKNOWN")
        self.assertNotEqual(loaded["budget_effect_status"], "CONFIRMED_NOT_APPLIED")
        self.assertTrue(any(e["evidence_kind"] == "LOOKUP_NOT_FOUND" for e in ev))

    def test_dispatch_submitting_recovery_becomes_unknown_no_redispatch(self) -> None:
        task = self._seed_task()
        self._seed_attempt(task["id"], state="DISPATCH_SUBMITTING",
                           budget="CONFIRMED_APPLIED", dispatch="INTENT_RECORDED", version=3)
        gateway = WebGateway(GatewayConfig(
            token=TOKEN, db_path=self.db, app_dir=ROOT / "web" / "app",
            runtime_service=_FakeRuntimeService(events=[]),
        ))
        result = gateway.recover_pending_authorizations()
        self.assertGreater(result["dispatch_submitting_unknown"], 0)
        with self.store.connection() as connection:
            loaded = self.store.get_authorization_attempt(connection, task["id"])
        self.assertEqual(loaded["state"], "UNKNOWN")
        # PC-24/PC-34: the dispatch was issued but its outcome cannot be
        # confirmed; the local effect is UNKNOWN, never NOT_ATTEMPTED.
        self.assertEqual(loaded["dispatch_effect_status"], "UNKNOWN")

    def test_received_and_gate_passed_become_retryable(self) -> None:
        t1 = self._seed_task()
        t2 = self._seed_task()
        self._seed_attempt(t1["id"], state="RECEIVED")
        self._seed_attempt(t2["id"], state="GATE_PASSED", version=2)
        gateway = WebGateway(GatewayConfig(
            token=TOKEN, db_path=self.db, app_dir=ROOT / "web" / "app",
            runtime_service=_FakeRuntimeService(events=[]),
        ))
        result = gateway.recover_pending_authorizations()
        self.assertEqual(result["received_to_retryable"], 1)
        self.assertEqual(result["gate_to_retryable"], 1)
        with self.store.connection() as connection:
            self.assertEqual(
                self.store.get_authorization_attempt(connection, t1["id"])["state"],
                "FAILED_RETRYABLE",
            )
            self.assertEqual(
                self.store.get_authorization_attempt(connection, t2["id"])["state"],
                "FAILED_RETRYABLE",
            )

    def test_dispatched_with_response_recovers_completed(self) -> None:
        task = self._seed_task()
        self._seed_attempt(task["id"], state="DISPATCHED", dispatch="CONFIRMED_APPLIED",
                           version=4, response_json='{"status":"EXECUTED","result":{"x":1}}')
        gateway = WebGateway(GatewayConfig(
            token=TOKEN, db_path=self.db, app_dir=ROOT / "web" / "app",
            runtime_service=_FakeRuntimeService(events=[]),
        ))
        result = gateway.recover_pending_authorizations()
        self.assertGreater(result["dispatched_to_completed"], 0)
        with self.store.connection() as connection:
            self.assertEqual(
                self.store.get_authorization_attempt(connection, task["id"])["state"],
                "COMPLETED",
            )

    def test_lookup_with_dispatch_intent_stays_unknown(self) -> None:
        task = self._seed_task()
        att = self._seed_attempt(task["id"], state="BUDGET_SUBMITTING",
                                 budget="INTENT_RECORDED", dispatch="INTENT_RECORDED", version=3)
        with self.store.connection(immediate=True) as connection:
            self.store.append_effect_evidence(connection, record={
                "evidence_id": str(uuid.uuid4()),
                "authorization_id": att["authorization_id"],
                "effect_type": "DISPATCH", "effect_status": "INTENT_RECORDED",
                "evidence_kind": "DIAGNOSTIC", "lookup_operation_id": task["id"],
                "evidence_payload": "{}", "evidence_digest": "sha256:" + "02" * 32,
                "observed_at": "2026-01-01T00:00:00Z", "verification_status": "VERIFIED",
            })
        gateway = WebGateway(GatewayConfig(
            token=TOKEN, db_path=self.db, app_dir=ROOT / "web" / "app",
            runtime_service=_FakeRuntimeService(events=[], lookup_found=True),
        ))
        gateway.recover_pending_authorizations()
        with self.store.connection() as connection:
            loaded = self.store.get_authorization_attempt(connection, task["id"])
        self.assertEqual(loaded["state"], "UNKNOWN")

    def test_pc42_lookup_operation_mismatch_fails_closed(self) -> None:
        task = self._seed_task()
        att = self._seed_attempt(task["id"], state="BUDGET_SUBMITTING",
                                 budget="INTENT_RECORDED", version=2)
        service = _FakeRuntimeService(
            events=[], lookup_found=True, lookup_operation_id=str(uuid.uuid4()))
        gateway = WebGateway(GatewayConfig(
            token=TOKEN, db_path=self.db, app_dir=ROOT / "web" / "app",
            runtime_service=service,
        ))
        gateway.recover_pending_authorizations()
        with self.store.connection() as connection:
            loaded = self.store.get_authorization_attempt(connection, task["id"])
            evidence = self.store.list_effect_evidence(connection, att["authorization_id"])
        self.assertEqual(loaded["state"], "UNKNOWN")
        self.assertEqual(loaded["budget_effect_status"], "UNKNOWN")
        self.assertEqual(service.consume_calls, 0)
        self.assertTrue(any(
            e["evidence_kind"] == "DIAGNOSTIC"
            and e["verification_status"] == "UNVERIFIABLE"
            for e in evidence
        ))

    def test_pc42_lookup_timeout_and_disconnect_stay_unknown(self) -> None:
        for error, expected_kind in (
            (TimeoutError("lookup timeout"), "TIMEOUT"),
            (ConnectionError("connection lost"), "CONNECTION_LOST"),
        ):
            with self.subTest(kind=expected_kind):
                db = Path(self.tmp) / f"lookup-{expected_kind}.sqlite3"
                store = WebStore(db)
                store.initialize()
                with store.connection(immediate=True) as connection:
                    store.insert_agent(connection, {
                        "id": AGENT_ID, "name": "a", "owner_id": PARENT_AGENT_ID,
                        "public_key_ref": "pk", "agent_commitment": None,
                        "status": "ACTIVE", "created_at": "2026-01-01T00:00:00Z",
                        "updated_at": "2026-01-01T00:00:00Z",
                    })
                record = {
                    "id": str(uuid.uuid4()), "parent_task_id": None, "subtask_index": None,
                    "root_task_commitment": "aa" * 32, "subtask_commitment": None,
                    "assignment_commitment": None, "task_commitment": "bb" * 32,
                    "assigned_agent_id": AGENT_ID, "op": "invoice_review",
                    "target": "invoice", "resource": "res-1", "role": None,
                    "requested_cost": 1, "arguments_digest": "cc" * 32,
                    "status": "ASSIGNED", "created_at": "2026-01-01T00:00:00Z",
                    "delegation_id": None,
                }
                with store.connection(immediate=True) as connection:
                    store.insert_task(connection, record)
                    store.insert_authorization_attempt(connection, record={
                        "task_id": record["id"], "authorization_id": str(uuid.uuid4()),
                        "operation_id": record["id"], "payload_digest": "sha256:" + "dd" * 32,
                        "attempt_no": 1, "state": "BUDGET_SUBMITTING", "state_version": 2,
                        "budget_effect_status": "INTENT_RECORDED",
                        "dispatch_effect_status": "NOT_ATTEMPTED", "response_json": None,
                        "last_error_code": None, "created_at": "2026-01-01T00:00:00Z",
                        "updated_at": "2026-01-01T00:00:00Z",
                    })
                service = _FakeRuntimeService(events=[], lookup_error=error)
                gateway = WebGateway(GatewayConfig(
                    token=TOKEN, db_path=db, app_dir=ROOT / "web" / "app",
                    runtime_service=service,
                ))
                gateway.recover_pending_authorizations()
                with store.connection() as connection:
                    loaded = store.get_authorization_attempt(connection, record["id"])
                self.assertEqual(loaded["state"], "UNKNOWN")
                self.assertEqual(loaded["budget_effect_status"], "UNKNOWN")
                self.assertEqual(service.consume_calls, 0)

    def test_failed_terminal_lookup_conflict_keeps_state_and_records_review(self) -> None:
        task = self._seed_task()
        att = self._seed_attempt(task["id"], state="FAILED_TERMINAL",
                                 budget="INTENT_RECORDED", version=2)
        gateway = WebGateway(GatewayConfig(
            token=TOKEN, db_path=self.db, app_dir=ROOT / "web" / "app",
            runtime_service=_FakeRuntimeService(events=[], lookup_found=True),
        ))
        gateway.recover_pending_authorizations()
        with self.store.connection() as connection:
            loaded = self.store.get_authorization_attempt(connection, task["id"])
            evidence = self.store.list_effect_evidence(connection, att["authorization_id"])
        self.assertEqual(loaded["state"], "FAILED_TERMINAL")
        self.assertEqual(loaded["state_version"], 2)  # terminal state not rewritten
        conflict = [e for e in evidence if json.loads(e["evidence_payload"]).get("conflict")]
        self.assertEqual(len(conflict), 1)
        self.assertTrue(json.loads(conflict[0]["evidence_payload"])["manual_review_required"])

    def test_server_constructor_runs_recovery_before_accepting_requests(self) -> None:
        task = self._seed_task()
        self._seed_attempt(task["id"], state="DISPATCH_SUBMITTING",
                           budget="CONFIRMED_APPLIED", dispatch="INTENT_RECORDED",
                           version=3)
        service = _FakeRuntimeService(events=[])
        gateway = WebGateway(GatewayConfig(
            token=TOKEN, db_path=self.db, app_dir=ROOT / "web" / "app",
            runtime_service=service,
        ))
        # No serve_forever() call: constructor alone must have recovered it.
        server = WebGatewayServer(("127.0.0.1", 0), gateway)
        server.server_close()
        with self.store.connection() as connection:
            loaded = self.store.get_authorization_attempt(connection, task["id"])
        self.assertEqual(loaded["state"], "UNKNOWN")
        self.assertEqual(loaded["dispatch_effect_status"], "UNKNOWN")
        self.assertEqual(service.dispatch_calls, 0)

    def test_dispatched_without_response_becomes_unknown(self) -> None:
        task = self._seed_task()
        self._seed_attempt(task["id"], state="DISPATCHED",
                           budget="CONFIRMED_APPLIED", dispatch="CONFIRMED_APPLIED",
                           version=4, response_json=None)
        gateway = WebGateway(GatewayConfig(
            token=TOKEN, db_path=self.db, app_dir=ROOT / "web" / "app",
            runtime_service=_FakeRuntimeService(events=[]),
        ))
        gateway.recover_pending_authorizations()
        with self.store.connection() as connection:
            loaded = self.store.get_authorization_attempt(connection, task["id"])
        self.assertEqual(loaded["state"], "UNKNOWN")
        self.assertEqual(loaded["budget_effect_status"], "CONFIRMED_APPLIED")
        self.assertEqual(loaded["dispatch_effect_status"], "CONFIRMED_APPLIED")


_R1_E2E_ENABLED = (
    os.environ.get(REAL_E2E_ENV) == "1"
    or os.environ.get("P2_5_1_WEB_AUTH_E2E") == "1"
)


@unittest.skipUnless(
    _R1_E2E_ENABLED,
    f"set P2_5_1_WEB_AUTH_E2E=1 or {REAL_E2E_ENV}=1 "
    "to run the real T3 authorization state-machine E2E",
)
class RealAuthorizationStateMachineE2E(_RealHttpE2EBase):
    # The frozen real-stack base is gated by P2_5_1_RUNTIME_HTTP_E2E. R1 adds
    # the task-specified P2_5_1_WEB_AUTH_E2E alias without editing that file.
    if os.environ.get("P2_5_1_WEB_AUTH_E2E") == "1":
        __unittest_skip__ = False
        __unittest_skip_why__ = None
    """§16.7 real Web/Runtime/Coordinator/Executor/CLI end-to-end paths.

    Reuses the frozen real-stack harness from test_web_runtime_http_e2e.py and
    adds T3 state/effect assertions plus PC-8/18/23/24/33/34 crash windows.
    """

    def _payload_digest(self, context: dict[str, Any]) -> str:
        with self.gateway.store.connection() as connection:
            task = self.gateway.store.get_task(connection, context["task"]["id"])
        return authorization_payload_digest(
            task=task, arguments=REAL_ARGUMENTS, proof_bundle=context["request"],
            delegation_id=task.get("delegation_id"), credential_digest=None,
        )

    def _seed_attempt(self, context: dict[str, Any], *, state: str, version: int,
                      budget: str, dispatch: str) -> str:
        task_id = context["task"]["id"]
        authorization_id = str(uuid.uuid4())
        with self.gateway.store.connection(immediate=True) as connection:
            self.gateway.store.insert_authorization_attempt(connection, record={
                "task_id": task_id, "authorization_id": authorization_id,
                "operation_id": task_id, "payload_digest": self._payload_digest(context),
                "attempt_no": 1, "state": state, "state_version": version,
                "budget_effect_status": budget, "dispatch_effect_status": dispatch,
                "response_json": None, "last_error_code": None,
                "created_at": "2026-01-01T00:00:00Z",
                "updated_at": "2026-01-01T00:00:00Z",
            })
            self.gateway.store.append_effect_evidence(connection, record={
                "evidence_id": str(uuid.uuid4()),
                "authorization_id": authorization_id,
                "effect_type": "BUDGET", "effect_status": budget,
                "evidence_kind": "DIAGNOSTIC", "lookup_operation_id": task_id,
                "evidence_payload": json.dumps({"event": "SEEDED_CRASH_WINDOW"}),
                "evidence_digest": "sha256:" + "44" * 32,
                "observed_at": "2026-01-01T00:00:00Z",
                "verification_status": "NOT_VERIFIED",
            })
        return authorization_id

    def _restart_gateway(self) -> None:
        """Restart the real Web stack; the new server runs recovery in __init__."""
        self.web_server.shutdown()
        config = dataclasses.replace(
            self.web_config, runtime_service=self.runtime_service)
        gateway = WebGateway(config)
        server = WebGatewayServer(("127.0.0.1", 0), gateway)
        self._start_http_server(server)
        self.host, self.port = server.server_address[:2]
        self.gateway = gateway
        self.web_server = server

    def test_real_http_state_machine_completes_and_replays(self) -> None:
        context = self._bootstrap()
        status, body = self._authorize(context["task"]["id"], context["request"])
        self.assertEqual(status, 200, body)
        self.assertEqual(body["state"], "COMPLETED", body)
        self.assertEqual(body["status"], "EXECUTED")
        self.assertEqual(body["budget_effect_status"], "CONFIRMED_APPLIED")
        self.assertEqual(body["dispatch_effect_status"], "CONFIRMED_APPLIED")
        self.assertEqual(self._budget_used(), 1)
        self.assertEqual(self.dispatch_calls, ["invoice_review"])
        with self.gateway.store.connection() as connection:
            attempt = self.gateway.store.get_authorization_attempt(
                connection, context["task"]["id"])
            evidence = self.gateway.store.list_effect_evidence(
                connection, body["authorization_id"])
        self.assertEqual(attempt["state_version"], 7)
        kinds = [e["evidence_kind"] for e in evidence]
        self.assertGreaterEqual(kinds.count("SUCCESS_RECEIPT"), 2)

        repeat_status, repeat = self._authorize(
            context["task"]["id"], context["request"])
        self.assertEqual(repeat_status, 200, repeat)
        self.assertEqual(repeat["state"], "COMPLETED")
        self.assertTrue(repeat.get("replayed"))
        self.assertEqual(self._budget_used(), 1)
        self.assertEqual(self.dispatch_calls, ["invoice_review"])
        self.assertEqual(self._audit_for(context["task"]["id"])["result"], "EXECUTED")

    def test_pc8_pc18_real_http_concurrent_requests_effect_once(self) -> None:
        context = self._bootstrap()

        def fire():
            return self._authorize(context["task"]["id"], context["request"])

        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(lambda _: fire(), range(4)))
        # A request arriving before the attempt row exists receives 409; once
        # the attempt exists, duplicates report the persisted state with 200.
        self.assertTrue(all(status in (200, 409) for status, _ in results), results)
        self.assertTrue(any(
            body.get("state") == "COMPLETED" for status, body in results if status == 200
        ))
        self.assertEqual(self._budget_used(), 1)
        self.assertEqual(self.dispatch_calls, ["invoice_review"])

    def test_pc23_pc33_real_http_budget_intent_crash_lookup_no_reconsume(self) -> None:
        context = self._bootstrap()
        self._seed_attempt(context, state="BUDGET_SUBMITTING", version=2,
                           budget="INTENT_RECORDED", dispatch="NOT_ATTEMPTED")
        self._restart_gateway()
        with self.gateway.store.connection() as connection:
            attempt = self.gateway.store.get_authorization_attempt(
                connection, context["task"]["id"])
        self.assertEqual(attempt["state"], "UNKNOWN")
        self.assertEqual(attempt["budget_effect_status"], "UNKNOWN")
        self.assertEqual(self._budget_used(), 0)  # no real consume on this path
        status, body = self._authorize(context["task"]["id"], context["request"])
        self.assertEqual(status, 409, body)
        self.assertEqual(self._budget_used(), 0)
        self.assertEqual(self.dispatch_calls, [])

    def test_r1_real_http_evidence_receipt_resume_without_adapter_cache(self) -> None:
        """Real Coordinator consume, lost local cache, Web Evidence recovery."""
        from online_budget.agent_runtime import RuntimeLifecycleHooks
        from web.runtime_execution import AuthorizationEffectDenied

        context = self._bootstrap()
        with self.gateway.store.connection() as connection:
            stored_task = self.gateway.store.get_task(connection, context["task"]["id"])
        prepared = self.runtime_service.prepare_task(task=stored_task)
        self.runtime_service.bind_lease(prepared)

        def stop_before_dispatch() -> None:
            raise AuthorizationEffectDenied("controlled crash before dispatch")

        crash_hooks = RuntimeLifecycleHooks(
            on_gate_passed=lambda: None,
            before_budget_request=lambda: None,
            on_budget_applied=lambda receipt: None,
            before_dispatch=stop_before_dispatch,
            after_dispatch=lambda result: None,
        )
        with self.assertRaises(AuthorizationEffectDenied):
            self.runtime_service.execute_prepared(
                prepared, arguments=REAL_ARGUMENTS, proof_bundle=context["request"],
                lifecycle=crash_hooks,
            )
        self.assertEqual(self._budget_used(), 1)
        self.assertEqual(self.dispatch_calls, [])

        # Simulate Adapter Receipt Cache loss before Web restart.
        with sqlite3.connect(str(prepared.adapter.receipt_cache_path)) as cache:
            cache.execute(
                "DELETE FROM coordinator_receipts WHERE operation_id=?",
                (context["task"]["id"],),
            )
        self.assertIsNone(
            prepared.adapter.coordinator_receipt_for_operation(context["task"]["id"]))

        self._seed_attempt(
            context, state="BUDGET_SUBMITTING", version=2,
            budget="INTENT_RECORDED", dispatch="NOT_ATTEMPTED",
        )
        self._restart_gateway()
        with self.gateway.store.connection() as connection:
            recovered = self.gateway.store.get_authorization_attempt(
                connection, context["task"]["id"])
            evidence = self.gateway.store.list_effect_evidence(
                connection, recovered["authorization_id"])
        self.assertEqual(recovered["state"], "BUDGET_CONSUMED")
        self.assertTrue(any(e["evidence_kind"] == "LOOKUP_RECEIPT" for e in evidence))

        status, body = self._authorize(context["task"]["id"], context["request"])
        self.assertEqual(status, 200, body)
        self.assertEqual(body["state"], "COMPLETED")
        self.assertEqual(body["budget_receipt_source"], "WEB_EVIDENCE")
        self.assertEqual(self._budget_used(), 1)
        self.assertEqual(self.dispatch_calls, ["invoice_review"])

    def test_pc24_pc34_pc41_real_http_dispatch_intent_crash_no_redispatch(self) -> None:
        context = self._bootstrap()
        self._seed_attempt(context, state="DISPATCH_SUBMITTING", version=4,
                           budget="CONFIRMED_APPLIED", dispatch="INTENT_RECORDED")
        before_budget = self._budget_used()
        self._restart_gateway()
        with self.gateway.store.connection() as connection:
            attempt = self.gateway.store.get_authorization_attempt(
                connection, context["task"]["id"])
        self.assertEqual(attempt["state"], "UNKNOWN")
        self.assertEqual(attempt["budget_effect_status"], "CONFIRMED_APPLIED")
        self.assertEqual(attempt["dispatch_effect_status"], "UNKNOWN")
        status, body = self._authorize(context["task"]["id"], context["request"])
        self.assertEqual(status, 409, body)
        self.assertEqual(self._budget_used(), before_budget)
        self.assertEqual(self.dispatch_calls, [])

    # ---------- PAPER-S1.5-P2: effect failure evidence ----------

    def _attempt(self, context: dict[str, Any]) -> dict[str, Any]:
        with self.gateway.store.connection() as connection:
            attempt = self.gateway.store.get_authorization_attempt(
                connection, context["task"]["id"])
        self.assertIsNotNone(attempt)
        return attempt

    def _evidence(self, context: dict[str, Any]) -> list[dict[str, Any]]:
        attempt = self._attempt(context)
        with self.gateway.store.connection() as connection:
            return self.gateway.store.list_effect_evidence(
                connection, attempt["authorization_id"])

    def test_pc40_a_executor_final_admission_rejects_before_execute_once(self) -> None:
        """Budget is consumed; Executor's second admission check rejects before
        ExecutionStore.execute_once(). The typed denial is classified as
        FAILED_TERMINAL / CONFIRMED_NOT_APPLIED."""
        from online_budget.executor import ToolExecutionDenied

        context = self._bootstrap()
        profile = self.runtime_service.profiles[context["agent_id"]]
        _client, _adapter, executor = self.runtime_service._components(profile)
        execute_once_calls: list[int] = []
        real_execute_once = executor.store.execute_once

        def counted_execute_once(**kwargs):
            execute_once_calls.append(1)
            return real_execute_once(**kwargs)

        executor.store.execute_once = counted_execute_once
        real_admission = executor._verify_admission

        def deny_final_admission(*args, **kwargs):
            raise ToolExecutionDenied("PC-40-A final admission denied before execute_once")

        executor._verify_admission = deny_final_admission
        try:
            status, body = self._authorize(context["task"]["id"], context["request"])
        finally:
            executor._verify_admission = real_admission

        self.assertEqual(status, 403, body)
        self.assertEqual(self.counting_cli.calls, 1)  # real Proof CLI ran once
        self.assertEqual(self._budget_used(), 1)  # real Coordinator consume
        self.assertEqual(execute_once_calls, [])
        self.assertEqual(self.dispatch_calls, [])
        attempt = self._attempt(context)
        # S1.5-P2.1: the typed final-admission denial is now classified as a
        # definite non-effect while the confirmed budget effect is preserved.
        self.assertEqual(attempt["state"], "FAILED_TERMINAL")
        self.assertEqual(attempt["budget_effect_status"], "CONFIRMED_APPLIED")
        self.assertEqual(attempt["dispatch_effect_status"], "CONFIRMED_NOT_APPLIED")
        self.assertEqual(attempt["last_error_code"], "DISPATCH_ADMISSION_DENIED")
        self.assertEqual(self._audit_for(context["task"]["id"])["result"], "DENIED")
        dispatch_evidence = [
            item for item in self._evidence(context)
            if item["effect_type"] == "DISPATCH"
        ]
        self.assertEqual(
            sorted(item["effect_status"] for item in dispatch_evidence),
            ["CONFIRMED_NOT_APPLIED", "INTENT_RECORDED"],
        )
        rejection = next(
            item for item in dispatch_evidence
            if item["effect_status"] == "CONFIRMED_NOT_APPLIED"
        )
        self.assertEqual(rejection["evidence_kind"], "DEFINITE_REJECTION")
        self.assertEqual(rejection["verification_status"], "NOT_VERIFIED")
        self.assertIn("FINAL_EXECUTOR_ADMISSION_DENIED", rejection["evidence_payload"])

        status, body = self._authorize(context["task"]["id"], context["request"])
        self.assertEqual(status, 409, body)
        self.assertEqual(self._budget_used(), 1)
        self.assertEqual(self.dispatch_calls, [])

    def test_pc40_b_after_dispatch_persistence_failure_stays_unknown_no_redispatch(
        self,
    ) -> None:
        """The tool really dispatches, then the after_dispatch evidence commit
        crashes. Restart must record UNKNOWN and refuse both redispatch and a
        second Consume."""
        context = self._bootstrap()
        service = self.runtime_service
        original_execute_prepared = service.execute_prepared
        crashes: list[str] = []

        def execute_with_after_dispatch_crash(
            prepared, *, arguments, proof_bundle, lifecycle=None,
            preverified_budget_receipt=None, **kwargs,
        ):
            class CrashingLifecycle:
                def __getattr__(self, name):
                    return getattr(lifecycle, name)

                def after_dispatch(self, result):
                    crashes.append("after_dispatch")
                    raise _SimulatedWebCrash(
                        "PC-40-B crash before dispatch success evidence commit")

            return original_execute_prepared(
                prepared,
                arguments=arguments,
                proof_bundle=proof_bundle,
                lifecycle=CrashingLifecycle(),
                preverified_budget_receipt=preverified_budget_receipt,
                **kwargs,
            )

        service.execute_prepared = execute_with_after_dispatch_crash
        try:
            try:
                self._authorize(context["task"]["id"], context["request"])
            except Exception:
                pass  # the simulated crash closes the HTTP connection
        finally:
            service.execute_prepared = original_execute_prepared

        self.assertEqual(crashes, ["after_dispatch"])
        self.assertEqual(self._budget_used(), 1)
        self.assertEqual(self.dispatch_calls, ["invoice_review"])  # really dispatched
        before_restart = self._attempt(context)
        self.assertEqual(before_restart["state"], "DISPATCH_SUBMITTING")
        self.assertEqual(before_restart["budget_effect_status"], "CONFIRMED_APPLIED")
        self.assertEqual(before_restart["dispatch_effect_status"], "INTENT_RECORDED")

        self._restart_gateway()
        recovered = self._attempt(context)
        self.assertEqual(recovered["state"], "UNKNOWN")
        self.assertEqual(recovered["budget_effect_status"], "CONFIRMED_APPLIED")
        self.assertEqual(recovered["dispatch_effect_status"], "UNKNOWN")

        status, body = self._authorize(context["task"]["id"], context["request"])
        self.assertEqual(status, 409, body)
        self.assertEqual(self._budget_used(), 1)
        self.assertEqual(self.dispatch_calls, ["invoice_review"])

    def test_pc42_coordinator_response_processing_crash_recovers_lookup_receipt(
        self,
    ) -> None:
        """The Coordinator really consumes budget, then Web processing of the
        successful response crashes. Restart must recover via a signed Lookup
        receipt, without a second Consume, and dispatch exactly once."""
        context = self._bootstrap()
        service = self.runtime_service
        profile = service.profiles[context["agent_id"]]
        service._components(profile)
        from online_budget.client import OnlineBudgetClient

        # This build's Runtime uses the Allocation Admission consume endpoint.
        consume_paths = {"/v1/budget/consume", "/v1/allocation/consume"}
        consume_calls: list[str] = []
        real_post = OnlineBudgetClient._post

        def crashing_post(client_self, path, payload):
            if path in consume_paths:
                consume_calls.append(path)
                # The real Coordinator consume completes first; the crash then
                # prevents Web from persisting the successful receipt.
                real_post(client_self, path, payload)
                raise _SimulatedWebCrash(
                    "PC-42 crash after real consume, before receipt persistence")
            return real_post(client_self, path, payload)

        OnlineBudgetClient._post = crashing_post
        try:
            try:
                self._authorize(context["task"]["id"], context["request"])
            except Exception:
                pass
        finally:
            OnlineBudgetClient._post = real_post

        self.assertEqual(len(consume_calls), 1)
        self.assertIn(consume_calls[0], consume_paths)
        self.assertEqual(self._budget_used(), 1)
        crash_window = self._attempt(context)
        self.assertEqual(crash_window["state"], "BUDGET_SUBMITTING")
        self.assertEqual(crash_window["budget_effect_status"], "INTENT_RECORDED")
        self.assertEqual(crash_window["dispatch_effect_status"], "NOT_ATTEMPTED")
        self.assertEqual(self.dispatch_calls, [])

        self._restart_gateway()
        recovered = self._attempt(context)
        self.assertEqual(recovered["state"], "BUDGET_CONSUMED")
        self.assertEqual(recovered["budget_effect_status"], "CONFIRMED_APPLIED")
        self.assertEqual(recovered["dispatch_effect_status"], "NOT_ATTEMPTED")
        evidence = self._evidence(context)
        lookup = [item for item in evidence if item["evidence_kind"] == "LOOKUP_RECEIPT"]
        self.assertEqual(len(lookup), 1)
        self.assertEqual(lookup[0]["verification_status"], "VERIFIED")
        self.assertEqual(lookup[0]["lookup_operation_id"], context["task"]["id"])
        digest = lookup[0]["evidence_digest"]
        self.assertTrue(digest and len(digest) >= 64)
        payload_text = lookup[0]["evidence_payload"]
        self.assertIsNotNone(payload_text)
        self.assertIn(context["task"]["id"], payload_text)
        self.assertEqual(len(consume_calls), 1)  # recovery did not Consume
        self.assertEqual(self.dispatch_calls, [])

        status, body = self._authorize(context["task"]["id"], context["request"])
        self.assertEqual(status, 200, body)
        self.assertEqual(body["state"], "COMPLETED")
        self.assertEqual(self._budget_used(), 1)
        self.assertEqual(len(consume_calls), 1)
        self.assertEqual(self.dispatch_calls, ["invoice_review"])


    def test_pc40_a_pre_execute_plain_tool_denial_remains_unknown(self) -> None:
        """Same DISPATCH_SUBMITTING state, plain ToolExecutionDenied: unknown."""
        from online_budget.executor import ToolExecutionDenied

        context = self._bootstrap()
        profile = self.runtime_service.profiles[context["agent_id"]]
        _client, _adapter, executor = self.runtime_service._components(profile)
        execute_once_calls: list[int] = []
        real_execute_once = executor.store.execute_once

        def counted_execute_once(**kwargs):
            execute_once_calls.append(1)
            return real_execute_once(**kwargs)

        executor.store.execute_once = counted_execute_once
        real_prepare = executor.prepare_tool_call
        prepare_calls: list[int] = []

        def deny_second_prepare(*args, **kwargs):
            prepare_calls.append(1)
            if len(prepare_calls) == 2:
                raise ToolExecutionDenied("PC-40-A plain denial in second preflight")
            return real_prepare(*args, **kwargs)

        executor.prepare_tool_call = deny_second_prepare
        try:
            status, body = self._authorize(context["task"]["id"], context["request"])
        finally:
            executor.prepare_tool_call = real_prepare

        self.assertEqual(status, 403, body)
        self.assertGreaterEqual(len(prepare_calls), 2)
        self.assertEqual(self.counting_cli.calls, 1)
        self.assertEqual(self._budget_used(), 1)
        self.assertEqual(execute_once_calls, [])
        self.assertEqual(self.dispatch_calls, [])
        attempt = self._attempt(context)
        self.assertEqual(attempt["state"], "UNKNOWN")
        self.assertEqual(attempt["budget_effect_status"], "CONFIRMED_APPLIED")
        self.assertEqual(attempt["dispatch_effect_status"], "UNKNOWN")
        self.assertFalse(any(
            item["evidence_kind"] == "DEFINITE_REJECTION"
            for item in self._evidence(context)
        ))

    def _run_malformed_dispatch_intent_case(self, mode: str) -> None:
        from online_budget.executor import ToolExecutionDenied

        context = self._bootstrap()
        profile = self.runtime_service.profiles[context["agent_id"]]
        _client, _adapter, executor = self.runtime_service._components(profile)
        execute_once_calls: list[int] = []
        real_execute_once = executor.store.execute_once

        def counted_execute_once(**kwargs):
            execute_once_calls.append(1)
            return real_execute_once(**kwargs)

        executor.store.execute_once = counted_execute_once
        coordinator = self.gateway.authorization
        real_append = coordinator.append_evidence
        injected: list[dict[str, Any]] = []

        def tampering_append(
            connection, *, authorization_id, effect_type, effect_status,
            evidence_kind, payload, verification_status="VERIFIED",
            lookup_operation_id=None,
        ):
            if effect_type == "DISPATCH" and effect_status == "INTENT_RECORDED":
                payload = dict(payload)
                injected.append(dict(payload))
                if mode == "missing_task_id":
                    payload.pop("task_id", None)
                else:
                    payload["operation_id"] = "mismatched-operation-id"
            return real_append(
                connection, authorization_id=authorization_id,
                effect_type=effect_type, effect_status=effect_status,
                evidence_kind=evidence_kind, payload=payload,
                verification_status=verification_status,
                lookup_operation_id=lookup_operation_id,
            )

        coordinator.append_evidence = tampering_append
        real_admission = executor._verify_admission

        def deny_final_admission(*args, **kwargs):
            raise ToolExecutionDenied("PC-40-A-R1 final admission denied")

        executor._verify_admission = deny_final_admission
        try:
            status, body = self._authorize(context["task"]["id"], context["request"])
        finally:
            executor._verify_admission = real_admission
            coordinator.append_evidence = real_append

        self.assertEqual(len(injected), 1)
        self.assertEqual(status, 403, body)
        self.assertEqual(self.counting_cli.calls, 1)
        self.assertEqual(self._budget_used(), 1)
        self.assertEqual(execute_once_calls, [])
        self.assertEqual(self.dispatch_calls, [])
        attempt = self._attempt(context)
        self.assertEqual(attempt["state"], "UNKNOWN")
        self.assertEqual(attempt["budget_effect_status"], "CONFIRMED_APPLIED")
        self.assertEqual(attempt["dispatch_effect_status"], "UNKNOWN")
        dispatch_evidence = [
            item for item in self._evidence(context)
            if item["effect_type"] == "DISPATCH"
        ]
        statuses = [item["effect_status"] for item in dispatch_evidence]
        self.assertIn("INTENT_RECORDED", statuses)
        self.assertIn("UNKNOWN", statuses)
        self.assertNotIn("CONFIRMED_NOT_APPLIED", statuses)
        self.assertFalse(any(
            item["evidence_kind"] == "DEFINITE_REJECTION"
            for item in dispatch_evidence
        ))
        status, body = self._authorize(context["task"]["id"], context["request"])
        self.assertEqual(status, 409, body)
        self.assertEqual(self._budget_used(), 1)
        self.assertEqual(self.dispatch_calls, [])

    def test_pc40_a_missing_dispatch_intent_task_id_falls_back_to_unknown(self) -> None:
        self._run_malformed_dispatch_intent_case("missing_task_id")

    def test_pc40_a_mismatched_dispatch_intent_operation_id_falls_back_to_unknown(
        self,
    ) -> None:
        self._run_malformed_dispatch_intent_case("mismatched_operation_id")

    def test_pc40_a_post_dispatch_receipt_denial_remains_unknown(self) -> None:
        """Dispatch really happened; a post-dispatch receipt failure is unknown."""
        import online_budget.executor as executor_module

        context = self._bootstrap()
        profile = self.runtime_service.profiles[context["agent_id"]]
        _client, _adapter, executor = self.runtime_service._components(profile)
        execute_once_calls: list[int] = []
        real_execute_once = executor.store.execute_once

        def counted_execute_once(**kwargs):
            execute_once_calls.append(1)
            return real_execute_once(**kwargs)

        executor.store.execute_once = counted_execute_once
        real_verify = executor_module.verify_execution_receipt
        executor_module.verify_execution_receipt = lambda *args, **kwargs: False
        try:
            status, body = self._authorize(context["task"]["id"], context["request"])
        finally:
            executor_module.verify_execution_receipt = real_verify

        self.assertEqual(status, 403, body)
        self.assertEqual(execute_once_calls, [1])
        self.assertEqual(self.dispatch_calls, ["invoice_review"])
        self.assertEqual(self._budget_used(), 1)
        attempt = self._attempt(context)
        self.assertEqual(attempt["state"], "UNKNOWN")
        self.assertEqual(attempt["budget_effect_status"], "CONFIRMED_APPLIED")
        self.assertEqual(attempt["dispatch_effect_status"], "UNKNOWN")

        status, body = self._authorize(context["task"]["id"], context["request"])
        self.assertEqual(status, 409, body)
        self.assertEqual(self._budget_used(), 1)
        self.assertEqual(self.dispatch_calls, ["invoice_review"])

    def test_pc40_a_resume_dispatch_final_admission_denial_is_confirmed_not_applied(
        self,
    ) -> None:
        """BUDGET_CONSUMED resume path also classifies typed admission denial."""
        from online_budget.client import OnlineBudgetClient
        from online_budget.executor import ToolExecutionDenied

        context = self._bootstrap()
        service = self.runtime_service
        consume_calls: list[str] = []
        real_post = OnlineBudgetClient._post

        def counting_post(client_self, path, payload):
            if path in ("/v1/budget/consume", "/v1/allocation/consume"):
                consume_calls.append(path)
            return real_post(client_self, path, payload)

        OnlineBudgetClient._post = counting_post
        original_execute_prepared = service.execute_prepared
        crashes: list[str] = []

        def crash_before_dispatch(
            prepared, *, arguments, proof_bundle, lifecycle=None,
            preverified_budget_receipt=None, **kwargs,
        ):
            class CrashingLifecycle:
                def __getattr__(self, name):
                    return getattr(lifecycle, name)

                def before_dispatch(self):
                    crashes.append("before_dispatch")
                    raise _SimulatedWebCrash(
                        "PC-40-A resume setup crash after budget applied")

            return original_execute_prepared(
                prepared,
                arguments=arguments,
                proof_bundle=proof_bundle,
                lifecycle=CrashingLifecycle(),
                preverified_budget_receipt=preverified_budget_receipt,
                **kwargs,
            )

        service.execute_prepared = crash_before_dispatch
        try:
            try:
                self._authorize(context["task"]["id"], context["request"])
            except Exception:
                pass
        finally:
            service.execute_prepared = original_execute_prepared

        self.assertEqual(crashes, ["before_dispatch"])
        self.assertEqual(self.counting_cli.calls, 1)
        self.assertEqual(len(consume_calls), 1)
        before_resume = self._attempt(context)
        self.assertEqual(before_resume["state"], "BUDGET_CONSUMED")
        self.assertEqual(before_resume["budget_effect_status"], "CONFIRMED_APPLIED")
        self.assertEqual(before_resume["dispatch_effect_status"], "NOT_ATTEMPTED")
        self.assertEqual(self.dispatch_calls, [])

        profile = service.profiles[context["agent_id"]]
        _client, _adapter, executor = service._components(profile)
        real_admission = executor._verify_admission

        def deny_final_admission(*args, **kwargs):
            raise ToolExecutionDenied("PC-40-A resume final admission denied")

        executor._verify_admission = deny_final_admission
        try:
            status, body = self._authorize(context["task"]["id"], context["request"])
        finally:
            executor._verify_admission = real_admission
            OnlineBudgetClient._post = real_post

        self.assertEqual(status, 403, body)
        self.assertEqual(len(consume_calls), 1)
        self.assertEqual(self.dispatch_calls, [])
        self.assertEqual(self.counting_cli.calls, 2)
        resumed = self._attempt(context)
        self.assertEqual(resumed["state"], "FAILED_TERMINAL")
        self.assertEqual(resumed["budget_effect_status"], "CONFIRMED_APPLIED")
        self.assertEqual(resumed["dispatch_effect_status"], "CONFIRMED_NOT_APPLIED")

        status, body = self._authorize(context["task"]["id"], context["request"])
        self.assertEqual(status, 409, body)
        self.assertEqual(len(consume_calls), 1)
        self.assertEqual(self.dispatch_calls, [])
        self.assertEqual(self.counting_cli.calls, 2)


class _SimulatedWebCrash(BaseException):
    """Test-only process-crash simulation; BaseException bypasses handler guards."""


if __name__ == "__main__":
    unittest.main(verbosity=2)
