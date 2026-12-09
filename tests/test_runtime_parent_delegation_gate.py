"""PAPER-PC-1A-T4a: Runtime delegation preflight, PI7/PI16 and PC matrix.

The tests build real T1 envelopes and T2 Registries with test-only Ed25519
keys, then run the Runtime preflight and Proof Gate.  Every denial asserts the
three side-effect counters stay at zero: Proof CLI, Coordinator budget and
Executor dispatch.
"""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import json
import sqlite3
import sys
import threading
import types
import unittest
import uuid
from http.client import HTTPConnection
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
for entry in (ROOT, ROOT / "src"):
    if str(entry) not in sys.path:
        sys.path.insert(0, str(entry))

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from online_budget.allocation_authority import authority_from_mapping
from online_budget.agent_runtime import (
    AgentToolRuntime,
    DelegatedAgentIdentity,
    RuntimeProofGate,
    terminal_arguments_commit,
)
from online_budget.coordinator import OnlineBudgetCoordinator
from online_budget.executor import LocalToolRegistry, ToolExecutionDenied
from online_budget.grants import ToolPermission, issue_online_lease_grant
from online_budget.http_api import CoordinatorHTTPServer
from online_budget.parent_delegation import (
    ParentDelegation,
    Scope,
    encode_parent_delegation_wire,
    encode_signed_message,
)
from online_budget.parent_delegation_runtime import (
    ENV_PARENT_DELEGATION_CONFIG,
    ParentDelegationDenied,
    ParentDelegationTrustConfigError,
    load_parent_delegation_trust_config,
    verify_parent_delegation_runtime,
)
from online_budget.parent_registry import (
    AgentRecord,
    AuthorityKeyPin,
    KeyRecord,
    ParentKeyRegistry,
    ParentRegistryError,
    RegistryRevocation,
    encode_registry_signed_bytes,
    encode_registry_wire,
)
from online_budget.runtime_commitments import (
    terminal_exec_agent_commit,
    terminal_resource_commit,
)
from online_budget.tool_binding import arguments_digest
from web.runtime_execution import RuntimeExecutionService, RuntimeProfile
from web.server import GatewayConfig, WebGateway, WebGatewayServer

NOW = 1_800_000_000
AUTHORITY_KEY_ID = "registry-authority-t4a"
PARENT_AGENT = "11111111-1111-4111-8111-111111111111"
CHILD_AGENT = "22222222-2222-4222-8222-222222222222"
OTHER_AGENT = "33333333-3333-4333-8333-333333333333"
PARENT_SUBJECT = "parent-agent-t4a"
CHILD_SUBJECT = "child-agent-t4a"
RESOURCE_ID = "resource-t4a"
TOOL_NAME = "invoice_review"
TARGET = "invoice"
ROOT_ID = "44444444-4444-4444-8444-444444444444"
VK_SET_ID = "vk-main-rauth17-v1"
SERIAL = bytes.fromhex("00112233445566778899aabbccddeeff")
DELEGATION_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
OTHER_DELEGATION_ID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"

PARENT_COMMIT = terminal_exec_agent_commit(PARENT_SUBJECT)
CHILD_COMMIT = terminal_exec_agent_commit(CHILD_SUBJECT)
# PI2 target: matches the default ``child_terminal_credential_commitment`` of
# ``DelegationFixture.delegation`` (big-endian canonical Fr).
PI2_COMMIT = bytes.fromhex("02" + "00" * 31)
SCHEMA_HASH = LocalToolRegistry().schema_hash(TOOL_NAME)
_UNSET = object()


def _fr(hex_text: str) -> str:
    return hex_text + "00" * (32 - len(hex_text) // 2)


class FastVerifier:
    def __init__(self, outcome: str = "VALID") -> None:
        self.outcome = outcome
        self.calls: list[tuple[dict, str]] = []

    def verify(self, payload, request_id):
        self.calls.append((payload, request_id))
        return types.SimpleNamespace(outcome=self.outcome)


class FastGateway:
    def __init__(self) -> None:
        self.client = types.SimpleNamespace(gateway_id="gateway-t4a")
        self.coordinator_id = "coordinator-t4a"
        self.consumed: list[str] = []
        self.receipt = object()

    def consume_for_grant(self, execution_grant, *, operation_id, request_digest) -> None:
        self.consumed.append(operation_id)

    def coordinator_receipt_for_operation(self, operation_id):
        return self.receipt if self.consumed else None


class FastExecutor:
    authorization_policy = "none"

    def __init__(self) -> None:
        self.registry = types.SimpleNamespace(schema_hash=lambda name: SCHEMA_HASH)
        self.prepared: list[dict] = []
        self.executed: list[dict] = []

    def clock(self) -> int:
        return NOW

    def prepare_tool_call(self, **kwargs):
        self.prepared.append(kwargs)
        return kwargs["arguments"]

    def execute(self, **kwargs):
        self.executed.append(kwargs)
        return {"payload": {"status": "SUCCEEDED"}}


class FakeLease:
    global_budget_id = "budget-t4a"
    lease_id = "lease-t4a"
    context_digest = "sha256:" + "b" * 64

    @property
    def grant_digest(self) -> str:
        return "sha256:" + "c" * 64


def _wire_fr(commitment: bytes) -> str:
    return commitment[::-1].hex()


def build_gate_payload(
    *,
    subject: str = CHILD_SUBJECT,
    arguments: dict | None = None,
    requested_cost: int = 1,
    pi7: bytes = PARENT_COMMIT,
    pi16: bytes | None = None,
    pi2: bytes = PI2_COMMIT,
) -> dict:
    arguments = arguments or {"invoice_id": "INV-T4A"}
    return {
        "authorization_request_id": str(uuid.uuid4()),
        "vk_set_id": VK_SET_ID,
        "resource_edge_root_id": ROOT_ID,
        "o2_proof": "ZmFrZQ==",
        "r_auth_proof": "ZmFrZQ==",
        "b318_proof": "ZmFrZQ==",
        "o2_public_inputs": {"approval_tag": "0" * 64},
        "b318_public_inputs": {"expected_allocation_state_commit": "0" * 64},
        "r_auth_public_inputs": {
            "terminal_arguments_commit": _wire_fr(
                terminal_arguments_commit(arguments_digest(arguments))
            ),
            "terminal_requested_cost": _wire_fr(requested_cost.to_bytes(32, "big")),
            "terminal_exec_agent_commit": _wire_fr(
                CHILD_COMMIT if pi16 is None else pi16
            ),
            "terminal_resource_commit": _wire_fr(terminal_resource_commit(RESOURCE_ID)),
            "terminal_credential_commitment": _wire_fr(pi2),
            "parent_agent_commit": _wire_fr(pi7),
        },
    }


class DelegationFixture:
    """Builds a trusted Registry + signed delegation + Task/Profile bundle."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.authority_key = Ed25519PrivateKey.generate()
        self.wrong_authority = Ed25519PrivateKey.generate()
        self.parent_key = Ed25519PrivateKey.generate()
        self.second_parent_key = Ed25519PrivateKey.generate()
        self.other_key = Ed25519PrivateKey.generate()
        self.registry_path = root / "trust" / "parent-key-registry.bin"
        self.registry_path.parent.mkdir(parents=True, exist_ok=True)
        self.state_dir = root / "runtime_state" / "parent_registry"
        self.config_path = root / "parent-delegation.json"
        self._write_config()

    # ---------- Registry ----------

    def agent_record(self, agent_id: str = CHILD_AGENT, subject: str = CHILD_SUBJECT) -> AgentRecord:
        return AgentRecord(agent_id, subject, terminal_exec_agent_commit(subject))

    def registry(
        self,
        *,
        revision: int = 7,
        issued_at: int = NOW - 10,
        valid_until: int = NOW + 1_000,
        parent_key: Ed25519PrivateKey | None = None,
        parent_not_before: int = NOW - 1_000,
        parent_not_after: int = NOW + 100_000,
        parent_revoked_at: int | None = None,
        extra_keys: tuple[KeyRecord, ...] = (),
        agents: tuple[AgentRecord, ...] = (),
        revocations: tuple[RegistryRevocation, ...] = (),
        key_id: str = "primary",
        child_agent_id: str = CHILD_AGENT,
    ) -> ParentKeyRegistry:
        public = (parent_key or self.parent_key).public_key().public_bytes_raw()
        records = [
            self.agent_record(PARENT_AGENT, PARENT_SUBJECT),
            self.agent_record(child_agent_id, CHILD_SUBJECT),
            *agents,
        ]
        records.sort(key=lambda record: record.agent_id.encode("utf-8"))
        keys = [
            KeyRecord(
                PARENT_AGENT,
                key_id,
                public,
                parent_not_before,
                parent_not_after,
                parent_revoked_at,
            ),
            *extra_keys,
        ]
        keys.sort(key=lambda record: (record.agent_id.encode(), record.key_id.encode()))
        return ParentKeyRegistry(
            revision=revision,
            authority_key_id=AUTHORITY_KEY_ID,
            issued_at=issued_at,
            valid_until=valid_until,
            agents=tuple(records),
            keys=tuple(keys),
            revocations=revocations,
        )

    def registry_wire(
        self, registry: ParentKeyRegistry, *, key: Ed25519PrivateKey | None = None
    ) -> bytes:
        signed = encode_registry_signed_bytes(registry)
        signer = key or self.authority_key
        return encode_registry_wire(registry, signer.sign(signed))

    def write_registry(self, wire: bytes) -> None:
        self.registry_path.write_bytes(wire)

    def pin(self) -> tuple[AuthorityKeyPin, ...]:
        return (
            AuthorityKeyPin(
                AUTHORITY_KEY_ID, self.authority_key.public_key().public_bytes_raw()
            ),
        )

    def _write_config(self) -> None:
        self.config_path.write_text(
            json.dumps(
                {
                    "registry_wire_path": str(self.registry_path.relative_to(self.root)),
                    "state_dir": str(self.state_dir.relative_to(self.root)),
                    "authority_key_pins": [
                        {
                            "key_id": AUTHORITY_KEY_ID,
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

    def trust_config(self):
        return load_parent_delegation_trust_config(
            {ENV_PARENT_DELEGATION_CONFIG: str(self.config_path)}, self.root
        )

    # ---------- Delegation ----------

    def delegation(
        self, *, child_agent_id: str = CHILD_AGENT, **overrides
    ) -> ParentDelegation:
        values = dict(
            delegation_id=DELEGATION_ID,
            delegation_serial=SERIAL.hex(),
            parent_agent_id=PARENT_AGENT,
            parent_agent_commitment=PARENT_COMMIT.hex(),
            parent_key_id="primary",
            child_agent_id=child_agent_id,
            child_agent_commitment=CHILD_COMMIT.hex(),
            child_terminal_credential_commitment=_fr("02"),
            root_id=ROOT_ID,
            root_authorization_commit=_fr("03"),
            scope=Scope(
                op=(TOOL_NAME,),
                target=(TARGET,),
                resource=(RESOURCE_ID,),
                role=None,
            ),
            tool_name=TOOL_NAME,
            tool_schema_hash=SCHEMA_HASH,
            policy_version=1,
            path_depth=1,
            max_depth=1,
            remaining_depth=0,
            cost_cap=1,
            issued_at=NOW - 10,
            not_before=NOW - 100,
            expires_at=NOW + 1_000,
            credential_nonce="00112233445566778899aabbccddeeff",
        )
        values.update(overrides)
        return ParentDelegation(**values)

    def wire(self, envelope: ParentDelegation, *, key: Ed25519PrivateKey | None = None) -> bytes:
        signer = key or self.parent_key
        return encode_parent_delegation_wire(
            envelope, signer.sign(encode_signed_message(envelope))
        )

    def task(
        self,
        *,
        envelope: ParentDelegation | None = None,
        delegation_id: str = DELEGATION_ID,
        **overrides,
    ) -> dict:
        envelope = envelope or self.delegation()
        values = dict(
            id=str(uuid.uuid4()),
            delegation_id=delegation_id,
            assigned_agent_id=envelope.child_agent_id,
            op=envelope.tool_name,
            target=TARGET,
            resource=RESOURCE_ID,
            role=None,
            requested_cost=1,
        )
        values.update(overrides)
        return values

    def profile(self, *, agent_id: str = CHILD_AGENT, subject_id: str = CHILD_SUBJECT):
        return types.SimpleNamespace(agent_id=agent_id, subject_id=subject_id)

    def verify(
        self,
        *,
        envelope: ParentDelegation,
        wire: bytes | None = None,
        task: dict | None = None,
        profile=_UNSET,
        trust_config=_UNSET,
        now: int = NOW,
        tool_registry=None,
    ):
        task = task or self.task(envelope=envelope)
        return verify_parent_delegation_runtime(
            task=task,
            delegation_id=str(task.get("delegation_id")),
            credential_wire=self.wire(envelope) if wire is None else wire,
            runtime_profile=self.profile() if profile is _UNSET else profile,
            trust_config=(
                self.trust_config() if trust_config is _UNSET else trust_config
            ),
            now=now,
            tool_registry=tool_registry or LocalToolRegistry(),
        )


class RuntimeDelegationPreflightTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = TemporaryDirectory(prefix="t4a-preflight-", ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.fixture = DelegationFixture(Path(self.tmp.name))

    def assert_denied(self, code: str, **kwargs) -> None:
        with self.assertRaises(ParentDelegationDenied) as caught:
            self.fixture.verify(**kwargs)
        self.assertEqual(caught.exception.code, code, str(caught.exception))

    def _accept_default_registry(self, **registry_kwargs) -> ParentKeyRegistry:
        registry = self.fixture.registry(**registry_kwargs)
        self.fixture.write_registry(self.fixture.registry_wire(registry))
        return registry

    def _prime_registry(self) -> None:
        """Accept revision 7 once so rollback/digest/state tests have history."""

        self._accept_default_registry()
        self.fixture.verify(envelope=self.fixture.delegation())

    # ---------- positive ----------

    def test_valid_delegation_returns_trusted_context(self) -> None:
        self._accept_default_registry()
        envelope = self.fixture.delegation()
        context = self.fixture.verify(envelope=envelope)
        self.assertEqual(context.verified_envelope.delegation_id, DELEGATION_ID)
        self.assertEqual(context.parent_agent_record.agent_id, PARENT_AGENT)
        self.assertEqual(context.child_agent_record.agent_id, CHILD_AGENT)
        self.assertEqual(context.verified_parent_key.key_id, "primary")
        self.assertEqual(context.trusted_parent_agent_commitment, PARENT_COMMIT)
        self.assertEqual(context.trusted_child_agent_commitment, CHILD_COMMIT)

    def test_other_key_of_same_parent_is_not_harmed_by_key_revocation(self) -> None:
        self._accept_default_registry(
            extra_keys=(
                KeyRecord(
                    PARENT_AGENT,
                    "secondary",
                    self.fixture.second_parent_key.public_key().public_bytes_raw(),
                    NOW - 1_000,
                    NOW + 100_000,
                    None,
                ),
            ),
            parent_revoked_at=NOW - 1,
            key_id="primary",
        )
        envelope = self.fixture.delegation(parent_key_id="secondary")
        wire = self.fixture.wire(envelope, key=self.fixture.second_parent_key)
        context = self.fixture.verify(envelope=envelope, wire=wire)
        self.assertEqual(context.verified_parent_key.key_id, "secondary")

    # ---------- Registry trust ----------

    def test_invalid_authority_signature_is_rejected(self) -> None:
        registry = self.fixture.registry()
        self.fixture.write_registry(
            self.fixture.registry_wire(registry, key=self.fixture.wrong_authority)
        )
        self.assert_denied("REGISTRY_SIGNATURE_INVALID", envelope=self.fixture.delegation())

    def test_stale_registry_is_rejected(self) -> None:
        self._accept_default_registry(issued_at=NOW - 400)
        self.assert_denied("REGISTRY_STALE", envelope=self.fixture.delegation())

    def test_registry_revision_rollback_is_rejected(self) -> None:
        self._prime_registry()
        older = self.fixture.registry(revision=6, valid_until=NOW + 2_000)
        self.fixture.write_registry(self.fixture.registry_wire(older))
        self.assert_denied("REGISTRY_REVISION_ROLLBACK", envelope=self.fixture.delegation())

    def test_same_revision_different_digest_is_rejected(self) -> None:
        self._prime_registry()
        conflicting = self.fixture.registry(revision=7, valid_until=NOW + 2_000)
        self.fixture.write_registry(self.fixture.registry_wire(conflicting))
        self.assert_denied("REGISTRY_DIGEST_CONFLICT", envelope=self.fixture.delegation())

    def test_missing_revocation_database_is_rejected(self) -> None:
        self._prime_registry()
        (self.fixture.state_dir / "revocations.sqlite3").unlink()
        self.assert_denied("REVOCATION_STATE_MISSING", envelope=self.fixture.delegation())

    def test_corrupt_revocation_database_is_rejected(self) -> None:
        self._prime_registry()
        (self.fixture.state_dir / "revocations.sqlite3").write_bytes(b"not-a-database")
        self.assert_denied("REVOCATION_STATE_CORRUPT", envelope=self.fixture.delegation())

    # ---------- key lookup / signature / time ----------

    def test_unknown_compound_key_is_rejected(self) -> None:
        self._accept_default_registry()
        self.assert_denied(
            "PARENT_KEY_UNKNOWN",
            envelope=self.fixture.delegation(parent_key_id="missing"),
        )

    def test_key_id_registered_under_another_agent_is_rejected(self) -> None:
        other = self.fixture.agent_record(OTHER_AGENT, "other-subject-t4a")
        self._accept_default_registry(
            agents=(other,),
            extra_keys=(
                KeyRecord(
                    OTHER_AGENT,
                    "other-key",
                    self.fixture.other_key.public_key().public_bytes_raw(),
                    NOW - 1_000,
                    NOW + 100_000,
                    None,
                ),
            ),
        )
        self.assert_denied(
            "PARENT_KEY_UNKNOWN",
            envelope=self.fixture.delegation(parent_key_id="other-key"),
        )

    def test_invalid_parent_signature_wins_over_key_time(self) -> None:
        self._accept_default_registry(parent_not_before=NOW + 1_000)
        envelope = self.fixture.delegation()
        tampered = bytearray(self.fixture.wire(envelope))
        tampered[-1] ^= 0xFF
        self.assert_denied(
            "PARENT_SIGNATURE_INVALID", envelope=envelope, wire=bytes(tampered)
        )

    def test_key_expired_at_runtime_but_valid_at_issuance(self) -> None:
        self._accept_default_registry(parent_not_after=NOW - 1)
        self.assert_denied("PARENT_KEY_EXPIRED", envelope=self.fixture.delegation())

    def test_key_not_yet_valid_at_issuance_but_valid_now(self) -> None:
        self._accept_default_registry(parent_not_before=NOW - 5)
        self.assert_denied("PARENT_KEY_NOT_YET_VALID", envelope=self.fixture.delegation())

    def test_key_wide_revocation_rejects_all_delegations(self) -> None:
        self._accept_default_registry(parent_revoked_at=NOW - 1)
        self.assert_denied("PARENT_KEY_REVOKED", envelope=self.fixture.delegation())
        second = dataclasses.replace(
            self.fixture.delegation(), delegation_serial="ffeeddccbbaa99887766554433221100"
        )
        self.assert_denied("PARENT_KEY_REVOKED", envelope=second)

    def test_serial_revocation_only_rejects_that_serial(self) -> None:
        revoked_serial = bytes.fromhex("ffeeddccbbaa99887766554433221100")
        self._accept_default_registry(
            revocations=(
                RegistryRevocation(
                    PARENT_AGENT, "primary", revoked_serial, NOW - 1, "test"
                ),
            )
        )
        self.assert_denied(
            "DELEGATION_REVOKED",
            envelope=self.fixture.delegation(delegation_serial=revoked_serial.hex()),
        )
        # A different serial under the same key is unaffected.
        self.fixture.verify(envelope=self.fixture.delegation())

    # ---------- delegation self time ----------

    def test_delegation_not_yet_valid(self) -> None:
        self._accept_default_registry()
        self.assert_denied(
            "CREDENTIAL_NOT_YET_VALID",
            envelope=self.fixture.delegation(not_before=NOW + 100),
        )

    def test_delegation_expired(self) -> None:
        self._accept_default_registry()
        self.assert_denied(
            "CREDENTIAL_EXPIRED",
            envelope=self.fixture.delegation(expires_at=NOW - 1),
        )

    def test_delegation_issued_in_future_beyond_skew(self) -> None:
        self._accept_default_registry()
        self.assert_denied(
            "CREDENTIAL_ISSUED_IN_FUTURE",
            envelope=self.fixture.delegation(issued_at=NOW + 120, expires_at=NOW + 1_000),
        )

    # ---------- identity bindings ----------

    def test_parent_commitment_mismatch(self) -> None:
        self._accept_default_registry()
        self.assert_denied(
            "PARENT_COMMITMENT_MISMATCH",
            envelope=self.fixture.delegation(
                parent_agent_commitment=terminal_exec_agent_commit("attacker-parent").hex()
            ),
        )

    def test_child_commitment_mismatch(self) -> None:
        self._accept_default_registry()
        self.assert_denied(
            "CHILD_COMMITMENT_MISMATCH",
            envelope=self.fixture.delegation(
                child_agent_commitment=terminal_exec_agent_commit("attacker-child").hex()
            ),
        )

    def test_profile_agent_mismatch(self) -> None:
        self._accept_default_registry()
        envelope = self.fixture.delegation()
        self.assert_denied(
            "CHILD_MISMATCH",
            envelope=envelope,
            profile=self.fixture.profile(agent_id=OTHER_AGENT),
        )

    def test_profile_subject_mismatch(self) -> None:
        self._accept_default_registry()
        envelope = self.fixture.delegation()
        self.assert_denied(
            "AGENT_SUBJECT_MISMATCH",
            envelope=envelope,
            profile=self.fixture.profile(subject_id="other-subject-t4a"),
        )

    def test_task_assigned_agent_mismatch(self) -> None:
        self._accept_default_registry()
        envelope = self.fixture.delegation()
        self.assert_denied(
            "CHILD_MISMATCH",
            envelope=envelope,
            task=self.fixture.task(envelope=envelope, assigned_agent_id=PARENT_AGENT),
        )

    def test_credential_delegation_id_mismatch(self) -> None:
        self._accept_default_registry()
        envelope = self.fixture.delegation()
        self.assert_denied(
            "DELEGATION_ID_MISMATCH",
            envelope=envelope,
            task=self.fixture.task(envelope=envelope, delegation_id=OTHER_DELEGATION_ID),
        )

    # ---------- host-side scope / cost / tool ----------

    def test_scope_violation(self) -> None:
        self._accept_default_registry()
        envelope = self.fixture.delegation()
        for field, value in (("op", "other.tool"), ("target", "other"), ("resource", "other")):
            with self.subTest(field=field):
                self.assert_denied(
                    "SCOPE_VIOLATION",
                    envelope=envelope,
                    task=self.fixture.task(envelope=envelope, **{field: value}),
                )

    def test_role_required_and_scope_violation(self) -> None:
        self._accept_default_registry()
        envelope = self.fixture.delegation(
            scope=Scope(
                op=(TOOL_NAME,),
                target=(TARGET,),
                resource=(RESOURCE_ID,),
                role=("analyst",),
            )
        )
        self.assert_denied(
            "ROLE_REQUIRED", envelope=envelope, task=self.fixture.task(envelope=envelope)
        )
        self.assert_denied(
            "SCOPE_VIOLATION",
            envelope=envelope,
            task=self.fixture.task(envelope=envelope, role="admin"),
        )
        context = self.fixture.verify(
            envelope=envelope, task=self.fixture.task(envelope=envelope, role="analyst")
        )
        self.assertEqual(context.trusted_child_agent_commitment, CHILD_COMMIT)

    def test_cost_cap_exceeded(self) -> None:
        self._accept_default_registry()
        envelope = self.fixture.delegation()
        self.assert_denied(
            "COST_EXCEEDED",
            envelope=envelope,
            task=self.fixture.task(envelope=envelope, requested_cost=2),
        )

    def test_tool_name_and_schema_mismatch(self) -> None:
        self._accept_default_registry()
        envelope = self.fixture.delegation(tool_name="other.tool")
        self.assert_denied(
            "TOOL_MISMATCH",
            envelope=envelope,
            task=self.fixture.task(envelope=envelope, op=TOOL_NAME),
        )
        envelope = self.fixture.delegation(tool_schema_hash="sha256:" + "ab" * 32)
        self.assert_denied("TOOL_SCHEMA_MISMATCH", envelope=envelope)

    # ---------- missing trust / credential ----------

    def test_missing_trust_config_is_rejected(self) -> None:
        self._accept_default_registry()
        self.assert_denied(
            "TRUST_CONFIG_MISSING",
            envelope=self.fixture.delegation(),
            trust_config=None,
        )

    def test_missing_credential_is_rejected(self) -> None:
        self._accept_default_registry()
        self.assert_denied(
            "CREDENTIAL_MISSING", envelope=self.fixture.delegation(), wire=b""
        )

    def test_malformed_credential_wire_is_rejected(self) -> None:
        self._accept_default_registry()
        with self.assertRaises(ParentDelegationDenied) as caught:
            self.fixture.verify(
                envelope=self.fixture.delegation(), wire=b"not-a-delegation"
            )
        self.assertTrue(caught.exception.code)
        self.assertNotEqual(caught.exception.code, "PARENT_SIGNATURE_INVALID")


class DelegationTrustConfigTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = TemporaryDirectory(prefix="t4a-config-", ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.fixture = DelegationFixture(self.root)
        self.fixture.write_registry(self.fixture.registry_wire(self.fixture.registry()))

    def _reload(self):
        return load_parent_delegation_trust_config(
            {ENV_PARENT_DELEGATION_CONFIG: str(self.fixture.config_path)}, self.root
        )

    def _write(self, payload: dict) -> None:
        self.fixture.config_path.write_text(json.dumps(payload), encoding="utf-8")

    def _payload(self) -> dict:
        return json.loads(self.fixture.config_path.read_text(encoding="utf-8"))

    def test_absent_environment_returns_none(self) -> None:
        self.assertIsNone(load_parent_delegation_trust_config({}, self.root))

    def test_valid_config_resolves_relative_paths(self) -> None:
        config = self._reload()
        assert config is not None
        self.assertEqual(config.registry_wire_path, self.fixture.registry_path)
        self.assertEqual(config.state_dir, self.fixture.state_dir)
        self.assertEqual(config.authority_key_pins[0].key_id, AUTHORITY_KEY_ID)

    def test_unknown_and_missing_fields_are_rejected(self) -> None:
        payload = self._payload()
        payload["unexpected"] = True
        self._write(payload)
        with self.assertRaises(ParentDelegationTrustConfigError):
            self._reload()
        payload = self._payload()
        payload.pop("authority_key_pins")
        self._write(payload)
        with self.assertRaises(ParentDelegationTrustConfigError):
            self._reload()

    def test_duplicate_and_malformed_pins_are_rejected(self) -> None:
        payload = self._payload()
        payload["authority_key_pins"].append(payload["authority_key_pins"][0])
        self._write(payload)
        with self.assertRaises(ParentDelegationTrustConfigError):
            self._reload()
        for bad in ("AB" * 32, "ab" * 31, "zz" * 32):
            payload = self._payload()
            payload["authority_key_pins"][0]["public_key_hex"] = bad
            self._write(payload)
            with self.subTest(bad=bad), self.assertRaises(ParentDelegationTrustConfigError):
                self._reload()

    def test_missing_registry_file_is_rejected(self) -> None:
        payload = self._payload()
        payload["registry_wire_path"] = "trust/missing.bin"
        self._write(payload)
        with self.assertRaises(ParentDelegationTrustConfigError):
            self._reload()

    def test_bad_not_after_is_rejected(self) -> None:
        for bad in (-1, True, "1", 1 << 64):
            payload = self._payload()
            payload["authority_key_pins"][0]["not_after"] = bad
            self._write(payload)
            with self.subTest(bad=bad), self.assertRaises(ParentDelegationTrustConfigError):
                self._reload()


class DelegatedProofGateTests(unittest.TestCase):
    def _identity(self) -> DelegatedAgentIdentity:
        return DelegatedAgentIdentity(PARENT_COMMIT, CHILD_COMMIT, PI2_COMMIT)

    def _runtime(self, verifier: FastVerifier, identity=_UNSET):
        gate = RuntimeProofGate(
            verifier=verifier,
            resource_id=RESOURCE_ID,
            requested_cost=1,
            vk_set_id=VK_SET_ID,
            trusted_root_id=ROOT_ID,
            delegated_identity=self._identity() if identity is _UNSET else identity,
        )
        gateway = FastGateway()
        executor = FastExecutor()
        runtime = AgentToolRuntime(
            gateway_adapter=gateway,
            executor=executor,
            online_lease_grant=FakeLease(),
            execution_grant={"operation_id": "op-t4a", "subject_id": CHILD_SUBJECT},
            executor_id="executor-t4a",
            proof_gate=gate,
        )
        return runtime, gateway, executor

    def _run(self, runtime, payload):
        return runtime.run_tool_call(
            tool_name=TOOL_NAME,
            arguments={"invoice_id": "INV-T4A"},
            proof_bundle=payload,
        )

    def assert_rejected(self, payload, code: str) -> None:
        verifier = FastVerifier()
        runtime, gateway, executor = self._runtime(verifier)
        with self.assertRaises(ToolExecutionDenied) as caught:
            self._run(runtime, payload)
        self.assertIn(code, str(caught.exception))
        self.assertEqual(verifier.calls, [])
        self.assertEqual(gateway.consumed, [])
        self.assertEqual(executor.prepared, [])
        self.assertEqual(executor.executed, [])

    def test_valid_pi7_pi16_reaches_verifier_budget_and_dispatch(self) -> None:
        verifier = FastVerifier()
        runtime, gateway, executor = self._runtime(verifier)
        result = self._run(runtime, build_gate_payload())
        self.assertEqual(result["payload"]["status"], "SUCCEEDED")
        self.assertEqual(len(verifier.calls), 1)
        self.assertEqual(gateway.consumed, ["op-t4a"])
        self.assertEqual(len(executor.executed), 1)

    def test_pc11_pi7_mismatch(self) -> None:
        payload = build_gate_payload(pi7=terminal_exec_agent_commit("wrong-parent"))
        self.assert_rejected(payload, "PI7_MISMATCH")

    def test_pc12_pi16_mismatch(self) -> None:
        payload = build_gate_payload(pi16=terminal_exec_agent_commit("wrong-child"))
        self.assert_rejected(payload, "PI16_MISMATCH")

    def test_pc29_agent_id_instead_of_subject_id_is_rejected(self) -> None:
        payload = build_gate_payload(pi16=terminal_exec_agent_commit(CHILD_AGENT))
        self.assert_rejected(payload, "PI16_MISMATCH")

    def test_pc30_pi7_pointing_to_wrong_parent_record_is_rejected(self) -> None:
        payload = build_gate_payload(pi7=terminal_exec_agent_commit(OTHER_AGENT))
        self.assert_rejected(payload, "PI7_MISMATCH")

    def test_missing_and_malformed_pi_fields_are_rejected(self) -> None:
        payload = build_gate_payload()
        payload["r_auth_public_inputs"].pop("parent_agent_commit")
        self.assert_rejected(payload, "PI7_MISMATCH")
        payload = build_gate_payload()
        payload["r_auth_public_inputs"]["parent_agent_commit"] = "AB" * 32
        self.assert_rejected(payload, "PI7_MISMATCH")
        payload = build_gate_payload()
        payload["r_auth_public_inputs"].pop("terminal_exec_agent_commit")
        self.assert_rejected(payload, "PI16_MISMATCH")

    def test_noncanonical_pi_is_rejected(self) -> None:
        payload = build_gate_payload()
        payload["r_auth_public_inputs"]["parent_agent_commit"] = "0" * 63 + "g"
        self.assert_rejected(payload, "PI7_MISMATCH")

    def test_identity_rejects_non_canonical_or_wrong_length_values(self) -> None:
        for parent, child, pi2 in (
            (b"short", CHILD_COMMIT, PI2_COMMIT),
            (PARENT_COMMIT, b"short", PI2_COMMIT),
            (PARENT_COMMIT, CHILD_COMMIT, b"short"),
            (PARENT_COMMIT, CHILD_COMMIT, b"\xff" * 32),
        ):
            with self.subTest(parent=len(parent), child=len(child), pi2=len(pi2)):
                with self.assertRaises(ValueError):
                    DelegatedAgentIdentity(parent, child, pi2)

    # ---------- T4b: PI2 equality binding (PC-10) ----------

    def test_pi2_positive_binding_reaches_verifier_budget_and_dispatch(self) -> None:
        verifier = FastVerifier()
        runtime, gateway, executor = self._runtime(verifier)
        payload = build_gate_payload()
        self.assertEqual(
            payload["r_auth_public_inputs"]["terminal_credential_commitment"],
            PI2_COMMIT[::-1].hex(),
        )
        result = self._run(runtime, payload)
        self.assertEqual(result["payload"]["status"], "SUCCEEDED")
        self.assertEqual(len(verifier.calls), 1)
        self.assertEqual(gateway.consumed, ["op-t4a"])
        self.assertEqual(len(executor.executed), 1)

    def test_pc10_pi2_mismatch_is_rejected_before_verifier_budget_dispatch(self) -> None:
        payload = build_gate_payload(pi2=bytes.fromhex("05" + "00" * 31))
        self.assert_rejected(payload, "PI2_MISMATCH")

    def test_missing_pi2_is_rejected(self) -> None:
        payload = build_gate_payload()
        payload["r_auth_public_inputs"].pop("terminal_credential_commitment")
        self.assert_rejected(payload, "PI2_MISMATCH")

    def test_malformed_or_noncanonical_pi2_is_rejected(self) -> None:
        cases = {
            "short": "ab" * 16,
            "uppercase": "AB" * 32,
            "non-hex": "0" * 63 + "g",
            "over-modulus": "f" * 64,
            "not-a-string": 123,
        }
        for name, value in cases.items():
            payload = build_gate_payload()
            payload["r_auth_public_inputs"]["terminal_credential_commitment"] = value
            with self.subTest(name=name):
                self.assert_rejected(payload, "PI2_MISMATCH")

    def test_identity_rejects_invalid_pi2(self) -> None:
        cases = {
            "wrong-length": b"short",
            "wrong-type": "02" + "00" * 31,
            "noncanonical": b"\xff" * 32,
        }
        for name, value in cases.items():
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    DelegatedAgentIdentity(PARENT_COMMIT, CHILD_COMMIT, value)

    def test_non_delegated_identity_does_not_require_pi2(self) -> None:
        verifier = FastVerifier()
        runtime, gateway, executor = self._runtime(verifier, identity=None)
        payload = build_gate_payload()
        payload["r_auth_public_inputs"].pop("terminal_credential_commitment")
        result = self._run(runtime, payload)
        self.assertEqual(result["payload"]["status"], "SUCCEEDED")
        self.assertEqual(len(verifier.calls), 1)
        self.assertEqual(gateway.consumed, ["op-t4a"])
        self.assertEqual(len(executor.executed), 1)


class RuntimeServiceDelegatedFailClosedTests(unittest.TestCase):
    """PAPER-PC-1A-T4a: delegated Tasks cannot downgrade at the service boundary."""

    def setUp(self) -> None:
        self.tmp = TemporaryDirectory(prefix="t4a-service-", ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.fixture = DelegationFixture(Path(self.tmp.name))
        self.fixture.write_registry(self.fixture.registry_wire(self.fixture.registry()))
        self.verifier = FastVerifier()
        self.profile = types.SimpleNamespace(
            agent_id=CHILD_AGENT,
            subject_id=CHILD_SUBJECT,
            resource_id=RESOURCE_ID,
            requested_cost=1,
            allowed_tools=(TOOL_NAME,),
        )

    def _service(self, *, trust=True):
        from web.runtime_execution import RuntimeExecutionService

        return RuntimeExecutionService(
            profiles={CHILD_AGENT: self.profile},
            verifier=self.verifier,
            parent_delegation_trust=self.fixture.trust_config() if trust else None,
            clock=lambda: NOW,
        )

    def _task(self, **overrides) -> dict:
        return self.fixture.task(**overrides)

    def test_no_trust_config_fails_closed(self) -> None:
        service = self._service(trust=False)
        with self.assertRaises(ParentDelegationDenied) as caught:
            service.prepare_task(
                task=self._task(),
                delegation_credential_wire=self.fixture.wire(self.fixture.delegation()),
            )
        self.assertEqual(caught.exception.code, "TRUST_CONFIG_MISSING")
        self.assertEqual(self.verifier.calls, [])

    def test_missing_credential_fails_closed(self) -> None:
        service = self._service()
        with self.assertRaises(ParentDelegationDenied) as caught:
            service.prepare_task(task=self._task())
        self.assertEqual(caught.exception.code, "CREDENTIAL_MISSING")
        self.assertEqual(self.verifier.calls, [])

    def test_preflight_rejection_stops_before_proof_cli(self) -> None:
        service = self._service()
        envelope = self.fixture.delegation(parent_agent_commitment=terminal_exec_agent_commit("x").hex())
        wire = self.fixture.wire(envelope)
        with self.assertRaises(ParentDelegationDenied) as caught:
            service.prepare_task(task=self._task(), delegation_credential_wire=wire)
        self.assertEqual(caught.exception.code, "PARENT_COMMITMENT_MISMATCH")
        self.assertEqual(self.verifier.calls, [])

    def test_credential_without_delegation_id_fails_closed(self) -> None:
        service = self._service()
        with self.assertRaises(ParentDelegationDenied) as caught:
            service.prepare_task(
                task=self._task(delegation_id=None),
                delegation_credential_wire=self.fixture.wire(self.fixture.delegation()),
            )
        self.assertEqual(caught.exception.code, "DELEGATION_ID_MISMATCH")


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


class WebDelegatedHttpTests(unittest.TestCase):
    """Real Web HTTP -> Runtime -> verified delegation -> Gate path.

    A fake verifier stands in for the official CLI here so PI7/PI16, budget and
    dispatch counters can be asserted deterministically.  The real Rust CLI is
    exercised separately by the opt-in HTTP E2E test.
    """

    COORDINATOR_ID = "coordinator-t4a-web"
    COORDINATOR_KEY_ID = "coordinator-key-t4a-web"
    BUDGET_ID = "budget-t4a-web"
    GATEWAY_ID = "gateway-t4a-web"
    SCOPE_ID = "scope-t4a-web"
    VK_SET_ID = VK_SET_ID
    TOKEN = "t4a-web-" + uuid.uuid4().hex
    ARGUMENTS = {"invoice_id": "INV-T4A"}

    def setUp(self) -> None:
        self.tmp = TemporaryDirectory(prefix="t4a-web-", ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.fixture = DelegationFixture(self.root)
        self.verifier = FastVerifier()
        self.dispatch_calls: list[str] = []
        self._servers: list[tuple[object, threading.Thread]] = []

        self.issuer = Ed25519PrivateKey.generate()
        self.coordinator_key = Ed25519PrivateKey.generate()
        self.gateway_key = Ed25519PrivateKey.generate()
        lease = issue_online_lease_grant(
            self.issuer,
            issuer_id="issuer-t4a-web",
            grant_id="grant-t4a-web",
            lease_id="lease-t4a-web",
            nonce="nonce-t4a-web",
            global_budget_id=self.BUDGET_ID,
            quota_limit=5,
            issued_at=0,
            expires_at=4_102_444_800,
            coordinator_audience=self.COORDINATOR_ID,
            allowed_gateway_ids=(self.GATEWAY_ID,),
            subject_id=CHILD_SUBJECT,
            context_digest="sha256:" + hashlib.sha256(b"ctx-t4a-web").hexdigest(),
            allowed_tools=(ToolPermission(TOOL_NAME, SCHEMA_HASH),),
        )
        authority = authority_from_mapping(
            {
                "version": 1,
                "resource_owners": ["owner-t4a-web"],
                "resource_roots": [
                    {"resource_root_id": ROOT_ID, "resource_owner_id": "owner-t4a-web"}
                ],
                "scopes": [
                    {
                        "scope_id": self.SCOPE_ID,
                        "resource_root_id": ROOT_ID,
                        "capacity": 10,
                    }
                ],
            }
        )
        self.coordinator = OnlineBudgetCoordinator(
            coordinator_id=self.COORDINATOR_ID,
            global_budget_id=self.BUDGET_ID,
            global_quota_limit=20,
            issuer_public_key=self.issuer.public_key(),
            coordinator_private_key=self.coordinator_key,
            coordinator_key_id=self.COORDINATOR_KEY_ID,
            database_path=self.root / "coordinator.sqlite3",
            gateways={self.GATEWAY_ID: self.gateway_key.public_key()},
            allocation_authority=authority,
            clock=lambda: NOW,
        )
        coordinator_server = CoordinatorHTTPServer(("127.0.0.1", 0), self.coordinator)
        self._start(coordinator_server)
        base_url = f"http://127.0.0.1:{coordinator_server.server_address[1]}"

        gateway = WebGateway(
            GatewayConfig(
                token=self.TOKEN,
                actor_id="actor-t4a-web",
                db_path=self.root / "gateway.sqlite3",
                app_dir=ROOT / "web" / "app",
                runtime_service=None,
            )
        )
        web_server = WebGatewayServer(("127.0.0.1", 0), gateway)
        self._start(web_server)
        self.gateway = gateway
        self.host, self.port = web_server.server_address[:2]

        status, agent = self._request(
            "POST",
            "/agents",
            {
                "name": "t4a-web-agent",
                "owner_id": "11111111-1111-4111-8111-111111111111",
                "public_key_ref": "pk-t4a-web",
            },
        )
        self.assertEqual(status, 201, agent)
        self.agent_id = agent["id"]

        registry = self.fixture.registry(child_agent_id=self.agent_id)
        self.fixture.write_registry(self.fixture.registry_wire(registry))
        self.envelope = self.fixture.delegation(child_agent_id=self.agent_id)
        self.wire = self.fixture.wire(self.envelope)

        profile = RuntimeProfile.from_dict(
            {
                "agent_id": self.agent_id,
                "subject_id": CHILD_SUBJECT,
                "executor_id": "executor-t4a-web",
                "root_id": ROOT_ID,
                "scope_id": self.SCOPE_ID,
                "resource_id": RESOURCE_ID,
                "vk_set_id": VK_SET_ID,
                "requested_cost": 1,
                "allowed_tools": [TOOL_NAME],
                "coordinator_url": base_url,
                "coordinator_id": self.COORDINATOR_ID,
                "coordinator_key_id": self.COORDINATOR_KEY_ID,
                "global_budget_id": self.BUDGET_ID,
                "gateway_id": self.GATEWAY_ID,
                "gateway_private_key_hex": _hex_private(self.gateway_key),
                "coordinator_public_key_hex": _hex_public(self.coordinator_key.public_key()),
                "issuer_public_key_hex": _hex_public(self.issuer.public_key()),
                "issuer_private_key_hex": _hex_private(self.issuer),
                "executor_private_key_hex": _hex_private(Ed25519PrivateKey.generate()),
                "lease_grant": lease.as_dict(),
                "execution_grant": {
                    "issuer_id": "issuer-t4a-web",
                    "grant_id": "grant-t4a-web",
                    "context_digest": lease.context_digest,
                    "issued_at": 0,
                    "expires_at": 4_102_444_800,
                    "quota_limit": 5,
                    "nonce": lease.nonce,
                    "parent_authorization_digest": hashlib.sha256(
                        b"parent-t4a-web"
                    ).hexdigest(),
                    "parent_authorization_nonce": "parent-nonce-t4a-web",
                },
                "database_dir": str(self.root / "runtime"),
            },
            base_dir=self.root,
        )
        self.service = RuntimeExecutionService(
            profiles={self.agent_id: profile},
            verifier=self.verifier,
            parent_delegation_trust=self.fixture.trust_config(),
            clock=lambda: NOW,
        )
        original_dispatch = self.service.registry.dispatch

        def counting_dispatch(name: str, arguments):
            self.dispatch_calls.append(name)
            return original_dispatch(name, arguments)

        self.service.registry.dispatch = counting_dispatch
        self.gateway.runtime_service = self.service

    def _start(self, server) -> None:
        thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        thread.start()
        self._servers.append((server, thread))

        def stop() -> None:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

        self.addCleanup(stop)

    def _request(self, method: str, path: str, body: dict | None = None):
        headers = {"Authorization": f"Bearer {self.TOKEN}"}
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
            headers["Idempotency-Key"] = str(uuid.uuid4())
        connection = HTTPConnection(self.host, self.port, timeout=60)
        connection.request(method, path, body=data, headers=headers)
        response = connection.getresponse()
        payload = json.loads(response.read().decode("utf-8"))
        status = response.status
        connection.close()
        return status, payload

    def _create_task(self) -> dict:
        digest = arguments_digest(self.ARGUMENTS)
        status, task = self._request(
            "POST",
            "/tasks",
            {
                "parent_task_id": None,
                "op": TOOL_NAME,
                "target": TARGET,
                "resource": RESOURCE_ID,
                "requested_cost": 1,
                "arguments_digest": digest[7:] if digest.startswith("sha256:") else digest,
                "assigned_agent_id": self.agent_id,
                "delegation_id": self.envelope.delegation_id,
                "parent_delegation_credential_wire_b64": base64.b64encode(
                    self.wire
                ).decode("ascii"),
            },
        )
        self.assertEqual(status, 201, task)
        return task

    def _authorize(self, task: dict, bundle: dict):
        return self._request(
            "POST",
            f"/tasks/{task['id']}/authorize",
            {"arguments": self.ARGUMENTS, "proof_bundle": bundle},
        )

    def _budget_used(self) -> int:
        with sqlite3.connect(self.root / "coordinator.sqlite3") as connection:
            row = connection.execute(
                "SELECT global_used_count FROM budget_meta"
            ).fetchone()
        return int(row[0])

    def test_valid_delegation_executes_with_budget_and_dispatch(self) -> None:
        task = self._create_task()
        status, body = self._authorize(task, build_gate_payload())
        self.assertEqual(status, 200, body)
        self.assertEqual(body["status"], "EXECUTED")
        self.assertEqual(len(self.verifier.calls), 1)
        self.assertEqual(self._budget_used(), 1)
        self.assertEqual(self.dispatch_calls, [TOOL_NAME])

    def test_pi7_mismatch_is_rejected_by_web_before_cli_and_budget(self) -> None:
        task = self._create_task()
        payload = build_gate_payload(pi7=terminal_exec_agent_commit("wrong-parent"))
        status, body = self._authorize(task, payload)
        self.assertEqual(status, 403, body)
        self.assertEqual(body["error"]["code"], "EXECUTION_DENIED")
        self.assertEqual(self.verifier.calls, [])
        self.assertEqual(self._budget_used(), 0)
        self.assertEqual(self.dispatch_calls, [])

    def test_missing_trust_config_is_rejected_by_web(self) -> None:
        task = self._create_task()
        profile = self.service.profiles[self.agent_id]
        self.gateway.runtime_service = RuntimeExecutionService(
            profiles={self.agent_id: profile},
            verifier=self.verifier,
            parent_delegation_trust=None,
            clock=lambda: NOW,
        )
        status, body = self._authorize(task, build_gate_payload())
        self.assertEqual(status, 403, body)
        self.assertEqual(body["error"]["code"], "EXECUTION_DENIED")
        self.assertEqual(self.verifier.calls, [])
        self.assertEqual(self._budget_used(), 0)
        self.assertEqual(self.dispatch_calls, [])


if __name__ == "__main__":
    unittest.main()
