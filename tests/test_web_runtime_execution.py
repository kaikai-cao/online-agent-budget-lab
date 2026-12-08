from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import unittest
import uuid
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from online_budget.agent_runtime import (
    RuntimeProofGate,
    _decode_cli_wire_fr_hex,
    terminal_arguments_commit,
    terminal_exec_agent_commit,
    terminal_resource_commit,
)
from online_budget.coordinator import OnlineBudgetCoordinator
from online_budget.executor import LocalToolRegistry, ToolExecutionDenied
from online_budget.grants import GrantError, ToolPermission, issue_online_lease_grant
from online_budget.http_api import CoordinatorHTTPServer
from online_budget.runtime_commitments import FR_MODULUS
from online_budget.tool_binding import arguments_digest
from web.runtime_execution import (
    ENV_RUNTIME_PROFILES,
    RuntimeExecutionService,
    RuntimeProfile,
    RuntimeProfileError,
    load_runtime_profiles,
)


class _Verifier:
    def __init__(self, outcome: str = "VALID") -> None:
        self.outcome = outcome
        self.calls = 0

    def verify(self, payload, request_id):
        self.calls += 1
        return type("Result", (), {"outcome": self.outcome})()


def _hex_private(key) -> str:
    from cryptography.hazmat.primitives import serialization
    raw = key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return raw.hex()


def _hex_public(key) -> str:
    from cryptography.hazmat.primitives import serialization
    raw = key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return raw.hex()


def _wire_fr(commitment: bytes) -> str:
    """Encode a Runtime big-endian commitment as CLI canonical little-endian hex."""
    return commitment[::-1].hex()


def _proof_bundle(*, root_id: str, subject: str, resource_id: str, cost: int,
                  arguments: dict, vk_set_id: str) -> dict:
    return {
        "authorization_request_id": str(uuid.uuid4()),
        "vk_set_id": vk_set_id,
        "resource_edge_root_id": root_id,
        "o2_proof": "ZmFrZQ==",
        "r_auth_proof": "ZmFrZQ==",
        "b318_proof": "ZmFrZQ==",
        "o2_public_inputs": {"approval_tag": "0" * 64},
        "b318_public_inputs": {"expected_allocation_state_commit": "0" * 64},
        "r_auth_public_inputs": {
            "terminal_arguments_commit": _wire_fr(
                terminal_arguments_commit(arguments_digest(arguments))
            ),
            "terminal_requested_cost": _wire_fr(cost.to_bytes(32, "big")),
            "terminal_exec_agent_commit": _wire_fr(terminal_exec_agent_commit(subject)),
            "terminal_resource_commit": _wire_fr(terminal_resource_commit(resource_id)),
        },
    }


class RuntimeExecutionServiceTests(unittest.TestCase):
    NOW = 1_800_000_000
    COORDINATOR_ID = "coordinator-m11-test"
    BUDGET_ID = "budget-m11-test"
    GATEWAY_ID = "gateway-m11-test"
    ROOT_ID = str(uuid.uuid4())
    VK_SET_ID = "vk-main-rauth17-v1"
    RESOURCE_ID = "resource-m11"

    def setUp(self) -> None:
        self.tmp = TemporaryDirectory(prefix="m11-runtime-", ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.issuer = Ed25519PrivateKey.generate()
        self.coordinator_key = Ed25519PrivateKey.generate()
        self.gateway_key = Ed25519PrivateKey.generate()
        self.now = [self.NOW]
        from online_budget.allocation_authority import authority_from_mapping

        authority = authority_from_mapping({
            "version": 1,
            "resource_owners": ["owner-m11"],
            "resource_roots": [
                {"resource_root_id": self.ROOT_ID, "resource_owner_id": "owner-m11"}
            ],
            "scopes": [
                {"scope_id": "scope-m11", "resource_root_id": self.ROOT_ID, "capacity": 10}
            ],
        })
        self.coordinator = OnlineBudgetCoordinator(
            coordinator_id=self.COORDINATOR_ID,
            global_budget_id=self.BUDGET_ID,
            global_quota_limit=20,
            issuer_public_key=self.issuer.public_key(),
            coordinator_private_key=self.coordinator_key,
            coordinator_key_id="coord-m11-key",
            database_path=self.root / "coordinator.sqlite3",
            gateways={self.GATEWAY_ID: self.gateway_key.public_key()},
            allocation_authority=authority,
            clock=lambda: self.now[0],
        )
        self.server = CoordinatorHTTPServer(("127.0.0.1", 0), self.coordinator)
        self.thread = threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        self.thread.start()
        self.addCleanup(self._stop)
        self.base_url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.verifier = _Verifier()
        self.profiles = {
            "agent-parent": self._profile("agent-parent", "op-parent"),
            "agent-child": self._profile("agent-child", "op-child"),
        }
        self.service = RuntimeExecutionService(profiles=self.profiles, verifier=self.verifier)

    def _stop(self) -> None:
        if getattr(self, "server", None) is not None:
            self.server.shutdown()
            self.server.server_close()
            self.thread.join(timeout=3)
            self.server = None

    def _profile(self, subject: str, grant_id: str) -> RuntimeProfile:
        lease = issue_online_lease_grant(
            self.issuer,
            issuer_id="issuer-m11",
            grant_id=grant_id,
            lease_id=f"lease-{subject}",
            nonce=f"nonce-{subject}",
            global_budget_id=self.BUDGET_ID,
            quota_limit=5,
            issued_at=0,
            expires_at=4102444800,
            coordinator_audience=self.COORDINATOR_ID,
            allowed_gateway_ids=(self.GATEWAY_ID,),
            subject_id=subject,
            context_digest="sha256:" + hashlib.sha256(subject.encode()).hexdigest(),
            allowed_tools=(ToolPermission("invoice_review", self._schema_hash()),),
        )
        template = {
            "issuer_id": "issuer-m11",
            "grant_id": grant_id,
            "context_digest": lease.context_digest,
            "issued_at": 0,
            "expires_at": 4102444800,
            "quota_limit": 5,
            "nonce": lease.nonce,
            "parent_authorization_digest": hashlib.sha256(subject.encode()).hexdigest(),
            "parent_authorization_nonce": f"parent-{subject}",
        }
        return RuntimeProfile.from_dict(
            {
                "agent_id": subject,
                "subject_id": subject,
                "executor_id": f"executor-{subject}",
                "root_id": self.ROOT_ID,
                "scope_id": "scope-m11",
                "resource_id": self.RESOURCE_ID,
                "vk_set_id": self.VK_SET_ID,
                "requested_cost": 1,
                "allowed_tools": ["invoice_review"],
                "coordinator_url": self.base_url,
                "coordinator_id": self.COORDINATOR_ID,
                "coordinator_key_id": "coord-m11-key",
                "global_budget_id": self.BUDGET_ID,
                "gateway_id": self.GATEWAY_ID,
                "gateway_private_key_hex": _hex_private(self.gateway_key),
                "coordinator_public_key_hex": _hex_public(self.coordinator_key.public_key()),
                "issuer_public_key_hex": _hex_public(self.issuer.public_key()),
                "issuer_private_key_hex": _hex_private(self.issuer),
                "executor_private_key_hex": _hex_private(Ed25519PrivateKey.generate()),
                "lease_grant": lease.as_dict(),
                "execution_grant": template,
                "database_dir": str(self.root / "runtime"),
            },
            base_dir=self.root,
        )

    def _schema_hash(self) -> str:
        from online_budget.executor import LocalToolRegistry

        return LocalToolRegistry().schema_hash("invoice_review")

    def _task(self, agent_id: str, args: dict | None = None) -> dict:
        arguments = args or {"invoice_id": "INV-100"}
        digest_value = arguments_digest(arguments)
        return {
            "id": str(uuid.uuid4()),
            "assigned_agent_id": agent_id,
            "op": "invoice_review",
            "resource": self.RESOURCE_ID,
            "requested_cost": 1,
            "arguments_digest": digest_value[7:] if digest_value.startswith("sha256:") else digest_value,
        }

    def _used(self) -> int:
        with sqlite3.connect(self.root / "coordinator.sqlite3") as connection:
            row = connection.execute("SELECT global_used_count FROM budget_meta").fetchone()
        return int(row[0])

    def test_parent_and_child_execute_through_real_runtime(self) -> None:
        parent_task = self._task("agent-parent")
        child_task = self._task("agent-child", {"invoice_id": "INV-200"})
        parent = self.service.execute(
            task=parent_task,
            arguments={"invoice_id": "INV-100"},
            proof_bundle=_proof_bundle(
                root_id=self.ROOT_ID, subject="agent-parent", resource_id=self.RESOURCE_ID,
                cost=1, arguments={"invoice_id": "INV-100"}, vk_set_id=self.VK_SET_ID,
            ),
        )
        child = self.service.execute(
            task=child_task,
            arguments={"invoice_id": "INV-200"},
            proof_bundle=_proof_bundle(
                root_id=self.ROOT_ID, subject="agent-child", resource_id=self.RESOURCE_ID,
                cost=1, arguments={"invoice_id": "INV-200"}, vk_set_id=self.VK_SET_ID,
            ),
        )
        self.assertEqual(parent["operation_id"], parent_task["id"])
        self.assertEqual(child["operation_id"], child_task["id"])
        self.assertEqual(
            parent["result"]["payload"]["result"]["decision"], "APPROVED", parent["result"]
        )
        self.assertEqual(child["result"]["payload"]["result"]["decision"], "APPROVED")
        self.assertEqual(self._used(), 2)

    def test_same_task_retry_does_not_consume_or_execute_twice(self) -> None:
        task = self._task("agent-parent")
        bundle = _proof_bundle(
            root_id=self.ROOT_ID, subject="agent-parent", resource_id=self.RESOURCE_ID,
            cost=1, arguments={"invoice_id": "INV-100"}, vk_set_id=self.VK_SET_ID,
        )
        first = self.service.execute(task=task, arguments={"invoice_id": "INV-100"}, proof_bundle=bundle)
        second = self.service.execute(task=task, arguments={"invoice_id": "INV-100"}, proof_bundle=bundle)
        self.assertEqual(first["result"], second["result"])
        self.assertEqual(self._used(), 1)

    def test_root_mismatch_is_rejected_before_proof_cli(self) -> None:
        task = self._task("agent-parent")
        bundle = _proof_bundle(
            root_id=str(uuid.uuid4()), subject="agent-parent", resource_id=self.RESOURCE_ID,
            cost=1, arguments={"invoice_id": "INV-100"}, vk_set_id=self.VK_SET_ID,
        )
        with self.assertRaises(ToolExecutionDenied):
            self.service.execute(task=task, arguments={"invoice_id": "INV-100"}, proof_bundle=bundle)
        self.assertEqual(self.verifier.calls, 0)
        self.assertEqual(self._used(), 0)

    def test_missing_root_id_is_rejected(self) -> None:
        task = self._task("agent-parent")
        bundle = _proof_bundle(
            root_id=self.ROOT_ID, subject="agent-parent", resource_id=self.RESOURCE_ID,
            cost=1, arguments={"invoice_id": "INV-100"}, vk_set_id=self.VK_SET_ID,
        )
        bundle.pop("resource_edge_root_id")
        with self.assertRaises(ToolExecutionDenied):
            self.service.execute(task=task, arguments={"invoice_id": "INV-100"}, proof_bundle=bundle)
        self.assertEqual(self._used(), 0)

    def test_invalid_proof_does_not_consume_budget(self) -> None:
        service = RuntimeExecutionService(
            profiles=self.profiles, verifier=_Verifier("PROOF_INVALID")
        )
        task = self._task("agent-parent")
        bundle = _proof_bundle(
            root_id=self.ROOT_ID, subject="agent-parent", resource_id=self.RESOURCE_ID,
            cost=1, arguments={"invoice_id": "INV-100"}, vk_set_id=self.VK_SET_ID,
        )
        with self.assertRaises(ToolExecutionDenied):
            service.execute(task=task, arguments={"invoice_id": "INV-100"}, proof_bundle=bundle)
        self.assertEqual(self._used(), 0)

    def test_unknown_profile_is_rejected(self) -> None:
        task = self._task("agent-unknown")
        with self.assertRaises(RuntimeProfileError):
            self.service.execute(
                task=task, arguments={"invoice_id": "INV-100"},
                proof_bundle={"resource_edge_root_id": self.ROOT_ID},
            )
        self.assertEqual(self._used(), 0)

    def test_allocation_root_and_gate_root_must_match(self) -> None:
        profile = self.profiles["agent-parent"]
        with self.assertRaises(ValueError):
            from online_budget.agent_runtime import AgentToolRuntime, RuntimeAllocationAdmission, RuntimeProofGate

            AgentToolRuntime(
                gateway_adapter=object(),
                executor=object(),
                online_lease_grant=profile.lease,
                execution_grant={"operation_id": "op-x"},
                executor_id=profile.executor_id,
                allocation_admission=RuntimeAllocationAdmission(
                    resource_root_id=str(uuid.uuid4()),
                    scope_id=profile.scope_id,
                    amount=1,
                ),
                proof_gate=RuntimeProofGate(
                    verifier=self.verifier,
                    resource_id=profile.resource_id,
                    requested_cost=1,
                    vk_set_id=profile.vk_set_id,
                    trusted_root_id=profile.root_id,
                ),
            )


class ProfileFailClosedTests(unittest.TestCase):
    """PAPER-M1.1.1: invalid profiles fail at load, not at request time."""

    def setUp(self) -> None:
        self.tmp = TemporaryDirectory(prefix="m111-profile-", ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.issuer = Ed25519PrivateKey.generate()
        self.other_issuer = Ed25519PrivateKey.generate()
        self.gateway_key = Ed25519PrivateKey.generate()
        self.now = 1_800_000_000

    def _lease(self):
        lease = issue_online_lease_grant(
            self.issuer,
            issuer_id="issuer-m111",
            grant_id="grant-m111",
            lease_id="lease-m111",
            nonce="lease-nonce-m111",
            global_budget_id="budget-m111",
            quota_limit=5,
            issued_at=0,
            expires_at=4_102_444_800,
            coordinator_audience="coordinator-m111",
            allowed_gateway_ids=("gateway-m111",),
            subject_id="agent-m111",
            context_digest="sha256:" + hashlib.sha256(b"ctx").hexdigest(),
            allowed_tools=(ToolPermission("invoice_review", LocalToolRegistry().schema_hash("invoice_review")),),
        )
        return lease

    def _value(self, *, lease=None) -> dict:
        lease = lease or self._lease()
        return {
            "agent_id": "agent-m111",
            "subject_id": "agent-m111",
            "executor_id": "executor-m111",
            "root_id": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
            "scope_id": "scope-m111",
            "resource_id": "resource-m111",
            "vk_set_id": "vk-m111",
            "requested_cost": 1,
            "allowed_tools": ["invoice_review"],
            "coordinator_url": "http://127.0.0.1:1",
            "coordinator_id": "coordinator-m111",
            "coordinator_key_id": "coord-key-m111",
            "global_budget_id": "budget-m111",
            "gateway_id": "gateway-m111",
            "gateway_private_key_hex": _hex_private(self.gateway_key),
            "coordinator_public_key_hex": _hex_public(Ed25519PrivateKey.generate().public_key()),
            "issuer_public_key_hex": _hex_public(self.issuer.public_key()),
            "issuer_private_key_hex": _hex_private(self.issuer),
            "executor_private_key_hex": _hex_private(Ed25519PrivateKey.generate()),
            "lease_grant": lease.as_dict(),
            "execution_grant": {
                "issuer_id": lease.issuer_id,
                "grant_id": lease.grant_id,
                "context_digest": lease.context_digest,
                "issued_at": 0,
                "expires_at": lease.expires_at,
                "quota_limit": lease.quota_limit,
                "nonce": lease.nonce,
                "parent_authorization_digest": hashlib.sha256(b"parent").hexdigest(),
                "parent_authorization_nonce": "parent-nonce-m111",
            },
            "database_dir": str(self.root / "runtime"),
        }

    def _load(self, value: dict) -> RuntimeProfile:
        return RuntimeProfile.from_dict(value, base_dir=self.root)

    def test_root_uuid_is_validated_at_load(self) -> None:
        for root_id in (None, "", "not-a-uuid", "00000000-0000-0000-0000-00000000000g"):
            with self.subTest(root_id=root_id):
                value = self._value()
                if root_id is None:
                    value.pop("root_id")
                else:
                    value["root_id"] = root_id
                with self.assertRaises(RuntimeProfileError):
                    self._load(value)

    def test_root_uuid_case_is_accepted_without_rewriting(self) -> None:
        value = self._value()
        value["root_id"] = "BBBBBBBB-BBBB-4BBB-8BBB-BBBBBBBBBBBB"
        profile = self._load(value)
        self.assertEqual(profile.root_id, value["root_id"])

    def test_valid_profile_loads(self) -> None:
        profile = self._load(self._value())
        self.assertEqual(profile.root_id, "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb")
        self.assertEqual(profile.allowed_tools, ("invoice_review",))

    def test_grant_template_missing_or_extra_fields_are_rejected(self) -> None:
        for field in (
            "issuer_id", "grant_id", "context_digest", "issued_at", "expires_at",
            "quota_limit", "nonce", "parent_authorization_digest",
            "parent_authorization_nonce",
        ):
            with self.subTest(missing=field):
                value = self._value()
                value["execution_grant"].pop(field)
                with self.assertRaises(RuntimeProfileError):
                    self._load(value)
        value = self._value()
        value["execution_grant"]["unexpected"] = "x"
        with self.assertRaises(RuntimeProfileError):
            self._load(value)

    def test_grant_template_type_and_range_errors_are_rejected(self) -> None:
        cases = {
            "issuer_id": "",
            "grant_id": "",
            "context_digest": "sha256:xyz",
            "issued_at": -1,
            "expires_at": "tomorrow",
            "quota_limit": 0,
            "nonce": "",
            "parent_authorization_digest": "not-hex",
            "parent_authorization_nonce": 5,
        }
        for field, bad in cases.items():
            with self.subTest(field=field):
                value = self._value()
                value["execution_grant"][field] = bad
                with self.assertRaises(RuntimeProfileError):
                    self._load(value)

    def test_grant_template_must_match_lease(self) -> None:
        for field, bad in {
            "issuer_id": "other-issuer",
            "grant_id": "other-grant",
            "context_digest": "sha256:" + hashlib.sha256(b"other").hexdigest(),
            "quota_limit": 4,
            "nonce": "other-nonce",
            "expires_at": 4_102_444_801,
        }.items():
            with self.subTest(field=field):
                value = self._value()
                value["execution_grant"][field] = bad
                with self.assertRaises(RuntimeProfileError):
                    self._load(value)

    def test_issuer_key_pair_mismatch_is_rejected(self) -> None:
        value = self._value()
        value["issuer_public_key_hex"] = _hex_public(self.other_issuer.public_key())
        with self.assertRaises(RuntimeProfileError):
            self._load(value)

    def test_loaded_profile_issues_and_revalidates_grant(self) -> None:
        profile = self._load(self._value())
        grant = profile.execution_grant(
            str(uuid.uuid4()), registry=LocalToolRegistry()
        )
        self.assertEqual(grant["issuer_id"], "issuer-m111")
        self.assertEqual(grant["lease_id"], "lease-m111")
        self.assertEqual(grant["subject_id"], "agent-m111")
        self.assertEqual(grant["audience"], "gateway-m111")
        self.assertEqual(grant["allowed_tools"][0]["tool_name"], "invoice_review")
        self.assertIn("operation_id", grant)
        self.assertIn("signature_b64", grant)

    def test_profile_file_failures_are_load_failures(self) -> None:
        env = {ENV_RUNTIME_PROFILES: str(self.root / "missing.json")}
        with self.assertRaises(RuntimeProfileError):
            load_runtime_profiles(env, self.root)
        bad = self.root / "bad.json"
        bad.write_text("{not json", encoding="utf-8")
        with self.assertRaises(RuntimeProfileError):
            load_runtime_profiles({ENV_RUNTIME_PROFILES: str(bad)}, self.root)
        invalid = self.root / "invalid.json"
        value = self._value()
        value["root_id"] = "invalid"
        invalid.write_text(json.dumps([value]), encoding="utf-8")
        with self.assertRaises(RuntimeProfileError):
            load_runtime_profiles({ENV_RUNTIME_PROFILES: str(invalid)}, self.root)

    def test_valid_profile_file_loads_and_duplicate_agent_is_rejected(self) -> None:
        path = self.root / "profiles.json"
        path.write_text(json.dumps([self._value()]), encoding="utf-8")
        profiles = load_runtime_profiles({ENV_RUNTIME_PROFILES: str(path)}, self.root)
        self.assertEqual(set(profiles), {"agent-m111"})
        path.write_text(json.dumps([self._value(), self._value()]), encoding="utf-8")
        with self.assertRaises(RuntimeProfileError):
            load_runtime_profiles({ENV_RUNTIME_PROFILES: str(path)}, self.root)

    def test_load_failure_touches_neither_executor_nor_coordinator(self) -> None:
        value = self._value()
        value["root_id"] = "not-a-uuid"
        with self.assertRaises(RuntimeProfileError):
            self._load(value)
        self.assertFalse((self.root / "runtime").exists())

    # PAPER-M1.1.1-R1: Lease errors must cross the Profile boundary as
    # RuntimeProfileError while preserving the original GrantError as __cause__.

    def test_lease_missing_required_field_is_normalized(self) -> None:
        value = self._value()
        value["lease_grant"].pop("quota_limit")
        with self.assertRaises(RuntimeProfileError) as caught:
            self._load(value)
        self.assertIsInstance(caught.exception.__cause__, GrantError)

    def test_lease_malformed_structure_is_normalized(self) -> None:
        for mutate in (
            lambda lease: lease.__setitem__("allowed_tools", {"tool_name": "x"}),
            lambda lease: lease.__setitem__("allowed_tools", [1]),
            lambda lease: lease.__setitem__("allowed_gateway_ids", "gateway-m111"),
        ):
            with self.subTest(mutate=mutate):
                value = self._value()
                mutate(value["lease_grant"])
                with self.assertRaises(RuntimeProfileError) as caught:
                    self._load(value)
                self.assertIsInstance(caught.exception.__cause__, GrantError)

    def test_lease_semantic_validation_failure_is_normalized(self) -> None:
        value = self._value()
        value["lease_grant"]["quota_limit"] = 0
        with self.assertRaises(RuntimeProfileError) as caught:
            self._load(value)
        self.assertIsInstance(caught.exception.__cause__, GrantError)
        self.assertIn("quota_limit", str(caught.exception.__cause__))

    def test_load_runtime_profiles_rejects_invalid_lease_without_side_effects(self) -> None:
        value = self._value()
        value["lease_grant"]["issued_at"] = value["lease_grant"]["expires_at"]
        path = self.root / "invalid-lease.json"
        path.write_text(json.dumps([value]), encoding="utf-8")
        with self.assertRaises(RuntimeProfileError) as caught:
            load_runtime_profiles({ENV_RUNTIME_PROFILES: str(path)}, self.root)
        self.assertIsInstance(caught.exception.__cause__, GrantError)
        self.assertFalse((self.root / "runtime").exists())

    def test_valid_profile_still_issues_and_revalidates_grant_v2(self) -> None:
        profile = self._load(self._value())
        grant = profile.execution_grant(str(uuid.uuid4()), registry=LocalToolRegistry())
        from online_budget.grants import validate_execution_grant_v2

        validated = validate_execution_grant_v2(grant, self.issuer.public_key())
        self.assertEqual(validated["lease_id"], profile.lease.lease_id)
        self.assertEqual(validated["operation_id"], grant["operation_id"])


class FrWireNormalizationTests(unittest.TestCase):
    """PAPER-M1.2-A: CLI canonical little-endian wire -> Runtime big-endian."""

    def test_all_four_terminal_fields_round_trip(self) -> None:
        wire_values = _proof_bundle(
            root_id="resource-edge-root-1",
            subject="agent-a",
            resource_id="resource-001",
            cost=5,
            arguments={"invoice_id": "INV-1"},
            vk_set_id="vk-main-rauth17-v1",
        )["r_auth_public_inputs"]
        expected = {
            "terminal_arguments_commit": terminal_arguments_commit(
                arguments_digest({"invoice_id": "INV-1"})
            ),
            "terminal_requested_cost": (5).to_bytes(32, "big"),
            "terminal_exec_agent_commit": terminal_exec_agent_commit("agent-a"),
            "terminal_resource_commit": terminal_resource_commit("resource-001"),
        }
        for field, commitment in expected.items():
            with self.subTest(field=field):
                self.assertEqual(
                    _decode_cli_wire_fr_hex(wire_values[field], field), commitment
                )

    def test_invalid_wire_forms_are_rejected(self) -> None:
        invalid = ("0" * 62, "0" * 66, "g" * 64, "0" * 63 + "A")
        for value in invalid:
            with self.subTest(value=value):
                with self.assertRaises(ToolExecutionDenied):
                    _decode_cli_wire_fr_hex(value, "terminal_exec_agent_commit")

    def test_out_of_range_wire_value_is_rejected(self) -> None:
        modulus_as_wire = FR_MODULUS.to_bytes(32, "big")[::-1].hex()
        with self.assertRaises(ToolExecutionDenied):
            _decode_cli_wire_fr_hex(modulus_as_wire, "terminal_resource_commit")


class _RecordingVerifier:
    def __init__(self) -> None:
        self.payloads = []

    def verify(self, payload, request_id):
        self.payloads.append(payload)
        return type("Result", (), {"outcome": "VALID"})()


class GateWireBoundaryTests(unittest.TestCase):
    """PAPER-M1.2-A: the Gate normalizes for comparison only."""

    ROOT_ID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    VK_SET_ID = "vk-main-rauth17-v1"
    SUBJECT_ID = "agent-a"
    RESOURCE_ID = "resource-001"
    COST = 5
    ARGUMENTS = {"invoice_id": "INV-1"}

    def _payload(self, **overrides):
        values = dict(
            root_id=self.ROOT_ID,
            subject=self.SUBJECT_ID,
            resource_id=self.RESOURCE_ID,
            cost=self.COST,
            arguments=self.ARGUMENTS,
            vk_set_id=self.VK_SET_ID,
        )
        values.update(overrides)
        return _proof_bundle(**values)

    def _enforce(self, payload, verifier):
        gate = RuntimeProofGate(
            verifier=verifier,
            resource_id=self.RESOURCE_ID,
            requested_cost=self.COST,
            vk_set_id=self.VK_SET_ID,
            trusted_root_id=self.ROOT_ID,
        )
        return gate.enforce(
            payload=payload,
            request_id=str(uuid.uuid4()),
            subject_id=self.SUBJECT_ID,
            arguments_digest=arguments_digest(self.ARGUMENTS),
        )

    def test_valid_wire_bundle_reaches_verifier_unchanged(self) -> None:
        payload = self._payload()
        verifier = _RecordingVerifier()
        self._enforce(payload, verifier)
        self.assertEqual(len(verifier.payloads), 1)
        self.assertEqual(verifier.payloads[0], payload)
        self.assertEqual(
            verifier.payloads[0]["r_auth_public_inputs"],
            payload["r_auth_public_inputs"],
        )

    def test_each_wrong_terminal_field_is_rejected_before_verifier(self) -> None:
        cases = {
            "terminal_arguments_commit": _wire_fr(
                terminal_arguments_commit(arguments_digest({"invoice_id": "INV-2"}))
            ),
            "terminal_requested_cost": _wire_fr((self.COST + 1).to_bytes(32, "big")),
            "terminal_exec_agent_commit": _wire_fr(
                terminal_exec_agent_commit("agent-attacker")
            ),
            "terminal_resource_commit": _wire_fr(
                terminal_resource_commit("resource-002")
            ),
        }
        for field, value in cases.items():
            with self.subTest(field=field):
                payload = self._payload()
                payload["r_auth_public_inputs"][field] = value
                verifier = _RecordingVerifier()
                with self.assertRaises(ToolExecutionDenied):
                    self._enforce(payload, verifier)
                self.assertEqual(verifier.payloads, [])

    def test_root_mismatch_is_rejected_before_verifier(self) -> None:
        payload = self._payload(root_id="cccccccc-cccc-4ccc-8ccc-cccccccccccc")
        verifier = _RecordingVerifier()
        with self.assertRaises(ToolExecutionDenied):
            self._enforce(payload, verifier)
        self.assertEqual(verifier.payloads, [])

    def test_vk_set_mismatch_is_rejected_before_verifier(self) -> None:
        payload = self._payload(vk_set_id="vk-other")
        verifier = _RecordingVerifier()
        with self.assertRaises(ToolExecutionDenied):
            self._enforce(payload, verifier)
        self.assertEqual(verifier.payloads, [])


if __name__ == "__main__":
    unittest.main()
