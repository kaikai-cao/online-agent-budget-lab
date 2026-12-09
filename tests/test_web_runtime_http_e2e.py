#!/usr/bin/env python3
"""PAPER-M1.2-B: real HTTP end-to-end acceptance.

This opt-in test drives the real business loop

    Web HTTP -> Runtime -> Proof Gate -> official Rust CLI -> Coordinator
             -> Executor -> Audit

through an actually started ``WebGatewayServer``. It never calls
``_authorize_task()`` or ``RuntimeExecutionService.execute()`` directly.

    $env:P2_5_1_RUNTIME_HTTP_E2E = "1"
    python -m unittest tests.test_web_runtime_http_e2e -v

Three isolated scenarios share one framework:

1. valid authorization: HTTP 200, one CLI call returning ``VALID``, one unit of
   Coordinator budget consumed, one real tool dispatch and a ``EXECUTED`` audit;
2. cryptographic rejection: the bundle passes every Gate binding and reaches
   the official CLI, which returns ``PROOF_INVALID``; no budget, no dispatch;
3. Root mismatch: the Gate rejects before the CLI, which is never invoked.

Every scenario exports a fresh runtime-aligned three-proof fixture into its own
temporary directory and owns its Web, Coordinator, Executor and CLI state
directories, so database state never leaks across scenarios.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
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

from online_budget.allocation_authority import authority_from_mapping  # noqa: E402
from online_budget.coordinator import OnlineBudgetCoordinator  # noqa: E402
from online_budget.executor import LocalToolRegistry  # noqa: E402
from online_budget.grants import ToolPermission, issue_online_lease_grant  # noqa: E402
from online_budget.http_api import CoordinatorHTTPServer  # noqa: E402
from online_budget.parent_delegation import (  # noqa: E402
    ParentDelegation,
    Scope,
    encode_parent_delegation_wire,
    encode_signed_message,
)
from online_budget.parent_delegation_runtime import (  # noqa: E402
    ENV_PARENT_DELEGATION_CONFIG,
    load_parent_delegation_trust_config,
)
from online_budget.parent_registry import (  # noqa: E402
    AgentRecord,
    AuthorityKeyPin,
    KeyRecord,
    ParentKeyRegistry,
    RegistryRevocation,
    encode_registry_signed_bytes,
    encode_registry_wire,
)
from online_budget.runtime_commitments import terminal_exec_agent_commit  # noqa: E402
from online_budget.tool_binding import arguments_digest  # noqa: E402
from web.proof_cli import ProofCliConfig, ProofCliRunner  # noqa: E402
from web.runtime_execution import RuntimeExecutionService, RuntimeProfile  # noqa: E402
from web.server import GatewayConfig, WebGateway, WebGatewayServer  # noqa: E402

ENABLE_ENV = "P2_5_1_RUNTIME_HTTP_E2E"
MANIFEST = ROOT / "experiments" / "p2_5_1_web_proof_adapter" / "Cargo.toml"
BIN_NAME = "p2-5-1-proof-verify-cli"
EXPORT_TEST = "export_runtime_aligned_fixture"

# Trusted fixture configuration (see common_config::default_config()).
TRUSTED_ROOT_ID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
OTHER_ROOT_ID = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
TRUSTED_VK_SET_ID = "vk-main-rauth17-v1"
SUBJECT_ID = "agent-m12-runtime"
RESOURCE_ID = "resource-m12-runtime"
ARGUMENTS = {"invoice_id": "INV-M12"}
REQUESTED_COST = 1

SCOPE_ID = "scope-m12-http"
GATEWAY_ID = "gateway-m12-http"
COORDINATOR_ID = "coordinator-m12-http"
COORDINATOR_KEY_ID = "coordinator-key-m12-http"
GLOBAL_BUDGET_ID = "budget-m12-http"
TOKEN = "m12b-" + uuid.uuid4().hex

# T4a delegated fixtures.  The runtime-aligned witness has depth 4, so PI7 is
# AgentCommit("agent-3") (the direct Parent) and PI16 is
# AgentCommit("agent-m12-runtime") (the terminal Runtime Profile subject).
DELEGATED_NOW = 1_800_000_000
PARENT_AGENT_ID = "55555555-5555-4555-8555-555555555555"
PARENT_SUBJECT = "agent-3"
DELEGATION_AUTHORITY_ID = "delegation-authority-m12-http"


def _run_cargo(label: str, args: list[str], env: dict[str, str] | None = None) -> str:
    proc = subprocess.run(
        ["cargo", *args],
        cwd=str(ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"{label} failed with exit {proc.returncode}\n"
            f"--- stdout ---\n{proc.stdout[-4000:]}\n"
            f"--- stderr ---\n{proc.stderr[-4000:]}"
        )
    return proc.stdout


def _exporter_command() -> list[str]:
    return [
        "test",
        "--manifest-path",
        str(MANIFEST),
        "--test",
        "runtime_aligned_fixture_export",
        "--",
        "--ignored",
        "--exact",
        EXPORT_TEST,
    ]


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


class _CountingProofCli:
    """Counts Gate -> CLI crossings while still calling the official CLI."""

    def __init__(self, runner: ProofCliRunner) -> None:
        self._runner = runner
        self.calls = 0
        self.outcomes: list[str | None] = []
        self.errors: list[str] = []

    def verify(self, payload, request_id):
        self.calls += 1
        try:
            result = self._runner.verify(payload, request_id)
        except Exception as exc:
            # Semantic outcomes are returned normally; process/adapter failures
            # abort the call. Record the exception type so the experiment can
            # distinguish a CLI runtime rejection from a startup failure.
            self.errors.append(type(exc).__name__)
            raise
        self.outcomes.append(getattr(result, "outcome", None))
        return result


@unittest.skipUnless(
    os.environ.get(ENABLE_ENV) == "1",
    f"set {ENABLE_ENV}=1 to run the real HTTP end-to-end acceptance",
)
class RealHttpEndToEndTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.fixture_root = Path(tempfile.mkdtemp(prefix="p2-5-1-s11-fixture-"))
        cls.addClassCleanup(shutil.rmtree, str(cls.fixture_root), True)
        metadata = _run_cargo(
            "cargo-metadata",
            [
                "metadata",
                "--no-deps",
                "--format-version",
                "1",
                "--manifest-path",
                str(MANIFEST),
            ],
        )
        target_dir = Path(json.loads(metadata)["target_directory"])
        fixture_env = dict(os.environ)
        fixture_env["P2_5_1_RUNTIME_FIXTURE_DIR"] = str(cls.fixture_root)
        _run_cargo("fixture-export", _exporter_command(), env=fixture_env)
        _run_cargo("cli-build", ["build", "--manifest-path", str(MANIFEST), "--bin", BIN_NAME])
        suffix = ".exe" if os.name == "nt" else ""
        cls.cli_executable = target_dir / "debug" / f"{BIN_NAME}{suffix}"
        if not cls.cli_executable.is_file():
            raise AssertionError(f"CLI binary not found: {cls.cli_executable}")

    def setUp(self) -> None:
        self.scenario = Path(tempfile.mkdtemp(prefix="p2-5-1-m12b-scenario-"))
        self.addCleanup(shutil.rmtree, str(self.scenario), True)
        self.counting_cli: _CountingProofCli | None = None
        self.dispatch_calls: list[str] = []
        self.host = ""
        self.port = 0
        self._servers: list[tuple[Any, threading.Thread]] = []

    # ---------- stack assembly ----------

    def _start_http_server(self, server) -> None:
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

    def _request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        *,
        timeout: float = 60,
        idempotency_key: str | None = None,
    ) -> tuple[int, Any]:
        headers = {"Authorization": f"Bearer {TOKEN}"}
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
            headers["Idempotency-Key"] = idempotency_key or str(uuid.uuid4())
        connection = HTTPConnection(self.host, self.port, timeout=timeout)
        connection.request(method, path, body=data, headers=headers)
        response = connection.getresponse()
        raw = response.read()
        status = response.status
        connection.close()
        return status, json.loads(raw.decode("utf-8"))

    def _budget_used(self) -> int:
        with sqlite3.connect(str(self.scenario / "coordinator.sqlite3")) as connection:
            row = connection.execute("SELECT global_used_count FROM budget_meta").fetchone()
        return int(row[0])

    def _audit_for(self, task_id: str) -> dict[str, Any]:
        status, events = self._request("GET", "/audit")
        self.assertEqual(status, 200, events)
        matches = [
            event
            for event in events
            if event["operation"] == "AUTHORIZE_TASK" and event["entity_id"] == task_id
        ]
        self.assertEqual(len(matches), 1, f"expected one AUTHORIZE_TASK audit, got {matches}")
        return matches[0]

    def _bootstrap(
        self,
        *,
        delegation_variant: str | None = None,
        pi2_override: str | None = None,
        requested_cost: int = REQUESTED_COST,
    ) -> dict[str, Any]:
        fixture = self.scenario / "fixture"
        shutil.copytree(self.fixture_root, fixture)
        state_dir = self.scenario / "state"
        state_dir.mkdir()
        request_bundle = json.loads((fixture / "request.json").read_text(encoding="utf-8"))
        signer_hex = (fixture / "signer_public_key_hex.txt").read_text(encoding="ascii").strip()

        runner = ProofCliRunner(
            ProofCliConfig(
                executable=self.cli_executable,
                config_dir=fixture / "config",
                state_dir=state_dir,
                signer_public_key_hex=signer_hex,
            )
        )
        self.counting_cli = _CountingProofCli(runner)

        issuer = Ed25519PrivateKey.generate()
        coordinator_key = Ed25519PrivateKey.generate()
        gateway_key = Ed25519PrivateKey.generate()
        lease = issue_online_lease_grant(
            issuer,
            issuer_id="issuer-m12-http",
            grant_id="grant-m12-http",
            lease_id="lease-m12-http",
            nonce="nonce-m12-http",
            global_budget_id=GLOBAL_BUDGET_ID,
            quota_limit=5,
            issued_at=0,
            expires_at=4_102_444_800,
            coordinator_audience=COORDINATOR_ID,
            allowed_gateway_ids=(GATEWAY_ID,),
            subject_id=SUBJECT_ID,
            context_digest="sha256:" + hashlib.sha256(b"ctx-m12-http").hexdigest(),
            allowed_tools=(
                ToolPermission(
                    "invoice_review", LocalToolRegistry().schema_hash("invoice_review")
                ),
            ),
        )
        authority = authority_from_mapping(
            {
                "version": 1,
                "resource_owners": ["owner-m12-http"],
                "resource_roots": [
                    {"resource_root_id": TRUSTED_ROOT_ID, "resource_owner_id": "owner-m12-http"}
                ],
                "scopes": [
                    {
                        "scope_id": SCOPE_ID,
                        "resource_root_id": TRUSTED_ROOT_ID,
                        "capacity": 10,
                    }
                ],
            }
        )
        coordinator = OnlineBudgetCoordinator(
            coordinator_id=COORDINATOR_ID,
            global_budget_id=GLOBAL_BUDGET_ID,
            global_quota_limit=20,
            issuer_public_key=issuer.public_key(),
            coordinator_private_key=coordinator_key,
            coordinator_key_id=COORDINATOR_KEY_ID,
            database_path=self.scenario / "coordinator.sqlite3",
            gateways={GATEWAY_ID: gateway_key.public_key()},
            allocation_authority=authority,
            clock=lambda: 1_800_000_000,
        )
        coordinator_server = CoordinatorHTTPServer(("127.0.0.1", 0), coordinator)
        self._start_http_server(coordinator_server)
        base_url = f"http://127.0.0.1:{coordinator_server.server_address[1]}"

        config = GatewayConfig(
            token=TOKEN,
            actor_id="actor-m12b",
            db_path=self.scenario / "gateway.sqlite3",
            app_dir=ROOT / "web" / "app",
            runtime_service=None,
        )
        gateway = WebGateway(config)
        gateway_server = WebGatewayServer(("127.0.0.1", 0), gateway)
        self._start_http_server(gateway_server)
        self.host, self.port = gateway_server.server_address[:2]

        status, agent = self._request(
            "POST",
            "/agents",
            {
                "name": SUBJECT_ID,
                "owner_id": "11111111-1111-4111-8111-111111111111",
                "public_key_ref": "pk-m12-runtime",
            },
        )
        self.assertEqual(status, 201, agent)
        agent_id = agent["id"]
        # PC-2 needs a persisted Task whose assigned_agent_id differs from the
        # signed Envelope child. HTTP task creation rejects that mismatch with a
        # 400 data-association error, so create the Task for the Envelope child
        # and then exercise the attack as a persisted-state tamper. The
        # authorize request itself is still real HTTP.
        delegation_child_id = agent_id
        if delegation_variant == "child_agent_mismatch":
            status, child_agent = self._request(
                "POST",
                "/agents",
                {
                    "name": f"{SUBJECT_ID}-child-b",
                    "owner_id": "11111111-1111-4111-8111-111111111111",
                    "public_key_ref": "pk-m12-runtime-child-b",
                },
            )
            self.assertEqual(status, 201, child_agent)
            delegation_child_id = child_agent["id"]
        delegation = (
            self._build_delegation(
                agent_id,
                delegation_variant,
                request_bundle,
                pi2_be=pi2_override,
                child_agent_id=delegation_child_id,
                requested_cost=requested_cost,
            )
            if delegation_variant is not None
            else None
        )

        profile = RuntimeProfile.from_dict(
            {
                "agent_id": agent_id,
                "subject_id": SUBJECT_ID,
                "executor_id": "executor-m12-http",
                "root_id": TRUSTED_ROOT_ID,
                "scope_id": SCOPE_ID,
                "resource_id": RESOURCE_ID,
                "vk_set_id": TRUSTED_VK_SET_ID,
                "requested_cost": requested_cost,
                "allowed_tools": ["invoice_review"],
                "coordinator_url": base_url,
                "coordinator_id": COORDINATOR_ID,
                "coordinator_key_id": COORDINATOR_KEY_ID,
                "global_budget_id": GLOBAL_BUDGET_ID,
                "gateway_id": GATEWAY_ID,
                "gateway_private_key_hex": _hex_private(gateway_key),
                "coordinator_public_key_hex": _hex_public(coordinator_key.public_key()),
                "issuer_public_key_hex": _hex_public(issuer.public_key()),
                "issuer_private_key_hex": _hex_private(issuer),
                "executor_private_key_hex": _hex_private(Ed25519PrivateKey.generate()),
                "lease_grant": lease.as_dict(),
                "execution_grant": {
                    "issuer_id": "issuer-m12-http",
                    "grant_id": "grant-m12-http",
                    "context_digest": lease.context_digest,
                    "issued_at": 0,
                    "expires_at": 4_102_444_800,
                    "quota_limit": 5,
                    "nonce": lease.nonce,
                    "parent_authorization_digest": hashlib.sha256(
                        b"parent-m12-http"
                    ).hexdigest(),
                    "parent_authorization_nonce": "parent-nonce-m12-http",
                },
                "database_dir": str(self.scenario / "runtime"),
            },
            base_dir=self.scenario,
        )
        service = RuntimeExecutionService(
            profiles={agent_id: profile},
            verifier=self.counting_cli,
            parent_delegation_trust=(
                None if delegation is None else delegation["trust_config"]
            ),
            clock=lambda: DELEGATED_NOW,
        )
        original_dispatch = service.registry.dispatch
        self.dispatch_calls = []

        def counting_dispatch(name: str, arguments) -> Any:
            self.dispatch_calls.append(name)
            return original_dispatch(name, arguments)

        service.registry.dispatch = counting_dispatch
        gateway.runtime_service = service
        # T3 state-machine E2E reuses the same real stack and needs access to
        # its gateway/config/service for controlled crash-window seeding.
        self.web_config = config
        self.gateway = gateway
        self.runtime_service = service
        self.web_server = gateway_server

        digest = arguments_digest(ARGUMENTS)
        task_body = {
            "parent_task_id": None,
            "op": "invoice_review",
            "target": "invoice",
            "resource": RESOURCE_ID,
            "requested_cost": requested_cost,
            "arguments_digest": digest[7:] if digest.startswith("sha256:") else digest,
            "assigned_agent_id": delegation_child_id,
        }
        if delegation is not None:
            task_body["delegation_id"] = delegation["delegation_id"]
            task_body["parent_delegation_credential_wire_b64"] = delegation["wire_b64"]
        status, task = self._request("POST", "/tasks", task_body)
        self.assertEqual(status, 201, task)
        if delegation_variant == "child_agent_mismatch":
            with self.gateway.store.connection(immediate=True) as connection:
                connection.execute(
                    "UPDATE tasks SET assigned_agent_id=? WHERE id=?",
                    (agent_id, task["id"]),
                )
        return {
            "request": request_bundle,
            "task": task,
            "agent_id": agent_id,
            "delegation": delegation,
        }

    def _build_delegation(
        self,
        agent_id: str,
        variant: str,
        request_bundle: dict[str, Any],
        *,
        pi2_be: str | None = None,
        child_agent_id: str | None = None,
        requested_cost: int = REQUESTED_COST,
    ) -> dict[str, Any]:
        """Build a signed Registry + ParentDelegation for a real HTTP scenario.

        PI2 is taken from the exported real proof bundle: the CLI wire form is
        32-byte little-endian Fr, while the Envelope stores big-endian canonical
        Fr. The value is reversed here; the proof bundle itself is never edited.
        """

        authority = Ed25519PrivateKey.generate()
        parent_key = Ed25519PrivateKey.generate()
        alternate_parent_id = "33333333-3333-4333-8333-333333333333"
        alternate_parent_subject = "agent-alternate-parent"
        alternate_parent_key = Ed25519PrivateKey.generate()
        registry_parent_commit = terminal_exec_agent_commit(PARENT_SUBJECT)
        alternate_parent_commit = terminal_exec_agent_commit(alternate_parent_subject)
        child_commit = terminal_exec_agent_commit(SUBJECT_ID)
        child_agent_id = child_agent_id or agent_id
        delegation_serial = uuid.uuid4().hex
        envelope_parent_id = PARENT_AGENT_ID
        envelope_parent_commit = registry_parent_commit
        envelope_signer = parent_key
        child_subject = SUBJECT_ID
        scope_target = "invoice"
        scope_resource = RESOURCE_ID
        scope_role = None
        cost_cap = requested_cost
        not_before = DELEGATED_NOW - 100
        expires_at = DELEGATED_NOW + 1_000
        extra_agents: tuple[AgentRecord, ...] = ()
        extra_keys: tuple[KeyRecord, ...] = ()
        revocations: tuple[RegistryRevocation, ...] = ()
        registry_kwargs: dict[str, Any] = {
            "revision": 7,
            "issued_at": DELEGATED_NOW - 10,
            "valid_until": DELEGATED_NOW + 1_000,
            "parent_not_before": DELEGATED_NOW - 1_000,
            "parent_not_after": DELEGATED_NOW + 100_000,
            "parent_revoked_at": None,
        }
        known = {
            "valid",
            "bad_registry_signature",
            "key_revoked",
            "key_expired",
            "key_not_yet_valid",
            "registry_stale",
            "bad_parent_signature",
            "child_agent_mismatch",
            "parent_commitment_mismatch",
            "scope_violation",
            "cost_exceeded",
            "credential_expired",
            "credential_not_yet_valid",
            "role_required",
            "child_subject_mismatch",
            "alternate_parent",
            "serial_revoked",
        }
        if variant not in known:
            raise AssertionError(f"unknown delegation variant {variant!r}")
        if variant == "key_revoked":
            registry_kwargs["parent_revoked_at"] = DELEGATED_NOW - 1
        elif variant == "key_expired":
            registry_kwargs["parent_not_after"] = DELEGATED_NOW - 1
        elif variant == "key_not_yet_valid":
            registry_kwargs["parent_not_before"] = DELEGATED_NOW + 1_000
        elif variant == "registry_stale":
            registry_kwargs["issued_at"] = DELEGATED_NOW - 400
        elif variant == "bad_parent_signature":
            envelope_signer = Ed25519PrivateKey.generate()
        elif variant == "parent_commitment_mismatch":
            envelope_parent_commit = terminal_exec_agent_commit("agent-attacker-parent")
        elif variant == "scope_violation":
            scope_resource = "other-resource"
        elif variant == "cost_exceeded":
            cost_cap = max(1, requested_cost - 1)
        elif variant == "credential_expired":
            expires_at = DELEGATED_NOW - 1
        elif variant == "credential_not_yet_valid":
            not_before = DELEGATED_NOW + 100
        elif variant == "role_required":
            scope_role = ("approver",)
        elif variant == "child_subject_mismatch":
            child_subject = "other-subject"
            child_commit = terminal_exec_agent_commit(child_subject)
        elif variant == "alternate_parent":
            envelope_parent_id = alternate_parent_id
            envelope_parent_commit = alternate_parent_commit
            envelope_signer = alternate_parent_key
            extra_agents = (
                AgentRecord(
                    alternate_parent_id, alternate_parent_subject, alternate_parent_commit
                ),
            )
            extra_keys = (
                KeyRecord(
                    alternate_parent_id,
                    "primary",
                    alternate_parent_key.public_key().public_bytes_raw(),
                    registry_kwargs["parent_not_before"],
                    registry_kwargs["parent_not_after"],
                    None,
                ),
            )
        elif variant == "serial_revoked":
            revocations = (
                RegistryRevocation(
                    PARENT_AGENT_ID,
                    "primary",
                    bytes.fromhex(delegation_serial),
                    DELEGATED_NOW - 5,
                    "test revocation",
                ),
            )

        registry = ParentKeyRegistry(
            revision=registry_kwargs["revision"],
            authority_key_id=DELEGATION_AUTHORITY_ID,
            issued_at=registry_kwargs["issued_at"],
            valid_until=registry_kwargs["valid_until"],
            agents=tuple(
                sorted(
                    (
                        AgentRecord(PARENT_AGENT_ID, PARENT_SUBJECT, registry_parent_commit),
                        AgentRecord(child_agent_id, child_subject, child_commit),
                        *extra_agents,
                    ),
                    key=lambda record: record.agent_id.encode("utf-8"),
                )
            ),
            keys=tuple(
                sorted(
                    (
                        KeyRecord(
                            PARENT_AGENT_ID,
                            "primary",
                            parent_key.public_key().public_bytes_raw(),
                            registry_kwargs["parent_not_before"],
                            registry_kwargs["parent_not_after"],
                            registry_kwargs["parent_revoked_at"],
                        ),
                        *extra_keys,
                    ),
                    key=lambda record: (record.agent_id, record.key_id),
                )
            ),
            revocations=revocations,
        )
        registry_signer = (
            Ed25519PrivateKey.generate()
            if variant == "bad_registry_signature"
            else authority
        )
        registry_wire = encode_registry_wire(
            registry,
            registry_signer.sign(encode_registry_signed_bytes(registry)),
        )
        registry_path = self.scenario / "parent-key-registry.bin"
        registry_path.write_bytes(registry_wire)
        config_path = self.scenario / "parent-delegation.json"
        config_path.write_text(
            json.dumps(
                {
                    "registry_wire_path": registry_path.name,
                    "state_dir": "parent-registry-state",
                    "authority_key_pins": [
                        {
                            "key_id": DELEGATION_AUTHORITY_ID,
                            "public_key_hex": authority.public_key()
                            .public_bytes_raw()
                            .hex(),
                            "not_after": None,
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        trust_config = load_parent_delegation_trust_config(
            {ENV_PARENT_DELEGATION_CONFIG: str(config_path)}, self.scenario
        )
        assert trust_config is not None
        delegation_id = str(uuid.uuid4())
        envelope = ParentDelegation(
            delegation_id=delegation_id,
            delegation_serial=delegation_serial,
            parent_agent_id=envelope_parent_id,
            parent_agent_commitment=envelope_parent_commit.hex(),
            parent_key_id="primary",
            child_agent_id=child_agent_id,
            child_agent_commitment=child_commit.hex(),
            child_terminal_credential_commitment=(
                pi2_be
                if pi2_be is not None
                else bytes.fromhex(
                    request_bundle["r_auth_public_inputs"][
                        "terminal_credential_commitment"
                    ]
                )[::-1].hex()
            ),
            root_id=TRUSTED_ROOT_ID,
            root_authorization_commit="03" + "00" * 31,
            scope=Scope(
                op=("invoice_review",),
                target=(scope_target,),
                resource=(scope_resource,),
                role=scope_role,
            ),
            tool_name="invoice_review",
            tool_schema_hash=LocalToolRegistry().schema_hash("invoice_review"),
            policy_version=1,
            path_depth=1,
            max_depth=1,
            remaining_depth=0,
            cost_cap=cost_cap,
            issued_at=DELEGATED_NOW - 10,
            not_before=not_before,
            expires_at=expires_at,
            credential_nonce=uuid.uuid4().hex,
        )
        credential_wire = encode_parent_delegation_wire(
            envelope, envelope_signer.sign(encode_signed_message(envelope))
        )
        return {
            "delegation_id": delegation_id,
            "envelope": envelope,
            "wire": credential_wire,
            "wire_b64": base64.b64encode(credential_wire).decode("ascii"),
            "trust_config": trust_config,
        }

    def _authorize(
        self,
        task_id: str,
        bundle: dict[str, Any],
        arguments: dict[str, Any] | None = None,
        *,
        idempotency_key: str | None = None,
    ) -> tuple[int, Any]:
        return self._request(
            "POST",
            f"/tasks/{task_id}/authorize",
            {"arguments": ARGUMENTS if arguments is None else arguments, "proof_bundle": bundle},
            timeout=120,
            idempotency_key=idempotency_key,
        )

    def _create_task(
        self,
        agent_id: str,
        *,
        resource: str = RESOURCE_ID,
        requested_cost: int = REQUESTED_COST,
    ) -> dict[str, Any]:
        digest = arguments_digest(ARGUMENTS)
        status, task = self._request(
            "POST",
            "/tasks",
            {
                "parent_task_id": None,
                "op": "invoice_review",
                "target": "invoice",
                "resource": resource,
                "requested_cost": requested_cost,
                "arguments_digest": digest[7:] if digest.startswith("sha256:") else digest,
                "assigned_agent_id": agent_id,
            },
        )
        self.assertEqual(status, 201, task)
        return task

    def _install_config(self, variant: str) -> None:
        config_dir = self.scenario / "fixture" / "config"
        shutil.rmtree(config_dir)
        shutil.copytree(self.fixture_root / f"config_{variant}", config_dir)

    def _seed_newer_anchor_state(self, *, map_epoch: int = 11) -> None:
        """Simulate a verifier that already committed a newer Root state.

        The production CLI pins one immutable manifest per anchor database, so a
        legitimate newer commit cannot be produced from a second signed config.
        Seeding the persisted anchor row is therefore the only way to present a
        stale RootRecord to the real CLI, and it is exactly the state a rollback
        attacker replays an older record against.
        """

        database = self.scenario / "state" / "anchor.sqlite3"
        with sqlite3.connect(str(database)) as connection:
            connection.execute(
                "UPDATE resource_scope_anchor SET map_epoch=?, mapping_version=?, "
                "ledger_state_version=?",
                (str(map_epoch), "2", "8"),
            )

    def _audit_events_for(self, task_id: str) -> list[dict[str, Any]]:
        status, events = self._request("GET", "/audit")
        self.assertEqual(status, 200, events)
        return [
            event
            for event in events
            if event["operation"] == "AUTHORIZE_TASK" and event["entity_id"] == task_id
        ]

    # ---------- path 1: authorized execution ----------

    def test_authorized_http_request_executes_real_tool(self) -> None:
        context = self._bootstrap()
        task = context["task"]

        status, body = self._authorize(task["id"], context["request"])

        self.assertEqual(status, 200, body)
        self.assertTrue(body["ok"], body)
        self.assertEqual(body["operation_id"], task["id"])
        self.assertEqual(body["status"], "EXECUTED")
        self.assertEqual(body["agent_id"], context["agent_id"])
        self.assertEqual(body["root_id"], TRUSTED_ROOT_ID)
        self.assertEqual(body["tool_name"], "invoice_review")
        self.assertEqual(body["result"]["payload"]["operation_id"], task["id"])
        self.assertEqual(
            body["result"]["payload"]["result"]["decision"], "APPROVED", body["result"]
        )
        self.assertTrue(body["result"]["signature_b64"])

        assert self.counting_cli is not None
        self.assertEqual(self.counting_cli.calls, 1)
        self.assertEqual(self.counting_cli.outcomes, ["VALID"])
        self.assertEqual(self.dispatch_calls, ["invoice_review"])
        self.assertEqual(self._budget_used(), 1)

        audit = self._audit_for(task["id"])
        self.assertEqual(audit["operation"], "AUTHORIZE_TASK")
        self.assertEqual(audit["result"], "EXECUTED")
        details = audit["details"]
        self.assertEqual(details["agent_id"], context["agent_id"])
        self.assertEqual(details["root_id"], TRUSTED_ROOT_ID)
        self.assertEqual(details["tool_name"], "invoice_review")
        self.assertEqual(details["gate_decision"], "ALLOW")

        # The audit must never carry proof bytes, signatures or key material.
        serialized = json.dumps(audit, sort_keys=True)
        for field in ("o2_proof", "r_auth_proof", "b318_proof", "proof_bundle"):
            self.assertNotIn(field, serialized)
        self.assertNotIn(context["request"]["o2_proof"], serialized)
        self.assertNotIn(context["request"]["r_auth_proof"], serialized)
        self.assertNotIn(context["request"]["b318_proof"], serialized)

    # ---------- path 2: cryptographic rejection ----------

    def test_cryptographic_rejection_reaches_cli_without_budget(self) -> None:
        context = self._bootstrap()
        task = context["task"]
        bundle = json.loads(json.dumps(context["request"]))
        # Semantic tamper of a non-Gate O2 public input: canonical LE Fr 1.
        bundle["o2_public_inputs"]["approval_tag"] = "01" + "00" * 31

        status, body = self._authorize(task["id"], bundle)

        self.assertEqual(status, 403, body)
        self.assertFalse(body["ok"])
        self.assertEqual(body["error"]["code"], "EXECUTION_DENIED")

        # The four Gate terminal bindings passed, so the CLI really ran once and
        # rejected the proof cryptographically (never a wire/process failure).
        assert self.counting_cli is not None
        self.assertEqual(self.counting_cli.calls, 1)
        self.assertEqual(self.counting_cli.outcomes, ["PROOF_INVALID"])
        self.assertEqual(self.dispatch_calls, [])
        self.assertEqual(self._budget_used(), 0)

        audit = self._audit_for(task["id"])
        self.assertEqual(audit["operation"], "AUTHORIZE_TASK")
        self.assertEqual(audit["result"], "DENIED")
        self.assertIn("PROOF_INVALID", audit["details"]["reason"])

    # ---------- path 3: Root mismatch ----------

    def test_root_mismatch_is_rejected_before_cli(self) -> None:
        context = self._bootstrap()
        task = context["task"]
        bundle = json.loads(json.dumps(context["request"]))
        bundle["resource_edge_root_id"] = OTHER_ROOT_ID

        status, body = self._authorize(task["id"], bundle)

        self.assertEqual(status, 403, body)
        self.assertFalse(body["ok"])
        self.assertEqual(body["error"]["code"], "EXECUTION_DENIED")

        assert self.counting_cli is not None
        self.assertEqual(self.counting_cli.calls, 0)
        self.assertEqual(self.dispatch_calls, [])
        self.assertEqual(self._budget_used(), 0)

        audit = self._audit_for(task["id"])
        self.assertEqual(audit["operation"], "AUTHORIZE_TASK")
        self.assertEqual(audit["result"], "DENIED")
        self.assertIn("resource_edge_root_id does not match", audit["details"]["reason"])

    # ---------- PAPER-S1.1: real Root Trust attacks ----------

    def _assert_trust_rejection(self, context: dict[str, Any]) -> dict[str, Any]:
        status, body = self._authorize(context["task"]["id"], context["request"])
        self.assertEqual(status, 403, body)
        self.assertEqual(body["error"]["code"], "EXECUTION_DENIED")
        assert self.counting_cli is not None
        self.assertEqual(self.counting_cli.calls, 1)
        self.assertEqual(self.counting_cli.outcomes, ["ROOT_UNTRUSTED"])
        self.assertEqual(self.dispatch_calls, [])
        self.assertEqual(self._budget_used(), 0)
        audit = self._audit_for(context["task"]["id"])
        self.assertEqual(audit["result"], "DENIED")
        self.assertIn("ROOT_UNTRUSTED", audit["details"]["reason"])
        return audit

    def test_expired_publisher_key_is_rejected_by_real_trust_adapter(self) -> None:
        context = self._bootstrap()
        self._install_config("expired_publisher_key")
        self._assert_trust_rejection(context)

    def test_rolled_back_config_is_rejected_by_anchor_config_binding(self) -> None:
        context = self._bootstrap()
        first_task = context["task"]

        status, first = self._authorize(first_task["id"], context["request"])
        self.assertEqual(status, 200, first)
        self.assertEqual(self._budget_used(), 1)
        self.assertEqual(self.dispatch_calls, ["invoice_review"])

        # The stale manifest is still signed by the pinned manifest signer; only
        # the declared map_epoch is rolled back. Rejection therefore comes from
        # the Anchor Store config binding, not from a broken signature.
        self._install_config("stale_map_epoch")
        second_task = self._create_task(context["agent_id"])
        status, body = self._authorize(second_task["id"], context["request"])
        self.assertEqual(status, 403, body)
        self.assertEqual(body["error"]["code"], "EXECUTION_DENIED")

        assert self.counting_cli is not None
        self.assertEqual(self.counting_cli.calls, 2)
        self.assertEqual(self.counting_cli.outcomes, ["VALID"])
        # The CLI process started, rejected the foreign manifest fingerprint and
        # exited non-zero, so this is not a semantic ROOT_UNTRUSTED outcome.
        self.assertEqual(self.counting_cli.errors, ["ProofCliProcessError"])
        self.assertEqual(self._budget_used(), 1)
        self.assertEqual(self.dispatch_calls, ["invoice_review"])

        audit = self._audit_for(second_task["id"])
        self.assertEqual(audit["result"], "DENIED")
        self.assertIn("proof verification failed", audit["details"]["reason"])

    def test_stale_root_record_is_rejected_by_freshness_anchor(self) -> None:
        context = self._bootstrap()
        first_task = context["task"]
        bundle = context["request"]

        status, first = self._authorize(first_task["id"], bundle)
        self.assertEqual(status, 200, first)
        self.assertEqual(self._budget_used(), 1)
        self.assertEqual(self.dispatch_calls, ["invoice_review"])

        self._seed_newer_anchor_state()
        second_task = self._create_task(context["agent_id"])
        status, body = self._authorize(second_task["id"], bundle)
        self.assertEqual(status, 403, body)
        self.assertEqual(body["error"]["code"], "EXECUTION_DENIED")

        assert self.counting_cli is not None
        self.assertEqual(self.counting_cli.calls, 2)
        self.assertEqual(self.counting_cli.outcomes, ["VALID", "ROOT_UNTRUSTED"])
        self.assertEqual(self.counting_cli.errors, [])
        self.assertEqual(self._budget_used(), 1)
        self.assertEqual(self.dispatch_calls, ["invoice_review"])

        audit = self._audit_for(second_task["id"])
        self.assertEqual(audit["result"], "DENIED")
        self.assertIn("ROOT_UNTRUSTED", audit["details"]["reason"])

    # ---------- PAPER-S1.1: Runtime / Gate context attacks ----------

    def test_forged_agent_commit_is_rejected_before_cli(self) -> None:
        context = self._bootstrap()
        bundle = json.loads(json.dumps(context["request"]))
        bundle["r_auth_public_inputs"]["terminal_exec_agent_commit"] = "02" + "00" * 31

        status, body = self._authorize(context["task"]["id"], bundle)

        self.assertEqual(status, 403, body)
        self.assertEqual(body["error"]["code"], "EXECUTION_DENIED")
        assert self.counting_cli is not None
        self.assertEqual(self.counting_cli.calls, 0)
        self.assertEqual(self.dispatch_calls, [])
        self.assertEqual(self._budget_used(), 0)
        audit = self._audit_for(context["task"]["id"])
        self.assertEqual(audit["result"], "DENIED")
        self.assertIn("terminal_exec_agent_commit", audit["details"]["reason"])

    def test_arguments_digest_mismatch_is_rejected_before_runtime(self) -> None:
        context = self._bootstrap()
        forged_arguments = {"invoice_id": "INV-EVIL"}

        status, body = self._authorize(
            context["task"]["id"], context["request"], arguments=forged_arguments
        )

        self.assertEqual(status, 400, body)
        self.assertEqual(body["error"]["code"], "BAD_REQUEST")
        assert self.counting_cli is not None
        self.assertEqual(self.counting_cli.calls, 0)
        self.assertEqual(self.dispatch_calls, [])
        self.assertEqual(self._budget_used(), 0)
        audit = self._audit_for(context["task"]["id"])
        self.assertEqual(audit["result"], "DENIED")
        self.assertIn("arguments digest", audit["details"]["reason"])

    def test_task_cost_mismatch_is_rejected_by_runtime_profile(self) -> None:
        context = self._bootstrap()
        forged_task = self._create_task(context["agent_id"], requested_cost=2)

        status, body = self._authorize(forged_task["id"], context["request"])

        self.assertEqual(status, 409, body)
        self.assertEqual(body["error"]["code"], "RUNTIME_PROFILE_REJECTED")
        assert self.counting_cli is not None
        self.assertEqual(self.counting_cli.calls, 0)
        self.assertEqual(self.dispatch_calls, [])
        self.assertEqual(self._budget_used(), 0)
        audit = self._audit_for(forged_task["id"])
        self.assertEqual(audit["result"], "DENIED")
        self.assertIn("requested_cost", audit["details"]["reason"])

    def test_task_resource_mismatch_is_rejected_by_runtime_profile(self) -> None:
        context = self._bootstrap()
        forged_task = self._create_task(context["agent_id"], resource="resource-evil")

        status, body = self._authorize(forged_task["id"], context["request"])

        self.assertEqual(status, 409, body)
        self.assertEqual(body["error"]["code"], "RUNTIME_PROFILE_REJECTED")
        assert self.counting_cli is not None
        self.assertEqual(self.counting_cli.calls, 0)
        self.assertEqual(self.dispatch_calls, [])
        self.assertEqual(self._budget_used(), 0)
        audit = self._audit_for(forged_task["id"])
        self.assertEqual(audit["result"], "DENIED")
        self.assertIn("resource", audit["details"]["reason"])

    def test_forged_vk_set_is_rejected_before_cli(self) -> None:
        context = self._bootstrap()
        bundle = json.loads(json.dumps(context["request"]))
        bundle["vk_set_id"] = "vk-evil"

        status, body = self._authorize(context["task"]["id"], bundle)

        self.assertEqual(status, 403, body)
        self.assertEqual(body["error"]["code"], "EXECUTION_DENIED")
        assert self.counting_cli is not None
        self.assertEqual(self.counting_cli.calls, 0)
        self.assertEqual(self.dispatch_calls, [])
        self.assertEqual(self._budget_used(), 0)
        audit = self._audit_for(context["task"]["id"])
        self.assertEqual(audit["result"], "DENIED")
        self.assertIn("vk_set_id", audit["details"]["reason"])

    # ---------- PAPER-S1.1: HTTP-level replay ----------

    def test_replay_with_same_idempotency_key_does_not_double_execute(self) -> None:
        context = self._bootstrap()
        task = context["task"]
        bundle = context["request"]
        key = str(uuid.uuid4())

        first_status, first = self._authorize(
            task["id"], bundle, idempotency_key=key
        )
        second_status, second = self._authorize(
            task["id"], bundle, idempotency_key=key
        )

        self.assertEqual((first_status, second_status), (200, 200))
        self.assertEqual(first["operation_id"], second["operation_id"])
        self.assertEqual(first["operation_id"], task["id"])
        self.assertEqual(first["result"], second["result"])
        assert self.counting_cli is not None
        # PAPER-PC-1A-T3: a replayed COMPLETED attempt is served from persisted
        # state, so the proof Gate/CLI is not invoked a second time.
        self.assertEqual(self.counting_cli.calls, 1)
        self.assertEqual(self._budget_used(), 1)
        self.assertEqual(self.dispatch_calls, ["invoice_review"])
        events = self._audit_events_for(task["id"])
        self.assertEqual(len(events), 1)
        self.assertEqual({event["result"] for event in events}, {"EXECUTED"})

    def test_replay_with_different_idempotency_keys_does_not_double_execute(self) -> None:
        context = self._bootstrap()
        task = context["task"]
        bundle = context["request"]

        first_status, first = self._authorize(task["id"], bundle)
        second_status, second = self._authorize(task["id"], bundle)

        self.assertEqual((first_status, second_status), (200, 200))
        self.assertEqual(first["operation_id"], second["operation_id"])
        self.assertEqual(first["operation_id"], task["id"])
        self.assertEqual(first["result"], second["result"])
        assert self.counting_cli is not None
        # PAPER-PC-1A-T3: a replayed COMPLETED attempt is served from persisted
        # state, so the proof Gate/CLI is not invoked a second time.
        self.assertEqual(self.counting_cli.calls, 1)
        self.assertEqual(self._budget_used(), 1)
        self.assertEqual(self.dispatch_calls, ["invoice_review"])
        events = self._audit_events_for(task["id"])
        self.assertEqual(len(events), 1)
        self.assertEqual({event["result"] for event in events}, {"EXECUTED"})

    def test_concurrent_replay_does_not_duplicate_side_effects(self) -> None:
        context = self._bootstrap()
        task = self._create_task(context["agent_id"])
        bundle = context["request"]

        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(self._authorize, task["id"], bundle) for _ in range(2)]
            results = [future.result() for future in futures]

        statuses = [status for status, _ in results]
        self.assertEqual(len(statuses), 2, statuses)
        self.assertIn(200, statuses, statuses)
        # Whatever the HTTP layer returns, the Coordinator and Executor must not
        # see a second charge or a second tool invocation for one operation.
        self.assertEqual(self._budget_used(), 1, statuses)
        self.assertEqual(self.dispatch_calls, ["invoice_review"], statuses)
        successes = [body for status, body in results if status == 200]
        self.assertEqual({body["operation_id"] for body in successes}, {task["id"]})
        events = self._audit_events_for(task["id"])
        self.assertGreaterEqual(len(events), 1)
        self.assertIn("EXECUTED", {event["result"] for event in events})

    # ---------- PAPER-PC-1A-T4a: delegated Runtime gate ----------

    def _delegated_bundle(self, context: dict[str, Any]) -> dict[str, Any]:
        bundle = json.loads(json.dumps(context["request"]))
        inputs = bundle["r_auth_public_inputs"]
        self.assertEqual(
            inputs["parent_agent_commit"],
            terminal_exec_agent_commit(PARENT_SUBJECT)[::-1].hex(),
        )
        self.assertEqual(
            inputs["terminal_exec_agent_commit"],
            terminal_exec_agent_commit(SUBJECT_ID)[::-1].hex(),
        )
        return bundle

    def _assert_delegated_denied(
        self, context: dict[str, Any], bundle: dict[str, Any], code: str
    ) -> None:
        status, body = self._authorize(context["task"]["id"], bundle)
        self.assertEqual(status, 403, body)
        self.assertEqual(body["error"]["code"], "EXECUTION_DENIED")
        assert self.counting_cli is not None
        self.assertEqual(self.counting_cli.calls, 0)
        self.assertEqual(self._budget_used(), 0)
        self.assertEqual(self.dispatch_calls, [])
        audit = self._audit_for(context["task"]["id"])
        self.assertEqual(audit["result"], "DENIED")
        self.assertIn(code, audit["details"]["reason"])

    def test_delegated_valid_executes_with_real_proof_cli(self) -> None:
        context = self._bootstrap(delegation_variant="valid")
        status, body = self._authorize(
            context["task"]["id"], self._delegated_bundle(context)
        )
        self.assertEqual(status, 200, body)
        self.assertEqual(body["status"], "EXECUTED")
        assert self.counting_cli is not None
        self.assertEqual(self.counting_cli.calls, 1)
        self.assertEqual(self.counting_cli.outcomes, ["VALID"])
        self.assertEqual(self._budget_used(), 1)
        self.assertEqual(self.dispatch_calls, ["invoice_review"])

    def test_delegated_pi7_mismatch_rejected_before_real_cli(self) -> None:
        context = self._bootstrap(delegation_variant="valid")
        bundle = self._delegated_bundle(context)
        bundle["r_auth_public_inputs"]["parent_agent_commit"] = (
            terminal_exec_agent_commit("attacker-parent")[::-1].hex()
        )
        self._assert_delegated_denied(context, bundle, "PI7_MISMATCH")

    def test_delegated_pi16_mismatch_rejected_before_real_cli(self) -> None:
        context = self._bootstrap(delegation_variant="valid")
        bundle = self._delegated_bundle(context)
        bundle["r_auth_public_inputs"]["terminal_exec_agent_commit"] = (
            terminal_exec_agent_commit("attacker-child")[::-1].hex()
        )
        self._assert_delegated_denied(context, bundle, "PI16_MISMATCH")

    def test_delegated_pi16_from_agent_id_is_rejected(self) -> None:
        context = self._bootstrap(delegation_variant="valid")
        bundle = self._delegated_bundle(context)
        bundle["r_auth_public_inputs"]["terminal_exec_agent_commit"] = (
            terminal_exec_agent_commit(context["agent_id"])[::-1].hex()
        )
        self._assert_delegated_denied(context, bundle, "PI16_MISMATCH")

    def test_delegated_pi2_mismatch_is_rejected_before_real_cli(self) -> None:
        context = self._bootstrap(
            delegation_variant="valid", pi2_override="05" + "00" * 31
        )
        self._assert_delegated_denied(
            context, self._delegated_bundle(context), "PI2_MISMATCH"
        )

    def test_delegated_key_revoked_is_rejected_before_real_cli(self) -> None:
        context = self._bootstrap(delegation_variant="key_revoked")
        self._assert_delegated_denied(
            context, self._delegated_bundle(context), "PARENT_KEY_REVOKED"
        )

    def test_delegated_key_expired_is_rejected_before_real_cli(self) -> None:
        context = self._bootstrap(delegation_variant="key_expired")
        self._assert_delegated_denied(
            context, self._delegated_bundle(context), "PARENT_KEY_EXPIRED"
        )

    def test_delegated_key_not_yet_valid_at_issuance_is_rejected(self) -> None:
        context = self._bootstrap(delegation_variant="key_not_yet_valid")
        self._assert_delegated_denied(
            context, self._delegated_bundle(context), "PARENT_KEY_NOT_YET_VALID"
        )

    def test_delegated_stale_registry_is_rejected_before_real_cli(self) -> None:
        context = self._bootstrap(delegation_variant="registry_stale")
        self._assert_delegated_denied(
            context, self._delegated_bundle(context), "REGISTRY_STALE"
        )

    def test_delegated_tampered_registry_signature_is_rejected(self) -> None:
        context = self._bootstrap(delegation_variant="bad_registry_signature")
        self._assert_delegated_denied(
            context, self._delegated_bundle(context), "REGISTRY_SIGNATURE_INVALID"
        )

    # ---------- PAPER-S1.5: PC-1A T5 real HTTP attack supplement ----------

    def test_pc1_forged_parent_signature_is_rejected_before_cli(self) -> None:
        context = self._bootstrap(delegation_variant="bad_parent_signature")
        self._assert_delegated_denied(
            context, self._delegated_bundle(context), "PARENT_SIGNATURE_INVALID"
        )

    def test_pc2_child_agent_substitution_is_rejected_before_cli(self) -> None:
        context = self._bootstrap(delegation_variant="child_agent_mismatch")
        self._assert_delegated_denied(
            context, self._delegated_bundle(context), "CHILD_MISMATCH"
        )

    def test_pc3_parent_commitment_substitution_is_rejected_before_cli(self) -> None:
        context = self._bootstrap(delegation_variant="parent_commitment_mismatch")
        self._assert_delegated_denied(
            context, self._delegated_bundle(context), "PARENT_COMMITMENT_MISMATCH"
        )

    def test_pc4_scope_expansion_is_rejected_before_cli(self) -> None:
        context = self._bootstrap(delegation_variant="scope_violation")
        self._assert_delegated_denied(
            context, self._delegated_bundle(context), "SCOPE_VIOLATION"
        )

    def test_pc5_cost_cap_exceeded_is_rejected_before_cli(self) -> None:
        context = self._bootstrap(
            delegation_variant="cost_exceeded", requested_cost=2
        )
        self._assert_delegated_denied(
            context, self._delegated_bundle(context), "COST_EXCEEDED"
        )

    def test_pc6_expired_delegation_is_rejected_before_cli(self) -> None:
        context = self._bootstrap(delegation_variant="credential_expired")
        self._assert_delegated_denied(
            context, self._delegated_bundle(context), "CREDENTIAL_EXPIRED"
        )

    def test_pc7_revoked_delegation_serial_is_rejected_before_cli(self) -> None:
        context = self._bootstrap(delegation_variant="serial_revoked")
        self._assert_delegated_denied(
            context, self._delegated_bundle(context), "DELEGATION_REVOKED"
        )

    def test_pc13_delegation_not_yet_valid_is_rejected_before_cli(self) -> None:
        context = self._bootstrap(delegation_variant="credential_not_yet_valid")
        self._assert_delegated_denied(
            context, self._delegated_bundle(context), "CREDENTIAL_NOT_YET_VALID"
        )

    def test_pc14_role_required_is_rejected_before_cli(self) -> None:
        context = self._bootstrap(delegation_variant="role_required")
        self._assert_delegated_denied(
            context, self._delegated_bundle(context), "ROLE_REQUIRED"
        )

    def test_pc28_agent_subject_substitution_is_rejected_before_cli(self) -> None:
        context = self._bootstrap(delegation_variant="child_subject_mismatch")
        self._assert_delegated_denied(
            context, self._delegated_bundle(context), "AGENT_SUBJECT_MISMATCH"
        )

    def test_pc30_alternate_parent_identity_is_rejected_at_gate(self) -> None:
        # The alternate Parent is validly registered and signed, so preflight
        # succeeds; the Runtime Gate must reject the real proof whose PI7 is
        # bound to the original Parent commitment.
        context = self._bootstrap(delegation_variant="alternate_parent")
        self._assert_delegated_denied(
            context, self._delegated_bundle(context), "PI7_MISMATCH"
        )


if __name__ == "__main__":
    unittest.main()
