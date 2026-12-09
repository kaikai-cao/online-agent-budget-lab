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

    def verify(self, payload, request_id):
        self.calls += 1
        result = self._runner.verify(payload, request_id)
        self.outcomes.append(getattr(result, "outcome", None))
        return result


@unittest.skipUnless(
    os.environ.get(ENABLE_ENV) == "1",
    f"set {ENABLE_ENV}=1 to run the real HTTP end-to-end acceptance",
)
class RealHttpEndToEndTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.fixture_root = Path(tempfile.mkdtemp(prefix="p2-5-1-m12b-fixture-"))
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
    ) -> tuple[int, Any]:
        headers = {"Authorization": f"Bearer {TOKEN}"}
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
            headers["Idempotency-Key"] = str(uuid.uuid4())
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

    def _bootstrap(self) -> dict[str, Any]:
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

        gateway = WebGateway(
            GatewayConfig(
                token=TOKEN,
                actor_id="actor-m12b",
                db_path=self.scenario / "gateway.sqlite3",
                app_dir=ROOT / "web" / "app",
                runtime_service=None,
            )
        )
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

        profile = RuntimeProfile.from_dict(
            {
                "agent_id": agent_id,
                "subject_id": SUBJECT_ID,
                "executor_id": "executor-m12-http",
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
            profiles={agent_id: profile}, verifier=self.counting_cli
        )
        original_dispatch = service.registry.dispatch
        self.dispatch_calls = []

        def counting_dispatch(name: str, arguments) -> Any:
            self.dispatch_calls.append(name)
            return original_dispatch(name, arguments)

        service.registry.dispatch = counting_dispatch
        gateway.runtime_service = service

        digest = arguments_digest(ARGUMENTS)
        status, task = self._request(
            "POST",
            "/tasks",
            {
                "parent_task_id": None,
                "op": "invoice_review",
                "target": "invoice",
                "resource": RESOURCE_ID,
                "requested_cost": REQUESTED_COST,
                "arguments_digest": digest[7:] if digest.startswith("sha256:") else digest,
                "assigned_agent_id": agent_id,
            },
        )
        self.assertEqual(status, 201, task)
        return {"request": request_bundle, "task": task, "agent_id": agent_id}

    def _authorize(self, task_id: str, bundle: dict[str, Any]) -> tuple[int, Any]:
        return self._request(
            "POST",
            f"/tasks/{task_id}/authorize",
            {"arguments": ARGUMENTS, "proof_bundle": bundle},
            timeout=120,
        )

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


if __name__ == "__main__":
    unittest.main()
