#!/usr/bin/env python3
"""WEB-1C: 真实独立进程部署冒烟测试。

本测试不构造进程内 Gateway/Runtime，而是启动两个真实独立 Python 服务：

    run_coordinator.py  （独立 Coordinator HTTP 进程）
    run_web.py          （独立 Web Gateway 进程）

Rust Proof CLI 由 ``run_web.py`` 通过既有 ``ProofCliRunner`` 以独立子进程拉起。
测试覆盖完整链路：

    Web HTTP -> Runtime Profile -> Runtime Proof Gate -> 官方 Rust CLI
             -> Coordinator 预算准入 -> TrustedToolExecutor -> HTTP 结果 + Audit

正向：合法三证明被 CLI 验证为 ``VALID``，预算 +1，工具返回 ``APPROVED``。
反向：只篡改 ``o2_public_inputs.approval_tag``（非 Gate 终端绑定字段），
Gate 放行后由官方 CLI 返回 ``PROOF_INVALID``，预算不变且不派发。

本测试为 Opt-in：

    $env:P2_5_1_RUN_WEB_DEPLOYMENT_SMOKE = "1"
    python -m unittest tests.test_run_web_deployment_smoke -v

未设置该变量时明确 skip，绝不伪装执行。
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from copy import deepcopy
from http.client import HTTPConnection
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
for entry in (ROOT, ROOT / "src"):
    if str(entry) not in sys.path:
        sys.path.insert(0, str(entry))

from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # noqa: E402
    Ed25519PrivateKey,
)

from online_budget.canonical import (  # noqa: E402
    b64encode,
    private_key_bytes,
    public_key_bytes,
)
from online_budget.executor import LocalToolRegistry  # noqa: E402
from online_budget.grants import (  # noqa: E402
    ToolPermission,
    issue_online_lease_grant,
)
from online_budget.tool_binding import arguments_digest  # noqa: E402

ENABLE_ENV = "P2_5_1_RUN_WEB_DEPLOYMENT_SMOKE"
MANIFEST = ROOT / "experiments" / "p2_5_1_web_proof_adapter" / "Cargo.toml"
BIN_NAME = "p2-5-1-proof-verify-cli"
EXPORT_TEST = "export_runtime_aligned_fixture"

# 与 runtime_aligned_fixture_export.rs / common_config 一致的受信常量。
TRUSTED_ROOT_ID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
TRUSTED_VK_SET_ID = "vk-main-rauth17-v1"
SUBJECT_ID = "agent-m12-runtime"
RESOURCE_ID = "resource-m12-runtime"
ARGUMENTS = {"invoice_id": "INV-M12"}
REQUESTED_COST = 1

SCOPE_ID = "scope-web-1c"
GATEWAY_ID = "gateway-web-1c"
COORDINATOR_ID = "coordinator-web-1c"
COORDINATOR_KEY_ID = "coordinator-key-web-1c"
GLOBAL_BUDGET_ID = "budget-web-1c"
ISSUER_ID = "issuer-web-1c"
GRANT_ID = "grant-web-1c"
LEASE_ID = "lease-web-1c"
EXECUTOR_ID = "executor-web-1c"
OWNER_ID = "owner-web-1c"


def _free_port() -> int:
    """向内核申请一个临时空闲端口；关闭后立即使用存在短暂竞争窗口。"""

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def _run_cargo(label: str, args: list[str], env: dict[str, str]) -> str:
    proc = subprocess.run(
        ["cargo", *args],
        cwd=str(ROOT),
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=3600,
        shell=False,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"{label} failed with exit {proc.returncode}\n"
            f"--- stdout ---\n{proc.stdout[-4000:]}\n"
            f"--- stderr ---\n{proc.stderr[-4000:]}"
        )
    return proc.stdout


@unittest.skipUnless(
    os.environ.get(ENABLE_ENV) == "1",
    f"set {ENABLE_ENV}=1 to run the real two-process deployment smoke",
)
class IndependentProcessDeploymentTests(unittest.TestCase):
    # ---------- class-level fixture: one CLI build + one proof export ----------

    @classmethod
    def setUpClass(cls) -> None:
        cls.work_root = Path(tempfile.mkdtemp(prefix="web-1c-deploy-"))
        cls.addClassCleanup(shutil.rmtree, str(cls.work_root), True)

        override = os.environ.get("CARGO_TARGET_DIR", "").strip()
        if override:
            cls.cargo_target = Path(override)
            cls.cargo_target.mkdir(parents=True, exist_ok=True)
        else:
            cls.cargo_target = cls.work_root / "cargo-target"
            cls.cargo_target.mkdir()
        cls.cargo_env = {
            key: value
            for key, value in os.environ.items()
            if not key.startswith("P2_5_1_")
        }
        cls.cargo_env["CARGO_TARGET_DIR"] = str(cls.cargo_target)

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
            cls.cargo_env,
        )
        cls.target_dir = Path(json.loads(metadata)["target_directory"])

        _run_cargo(
            "official-proof-cli-build",
            ["build", "--manifest-path", str(MANIFEST), "--bin", BIN_NAME],
            cls.cargo_env,
        )
        suffix = ".exe" if os.name == "nt" else ""
        cls.cli_executable = cls.target_dir / "debug" / f"{BIN_NAME}{suffix}"
        if not cls.cli_executable.is_file():
            raise AssertionError(f"CLI binary not found: {cls.cli_executable}")

        cls.fixture_root = cls.work_root / "fixture"
        cls.fixture_root.mkdir()
        export_env = dict(cls.cargo_env)
        export_env["P2_5_1_RUNTIME_FIXTURE_DIR"] = str(cls.fixture_root)
        _run_cargo(
            "runtime-aligned-fixture-export",
            [
                "test",
                "--manifest-path",
                str(MANIFEST),
                "--test",
                "runtime_aligned_fixture_export",
                "--",
                "--ignored",
                "--exact",
                EXPORT_TEST,
            ],
            export_env,
        )

        for relative in (
            "request.json",
            "runtime_bindings.json",
            "signer_public_key_hex.txt",
            "config/manifest.json",
            "config/vk/o2.bin",
            "config/vk/r_auth.bin",
            "config/vk/b318.bin",
        ):
            path = cls.fixture_root / relative
            if not path.is_file():
                raise AssertionError(f"fixture file missing: {path}")

        cls.bindings = json.loads(
            (cls.fixture_root / "runtime_bindings.json").read_text(encoding="utf-8")
        )
        cls.request_bundle = json.loads(
            (cls.fixture_root / "request.json").read_text(encoding="utf-8")
        )
        cls.signer_hex = (
            cls.fixture_root / "signer_public_key_hex.txt"
        ).read_text(encoding="ascii").strip()

        # Fixture 与 Runtime 常量必须一致，否则后续正向执行没有意义。
        expected = {
            "resource_edge_root_id": TRUSTED_ROOT_ID,
            "vk_set_id": TRUSTED_VK_SET_ID,
            "subject_id": SUBJECT_ID,
            "resource_id": RESOURCE_ID,
            "requested_cost": REQUESTED_COST,
        }
        for key, value in expected.items():
            if cls.bindings.get(key) != value:
                raise AssertionError(
                    f"fixture binding {key} is {cls.bindings.get(key)!r}, expected {value!r}"
                )
        if cls.bindings.get("arguments") != ARGUMENTS:
            raise AssertionError("fixture arguments do not match INV-M12")
        if cls.request_bundle.get("vk_set_id") != TRUSTED_VK_SET_ID:
            raise AssertionError("request bundle vk_set_id is not the pinned VK set")
        if cls.request_bundle.get("resource_edge_root_id") != TRUSTED_ROOT_ID:
            raise AssertionError("request bundle root id is not the trusted root")
        if len(cls.signer_hex) != 64 or any(
            ch not in "0123456789abcdef" for ch in cls.signer_hex
        ):
            raise AssertionError("signer public key must be 64 lowercase hex characters")

    # ---------- per-test scenario ----------

    def setUp(self) -> None:
        self.scenario = Path(tempfile.mkdtemp(prefix="web-1c-scenario-"))
        self.addCleanup(shutil.rmtree, str(self.scenario), True)
        self.log_dir = self.scenario / "logs"
        self.log_dir.mkdir()
        self.processes: list[tuple[str, subprocess.Popen]] = []
        self.handles: list[Any] = []
        self.addCleanup(self._cleanup_processes)

    # ---------- process / HTTP helpers ----------

    def _service_env(self, **extra: str) -> dict[str, str]:
        env = {
            key: value
            for key, value in os.environ.items()
            if not key.startswith("WEB_") and not key.startswith("P2_5_1_")
        }
        env["PYTHONPATH"] = os.pathsep.join([str(ROOT / "src"), str(ROOT)])
        env.update(extra)
        return env

    def _spawn(
        self, name: str, argv: list[str], env: dict[str, str]
    ) -> subprocess.Popen:
        stdout = open(self.log_dir / f"{name}.out.log", "ab")
        stderr = open(self.log_dir / f"{name}.err.log", "ab")
        self.handles.extend([stdout, stderr])
        process = subprocess.Popen(
            argv,
            cwd=str(ROOT),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=stdout,
            stderr=stderr,
            shell=False,
        )
        self.processes.append((name, process))
        return process

    def _tail(self, name: str) -> str:
        chunks: list[str] = []
        for suffix in ("out", "err"):
            path = self.log_dir / f"{name}.{suffix}.log"
            try:
                chunks.append(path.read_text(encoding="utf-8", errors="replace")[-4000:])
            except OSError:
                pass
        return "\n".join(chunks)

    def _http(
        self,
        port: int,
        method: str,
        path: str,
        *,
        body: dict[str, Any] | None = None,
        token: str | None = None,
        timeout: float = 60,
        idempotency_key: str | None = None,
    ) -> tuple[int, Any]:
        headers: dict[str, str] = {}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
            if method == "POST":
                headers["Idempotency-Key"] = idempotency_key or str(uuid.uuid4())
        connection = HTTPConnection("127.0.0.1", port, timeout=timeout)
        try:
            connection.request(method, path, body=data, headers=headers)
            response = connection.getresponse()
            raw = response.read()
            status = response.status
        finally:
            connection.close()
        return status, json.loads(raw.decode("utf-8"))

    def _wait_health(
        self, name: str, process: subprocess.Popen, port: int, timeout: float = 90
    ) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        last_error = ""
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise AssertionError(
                    f"{name} exited with {process.returncode} before /health\n{self._tail(name)}"
                )
            try:
                status, body = self._http(port, "GET", "/health", timeout=3)
                if status == 200 and isinstance(body, dict) and body.get("ok"):
                    return body
                last_error = f"status={status} body={body!r}"
            except Exception as exc:  # 端口尚未监听
                last_error = repr(exc)
            time.sleep(0.1)
        raise AssertionError(
            f"{name} did not become healthy within {timeout}s: {last_error}\n{self._tail(name)}"
        )

    def _stop(self, name: str, process: subprocess.Popen, timeout: float = 15) -> None:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=timeout)
        self.assertIsNotNone(
            process.poll(), f"{name} did not exit after terminate/kill"
        )

    def _cleanup_processes(self) -> None:
        for name, process in reversed(self.processes):
            try:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=10)
            except Exception:
                pass
        for handle in self.handles:
            try:
                handle.close()
            except Exception:
                pass

    def _assert_port_free(self, port: int, timeout: float = 15) -> None:
        deadline = time.monotonic() + timeout
        while True:
            probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                probe.bind(("127.0.0.1", port))
                return
            except OSError:
                if time.monotonic() >= deadline:
                    raise AssertionError(f"port {port} was not released")
                time.sleep(0.1)
            finally:
                probe.close()

    def _budget_used(self) -> int:
        with sqlite3.connect(str(self.scenario / "coordinator.sqlite3")) as connection:
            row = connection.execute(
                "SELECT global_used_count FROM budget_meta"
            ).fetchone()
        return int(row[0])

    # ---------- deployment stages ----------

    def _bootstrap_agent(self, token: str, db_path: Path) -> str:
        """第一次启动无 Runtime 的 Web，创建真实 Agent 后停止进程。"""

        port = _free_port()
        process = self._spawn(
            "bootstrap-web",
            [
                sys.executable,
                str(ROOT / "run_web.py"),
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
            ],
            self._service_env(
                WEB_GATEWAY_TOKEN=token,
                WEB_DB_PATH=str(db_path),
                WEB_GATEWAY_ACTOR_ID="web-1c-bootstrap",
            ),
        )
        health = self._wait_health("bootstrap-web", process, port)
        self.assertEqual(health.get("service"), "web-gateway")

        status, agent = self._http(
            port,
            "POST",
            "/agents",
            body={
                "name": SUBJECT_ID,
                "owner_id": "11111111-1111-4111-8111-111111111111",
                "public_key_ref": "pk-web-1c-runtime-test",
            },
            token=token,
        )
        self.assertEqual(status, 201, agent)
        agent_id = agent["id"]

        self._stop("bootstrap-web", process)
        self._assert_port_free(port)
        return agent_id

    def _start_coordinator(self) -> dict[str, Any]:
        issuer = Ed25519PrivateKey.generate()
        coordinator_key = Ed25519PrivateKey.generate()
        gateway_key = Ed25519PrivateKey.generate()
        executor_key = Ed25519PrivateKey.generate()

        port = _free_port()
        config = {
            "coordinator_id": COORDINATOR_ID,
            "global_budget_id": GLOBAL_BUDGET_ID,
            "global_quota_limit": 20,
            "coordinator_key_id": COORDINATOR_KEY_ID,
            "issuer_public_key_b64": b64encode(public_key_bytes(issuer.public_key())),
            "coordinator_private_key_b64": b64encode(
                private_key_bytes(coordinator_key)
            ),
            "database_path": str(self.scenario / "coordinator.sqlite3"),
            "gateways": [
                {
                    "gateway_id": GATEWAY_ID,
                    "public_key_b64": b64encode(
                        public_key_bytes(gateway_key.public_key())
                    ),
                }
            ],
            "allocation_authority": {
                "version": 1,
                "resource_owners": [OWNER_ID],
                "resource_roots": [
                    {
                        "resource_root_id": TRUSTED_ROOT_ID,
                        "resource_owner_id": OWNER_ID,
                    }
                ],
                "scopes": [
                    {
                        "scope_id": SCOPE_ID,
                        "resource_root_id": TRUSTED_ROOT_ID,
                        "capacity": 10,
                    }
                ],
            },
        }
        config_path = self.scenario / "coordinator-config.json"
        config_path.write_text(json.dumps(config), encoding="utf-8")

        process = self._spawn(
            "coordinator",
            [
                sys.executable,
                str(ROOT / "run_coordinator.py"),
                "--config",
                str(config_path),
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
            ],
            self._service_env(),
        )
        health = self._wait_health("coordinator", process, port)
        self.assertEqual(health.get("coordinator_id"), COORDINATOR_ID, health)
        self.assertEqual(health.get("global_budget_id"), GLOBAL_BUDGET_ID, health)
        self.assertTrue(health.get("health"), health)

        return {
            "process": process,
            "port": port,
            "issuer": issuer,
            "coordinator_key": coordinator_key,
            "gateway_key": gateway_key,
            "executor_key": executor_key,
            "base_url": f"http://127.0.0.1:{port}",
        }

    def _write_profiles(
        self, agent_id: str, coordinator: dict[str, Any], state_dir: Path
    ) -> Path:
        now = int(time.time())
        issued_at = now - 60
        expires_at = now + 3600
        context_digest = "sha256:" + hashlib.sha256(
            b"web-1c-deployment-context"
        ).hexdigest()
        lease = issue_online_lease_grant(
            coordinator["issuer"],
            issuer_id=ISSUER_ID,
            grant_id=GRANT_ID,
            lease_id=LEASE_ID,
            nonce="nonce-web-1c",
            global_budget_id=GLOBAL_BUDGET_ID,
            quota_limit=5,
            issued_at=issued_at,
            expires_at=expires_at,
            coordinator_audience=COORDINATOR_ID,
            allowed_gateway_ids=(GATEWAY_ID,),
            subject_id=SUBJECT_ID,
            context_digest=context_digest,
            allowed_tools=(
                ToolPermission(
                    "invoice_review", LocalToolRegistry().schema_hash("invoice_review")
                ),
            ),
        )
        profile = {
            "agent_id": agent_id,
            "subject_id": SUBJECT_ID,
            "executor_id": EXECUTOR_ID,
            "root_id": TRUSTED_ROOT_ID,
            "scope_id": SCOPE_ID,
            "resource_id": RESOURCE_ID,
            "vk_set_id": TRUSTED_VK_SET_ID,
            "requested_cost": REQUESTED_COST,
            "allowed_tools": ["invoice_review"],
            "coordinator_url": coordinator["base_url"],
            "coordinator_id": COORDINATOR_ID,
            "coordinator_key_id": COORDINATOR_KEY_ID,
            "global_budget_id": GLOBAL_BUDGET_ID,
            "gateway_id": GATEWAY_ID,
            "gateway_private_key_hex": private_key_bytes(
                coordinator["gateway_key"]
            ).hex(),
            "coordinator_public_key_hex": public_key_bytes(
                coordinator["coordinator_key"].public_key()
            ).hex(),
            "issuer_public_key_hex": public_key_bytes(
                coordinator["issuer"].public_key()
            ).hex(),
            "issuer_private_key_hex": private_key_bytes(
                coordinator["issuer"]
            ).hex(),
            "executor_private_key_hex": private_key_bytes(
                coordinator["executor_key"]
            ).hex(),
            "lease_grant": lease.as_dict(),
            "execution_grant": {
                "issuer_id": ISSUER_ID,
                "grant_id": GRANT_ID,
                "context_digest": context_digest,
                "issued_at": issued_at,
                "expires_at": expires_at,
                "quota_limit": 5,
                "nonce": "nonce-web-1c",
                "parent_authorization_digest": hashlib.sha256(
                    b"web-1c-test-parent-authorization"
                ).hexdigest(),
                "parent_authorization_nonce": "parent-nonce-web-1c",
            },
            "database_dir": str(self.scenario / "runtime"),
        }
        path = self.scenario / "runtime-profiles.json"
        path.write_text(json.dumps([profile]), encoding="utf-8")
        return path

    def _start_web(
        self, token: str, db_path: Path, profiles_path: Path, state_dir: Path
    ) -> tuple[subprocess.Popen, int]:
        port = _free_port()
        process = self._spawn(
            "web",
            [
                sys.executable,
                str(ROOT / "run_web.py"),
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
            ],
            self._service_env(
                WEB_GATEWAY_TOKEN=token,
                WEB_DB_PATH=str(db_path),
                WEB_GATEWAY_ACTOR_ID="web-1c-runtime",
                WEB_RUNTIME_PROFILES=str(profiles_path),
                WEB_PROOF_CLI_EXECUTABLE=str(self.cli_executable),
                WEB_PROOF_CLI_CONFIG_DIR=str(self.fixture_root / "config"),
                WEB_PROOF_CLI_STATE_DIR=str(state_dir),
                WEB_PROOF_CLI_SIGNER_PUBKEY_HEX=self.signer_hex,
            ),
        )
        health = self._wait_health("web", process, port)
        self.assertEqual(health.get("service"), "web-gateway")
        return process, port

    def _create_task(self, port: int, token: str, agent_id: str) -> dict[str, Any]:
        digest = arguments_digest(ARGUMENTS)
        if digest.startswith("sha256:"):
            digest = digest[7:]
        status, task = self._http(
            port,
            "POST",
            "/tasks",
            body={
                "parent_task_id": None,
                "op": "invoice_review",
                "target": "invoice",
                "resource": RESOURCE_ID,
                "requested_cost": REQUESTED_COST,
                "arguments_digest": digest,
                "assigned_agent_id": agent_id,
            },
            token=token,
            idempotency_key=str(uuid.uuid4()),
        )
        self.assertEqual(status, 201, task)
        self.assertEqual(task["assigned_agent_id"], agent_id)
        self.assertEqual(task["resource"], RESOURCE_ID)
        self.assertEqual(task["requested_cost"], REQUESTED_COST)
        self.assertEqual(task["arguments_digest"], digest)
        return task

    def _authorize(
        self, port: int, token: str, task_id: str, bundle: dict[str, Any]
    ) -> tuple[int, Any]:
        return self._http(
            port,
            "POST",
            f"/tasks/{task_id}/authorize",
            body={"arguments": ARGUMENTS, "proof_bundle": bundle},
            token=token,
            timeout=180,
            idempotency_key=str(uuid.uuid4()),
        )

    def _audit_for(self, port: int, token: str, task_id: str) -> dict[str, Any]:
        status, events = self._http(port, "GET", "/audit", token=token)
        self.assertEqual(status, 200, events)
        matches = [
            event
            for event in events
            if event.get("operation") == "AUTHORIZE_TASK"
            and event.get("entity_id") == task_id
        ]
        self.assertEqual(len(matches), 1, f"expected one AUTHORIZE_TASK audit, got {matches}")
        return matches[0]

    # ---------- the smoke ----------

    def test_two_process_deployment_executes_valid_and_rejects_tampered_proof(
        self,
    ) -> None:
        token = "web-1c-" + uuid.uuid4().hex
        db_path = self.scenario / "web.sqlite3"
        state_dir = self.scenario / "proof-state"
        state_dir.mkdir()

        # 1. 无 Runtime 的 Bootstrap Web：创建真实 Agent，随后退出。
        agent_id = self._bootstrap_agent(token, db_path)

        # 2. 独立 Coordinator 进程。
        coordinator = self._start_coordinator()
        coordinator_process = coordinator["process"]

        # 3. 由测试签发真实 Lease / Execution Grant Template，并写入 JSON Profile。
        profiles_path = self._write_profiles(agent_id, coordinator, state_dir)

        # 4. 第二个独立 Web 进程：通过 JSON 文件加载 Profile 与 Proof CLI 配置。
        web_process, web_port = self._start_web(token, db_path, profiles_path, state_dir)

        # 两个服务必须是不同的真实进程，且都保持存活。
        self.assertNotEqual(web_process.pid, coordinator_process.pid)
        self.assertIsNone(web_process.poll())
        self.assertIsNone(coordinator_process.poll())

        # 5. Agent 记录跨进程重启持久化。
        status, agents = self._http(web_port, "GET", "/agents", token=token)
        self.assertEqual(status, 200, agents)
        self.assertIn(agent_id, {agent["id"] for agent in agents})

        # 6. 正向：合法三证明。
        positive_task = self._create_task(web_port, token, agent_id)
        status, body = self._authorize(
            web_port, token, positive_task["id"], self.request_bundle
        )
        self.assertEqual(status, 200, body)
        self.assertTrue(body["ok"], body)
        self.assertEqual(body["status"], "EXECUTED")
        self.assertEqual(body["operation_id"], positive_task["id"])
        self.assertEqual(body["agent_id"], agent_id)
        self.assertEqual(body["root_id"], TRUSTED_ROOT_ID)
        self.assertEqual(body["tool_name"], "invoice_review")
        self.assertEqual(
            body["result"]["payload"]["operation_id"], positive_task["id"]
        )
        self.assertEqual(
            body["result"]["payload"]["result"]["decision"], "APPROVED", body["result"]
        )
        self.assertTrue(body["result"]["signature_b64"])

        # Coordinator 预算真实 +1。
        self.assertEqual(self._budget_used(), 1)

        positive_audit = self._audit_for(web_port, token, positive_task["id"])
        self.assertEqual(positive_audit["result"], "EXECUTED")
        self.assertEqual(positive_audit["details"]["agent_id"], agent_id)
        self.assertEqual(positive_audit["details"]["root_id"], TRUSTED_ROOT_ID)
        self.assertEqual(positive_audit["details"]["tool_name"], "invoice_review")
        self.assertEqual(positive_audit["details"]["gate_decision"], "ALLOW")

        # 官方 CLI 的 Anchor Store 只能由真实 CLI 执行创建。
        self.assertTrue((state_dir / "anchor.sqlite3").is_file())

        serialized = json.dumps(positive_audit, sort_keys=True)
        for field in ("o2_proof", "r_auth_proof", "b318_proof", "proof_bundle"):
            self.assertNotIn(field, serialized)
        self.assertNotIn(self.request_bundle["o2_proof"], serialized)
        self.assertNotIn(self.request_bundle["r_auth_proof"], serialized)
        self.assertNotIn(self.request_bundle["b318_proof"], serialized)

        # 7. 反向：只篡改非 Gate 绑定字段，证明必须由官方 CLI 完成密码学拒绝。
        negative_task = self._create_task(web_port, token, agent_id)
        tampered = deepcopy(self.request_bundle)
        tampered["o2_public_inputs"]["approval_tag"] = "01" + "00" * 31

        status, denied = self._authorize(web_port, token, negative_task["id"], tampered)
        self.assertEqual(status, 403, denied)
        self.assertFalse(denied["ok"])
        self.assertEqual(denied["error"]["code"], "EXECUTION_DENIED")

        # 预算不变、未派发、审计 DENIED 且原因为 CLI 的 PROOF_INVALID。
        self.assertEqual(self._budget_used(), 1)
        negative_audit = self._audit_for(web_port, token, negative_task["id"])
        self.assertEqual(negative_audit["result"], "DENIED")
        self.assertIn("PROOF_INVALID", negative_audit["details"]["reason"])

        status, stored = self._http(
            web_port, "GET", f"/tasks/{negative_task['id']}", token=token
        )
        self.assertEqual(status, 200, stored)
        self.assertNotEqual(stored["status"], "EXECUTED")

        # 两端服务在正反路径之后都仍然存活。
        self.assertIsNone(web_process.poll())
        self.assertIsNone(coordinator_process.poll())

        evidence = {
            "bootstrap": "created agent then exited",
            "coordinator_pid": coordinator_process.pid,
            "coordinator_port": coordinator["port"],
            "web_pid": web_process.pid,
            "web_port": web_port,
            "budget_used": self._budget_used(),
            "positive_status": "EXECUTED",
            "negative_error": "EXECUTION_DENIED",
            "negative_cli_outcome": "PROOF_INVALID",
        }
        print(f"WEB-1C SMOKE EVIDENCE: {json.dumps(evidence, sort_keys=True)}")

        # 8. 生命周期：先 terminate，再有界等待；端口必须释放。
        self._stop("web", web_process)
        self._stop("coordinator", coordinator_process)
        self._assert_port_free(web_port)
        self._assert_port_free(coordinator["port"])


if __name__ == "__main__":
    unittest.main()
