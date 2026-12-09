#!/usr/bin/env python3
"""WEB-1C: run_web.py 与官方 Proof CLI Loader 的启动配置边界测试。

本文件只验证配置解析与进程启动失败路径，不生成 Groth16 证明，不构建
Cargo Binary，也不启动任何真实 Proof CLI。它覆盖：

1. ``web.proof_service.load_proof_runner_from_env`` 的 12 类环境变量组合；
2. ``run_web.py`` 在配置非法时的子进程退出码与错误信息。

用法::

    $env:PYTHONPATH = "$Repo\\src;$Repo"
    python -m unittest tests.test_run_web_startup_config -v
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for entry in (ROOT, ROOT / "src"):
    if str(entry) not in sys.path:
        sys.path.insert(0, str(entry))

from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # noqa: E402
    Ed25519PrivateKey,
)

from online_budget.canonical import (  # noqa: E402
    private_key_bytes,
    public_key_bytes,
)
from online_budget.executor import LocalToolRegistry  # noqa: E402
from online_budget.grants import (  # noqa: E402
    ToolPermission,
    issue_online_lease_grant,
)
from online_budget.parent_registry import (  # noqa: E402
    AgentRecord,
    AuthorityKeyPin,
    KeyRecord,
    ParentKeyRegistry,
    encode_registry_signed_bytes,
    encode_registry_wire,
)
from online_budget.runtime_commitments import terminal_exec_agent_commit  # noqa: E402
from web.proof_cli import ProofCliRunner  # noqa: E402
from web.proof_service import (  # noqa: E402
    ENV_PROOF_CLI_CONFIG_DIR,
    ENV_PROOF_CLI_EXECUTABLE,
    ENV_PROOF_CLI_SIGNER_PUBKEY_HEX,
    ENV_PROOF_CLI_STATE_DIR,
    load_proof_runner_from_env,
)
from web.runtime_execution import (  # noqa: E402
    ENV_RUNTIME_PROFILES,
    load_runtime_profiles,
)

SUBJECT_ID = "agent-m12-runtime"
RESOURCE_ID = "resource-m12-runtime"
TRUSTED_ROOT_ID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
TRUSTED_VK_SET_ID = "vk-main-rauth17-v1"

PROFILE_REJECT_MESSAGE = "WEB_RUNTIME_PROFILES requires the official proof CLI configuration"
PROFILE_INVALID_PREFIX = "Runtime Profile configuration is invalid"


def _clean_env(extra: dict[str, str]) -> dict[str, str]:
    """构造子进程环境：清空全部 WEB_*/P2_5_1_* 变量后写入显式配置。

    同时为 src 布局补齐 PYTHONPATH，避免子进程依赖父进程的临时设置。
    """

    env = {
        name: value
        for name, value in os.environ.items()
        if not name.startswith("WEB_") and not name.startswith("P2_5_1_")
    }
    env["PYTHONPATH"] = os.pathsep.join([str(ROOT / "src"), str(ROOT)])
    env.update(extra)
    return env


def _valid_profile_document(work_dir: Path) -> tuple[list[dict], dict[str, str]]:
    """在临时目录内动态构建一个合法的 22 字段 Runtime Profile。

    返回 (profile 列表, 敏感材料字典)。敏感材料只用于断言它们没有出现在
    子进程输出中，不会被写入仓库。
    """

    issuer = Ed25519PrivateKey.generate()
    coordinator_key = Ed25519PrivateKey.generate()
    gateway_key = Ed25519PrivateKey.generate()
    executor_key = Ed25519PrivateKey.generate()
    context_digest = "sha256:" + hashlib.sha256(b"web-1c-startup-context").hexdigest()
    lease = issue_online_lease_grant(
        issuer,
        issuer_id="issuer-web-1c",
        grant_id="grant-web-1c",
        lease_id="lease-web-1c",
        nonce="nonce-web-1c",
        global_budget_id="budget-web-1c",
        quota_limit=5,
        issued_at=0,
        expires_at=4_102_444_800,
        coordinator_audience="coordinator-web-1c",
        allowed_gateway_ids=("gateway-web-1c",),
        subject_id=SUBJECT_ID,
        context_digest=context_digest,
        allowed_tools=(
            ToolPermission(
                "invoice_review", LocalToolRegistry().schema_hash("invoice_review")
            ),
        ),
    )
    profile = {
        "agent_id": str(uuid.uuid4()),
        "subject_id": SUBJECT_ID,
        "executor_id": "executor-web-1c",
        "root_id": TRUSTED_ROOT_ID,
        "scope_id": "scope-web-1c",
        "resource_id": RESOURCE_ID,
        "vk_set_id": TRUSTED_VK_SET_ID,
        "requested_cost": 1,
        "allowed_tools": ["invoice_review"],
        "coordinator_url": "http://127.0.0.1:9",
        "coordinator_id": "coordinator-web-1c",
        "coordinator_key_id": "coordinator-key-web-1c",
        "global_budget_id": "budget-web-1c",
        "gateway_id": "gateway-web-1c",
        "gateway_private_key_hex": private_key_bytes(gateway_key).hex(),
        "coordinator_public_key_hex": public_key_bytes(
            coordinator_key.public_key()
        ).hex(),
        "issuer_public_key_hex": public_key_bytes(issuer.public_key()).hex(),
        "issuer_private_key_hex": private_key_bytes(issuer).hex(),
        "executor_private_key_hex": private_key_bytes(executor_key).hex(),
        "lease_grant": lease.as_dict(),
        "execution_grant": {
            "issuer_id": "issuer-web-1c",
            "grant_id": "grant-web-1c",
            "context_digest": context_digest,
            "issued_at": 0,
            "expires_at": 4_102_444_800,
            "quota_limit": 5,
            "nonce": "nonce-web-1c",
            "parent_authorization_digest": hashlib.sha256(
                b"web-1c-parent-authorization"
            ).hexdigest(),
            "parent_authorization_nonce": "parent-nonce-web-1c",
        },
        "database_dir": str(work_dir / "runtime-db"),
    }
    secrets = {
        "gateway": profile["gateway_private_key_hex"],
        "issuer": profile["issuer_private_key_hex"],
        "executor": profile["executor_private_key_hex"],
        "coordinator": private_key_bytes(coordinator_key).hex(),
    }
    return [profile], secrets


class ProofCliLoaderTests(unittest.TestCase):
    """load_proof_runner_from_env 的 12 类边界。"""

    def setUp(self) -> None:
        self.temp_root = Path(tempfile.mkdtemp(prefix="web-1c-loader-"))
        self.addCleanup(shutil.rmtree, str(self.temp_root), True)
        self.config_dir = self.temp_root / "config"
        self.state_dir = self.temp_root / "state"
        self.config_dir.mkdir()
        self.state_dir.mkdir()
        self.signer = "ab" * 32

    def _env(self, **overrides: str) -> dict[str, str]:
        env = {
            ENV_PROOF_CLI_EXECUTABLE: sys.executable,
            ENV_PROOF_CLI_CONFIG_DIR: str(self.config_dir),
            ENV_PROOF_CLI_STATE_DIR: str(self.state_dir),
            ENV_PROOF_CLI_SIGNER_PUBKEY_HEX: self.signer,
        }
        for key, value in overrides.items():
            env[key] = value
        return {key: value for key, value in env.items() if value != ""}

    def test_all_variables_missing_returns_none(self) -> None:
        self.assertIsNone(load_proof_runner_from_env({}, ROOT))

    def test_missing_executable_returns_none(self) -> None:
        env = self._env()
        env.pop(ENV_PROOF_CLI_EXECUTABLE)
        self.assertIsNone(load_proof_runner_from_env(env, ROOT))

    def test_missing_config_dir_returns_none(self) -> None:
        env = self._env()
        env.pop(ENV_PROOF_CLI_CONFIG_DIR)
        self.assertIsNone(load_proof_runner_from_env(env, ROOT))

    def test_missing_state_dir_returns_none(self) -> None:
        env = self._env()
        env.pop(ENV_PROOF_CLI_STATE_DIR)
        self.assertIsNone(load_proof_runner_from_env(env, ROOT))

    def test_missing_signer_returns_none(self) -> None:
        env = self._env()
        env.pop(ENV_PROOF_CLI_SIGNER_PUBKEY_HEX)
        self.assertIsNone(load_proof_runner_from_env(env, ROOT))

    def test_relative_executable_does_not_yield_a_runner(self) -> None:
        # Loader 把相对路径锚定到仓库根目录；任何无法在该位置解析的相对
        # 可执行文件都必须 fail-closed，而不是从当前工作目录启动进程。
        env = self._env(
            **{ENV_PROOF_CLI_EXECUTABLE: "web-1c-relative-executable.exe"}
        )
        self.assertIsNone(load_proof_runner_from_env(env, ROOT))

    def test_missing_executable_file_returns_none(self) -> None:
        env = self._env(
            **{ENV_PROOF_CLI_EXECUTABLE: str(self.temp_root / "missing.exe")}
        )
        self.assertIsNone(load_proof_runner_from_env(env, ROOT))

    def test_missing_config_directory_returns_none(self) -> None:
        env = self._env(
            **{ENV_PROOF_CLI_CONFIG_DIR: str(self.temp_root / "missing-config")}
        )
        self.assertIsNone(load_proof_runner_from_env(env, ROOT))

    def test_missing_state_directory_returns_none(self) -> None:
        env = self._env(
            **{ENV_PROOF_CLI_STATE_DIR: str(self.temp_root / "missing-state")}
        )
        self.assertIsNone(load_proof_runner_from_env(env, ROOT))

    def test_signer_wrong_length_returns_none(self) -> None:
        env = self._env(**{ENV_PROOF_CLI_SIGNER_PUBKEY_HEX: "ab" * 31})
        self.assertIsNone(load_proof_runner_from_env(env, ROOT))

    def test_signer_uppercase_hex_returns_none(self) -> None:
        env = self._env(**{ENV_PROOF_CLI_SIGNER_PUBKEY_HEX: "AB" * 32})
        self.assertIsNone(load_proof_runner_from_env(env, ROOT))

    def test_all_variables_valid_returns_runner(self) -> None:
        runner = load_proof_runner_from_env(self._env(), ROOT)
        self.assertIsInstance(runner, ProofCliRunner)
        assert runner is not None
        self.assertEqual(runner.config.executable, Path(sys.executable))
        self.assertEqual(runner.config.config_dir, self.config_dir)
        self.assertEqual(runner.config.state_dir, self.state_dir)
        self.assertEqual(runner.config.signer_public_key_hex, self.signer)
        # 构造 Loader 不得启动任何 CLI 进程，State Directory 必须保持为空。
        self.assertEqual(list(self.state_dir.iterdir()), [])


def _write_parent_delegation_trust(
    work_dir: Path, *, stale: bool = False, bad_signature: bool = False
) -> Path:
    """Write a signed Parent Key Registry and its deployment trust config."""

    now = int(time.time())
    authority = Ed25519PrivateKey.generate()
    parent_key = Ed25519PrivateKey.generate()
    agent_id = str(uuid.uuid4())
    subject = "startup-parent-agent"
    registry = ParentKeyRegistry(
        revision=1,
        authority_key_id="startup-registry-authority",
        issued_at=now - 400 if stale else now - 10,
        valid_until=now + 1_000,
        agents=(AgentRecord(agent_id, subject, terminal_exec_agent_commit(subject)),),
        keys=(
            KeyRecord(
                agent_id,
                "primary",
                public_key_bytes(parent_key.public_key()),
                now - 1_000,
                now + 100_000,
                None,
            ),
        ),
        revocations=(),
    )
    signer = Ed25519PrivateKey.generate() if bad_signature else authority
    registry_path = work_dir / "parent-registry.bin"
    registry_path.write_bytes(
        encode_registry_wire(
            registry, signer.sign(encode_registry_signed_bytes(registry))
        )
    )
    config_path = work_dir / "parent-delegation.json"
    config_path.write_text(
        json.dumps(
            {
                "registry_wire_path": registry_path.name,
                "state_dir": "parent-registry-state",
                "authority_key_pins": [
                    {
                        "key_id": "startup-registry-authority",
                        "public_key_hex": public_key_bytes(
                            authority.public_key()
                        ).hex(),
                        "not_after": None,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    return config_path


class RunWebStartupTests(unittest.TestCase):
    """run_web.py 独立子进程的启动失败路径。"""

    def setUp(self) -> None:
        self.temp_root = Path(tempfile.mkdtemp(prefix="web-1c-startup-"))
        self.addCleanup(shutil.rmtree, str(self.temp_root), True)
        self.token = "web-1c-token-" + uuid.uuid4().hex
        self.db_path = self.temp_root / "gateway.sqlite3"
        self.profiles_path = self.temp_root / "profiles.json"
        self.profiles, self.secrets = _valid_profile_document(self.temp_root)
        self.profiles_path.write_text(
            json.dumps(self.profiles), encoding="utf-8"
        )

    def _run_web(self, extra: dict[str, str]) -> subprocess.CompletedProcess:
        env = _clean_env(extra)
        return subprocess.run(
            [
                sys.executable,
                str(ROOT / "run_web.py"),
                "--host",
                "127.0.0.1",
                "--port",
                "0",
            ],
            cwd=str(ROOT),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=120,
            shell=False,
        )

    def _assert_no_secret_leak(self, result: subprocess.CompletedProcess) -> None:
        output = (result.stdout or "") + "\n" + (result.stderr or "")
        self.assertNotIn(self.token, output)
        for label, value in self.secrets.items():
            self.assertNotIn(value, output, f"{label} private key leaked into output")

    def test_missing_gateway_token_exits_two(self) -> None:
        result = self._run_web({})
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("WEB_GATEWAY_TOKEN", result.stderr)
        self.assertIn("required", result.stderr)
        self._assert_no_secret_leak(result)

    def test_missing_runtime_profile_file_exits_two(self) -> None:
        result = self._run_web(
            {
                "WEB_GATEWAY_TOKEN": self.token,
                "WEB_DB_PATH": str(self.db_path),
                ENV_RUNTIME_PROFILES: str(self.temp_root / "missing-profiles.json"),
            }
        )
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn(PROFILE_INVALID_PREFIX, result.stderr)
        self._assert_no_secret_leak(result)

    def test_invalid_runtime_profile_json_exits_two(self) -> None:
        broken = self.temp_root / "broken-profiles.json"
        broken.write_text("{not-json", encoding="utf-8")
        result = self._run_web(
            {
                "WEB_GATEWAY_TOKEN": self.token,
                "WEB_DB_PATH": str(self.db_path),
                ENV_RUNTIME_PROFILES: str(broken),
            }
        )
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn(PROFILE_INVALID_PREFIX, result.stderr)
        self._assert_no_secret_leak(result)

    def test_valid_profiles_without_proof_cli_exits_two(self) -> None:
        # 先证明本用例写入的 Profile 文件确实可通过 Loader 校验，避免因为
        # Profile 本身非法而误判为“缺少 Proof CLI 配置”。
        profiles = load_runtime_profiles(
            {ENV_RUNTIME_PROFILES: str(self.profiles_path)}, ROOT
        )
        self.assertEqual(len(profiles), 1)

        result = self._run_web(
            {
                "WEB_GATEWAY_TOKEN": self.token,
                "WEB_DB_PATH": str(self.db_path),
                ENV_RUNTIME_PROFILES: str(self.profiles_path),
            }
        )
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn(PROFILE_REJECT_MESSAGE, result.stderr)
        self._assert_no_secret_leak(result)

    def test_valid_parent_delegation_config_passes_startup_validation(self) -> None:
        config_path = _write_parent_delegation_trust(self.temp_root)
        result = self._run_web(
            {
                "WEB_GATEWAY_TOKEN": self.token,
                "WEB_DB_PATH": str(self.db_path),
                ENV_RUNTIME_PROFILES: str(self.profiles_path),
                "WEB_PARENT_DELEGATION_CONFIG": str(config_path),
            }
        )
        # The Registry was accepted; startup then fails on the missing Proof CLI
        # configuration rather than on the Parent Delegation trust configuration.
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn(PROFILE_REJECT_MESSAGE, result.stderr)
        self.assertNotIn("Parent delegation trust configuration", result.stderr)
        self._assert_no_secret_leak(result)

    def test_invalid_parent_delegation_json_exits_two(self) -> None:
        broken = self.temp_root / "broken-parent-delegation.json"
        broken.write_text("{not-json", encoding="utf-8")
        result = self._run_web(
            {
                "WEB_GATEWAY_TOKEN": self.token,
                "WEB_DB_PATH": str(self.db_path),
                "WEB_PARENT_DELEGATION_CONFIG": str(broken),
            }
        )
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn(
            "Parent delegation trust configuration is invalid", result.stderr
        )
        self._assert_no_secret_leak(result)

    def test_tampered_parent_registry_exits_two(self) -> None:
        config_path = _write_parent_delegation_trust(
            self.temp_root, bad_signature=True
        )
        result = self._run_web(
            {
                "WEB_GATEWAY_TOKEN": self.token,
                "WEB_DB_PATH": str(self.db_path),
                "WEB_PARENT_DELEGATION_CONFIG": str(config_path),
            }
        )
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("Parent delegation trust configuration is invalid", result.stderr)
        self.assertIn("REGISTRY_SIGNATURE_INVALID", result.stderr)
        self._assert_no_secret_leak(result)

    def test_stale_parent_registry_exits_two(self) -> None:
        config_path = _write_parent_delegation_trust(self.temp_root, stale=True)
        result = self._run_web(
            {
                "WEB_GATEWAY_TOKEN": self.token,
                "WEB_DB_PATH": str(self.db_path),
                "WEB_PARENT_DELEGATION_CONFIG": str(config_path),
            }
        )
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("Parent delegation trust configuration is invalid", result.stderr)
        self.assertIn("REGISTRY_STALE", result.stderr)
        self._assert_no_secret_leak(result)


if __name__ == "__main__":
    unittest.main()
