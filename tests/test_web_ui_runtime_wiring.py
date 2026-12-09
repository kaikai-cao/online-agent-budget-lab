#!/usr/bin/env python3
"""PAPER-M1.3-A: Web UI wiring tests.

Fast tests (no Rust, no browser):

* the canonical JSON serializer and SHA-256 implementation that ships in
  ``web/app/app.js`` produce byte-identical input for Python
  ``canonical_json_bytes()`` and the same digest (executed through Node);
* the static UI contains the execution wiring and none of the forbidden
  persistence / unsafe-rendering APIs.

Real end-to-end test (opt-in, heavy):

    $env:P2_5_1_WEB_UI_E2E = "1"
    python -m unittest tests.test_web_ui_runtime_wiring -v

It exports the runtime-aligned three-proof fixture, starts the real
Coordinator and Web Gateway, drives the real page in headless Chromium
(Playwright) and asserts the success path, the 403 cryptographic-rejection
display, the Root-mismatch rejection and logout scrubbing.

If Node or Playwright/Chromium is unavailable the corresponding tests skip
honestly instead of claiming coverage.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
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

from web.validation import canonical_json_bytes  # noqa: E402
from online_budget.tool_binding import arguments_digest  # noqa: E402

APP_JS = ROOT / "web" / "app" / "app.js"
INDEX_HTML = ROOT / "web" / "app" / "index.html"

ENABLE_ENV = "P2_5_1_WEB_UI_E2E"
MANIFEST = ROOT / "experiments" / "p2_5_1_web_proof_adapter" / "Cargo.toml"
BIN_NAME = "p2-5-1-proof-verify-cli"
EXPORT_TEST = "export_runtime_aligned_fixture"

TRUSTED_ROOT_ID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
OTHER_ROOT_ID = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
TRUSTED_VK_SET_ID = "vk-main-rauth17-v1"
SUBJECT_ID = "agent-m12-runtime"
RESOURCE_ID = "resource-m12-runtime"
ARGUMENTS = {"invoice_id": "INV-M12"}
REQUESTED_COST = 1

SCOPE_ID = "scope-m12-ui"
GATEWAY_ID = "gateway-m12-ui"
COORDINATOR_ID = "coordinator-m12-ui"
COORDINATOR_KEY_ID = "coordinator-key-m12-ui"
GLOBAL_BUDGET_ID = "budget-m12-ui"
TOKEN = "m13a-" + uuid.uuid4().hex

NODE_HARNESS = r"""
const fs = require('node:fs');
const vm = require('node:vm');
const { webcrypto } = require('node:crypto');
globalThis.crypto = webcrypto;
const code = fs.readFileSync(process.argv[2], 'utf8');
vm.runInThisContext(code, { filename: 'app.js' });
const values = JSON.parse(fs.readFileSync(0, 'utf8'));
(async () => {
  const out = [];
  for (const value of values) {
    const entry = {};
    try {
      globalThis.__p251Canonical.validateArgumentsValue(value, "$");
      entry.valid = true;
    } catch (error) {
      entry.valid = false;
      entry.validationError = String((error && error.message) || error);
    }
    if (entry.valid) {
      try {
        entry.argDigest = await globalThis.__p251Canonical.argumentsDigestHex(value);
      } catch (error) {
        entry.error = String((error && error.message) || error);
      }
    }
    try {
      entry.digest = await globalThis.__p251Canonical.canonicalDigest(value);
    } catch (error) {
      entry.error = String((error && error.message) || error);
    }
    out.push(entry);
  }
  process.stdout.write(JSON.stringify(out));
})().catch((error) => { console.error(String(error)); process.exit(1); });
"""


SPECIAL_HARNESS = r"""
const fs = require('node:fs');
const vm = require('node:vm');
const code = fs.readFileSync(process.argv[2], 'utf8');
vm.runInThisContext(code, { filename: 'app.js' });
const cases = [
  ['NaN', NaN],
  ['Infinity', Infinity],
  ['-Infinity', -Infinity],
  ['MAX_SAFE_INTEGER', Number.MAX_SAFE_INTEGER],
  ['MIN_SAFE_INTEGER', Number.MIN_SAFE_INTEGER],
  ['2^53', 9007199254740992],
  ['-2^53', -9007199254740992],
  ['1.5', 1.5],
  ['-1.5', -1.5],
  ['zero', 0],
  ['negative-zero', -0],
];
const out = cases.map(([label, value]) => {
  try {
    globalThis.__p251Canonical.validateArgumentsValue(value, '$');
    return { label, valid: true };
  } catch (error) {
    return { label, valid: false, error: String((error && error.message) || error) };
  }
});
process.stdout.write(JSON.stringify(out));
"""


DASHBOARD_HARNESS = r"""
const fs = require('node:fs');
const vm = require('node:vm');
const code = fs.readFileSync(process.argv[2], 'utf8');
vm.runInThisContext(code, { filename: 'app.js' });
const columns = globalThis.__p251Dashboard.tableColumns;
const delegationRow = {
  parent_agent_id: 'parent-agent',
  child_agent_id: 'child-agent',
  path_depth: 0,
  max_depth: 2,
  remaining_depth: 2,
};
const taskRow = { op: 'read', target: 'dataset' };
process.stdout.write(JSON.stringify({
  agents: columns.agents.length,
  delegations: columns.delegations.length,
  tasks: columns.tasks.length,
  audit: columns.audit.length,
  parentChild: columns.delegations[1].format(delegationRow),
  depth: columns.delegations[2].format(delegationRow),
  opTarget: columns.tasks[1].format(taskRow),
}));
"""


def _python_digest(value: Any) -> str:
    return hashlib.sha256(canonical_json_bytes(value)).hexdigest()


def _task_digest(value: Any) -> str:
    """The digest the Web API stores for a Task (without the sha256: prefix)."""

    return arguments_digest(value).removeprefix("sha256:")


_JS_VALUES: list[Any] = [
    {"b": 1, "a": "x"},
    {"invoice_id": "INV-M12"},
    {"n": 1, "neg": -2, "zero": 0, "whole": 1234567890},
    {"flag": True, "none": None},
    {"arr": [1, "two", False, None, {"z": 0, "a": 1}]},
    {"nested": {"b": {"d": 2, "c": 3}, "a": [{"y": [], "x": {}}]}},
    {"unicode": "发票 – naïve ☃ 𝄞"},
    {},
    [],
    {"\ufffd": 1, "𝄞": 2},
    {"dec": 1.5, "neg": -0.25},
]

_FORBIDDEN_JS = (
    "localStorage",
    "sessionStorage",
    "document.cookie",
    "console.",
    "innerHTML",
    "insertAdjacentHTML",
    "location.",
    "history.",
    "indexedDB",
)


class _NodeCanonicalHarness:
    def __init__(self) -> None:
        self.directory = Path(tempfile.mkdtemp(prefix="m13a-node-"))
        self.harness = self.directory / "canonical.js"
        self.harness.write_text(NODE_HARNESS, encoding="utf-8")
        self.special = self.directory / "special.js"
        self.special.write_text(SPECIAL_HARNESS, encoding="utf-8")

    def run(self, values: list[Any]) -> list[dict[str, Any]]:
        proc = subprocess.run(
            ["node", str(self.harness), str(APP_JS)],
            input=json.dumps(values),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=120,
        )
        if proc.returncode != 0:
            raise AssertionError(
                f"node harness failed ({proc.returncode})\n"
                f"--- stdout ---\n{proc.stdout[-2000:]}\n"
                f"--- stderr ---\n{proc.stderr[-2000:]}"
            )
        return json.loads(proc.stdout)

    def run_special(self) -> list[dict[str, Any]]:
        proc = subprocess.run(
            ["node", str(self.special), str(APP_JS)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=120,
        )
        if proc.returncode != 0:
            raise AssertionError(
                f"node special harness failed ({proc.returncode})\n{proc.stderr[-2000:]}"
            )
        return json.loads(proc.stdout)

    def cleanup(self) -> None:
        shutil.rmtree(str(self.directory), True)


@unittest.skipUnless(shutil.which("node"), "node is required for the JS canonical JSON harness")
class CanonicalJsonCrossLanguageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.harness = _NodeCanonicalHarness()
        cls.addClassCleanup(cls.harness.cleanup)

    def test_digest_matches_python_canonical_json(self) -> None:
        results = self.harness.run(_JS_VALUES)
        self.assertEqual(len(results), len(_JS_VALUES))
        for value, result in zip(_JS_VALUES, results):
            with self.subTest(value=value):
                self.assertNotIn("error", result, result)
                self.assertEqual(result["digest"], _python_digest(value))

    def test_key_order_does_not_change_digest(self) -> None:
        left, right = self.harness.run([{"b": 2, "a": 1}, {"a": 1, "b": 2}])
        self.assertEqual(left["digest"], right["digest"])
        self.assertEqual(left["digest"], _python_digest({"a": 1, "b": 2}))

    def test_astral_keys_sort_by_code_point_like_python(self) -> None:
        value = {"\ufffd": 1, "𝄞": 2}
        result = self.harness.run([value])[0]
        self.assertEqual(result["digest"], _python_digest(value))

    def test_unsupported_float_magnitude_fails_closed(self) -> None:
        result = self.harness.run([{"tiny": 1e-9}])[0]
        self.assertFalse(result["valid"])
        self.assertIn("仅支持安全整数", result["validationError"])
        self.assertIn("数量级", result["error"])

    def test_arguments_digest_is_lowercase_hex_and_matches_python(self) -> None:
        result = self.harness.run([ARGUMENTS])[0]
        digest = result["argDigest"]
        self.assertRegex(digest, r"^[0-9a-f]{64}$")
        self.assertEqual(digest, _task_digest(ARGUMENTS))


@unittest.skipUnless(shutil.which("node"), "node is required for the JS argument validator harness")
class ArgumentContractValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.harness = _NodeCanonicalHarness()
        cls.addClassCleanup(cls.harness.cleanup)

    def test_accepts_supported_values(self) -> None:
        values = [
            {"n": 0},
            {"n": 1},
            {"n": -1},
            {"n": 9007199254740991},
            {"n": -9007199254740991},
            {"s": "text", "b": True, "z": None},
            {"nested": {"value": 1}, "items": [1, 2]},
        ]
        for value, result in zip(values, self.harness.run(values)):
            with self.subTest(value=value):
                self.assertTrue(result["valid"], result)
                self.assertEqual(result["argDigest"], _task_digest(value))

    def test_rejects_floats_at_any_depth(self) -> None:
        values = [
            {"n": 1.5},
            {"n": -1.5},
            {"nested": {"value": 1.5}},
            {"items": [1, 2.5]},
        ]
        for value, result in zip(values, self.harness.run(values)):
            with self.subTest(value=value):
                self.assertFalse(result["valid"], result)
                self.assertIn("仅支持安全整数", result["validationError"])
                self.assertNotIn("argDigest", result)

    def test_special_numbers_and_unsafe_integers(self) -> None:
        expected = {
            "NaN": False,
            "Infinity": False,
            "-Infinity": False,
            "MAX_SAFE_INTEGER": True,
            "MIN_SAFE_INTEGER": True,
            "2^53": False,
            "-2^53": False,
            "1.5": False,
            "-1.5": False,
            "zero": True,
            "negative-zero": True,
        }
        results = {item["label"]: item for item in self.harness.run_special()}
        self.assertEqual(set(results), set(expected))
        for label, valid in expected.items():
            with self.subTest(label=label):
                self.assertEqual(results[label]["valid"], valid, results[label])

    def test_rejects_lone_surrogate_strings(self) -> None:
        value = {"bad": "\ud800"}
        result = self.harness.run([value])[0]
        self.assertFalse(result["valid"], result)
        self.assertIn("Unicode", result["validationError"])


class StaticUiWiringTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.html = INDEX_HTML.read_text(encoding="utf-8")
        cls.js = APP_JS.read_text(encoding="utf-8")

    def test_validation_gates_both_submission_paths(self) -> None:
        self.assertGreaterEqual(self.js.count("validateArgumentsValue(args)"), 2)
        self.assertIn("validateArgumentsValue(parsed)", self.js)

    def test_execution_controls_are_wired(self) -> None:
        for marker in (
            'id="execute-form"',
            'id="execute-task-select"',
            'id="execute-arguments"',
            'id="execute-proof-bundle"',
            'id="execute-submit"',
            'id="execute-result"',
            'id="execute-status"',
            'data-table="execution-audit"',
            'id="task-arguments-digest"',
            'name="arguments"',
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, self.html)

    def test_manual_arguments_digest_input_is_removed(self) -> None:
        self.assertNotIn('name="arguments_digest"', self.html)
        self.assertNotIn("elements.arguments_digest", self.js)

    def test_trusted_runtime_fields_cannot_be_entered(self) -> None:
        start = self.html.index('id="execute-form"')
        end = self.html.index("</form>", start)
        execution_form = self.html[start:end]
        for forbidden in ("root_id", "vk_set_id", "executor_id", "gateway_id", "private_key"):
            with self.subTest(field=forbidden):
                self.assertNotIn(forbidden, execution_form)

    def test_no_browser_persistence_or_unsafe_rendering(self) -> None:
        for token in _FORBIDDEN_JS:
            with self.subTest(token=token):
                self.assertNotIn(token, self.js)
        self.assertIn("textContent", self.js)

    def test_proof_bundle_never_leaves_the_request(self) -> None:
        self.assertNotIn("JSON.stringify(bundle)", self.js)
        self.assertNotIn("localStorage", self.js)

    def test_logout_scrubs_sensitive_execution_state(self) -> None:
        self.assertIn("clearSensitiveExecutionState", self.js)
        start = self.js.index("function clearSensitiveExecutionState")
        end = self.js.index("function setAuthenticated", start)
        body = self.js[start:end]
        for field in ("execute-arguments", "execute-proof-bundle"):
            with self.subTest(field=field):
                self.assertIn(field, body)
        self.assertIn("clearExecutionResult()", body)
        self.assertIn("clearTaskArgumentsInput()", body)
        self.assertIn("taskArguments.clear()", body)


@unittest.skipUnless(shutil.which("node"), "node is required for the dashboard column harness")
class DashboardTableAlignmentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.html = INDEX_HTML.read_text(encoding="utf-8")
        cls.js = APP_JS.read_text(encoding="utf-8")
        directory = Path(tempfile.mkdtemp(prefix="web1a-node-"))
        cls.addClassCleanup(shutil.rmtree, str(directory), True)
        harness = directory / "dashboard.js"
        harness.write_text(DASHBOARD_HARNESS, encoding="utf-8")
        proc = subprocess.run(
            ["node", str(harness), str(APP_JS)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=120,
        )
        if proc.returncode != 0:
            raise AssertionError(
                f"node dashboard harness failed ({proc.returncode})\n{proc.stderr[-2000:]}"
            )
        cls.contract = json.loads(proc.stdout)

    def _headers(self, kind: str) -> list[str]:
        start = self.html.index(f'data-table="{kind}"')
        thead_start = self.html.index("<thead>", start)
        thead_end = self.html.index("</thead>", thead_start)
        return re.findall(r"<th>(.*?)</th>", self.html[thead_start:thead_end])

    def test_header_and_render_column_counts_match(self) -> None:
        for kind in ("agents", "delegations", "tasks", "audit"):
            with self.subTest(kind=kind):
                self.assertEqual(self.contract[kind], len(self._headers(kind)))
        self.assertEqual(len(self._headers("delegations")), 6)
        self.assertEqual(len(self._headers("tasks")), 6)

    def test_merged_cells_use_six_columns(self) -> None:
        parent_child = self.contract["parentChild"]
        self.assertIn("parent-agent", parent_child)
        self.assertIn("child-agent", parent_child)
        self.assertIn("→", parent_child)
        self.assertEqual(self.contract["depth"], "path 0 / max 2 / remaining 2")
        self.assertEqual(self.contract["opTarget"], "read / dataset")

    def test_render_table_supports_formatters_without_html_injection(self) -> None:
        self.assertIn("definition.format", self.js)
        self.assertIn("textContent", self.js)
        self.assertNotIn("innerHTML", self.js)
        self.assertNotIn("insertAdjacentHTML", self.js)


# --------------------------------------------------------------------------- #
# Real browser end-to-end (opt-in)
# --------------------------------------------------------------------------- #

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
    from cryptography.hazmat.primitives import serialization

    return key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    ).hex()


def _hex_public(key) -> str:
    from cryptography.hazmat.primitives import serialization

    return key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ).hex()


def _find_chromium() -> Path | None:
    base = Path(os.environ.get("LOCALAPPDATA", "")) / "ms-playwright"
    if not base.is_dir():
        return None
    candidates = sorted(base.glob("chromium-*/chrome-win64/chrome.exe"))
    candidates += sorted(base.glob("chromium-*/chrome-win/chrome.exe"))
    return candidates[-1] if candidates else None


class _CountingProofCli:
    def __init__(self, runner) -> None:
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
    f"set {ENABLE_ENV}=1 to run the real headless-browser end-to-end check",
)
class RealBrowserUiEndToEndTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        try:
            import playwright  # noqa: F401
        except ImportError as exc:  # pragma: no cover - environment dependent
            raise unittest.SkipTest(f"playwright is not installed: {exc}")
        cls.chromium = _find_chromium()
        if cls.chromium is None:  # pragma: no cover - environment dependent
            raise unittest.SkipTest("no cached Playwright Chromium executable found")

        cls.fixture_root = Path(tempfile.mkdtemp(prefix="m13a-fixture-"))
        cls.addClassCleanup(shutil.rmtree, str(cls.fixture_root), True)
        metadata = _run_cargo(
            "cargo-metadata",
            ["metadata", "--no-deps", "--format-version", "1", "--manifest-path", str(MANIFEST)],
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
        self.scenario = Path(tempfile.mkdtemp(prefix="m13a-scenario-"))
        self.addCleanup(shutil.rmtree, str(self.scenario), True)
        self.servers: list[tuple[Any, threading.Thread]] = []
        self.counting_cli: _CountingProofCli | None = None
        self.host = ""
        self.port = 0

    # ---------- real stack ----------

    def _start(self, server) -> None:
        thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        thread.start()
        self.servers.append((server, thread))

        def stop() -> None:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

        self.addCleanup(stop)

    def _build_stack(self) -> dict[str, Any]:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        from online_budget.allocation_authority import authority_from_mapping
        from online_budget.coordinator import OnlineBudgetCoordinator
        from online_budget.executor import LocalToolRegistry
        from online_budget.grants import ToolPermission, issue_online_lease_grant
        from online_budget.http_api import CoordinatorHTTPServer
        from web.proof_cli import ProofCliConfig, ProofCliRunner
        from web.runtime_execution import RuntimeExecutionService, RuntimeProfile
        from web.server import GatewayConfig, WebGateway, WebGatewayServer

        fixture = self.scenario / "fixture"
        shutil.copytree(self.fixture_root, fixture)
        state_dir = self.scenario / "state"
        state_dir.mkdir()
        bundle = json.loads((fixture / "request.json").read_text(encoding="utf-8"))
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
            issuer_id="issuer-m12-ui",
            grant_id="grant-m12-ui",
            lease_id="lease-m12-ui",
            nonce="nonce-m12-ui",
            global_budget_id=GLOBAL_BUDGET_ID,
            quota_limit=5,
            issued_at=0,
            expires_at=4_102_444_800,
            coordinator_audience=COORDINATOR_ID,
            allowed_gateway_ids=(GATEWAY_ID,),
            subject_id=SUBJECT_ID,
            context_digest="sha256:" + hashlib.sha256(b"ctx-m12-ui").hexdigest(),
            allowed_tools=(
                ToolPermission("invoice_review", LocalToolRegistry().schema_hash("invoice_review")),
            ),
        )
        authority = authority_from_mapping(
            {
                "version": 1,
                "resource_owners": ["owner-m12-ui"],
                "resource_roots": [
                    {"resource_root_id": TRUSTED_ROOT_ID, "resource_owner_id": "owner-m12-ui"}
                ],
                "scopes": [
                    {"scope_id": SCOPE_ID, "resource_root_id": TRUSTED_ROOT_ID, "capacity": 10}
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
        self._start(coordinator_server)
        base_url = f"http://127.0.0.1:{coordinator_server.server_address[1]}"

        gateway = WebGateway(
            GatewayConfig(
                token=TOKEN,
                actor_id="actor-m13a",
                db_path=self.scenario / "gateway.sqlite3",
                app_dir=ROOT / "web" / "app",
                runtime_service=None,
            )
        )
        gateway_server = WebGatewayServer(("127.0.0.1", 0), gateway)
        self._start(gateway_server)
        self.host, self.port = gateway_server.server_address[:2]

        status, agent = self._post(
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
                "executor_id": "executor-m12-ui",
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
                    "issuer_id": "issuer-m12-ui",
                    "grant_id": "grant-m12-ui",
                    "context_digest": lease.context_digest,
                    "issued_at": 0,
                    "expires_at": 4_102_444_800,
                    "quota_limit": 5,
                    "nonce": lease.nonce,
                    "parent_authorization_digest": hashlib.sha256(b"parent-m12-ui").hexdigest(),
                    "parent_authorization_nonce": "parent-nonce-m12-ui",
                },
                "database_dir": str(self.scenario / "runtime"),
            },
            base_dir=self.scenario,
        )
        service = RuntimeExecutionService(profiles={agent_id: profile}, verifier=self.counting_cli)
        gateway.runtime_service = service
        return {"bundle": bundle, "agent_id": agent_id, "gateway": gateway}

    def _post(self, path: str, body: dict[str, Any]) -> tuple[int, Any]:
        connection = HTTPConnection(self.host, self.port, timeout=60)
        connection.request(
            "POST",
            path,
            body=json.dumps(body).encode("utf-8"),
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

    def _http_create_task(self, agent_id: str) -> str:
        digest = _task_digest(ARGUMENTS)
        status, task = self._post(
            "/tasks",
            {
                "parent_task_id": None,
                "assigned_agent_id": agent_id,
                "op": "invoice_review",
                "target": "invoice",
                "resource": RESOURCE_ID,
                "requested_cost": REQUESTED_COST,
                "arguments_digest": digest,
            },
        )
        self.assertEqual(status, 201, task)
        return task["id"]

    def _http_authorize(self, task_id: str, bundle: dict[str, Any]) -> tuple[int, Any]:
        return self._post(
            f"/tasks/{task_id}/authorize",
            {"arguments": ARGUMENTS, "proof_bundle": bundle},
        )

    def _budget_used(self) -> int:
        with sqlite3.connect(str(self.scenario / "coordinator.sqlite3")) as connection:
            row = connection.execute("SELECT global_used_count FROM budget_meta").fetchone()
        return int(row[0])

    def _audit(self) -> list[dict[str, Any]]:
        connection = HTTPConnection(self.host, self.port, timeout=30)
        connection.request("GET", "/audit", headers={"Authorization": f"Bearer {TOKEN}"})
        response = connection.getresponse()
        payload = json.loads(response.read().decode("utf-8"))
        connection.close()
        return payload

    # ---------- browser helpers ----------

    def _open_page(self):
        from playwright.sync_api import sync_playwright

        self.playwright = sync_playwright().start()
        self.addCleanup(self.playwright.stop)
        browser = self.playwright.chromium.launch(
            executable_path=str(self.chromium), headless=True
        )
        self.addCleanup(browser.close)
        page = browser.new_page()
        page.set_default_timeout(30_000)
        page.goto(f"http://127.0.0.1:{self.port}/")
        return page

    def _login(self, page) -> None:
        page.fill("#token", TOKEN)
        page.click("#login")
        page.wait_for_function(
            "() => document.getElementById('status').textContent.includes('已从后端加载最新记录')"
        )

    def _create_agent_via_ui(self, page) -> str:
        page.click('.tab[data-tab="agents"]')
        page.fill('#agent-form [name="name"]', SUBJECT_ID)
        page.fill('#agent-form [name="owner_id"]', "11111111-1111-4111-8111-111111111111")
        page.fill('#agent-form [name="public_key_ref"]', "pk-m12-runtime")
        page.click('#agent-form button[type="submit"]')
        page.wait_for_function(
            "() => document.querySelectorAll('table[data-table=agents] tbody tr').length === 1"
        )
        return page.inner_text('table[data-table="agents"] tbody tr:first-child td:first-child').strip()

    def _create_task_via_ui(self, page, agent_id: str, expected_count: int) -> str:
        page.click('.tab[data-tab="tasks"]')
        page.select_option('#task-form select[name="assigned_agent_id"]', agent_id)
        page.fill('#task-form textarea[name="arguments"]', json.dumps(ARGUMENTS))
        expected = _task_digest(ARGUMENTS)
        page.wait_for_function(
            f"() => document.getElementById('task-arguments-digest').textContent === '{expected}'"
        )
        page.click('#task-form button[type="submit"]')
        page.wait_for_function(
            f"() => document.querySelectorAll('table[data-table=tasks] tbody tr').length === {expected_count}"
        )
        return page.eval_on_selector("#execute-task-select", "element => element.value")

    def _execute_via_ui(self, page, bundle: dict[str, Any]) -> None:
        page.click('.tab[data-tab="execution"]')
        page.fill("#execute-proof-bundle", json.dumps(bundle))
        page.click("#execute-submit")

    # ---------- digest preview generation guard ----------

    DIGEST_DELAY_SCRIPT = """() => {
      if (window.__digestDelayInstalled) return;
      const original = crypto.subtle.digest.bind(crypto.subtle);
      window.__digestOriginal = original;
      window.__digestQueue = [];
      crypto.subtle.digest = (algorithm, data) => new Promise((resolve, reject) => {
        window.__digestQueue.push({ algorithm, data, resolve, reject });
      });
      window.__digestDelayInstalled = true;
    }"""

    DIGEST_RELEASE_SCRIPT = """async (index) => {
      const queue = window.__digestQueue;
      if (index >= queue.length) return false;
      const item = queue.splice(index, 1)[0];
      const digest = await window.__digestOriginal(item.algorithm, item.data);
      item.resolve(digest);
      return true;
    }"""

    def _digest_text(self, page) -> str:
        return page.evaluate("() => document.getElementById('task-arguments-digest').textContent")

    def _digest_bad(self, page) -> bool:
        return page.evaluate(
            "() => document.getElementById('task-arguments-digest').classList.contains('bad')"
        )

    def _queue_length(self, page) -> int:
        return page.evaluate("() => window.__digestQueue.length")

    def _release_digest(self, page, index: int = 0) -> bool:
        return bool(page.evaluate(self.DIGEST_RELEASE_SCRIPT, index))

    def _wait_digest(self, page, expected: str) -> None:
        page.wait_for_function(
            f"() => document.getElementById('task-arguments-digest').textContent === '{expected}'",
            timeout=5_000,
        )

    def test_digest_preview_generation_guard(self) -> None:
        self._build_stack()
        page = self._open_page()
        self._login(page)
        page.click('.tab[data-tab="tasks"]')
        page.evaluate(self.DIGEST_DELAY_SCRIPT)

        # C: normal inputs still produce the Python-compatible digest.
        page.fill('#task-form textarea[name="arguments"]', '{"invoice_id":"INV-C1"}')
        page.wait_for_function("() => window.__digestQueue.length === 1")
        self.assertTrue(self._release_digest(page, 0))
        self._wait_digest(page, _task_digest({"invoice_id": "INV-C1"}))
        page.fill('#task-form textarea[name="arguments"]', '{"invoice_id":"INV-C2"}')
        page.wait_for_function("() => window.__digestQueue.length === 1")
        self.assertTrue(self._release_digest(page, 0))
        self._wait_digest(page, _task_digest({"invoice_id": "INV-C2"}))
        self.assertFalse(self._digest_bad(page))

        # B: an older valid computation must not overwrite a newer error.
        page.fill('#task-form textarea[name="arguments"]', '{"invoice_id":"INV-B"}')
        page.wait_for_function("() => window.__digestQueue.length === 1")
        page.fill('#task-form textarea[name="arguments"]', '{"amount": 1.5}')
        page.wait_for_function(
            "() => document.getElementById('task-arguments-digest').textContent.includes('仅支持安全整数')"
        )
        self.assertTrue(self._release_digest(page, 0))
        page.wait_for_timeout(400)
        stale_text = self._digest_text(page)
        self.assertIn("仅支持安全整数", stale_text)
        self.assertNotRegex(stale_text, r"^[0-9a-f]{64}$")
        self.assertTrue(self._digest_bad(page))
        self.assertEqual(
            page.input_value('#task-form textarea[name="arguments"]'), '{"amount": 1.5}'
        )

        # D: three rapid inputs, completed out of order; only the latest wins.
        page.fill('#task-form textarea[name="arguments"]', '{"invoice_id":"INV-D1"}')
        page.wait_for_function("() => window.__digestQueue.length === 1")
        page.fill('#task-form textarea[name="arguments"]', '{"invoice_id":"INV-D2"}')
        page.wait_for_function("() => window.__digestQueue.length === 2")
        page.fill('#task-form textarea[name="arguments"]', '{"amount": 1.5}')
        page.wait_for_function(
            "() => document.getElementById('task-arguments-digest').textContent.includes('仅支持安全整数')"
        )
        self.assertTrue(self._release_digest(page, 1))
        page.wait_for_timeout(300)
        self.assertIn("仅支持安全整数", self._digest_text(page))
        self.assertTrue(self._release_digest(page, 0))
        page.wait_for_timeout(300)
        final_text = self._digest_text(page)
        self.assertIn("仅支持安全整数", final_text)
        self.assertNotRegex(final_text, r"^[0-9a-f]{64}$")
        self.assertTrue(self._digest_bad(page))

        # No HTTP request or execution was triggered by any of the above.
        self.assertEqual(
            page.evaluate("() => document.querySelectorAll('table[data-table=tasks] tbody tr').length"),
            0,
        )
        self.assertEqual(self.counting_cli.calls, 0)
        self.assertEqual(self._budget_used(), 0)

        # A: logout invalidates an in-flight computation.
        page.fill('#task-form textarea[name="arguments"]', '{"invoice_id":"INV-LEAK"}')
        page.wait_for_function("() => window.__digestQueue.length === 1")
        page.click("#logout")
        self.assertEqual(
            page.evaluate("() => document.getElementById('task-arguments-digest').textContent"),
            "—",
        )
        self.assertTrue(self._release_digest(page, 0))
        page.wait_for_timeout(400)
        self.assertEqual(
            page.evaluate("() => document.getElementById('task-arguments-digest').textContent"),
            "—",
        )
        self.assertEqual(page.input_value('#task-form textarea[name="arguments"]'), "")
        self.assertFalse(self._digest_bad(page))

    def test_real_browser_authorization_flow(self) -> None:
        stack = self._build_stack()
        bundle = stack["bundle"]
        agent_id = stack["agent_id"]
        page = self._open_page()

        # Login and Agent creation through the real page.
        self._login(page)
        ui_agent_id = self._create_agent_via_ui(page)
        self.assertEqual(ui_agent_id, agent_id)

        # Invalid Task arguments (float) are rejected before any HTTP request.
        page.click('.tab[data-tab="tasks"]')
        page.fill('#task-form textarea[name="arguments"]', '{"amount": 1.5}')
        page.click('#task-form button[type="submit"]')
        page.wait_for_function(
            "() => document.getElementById('task-arguments-digest').textContent.includes('仅支持安全整数')"
        )
        self.assertEqual(
            page.evaluate("() => document.querySelectorAll('table[data-table=tasks] tbody tr').length"),
            0,
        )
        self.assertEqual(self.counting_cli.calls, 0)
        self.assertEqual(self._budget_used(), 0)

        # Task creation with client-side canonical digest.
        task_id = self._create_task_via_ui(page, agent_id, 1)
        self.assertTrue(task_id)
        self.assertIn("INV-M12", page.input_value("#execute-arguments"))
        self.assertIn(task_id, page.inner_text("#execute-task-summary"))

        # Invalid Execution arguments are rejected before any HTTP request.
        page.click('.tab[data-tab="execution"]')
        page.fill("#execute-arguments", '{"amount": 1.5}')
        page.click("#execute-submit")
        page.wait_for_function(
            "() => document.getElementById('execute-status').textContent.includes('仅支持安全整数')"
        )
        self.assertEqual(self.counting_cli.calls, 0)
        self.assertEqual(self._budget_used(), 0)
        self.assertTrue(page.eval_on_selector("#execute-result", "element => element.hidden"))
        page.fill("#execute-arguments", json.dumps(ARGUMENTS))

        # Success path: real bundle, real CLI, real Coordinator, real tool.
        self._execute_via_ui(page, bundle)
        page.wait_for_function(
            "() => document.getElementById('execute-status').textContent.includes('授权执行完成')",
            timeout=180_000,
        )
        result_text = page.inner_text("#execute-result")
        for marker in (task_id, "EXECUTED", "APPROVED", TRUSTED_ROOT_ID, "invoice_review"):
            self.assertIn(marker, result_text)
        audit_text = page.inner_text('table[data-table="execution-audit"] tbody')
        self.assertIn("AUTHORIZE_TASK", audit_text)
        self.assertIn("EXECUTED", audit_text)
        assert self.counting_cli is not None
        self.assertEqual(self.counting_cli.calls, 1)
        self.assertEqual(self.counting_cli.outcomes, ["VALID"])
        self.assertEqual(self._budget_used(), 1)

        # No browser persistence of token, arguments or proof bundle.
        storage = page.evaluate(
            "() => ({ls: localStorage.length, ss: sessionStorage.length, cookie: document.cookie})"
        )
        self.assertEqual(storage, {"ls": 0, "ss": 0, "cookie": ""})

        # 403 display: tampered O2 approval_tag reaches the CLI and is rejected.
        tampered = json.loads(json.dumps(bundle))
        tampered["o2_public_inputs"]["approval_tag"] = "01" + "00" * 31
        second_task = self._create_task_via_ui(page, agent_id, 2)
        self._execute_via_ui(page, tampered)
        page.wait_for_function(
            "() => document.getElementById('execute-status').textContent.includes('EXECUTION_DENIED')",
            timeout=180_000,
        )
        denied_text = page.inner_text("#execute-result")
        self.assertIn("403", denied_text)
        self.assertIn("EXECUTION_DENIED", denied_text)
        self.assertRegex(denied_text, r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
        self.assertNotIn("APPROVED", denied_text)
        self.assertEqual(self.counting_cli.calls, 2)
        self.assertEqual(self.counting_cli.outcomes[-1], "PROOF_INVALID")
        self.assertEqual(self._budget_used(), 1)

        # Root mismatch: real HTTP, rejected before the CLI.
        third_task = self._http_create_task(agent_id)
        mismatched = json.loads(json.dumps(bundle))
        mismatched["resource_edge_root_id"] = OTHER_ROOT_ID
        status, payload = self._http_authorize(third_task, mismatched)
        self.assertEqual(status, 403, payload)
        self.assertEqual(payload["error"]["code"], "EXECUTION_DENIED")
        self.assertEqual(self.counting_cli.calls, 2)
        root_audit = [
            event
            for event in self._audit()
            if event["operation"] == "AUTHORIZE_TASK" and event["entity_id"] == third_task
        ]
        self.assertEqual(len(root_audit), 1)
        self.assertEqual(root_audit[0]["result"], "DENIED")
        self.assertIn("resource_edge_root_id does not match", root_audit[0]["details"]["reason"])

        # Audit tab shows the real persisted events for the successful task.
        page.click('.tab[data-tab="audit"]')
        page.wait_for_function(
            "() => document.querySelectorAll('table[data-table=audit] tbody tr').length > 0"
        )
        self.assertIn("AUTHORIZE_TASK", page.inner_text('table[data-table="audit"] tbody'))

        # Leave sensitive input in the Task form before logging out.
        page.click('.tab[data-tab="tasks"]')
        page.fill('#task-form textarea[name="arguments"]', '{"invoice_id":"LEAK-CHECK"}')
        page.wait_for_function(
            "() => document.getElementById('task-arguments-digest').textContent.length === 64"
        )

        # Logout scrubs token and all sensitive task/execution inputs.
        page.click("#logout")
        self.assertEqual(page.input_value("#token"), "")
        self.assertEqual(page.input_value('#task-form textarea[name="arguments"]'), "")
        self.assertEqual(page.inner_text("#task-arguments-digest"), "—")
        self.assertEqual(page.input_value("#execute-arguments"), "")
        self.assertEqual(page.input_value("#execute-proof-bundle"), "")
        self.assertEqual(page.inner_text("#execute-status"), "")
        self.assertTrue(page.eval_on_selector("#execute-result", "element => element.hidden"))
        self.assertEqual(
            page.evaluate("() => document.querySelectorAll('tbody tr').length"), 0
        )
        self.assertEqual(self.counting_cli.calls, 2)
        self.assertEqual(self._budget_used(), 1)

        # Re-login must not restore old inputs but must show persisted records.
        page.fill("#token", TOKEN)
        page.click("#login")
        page.wait_for_function(
            "() => document.getElementById('status').textContent.includes('已从后端加载最新记录')"
        )
        self.assertGreater(
            page.evaluate("() => document.querySelectorAll('table[data-table=tasks] tbody tr').length"),
            0,
        )
        self.assertGreater(
            page.evaluate("() => document.querySelectorAll('table[data-table=agents] tbody tr').length"),
            0,
        )
        self.assertEqual(page.input_value('#task-form textarea[name="arguments"]'), "")
        self.assertEqual(page.inner_text("#task-arguments-digest"), "—")
        self.assertEqual(page.input_value("#execute-arguments"), "")
        self.assertEqual(page.input_value("#execute-proof-bundle"), "")
        self.assertEqual(
            page.evaluate("() => localStorage.length + sessionStorage.length"), 0
        )


if __name__ == "__main__":
    unittest.main()
