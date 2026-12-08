from __future__ import annotations

import base64
import hashlib
import json
import tempfile
import threading
import unittest
import uuid
from http.client import HTTPConnection
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from web.proof_cli import (  # noqa: E402
    ProofCliConfig,
    ProofCliProcessError,
    ProofCliProtocolError,
    ProofCliResult,
    ProofCliRunner,
    ProofCliStartError,
    ProofCliTimeout,
)
from web.proof_service import (  # noqa: E402
    ENV_PROOF_CLI_CONFIG_DIR,
    ENV_PROOF_CLI_EXECUTABLE,
    ENV_PROOF_CLI_SIGNER_PUBKEY_HEX,
    ENV_PROOF_CLI_STATE_DIR,
    load_proof_runner_from_env,
)
from web.server import GatewayConfig, WebGateway, WebGatewayServer  # noqa: E402

TOKEN = "proof-verify-" + uuid.uuid4().hex
SIGNER = "a" * 64

_APPENDED_RAUTH_FIELDS = (
    "terminal_arguments_commit",
    "terminal_requested_cost",
    "terminal_exec_agent_commit",
    "terminal_resource_commit",
)


class FakeRunner:
    def __init__(self, result=None, error=None):
        self.result = result
        self.error = error
        self.calls = []

    def verify(self, payload, request_id):
        self.calls.append((payload, request_id))
        if self.error is not None:
            raise self.error
        return self.result


def _fr(name: str) -> str:
    return hashlib.sha256(name.encode("ascii")).hexdigest()


def _proof(name: str) -> str:
    return base64.b64encode(name.encode("ascii")).decode("ascii")


def valid_request() -> dict:
    o2 = {
        "approval_tag": _fr("approval"),
        "request_commit": _fr("request_commit"),
        "policy_version": "7",
        "op_digest": _fr("op_digest"),
        "nullifier": _fr("nullifier"),
    }
    r_auth = {
        "root_authorization_commit": _fr("root_authorization_commit"),
        "terminal_credential_commitment": _fr("terminal_credential_commitment"),
        "root_task_commit": _fr("root_task_commit"),
        "subtask_commit": _fr("subtask_commit"),
        "assignment_commit": _fr("assignment_commit"),
        "task_commit": _fr("task_commit"),
        "parent_agent_commit": _fr("parent_agent_commit"),
        "o2_request_commit": _fr("o2_request_commit"),
        "o2_policy_version": "7",
        "o2_op_digest": _fr("o2_op_digest"),
        "allocation_state_commit": _fr("allocation_state_commit"),
        "o2_edge_binding_commit": _fr("o2_edge_binding_commit"),
        "resource_edge_root_commit": _fr("resource_edge_root_commit"),
        "terminal_arguments_commit": _fr("terminal_arguments_commit"),
        "terminal_requested_cost": _fr("terminal_requested_cost"),
        "terminal_exec_agent_commit": _fr("terminal_exec_agent_commit"),
        "terminal_resource_commit": _fr("terminal_resource_commit"),
    }
    b318 = {
        "expected_allocation_state_commit": _fr("expected_allocation_state_commit"),
        "expected_o2_request_commit": _fr("expected_o2_request_commit"),
        "expected_o2_edge_binding_commit": _fr("expected_o2_edge_binding_commit"),
    }
    return {
        "authorization_request_id": str(uuid.uuid4()),
        "o2_proof": _proof("o2-proof"),
        "r_auth_proof": _proof("rauth-proof"),
        "b318_proof": _proof("b318-proof"),
        "o2_public_inputs": o2,
        "r_auth_public_inputs": r_auth,
        "b318_public_inputs": b318,
        "vk_set_id": "pinned-vk-1",
        "resource_edge_root_id": str(uuid.uuid4()),
    }


def semantic_result(outcome: str, auth_id: str, *, failure_code=None) -> ProofCliResult:
    return ProofCliResult(
        status=outcome,
        outcome=outcome,
        request_id=str(uuid.uuid4()),
        authorization_request_id=auth_id,
        failure_code=failure_code,
    )


class ProofVerifyApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.executable = root / "proof-cli"
        self.executable.write_text("placeholder", encoding="utf-8")
        self.config_dir = root / "config"
        self.config_dir.mkdir()
        self.state_dir = root / "state"
        self.state_dir.mkdir()
        self.proof_config = ProofCliConfig(
            self.executable, self.config_dir, self.state_dir, SIGNER
        )
        self.runner = FakeRunner()
        config = GatewayConfig(
            token=TOKEN,
            actor_id="actor-a",
            db_path=root / "gateway.sqlite3",
            app_dir=ROOT / "web" / "app",
            proof_runner=self.runner,
        )
        self.gateway = WebGateway(config)
        self.server = WebGatewayServer(("127.0.0.1", 0), self.gateway)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.host, self.port = self.server.server_address[:2]

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self.tmp.cleanup()

    def request(self, method, path, *, body=None, raw=None, token=TOKEN):
        headers = {"Content-Type": "application/json"}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        data = None
        if raw is not None:
            data = raw
        elif body is not None:
            data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        conn = HTTPConnection(self.host, self.port, timeout=5)
        conn.request(method, path, body=data, headers=headers)
        response = conn.getresponse()
        payload = response.read()
        conn.close()
        try:
            parsed = json.loads(payload)
        except ValueError:
            parsed = None
        return response.status, parsed, payload

    def test_valid_semantic_outcomes_are_http_200(self):
        for outcome in ("VALID", "PROOF_INVALID", "ROOT_UNTRUSTED"):
            with self.subTest(outcome=outcome):
                request = valid_request()
                self.runner.result = semantic_result(
                    outcome, request["authorization_request_id"]
                )
                self.runner.error = None
                status, body, _ = self.request("POST", "/proofs/verify", body=request)
                self.assertEqual(status, 200)
                self.assertEqual(set(body), {"request_id", "authorization_request_id", "outcome"})
                self.assertEqual(body["outcome"], outcome)
                self.assertEqual(body["authorization_request_id"], request["authorization_request_id"])

    def test_unknown_vk_set_is_422_without_failure_code(self):
        request = valid_request()
        self.runner.result = semantic_result(
            "UNKNOWN_VK_SET",
            request["authorization_request_id"],
            failure_code="UnknownVkSet(pinned-vk-1)",
        )
        status, body, raw = self.request("POST", "/proofs/verify", body=request)
        self.assertEqual(status, 422)
        self.assertEqual(body["error"]["code"], "UNKNOWN_VK_SET")
        self.assertNotIn(b"UnknownVkSet", raw)

    def test_wire_error_is_400_malformed_request(self):
        request = valid_request()
        self.runner.result = semantic_result(
            "WIRE_ERROR",
            request["authorization_request_id"],
            failure_code="Wire(invalid)",
        )
        status, body, raw = self.request("POST", "/proofs/verify", body=request)
        self.assertEqual(status, 400)
        self.assertEqual(body["error"]["code"], "MALFORMED_REQUEST")
        self.assertNotIn(b"failure_code", raw)
        self.assertNotIn(b"Wire(invalid)", raw)
        self.assertNotIn(b"PROOF_RUNTIME_FAILURE", raw)

    def test_start_failure_is_500(self):
        request = valid_request()
        self.runner.error = ProofCliStartError("SECRET_START_PATH")
        status, body, raw = self.request("POST", "/proofs/verify", body=request)
        self.assertEqual(status, 500)
        self.assertEqual(body["error"]["code"], "PROOF_RUNTIME_FAILURE")
        self.assertNotIn(b"SECRET_START_PATH", raw)

    def test_protocol_error_is_500(self):
        request = valid_request()
        self.runner.error = ProofCliProtocolError("STDERR_SECRET")
        status, body, raw = self.request("POST", "/proofs/verify", body=request)
        self.assertEqual(status, 500)
        self.assertEqual(body["error"]["code"], "PROOF_RUNTIME_FAILURE")
        self.assertNotIn(b"STDERR_SECRET", raw)

    def test_timeout_is_504(self):
        request = valid_request()
        self.runner.error = ProofCliTimeout("exceeded 30s")
        status, body, _ = self.request("POST", "/proofs/verify", body=request)
        self.assertEqual(status, 504)
        self.assertEqual(body["error"]["code"], "PROOF_RUNTIME_TIMEOUT")

    def test_malformed_json_is_400(self):
        status, body, _ = self.request("POST", "/proofs/verify", raw=b"{")
        self.assertEqual(status, 400)
        self.assertEqual(body["error"]["code"], "MALFORMED_REQUEST")
        self.assertEqual(self.runner.calls, [])

    def test_missing_required_field_is_400(self):
        request = valid_request()
        request.pop("b318_proof")
        status, body, _ = self.request("POST", "/proofs/verify", body=request)
        self.assertEqual(status, 400)
        self.assertEqual(body["error"]["code"], "MALFORMED_REQUEST")
        self.assertEqual(self.runner.calls, [])

    def test_unauthenticated_request_does_not_start_runner(self):
        status, body, _ = self.request(
            "POST", "/proofs/verify", body=valid_request(), token=None
        )
        self.assertEqual(status, 401)
        self.assertEqual(body["error"]["code"], "UNAUTHORIZED")
        self.assertEqual(self.runner.calls, [])

    def test_unsupported_method_is_405(self):
        status, body, _ = self.request("PUT", "/proofs/verify", body=valid_request())
        self.assertEqual(status, 405)
        self.assertEqual(body["error"]["code"], "METHOD_NOT_ALLOWED")
        self.assertEqual(self.runner.calls, [])

    def test_not_ready_does_not_affect_other_routes(self):
        self.gateway.proof_runner = None
        status, body, _ = self.request("POST", "/proofs/verify", body=valid_request())
        self.assertEqual(status, 500)
        self.assertEqual(body["error"]["code"], "PROOF_RUNTIME_FAILURE")
        self.assertIn("not ready", body["error"]["message"])
        self.assertEqual(self.runner.calls, [])
        status, body, _ = self.request("GET", "/health", token=None)
        self.assertEqual(status, 200)
        self.assertTrue(body["ok"])

    def test_valid_env_builds_one_runner(self):
        env = {
            ENV_PROOF_CLI_EXECUTABLE: str(self.executable),
            ENV_PROOF_CLI_CONFIG_DIR: str(self.config_dir),
            ENV_PROOF_CLI_STATE_DIR: str(self.state_dir),
            ENV_PROOF_CLI_SIGNER_PUBKEY_HEX: SIGNER,
        }
        runner = load_proof_runner_from_env(env, ROOT)
        self.assertIsInstance(runner, ProofCliRunner)

    def test_invalid_env_config_builds_no_runner(self):
        env = {
            ENV_PROOF_CLI_EXECUTABLE: str(self.executable),
            ENV_PROOF_CLI_CONFIG_DIR: str(self.config_dir),
            ENV_PROOF_CLI_STATE_DIR: str(self.state_dir),
            ENV_PROOF_CLI_SIGNER_PUBKEY_HEX: "not-a-signer-key",
        }
        self.assertIsNone(load_proof_runner_from_env(env, ROOT))

    def test_sensitive_data_is_not_exposed_in_response(self):
        marker = "LEAK_MARKER_PROOF_BYTES"
        request = valid_request()
        request["o2_proof"] = base64.b64encode(marker.encode("ascii")).decode("ascii")
        self.runner.error = ProofCliProcessError(
            f"STDERR_SECRET {SIGNER} {marker} Traceback"
        )
        status, body, raw = self.request("POST", "/proofs/verify", body=request)
        self.assertEqual(status, 500)
        self.assertEqual(body["error"]["code"], "PROOF_RUNTIME_FAILURE")
        for secret in (marker.encode(), SIGNER.encode(), b"STDERR_SECRET", b"Traceback"):
            self.assertNotIn(secret, raw)

    def test_seventeen_r_auth_public_inputs_pass_structure_check(self):
        request = valid_request()
        self.assertEqual(len(request["r_auth_public_inputs"]), 17)
        self.runner.result = semantic_result(
            "VALID", request["authorization_request_id"]
        )
        status, body, _ = self.request("POST", "/proofs/verify", body=request)
        self.assertEqual(status, 200)
        self.assertEqual(body["outcome"], "VALID")
        self.assertEqual(len(self.runner.calls), 1)

    def test_missing_appended_r_auth_field_is_400(self):
        for field in _APPENDED_RAUTH_FIELDS:
            with self.subTest(field=field):
                request = valid_request()
                request["r_auth_public_inputs"].pop(field)
                status, body, _ = self.request("POST", "/proofs/verify", body=request)
                self.assertEqual(status, 400)
                self.assertEqual(body["error"]["code"], "MALFORMED_REQUEST")
        self.assertEqual(self.runner.calls, [])

    def test_legacy_thirteen_field_r_auth_request_is_400(self):
        request = valid_request()
        for field in _APPENDED_RAUTH_FIELDS:
            request["r_auth_public_inputs"].pop(field)
        self.assertEqual(len(request["r_auth_public_inputs"]), 13)
        status, body, _ = self.request("POST", "/proofs/verify", body=request)
        self.assertEqual(status, 400)
        self.assertEqual(body["error"]["code"], "MALFORMED_REQUEST")
        self.assertEqual(self.runner.calls, [])

    def test_noncanonical_appended_r_auth_fr_is_400(self):
        for field, value in (
            ("terminal_arguments_commit", "A" * 64),
            ("terminal_requested_cost", "0" * 63),
            ("terminal_exec_agent_commit", "0x" + "0" * 64),
            ("terminal_resource_commit", "0" * 63),
        ):
            with self.subTest(field=field):
                request = valid_request()
                request["r_auth_public_inputs"][field] = value
                status, body, _ = self.request("POST", "/proofs/verify", body=request)
                self.assertEqual(status, 400)
                self.assertEqual(body["error"]["code"], "MALFORMED_REQUEST")
        self.assertEqual(self.runner.calls, [])

    def test_unknown_appended_r_auth_field_is_400(self):
        request = valid_request()
        request["r_auth_public_inputs"]["terminal_unknown_commit"] = _fr(
            "terminal_unknown_commit"
        )
        status, body, _ = self.request("POST", "/proofs/verify", body=request)
        self.assertEqual(status, 400)
        self.assertEqual(body["error"]["code"], "MALFORMED_REQUEST")
        self.assertEqual(self.runner.calls, [])


if __name__ == "__main__":
    unittest.main()
