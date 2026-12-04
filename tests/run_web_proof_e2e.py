#!/usr/bin/env python3
"""B2-2.3 smoke: real Rust CLI -> ProofCliRunner -> WebGateway -> HTTP.

Run from any directory with:
    python tests/run_web_proof_e2e.py

The script performs exactly three Cargo invocations (metadata, ignored fixture
exporter test, CLI build), then drives the real default launcher through the
Gateway HTTP endpoint. It does not run the full Cargo test suite.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import uuid
from http.client import HTTPConnection
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import web.proof_cli as proof_cli  # noqa: E402
from web.proof_cli import ProofCliConfig, ProofCliRunner  # noqa: E402
from web.server import GatewayConfig, WebGateway, WebGatewayServer  # noqa: E402

MANIFEST = ROOT / "experiments" / "p2_5_1_web_proof_adapter" / "Cargo.toml"
BIN_NAME = "p2-5-1-proof-verify-cli"
FIXTURE_TEST = "export_fixture_for_python_e2e"
TOKEN = "proof-e2e-" + uuid.uuid4().hex

LOG_DIR: Path | None = None
TEMP_ROOT: Path | None = None


def fail(message: str) -> None:
    print(f"[FAIL] {message}", flush=True)
    if TEMP_ROOT is not None:
        print(f"E2E_ARTIFACTS_KEPT: {_artifact_path()}", flush=True)
    raise SystemExit(2)


def _artifact_path() -> str:
    return str(TEMP_ROOT.resolve()) if TEMP_ROOT is not None else "<unknown>"


def _safe_exception_detail(exc: BaseException, secrets: list[str]) -> str:
    text = " ".join(str(exc).split())
    for secret in secrets:
        if secret:
            text = text.replace(secret, "[REDACTED]")
    lower = text.lower()
    if any(
        marker in lower
        for marker in ("body=", "request=", "payload=", "proof", "signer", "stderr", "stdout", "traceback")
    ):
        return "[REDACTED: possible sensitive diagnostic]"
    if len(text) > 240:
        text = text[:240] + "..."
    return text or "no exception message"


def run_command(label: str, cmd: list[str], env: dict[str, str] | None = None) -> str:
    assert LOG_DIR is not None
    print(f"[RUN] {label}: {' '.join(cmd)}", flush=True)
    proc = subprocess.run(
        cmd,
        cwd=str(ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    log = LOG_DIR / f"{label}.log"
    log.write_text(
        f"COMMAND: {' '.join(cmd)}\nEXIT: {proc.returncode}\n"
        f"--- STDOUT ---\n{proc.stdout}\n--- STDERR ---\n{proc.stderr}\n",
        encoding="utf-8",
        errors="replace",
    )
    if proc.returncode != 0:
        print(proc.stderr[-4000:], flush=True)
        fail(f"{label} exited with {proc.returncode}; log={log}")
    return proc.stdout


def post_verify(server: WebGatewayServer, payload: dict) -> tuple[int, dict, bytes]:
    host, port = server.server_address[:2]
    conn = HTTPConnection(host, port, timeout=60)
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {TOKEN}",
    }
    conn.request("POST", "/proofs/verify", body=body, headers=headers)
    response = conn.getresponse()
    raw = response.read()
    conn.close()
    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        fail("HTTP response body is not a JSON object")
    return response.status, parsed, raw


def assert_no_secret(raw: bytes, request: dict, signer_hex: str) -> None:
    markers = [
        signer_hex.encode("ascii"),
        b"failure_code",
        b"Wire(",
        b"Traceback",
        b"PROOF_RUNTIME_FAILURE",
    ]
    for key in ("o2_proof", "r_auth_proof", "b318_proof"):
        markers.append(request[key].encode("ascii")[:32])
    for marker in markers:
        if marker in raw:
            fail(f"response leaked sensitive marker: {marker[:16]!r}")


def main() -> None:
    global LOG_DIR, TEMP_ROOT
    TEMP_ROOT = Path(tempfile.mkdtemp(prefix="p2-5-1-real-cli-e2e-"))
    LOG_DIR = TEMP_ROOT / "logs"
    signer_hex = ""
    request = None
    bad_request = None
    server: WebGatewayServer | None = None

    try:
        LOG_DIR.mkdir(parents=True)
        fixture_dir = TEMP_ROOT / "fixture"
        fixture_dir.mkdir(parents=True)
        print(f"E2E_TEMP_ROOT: {TEMP_ROOT}", flush=True)

        metadata_raw = run_command(
            "cargo-metadata",
            [
                "cargo", "metadata", "--no-deps", "--format-version", "1",
                "--manifest-path", str(MANIFEST),
            ],
        )
        target_dir = Path(json.loads(metadata_raw)["target_directory"])

        fixture_env = dict(os.environ)
        fixture_env["P2_5_1_E2E_FIXTURE_DIR"] = str(fixture_dir)
        run_command(
            "fixture-export",
            [
                "cargo", "test", "--manifest-path", str(MANIFEST),
                "--test", "e2e_fixture_export", "--",
                "--ignored", "--exact", FIXTURE_TEST,
            ],
            env=fixture_env,
        )

        config_dir = fixture_dir / "config"
        request_path = fixture_dir / "request.json"
        signer_path = fixture_dir / "signer_public_key_hex.txt"
        for path in (config_dir / "manifest.json", request_path, signer_path):
            if not path.is_file():
                fail(f"fixture exporter did not create {path}")
        signer_hex = signer_path.read_text(encoding="ascii").strip()
        request = json.loads(request_path.read_text(encoding="utf-8"))

        run_command(
            "cli-build",
            [
                "cargo", "build", "--manifest-path", str(MANIFEST),
                "--bin", BIN_NAME,
            ],
        )
        suffix = ".exe" if os.name == "nt" else ""
        executable = target_dir / "debug" / f"{BIN_NAME}{suffix}"
        if not executable.is_file():
            fail(f"CLI binary not found at {executable}")

        state_dir = fixture_dir / "state"
        state_dir.mkdir(parents=True)
        cli_config = ProofCliConfig(
            executable=executable,
            config_dir=config_dir,
            state_dir=state_dir,
            signer_public_key_hex=signer_hex,
        )
        runner = ProofCliRunner(cli_config)
        if runner._launcher is not proof_cli._default_launcher:
            fail("runner did not use the production default launcher")

        gateway = WebGateway(
            GatewayConfig(
                token=TOKEN,
                actor_id="proof-e2e-actor",
                db_path=fixture_dir / "gateway.sqlite3",
                app_dir=ROOT / "web" / "app",
                proof_runner=runner,
            )
        )
        server = WebGatewayServer(("127.0.0.1", 0), gateway)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            status, body, raw = post_verify(server, request)
            if (status, body.get("outcome")) != (200, "VALID"):
                fail(f"valid proof path: HTTP {status}, body={body!r}")
            if set(body) != {"request_id", "authorization_request_id", "outcome"}:
                fail("valid proof response has unexpected fields")
            if body["authorization_request_id"] != request["authorization_request_id"]:
                fail("valid proof response has wrong authorization_request_id")
            assert_no_secret(raw, request, signer_hex)
            print("E2E_PATH_1: HTTP 200 / VALID / default launcher / real Rust CLI", flush=True)

            bad_request = json.loads(json.dumps(request))
            bad_request["o2_public_inputs"]["approval_tag"] = "ff" * 32
            status, body, raw = post_verify(server, bad_request)
            if status != 400 or body.get("error", {}).get("code") != "MALFORMED_REQUEST":
                fail(f"non-canonical Fr path: HTTP {status}, body={body!r}")
            assert_no_secret(raw, bad_request, signer_hex)
            print("E2E_PATH_2: HTTP 400 / MALFORMED_REQUEST / non-canonical Fr", flush=True)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=10)

        print("E2E_RESULT: PASS", flush=True)
        print(f"E2E_ARTIFACTS_KEPT: {_artifact_path()}", flush=True)
        print("E2E_LOGS_KEPT: true", flush=True)
    except Exception as exc:
        if server is not None:
            try:
                server.server_close()
            except Exception:
                pass
        secrets: list[str] = []
        if isinstance(signer_hex, str) and signer_hex:
            secrets.append(signer_hex)
        for req in (request, bad_request):
            if isinstance(req, dict):
                for key in ("o2_proof", "r_auth_proof", "b318_proof"):
                    value = req.get(key)
                    if isinstance(value, str) and value:
                        secrets.append(value)
                        secrets.append(value[:32])
        detail = _safe_exception_detail(exc, secrets)
        print(f"[FAIL] unexpected E2E exception: {type(exc).__name__}: {detail}", flush=True)
        print("E2E_RESULT: FAIL", flush=True)
        print(f"E2E_ARTIFACTS_KEPT: {_artifact_path()}", flush=True)
        raise SystemExit(2) from None


if __name__ == "__main__":
    main()
