#!/usr/bin/env python3
"""I1.3-C-004-004-A1: real Rust CLI -> Python projection receiver E2E smoke.

This script performs three Cargo invocations (ignored fixture exporter, CLI
build) and then drives the real ``project_resource_root`` receiver against the
real ``p2-5-1-root-projection-cli`` binary using an Ed25519-signed config
fixture produced by the Rust fixture helpers. The trust chain is real: a valid
projection can only be produced by the C1 `TrustAdapter`.

Run with:
    python tests/run_resource_root_projection_e2e.py
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from online_budget.resource_root_projection import (  # noqa: E402
    ProjectionBridgeConfig,
    RootProjectionRejected,
    project_resource_root,
)
from online_budget.runtime_binding_encoding import FR_LENGTH  # noqa: E402

CARGO_MANIFEST = (
    ROOT / "experiments" / "p2_5_1_web_proof_adapter" / "Cargo.toml"
)
BIN_NAME = "p2-5-1-root-projection-cli"
FIXTURE_TEST = "export_projection_fixture_for_python_e2e"
TARGET_DIR = str(ROOT.parent / "_a1_build_artifacts" / "web_target_e2e")


def fail(msg: str) -> None:
    print(f"[FAIL] {msg}", flush=True)
    raise SystemExit(2)


def run(cmd: list[str], env: dict[str, str], label: str) -> str:
    print(f"[RUN] {label}", flush=True)
    p = subprocess.run(cmd, cwd=str(ROOT), env=env, capture_output=True, text=True)
    if p.returncode != 0:
        print(p.stderr[-2000:], flush=True)
        fail(f"{label} exited {p.returncode}")
    return p.stdout


def main() -> int:
    scratch = Path(tempfile.mkdtemp(prefix="a1-projection-e2e-"))
    base_env = dict(os.environ)
    base_env["CARGO_TARGET_DIR"] = TARGET_DIR

    # 1. Export a real signed fixture (writes config/ + signer + expected LE/BE).
    fixture_dir = scratch / "fixture"
    fixture_dir.mkdir(parents=True)
    env = dict(base_env)
    env["P2_5_1_PROJECTION_FIXTURE_DIR"] = str(fixture_dir)
    run(
        [
            "cargo", "test", "--offline", "--manifest-path", str(CARGO_MANIFEST),
            "--test", "e2e_fixture_export", "--", "--ignored",
            FIXTURE_TEST, "--exact",
        ],
        env,
        "export projection fixture",
    )

    # 2. Build the real projection CLI binary.
    run(
        ["cargo", "build", "--offline", "--manifest-path", str(CARGO_MANIFEST),
         "--bin", BIN_NAME],
        base_env,
        "build projection CLI",
    )
    cli = Path(TARGET_DIR) / "debug" / (BIN_NAME + (".exe" if os.name == "nt" else ""))
    if not cli.is_file():
        fail(f"CLI binary not found: {cli}")

    signer_hex = (fixture_dir / "signer_public_key_hex.txt").read_text().strip()
    root_id = (fixture_dir / "root_id.txt").read_text().strip()
    expected_be = (fixture_dir / "expected_be_hex.txt").read_text().strip()
    config_dir = fixture_dir / "config"
    state_dir = scratch / "state"
    state_dir.mkdir()

    cfg = ProjectionBridgeConfig(
        cli_command=(str(cli),),
        config_dir=str(config_dir),
        state_dir=str(state_dir),
        signer_pubkey_env="A1_E2E_SIGNER_PUBKEY",
    )
    env2 = dict(os.environ)
    env2["A1_E2E_SIGNER_PUBKEY"] = signer_hex

    # 3. Real positive projection through Python receiver.
    result = project_resource_root(root_id, cfg, env=env2)
    if len(result.resource_edge_root_be) != FR_LENGTH:
        fail("BE length != 32")
    if result.resource_edge_root_be.hex() != expected_be:
        fail(
            f"BE mismatch: got {result.resource_edge_root_be.hex()} "
            f"expected {expected_be}"
        )
    print("[OK] real CLI -> Python BE matches Rust fixture", flush=True)

    # 4. Real negative: unknown root id must be rejected with no projection.
    try:
        project_resource_root("00000000-0000-4000-8000-000000000000", cfg, env=env2)
    except RootProjectionRejected as exc:
        print(f"[OK] unknown root rejected: {exc.failure_code}", flush=True)
    else:
        fail("unknown root unexpectedly projected")

    print("[PASS] resource root projection real-CLI E2E", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
