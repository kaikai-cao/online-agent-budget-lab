"""Python-side bridge to the Rust zkcli binary.

The Python layer only marshals public JSON. Private witness material is never
constructed, passed, logged or stored here.
"""

from __future__ import annotations

import json
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

INTEGRATION_ROOT = Path(__file__).resolve().parents[1]
ZKBIN = INTEGRATION_ROOT / "target" / "release" / "zkcli.exe"


class ZkCliError(RuntimeError):
    pass


@dataclass
class ZkProof:
    proof_hex: str
    proof_bytes: int
    public_inputs: dict[str, str]
    credential: dict[str, Any]

    @property
    def nullifier(self) -> str:
        return self.public_inputs["nullifier"]


def _invoke(command: str, payload: Mapping[str, Any]) -> dict[str, Any]:
    if not ZKBIN.exists():
        raise ZkCliError(f"zkcli binary not found: {ZKBIN}")
    proc = subprocess.run(
        [str(ZKBIN), command],
        input=json.dumps(dict(payload)),
        text=True,
        capture_output=True,
        timeout=120,
    )
    if proc.returncode != 0:
        raise ZkCliError(f"zkcli {command} exit={proc.returncode}: {proc.stderr.strip()}")
    try:
        out = json.loads(proc.stdout.strip())
    except json.JSONDecodeError as exc:
        raise ZkCliError(f"zkcli {command} non-JSON output: {proc.stdout!r}") from exc
    if not out.get("ok"):
        raise ZkCliError(f"zkcli {command} error: {out.get('error')}")
    return out


def setup(pk_path: Path, vk_path: Path) -> dict[str, Any]:
    return _invoke("setup", {"pk_path": str(pk_path), "vk_path": str(vk_path)})


def init_db(db_path: Path) -> dict[str, Any]:
    return _invoke("init-db", {"db_path": str(db_path)})


def aa_setup(secret_path: Path, trust_config_path: Path) -> dict[str, Any]:
    return _invoke(
        "aa-setup",
        {
            "aa_secret_path": str(secret_path),
            "trust_config_path": str(trust_config_path),
        },
    )


def map_fields(payload: Mapping[str, Any]) -> dict[str, Any]:
    return _invoke("map", dict(payload))


def prove_credential(
    context: Mapping[str, Any],
    *,
    issued_at: int,
    expires_at: int,
    now: int,
    aa_secret_path: Path,
    pk_path: Path,
) -> ZkProof:
    out = _invoke(
        "prove-credential",
        {
            "context": dict(context),
            "issued_at": issued_at,
            "expires_at": expires_at,
            "now": now,
            "aa_secret_path": str(aa_secret_path),
            "pk_path": str(pk_path),
        },
    )
    return ZkProof(
        proof_hex=out["proof_hex"],
        proof_bytes=out["proof_bytes"],
        public_inputs=dict(out["public_inputs"]),
        credential=dict(out["credential"]),
    )


def authorize_credential(payload: Mapping[str, Any]) -> dict[str, Any]:
    return _invoke("gate-credential", dict(payload))["result"]


def store_row(db_path: Path, nullifier: str) -> dict[str, Any]:
    return _invoke("store", {"db_path": str(db_path), "nullifier": nullifier})


def now_ms() -> int:
    return time.time_ns() // 1_000_000
