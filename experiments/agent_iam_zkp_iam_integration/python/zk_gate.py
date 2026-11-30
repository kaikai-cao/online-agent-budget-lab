"""Python-side bridge to the Rust zkcli binary.

T1.1: AA issuance, holder preparation, and proving are separate CLI processes.
The verifier config path is a trusted command-line argument, never a request
field. Python never constructs or logs private witness material.
"""

from __future__ import annotations

import json
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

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


@dataclass
class HolderPrepared:
    holder_commit: str
    nullifier: str
    holder_witness_path: Path


def _invoke(
    command: str,
    payload: Mapping[str, Any],
    *,
    verifier_config: Path | None = None,
    startup_args: Sequence[str] = (),
) -> dict[str, Any]:
    if not ZKBIN.exists():
        raise ZkCliError(f"zkcli binary not found: {ZKBIN}")
    args = [str(ZKBIN)]
    if verifier_config is not None:
        args.extend(["--verifier-config", str(verifier_config)])
    args.extend(startup_args)
    args.append(command)
    proc = subprocess.run(
        args,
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


def verifier_config_init(
    aa_trust_config_path: Path,
    vk_path: Path,
    anchor_config_path: Path,
    output_path: Path,
) -> dict[str, Any]:
    return _invoke(
        "t2-verifier-config-init",
        {
            "aa_trust_config_path": str(aa_trust_config_path),
            "anchor_config_path": str(anchor_config_path),
            "vk_path": str(vk_path),
            "output_path": str(output_path),
            "config_id": "verifier-config-experiment-t2",
            "config_version": 2,
        },
    )


def anchor_setup(
    secret_path: Path,
    config_path: Path,
    *,
    approval_issuer_id: str,
    approval_key_id: str,
    approval_public_key_hex: str,
) -> dict[str, Any]:
    return _invoke(
        "anchor-setup",
        {
            "anchor_secret_path": str(secret_path),
            "anchor_config_path": str(config_path),
            "approval_issuer_id": approval_issuer_id,
            "approval_key_id": approval_key_id,
            "approval_public_key_hex": approval_public_key_hex,
        },
    )


def holder_prepare(context: Mapping[str, Any], holder_witness_path: Path) -> HolderPrepared:
    out = _invoke(
        "holder-prepare",
        {
            "context": dict(context),
            "holder_witness_path": str(holder_witness_path),
        },
    )
    return HolderPrepared(
        holder_commit=out["holder_commit"],
        nullifier=out["nullifier"],
        holder_witness_path=Path(out["holder_witness_path"]),
    )


def aa_issue(
    context: Mapping[str, Any],
    *,
    aa_secret_path: Path,
    holder_commit: str,
    nullifier: str,
    issued_at: int,
    expires_at: int,
    now: int,
    attribute_handle_path: Path,
) -> dict[str, Any]:
    out = _invoke(
        "aa-issue",
        {
            "context": dict(context),
            "aa_secret_path": str(aa_secret_path),
            "holder_commit": holder_commit,
            "nullifier": nullifier,
            "issued_at": issued_at,
            "expires_at": expires_at,
            "now": now,
            "attribute_handle_path": str(attribute_handle_path),
        },
    )
    return dict(out["credential"])


def anchor_issue(
    approval: Mapping[str, Any],
    credential: Mapping[str, Any],
    context: Mapping[str, Any],
    *,
    anchor_secret_path: Path,
    anchor_config_path: Path,
    aa_trust_config_path: Path,
    issued_at: int,
    expires_at: int,
    now: int,
) -> dict[str, Any]:
    # T2.1: trust roots, signing key, and clock are startup-pinned. Request
    # bodies no longer carry those values.
    out = _invoke(
        "anchor-issue",
        {
            "approval": dict(approval),
            "credential": dict(credential),
            "context": dict(context),
            "issued_at": issued_at,
            "expires_at": expires_at,
        },
        startup_args=[
            "--anchor-issuer-config",
            str(anchor_config_path),
            "--aa-trust-config",
            str(aa_trust_config_path),
            "--anchor-secret",
            str(anchor_secret_path),
            "--now",
            str(now),
        ],
    )
    return dict(out["anchor"])


def prove_credential(
    context: Mapping[str, Any],
    *,
    credential: Mapping[str, Any],
    attribute_handle_path: Path,
    holder_witness_path: Path,
    pk_path: Path,
    verifier_config_path: Path,
    now: int,
) -> ZkProof:
    out = _invoke(
        "prove-credential",
        {
            "context": dict(context),
            "credential": dict(credential),
            "attribute_handle_path": str(attribute_handle_path),
            "holder_witness_path": str(holder_witness_path),
            "pk_path": str(pk_path),
            "now": now,
        },
        verifier_config=verifier_config_path,
    )
    return ZkProof(
        proof_hex=out["proof_hex"],
        proof_bytes=out["proof_bytes"],
        public_inputs=dict(out["public_inputs"]),
        credential=dict(credential),
    )


def authorize_credential(
    payload: Mapping[str, Any],
    verifier_config_path: Path,
) -> dict[str, Any]:
    return _invoke(
        "gate-credential",
        dict(payload),
        verifier_config=verifier_config_path,
    )["result"]


def authorize_anchor(
    payload: Mapping[str, Any],
    verifier_config_path: Path,
    *,
    nullifier_db: Path,
    now: int,
) -> dict[str, Any]:
    # T2.1: normal gate consumes through a startup-pinned SQLite store and a
    # trusted clock; request db_path/now/skip_consume are ignored by the CLI.
    return _invoke(
        "gate-anchor",
        dict(payload),
        verifier_config=verifier_config_path,
        startup_args=["--nullifier-db", str(nullifier_db), "--now", str(now)],
    )["result"]


def verify_anchor_gate(
    payload: Mapping[str, Any],
    verifier_config_path: Path,
    *,
    now: int,
) -> dict[str, Any]:
    """Benchmark-only verification; never consumes a nullifier."""
    return _invoke(
        "verify-anchor",
        dict(payload),
        verifier_config=verifier_config_path,
        startup_args=["--now", str(now)],
    )["result"]


def map_fields(payload: Mapping[str, Any]) -> dict[str, Any]:
    return _invoke("map", dict(payload))


def store_row(db_path: Path, nullifier: str) -> dict[str, Any]:
    return _invoke("store", {"db_path": str(db_path), "nullifier": nullifier})


def now_ms() -> int:
    return time.time_ns() // 1_000_000
