from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # noqa: E402
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from online_budget.parent_delegation_runtime import (  # noqa: E402
    ParentDelegationTrustConfigError,
    load_parent_delegation_trust_config,
    validate_parent_delegation_trust,
)
from web.proof_service import load_proof_runner_from_env  # noqa: E402
from web.runtime_execution import (  # noqa: E402
    RuntimeExecutionService,
    RuntimeProfileError,
    load_runtime_profiles,
)
from online_budget.root_task_mapping_authority import (  # noqa: E402
    RootTaskMappingAuthority,
)
from web.server import DEFAULT_ROOT_TASK_COMMITMENT, GatewayConfig, WebGateway, serve  # noqa: E402

ENV_MAPPING_DB_PATH = "WEB_ROOT_TASK_MAPPING_DB_PATH"
ENV_MAPPING_ISSUER_KEY_ID = "WEB_ROOT_TASK_MAPPING_ISSUER_KEY_ID"
ENV_MAPPING_ISSUER_SEED_HEX = "WEB_ROOT_TASK_MAPPING_ISSUER_SEED_HEX"
ENV_MAPPING_TRUSTED_KEYS = "WEB_ROOT_TASK_MAPPING_TRUSTED_KEYS"


class RootTaskMappingConfigError(ValueError):
    """Raised when the pinned Authority configuration is malformed."""


def load_root_task_mapping_authority(
    environ: dict[str, str] | os._Environ[str], root: Path
) -> RootTaskMappingAuthority | None:
    """Build the Authority from deployment env, or return ``None`` when unset.

    All four variables are required together: a partially configured Authority
    is a startup error rather than a silent downgrade.
    """
    present = {
        name: environ.get(name)
        for name in (
            ENV_MAPPING_DB_PATH,
            ENV_MAPPING_ISSUER_KEY_ID,
            ENV_MAPPING_ISSUER_SEED_HEX,
            ENV_MAPPING_TRUSTED_KEYS,
        )
    }
    if all(not (value or "").strip() for value in present.values()):
        return None
    missing = [name for name, value in present.items() if not (value or "").strip()]
    if missing:
        raise RootTaskMappingConfigError(
            "root task mapping configuration is incomplete: " + ", ".join(sorted(missing))
        )

    db_path = Path(present[ENV_MAPPING_DB_PATH].strip())
    if not db_path.is_absolute():
        db_path = root / db_path
    try:
        seed = bytes.fromhex(present[ENV_MAPPING_ISSUER_SEED_HEX].strip())
    except ValueError as exc:
        raise RootTaskMappingConfigError("issuer seed is not hex") from exc
    if len(seed) != 32:
        raise RootTaskMappingConfigError("issuer seed must be 32 bytes")
    try:
        pins_raw = json.loads(present[ENV_MAPPING_TRUSTED_KEYS])
    except json.JSONDecodeError as exc:
        raise RootTaskMappingConfigError("trusted keys are not valid JSON") from exc
    if not isinstance(pins_raw, dict) or not pins_raw:
        raise RootTaskMappingConfigError("trusted keys must be a non-empty JSON object")
    pins: dict[str, Ed25519PublicKey] = {}
    for key_id, value in pins_raw.items():
        if not isinstance(key_id, str) or not isinstance(value, str):
            raise RootTaskMappingConfigError("trusted key entries must be strings")
        try:
            raw = bytes.fromhex(value)
        except ValueError as exc:
            raise RootTaskMappingConfigError(
                f"trusted key {key_id} is not hex"
            ) from exc
        if len(raw) != 32:
            raise RootTaskMappingConfigError(f"trusted key {key_id} must be 32 bytes")
        pins[key_id] = Ed25519PublicKey.from_public_bytes(raw)
    try:
        return RootTaskMappingAuthority(
            db_path,
            issuer_key_id=present[ENV_MAPPING_ISSUER_KEY_ID].strip(),
            signing_key=Ed25519PrivateKey.from_private_bytes(seed),
            trusted_issuer_keys=pins,
        )
    except Exception as exc:  # fail closed on any Authority construction error
        raise RootTaskMappingConfigError(
            f"root task mapping authority is invalid: {type(exc).__name__}"
        ) from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="P2.5.1 Web-1A local Web Gateway")
    parser.add_argument("--host", default=os.environ.get("WEB_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("WEB_PORT", "8080")))
    args = parser.parse_args(argv)

    token = os.environ.get("WEB_GATEWAY_TOKEN", "")
    if not token.strip():
        print("WEB_GATEWAY_TOKEN environment variable is required", file=sys.stderr)
        return 2

    db_path = Path(os.environ.get("WEB_DB_PATH", "web/data/gateway.sqlite3"))
    if not db_path.is_absolute():
        db_path = ROOT / db_path
    proof_runner = load_proof_runner_from_env(os.environ, ROOT)
    try:
        parent_delegation_trust = load_parent_delegation_trust_config(
            os.environ, ROOT
        )
    except ParentDelegationTrustConfigError as exc:
        print(
            f"Parent delegation trust configuration is invalid: {exc}",
            file=sys.stderr,
        )
        return 2
    if parent_delegation_trust is not None:
        try:
            validate_parent_delegation_trust(
                parent_delegation_trust, now=int(time.time())
            )
        except Exception as exc:
            print(
                f"Parent delegation trust configuration is invalid: {exc}",
                file=sys.stderr,
            )
            return 2
    try:
        profiles = load_runtime_profiles(os.environ, ROOT)
    except RuntimeProfileError as exc:
        print(f"Runtime Profile configuration is invalid: {exc}", file=sys.stderr)
        return 2
    runtime_service = None
    if profiles:
        if proof_runner is None:
            print(
                "WEB_RUNTIME_PROFILES requires the official proof CLI configuration",
                file=sys.stderr,
            )
            return 2
        runtime_service = RuntimeExecutionService(
            profiles=profiles,
            verifier=proof_runner,
            parent_delegation_trust=parent_delegation_trust,
        )
    try:
        root_task_mapping_authority = load_root_task_mapping_authority(os.environ, ROOT)
    except RootTaskMappingConfigError as exc:
        print(f"Root task mapping configuration is invalid: {exc}", file=sys.stderr)
        return 2
    config = GatewayConfig(
        token=token,
        actor_id=os.environ.get("WEB_GATEWAY_ACTOR_ID", "local-web-operator"),
        db_path=db_path,
        root_task_commitment=os.environ.get("WEB_ROOT_TASK_COMMITMENT", DEFAULT_ROOT_TASK_COMMITMENT),
        app_dir=ROOT / "web" / "app",
        proof_runner=proof_runner,
        runtime_service=runtime_service,
        root_task_mapping_authority=root_task_mapping_authority,
    )
    gateway = WebGateway(config)
    print(f"Web-1A gateway listening on http://{args.host}:{args.port}")
    print("Token is read from the environment only and is never logged.")
    serve(gateway, host=args.host, port=args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
