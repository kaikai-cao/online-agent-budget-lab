from __future__ import annotations

import argparse
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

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
from web.server import DEFAULT_ROOT_TASK_COMMITMENT, GatewayConfig, WebGateway, serve  # noqa: E402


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
    config = GatewayConfig(
        token=token,
        actor_id=os.environ.get("WEB_GATEWAY_ACTOR_ID", "local-web-operator"),
        db_path=db_path,
        root_task_commitment=os.environ.get("WEB_ROOT_TASK_COMMITMENT", DEFAULT_ROOT_TASK_COMMITMENT),
        app_dir=ROOT / "web" / "app",
        proof_runner=proof_runner,
        runtime_service=runtime_service,
    )
    gateway = WebGateway(config)
    print(f"Web-1A gateway listening on http://{args.host}:{args.port}")
    print("Token is read from the environment only and is never logged.")
    serve(gateway, host=args.host, port=args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
