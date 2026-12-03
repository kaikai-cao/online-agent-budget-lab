from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from web.proof_service import load_proof_runner_from_env  # noqa: E402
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
    config = GatewayConfig(
        token=token,
        actor_id=os.environ.get("WEB_GATEWAY_ACTOR_ID", "local-web-operator"),
        db_path=db_path,
        root_task_commitment=os.environ.get("WEB_ROOT_TASK_COMMITMENT", DEFAULT_ROOT_TASK_COMMITMENT),
        app_dir=ROOT / "web" / "app",
        proof_runner=proof_runner,
    )
    gateway = WebGateway(config)
    print(f"Web-1A gateway listening on http://{args.host}:{args.port}")
    print("Token is read from the environment only and is never logged.")
    serve(gateway, host=args.host, port=args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
