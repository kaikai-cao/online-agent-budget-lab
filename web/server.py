from __future__ import annotations

import hmac
import ipaddress
import json
import re
import sqlite3
import uuid
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Mapping
from urllib.parse import urlparse

from online_budget.executor import ToolExecutionDenied
from online_budget.tool_binding import arguments_digest

from .errors import (
    BadRequest,
    Conflict,
    DuplicateId,
    ExecutionDenied,
    IdempotencyConflict,
    InvalidReference,
    MethodNotAllowed,
    NotFound,
    NotImplemented,
    PayloadTooLarge,
    RuntimeProfileRejected,
    ServiceNotReady,
    Unauthorized,
    UnsupportedMediaType,
    WebError,
)
from .store import WebStore
from .validation import (
    canonical_json_bytes,
    optional_hex,
    optional_int,
    optional_string,
    optional_uuid,
    parse_rfc3339_utc,
    require_hex,
    require_int,
    require_string,
    require_uuid,
    sha256_hex,
    utc_now,
    validate_scope,
)
from .proof_cli import ProofCliRunner
from .proof_service import (
    MalformedProofRequest,
    ProofRuntimeFailure,
    validate_proof_verify_request,
    verify_with_runner,
)

MAX_BODY_BYTES = 1_048_576
DEFAULT_ROOT_TASK_COMMITMENT = sha256_hex(b"P2_5_1_WEB1A_ROOT_TASK_PIN_V1")
_IDEMPOTENCY_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


@dataclass(frozen=True)
class GatewayConfig:
    token: str
    actor_id: str = "local-web-operator"
    db_path: Path = Path("web/data/gateway.sqlite3")
    root_task_commitment: str = DEFAULT_ROOT_TASK_COMMITMENT
    app_dir: Path = field(default_factory=lambda: Path(__file__).with_name("app"))
    proof_cli_config: Any = None
    proof_runner: Any = None
    runtime_service: Any = None


class WebGateway:
    def __init__(self, config: GatewayConfig):
        if not config.token or not config.token.strip():
            raise ValueError("WEB_GATEWAY_TOKEN must be a non-empty environment value")
        if not isinstance(config.actor_id, str) or not config.actor_id.strip():
            raise ValueError("actor_id must be a non-empty server-side identity")
        if not re.fullmatch(r"[0-9a-fA-F]+", config.root_task_commitment):
            raise ValueError("root_task_commitment must be a hex string")
        self.config = config
        self.store = WebStore(config.db_path)
        self.store.initialize()
        if config.proof_runner is not None:
            self.proof_runner = config.proof_runner
        elif config.proof_cli_config is not None:
            try:
                self.proof_runner = ProofCliRunner(config.proof_cli_config)
            except Exception:
                self.proof_runner = None
        else:
            self.proof_runner = None
        self.runtime_service = config.runtime_service


class WebGatewayServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address: tuple[str, int], gateway: WebGateway):
        host = server_address[0]
        try:
            loopback = ipaddress.ip_address(host).is_loopback
        except (ValueError, TypeError):
            loopback = False
        if not loopback:
            raise ValueError("Web Gateway requires an explicit loopback IP literal")
        self.gateway = gateway
        super().__init__(server_address, WebRequestHandler)


class WebRequestHandler(BaseHTTPRequestHandler):
    server: WebGatewayServer
    protocol_version = "HTTP/1.1"

    _STATIC = {
        "/": ("index.html", "text/html; charset=utf-8"),
        "/app.js": ("app.js", "text/javascript; charset=utf-8"),
        "/style.css": ("style.css", "text/css; charset=utf-8"),
    }

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    # ---------- HTTP primitives ----------

    def _send_bytes(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _send_json(self, status: int, payload: Any) -> None:
        body = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        self._send_bytes(status, body, "application/json; charset=utf-8")

    def _send_error(self, error: WebError, request_id: str | None) -> None:
        effective_request_id = error.request_id or request_id
        payload = {
            "ok": False,
            "error": {
                "code": error.code,
                "message": error.message,
                "stage": error.stage,
                "request_id": effective_request_id,
            },
        }
        self._send_json(error.http_status, payload)

    def _request_id(self) -> str:
        candidate = self.headers.get("X-Request-ID")
        if candidate:
            try:
                return str(uuid.UUID(candidate))
            except (ValueError, AttributeError, TypeError):
                pass
        return str(uuid.uuid4())

    def _authenticate(self) -> None:
        header = self.headers.get("Authorization", "")
        parts = header.split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
            raise Unauthorized("missing or malformed bearer credential")
        supplied = parts[1].strip()
        if not hmac.compare_digest(supplied, self.server.gateway.config.token):
            raise Unauthorized("invalid bearer credential")

    def _drain_request_body(self, length: int) -> None:
        remaining = length
        while remaining > 0:
            chunk = self.rfile.read(min(65536, remaining))
            if not chunk:
                break
            remaining -= len(chunk)

    def _read_json(self, error_type: type[WebError] = BadRequest) -> dict[str, Any]:
        content_lengths = self.headers.get_all("Content-Length", [])
        if len(content_lengths) != 1 or self.headers.get_all("Transfer-Encoding", []):
            self.close_connection = True
            raise error_type("exactly one Content-Length is required; Transfer-Encoding is unsupported")
        try:
            length = int(content_lengths[0])
        except (TypeError, ValueError):
            self.close_connection = True
            raise error_type("Content-Length is invalid")
        if length < 1:
            self.close_connection = True
            raise error_type("request body length must be positive")
        if length > MAX_BODY_BYTES:
            self._drain_request_body(length)
            self.close_connection = True
            raise PayloadTooLarge("request body exceeds configured limit")
        media_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        if media_type != "application/json":
            self._drain_request_body(length)
            self.close_connection = True
            raise UnsupportedMediaType("Content-Type must be application/json")
        raw = self.rfile.read(length)
        if len(raw) != length:
            self.close_connection = True
            raise error_type("request body is incomplete")
        try:
            value = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise error_type("request body must be valid UTF-8 JSON")
        if not isinstance(value, dict):
            raise error_type("request body must be a JSON object")
        return value

    def _verify_proof(self, request_id: str) -> None:
        if self.server.gateway.proof_runner is None:
            raise ProofRuntimeFailure("proof verification service is not ready")
        payload = self._read_json(MalformedProofRequest)
        validate_proof_verify_request(payload)
        outcome = verify_with_runner(self.server.gateway.proof_runner, payload, request_id)
        self._send_json(200, outcome)

    # ---------- Task execution ----------

    def _authorize_task(self, task_id: str, request_id: str) -> None:
        service = self.server.gateway.runtime_service
        if service is None:
            raise NotImplemented("runtime execution service is not configured")
        canonical_id = require_uuid(task_id, "id")
        body = self._read_json(BadRequest)
        if not isinstance(body, Mapping) or set(body) != {"arguments", "proof_bundle"}:
            raise BadRequest("authorize body must contain exactly arguments and proof_bundle")
        arguments = body["arguments"]
        proof_bundle = body["proof_bundle"]
        if not isinstance(arguments, Mapping) or not isinstance(proof_bundle, Mapping):
            raise BadRequest("arguments and proof_bundle must be JSON objects")
        with self.server.gateway.store.connection() as connection:
            task = self.server.gateway.store.get_task(connection, canonical_id)
        if task is None:
            raise NotFound("task not found")
        supplied_digest = arguments_digest(dict(arguments))
        if supplied_digest.startswith("sha256:"):
            supplied_digest = supplied_digest[7:]
        if supplied_digest != task["arguments_digest"]:
            self._record_execution_audit(
                request_id=request_id, task=task, result="DENIED",
                details={"reason": "arguments digest does not match the stored task"},
            )
            raise BadRequest("arguments do not match the stored task arguments_digest")

        from .runtime_execution import RuntimeProfileError

        try:
            outcome = service.execute(task=task, arguments=arguments, proof_bundle=proof_bundle)
        except ToolExecutionDenied as exc:
            self._record_execution_audit(
                request_id=request_id, task=task, result="DENIED",
                details={"reason": str(exc)},
            )
            raise ExecutionDenied(str(exc)) from None
        except RuntimeProfileError as exc:
            self._record_execution_audit(
                request_id=request_id, task=task, result="DENIED",
                details={"reason": str(exc)},
            )
            raise RuntimeProfileRejected(str(exc)) from None

        self._record_execution_audit(
            request_id=request_id, task=task, result="EXECUTED",
            details={
                "agent_id": outcome["agent_id"],
                "root_id": outcome["root_id"],
                "tool_name": outcome["tool_name"],
                "gate_decision": "ALLOW",
            },
        )
        self._send_json(200, {
            "ok": True,
            "task_id": canonical_id,
            "operation_id": outcome["operation_id"],
            "agent_id": outcome["agent_id"],
            "root_id": outcome["root_id"],
            "tool_name": outcome["tool_name"],
            "status": "EXECUTED",
            "result": outcome["result"],
        })

    def _record_execution_audit(self, *, request_id: str, task: Mapping[str, Any],
                                result: str, details: Mapping[str, Any]) -> None:
        with self.server.gateway.store.connection() as connection:
            self.server.gateway.store.insert_audit(
                connection,
                actor=self.server.gateway.config.actor_id,
                request_id=request_id,
                operation="AUTHORIZE_TASK",
                entity_id=str(task["id"]),
                result=result,
                details={
                    "task_id": str(task["id"]),
                    "assigned_agent_id": task.get("assigned_agent_id"),
                    "tool_name": task.get("op"),
                    **dict(details),
                },
            )

    def _idempotency_key(self) -> str:
        key = self.headers.get("Idempotency-Key", "")
        if not _IDEMPOTENCY_RE.fullmatch(key):
            raise BadRequest("Idempotency-Key header is required and must be 1-128 safe characters")
        return key

    def _create(
        self,
        operation: str,
        body: dict[str, Any],
        request_id: str,
        create_fn: Callable[[sqlite3.Connection, str], tuple[str, dict[str, Any]]],
    ) -> dict[str, Any]:
        key = self._idempotency_key()
        config = self.server.gateway.config
        actor = config.actor_id
        fingerprint = sha256_hex(
            canonical_json_bytes({"actor": actor, "operation": operation, "payload": body})
        )
        store = self.server.gateway.store
        with store.connection(immediate=True) as connection:
            existing = store.get_idempotency(
                connection, actor=actor, operation=operation, key=key
            )
            if existing is not None:
                if existing["request_fingerprint"] != fingerprint:
                    raise IdempotencyConflict("Idempotency-Key was already used with a different request")
                store.insert_audit(
                    connection,
                    actor=config.actor_id,
                    request_id=request_id,
                    operation=operation,
                    entity_id=existing["entity_id"],
                    result="IDEMPOTENT_REPLAY",
                    details={"entity_type": operation},
                )
                loaded = json.loads(existing["response_json"])
                return loaded if isinstance(loaded, dict) else {}
            entity_id, response = create_fn(connection, request_id)
            response_json = json.dumps(response, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            store.insert_idempotency(
                connection,
                actor=actor,
                operation=operation,
                key=key,
                entity_id=entity_id,
                fingerprint=fingerprint,
                response_json=response_json,
            )
            store.insert_audit(
                connection,
                actor=config.actor_id,
                request_id=request_id,
                operation=operation,
                entity_id=entity_id,
                result="CREATED",
                details={"entity_type": operation},
            )
            return response

    # ---------- Route helpers ----------

    def _serve_static(self, path: str) -> bool:
        if path not in self._STATIC:
            return False
        filename, content_type = self._STATIC[path]
        target = self.server.gateway.config.app_dir / filename
        if not target.is_file():
            raise NotFound("static resource not found")
        self._send_bytes(200, target.read_bytes(), content_type)
        return True

    def _create_agent(self, body: dict[str, Any], request_id: str) -> dict[str, Any]:
        def create(connection: sqlite3.Connection, rid: str) -> tuple[str, dict[str, Any]]:
            agent_id = str(uuid.uuid4())
            now = utc_now()
            agent = {
                "id": agent_id,
                "name": require_string(body.get("name"), "name"),
                "owner_id": require_uuid(body.get("owner_id"), "owner_id"),
                "public_key_ref": require_string(body.get("public_key_ref"), "public_key_ref"),
                "agent_commitment": optional_hex(body.get("agent_commitment"), "agent_commitment"),
                "status": "ACTIVE",
                "created_at": now,
                "updated_at": now,
            }
            self.server.gateway.store.insert_agent(connection, agent)
            return agent_id, agent

        return self._create("CREATE_AGENT", body, request_id, create)

    @staticmethod
    def _delegation_projection(record: dict[str, Any]) -> dict[str, Any]:
        """Return the Web-1A read-only delegation response projection.

        These fields are not database columns: every record returned by this
        API already exists in the store (``record_created`` is true), and
        Web-1A does not verify delegation signatures
        (``cryptographic_authorization_verified`` is false).
        """

        response = dict(record)
        response["record_created"] = True
        response["cryptographic_authorization_verified"] = False
        return response

    def _create_delegation(self, body: dict[str, Any], request_id: str) -> dict[str, Any]:
        def create(connection: sqlite3.Connection, rid: str) -> tuple[str, dict[str, Any]]:
            store = self.server.gateway.store
            parent_id = require_uuid(body.get("parent_agent_id"), "parent_agent_id")
            child_id = require_uuid(body.get("child_agent_id"), "child_agent_id")
            credential_id = require_uuid(body.get("credential_id"), "credential_id")
            scope = validate_scope(body.get("scope"))
            path_depth = require_int(body.get("path_depth"), "path_depth", minimum=0)
            max_depth = require_int(body.get("max_depth"), "max_depth", minimum=1, maximum=4)
            if path_depth > max_depth:
                raise BadRequest("path_depth must not exceed max_depth")
            expiry = parse_rfc3339_utc(body.get("expiry"), "expiry")
            policy_version = require_int(body.get("policy_version"), "policy_version", minimum=1)
            cost_cap = require_int(body.get("cost_cap"), "cost_cap", minimum=0, int64=True)
            supplied_commitment = body.get("parent_credential_commitment")
            if supplied_commitment is None:
                parent_commitment = sha256_hex(
                    b"P2_5_1_WEB1A_UNVERIFIED_PARENT_CREDENTIAL_REF_V1\0" + credential_id.encode("utf-8")
                )
            else:
                parent_commitment = require_hex(supplied_commitment, "parent_credential_commitment")
            if store.get_agent(connection, parent_id) is None:
                raise InvalidReference("parent_agent_id does not reference an existing Agent")
            if store.get_agent(connection, child_id) is None:
                raise InvalidReference("child_agent_id does not reference an existing Agent")
            delegation_id = str(uuid.uuid4())
            record = {
                "id": delegation_id,
                "parent_agent_id": parent_id,
                "child_agent_id": child_id,
                "credential_id": credential_id,
                "parent_credential_commitment": parent_commitment,
                "path_depth": path_depth,
                "remaining_depth": max_depth - path_depth,
                "max_depth": max_depth,
                "expiry": expiry,
                "policy_version": policy_version,
                "cost_cap": cost_cap,
                "scope": scope,
                "status": "DRAFT",
                "created_at": utc_now(),
            }
            store.insert_delegation(connection, record)
            return delegation_id, self._delegation_projection(record)

        return self._create("CREATE_DELEGATION", body, request_id, create)

    def _create_task(self, body: dict[str, Any], request_id: str) -> dict[str, Any]:
        def create(connection: sqlite3.Connection, rid: str) -> tuple[str, dict[str, Any]]:
            store = self.server.gateway.store
            if "parent_task_id" not in body:
                raise BadRequest("parent_task_id is required and may be null")
            parent_id = optional_uuid(body.get("parent_task_id"), "parent_task_id")
            subtask_index = optional_int(body.get("subtask_index"), "subtask_index", minimum=0)
            assigned_agent_id = optional_uuid(body.get("assigned_agent_id"), "assigned_agent_id")
            if subtask_index is not None and parent_id is None:
                raise BadRequest("subtask_index requires parent_task_id")
            op = require_string(body.get("op"), "op")
            target = require_string(body.get("target"), "target")
            resource = require_string(body.get("resource"), "resource")
            role = optional_string(body.get("role"), "role")
            requested_cost = require_int(body.get("requested_cost"), "requested_cost", minimum=0, int64=True)
            arguments_digest = require_hex(body.get("arguments_digest"), "arguments_digest")
            if parent_id is not None and store.get_task(connection, parent_id) is None:
                raise InvalidReference("parent_task_id does not reference an existing Task")
            if assigned_agent_id is not None and store.get_agent(connection, assigned_agent_id) is None:
                raise InvalidReference("assigned_agent_id does not reference an existing Agent")
            task_id = str(uuid.uuid4())
            root_commitment = self.server.gateway.config.root_task_commitment
            if parent_id is not None:
                parent = store.get_task(connection, parent_id)
                if parent is None:
                    raise InvalidReference("parent_task_id does not reference an existing Task")
                root_commitment = parent["root_task_commitment"]
            base = {
                "id": task_id,
                "parent_task_id": parent_id,
                "subtask_index": subtask_index,
                "op": op,
                "target": target,
                "resource": resource,
                "role": role,
                "requested_cost": requested_cost,
                "arguments_digest": arguments_digest,
            }
            task_commitment = sha256_hex(b"P2_5_1_WEB1A_TASK_COMMIT_V1\0" + canonical_json_bytes(base))
            subtask_commitment = None
            if parent_id is not None:
                subtask_commitment = sha256_hex(
                    b"P2_5_1_WEB1A_SUBTASK_COMMIT_V1\0"
                    + canonical_json_bytes(
                        {
                            "parent_task_id": parent_id,
                            "subtask_index": subtask_index,
                            "task_commitment": task_commitment,
                        }
                    )
                )
            assignment_commitment = None
            if assigned_agent_id is not None:
                assignment_commitment = sha256_hex(
                    b"P2_5_1_WEB1A_ASSIGNMENT_COMMIT_V1\0"
                    + canonical_json_bytes(
                        {"task_id": task_id, "assigned_agent_id": assigned_agent_id, "task_commitment": task_commitment}
                    )
                )
            record = {
                "id": task_id,
                "parent_task_id": parent_id,
                "subtask_index": subtask_index,
                "root_task_commitment": root_commitment,
                "subtask_commitment": subtask_commitment,
                "assignment_commitment": assignment_commitment,
                "task_commitment": task_commitment,
                "assigned_agent_id": assigned_agent_id,
                "op": op,
                "target": target,
                "resource": resource,
                "role": role,
                "requested_cost": requested_cost,
                "arguments_digest": arguments_digest,
                "status": "ASSIGNED" if assigned_agent_id is not None else "DRAFT",
                "created_at": utc_now(),
            }
            store.insert_task(connection, record)
            response = dict(record)
            response["record_created"] = True
            response["cryptographic_authorization_verified"] = False
            return task_id, response

        return self._create("CREATE_TASK", body, request_id, create)

    def _get_by_id(self, kind: str, entity_id: str) -> dict[str, Any]:
        canonical_id = require_uuid(entity_id, "id")
        with self.server.gateway.store.connection() as connection:
            if kind == "agent":
                record = self.server.gateway.store.get_agent(connection, canonical_id)
            elif kind == "delegation":
                record = self.server.gateway.store.get_delegation(connection, canonical_id)
            else:
                record = self.server.gateway.store.get_task(connection, canonical_id)
        if record is None:
            raise NotFound(f"{kind} not found")
        if kind == "delegation":
            return self._delegation_projection(record)
        return record

    def _list(self, kind: str) -> list[dict[str, Any]]:
        with self.server.gateway.store.connection() as connection:
            if kind == "agent":
                return self.server.gateway.store.list_agents(connection)
            if kind == "delegation":
                return [
                    self._delegation_projection(item)
                    for item in self.server.gateway.store.list_delegations(connection)
                ]
            if kind == "task":
                return self.server.gateway.store.list_tasks(connection)
            return self.server.gateway.store.list_audit(connection)

    # ---------- Dispatch ----------

    def _dispatch_get(self, parts: list[str]) -> None:
        if parts == ["health"]:
            self._send_json(200, {"ok": True, "service": "web-gateway", "stage": "Web-1A"})
            return
        if parts == ["audit"]:
            self._send_json(200, self._list("audit"))
            return
        if parts == ["agents"]:
            self._send_json(200, self._list("agent"))
            return
        if len(parts) == 2 and parts[0] == "agents":
            self._send_json(200, self._get_by_id("agent", parts[1]))
            return
        if parts == ["delegations"]:
            self._send_json(200, self._list("delegation"))
            return
        if len(parts) == 2 and parts[0] == "delegations":
            self._send_json(200, self._get_by_id("delegation", parts[1]))
            return
        if parts == ["tasks"]:
            self._send_json(200, self._list("task"))
            return
        if len(parts) == 2 and parts[0] == "tasks":
            self._send_json(200, self._get_by_id("task", parts[1]))
            return
        if parts and parts[0] in {"proofs", "resources", "allocations", "executions", "journal"}:
            raise ServiceNotReady("endpoint is defined in the C.0 contract but not implemented in Web-1A")
        if parts and parts[0] == "v1":
            raise ServiceNotReady("existing D9 Coordinator API is a separate service and is not proxied by Web-1A")
        raise NotFound("unknown endpoint")

    def _dispatch_post(self, parts: list[str], request_id: str) -> None:
        if parts == ["agents"]:
            self._send_json(201, self._create_agent(self._read_json(), request_id))
            return
        if parts == ["delegations"]:
            self._send_json(201, self._create_delegation(self._read_json(), request_id))
            return
        if parts == ["tasks"]:
            self._send_json(201, self._create_task(self._read_json(), request_id))
            return
        if len(parts) == 3 and parts[0] == "tasks" and parts[2] == "authorize":
            self._authorize_task(parts[1], request_id)
            return
        if parts == ["proofs", "verify"]:
            self._verify_proof(request_id)
            return
        if parts and parts[0] in {"proofs", "resources", "allocations", "executions", "journal"}:
            raise ServiceNotReady("endpoint is defined in the C.0 contract but not implemented in Web-1A")
        if parts and parts[0] == "v1":
            raise ServiceNotReady("existing D9 Coordinator API is a separate service and is not proxied by Web-1A")
        raise NotFound("unknown endpoint")

    def _handle(self, method: str) -> None:
        request_id = self._request_id()
        try:
            if method not in {"GET", "POST"}:
                raise MethodNotAllowed("HTTP method is not supported")
            path = urlparse(self.path).path
            if method == "GET" and self._serve_static(path):
                return
            if not (method == "GET" and path == "/health"):
                self._authenticate()
            parts = [segment for segment in path.strip("/").split("/") if segment]
            if method == "GET":
                self._dispatch_get(parts)
            else:
                self._dispatch_post(parts, request_id)
        except WebError as exc:
            exc.request_id = exc.request_id or request_id
            self._send_error(exc, request_id)
        except sqlite3.IntegrityError as exc:
            message = str(exc)
            if "FOREIGN KEY" in message.upper():
                error: WebError = InvalidReference("referenced entity does not exist")
            elif "UNIQUE" in message.upper() or "PRIMARY KEY" in message.upper():
                error = DuplicateId("entity id already exists")
            else:
                error = Conflict("database constraint rejected the write")
            error.request_id = request_id
            self._send_error(error, request_id)
        except Exception:
            error = WebError("internal Web Gateway error")
            error.request_id = request_id
            self._send_error(error, request_id)

    def do_GET(self) -> None:
        self._handle("GET")

    def do_POST(self) -> None:
        self._handle("POST")

    def do_PUT(self) -> None:
        self._handle("PUT")

    def do_PATCH(self) -> None:
        self._handle("PATCH")

    def do_DELETE(self) -> None:
        self._handle("DELETE")


def serve(gateway: WebGateway, host: str = "127.0.0.1", port: int = 8080) -> None:
    server = WebGatewayServer((host, port), gateway)
    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
