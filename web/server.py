from __future__ import annotations

import base64
import binascii
import hmac
import ipaddress
import json
import re
import sqlite3
import threading
import uuid
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Mapping
from urllib.parse import urlparse

from online_budget.executor import DispatchAdmissionDenied, ToolExecutionDenied
from online_budget.parent_delegation import (
    ParentDelegationError,
    decode_parent_delegation_wire,
    parent_delegation_digest,
)
from online_budget.root_task_mapping_authority import (
    RootTaskDescription,
    RootTaskMappingError,
)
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
from .runtime_execution import AuthorizationEffectDenied

MAX_BODY_BYTES = 1_048_576
DEFAULT_ROOT_TASK_COMMITMENT = sha256_hex(b"P2_5_1_WEB1A_ROOT_TASK_PIN_V1")
_IDEMPOTENCY_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")

# PAPER-PC-1A-T3: Authorization Attempt terminal/in-flight state sets.
_RETRYABLE_STATES = frozenset({"RECEIVED", "GATE_PASSED"})
_IN_FLIGHT_STATES = frozenset({"BUDGET_SUBMITTING", "DISPATCH_SUBMITTING"})
_TERMINAL_STATES = frozenset({"COMPLETED", "FAILED_TERMINAL", "UNKNOWN"})

# PAPER-PC-1A-T3-R1: minimum structure of a Coordinator BudgetReceipt that may
# be recovered from Web Evidence. The Executor still performs full signature
# and binding verification after this sanity check.
_BUDGET_RECEIPT_ENVELOPE_FIELDS = frozenset({"payload", "signature_b64"})
_BUDGET_RECEIPT_PAYLOAD_FIELDS = frozenset({
    "receipt_version", "coordinator_id", "coordinator_key_id", "global_budget_id",
    "global_sequence", "gateway_id", "lease_id", "global_lease_grant_digest",
    "execution_grant_digest", "operation_id", "request_digest", "lease_used_count",
    "global_used_count", "committed_at",
})


class _AuthorizationConflict(Exception):
    """Maps to HTTP 409 with an explicit state in the response body."""

    def __init__(self, code: str, state: str | None, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.state = state
        self.message = message


def _lookup_failure_kind(exc: BaseException) -> str:
    """Classify a read-only Coordinator Lookup failure without inferring effect."""
    if isinstance(exc, TimeoutError):
        return "TIMEOUT"
    if isinstance(exc, ConnectionError):
        return "CONNECTION_LOST"
    return "DIAGNOSTIC"


def _strict_b64decode(value: Any, field: str) -> bytes:
    """Strict Base64: reject non-canonical encodings and illegal characters."""
    if not isinstance(value, str) or not value:
        raise BadRequest(f"{field} must be a non-empty base64 string")
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise BadRequest(f"{field} is not valid base64") from None
    # Canonical form check: re-encoding must reproduce the exact input.
    if base64.b64encode(raw).decode("ascii") != value:
        raise BadRequest(f"{field} is not canonical base64")
    return raw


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
    # P6-C-2-1: optional Trusted Root Task Mapping Authority. When present, a
    # root Task's `root_task_commitment` is derived from the Authority-issued
    # canonical commitment instead of the deployment-wide pinned constant.
    root_task_mapping_authority: Any = None


class AuthorizationCoordinator:
    """Owns the Web authorization state machine, CAS transitions and evidence.

    All state/evidence writes go through ``WebStore.connection(immediate=True)``
    with CAS on ``(state, state_version)``. External Coordinator/Executor calls
    are never made inside a SQLite write transaction; hooks persist intent, the
    external call happens after COMMIT, then a second transaction persists the
    confirmed effect.
    """

    def __init__(self, gateway: "WebGateway") -> None:
        self.gateway = gateway
        self.store = gateway.store
        # Per-Task in-process locks for ThreadingHTTPServer concurrency. A lock
        # is held across the whole authorization attempt so a concurrent HTTP
        # request cannot re-trigger consume/dispatch while one is in flight.
        self._task_locks: dict[str, threading.Lock] = {}
        self._locks_guard = threading.Lock()
        self._inflight: set[str] = set()

    def lock_for(self, task_id: str) -> threading.Lock:
        with self._locks_guard:
            lock = self._task_locks.get(task_id)
            if lock is None:
                lock = threading.Lock()
                self._task_locks[task_id] = lock
            return lock

    @staticmethod
    def _evidence_digest(payload: dict[str, Any]) -> str:
        body = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return sha256_hex(body.encode("utf-8"))

    @staticmethod
    def _budget_receipt_shape_valid(receipt: Any, operation_id: str) -> bool:
        if not isinstance(receipt, Mapping) or set(receipt) != _BUDGET_RECEIPT_ENVELOPE_FIELDS:
            return False
        payload = receipt.get("payload")
        if not isinstance(payload, Mapping):
            return False
        if set(payload) != _BUDGET_RECEIPT_PAYLOAD_FIELDS:
            return False
        signature = receipt.get("signature_b64")
        if not isinstance(signature, str) or not signature:
            return False
        if payload.get("operation_id") != operation_id:
            return False
        if payload.get("receipt_version") != 1:
            return False
        for name in ("coordinator_id", "coordinator_key_id", "global_budget_id",
                     "gateway_id", "lease_id", "global_lease_grant_digest",
                     "execution_grant_digest", "request_digest", "operation_id"):
            if not isinstance(payload.get(name), str) or not payload[name]:
                return False
        for name in ("global_sequence", "lease_used_count", "global_used_count"):
            value = payload.get(name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                return False
        committed_at = payload.get("committed_at")
        return isinstance(committed_at, int) and not isinstance(committed_at, bool) and committed_at >= 0

    def verified_budget_receipt_from_evidence(
        self, connection: sqlite3.Connection, attempt: Mapping[str, Any],
    ) -> tuple[dict[str, Any] | None, str | None]:
        """Recover a strong LOOKUP_RECEIPT from append-only Web Evidence.

        Returns (receipt, None) on success, otherwise (None, stable_reason).
        Weak/diagnostic evidence is never treated as a successful receipt.
        """
        rows = connection.execute(
            """SELECT evidence_payload, evidence_digest FROM authorization_effect_evidence
               WHERE authorization_id=? AND effect_type='BUDGET'
                 AND effect_status='CONFIRMED_APPLIED'
                 AND evidence_kind='LOOKUP_RECEIPT'
                 AND verification_status='VERIFIED'
                 AND lookup_operation_id=?
               ORDER BY observed_at DESC, evidence_id DESC""",
            (attempt["authorization_id"], attempt["operation_id"]),
        ).fetchall()
        if not rows:
            return None, "NO_VERIFIED_LOOKUP_RECEIPT"
        last_reason = "LOOKUP_RECEIPT_REJECTED"
        for row in rows:
            try:
                payload = json.loads(row["evidence_payload"])
            except (TypeError, ValueError):
                last_reason = "EVIDENCE_JSON_INVALID"
                continue
            if not isinstance(payload, Mapping):
                last_reason = "EVIDENCE_PAYLOAD_NOT_OBJECT"
                continue
            evidence_payload = dict(payload)
            if self._evidence_digest(evidence_payload) != row["evidence_digest"]:
                last_reason = "EVIDENCE_DIGEST_MISMATCH"
                continue
            receipt = evidence_payload.get("budget_receipt")
            if not self._budget_receipt_shape_valid(receipt, attempt["operation_id"]):
                last_reason = "BUDGET_RECEIPT_SHAPE_INVALID"
                continue
            receipt_dict = dict(receipt)
            receipt_digest = sha256_hex(canonical_json_bytes(receipt_dict))
            if evidence_payload.get("budget_receipt_digest") != receipt_digest:
                last_reason = "BUDGET_RECEIPT_DIGEST_MISMATCH"
                continue
            if evidence_payload.get("verification_result") != "VERIFIED":
                last_reason = "LOOKUP_VERIFICATION_NOT_VERIFIED"
                continue
            return receipt_dict, None
        return None, last_reason

    def append_evidence(
        self, connection: sqlite3.Connection, *, authorization_id: str,
        effect_type: str, effect_status: str, evidence_kind: str,
        payload: dict[str, Any], verification_status: str = "VERIFIED",
        lookup_operation_id: str | None = None,
    ) -> None:
        self.store.append_effect_evidence(
            connection,
            record={
                "evidence_id": str(uuid.uuid4()),
                "authorization_id": authorization_id,
                "effect_type": effect_type,
                "effect_status": effect_status,
                "evidence_kind": evidence_kind,
                "lookup_operation_id": lookup_operation_id,
                "evidence_payload": json.dumps(
                    payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
                ),
                "evidence_digest": self._evidence_digest(payload),
                "observed_at": utc_now(),
                "verification_status": verification_status,
            },
        )

    def build_lifecycle(self, task_id: str, authorization_id: str) -> Any:
        """Return RuntimeLifecycleHooks bound to this attempt.

        Each hook opens its own BEGIN IMMEDIATE transaction, CAS-transitions the
        attempt and appends evidence atomically. Hook errors are raised so the
        caller fails closed.
        """
        from online_budget.agent_runtime import RuntimeLifecycleHooks
        store = self.store

        def gate_passed() -> None:
            with store.connection(immediate=True) as connection:
                attempt = store.get_authorization_attempt(connection, task_id)
                if attempt is None:
                    raise AuthorizationEffectDenied("attempt disappeared before gate hook")
                if attempt["state"] == "BUDGET_CONSUMED":
                    # A Preverified-Budget-Receipt resume re-runs the Gate and
                    # preflight but must not regress a confirmed budget effect.
                    self.append_evidence(
                        connection, authorization_id=authorization_id,
                        effect_type="BUDGET",
                        effect_status=attempt["budget_effect_status"],
                        evidence_kind="DIAGNOSTIC",
                        payload={"event": "GATE_PASSED_RESUME", "task_id": task_id},
                    )
                    return
                if attempt["state"] != "RECEIVED":
                    raise AuthorizationEffectDenied(
                        f"gate hook requires RECEIVED, got {attempt['state']}"
                    )
                ok = store.transition_authorization(
                    connection, task_id=task_id,
                    expected_state=attempt["state"], expected_version=attempt["state_version"],
                    new_state="GATE_PASSED",
                )
                if not ok:
                    raise AuthorizationEffectDenied("gate hook CAS conflict")
                self.append_evidence(
                    connection, authorization_id=authorization_id,
                    effect_type="BUDGET", effect_status="NOT_ATTEMPTED",
                    evidence_kind="DIAGNOSTIC",
                    payload={"event": "GATE_PASSED", "task_id": task_id},
                )

        def before_budget_request() -> None:
            with store.connection(immediate=True) as connection:
                attempt = store.get_authorization_attempt(connection, task_id)
                if attempt is None or attempt["state"] != "GATE_PASSED":
                    raise AuthorizationEffectDenied("budget intent requires GATE_PASSED")
                ok = store.transition_authorization(
                    connection, task_id=task_id,
                    expected_state="GATE_PASSED", expected_version=attempt["state_version"],
                    new_state="BUDGET_SUBMITTING", budget_effect_status="INTENT_RECORDED",
                )
                if not ok:
                    raise AuthorizationEffectDenied("budget intent CAS conflict")
                self.append_evidence(
                    connection, authorization_id=authorization_id,
                    effect_type="BUDGET", effect_status="INTENT_RECORDED",
                    evidence_kind="DIAGNOSTIC",
                    payload={
                        "event": "BUDGET_INTENT_COMMITTED", "task_id": task_id,
                        "operation_id": attempt["operation_id"],
                    },
                )

        def budget_applied(receipt: Mapping[str, Any]) -> None:
            with store.connection(immediate=True) as connection:
                attempt = store.get_authorization_attempt(connection, task_id)
                if attempt is None:
                    raise AuthorizationEffectDenied("attempt disappeared before budget hook")
                if (attempt["state"] == "BUDGET_CONSUMED"
                        and attempt["budget_effect_status"] == "CONFIRMED_APPLIED"):
                    # Preverified resume: the budget receipt was already
                    # verified and confirmed in an earlier transaction.
                    self.append_evidence(
                        connection, authorization_id=authorization_id,
                        effect_type="BUDGET",
                        effect_status="CONFIRMED_APPLIED",
                        evidence_kind="DIAGNOSTIC",
                        payload={"event": "BUDGET_SUCCESS_EVIDENCE_REUSED", "task_id": task_id},
                    )
                    return
                if attempt["state"] != "BUDGET_SUBMITTING":
                    raise AuthorizationEffectDenied("budget success requires BUDGET_SUBMITTING")
                ok = store.transition_authorization(
                    connection, task_id=task_id,
                    expected_state="BUDGET_SUBMITTING", expected_version=attempt["state_version"],
                    new_state="BUDGET_CONSUMED", budget_effect_status="CONFIRMED_APPLIED",
                )
                if not ok:
                    raise AuthorizationEffectDenied("budget success CAS conflict")
                payload = dict(receipt)
                self.append_evidence(
                    connection, authorization_id=authorization_id,
                    effect_type="BUDGET", effect_status="CONFIRMED_APPLIED",
                    evidence_kind="SUCCESS_RECEIPT", payload=payload,
                )

        def before_dispatch() -> None:
            with store.connection(immediate=True) as connection:
                attempt = store.get_authorization_attempt(connection, task_id)
                if attempt is None or attempt["state"] != "BUDGET_CONSUMED":
                    raise AuthorizationEffectDenied("dispatch intent requires BUDGET_CONSUMED")
                ok = store.transition_authorization(
                    connection, task_id=task_id,
                    expected_state="BUDGET_CONSUMED", expected_version=attempt["state_version"],
                    new_state="DISPATCH_SUBMITTING", dispatch_effect_status="INTENT_RECORDED",
                )
                if not ok:
                    raise AuthorizationEffectDenied("dispatch intent CAS conflict")
                self.append_evidence(
                    connection, authorization_id=authorization_id,
                    effect_type="DISPATCH", effect_status="INTENT_RECORDED",
                    evidence_kind="DIAGNOSTIC",
                    payload={
                        "event": "DISPATCH_INTENT_COMMITTED", "task_id": task_id,
                        "operation_id": attempt["operation_id"],
                    },
                )

        def after_dispatch(result: Mapping[str, Any]) -> None:
            with store.connection(immediate=True) as connection:
                attempt = store.get_authorization_attempt(connection, task_id)
                if attempt is None or attempt["state"] != "DISPATCH_SUBMITTING":
                    raise AuthorizationEffectDenied("dispatch success requires DISPATCH_SUBMITTING")
                ok = store.transition_authorization(
                    connection, task_id=task_id,
                    expected_state="DISPATCH_SUBMITTING", expected_version=attempt["state_version"],
                    new_state="DISPATCHED", dispatch_effect_status="CONFIRMED_APPLIED",
                )
                if not ok:
                    raise AuthorizationEffectDenied("dispatch success CAS conflict")
                self.append_evidence(
                    connection, authorization_id=authorization_id,
                    effect_type="DISPATCH", effect_status="CONFIRMED_APPLIED",
                    evidence_kind="SUCCESS_RECEIPT", payload=dict(result),
                )

        return RuntimeLifecycleHooks(
            on_gate_passed=gate_passed,
            before_budget_request=before_budget_request,
            on_budget_applied=budget_applied,
            before_dispatch=before_dispatch,
            after_dispatch=after_dispatch,
        )


class WebGateway:
    def __init__(self, config: GatewayConfig):
        if not config.token or not config.token.strip():
            raise ValueError("WEB_GATEWAY_TOKEN must be a non-empty environment value")
        if not isinstance(config.actor_id, str) or not config.actor_id.strip():
            raise ValueError("actor_id must be a non-empty server-side identity")
        if not re.fullmatch(r"[0-9a-fA-F]+", config.root_task_commitment):
            raise ValueError("root_task_commitment must be a hex string")
        self.root_task_mapping_authority = config.root_task_mapping_authority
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
        self.authorization = AuthorizationCoordinator(self)

    def prepare_runtime_task(self, task: Mapping[str, Any]) -> Any:
        """Build the unique trusted Runtime input for a Task.

        Delegated Tasks always use the credential persisted under
        ``Task.delegation_id``; the authorize HTTP body is never consulted.
        Every normal, retry, resume and restart-recovery path calls this helper.
        """

        service = self.runtime_service
        if service is None:
            raise RuntimeError("runtime execution service is not configured")
        delegation_id = task.get("delegation_id")
        if not delegation_id:
            return service.prepare_task(task=task)
        with self.store.connection() as connection:
            credential = self.store.get_delegation_credential(
                connection, str(delegation_id)
            )
        credential_wire = None if credential is None else credential["credential_wire"]
        return service.prepare_task(
            task=task, delegation_credential_wire=credential_wire
        )

    def recover_pending_authorizations(self) -> dict[str, int]:
        """Run once at startup, before the HTTP server accepts requests.

        Applies the protocol §13 restart-recovery table to every non-terminal
        attempt. Uses only local state transitions plus read-only Coordinator
        Lookup for BUDGET_SUBMITTING. Never dispatches, never re-consumes.
        """
        results = {"received_to_retryable": 0, "gate_to_retryable": 0,
                   "budget_submitting_recovered": 0, "budget_submitting_unknown": 0,
                   "dispatch_submitting_unknown": 0, "dispatched_to_completed": 0,
                   "dispatched_unknown": 0, "unchanged": 0}
        with self.store.connection() as connection:
            attempts = connection.execute(
                "SELECT task_id FROM authorization_attempts ORDER BY task_id"
            ).fetchall()
            task_ids = [row[0] for row in attempts]
        for task_id in task_ids:
            results[self._recover_one(task_id)] += 1
        return results

    def _recover_one(self, task_id: str) -> str:
        with self.store.connection(immediate=True) as connection:
            attempt = self.store.get_authorization_attempt(connection, task_id)
            if attempt is None:
                return "unchanged"
            state = attempt["state"]
            version = attempt["state_version"]
            task = self.store.get_task(connection, task_id)

            if state in ("RECEIVED", "GATE_PASSED"):
                ok = self.store.transition_authorization(
                    connection, task_id=task_id, expected_state=state,
                    expected_version=version, new_state="FAILED_RETRYABLE",
                    last_error_code="RESTART_BEFORE_EFFECT",
                )
                if ok:
                    self.authorization.append_evidence(
                        connection, authorization_id=attempt["authorization_id"],
                        effect_type="BUDGET", effect_status=attempt["budget_effect_status"],
                        evidence_kind="RESTART_RECOVERY",
                        payload={"event": "RESTART_RECOVERY", "from_state": state,
                                 "task_id": task_id},
                        verification_status="NOT_VERIFIED",
                    )
                    return "received_to_retryable" if state == "RECEIVED" else "gate_to_retryable"
                return "unchanged"

            if state == "DISPATCH_SUBMITTING":
                # No Executor cross-process lookup exists; dispatch must be
                # treated as UNKNOWN, never re-dispatched.
                effect_updates = {}
                if attempt["dispatch_effect_status"] == "INTENT_RECORDED":
                    effect_updates["dispatch_effect_status"] = "UNKNOWN"
                ok = self.store.transition_authorization(
                    connection, task_id=task_id, expected_state=state,
                    expected_version=version, new_state="UNKNOWN",
                    last_error_code="RESTART_DISPATCH_UNKNOWN", **effect_updates,
                )
                if ok:
                    self.authorization.append_evidence(
                        connection, authorization_id=attempt["authorization_id"],
                        effect_type="DISPATCH", effect_status=attempt["dispatch_effect_status"],
                        evidence_kind="RESTART_RECOVERY",
                        payload={"event": "RESTART_DISPATCH_UNKNOWN", "task_id": task_id},
                        verification_status="NOT_VERIFIED",
                    )
                    return "dispatch_submitting_unknown"
                return "unchanged"

            if state == "DISPATCHED":
                response_json = attempt.get("response_json")
                if response_json:
                    self.store.transition_authorization(
                        connection, task_id=task_id, expected_state=state,
                        expected_version=version, new_state="COMPLETED",
                        response_json=response_json,
                    )
                    return "dispatched_to_completed"
                effect_updates = {}
                if attempt["dispatch_effect_status"] == "INTENT_RECORDED":
                    effect_updates["dispatch_effect_status"] = "UNKNOWN"
                self.store.transition_authorization(
                    connection, task_id=task_id, expected_state=state,
                    expected_version=version, new_state="UNKNOWN",
                    last_error_code="RESTART_DISPATCH_RESPONSE_MISSING", **effect_updates,
                )
                return "dispatched_unknown"

            if state == "FAILED_TERMINAL" and attempt["budget_effect_status"] in (
                "INTENT_RECORDED", "UNKNOWN",
            ):
                # A terminal state is never rewritten. A read-only lookup is
                # used only to record a possible conflict for manual review.
                task_id_local = task_id
                follow_up = "terminal"
            elif state == "BUDGET_SUBMITTING":
                task_id_local = task_id
                follow_up = "budget"
            else:
                return "unchanged"

        # All read-only lookups happen after the write transaction has closed.
        if follow_up == "terminal":
            return self._inspect_failed_terminal(task_id_local)
        return self._recover_budget_submitting(task_id_local)

    def _inspect_failed_terminal(self, task_id: str) -> str:
        """Read-only conflict inspection for a terminal attempt; never rewrites it."""
        with self.store.connection() as connection:
            attempt = self.store.get_authorization_attempt(connection, task_id)
            if attempt is None or attempt["state"] != "FAILED_TERMINAL":
                return "unchanged"
            task = self.store.get_task(connection, task_id)
        found = False
        lookup_error = None
        try:
            if self.runtime_service is not None and task is not None:
                found = (
                    self.runtime_service.lookup_budget_receipt_for_task(task)
                    is not None
                )
        except Exception as exc:
            lookup_error = type(exc).__name__
        with self.store.connection(immediate=True) as connection:
            current = self.store.get_authorization_attempt(connection, task_id)
            if current is None or current["state"] != "FAILED_TERMINAL":
                return "unchanged"
            conflict = found and current["budget_effect_status"] != "CONFIRMED_APPLIED"
            self.authorization.append_evidence(
                connection, authorization_id=current["authorization_id"],
                effect_type="BUDGET", effect_status=current["budget_effect_status"],
                evidence_kind="DIAGNOSTIC",
                payload={
                    "event": "FAILED_TERMINAL_LOOKUP_INSPECTION", "task_id": task_id,
                    "lookup_found": found, "lookup_error": lookup_error,
                    "conflict": conflict, "manual_review_required": conflict,
                },
                verification_status=(
                    "UNVERIFIABLE" if lookup_error else "NOT_VERIFIED"
                ),
                lookup_operation_id=current["operation_id"],
            )
        return "unchanged"

    def _recover_budget_submitting(self, task_id: str) -> str:
        with self.store.connection() as connection:
            attempt = self.store.get_authorization_attempt(connection, task_id)
            if attempt is None or attempt["state"] != "BUDGET_SUBMITTING":
                return "unchanged"
            task = self.store.get_task(connection, task_id)
        receipt = None
        lookup_error = None
        lookup_kind = None
        try:
            if self.runtime_service is not None and task is not None:
                receipt = self.runtime_service.lookup_budget_receipt_for_task(task)
        except Exception as exc:
            lookup_error = type(exc).__name__
            lookup_kind = _lookup_failure_kind(exc)
        # A receipt returned by a lookup is only usable when its persisted
        # operation_id matches. The Coordinator client already verifies the
        # signature and Coordinator/Budget/Gateway/Operation binding; this is
        # the independent Web-side operation binding check.
        if receipt is not None:
            payload = receipt.get("payload") if isinstance(receipt, Mapping) else None
            returned_operation = (
                payload.get("operation_id") if isinstance(payload, Mapping) else None
            )
            if returned_operation != attempt["operation_id"]:
                receipt = None
                lookup_error = "LOOKUP_OPERATION_BINDING_MISMATCH"
                lookup_kind = "DIAGNOSTIC"
        with self.store.connection(immediate=True) as connection:
            attempt = self.store.get_authorization_attempt(connection, task_id)
            if attempt is None or attempt["state"] != "BUDGET_SUBMITTING":
                return "unchanged"
            if receipt is not None:
                evidence_kind = "LOOKUP_RECEIPT"
                verification = "VERIFIED"
                receipt_digest = sha256_hex(canonical_json_bytes(receipt))
                effect_status = "CONFIRMED_APPLIED"
            elif lookup_error is not None:
                evidence_kind = lookup_kind or "DIAGNOSTIC"
                verification = "UNVERIFIABLE"
                receipt_digest = None
                effect_status = attempt["budget_effect_status"]
            else:
                evidence_kind = "LOOKUP_NOT_FOUND"
                verification = "NOT_VERIFIED"
                receipt_digest = None
                effect_status = attempt["budget_effect_status"]
            self.authorization.append_evidence(
                connection, authorization_id=attempt["authorization_id"],
                effect_type="BUDGET",
                effect_status=effect_status,
                evidence_kind=evidence_kind,
                payload={
                    "event": "RESTART_BUDGET_LOOKUP", "task_id": task_id,
                    "found": receipt is not None, "error": lookup_error,
                    "budget_receipt": receipt, "budget_receipt_digest": receipt_digest,
                    "verification_result": verification,
                },
                verification_status=verification,
                lookup_operation_id=attempt["operation_id"],
            )
            if receipt is not None:
                # Case A: no dispatch intent ever -> BUDGET_CONSUMED, wait for a
                # matching-payload request to continue one Dispatch.
                has_dispatch_intent = any(
                    row[0] for row in connection.execute(
                        "SELECT 1 FROM authorization_effect_evidence "
                        "WHERE authorization_id=? AND effect_type='DISPATCH' "
                        "AND effect_status='INTENT_RECORDED' LIMIT 1",
                        (attempt["authorization_id"],),
                    ).fetchall()
                )
                if not has_dispatch_intent:
                    self.store.transition_authorization(
                        connection, task_id=task_id,
                        expected_state="BUDGET_SUBMITTING",
                        expected_version=attempt["state_version"],
                        new_state="BUDGET_CONSUMED",
                        budget_effect_status="CONFIRMED_APPLIED",
                    )
                    return "budget_submitting_recovered"
            # found=false, lookup error, or dispatch intent exists -> UNKNOWN.
            # Only an INTENT_RECORDED budget effect may become UNKNOWN; a
            # previous CONFIRMED_APPLIED effect is never downgraded.
            effect_updates = {}
            if attempt["budget_effect_status"] == "INTENT_RECORDED":
                effect_updates["budget_effect_status"] = "UNKNOWN"
            self.store.transition_authorization(
                connection, task_id=task_id,
                expected_state="BUDGET_SUBMITTING",
                expected_version=attempt["state_version"],
                new_state="UNKNOWN",
                last_error_code="BUDGET_LOOKUP_INDETERMINATE",
                **effect_updates,
            )
            return "budget_submitting_unknown"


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
        # PAPER-PC-1A-T3: recovery must complete before the listening socket can
        # accept any HTTP request, including when callers use serve_forever()
        # directly rather than the serve() helper. It is idempotent so a later
        # explicit call is harmless.
        gateway.recover_pending_authorizations()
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

    def _attempt_response(
        self, *, attempt: Mapping[str, Any], task: Mapping[str, Any],
        status: int, extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "ok": status < 400,
            "task_id": attempt["task_id"],
            "authorization_id": attempt["authorization_id"],
            "operation_id": attempt["operation_id"],
            "state": attempt["state"],
            "state_version": attempt["state_version"],
            "attempt_no": attempt["attempt_no"],
            "budget_effect_status": attempt["budget_effect_status"],
            "dispatch_effect_status": attempt["dispatch_effect_status"],
        }
        if attempt.get("last_error_code"):
            body["error_code"] = attempt["last_error_code"]
        if attempt.get("response_json"):
            saved = json.loads(attempt["response_json"])
            if isinstance(saved, dict):
                body.update(saved)
        if extra:
            body.update(extra)
        return body

    def _credential_digest_for(
        self, connection: sqlite3.Connection, task: Mapping[str, Any],
    ) -> str | None:
        delegation_id = task.get("delegation_id")
        if not delegation_id:
            return None
        credential = self.server.gateway.store.get_delegation_credential(
            connection, delegation_id
        )
        return None if credential is None else credential["parent_delegation_digest"]

    def _authorize_task(self, task_id: str, request_id: str) -> None:
        from .runtime_execution import (
            AuthorizationEffectDenied, RuntimeProfileError, authorization_payload_digest,
        )

        gateway = self.server.gateway
        service = gateway.runtime_service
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
        with gateway.store.connection() as connection:
            task = gateway.store.get_task(connection, canonical_id)
            credential_digest = self._credential_digest_for(connection, task) if task else None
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

        payload_digest = authorization_payload_digest(
            task=task, arguments=arguments, proof_bundle=proof_bundle,
            delegation_id=task.get("delegation_id"), credential_digest=credential_digest,
        )
        coordinator = gateway.authorization
        lock = coordinator.lock_for(canonical_id)

        # A concurrent request must not re-trigger consume/dispatch while another
        # request holds the execution right for this Task. It only reads state.
        acquired = lock.acquire(blocking=False)
        if not acquired:
            with gateway.store.connection() as connection:
                attempt = gateway.store.get_authorization_attempt(connection, canonical_id)
            if attempt is None:
                raise Conflict("authorization is being prepared")
            self._send_json(200, self._attempt_response(
                attempt=attempt, task=task, status=200,
                extra={"in_progress": True},
            ))
            return

        try:
            self._run_authorization(
                gateway=gateway, service=service, task=task, arguments=arguments,
                proof_bundle=proof_bundle, payload_digest=payload_digest,
                request_id=request_id, canonical_id=canonical_id,
                RuntimeProfileError=RuntimeProfileError,
                AuthorizationEffectDenied=AuthorizationEffectDenied,
            )
        finally:
            lock.release()

    def _run_authorization(
        self, *, gateway, service, task, arguments, proof_bundle, payload_digest,
        request_id, canonical_id, RuntimeProfileError, AuthorizationEffectDenied,
    ) -> None:
        store = gateway.store
        # Create or reconcile the attempt in one transaction.
        with store.connection(immediate=True) as connection:
            attempt = store.get_authorization_attempt(connection, canonical_id)
            if attempt is None:
                attempt = {
                    "task_id": canonical_id,
                    "authorization_id": str(uuid.uuid4()),
                    "operation_id": canonical_id,
                    "payload_digest": payload_digest,
                    "attempt_no": 1,
                    "state": "RECEIVED",
                    "state_version": 1,
                    "budget_effect_status": "NOT_ATTEMPTED",
                    "dispatch_effect_status": "NOT_ATTEMPTED",
                    "response_json": None,
                    "last_error_code": None,
                    "created_at": utc_now(),
                    "updated_at": utc_now(),
                }
                try:
                    store.insert_authorization_attempt(connection, record=attempt)
                except sqlite3.IntegrityError:
                    raise Conflict("operation_id is already bound to another authorization")
                action = "EXECUTE_FRESH"
            else:
                if attempt["payload_digest"] != payload_digest:
                    raise _AuthorizationConflict(
                        "PAYLOAD_CONFLICT", attempt["state"],
                        "different payload for the same authorization task",
                    )
                state = attempt["state"]
                if state == "COMPLETED":
                    self._send_json(200, self._attempt_response(
                        attempt=attempt, task=task, status=200, extra={"replayed": True},
                    ))
                    return
                if state in ("FAILED_TERMINAL", "UNKNOWN"):
                    raise _AuthorizationConflict(
                        "AUTHORIZATION_IN_TERMINAL_STATE", state,
                        f"authorization is in terminal state {state}",
                    )
                if state in _IN_FLIGHT_STATES:
                    self._send_json(200, self._attempt_response(
                        attempt=attempt, task=task, status=200, extra={"in_progress": True},
                    ))
                    return
                if state == "FAILED_RETRYABLE":
                    # R4: safe retry requires both current effect fields and the
                    # full append-only history to prove no external effect was
                    # ever intended. A later UNKNOWN status never erases intent.
                    prior = store.list_effect_evidence(connection, attempt["authorization_id"])
                    if (attempt["budget_effect_status"] != "NOT_ATTEMPTED"
                            or attempt["dispatch_effect_status"] != "NOT_ATTEMPTED"):
                        raise _AuthorizationConflict(
                            "RETRY_NOT_SAFE", state,
                            "current effect status forbids a safe retry",
                        )
                    if any(
                        e["effect_type"] in ("BUDGET", "DISPATCH")
                        and e["effect_status"] != "NOT_ATTEMPTED"
                        for e in prior
                    ):
                        raise _AuthorizationConflict(
                            "RETRY_NOT_SAFE", state,
                            "attempt recorded an external effect intent; retry is not safe",
                        )
                    ok = store.transition_authorization(
                        connection, task_id=canonical_id, expected_state=state,
                        expected_version=attempt["state_version"], new_state="RECEIVED",
                        last_error_code=None, increment_attempt_no=True,
                    )
                    if not ok:
                        raise _AuthorizationConflict(
                            "CAS_CONFLICT", state, "retry CAS conflict",
                        )
                    attempt = store.get_authorization_attempt(connection, canonical_id)
                    action = "EXECUTE_RETRY"
                elif state == "BUDGET_CONSUMED":
                    action = "RESUME_DISPATCH"
                elif state == "GATE_PASSED":
                    action = "EXECUTE_RESUME"
                elif state == "DISPATCHED":
                    # Response persistence had not completed; finalize it.
                    action = "FINALIZE"
                else:
                    raise _AuthorizationConflict(
                        "UNSUPPORTED_STATE", state, f"unsupported state {state}",
                    )

        if action == "FINALIZE":
            self._finalize_dispatched(gateway, canonical_id, task, request_id)
            return
        if action == "RESUME_DISPATCH":
            self._resume_dispatch(
                gateway, service, task, arguments, proof_bundle,
                canonical_id, request_id, RuntimeProfileError, AuthorizationEffectDenied,
            )
            return
        self._execute_fresh(
            gateway, service, task, arguments, proof_bundle,
            canonical_id, request_id, RuntimeProfileError, AuthorizationEffectDenied,
            perform_initial_binding=(action == "EXECUTE_FRESH"),
        )

    def _execute_fresh(
        self, gateway, service, task, arguments, proof_bundle,
        canonical_id, request_id, RuntimeProfileError, AuthorizationEffectDenied,
        perform_initial_binding: bool = True,
    ) -> None:
        store = gateway.store
        with store.connection() as connection:
            attempt = store.get_authorization_attempt(connection, canonical_id)
        if attempt is None:
            raise Conflict("attempt disappeared")
        lifecycle = gateway.authorization.build_lifecycle(
            canonical_id, attempt["authorization_id"]
        )
        try:
            prepared = gateway.prepare_runtime_task(task)
            # Initial Lease registration is a one-time action of the first
            # attempt only. Safe retries and GATE_PASSED/BUDGET_CONSUMED resumes
            # must never re-run a write to Coordinator lease registration.
            if perform_initial_binding and attempt["state"] == "RECEIVED":
                service.bind_lease(prepared)
            outcome = service.execute_prepared(
                prepared, arguments=arguments, proof_bundle=proof_bundle, lifecycle=lifecycle,
            )
            response_extra = {
                "agent_id": outcome["agent_id"], "root_id": outcome["root_id"],
                "tool_name": outcome["tool_name"], "status": "EXECUTED",
                "result": outcome["result"],
            }
            self._finalize_completed(gateway, task, canonical_id, response_extra, request_id)
            with store.connection() as connection:
                final = store.get_authorization_attempt(connection, canonical_id) or attempt
            self._send_json(200, self._attempt_response(
                attempt=final, task=task, status=200, extra=response_extra,
            ))
        except AuthorizationEffectDenied as exc:
            self._mark_unknown(gateway, canonical_id, attempt, str(exc))
            raise Conflict(f"authorization effect guard: {exc}") from None
        except DispatchAdmissionDenied as exc:
            self._record_execution_audit(
                request_id=request_id, task=task, result="DENIED",
                details={"reason": str(exc)},
            )
            classified = self._mark_dispatch_admission_denied(
                gateway, canonical_id, exc
            )
            if classified != "CLASSIFIED_NOT_APPLIED":
                self._mark_unknown(gateway, canonical_id, attempt, "GATE_DENIED")
            raise ExecutionDenied(str(exc)) from None
        except ToolExecutionDenied as exc:
            self._record_execution_audit(
                request_id=request_id, task=task, result="DENIED",
                details={"reason": str(exc)},
            )
            self._mark_terminal_or_retryable(gateway, canonical_id, attempt, "GATE_DENIED")
            raise ExecutionDenied(str(exc)) from None
        except RuntimeProfileError as exc:
            self._record_execution_audit(
                request_id=request_id, task=task, result="DENIED",
                details={"reason": str(exc)},
            )
            self._mark_terminal_or_retryable(gateway, canonical_id, attempt, "PROFILE_REJECTED")
            raise RuntimeProfileRejected(str(exc)) from None
        except _AuthorizationConflict:
            raise
        except Exception as exc:
            self._mark_unknown(gateway, canonical_id, attempt, type(exc).__name__)
            raise

    def _resume_dispatch(
        self, gateway, service, task, arguments, proof_bundle,
        canonical_id, request_id, RuntimeProfileError, AuthorizationEffectDenied,
    ) -> None:
        """Continue one Dispatch using the cached verified receipt; no re-consume."""
        store = gateway.store
        with store.connection() as connection:
            attempt = store.get_authorization_attempt(connection, canonical_id)
        if attempt is None:
            raise Conflict("attempt disappeared")
        try:
            prepared = gateway.prepare_runtime_task(task)
            # Never re-run initial Lease registration for an existing attempt.
            receipt = prepared.adapter.coordinator_receipt_for_operation(canonical_id)
            receipt_source = "ADAPTER_CACHE"
            if receipt is None:
                # R1: the Adapter cache may be lost across a crash. A verified
                # Coordinator Lookup receipt was previously persisted in the
                # append-only Web Evidence and can be reused exactly once for
                # Dispatch; no Consume request is ever repeated here.
                with store.connection() as connection:
                    receipt, reason = gateway.authorization.verified_budget_receipt_from_evidence(
                        connection, attempt
                    )
                if receipt is None:
                    receipt_source = "UNAVAILABLE"
                    with store.connection(immediate=True) as connection:
                        current = store.get_authorization_attempt(connection, canonical_id)
                        if current is None or current["state"] != "BUDGET_CONSUMED":
                            raise _AuthorizationConflict(
                                "RESUME_STATE_CONFLICT",
                                current["state"] if current else None,
                                "attempt changed before receipt recovery",
                            )
                        gateway.authorization.append_evidence(
                            connection, authorization_id=current["authorization_id"],
                            effect_type="BUDGET",
                            effect_status=current["budget_effect_status"],
                            evidence_kind="DIAGNOSTIC",
                            payload={
                                "event": "BUDGET_RECEIPT_RECOVERY_FAILED",
                                "task_id": canonical_id,
                                "reason": reason,
                            },
                            verification_status="UNVERIFIABLE",
                            lookup_operation_id=current["operation_id"],
                        )
                    raise _AuthorizationConflict(
                        "BUDGET_RECEIPT_EVIDENCE_INVALID", "BUDGET_CONSUMED",
                        f"verified budget receipt unavailable: {reason}",
                    )
                receipt_source = "WEB_EVIDENCE"
                with store.connection(immediate=True) as connection:
                    current = store.get_authorization_attempt(connection, canonical_id)
                    if current is None or current["state"] != "BUDGET_CONSUMED":
                        raise _AuthorizationConflict(
                            "RESUME_STATE_CONFLICT",
                            current["state"] if current else None,
                            "attempt changed before receipt recovery",
                        )
                    gateway.authorization.append_evidence(
                        connection, authorization_id=current["authorization_id"],
                        effect_type="BUDGET",
                        effect_status=current["budget_effect_status"],
                        evidence_kind="DIAGNOSTIC",
                        payload={
                            "event": "BUDGET_RECEIPT_RECOVERED_FROM_WEB_EVIDENCE",
                            "task_id": canonical_id,
                            "operation_id": current["operation_id"],
                        },
                        verification_status="VERIFIED",
                        lookup_operation_id=current["operation_id"],
                    )
            lifecycle = gateway.authorization.build_lifecycle(
                canonical_id, attempt["authorization_id"]
            )
            outcome = service.execute_with_preverified_budget_receipt(
                prepared, arguments=arguments, proof_bundle=proof_bundle,
                receipt=receipt, lifecycle=lifecycle,
            )
            response_extra = {
                "agent_id": outcome["agent_id"], "root_id": outcome["root_id"],
                "tool_name": outcome["tool_name"], "status": "EXECUTED",
                "result": outcome["result"], "resumed": True,
                "budget_receipt_source": receipt_source,
            }
            self._finalize_completed(gateway, task, canonical_id, response_extra, request_id)
            with store.connection() as connection:
                final = store.get_authorization_attempt(connection, canonical_id) or attempt
            self._send_json(200, self._attempt_response(
                attempt=final, task=task, status=200, extra=response_extra,
            ))
        except AuthorizationEffectDenied as exc:
            self._mark_unknown(gateway, canonical_id, attempt, str(exc))
            raise Conflict(f"authorization effect guard: {exc}") from None
        except DispatchAdmissionDenied as exc:
            self._record_execution_audit(
                request_id=request_id, task=task, result="DENIED",
                details={"reason": str(exc)},
            )
            classified = self._mark_dispatch_admission_denied(
                gateway, canonical_id, exc
            )
            if classified != "CLASSIFIED_NOT_APPLIED":
                self._mark_unknown(gateway, canonical_id, attempt, "RESUME_GATE_DENIED")
            raise ExecutionDenied(str(exc)) from None
        except ToolExecutionDenied as exc:
            self._record_execution_audit(
                request_id=request_id, task=task, result="DENIED",
                details={"reason": str(exc)},
            )
            self._mark_unknown(gateway, canonical_id, attempt, "RESUME_GATE_DENIED")
            raise ExecutionDenied(str(exc)) from None
        except _AuthorizationConflict:
            raise
        except Exception as exc:
            self._mark_unknown(gateway, canonical_id, attempt, type(exc).__name__)
            raise

    def _finalize_completed(
        self, gateway, task_store_task, canonical_id, response_extra, request_id,
    ) -> None:
        store = gateway.store
        response_json = json.dumps(
            response_extra, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        )
        with store.connection(immediate=True) as connection:
            attempt = store.get_authorization_attempt(connection, canonical_id)
            if attempt is None:
                return
            state = attempt["state"]
            if state not in ("DISPATCHED", "COMPLETED"):
                return
            if state == "DISPATCHED":
                store.transition_authorization(
                    connection, task_id=canonical_id, expected_state="DISPATCHED",
                    expected_version=attempt["state_version"], new_state="COMPLETED",
                    response_json=response_json,
                )
        self._record_execution_audit(
            request_id=request_id, task=task_store_task, result="EXECUTED",
            details={"agent_id": response_extra.get("agent_id"),
                     "root_id": response_extra.get("root_id"),
                     "tool_name": response_extra.get("tool_name"),
                     "gate_decision": "ALLOW", "state": "COMPLETED"},
        )

    def _finalize_dispatched(
        self, gateway, canonical_id, task, request_id,
    ) -> None:
        store = gateway.store
        with store.connection() as connection:
            attempt = store.get_authorization_attempt(connection, canonical_id)
        if attempt is None:
            raise Conflict("attempt disappeared")
        saved = json.loads(attempt["response_json"]) if attempt.get("response_json") else {}
        extra = dict(saved) if isinstance(saved, dict) else {}
        self._finalize_completed(gateway, task, canonical_id, extra, request_id)
        with store.connection() as connection:
            final = store.get_authorization_attempt(connection, canonical_id) or attempt
        self._send_json(200, self._attempt_response(
            attempt=final, task=task, status=200, extra={"replayed": True},
        ))

    @staticmethod
    def _indeterminate_effect_updates(current: Mapping[str, Any]) -> dict[str, str]:
        """Only an intent whose outcome is genuinely unknown may become UNKNOWN."""
        updates: dict[str, str] = {}
        state = current["state"]
        if state == "BUDGET_SUBMITTING" and current["budget_effect_status"] == "INTENT_RECORDED":
            updates["budget_effect_status"] = "UNKNOWN"
        if state == "DISPATCH_SUBMITTING" and current["dispatch_effect_status"] == "INTENT_RECORDED":
            updates["dispatch_effect_status"] = "UNKNOWN"
        return updates

    def _mark_dispatch_admission_denied(self, gateway, task_id, exc) -> str:
        """Classify a typed final-admission denial as definitely not applied.

        The write is allowed only when persisted state and the append-only
        evidence prove that the dispatch intent exists, the budget is confirmed,
        and no dispatch result (applied or unknown) was ever recorded. Any
        mismatch falls back to the conservative UNKNOWN path.
        """
        store = gateway.store
        with store.connection(immediate=True) as connection:
            current = store.get_authorization_attempt(connection, task_id)
            if current is None or current["state"] in _TERMINAL_STATES:
                return "FALLBACK_TO_UNKNOWN"
            if (
                current["state"] != "DISPATCH_SUBMITTING"
                or current["budget_effect_status"] != "CONFIRMED_APPLIED"
                or current["dispatch_effect_status"] != "INTENT_RECORDED"
            ):
                return "FALLBACK_TO_UNKNOWN"
            dispatch_evidence = [
                item
                for item in store.list_effect_evidence(
                    connection, current["authorization_id"]
                )
                if item["effect_type"] == "DISPATCH"
            ]
            intents = [
                item
                for item in dispatch_evidence
                if item["effect_status"] == "INTENT_RECORDED"
            ]
            if not intents:
                return "FALLBACK_TO_UNKNOWN"
            if any(item["effect_status"] != "INTENT_RECORDED" for item in dispatch_evidence):
                return "FALLBACK_TO_UNKNOWN"
            for intent in intents:
                try:
                    payload = json.loads(intent.get("evidence_payload") or "{}")
                except (TypeError, ValueError):
                    return "FALLBACK_TO_UNKNOWN"
                if payload.get("event") != "DISPATCH_INTENT_COMMITTED":
                    return "FALLBACK_TO_UNKNOWN"
                if payload.get("task_id") != task_id:
                    return "FALLBACK_TO_UNKNOWN"
                if payload.get("operation_id") != current["operation_id"]:
                    return "FALLBACK_TO_UNKNOWN"
            ok = store.transition_authorization(
                connection, task_id=task_id,
                expected_state="DISPATCH_SUBMITTING",
                expected_version=current["state_version"],
                new_state="FAILED_TERMINAL",
                dispatch_effect_status="CONFIRMED_NOT_APPLIED",
                last_error_code="DISPATCH_ADMISSION_DENIED",
            )
            if not ok:
                return "FALLBACK_TO_UNKNOWN"
            gateway.authorization.append_evidence(
                connection, authorization_id=current["authorization_id"],
                effect_type="DISPATCH", effect_status="CONFIRMED_NOT_APPLIED",
                evidence_kind="DEFINITE_REJECTION",
                payload={
                    "event": "FINAL_EXECUTOR_ADMISSION_DENIED",
                    "task_id": task_id,
                    "operation_id": current["operation_id"],
                    "exception_type": type(exc).__name__,
                    "failure_boundary": "TrustedToolExecutor.execute._verify_admission",
                    "effect_boundary": "before ExecutionStore.execute_once",
                    "classification_reason": (
                        "Final Admission rejected before any execute_once or "
                        "registry.dispatch call"
                    ),
                },
                verification_status="NOT_VERIFIED",
            )
            return "CLASSIFIED_NOT_APPLIED"

    def _mark_unknown(self, gateway, task_id, attempt, error_code) -> None:
        store = gateway.store
        with store.connection(immediate=True) as connection:
            current = store.get_authorization_attempt(connection, task_id)
            if current is None or current["state"] in _TERMINAL_STATES:
                return
            updates = self._indeterminate_effect_updates(current)
            store.transition_authorization(
                connection, task_id=task_id, expected_state=current["state"],
                expected_version=current["state_version"], new_state="UNKNOWN",
                last_error_code=error_code, **updates,
            )
            effect_type = "DISPATCH" if current["state"] in (
                "DISPATCH_SUBMITTING", "DISPATCHED",
            ) else "BUDGET"
            effect_status = (
                updates.get("dispatch_effect_status", current["dispatch_effect_status"])
                if effect_type == "DISPATCH"
                else updates.get("budget_effect_status", current["budget_effect_status"])
            )
            gateway.authorization.append_evidence(
                connection, authorization_id=current["authorization_id"],
                effect_type=effect_type, effect_status=effect_status,
                evidence_kind="DIAGNOSTIC",
                payload={"event": "UNKNOWN", "error_code": error_code, "task_id": task_id},
                verification_status="UNVERIFIABLE",
            )

    def _mark_terminal_or_retryable(self, gateway, task_id, attempt, error_code) -> None:
        store = gateway.store
        # Gate/preflight denial before any external effect -> retryable; otherwise UNKNOWN.
        with store.connection(immediate=True) as connection:
            current = store.get_authorization_attempt(connection, task_id)
            if current is None or current["state"] in _TERMINAL_STATES:
                return
            state = current["state"]
            new_state = "FAILED_RETRYABLE" if state in _RETRYABLE_STATES else "UNKNOWN"
            updates = self._indeterminate_effect_updates(current) if new_state == "UNKNOWN" else {}
            store.transition_authorization(
                connection, task_id=task_id, expected_state=state,
                expected_version=current["state_version"], new_state=new_state,
                last_error_code=error_code, **updates,
            )
            if updates:
                effect_type = "DISPATCH" if "dispatch_effect_status" in updates else "BUDGET"
                gateway.authorization.append_evidence(
                    connection, authorization_id=current["authorization_id"],
                    effect_type=effect_type, effect_status=next(iter(updates.values())),
                    evidence_kind="DIAGNOSTIC",
                    payload={"event": "UNKNOWN", "error_code": error_code, "task_id": task_id},
                    verification_status="UNVERIFIABLE",
                )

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

    def _parse_task_credential(
        self, body: dict[str, Any], assigned_agent_id: str | None,
    ) -> dict[str, Any] | None:
        """Validate the optional ParentDelegation credential transport fields.

        Returns the decoded credential record (digest, wire, ids) or None when
        both fields are absent. Field matching here is DATA association only;
        it is NOT signature or identity verification (that is T4a).
        """
        has_id = "delegation_id" in body
        has_wire = "parent_delegation_credential_wire_b64" in body
        if has_id != has_wire:
            raise BadRequest(
                "delegation_id and parent_delegation_credential_wire_b64 must be present together"
            )
        if not has_id:
            return None
        delegation_id = require_uuid(body.get("delegation_id"), "delegation_id")
        wire = _strict_b64decode(
            body.get("parent_delegation_credential_wire_b64"),
            "parent_delegation_credential_wire_b64",
        )
        try:
            decoded = decode_parent_delegation_wire(wire)
        except ParentDelegationError as exc:
            raise BadRequest(f"invalid ParentDelegation wire: {exc.code}") from None
        envelope = decoded.envelope
        if envelope.delegation_id != delegation_id:
            raise BadRequest("envelope delegation_id does not match request delegation_id")
        if assigned_agent_id is not None and envelope.child_agent_id != assigned_agent_id:
            raise BadRequest("assigned_agent_id does not match envelope child_agent_id")
        return {
            "delegation_id": delegation_id,
            "delegation_serial": envelope.delegation_serial,
            "credential_wire": wire,
            "parent_delegation_digest": parent_delegation_digest(decoded.signed_message),
            "child_terminal_credential_commitment": envelope.child_terminal_credential_commitment,
        }

    def _issue_root_task_mapping(
        self,
        authority: Any,
        *,
        task_id: str,
        op: str,
        target: str,
        resource: str,
        role: str | None,
        requested_cost: int,
        arguments_digest: str,
        created_at: str,
    ) -> str:
        """Derive a root Task's record digest from the trusted Authority.

        The caller supplies no commitment: the description is built from the
        already validated Task fields and the Authority returns the canonical
        `web_root_task_commitment` together with the signed mapping record.
        """
        if len(arguments_digest) != 64:
            raise BadRequest(
                "arguments_digest must be 64 hex characters when a root task "
                "mapping authority is configured"
            )
        try:
            description = RootTaskDescription(
                root_task_ref=task_id,
                op=op,
                target=target,
                resource=resource,
                role=role,
                requested_cost=requested_cost,
                arguments_digest=arguments_digest,
                created_at=created_at,
            )
            record = authority.issue(description, provenance="web:create_task")
        except RootTaskMappingError as exc:
            raise BadRequest(f"root task mapping rejected: {exc.code}") from None
        return record.web_root_task_commitment

    def _create_task(self, body: dict[str, Any], request_id: str) -> dict[str, Any]:
        # Parse credential outside the idempotency wrapper; malformed input is
        # a 400 before any idempotency record is written.
        credential = self._parse_task_credential(
            body, optional_uuid(body.get("assigned_agent_id"), "assigned_agent_id")
            if "assigned_agent_id" in body else None,
        )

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
            created_at = utc_now()
            root_commitment = self.server.gateway.config.root_task_commitment
            if parent_id is not None:
                parent = store.get_task(connection, parent_id)
                if parent is None:
                    raise InvalidReference("parent_task_id does not reference an existing Task")
                root_commitment = parent["root_task_commitment"]
            else:
                authority = self.server.gateway.root_task_mapping_authority
                if authority is not None:
                    # P6-C-2-1: the root task's record digest is derived from its
                    # immutable description and issued by the trusted Authority.
                    root_commitment = self._issue_root_task_mapping(
                        authority,
                        task_id=task_id,
                        op=op,
                        target=target,
                        resource=resource,
                        role=role,
                        requested_cost=requested_cost,
                        arguments_digest=arguments_digest,
                        created_at=created_at,
                    )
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
                "created_at": created_at,
                "delegation_id": None if credential is None else credential["delegation_id"],
            }
            if credential is not None:
                try:
                    store.insert_delegation_credential(connection, record=credential)
                except ValueError as exc:
                    raise Conflict(str(exc)) from None
            store.insert_task(connection, record)
            response = dict(record)
            # Never expose the raw credential wire in a Task GET/audit response.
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
        except _AuthorizationConflict as exc:
            self._send_json(409, {
                "ok": False,
                "error": {
                    "code": exc.code,
                    "message": exc.message,
                    "stage": "AUTHORIZE_TASK",
                    "request_id": request_id,
                    "state": exc.state,
                },
            })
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
    # PAPER-PC-1A-T3: pending-authorization recovery already ran in the server
    # constructor, before the listening socket was created; do not run it again
    # here (a second run could issue a second read-only Lookup).
    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
