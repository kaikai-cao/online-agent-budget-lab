from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Mapping

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from online_budget.e1_encoding import canonical_digest

from .faults import FaultSpec, ProviderCrashBeforeCommit, ProviderResponseLost
from .model import MutationRequest
from .provider_events import (
    DECISION_EVIDENCE,
    STATE_CHANGE_SET,
    ProviderEvent,
    sign_provider_event,
)
from .provider_store import ProviderStore


@dataclass(frozen=True)
class ProviderResponse:
    request_ref: str
    request_digest: str
    txn: str
    jti: str
    outcome: str
    reason_code: str
    version_before: str
    version_after: str
    event: ProviderEvent
    result: dict[str, Any]
    recovered: bool = False

    def as_result(self) -> dict[str, Any]:
        return dict(self.result)


class ProviderSimulator:
    """SQLite SCIM Group-membership Provider simulator with local atomic commit."""

    def __init__(self, *, provider_id: str, store: ProviderStore, signing_key: Ed25519PrivateKey) -> None:
        self.provider_id = provider_id
        self.store = store
        self._signing_key = signing_key
        self.dispatch_counts: dict[str, int] = {}
        self.mutation_counts: dict[str, int] = {}
        self.publish_count = 0

    @property
    def verify_key(self):
        return self._signing_key.public_key()

    def _txn_and_jti(self, request: MutationRequest, outcome: str) -> tuple[str, str]:
        scope = request.scope_key()
        basis = {
            "provider_id": request.provider_id,
            "scope": {"tenant_id": scope[1], "client_id": scope[2], "endpoint_scope": scope[3]},
            "request_ref": request.request_ref,
            "request_digest": request.request_digest,
        }
        txn = canonical_digest("iam-provider-txn-v1", basis)
        jti = canonical_digest("iam-provider-event-v1", {**basis, "outcome": outcome})
        return txn, jti

    def expected_txn_and_jti(self, request: MutationRequest, outcome: str) -> tuple[str, str]:
        """Public deterministic expectation used by independent evidence verification."""
        return self._txn_and_jti(request, outcome)

    def _event(self, *, request: MutationRequest, txn: str, jti: str, outcome: str,
               reason_code: str, version_before: str, version_after: str,
               result: Mapping[str, Any], timestamp: int) -> ProviderEvent:
        event_type = STATE_CHANGE_SET if outcome == "APPLIED" else DECISION_EVIDENCE
        payload = {
            "event_type": event_type,
            "provider_id": self.provider_id,
            "tenant_id": request.tenant_id,
            "client_id": request.client_id,
            "endpoint_scope": request.endpoint_scope,
            "request_ref": request.request_ref,
            "request_digest": request.request_digest,
            "txn": txn,
            "jti": jti,
            "outcome": outcome,
            "reason_code": reason_code,
            "version_before": version_before,
            "version_after": version_after,
            "timestamp": timestamp,
            "operation": request.operation,
            "member_id": request.member_id,
            "group_id": request.group_id,
            "result": dict(result),
        }
        return sign_provider_event(payload, self._signing_key)

    def _response(self, *, request: MutationRequest, txn: str, event: ProviderEvent,
                  result: Mapping[str, Any], recovered: bool = False) -> ProviderResponse:
        return ProviderResponse(
            request_ref=request.request_ref,
            request_digest=request.request_digest,
            txn=txn,
            jti=event.jti,
            outcome=event.outcome,
            reason_code=event.payload["reason_code"],
            version_before=event.payload["version_before"],
            version_after=event.payload["version_after"],
            event=event,
            result=dict(result),
            recovered=recovered,
        )

    def dispatch(self, request: MutationRequest, *, approved: bool = True,
                 fault: FaultSpec | None = None, now: int | None = None) -> ProviderResponse:
        fault = fault or FaultSpec()
        timestamp = int(time.time()) if now is None else int(now)
        self.dispatch_counts[request.request_ref] = self.dispatch_counts.get(request.request_ref, 0) + 1
        applied = False

        with self.store.transaction() as con:
            existing = self.store.get_request_record(con, request)
            if existing is not None:
                if existing["request_digest"] != request.request_digest:
                    txn, jti = self._txn_and_jti(request, "CONFLICT")
                    prior_conflict = self.store.get_event_by_jti(con, jti)
                    if prior_conflict is not None:
                        return self._response(
                            request=request, txn=txn, event=prior_conflict,
                            result=dict(prior_conflict.payload["result"]),
                        )
                    result = {
                        "outcome": "CONFLICT",
                        "reason_code": "REQUEST_DIGEST_MISMATCH",
                        "txn": txn,
                        "jti": jti,
                        "version_before": existing["version_before"],
                        "version_after": existing["version_before"],
                        "final_members": existing["result"].get("final_members", []),
                    }
                    event = self._event(
                        request=request, txn=txn, jti=jti, outcome="CONFLICT",
                        reason_code="REQUEST_DIGEST_MISMATCH",
                        version_before=existing["version_before"],
                        version_after=existing["version_before"], result=result, timestamp=timestamp,
                    )
                    self.store.insert_event(
                        con, event=event, txn=txn, request_ref=request.request_ref, created_at=timestamp
                    )
                    return self._response(request=request, txn=txn, event=event, result=result)
                return self._response(
                    request=request, txn=existing["txn"], event=existing["event"],
                    result=existing["result"], recovered=True,
                )

            state = self.store.read_group(
                con, provider_id=request.provider_id, tenant_id=request.tenant_id, group_id=request.group_id
            )
            version_before = state["etag"]
            members = list(state["members"])
            final_members = members

            if not approved:
                outcome, reason_code = "REJECTED", "APPROVAL_REJECTED"
            elif request.if_match is None:
                outcome, reason_code = "CONFLICT", "IF_MATCH_MISSING"
            elif request.if_match != state["etag"]:
                outcome, reason_code = "CONFLICT", "IF_MATCH_MISMATCH"
            else:
                present = request.member_id in members
                if request.operation == "AddMember":
                    if present:
                        outcome, reason_code = "NO_CHANGE", "ALREADY_PRESENT"
                    else:
                        members.append(request.member_id)
                        outcome, reason_code = "APPLIED", "OK"
                elif request.operation == "RemoveMember":
                    if not present:
                        outcome, reason_code = "NO_CHANGE", "ALREADY_ABSENT"
                    else:
                        members.remove(request.member_id)
                        outcome, reason_code = "APPLIED", "OK"
                else:  # guarded by MutationRequest, kept fail-closed
                    outcome, reason_code = "REJECTED", "UNSUPPORTED_OPERATION"

            version_after = version_before
            if outcome == "APPLIED":
                next_version = int(state["version"]) + 1
                version_after = f'"v{next_version}"'
                con.execute(
                    "UPDATE groups SET version=?, etag=? WHERE provider_id=? AND tenant_id=? AND group_id=?",
                    (next_version, version_after, request.provider_id, request.tenant_id, request.group_id),
                )
                if request.operation == "AddMember":
                    con.execute(
                        "INSERT OR IGNORE INTO group_members(provider_id, tenant_id, group_id, member_id) VALUES (?,?,?,?)",
                        (request.provider_id, request.tenant_id, request.group_id, request.member_id),
                    )
                else:
                    con.execute(
                        "DELETE FROM group_members WHERE provider_id=? AND tenant_id=? AND group_id=? AND member_id=?",
                        (request.provider_id, request.tenant_id, request.group_id, request.member_id),
                    )
                final_members = sorted(members)
                applied = True

            txn, jti = self._txn_and_jti(request, outcome)
            result = {
                "outcome": outcome,
                "reason_code": reason_code,
                "txn": txn,
                "jti": jti,
                "version_before": version_before,
                "version_after": version_after,
                "final_members": final_members,
            }
            event = self._event(
                request=request, txn=txn, jti=jti, outcome=outcome, reason_code=reason_code,
                version_before=version_before, version_after=version_after,
                result=result, timestamp=timestamp,
            )
            response = self._response(request=request, txn=txn, event=event, result=result)

            self.store.insert_request_record(
                con, request, txn=txn, event=event, result=result,
                version_before=version_before, version_after=version_after, created_at=timestamp,
            )
            self.store.insert_event(con, event=event, txn=txn, request_ref=request.request_ref, created_at=timestamp)

            if fault.before_commit:
                raise ProviderCrashBeforeCommit("injected crash before Provider commit")

        if applied:
            self.mutation_counts[request.request_ref] = self.mutation_counts.get(request.request_ref, 0) + 1

        if fault.after_commit_before_response:
            raise ProviderResponseLost(request.request_ref, response.as_result())
        return response

    def get_request_record(self, request: MutationRequest) -> dict[str, Any] | None:
        with self.store.connection() as con:
            return self.store.get_request_record(con, request)

    def publish_pending(self, *, receiver_id: str, duplicate: bool = False,
                        now: int | None = None) -> list[ProviderEvent]:
        timestamp = int(time.time()) if now is None else int(now)
        events = self.store.pending_events()
        for event in events:
            # The publisher only marks an event as delivered.  Inbox insertion belongs to
            # an actual event Consumer that verifies the Provider signature first.
            self.store.mark_published(event.jti)
            self.publish_count += 1
        return events
