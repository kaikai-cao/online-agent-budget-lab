"""P2.2 end-to-end integration: Groth16 authorization gate x IAM execution chain.

Binds:
  ZKAuthorization -> Journal INTENT -> Provider -> ProviderEvidence
                  -> Journal RESULT -> Receipt
The ZK gate runs BEFORE RemoteIamCommandExecutor.execute(). If the gate rejects,
the executor is never called and the Provider never receives a request.
"""

from __future__ import annotations

import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from experiments.iam_mutation_recovery.approval import ApprovalAuthority, SignedApproval
from experiments.iam_mutation_recovery.command_executor import (
    ExecutionAttempt,
    RemoteIamCommandExecutor,
)
from experiments.iam_mutation_recovery.faults import FaultSpec
from experiments.iam_mutation_recovery.journal_adapter import create_journal_harness
from experiments.iam_mutation_recovery.model import MutationRequest
from experiments.iam_mutation_recovery.provider import ProviderSimulator
from experiments.iam_mutation_recovery.provider_store import ProviderStore

from . import zk_gate

NOW = 1_800_000_000
EXPIRES = NOW + 3600
PROVIDER_ID = "scim-provider-1"
TENANT_ID = "tenant-1"
CLIENT_ID = "iam-client-1"
ENDPOINT_SCOPE = "GroupMembership"
RECEIVER_ID = "auditor-1"
HOLDER_SEED = "p2-prover-secret-alpha"


@dataclass
class Case:
    tmp: tempfile.TemporaryDirectory[str]
    root: Path
    store: ProviderStore
    provider: ProviderSimulator
    authority: ApprovalAuthority
    executor: RemoteIamCommandExecutor
    pk_path: Path
    vk_path: Path
    nullifier_db: Path
    request: MutationRequest
    approval: SignedApproval
    group_id: str
    zk_public: dict[str, str] = field(default_factory=dict)
    zk_proof_hex: str = ""
    zk_proof_bytes: int = 0
    zk_mapping: dict[str, Any] = field(default_factory=dict)

    def close(self) -> None:
        try:
            self.executor.journal.close()
        finally:
            self.tmp.cleanup()


def make_case(
    case_id: str,
    *,
    operation: str = "AddMember",
    member_id: str = "member-1",
    group_id: str = "team-alpha",
    request_ref: str | None = None,
    if_match: str | None = '"v1"',
    nonce: str | None = None,
) -> Case:
    tmp = tempfile.TemporaryDirectory(prefix=f"p22-{case_id}-")
    root = Path(tmp.name)
    store = ProviderStore(root / "provider.sqlite3")
    store.bootstrap_group(
        provider_id=PROVIDER_ID, tenant_id=TENANT_ID, group_id=group_id,
        members=[], version=1,
    )
    provider = ProviderSimulator(
        provider_id=PROVIDER_ID, store=store,
        signing_key=Ed25519PrivateKey.generate(),
    )
    journal = create_journal_harness(root / "journal")
    authority = ApprovalAuthority(
        issuer_id="approval-issuer-1",
        signing_key=Ed25519PrivateKey.generate(),
        store=store,
    )
    executor = RemoteIamCommandExecutor(
        journal=journal, provider=provider,
        provider_verify_key=provider.verify_key,
        approval_authority=authority, store=store,
    )
    ref = request_ref or f"req-{case_id}"
    request = MutationRequest(
        provider_id=PROVIDER_ID, tenant_id=TENANT_ID, client_id=CLIENT_ID,
        endpoint_scope=ENDPOINT_SCOPE, request_ref=ref, member_id=member_id,
        group_id=group_id, operation=operation, if_match=if_match,
    )
    approval = authority.issue(
        agent_id="agent-iam-1", provider_id=PROVIDER_ID, tenant_id=TENANT_ID,
        member_id=member_id, group_id=group_id, operation=operation,
        request_ref=ref, request_digest=request.request_digest,
        approval_nonce=nonce or f"nonce-{case_id}", policy_version=1,
        issued_at=NOW, expires_at=EXPIRES,
    )
    pk_path = root / "pk.bin"
    vk_path = root / "vk.bin"
    nullifier_db = root / "nullifier.sqlite3"
    zk_gate.setup(pk_path, vk_path)
    zk_gate.init_db(nullifier_db)
    return Case(
        tmp=tmp, root=root, store=store, provider=provider, authority=authority,
        executor=executor, pk_path=pk_path, vk_path=vk_path,
        nullifier_db=nullifier_db,
        request=request, approval=approval, group_id=group_id,
    )


def _approval_view(approval: SignedApproval) -> dict[str, Any]:
    p = approval.payload
    return {
        "approval_digest": approval.approval_digest,
        "approval_nonce": p["approval_nonce"],
        "policy_version": p["policy_version"],
        "member_id": p["member_id"],
        "group_id": p["group_id"],
        "operation": p["operation"],
        "request_ref": p["request_ref"],
        "request_digest": p["request_digest"],
    }


def _request_view(request: MutationRequest) -> dict[str, Any]:
    return {
        "provider_id": request.provider_id,
        "tenant_id": request.tenant_id,
        "client_id": request.client_id,
        "endpoint_scope": request.endpoint_scope,
        "request_ref": request.request_ref,
        "member_id": request.member_id,
        "group_id": request.group_id,
        "operation": request.operation,
        "if_match": request.if_match,
        "request_digest": request.request_digest,
    }


def mapping_payload(case: Case, request: MutationRequest | None = None,
                    approval: SignedApproval | None = None) -> dict[str, Any]:
    return {
        "request": _request_view(request or case.request),
        "approval": _approval_view(approval or case.approval),
        "holder_secret_seed": HOLDER_SEED,
    }


def issue_proof(case: Case, *, request: MutationRequest | None = None,
                approval: SignedApproval | None = None) -> ZkProofRecord:
    payload = mapping_payload(case, request, approval)
    payload["pk_path"] = str(case.pk_path)
    proof = zk_gate.prove(payload)
    case.zk_public = proof.public_inputs
    case.zk_proof_hex = proof.proof_hex
    case.zk_proof_bytes = proof.proof_bytes
    case.zk_mapping = proof.mapping
    return proof


ZkProofRecord = zk_gate.ZkProof


def authorize(case: Case, *, request: MutationRequest | None = None,
              proof: ZkProofRecord | None = None,
              submitted_public: Mapping[str, str] | None = None,
              skip_consume: bool = False) -> dict[str, Any]:
    req = request or case.request
    prf = proof or ZkProofRecord(
        proof_hex=case.zk_proof_hex, proof_bytes=case.zk_proof_bytes,
        public_inputs=case.zk_public, mapping=case.zk_mapping,
    )
    pub = dict(submitted_public or prf.public_inputs)
    operation_id = case.executor.operation_id(case.approval, req)
    binding_digest = case.executor.binding_digest(case.approval, req, operation_id)
    payload = mapping_payload(case, req)
    payload.update({
        "vk_path": str(case.vk_path),
        "db_path": str(case.nullifier_db),
        "submitted_public": pub,
        "proof_hex": prf.proof_hex,
        "operation_id": operation_id,
        "binding_digest": binding_digest,
        "created_at": NOW,
        "skip_consume": skip_consume,
    })
    return zk_gate.authorize(payload)


def execute_attempt(case: Case, *, fault: FaultSpec | None = None,
                    request: MutationRequest | None = None) -> ExecutionAttempt:
    return case.executor.execute(
        case.approval, request or case.request, fault=fault, now=NOW,
    )


def audit_bundle(case: Case, *, operation_id: str, binding_digest: str,
                 request: MutationRequest | None = None) -> dict[str, Any]:
    """Re-verify Journal/Receipt/ProviderEvidence/authorization correlation."""
    req = request or case.request
    result, provider_event = case.executor.recover_result(
        operation_id, binding_digest, case.approval, req,
    )
    row = zk_gate.store_row(case.nullifier_db, case.zk_public["nullifier"])
    return {
        "journal_result_present": True,
        "receipt_verified": True,
        "provider_event_digest": result.get("provider_event_digest"),
        "provider_event_request_ref": provider_event.payload["request_ref"],
        "provider_event_request_digest": provider_event.payload["request_digest"],
        "journal_operation_id": result.get("operation_id"),
        "journal_binding_digest": result.get("binding_digest"),
        "nullifier_row": row.get("row"),
        "nullifier_count": row.get("count"),
        "journal_integrity_entries": case.executor.journal.verify_integrity(),
    }
