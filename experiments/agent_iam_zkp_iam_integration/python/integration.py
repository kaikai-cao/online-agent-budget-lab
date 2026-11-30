"""P2.2.1-T1 end-to-end integration: AA credential x Groth16 x IAM chain.

Private witness material is generated and consumed only inside the Rust
zkcli process. Python passes public credential data only.
"""

from __future__ import annotations

import tempfile
import binascii
import time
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
from online_budget.canonical import public_key_bytes

from . import zk_gate

NOW = 1_800_000_000
EXPIRES = NOW + 3600
PROVIDER_ID = "scim-provider-1"
TENANT_ID = "tenant-1"
CLIENT_ID = "iam-client-1"
ENDPOINT_SCOPE = "GroupMembership"
RECEIVER_ID = "auditor-1"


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
    aa_secret_path: Path
    trust_config_path: Path
    anchor_secret_path: Path
    anchor_config_path: Path
    verifier_config_path: Path
    attribute_handle_path: Path
    holder_witness_path: Path
    request: MutationRequest
    approval: SignedApproval
    group_id: str
    zk_public: dict[str, str] = field(default_factory=dict)
    zk_proof_hex: str = ""
    zk_proof_bytes: int = 0
    zk_credential: dict[str, Any] = field(default_factory=dict)
    zk_anchor: dict[str, Any] = field(default_factory=dict)
    anchor_issue_ms: float = 0.0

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
    tmp = tempfile.TemporaryDirectory(prefix=f"p221t1-{case_id}-")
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
    aa_secret_path = root / "aa_secret.bin"
    trust_config_path = root / "trust_config.json"
    anchor_secret_path = root / "anchor_secret.bin"
    anchor_config_path = root / "anchor_config.json"
    verifier_config_path = root / "verifier_config.json"
    attribute_handle_path = root / "attribute_handle.private.json"
    holder_witness_path = root / "holder_witness.private.json"
    zk_gate.setup(pk_path, vk_path)
    zk_gate.init_db(nullifier_db)
    zk_gate.aa_setup(aa_secret_path, trust_config_path)
    approval_public_key_hex = binascii.hexlify(
        public_key_bytes(authority.verify_key)
    ).decode("ascii")
    zk_gate.anchor_setup(
        anchor_secret_path,
        anchor_config_path,
        approval_issuer_id=authority.issuer_id,
        approval_key_id="iaa-key-1",
        approval_public_key_hex=approval_public_key_hex,
    )
    zk_gate.verifier_config_init(
        trust_config_path, vk_path, anchor_config_path, verifier_config_path
    )
    return Case(
        tmp=tmp, root=root, store=store, provider=provider, authority=authority,
        executor=executor, pk_path=pk_path, vk_path=vk_path,
        nullifier_db=nullifier_db, aa_secret_path=aa_secret_path,
        trust_config_path=trust_config_path,
        anchor_secret_path=anchor_secret_path,
        anchor_config_path=anchor_config_path,
        verifier_config_path=verifier_config_path,
        attribute_handle_path=attribute_handle_path,
        holder_witness_path=holder_witness_path,
        request=request, approval=approval, group_id=group_id,
    )


def _approval_view(approval: SignedApproval) -> dict[str, Any]:
    p = approval.payload
    # approval.approval_digest is the P2.2 object digest over
    # {"payload": ..., "signature_b64": ...}. It is NOT the payload-only
    # digest returned by ApprovalAuthority.approval_digest().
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


def credential_context(case: Case, request: MutationRequest | None = None,
                       approval: SignedApproval | None = None) -> dict[str, Any]:
    req = request or case.request
    ap = approval or case.approval
    context = _request_view(req)
    context.update({
        "approval_digest": ap.approval_digest,
        "approval_nonce": ap.payload["approval_nonce"],
        "policy_version": ap.payload["policy_version"],
    })
    return context


def mapping_payload(case: Case, request: MutationRequest | None = None,
                    approval: SignedApproval | None = None) -> dict[str, Any]:
    """Legacy P2.2 mapping payload; no private seed is present."""
    return {
        "request": _request_view(request or case.request),
        "approval": _approval_view(approval or case.approval),
    }


ZkProofRecord = zk_gate.ZkProof


def issue_proof(case: Case, *, request: MutationRequest | None = None,
                approval: SignedApproval | None = None) -> ZkProofRecord:
    context = credential_context(case, request, approval)
    holder = zk_gate.holder_prepare(context, case.holder_witness_path)
    credential = zk_gate.aa_issue(
        context,
        aa_secret_path=case.aa_secret_path,
        holder_commit=holder.holder_commit,
        nullifier=holder.nullifier,
        issued_at=NOW,
        expires_at=EXPIRES,
        now=NOW,
        attribute_handle_path=case.attribute_handle_path,
    )
    t_anchor = time.perf_counter()
    anchor = zk_gate.anchor_issue(
        (approval or case.approval).as_dict(),
        credential,
        context,
        anchor_secret_path=case.anchor_secret_path,
        anchor_config_path=case.anchor_config_path,
        aa_trust_config_path=case.trust_config_path,
        issued_at=NOW,
        expires_at=EXPIRES,
        now=NOW,
    )
    case.anchor_issue_ms = (time.perf_counter() - t_anchor) * 1000
    proof = zk_gate.prove_credential(
        context,
        credential=credential,
        attribute_handle_path=case.attribute_handle_path,
        holder_witness_path=case.holder_witness_path,
        pk_path=case.pk_path,
        verifier_config_path=case.verifier_config_path,
        now=NOW,
    )
    case.zk_public = proof.public_inputs
    case.zk_proof_hex = proof.proof_hex
    case.zk_proof_bytes = proof.proof_bytes
    case.zk_credential = proof.credential
    case.zk_anchor = anchor
    return proof


def authorize(case: Case, *, request: MutationRequest | None = None,
              proof: ZkProofRecord | None = None,
              submitted_public: Mapping[str, str] | None = None,
              verify_only: bool = False) -> dict[str, Any]:
    req = request or case.request
    prf = proof or ZkProofRecord(
        proof_hex=case.zk_proof_hex, proof_bytes=case.zk_proof_bytes,
        public_inputs=case.zk_public, credential=case.zk_credential,
    )
    pub = dict(submitted_public or prf.public_inputs)
    operation_id = case.executor.operation_id(case.approval, req)
    binding_digest = case.executor.binding_digest(case.approval, req, operation_id)
    payload = {
        "anchor": case.zk_anchor,
        "credential": prf.credential,
        "context": credential_context(case, req),
        "submitted_public": pub,
        "proof_hex": prf.proof_hex,
        "operation_id": operation_id,
        "binding_digest": binding_digest,
        "created_at": NOW,
    }
    if verify_only:
        return zk_gate.verify_anchor_gate(payload, case.verifier_config_path, now=NOW)
    return zk_gate.authorize_anchor(
        payload,
        case.verifier_config_path,
        nullifier_db=case.nullifier_db,
        now=NOW,
    )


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
