"""P2.3.2.3 adapter: O2 Groth16 proof in a real IAM authorization/execution chain.

Frozen modules are reused as path imports. This adapter adds only:
  - an O2 Anchor Issuer / Verifier boundary;
  - a minimized Verifier payload;
  - an Executor-side signed ExecutionLinkRecord with acyclic digest order.
"""

from __future__ import annotations

import binascii
import json
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature

from experiments.agent_iam_zkp_iam_integration.python import zk_gate
from experiments.iam_mutation_recovery.approval import (
    ApprovalAuthority,
    ApprovalContext,
    SignedApproval,
    VerifyApprovalBeforeDispatch,
)
from experiments.iam_mutation_recovery.command_executor import VerifyProviderEvidenceForRequest
from experiments.iam_mutation_recovery.faults import FaultSpec, ProviderCrashBeforeCommit, ProviderResponseLost
from experiments.iam_mutation_recovery.journal_adapter import create_journal_harness
from experiments.iam_mutation_recovery.model import MutationRequest
from experiments.iam_mutation_recovery.provider import ProviderResponse, ProviderSimulator
from experiments.iam_mutation_recovery.provider_events import ProviderEvent, verify_provider_event
from experiments.iam_mutation_recovery.provider_store import ProviderStore
from online_budget.canonical import (
    b64encode,
    b64decode,
    canonical_json_bytes,
    digest,
    public_key_bytes,
    verify_signature,
)
from online_budget.execution_receipts import (
    ExecutionReceipt,
    sign_execution_receipt,
    verify_execution_receipt,
)

O2_ROOT = Path(__file__).resolve().parents[1]
O2BIN = O2_ROOT / "target" / "release" / "o2cli.exe"
LEGACY_ZKBIN = O2_ROOT.parent / "agent_iam_zkp_iam_integration" / "target" / "release" / "zkcli.exe"

NOW = 1_800_000_000
EXPIRES = NOW + 3600
PROVIDER_ID = "scim-provider-1"
TENANT_ID = "tenant-1"
CLIENT_ID = "iam-client-1"
ENDPOINT_SCOPE = "GroupMembership"
LINK_RECORD_DOMAIN = "ac1-execution-link-record-v1"
VERIFIER_FIELDS = {
    "anchor",
    "submitted_public",
    "proof_hex",
    "operation_id",
    "binding_digest",
    "execution_link_tag",
    "created_at",
}
FORBIDDEN_VERIFIER_SUBSTRINGS = (
    "member-1",
    "team-alpha",
    "req-e2e",
    "nonce-e2e",
    "approval-digest",
    "signature_b64",
    "attribute_handle",
    "holder_secret",
    "identity_blinding",
    "rho_req",
    "rho_tag",
)


class O2CliError(RuntimeError):
    pass


class Ac1ExecutorError(RuntimeError):
    pass


def invoke(command: str, payload: Mapping[str, Any], *, startup_args=()) -> dict[str, Any]:
    if not O2BIN.exists():
        raise O2CliError(f"o2cli binary not found: {O2BIN}")
    args = [str(O2BIN), *[str(a) for a in startup_args], command]
    proc = subprocess.run(
        args,
        input=json.dumps(dict(payload)),
        text=True,
        capture_output=True,
        timeout=300,
    )
    if proc.returncode != 0:
        raise O2CliError(f"o2cli {command} exit={proc.returncode}: {proc.stderr.strip()}")
    try:
        out = json.loads(proc.stdout.strip())
    except json.JSONDecodeError as exc:
        raise O2CliError(f"o2cli {command} non-JSON output: {proc.stdout!r}") from exc
    if not out.get("ok"):
        raise O2CliError(f"o2cli {command} error: {out.get('error')}")
    return out


def setup(pk_path: Path, vk_path: Path) -> dict[str, Any]:
    return invoke("setup", {"pk_path": str(pk_path), "vk_path": str(vk_path)})


def anchor_setup(
    secret_path: Path,
    config_path: Path,
    *,
    approval_issuer_id: str,
    approval_key_id: str,
    approval_public_key_hex: str,
) -> dict[str, Any]:
    return invoke(
        "anchor-setup",
        {
            "anchor_secret_path": str(secret_path),
            "anchor_config_path": str(config_path),
            "approval_issuer_id": approval_issuer_id,
            "approval_key_id": approval_key_id,
            "approval_public_key_hex": approval_public_key_hex,
        },
    )


def holder_random(random_path: Path) -> dict[str, Any]:
    return invoke("holder-random", {"random_path": str(random_path)})


def verifier_config_init(
    anchor_config_path: Path, vk_path: Path, output_path: Path
) -> dict[str, Any]:
    return invoke(
        "verifier-config-init",
        {
            "anchor_config_path": str(anchor_config_path),
            "vk_path": str(vk_path),
            "output_path": str(output_path),
        },
    )


def anchor_issue(
    case: "Case", *, approval: SignedApproval | None = None, credential: Mapping[str, Any] | None = None
) -> dict[str, Any]:
    approval = approval or case.approval
    credential = credential or case.credential
    context = credential_context(case, case.request, approval)
    return invoke(
        "anchor-issue",
        {
            "approval": approval.as_dict(),
            "credential": dict(credential),
            "context": context,
            "attribute_handle_path": str(case.attribute_handle_path),
            "holder_witness_path": str(case.holder_witness_path),
            "random_path": str(case.random_path),
            "issued_at": NOW,
            "expires_at": EXPIRES,
        },
        startup_args=[
            "--anchor-issuer-config",
            str(case.anchor_config_path),
            "--aa-trust-config",
            str(case.aa_trust_path),
            "--anchor-secret",
            str(case.anchor_secret_path),
            "--now",
            str(NOW),
        ],
    )


def prove(case: "Case") -> dict[str, Any]:
    return invoke(
        "prove",
        {
            "context": credential_context(case),
            "attribute_handle_path": str(case.attribute_handle_path),
            "holder_witness_path": str(case.holder_witness_path),
            "random_path": str(case.random_path),
            "pk_path": str(case.o2_pk_path),
        },
    )


def init_db(db_path: Path) -> dict[str, Any]:
    return invoke("init-db", {"db_path": str(db_path)})


def store_row(db_path: Path, nullifier: str) -> dict[str, Any]:
    return invoke("store", {"db_path": str(db_path), "nullifier": nullifier})


def gate(case: "Case", payload: Mapping[str, Any]) -> dict[str, Any]:
    return invoke(
        "gate",
        dict(payload),
        startup_args=[
            "--verifier-config",
            str(case.verifier_config_path),
            "--nullifier-db",
            str(case.nullifier_db),
            "--now",
            str(NOW),
        ],
    )["result"]


def credential_context(case: "Case", request: MutationRequest | None = None,
                       approval: SignedApproval | None = None) -> dict[str, Any]:
    req = request or case.request
    ap = approval or case.approval
    return {
        "provider_id": req.provider_id,
        "tenant_id": req.tenant_id,
        "client_id": req.client_id,
        "endpoint_scope": req.endpoint_scope,
        "request_ref": req.request_ref,
        "member_id": req.member_id,
        "group_id": req.group_id,
        "operation": req.operation,
        "if_match": req.if_match,
        "request_digest": req.request_digest,
        "approval_digest": ap.approval_digest,
        "approval_nonce": ap.payload["approval_nonce"],
        "policy_version": ap.payload["policy_version"],
    }


@dataclass
class Case:
    tmp: tempfile.TemporaryDirectory[str]
    root: Path
    store: ProviderStore
    provider: ProviderSimulator
    journal: Any
    authority: ApprovalAuthority
    request: MutationRequest
    approval: SignedApproval
    o2_pk_path: Path
    o2_vk_path: Path
    aa_secret_path: Path
    aa_trust_path: Path
    holder_witness_path: Path
    attribute_handle_path: Path
    random_path: Path
    anchor_secret_path: Path
    anchor_config_path: Path
    verifier_config_path: Path
    nullifier_db: Path
    legacy_pk_path: Path
    legacy_vk_path: Path
    context: dict[str, Any] = field(default_factory=dict)
    credential: dict[str, Any] = field(default_factory=dict)
    anchor: dict[str, Any] = field(default_factory=dict)
    o2_public: dict[str, Any] = field(default_factory=dict)
    proof_hex: str = ""
    proof_bytes: int = 0
    prove_ms: int = 0
    gate_result: dict[str, Any] = field(default_factory=dict)
    verifier_payload: dict[str, Any] = field(default_factory=dict)
    verifier_payload_text: str = ""

    def close(self) -> None:
        try:
            self.journal.close()
        finally:
            for _ in range(5):
                try:
                    self.tmp.cleanup()
                    return
                except PermissionError:
                    time.sleep(0.05)


def make_case(
    case_id: str,
    *,
    operation: str = "AddMember",
    member_id: str = "member-1",
    group_id: str = "team-alpha",
    request_ref: str | None = None,
    nonce: str | None = None,
) -> Case:
    tmp = tempfile.TemporaryDirectory(prefix=f"p2323-{case_id}-")
    root = Path(tmp.name)
    store = ProviderStore(root / "provider.sqlite3")
    store.bootstrap_group(
        provider_id=PROVIDER_ID, tenant_id=TENANT_ID, group_id=group_id, members=[], version=1
    )
    provider = ProviderSimulator(
        provider_id=PROVIDER_ID,
        store=store,
        signing_key=Ed25519PrivateKey.generate(),
    )
    journal = create_journal_harness(root / "journal")
    authority = ApprovalAuthority(
        issuer_id="approval-issuer-1",
        signing_key=Ed25519PrivateKey.generate(),
        store=store,
    )
    ref = request_ref or f"req-{case_id}"
    request = MutationRequest(
        provider_id=PROVIDER_ID,
        tenant_id=TENANT_ID,
        client_id=CLIENT_ID,
        endpoint_scope=ENDPOINT_SCOPE,
        request_ref=ref,
        member_id=member_id,
        group_id=group_id,
        operation=operation,
        if_match='"v1"',
    )
    approval = authority.issue(
        agent_id="agent-iam-1",
        provider_id=PROVIDER_ID,
        tenant_id=TENANT_ID,
        member_id=member_id,
        group_id=group_id,
        operation=operation,
        request_ref=ref,
        request_digest=request.request_digest,
        approval_nonce=nonce or f"nonce-{case_id}",
        policy_version=1,
        issued_at=NOW,
        expires_at=EXPIRES,
    )

    o2_pk = root / "o2_pk.bin"
    o2_vk = root / "o2_vk.bin"
    aa_secret = root / "aa_secret.bin"
    aa_trust = root / "aa_trust.json"
    holder_witness = root / "holder_witness.private.json"
    attribute_handle = root / "attribute_handle.private.json"
    random_path = root / "o2_random.private.json"
    anchor_secret = root / "anchor_secret.bin"
    anchor_config = root / "anchor_config.json"
    verifier_config = root / "verifier_config.json"
    nullifier_db = root / "nullifier.sqlite3"
    legacy_pk = root / "legacy_pk.bin"
    legacy_vk = root / "legacy_vk.bin"

    setup(o2_pk, o2_vk)
    init_db(nullifier_db)
    zk_gate.setup(legacy_pk, legacy_vk)
    zk_gate.aa_setup(aa_secret, aa_trust)
    anchor_setup(
        anchor_secret,
        anchor_config,
        approval_issuer_id=authority.issuer_id,
        approval_key_id="iaa-key-1",
        approval_public_key_hex=binascii.hexlify(public_key_bytes(authority.verify_key)).decode("ascii"),
    )
    verifier_config_init(anchor_config, o2_vk, verifier_config)

    context = credential_context(Case.__new__(Case), request, approval)
    holder = zk_gate.holder_prepare(context, holder_witness)
    case_holder = zk_gate.aa_issue(
        context,
        aa_secret_path=aa_secret,
        holder_commit=holder.holder_commit,
        nullifier=holder.nullifier,
        issued_at=NOW,
        expires_at=EXPIRES,
        now=NOW,
        attribute_handle_path=attribute_handle,
    )
    holder_random(random_path)

    case = Case(
        tmp=tmp,
        root=root,
        store=store,
        provider=provider,
        journal=journal,
        authority=authority,
        request=request,
        approval=approval,
        o2_pk_path=o2_pk,
        o2_vk_path=o2_vk,
        aa_secret_path=aa_secret,
        aa_trust_path=aa_trust,
        holder_witness_path=holder_witness,
        attribute_handle_path=attribute_handle,
        random_path=random_path,
        anchor_secret_path=anchor_secret,
        anchor_config_path=anchor_config,
        verifier_config_path=verifier_config,
        nullifier_db=nullifier_db,
        legacy_pk_path=legacy_pk,
        legacy_vk_path=legacy_vk,
        context=context,
        credential=case_holder,
    )
    return case


def prepare_authorization(case: Case) -> dict[str, Any]:
    issued = anchor_issue(case)
    case.anchor = issued["anchor"]
    case.o2_public = issued["public_inputs"]
    proof = prove(case)
    if proof["public_inputs"] != case.o2_public:
        raise O2CliError("O2 proof public inputs differ from Anchor public inputs")
    case.proof_hex = proof["proof_hex"]
    case.proof_bytes = proof["proof_bytes"]
    case.prove_ms = proof["prove_ms"]
    return proof


def make_verifier_payload(case: Case, *, proof_hex: str | None = None,
                          public: Mapping[str, Any] | None = None,
                          anchor: Mapping[str, Any] | None = None) -> dict[str, Any]:
    payload = {
        "anchor": dict(anchor or case.anchor),
        "submitted_public": dict(public or case.o2_public),
        "proof_hex": proof_hex if proof_hex is not None else case.proof_hex,
        "operation_id": dict(anchor or case.anchor)["operation_id"],
        "binding_digest": dict(anchor or case.anchor)["binding_digest"],
        "execution_link_tag": dict(anchor or case.anchor)["execution_link_tag"],
        "created_at": NOW,
    }
    if set(payload) != VERIFIER_FIELDS:
        raise AssertionError("verifier payload field set changed")
    return payload


def run_gate(case: Case, payload: Mapping[str, Any]) -> dict[str, Any]:
    case.verifier_payload = dict(payload)
    case.verifier_payload_text = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    result = gate(case, payload)
    case.gate_result = result
    return result


def legacy_proof(case: Case) -> dict[str, Any]:
    payload = {
        "request": {
            "provider_id": case.request.provider_id,
            "tenant_id": case.request.tenant_id,
            "client_id": case.request.client_id,
            "endpoint_scope": case.request.endpoint_scope,
            "request_ref": case.request.request_ref,
            "member_id": case.request.member_id,
            "group_id": case.request.group_id,
            "operation": case.request.operation,
            "if_match": case.request.if_match,
            "request_digest": case.request.request_digest,
        },
        "approval": {
            "approval_digest": case.approval.approval_digest,
            "approval_nonce": case.approval.payload["approval_nonce"],
            "policy_version": case.approval.payload["policy_version"],
            "member_id": case.approval.payload["member_id"],
            "group_id": case.approval.payload["group_id"],
            "operation": case.approval.payload["operation"],
            "request_ref": case.approval.payload["request_ref"],
            "request_digest": case.approval.payload["request_digest"],
        },
        "pk_path": str(case.legacy_pk_path),
    }
    proc = subprocess.run(
        [str(LEGACY_ZKBIN), "prove"],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        timeout=300,
    )
    if proc.returncode != 0:
        raise O2CliError(f"legacy prove exit={proc.returncode}: {proc.stderr.strip()}")
    out = json.loads(proc.stdout.strip())
    if not out.get("ok"):
        raise O2CliError(f"legacy prove error: {out.get('error')}")
    return out


def link_signing_bytes(record: Mapping[str, Any]) -> bytes:
    payload = {k: v for k, v in record.items() if k != "signature"}
    return LINK_RECORD_DOMAIN.encode("ascii") + b"\x00" + canonical_json_bytes(payload)


def sign_link_record(record: Mapping[str, Any], key: Ed25519PrivateKey) -> dict[str, Any]:
    signed = dict(record)
    signed["signature"] = b64encode(key.sign(link_signing_bytes(record)))
    return signed


def verify_link_record(record: Mapping[str, Any], key) -> None:
    if set(record) != {
        "record_version",
        "executor_id",
        "execution_link_tag",
        "approval_tag",
        "op_digest",
        "anchor_tag",
        "nullifier",
        "operation_id",
        "binding_digest",
        "provider_event_digest",
        "result_core_digest",
        "provider_txn",
        "provider_jti",
        "created_at",
        "signature",
    }:
        raise Ac1ExecutorError("ExecutionLinkRecord field set mismatch")
    signature = b64decode(record["signature"])
    try:
        key.verify(signature, link_signing_bytes(record))
    except (ValueError, InvalidSignature) as exc:
        raise Ac1ExecutorError("ExecutionLinkRecord signature invalid") from exc


class Ac1CommandExecutor:
    """Executor adapter that adds the E2 link record without changing frozen code."""

    def __init__(self, case: Case) -> None:
        self.case = case
        self.executor_id = "iam-experiment-executor"

    def approval_context(self, request: MutationRequest) -> ApprovalContext:
        return ApprovalContext(
            agent_id="agent-iam-1",
            provider_id=request.provider_id,
            tenant_id=request.tenant_id,
            member_id=request.member_id,
            group_id=request.group_id,
            operation=request.operation,
            request_ref=request.request_ref,
            request_digest=request.request_digest,
            policy_version=1,
        )

    def _consume_approval(self, request: MutationRequest, operation_id: str) -> bool:
        approval = self.case.approval
        return self.case.store.consume_approval(
            issuer=approval.payload["issuer"],
            approval_nonce=approval.approval_nonce,
            approval_digest=approval.approval_digest,
            operation_id=operation_id,
            request_ref=request.request_ref,
            request_digest=request.request_digest,
            created_at=NOW,
        )

    def _result_core(self, response: ProviderResponse, gate_result: Mapping[str, Any],
                     operation_id: str, binding_digest: str) -> dict[str, Any]:
        event_dict = response.event.as_dict()
        return {
            "outcome": response.outcome,
            "reason_code": response.reason_code,
            "txn": response.txn,
            "jti": response.jti,
            "version_before": response.version_before,
            "version_after": response.version_after,
            "final_members": list(response.result["final_members"]),
            "provider_event": event_dict,
            "provider_event_digest": digest(event_dict),
            "operation_id": operation_id,
            "binding_digest": binding_digest,
            "approval_tag": gate_result["approval_tag"],
            "op_digest": gate_result["op_digest"],
            "nullifier": gate_result["nullifier"],
            "execution_link_tag": gate_result["execution_link_tag"],
        }

    def _link_record(self, result_core: Mapping[str, Any], response: ProviderResponse,
                     gate_result: Mapping[str, Any]) -> dict[str, Any]:
        record = {
            "record_version": 1,
            "executor_id": self.executor_id,
            "execution_link_tag": gate_result["execution_link_tag"],
            "approval_tag": gate_result["approval_tag"],
            "op_digest": gate_result["op_digest"],
            "anchor_tag": gate_result["anchor_tag"],
            "nullifier": gate_result["nullifier"],
            "operation_id": gate_result["operation_id"],
            "binding_digest": gate_result["binding_digest"],
            "provider_event_digest": result_core["provider_event_digest"],
            "result_core_digest": digest(dict(result_core)),
            "provider_txn": response.txn,
            "provider_jti": response.jti,
            "created_at": NOW,
        }
        return sign_link_record(record, self.case.journal.executor_signing_key)

    def _receipt(self, operation_id: str, binding_digest: str,
                 final_result: Mapping[str, Any]) -> dict[str, Any]:
        payload = {
            "receipt_version": 2,
            "executor_id": self.executor_id,
            "coordinator_id": "iam-experiment-coordinator",
            "global_budget_id": "NOT_APPLICABLE",
            "gateway_id": "iam-experiment-gateway",
            "lease_id": "NOT_APPLICABLE",
            "operation_id": operation_id,
            "binding_digest": binding_digest,
            "budget_receipt_digest": digest("BUDGET_NOT_USED"),
            "tool_name": "SCIM.GroupMembership",
            "tool_schema_hash": digest("SCIM_SCHEMA"),
            "arguments_digest": digest("IAM_ARGS"),
            "executor_authorization_digest": digest("EXEC_AUTH_NOT_USED"),
            "status": "SUCCEEDED",
            "result_digest": digest({"domain": "agent-tool-result-v1", "result": dict(final_result)}),
            "result": dict(final_result),
            "completed_at": NOW,
        }
        return sign_execution_receipt(payload, self.case.journal.executor_signing_key).as_dict()

    def _append(self, operation_id: str, binding_digest: str,
                response: ProviderResponse, gate_result: Mapping[str, Any]) -> dict[str, Any]:
        core = self._result_core(response, gate_result, operation_id, binding_digest)
        link = self._link_record(core, response, gate_result)
        final = {**core, "execution_link_record": link}
        receipt = self._receipt(operation_id, binding_digest, final)
        self.case.journal.client.append_result(
            operation_id=operation_id,
            binding_digest=binding_digest,
            result_value=final,
            execution_receipt=receipt,
        )
        return final

    def execute(self, request: MutationRequest | None = None,
                fault: FaultSpec | None = None) -> dict[str, Any]:
        case = self.case
        req = request or case.request
        gate_result = case.gate_result
        op = gate_result["operation_id"]
        binding = gate_result["binding_digest"]
        VerifyApprovalBeforeDispatch(
            case.approval,
            case.authority,
            self.approval_context(req),
            now=NOW,
            check_registry=False,
        )
        consumed = self._consume_approval(req, op)
        existing = case.journal.client.get_entry(operation_id=op, phase="RESULT")
        if existing is not None:
            final, event, link = self.recover()
            return {
                "status": "RECOVERED",
                "outcome": final["outcome"],
                "operation_id": op,
                "binding_digest": binding,
                "approval_consumed": consumed,
                "provider_event_digest": final["provider_event_digest"],
                "execution_link_record": link,
            }
        case.journal.client.append_intent(operation_id=op, binding_digest=binding)
        fault = fault or FaultSpec()
        try:
            response = case.provider.dispatch(req, approved=True, fault=fault, now=NOW)
        except ProviderResponseLost as exc:
            response = self._recover_response_after_commit(req, exc)
        except ProviderCrashBeforeCommit:
            return {
                "status": "UNKNOWN",
                "outcome": "UNKNOWN",
                "operation_id": op,
                "binding_digest": binding,
                "approval_consumed": consumed,
                "error_code": "PROVIDER_PRECOMMIT_CRASH",
            }

        expected_txn, expected_jti = case.provider.expected_txn_and_jti(req, response.outcome)
        VerifyProviderEvidenceForRequest(
            event=response.event,
            provider_verify_key=case.provider.verify_key,
            request=req,
            approval=case.approval,
            response=response,
            expected_txn=expected_txn,
            expected_jti=expected_jti,
        )
        final = self._append(op, binding, response, gate_result)
        return {
            "status": "SUCCEEDED",
            "outcome": final["outcome"],
            "operation_id": op,
            "binding_digest": binding,
            "approval_consumed": consumed,
            "provider_event_digest": final["provider_event_digest"],
            "execution_link_record": final["execution_link_record"],
        }

    def _recover_response_after_commit(self, request: MutationRequest,
                                       exc: ProviderResponseLost) -> ProviderResponse:
        record = self.case.provider.get_request_record(request)
        if record is None:
            raise Ac1ExecutorError("provider committed record missing after response loss")
        event = (
            record["event"]
            if isinstance(record["event"], ProviderEvent)
            else ProviderEvent.from_dict(record["event"])
        )
        return ProviderResponse(
            request_ref=request.request_ref,
            request_digest=request.request_digest,
            txn=record["txn"],
            jti=event.jti,
            outcome=event.payload["outcome"],
            reason_code=event.payload["reason_code"],
            version_before=event.payload["version_before"],
            version_after=event.payload["version_after"],
            event=event,
            result=dict(record["result"]),
            recovered=True,
        )

    def recover(self) -> tuple[dict[str, Any], ProviderEvent, dict[str, Any]]:
        case = self.case
        gate_result = case.gate_result
        op = gate_result["operation_id"]
        binding = gate_result["binding_digest"]
        entry = case.journal.client.get_entry(operation_id=op, phase="RESULT")
        if entry is None:
            raise Ac1ExecutorError("Journal RESULT missing")
        envelope = entry["envelope"]
        if envelope.get("operation_id") != op or envelope.get("binding_digest") != binding:
            raise Ac1ExecutorError("Journal RESULT operation binding mismatch")
        final = dict(envelope["result"])
        link = final["execution_link_record"]
        verify_link_record(link, case.journal.executor_verify_key)
        core = {k: v for k, v in final.items() if k != "execution_link_record"}
        if link["result_core_digest"] != digest(core):
            raise Ac1ExecutorError("result_core_digest mismatch")
        for field in ("approval_tag", "op_digest", "nullifier", "execution_link_tag",
                      "operation_id", "binding_digest", "anchor_tag"):
            if link[field] != gate_result[field]:
                raise Ac1ExecutorError(f"ExecutionLinkRecord {field} mismatch")
        if link["provider_event_digest"] != core["provider_event_digest"]:
            raise Ac1ExecutorError("provider_event_digest mismatch")

        event = ProviderEvent.from_dict(core["provider_event"])
        if digest(event.as_dict()) != core["provider_event_digest"]:
            raise Ac1ExecutorError("ProviderEvent digest mismatch")
        if not verify_provider_event(event, case.provider.verify_key):
            raise Ac1ExecutorError("ProviderEvent signature invalid")
        expected_txn, expected_jti = case.provider.expected_txn_and_jti(case.request, event.outcome)
        verify_ok = True
        try:
            VerifyProviderEvidenceForRequest(
                event=event,
                provider_verify_key=case.provider.verify_key,
                request=case.request,
                approval=case.approval,
                response=ProviderResponse(
                    request_ref=event.payload["request_ref"],
                    request_digest=event.payload["request_digest"],
                    txn=event.payload["txn"],
                    jti=event.payload["jti"],
                    outcome=event.payload["outcome"],
                    reason_code=event.payload["reason_code"],
                    version_before=event.payload["version_before"],
                    version_after=event.payload["version_after"],
                    event=event,
                    result=dict(event.payload["result"]),
                    recovered=True,
                ),
                expected_txn=expected_txn,
                expected_jti=expected_jti,
            )
        except Exception:
            verify_ok = False
        if not verify_ok:
            raise Ac1ExecutorError("Provider evidence request binding mismatch")

        receipt = ExecutionReceipt.from_dict(envelope["execution_receipt"])
        if receipt.payload.get("operation_id") != op or receipt.payload.get("binding_digest") != binding:
            raise Ac1ExecutorError("Receipt operation binding mismatch")
        if receipt.payload.get("result") != final:
            raise Ac1ExecutorError("Receipt final RESULT mismatch")
        if not verify_execution_receipt(
            receipt,
            case.journal.executor_verify_key,
            expected={"operation_id": op, "binding_digest": binding},
        ):
            raise Ac1ExecutorError("ExecutionReceipt signature invalid")
        return final, event, link


def audit_bundle(case: Case) -> dict[str, Any]:
    executor = Ac1CommandExecutor(case)
    final, event, link = executor.recover()
    row = store_row(case.nullifier_db, case.o2_public["nullifier"])
    return {
        "journal_integrity_entries": case.journal.verify_integrity(),
        "journal_operation_id": case.gate_result["operation_id"],
        "journal_binding_digest": case.gate_result["binding_digest"],
        "provider_event_digest": final["provider_event_digest"],
        "result_core_digest": link["result_core_digest"],
        "execution_link_tag": link["execution_link_tag"],
        "link_record_digest": digest(link),
        "receipt_result_digest": digest({"domain": "agent-tool-result-v1", "result": final}),
        "provider_event_request_ref": event.payload["request_ref"],
        "nullifier_row": row["row"],
        "nullifier_count": row["count"],
        "mutation_count": case.provider.mutation_counts.get(case.request.request_ref, 0),
        "dispatch_count": case.provider.dispatch_counts.get(case.request.request_ref, 0),
    }
