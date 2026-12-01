"""Run the P2.3.2.3.1 closure matrix and write raw evidence.

Reuses the P2.3.2.3 E2E-01..E2E-12 semantics, with two targeted changes:
  - E2E-12/12a check that stable Credential metadata is absent;
  - E2E-08b/08c force recover() to reject validly signed but mismatched
    ExecutionLinkRecords.
"""

from __future__ import annotations

import copy
import json
import sys
import time
from dataclasses import replace
from pathlib import Path
from typing import Any, Callable

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from experiments.agent_iam_zkp_iam_integration.python import zk_gate  # noqa: E402
from experiments.iam_mutation_recovery.command_executor import (  # noqa: E402
    ProviderEvidenceBindingError,
    VerifyProviderEvidenceForRequest,
)
from experiments.iam_mutation_recovery.faults import FaultSpec  # noqa: E402
from experiments.iam_mutation_recovery.model import MutationRequest  # noqa: E402
from experiments.iam_mutation_recovery.provider_events import verify_provider_event  # noqa: E402
from online_budget.execution_receipts import ExecutionReceipt  # noqa: E402

from experiments.o2_agent_iam_integration_231.python import o2_integration_231 as o2  # noqa: E402

RESULTS = Path(__file__).resolve().parent / "results" / "e2e"
RESULTS.mkdir(parents=True, exist_ok=True)
RECORDS: list[dict[str, Any]] = []
PERFORMANCE: dict[str, Any] = {}
EVIDENCE: dict[str, Any] = {}


def record(test_id: str, scenario: str, expected: str, actual: Any,
           failure_layer: str, status: str) -> None:
    RECORDS.append({
        "id": test_id,
        "scenario": scenario,
        "expected": expected,
        "actual": actual,
        "failure_layer": failure_layer,
        "status": status,
    })
    print(f"{test_id} {status} [{failure_layer}] {actual}")


def rejection(test_id: str, scenario: str, expected: str, expected_layer: str,
              fn: Callable[[], Any], needles: tuple[str, ...]) -> None:
    try:
        fn()
    except Exception as exc:  # noqa: BLE001 - test matrix records failure layer
        message = str(exc)
        if any(needle in message for needle in needles):
            record(test_id, scenario, expected,
                   {"rejected": True, "error": message[:400]}, expected_layer, "PASS")
        else:
            record(test_id, scenario, expected,
                   {"rejected": True, "unexpected_error": message[:400]},
                   "UNEXPECTED", "FAIL")
    else:
        record(test_id, scenario, expected, {"rejected": False}, "NONE", "FAIL")


def case_for(test_id: str, **kwargs: Any) -> o2.Case:
    return o2.make_case(test_id.lower().replace("-", ""), **kwargs)


def legal_case(case_id: str = "e2e01") -> tuple[o2.Case, dict[str, Any], dict[str, Any]]:
    case = case_for(case_id)
    start = time.perf_counter()
    o2.prepare_authorization(case)
    payload = o2.make_verifier_payload(case)
    gate_result = o2.run_gate(case, payload)
    authorization_ms = (time.perf_counter() - start) * 1000
    return case, gate_result, {"authorization_ms": authorization_ms}


def e2e01() -> None:
    case, _gate_result, timing = legal_case("e2e01")
    try:
        start = time.perf_counter()
        executor = o2.Ac1CommandExecutor(case)
        attempt = executor.execute()
        execution_ms = (time.perf_counter() - start) * 1000
        audit = o2.audit_bundle(case)
        ok = (
            attempt["status"] == "SUCCEEDED"
            and attempt["outcome"] == "APPLIED"
            and audit["mutation_count"] == 1
            and audit["nullifier_count"] == 1
            and audit["journal_integrity_entries"] == 2
        )
        PERFORMANCE["e2e01"] = {
            "authorization_ms": timing["authorization_ms"],
            "execution_ms": execution_ms,
            "prover_ms": case.prove_ms,
            "verifier_ms": case.gate_result["verify_ms"],
            "proof_bytes": case.proof_bytes,
        }
        EVIDENCE["o2_public_and_proof"] = {
            "relation_id": "p2-3-2-2-b-ac1-identity-direct-v1",
            "public_inputs": case.o2_public,
            "proof_hex": case.proof_hex,
            "proof_bytes": case.proof_bytes,
            "prove_ms": case.prove_ms,
            "verify_ms": case.gate_result["verify_ms"],
            "verifier_decision": case.gate_result["decision"],
        }
        EVIDENCE["digest_chain"] = audit
        record("E2E-01", "合法 O2 授权与 IAM mutation", "真实证明验证通过并执行",
               {"attempt": attempt["status"], "outcome": attempt["outcome"],
                "mutation_count": audit["mutation_count"],
                "journal_integrity": audit["journal_integrity_entries"]},
               "NONE", "PASS" if ok else "FAIL")
    finally:
        case.close()


def e2e02() -> None:
    first, second = case_for("e2e02a"), case_for("e2e02b")
    try:
        o2.prepare_authorization(first)
        o2.prepare_authorization(second)
        payload = o2.make_verifier_payload(first, proof_hex=second.proof_hex)
        rejection(
            "E2E-02", "篡改公共输入/替换证明", "Groth16 Verify 拒绝",
            "Groth16 Verify", lambda: o2.run_gate(first, payload),
            ("O2_GROTH16_VERIFY_FAILED",),
        )
    finally:
        first.close()
        second.close()


def e2e03() -> None:
    case = case_for("e2e03")
    try:
        o2.prepare_authorization(case)
        old_start = time.perf_counter()
        legacy = o2.legacy_proof(case)
        old_prove_ms = (time.perf_counter() - old_start) * 1000
        payload = o2.make_verifier_payload(case, proof_hex=legacy["proof_hex"])
        rejection(
            "E2E-03a", "旧关系证明提交 O2 验证器", "O2 验证器拒绝",
            "Groth16 Verify", lambda: o2.run_gate(case, payload),
            ("O2_GROTH16_VERIFY_FAILED",),
        )
        legacy_payload = {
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
            "holder_secret_seed": "",
            "submitted_public": legacy["public_inputs"],
            "proof_hex": case.proof_hex,
            "operation_id": "legacy-operation",
            "binding_digest": "legacy-binding",
            "created_at": o2.NOW,
            "skip_consume": True,
            "vk_path": str(case.legacy_vk_path),
            "db_path": str(case.nullifier_db),
        }
        legacy_result = zk_gate._invoke("gate", legacy_payload)["result"]
        legacy_ok = (
            not legacy_result.get("proof_valid")
            and legacy_result.get("decision") in {"REJECT_INVALID_PROOF", "REJECT_FIELD_BINDING"}
        )
        record(
            "E2E-03b", "O2 证明提交旧关系验证器", "旧验证器链拒绝",
            {"decision": legacy_result.get("decision"),
             "proof_valid": legacy_result.get("proof_valid"),
             "detail": str(legacy_result.get("detail", ""))[:200]},
            "Legacy field-binding (pre-Groth16)", "PASS" if legacy_ok else "FAIL",
        )
        PERFORMANCE["e2e03"] = {
            "legacy_prove_ms": old_prove_ms,
            "o2_prove_ms": case.prove_ms,
        }
    finally:
        case.close()


def e2e04() -> None:
    case, _gate_result, _timing = legal_case("e2e04")
    try:
        executor = o2.Ac1CommandExecutor(case)
        executor.execute()
        before = case.provider.mutation_counts.get(case.request.request_ref, 0)
        replay = o2.run_gate(case, o2.make_verifier_payload(case))
        attempt = executor.execute()
        after = case.provider.mutation_counts.get(case.request.request_ref, 0)
        audit = o2.audit_bundle(case)
        ok = (before == after == 1 and attempt["status"] == "RECOVERED"
              and replay["decision"] == "RECOVERY_ALLOWED")
        record("E2E-04", "重放相同 nullifier", "不发生第二次 mutation",
               {"decision": replay["decision"], "status": attempt["status"],
                "mutation_count_before": before, "mutation_count_after": after,
                "consume_count": audit["nullifier_row"]["consume_count"]},
               "Nullifier/Journal recovery", "PASS" if ok else "FAIL")
    finally:
        case.close()


def e2e05() -> None:
    case = case_for("e2e05")
    try:
        o2.prepare_authorization(case)
        changed = replace(case.request, operation="RemoveMember")
        case.request = changed
        rejection(
            "E2E-05", "修改 operation/target", "授权关系不匹配，Anchor Issuer 拒绝",
            "Anchor Issuer trust validation", lambda: o2.anchor_issue(case),
            ("ApprovalContext", "CredentialContext", "approval trust validation",
             "credential context validation"),
        )
    finally:
        case.close()


def e2e06() -> None:
    case = case_for("e2e06")
    try:
        o2.prepare_authorization(case)
        payload = o2.make_verifier_payload(case)
        payload["anchor"]["signature"] = "00" * 64
        rejection(
            "E2E-06a", "替换/篡改 Anchor", "Issuer 信任验证拒绝",
            "Anchor Issuer trust validation", lambda: o2.run_gate(case, payload),
            ("AC1_ANCHOR_SIGNATURE_INVALID",),
        )
        bad_credential = copy.deepcopy(case.credential)
        bad_credential["signature"] = "00" * 128
        rejection(
            "E2E-06b", "替换/篡改 Credential", "AA Credential 验证拒绝",
            "Anchor Issuer trust validation",
            lambda: o2.anchor_issue(case, credential=bad_credential),
            ("credential signature validation failed", "SignatureInvalid"),
        )
    finally:
        case.close()


def e2e07() -> None:
    case, _gate_result, _timing = legal_case("e2e07")
    try:
        o2.Ac1CommandExecutor(case).execute()
        entry = case.journal.client.get_entry(
            operation_id=case.gate_result["operation_id"], phase="RESULT"
        )
        core = dict(entry["envelope"]["result"])
        event = copy.deepcopy(core["provider_event"])
        event["payload"]["outcome"] = "TAMPERED"
        signature_ok = verify_provider_event(
            event, case.provider.verify_key
        )
        rejection(
            "E2E-07", "篡改 ProviderEvent", "Provider 签名或摘要校验失败",
            "Provider signature",
            lambda: VerifyProviderEvidenceForRequest(
                event=event,
                provider_verify_key=case.provider.verify_key,
                request=case.request,
                approval=case.approval,
                response=case.provider.dispatch.__self__._response(
                    request=case.request,
                    txn=event["payload"]["txn"],
                    event=o2.ProviderEvent.from_dict(event),
                    result=event["payload"]["result"],
                ),
                expected_txn=event["payload"]["txn"],
                expected_jti=event["payload"]["jti"],
            ),
            ("signature invalid", "provider evidence", "mismatch", "TAMPERED"),
        ) if not signature_ok else None
        if signature_ok:
            record("E2E-07", "篡改 ProviderEvent", "Provider 签名或摘要校验失败",
                   {"signature_ok": signature_ok}, "Provider signature", "FAIL")
    finally:
        case.close()


def e2e08() -> None:
    case, _gate_result, _timing = legal_case("e2e08")
    try:
        executor = o2.Ac1CommandExecutor(case)
        executor.execute()
        entry = case.journal.client.get_entry(
            operation_id=case.gate_result["operation_id"], phase="RESULT"
        )
        link = dict(entry["envelope"]["result"]["execution_link_record"])
        bad_signature = dict(link)
        bad_signature["signature"] = "AA" + bad_signature["signature"][2:]
        rejection(
            "E2E-08a", "篡改 ExecutionLinkRecord 签名", "Executor 签名校验失败",
            "Executor signature",
            lambda: o2.verify_link_record(bad_signature, case.journal.executor_verify_key),
            ("signature invalid", "ExecutionLinkRecord"),
        )

        def check_resigned_binding(test_id: str, field: str, bad_value: Any,
                                   needle: str) -> None:
            resigned = o2.sign_link_record(
                {**link, field: bad_value}, case.journal.executor_signing_key
            )
            # The attacker-produced record has a valid Executor signature; this
            # test must go through recover() to check instance binding.
            o2.verify_link_record(resigned, case.journal.executor_verify_key)
            tampered_entry = copy.deepcopy(entry)
            tampered_entry["envelope"]["result"]["execution_link_record"] = resigned
            original_get = case.journal.client.get_entry
            case.journal.client.get_entry = lambda **kwargs: (  # type: ignore[method-assign]
                tampered_entry if kwargs.get("phase") == "RESULT" else original_get(**kwargs)
            )
            try:
                try:
                    executor.recover()
                except Exception as exc:  # noqa: BLE001 - expected rejection layer
                    ok = needle in str(exc)
                    record(
                        test_id,
                        f"合法签名但 {field} 被重签篡改",
                        "recover() 因授权绑定不匹配拒绝",
                        {"resigned_signature_valid": True, "recover_rejected": True,
                         "error": str(exc)[:400]},
                        "ExecutionLinkRecord binding", "PASS" if ok else "FAIL",
                    )
                else:
                    record(
                        test_id, f"合法签名但 {field} 被重签篡改",
                        "recover() 因授权绑定不匹配拒绝",
                        {"resigned_signature_valid": True, "recover_rejected": False},
                        "ExecutionLinkRecord binding", "FAIL",
                    )
            finally:
                case.journal.client.get_entry = original_get  # type: ignore[method-assign]

        check_resigned_binding(
            "E2E-08b", "nullifier", "0", "ExecutionLinkRecord nullifier mismatch"
        )
        check_resigned_binding(
            "E2E-08c", "op_digest", "sha256:op-digest-tampered",
            "ExecutionLinkRecord op_digest mismatch",
        )

        final, event, normal_link = executor.recover()
        record(
            "E2E-08d", "正常 ExecutionLinkRecord 恢复", "recover() 成功",
            {"outcome": final["outcome"],
             "provider_event_digest": final["provider_event_digest"],
             "link_tag": normal_link["execution_link_tag"]},
            "ExecutionLinkRecord binding", "PASS",
        )
    finally:
        case.close()


def e2e09() -> None:
    case, _gate_result, _timing = legal_case("e2e09")
    try:
        executor = o2.Ac1CommandExecutor(case)
        executor.execute()
        original_get = case.journal.client.get_entry
        entry = original_get(operation_id=case.gate_result["operation_id"], phase="RESULT")
        tampered = copy.deepcopy(entry)
        tampered["envelope"]["operation_id"] = "sha256:journal-tampered"
        case.journal.client.get_entry = lambda **kwargs: (  # type: ignore[method-assign]
            tampered if kwargs.get("phase") == "RESULT" else original_get(**kwargs)
        )
        try:
            rejection(
                "E2E-09", "篡改 Journal RESULT", "Journal 一致性校验失败",
                "Journal", executor.recover,
                ("Journal RESULT operation binding mismatch",),
            )
        finally:
            case.journal.client.get_entry = original_get  # type: ignore[method-assign]
    finally:
        case.close()


def e2e10() -> None:
    case = case_for("e2e10")
    try:
        o2.prepare_authorization(case)
        o2.run_gate(case, o2.make_verifier_payload(case))
        attempt = o2.Ac1CommandExecutor(case).execute(
            fault=FaultSpec(after_commit_before_response=True)
        )
        audit = o2.audit_bundle(case)
        ok = (
            attempt["status"] == "SUCCEEDED"
            and audit["mutation_count"] == 1
            and audit["dispatch_count"] == 1
        )
        record("E2E-10", "Provider 执行后响应丢失", "恢复不重复执行",
               {"status": attempt["status"], "mutation_count": audit["mutation_count"],
                "dispatch_count": audit["dispatch_count"]},
               "Provider/Journal recovery", "PASS" if ok else "FAIL")
    finally:
        case.close()


def e2e11() -> None:
    case, _gate_result, _timing = legal_case("e2e11")
    try:
        executor = o2.Ac1CommandExecutor(case)
        executor.execute()
        original_get = case.journal.client.get_entry
        entry = original_get(operation_id=case.gate_result["operation_id"], phase="RESULT")
        tampered = copy.deepcopy(entry)
        receipt = ExecutionReceipt.from_dict(tampered["envelope"]["execution_receipt"])
        receipt.payload["result"]["outcome"] = "TAMPERED"
        tampered["envelope"]["execution_receipt"] = receipt.as_dict()
        case.journal.client.get_entry = lambda **kwargs: (  # type: ignore[method-assign]
            tampered if kwargs.get("phase") == "RESULT" else original_get(**kwargs)
        )
        try:
            rejection(
                "E2E-11", "篡改最终 RESULT 对应 Receipt", "Receipt 验证失败",
                "Receipt", executor.recover,
                ("Receipt final RESULT mismatch", "ExecutionReceipt signature invalid"),
            )
        finally:
            case.journal.client.get_entry = original_get  # type: ignore[method-assign]
    finally:
        case.close()


FORBIDDEN_VERIFIER_KEYS = o2.VERIFIER_ANCHOR_FORBIDDEN_KEYS | {
    "credential", "context", "anchor_tag_value",
}


def collect_keys(value: Any, keys: set[str]) -> None:
    if isinstance(value, dict):
        keys.update(str(k) for k in value)
        for item in value.values():
            collect_keys(item, keys)
    elif isinstance(value, list):
        for item in value:
            collect_keys(item, keys)


def stable_identity_substrings(case: Any) -> list[str]:
    credential_payload = {
        k: v for k, v in dict(case.credential).items() if k != "signature"
    }
    values = [
        case.credential.get("credential_id"),
        o2.digest(credential_payload),
        case.credential.get("subject_binding"),
        case.approval.approval_digest,
        case.request.request_ref,
        case.request.member_id,
        case.request.group_id,
        case.request.tenant_id,
    ]
    return sorted({str(v) for v in values if v})


def e2e12() -> None:
    case = case_for("e2e12")
    try:
        o2.prepare_authorization(case)
        payload = o2.make_verifier_payload(case)
        o2.run_gate(case, payload)
        text = case.verifier_payload_text
        forbidden_values = set(o2.FORBIDDEN_VERIFIER_SUBSTRINGS) | set(
            stable_identity_substrings(case)
        )
        forbidden_hits = sorted(s for s in forbidden_values if s and s in text)
        keys: set[str] = set()
        collect_keys(payload, keys)
        bad_keys = sorted(keys & FORBIDDEN_VERIFIER_KEYS)
        ok = not forbidden_hits and not bad_keys and set(payload) == o2.VERIFIER_FIELDS
        EVIDENCE["verifier_view"] = {
            "payload": payload,
            "raw_json": text,
            "payload_bytes": len(text.encode("utf-8")),
            "forbidden_substrings": forbidden_hits,
            "forbidden_keys": bad_keys,
            "checked_keys": sorted(FORBIDDEN_VERIFIER_KEYS),
        }
        record("E2E-12", "Verifier-view 隐私检查",
               "不泄漏完整身份、Credential、稳定 Credential 标识和私有 witness",
               {"payload_fields": sorted(payload), "forbidden_substrings": forbidden_hits,
                "forbidden_keys": bad_keys, "payload_bytes": len(text.encode("utf-8"))},
               "Verifier view", "PASS" if ok else "FAIL")
    finally:
        case.close()


def e2e12_reuse() -> None:
    case = case_for("e2e12a")
    try:
        o2.prepare_authorization(case)
        first = dict(case.anchor)
        second_random = case.root / "o2_random_reuse.private.json"
        o2.holder_random(second_random)
        second = o2.anchor_issue(case, random_path=second_random)["anchor"]

        anchors = [first, second]
        keys: set[str] = set()
        collect_keys(anchors, keys)
        bad_keys = sorted(keys & FORBIDDEN_VERIFIER_KEYS)
        values = set(o2.FORBIDDEN_VERIFIER_SUBSTRINGS) | set(stable_identity_substrings(case))
        text = json.dumps(anchors, sort_keys=True, separators=(",", ":"))
        forbidden_hits = sorted(s for s in values if s and s in text)
        distinct_tag = (
            first["public_inputs"]["approval_tag"] != second["public_inputs"]["approval_tag"]
        )
        distinct_anchor_tag = first["anchor_tag"] != second["anchor_tag"]
        ok = (
            distinct_tag
            and distinct_anchor_tag
            and not bad_keys
            and not forbidden_hits
            and "credential_id" not in first
            and "credential_digest" not in first
            and "credential_id" not in second
            and "credential_digest" not in second
        )
        EVIDENCE["verifier_anchor_reuse"] = {
            "same_credential": True,
            "anchor_count": 2,
            "approval_tags_distinct": distinct_tag,
            "anchor_tags_distinct": distinct_anchor_tag,
            "first_anchor_fields": sorted(first),
            "second_anchor_fields": sorted(second),
            "forbidden_keys": bad_keys,
            "forbidden_substrings": forbidden_hits,
        }
        record("E2E-12a", "同一 Credential 不同随机化材料签发多 Anchor",
               "Verifier-facing Anchor 无稳定 Credential 标识且标签随机化",
               {"approval_tags_distinct": distinct_tag,
                "anchor_tags_distinct": distinct_anchor_tag,
                "forbidden_keys": bad_keys, "forbidden_substrings": forbidden_hits},
               "Verifier view", "PASS" if ok else "FAIL")
    finally:
        case.close()


def e2e12_leak_detector() -> None:
    case = case_for("e2e12b")
    try:
        o2.prepare_authorization(case)
        credential_payload = {
            k: v for k, v in dict(case.credential).items() if k != "signature"
        }
        leaked = copy.deepcopy(o2.make_verifier_payload(case))
        leaked["anchor"]["credential_id"] = case.credential["credential_id"]
        leaked["anchor"]["credential_digest"] = o2.digest(credential_payload)
        text = json.dumps(leaked, sort_keys=True, separators=(",", ":"))
        keys: set[str] = set()
        collect_keys(leaked, keys)
        detected_keys = sorted(keys & FORBIDDEN_VERIFIER_KEYS)
        detected_values = sorted(s for s in set(stable_identity_substrings(case)) if s in text)
        expected_pair = {"credential_id", "credential_digest"}
        ok = (
            expected_pair <= set(detected_keys)
            and case.credential["credential_id"] in detected_values
            and o2.digest(credential_payload) in detected_values
        )
        EVIDENCE["verifier_leak_detector"] = {
            "injected_credential_id": case.credential["credential_id"],
            "injected_credential_digest": o2.digest(credential_payload),
            "detected_keys": detected_keys,
            "detected_values": detected_values,
        }
        record("E2E-12b", "旧 Credential 元数据漏检回归",
               "检查机制识别原 P2.3.2.3 漏掉的两个稳定字段",
               {"detected_keys": detected_keys,
                "detected_value_count": len(detected_values)},
               "Verifier view", "PASS" if ok else "FAIL")
    finally:
        case.close()


def main() -> int:
    tests = [e2e01, e2e02, e2e03, e2e04, e2e05, e2e06,
             e2e07, e2e08, e2e09, e2e10, e2e11, e2e12, e2e12_reuse, e2e12_leak_detector]
    for test in tests:
        try:
            test()
        except Exception as exc:  # noqa: BLE001 - keep the full matrix
            record(test.__name__.upper(), "测试执行异常", "PASS",
                   {"error": str(exc)[:400]}, "HARNESS", "FAIL")
    status = "PASS" if all(r["status"] == "PASS" for r in RECORDS) else "FAIL"
    output = {"status": status, "tests": RECORDS, "performance": PERFORMANCE}
    (RESULTS / "e2e_tests.json").write_text(
        json.dumps(output, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    (RESULTS / "e2e_tests.txt").write_text(
        "\n".join(f"{r['id']}\t{r['status']}\t{r['failure_layer']}\t{r['scenario']}"
                  for r in RECORDS) + "\n",
        encoding="utf-8",
    )
    (RESULTS / "performance.json").write_text(
        json.dumps(PERFORMANCE, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    for name, value in EVIDENCE.items():
        (RESULTS / f"{name}.json").write_text(
            json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
    print(f"OVERALL={status}")
    return 0 if status == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
