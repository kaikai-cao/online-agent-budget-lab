from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .scenarios import ScenarioResult, run_all

RESULTS_DIR = Path(__file__).resolve().parent / "results" / "e1_1"
REPO_ROOT = Path(__file__).resolve().parents[2]

HASH_TARGETS = (
    "docs/S5.2_E1.1_PROVIDER_EVIDENCE_REVOCATION_HARDENING.md",
    "experiments/iam_mutation_recovery/README.md",
    "experiments/iam_mutation_recovery/approval.py",
    "experiments/iam_mutation_recovery/command_executor.py",
    "experiments/iam_mutation_recovery/experiment_runner.py",
    "experiments/iam_mutation_recovery/provider.py",
    "experiments/iam_mutation_recovery/provider_events.py",
    "experiments/iam_mutation_recovery/provider_store.py",
    "experiments/iam_mutation_recovery/scenarios.py",
    "experiments/iam_mutation_recovery/tests/test_e1_1_hardening.py",
    "experiments/iam_mutation_recovery/results/e1_1/provider_evidence_revocation_hardening_run.json",
    "experiments/iam_mutation_recovery/results/e1_1/summary.md",
)


def _by_id(results: list[ScenarioResult], scenario_id: str) -> ScenarioResult:
    for item in results:
        if item.scenario_id == scenario_id:
            return item
    raise KeyError(scenario_id)


def compute_acceptance(results: list[ScenarioResult]) -> dict[str, str]:
    e1 = _by_id(results, "E1")
    e2 = _by_id(results, "E2")
    e3 = _by_id(results, "E3")
    e5 = _by_id(results, "E5")
    e6 = _by_id(results, "E6")
    e7 = _by_id(results, "E7")
    e8 = _by_id(results, "E8")
    e9 = _by_id(results, "E9")
    e10 = _by_id(results, "E10")
    e11 = _by_id(results, "E11")
    e12 = _by_id(results, "E12")
    e13 = _by_id(results, "E13")
    absent = _by_id(results, "IF_MATCH_ABSENT")
    old = _by_id(results, "IF_MATCH_SAME_OLD")
    new = _by_id(results, "IF_MATCH_REREAD_NEW")

    def passed(condition: bool) -> str:
        return "PASS" if condition else "FAIL"

    e2_details = e2.details
    e11_details = e11.details
    e12_details = e12.details
    e13_details = e13.details
    e5_details = e5.details
    e9_details = e9.details

    return {
        "PROVIDER_EVENT_SIGNATURE": passed(
            bool(e2_details["journal_provider_event_present"])
            and bool(e2_details["journal_provider_event_signature_valid"])
        ),
        "PROVIDER_EVENT_REQUEST_BINDING": passed(
            e2_details["provider_event_binding"] == "PASS"
            and e13_details["stable_event"]
            and e13_details["original_record_unchanged"]
        ),
        "PROVIDER_EVENT_PERSISTENCE_IN_JOURNAL": passed(
            bool(e2_details["journal_provider_event_present"])
            and bool(e2_details["journal_provider_event_digest"])
            and e2.journal_result_count == 1
        ),
        "APPROVAL_REVOKE_CONSUME_ATOMICITY": passed(
            e10.outcome == "FAIL_CLOSED"
            and e11.outcome == "FAIL_CLOSED"
            and e11_details["consumption_rows"] == 0
            and e11.provider_dispatch_count == 0
            and e12_details["same_request_recovered"]
            and bool(e12_details["different_request_error_type"])
        ),
        "DUPLICATE_CONFLICT_RETRY": passed(
            e13.outcome == "CONFLICT"
            and all(item == "CONFLICT" for item in e13_details["conflict_outcomes"])
            and e13_details["stable_txn"]
            and e13_details["stable_jti"]
            and e13_details["stable_event"]
            and e13_details["original_record_unchanged"]
            and e13_details["mutations_after_first"] == e13_details["mutations_after_second"]
        ),
        "DUPLICATE_DELIVERY_DEDUP": passed(
            e5.inbox_process_count == 1
            and e5_details["delivery_attempts"] == 2
            and bool(e5_details["consumer_signature_verified"])
            and e5_details["consumer_verified_deliveries"] == 2
        ),
        "DESIRED_STATE_CLAIM_SCOPE": (
            "CORRECT"
            if e9_details["claim_scope"] == "RECREATED_RECONCILER_OBSERVES_PERSISTED_PROVIDER_STATE"
            else "FAIL"
        ),
        "PROVIDER_LOCAL_ATOMIC_COMMIT": passed(
            e1.outcome == "NO_COMMIT"
            and not e1.details["request_record_exists"]
            and e2.state_mutation_count == 1
            and e8.state_mutation_count == 1
        ),
        "RESPONSE_LOSS_RECOVERY": passed(
            e2.outcome == "APPLIED"
            and e2.recovery_attempt_count == 1
            and e2.journal_intent_count == 1
        ),
        "REQUEST_IDEMPOTENCY": passed(
            e2.provider_dispatch_count == 2
            and e2.state_mutation_count == 1
            and e3.outcome == "CONFLICT"
            and e3.details["mutations_after_first"] == e3.details["mutations_after_second"]
        ),
        "IF_MATCH_CONFLICT": passed(
            e6.outcome == "CONFLICT"
            and absent.outcome == "CONFLICT"
            and old.outcome == "CONFLICT"
            and e6.state_mutation_count == 0
            and absent.state_mutation_count == 0
            and old.state_mutation_count == 0
        ),
        "NO_CHANGE_DISTINGUISHED": passed(
            e4_no_change(results) and new.outcome == "NO_CHANGE" and new.state_mutation_count == 0
        ),
    }


def e4_no_change(results: list[ScenarioResult]) -> bool:
    e4 = _by_id(results, "E4")
    return e4.outcome == "NO_CHANGE" and e4.state_mutation_count == 0


def _timeline(e2: ScenarioResult) -> str:
    second = e2.details["second_attempt"]
    return (
        "1. Signed Approval issued for AddMember(member-1, group-1)\n"
        f"2. Journal INTENT appended once: operation_id={e2.operation_id}\n"
        "3. Provider local transaction committed once; response was deliberately lost\n"
        f"4. Provider Evidence: txn={e2.provider_txn}, jti={e2.jti}, outcome={e2.outcome}\n"
        f"5. Provider signed event persisted in Journal RESULT: digest={e2.details['journal_provider_event_digest']}\n"
        f"6. Journal RESULT appended once: receipt status={second.get('status')}\n"
        "7. Retry recovered both the original result and the original Provider signed event; "
        f"dispatch_count={e2.provider_dispatch_count}, state_mutation_count={e2.state_mutation_count}\n"
    )


def _write_hashes() -> None:
    lines = []
    for relative in HASH_TARGETS:
        path = REPO_ROOT / relative
        if not path.exists():
            raise FileNotFoundError(relative)
        value = hashlib.sha256(path.read_bytes()).hexdigest()
        lines.append(f"{value}  {relative}")
    (RESULTS_DIR / "sha256.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_results() -> dict[str, Any]:
    results = run_all()
    acceptance = compute_acceptance(results)
    overall = "PASS" if all(v in {"PASS", "CORRECT"} for v in acceptance.values()) else "FAIL"
    payload = {
        "schema_version": "s5-2-e1-1-provider-evidence-revocation-hardening-v1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "overall": overall,
        "acceptance": acceptance,
        "targeted_tests": {
            "file": "experiments/iam_mutation_recovery/tests/test_e1_1_hardening.py",
            "minimum_required": 7,
            "coverage": [
                "valid_provider_event_binding",
                "signed_request_ref_mismatch",
                "signed_request_digest_mismatch",
                "signed_member_group_mismatch",
                "signed_provider_id_mismatch",
                "tampered_signature",
                "journal_event_recovery_and_independent_verification",
                "revoke_before_consume",
                "consume_before_revoke",
                "duplicate_conflict_retry",
                "consumer_signature_verification_before_inbox",
            ],
        },
        "scenarios": [r.to_dict() for r in results],
        "boundaries": [
            "SQLite SCIM Provider is a local simulator, not a real enterprise SCIM service.",
            "No Halo2/Groth16/ZKP circuit is used in this stage.",
            "No D10/D11 budget credential is validated or fabricated; receipt digest fields are structural test markers.",
            "InProcessChannel is a test path and does not provide OS identity isolation.",
            "Provider signed evidence is a signed fact bound to a request instance; it is not a cryptographic proof of real-world state transition.",
            "E5 is DUPLICATE_DELIVERY_DEDUP only; OUTBOX_RETRY_AFTER_PUBLISHER_CRASH is not exercised.",
            "E9 is RECREATED_RECONCILER_OBSERVES_PERSISTED_PROVIDER_STATE only; no persistent Desired-State Controller is claimed.",
            "No production performance claim is made from this testbed.",
        ],
    }
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    json_path = RESULTS_DIR / "provider_evidence_revocation_hardening_run.json"
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    e2 = _by_id(results, "E2")
    lines = [
        "# S5.2-E.1.1 Provider Evidence Binding & Approval Revocation Hardening",
        "",
        f"OVERALL = {overall}",
        "",
        "## Acceptance",
        "",
        "| Field | Result |",
        "|---|---|",
    ]
    lines.extend(f"| {key} | {value} |" for key, value in acceptance.items())
    lines.extend(
        [
            "",
            "## Scenario Summary",
            "",
            "| ID | Outcome | Dispatch | Mutations | Outbox | Inbox | Journal INTENT | Journal RESULT | Final members | ETag |",
            "|---|---|---:|---:|---:|---:|---:|---:|---|---|",
        ]
    )
    for r in results:
        lines.append(
            f"| {r.scenario_id} | {r.outcome} | {r.provider_dispatch_count} | {r.state_mutation_count} | "
            f"{r.outbox_publish_count} | {r.inbox_process_count} | {r.journal_intent_count} | "
            f"{r.journal_result_count} | {', '.join(r.final_group_members) or '-'} | {r.final_etag} |"
        )
    lines.extend(
        [
            "",
            "## Complete Runtime Timeline (E2)",
            "",
            _timeline(e2),
            "## Honest Boundaries",
            "",
        ]
    )
    lines.extend(f"- {item}" for item in payload["boundaries"])
    summary_path = RESULTS_DIR / "summary.md"
    summary_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    _write_hashes()
    return payload


if __name__ == "__main__":
    output = write_results()
    print(json.dumps({"overall": output["overall"], "acceptance": output["acceptance"]}, ensure_ascii=False, indent=2))
