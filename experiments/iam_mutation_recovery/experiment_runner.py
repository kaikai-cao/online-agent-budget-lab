from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .scenarios import ScenarioResult, run_all

RESULTS_DIR = Path(__file__).resolve().parent / "results"


def _by_id(results: list[ScenarioResult], scenario_id: str) -> ScenarioResult:
    for item in results:
        if item.scenario_id == scenario_id:
            return item
    raise KeyError(scenario_id)


def compute_acceptance(results: list[ScenarioResult]) -> dict[str, str]:
    e1 = _by_id(results, "E1")
    e2 = _by_id(results, "E2")
    e3 = _by_id(results, "E3")
    e4 = _by_id(results, "E4")
    e5 = _by_id(results, "E5")
    e6 = _by_id(results, "E6")
    e7 = _by_id(results, "E7")
    e8 = _by_id(results, "E8")
    e9 = _by_id(results, "E9")
    e10 = _by_id(results, "E10")
    absent = _by_id(results, "IF_MATCH_ABSENT")
    old = _by_id(results, "IF_MATCH_SAME_OLD")
    new = _by_id(results, "IF_MATCH_REREAD_NEW")

    def passed(condition: bool) -> str:
        return "PASS" if condition else "FAIL"

    return {
        "PROVIDER_ATOMIC_LOCAL_COMMIT": passed(
            e1.outcome == "NO_COMMIT" and not e1.details["request_record_exists"]
            and e2.state_mutation_count == 1 and e8.state_mutation_count == 1
        ),
        "REQUEST_IDEMPOTENCY": passed(
            e2.provider_dispatch_count == 2 and e2.state_mutation_count == 1
            and e3.outcome == "CONFLICT" and e3.state_mutation_count == 1
            and e3.details["mutations_after_first"] == e3.details["mutations_after_second"]
        ),
        "RESPONSE_LOSS_RECOVERY": passed(
            e2.outcome == "APPLIED" and e2.recovery_attempt_count == 1
            and e2.journal_intent_count == 1 and e2.journal_result_count == 1
        ),
        "APPROVAL_NONCE_SINGLE_CONSUMPTION": passed(
            e7.outcome == "ONE_CONSUMED" and e7.details["ledger_rows"] == 1
            and "conflict" in e7.details["thread_outcomes"]
        ),
        "PROVIDER_EVENT_SIGNATURE": passed(
            e2.outcome == "APPLIED" and bool(e2.provider_txn) and bool(e2.jti)
            and e5.outcome == "APPLIED"
        ),
        "OUTBOX_AT_LEAST_ONCE": passed(e5.outbox_publish_count == 1),
        "EVENT_INBOX_DEDUP": passed(e5.inbox_process_count == 1 and e5.details["delivery_attempts"] == 2),
        "IF_MATCH_CONFLICT": passed(
            e6.outcome == "CONFLICT" and absent.outcome == "CONFLICT" and old.outcome == "CONFLICT"
            and e6.state_mutation_count == 0 and absent.state_mutation_count == 0 and old.state_mutation_count == 0
        ),
        "NO_CHANGE_DISTINGUISHED": passed(
            e4.outcome == "NO_CHANGE" and new.outcome == "NO_CHANGE"
            and e4.state_mutation_count == 0 and new.state_mutation_count == 0
        ),
        "DESIRED_STATE_RECOVERY": passed(
            e9.outcome == "TARGET_ALREADY_SATISFIED"
            and e9.details["first_caused_mutation"]
            and not e9.details["second_caused_mutation"]
            and e9.state_mutation_count == 1
        ),
        "APPROVAL_REVOKE_FAIL_CLOSED": passed(
            e10.outcome == "FAIL_CLOSED" and e10.provider_dispatch_count == 0
            and e10.state_mutation_count == 0
        ),
    }


def _timeline(e2: ScenarioResult) -> str:
    second = e2.details["second_attempt"]
    return (
        "1. Signed Approval issued for AddMember(member-1, group-1)\n"
        f"2. Journal INTENT appended once: operation_id={e2.operation_id}\n"
        "3. Provider local transaction committed once; response was deliberately lost\n"
        f"4. Provider Evidence: txn={e2.provider_txn}, jti={e2.jti}, outcome={e2.outcome}\n"
        f"5. Journal RESULT appended once: receipt status={second.get('status')}\n"
        "6. Retry with the original request_ref/digest returned the original result; "
        f"dispatch_count={e2.provider_dispatch_count}, state_mutation_count={e2.state_mutation_count}\n"
    )


def write_results() -> dict[str, Any]:
    results = run_all()
    acceptance = compute_acceptance(results)
    overall = "PASS" if all(v == "PASS" for v in acceptance.values()) else "FAIL"
    payload = {
        "schema_version": "s5-2-e1-first-run-v1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "overall": overall,
        "acceptance": acceptance,
        "scenarios": [r.to_dict() for r in results],
        "boundaries": [
            "SQLite SCIM Provider is a local simulator, not a real enterprise SCIM service.",
            "No Halo2/Groth16/ZKP circuit is used in this stage.",
            "No D10/D11 budget credential is validated or fabricated; receipt digest fields are structural test markers.",
            "InProcessChannel is a test path and does not provide OS identity isolation.",
            "Provider signed evidence is a signed fact, not a cryptographic proof of real-world state transition.",
            "No production performance claim is made from this testbed.",
        ],
    }
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    json_path = RESULTS_DIR / "first_fault_injection_run.json"
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    e2 = _by_id(results, "E2")
    lines = [
        "# S5.2-E.1 First Fault Injection Run",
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
    return payload


if __name__ == "__main__":
    output = write_results()
    print(json.dumps({"overall": output["overall"], "acceptance": output["acceptance"]}, ensure_ascii=False, indent=2))
