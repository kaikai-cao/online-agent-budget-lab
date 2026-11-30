from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import harness

RESULTS_DIR = Path(__file__).resolve().parent / "results"
REPO_ROOT = Path(__file__).resolve().parents[3]

HASH_TARGETS = (
    "experiments/iam_mutation_recovery/approval_lifecycle/__init__.py",
    "experiments/iam_mutation_recovery/approval_lifecycle/harness.py",
    "experiments/iam_mutation_recovery/approval_lifecycle/test_approval_lifecycle.py",
    "experiments/iam_mutation_recovery/approval_lifecycle/run_approval_lifecycle.py",
    "experiments/iam_mutation_recovery/approval_lifecycle/results/approval_lifecycle_run.json",
    "experiments/iam_mutation_recovery/approval_lifecycle/results/summary.md",
    "experiments/iam_mutation_recovery/approval_lifecycle/results/test_commands.json",
    "experiments/iam_mutation_recovery/approval_lifecycle/results/lifecycle_tests_output.txt",
    "experiments/iam_mutation_recovery/approval_lifecycle/results/e2_tests_output.txt",
    "experiments/iam_mutation_recovery/approval_lifecycle/results/iam_tests_output.txt",
    "experiments/iam_mutation_recovery/approval_lifecycle/results/core_suite_output.txt",
    "experiments/iam_mutation_recovery/approval_lifecycle/results/extended_pytest_output.txt",
    "experiments/iam_mutation_recovery/approval_lifecycle/results/full_suite_rerun_e1_1_1_output.txt",
    "experiments/iam_mutation_recovery/approval_lifecycle/results/full_suite_rerun_d10_output.txt",
)


def compute_acceptance(result: dict[str, Any]) -> dict[str, str]:
    stages = {record["stage"]: record for record in result["records"]}
    initial = stages["TARGET_SATISFIED_SKIPPED"]
    stale = stages["STALE_APPROVAL_REJECTED_AFTER_DRIFT"]
    fresh = stages["FRESH_APPROVAL_CURRENT_ETAG"]
    old = result["old_approval"]
    drift = result["external_drift"]

    def passed(condition: bool) -> str:
        return "PASS" if condition else "FAIL"

    return {
        "INITIAL_TARGET_SATISFIED_SKIPS": passed(
            initial["target_satisfied"]
            and initial["outcome"] == "TARGET_ALREADY_SATISFIED"
            and initial["provider_dispatch_count"] == 0
            and initial["state_mutation_count"] == 0
        ),
        "OLD_APPROVAL_UNCONSUMED_AFTER_SKIP": passed(
            initial["approval_status"] == "ACTIVE"
            and not initial["approval_consumed"]
            and initial["journal_intent_count"] == 0
            and initial["journal_result_count"] == 0
        ),
        "EXTERNAL_DRIFT_VIA_PROVIDER": passed(
            drift["via_provider_dispatch"]
            and not drift["direct_db_write"]
            and drift["outcome"] == "APPLIED"
            and drift["etag_before"] != drift["etag_after"]
        ),
        "STALE_APPROVAL_REJECTED_AFTER_DRIFT": passed(
            stale["error_type"] == "ApprovalVerificationError"
            and stale["outcome"] == "FAIL_CLOSED"
        ),
        "STALE_APPROVAL_NO_DISPATCH_NO_JOURNAL_NO_MUTATION": passed(
            stale["provider_dispatch_count"] == 0
            and stale["state_mutation_count"] == 0
            and stale["journal_intent_count"] == 0
            and stale["journal_result_count"] == 0
            and stale["members_before"] == stale["members_after"]
            and stale["etag_before"] == stale["etag_after"]
        ),
        "OLD_APPROVAL_NOT_REBOUND": passed(
            old["consumed_after_skip"] is False
            and old["consumed_after_stale"] is False
            and old["consumed_final"] is False
            and old["payload_unchanged"]
            and stale["old_request_ref_retained"]
            and stale["old_request_digest_retained"]
            and not stale["details"]["old_approval_rebound"]
        ),
        "FRESH_APPROVAL_SUCCEEDS_FOR_CURRENT_ETAG": passed(
            fresh["outcome"] == "APPLIED"
            and fresh["target_satisfied"]
            and fresh["etag_before"] == drift["etag_after"]
        ),
        "FRESH_APPROVAL_CAUSES_ONE_MUTATION": passed(
            fresh["approval_caused_mutation"]
            and fresh["provider_dispatch_count"] == 1
            and fresh["state_mutation_count"] == 1
            and fresh["journal_intent_count"] == 1
            and fresh["journal_result_count"] == 1
            and fresh["approval_consumed"]
        ),
    }


def _write_hashes() -> None:
    lines: list[str] = []
    for relative in HASH_TARGETS:
        path = REPO_ROOT / relative
        if not path.exists():
            raise FileNotFoundError(relative)
        lines.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {relative}")
    (RESULTS_DIR / "sha256.txt").write_bytes(("\n".join(lines) + "\n").encode("utf-8"))


def _load_test_commands() -> list[dict[str, Any]]:
    path = RESULTS_DIR / "test_commands.json"
    if not path.exists():
        return []
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, list):
        raise ValueError("test_commands.json must be a JSON array")
    return value


def write_results() -> dict[str, Any]:
    result = harness.run_lifecycle("e2-1-lifecycle-run")
    acceptance = compute_acceptance(result)
    overall = "PASS" if all(value == "PASS" for value in acceptance.values()) else "FAIL"
    test_commands = _load_test_commands()

    payload = {
        "schema_version": "s5-2-e2-1-approval-lifecycle-evidence-v1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "overall": overall,
        "acceptance": acceptance,
        "old_approval": result["old_approval"],
        "external_drift": result["external_drift"],
        "records": result["records"],
        "test_commands": test_commands,
        "e2_acceptance_note": (
            "The E.2 field RUNNER_REPRODUCIBLE_COUNTS is interpreted in this stage as "
            "EXPECTED_RECORD_COUNTS only: it checks expected record counts, not full "
            "reproducibility. E.2 frozen raw data was not regenerated or overwritten."
        ),
        "boundaries": [
            "One isolated SQLite ProviderStore with freshly generated Ed25519 keys is used.",
            "Initial target satisfaction is set with the existing bootstrap helper; the later ETag drift is performed by ProviderSimulator.dispatch, not by direct database writes.",
            "The old request_ref, old request_digest and signed old approval are retained unchanged while the current ETag differs.",
            "Target satisfaction, Provider dispatch, state mutation, Journal INTENT/RESULT and approval consumption are reported separately.",
            "No Hybrid rewrite, Provider type, multi-tenant extension, ZKP/Halo2/Groth16, literature review, performance optimization or new abstraction layer is added.",
        ],
    }

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    (RESULTS_DIR / "approval_lifecycle_run.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )

    stages = {record["stage"]: record for record in result["records"]}
    lines = [
        "# S5.2-E.2.1 — Approval Lifecycle Closure",
        "",
        f"OVERALL = {overall}",
        "",
        "## Acceptance",
        "",
        "| Field | Result |",
        "|---|---|",
    ]
    lines.extend(f"| {key} | {value} |" for key, value in acceptance.items())
    lines.extend([
        "",
        "## Stages",
        "",
        "| Stage | Outcome | Target OK | Dispatch | Mutation | Journal INTENT/RESULT | Approval status | Consumed | ETag before → after |",
        "|---|---|---:|---:|---:|---|---|---:|---|",
    ])
    for stage in (
        "TARGET_SATISFIED_SKIPPED",
        "STALE_APPROVAL_REJECTED_AFTER_DRIFT",
        "FRESH_APPROVAL_CURRENT_ETAG",
    ):
        record = stages[stage]
        lines.append(
            f"| {stage} | {record['outcome']} | {record['target_satisfied']} | "
            f"{record['provider_dispatch_count']} | {record['state_mutation_count']} | "
            f"{record['journal_intent_count']}/{record['journal_result_count']} | "
            f"{record['approval_status']} | {record['approval_consumed']} | "
            f"{record['etag_before']} → {record['etag_after']} |"
        )
    lines.extend([
        "",
        "## Test Commands",
        "",
        "| Name | Exit code | Result | Log |",
        "|---|---:|---|---|",
    ])
    for command in test_commands:
        lines.append(
            f"| {command['name']} | {command['exit_code']} | {command['result']} | "
            f"`{command['log_file']}` |"
        )
    lines.extend([
        "",
        "## E.2 Naming Note",
        "",
        payload["e2_acceptance_note"],
        "",
        "## Boundaries",
        "",
    ])
    lines.extend(f"- {item}" for item in payload["boundaries"])
    (RESULTS_DIR / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    _write_hashes()
    return payload


if __name__ == "__main__":
    output = write_results()
    print(json.dumps({"overall": output["overall"], "acceptance": output["acceptance"]}, ensure_ascii=False, indent=2))
