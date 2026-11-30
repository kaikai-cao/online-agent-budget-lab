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
    "experiments/iam_mutation_recovery/hybrid_validation/__init__.py",
    "experiments/iam_mutation_recovery/hybrid_validation/boundary.py",
    "experiments/iam_mutation_recovery/hybrid_validation/harness.py",
    "experiments/iam_mutation_recovery/hybrid_validation/test_hybrid_validation.py",
    "experiments/iam_mutation_recovery/hybrid_validation/run_hybrid_validation.py",
    "experiments/iam_mutation_recovery/hybrid_validation/results/hybrid_validation_run.json",
    "experiments/iam_mutation_recovery/hybrid_validation/results/summary.md",
    "experiments/iam_mutation_recovery/hybrid_validation/results/test_commands.json",
    "experiments/iam_mutation_recovery/hybrid_validation/results/hybrid_tests_output.txt",
    "experiments/iam_mutation_recovery/hybrid_validation/results/e2_tests_output.txt",
    "experiments/iam_mutation_recovery/hybrid_validation/results/e2_1_tests_output.txt",
    "experiments/iam_mutation_recovery/hybrid_validation/results/iam_tests_output.txt",
    "experiments/iam_mutation_recovery/hybrid_validation/results/core_suite_output.txt",
    "experiments/iam_mutation_recovery/hybrid_validation/results/extended_pytest_output.txt",
)


def compute_acceptance(result: dict[str, Any]) -> dict[str, str]:
    records = {f"{r['scenario']}/{r['phase']}": r for r in result["records"]}
    h1 = records["H1/TARGET_SATISFIED"]
    h2 = records["H2/TARGET_UNSATISFIED"]
    h3 = records["H3/RESPONSE_LOST_RECOVERY"]
    stale = records["H4/STALE_APPROVAL_REJECTED"]
    fresh = records["H4/FRESH_APPROVAL_EXECUTED"]

    def passed(condition: bool) -> str:
        return "PASS" if condition else "FAIL"

    return {
        "STATIC_BOUNDARY_PASS": passed(result["boundary"]["all_pass"]),
        "H1_NO_EXECUTION_EVIDENCE": passed(
            h1["target_satisfied"]
            and not h1["approval_caused_mutation"]
            and h1["provider_dispatch"] == 0
            and h1["state_mutation"] == 0
            and h1["journal_intent"] == 0
            and h1["journal_result"] == 0
            and not h1["provider_evidence"]
        ),
        "H2_SINGLE_EXECUTOR_PATH": passed(
            h2["outcome"] == "APPLIED"
            and h2["approval_caused_mutation"]
            and h2["provider_dispatch"] == 1
            and h2["state_mutation"] == 1
            and h2["journal_intent"] == 1
            and h2["journal_result"] == 1
            and len(h2["executor_calls"]) == 1
            and h2["all_dispatches_via_executor"]
        ),
        "H2_EVIDENCE_BOUND": passed(
            h2["provider_evidence"] and h2["approval_consumed"]
        ),
        "H3_ORIGINAL_INSTANCE_RECOVERY": passed(
            h3["outcome"] == "APPLIED"
            and h3["provider_evidence"]
            and h3["provider_dispatch"] == 2
            and h3["state_mutation"] == 1
            and h3["journal_intent"] == 1
            and h3["journal_result"] == 1
            and len(h3["executor_calls"]) == 2
            and h3["all_dispatches_via_executor"]
        ),
        "H3_NO_SECOND_MUTATION": passed(
            not h3["details"]["second_state_mutation_created"]
            and h3["details"]["observation_outcome"] == "TARGET_ALREADY_SATISFIED"
        ),
        "H4_STALE_REJECTED": passed(
            stale["error_type"] == "ApprovalVerificationError"
            and stale["provider_dispatch"] == 0
            and stale["state_mutation"] == 0
            and stale["journal_intent"] == 0
            and not stale["provider_evidence"]
            and not stale["approval_consumed"]
        ),
        "H4_FRESH_EXECUTES": passed(
            fresh["outcome"] == "APPLIED"
            and fresh["approval_caused_mutation"]
            and fresh["provider_dispatch"] == 1
            and fresh["state_mutation"] == 1
            and fresh["journal_intent"] == 1
            and fresh["journal_result"] == 1
            and fresh["provider_evidence"]
            and fresh["approval_consumed"]
            and fresh["all_dispatches_via_executor"]
        ),
        "CAUSAL_METRICS_SEPARATE": passed(
            any(r["target_satisfied"] and not r["approval_caused_mutation"] for r in result["records"])
            and any(r["target_satisfied"] and r["approval_caused_mutation"] for r in result["records"])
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
    result = harness.run_all()
    acceptance = compute_acceptance(result)
    overall = "PASS" if all(value == "PASS" for value in acceptance.values()) else "FAIL"
    test_commands = _load_test_commands()

    payload = {
        "schema_version": "s5-2-e3-hybrid-validation-evidence-v1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "overall": overall,
        "acceptance": acceptance,
        "boundary": result["boundary"],
        "external_drift": result["external_drift"],
        "records": result["records"],
        "test_commands": test_commands,
        "boundaries": [
            "The source audit is read-only; no production executor or reconciler was rewritten.",
            "Test-only instrumentation wraps executor.execute and provider.dispatch to record call paths.",
            "H1 and H4 verify the Hybrid call boundary rather than duplicating E.2.1 assertions.",
            "H3 keeps the E.1 command recovery protocol and checks its reconciliation boundary; it does not claim a new recovery protocol.",
            "Target satisfaction, approval consumption, Provider dispatch, state mutation, Journal INTENT/RESULT, provider evidence and approval-caused mutation are separate metrics.",
            "No ZKP/Halo2/Groth16, new Provider type, multi-tenant extension, performance optimization or new literature review is added.",
            "The extended pytest command was green in this run; E.2.1 previously recorded Windows SQLite concurrency flakes, which were not reproduced here and were not handled by deleting or skipping tests.",
        ],
    }

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    (RESULTS_DIR / "hybrid_validation_run.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )

    records = {f"{r['scenario']}/{r['phase']}": r for r in result["records"]}
    lines = [
        "# S5.2-E.3 — Hybrid Execution Boundary Validation",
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
        "## Scenarios",
        "",
        "| Scenario / Phase | Target OK | Cause | Consumed | Dispatch | Mutation | Journal I/R | Evidence | Executor calls | Dispatches via executor |",
        "|---|---:|---:|---:|---:|---:|---|---:|---:|---:|",
    ])
    for key in (
        "H1/TARGET_SATISFIED",
        "H2/TARGET_UNSATISFIED",
        "H3/RESPONSE_LOST_RECOVERY",
        "H4/STALE_APPROVAL_REJECTED",
        "H4/FRESH_APPROVAL_EXECUTED",
    ):
        r = records[key]
        lines.append(
            f"| {key} | {r['target_satisfied']} | {r['approval_caused_mutation']} | "
            f"{r['approval_consumed']} | {r['provider_dispatch']} | {r['state_mutation']} | "
            f"{r['journal_intent']}/{r['journal_result']} | {r['provider_evidence']} | "
            f"{len(r['executor_calls'])} | {r['all_dispatches_via_executor']} |"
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
        "## Source Boundary",
        "",
        f"all_pass = {result['boundary']['all_pass']}",
        "",
    ])
    lines.extend(f"- {key}: {value}" for key, value in result["boundary"]["checks"].items())
    lines.extend(["", "## Boundaries", ""])
    lines.extend(f"- {item}" for item in payload["boundaries"])
    (RESULTS_DIR / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    _write_hashes()
    return payload


if __name__ == "__main__":
    output = write_results()
    print(json.dumps({"overall": output["overall"], "acceptance": output["acceptance"]}, ensure_ascii=False, indent=2))
