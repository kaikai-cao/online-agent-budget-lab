from __future__ import annotations

import hashlib
import io
import json
import unittest
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .tests import test_e1_1_1_cross_binding as targeted_tests

RESULTS_DIR = Path(__file__).resolve().parent / "results" / "e1_1_1"
REPO_ROOT = Path(__file__).resolve().parents[2]

TARGET_TEST = "experiments.iam_mutation_recovery.tests.test_e1_1_1_cross_binding.E111CrossBindingTests"

HASH_TARGETS = (
    "docs/S5.2_E1.1.1_RECEIPT_JOURNAL_CROSS_BINDING.md",
    "experiments/iam_mutation_recovery/command_executor.py",
    "experiments/iam_mutation_recovery/e1_1_1_runner.py",
    "experiments/iam_mutation_recovery/tests/test_e1_1_1_cross_binding.py",
    "experiments/iam_mutation_recovery/results/e1_1_1/cross_binding_run.json",
    "experiments/iam_mutation_recovery/results/e1_1_1/summary.md",
)


class RecordingResult(unittest.TextTestResult):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.records: list[dict[str, str]] = []

    def addSuccess(self, test: unittest.TestCase) -> None:
        super().addSuccess(test)
        self.records.append({"test": test.id(), "status": "PASS"})

    def addFailure(self, test: unittest.TestCase, err: Any) -> None:
        super().addFailure(test, err)
        self.records.append({"test": test.id(), "status": "FAIL", "detail": str(err[1])})

    def addError(self, test: unittest.TestCase, err: Any) -> None:
        super().addError(test, err)
        self.records.append({"test": test.id(), "status": "ERROR", "detail": str(err[1])})

    def addSkip(self, test: unittest.TestCase, reason: str) -> None:
        super().addSkip(test, reason)
        self.records.append({"test": test.id(), "status": "SKIP", "detail": reason})


def run_targeted_tests() -> tuple[unittest.TestResult, list[dict[str, str]]]:
    stream = io.StringIO()
    suite = unittest.TestLoader().loadTestsFromName(TARGET_TEST)
    result = unittest.TextTestRunner(
        stream=stream, verbosity=2, resultclass=RecordingResult
    ).run(suite)
    return result, list(getattr(result, "records", []))


def compute_acceptance(test_records: list[dict[str, str]],
                       race_records: list[dict[str, Any]]) -> dict[str, str]:
    by_name = {record["test"].rsplit(".", 1)[-1]: record["status"] for record in test_records}

    def passed(condition: bool) -> str:
        return "PASS" if condition else "FAIL"

    legal = {"REVOKE_FIRST", "CONSUME_FIRST"}
    all_legal = bool(race_records) and all(
        record["linearization"] in legal
        and record["final_approval_status"] == "REVOKED"
        and not record["different_request_reused_nonce"]
        for record in race_records
    )
    return {
        "CONSISTENT_RECOVERY": passed(by_name.get("test_01_consistent_recovery_succeeds") == "PASS"),
        "RECEIPT_RESULT_VS_JOURNAL_RESULT": passed(
            by_name.get("test_02_signed_receipt_for_result_a_not_b_fails_closed") == "PASS"
        ),
        "RECEIPT_OPERATION_ID_CROSS_BINDING": passed(
            by_name.get("test_03_valid_receipt_with_replaced_operation_id_fails_closed") == "PASS"
            and by_name.get("test_05_journal_and_receipt_operation_id_both_differ_from_recovery") == "PASS"
        ),
        "RECEIPT_BINDING_DIGEST_CROSS_BINDING": passed(
            by_name.get("test_04_valid_receipt_with_replaced_binding_digest_fails_closed") == "PASS"
        ),
        "REVOKE_CONSUME_RACE_LINEARIZABLE": passed(all_legal),
    }


def _event_sequence(record: dict[str, Any]) -> str:
    return " -> ".join(
        f"{event['action']}:{event['phase']}" for event in record["event_order"]
    )


def _write_hashes() -> None:
    lines: list[str] = []
    for relative in HASH_TARGETS:
        path = REPO_ROOT / relative
        if not path.exists():
            raise FileNotFoundError(relative)
        lines.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {relative}")
    (RESULTS_DIR / "sha256.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_results() -> dict[str, Any]:
    result, test_records = run_targeted_tests()
    race_records = list(targeted_tests.LAST_RACE_RECORDS)
    acceptance = compute_acceptance(test_records, race_records)
    linearization_counts = Counter(record["linearization"] for record in race_records)
    overall = (
        "PASS"
        if result.wasSuccessful()
        and all(status == "PASS" for status in acceptance.values())
        and len(race_records) == 20
        else "FAIL"
    )
    payload = {
        "schema_version": "s5-2-e1-1-1-receipt-journal-cross-binding-v1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "overall": overall,
        "acceptance": acceptance,
        "targeted_tests": {
            "total": result.testsRun,
            "failures": len(result.failures),
            "errors": len(result.errors),
            "skipped": len(result.skipped),
            "records": test_records,
        },
        "race_summary": {
            "rounds": len(race_records),
            "linearization_counts": dict(linearization_counts),
            "records": race_records,
        },
        "boundaries": [
            "Adversarial Journal entries are injected at the JournalClient boundary; the frozen Journal Service signature path is not modified.",
            "Forged Receipt payloads are re-signed with the experiment executor test key; they test cross-binding, not compromise of a production key.",
            "The revoke/consume race uses two threads in one process over SQLite BEGIN IMMEDIATE; it is not a multi-process or distributed race proof.",
            "No ZKP, Halo2, Groth16, real SCIM deployment, Outbox extension or production performance measurement is added.",
            "Only the two specified linearizations are accepted; contradictory approval, consumption and execution states fail the test.",
        ],
    }
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    json_path = RESULTS_DIR / "cross_binding_run.json"
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    lines = [
        "# S5.2-E.1.1.1 — Receipt/Journal Result Cross-Binding Closure",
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
            "## Targeted Tests",
            "",
            "| Test | Result |",
            "|---|---|",
        ]
    )
    lines.extend(
        f"| {record['test'].rsplit('.', 1)[-1]} | {record['status']} |"
        for record in test_records
    )
    lines.extend(
        [
            "",
            "## Revoke/Consume Race Rounds",
            "",
            f"Rounds = {len(race_records)}; linearization counts = {dict(linearization_counts)}",
            "",
            "| Round | Event order | Linearization | Final status | Consumption rows | Provider dispatch | Journal INTENT/RESULT | Current operation | Explanation |",
            "|---:|---|---|---|---:|---:|---|---|---|",
        ]
    )
    for record in race_records:
        lines.append(
            f"| {record['round']} | {_event_sequence(record)} | {record['linearization']} | "
            f"{record['final_approval_status']} | {record['nonce_consumption_rows']} | "
            f"{record['provider_dispatch_count']} | "
            f"{record['journal_intent_count']}/{record['journal_result_count']} | "
            f"{record['current_operation']} | {record['explanation']} |"
        )
    lines.extend(["", "## Honest Boundaries", ""])
    lines.extend(f"- {item}" for item in payload["boundaries"])
    (RESULTS_DIR / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    _write_hashes()
    return payload


if __name__ == "__main__":
    output = write_results()
    print(json.dumps({"overall": output["overall"], "acceptance": output["acceptance"]}, ensure_ascii=False, indent=2))
