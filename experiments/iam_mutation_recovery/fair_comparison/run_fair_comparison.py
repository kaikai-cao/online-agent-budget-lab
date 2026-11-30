from __future__ import annotations

import csv
import hashlib
import json
import statistics
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import harness

RESULTS_DIR = Path(__file__).resolve().parent / "results"
REPO_ROOT = Path(__file__).resolve().parents[3]

HASH_TARGETS = (
    "docs/S5.2_E2_COMMAND_VS_DESIRED_STATE_COMPARISON.md",
    "experiments/iam_mutation_recovery/desired_state.py",
    "experiments/iam_mutation_recovery/fair_comparison/harness.py",
    "experiments/iam_mutation_recovery/fair_comparison/run_fair_comparison.py",
    "experiments/iam_mutation_recovery/fair_comparison/tests/test_fair_comparison.py",
    "experiments/iam_mutation_recovery/fair_comparison/results/raw_samples.json",
    "experiments/iam_mutation_recovery/fair_comparison/results/summary.csv",
    "experiments/iam_mutation_recovery/fair_comparison/results/summary.md",
)

SCENARIO_ORDER = (
    "TARGET_SATISFIED", "NORMAL_ADD", "RESPONSE_LOST",
    "PRECOMMIT_CRASH", "ETAG_CHANGED",
)


def _subset(records: list[harness.FairRecord], scenario: str, strategy: str) -> list[harness.FairRecord]:
    return [r for r in records if r.scenario == scenario and r.strategy == strategy]


def _all(records: list[harness.FairRecord], *, samples: int, scenario: str,
         strategies: tuple[str, ...]) -> list[harness.FairRecord]:
    return [r for s in strategies for r in _subset(records, scenario, s)]


def compute_acceptance(records: list[harness.FairRecord], samples: int) -> dict[str, str]:
    def passed(condition: bool) -> str:
        return "PASS" if condition else "FAIL"

    def complete(scenario: str, strategies: tuple[str, ...]) -> bool:
        subset = _all(records, samples=samples, scenario=scenario, strategies=strategies)
        return (
            len(subset) == samples * len(strategies)
            and all(r.target_satisfied and r.recovery_success for r in subset)
            and all(r.approval_caused_mutation and r.state_mutation_count == 1 for r in subset)
            and all(not r.duplicate_change for r in subset)
        )

    normal = complete("NORMAL_ADD", ("COMMAND", "DESIRED"))
    response_lost = complete("RESPONSE_LOST", ("COMMAND", "DESIRED"))
    precommit = complete("PRECOMMIT_CRASH", ("COMMAND", "DESIRED"))

    satisfied = _all(records, samples=samples, scenario="TARGET_SATISFIED",
                     strategies=("COMMAND", "DESIRED"))
    satisfied_ok = (
        len(satisfied) == 2 * samples
        and all(r.target_satisfied and not r.approval_caused_mutation and r.state_mutation_count == 0
                for r in satisfied)
        and all(r.provider_dispatch_count == 0 for r in _subset(records, "TARGET_SATISFIED", "DESIRED"))
    )

    lost_cmd = _subset(records, "RESPONSE_LOST", "COMMAND")
    lost_desired = _subset(records, "RESPONSE_LOST", "DESIRED")
    distinction = (
        len(lost_cmd) == samples and len(lost_desired) == samples
        and all(r.recovery_path == "COMMAND_RETRY" and r.journal_result_count == 1 for r in lost_cmd)
        and all(r.recovery_path == "STATE_OBSERVATION" and r.journal_result_count == 0
                for r in lost_desired)
    )

    cmd_etag = _subset(records, "ETAG_CHANGED", "COMMAND_ORIGINAL_APPROVAL")
    desired_etag = _subset(records, "ETAG_CHANGED", "DESIRED_ORIGINAL_APPROVAL")
    reauth = _subset(records, "ETAG_CHANGED", "DESIRED_REAUTHORIZED")
    etag = (
        len(cmd_etag) == samples and len(desired_etag) == samples and len(reauth) == samples
        and all(not r.target_satisfied and r.state_mutation_count == 0 and r.error == "CONFLICT"
                for r in cmd_etag)
        and all(not r.target_satisfied and r.provider_dispatch_count == 0
                and r.error == "ApprovalVerificationError" for r in desired_etag)
        and all(r.target_satisfied and r.approval_caused_mutation and r.state_mutation_count == 1
                for r in reauth)
    )

    measurable = all(
        hasattr(r, "target_satisfied")
        and hasattr(r, "approval_caused_mutation")
        and hasattr(r, "recovery_success")
        and isinstance(r.total_ms, float)
        for r in records
    )
    causal_separated = any(
        r.target_satisfied and not r.approval_caused_mutation for r in records
    )

    return {
        "NORMAL_COMPLETION": passed(normal),
        "TARGET_SATISFIED_NO_REPEAT": passed(satisfied_ok),
        "RESPONSE_LOST_DISTINCTION": passed(distinction),
        "PRECOMMIT_CRASH_NO_DUPLICATE": passed(precommit),
        "ETAG_BOUNDARY_EXPOSED": passed(etag),
        "RUNNER_REPRODUCIBLE_COUNTS": passed(len(records) == samples * 11),
        "DISTINCT_CAUSAL_METRICS": passed(measurable and causal_separated),
    }


def _mean(values: list[float]) -> float:
    return round(statistics.fmean(values), 3) if values else 0.0


def _aggregate(records: list[harness.FairRecord]) -> dict[str, Any]:
    return {
        "n": len(records),
        "target_satisfied_rate": round(sum(r.target_satisfied for r in records) / len(records), 3) if records else 0.0,
        "approval_caused_mutation_rate": round(
            sum(r.approval_caused_mutation for r in records) / len(records), 3
        ) if records else 0.0,
        "avg_dispatch": _mean([float(r.provider_dispatch_count) for r in records]),
        "avg_state_mutations": _mean([float(r.state_mutation_count) for r in records]),
        "avg_journal_intent": _mean([float(r.journal_intent_count) for r in records]),
        "avg_journal_result": _mean([float(r.journal_result_count) for r in records]),
        "avg_total_ms": _mean([r.total_ms for r in records]),
        "avg_attempt_1_ms": _mean([r.attempt_1_ms for r in records]),
        "avg_attempt_2_ms": _mean([r.attempt_2_ms for r in records]),
        "duplicate_changes": sum(r.duplicate_change for r in records),
        "recovery_success_rate": round(sum(r.recovery_success for r in records) / len(records), 3) if records else 0.0,
    }


def _csv_rows(records: list[harness.FairRecord]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for record in records:
        row = {k: v for k, v in record.to_dict().items() if k != "details"}
        row["details_json"] = json.dumps(record.details, ensure_ascii=False, sort_keys=True)
        rows.append(row)
    return rows


def _write_hashes() -> None:
    lines: list[str] = []
    for relative in HASH_TARGETS:
        path = REPO_ROOT / relative
        if not path.exists():
            raise FileNotFoundError(relative)
        lines.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {relative}")
    (RESULTS_DIR / "sha256.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_results(samples_per_scenario: int = 30) -> dict[str, Any]:
    records = harness.run_all(samples_per_scenario)
    acceptance = compute_acceptance(records, samples_per_scenario)
    overall = "PASS" if all(value == "PASS" for value in acceptance.values()) else "FAIL"

    aggregates: dict[str, dict[str, Any]] = {}
    for scenario in SCENARIO_ORDER:
        strategies = sorted({r.strategy for r in records if r.scenario == scenario})
        for strategy in strategies:
            aggregates[f"{scenario}/{strategy}"] = _aggregate(
                _subset(records, scenario, strategy)
            )

    payload = {
        "schema_version": "s5-2-e2-command-vs-desired-state-fair-comparison-v1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "overall": overall,
        "samples_per_scenario": samples_per_scenario,
        "acceptance": acceptance,
        "aggregates": aggregates,
        "records": [r.to_dict() for r in records],
        "boundaries": [
            "Each case uses an independent SQLite database and freshly generated Ed25519 keys.",
            "Timing values are local simulator microbenchmarks only; no production performance is claimed.",
            "Desired-State target satisfaction is not reported as approval-caused mutation.",
            "The ETag experiment uses a separate external mutation with a different request_ref; it is excluded from strategy mutation counts.",
            "No ZKP, Halo2, Groth16, real SCIM deployment, new literature review or production test is added.",
        ],
    }
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    (RESULTS_DIR / "raw_samples.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )

    rows = _csv_rows(records)
    with (RESULTS_DIR / "summary.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    lines = [
        "# S5.2-E.2 — Command-Driven vs Desired-State Fair Comparison",
        "",
        f"OVERALL = {overall}",
        "",
        f"Samples per scenario = {samples_per_scenario}; total records = {len(records)}",
        "",
        "## Acceptance",
        "",
        "| Field | Result |",
        "|---|---|",
    ]
    lines.extend(f"| {key} | {value} |" for key, value in acceptance.items())
    lines.extend([
        "",
        "## Aggregates",
        "",
        "| Scenario / Strategy | n | Target OK | Approval-caused | Dispatch | Mutations | Journal INTENT/RESULT | Total ms | Duplicate | Recovery OK |",
        "|---|---:|---:|---:|---:|---:|---|---:|---:|---:|",
    ])
    for key, value in aggregates.items():
        lines.append(
            f"| {key} | {value['n']} | {value['target_satisfied_rate']} | "
            f"{value['approval_caused_mutation_rate']} | {value['avg_dispatch']} | "
            f"{value['avg_state_mutations']} | {value['avg_journal_intent']}/{value['avg_journal_result']} | "
            f"{value['avg_total_ms']} | {value['duplicate_changes']} | {value['recovery_success_rate']} |"
        )
    lines.extend([
        "",
        "## Key Observations",
        "",
        "- Command-driven execution keeps one Journal RESULT across instance recovery.",
        "- After Provider response loss, Desired-State observes the already-satisfied target and does not append a second RESULT.",
        "- Both strategies retry after a pre-commit crash without duplicate state mutation.",
        "- After an external ETag change, the original command conflicts and Desired-State cannot reuse the old approval; a freshly bound approval is required.",
        "- Target satisfaction, instance recovery, and approval-caused mutation are reported as separate metrics.",
        "",
        "## Honest Boundaries",
        "",
    ])
    lines.extend(f"- {item}" for item in payload["boundaries"])
    (RESULTS_DIR / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    _write_hashes()
    return payload


if __name__ == "__main__":
    output = write_results(30)
    print(json.dumps({"overall": output["overall"], "acceptance": output["acceptance"]}, ensure_ascii=False, indent=2))
