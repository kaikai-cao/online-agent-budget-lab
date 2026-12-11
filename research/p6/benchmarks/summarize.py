"""Raw JSONL -> summary JSON (P6-D-0-R3 §6, §8).

The summary is always derived from raw records; no number may be typed by hand. Two
properties are enforced rather than assumed:

* pairing legality (each `pair_id` links exactly one record of each experiment named
  by its scope, and a record carries at most one pair),
* the all-or-nothing pairing fallback per scope (§6.3), reported as `pairing_used`.

The component sum is named `T_measured_component_sum` and is the sum of the
components this protocol actually measures. `t_authority_lookup` is nested inside
`t_authority` and is therefore never added; the raw data does not even carry it as a
top-level metric, and this module refuses to accept such a key as an addend.
"""

from __future__ import annotations

import json
import statistics
from collections import defaultdict
from pathlib import Path
from typing import Any

from stats import (
    DEFAULT_RESAMPLES,
    bootstrap_paired_ci,
    bootstrap_two_sample_ci,
    summarise,
    tukey_outlier_indices,
)

SCOPE_D01_D02 = "D01_D02"
SCOPE_D06_D01 = "D06_D01"
SCOPE_MEMBERS = {
    SCOPE_D01_D02: ("D-01", "D-02"),
    SCOPE_D06_D01: ("D-01", "D-06"),
}
COUNTED_MODES = {"warm_process"}
COMPONENT_SUM_ADDENDS = ("D-03", "D-04", "D-05")
FORBIDDEN_ADDEND_KEYS = ("t_authority_lookup", "authority_lookup")


class RawDataError(RuntimeError):
    pass


def load_raw(paths: list[Path]) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for path in paths:
        path = Path(path)
        if path.is_dir():
            files = sorted(path.glob("*.jsonl"))
        else:
            files = [path]
        for file in files:
            for line in file.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if line:
                    records.append(json.loads(line))
    if not records:
        raise RawDataError("no raw records found")
    return records


def counted_attempts(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Every attempt in the counted phase, including failures.

    `first_call` and warm-up are excluded (§5.1), but a failed counted attempt is
    still an attempt: it belongs in the success-rate denominator and it must be able
    to break pairing.
    """

    return [
        record
        for record in records
        if not record.get("warmup") and record.get("mode") in COUNTED_MODES
    ]


def counted(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Counted phase, successful only. Used for latency statistics."""

    return [
        record for record in counted_attempts(records) if record.get("status") == "ok"
    ]


def validate_pairing(records: list[dict[str, Any]]) -> None:
    """Reject raw data whose pairing could not have been produced legally."""

    by_pair: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for record in records:
        pair_id = record.get("pair_id")
        pair_scope = record.get("pair_scope")
        if (pair_id is None) != (pair_scope is None):
            raise RawDataError(
                f"record {record.get('experiment')}#{record.get('iteration')}: "
                "pair_id and pair_scope must be null together"
            )
        if pair_scope is not None and pair_scope not in SCOPE_MEMBERS:
            raise RawDataError(f"unknown pair_scope {pair_scope!r}")
        if pair_id is not None:
            by_pair[(pair_scope, pair_id)].append(record)

    members_by_iteration: dict[tuple[str, int], int] = defaultdict(int)
    for (scope, pair_id), members in by_pair.items():
        experiments = [record["experiment"] for record in members]
        expected = sorted(SCOPE_MEMBERS[scope])
        if sorted(experiments) != expected:
            raise RawDataError(
                f"pair {pair_id} in scope {scope} links {experiments}, expected {expected}"
            )
        iteration = members[0]["iteration"]
        members_by_iteration[(scope, iteration)] += len(members)
        if {record["experiment"] for record in members} != set(expected):
            raise RawDataError(f"pair {pair_id} duplicates an experiment")
    for (scope, iteration), total in members_by_iteration.items():
        if total != len(SCOPE_MEMBERS[scope]):
            raise RawDataError(
                f"iteration {iteration} of scope {scope} has {total} paired records"
            )


def _pairs(records: list[dict[str, Any]], scope: str) -> list[tuple[float, float]]:
    """(first_member, second_member) durations, in unit order."""

    first, second = SCOPE_MEMBERS[scope]
    grouped: dict[str, dict[str, float]] = defaultdict(dict)
    for record in counted(records):
        if record.get("pair_scope") != scope or not record.get("pair_id"):
            continue
        grouped[record["pair_id"]][record["experiment"]] = float(record["duration_ns"])
    pairs: list[tuple[float, float]] = []
    for pair_id, members in sorted(grouped.items()):
        if members.keys() == {first, second}:
            pairs.append((members[first], members[second]))
    return pairs


def scope_pairing(records: list[dict[str, Any]], scope: str) -> dict[str, Any]:
    """Paired only when every counted iteration of the scope is lawfully paired."""

    first, second = SCOPE_MEMBERS[scope]
    iterations: dict[int, set[str]] = defaultdict(set)
    # Attempts, not successes: a failed member of a pair must still break the pairing.
    for record in counted_attempts(records):
        if record["experiment"] in (first, second):
            iterations[record["iteration"]].add(record["experiment"])
    complete = {
        iteration: members
        for iteration, members in iterations.items()
        if members == {first, second}
    }
    if not complete:
        return {"pairing_used": "independent", "reason": "no complete iteration block"}
    if any(
        not _paired_at(records, scope, iteration) for iteration in sorted(complete)
    ):
        return {
            "pairing_used": "independent",
            "reason": "at least one iteration lacks a lawful pair",
        }
    pairs = _pairs(records, scope)
    if len(pairs) != len(complete):
        # A pair whose member failed cannot produce a latency pair, so the block
        # cannot be resampled as paired even though both members were attempted.
        return {
            "pairing_used": "independent",
            "reason": "at least one pair lacks a successful member",
            "attempted_pairs": len(complete),
            "usable_pairs": len(pairs),
        }
    return {"pairing_used": "paired", "pair_count": len(pairs)}


def _paired_at(records: list[dict[str, Any]], scope: str, iteration: int) -> bool:
    members = [
        record
        for record in records
        if record.get("pair_scope") == scope
        and record.get("iteration") == iteration
        and record.get("pair_id")
    ]
    return {record["experiment"] for record in members} == set(SCOPE_MEMBERS[scope])


def _ratio_of(a: list[float], b: list[float]) -> float:
    return statistics.median(b) / statistics.median(a)


def _extra_of(a: list[float], b: list[float]) -> float:
    return statistics.median(b) - statistics.median(a)


def _pair_ratio(pairs: list[tuple[float, float]]) -> float:
    return _ratio_of([a for a, _ in pairs], [b for _, b in pairs])


def _pair_extra(pairs: list[tuple[float, float]]) -> float:
    return _extra_of([a for a, _ in pairs], [b for _, b in pairs])


def summarise_records(
    records: list[dict[str, Any]],
    *,
    resamples: int = DEFAULT_RESAMPLES,
    seed: int = 0,
) -> dict[str, Any]:
    validate_pairing(records)

    by_experiment: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for record in records:
        by_experiment[record["experiment"]].append(record)

    experiments: dict[str, Any] = {}
    for name in sorted(by_experiment):
        rows = by_experiment[name]
        measured = counted(rows)
        durations = [float(row["duration_ns"]) for row in measured]
        block = summarise(durations)
        attempts = counted_attempts(rows)
        # Success is measured against counted attempts only: first_call and warm-up
        # are not part of the experiment, and a failed counted attempt is.
        block["success_rate"] = len(measured) / len(attempts) if attempts else 0.0
        block["attempted"] = len(attempts)
        block["succeeded"] = len(measured)
        block["excluded_records"] = len(rows) - len(attempts)
        block["statuses"] = _status_counts(attempts)

        outliers = tukey_outlier_indices(durations)
        block["outlier_indices"] = outliers
        kept = [value for index, value in enumerate(durations) if index not in set(outliers)]
        # Descriptive control only. The full-sample block above stays authoritative.
        block["sensitivity_excluding_outliers"] = {
            "removed": len(outliers),
            **summarise(kept),
        }
        experiments[name] = block

    scopes: dict[str, Any] = {}
    for scope in (SCOPE_D01_D02, SCOPE_D06_D01):
        state = scope_pairing(records, scope)
        pairs = _pairs(records, scope)
        first, second = SCOPE_MEMBERS[scope]
        state["scope"] = scope
        state["numerator"] = second
        state["denominator"] = first
        if state["pairing_used"] == "paired" and pairs:
            state["ratio"] = bootstrap_paired_ci(
                pairs, _pair_ratio, resamples=resamples, seed=seed
            )
            state["multiagent_extra_ns"] = bootstrap_paired_ci(
                pairs, _pair_extra, resamples=resamples, seed=seed
            )
        else:
            a = [
                float(record["duration_ns"])
                for record in counted(records)
                if record["experiment"] == first
            ]
            b = [
                float(record["duration_ns"])
                for record in counted(records)
                if record["experiment"] == second
            ]
            state["ratio"] = bootstrap_two_sample_ci(
                a, b, _ratio_of, resamples=resamples, seed=seed
            )
            state["multiagent_extra_ns"] = bootstrap_two_sample_ci(
                a, b, _extra_of, resamples=resamples, seed=seed
            )
        state["ratio"]["numerator"] = second
        state["ratio"]["denominator"] = first
        scopes[scope] = state

    return {
        "seed": seed,
        "resamples": resamples,
        "experiments": experiments,
        "pairing": scopes,
        "measured_component_sum_ns": measured_component_sum(experiments),
        "notes": [
            "T_measured_component_sum is the sum of measured components only; it is "
            "not total system overhead.",
            "t_authority_lookup is nested inside t_authority and is never added again.",
            "Statistics use counted attempts only: first_call and warm-up are excluded.",
            "success_rate is successful counted attempts / all counted attempts.",
            "Outliers are flagged, never removed; sensitivity_excluding_outliers is a "
            "descriptive control and never replaces the full-sample statistics.",
        ],
    }


def measured_component_sum(experiments: dict[str, Any]) -> dict[str, Any]:
    """p50(D-03) + 2 x p50(D-04) + p50(D-05), with nested metrics excluded."""

    addends: dict[str, float] = {}
    for name in COMPONENT_SUM_ADDENDS:
        block = experiments.get(name) or {}
        addends[name] = float(block.get("p50") or 0.0)
    for key in FORBIDDEN_ADDEND_KEYS:
        if key in addends:
            raise RawDataError(f"{key} is a nested measurement and must not be added")
    total = addends["D-03"] + 2.0 * addends["D-04"] + addends["D-05"]
    return {"components_ns": addends, "total_ns": total, "authority_calls": 2}


def _status_counts(rows: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = defaultdict(int)
    for row in rows:
        counts[str(row.get("status"))] += 1
    return dict(sorted(counts.items()))


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="P6-D summary generator")
    parser.add_argument("--raw", required=True, nargs="+", help="raw jsonl files or dirs")
    parser.add_argument("--out", required=True, help="summary json path")
    parser.add_argument("--resamples", type=int, default=DEFAULT_RESAMPLES)
    parser.add_argument("--seed", type=int, default=0)
    args = parser.parse_args(argv)

    records = load_raw([Path(part) for part in args.raw])
    summary = summarise_records(records, resamples=args.resamples, seed=args.seed)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
