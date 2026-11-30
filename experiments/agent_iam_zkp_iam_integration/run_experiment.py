#!/usr/bin/env python3
"""P2.2 master experiment driver.

Runs T1-T8 + concurrency scenarios, the three-path performance comparison,
and the crypto benchmark; writes raw evidence under results/. Does NOT compute
hashes -- SHA256SUMS.txt is produced separately from Git blob raw bytes.
"""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve()
INTEGRATION = ROOT.parent
REPO_ROOT = INTEGRATION.parents[1]
RESULTS = INTEGRATION / "results"
CARGO_MANIFEST = INTEGRATION / "Cargo.toml"


def _run_rust_tests() -> dict:
    proc = subprocess.run(
        ["cargo", "test", "--manifest-path", str(CARGO_MANIFEST), "--release", "--", "--test-threads=1"],
        capture_output=True, text=True, timeout=600,
    )
    (RESULTS / "test_output.txt").write_text(proc.stdout + proc.stderr, encoding="utf-8")
    passed = proc.stdout.count("test result: ok.")
    failures = proc.stdout.count("FAILED")
    return {
        "exit_code": proc.returncode,
        "ok_result_lines": passed,
        "failure_markers": failures,
        "passed": proc.returncode == 0 and failures == 0,
    }


def main() -> int:
    RESULTS.mkdir(parents=True, exist_ok=True)

    sys.path.insert(0, str(REPO_ROOT))
    sys.path.insert(0, str(REPO_ROOT / "src"))
    from experiments.agent_iam_zkp_iam_integration.python import scenarios as sc
    from experiments.agent_iam_zkp_iam_integration.python import performance as pf

    rust_tests = _run_rust_tests()

    scenario_records = []
    for fn in sc.ALL_SCENARIOS:
        rec = fn()
        scenario_records.append(rec)

    perf = pf.run_comparison()
    crypto = pf.crypto_benchmark(repeats=3)

    all_scenarios_pass = all(r.get("pass") for r in scenario_records)
    overall = "PASS" if rust_tests["passed"] and all_scenarios_pass else "FAIL"

    payload = {
        "schema": "p2-2-groth16-iam-execution-link-v1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "overall": overall,
        "rust_tests": rust_tests,
        "scenarios": scenario_records,
        "all_scenarios_pass": all_scenarios_pass,
        "performance": perf,
        "crypto_benchmark": crypto,
    }
    (RESULTS / "raw_runs.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )

    # benchmark.csv: crypto benchmark rows
    bench_rows = crypto["rows"]
    csv_lines = ["repeat,setup_ms,prove_ms,verify_ms,mapping_ms,proof_bytes,gate_decision"]
    for r in bench_rows:
        csv_lines.append(
            f"{r['repeat']},{r['setup_ms']},{r['prove_ms']},{r['verify_ms']},"
            f"{r['mapping_ms']},{r['proof_bytes']},{r['gate_decision']}"
        )
    (RESULTS / "benchmark.csv").write_text("\n".join(csv_lines) + "\n", encoding="utf-8")

    from experiments.agent_iam_zkp_iam_integration import write_summary
    write_summary.main()

    # summary.md is generated from raw_runs.json by write_summary.py.
    print(json.dumps({
        "overall": overall,
        "rust_tests": rust_tests,
        "scenarios_pass": sum(1 for r in scenario_records if r.get("pass")),
        "scenarios_total": len(scenario_records),
    }, ensure_ascii=False, indent=2))
    return 0 if overall == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
