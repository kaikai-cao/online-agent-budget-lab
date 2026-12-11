"""P5-B-E5 orchestrator: three matched A0/A1/A2 comparisons, single process."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

HARNESS = Path(__file__).resolve().parent
BENCH = HARNESS.parent
REPO = BENCH.parents[1]
for _path in (REPO / "src", REPO / "tests", HARNESS):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import collect_environment
import e5_support
import statistics as stats
from common import (
    BENCH_ROOT,
    RESULTS_ROOT,
    git_branch,
    git_sha,
    harness_source_hashes,
    new_run_id,
    run_logged,
    sha256_file,
    write_manifest,
    write_sha256sums,
)

PROVER_MANIFEST = "experiments/p5_benchmark/rust/Cargo.toml"
ADAPTER_MANIFEST = "experiments/p3_a_runtime_proof_admission/Cargo.toml"


def tool_binary(name: str, root: Path) -> Path:
    base = root / "target" / "release"
    for candidate in (base / f"{name}.exe", base / name):
        if candidate.is_file():
            return candidate
    raise FileNotFoundError(f"missing {name} release binary")


def adapter_binary() -> Path:
    base = REPO / "experiments" / "p3_a_runtime_proof_admission" / "target" / "release"
    for candidate in (base / "p3-a-runtime-proof-admission.exe", base / "p3-a-runtime-proof-admission"):
        if candidate.is_file():
            return candidate
    raise FileNotFoundError("missing p3-a-runtime-proof-admission release binary")


def build_binaries(history: Path) -> None:
    run_logged(["cargo", "build", "--release", "--manifest-path", PROVER_MANIFEST], history)
    run_logged(
        ["cargo", "build", "--release", "--manifest-path", ADAPTER_MANIFEST, "--bin", "p3-a-runtime-proof-admission"],
        history,
    )


def e5_source_hashes() -> dict[str, str]:
    hashes = harness_source_hashes()
    for path in sorted((BENCH_ROOT / "harness").glob("e5_*.py")):
        hashes[f"harness/{path.name}"] = sha256_file(path)
    return hashes


def read_rows(path: Path) -> list[dict]:
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def write_csv(path: Path, rows: list[dict], fieldnames: list[str]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


class WalSampler(threading.Thread):
    """20 ms sampler for the current A1/A2 ExecutionStore WAL."""

    def __init__(self, wal_path: Path, interval: float = 0.02) -> None:
        super().__init__(daemon=True)
        self.wal_path = wal_path
        self.interval = interval
        self.samples: list[tuple[int, int]] = []
        self._stop = threading.Event()

    def run(self) -> None:
        while not self._stop.is_set():
            try:
                size = self.wal_path.stat().st_size
            except OSError:
                size = 0
            self.samples.append((time.time_ns(), size))
            time.sleep(self.interval)

    def stop(self) -> None:
        self._stop.set()
        self.join(timeout=5)


def db_snapshot(db_dir: Path) -> dict:
    executions = db_dir / "executions.db"
    wal = Path(str(executions) + "-wal")
    return {
        "db_bytes": file_size(executions),
        "wal_bytes": file_size(wal),
        "db_exists": executions.is_file(),
        "wal_exists": wal.is_file(),
    }


def file_size(path: Path) -> int:
    try:
        return path.stat().st_size
    except OSError:
        return 0


def read_execution_state(executions: Path, cost: int, success_count: int) -> dict:
    connection = sqlite3.connect(f"file:{executions.as_posix()}?mode=ro&immutable=1", uri=True)
    try:
        states = {
            state: int(count)
            for state, count in connection.execute(
                "SELECT state, COUNT(*) FROM p252_executions GROUP BY state"
            ).fetchall()
        }
        operation_ids, nullifiers = connection.execute(
            "SELECT COUNT(DISTINCT operation_id), COUNT(DISTINCT nullifier) FROM p252_executions"
        ).fetchone()
        budget_rows, consumed, quota_min, quota_max = connection.execute(
            "SELECT COUNT(*), COALESCE(SUM(consumed), 0), COALESCE(MIN(quota), 0), "
            "COALESCE(MAX(quota), 0) FROM p252_budget_state"
        ).fetchone()
    finally:
        connection.close()
    execution_rows = sum(states.values())
    record = {
        "execution_rows": execution_rows,
        "state_counts": {
            state: states.get(state, 0) for state in ("IN_PROGRESS", "SUCCEEDED", "FAILED")
        },
        "distinct_operation_ids": int(operation_ids),
        "distinct_nullifiers": int(nullifiers),
        "budget_rows": int(budget_rows),
        "budget_consumed_total": int(consumed),
        "budget_quota_min": int(quota_min),
        "budget_quota_max": int(quota_max),
        "expected_consumed": cost * success_count,
    }
    record["consistent"] = (
        record["state_counts"]["IN_PROGRESS"] == 0
        and record["state_counts"]["SUCCEEDED"] == success_count
        and record["execution_rows"] == success_count
        and record["distinct_operation_ids"] == execution_rows
        and record["distinct_nullifiers"] == execution_rows
        and record["budget_consumed_total"] == record["expected_consumed"]
        and record["budget_quota_min"] == e5_support.E5_QUOTA
        and record["budget_quota_max"] == e5_support.E5_QUOTA
    )
    return record


def _values(rows: list[dict], field: str) -> list[float]:
    return [float(row[field]) for row in rows if row.get(field) != ""]


def describe(values: list[float]) -> dict:
    if not values:
        return {"n": 0}
    base = stats.summarize(values)
    base["p99_us"] = round(stats.percentile_nearest_rank(values, 99), 3)
    return base


def run_arm(run_dir: Path, run_index: int, arm: str, position: int, batch_dir: Path) -> dict:
    arm_dir = run_dir / "arms" / arm
    arm_dir.mkdir(parents=True, exist_ok=False)
    db_dir = arm_dir / "db"
    db_dir.mkdir()
    before = db_snapshot(db_dir)
    out_csv = arm_dir / "raw_e5.csv"
    history = run_dir / "command_history.txt"
    command = [
        sys.executable,
        str(HARNESS / "e5_worker.py"),
        "--run-index", str(run_index),
        "--arm", arm,
        "--arm-order-position", str(position),
        "--batch-dir", str(batch_dir),
        "--db-dir", str(db_dir),
        "--out-csv", str(out_csv),
    ]
    with history.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write("$ " + " ".join(command) + "\n")
    wal_path = Path(str(db_dir / "executions.db") + "-wal")
    sampler = WalSampler(wal_path) if arm in ("A1", "A2") else None
    if sampler is not None:
        sampler.start()
    start_wall = time.time_ns()
    result = subprocess.run(command, cwd=str(REPO), capture_output=True, text=True, check=False)
    end_wall = time.time_ns()
    if sampler is not None:
        sampler.stop()
    with history.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(result.stdout)
        if result.stderr:
            handle.write("[stderr]\n" + result.stderr)
        handle.write(f"[exit] {result.returncode}\n")
    if result.returncode != 0:
        raise RuntimeError(f"E5 worker {arm} failed with {result.returncode}: {result.stderr[-2000:]}")
    rows = read_rows(out_csv)
    measured = [row for row in rows if row["phase"] == "measured"]
    warmup = [row for row in rows if row["phase"] == "warmup"]
    if len(warmup) != e5_support.E5_WARMUP or len(measured) != e5_support.E5_SAMPLES:
        raise RuntimeError(f"E5 arm {arm} sample count mismatch")
    if any(row["category"] != "success" for row in rows):
        raise RuntimeError(f"E5 arm {arm} contains failed operations")
    after = db_snapshot(db_dir)
    sampler_samples = sampler.samples if sampler is not None else []
    write_csv(
        arm_dir / "wal_samples.csv",
        [{"epoch_ns": stamp, "wal_bytes": size} for stamp, size in sampler_samples],
        ["epoch_ns", "wal_bytes"],
    )
    executions = db_dir / "executions.db"
    if arm == "A0":
        if after["db_exists"] or after["wal_exists"]:
            raise RuntimeError("A0 created an ExecutionStore database or WAL")
        state = {"no_op_behavior_check": json.loads((arm_dir / "worker_state.json").read_text(encoding="utf-8"))["counters"]}
        state["consistent"] = state["no_op_behavior_check"] == {
            "reserve_calls": e5_support.E5_SAMPLES,
            "complete_calls": e5_support.E5_SAMPLES,
            "reserved_operations": e5_support.E5_SAMPLES,
            "budget_rows": 1,
        }
    else:
        if not after["db_exists"]:
            raise RuntimeError(f"{arm} did not create executions.db")
        state = read_execution_state(executions, e5_support.E5_COST, len(measured))
    record = {
        "arm": arm,
        "arm_order_position": position,
        "exit_code": result.returncode,
        "wall_time_ns": end_wall - start_wall,
        "counts": {
            "warmup": len(warmup),
            "measured": len(measured),
            "success": sum(1 for row in rows if row["category"] == "success"),
            "failure": sum(1 for row in rows if row["category"] != "success"),
        },
        "metrics": {
            "T_e2e_inc": describe(_values(measured, "elapsed_us")),
            "T_reserve_excl": describe(_values(measured, "reserve_us")),
            "T_complete_excl": describe(_values(measured, "complete_us")),
        },
        "database": {
            "before_warmup": before,
            "before_measured": db_snapshot(db_dir),
            "after_measured": after,
            "db_growth_bytes": after["db_bytes"] - before["db_bytes"],
            "db_growth_bytes_per_op": round(
                (after["db_bytes"] - before["db_bytes"]) / e5_support.E5_SAMPLES, 3
            ),
            "wal_peak_bytes": max((item[1] for item in sampler_samples), default=0),
            "wal_bytes_after": file_size(wal_path),
            "wal_samples": len(sampler_samples),
        },
        "state_consistency": state,
        "raw_sha256": sha256_file(out_csv),
    }
    (arm_dir / "summary.json").write_text(
        json.dumps(record, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n"
    )
    return record


def run_one(run_index: int, base_batch: Path) -> Path:
    run_id = f"{new_run_id()}-e5-run{run_index}"
    run_dir = RESULTS_ROOT / run_id
    run_dir.mkdir(parents=True, exist_ok=False)
    history = run_dir / "command_history.txt"
    history.write_text("", encoding="utf-8", newline="\n")

    build_binaries(history)
    batch_dir = run_dir / "artifacts" / "batch"
    batch_dir.mkdir(parents=True)
    tag_offset = e5_support.E5_TAG_OFFSETS[run_index]
    run_logged(
        [
            str(tool_binary("e2_batch", BENCH_ROOT / "rust")),
            str(batch_dir), str(e5_support.E5_BATCH_COUNT), str(tag_offset),
        ],
        history,
    )
    batch = json.loads((batch_dir / "manifest.json").read_text(encoding="utf-8"))
    if int(batch["quota"]) != e5_support.E5_QUOTA or int(batch["cost"]) != e5_support.E5_COST:
        raise RuntimeError("e2_batch config mismatch")
    if len(batch["operations"]) != e5_support.E5_BATCH_COUNT:
        raise RuntimeError("e2_batch count mismatch")
    if batch["generator_version"] != "p5-b-r1-v1":
        raise RuntimeError("unexpected e2_batch generator_version")
    base_manifest = json.loads((base_batch / "manifest.json").read_text(encoding="utf-8"))
    if base_manifest["relation_id"] != batch["relation_id"]:
        raise RuntimeError("E5 relation_id differs from frozen evidence")
    # e2_batch performs a fresh CSPRNG setup for every generated batch, so the
    # VK bytes cannot equal an E4 VK. Independence of the setup is disclosed
    # in the manifest/report; only the Groth16 relation identity is frozen.

    order = e5_support.E5_ARM_ORDER[run_index]
    plan = {
        "run_index": run_index,
        "arm_order": list(order),
        "single_process": True,
        "arms": {
            "A0": "NullExecutionStore(P252ExecutionStore subclass); admission/groth16/clock/revocation/registry/handler retained",
            "A1": "TimingExecutionStore(P252ExecutionStore subclass); super().reserve/complete wrapped with try/finally",
            "A2": "original P252ExecutionStore and P252ToolRuntime.invoke; external timing only",
        },
        "batch": {
            "count": e5_support.E5_BATCH_COUNT,
            "quota": e5_support.E5_QUOTA,
            "cost": e5_support.E5_COST,
            "tag_offset": tag_offset,
            "budget_check": f"{e5_support.E5_BATCH_COUNT}*{e5_support.E5_COST}={e5_support.E5_BATCH_COUNT * e5_support.E5_COST}<={e5_support.E5_QUOTA}",
        },
        "db_state": "each arm has independent clock.db/revocations.db/executions.db; A0 has no executions.db and no ExecutionStore WAL",
        "wal_sampler_interval_s": 0.02,
        "key_derivation": "Ed25519 private key = sha256('p5-b-e5/{run_index}-{arm}-{authority|parent|issuer}')",
    }
    (run_dir / "plan.json").write_text(
        json.dumps(plan, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n"
    )

    arms = {}
    for position, arm in enumerate(order, start=1):
        arms[arm] = run_arm(run_dir, run_index, arm, position, batch_dir)

    raw_rows: list[dict] = []
    for arm in e5_support.E5_ARMS:
        rows = read_rows(run_dir / "arms" / arm / "raw_e5.csv")
        raw_rows.extend(rows)
    write_csv(run_dir / "raw_e5.csv", raw_rows, e5_support.E5_COLUMNS)

    success_rows = [row for row in raw_rows if row["phase"] == "measured" and row["category"] == "success"]
    if len(success_rows) != 3 * e5_support.E5_SAMPLES:
        raise RuntimeError("E5 measured success count mismatch")

    # collect_environment's PowerShell helper assumes a UTF-8 decoder; Windows
    # powercfg output can be locale-encoded. E5 records unavailable fields as
    # "unknown" rather than mutating the frozen shared helper.
    original_powershell = collect_environment._powershell

    def safe_powershell(script: str) -> str:
        try:
            value = original_powershell(script)
            return value if isinstance(value, str) else ""
        except (UnicodeDecodeError, AttributeError, OSError, subprocess.SubprocessError):
            return ""

    collect_environment._powershell = safe_powershell
    try:
        env = collect_environment.collect(REPO)
    finally:
        collect_environment._powershell = original_powershell
    collect_environment.write_yaml(run_dir / "env.yaml", env)
    manifest = {
        "experiment": "E5_STORAGE",
        "protocol": "reports/P5_A_PERFORMANCE_PROTOCOL.md",
        "run_index": run_index,
        "matched_runs": e5_support.E5_MATCHED_RUNS,
        "arm_order": list(order),
        "single_process": True,
        "warmup": e5_support.E5_WARMUP,
        "samples_per_arm": e5_support.E5_SAMPLES,
        "measured_total": len(success_rows),
        "quota": e5_support.E5_QUOTA,
        "cost": e5_support.E5_COST,
        "batch_count": e5_support.E5_BATCH_COUNT,
        "harness_source_sha256": e5_source_hashes(),
        "verification_key_sha256": sha256_file(batch_dir / "verification_key.bin"),
        "batch_manifest_sha256": sha256_file(batch_dir / "manifest.json"),
        "frozen_relation_id": base_manifest["relation_id"],
        "arms": arms,
        "deviations": [
            "Each E5 matched run generates one fresh e2_batch setup with the same p2-5-2 relation and cost=9/quota=1000; its VK is not byte-identical to any E4 VK, and no cross-VK proof reuse is attempted.",
            "A0 keeps AdmissionClock and CredentialRevocationStore SQLite behavior; only the ExecutionStore persistence path is removed.",
            "A1/A2 use independent state databases per arm; operation identifiers are reused between arms because state is independent.",
            "A2−A1 is not called Store cost; persistence-path increment is A2−A0 with same operation_id pairing.",
            "Database logical size and WAL peak are storage observability metrics, not physical write amplification.",
            "Groth16 proofs are pre-generated by the existing e2_batch; Runtime never executes prove.",
            "The setup is a CSPRNG one-shot test setup, not a production trusted setup.",
        ],
    }
    write_manifest(run_dir, manifest)
    write_sha256sums(run_dir)
    return run_dir


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--runs", type=int, default=e5_support.E5_MATCHED_RUNS)
    parser.add_argument("--base-batch", default=None)
    args = parser.parse_args()
    if args.runs != e5_support.E5_MATCHED_RUNS:
        raise SystemExit("E5 requires exactly 3 matched runs")
    base_batch = Path(args.base_batch) if args.base_batch else RESULTS_ROOT / "20261211T063232Z-3c836d1-e4-c1-run1" / "artifacts" / "batch"
    if not base_batch.is_dir():
        raise SystemExit(f"frozen E4 batch not found: {base_batch}")
    for run_index in range(1, args.runs + 1):
        print(run_one(run_index, base_batch))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
