"""E4 orchestrator: multi-process concurrency runs against one shared database.

For each run the orchestrator pre-generates one proof batch, initialises the
run databases, spawns ``c`` independent OS processes (never threads), releases
them through a file barrier, samples the WAL while they run, and aggregates the
per-process CSVs into one run record.
"""

from __future__ import annotations

import argparse
import csv
import json
import sqlite3
import subprocess
import sys
import threading
import time
from pathlib import Path

HARNESS = Path(__file__).resolve().parent
BENCH = HARNESS.parent
REPO = BENCH.parents[1]
for _path in (REPO / "src", REPO / "tests", HARNESS):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import collect_environment
import e4_support
import statistics
from common import (
    BENCH_ROOT,
    RESULTS_ROOT,
    harness_source_hashes,
    new_run_id,
    run_logged,
    sha256_file,
    write_manifest,
    write_sha256sums,
)
from p252_helpers import W
from online_budget.admission_clock import AdmissionClock
from online_budget.p252_credential import CredentialRevocationStore
from online_budget.p252_execution_store import P252ExecutionStore

METRIC_FIELDS = {
    "T_e2e_inc": "elapsed_us",
    "T_verify_cli": "verify_us",
    "T_reserve": "reserve_us",
    "T_complete": "complete_us",
}

PROVER_MANIFEST = "experiments/p5_benchmark/harness/e4_prover/Cargo.toml"
ADAPTER_MANIFEST = "experiments/p3_a_runtime_proof_admission/Cargo.toml"


def adapter_cli() -> Path:
    base = REPO / "experiments" / "p3_a_runtime_proof_admission" / "target" / "release"
    for candidate in (base / "p3-a-runtime-proof-admission.exe", base / "p3-a-runtime-proof-admission"):
        if candidate.is_file():
            return candidate
    raise FileNotFoundError("missing p3-a-runtime-proof-admission release binary")


def prover_binary() -> Path:
    base = BENCH_ROOT / "harness" / "e4_prover" / "target" / "release"
    for candidate in (base / "e4_prover.exe", base / "e4_prover"):
        if candidate.is_file():
            return candidate
    raise FileNotFoundError("missing e4_prover release binary")


def build_binaries(history: Path) -> None:
    run_logged(["cargo", "build", "--release", "--manifest-path", PROVER_MANIFEST], history)
    run_logged(
        ["cargo", "build", "--release", "--manifest-path", ADAPTER_MANIFEST, "--bin", "p3-a-runtime-proof-admission"],
        history,
    )


def e4_source_hashes() -> dict[str, str]:
    hashes = harness_source_hashes()
    prover = BENCH_ROOT / "harness" / "e4_prover"
    for path in sorted(prover.rglob("*")):
        if not path.is_file() or "target" in path.relative_to(prover).parts:
            continue
        hashes[path.relative_to(BENCH_ROOT).as_posix()] = sha256_file(path)
    return hashes


def db_snapshot(db_dir: Path) -> dict:
    executions = db_dir / "executions.db"
    files = [path for path in db_dir.iterdir() if path.is_file()]
    return {
        "db_bytes": e4_support.file_size(executions),
        "db_dir_bytes": sum(
            e4_support.file_size(path)
            for path in files
            if not path.name.endswith(("-wal", "-shm"))
        ),
        "wal_bytes": e4_support.file_size(Path(str(executions) + "-wal")),
        "db_files": sorted(path.name for path in files),
    }


class WalSampler(threading.Thread):
    """Samples the shared WAL from the parent while workers are running."""

    def __init__(self, wal_path: Path, interval: float = 0.02) -> None:
        super().__init__(daemon=True)
        self.wal_path = wal_path
        self.interval = interval
        self.samples: list[tuple[int, int]] = []
        self._stop = threading.Event()

    def run(self) -> None:
        while not self._stop.is_set():
            self.samples.append((time.time_ns(), e4_support.file_size(self.wal_path)))
            time.sleep(self.interval)

    def stop(self) -> None:
        self._stop.set()
        self.join(timeout=5)


def read_csv(path: Path) -> list[dict]:
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def write_csv(path: Path, rows: list[dict], fieldnames: list[str]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def wait_for_workers(processes: list[tuple], timeout: float) -> None:
    deadline = time.monotonic() + timeout
    while True:
        if all(ready_file.exists() for _, _, ready_file, _ in processes):
            return
        for process_index, process, ready_file, _ in processes:
            if process.poll() is not None and not ready_file.exists():
                raise RuntimeError(
                    f"worker {process_index} exited with {process.returncode} before becoming ready"
                )
        if time.monotonic() > deadline:
            raise TimeoutError("workers did not become ready before the timeout")
        time.sleep(0.01)


def describe(values: list[float]) -> dict:
    if not values:
        return {"n": 0}
    return statistics.summarize(values)


def metric_values(rows: list[dict], metric: str, success_only: bool) -> list[float]:
    field = METRIC_FIELDS[metric]
    values = []
    for row in rows:
        if success_only and row["category"] != "success":
            continue
        raw = row.get(field, "")
        if raw == "":
            continue
        values.append(float(raw))
    return values


def per_process_stats(rows: list[dict], c: int) -> list[dict]:
    stats = []
    for process_index in range(c):
        subset = [row for row in rows if int(row["process_index"]) == process_index]
        starts = [int(row["start_epoch_ns"]) for row in subset]
        ends = [int(row["end_epoch_ns"]) for row in subset]
        window = (max(ends) - min(starts)) / 1e9 if subset else 0.0
        stats.append(
            {
                "process_index": process_index,
                "pid": int(subset[0]["pid"]) if subset else -1,
                "operations": len(subset),
                "success": sum(1 for row in subset if row["category"] == "success"),
                "first_start_epoch_ns": min(starts) if starts else 0,
                "last_end_epoch_ns": max(ends) if ends else 0,
                "active_window_s": round(window, 6),
                "ops_per_second": round(len(subset) / window, 3) if window > 0 else 0.0,
            }
        )
    return stats


def read_execution_state(executions: Path, cost: int, success_count: int) -> dict:
    """Read the shared store read-only (immutable) and check post-run invariants."""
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
    )
    return record


def run_one(c: int, run_index: int, ops_per_process: int, quota: int, cost: int) -> Path:
    run_id = f"{new_run_id()}-e4-c{c}-run{run_index}"
    run_dir = RESULTS_ROOT / run_id
    run_dir.mkdir(parents=True, exist_ok=False)
    logs = run_dir / "logs"
    logs.mkdir()
    workers_dir = run_dir / "workers"
    workers_dir.mkdir()
    batch_dir = run_dir / "artifacts" / "batch"
    history = run_dir / "command_history.txt"

    build_binaries(history)
    total = ops_per_process * c
    tag_offset = (c * 10 + run_index) * 1000
    run_logged(
        [str(prover_binary()), str(batch_dir), str(total), str(tag_offset), str(quota), str(cost)],
        history,
    )
    batch = json.loads((batch_dir / "manifest.json").read_text(encoding="utf-8"))
    if int(batch["quota"]) != quota or int(batch["cost"]) != cost:
        raise RuntimeError("batch manifest quota/cost does not match the requested parameters")
    if len(batch["operations"]) != total:
        raise RuntimeError("batch manifest operation count mismatch")

    db_dir = run_dir / "db"
    db_dir.mkdir()
    executions = db_dir / "executions.db"
    P252ExecutionStore(executions)
    AdmissionClock(db_dir / "clock.db", clock=lambda: W.now)
    CredentialRevocationStore(db_dir / "revocations.db")
    before = db_snapshot(db_dir)

    plan = {
        "c": c,
        "run_index": run_index,
        "ops_per_process": ops_per_process,
        "total_operations": total,
        "tag_offset": tag_offset,
        "operation_assignment": "process p executes batch operations [p*ops_per_process, (p+1)*ops_per_process)",
        "key_derivation": "Ed25519 private key = sha256('p5-b-e4/{c}-{run_index}-{authority|parent|issuer}')",
        "barrier": "each worker writes ready_<p> after initialisation; the parent writes go after all are ready",
        "wal_sampler_interval_s": 0.02,
        "store_busy_timeout_ms": e4_support.E4_BUSY_TIMEOUT_MS,
    }
    (run_dir / "plan.json").write_text(
        json.dumps(plan, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n"
    )

    go_file = run_dir / "go"
    processes = []
    for process_index in range(c):
        ready_file = run_dir / f"ready_{process_index}"
        log = (logs / f"worker_{process_index}.log").open("w", encoding="utf-8", newline="\n")
        command = [
            sys.executable,
            str(HARNESS / "e4_worker.py"),
            "--run-dir",
            str(run_dir),
            "--run-id",
            run_id,
            "--c",
            str(c),
            "--run-index",
            str(run_index),
            "--process-index",
            str(process_index),
            "--ops-per-process",
            str(ops_per_process),
            "--go-file",
            str(go_file),
            "--ready-file",
            str(ready_file),
            "--out-csv",
            str(workers_dir / f"worker_{process_index}.csv"),
        ]
        processes.append(
            (
                process_index,
                subprocess.Popen(command, cwd=str(REPO), stdout=log, stderr=subprocess.STDOUT),
                ready_file,
                log,
            )
        )
        with history.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write("$ " + " ".join(command) + "\n")

    max_wait = 600.0
    wait_for_workers(processes, max_wait)

    wal_path = Path(str(executions) + "-wal")
    sampler = WalSampler(wal_path)
    sampler.start()
    go_epoch_ns = time.time_ns()
    go_file.write_text("go\n", encoding="utf-8", newline="\n")

    exit_codes = {}
    for process_index, process, _, _ in processes:
        try:
            exit_codes[process_index] = process.wait(timeout=max_wait)
        except subprocess.TimeoutExpired:
            process.kill()
            exit_codes[process_index] = -9
    end_epoch_ns = time.time_ns()
    sampler.stop()
    for _, _, _, log in processes:
        log.close()
    write_csv(
        run_dir / "wal_samples.csv",
        [{"epoch_ns": stamp, "wal_bytes": size} for stamp, size in sampler.samples],
        ["epoch_ns", "wal_bytes"],
    )

    rows: list[dict] = []
    worker_rows: dict[int, list[dict]] = {}
    for process_index in range(c):
        path = workers_dir / f"worker_{process_index}.csv"
        if not path.is_file():
            raise RuntimeError(f"worker {process_index} produced no CSV (exit {exit_codes[process_index]})")
        subset = read_csv(path)
        if len(subset) != ops_per_process:
            raise RuntimeError(
                f"worker {process_index} wrote {len(subset)} rows, expected {ops_per_process} "
                f"(exit {exit_codes[process_index]})"
            )
        worker_rows[process_index] = subset
        rows.extend(subset)
    rows.sort(key=lambda row: int(row["op_index"]))
    write_csv(run_dir / "raw_e4.csv", rows, e4_support.E4_COLUMNS)

    counts = e4_support.category_counts(rows)
    counts["lock_domain_counts"] = {
        domain: sum(1 for row in rows if row.get("lock_domain") == domain)
        for domain in ("executions", "clock_store", "unknown")
    }
    starts = [int(row["start_epoch_ns"]) for row in rows]
    ends = [int(row["end_epoch_ns"]) for row in rows]
    process_first_starts = [
        min(int(row["start_epoch_ns"]) for row in rows if int(row["process_index"]) == process_index)
        for process_index in range(c)
    ]
    active_window_s = (max(ends) - min(starts)) / 1e9
    parent_wall_s = (end_epoch_ns - go_epoch_ns) / 1e9
    after = db_snapshot(db_dir)

    summary = {
        "run_id": run_id,
        "c": c,
        "run_index": run_index,
        "ops_per_process": ops_per_process,
        "total_operations": total,
        "counts": counts,
        "metrics": {metric: describe(metric_values(rows, metric, False)) for metric in METRIC_FIELDS},
        "metrics_success": {metric: describe(metric_values(rows, metric, True)) for metric in METRIC_FIELDS},
        "timing": {
            "first_start_epoch_ns": min(starts),
            "last_end_epoch_ns": max(ends),
            "active_window_s": round(active_window_s, 6),
            "parent_go_epoch_ns": go_epoch_ns,
            "parent_end_epoch_ns": end_epoch_ns,
            "parent_wall_s": round(parent_wall_s, 6),
            "start_skew_ms": round((max(process_first_starts) - min(process_first_starts)) / 1e6, 3),
        },
        "throughput": {
            "ops_per_second_active_window": round(total / active_window_s, 3) if active_window_s > 0 else 0.0,
            "ops_per_second_parent_wall": round(total / parent_wall_s, 3) if parent_wall_s > 0 else 0.0,
        },
        "per_process": per_process_stats(rows, c),
        "database": {
            "db_bytes_before_run": before["db_bytes"],
            "db_dir_bytes_before_run": before["db_dir_bytes"],
            "db_bytes_run_end": after["db_bytes"],
            "db_dir_bytes_run_end": after["db_dir_bytes"],
            "wal_bytes_before_run": before["wal_bytes"],
            "wal_bytes_run_end": after["wal_bytes"],
            "wal_peak_bytes_max": max((int(row["wal_peak_bytes"]) for row in rows), default=0),
            "wal_sampler_peak_bytes": max((size for _, size in sampler.samples), default=0),
            "wal_samples": len(sampler.samples),
            "db_files_run_end": after["db_files"],
        },
        "batch": {
            "quota": quota,
            "cost": cost,
            "count": total,
            "tag_offset": tag_offset,
            "verification_key_sha256": batch["verification_key_sha256"],
        },
        "state_consistency": read_execution_state(executions, cost, counts["success"]),
        "worker_exit_codes": {str(key): value for key, value in exit_codes.items()},
    }
    (run_dir / "summary.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n"
    )

    env = collect_environment.collect(REPO)
    collect_environment.write_yaml(run_dir / "env.yaml", env)
    write_manifest(
        run_dir,
        {
            "experiment": "E4_CONCURRENCY",
            "protocol": "reports/P5_A_PERFORMANCE_PROTOCOL.md",
            "c": c,
            "run_index": run_index,
            "ops_per_process": ops_per_process,
            "total_operations": total,
            "measured": {"operations": total, "processes": c, "runs": 1},
            "process_model": "spawn (independent OS processes via subprocess.Popen); no threads simulate processes",
            "key_derivation": plan["key_derivation"],
            "harness_source_sha256": e4_source_hashes(),
            "verification_key_sha256": sha256_file(batch_dir / "verification_key.bin"),
            "batch_manifest_sha256": sha256_file(batch_dir / "manifest.json"),
            "worker_exit_codes": {str(key): value for key, value in exit_codes.items()},
            "deviations": [
                "Runtime never executes Groth16 prove; proofs are pre-generated before the run.",
                "Proofs come from the E4-only generator under harness/e4_prover: same relation, same witness shape as e2_batch, but quota=1000 and cost=5. e2_batch keeps cost=9, which caps one delegation at floor(1000/9)=111 successful operations and cannot cover the 160 operations of a c=8 run on one shared database.",
                "All operations in a run carry the same delegation commitment, so the execution store's budget row is a single shared row; exactly that shared state is the concurrency surface under test.",
                "All processes in a run share executions.db, clock.db and revocations.db; lock failures attributable to the admission clock store are tagged lock_domain=clock_store and are not reported as execution-store contention.",
                "T_verify_cli includes process start and JSON IPC and is a sub-phase of T_e2e_inc.",
                "wal_peak_bytes uses a process-local sqlite3.connect factory that stats the WAL immediately before the close checkpoint; a parent-side 20 ms sampler records the shared WAL separately.",
                "Throughput is computed over the active window between the first operation start and the last operation end; parent spawn/exit wall time is reported separately.",
                "Failure classification is exclusive: timeout (elapsed >= store busy_timeout of 5000 ms) > sqlite_busy_lock (observable lock/busy error) > expected_reject (only pre-labelled codes; none in these runs) > unexpected_failure.",
                "The main runs stay on the success path: no rejection scenario is provoked and no sample is removed.",
                "The test setup is a CSPRNG one-shot setup, not a production trusted setup.",
                "Single shared desktop, no CPU pinning and no background-load isolation; power plan is recorded in env.yaml.",
            ],
        },
    )
    write_sha256sums(run_dir)
    return run_dir


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--c", type=int, default=1)
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--ops-per-process", type=int, default=e4_support.E4_OPS_PER_PROCESS)
    parser.add_argument("--quota", type=int, default=e4_support.E4_QUOTA)
    parser.add_argument("--cost", type=int, default=e4_support.E4_COST)
    parser.add_argument("--all", action="store_true", help="run c=1,2,4,8 in the frozen order")
    args = parser.parse_args()
    concurrencies = list(e4_support.E4_CONCURRENCY) if args.all else [args.c]
    for c in concurrencies:
        for run_index in range(1, args.runs + 1):
            print(run_one(c, run_index, args.ops_per_process, args.quota, args.cost))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
