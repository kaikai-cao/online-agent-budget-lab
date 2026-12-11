from __future__ import annotations

import json
import multiprocessing as mp
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from online_budget.admission_clock import AdmissionClock
from online_budget.p252_credential import CredentialRevocationStore
from online_budget.p252_dispatch import (
    P252DispatchError,
    P252ToolRegistry,
    P252ToolRuntime,
)
from online_budget.p252_execution_store import (
    P252ExecutionStore,
    STATE_IN_PROGRESS,
    STATE_SUCCEEDED,
)
from online_budget.p252_verifier import RustGroth16Verifier

from p252_helpers import (
    W,
    cli_path,
    make_credential,
    make_delegation,
    make_registry,
    make_request,
    make_scope,
    public_bytes,
)

ROOT = Path(__file__).resolve().parents[1]
BATCH_CANDIDATES = [
    ROOT / "experiments" / "p3_a_runtime_proof_admission" / "target" / "release"
    / "p4-b1-proof-batch.exe",
    ROOT / "experiments" / "p3_a_runtime_proof_admission" / "target" / "release"
    / "p4-b1-proof-batch",
]
QUOTA = 250
COST = 100


def batch_cli() -> Path:
    for candidate in BATCH_CANDIDATES:
        if candidate.is_file():
            return candidate
    raise AssertionError(
        "P4-B1 Rust generator is not built; run "
        "cargo build --release --bin p4-b1-proof-batch first"
    )


def operation_public_inputs(run_dir: Path, index: int) -> tuple[int, ...]:
    path = Path(run_dir) / "generated" / f"operation_{index}" / "public_inputs.json"
    values = json.loads(path.read_text(encoding="utf-8"))["public_inputs"]
    return tuple(int(value) for value in values)


def build_request(run_dir: Path, index: int, operation: dict):
    proof = (
        Path(run_dir) / "generated" / f"operation_{index}" / "proof.bin"
    ).read_bytes()
    return make_request(
        operation_id=operation["operation_id"],
        args=tuple(int(value) for value in operation["args"]),
        cost=int(operation["cost"]),
        proof=proof,
        public_inputs=operation_public_inputs(run_dir, index),
    )


class CountingVerifier:
    def __init__(self, inner, verified_barrier=None) -> None:
        self.inner = inner
        self.verified_barrier = verified_barrier
        self.calls = 0

    def verify(self, public_inputs, proof):  # noqa: ANN001
        self.calls += 1
        verified = self.inner.verify(public_inputs, proof)
        if verified and self.verified_barrier is not None:
            # Test-only rendezvous: every racer has completed a real Groth16
            # verification before any of them proceeds to Clock/Store.
            self.verified_barrier.wait(120)
        return verified


def build_context(run_dir: Path, db_path: Path, index: int, handler):
    authority = Ed25519PrivateKey.generate()
    parent = Ed25519PrivateKey.generate()
    issuer = Ed25519PrivateKey.generate()
    registry_record, authority_pin = make_registry(authority, public_bytes(parent))
    scope = make_scope(parent)
    delegation = make_delegation(parent, quota=QUOTA)
    credential, issuer_pin = make_credential(issuer)
    clock = AdmissionClock(Path(run_dir) / f"clock_{index}.db", clock=lambda: W.now)
    revocations = CredentialRevocationStore(
        Path(run_dir) / f"revocations_{index}.db"
    )
    store = P252ExecutionStore(Path(db_path))
    runtime = P252ToolRuntime(P252ToolRegistry([(7, 9, handler)]), store)
    envelopes = {
        "registry_record": registry_record,
        "authority_pins": [authority_pin],
        "scope": scope,
        "delegation": delegation,
        "credential": credential,
        "issuer_pins": [issuer_pin],
        "revocations": revocations,
        "clock": clock,
    }
    return runtime, envelopes, store


def _verifier(run_dir: Path, verified_barrier=None) -> CountingVerifier:
    return CountingVerifier(
        RustGroth16Verifier(
            cli_path(), Path(run_dir) / "generated" / "verification_key.bin"
        ),
        verified_barrier=verified_barrier,
    )


def _report(queue, index, outcome, verified, operation_id, detail=None) -> None:
    payload = {
        "index": index,
        "pid": os.getpid(),
        "outcome": outcome,
        "verified": verified,
        "operation_id": operation_id,
    }
    if detail is not None:
        payload["detail"] = detail
    queue.put(payload)


def budget_race_worker(payload: dict) -> None:
    run_dir = Path(payload["run_dir"])
    marker = Path(payload["marker_dir"]) / f"operation_{payload['index']}.marker"

    def handler(args):  # noqa: ANN001
        marker.write_text(str(os.getpid()), encoding="utf-8")
        return {"accepted": True, "value": sum(args)}

    runtime, envelopes, _ = build_context(
        run_dir, Path(payload["db_path"]), payload["index"], handler
    )
    request = build_request(run_dir, payload["index"], payload["operation"])
    verifier = _verifier(run_dir, payload.get("verified_barrier"))
    payload["barrier"].wait(120)
    try:
        result = runtime.invoke(request, verifier=verifier, **envelopes)
        _report(
            payload["queue"], payload["index"], "accepted", verifier.calls,
            result.operation_id,
        )
    except P252DispatchError as exc:
        _report(
            payload["queue"], payload["index"], exc.code, verifier.calls,
            request.operation_id,
        )
    except Exception as exc:  # noqa: BLE001
        _report(
            payload["queue"], payload["index"], f"ERROR:{type(exc).__name__}",
            verifier.calls, request.operation_id, str(exc),
        )
        raise


def replay_race_worker(payload: dict) -> None:
    run_dir = Path(payload["run_dir"])
    marker = Path(payload["marker_dir"]) / f"operation_{payload['index']}.marker"

    def handler(args):  # noqa: ANN001
        marker.write_text(str(os.getpid()), encoding="utf-8")
        return {"accepted": True, "value": sum(args)}

    runtime, envelopes, _ = build_context(
        run_dir, Path(payload["db_path"]), payload["index"], handler
    )
    request = build_request(run_dir, 1, payload["operation"])
    verifier = _verifier(run_dir, payload.get("verified_barrier"))
    payload["barrier"].wait(120)
    try:
        result = runtime.invoke(request, verifier=verifier, **envelopes)
        _report(
            payload["queue"], payload["index"], "accepted", verifier.calls,
            result.operation_id,
        )
    except P252DispatchError as exc:
        _report(
            payload["queue"], payload["index"], exc.code, verifier.calls,
            request.operation_id,
        )
    except Exception as exc:  # noqa: BLE001
        _report(
            payload["queue"], payload["index"], f"ERROR:{type(exc).__name__}",
            verifier.calls, request.operation_id, str(exc),
        )
        raise


def crash_worker(payload: dict) -> None:
    run_dir = Path(payload["run_dir"])
    started = payload["started"]
    release = payload["release"]
    marker = Path(payload["marker"])

    def handler(args):  # noqa: ANN001
        marker.write_text(str(os.getpid()), encoding="utf-8")
        started.set()
        release.wait(120)
        return {"accepted": True, "value": sum(args)}

    runtime, envelopes, _ = build_context(
        run_dir, Path(payload["db_path"]), 1, handler
    )
    request = build_request(run_dir, 1, payload["operation"])
    runtime.invoke(request, verifier=_verifier(run_dir), **envelopes)


class P252MultiprocessCrashTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.gen_tmp = tempfile.TemporaryDirectory()
        cls.generated = Path(cls.gen_tmp.name) / "generated"
        process = subprocess.run(
            [str(batch_cli()), str(cls.generated)],
            capture_output=True,
            text=True,
            check=False,
        )
        if process.returncode != 0:
            raise AssertionError(
                f"proof generation failed ({process.returncode}): {process.stderr}"
            )
        cls.manifest = json.loads(
            (cls.generated / "manifest.json").read_text(encoding="utf-8")
        )
        cls.operations = cls.manifest["operations"]

    @classmethod
    def tearDownClass(cls) -> None:
        cls.gen_tmp.cleanup()

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.run_dir = self.root / "run"
        self.run_dir.mkdir()
        self.generated_link = self.run_dir / "generated"
        try:
            os.symlink(self.generated, self.generated_link, target_is_directory=True)
        except OSError:
            shutil.copytree(self.generated, self.generated_link)
        self.db_path = self.run_dir / "executions.db"
        self.marker_dir = self.root / "markers"
        self.marker_dir.mkdir()
        self.ctx = mp.get_context("spawn")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _collect(self, queue, count: int, timeout: float = 120.0) -> list[dict]:
        results = []
        for _ in range(count):
            try:
                results.append(queue.get(timeout=timeout))
            except Exception as exc:  # noqa: BLE001
                self.fail(f"worker result missing after {timeout}s: {exc!r}")
        return results

    def _run_workers(self, target, payloads: list[dict]) -> list[dict]:
        procs = [self.ctx.Process(target=target, args=(payload,)) for payload in payloads]
        for proc in procs:
            proc.start()
        try:
            results = self._collect(payloads[0]["queue"], len(payloads))
        finally:
            for proc in procs:
                proc.join(30)
                if proc.is_alive():
                    proc.kill()
                    proc.join(10)
        for proc in procs:
            self.assertEqual(
                proc.exitcode, 0, f"worker exited abnormally: {proc.exitcode}"
            )
        return results

    def test_three_processes_compete_for_shared_budget(self) -> None:
        queue = self.ctx.Queue()
        barrier = self.ctx.Barrier(3)
        verified_barrier = self.ctx.Barrier(3)
        payloads = [
            {
                "index": i + 1,
                "run_dir": str(self.run_dir),
                "db_path": str(self.db_path),
                "operation": op,
                "queue": queue,
                "barrier": barrier,
                "verified_barrier": verified_barrier,
                "marker_dir": str(self.marker_dir),
            }
            for i, op in enumerate(self.operations)
        ]
        results = self._run_workers(budget_race_worker, payloads)

        self.assertEqual(
            sorted(item["outcome"] for item in results),
            ["BUDGET_EXCEEDED", "accepted", "accepted"],
        )
        self.assertEqual([item["verified"] for item in results], [1, 1, 1])

        accepted = [item for item in results if item["outcome"] == "accepted"]
        markers = sorted(self.marker_dir.glob("operation_*.marker"))
        self.assertEqual(len(markers), 2)
        self.assertEqual(
            {marker.stem for marker in markers},
            {f"operation_{item['index']}" for item in accepted},
        )
        for item in accepted:
            marker = self.marker_dir / f"operation_{item['index']}.marker"
            self.assertEqual(marker.read_text(encoding="utf-8"), str(item["pid"]))
        self.assertEqual(len({item["pid"] for item in accepted}), 2)

        store = P252ExecutionStore(self.db_path)
        succeeded = [
            op["operation_id"] for op in self.operations
            if store.get_execution(op["operation_id"]) is not None
            and store.get_execution(op["operation_id"]).state == STATE_SUCCEEDED
        ]
        missing = [
            op["operation_id"] for op in self.operations
            if store.get_execution(op["operation_id"]) is None
        ]
        self.assertEqual(len(succeeded), 2)
        self.assertEqual(len(missing), 1)
        budget = store.get_budget_state(operation_public_inputs(self.run_dir, 1)[3])
        self.assertEqual((budget.consumed, budget.quota), (200, 250))

    def test_two_processes_cannot_consume_same_authorization(self) -> None:
        queue = self.ctx.Queue()
        barrier = self.ctx.Barrier(2)
        verified_barrier = self.ctx.Barrier(2)
        shared = self.operations[0]
        payloads = [
            {
                "index": index,
                "run_dir": str(self.run_dir),
                "db_path": str(self.db_path),
                "operation": shared,
                "queue": queue,
                "barrier": barrier,
                "verified_barrier": verified_barrier,
                "marker_dir": str(self.marker_dir),
            }
            for index in (1, 2)
        ]
        results = self._run_workers(replay_race_worker, payloads)

        self.assertEqual(
            sorted(item["outcome"] for item in results),
            ["REPLAY_DETECTED", "accepted"],
        )
        self.assertEqual([item["verified"] for item in results], [1, 1])

        accepted = [item for item in results if item["outcome"] == "accepted"][0]
        rejected = [item for item in results if item["outcome"] == "REPLAY_DETECTED"][0]
        markers = sorted(self.marker_dir.glob("*.marker"))
        self.assertEqual(len(markers), 1)
        self.assertEqual(markers[0].stem, f"operation_{accepted['index']}")
        self.assertEqual(markers[0].read_text(encoding="utf-8"), str(accepted["pid"]))
        self.assertNotEqual(accepted["pid"], rejected["pid"])
        self.assertFalse(
            (self.marker_dir / f"operation_{rejected['index']}.marker").exists()
        )
        # Independent Worker-side auxiliary databases, shared Execution Store.
        self.assertTrue((self.run_dir / "clock_1.db").is_file())
        self.assertTrue((self.run_dir / "clock_2.db").is_file())
        self.assertTrue((self.run_dir / "revocations_1.db").is_file())
        self.assertTrue((self.run_dir / "revocations_2.db").is_file())

        store = P252ExecutionStore(self.db_path)
        record = store.get_execution(shared["operation_id"])
        self.assertIsNotNone(record)
        self.assertEqual(record.state, STATE_SUCCEEDED)
        budget = store.get_budget_state(operation_public_inputs(self.run_dir, 1)[3])
        self.assertEqual((budget.consumed, budget.quota), (100, 250))

    def test_crash_after_reservation_keeps_in_progress(self) -> None:
        started = self.ctx.Event()
        release = self.ctx.Event()
        marker = self.root / "crash.marker"
        operation = self.operations[0]
        payload = {
            "run_dir": str(self.run_dir),
            "db_path": str(self.db_path),
            "operation": operation,
            "started": started,
            "release": release,
            "marker": str(marker),
        }
        process = self.ctx.Process(target=crash_worker, args=(payload,))
        process.start()
        try:
            self.assertTrue(started.wait(120), "handler never started")
            self.assertEqual(
                marker.read_text(encoding="utf-8"), str(process.pid)
            )
            process.kill()  # Windows: TerminateProcess (not POSIX SIGKILL)
            process.join(30)
            self.assertFalse(process.is_alive())
            exit_code = process.exitcode
        finally:
            if process.is_alive():
                process.kill()
                process.join(10)

        store = P252ExecutionStore(self.db_path)
        record = store.get_execution(operation["operation_id"])
        self.assertIsNotNone(record)
        self.assertEqual(record.state, STATE_IN_PROGRESS)
        budget = store.get_budget_state(operation_public_inputs(self.run_dir, 1)[3])
        self.assertEqual((budget.consumed, budget.quota), (100, 250))

        second_calls: list[tuple] = []

        def second_handler(args):  # noqa: ANN001
            second_calls.append(args)
            return {"accepted": True}

        runtime, envelopes, _ = build_context(
            self.run_dir, self.db_path, 99, second_handler
        )
        request = build_request(self.run_dir, 1, operation)
        verifier = _verifier(self.run_dir)
        with self.assertRaises(P252DispatchError) as ctx:
            runtime.invoke(request, verifier=verifier, **envelopes)
        self.assertEqual(ctx.exception.code, "REPLAY_DETECTED")
        self.assertEqual(second_calls, [])
        self.assertEqual(verifier.calls, 1)

        print(
            f"crash_termination=Process.kill exit_code={exit_code} "
            f"state={record.state} consumed={budget.consumed}"
        )


if __name__ == "__main__":
    unittest.main()
