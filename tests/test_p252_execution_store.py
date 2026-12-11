from __future__ import annotations

import tempfile
import threading
import unittest
from pathlib import Path

from online_budget.p252_execution_store import (
    P252ExecutionStore,
    P252ExecutionStoreError,
    STATE_FAILED,
    STATE_IN_PROGRESS,
    STATE_SUCCEEDED,
)


class P252ExecutionStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.tmp.name) / "executions.db")
        self.store = P252ExecutionStore(self.path)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    @staticmethod
    def params(**overrides):
        values = dict(
            operation_id="1" * 32,
            nullifier=123456789,
            tool_id=7,
            schema_id=9,
            invocation_commit=987654321,
            proof_digest="sha256:" + "a" * 64,
            admitted_at=1_800_000_000,
            delegation_commit=42,
            cost=10,
            quota=1000,
        )
        values.update(overrides)
        return values

    def test_first_reserve_creates_in_progress_row(self) -> None:
        params = self.params()
        self.store.reserve(**params)
        record = self.store.get_execution(params["operation_id"])
        self.assertIsNotNone(record)
        self.assertEqual(record.state, STATE_IN_PROGRESS)
        self.assertEqual(record.nullifier, str(params["nullifier"]))
        self.assertEqual(record.tool_id, params["tool_id"])
        self.assertEqual(record.schema_id, params["schema_id"])
        self.assertEqual(record.invocation_commit, str(params["invocation_commit"]))
        self.assertEqual(record.proof_digest, params["proof_digest"])
        self.assertEqual(record.admitted_at, params["admitted_at"])
        self.assertIsNone(record.failure_code)

    def test_same_operation_id_is_rejected(self) -> None:
        params = self.params()
        self.store.reserve(**params)
        with self.assertRaises(P252ExecutionStoreError) as ctx:
            self.store.reserve(**params)
        self.assertEqual(ctx.exception.code, "REPLAY_DETECTED")

    def test_same_nullifier_with_new_operation_is_rejected(self) -> None:
        self.store.reserve(**self.params())
        with self.assertRaises(P252ExecutionStoreError) as ctx:
            self.store.reserve(
                **self.params(operation_id="2" * 32, nullifier=123456789)
            )
        self.assertEqual(ctx.exception.code, "REPLAY_DETECTED")

    def test_same_operation_with_new_nullifier_is_rejected(self) -> None:
        self.store.reserve(**self.params())
        with self.assertRaises(P252ExecutionStoreError) as ctx:
            self.store.reserve(**self.params(nullifier=555555))
        self.assertEqual(ctx.exception.code, "REPLAY_DETECTED")

    def test_distinct_operation_and_nullifier_are_allowed(self) -> None:
        self.store.reserve(**self.params())
        self.store.reserve(
            **self.params(
                operation_id="2" * 32,
                nullifier=222222,
                proof_digest="sha256:" + "b" * 64,
            )
        )
        first = self.store.get_execution("1" * 32)
        second = self.store.get_execution("2" * 32)
        self.assertEqual(first.state, STATE_IN_PROGRESS)
        self.assertEqual(second.state, STATE_IN_PROGRESS)

    def test_in_progress_to_succeeded(self) -> None:
        self.store.reserve(**self.params())
        self.store.complete("1" * 32, final_state=STATE_SUCCEEDED)
        record = self.store.get_execution("1" * 32)
        self.assertEqual(record.state, STATE_SUCCEEDED)
        self.assertIsNone(record.failure_code)

    def test_in_progress_to_failed(self) -> None:
        self.store.reserve(**self.params())
        self.store.complete(
            "1" * 32, final_state=STATE_FAILED, failure_code="TOOL_EXECUTION_FAILED"
        )
        record = self.store.get_execution("1" * 32)
        self.assertEqual(record.state, STATE_FAILED)
        self.assertEqual(record.failure_code, "TOOL_EXECUTION_FAILED")

    def test_illegal_state_transitions_are_rejected(self) -> None:
        self.store.reserve(**self.params())
        with self.assertRaises(P252ExecutionStoreError) as ctx:
            self.store.complete("1" * 32, final_state=STATE_IN_PROGRESS)
        self.assertEqual(ctx.exception.code, "EXECUTION_STATE_CONFLICT")

        self.store.complete("1" * 32, final_state=STATE_SUCCEEDED)
        with self.assertRaises(P252ExecutionStoreError) as ctx:
            self.store.complete("1" * 32, final_state=STATE_FAILED, failure_code="X")
        self.assertEqual(ctx.exception.code, "EXECUTION_STATE_CONFLICT")

        with self.assertRaises(P252ExecutionStoreError) as ctx:
            self.store.complete("1" * 32, final_state=STATE_SUCCEEDED)
        self.assertEqual(ctx.exception.code, "EXECUTION_STATE_CONFLICT")

    def test_complete_unknown_operation_is_rejected(self) -> None:
        with self.assertRaises(P252ExecutionStoreError) as ctx:
            self.store.complete("9" * 32, final_state=STATE_SUCCEEDED)
        self.assertEqual(ctx.exception.code, "EXECUTION_STATE_CONFLICT")

    def test_succeeded_with_failure_code_is_rejected(self) -> None:
        self.store.reserve(**self.params())
        with self.assertRaises(P252ExecutionStoreError) as ctx:
            self.store.complete(
                "1" * 32, final_state=STATE_SUCCEEDED, failure_code="X"
            )
        self.assertEqual(ctx.exception.code, "EXECUTION_STATE_CONFLICT")
        self.assertEqual(self.store.get_execution("1" * 32).state, STATE_IN_PROGRESS)

    def test_concurrent_reserve_from_two_instances_has_single_winner(self) -> None:
        store_a = P252ExecutionStore(self.path)
        store_b = P252ExecutionStore(self.path)
        barrier = threading.Barrier(2)
        results: list[str] = []
        lock = threading.Lock()
        params = self.params()

        def worker(store: P252ExecutionStore) -> None:
            barrier.wait()
            try:
                store.reserve(**params)
                outcome = "OK"
            except P252ExecutionStoreError as exc:
                outcome = exc.code
            with lock:
                results.append(outcome)

        threads = [
            threading.Thread(target=worker, args=(store,))
            for store in (store_a, store_b)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=20)
        self.assertEqual(sorted(results), ["OK", "REPLAY_DETECTED"])

    def test_concurrent_distinct_reserves_both_succeed(self) -> None:
        store_a = P252ExecutionStore(self.path)
        store_b = P252ExecutionStore(self.path)
        barrier = threading.Barrier(2)
        results: list[str] = []
        lock = threading.Lock()
        payloads = [
            self.params(operation_id="a" * 32, nullifier=1),
            self.params(operation_id="b" * 32, nullifier=2),
        ]

        def worker(store: P252ExecutionStore, params) -> None:  # noqa: ANN001
            barrier.wait()
            try:
                store.reserve(**params)
                outcome = "OK"
            except P252ExecutionStoreError as exc:
                outcome = exc.code
            with lock:
                results.append(outcome)

        threads = [
            threading.Thread(target=worker, args=(store_a, payloads[0])),
            threading.Thread(target=worker, args=(store_b, payloads[1])),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=20)
        self.assertEqual(sorted(results), ["OK", "OK"])
        self.assertEqual(self.store.get_execution("a" * 32).state, STATE_IN_PROGRESS)
        self.assertEqual(self.store.get_execution("b" * 32).state, STATE_IN_PROGRESS)

    def test_nullifier_survives_restart(self) -> None:
        self.store.reserve(**self.params())
        reopened = P252ExecutionStore(self.path)
        with self.assertRaises(P252ExecutionStoreError) as ctx:
            reopened.reserve(
                **self.params(operation_id="3" * 32, nullifier=123456789)
            )
        self.assertEqual(ctx.exception.code, "REPLAY_DETECTED")
        self.assertEqual(
            reopened.get_execution("1" * 32).state, STATE_IN_PROGRESS
        )

    def test_invalid_inputs_are_rejected(self) -> None:
        invalid_payloads = [
            self.params(operation_id="not-an-operation"),
            self.params(operation_id="A" * 32),
            self.params(nullifier=-1),
            self.params(nullifier=1 << 256),
            self.params(tool_id=-1),
            self.params(schema_id=1 << 64),
            self.params(invocation_commit=-5),
            self.params(proof_digest="sha256:xyz"),
            self.params(proof_digest="a" * 64),
            self.params(admitted_at=-1),
            self.params(delegation_commit=-1),
            self.params(cost=-1),
            self.params(quota=-1),
        ]
        for payload in invalid_payloads:
            with self.subTest(payload=payload):
                with self.assertRaises(P252ExecutionStoreError) as ctx:
                    self.store.reserve(**payload)
                self.assertEqual(ctx.exception.code, "INVALID_FIELD")
        self.assertIsNone(self.store.get_execution("1" * 32))


    def test_budget_consumption_accumulates_across_operations(self) -> None:
        self.store.reserve(**self.params())
        self.store.reserve(
            **self.params(operation_id="2" * 32, nullifier=2, cost=25)
        )
        state = self.store.get_budget_state(42)
        self.assertEqual(state.quota, 1000)
        self.assertEqual(state.consumed, 35)

    def test_budget_exceeded_is_rejected_without_side_effects(self) -> None:
        self.store.reserve(**self.params(quota=100, cost=60))
        second = self.params(operation_id="2" * 32, nullifier=2, quota=100, cost=60)
        with self.assertRaises(P252ExecutionStoreError) as ctx:
            self.store.reserve(**second)
        self.assertEqual(ctx.exception.code, "BUDGET_EXCEEDED")
        self.assertIsNone(self.store.get_execution("2" * 32))
        self.assertEqual(self.store.get_budget_state(42).consumed, 60)

    def test_cost_above_quota_is_rejected_before_any_write(self) -> None:
        with self.assertRaises(P252ExecutionStoreError) as ctx:
            self.store.reserve(**self.params(cost=1001, quota=1000))
        self.assertEqual(ctx.exception.code, "BUDGET_EXCEEDED")
        self.assertIsNone(self.store.get_execution("1" * 32))
        self.assertIsNone(self.store.get_budget_state(42))

    def test_quota_mismatch_is_rejected(self) -> None:
        self.store.reserve(**self.params())
        with self.assertRaises(P252ExecutionStoreError) as ctx:
            self.store.reserve(
                **self.params(operation_id="2" * 32, nullifier=2, quota=999)
            )
        self.assertEqual(ctx.exception.code, "BUDGET_STATE_CONFLICT")
        self.assertIsNone(self.store.get_execution("2" * 32))
        self.assertEqual(self.store.get_budget_state(42).consumed, 10)

    def test_budget_state_survives_restart(self) -> None:
        self.store.reserve(**self.params(quota=100, cost=60))
        reopened = P252ExecutionStore(self.path)
        state = reopened.get_budget_state(42)
        self.assertEqual((state.quota, state.consumed), (100, 60))
        with self.assertRaises(P252ExecutionStoreError) as ctx:
            reopened.reserve(
                **self.params(
                    operation_id="2" * 32, nullifier=2, quota=100, cost=60
                )
            )
        self.assertEqual(ctx.exception.code, "BUDGET_EXCEEDED")

    def test_failed_execution_does_not_refund_budget(self) -> None:
        self.store.reserve(**self.params(cost=30))
        self.store.complete("1" * 32, final_state=STATE_FAILED, failure_code="X")
        self.assertEqual(self.store.get_budget_state(42).consumed, 30)

    def test_concurrent_budget_only_one_winner(self) -> None:
        store_a = P252ExecutionStore(self.path)
        store_b = P252ExecutionStore(self.path)
        barrier = threading.Barrier(2)
        results: list[str] = []
        lock = threading.Lock()
        payloads = [
            self.params(operation_id="a" * 32, nullifier=1, quota=100, cost=60),
            self.params(operation_id="b" * 32, nullifier=2, quota=100, cost=60),
        ]

        def worker(store: P252ExecutionStore, params) -> None:  # noqa: ANN001
            barrier.wait()
            try:
                store.reserve(**params)
                outcome = "OK"
            except P252ExecutionStoreError as exc:
                outcome = exc.code
            with lock:
                results.append(outcome)

        threads = [
            threading.Thread(target=worker, args=(store_a, payloads[0])),
            threading.Thread(target=worker, args=(store_b, payloads[1])),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=20)
        self.assertEqual(sorted(results), ["BUDGET_EXCEEDED", "OK"])
        self.assertEqual(self.store.get_budget_state(42).consumed, 60)


if __name__ == "__main__":
    unittest.main()
