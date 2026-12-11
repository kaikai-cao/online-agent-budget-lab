from __future__ import annotations

import dataclasses
import inspect
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from online_budget.admission_clock import AdmissionClock
from online_budget.p252_admission import AdmissionRequest
from online_budget.p252_credential import CredentialRevocationStore
from online_budget.p252_dispatch import (
    P252DispatchError,
    P252ToolRegistry,
    P252ToolRuntime,
)
from online_budget.p252_execution_store import (
    P252ExecutionStore,
    P252ExecutionStoreError,
    STATE_FAILED,
    STATE_IN_PROGRESS,
    STATE_SUCCEEDED,
)
from online_budget.p252_verifier import RustGroth16Verifier

from p252_helpers import (
    TESTDATA,
    W,
    cli_path,
    make_credential,
    make_delegation,
    make_registry,
    make_request,
    make_scope,
    public_bytes,
)


class FailingCompleteStore(P252ExecutionStore):
    def complete(self, operation_id: str, *, final_state: str, failure_code=None) -> None:  # noqa: ANN001
        raise P252ExecutionStoreError(
            "EXECUTION_STATE_FAILURE", "injected state write failure"
        )


class P252ToolDispatchTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.authority = Ed25519PrivateKey.generate()
        self.parent = Ed25519PrivateKey.generate()
        self.issuer = Ed25519PrivateKey.generate()
        self.clock = AdmissionClock(self.root / "clock.db", clock=lambda: W.now)
        self.revocations = CredentialRevocationStore(self.root / "revocations.db")
        self.registry_record, self.authority_pin = make_registry(
            self.authority, public_bytes(self.parent)
        )
        self.scope = make_scope(self.parent)
        self.delegation = make_delegation(self.parent)
        self.credential, self.issuer_pin = make_credential(self.issuer)
        self.verifier = RustGroth16Verifier(cli_path(), TESTDATA / "verification_key.bin")
        self.calls: list[tuple[int, int, int, int, int]] = []
        self.default_tool = (W.delegation.tool_id, W.delegation.schema_id)
        self.registry = P252ToolRegistry([(*self.default_tool, self.handler)])
        self.store = P252ExecutionStore(self.root / "executions.db")
        self.runtime = P252ToolRuntime(self.registry, self.store)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def handler(self, args: tuple[int, int, int, int, int]) -> object:
        self.calls.append(args)
        return {"accepted": True, "value": sum(args)}

    def invoke(self, request=None, runtime=None, **overrides):
        kwargs = dict(
            registry_record=self.registry_record,
            authority_pins=[self.authority_pin],
            scope=self.scope,
            delegation=self.delegation,
            credential=self.credential,
            issuer_pins=[self.issuer_pin],
            revocations=self.revocations,
            clock=self.clock,
            verifier=self.verifier,
        )
        kwargs.update(overrides)
        return (runtime or self.runtime).invoke(request or make_request(), **kwargs)

    def assert_dispatch_error(self, code: str, request=None, runtime=None, **overrides):
        with self.assertRaises(P252DispatchError) as ctx:
            self.invoke(request, runtime=runtime, **overrides)
        self.assertEqual(ctx.exception.code, code)
        self.assertEqual(self.calls, [])
        return ctx.exception

    def test_valid_request_dispatches_registered_tool(self) -> None:
        result = self.invoke()
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(result.operation_id, f"{W.operation_tag:032x}")
        self.assertEqual(result.tool_id, self.default_tool[0])
        self.assertEqual(result.schema_id, self.default_tool[1])
        self.assertTrue(result.admission.accepted)
        self.assertEqual(result.tool_result, {"accepted": True, "value": sum(W.args)})

    def test_invalid_groth16_proof_never_reaches_handler(self) -> None:
        request = make_request(proof=make_request().proof[:-1] + b"\x00")
        error = self.assert_dispatch_error("ADMISSION_REJECTED", request=request)
        self.assertIn("PROOF_REJECTED", str(error))

    def test_bad_credential_signature_never_reaches_handler(self) -> None:
        credential = dataclasses.replace(self.credential, signature="A" * 88)
        self.assert_dispatch_error("ADMISSION_REJECTED", credential=credential)

    def test_scope_without_requested_tool_never_reaches_handler(self) -> None:
        scope = make_scope(
            self.parent,
            slots=[
                {"tool_id": 8, "schema_id": 9, "enabled": True},
                {"tool_id": 0, "schema_id": 0, "enabled": False},
                {"tool_id": 0, "schema_id": 0, "enabled": False},
                {"tool_id": 0, "schema_id": 0, "enabled": False},
            ],
        )
        self.assert_dispatch_error("ADMISSION_REJECTED", scope=scope)

    def test_delegation_tool_mismatch_never_reaches_handler(self) -> None:
        delegation = make_delegation(self.parent, tool_id=8, schema_id=9)
        self.assert_dispatch_error("ADMISSION_REJECTED", delegation=delegation)

    def test_admitted_request_for_unregistered_tool_is_rejected(self) -> None:
        runtime = P252ToolRuntime(P252ToolRegistry([]), self.store)
        self.assert_dispatch_error("TOOL_NOT_REGISTERED", runtime=runtime)

    def test_same_tool_with_different_schema_is_not_dispatched(self) -> None:
        other_calls: list[tuple[int, int, int, int, int]] = []

        def other(args: tuple[int, int, int, int, int]) -> object:
            other_calls.append(args)
            return "other"

        runtime = P252ToolRuntime(
            P252ToolRegistry([(self.default_tool[0], self.default_tool[1] + 1, other)]),
            self.store,
        )
        self.assert_dispatch_error("TOOL_NOT_REGISTERED", runtime=runtime)
        self.assertEqual(other_calls, [])

    def test_duplicate_tool_registration_is_rejected(self) -> None:
        with self.assertRaises(P252DispatchError) as ctx:
            P252ToolRegistry(
                [(*self.default_tool, self.handler), (*self.default_tool, self.handler)]
            )
        self.assertEqual(ctx.exception.code, "DUPLICATE_TOOL")

    def test_handler_failure_is_reported_as_execution_failure(self) -> None:
        def explode(args: tuple[int, int, int, int, int]) -> object:
            self.calls.append(args)
            raise RuntimeError("boom")

        runtime = P252ToolRuntime(
            P252ToolRegistry([(*self.default_tool, explode)]), self.store
        )
        with self.assertRaises(P252DispatchError) as ctx:
            self.invoke(runtime=runtime)
        self.assertEqual(ctx.exception.code, "TOOL_EXECUTION_FAILED")
        self.assertIsInstance(ctx.exception.__cause__, RuntimeError)
        self.assertEqual(len(self.calls), 1)

    def test_handler_receives_the_exact_authorized_arguments(self) -> None:
        request = make_request()
        self.invoke(request)
        self.assertIs(self.calls[0], request.args)
        self.assertEqual(self.calls[0], tuple(W.args))

    def test_handler_runs_after_full_groth16_verification(self) -> None:
        events: list[str] = []
        inner_verifier = self.verifier

        class TracingVerifier:
            def verify(self, public_inputs, proof):
                events.append("groth16_verify")
                return inner_verifier.verify(public_inputs, proof)

        class TracingClock(AdmissionClock):
            def record(self, now: int) -> None:
                events.append("admission_success")
                super().record(now)

        def handler(args: tuple[int, int, int, int, int]) -> object:
            events.append("tool_dispatch")
            return "ok"

        clock = TracingClock(self.root / "trace-clock.db", clock=lambda: W.now)
        runtime = P252ToolRuntime(
            P252ToolRegistry([(*self.default_tool, handler)]), self.store
        )
        events.append("admission_start")
        result = self.invoke(runtime=runtime, clock=clock, verifier=TracingVerifier())
        self.assertEqual(
            events,
            ["admission_start", "groth16_verify", "admission_success", "tool_dispatch"],
        )
        self.assertEqual(result.tool_result, "ok")

    def test_arguments_cannot_be_substituted_after_admission(self) -> None:
        args = list(W.args)
        args[0] += 1
        self.assert_dispatch_error("ADMISSION_REJECTED", request=make_request(args=tuple(args)))

    def test_replay_of_same_request_is_rejected_before_handler(self) -> None:
        request = make_request()
        self.invoke(request)
        with self.assertRaises(P252DispatchError) as ctx:
            self.invoke(request)
        self.assertEqual(ctx.exception.code, "REPLAY_DETECTED")
        self.assertEqual(len(self.calls), 1)

    def test_execution_record_is_succeeded_after_handler(self) -> None:
        request = make_request()
        self.invoke(request)
        record = self.store.get_execution(request.operation_id)
        self.assertIsNotNone(record)
        self.assertEqual(record.state, STATE_SUCCEEDED)
        self.assertIsNone(record.failure_code)
        self.assertEqual(record.tool_id, request.tool_id)
        self.assertEqual(record.schema_id, request.schema_id)

    def test_handler_failure_persists_failed_state(self) -> None:
        def explode(args: tuple[int, int, int, int, int]) -> object:
            self.calls.append(args)
            raise RuntimeError("boom")

        runtime = P252ToolRuntime(
            P252ToolRegistry([(*self.default_tool, explode)]), self.store
        )
        request = make_request()
        with self.assertRaises(P252DispatchError) as ctx:
            self.invoke(request, runtime=runtime)
        self.assertEqual(ctx.exception.code, "TOOL_EXECUTION_FAILED")
        record = self.store.get_execution(request.operation_id)
        self.assertEqual(record.state, STATE_FAILED)
        self.assertEqual(record.failure_code, "TOOL_EXECUTION_FAILED")

    def test_admission_failure_creates_no_execution_record(self) -> None:
        request = make_request(proof=make_request().proof[:-1] + b"\x00")
        self.assert_dispatch_error("ADMISSION_REJECTED", request=request)
        self.assertIsNone(self.store.get_execution(request.operation_id))

    def test_unregistered_tool_creates_no_execution_record(self) -> None:
        runtime = P252ToolRuntime(P252ToolRegistry([]), self.store)
        request = make_request()
        with self.assertRaises(P252DispatchError) as ctx:
            self.invoke(request, runtime=runtime)
        self.assertEqual(ctx.exception.code, "TOOL_NOT_REGISTERED")
        self.assertIsNone(self.store.get_execution(request.operation_id))

    def test_state_write_failure_keeps_nullifier_reserved(self) -> None:
        path = self.root / "executions-failing.db"
        failing = FailingCompleteStore(path)
        runtime = P252ToolRuntime(self.registry, failing)
        request = make_request()
        with self.assertRaises(P252DispatchError) as ctx:
            self.invoke(request, runtime=runtime)
        self.assertEqual(ctx.exception.code, "EXECUTION_STATE_UNCERTAIN")
        record = failing.get_execution(request.operation_id)
        self.assertEqual(record.state, STATE_IN_PROGRESS)
        other = P252ExecutionStore(path)
        with self.assertRaises(P252ExecutionStoreError) as reserve_ctx:
            other.reserve(
                operation_id="f" * 32,
                nullifier=int(record.nullifier),
                tool_id=request.tool_id,
                schema_id=request.schema_id,
                invocation_commit=int(record.invocation_commit),
                proof_digest=record.proof_digest,
                admitted_at=record.admitted_at,
                delegation_commit=request.public_inputs[3],
                cost=0,
                quota=W.delegation.quota,
            )
        self.assertEqual(reserve_ctx.exception.code, "REPLAY_DETECTED")

    def test_second_store_instance_cannot_replay(self) -> None:
        request = make_request()
        self.invoke(request)
        other = P252ToolRuntime(
            self.registry, P252ExecutionStore(self.root / "executions.db")
        )
        with self.assertRaises(P252DispatchError) as ctx:
            self.invoke(request, runtime=other)
        self.assertEqual(ctx.exception.code, "REPLAY_DETECTED")
        self.assertEqual(len(self.calls), 1)

    def test_successful_invocation_consumes_delegation_budget(self) -> None:
        request = make_request()
        self.invoke(request)
        state = self.store.get_budget_state(request.public_inputs[3])
        self.assertEqual(state.quota, W.delegation.quota)
        self.assertEqual(state.consumed, request.cost)

    def test_budget_exhaustion_blocks_handler(self) -> None:
        request = make_request()
        self.store.reserve(
            operation_id="c" * 32,
            nullifier=999_999_999,
            tool_id=request.tool_id,
            schema_id=request.schema_id,
            invocation_commit=1,
            proof_digest="sha256:" + "c" * 64,
            admitted_at=W.now,
            delegation_commit=request.public_inputs[3],
            cost=W.delegation.quota,
            quota=W.delegation.quota,
        )
        with self.assertRaises(P252DispatchError) as ctx:
            self.invoke(request)
        self.assertEqual(ctx.exception.code, "BUDGET_EXCEEDED")
        self.assertEqual(self.calls, [])
        self.assertIsNone(self.store.get_execution(request.operation_id))

    def test_failed_handler_still_consumes_budget(self) -> None:
        def explode(args: tuple[int, int, int, int, int]) -> object:
            self.calls.append(args)
            raise RuntimeError("boom")

        runtime = P252ToolRuntime(
            P252ToolRegistry([(*self.default_tool, explode)]), self.store
        )
        request = make_request()
        with self.assertRaises(P252DispatchError) as ctx:
            self.invoke(request, runtime=runtime)
        self.assertEqual(ctx.exception.code, "TOOL_EXECUTION_FAILED")
        state = self.store.get_budget_state(request.public_inputs[3])
        self.assertEqual(state.consumed, request.cost)

    def test_invoke_does_not_accept_precomputed_admission(self) -> None:
        parameters = set(inspect.signature(P252ToolRuntime.invoke).parameters)
        self.assertNotIn("admission", parameters)
        self.assertNotIn("admission_result", parameters)
        public_api = {name for name in dir(self.runtime) if not name.startswith("_")}
        self.assertEqual(public_api, {"invoke"})


class ExplodingVerifier:
    def __init__(self) -> None:
        self.calls = 0

    def verify(self, public_inputs, proof):  # noqa: ANN001
        self.calls += 1
        raise AssertionError("Groth16 verifier must not run for invalid argument containers")


class MutableArgs:
    def __init__(self, values) -> None:  # noqa: ANN001
        self.values = list(values)

    def __iter__(self):
        return iter(self.values)

    def __len__(self) -> int:
        return len(self.values)

    def __getitem__(self, index):
        return self.values[index]


class TupleArgs(tuple):
    pass


class P252ImmutableArgsGuardTests(unittest.TestCase):
    """R1: only a plain tuple may reach admission, and it keeps its identity."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.authority = Ed25519PrivateKey.generate()
        self.parent = Ed25519PrivateKey.generate()
        self.issuer = Ed25519PrivateKey.generate()
        self.clock = AdmissionClock(self.root / "clock.db", clock=lambda: W.now)
        self.revocations = CredentialRevocationStore(self.root / "revocations.db")
        self.registry_record, self.authority_pin = make_registry(
            self.authority, public_bytes(self.parent)
        )
        self.scope = make_scope(self.parent)
        self.delegation = make_delegation(self.parent)
        self.credential, self.issuer_pin = make_credential(self.issuer)
        self.verifier = RustGroth16Verifier(cli_path(), TESTDATA / "verification_key.bin")
        self.calls: list[object] = []
        self.default_tool = (W.delegation.tool_id, W.delegation.schema_id)
        self.registry = P252ToolRegistry([(*self.default_tool, self.handler)])
        self.store = P252ExecutionStore(self.root / "executions.db")
        self.runtime = P252ToolRuntime(self.registry, self.store)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def handler(self, args) -> object:  # noqa: ANN001
        self.calls.append(args)
        return {"accepted": True, "value": sum(args)}

    def invoke(self, request=None, runtime=None, **overrides):
        kwargs = dict(
            registry_record=self.registry_record,
            authority_pins=[self.authority_pin],
            scope=self.scope,
            delegation=self.delegation,
            credential=self.credential,
            issuer_pins=[self.issuer_pin],
            revocations=self.revocations,
            clock=self.clock,
            verifier=self.verifier,
        )
        kwargs.update(overrides)
        return (runtime or self.runtime).invoke(request or make_request(), **kwargs)

    def assert_invalid_container(self, args, verifier) -> None:  # noqa: ANN001
        with self.assertRaises(P252DispatchError) as ctx:
            self.invoke(make_request(args=args), verifier=verifier)
        self.assertEqual(ctx.exception.code, "INVALID_ARGUMENT_CONTAINER")
        self.assertEqual(self.calls, [])
        self.assertEqual(verifier.calls, 0)

    def test_list_arguments_are_rejected(self) -> None:
        self.assert_invalid_container(list(W.args), ExplodingVerifier())

    def test_mutable_custom_sequence_arguments_are_rejected(self) -> None:
        self.assert_invalid_container(MutableArgs(W.args), ExplodingVerifier())

    def test_tuple_subclass_arguments_are_rejected(self) -> None:
        self.assert_invalid_container(TupleArgs(W.args), ExplodingVerifier())

    def test_plain_tuple_passes_admission_and_keeps_identity(self) -> None:
        request = make_request()
        self.assertIs(type(request.args), tuple)
        result = self.invoke(request)
        self.assertEqual(len(self.calls), 1)
        self.assertIs(self.calls[0], request.args)
        self.assertEqual(self.calls[0], tuple(W.args))
        self.assertTrue(result.admission.accepted)

    def test_invalid_container_never_calls_verifier(self) -> None:
        verifier = ExplodingVerifier()
        with self.assertRaises(P252DispatchError) as ctx:
            self.invoke(make_request(args=list(W.args)), verifier=verifier)
        self.assertEqual(ctx.exception.code, "INVALID_ARGUMENT_CONTAINER")
        self.assertEqual(verifier.calls, 0)
        self.assertEqual(self.calls, [])

    def test_registry_mapping_cannot_be_modified(self) -> None:
        with self.assertRaises(TypeError):
            self.registry._tools[(1, 2)] = self.handler

    def test_registry_internal_mapping_cannot_be_replaced(self) -> None:
        with self.assertRaises(AttributeError):
            self.registry._tools = {}

    def test_registered_handler_cannot_be_replaced(self) -> None:
        with self.assertRaises(TypeError):
            self.registry._tools[self.default_tool] = self.handler
        with self.assertRaises(AttributeError):
            self.registry.resolve = lambda *_: None
        with self.assertRaises(AttributeError):
            self.registry.extra = object()


class DuckRequest:
    operation_id = f"{W.operation_tag:032x}"
    tool_id = W.delegation.tool_id
    schema_id = W.delegation.schema_id
    args = W.args
    cost = W.cost
    policy_version = W.policy_version
    proof_now = W.now
    proof = b""
    public_inputs = ()


class DynamicArgsRequest:
    """Properties could return a different container on every read."""

    def __init__(self) -> None:
        self.reads = 0

    @property
    def args(self):
        self.reads += 1
        return tuple(W.args) if self.reads % 2 else list(W.args)


class AdmissionRequestSubclass(AdmissionRequest):
    pass


class P252RequestTypeGuardTests(unittest.TestCase):
    """R2: only the exact frozen AdmissionRequest may reach admission."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.authority = Ed25519PrivateKey.generate()
        self.parent = Ed25519PrivateKey.generate()
        self.issuer = Ed25519PrivateKey.generate()
        self.clock = AdmissionClock(self.root / "clock.db", clock=lambda: W.now)
        self.revocations = CredentialRevocationStore(self.root / "revocations.db")
        self.registry_record, self.authority_pin = make_registry(
            self.authority, public_bytes(self.parent)
        )
        self.scope = make_scope(self.parent)
        self.delegation = make_delegation(self.parent)
        self.credential, self.issuer_pin = make_credential(self.issuer)
        self.verifier = RustGroth16Verifier(cli_path(), TESTDATA / "verification_key.bin")
        self.calls: list[object] = []
        self.default_tool = (W.delegation.tool_id, W.delegation.schema_id)
        self.registry = P252ToolRegistry([(*self.default_tool, self.handler)])
        self.store = P252ExecutionStore(self.root / "executions.db")
        self.runtime = P252ToolRuntime(self.registry, self.store)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def handler(self, args) -> object:  # noqa: ANN001
        self.calls.append(args)
        return {"accepted": True, "value": sum(args)}

    def invoke(self, request, **overrides):
        kwargs = dict(
            registry_record=self.registry_record,
            authority_pins=[self.authority_pin],
            scope=self.scope,
            delegation=self.delegation,
            credential=self.credential,
            issuer_pins=[self.issuer_pin],
            revocations=self.revocations,
            clock=self.clock,
            verifier=self.verifier,
        )
        kwargs.update(overrides)
        return self.runtime.invoke(request, **kwargs)

    def assert_request_type_rejected(self, request, verifier=None) -> None:  # noqa: ANN001
        with self.assertRaises(P252DispatchError) as ctx:
            self.invoke(request, verifier=verifier or self.verifier)
        self.assertEqual(ctx.exception.code, "INVALID_REQUEST_TYPE")
        self.assertEqual(self.calls, [])

    def test_duck_typed_request_is_rejected(self) -> None:
        self.assert_request_type_rejected(DuckRequest())

    def test_custom_object_with_valid_args_is_rejected(self) -> None:
        request = SimpleNamespace(
            operation_id=f"{W.operation_tag:032x}",
            tool_id=W.delegation.tool_id,
            schema_id=W.delegation.schema_id,
            args=tuple(W.args),
            cost=W.cost,
            policy_version=W.policy_version,
            proof_now=W.now,
            proof=b"",
            public_inputs=(),
        )
        self.assert_request_type_rejected(request)

    def test_dynamic_args_property_is_never_read(self) -> None:
        request = DynamicArgsRequest()
        self.assert_request_type_rejected(request)
        self.assertEqual(request.reads, 0)

    def test_admission_request_subclass_is_rejected(self) -> None:
        base = make_request()
        subclass = AdmissionRequestSubclass(
            base.operation_id,
            base.tool_id,
            base.schema_id,
            base.args,
            base.cost,
            base.policy_version,
            base.proof_now,
            base.proof,
            base.public_inputs,
        )
        self.assert_request_type_rejected(subclass)

    def test_invalid_request_never_calls_verifier(self) -> None:
        verifier = ExplodingVerifier()
        self.assert_request_type_rejected(DuckRequest(), verifier=verifier)
        self.assertEqual(verifier.calls, 0)

    def test_invalid_request_never_calls_handler(self) -> None:
        self.assert_request_type_rejected(DuckRequest())
        self.assertEqual(self.calls, [])

    def test_valid_request_passes_real_admission(self) -> None:
        result = self.invoke(make_request())
        self.assertTrue(result.admission.accepted)
        self.assertEqual(len(self.calls), 1)

    def test_admission_and_handler_share_argument_object(self) -> None:
        request = make_request()
        self.invoke(request)
        self.assertIs(request.args, self.calls[0])

    def test_container_guard_still_rejects_non_tuples(self) -> None:
        for args in (list(W.args), MutableArgs(W.args), TupleArgs(W.args)):
            with self.subTest(container=type(args).__name__):
                with self.assertRaises(P252DispatchError) as ctx:
                    self.invoke(make_request(args=args))
                self.assertEqual(ctx.exception.code, "INVALID_ARGUMENT_CONTAINER")
                self.assertEqual(self.calls, [])


if __name__ == "__main__":
    unittest.main()
