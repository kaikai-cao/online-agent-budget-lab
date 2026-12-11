"""P3-B tool dispatch bound to P3-A admission.

Only an :class:`AdmissionRequest` that passed the full P3-A Groth16 admission
may reach a registered in-process handler. Before the handler runs, the
``operation_id`` and Groth16 nullifier are reserved in a dedicated SQLite store
so one authorization cannot be consumed twice in the same database. This is a
per-database replay guard, not a global one, and not exactly-once execution.
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Callable, Iterable, Mapping

from .p252_admission import (
    AdmissionRequest,
    AdmissionResult,
    P252AdmissionError,
    admit_authorization,
)
from .p252_commitments import P252Commitments
from .p252_execution_store import P252ExecutionStore, P252ExecutionStoreError

ToolArgs = tuple[int, int, int, int, int]
ToolHandler = Callable[[ToolArgs], object]

_U64_MAX = (1 << 64) - 1


class P252DispatchError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _u64(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= _U64_MAX:
        raise P252DispatchError("INVALID_FIELD", f"{name} must be an unsigned 64-bit integer")
    return value


class P252ToolRegistry:
    """Immutable ``(tool_id, schema_id) -> handler`` map built at deployment time.

    Handlers come from deployment configuration only; a request can never name
    a module, callable or program. The registry cannot be mutated after
    construction: ``__slots__`` plus a blocking ``__setattr__`` prevent both
    rebinding the internal mapping and attaching a replacement handler.
    """

    __slots__ = ("_tools",)

    def __init__(self, entries: Iterable[tuple[int, int, ToolHandler]]) -> None:
        tools: dict[tuple[int, int], ToolHandler] = {}
        for tool_id, schema_id, handler in entries:
            key = (_u64(tool_id, "tool_id"), _u64(schema_id, "schema_id"))
            if key in tools:
                raise P252DispatchError(
                    "DUPLICATE_TOOL", f"tool {key} is already registered"
                )
            if not callable(handler):
                raise P252DispatchError(
                    "INVALID_HANDLER", f"handler for tool {key} is not callable"
                )
            tools[key] = handler
        object.__setattr__(
            self, "_tools", MappingProxyType(tools)
        )

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("P252ToolRegistry is immutable")

    def __delattr__(self, name: str) -> None:
        raise AttributeError("P252ToolRegistry is immutable")

    def resolve(self, tool_id: int, schema_id: int) -> ToolHandler | None:
        """Return the exact handler for the pair, or ``None``; never a fallback."""
        return self._tools.get((tool_id, schema_id))

    def __len__(self) -> int:
        return len(self._tools)


@dataclass(frozen=True)
class P252DispatchResult:
    operation_id: str
    tool_id: int
    schema_id: int
    admission: AdmissionResult
    tool_result: object


class P252ToolRuntime:
    """The only entry point that may reach a tool handler.

    Authorization is always re-established by calling ``admit_authorization``
    inside :meth:`invoke`; callers cannot present a pre-computed
    :class:`AdmissionResult` as a credential.
    """

    def __init__(
        self, registry: P252ToolRegistry, execution_store: P252ExecutionStore
    ) -> None:
        if not isinstance(registry, P252ToolRegistry):
            raise P252DispatchError("INVALID_REGISTRY", "a P252ToolRegistry is required")
        if not isinstance(execution_store, P252ExecutionStore):
            raise P252DispatchError(
                "INVALID_EXECUTION_STORE", "a P252ExecutionStore is required"
            )
        self._registry = registry
        self._store = execution_store

    def invoke(
        self,
        request: AdmissionRequest,
        *,
        registry_record: object,
        authority_pins: object,
        scope: object,
        delegation: object,
        credential: object,
        issuer_pins: object,
        revocations: object,
        clock: object,
        verifier: object,
        commitments: P252Commitments | None = None,
    ) -> P252DispatchResult:
        # Only the exact frozen `AdmissionRequest` type is accepted. A subclass
        # or duck-typed object could expose property-backed attributes that
        # differ between the admission read and the dispatch read.
        if type(request) is not AdmissionRequest:
            raise P252DispatchError(
                "INVALID_REQUEST_TYPE",
                "request must be an AdmissionRequest",
            )
        # Read the argument container exactly once; this same object is used by
        # admission and is handed to the handler, so it can never be swapped.
        args = request.args
        if type(args) is not tuple:
            raise P252DispatchError(
                "INVALID_ARGUMENT_CONTAINER",
                "request.args must be a plain tuple",
            )
        try:
            admission = admit_authorization(
                request,
                registry_record=registry_record,
                authority_pins=authority_pins,
                scope=scope,
                delegation=delegation,
                credential=credential,
                issuer_pins=issuer_pins,
                revocations=revocations,
                clock=clock,
                verifier=verifier,
                commitments=commitments,
            )
        except P252AdmissionError as exc:
            raise P252DispatchError(
                "ADMISSION_REJECTED", f"admission rejected: {exc.code}"
            ) from exc
        if not admission.accepted:
            raise P252DispatchError("ADMISSION_REJECTED", "admission rejected")

        # Exact match only: a missing pair never falls back to another tool.
        handler = self._registry.resolve(request.tool_id, request.schema_id)
        if handler is None:
            raise P252DispatchError(
                "TOOL_NOT_REGISTERED",
                f"tool {(request.tool_id, request.schema_id)} is not registered",
            )

        if (
            admission.nullifier is None
            or admission.invocation_commit is None
            or admission.verified_at is None
        ):
            raise P252DispatchError(
                "ADMISSION_REJECTED", "admission result is incomplete"
            )

        # Reserve the operation and nullifier in one SQLite write transaction
        # before the handler runs. The delegation budget is charged in the same
        # transaction, so a replay or budget rejection leaves no state behind.
        try:
            self._store.reserve(
                operation_id=admission.operation_id,
                nullifier=admission.nullifier,
                tool_id=request.tool_id,
                schema_id=request.schema_id,
                invocation_commit=admission.invocation_commit,
                proof_digest=admission.proof_digest,
                admitted_at=admission.verified_at,
                # PI3 was checked against the recomputed delegation commitment.
                delegation_commit=request.public_inputs[3],
                cost=request.cost,
                quota=delegation.quota,
            )
        except P252ExecutionStoreError as exc:
            raise P252DispatchError(exc.code, exc.message) from exc

        # `args` is the exact tuple already bound by admission to the verified
        # invocation commitment; it is never rebuilt, copied or reordered.
        try:
            tool_result = handler(args)
        except Exception as exc:
            try:
                self._store.complete(
                    admission.operation_id,
                    final_state="FAILED",
                    failure_code="TOOL_EXECUTION_FAILED",
                )
            except P252ExecutionStoreError as state_exc:
                raise P252DispatchError(
                    "EXECUTION_STATE_UNCERTAIN",
                    "handler failed and FAILED state could not be persisted",
                ) from state_exc
            raise P252DispatchError(
                "TOOL_EXECUTION_FAILED", "registered tool handler failed"
            ) from exc

        try:
            self._store.complete(admission.operation_id, final_state="SUCCEEDED")
        except P252ExecutionStoreError as exc:
            # The handler already ran; the nullifier stays reserved and the
            # execution remains IN_PROGRESS, so this must not look like either
            # a clean success or a retryable failure.
            raise P252DispatchError(
                "EXECUTION_STATE_UNCERTAIN",
                "handler succeeded but SUCCEEDED state could not be persisted",
            ) from exc

        return P252DispatchResult(
            operation_id=request.operation_id,
            tool_id=request.tool_id,
            schema_id=request.schema_id,
            admission=admission,
            tool_result=tool_result,
        )
