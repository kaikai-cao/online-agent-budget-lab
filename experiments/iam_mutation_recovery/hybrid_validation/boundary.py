from __future__ import annotations

import inspect
from pathlib import Path
from typing import Any

from ..command_executor import RemoteIamCommandExecutor
from ..desired_state import DesiredStateReconciler
from .. import scenarios as sc


class BoundaryRecorder:
    """Test-only instrumentation that records executor and Provider dispatch call sites."""

    def __init__(self, case: sc.Case) -> None:
        self.case = case
        self.executor_calls: list[dict[str, Any]] = []
        self.dispatch_stacks: list[dict[str, Any]] = []
        self._original_execute = None
        self._original_dispatch = None

    def __enter__(self) -> "BoundaryRecorder":
        executor = self.case.executor
        provider = self.case.provider
        self._original_execute = executor.execute
        self._original_dispatch = provider.dispatch

        def wrapped_execute(approval, request, **kwargs):
            self.executor_calls.append({
                "approval_nonce": approval.approval_nonce,
                "request_ref": request.request_ref,
                "request_digest": request.request_digest,
            })
            return self._original_execute(approval, request, **kwargs)

        def wrapped_dispatch(request, **kwargs):
            names = [frame.function for frame in inspect.stack()[1:]]
            self.dispatch_stacks.append({
                "request_ref": request.request_ref,
                "stack_tail": names[-12:],
                "has_execute_frame": "execute" in names,
            })
            return self._original_dispatch(request, **kwargs)

        executor.execute = wrapped_execute
        provider.dispatch = wrapped_dispatch
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.case.executor.execute = self._original_execute
        self.case.provider.dispatch = self._original_dispatch

    @property
    def all_dispatches_via_executor(self) -> bool:
        return all(entry["has_execute_frame"] for entry in self.dispatch_stacks)


def audit_source_boundary() -> dict[str, Any]:
    """Read-only audit of the current source-level execution boundary."""
    reconcile_source = inspect.getsource(DesiredStateReconciler.reconcile)
    desired_module_path = Path(inspect.getsourcefile(DesiredStateReconciler))
    desired_module_source = desired_module_path.read_text(encoding="utf-8")
    execute_source = inspect.getsource(RemoteIamCommandExecutor.execute)

    checks: dict[str, bool] = {
        "RECONCILER_NO_DIRECT_PROVIDER_DISPATCH": (
            "self.provider.dispatch(" not in reconcile_source
            and "provider.dispatch(" not in desired_module_source
        ),
        "RECONCILER_READS_STATE": "read_group(" in reconcile_source,
        "RECONCILER_CONSTRUCTS_REQUEST": "MutationRequest(" in reconcile_source,
        "RECONCILER_CALLS_COMMAND_EXECUTOR": "self.executor.execute(" in reconcile_source,
        "EXECUTOR_VERIFIES_APPROVAL": "VerifyApprovalBeforeDispatch(" in execute_source,
        "EXECUTOR_CONSUMES_NONCE": "consume_approval(" in execute_source,
        "EXECUTOR_WRITES_JOURNAL_INTENT": "append_intent(" in execute_source,
        "EXECUTOR_DISPATCHES_PROVIDER": "self.provider.dispatch(" in execute_source,
        "EXECUTOR_VERIFIES_PROVIDER_EVIDENCE": "VerifyProviderEvidenceForRequest(" in execute_source,
        "EXECUTOR_WRITES_JOURNAL_RESULT": "append_result(" in execute_source,
    }
    return {
        "all_pass": all(checks.values()),
        "checks": checks,
        "desired_state_source": str(desired_module_path),
        "call_chain": [
            "DesiredStateReconciler.reconcile",
            "RemoteIamCommandExecutor.execute",
            "VerifyApprovalBeforeDispatch",
            "ProviderStore.consume_approval",
            "journal.append_intent",
            "ProviderSimulator.dispatch",
            "VerifyProviderEvidenceForRequest",
            "journal.append_result",
        ],
        "scope_note": (
            "scenarios.py contains direct Provider dispatch for Provider-level fault "
            "experiments; those are not target mutations and are not used by "
            "Hybrid target execution."
        ),
    }
