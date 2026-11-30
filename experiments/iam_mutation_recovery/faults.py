from __future__ import annotations

from dataclasses import dataclass

from .provider_events import ProviderEvent


class ProviderCrashBeforeCommit(RuntimeError):
    """Deterministic crash injected before the Provider local transaction commits."""


class ProviderResponseLost(RuntimeError):
    """Provider committed, but the client did not receive the response."""

    def __init__(self, request_ref: str, response: dict) -> None:
        super().__init__(f"provider response lost after commit: request_ref={request_ref}")
        self.request_ref = request_ref
        self.response = response


class JournalResultCrash(RuntimeError):
    """Provider committed and evidence was prepared, but RESULT was not appended."""

    def __init__(self, request_ref: str, response: dict) -> None:
        super().__init__(f"journal RESULT crash before append: request_ref={request_ref}")
        self.request_ref = request_ref
        self.response = response


@dataclass(frozen=True)
class FaultSpec:
    before_commit: bool = False
    after_commit_before_response: bool = False
    duplicate_publish: bool = False
    fail_before_journal_result: bool = False
