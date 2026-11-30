from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from online_budget.canonical import b64encode, private_key_bytes, public_key_bytes
from online_budget.journal_client import JournalClient
from online_budget.journal_identity import CallerIdentity
from online_budget.journal_ipc import InProcessChannel
from online_budget.journal_service import JournalService
from online_budget.journal_service_config import ServiceConfig

EXECUTOR_ID = "iam-experiment-executor"
CALLER_ACCOUNT = "TESTHOST\\iam_exec_acct"
CALLER_SID = "S-1-5-99-IAM-TEST"
PIPE_NAME = "iam-mutation-test-pipe"


@dataclass
class JournalHarness:
    root: Path
    service: JournalService
    client: JournalClient
    executor_signing_key: Ed25519PrivateKey

    @property
    def executor_verify_key(self):
        return self.executor_signing_key.public_key()

    def journal_intent_count(self, operation_id: str) -> int:
        return 1 if self.client.get_entry(operation_id=operation_id, phase="INTENT") is not None else 0

    def journal_result_count(self, operation_id: str) -> int:
        return 1 if self.client.get_entry(operation_id=operation_id, phase="RESULT") is not None else 0

    def verify_integrity(self) -> int:
        return self.client.verify_integrity()

    def close(self) -> None:
        self.service.stop()


def create_journal_harness(root: str | Path) -> JournalHarness:
    base = Path(root)
    base.mkdir(parents=True, exist_ok=True)
    journal_key = Ed25519PrivateKey.generate()
    executor_key = Ed25519PrivateKey.generate()
    raw = {
        "pipe_name": PIPE_NAME,
        "journal_db_path": str(base / "journal.sqlite3"),
        "idempotency_db_path": str(base / "journal-idem.sqlite3"),
        "journal_signing_key_b64": b64encode(private_key_bytes(journal_key)),
        "journal_verify_key_b64": b64encode(public_key_bytes(journal_key.public_key())),
        "allowed_client_sids": [CALLER_SID],
        "os_identity_to_executor_ids": {CALLER_ACCOUNT: [EXECUTOR_ID]},
        "executor_public_keys": {EXECUTOR_ID: b64encode(public_key_bytes(executor_key.public_key()))},
    }
    config = ServiceConfig.from_dict(raw, base_dir=base)
    service = JournalService(config, require_os_backed=False).start()
    caller = CallerIdentity(
        sid=CALLER_SID, account=CALLER_ACCOUNT, via="IN_PROCESS_TEST", is_os_backed=False
    )
    channel = InProcessChannel(service, caller)
    client = JournalClient(channel, executor_id=EXECUTOR_ID)
    return JournalHarness(base, service, client, executor_key)
