from __future__ import annotations

import json
import os
import shutil
import sqlite3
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


def raw_budget_row(db_path: Path, delegation_commit: int):
    connection = sqlite3.connect(db_path)
    try:
        return connection.execute(
            "SELECT delegation_commit, quota, consumed, updated_at "
            "FROM p252_budget_state WHERE delegation_commit=?",
            (str(delegation_commit),),
        ).fetchone()
    finally:
        connection.close()


def raw_execution_rows(db_path: Path) -> list[tuple]:
    connection = sqlite3.connect(db_path)
    try:
        return connection.execute(
            "SELECT operation_id, nullifier, state FROM p252_executions "
            "ORDER BY operation_id"
        ).fetchall()
    finally:
        connection.close()


class P252SameDbTamperingTests(unittest.TestCase):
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
        try:
            os.symlink(
                self.generated, self.run_dir / "generated", target_is_directory=True
            )
        except OSError:
            shutil.copytree(self.generated, self.run_dir / "generated")
        self.db_path = self.run_dir / "executions.db"
        self.authority = Ed25519PrivateKey.generate()
        self.parent = Ed25519PrivateKey.generate()
        self.issuer = Ed25519PrivateKey.generate()
        self.registry_record, self.authority_pin = make_registry(
            self.authority, public_bytes(self.parent)
        )
        self.scope = make_scope(self.parent)
        self.delegation = make_delegation(self.parent, quota=QUOTA)
        self.credential, self.issuer_pin = make_credential(self.issuer)
        self.clock = AdmissionClock(self.run_dir / "clock.db", clock=lambda: W.now)
        self.revocations = CredentialRevocationStore(
            self.run_dir / "revocations.db"
        )
        self.store = P252ExecutionStore(self.db_path)
        self.handler_args: list[tuple] = []
        self.runtime = P252ToolRuntime(
            P252ToolRegistry([(7, 9, self.handler)]), self.store
        )
        self.verifier = RustGroth16Verifier(
            cli_path(), self.run_dir / "generated" / "verification_key.bin"
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def handler(self, args):  # noqa: ANN001
        self.handler_args.append(args)
        return {"accepted": True, "value": sum(args)}

    def invoke_index(self, index: int):
        return self.runtime.invoke(
            build_request(self.run_dir, index, self.operations[index - 1]),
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

    def delegation_commit(self) -> int:
        return operation_public_inputs(self.run_dir, 1)[3]

    def tamper_budget(self, value: int) -> None:
        # Independent connection: this simulates a same-file writer, not the
        # Runtime API.
        connection = sqlite3.connect(self.db_path)
        try:
            connection.execute(
                "UPDATE p252_budget_state SET consumed=? WHERE delegation_commit=?",
                (value, str(self.delegation_commit())),
            )
            connection.commit()
        finally:
            connection.close()

    def delete_execution(self, operation_id: str) -> int:
        connection = sqlite3.connect(self.db_path)
        try:
            cursor = connection.execute(
                "DELETE FROM p252_executions WHERE operation_id=?",
                (operation_id,),
            )
            connection.commit()
            return cursor.rowcount
        finally:
            connection.close()

    def test_budget_state_tampering_is_accepted_by_runtime(self) -> None:
        delegation_commit = self.delegation_commit()

        first = self.invoke_index(1)
        self.assertTrue(first.admission.accepted)
        before = raw_budget_row(self.db_path, delegation_commit)
        self.assertEqual((before[1], before[2]), (QUOTA, COST))
        self.assertEqual(len(self.handler_args), 1)
        self.assertEqual(len(raw_execution_rows(self.db_path)), 1)

        # Roll the recorded consumption back to zero without touching any
        # execution record or proof material.
        self.tamper_budget(0)
        after_tamper = raw_budget_row(self.db_path, delegation_commit)
        self.assertEqual(after_tamper[2], 0)

        second = self.invoke_index(2)
        self.assertTrue(second.admission.accepted)
        self.assertEqual(len(self.handler_args), 2)
        self.assertEqual(len(raw_execution_rows(self.db_path)), 2)

        final = raw_budget_row(self.db_path, delegation_commit)
        # Two real operations were executed (200 spent) but only 100 is
        # recorded: the Runtime trusted the tampered state.
        self.assertEqual(final[2], COST)
        self.assertEqual(len(self.handler_args) * COST, 200)
        self.assertLess(final[2], len(self.handler_args) * COST)

    def test_execution_record_deletion_allows_replay(self) -> None:
        delegation_commit = self.delegation_commit()
        operation = self.operations[0]

        first = self.invoke_index(1)
        self.assertTrue(first.admission.accepted)
        before_rows = raw_execution_rows(self.db_path)
        self.assertEqual(len(before_rows), 1)
        self.assertEqual(before_rows[0][2], STATE_SUCCEEDED)
        self.assertEqual(raw_budget_row(self.db_path, delegation_commit)[2], COST)
        self.assertEqual(len(self.handler_args), 1)

        deleted = self.delete_execution(operation["operation_id"])
        self.assertEqual(deleted, 1)
        self.assertEqual(raw_execution_rows(self.db_path), [])
        # Budget is left untouched by the deletion.
        self.assertEqual(raw_budget_row(self.db_path, delegation_commit)[2], COST)

        replay = self.invoke_index(1)
        self.assertTrue(replay.admission.accepted)
        self.assertEqual(len(self.handler_args), 2)
        after_rows = raw_execution_rows(self.db_path)
        self.assertEqual(len(after_rows), 1)
        self.assertEqual(after_rows[0][0], operation["operation_id"])
        self.assertEqual(after_rows[0][2], STATE_SUCCEEDED)
        self.assertEqual(
            raw_budget_row(self.db_path, delegation_commit)[2], 2 * COST
        )

    def test_unmodified_database_still_rejects_replay(self) -> None:
        # Control: the same replay is rejected when the record is not removed.
        first = self.invoke_index(1)
        self.assertTrue(first.admission.accepted)
        with self.assertRaises(P252DispatchError) as ctx:
            self.invoke_index(1)
        self.assertEqual(ctx.exception.code, "REPLAY_DETECTED")
        self.assertEqual(len(self.handler_args), 1)


if __name__ == "__main__":
    unittest.main()
