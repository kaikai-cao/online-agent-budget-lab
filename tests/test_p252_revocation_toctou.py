from __future__ import annotations

import json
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
from online_budget.p252_execution_store import P252ExecutionStore, STATE_SUCCEEDED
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


class RecordingRevocations:
    """Delegates to the real store and records check/write events."""

    def __init__(self, inner: CredentialRevocationStore, events: list[str]) -> None:
        self.inner = inner
        self.events = events

    def is_revoked(self, issuer_id, issuer_key_id, credential_nonce):  # noqa: ANN001
        revoked = self.inner.is_revoked(issuer_id, issuer_key_id, credential_nonce)
        self.events.append(f"revocation_checked={revoked}")
        return revoked

    def revoke(self, issuer_id, issuer_key_id, credential_nonce, *, revoked_at, reason):
        result = self.inner.revoke(
            issuer_id,
            issuer_key_id,
            credential_nonce,
            revoked_at=revoked_at,
            reason=reason,
        )
        self.events.append("revocation_written")
        return result


class RecordingStore(P252ExecutionStore):
    """Real store subclass that only records reserve/complete ordering."""

    def __init__(self, path, events: list[str]) -> None:
        super().__init__(path)
        self.events = events

    def reserve(self, *args, **kwargs):  # noqa: ANN002,ANN003
        self.events.append("reserve")
        return super().reserve(*args, **kwargs)

    def complete(self, *args, **kwargs):  # noqa: ANN002,ANN003
        self.events.append("complete")
        return super().complete(*args, **kwargs)


class RevokingVerifier:
    """Real verifier, then revokes the credential before returning."""

    def __init__(self, inner, revocations, credential, events) -> None:
        self.inner = inner
        self.revocations = revocations
        self.credential = credential
        self.events = events

    def verify(self, public_inputs, proof):  # noqa: ANN001
        verified = self.inner.verify(public_inputs, proof)
        self.events.append("groth16_verify")
        self.revocations.revoke(
            self.credential.issuer_id,
            self.credential.issuer_key_id,
            self.credential.credential_nonce,
            revoked_at=W.now,
            reason="P4-B4 deterministic TOCTOU experiment",
        )
        return verified


class P252RevocationToctouTests(unittest.TestCase):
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
        self.events: list[str] = []
        self.handler_args: list[tuple] = []
        self.store = RecordingStore(self.db_path, self.events)
        self.runtime = P252ToolRuntime(
            P252ToolRegistry([(7, 9, self.handler)]), self.store
        )
        self.real_verifier = RustGroth16Verifier(
            cli_path(), self.run_dir / "generated" / "verification_key.bin"
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def handler(self, args):  # noqa: ANN001
        self.events.append("handler")
        self.handler_args.append(args)
        return {"accepted": True, "value": sum(args)}

    def request(self):
        return build_request(self.run_dir, 1, self.operations[0])

    def invoke(self, revocations, verifier):
        return self.runtime.invoke(
            self.request(),
            registry_record=self.registry_record,
            authority_pins=[self.authority_pin],
            scope=self.scope,
            delegation=self.delegation,
            credential=self.credential,
            issuer_pins=[self.issuer_pin],
            revocations=revocations,
            clock=self.clock,
            verifier=verifier,
        )

    def test_revocation_before_call_is_rejected(self) -> None:
        self.revocations.revoke(
            self.credential.issuer_id,
            self.credential.issuer_key_id,
            self.credential.credential_nonce,
            revoked_at=W.now,
            reason="P4-B4 control",
        )
        revocations = RecordingRevocations(self.revocations, self.events)
        verifier = RevokingVerifier(
            self.real_verifier, revocations, self.credential, self.events
        )
        with self.assertRaises(P252DispatchError) as ctx:
            self.invoke(revocations, verifier)
        self.assertEqual(ctx.exception.code, "ADMISSION_REJECTED")
        self.assertIn("CREDENTIAL_REVOKED", str(ctx.exception))

        self.assertEqual(self.events, ["revocation_checked=True"])
        self.assertEqual(self.handler_args, [])
        self.assertIsNone(self.store.get_execution(self.operations[0]["operation_id"]))
        self.assertIsNone(self.store.get_budget_state(operation_public_inputs(self.run_dir, 1)[3]))

    def test_revocation_after_admission_check_still_executes(self) -> None:
        revocations = RecordingRevocations(self.revocations, self.events)
        verifier = RevokingVerifier(
            self.real_verifier, revocations, self.credential, self.events
        )

        result = self.invoke(revocations, verifier)
        self.assertTrue(result.admission.accepted)

        self.assertEqual(
            self.events,
            [
                "revocation_checked=False",
                "groth16_verify",
                "revocation_written",
                "reserve",
                "handler",
                "complete",
            ],
        )
        self.assertEqual(len(self.handler_args), 1)
        record = self.store.get_execution(self.operations[0]["operation_id"])
        self.assertEqual(record.state, STATE_SUCCEEDED)
        budget = self.store.get_budget_state(
            operation_public_inputs(self.run_dir, 1)[3]
        )
        self.assertEqual((budget.consumed, budget.quota), (COST, QUOTA))

        # The revocation was persisted, yet this request already executed.
        self.assertTrue(
            self.revocations.is_revoked(
                self.credential.issuer_id,
                self.credential.issuer_key_id,
                self.credential.credential_nonce,
            )
        )

    def test_later_call_with_same_credential_is_rejected(self) -> None:
        # After the TOCTOU window closes, the persisted revocation blocks new
        # operations that use the same credential.
        revocations = RecordingRevocations(self.revocations, self.events)
        verifier = RevokingVerifier(
            self.real_verifier, revocations, self.credential, self.events
        )
        self.invoke(revocations, verifier)
        self.assertEqual(len(self.handler_args), 1)

        self.events.clear()
        with self.assertRaises(P252DispatchError) as ctx:
            self.runtime.invoke(
                build_request(self.run_dir, 2, self.operations[1]),
                registry_record=self.registry_record,
                authority_pins=[self.authority_pin],
                scope=self.scope,
                delegation=self.delegation,
                credential=self.credential,
                issuer_pins=[self.issuer_pin],
                revocations=revocations,
                clock=self.clock,
                verifier=self.real_verifier,
            )
        self.assertEqual(ctx.exception.code, "ADMISSION_REJECTED")
        self.assertIn("CREDENTIAL_REVOKED", str(ctx.exception))
        self.assertEqual(self.events, ["revocation_checked=True"])
        self.assertEqual(len(self.handler_args), 1)


if __name__ == "__main__":
    unittest.main()
