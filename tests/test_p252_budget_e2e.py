from __future__ import annotations

import hashlib
import json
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


def batch_cli() -> Path:
    for candidate in BATCH_CANDIDATES:
        if candidate.is_file():
            return candidate
    raise AssertionError(
        "P4-B1 Rust generator is not built; run "
        "cargo build --release --bin p4-b1-proof-batch first"
    )


class CountingVerifier:
    """Delegates to the real Rust verifier and records every call."""

    def __init__(self, inner, events: list[str]) -> None:
        self.inner = inner
        self.events = events
        self.calls: list[tuple] = []
        self.results: list[bool] = []

    def verify(self, public_inputs, proof):  # noqa: ANN001
        self.events.append("groth16_verify")
        self.calls.append(tuple(public_inputs))
        verified = self.inner.verify(public_inputs, proof)
        self.results.append(verified)
        return verified


class P252BudgetE2ETests(unittest.TestCase):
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

    @classmethod
    def tearDownClass(cls) -> None:
        cls.gen_tmp.cleanup()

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
        self.delegation = make_delegation(
            self.parent, quota=int(self.manifest["quota"])
        )
        self.credential, self.issuer_pin = make_credential(self.issuer)
        self.events: list[str] = []
        self.handler_args: list[tuple] = []
        self.verifier = CountingVerifier(
            RustGroth16Verifier(
                cli_path(), self.generated / "verification_key.bin"
            ),
            self.events,
        )
        self.store = P252ExecutionStore(self.root / "executions.db")
        self.runtime = P252ToolRuntime(
            P252ToolRegistry([(7, 9, self.handler)]), self.store
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def handler(self, args: tuple[int, int, int, int, int]) -> object:
        self.events.append("handler")
        self.handler_args.append(args)
        return {"accepted": True, "value": sum(args)}

    def invoke(self, request):
        return self.runtime.invoke(
            request,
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

    def request_for(self, operation: dict) -> object:
        index = int(operation["index"])
        proof = (
            self.generated / f"operation_{index}" / "proof.bin"
        ).read_bytes()
        public_inputs = json.loads(
            (self.generated / f"operation_{index}" / "public_inputs.json").read_text(
                encoding="utf-8"
            )
        )["public_inputs"]
        return make_request(
            operation_id=operation["operation_id"],
            args=tuple(int(value) for value in operation["args"]),
            cost=int(operation["cost"]),
            proof=proof,
            public_inputs=tuple(int(value) for value in public_inputs),
        )

    def test_generated_artifacts_are_three_distinct_operations(self) -> None:
        operations = self.manifest["operations"]
        self.assertEqual(len(operations), 3)
        proofs = [
            (self.generated / f"operation_{int(op['index'])}" / "proof.bin").read_bytes()
            for op in operations
        ]
        digests = [hashlib.sha256(proof).hexdigest() for proof in proofs]
        self.assertEqual(len(set(digests)), 3)
        self.assertEqual(len({op["operation_id"] for op in operations}), 3)
        nullifiers = {
            self.request_for(op).public_inputs[8] for op in operations
        }
        self.assertEqual(len(nullifiers), 3)
        self.assertEqual(self.manifest["quota"], 250)
        self.assertEqual(self.manifest["cost"], 100)
        self.assertTrue((self.generated / "verification_key.bin").is_file())

    def test_three_operations_consume_budget_and_third_is_rejected(self) -> None:
        operations = self.manifest["operations"]
        requests = [self.request_for(op) for op in operations]

        first = self.invoke(requests[0])
        second = self.invoke(requests[1])
        self.assertTrue(first.admission.accepted)
        self.assertTrue(second.admission.accepted)

        self.events.clear()
        with self.assertRaises(P252DispatchError) as ctx:
            self.invoke(requests[2])
        self.assertEqual(ctx.exception.code, "BUDGET_EXCEEDED")
        # The rejection necessarily happened after a successful Groth16 verify
        # and before the handler: no other event can be present here.
        self.assertEqual(self.events, ["groth16_verify"])

        self.assertEqual(len(self.verifier.calls), 3)
        self.assertEqual(self.verifier.results, [True, True, True])
        self.assertEqual(len(self.handler_args), 2)
        self.assertEqual(
            self.handler_args[0], tuple(int(v) for v in operations[0]["args"])
        )
        self.assertEqual(
            self.handler_args[1], tuple(int(v) for v in operations[1]["args"])
        )

        for op in operations[:2]:
            record = self.store.get_execution(op["operation_id"])
            self.assertEqual(record.state, STATE_SUCCEEDED)
        self.assertIsNone(self.store.get_execution(operations[2]["operation_id"]))

        budget = self.store.get_budget_state(requests[0].public_inputs[3])
        self.assertEqual((budget.consumed, budget.quota), (200, 250))


if __name__ == "__main__":
    unittest.main()
