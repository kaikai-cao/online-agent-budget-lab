from __future__ import annotations

import json
import subprocess
import unittest
from pathlib import Path

from online_budget.p252_commitments import P252Commitments, P252Witness, Slot
from online_budget.p252_poseidon import PoseidonSponge

from p252_helpers import C, TESTDATA, W, cli_path

VECTORS = [
    [0],
    [0, 0],
    [1, 2, 3],
    [1, 2],
    [2**64 - 1, 0],
    [0, 2**64 - 1],
    [1, 2, 3, 4, 5],
    [7, 9, 11, 22, 33, 44, 55, 100],
    list(range(20)),
    [123456789, 987654321, 0, 2**64 - 1, 42],
]


class PoseidonVectorTests(unittest.TestCase):
    def rust_hash(self, values: list[int]) -> int:
        result = subprocess.run(
            [str(cli_path()), "poseidon", *[str(v) for v in values]],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
        )
        return int(result.stdout.decode("utf-8").strip())

    def test_ten_cross_language_vectors(self) -> None:
        sponge = PoseidonSponge()
        for vector in VECTORS:
            with self.subTest(vector=vector):
                self.assertEqual(sponge.hash(vector), self.rust_hash(vector))

    def test_domain_separation_changes_output(self) -> None:
        sponge = PoseidonSponge()
        first = sponge.hash([1, 2, 3, 4])
        second = sponge.hash([2, 2, 3, 4])
        self.assertNotEqual(first, second)

    def test_six_commitments_match_frozen_public_inputs(self) -> None:
        public = json.loads((TESTDATA / "public_inputs.json").read_text(encoding="utf-8"))[
            "public_inputs"
        ]
        expected = [int(value) for value in public]
        actual = [
            C.parent_commit(W),
            C.identity_commit(W),
            C.parent_scope_commit(W),
            C.delegation_commit(W),
            C.credential_commit(W),
            C.invocation_commit(W),
        ]
        self.assertEqual(actual, expected[:6])
        # Nullifier is checked for formula parity only; Runtime never recomputes it.
        self.assertEqual(C.nullifier(W), expected[8])

    def test_fixed_artifact_hashes_match_manifest(self) -> None:
        import hashlib

        manifest = json.loads((TESTDATA / "manifest.json").read_text(encoding="utf-8"))
        for key, name in (
            ("verification_key_sha256", "verification_key.bin"),
            ("proof_sha256", "valid_proof.bin"),
            ("public_inputs_sha256", "public_inputs.json"),
        ):
            with self.subTest(file=name):
                digest = hashlib.sha256((TESTDATA / name).read_bytes()).hexdigest()
                self.assertEqual(manifest[key], digest)
        params_digest = hashlib.sha256(
            (TESTDATA / "poseidon_parameters.json").read_bytes()
        ).hexdigest()
        self.assertEqual(
            (TESTDATA / "poseidon_parameters.sha256").read_text(encoding="utf-8").strip(),
            params_digest,
        )

    def test_parent_scope_absorbs_twenty_elements(self) -> None:
        # Changing any scope field must change the commitment.
        changed = P252Witness(
            **{
                **W.__dict__,
                "slots": (
                    Slot(7, 9, True),
                    Slot(8, 10, True),
                    Slot.disabled(),
                    Slot.disabled(),
                ),
            }
        )
        self.assertNotEqual(C.parent_scope_commit(W), C.parent_scope_commit(changed))


if __name__ == "__main__":
    unittest.main()
