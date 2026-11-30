"""P2.3.1 automated checks for the verifier-view privacy baseline.

All tests use the real frozen implementation and the real zkcli subprocess.
No mock credentials, mock verifier payloads or hand-written proof bundles are
used.
"""

from __future__ import annotations

import json
import re
import tempfile
import unittest
from pathlib import Path

from experiments.agent_iam_zkp_iam_integration.python import privacy_eval


class PrivacyEvalTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.result = privacy_eval.run_privacy_baseline()

    def test_01_real_verifier_view_capture(self) -> None:
        integrity = self.result["capture_integrity"]
        self.assertEqual(integrity["repeat_calls"], 2)
        self.assertEqual(integrity["cross_calls"], 2)
        self.assertTrue(integrity["all_commands_are_real_verify_anchor"])
        self.assertTrue(integrity["all_stdin_json_parseable"])
        self.assertTrue(integrity["all_stdin_top_level_fields_match_payload"])
        self.assertEqual(len(integrity["stdin_object_equality"]), 4)
        for item in integrity["stdin_object_equality"]:
            with self.subTest(call=item["call"]):
                self.assertTrue(item["equal"])
        self.assertTrue(integrity["all_stdin_objects_equal_payload"])
        self.assertTrue(integrity["all_decisions_accepted"])

    def test_02_raw_field_disclosure_measured(self) -> None:
        rows = self.result["experiment_a"]["field_rows"]
        by_key = {(row["observer"], row["field_path"]): row for row in rows}
        approval_payload_rows = [row for row in rows if row["observer"] == "iam_approval_payload"]
        self.assertEqual(len(approval_payload_rows), 14)
        approval_signature_rows = [row for row in rows if row["observer"] == "iam_approval_signature"]
        self.assertEqual(len(approval_signature_rows), 1)
        self.assertEqual(approval_signature_rows[0]["field_path"], "signature_b64")
        self.assertEqual(approval_signature_rows[0]["classification"], "cryptographic_artifact")
        for observer, field in (
            ("credential", "signature"),
            ("iam_approval_signature", "signature_b64"),
            ("anchor", "signature"),
            ("verifier_request_top", "proof_hex"),
        ):
            with self.subTest(observer=observer, field=field):
                self.assertEqual(by_key[(observer, field)]["classification"], "cryptographic_artifact")
        for observer, field in (
            ("credential", "subject_binding"),
            ("credential", "attribute_commit"),
            ("credential", "holder_commit"),
            ("credential", "nullifier"),
            ("anchor", "subject_binding"),
            ("anchor", "attribute_commit"),
            ("anchor", "holder_commit"),
            ("anchor", "nullifier"),
        ):
            with self.subTest(observer=observer, field=field):
                self.assertEqual(by_key[(observer, field)]["classification"], "commitment_or_pseudonym")
        public_input_fields = (
            "approval_id",
            "approval_commit",
            "policy_version",
            "op_digest",
            "nullifier",
        )
        for observer, prefix in (
            ("credential", "public_inputs."),
            ("anchor", "public_inputs."),
            ("submitted_public", ""),
        ):
            observed = [row for row in rows if row["observer"] == observer and row["field_path"].startswith(prefix)]
            self.assertEqual(len(observed), len(public_input_fields))
            for field in public_input_fields:
                path = f"{prefix}{field}"
                with self.subTest(observer=observer, field=path):
                    self.assertEqual(by_key[(observer, path)]["classification"], "crypto_public_input")
        for field in ("member_id", "group_id"):
            payload_row = by_key[("iam_approval_payload", field)]
            verifier_row = by_key[("verifier_context", field)]
            for row in (payload_row, verifier_row):
                self.assertEqual(row["classification"], "direct_identity")
                self.assertTrue(row["present"])
                self.assertTrue(row["nonempty"])
                self.assertFalse(row["raw_value_stored"])
        for field in ("member_id", "group_id"):
            self.assertNotIn(("credential", field), by_key)
        credential_rows = [row for row in rows if row["observer"] == "credential"]
        self.assertTrue(credential_rows)

    def test_03_private_witness_not_exposed(self) -> None:
        checks = self.result["experiment_c"]["checks"]
        self.assertEqual(set(checks), set(privacy_eval.PRIVATE_WITNESS_FIELDS))
        for name, check in checks.items():
            with self.subTest(field=name):
                self.assertFalse(check["exposed_any"])
                for surface, exposed in check.items():
                    if surface != "exposed_any":
                        self.assertFalse(exposed, f"{name} leaked at {surface}")

    def test_04_repeat_issuance_stability_and_randomization(self) -> None:
        compare = self.result["experiment_b1"]["compare"]
        stable_fields = (
            "credential.subject_binding",
            "credential.approval_digest",
            "credential.approval_id",
            "credential.credential_id",
            "credential.request_ref",
            "credential.request_digest",
            "credential.approval_nonce",
            "credential.public_inputs.approval_id",
            "credential.public_inputs.op_digest",
            "anchor.approval_digest",
            "anchor.subject_binding",
            "anchor.public_inputs.op_digest",
        )
        changed_fields = (
            "credential.attribute_commit",
            "credential.holder_commit",
            "credential.nullifier",
            "credential.public_inputs.approval_commit",
            "credential.public_inputs.nullifier",
            "anchor.nullifier",
        )
        for path in stable_fields:
            with self.subTest(field=path):
                self.assertTrue(compare[path]["stable"])
        for path in changed_fields:
            with self.subTest(field=path):
                self.assertTrue(compare[path]["changed"])
        self.assertIn("attribute_blinding", compare["credential.attribute_commit"]["randomization_source"])
        self.assertIn("holder", compare["credential.holder_commit"]["randomization_source"])
        self.assertIn("holder", compare["credential.nullifier"]["randomization_source"])
        self.assertIn("not randomized", compare["credential.public_inputs.op_digest"]["randomization_source"])

    def test_05_cross_request_direct_vs_pseudonymous(self) -> None:
        compare = self.result["experiment_b2"]["compare"]
        self.assertTrue(compare["context.member_id"]["stable"])
        self.assertTrue(compare["context.member_id"]["direct_linkable"])
        self.assertTrue(compare["context.group_id"]["direct_linkable"])
        self.assertTrue(compare["context.request_ref"]["changed"])
        self.assertTrue(compare["credential.subject_binding"]["changed"])
        self.assertFalse(compare["credential.subject_binding"]["pseudonymous_linkable"])
        self.assertTrue(compare["credential.request_digest"]["changed"])
        self.assertTrue(compare["credential.approval_nonce"]["changed"])

    def test_06_evidence_files_store_no_raw_values(self) -> None:
        with tempfile.TemporaryDirectory(prefix="p231-evidence-") as tmp:
            json_path, csv_path = privacy_eval.write_evidence(self.result, Path(tmp))
            json_text = json_path.read_text(encoding="utf-8")
            csv_text = csv_path.read_text(encoding="utf-8")
            combined = json_text + csv_text
            for marker in ("member-1", "team-alpha", "req-privacy-", "nonce-privacy-"):
                self.assertNotIn(marker, combined)
            self.assertIsNone(re.search(r"[0-9a-f]{300,}", combined))
            self.assertNotIn('"proof_hex":', json_text)
            self.assertIn('"raw_value_stored": false', json_text)
            self.assertTrue(all(line.endswith("false") for line in csv_text.splitlines()[1:] if line.strip()))

    def test_07_serialized_size_consistency(self) -> None:
        sizes = self.result["experiment_c"]["sizes"]
        self.assertTrue(sizes["proof_hex_length_matches_binary"])
        self.assertTrue(sizes["verifier_request_bytes_matches_stdin"])
        self.assertTrue(sizes["public_inputs_bytes_matches_object"])
        self.assertEqual(sizes["groth16_proof_binary_bytes"], 192)
        self.assertEqual(sizes["groth16_proof_binary_bytes"], sizes["groth16_proof_reported_bytes"])
        self.assertEqual(sizes["proof_hex_json_length"], sizes["groth16_proof_binary_bytes"] * 2)
        self.assertEqual(sizes["public_input_count"], 5)
        self.assertGreater(sizes["public_credential_bytes"], 0)
        self.assertGreater(sizes["anchor_bytes"], 0)
        self.assertGreater(sizes["verifier_request_bytes"], sizes["anchor_bytes"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
