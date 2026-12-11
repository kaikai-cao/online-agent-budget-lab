"""P6-C-2-2 tests: Dual-Group Three-Proof Composition Verifier."""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from online_budget.collaboration_composition import (  # noqa: E402
    ACCEPT,
    REJECT,
    REJECT_ASSIGNMENT_BINDING,
    REJECT_AUTHORITY,
    REJECT_CHILD_AGENT_BINDING,
    REJECT_CHILD_FINGERPRINT,
    REJECT_CHILD_OPERATION_ID,
    REJECT_DELEGATION,
    REJECT_EXECUTION_BINDING,
    REJECT_IDENTITY_COLLISION,
    REJECT_MANIFEST_EXPIRED,
    REJECT_MANIFEST_MALFORMED,
    REJECT_MANIFEST_SIGNATURE,
    REJECT_PARENT_AGENT,
    REJECT_PARTICIPANT_COUNT,
    REJECT_PROOF_REJECTED,
    REJECT_PROOF_RUNTIME,
    REJECT_ROOT_TASK,
    REJECT_SIGNER_NOT_PINNED,
    REJECT_SUBTASK_BINDING,
    REJECT_SUBTASK_NOT_UNIQUE,
    ChildProofBundle,
    CollaborationCompositionVerifier,
    CompositionNotDispatchEligible,
    ParentDelegationContext,
    PinnedCollaborationSigner,
    PinnedCollaborationSigners,
    canonical_child_request_bytes,
    child_request_fingerprint,
    child_request_operation_id,
    manifest_digest,
    manifest_signed_bytes,
    parse_manifest,
)
from online_budget.root_task_mapping_authority import (  # noqa: E402
    RootTaskDescription,
    RootTaskMappingAuthority,
    RootTaskMappingView,
    web_root_task_commitment,
    root_task_commit_from_commitment,
)

# --- fixed fixture ---------------------------------------------------------

NONCE = "0123456789abcdef" * 4
OPERATION_ID = "9c1f5b2e-0f4a-4c8e-9b31-2d6a7e8f4a10"
CHILD_OP_A = "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d"
CHILD_OP_B = "2b3c4d5e-6f7a-4b8c-9d0e-1f2a3b4c5d6e"
FINGERPRINT_A = "11" * 32
FINGERPRINT_B = "22" * 32
PARENT_AGENT = "aa" * 32
CHILD_AGENT_A = "bb" * 32
CHILD_AGENT_B = "cc" * 32
SUBTASK_A = "31" * 32
SUBTASK_B = "32" * 32
ASSIGNMENT_A = "41" * 32
ASSIGNMENT_B = "42" * 32
DELEGATION_A = "del-a"
DELEGATION_B = "del-b"
ROOT_REF = "3f2b9c14-7d51-4a0e-9b62-1c8de5f40a71"
SIGNER_KEY_ID = "p6-c-2-2-collab-signer"
SIGNER_SEED = bytes.fromhex(
    "3a7f1c9d5b2e8046af13d7c92e5b08f4a6d1c83e7b9402f5d8a61c3e5f7b9d02"
)

NOW = 1_800_000_000
NOT_BEFORE = NOW - 600
EXPIRES_AT = NOW + 600

RAUTH_FIELDS = (
    "root_authorization_commit",
    "terminal_credential_commitment",
    "root_task_commit",
    "subtask_commit",
    "assignment_commit",
    "task_commit",
    "parent_agent_commit",
    "o2_request_commit",
    "o2_policy_version",
    "o2_op_digest",
    "allocation_state_commit",
    "o2_edge_binding_commit",
    "resource_edge_root_commit",
    "terminal_arguments_commit",
    "terminal_requested_cost",
    "terminal_exec_agent_commit",
    "terminal_resource_commit",
)


def signer_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(SIGNER_SEED)


def rauth_inputs(**overrides) -> dict[str, str]:
    values = {name: "00" * 32 for name in RAUTH_FIELDS}
    values["o2_policy_version"] = "0"
    values["terminal_requested_cost"] = "0"
    values.update(overrides)
    return values


class TransferRunner:
    """Stand-in for ProofCliRunner; returns a fixed outcome per operation id."""

    def __init__(self, outcomes: dict[str, str] | None = None) -> None:
        self.outcomes = outcomes or {}
        self.calls: list[tuple[dict, str]] = []

    def verify(self, request, request_id):
        self.calls.append((request, request_id))
        payload = (
            json.loads(request.decode("utf-8"))
            if isinstance(request, (bytes, bytearray))
            else request
        )
        operation_id = payload.get("authorization_request_id", "")
        outcome = self.outcomes.get(operation_id, "VALID")
        if outcome == "RAISE":
            raise RuntimeError("adapter crashed")
        return SimpleNamespace(
            outcome=outcome, request_id=request_id, authorization_request_id=operation_id
        )


def child_bundle(label: str, inputs: dict[str, str]) -> ChildProofBundle:
    operation_id = CHILD_OP_A if label == "child_a" else CHILD_OP_B
    return ChildProofBundle(
        request_id=f"00000000-0000-4000-8000-00000000000{1 if label == 'child_a' else 2}",
        request={
            "authorization_request_id": operation_id,
            "vk_set_id": "p2_5_1_trusted_vk_set",
            "resource_edge_root_id": ROOT_REF,
            "o2_proof": "AA==",
            "r_auth_proof": "AA==",
            "b318_proof": "AA==",
            "o2_public_inputs": {},
            "r_auth_public_inputs": inputs,
            "b318_public_inputs": {},
        },
    )


class CompositionTestBase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.authority = RootTaskMappingAuthority(
            Path(self._tmp.name) / "mapping.sqlite3",
            issuer_key_id="p6-c-2-1-issuer",
            signing_key=Ed25519PrivateKey.from_private_bytes(bytes.fromhex("5a" * 32)),
            trusted_issuer_keys={
                "p6-c-2-1-issuer": Ed25519PrivateKey.from_private_bytes(
                    bytes.fromhex("5a" * 32)
                ).public_key()
            },
        )
        description = RootTaskDescription(
            root_task_ref=ROOT_REF,
            op="Collaborate",
            target="ledger://acme/settlement",
            resource="acct-0001",
            role=None,
            requested_cost=100,
            arguments_digest="0f" * 32,
            created_at="2026-12-11T00:00:00Z",
        )
        self.authority.issue(description, provenance="web:create_task")
        self.root_commit = root_task_commit_from_commitment(
            web_root_task_commitment(description)
        )
        self.signers = PinnedCollaborationSigners(
            [
                PinnedCollaborationSigner(
                    key_id=SIGNER_KEY_ID,
                    public_key=signer_key().public_key(),
                )
            ]
        )
        self.runner = TransferRunner()
        self.verifier = self.make_verifier()

    def make_verifier(self, **kwargs) -> CollaborationCompositionVerifier:
        options = dict(
            signers=self.signers,
            authority=self.authority,
            proof_runner=self.runner,
            clock=lambda: NOW,
        )
        options.update(kwargs)
        return CollaborationCompositionVerifier(**options)

    def manifest_wire(self, bundles=None, **overrides) -> dict:
        (bundle_a, bundle_b) = bundles or self.bundles()
        binding = {
            "collaboration_operation_id": OPERATION_ID,
            "child_operation_ids": [
                child_request_operation_id(bundle_a.request),
                child_request_operation_id(bundle_b.request),
            ],
            "child_request_fingerprints": [
                child_request_fingerprint(bundle_a.request),
                child_request_fingerprint(bundle_b.request),
            ],
        }
        body = {
            "schema_version": 1,
            "manifest_id": "7d3f1a92-6b4c-4d2e-8f10-3a5b7c9e1d42",
            "signer_key_id": SIGNER_KEY_ID,
            "manifest_nonce": NONCE,
            "not_before": NOT_BEFORE,
            "expires_at": EXPIRES_AT,
            "root_task_commit": self.root_commit,
            "web_root_task_ref": ROOT_REF,
            "parent_agent_commit": PARENT_AGENT,
            "participant_count": 2,
            "execution_binding": binding,
            "participants": [
                {
                    "child_agent_commit": CHILD_AGENT_A,
                    "subtask_commit": SUBTASK_A,
                    "assignment_commit": ASSIGNMENT_A,
                    "authorization_reference": DELEGATION_A,
                },
                {
                    "child_agent_commit": CHILD_AGENT_B,
                    "subtask_commit": SUBTASK_B,
                    "assignment_commit": ASSIGNMENT_B,
                    "authorization_reference": DELEGATION_B,
                },
            ],
        }
        body.update(overrides)
        return body

    def sign(self, wire: dict) -> str:
        return signer_key().sign(manifest_signed_bytes(parse_manifest(wire))).hex()

    def inputs(self, **overrides) -> dict[str, str]:
        base = dict(
            root_task_commit=self.root_commit,
            parent_agent_commit=PARENT_AGENT,
            subtask_commit=SUBTASK_A,
            assignment_commit=ASSIGNMENT_A,
            terminal_exec_agent_commit=CHILD_AGENT_A,
        )
        base.update(overrides)
        return rauth_inputs(**base)

    def child_inputs(self, label: str, **overrides) -> dict[str, str]:
        base = {"subtask_commit": SUBTASK_A, "assignment_commit": ASSIGNMENT_A,
                "terminal_exec_agent_commit": CHILD_AGENT_A}
        if label != "child_a":
            base = {"subtask_commit": SUBTASK_B, "assignment_commit": ASSIGNMENT_B,
                    "terminal_exec_agent_commit": CHILD_AGENT_B}
        base.update(overrides)
        return self.inputs(**base)

    def bundles(self, a_inputs=None, b_inputs=None):
        return (
            child_bundle("child_a", a_inputs or self.child_inputs("child_a")),
            child_bundle("child_b", b_inputs or self.child_inputs("child_b")),
        )

    def run_composition(self, wire=None, signature=None, a_inputs=None, b_inputs=None,
                        delegations=None):
        bundle_a, bundle_b = self.bundles(a_inputs, b_inputs)
        wire = (
            self.manifest_wire(bundles=(bundle_a, bundle_b)) if wire is None else wire
        )
        if signature is None:
            try:
                signature = self.sign(wire)
            except Exception:
                # Malformed wire: sign the pristine template so the malformed
                # object is rejected by the verifier, not by the test helper.
                signature = self.sign(self.manifest_wire())
        return self.verifier.verify(
            manifest=wire,
            manifest_signature=signature,
            child_a=bundle_a,
            child_b=bundle_b,
            delegations=delegations,
        )


# --- 1. manifest encoding fixed vectors ------------------------------------


ROOT_COMMIT_VECTOR = "0" * 64


def _vector_manifest() -> dict:
    return {
        "schema_version": 1,
        "manifest_id": "7d3f1a92-6b4c-4d2e-8f10-3a5b7c9e1d42",
        "signer_key_id": SIGNER_KEY_ID,
        "manifest_nonce": NONCE,
        "not_before": NOT_BEFORE,
        "expires_at": EXPIRES_AT,
        "root_task_commit": ROOT_COMMIT_VECTOR,
        "web_root_task_ref": ROOT_REF,
        "parent_agent_commit": PARENT_AGENT,
        "participant_count": 2,
        "execution_binding": {
            "collaboration_operation_id": OPERATION_ID,
            "child_operation_ids": [CHILD_OP_A, CHILD_OP_B],
            "child_request_fingerprints": [FINGERPRINT_A, FINGERPRINT_B],
        },
        "participants": [
            {
                "child_agent_commit": CHILD_AGENT_A,
                "subtask_commit": SUBTASK_A,
                "assignment_commit": ASSIGNMENT_A,
                "authorization_reference": DELEGATION_A,
            },
            {
                "child_agent_commit": CHILD_AGENT_B,
                "subtask_commit": SUBTASK_B,
                "assignment_commit": ASSIGNMENT_B,
                "authorization_reference": DELEGATION_B,
            },
        ],
    }


EXPECTED_MANIFEST_SIGNED_HEX = "50365f435f325f325f434f4c4c41424f524154494f4e5f4d414e49464553545f563100010000002437643366316139322d366234632d346432652d386631302d3361356237633965316434320000001670362d632d322d322d636f6c6c61622d7369676e65720000004030313233343536373839616263646566303132333435363738396162636465663031323334353637383961626364656630313233343536373839616263646566000000006b49cfa8000000006b49d45800000000000000000000000000000000000000000000000000000000000000000000002433663262396331342d376435312d346130652d396236322d316338646535663430613731aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa020000002439633166356232652d306634612d346338652d396233312d3264366137653866346131300000002431613262336334642d356536662d346137622d386339642d3065316632613362346335640000002432623363346435652d366637612d346238632d396430652d31663261336234633564366511111111111111111111111111111111111111111111111111111111111111112222222222222222222222222222222222222222222222222222222222222222bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb313131313131313131313131313131313131313131313131313131313131313141414141414141414141414141414141414141414141414141414141414141410000000564656c2d61cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc323232323232323232323232323232323232323232323232323232323232323242424242424242424242424242424242424242424242424242424242424242420000000564656c2d62"
EXPECTED_MANIFEST_DIGEST = "d2c93f8686ef1302cf3da6ecd235a0abdbf1f8c1f5b550114ae32ceea657e625"
EXPECTED_MANIFEST_SIGNATURE = "689c965eb012eda0def7ce92f6336a10ea12f97e8860403a2dead104c59372fd1128a08dd259e14271eb00f1645c3dae05edf4cef5e4e2b1194ec1e9e2ade507"


class ManifestVectorTests(unittest.TestCase):
    def test_signed_bytes_and_digest_match_fixed_vector(self) -> None:
        manifest = parse_manifest(_vector_manifest())
        self.assertEqual(
            manifest_signed_bytes(manifest).hex(), EXPECTED_MANIFEST_SIGNED_HEX
        )
        self.assertEqual(manifest_digest(manifest), EXPECTED_MANIFEST_DIGEST)

    def test_signature_matches_fixed_vector(self) -> None:
        manifest = parse_manifest(_vector_manifest())
        signature = signer_key().sign(manifest_signed_bytes(manifest))
        self.assertEqual(signature.hex(), EXPECTED_MANIFEST_SIGNATURE)
        signer_key().public_key().verify(signature, manifest_signed_bytes(manifest))

    def test_participant_order_is_committed(self) -> None:
        forward = parse_manifest(_vector_manifest())
        swapped = _vector_manifest()
        swapped["participants"] = list(reversed(swapped["participants"]))
        self.assertNotEqual(
            manifest_signed_bytes(forward), manifest_signed_bytes(parse_manifest(swapped))
        )

    def test_every_field_affects_the_digest(self) -> None:
        base = manifest_digest(parse_manifest(_vector_manifest()))
        mutations = [
            {"schema_version": 2},
            {"manifest_id": "7d3f1a92-6b4c-4d2e-8f10-3a5b7c9e1d43"},
            {"signer_key_id": "other-signer"},
            {"manifest_nonce": "ff" * 32},
            {"not_before": NOT_BEFORE + 1},
            {"expires_at": EXPIRES_AT + 1},
            {"root_task_commit": "01" * 32},
            {"web_root_task_ref": "00000000-0000-4000-8000-000000000000"},
            {"parent_agent_commit": "ab" * 32},
        ]
        for mutation in mutations:
            with self.subTest(mutation=tuple(mutation)):
                wire = _vector_manifest()
                wire.update(mutation)
                try:
                    digest = manifest_digest(parse_manifest(wire))
                except Exception:
                    continue  # schema_version 2 is rejected outright, which is fine
                self.assertNotEqual(digest, base)


# --- 2. manifest trust ------------------------------------------------------


class ManifestTrustTests(CompositionTestBase):
    def test_valid_manifest_and_proofs_accept(self) -> None:
        result = self.run_composition()
        self.assertEqual(result.outcome, ACCEPT, result.reason_codes)
        self.assertEqual(result.root_task_commit, self.root_commit)
        self.assertTrue(all(check.passed for check in result.checks))
        self.assertEqual(len(self.runner.calls), 2)

    def test_unpinned_signer_is_rejected(self) -> None:
        wire = self.manifest_wire(signer_key_id="rogue-signer")
        result = self.run_composition(wire=wire, signature=self.sign(wire))
        self.assertEqual(result.outcome, REJECT)
        self.assertEqual(result.reason_codes, (REJECT_SIGNER_NOT_PINNED,))
        self.assertEqual(self.runner.calls, [])

    def test_tampered_signature_is_rejected(self) -> None:
        wire = self.manifest_wire()
        signature = self.sign(wire)
        flipped = bytearray.fromhex(signature)
        flipped[0] ^= 0xFF
        result = self.run_composition(wire=wire, signature=flipped.hex())
        self.assertEqual(result.reason_codes, (REJECT_MANIFEST_SIGNATURE,))

    def test_tampered_manifest_field_is_rejected(self) -> None:
        wire = self.manifest_wire()
        signature = self.sign(wire)
        wire["parent_agent_commit"] = "ab" * 32
        result = self.run_composition(wire=wire, signature=signature)
        self.assertEqual(result.reason_codes, (REJECT_MANIFEST_SIGNATURE,))

    def test_request_supplied_public_key_is_not_a_trust_root(self) -> None:
        wire = self.manifest_wire(signer_key_id="rogue-signer")
        from cryptography.hazmat.primitives import serialization

        wire["signer_public_key"] = signer_key().public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        ).hex()
        result = self.run_composition(
            wire=wire, signature=self.sign(self.manifest_wire())
        )
        self.assertEqual(result.reason_codes, (REJECT_MANIFEST_MALFORMED,))

    def test_participant_count_must_be_two(self) -> None:
        wire = self.manifest_wire(participant_count=3)
        result = self.run_composition(wire=wire)
        self.assertEqual(result.outcome, REJECT)
        self.assertIn(result.reason_codes[0], (REJECT_MANIFEST_MALFORMED, REJECT_PARTICIPANT_COUNT))

    def test_three_participants_are_rejected(self) -> None:
        wire = self.manifest_wire()
        third = dict(wire["participants"][1])
        third["child_agent_commit"] = "dd" * 32
        wire["participant_count"] = 3
        wire["participants"] = list(wire["participants"]) + [third]
        result = self.run_composition(wire=wire)
        self.assertEqual(result.outcome, REJECT)
        self.assertIn(
            result.reason_codes[0], (REJECT_MANIFEST_MALFORMED, REJECT_PARTICIPANT_COUNT)
        )

    def test_unknown_manifest_field_is_rejected(self) -> None:
        wire = self.manifest_wire()
        wire["extra_claim"] = "trust me"
        result = self.run_composition(wire=wire)
        self.assertEqual(result.reason_codes, (REJECT_MANIFEST_MALFORMED,))

    def test_expired_manifest_is_rejected(self) -> None:
        wire = self.manifest_wire(not_before=NOW - 7200, expires_at=NOW - 3600)
        result = self.run_composition(wire=wire)
        self.assertEqual(result.reason_codes, (REJECT_MANIFEST_EXPIRED,))

    def test_duplicate_child_identities_are_rejected(self) -> None:
        wire = self.manifest_wire()
        wire["participants"][1]["child_agent_commit"] = CHILD_AGENT_A
        result = self.run_composition(wire=wire)
        self.assertEqual(result.reason_codes, (REJECT_IDENTITY_COLLISION,))

    def test_parent_equals_child_is_rejected(self) -> None:
        wire = self.manifest_wire(parent_agent_commit=CHILD_AGENT_A)
        result = self.run_composition(wire=wire)
        self.assertEqual(result.reason_codes, (REJECT_IDENTITY_COLLISION,))

    def test_duplicate_subtask_is_rejected(self) -> None:
        wire = self.manifest_wire()
        wire["participants"][1]["subtask_commit"] = SUBTASK_A
        result = self.run_composition(wire=wire)
        self.assertEqual(result.reason_codes, (REJECT_SUBTASK_NOT_UNIQUE,))

    def test_duplicate_child_operation_ids_are_rejected(self) -> None:
        wire = self.manifest_wire()
        wire["execution_binding"]["child_operation_ids"] = [CHILD_OP_A, CHILD_OP_A]
        result = self.run_composition(wire=wire)
        self.assertEqual(result.reason_codes, (REJECT_EXECUTION_BINDING,))

    def test_collaboration_operation_cannot_reuse_a_child_operation(self) -> None:
        wire = self.manifest_wire()
        wire["execution_binding"]["collaboration_operation_id"] = CHILD_OP_A
        result = self.run_composition(wire=wire)
        self.assertEqual(result.reason_codes, (REJECT_EXECUTION_BINDING,))


# --- 3. three-proof outcomes ------------------------------------------------


class ThreeProofTests(CompositionTestBase):
    def test_child_b_proof_failure_rejects_whole_collaboration(self) -> None:
        self.runner = TransferRunner({CHILD_OP_B: "PROOF_INVALID"})
        self.verifier = self.make_verifier(proof_runner=self.runner)
        result = self.run_composition()
        self.assertEqual(result.outcome, REJECT)
        self.assertEqual(result.reason_codes, (REJECT_PROOF_REJECTED,))

    def test_child_a_root_untrusted_rejects_whole_collaboration(self) -> None:
        self.runner = TransferRunner({CHILD_OP_A: "ROOT_UNTRUSTED"})
        self.verifier = self.make_verifier(proof_runner=self.runner)
        result = self.run_composition()
        self.assertEqual(result.reason_codes, (REJECT_PROOF_REJECTED,))

    def test_each_child_is_verified_exactly_once(self) -> None:
        self.run_composition()
        operation_ids = [
            json.loads(request.decode("utf-8"))["authorization_request_id"]
            for request, _ in self.runner.calls
        ]
        self.assertEqual(operation_ids, [CHILD_OP_A, CHILD_OP_B])

    def test_runner_failure_is_fail_closed(self) -> None:
        self.runner = TransferRunner({CHILD_OP_A: "RAISE"})
        self.verifier = self.make_verifier(proof_runner=self.runner)
        result = self.run_composition()
        self.assertEqual(result.reason_codes, (REJECT_PROOF_RUNTIME,))

    def test_six_proofs_alone_is_not_enough(self) -> None:
        # Both children VALID but bound to the same subtask -> REJECT.
        result = self.run_composition(
            b_inputs=self.child_inputs("child_b", subtask_commit=SUBTASK_A)
        )
        self.assertEqual(result.outcome, REJECT)
        self.assertEqual(result.reason_codes, (REJECT_SUBTASK_BINDING,))


# --- 4. cross-group bindings -----------------------------------------------


class CrossGroupTests(CompositionTestBase):
    def test_root_task_mismatch_between_children_is_rejected(self) -> None:
        result = self.run_composition(
            b_inputs=self.child_inputs("child_b", root_task_commit="01" * 32)
        )
        self.assertEqual(result.reason_codes, (REJECT_ROOT_TASK,))

    def test_root_task_mismatch_against_manifest_is_rejected(self) -> None:
        wire = self.manifest_wire(root_task_commit="02" * 32)
        result = self.run_composition(wire=wire)
        self.assertEqual(result.reason_codes, (REJECT_ROOT_TASK,))

    def test_parent_agent_mismatch_between_children_is_rejected(self) -> None:
        result = self.run_composition(
            b_inputs=self.child_inputs("child_b", parent_agent_commit="ab" * 32)
        )
        self.assertEqual(result.reason_codes, (REJECT_PARENT_AGENT,))

    def test_parent_agent_mismatch_against_manifest_is_rejected(self) -> None:
        result = self.run_composition(
            a_inputs=self.child_inputs("child_a", parent_agent_commit="ac" * 32)
        )
        self.assertEqual(result.reason_codes, (REJECT_PARENT_AGENT,))

    def test_child_agent_binding_mismatch_is_rejected(self) -> None:
        result = self.run_composition(
            a_inputs=self.child_inputs("child_a", terminal_exec_agent_commit=CHILD_AGENT_B)
        )
        self.assertEqual(result.reason_codes, (REJECT_CHILD_AGENT_BINDING,))

    def test_subtask_binding_mismatch_is_rejected(self) -> None:
        result = self.run_composition(
            a_inputs=self.child_inputs("child_a", subtask_commit=SUBTASK_B)
        )
        self.assertEqual(result.reason_codes, (REJECT_SUBTASK_BINDING,))

    def test_assignment_binding_mismatch_is_rejected(self) -> None:
        result = self.run_composition(
            b_inputs=self.child_inputs("child_b", assignment_commit=ASSIGNMENT_A)
        )
        self.assertEqual(result.reason_codes, (REJECT_ASSIGNMENT_BINDING,))

    def test_swapped_participants_are_rejected(self) -> None:
        wire = self.manifest_wire()
        wire["participants"] = list(reversed(wire["participants"]))
        result = self.run_composition(wire=wire)
        self.assertEqual(result.outcome, REJECT)
        self.assertEqual(result.reason_codes, (REJECT_CHILD_AGENT_BINDING,))

    def test_duplicate_child_proofs_are_rejected(self) -> None:
        result = self.run_composition(b_inputs=self.child_inputs("child_a"))
        self.assertEqual(result.outcome, REJECT)
        self.assertIn(
            result.reason_codes[0],
            (REJECT_CHILD_AGENT_BINDING, REJECT_SUBTASK_BINDING, REJECT_IDENTITY_COLLISION),
        )

    def test_child_equals_parent_identity_is_rejected(self) -> None:
        inputs = rauth_inputs(
            root_task_commit=self.root_commit,
            parent_agent_commit=CHILD_AGENT_A,
            subtask_commit=SUBTASK_A,
            assignment_commit=ASSIGNMENT_A,
            terminal_exec_agent_commit=CHILD_AGENT_A,
        )
        result = self.run_composition(a_inputs=inputs)
        self.assertEqual(result.outcome, REJECT)


# --- 5. trusted root task binding ------------------------------------------


class AuthorityBindingTests(CompositionTestBase):
    def test_revoked_mapping_is_rejected(self) -> None:
        self.authority.revoke(ROOT_REF, reason="superseded")
        result = self.run_composition()
        self.assertEqual(result.outcome, REJECT)
        self.assertEqual(result.reason_codes, (REJECT_AUTHORITY,))

    def test_unknown_root_task_ref_is_rejected(self) -> None:
        wire = self.manifest_wire(web_root_task_ref="00000000-0000-4000-8000-000000000000")
        result = self.run_composition(wire=wire)
        self.assertEqual(result.outcome, REJECT)
        self.assertEqual(result.reason_codes, (REJECT_AUTHORITY,))

    def test_manifest_commitment_not_in_authority_is_rejected(self) -> None:
        wire = self.manifest_wire(root_task_commit="03" * 32)
        result = self.run_composition(wire=wire)
        self.assertEqual(result.outcome, REJECT)
        self.assertIn(result.reason_codes[0], (REJECT_ROOT_TASK, REJECT_AUTHORITY))

    def test_both_children_are_reverified_independently(self) -> None:
        from online_budget import collaboration_composition as module

        calls: list[tuple[str, str]] = []
        original = RootTaskMappingAuthority.verify_proof_pi2

        def spy(self, ref, pi2):
            calls.append((ref, pi2))
            return original(self, ref, pi2)

        RootTaskMappingAuthority.verify_proof_pi2 = spy
        try:
            result = self.run_composition()
        finally:
            RootTaskMappingAuthority.verify_proof_pi2 = original
        self.assertEqual(result.outcome, ACCEPT)
        self.assertEqual([ref for ref, _ in calls], [ROOT_REF, ROOT_REF])
        self.assertEqual(len(calls), 2)
        self.assertIsNotNone(module)

    def test_plain_view_is_not_a_trust_argument(self) -> None:
        forged = RootTaskMappingView(
            root_task_ref=ROOT_REF,
            web_root_task_commitment="00" * 32,
            root_task_commit=self.root_commit,
            issuer_key_id="p6-c-2-1-issuer",
            state_version=0,
            epoch=1,
        )
        with self.assertRaises(TypeError):
            self.verifier.verify(
                manifest=self.manifest_wire(),
                manifest_signature=self.sign(self.manifest_wire()),
                child_a=child_bundle("child_a", self.child_inputs("child_a")),
                child_b=child_bundle("child_b", self.child_inputs("child_b")),
                mapping=forged,
            )
        # A forged view cannot change a rejected decision either.
        self.authority.revoke(ROOT_REF, reason="superseded")
        result = self.run_composition()
        self.assertEqual(result.reason_codes, (REJECT_AUTHORITY,))


class ExecutionBindingTests(CompositionTestBase):
    """R1: the signed execution_binding must describe the verified requests."""

    def _bundle_with(self, label: str, **request_overrides) -> ChildProofBundle:
        base = child_bundle(label, self.child_inputs(label))
        request = dict(base.request)
        request.update(request_overrides)
        return ChildProofBundle(request_id=base.request_id, request=request)

    def test_fingerprint_commits_to_canonical_request_bytes(self) -> None:
        import hashlib

        bundle = child_bundle("child_a", self.child_inputs("child_a"))
        expected = hashlib.sha256(
            b"P6_C_2_2_CHILD_REQUEST_FINGERPRINT_V1"
            + b"\x00"
            + canonical_child_request_bytes(bundle.request)
        ).hexdigest()
        self.assertEqual(child_request_fingerprint(bundle.request), expected)
        self.assertEqual(child_request_operation_id(bundle.request), CHILD_OP_A)

    def test_fingerprint_changes_with_any_request_byte(self) -> None:
        base = child_request_fingerprint(
            child_bundle("child_a", self.child_inputs("child_a")).request
        )
        for override in (
            {"r_auth_proof": "AQ=="},
            {"o2_proof": "AQ=="},
            {"b318_proof": "AQ=="},
            {"vk_set_id": "other"},
        ):
            with self.subTest(override=tuple(override)):
                mutated = self._bundle_with("child_a", **override)
                self.assertNotEqual(child_request_fingerprint(mutated.request), base)

    def test_fingerprint_is_lowercase_hex_256(self) -> None:
        bundle = child_bundle("child_a", self.child_inputs("child_a"))
        value = child_request_fingerprint(bundle.request)
        self.assertRegex(value, r"^[0-9a-f]{64}$")

    def test_operation_id_mismatch_is_rejected(self) -> None:
        wire = self.manifest_wire()
        wire["execution_binding"]["child_operation_ids"] = [
            "11111111-1111-4111-8111-111111111111",
            CHILD_OP_B,
        ]
        result = self.run_composition(wire=wire)
        self.assertEqual(result.outcome, REJECT)
        self.assertEqual(result.reason_codes, (REJECT_CHILD_OPERATION_ID,))

    def test_fingerprint_mismatch_is_rejected(self) -> None:
        wire = self.manifest_wire()
        wire["execution_binding"]["child_request_fingerprints"] = [
            "00" * 32,
            wire["execution_binding"]["child_request_fingerprints"][1],
        ]
        result = self.run_composition(wire=wire)
        self.assertEqual(result.outcome, REJECT)
        self.assertEqual(result.reason_codes, (REJECT_CHILD_FINGERPRINT,))

    def test_manifest_does_not_describe_the_submitted_request(self) -> None:
        # Manifest bound to the pristine child A request, but the verified
        # request has different proof bytes.
        wire = self.manifest_wire()
        mutated = self._bundle_with("child_a", r_auth_proof="AQ==")
        signature = self.sign(wire)
        result = self.verifier.verify(
            manifest=wire,
            manifest_signature=signature,
            child_a=mutated,
            child_b=child_bundle("child_b", self.child_inputs("child_b")),
        )
        self.assertEqual(result.outcome, REJECT)
        self.assertEqual(result.reason_codes, (REJECT_CHILD_FINGERPRINT,))

    def test_swapped_child_requests_are_rejected(self) -> None:
        wire = self.manifest_wire()
        signature = self.sign(wire)
        result = self.verifier.verify(
            manifest=wire,
            manifest_signature=signature,
            child_a=child_bundle("child_b", self.child_inputs("child_b")),
            child_b=child_bundle("child_a", self.child_inputs("child_a")),
        )
        self.assertEqual(result.outcome, REJECT)
        self.assertEqual(result.reason_codes, (REJECT_CHILD_OPERATION_ID,))

    def test_collaboration_operation_id_is_covered_by_the_signature(self) -> None:
        wire = self.manifest_wire()
        signature = self.sign(wire)
        wire["execution_binding"] = dict(wire["execution_binding"])
        wire["execution_binding"]["collaboration_operation_id"] = (
            "33333333-3333-4333-8333-333333333333"
        )
        result = self.run_composition(wire=wire, signature=signature)
        self.assertEqual(result.reason_codes, (REJECT_MANIFEST_SIGNATURE,))


class DelegationBoundaryTests(CompositionTestBase):
    """R1: C8 delegation authenticity is a declared, gated boundary."""

    def _contexts(self, **overrides) -> list[ParentDelegationContext]:
        base = [
            ParentDelegationContext(
                authorization_reference=DELEGATION_A,
                parent_agent_commit=PARENT_AGENT,
                child_agent_commit=CHILD_AGENT_A,
            ),
            ParentDelegationContext(
                authorization_reference=DELEGATION_B,
                parent_agent_commit=PARENT_AGENT,
                child_agent_commit=CHILD_AGENT_B,
            ),
        ]
        base[0] = ParentDelegationContext(
            **{**base[0].__dict__, **overrides}
        )
        return base

    def test_accept_without_delegations_does_not_check_binding(self) -> None:
        result = self.run_composition()
        self.assertEqual(result.outcome, ACCEPT)
        self.assertFalse(result.authorization_reference_binding_checked)
        with self.assertRaises(CompositionNotDispatchEligible):
            result.require_dispatch_eligible()

    def test_matching_delegations_bind_but_still_cannot_dispatch(self) -> None:
        result = self.run_composition(delegations=self._contexts())
        self.assertEqual(result.outcome, ACCEPT)
        self.assertTrue(result.authorization_reference_binding_checked)
        # C8 is not integrated: a field binding must never authorise dispatch.
        with self.assertRaises(CompositionNotDispatchEligible) as raised:
            result.require_dispatch_eligible()
        self.assertIn("C8", str(raised.exception))

    def test_self_constructed_context_cannot_grant_dispatch(self) -> None:
        # Anyone can build these two objects without ever calling
        # verify_parent_delegation_runtime; the gate must still refuse.
        forged = [
            ParentDelegationContext(DELEGATION_A, PARENT_AGENT, CHILD_AGENT_A),
            ParentDelegationContext(DELEGATION_B, PARENT_AGENT, CHILD_AGENT_B),
        ]
        result = self.run_composition(delegations=forged)
        self.assertEqual(result.outcome, ACCEPT)
        self.assertTrue(result.authorization_reference_binding_checked)
        with self.assertRaises(CompositionNotDispatchEligible):
            result.require_dispatch_eligible()

    def test_c8_integration_flag_is_gone(self) -> None:
        from online_budget import collaboration_composition as module

        self.assertFalse(hasattr(module, "C8_DELEGATION_AUTHENTICITY_INTEGRATED"))
        self.assertFalse([name for name in module.__all__ if "C8" in name.upper()])
        self.assertFalse(
            [
                name
                for name in dir(module)
                if isinstance(getattr(module, name), bool) and "c8" in name.lower()
            ]
        )

    def test_dispatch_gate_cannot_be_opened_by_runtime_assignment(self) -> None:
        from online_budget import collaboration_composition as module

        result = self.run_composition(delegations=self._contexts())
        self.assertEqual(result.outcome, ACCEPT)
        # A caller can invent names, but the gate does not read any of them.
        for name in (
            "C8_DELEGATION_AUTHENTICITY_INTEGRATED",
            "C8_INTEGRATED",
            "c8_integrated",
            "DISPATCH_ENABLED",
        ):
            with self.subTest(name=name):
                setattr(module, name, True)
                try:
                    with self.assertRaises(CompositionNotDispatchEligible):
                        result.require_dispatch_eligible()
                finally:
                    delattr(module, name)

    def test_gate_refuses_even_when_every_field_check_passes(self) -> None:
        result = self.run_composition(delegations=self._contexts())
        self.assertEqual(result.outcome, ACCEPT)
        self.assertTrue(result.accepted)
        self.assertTrue(result.authorization_reference_binding_checked)
        self.assertEqual(result.failed_checks(), ())
        with self.assertRaises(CompositionNotDispatchEligible):
            result.require_dispatch_eligible()

    def test_result_exposes_no_verified_authenticity_field(self) -> None:
        result = self.run_composition(delegations=self._contexts())
        self.assertFalse(hasattr(result, "authorization_reference_verified"))
        self.assertTrue(result.authorization_reference_binding_checked)

    def test_delegation_count_must_be_two(self) -> None:
        for contexts in ([], self._contexts()[:1], self._contexts() * 2):
            with self.subTest(count=len(contexts)):
                result = self.run_composition(delegations=contexts)
                self.assertEqual(result.reason_codes, (REJECT_DELEGATION,))

    def test_authorization_reference_mismatch_is_rejected(self) -> None:
        contexts = self._contexts()
        contexts[0] = ParentDelegationContext(
            authorization_reference="other-delegation",
            parent_agent_commit=PARENT_AGENT,
            child_agent_commit=CHILD_AGENT_A,
        )
        result = self.run_composition(delegations=contexts)
        self.assertEqual(result.reason_codes, (REJECT_DELEGATION,))

    def test_delegated_child_mismatch_is_rejected(self) -> None:
        contexts = self._contexts()
        contexts[1] = ParentDelegationContext(
            authorization_reference=DELEGATION_B,
            parent_agent_commit=PARENT_AGENT,
            child_agent_commit=CHILD_AGENT_A,
        )
        result = self.run_composition(delegations=contexts)
        self.assertEqual(result.reason_codes, (REJECT_DELEGATION,))

    def test_delegating_parent_mismatch_is_rejected(self) -> None:
        contexts = self._contexts()
        contexts[0] = ParentDelegationContext(
            authorization_reference=DELEGATION_A,
            parent_agent_commit="ff" * 32,
            child_agent_commit=CHILD_AGENT_A,
        )
        result = self.run_composition(delegations=contexts)
        self.assertEqual(result.reason_codes, (REJECT_DELEGATION,))

    def test_accept_without_delegations_still_rejects_bad_bindings(self) -> None:
        result = self.run_composition(
            b_inputs=self.child_inputs("child_b", parent_agent_commit="ab" * 32)
        )
        self.assertEqual(result.reason_codes, (REJECT_PARENT_AGENT,))
        with self.assertRaises(CompositionNotDispatchEligible):
            result.require_dispatch_eligible()


class RequestSnapshotTests(CompositionTestBase):
    """R2: the CLI must verify exactly the bytes the fingerprint commits to."""

    class CapturingRunner:
        def __init__(self, mutate: dict | None = None) -> None:
            self.payloads: list[tuple[int, object]] = []
            self.mutate = mutate

        def verify(self, payload, request_id):
            self.payloads.append((id(payload), payload))
            if self.mutate is not None:
                self.mutate()
            return SimpleNamespace(
                outcome="VALID",
                request_id=request_id,
                authorization_request_id="00000000-0000-4000-8000-000000000000",
            )

    def test_cli_receives_the_fingerprinted_bytes(self) -> None:
        import hashlib

        bundle_a, bundle_b = self.bundles()
        expected = child_request_fingerprint(bundle_a.request)
        runner = self.CapturingRunner()
        self.verifier = self.make_verifier(proof_runner=runner)
        result = self.run_composition()
        self.assertEqual(result.outcome, ACCEPT, result.reason_codes)

        payloads = [payload for _, payload in runner.payloads]
        self.assertTrue(all(isinstance(payload, (bytes, bytearray)) for payload in payloads))
        recomputed = hashlib.sha256(
            b"P6_C_2_2_CHILD_REQUEST_FINGERPRINT_V1" + b"\x00" + bytes(payloads[0])
        ).hexdigest()
        self.assertEqual(recomputed, expected)

    def test_payload_is_a_snapshot_not_the_caller_mapping(self) -> None:
        bundle_a, bundle_b = self.bundles()
        pristine = canonical_child_request_bytes(bundle_a.request)

        def mutate() -> None:
            bundle_a.request["r_auth_proof"] = "TAMPERED"

        runner = self.CapturingRunner(mutate=mutate)
        self.verifier = self.make_verifier(proof_runner=runner)
        result = self.verifier.verify(
            manifest=self.manifest_wire(bundles=(bundle_a, bundle_b)),
            manifest_signature=self.sign(self.manifest_wire(bundles=(bundle_a, bundle_b))),
            child_a=bundle_a,
            child_b=bundle_b,
        )
        # The mutation happens while the CLI call is in flight; the decision must
        # still be based on the bytes captured before the call.
        self.assertEqual(result.outcome, ACCEPT, result.reason_codes)
        self.assertEqual(bytes(runner.payloads[0][1]), pristine)
        self.assertNotIn(b"TAMPERED", bytes(runner.payloads[0][1]))

    def test_public_inputs_are_read_from_the_snapshot(self) -> None:
        bundle_a, bundle_b = self.bundles()

        def mutate() -> None:
            bundle_a.request["r_auth_public_inputs"] = {
                **bundle_a.request["r_auth_public_inputs"],
                "root_task_commit": "ff" * 32,
            }

        runner = self.CapturingRunner(mutate=mutate)
        self.verifier = self.make_verifier(proof_runner=runner)
        result = self.verifier.verify(
            manifest=self.manifest_wire(bundles=(bundle_a, bundle_b)),
            manifest_signature=self.sign(self.manifest_wire(bundles=(bundle_a, bundle_b))),
            child_a=bundle_a,
            child_b=bundle_b,
        )
        # Had the verifier re-read the mapping, the mutated root task would have
        # made this a ROOT_TASK_MISMATCH.
        self.assertEqual(result.outcome, ACCEPT, result.reason_codes)
        self.assertEqual(
            result.child_public_inputs[0]["root_task_commit"], self.root_commit
        )


class RealSixProofTests(unittest.TestCase):
    """Real Groth16 six-proof acceptance through the real Rust CLI.

    Enabled by environment configuration; skipped with an explicit reason when
    the fixture is absent so a missing fixture can never be mistaken for a pass.
    """

    REQUIRED_ENV = (
        "P6_C_2_2_BUNDLE_A",
        "P6_C_2_2_BUNDLE_B",
        "WEB_PROOF_CLI_EXECUTABLE",
        "WEB_PROOF_CLI_CONFIG_DIR_A",
        "WEB_PROOF_CLI_CONFIG_DIR_B",
        "WEB_PROOF_CLI_STATE_DIR_A",
        "WEB_PROOF_CLI_STATE_DIR_B",
        "WEB_PROOF_CLI_SIGNER_PUBKEY_HEX",
    )

    def setUp(self) -> None:
        import json
        import os
        import shutil

        missing = [name for name in self.REQUIRED_ENV if not os.environ.get(name)]
        if missing:
            self.skipTest(f"BLOCKED: real six-proof fixture unavailable: {missing}")

        from web.proof_cli import ProofCliConfig, ProofCliRunner

        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        scratch = Path(self._tmp.name)

        def runner_for(label: str) -> ProofCliRunner:
            # Each child has its own pinned configuration and its own anchor
            # state; the state directory is refreshed per test so that the
            # anchor store's one-shot semantics cannot mask a regression.
            state_dir = scratch / f"state_{label}"
            shutil.copytree(os.environ[f"WEB_PROOF_CLI_STATE_DIR_{label.upper()}"], state_dir)
            return ProofCliRunner(
                ProofCliConfig(
                    executable=Path(os.environ["WEB_PROOF_CLI_EXECUTABLE"]),
                    config_dir=Path(
                        os.environ[f"WEB_PROOF_CLI_CONFIG_DIR_{label.upper()}"]
                    ),
                    state_dir=state_dir,
                    signer_public_key_hex=os.environ["WEB_PROOF_CLI_SIGNER_PUBKEY_HEX"],
                )
            )

        self.runner_a = runner_for("a")
        self.runner_b = runner_for("b")

        self.request_a = json.loads(Path(os.environ["P6_C_2_2_BUNDLE_A"]).read_text("utf-8"))
        self.request_b = json.loads(Path(os.environ["P6_C_2_2_BUNDLE_B"]).read_text("utf-8"))
        # The envelope id is not covered by any proof input, so two distinct
        # child sub-operation ids are assigned here; the real CLI is then
        # re-run on these exact bytes to prove the proofs still verify.
        self.request_a["authorization_request_id"] = CHILD_OP_A
        self.request_b["authorization_request_id"] = CHILD_OP_B
        self.pi_a = self.request_a["r_auth_public_inputs"]
        self.pi_b = self.request_b["r_auth_public_inputs"]

        issuer_seed = bytes.fromhex("5a" * 32)
        self.authority = RootTaskMappingAuthority(
            scratch / "mapping.sqlite3",
            issuer_key_id="p6-c-2-1-issuer",
            signing_key=Ed25519PrivateKey.from_private_bytes(issuer_seed),
            trusted_issuer_keys={
                "p6-c-2-1-issuer": Ed25519PrivateKey.from_private_bytes(
                    issuer_seed
                ).public_key()
            },
        )
        description = RootTaskDescription(
            root_task_ref=ROOT_REF,
            op="Collaborate",
            target="ledger://acme/settlement",
            resource="acct-0001",
            role=None,
            requested_cost=100,
            arguments_digest="0f" * 32,
            created_at="2026-12-11T00:00:00Z",
        )
        self.authority.issue(description, provenance="web:create_task")
        self.expected_root_commit = root_task_commit_from_commitment(
            web_root_task_commitment(description)
        )
        self.signers = PinnedCollaborationSigners(
            [PinnedCollaborationSigner(SIGNER_KEY_ID, signer_key().public_key())]
        )
        self.verifier = CollaborationCompositionVerifier(
            signers=self.signers,
            authority=self.authority,
            proof_runner={"child_a": self.runner_a, "child_b": self.runner_b},
            clock=lambda: NOW,
        )

    def _manifest(self, **overrides) -> dict:
        wire = {
            "schema_version": 1,
            "manifest_id": "7d3f1a92-6b4c-4d2e-8f10-3a5b7c9e1d42",
            "signer_key_id": SIGNER_KEY_ID,
            "manifest_nonce": NONCE,
            "not_before": NOT_BEFORE,
            "expires_at": EXPIRES_AT,
            "root_task_commit": self.pi_a["root_task_commit"],
            "web_root_task_ref": ROOT_REF,
            "parent_agent_commit": self.pi_a["parent_agent_commit"],
            "participant_count": 2,
            "execution_binding": {
                "collaboration_operation_id": OPERATION_ID,
                "child_operation_ids": [
                    child_request_operation_id(self.request_a),
                    child_request_operation_id(self.request_b),
                ],
                "child_request_fingerprints": [
                    child_request_fingerprint(self.request_a),
                    child_request_fingerprint(self.request_b),
                ],
            },
            "participants": [
                {
                    "child_agent_commit": self.pi_a["terminal_exec_agent_commit"],
                    "subtask_commit": self.pi_a["subtask_commit"],
                    "assignment_commit": self.pi_a["assignment_commit"],
                    "authorization_reference": DELEGATION_A,
                },
                {
                    "child_agent_commit": self.pi_b["terminal_exec_agent_commit"],
                    "subtask_commit": self.pi_b["subtask_commit"],
                    "assignment_commit": self.pi_b["assignment_commit"],
                    "authorization_reference": DELEGATION_B,
                },
            ],
        }
        wire.update(overrides)
        return wire

    def _verify(self, wire):
        signature = signer_key().sign(manifest_signed_bytes(parse_manifest(wire))).hex()
        return self.verifier.verify(
            manifest=wire,
            manifest_signature=signature,
            child_a=ChildProofBundle("00000000-0000-4000-8000-00000000000a", self.request_a),
            child_b=ChildProofBundle("00000000-0000-4000-8000-00000000000b", self.request_b),
        )

    def test_fixture_root_task_matches_the_authority_derivation(self) -> None:
        self.assertEqual(self.pi_a["root_task_commit"], self.expected_root_commit)
        self.assertEqual(self.pi_b["root_task_commit"], self.expected_root_commit)

    def test_six_real_proofs_accept(self) -> None:
        result = self._verify(self._manifest())
        self.assertEqual(result.outcome, ACCEPT, result.reason_codes)
        self.assertEqual(
            [check.name for check in result.checks],
            [
                "manifest",
                "child_a_three_proof",
                "child_b_three_proof",
                "child_operation_ids_bound",
                "child_request_fingerprints_bound",
                "root_task_equal",
                "parent_agent_equal",
                "child_a_bindings",
                "child_b_bindings",
                "cross_group_identity",
                "child_a_authority",
                "child_b_authority",
            ],
        )

    def test_real_root_task_rebinding_is_rejected(self) -> None:
        result = self._verify(self._manifest(root_task_commit="02" * 32))
        self.assertEqual(result.outcome, REJECT)
        self.assertEqual(result.reason_codes, (REJECT_ROOT_TASK,))

    def test_real_parent_agent_rebinding_is_rejected(self) -> None:
        result = self._verify(self._manifest(parent_agent_commit="ac" * 32))
        self.assertEqual(result.outcome, REJECT)
        self.assertEqual(result.reason_codes, (REJECT_PARENT_AGENT,))

    def test_real_child_swap_is_rejected(self) -> None:
        wire = self._manifest()
        wire["participants"] = list(reversed(wire["participants"]))
        result = self._verify(wire)
        self.assertEqual(result.outcome, REJECT)
        self.assertEqual(result.reason_codes, (REJECT_CHILD_AGENT_BINDING,))


if __name__ == "__main__":
    unittest.main()
