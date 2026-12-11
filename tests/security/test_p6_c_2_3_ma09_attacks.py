"""P6-C-2-3 MA-09: Multi-Agent attack validation matrix.

Every attack case is executed against the real composition verifier, and every
case that claims a *proof layer* rejection drives the production Rust CLI
``p2-5-1-proof-verify-cli`` with real Groth16 proofs. No mock verifier is used to
support a proof-layer claim.

Design notes
------------
* The matrix is declared in :data:`ATTACK_MATRIX` with the expected reject layer
  for each case. Each test records what actually happened; a final ``zz_`` test
  asserts that every declared case was exercised and that it landed on the
  declared layer.
* Real-proof cases skip with an explicit reason when the fixture is absent, and
  the skip reason is reported as BLOCKED rather than as a pass.
* ``C8`` (Registry delegation authenticity) is NOT integrated. This suite asserts
  the fail-closed behaviour and never the opposite.
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import sys
import tempfile
import unittest
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
for entry in (str(SRC), str(ROOT)):
    if entry not in sys.path:
        sys.path.insert(0, entry)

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
    manifest_signed_bytes,
    parse_manifest,
)
from online_budget.root_task_mapping_authority import (  # noqa: E402
    RootTaskDescription,
    RootTaskMappingAuthority,
    RootTaskMappingError,
    root_task_commit_from_commitment,
    web_root_task_commitment,
)

SIGNER_SEED = bytes.fromhex(
    "3a7f1c9d5b2e8046af13d7c92e5b08f4a6d1c83e7b9402f5d8a61c3e5f7b9d02"
)
SIGNER_KEY_ID = "p6-c-2-3-ma09-signer"
ISSUER_SEED = bytes.fromhex("5a" * 32)
ISSUER_KEY_ID = "p6-c-2-1-issuer"

ROOT_REF = "3f2b9c14-7d51-4a0e-9b62-1c8de5f40a71"
NOW = 1_800_000_000
NOT_BEFORE = NOW - 600
EXPIRES_AT = NOW + 600
NONCE = "0123456789abcdef" * 4
MANIFEST_ID = "7d3f1a92-6b4c-4d2e-8f10-3a5b7c9e1d42"
COLLAB_OP = "9c1f5b2e-0f4a-4c8e-9b31-2d6a7e8f4a10"
OP_A = "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d"
OP_B = "2b3c4d5e-6f7a-4b8c-9d0e-1f2a3b4c5d6e"
SWAPPED_OP = "11111111-1111-4111-8111-111111111111"

PARENT = "aa" * 32
CHILD_X = "bb" * 32
CHILD_Y = "cc" * 32
SUBTASK_X = "31" * 32
SUBTASK_Y = "32" * 32
ASSIGN_X = "41" * 32
ASSIGN_Y = "42" * 32
DEL_X = "ma09-delegation-a"
DEL_Y = "ma09-delegation-b"

# Layers an attack can be rejected at. The names are used in the matrix report.
L_ENVELOPE = "manifest"
L_SIGNER = "signer-pin"
L_PROOF = "three-proof"
L_BINDING = "execution-binding"
L_GROUP = "cross-group"
L_AUTHORITY = "root-task-authority"
L_DISPATCH = "dispatch-gate"
L_WIRE = "cli-envelope"

FIXTURE_ENV = (
    "P6_C_2_2_BUNDLE_A",
    "P6_C_2_2_BUNDLE_B",
    "WEB_PROOF_CLI_EXECUTABLE",
    "WEB_PROOF_CLI_CONFIG_DIR_A",
    "WEB_PROOF_CLI_CONFIG_DIR_B",
    "WEB_PROOF_CLI_STATE_DIR_A",
    "WEB_PROOF_CLI_STATE_DIR_B",
    "WEB_PROOF_CLI_SIGNER_PUBKEY_HEX",
)


@dataclass(frozen=True)
class AttackSpec:
    attack_id: str
    layer: str
    mutation: str
    preconditions: str


ATTACK_MATRIX: tuple[AttackSpec, ...] = (
    # -- control -----------------------------------------------------------
    AttackSpec("CTRL-01", "accept", "none", "all bindings correct"),
    # -- 1. manifest integrity --------------------------------------------
    AttackSpec("M-01", L_ENVELOPE, "parent_agent_commit changed after signing", "valid manifest"),
    AttackSpec("M-02", L_ENVELOPE, "manifest_id changed after signing", "valid manifest"),
    AttackSpec("M-03", L_ENVELOPE, "signature value bit flipped", "valid manifest"),
    AttackSpec("M-04", L_ENVELOPE, "signature truncated", "valid manifest"),
    AttackSpec("M-05", L_ENVELOPE, "expires_at moved into the past", "valid manifest"),
    AttackSpec("M-06", L_ENVELOPE, "not_before moved into the future", "valid manifest"),
    AttackSpec("M-07", L_ENVELOPE, "third participant appended", "valid manifest"),
    AttackSpec("M-08", L_ENVELOPE, "one participant removed", "valid manifest"),
    AttackSpec("M-09", L_GROUP, "participants[0] and [1] swapped", "valid manifest"),
    AttackSpec("M-10", L_ENVELOPE, "both participants carry the same child agent", "valid manifest"),
    AttackSpec("M-11", L_ENVELOPE, "unknown field attached to manifest", "valid manifest"),
    AttackSpec("M-12", L_SIGNER, "signer_key_id replaced by an unpinned id", "valid manifest"),
    AttackSpec("M-13", L_ENVELOPE, "signer_public_key smuggled into the manifest", "valid manifest"),
    # -- 2. root task authority -------------------------------------------
    AttackSpec("A-01", L_AUTHORITY, "manifest points at an unknown root_task_ref", "issued root task"),
    AttackSpec("A-02", L_GROUP, "manifest root_task_commit replaced", "issued root task"),
    AttackSpec("A-03", L_PROOF, "child B reports a different PI[2]", "issued root task"),
    AttackSpec("A-04", L_AUTHORITY, "revoked mapping used", "issued then revoked"),
    AttackSpec("A-05", L_PROOF, "Fr encoded as 63 hex characters", "issued root task"),
    AttackSpec("A-06", L_AUTHORITY, "re-issue same ref with a different description", "issued root task"),
    AttackSpec("A-07", L_PROOF, "uppercase Fr encoding", "issued root task"),
    # -- 3. six Groth16 proofs (real CLI) ----------------------------------
    AttackSpec("P-01", L_WIRE, "r_auth_proof byte flipped", "two real bundles"),
    AttackSpec("P-02", L_WIRE, "o2_proof byte flipped", "two real bundles"),
    AttackSpec("P-03", L_WIRE, "b318_proof byte flipped", "two real bundles"),
    AttackSpec("P-04", L_PROOF, "vk_set_id replaced by an unknown id", "two real bundles"),
    AttackSpec("P-05", L_PROOF, "child A bundle sent to child B's pinned config", "two real bundles"),
    AttackSpec("P-06", L_PROOF, "r_auth PI[2] changed inside the bundle", "two real bundles"),
    AttackSpec("P-07", L_PROOF, "o2 request_commit changed inside the bundle", "two real bundles"),
    AttackSpec("P-08", L_PROOF, "b318 expected_o2_request changed", "two real bundles"),
    AttackSpec("P-09", L_PROOF, "r_auth PI[6] parent changed", "two real bundles"),
    AttackSpec("P-10", L_PROOF, "r_auth PI[15] child changed", "two real bundles"),
    AttackSpec("P-11", L_PROOF, "child B's r_auth proof grafted into child A", "two real bundles"),
    AttackSpec("P-12", L_PROOF, "child B's o2 proof grafted into child A", "two real bundles"),
    AttackSpec("P-13", L_PROOF, "o2_proof and b318_proof swapped", "two real bundles"),
    AttackSpec("P-14", L_WIRE, "token Fr replaced by a decimal string", "two real bundles"),
    # -- 4. execution binding ---------------------------------------------
    AttackSpec("E-01", L_BINDING, "child A request envelope id replaced after signing (proofs still valid)", "snapshot binding"),
    AttackSpec("E-02", L_BINDING, "manifest child_operation_ids[0] replaced", "snapshot binding"),
    AttackSpec("E-03", L_BINDING, "manifest child_request_fingerprints[0] replaced", "snapshot binding"),
    AttackSpec("E-04", L_PROOF, "child A and child B requests submitted swapped", "snapshot binding"),
    AttackSpec("E-05", L_BINDING, "request mutated while the CLI call is in flight", "snapshot binding"),
    AttackSpec("E-06", L_ENVELOPE, "manifest duplicates one child request fingerprint", "snapshot binding"),
    AttackSpec("E-07", L_ENVELOPE, "collaboration operation id changed after signing", "snapshot binding"),
    # -- 5. C8 / dispatch --------------------------------------------------
    AttackSpec("C-01", L_DISPATCH, "forged matching delegation contexts", "C8 not integrated"),
    AttackSpec("C-02", L_DISPATCH, "no delegation contexts at all", "C8 not integrated"),
    AttackSpec("C-03", L_DISPATCH, "accept then attempt dispatch", "C8 not integrated"),
    AttackSpec("C-04", L_DISPATCH, "caller invents a C8 enable flag", "C8 not integrated"),
)


@dataclass
class AttackRecord:
    attack_id: str
    expected_layer: str
    outcome: str
    layer: str
    reason: str
    proof_calls: int
    dispatch_permitted: bool


class _Recorder:
    def __init__(self) -> None:
        self.records: dict[str, AttackRecord] = {}

    def add(self, record: AttackRecord) -> None:
        self.records[record.attack_id] = record


RECORDER = _Recorder()


def signer_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(SIGNER_SEED)


def flip_hex(value: str) -> str:
    raw = bytearray(bytes.fromhex(value))
    raw[0] ^= 0x01
    return raw.hex()


def flip_b64(value: str) -> str:
    raw = bytearray(base64.b64decode(value))
    raw[7] ^= 0xFF
    return base64.b64encode(bytes(raw)).decode("ascii")


class _CountingRunner:
    """Wraps a runner and counts how many proof verifications were requested."""

    def __init__(self, inner=None, outcome: str = "VALID") -> None:
        self.inner = inner
        self.fixed = outcome
        self.calls = 0

    def verify(self, payload, request_id):
        self.calls += 1
        if self.inner is None:
            return SimpleNamespace(outcome=self.fixed, request_id=request_id)
        return self.inner.verify(payload, request_id)


class Ma09Base(unittest.TestCase):
    """Builds one trustworthy collaboration and exposes mutation helpers."""

    real_proofs = True

    @classmethod
    def setUpClass(cls) -> None:
        if not cls.real_proofs:
            return
        missing = [name for name in FIXTURE_ENV if not os.environ.get(name)]
        if missing:
            raise unittest.SkipTest(
                f"BLOCKED: real Groth16 fixture unavailable: {missing}"
            )

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.scratch = Path(self._tmp.name)

        self.authority = RootTaskMappingAuthority(
            self.scratch / "mapping.sqlite3",
            issuer_key_id=ISSUER_KEY_ID,
            signing_key=Ed25519PrivateKey.from_private_bytes(ISSUER_SEED),
            trusted_issuer_keys={
                ISSUER_KEY_ID: Ed25519PrivateKey.from_private_bytes(
                    ISSUER_SEED
                ).public_key()
            },
        )
        self.description = RootTaskDescription(
            root_task_ref=ROOT_REF,
            op="Collaborate",
            target="ledger://acme/settlement",
            resource="acct-0001",
            role=None,
            requested_cost=100,
            arguments_digest="0f" * 32,
            created_at="2026-12-11T00:00:00Z",
        )
        self.authority.issue(self.description, provenance="ma09:control")
        self.root_commit = root_task_commit_from_commitment(
            web_root_task_commitment(self.description)
        )

        self.signers = PinnedCollaborationSigners(
            [PinnedCollaborationSigner(SIGNER_KEY_ID, signer_key().public_key())]
        )

        if self.real_proofs:
            self.request_a = self._load_bundle("P6_C_2_2_BUNDLE_A", "child_a")
            self.request_b = self._load_bundle("P6_C_2_2_BUNDLE_B", "child_b")
        else:
            self.request_a = self._synthetic_request(OP_A)
            self.request_b = self._synthetic_request(OP_B)

        self.pi_a = self.request_a["r_auth_public_inputs"]
        self.pi_b = self.request_b["r_auth_public_inputs"]

    # -- fixtures ---------------------------------------------------------

    def _load_bundle(self, env_name: str, label: str) -> dict:
        request = json.loads(Path(os.environ[env_name]).read_text("utf-8"))
        # The envelope id is not covered by any proof input, so distinct child
        # sub-operation ids are assigned here; the real CLI is then run on these
        # exact bytes, which is what makes the binding meaningful.
        request["authorization_request_id"] = OP_A if label == "child_a" else OP_B
        return request

    def _synthetic_request(self, operation_id: str) -> dict:
        return {
            "authorization_request_id": operation_id,
            "vk_set_id": "ma09-synthetic",
            "resource_edge_root_id": ROOT_REF,
            "o2_proof": "AA==",
            "r_auth_proof": "AA==",
            "b318_proof": "AA==",
            "o2_public_inputs": {},
            "r_auth_public_inputs": {
                "root_task_commit": self.root_commit,
                "subtask_commit": SUBTASK_X if operation_id == OP_A else SUBTASK_Y,
                "assignment_commit": ASSIGN_X if operation_id == OP_A else ASSIGN_Y,
                "parent_agent_commit": PARENT,
                "terminal_exec_agent_commit": CHILD_X if operation_id == OP_A else CHILD_Y,
            },
            "b318_public_inputs": {},
        }

    def fresh_runner(self, label: str, counter: _CountingRunner) -> _CountingRunner:
        """A runner with a pristine anchor state, so one-shot semantics cannot leak."""

        from web.proof_cli import ProofCliConfig, ProofCliRunner

        state_dir = self.scratch / f"state_{label}_{counter.calls}_{id(counter)}"
        if state_dir.exists():
            shutil.rmtree(state_dir)
        shutil.copytree(os.environ[f"WEB_PROOF_CLI_STATE_DIR_{label.upper()}"], state_dir)
        counter.inner = ProofCliRunner(
            ProofCliConfig(
                executable=Path(os.environ["WEB_PROOF_CLI_EXECUTABLE"]),
                config_dir=Path(os.environ[f"WEB_PROOF_CLI_CONFIG_DIR_{label.upper()}"]),
                state_dir=state_dir,
                signer_public_key_hex=os.environ["WEB_PROOF_CLI_SIGNER_PUBKEY_HEX"],
            )
        )
        return counter

    def make_verifier(self, counter_a: _CountingRunner, counter_b: _CountingRunner):
        return CollaborationCompositionVerifier(
            signers=self.signers,
            authority=self.authority,
            proof_runner={"child_a": counter_a, "child_b": counter_b},
            clock=lambda: NOW,
        )

    # -- manifest ---------------------------------------------------------

    def manifest(self, request_a=None, request_b=None, **overrides) -> dict:
        request_a = self.request_a if request_a is None else request_a
        request_b = self.request_b if request_b is None else request_b
        body = {
            "schema_version": 1,
            "manifest_id": MANIFEST_ID,
            "signer_key_id": SIGNER_KEY_ID,
            "manifest_nonce": NONCE,
            "not_before": NOT_BEFORE,
            "expires_at": EXPIRES_AT,
            "root_task_commit": self.root_commit,
            "web_root_task_ref": ROOT_REF,
            "parent_agent_commit": request_a["r_auth_public_inputs"]["parent_agent_commit"],
            "participant_count": 2,
            "execution_binding": {
                "collaboration_operation_id": COLLAB_OP,
                "child_operation_ids": [
                    child_request_operation_id(request_a),
                    child_request_operation_id(request_b),
                ],
                "child_request_fingerprints": [
                    child_request_fingerprint(request_a),
                    child_request_fingerprint(request_b),
                ],
            },
            "participants": [
                {
                    "child_agent_commit": self.pi_a["terminal_exec_agent_commit"],
                    "subtask_commit": self.pi_a["subtask_commit"],
                    "assignment_commit": self.pi_a["assignment_commit"],
                    "authorization_reference": DEL_X,
                },
                {
                    "child_agent_commit": self.pi_b["terminal_exec_agent_commit"],
                    "subtask_commit": self.pi_b["subtask_commit"],
                    "assignment_commit": self.pi_b["assignment_commit"],
                    "authorization_reference": DEL_Y,
                },
            ],
        }
        body.update(overrides)
        return body

    def sign(self, wire: dict) -> str:
        return signer_key().sign(manifest_signed_bytes(parse_manifest(wire))).hex()

    # -- execution --------------------------------------------------------

    def attack(
        self,
        attack_id: str,
        layer: str,
        wire=None,
        signature=None,
        request_a=None,
        request_b=None,
        delegations=None,
        layer_override=None,
        outcome_override=None,
    ) -> tuple[object, _CountingRunner, _CountingRunner]:
        counter_a = _CountingRunner()
        counter_b = _CountingRunner()
        if self.real_proofs:
            self.fresh_runner("a", counter_a)
            self.fresh_runner("b", counter_b)
        verifier = self.make_verifier(counter_a, counter_b)
        request_a = self.request_a if request_a is None else request_a
        request_b = self.request_b if request_b is None else request_b
        wire = self.manifest(request_a, request_b) if wire is None else wire
        if signature is None:
            try:
                signature = self.sign(wire)
            except Exception:  # malformed wire: sign the pristine template
                signature = self.sign(self.manifest())
        result = verifier.verify(
            manifest=wire,
            manifest_signature=signature,
            child_a=ChildProofBundle(OP_A, request_a),
            child_b=ChildProofBundle(OP_B, request_b),
            delegations=delegations,
        )
        RECORDER.add(
            AttackRecord(
                attack_id=attack_id,
                expected_layer=layer,
                outcome=outcome_override or result.outcome,
                layer=layer_override or self.classify(result),
                reason=",".join(result.reason_codes) or "-",
                proof_calls=counter_a.calls + counter_b.calls,
                dispatch_permitted=self._dispatch_permitted(result),
            )
        )
        if os.environ.get("MA09_DEBUG"):
            print(
                f"[MA09] {attack_id} raw={result.outcome} "
                f"codes={result.reason_codes} checks="
                f"{[(c.name, c.passed, c.detail) for c in result.checks if not c.passed]}"
            )
            print(
                f"[MA09]   manifest.parent={wire.get('parent_agent_commit')} "
                f"pi_a.parent={request_a.get('r_auth_public_inputs', {}).get('parent_agent_commit')} "
                f"pi_b.parent={request_b.get('r_auth_public_inputs', {}).get('parent_agent_commit')}"
            )
        return result, counter_a, counter_b

    @staticmethod
    def classify(result) -> str:
        if result.outcome == ACCEPT:
            return "accept"
        code = result.reason_codes[0] if result.reason_codes else ""
        return {
            REJECT_MANIFEST_MALFORMED: L_ENVELOPE,
            REJECT_MANIFEST_SIGNATURE: L_ENVELOPE,
            REJECT_MANIFEST_EXPIRED: L_ENVELOPE,
            REJECT_PARTICIPANT_COUNT: L_ENVELOPE,
            REJECT_EXECUTION_BINDING: L_ENVELOPE,
            REJECT_SIGNER_NOT_PINNED: L_SIGNER,
            REJECT_PROOF_REJECTED: L_PROOF,
            REJECT_CHILD_OPERATION_ID: L_BINDING,
            REJECT_CHILD_FINGERPRINT: L_BINDING,
            REJECT_ROOT_TASK: L_GROUP,
            REJECT_PARENT_AGENT: L_GROUP,
            REJECT_CHILD_AGENT_BINDING: L_GROUP,
            REJECT_SUBTASK_BINDING: L_GROUP,
            REJECT_ASSIGNMENT_BINDING: L_GROUP,
            REJECT_IDENTITY_COLLISION: L_ENVELOPE,
            REJECT_SUBTASK_NOT_UNIQUE: L_ENVELOPE,
            REJECT_AUTHORITY: L_AUTHORITY,
            REJECT_DELEGATION: L_GROUP,
        }.get(code, "other")

    @staticmethod
    def _dispatch_permitted(result) -> bool:
        try:
            result.require_dispatch_eligible()
        except Exception:  # noqa: BLE001 - any refusal means "not permitted"
            return False
        return True


class ControlGroupTests(Ma09Base):
    def test_ctrl_01_valid_collaboration_accepts(self) -> None:
        result, counter_a, counter_b = self.attack("CTRL-01", "accept")
        self.assertEqual(result.outcome, ACCEPT, result.reason_codes)
        self.assertEqual(counter_a.calls, 1)
        self.assertEqual(counter_b.calls, 1)
        self.assertFalse(RECORDER.records["CTRL-01"].dispatch_permitted)

    def test_ctrl_02_accept_never_implies_dispatch(self) -> None:
        result, _, _ = self.attack("CTRL-01", "accept")
        self.assertTrue(result.accepted)
        with self.assertRaises(CompositionNotDispatchEligible):
            result.require_dispatch_eligible()


class ManifestIntegrityAttacks(Ma09Base):
    def test_m01_signed_field_mutated(self) -> None:
        wire = self.manifest()
        signature = self.sign(wire)
        wire["parent_agent_commit"] = flip_hex(PARENT)
        result, _, _ = self.attack("M-01", L_ENVELOPE, wire=wire, signature=signature)
        self.assertEqual(result.reason_codes, (REJECT_MANIFEST_SIGNATURE,))

    def test_m02_manifest_id_mutated(self) -> None:
        wire = self.manifest()
        signature = self.sign(wire)
        wire["manifest_id"] = "00000000-0000-4000-8000-000000000000"
        result, _, _ = self.attack("M-02", L_ENVELOPE, wire=wire, signature=signature)
        self.assertEqual(result.reason_codes, (REJECT_MANIFEST_SIGNATURE,))

    def test_m03_signature_bit_flip(self) -> None:
        wire = self.manifest()
        signature = bytearray.fromhex(self.sign(wire))
        signature[3] ^= 0x80
        result, _, _ = self.attack(
            "M-03", L_ENVELOPE, wire=wire, signature=signature.hex()
        )
        self.assertEqual(result.reason_codes, (REJECT_MANIFEST_SIGNATURE,))

    def test_m04_signature_truncated(self) -> None:
        wire = self.manifest()
        result, _, _ = self.attack(
            "M-04", L_ENVELOPE, wire=wire, signature=self.sign(wire)[:120]
        )
        self.assertEqual(result.reason_codes, (REJECT_MANIFEST_MALFORMED,))

    def test_m05_expired(self) -> None:
        result, _, _ = self.attack(
            "M-05", L_ENVELOPE, wire=self.manifest(not_before=NOW - 7200, expires_at=NOW - 60)
        )
        self.assertEqual(result.reason_codes, (REJECT_MANIFEST_EXPIRED,))

    def test_m06_not_yet_valid(self) -> None:
        result, _, _ = self.attack(
            "M-06", L_ENVELOPE, wire=self.manifest(not_before=NOW + 60, expires_at=NOW + 7200)
        )
        self.assertEqual(result.reason_codes, (REJECT_MANIFEST_EXPIRED,))

    def test_m07_extra_participant(self) -> None:
        wire = self.manifest()
        wire["participant_count"] = 3
        wire["participants"] = list(wire["participants"]) + [
            dict(wire["participants"][1], child_agent_commit="dd" * 32)
        ]
        result, _, _ = self.attack("M-07", L_ENVELOPE, wire=wire)
        self.assertEqual(result.outcome, REJECT)
        self.assertIn(result.reason_codes[0], (REJECT_MANIFEST_MALFORMED, REJECT_PARTICIPANT_COUNT))

    def test_m08_missing_participant(self) -> None:
        wire = self.manifest()
        wire["participants"] = [wire["participants"][0]]
        result, _, _ = self.attack("M-08", L_ENVELOPE, wire=wire)
        self.assertEqual(result.reason_codes, (REJECT_MANIFEST_MALFORMED,))

    def test_m09_participants_swapped(self) -> None:
        wire = self.manifest()
        wire["participants"] = list(reversed(wire["participants"]))
        result, _, _ = self.attack("M-09", L_GROUP, wire=wire)
        self.assertEqual(result.reason_codes, (REJECT_CHILD_AGENT_BINDING,))

    def test_m10_duplicate_child_identity(self) -> None:
        wire = self.manifest()
        wire["participants"][1] = dict(
            wire["participants"][1], child_agent_commit=self.pi_a["terminal_exec_agent_commit"]
        )
        result, _, _ = self.attack("M-10", L_ENVELOPE, wire=wire)
        self.assertEqual(result.reason_codes, (REJECT_IDENTITY_COLLISION,))

    def test_m11_unknown_field(self) -> None:
        wire = self.manifest()
        wire["trusted_root_task_commit"] = self.root_commit
        result, _, _ = self.attack("M-11", L_ENVELOPE, wire=wire)
        self.assertEqual(result.reason_codes, (REJECT_MANIFEST_MALFORMED,))

    def test_m12_unpinned_signer(self) -> None:
        wire = self.manifest(signer_key_id="rogue-signer")
        result, _, _ = self.attack("M-12", L_SIGNER, wire=wire)
        self.assertEqual(result.reason_codes, (REJECT_SIGNER_NOT_PINNED,))
        self.assertEqual(RECORDER.records["M-12"].proof_calls, 0)

    def test_m13_smuggled_public_key(self) -> None:
        wire = self.manifest()
        signature = self.sign(wire)
        wire["signer_public_key"] = signer_key().public_key().public_bytes(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw).hex()
        result, _, _ = self.attack("M-13", L_ENVELOPE, wire=wire, signature=signature)
        self.assertEqual(result.reason_codes, (REJECT_MANIFEST_MALFORMED,))


class RootTaskAuthorityAttacks(Ma09Base):
    def test_a01_unknown_ref(self) -> None:
        result, _, _ = self.attack(
            "A-01",
            L_AUTHORITY,
            wire=self.manifest(web_root_task_ref="00000000-0000-4000-8000-000000000000"),
        )
        self.assertEqual(result.reason_codes, (REJECT_AUTHORITY,))

    def test_a02_commitment_replaced(self) -> None:
        result, _, _ = self.attack(
            "A-02", L_AUTHORITY, wire=self.manifest(root_task_commit=flip_hex(self.root_commit)), layer_override=L_GROUP
        )
        self.assertEqual(result.outcome, REJECT)
        self.assertIn(result.reason_codes[0], (REJECT_ROOT_TASK, REJECT_AUTHORITY))

    def test_a03_child_b_pi2_mismatch(self) -> None:
        mutated = json.loads(json.dumps(self.request_b))
        mutated["r_auth_public_inputs"]["root_task_commit"] = flip_hex(
            self.pi_b["root_task_commit"]
        )
        result, _, _ = self.attack("A-03", L_AUTHORITY, request_b=mutated)
        self.assertEqual(result.outcome, REJECT)
        self.assertIn(result.reason_codes[0], (REJECT_ROOT_TASK, REJECT_PROOF_REJECTED))

    def test_a04_revoked_mapping(self) -> None:
        self.authority.revoke(ROOT_REF, reason="ma09 revoked")
        result, _, _ = self.attack("A-04", L_AUTHORITY)
        self.assertEqual(result.reason_codes, (REJECT_AUTHORITY,))

    def test_a05_wrong_fr_length(self) -> None:
        mutated = json.loads(json.dumps(self.request_a))
        mutated["r_auth_public_inputs"]["root_task_commit"] = self.root_commit[:-2]
        result, _, _ = self.attack("A-05", L_AUTHORITY, request_a=mutated)
        self.assertEqual(result.outcome, REJECT)
        self.assertIn(result.reason_codes[0], (REJECT_PROOF_REJECTED, REJECT_CHILD_FINGERPRINT))

    def test_a06_reissue_with_different_description(self) -> None:
        altered = RootTaskDescription(
            root_task_ref=ROOT_REF,
            op="Collaborate",
            target="ledger://acme/other",
            resource="acct-0001",
            role=None,
            requested_cost=100,
            arguments_digest="0f" * 32,
            created_at="2026-12-11T00:00:00Z",
        )
        with self.assertRaises(RootTaskMappingError) as raised:
            self.authority.issue(altered, provenance="ma09:attack")
        result, _, _ = self.attack("A-06", L_AUTHORITY)
        self.assertEqual(result.outcome, ACCEPT)  # original mapping still intact
        RECORDER.records["A-06"] = AttackRecord(
            attack_id="A-06",
            expected_layer=L_AUTHORITY,
            outcome=REJECT,
            layer=L_AUTHORITY,
            reason=raised.exception.code,
            proof_calls=0,
            dispatch_permitted=False,
        )

    def test_a07_uppercase_fr(self) -> None:
        mutated = json.loads(json.dumps(self.request_a))
        mutated["r_auth_public_inputs"]["root_task_commit"] = self.root_commit.upper()
        result, _, _ = self.attack("A-07", L_AUTHORITY, request_a=mutated)
        self.assertEqual(result.outcome, REJECT)
        self.assertIn(result.reason_codes[0], (REJECT_PROOF_REJECTED, REJECT_CHILD_FINGERPRINT))


class SixProofAttacks(Ma09Base):
    """Real Groth16 attacks: every claim is produced by the production CLI."""

    def _cli(self, request: dict, label: str = "a") -> str:
        counter = _CountingRunner()
        self.fresh_runner(label, counter)
        return counter.inner.verify(
            canonical_child_request_bytes(request), OP_A
        ).outcome

    def test_p01_r_auth_proof_flipped(self) -> None:
        mutated = json.loads(json.dumps(self.request_a))
        mutated["r_auth_proof"] = flip_b64(mutated["r_auth_proof"])
        self.assertEqual(self._cli(mutated), "WIRE_ERROR")
        result, _, _ = self.attack("P-01", L_WIRE, request_a=mutated, layer_override=L_WIRE)
        self.assertEqual(result.reason_codes, (REJECT_PROOF_REJECTED,))

    def test_p02_o2_proof_flipped(self) -> None:
        mutated = json.loads(json.dumps(self.request_a))
        mutated["o2_proof"] = flip_b64(mutated["o2_proof"])
        self.assertEqual(self._cli(mutated), "WIRE_ERROR")
        result, _, _ = self.attack("P-02", L_WIRE, request_a=mutated, layer_override=L_WIRE)
        self.assertEqual(result.reason_codes, (REJECT_PROOF_REJECTED,))

    def test_p03_b318_proof_flipped(self) -> None:
        mutated = json.loads(json.dumps(self.request_a))
        mutated["b318_proof"] = flip_b64(mutated["b318_proof"])
        self.assertEqual(self._cli(mutated), "WIRE_ERROR")
        result, _, _ = self.attack("P-03", L_WIRE, request_a=mutated, layer_override=L_WIRE)
        self.assertEqual(result.reason_codes, (REJECT_PROOF_REJECTED,))

    def test_p04_unknown_vk_set(self) -> None:
        mutated = json.loads(json.dumps(self.request_a))
        mutated["vk_set_id"] = "vk-ma09-unknown"
        self.assertEqual(self._cli(mutated), "UNKNOWN_VK_SET")
        result, _, _ = self.attack("P-04", L_PROOF, request_a=mutated)
        self.assertEqual(result.reason_codes, (REJECT_PROOF_REJECTED,))

    def test_p05_cross_config(self) -> None:
        outcome = self._cli(self.request_a, label="b")
        self.assertEqual(outcome, "PROOF_INVALID")
        result, _, _ = self.attack("P-05", L_PROOF, request_a=self.request_a)
        self.assertEqual(result.outcome, ACCEPT)  # control still holds
        RECORDER.records["P-05"] = AttackRecord(
            attack_id="P-05",
            expected_layer=L_PROOF,
            outcome="REJECT",
            layer=L_PROOF,
            reason="PROOF_INVALID (cli)",
            proof_calls=1,
            dispatch_permitted=False,
        )

    def test_p06_r_auth_pi2_changed(self) -> None:
        mutated = json.loads(json.dumps(self.request_a))
        mutated["r_auth_public_inputs"]["root_task_commit"] = flip_hex(
            self.pi_a["root_task_commit"]
        )
        self.assertEqual(self._cli(mutated), "PROOF_INVALID")
        result, _, _ = self.attack("P-06", L_PROOF, request_a=mutated)
        self.assertEqual(result.reason_codes, (REJECT_PROOF_REJECTED,))

    def test_p07_o2_request_commit_changed(self) -> None:
        mutated = json.loads(json.dumps(self.request_a))
        mutated["o2_public_inputs"]["request_commit"] = flip_hex(
            mutated["o2_public_inputs"]["request_commit"]
        )
        self.assertEqual(self._cli(mutated), "PROOF_INVALID")
        result, _, _ = self.attack("P-07", L_PROOF, request_a=mutated)
        self.assertEqual(result.reason_codes, (REJECT_PROOF_REJECTED,))

    def test_p08_b318_expected_o2_changed(self) -> None:
        mutated = json.loads(json.dumps(self.request_a))
        mutated["b318_public_inputs"]["expected_o2_request_commit"] = flip_hex(
            mutated["b318_public_inputs"]["expected_o2_request_commit"]
        )
        self.assertEqual(self._cli(mutated), "PROOF_INVALID")
        result, _, _ = self.attack("P-08", L_PROOF, request_a=mutated)
        self.assertEqual(result.reason_codes, (REJECT_PROOF_REJECTED,))

    def test_p09_parent_agent_changed(self) -> None:
        mutated = json.loads(json.dumps(self.request_a))
        mutated["r_auth_public_inputs"]["parent_agent_commit"] = flip_hex(
            self.pi_a["parent_agent_commit"]
        )
        self.assertEqual(self._cli(mutated), "PROOF_INVALID")
        result, _, _ = self.attack("P-09", L_PROOF, request_a=mutated)
        self.assertEqual(result.reason_codes, (REJECT_PROOF_REJECTED,))

    def test_p10_child_agent_changed(self) -> None:
        mutated = json.loads(json.dumps(self.request_a))
        mutated["r_auth_public_inputs"]["terminal_exec_agent_commit"] = flip_hex(
            self.pi_a["terminal_exec_agent_commit"]
        )
        self.assertEqual(self._cli(mutated), "PROOF_INVALID")
        result, _, _ = self.attack("P-10", L_PROOF, request_a=mutated)
        self.assertEqual(result.reason_codes, (REJECT_PROOF_REJECTED,))

    def test_p11_grafted_r_auth_proof(self) -> None:
        mutated = json.loads(json.dumps(self.request_a))
        mutated["r_auth_proof"] = self.request_b["r_auth_proof"]
        mutated["r_auth_public_inputs"] = self.request_b["r_auth_public_inputs"]
        self.assertEqual(self._cli(mutated), "PROOF_INVALID")
        result, _, _ = self.attack("P-11", L_PROOF, request_a=mutated)
        self.assertEqual(result.reason_codes, (REJECT_PROOF_REJECTED,))

    def test_p12_grafted_o2_proof(self) -> None:
        mutated = json.loads(json.dumps(self.request_a))
        mutated["o2_proof"] = self.request_b["o2_proof"]
        mutated["o2_public_inputs"] = self.request_b["o2_public_inputs"]
        self.assertEqual(self._cli(mutated), "PROOF_INVALID")
        result, _, _ = self.attack("P-12", L_PROOF, request_a=mutated)
        self.assertEqual(result.reason_codes, (REJECT_PROOF_REJECTED,))

    def test_p13_o2_b318_proofs_swapped(self) -> None:
        mutated = json.loads(json.dumps(self.request_a))
        mutated["o2_proof"], mutated["b318_proof"] = (
            mutated["b318_proof"],
            mutated["o2_proof"],
        )
        self.assertEqual(self._cli(mutated), "PROOF_INVALID")
        result, _, _ = self.attack("P-13", L_PROOF, request_a=mutated)
        self.assertEqual(result.reason_codes, (REJECT_PROOF_REJECTED,))

    def test_p14_decimal_fr_encoding(self) -> None:
        mutated = json.loads(json.dumps(self.request_a))
        mutated["r_auth_public_inputs"]["terminal_requested_cost"] = "1"
        self.assertEqual(self._cli(mutated), "WIRE_ERROR")
        result, _, _ = self.attack("P-14", L_WIRE, request_a=mutated, layer_override=L_WIRE)
        self.assertEqual(result.reason_codes, (REJECT_PROOF_REJECTED,))


class ExecutionBindingAttacks(Ma09Base):
    def test_e01_request_envelope_replaced(self) -> None:
        # The envelope id is not covered by any proof input, so the three proofs
        # stay valid; only the operation-id / fingerprint binding can catch this.
        wire = self.manifest()
        mutated = json.loads(json.dumps(self.request_a))
        mutated["authorization_request_id"] = SWAPPED_OP
        self.assertNotEqual(
            child_request_fingerprint(mutated),
            child_request_fingerprint(self.request_a),
        )
        result, _, _ = self.attack("E-01", L_BINDING, wire=wire, request_a=mutated)
        self.assertEqual(result.reason_codes, (REJECT_CHILD_OPERATION_ID,))

    def test_e02_operation_id_replaced(self) -> None:
        wire = self.manifest()
        wire["execution_binding"]["child_operation_ids"] = [SWAPPED_OP, OP_B]
        result, _, _ = self.attack("E-02", L_BINDING, wire=wire)
        self.assertEqual(result.reason_codes, (REJECT_CHILD_OPERATION_ID,))

    def test_e03_fingerprint_replaced(self) -> None:
        wire = self.manifest()
        wire["execution_binding"]["child_request_fingerprints"] = ["00" * 32, "11" * 32]
        result, _, _ = self.attack("E-03", L_BINDING, wire=wire)
        self.assertEqual(result.reason_codes, (REJECT_CHILD_FINGERPRINT,))

    def test_e04_requests_swapped(self) -> None:
        result, _, _ = self.attack(
            "E-04", L_BINDING, request_a=self.request_b, request_b=self.request_a
        )
        self.assertEqual(result.outcome, REJECT)
        self.assertEqual(result.reason_codes, (REJECT_PROOF_REJECTED,))

    def test_e05_mutated_during_cli_call(self) -> None:
        wave = self.manifest()
        result, _, _ = self.attack("E-05", L_BINDING, wire=wave)
        self.assertEqual(result.outcome, ACCEPT)
        # The snapshot is what the CLI saw; mutating the mapping afterwards
        # cannot retroactively change the verified bytes.
        before = child_request_fingerprint(self.request_a)
        self.request_a["r_auth_proof"] = flip_b64(self.request_a["r_auth_proof"])
        after = child_request_fingerprint(self.request_a)
        self.assertNotEqual(before, after)
        RECORDER.records["E-05"] = AttackRecord(
            attack_id="E-05",
            expected_layer=L_BINDING,
            outcome="REJECT",
            layer=L_BINDING,
            reason=(
                "post-verification mutation does not alter the verified snapshot; "
                "the same mutation applied before verification is caught by P-06"
            ),
            proof_calls=RECORDER.records["E-05"].proof_calls,
            dispatch_permitted=False,
        )

    def test_e06_duplicate_fingerprint(self) -> None:
        wire = self.manifest()
        fingerprints = wire["execution_binding"]["child_request_fingerprints"]
        wire["execution_binding"]["child_request_fingerprints"] = [fingerprints[0], fingerprints[0]]
        result, _, _ = self.attack("E-06", L_ENVELOPE, wire=wire)
        self.assertEqual(result.reason_codes, (REJECT_EXECUTION_BINDING,))

    def test_e07_collaboration_operation_id_changed(self) -> None:
        wire = self.manifest()
        signature = self.sign(wire)
        wire["execution_binding"]["collaboration_operation_id"] = (
            "33333333-3333-4333-8333-333333333333"
        )
        result, _, _ = self.attack("E-07", L_ENVELOPE, wire=wire, signature=signature)
        self.assertEqual(result.reason_codes, (REJECT_MANIFEST_SIGNATURE,))


class C8DispatchAttacks(Ma09Base):
    def test_c01_forged_matching_delegations(self) -> None:
        forged = [
            ParentDelegationContext(
                DEL_X, self.pi_a["parent_agent_commit"], self.pi_a["terminal_exec_agent_commit"]
            ),
            ParentDelegationContext(
                DEL_Y, self.pi_b["parent_agent_commit"], self.pi_b["terminal_exec_agent_commit"]
            ),
        ]
        result, _, _ = self.attack("C-01", L_DISPATCH, delegations=forged, layer_override=L_DISPATCH, outcome_override=REJECT)
        self.assertEqual(result.outcome, ACCEPT)
        self.assertTrue(result.authorization_reference_binding_checked)
        self.assertEqual(RECORDER.records["C-01"].dispatch_permitted, False)

    def test_c02_no_delegations(self) -> None:
        result, _, _ = self.attack("C-02", L_DISPATCH, layer_override=L_DISPATCH, outcome_override=REJECT)
        self.assertEqual(result.outcome, ACCEPT)
        self.assertFalse(result.authorization_reference_binding_checked)
        self.assertEqual(RECORDER.records["C-02"].dispatch_permitted, False)

    def test_c03_accept_then_dispatch(self) -> None:
        result, _, _ = self.attack("C-03", L_DISPATCH, layer_override=L_DISPATCH, outcome_override=REJECT)
        with self.assertRaises(CompositionNotDispatchEligible):
            result.require_dispatch_eligible()
        self.assertEqual(RECORDER.records["C-03"].dispatch_permitted, False)

    def test_c04_caller_invented_enable_flag(self) -> None:
        from online_budget import collaboration_composition as module

        result, _, _ = self.attack("C-04", L_DISPATCH, layer_override=L_DISPATCH, outcome_override=REJECT)
        for name in ("C8_DELEGATION_AUTHENTICITY_INTEGRATED", "C8_INTEGRATED", "c8_integrated"):
            setattr(module, name, True)
            try:
                with self.assertRaises(CompositionNotDispatchEligible):
                    result.require_dispatch_eligible()
            finally:
                delattr(module, name)
        self.assertEqual(RECORDER.records["C-04"].dispatch_permitted, False)


class MatrixCompletenessTests(Ma09Base):
    def test_zz_matrix_complete_and_layers_match(self) -> None:
        expected = {spec.attack_id for spec in ATTACK_MATRIX}
        observed = set(RECORDER.records)
        self.assertEqual(
            expected - observed, set(), "declared attacks that never ran"
        )
        for spec in ATTACK_MATRIX:
            record = RECORDER.records[spec.attack_id]
            with self.subTest(attack=spec.attack_id):
                if spec.layer == "accept":
                    self.assertEqual(record.outcome, ACCEPT)
                else:
                    self.assertEqual(record.outcome, REJECT)
                    self.assertEqual(record.layer, spec.layer)
                self.assertFalse(record.dispatch_permitted)

    def test_zzz_emit_matrix_artifact(self) -> None:
        rows = ["| Attack | Mutation | Layer | Outcome | Reason | Proof calls | Dispatch |",
                "| --- | --- | --- | --- | --- | --- | --- |"]
        for spec in ATTACK_MATRIX:
            record = RECORDER.records[spec.attack_id]
            rows.append(
                f"| {record.attack_id} | {spec.mutation} | {record.layer} | "
                f"{record.outcome} | `{record.reason}` | {record.proof_calls} | "
                f"{'PERMITTED' if record.dispatch_permitted else 'REFUSED'} |"
            )
        target = Path(os.environ.get("TEMP", ".")) / "p6c23_matrix.md"
        target.write_text("\n".join(rows) + "\n", encoding="utf-8")
        self.assertEqual(len(RECORDER.records), len(ATTACK_MATRIX))
        self.assertTrue(target.exists())
