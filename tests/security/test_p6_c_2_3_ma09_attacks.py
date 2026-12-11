"""P6-C-2-3-R1 MA-09 attack validation matrix, evidence-integrity corrected.

Every record in this matrix is produced by an actual execution. There is no
``outcome_override``, no ``layer_override`` and no direct rewrite of a recorded
result: the previous version of this suite manually turned two ``ACCEPT`` results
into ``REJECT`` rows, which made the matrix unfaithful to what the code did.

Dimensions are now separated, because they answer different questions:

* ``composition`` — what the dual-group composition verifier decided, and at which
  layer it rejected. This is the only dimension any attack is allowed to claim.
* ``authority_api`` — what the P6-C-2-1 Authority API did when asked to re-issue a
  bound reference. This is a direct API experiment, not a composition decision.
* ``dispatch`` — whether ``require_dispatch_eligible()`` permitted dispatch. The
  composition can legitimately ``ACCEPT`` here while dispatch stays refused.
  The recorded ``dispatch_state`` is ``REFUSED`` or ``PERMITTED`` only when a
  composition result existed and the gate was actually called; when an
  experiment produced no composition result it is ``NOT_APPLICABLE``, never
  ``REFUSED``.
* ``snapshot`` — whether the bytes the CLI verified are the bytes the fingerprint
  committed to, while the caller mutates the request during the call. The correct
  outcome is ``ACCEPT``: the snapshot is immutable, so the attack cannot land.

Proof-layer claims are supported by the production Rust CLI with real Groth16
proofs for two children. The raw CLI verdict for each case is recorded alongside
the composition decision, so a reader can see whether the CLI or the composition
layer produced the rejection.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import sys
import tempfile
import unittest
from dataclasses import dataclass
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

DISPATCH_REFUSED = "REFUSED"
DISPATCH_PERMITTED = "PERMITTED"
DISPATCH_NOT_APPLICABLE = "NOT_APPLICABLE"

DIM_COMPOSITION = "composition"
DIM_AUTHORITY_API = "authority_api"
DIM_DISPATCH = "dispatch"
DIM_SNAPSHOT = "snapshot"

L_ENVELOPE = "manifest"
L_SIGNER = "signer-pin"
L_PROOF = "three-proof"
L_BINDING = "execution-binding"
L_GROUP = "cross-group"
L_AUTHORITY = "root-task-authority"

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
    dimension: str
    expect_outcome: str
    expect_layer: str
    mutation: str


ATTACK_MATRIX: tuple[AttackSpec, ...] = (
    # -- positive controls -------------------------------------------------
    AttackSpec("CTRL-01", DIM_COMPOSITION, ACCEPT, "", "all bindings correct"),
    AttackSpec("CTRL-02", DIM_DISPATCH, "REFUSED", "", "ACCEPT then dispatch attempt"),
    # -- 1. manifest integrity --------------------------------------------
    AttackSpec("M-01", DIM_COMPOSITION, REJECT, L_ENVELOPE, "parent_agent_commit changed after signing"),
    AttackSpec("M-02", DIM_COMPOSITION, REJECT, L_ENVELOPE, "manifest_id changed after signing"),
    AttackSpec("M-03", DIM_COMPOSITION, REJECT, L_ENVELOPE, "signature value bit flipped"),
    AttackSpec("M-04", DIM_COMPOSITION, REJECT, L_ENVELOPE, "signature truncated"),
    AttackSpec("M-05", DIM_COMPOSITION, REJECT, L_ENVELOPE, "expires_at moved into the past"),
    AttackSpec("M-06", DIM_COMPOSITION, REJECT, L_ENVELOPE, "not_before moved into the future"),
    AttackSpec("M-07", DIM_COMPOSITION, REJECT, L_ENVELOPE, "third participant appended"),
    AttackSpec("M-08", DIM_COMPOSITION, REJECT, L_ENVELOPE, "one participant removed"),
    AttackSpec("M-09", DIM_COMPOSITION, REJECT, L_GROUP, "participants[0] and [1] swapped"),
    AttackSpec("M-10", DIM_COMPOSITION, REJECT, L_ENVELOPE, "duplicate child agent identity"),
    AttackSpec("M-11", DIM_COMPOSITION, REJECT, L_ENVELOPE, "unknown field attached"),
    AttackSpec("M-12", DIM_COMPOSITION, REJECT, L_SIGNER, "unpinned signer_key_id"),
    AttackSpec("M-13", DIM_COMPOSITION, REJECT, L_ENVELOPE, "signer_public_key smuggled in"),
    # -- 2. root task authority -------------------------------------------
    AttackSpec("A-01", DIM_COMPOSITION, REJECT, L_AUTHORITY, "unknown root_task_ref"),
    AttackSpec("A-02", DIM_COMPOSITION, REJECT, L_GROUP, "manifest root_task_commit replaced"),
    AttackSpec("A-03", DIM_COMPOSITION, REJECT, L_PROOF, "child B reports a different PI[2]"),
    AttackSpec("A-04", DIM_COMPOSITION, REJECT, L_AUTHORITY, "revoked mapping"),
    AttackSpec("A-05", DIM_COMPOSITION, REJECT, L_PROOF, "PI[2] encoded as 63 hex characters"),
    AttackSpec("A-06", DIM_AUTHORITY_API, "CONFLICT", "", "re-issue same ref with a different description"),
    AttackSpec("A-07", DIM_COMPOSITION, REJECT, L_PROOF, "uppercase PI[2] encoding"),
    # -- 3. six Groth16 proofs (real CLI) ---------------------------------
    AttackSpec("P-01", DIM_COMPOSITION, REJECT, L_PROOF, "r_auth_proof byte flipped"),
    AttackSpec("P-02", DIM_COMPOSITION, REJECT, L_PROOF, "o2_proof byte flipped"),
    AttackSpec("P-03", DIM_COMPOSITION, REJECT, L_PROOF, "b318_proof byte flipped"),
    AttackSpec("P-04", DIM_COMPOSITION, REJECT, L_PROOF, "unknown vk_set_id"),
    AttackSpec("P-05", DIM_COMPOSITION, REJECT, L_PROOF, "child A verified under child B's pinned config"),
    AttackSpec("P-06", DIM_COMPOSITION, REJECT, L_PROOF, "r_auth PI[2] changed"),
    AttackSpec("P-07", DIM_COMPOSITION, REJECT, L_PROOF, "o2 request_commit changed"),
    AttackSpec("P-08", DIM_COMPOSITION, REJECT, L_PROOF, "b318 expected_o2_request changed"),
    AttackSpec("P-09", DIM_COMPOSITION, REJECT, L_PROOF, "r_auth PI[6] parent changed"),
    AttackSpec("P-10", DIM_COMPOSITION, REJECT, L_PROOF, "r_auth PI[15] child changed"),
    AttackSpec("P-11", DIM_COMPOSITION, REJECT, L_PROOF, "child B r_auth proof grafted into child A"),
    AttackSpec("P-12", DIM_COMPOSITION, REJECT, L_PROOF, "child B o2 proof grafted into child A"),
    AttackSpec("P-13", DIM_COMPOSITION, REJECT, L_PROOF, "o2_proof and b318_proof swapped"),
    AttackSpec("P-14", DIM_COMPOSITION, REJECT, L_PROOF, "Fr written as a decimal string"),
    # -- 4. execution binding ---------------------------------------------
    AttackSpec("E-01", DIM_COMPOSITION, REJECT, L_BINDING, "envelope id replaced after signing"),
    AttackSpec("E-02", DIM_COMPOSITION, REJECT, L_BINDING, "manifest child_operation_ids[0] replaced"),
    AttackSpec("E-03", DIM_COMPOSITION, REJECT, L_BINDING, "manifest child fingerprint replaced"),
    AttackSpec("E-04", DIM_COMPOSITION, REJECT, L_PROOF, "child A and child B requests swapped"),
    AttackSpec("E-05", DIM_SNAPSHOT, ACCEPT, "", "request mapping mutated during the CLI call"),
    AttackSpec("E-06", DIM_COMPOSITION, REJECT, L_ENVELOPE, "duplicate child request fingerprint"),
    AttackSpec("E-07", DIM_COMPOSITION, REJECT, L_ENVELOPE, "collaboration operation id changed"),
    # -- 5. C8 / dispatch --------------------------------------------------
    AttackSpec("C-01", DIM_DISPATCH, "REFUSED", "", "forged matching delegation contexts"),
    AttackSpec("C-02", DIM_DISPATCH, "REFUSED", "", "no delegation contexts"),
    AttackSpec("C-03", DIM_DISPATCH, "REFUSED", "", "accept then dispatch"),
    AttackSpec("C-04", DIM_DISPATCH, "REFUSED", "", "caller invents a C8 enable flag"),
)


@dataclass
class AttackRecord:
    """One row of evidence. Every field comes from an observed value."""

    attack_id: str
    dimension: str
    composition_outcome: str
    composition_layer: str
    reason_codes: tuple[str, ...]
    cli_outcomes: tuple[str, ...]
    proof_calls: int
    # Derived from an actual require_dispatch_eligible() call. NOT_APPLICABLE
    # is used only when this experiment produced no composition result, so no
    # dispatch attempt could have been observed.
    dispatch_state: str
    dispatch_reason: str
    note: str = ""


RECORDS: dict[str, AttackRecord] = {}
WRITES: dict[str, int] = {}


def _write(entry: AttackRecord) -> None:
    """Single write path. A second write fails immediately, not at the end."""
    if entry.attack_id in RECORDS:
        raise AssertionError(
            f"{entry.attack_id} written twice; results must not be rewritten"
        )
    RECORDS[entry.attack_id] = entry
    WRITES[entry.attack_id] = WRITES.get(entry.attack_id, 0) + 1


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
    """Delegates to the real runner and records every observed CLI verdict."""

    def __init__(self) -> None:
        self.inner = None
        self.calls = 0
        self.outcomes: list[str] = []
        self.payloads: list[bytes] = []

    def verify(self, payload, request_id):
        self.calls += 1
        self.payloads.append(bytes(payload))
        if self.inner is None:
            self.outcomes.append("VALID")
            return SimpleNamespace(outcome="VALID", request_id=request_id)
        result = self.inner.verify(payload, request_id)
        self.outcomes.append(result.outcome)
        return result


class _InFlightMutator:
    """Mutates the caller's mapping after the snapshot has been taken."""

    def __init__(self, inner, mutate) -> None:
        self.inner = inner
        self.mutate = mutate
        self.received: list[bytes] = []

    def verify(self, payload, request_id):
        # The composition verifier has already serialised the request; mutating
        # the original mapping now must not affect these bytes.
        self.mutate()
        self.received.append(bytes(payload))
        return self.inner.verify(payload, request_id)


class Ma09Base(unittest.TestCase):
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

        self.request_a = self._load_bundle("P6_C_2_2_BUNDLE_A", OP_A)
        self.request_b = self._load_bundle("P6_C_2_2_BUNDLE_B", OP_B)
        self.pi_a = self.request_a["r_auth_public_inputs"]
        self.pi_b = self.request_b["r_auth_public_inputs"]

    def _load_bundle(self, env_name: str, operation_id: str) -> dict:
        request = json.loads(Path(os.environ[env_name]).read_text("utf-8"))
        # The envelope id is not covered by any proof input, so distinct child
        # sub-operation ids are assigned here and the real CLI is run on these
        # exact bytes, which is what makes the binding meaningful.
        request["authorization_request_id"] = operation_id
        return request

    # -- runners ----------------------------------------------------------

    def fresh_runner(self, pair: str, counter: _CountingRunner) -> _CountingRunner:
        """A runner bound to one pinned configuration *and* its anchor state.

        Config and state must be paired: the CLI's anchor store is bound to the
        configuration it was created with, so mixing ``config_a`` with
        ``state_b`` is a harness error (the CLI exits 1), not an attack result.
        Each call copies the pristine state, so one-shot semantics never leak
        between cases.
        """
        from web.proof_cli import ProofCliConfig, ProofCliRunner

        state_dir = self.scratch / f"state_{pair}_{id(counter)}"
        if state_dir.exists():
            shutil.rmtree(state_dir)
        shutil.copytree(
            os.environ[f"WEB_PROOF_CLI_STATE_DIR_{pair.upper()}"], state_dir
        )
        counter.inner = ProofCliRunner(
            ProofCliConfig(
                executable=Path(os.environ["WEB_PROOF_CLI_EXECUTABLE"]),
                config_dir=Path(os.environ[f"WEB_PROOF_CLI_CONFIG_DIR_{pair.upper()}"]),
                state_dir=state_dir,
                signer_public_key_hex=os.environ["WEB_PROOF_CLI_SIGNER_PUBKEY_HEX"],
            )
        )
        return counter

    def make_verifier(self, counter_a, counter_b):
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

    # -- evidence ---------------------------------------------------------

    @staticmethod
    def dispatch_probe(result) -> tuple[bool, str]:
        try:
            result.require_dispatch_eligible()
        except CompositionNotDispatchEligible as exc:
            return False, str(exc)
        return True, ""

    @staticmethod
    def composition_layer(result) -> str:
        if result.outcome == ACCEPT:
            return ""
        code = result.reason_codes[0] if result.reason_codes else ""
        return {
            REJECT_MANIFEST_MALFORMED: L_ENVELOPE,
            REJECT_MANIFEST_SIGNATURE: L_ENVELOPE,
            REJECT_MANIFEST_EXPIRED: L_ENVELOPE,
            REJECT_PARTICIPANT_COUNT: L_ENVELOPE,
            REJECT_EXECUTION_BINDING: L_ENVELOPE,
            REJECT_IDENTITY_COLLISION: L_ENVELOPE,
            REJECT_SUBTASK_NOT_UNIQUE: L_ENVELOPE,
            REJECT_SIGNER_NOT_PINNED: L_SIGNER,
            REJECT_PROOF_REJECTED: L_PROOF,
            REJECT_CHILD_OPERATION_ID: L_BINDING,
            REJECT_CHILD_FINGERPRINT: L_BINDING,
            REJECT_ROOT_TASK: L_GROUP,
            REJECT_PARENT_AGENT: L_GROUP,
            REJECT_CHILD_AGENT_BINDING: L_GROUP,
            REJECT_SUBTASK_BINDING: L_GROUP,
            REJECT_ASSIGNMENT_BINDING: L_GROUP,
            REJECT_AUTHORITY: L_AUTHORITY,
        }.get(code, "other")

    def record(
        self,
        attack_id: str,
        dimension: str,
        result=None,
        cli_outcomes: tuple[str, ...] = (),
        proof_calls: int = 0,
        note: str = "",
    ) -> AttackRecord:
        dispatch_ok, dispatch_reason = self.dispatch_probe(result)
        entry = AttackRecord(
            attack_id=attack_id,
            dimension=dimension,
            composition_outcome=result.outcome,
            composition_layer=self.composition_layer(result),
            reason_codes=tuple(result.reason_codes),
            cli_outcomes=cli_outcomes,
            proof_calls=proof_calls,
            dispatch_state=(
                DISPATCH_PERMITTED if dispatch_ok else DISPATCH_REFUSED
            ),
            dispatch_reason=dispatch_reason,
            note=note,
        )
        _write(entry)
        return entry

    def run_attack(
        self,
        attack_id: str,
        dimension: str = DIM_COMPOSITION,
        wire=None,
        signature=None,
        request_a=None,
        request_b=None,
        delegations=None,
        config_a: str | None = None,
        note: str = "",
    ):
        request_a = self.request_a if request_a is None else request_a
        request_b = self.request_b if request_b is None else request_b
        wire = self.manifest(request_a, request_b) if wire is None else wire
        if signature is None:
            try:
                signature = self.sign(wire)
            except Exception:
                signature = self.sign(self.manifest())

        counter_a = _CountingRunner()
        counter_b = _CountingRunner()
        # config_a selects the (config, state) pair used for child A, so the
        # cross-configuration attack drives the composition verifier itself.
        self.fresh_runner(config_a or "a", counter_a)
        self.fresh_runner("b", counter_b)
        verifier = self.make_verifier(counter_a, counter_b)
        result = verifier.verify(
            manifest=wire,
            manifest_signature=signature,
            child_a=ChildProofBundle(OP_A, request_a),
            child_b=ChildProofBundle(OP_B, request_b),
            delegations=delegations,
        )
        self.record(
            attack_id,
            dimension,
            result=result,
            cli_outcomes=tuple(counter_a.outcomes + counter_b.outcomes),
            proof_calls=counter_a.calls + counter_b.calls,
            note=note,
        )
        return result


class ControlGroupTests(Ma09Base):
    def test_ctrl_01_valid_collaboration_accepts(self) -> None:
        result = self.run_attack("CTRL-01")
        self.assertEqual(result.outcome, ACCEPT, result.reason_codes)
        self.assertEqual(RECORDS["CTRL-01"].proof_calls, 2)
        self.assertEqual(RECORDS["CTRL-01"].cli_outcomes, ("VALID", "VALID"))

    def test_ctrl_02_accept_does_not_imply_dispatch(self) -> None:
        result = self.run_attack("CTRL-02", dimension=DIM_DISPATCH)
        self.assertEqual(result.outcome, ACCEPT)
        eligible, reason = self.dispatch_probe(result)
        self.assertFalse(eligible)
        self.assertIn("C8", reason)


class ManifestIntegrityAttacks(Ma09Base):
    def test_m01_signed_field_mutated(self) -> None:
        wire = self.manifest()
        signature = self.sign(wire)
        wire["parent_agent_commit"] = flip_hex(PARENT)
        result = self.run_attack("M-01", wire=wire, signature=signature)
        self.assertEqual(result.reason_codes, (REJECT_MANIFEST_SIGNATURE,))

    def test_m02_manifest_id_mutated(self) -> None:
        wire = self.manifest()
        signature = self.sign(wire)
        wire["manifest_id"] = "00000000-0000-4000-8000-000000000000"
        result = self.run_attack("M-02", wire=wire, signature=signature)
        self.assertEqual(result.reason_codes, (REJECT_MANIFEST_SIGNATURE,))

    def test_m03_signature_bit_flip(self) -> None:
        wire = self.manifest()
        signature = bytearray.fromhex(self.sign(wire))
        signature[3] ^= 0x80
        result = self.run_attack("M-03", wire=wire, signature=signature.hex())
        self.assertEqual(result.reason_codes, (REJECT_MANIFEST_SIGNATURE,))

    def test_m04_signature_truncated(self) -> None:
        wire = self.manifest()
        result = self.run_attack("M-04", wire=wire, signature=self.sign(wire)[:120])
        self.assertEqual(result.reason_codes, (REJECT_MANIFEST_MALFORMED,))

    def test_m05_expired(self) -> None:
        result = self.run_attack(
            "M-05", wire=self.manifest(not_before=NOW - 7200, expires_at=NOW - 60)
        )
        self.assertEqual(result.reason_codes, (REJECT_MANIFEST_EXPIRED,))

    def test_m06_not_yet_valid(self) -> None:
        result = self.run_attack(
            "M-06", wire=self.manifest(not_before=NOW + 60, expires_at=NOW + 7200)
        )
        self.assertEqual(result.reason_codes, (REJECT_MANIFEST_EXPIRED,))

    def test_m07_extra_participant(self) -> None:
        wire = self.manifest()
        wire["participant_count"] = 3
        wire["participants"] = list(wire["participants"]) + [
            dict(wire["participants"][1], child_agent_commit="dd" * 32)
        ]
        result = self.run_attack("M-07", wire=wire)
        self.assertEqual(result.outcome, REJECT)
        self.assertIn(
            result.reason_codes[0], (REJECT_MANIFEST_MALFORMED, REJECT_PARTICIPANT_COUNT)
        )

    def test_m08_missing_participant(self) -> None:
        wire = self.manifest()
        wire["participants"] = [wire["participants"][0]]
        result = self.run_attack("M-08", wire=wire)
        self.assertEqual(result.reason_codes, (REJECT_MANIFEST_MALFORMED,))

    def test_m09_participants_swapped(self) -> None:
        wire = self.manifest()
        wire["participants"] = list(reversed(wire["participants"]))
        result = self.run_attack("M-09", wire=wire)
        self.assertEqual(result.reason_codes, (REJECT_CHILD_AGENT_BINDING,))

    def test_m10_duplicate_child_identity(self) -> None:
        wire = self.manifest()
        wire["participants"][1] = dict(
            wire["participants"][1],
            child_agent_commit=self.pi_a["terminal_exec_agent_commit"],
        )
        result = self.run_attack("M-10", wire=wire)
        self.assertEqual(result.reason_codes, (REJECT_IDENTITY_COLLISION,))

    def test_m11_unknown_field(self) -> None:
        wire = self.manifest()
        wire["trusted_root_task_commit"] = self.root_commit
        result = self.run_attack("M-11", wire=wire)
        self.assertEqual(result.reason_codes, (REJECT_MANIFEST_MALFORMED,))

    def test_m12_unpinned_signer(self) -> None:
        result = self.run_attack(
            "M-12", wire=self.manifest(signer_key_id="rogue-signer")
        )
        self.assertEqual(result.reason_codes, (REJECT_SIGNER_NOT_PINNED,))
        self.assertEqual(RECORDS["M-12"].proof_calls, 0)

    def test_m13_smuggled_public_key(self) -> None:
        wire = self.manifest()
        signature = self.sign(wire)
        wire["signer_public_key"] = signer_key().public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        ).hex()
        result = self.run_attack("M-13", wire=wire, signature=signature)
        self.assertEqual(result.reason_codes, (REJECT_MANIFEST_MALFORMED,))


class RootTaskAuthorityAttacks(Ma09Base):
    def test_a01_unknown_ref(self) -> None:
        result = self.run_attack(
            "A-01",
            wire=self.manifest(web_root_task_ref="00000000-0000-4000-8000-000000000000"),
        )
        self.assertEqual(result.reason_codes, (REJECT_AUTHORITY,))

    def test_a02_commitment_replaced(self) -> None:
        result = self.run_attack(
            "A-02", wire=self.manifest(root_task_commit=flip_hex(self.root_commit))
        )
        self.assertEqual(result.reason_codes, (REJECT_ROOT_TASK,))

    def test_a03_child_b_pi2_mismatch(self) -> None:
        mutated = json.loads(json.dumps(self.request_b))
        mutated["r_auth_public_inputs"]["root_task_commit"] = flip_hex(
            self.pi_b["root_task_commit"]
        )
        result = self.run_attack("A-03", request_b=mutated)
        self.assertEqual(result.reason_codes, (REJECT_PROOF_REJECTED,))

    def test_a04_revoked_mapping(self) -> None:
        self.authority.revoke(ROOT_REF, reason="ma09 revoked")
        result = self.run_attack("A-04")
        self.assertEqual(result.reason_codes, (REJECT_AUTHORITY,))

    def test_a05_wrong_fr_length(self) -> None:
        mutated = json.loads(json.dumps(self.request_a))
        mutated["r_auth_public_inputs"]["root_task_commit"] = self.root_commit[:-2]
        result = self.run_attack("A-05", request_a=mutated)
        self.assertEqual(result.reason_codes, (REJECT_PROOF_REJECTED,))

    def test_a06_reissue_with_different_description(self) -> None:
        """Authority API experiment, recorded on its own dimension.

        The composition verifier is not involved: what is measured is whether the
        Authority refuses to rebind an already-issued reference.
        """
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
        code = raised.exception.code

        # The pre-existing mapping is unaffected: the Authority still returns it
        # and still pins the original commitment.
        self.authority.verify_proof_pi2(ROOT_REF, self.root_commit)

        _write(
            AttackRecord(
                attack_id="A-06",
                dimension=DIM_AUTHORITY_API,
                composition_outcome="NOT_APPLICABLE",
                composition_layer="",
                reason_codes=(code,),
                cli_outcomes=(),
                proof_calls=0,
                dispatch_state=DISPATCH_NOT_APPLICABLE,
                dispatch_reason=(
                    "no composition result was produced by this experiment, so "
                    "dispatch was neither attempted nor observed"
                ),
                note=(
                    "Authority API experiment: re-issue refused, original mapping "
                    "still validates via verify_proof_pi2"
                ),
            )
        )

    def test_a07_uppercase_fr(self) -> None:
        mutated = json.loads(json.dumps(self.request_a))
        mutated["r_auth_public_inputs"]["root_task_commit"] = self.root_commit.upper()
        result = self.run_attack("A-07", request_a=mutated)
        self.assertEqual(result.reason_codes, (REJECT_PROOF_REJECTED,))


class SixProofAttacks(Ma09Base):
    """Real Groth16 attacks: the composition claim is backed by the real CLI."""

    def _expect_cli(self, mutated: dict, expected: str, config: str = "a") -> None:
        counter = _CountingRunner()
        self.fresh_runner(config, counter)
        outcome = counter.inner.verify(
            canonical_child_request_bytes(mutated), OP_A
        ).outcome
        self.assertEqual(outcome, expected)

    def test_p01_r_auth_proof_flipped(self) -> None:
        mutated = json.loads(json.dumps(self.request_a))
        mutated["r_auth_proof"] = flip_b64(mutated["r_auth_proof"])
        self._expect_cli(mutated, "WIRE_ERROR")
        result = self.run_attack("P-01", request_a=mutated)
        self.assertEqual(result.reason_codes, (REJECT_PROOF_REJECTED,))

    def test_p02_o2_proof_flipped(self) -> None:
        mutated = json.loads(json.dumps(self.request_a))
        mutated["o2_proof"] = flip_b64(mutated["o2_proof"])
        self._expect_cli(mutated, "WIRE_ERROR")
        result = self.run_attack("P-02", request_a=mutated)
        self.assertEqual(result.reason_codes, (REJECT_PROOF_REJECTED,))

    def test_p03_b318_proof_flipped(self) -> None:
        mutated = json.loads(json.dumps(self.request_a))
        mutated["b318_proof"] = flip_b64(mutated["b318_proof"])
        self._expect_cli(mutated, "WIRE_ERROR")
        result = self.run_attack("P-03", request_a=mutated)
        self.assertEqual(result.reason_codes, (REJECT_PROOF_REJECTED,))

    def test_p04_unknown_vk_set(self) -> None:
        mutated = json.loads(json.dumps(self.request_a))
        mutated["vk_set_id"] = "vk-ma09-unknown"
        self._expect_cli(mutated, "UNKNOWN_VK_SET")
        result = self.run_attack("P-04", request_a=mutated)
        self.assertEqual(result.reason_codes, (REJECT_PROOF_REJECTED,))

    def test_p05_cross_config(self) -> None:
        """Child A is verified under child B's pinned configuration.

        The composition verifier itself is driven with the wrong configuration, so
        the recorded REJECT is the composition decision, not a rewritten row.
        """
        self._expect_cli(self.request_a, "PROOF_INVALID", config="b")
        result = self.run_attack("P-05", config_a="b")
        self.assertEqual(result.outcome, REJECT)
        self.assertEqual(result.reason_codes, (REJECT_PROOF_REJECTED,))
        # Child A is verified first and fails, so child B is never submitted.
        self.assertEqual(RECORDS["P-05"].cli_outcomes, ("PROOF_INVALID",))

    def test_p06_r_auth_pi2_changed(self) -> None:
        mutated = json.loads(json.dumps(self.request_a))
        mutated["r_auth_public_inputs"]["root_task_commit"] = flip_hex(
            self.pi_a["root_task_commit"]
        )
        self._expect_cli(mutated, "PROOF_INVALID")
        result = self.run_attack("P-06", request_a=mutated)
        self.assertEqual(result.reason_codes, (REJECT_PROOF_REJECTED,))

    def test_p07_o2_request_commit_changed(self) -> None:
        mutated = json.loads(json.dumps(self.request_a))
        mutated["o2_public_inputs"]["request_commit"] = flip_hex(
            mutated["o2_public_inputs"]["request_commit"]
        )
        self._expect_cli(mutated, "PROOF_INVALID")
        result = self.run_attack("P-07", request_a=mutated)
        self.assertEqual(result.reason_codes, (REJECT_PROOF_REJECTED,))

    def test_p08_b318_expected_o2_changed(self) -> None:
        mutated = json.loads(json.dumps(self.request_a))
        mutated["b318_public_inputs"]["expected_o2_request_commit"] = flip_hex(
            mutated["b318_public_inputs"]["expected_o2_request_commit"]
        )
        self._expect_cli(mutated, "PROOF_INVALID")
        result = self.run_attack("P-08", request_a=mutated)
        self.assertEqual(result.reason_codes, (REJECT_PROOF_REJECTED,))

    def test_p09_parent_agent_changed(self) -> None:
        mutated = json.loads(json.dumps(self.request_a))
        mutated["r_auth_public_inputs"]["parent_agent_commit"] = flip_hex(
            self.pi_a["parent_agent_commit"]
        )
        self._expect_cli(mutated, "PROOF_INVALID")
        result = self.run_attack("P-09", request_a=mutated)
        self.assertEqual(result.reason_codes, (REJECT_PROOF_REJECTED,))

    def test_p10_child_agent_changed(self) -> None:
        mutated = json.loads(json.dumps(self.request_a))
        mutated["r_auth_public_inputs"]["terminal_exec_agent_commit"] = flip_hex(
            self.pi_a["terminal_exec_agent_commit"]
        )
        self._expect_cli(mutated, "PROOF_INVALID")
        result = self.run_attack("P-10", request_a=mutated)
        self.assertEqual(result.reason_codes, (REJECT_PROOF_REJECTED,))

    def test_p11_grafted_r_auth_proof(self) -> None:
        mutated = json.loads(json.dumps(self.request_a))
        mutated["r_auth_proof"] = self.request_b["r_auth_proof"]
        mutated["r_auth_public_inputs"] = self.request_b["r_auth_public_inputs"]
        self._expect_cli(mutated, "PROOF_INVALID")
        result = self.run_attack("P-11", request_a=mutated)
        self.assertEqual(result.reason_codes, (REJECT_PROOF_REJECTED,))

    def test_p12_grafted_o2_proof(self) -> None:
        mutated = json.loads(json.dumps(self.request_a))
        mutated["o2_proof"] = self.request_b["o2_proof"]
        mutated["o2_public_inputs"] = self.request_b["o2_public_inputs"]
        self._expect_cli(mutated, "PROOF_INVALID")
        result = self.run_attack("P-12", request_a=mutated)
        self.assertEqual(result.reason_codes, (REJECT_PROOF_REJECTED,))

    def test_p13_o2_b318_proofs_swapped(self) -> None:
        mutated = json.loads(json.dumps(self.request_a))
        mutated["o2_proof"], mutated["b318_proof"] = (
            mutated["b318_proof"],
            mutated["o2_proof"],
        )
        self._expect_cli(mutated, "PROOF_INVALID")
        result = self.run_attack("P-13", request_a=mutated)
        self.assertEqual(result.reason_codes, (REJECT_PROOF_REJECTED,))

    def test_p14_decimal_fr_encoding(self) -> None:
        mutated = json.loads(json.dumps(self.request_a))
        mutated["r_auth_public_inputs"]["terminal_requested_cost"] = "1"
        self._expect_cli(mutated, "WIRE_ERROR")
        result = self.run_attack("P-14", request_a=mutated)
        self.assertEqual(result.reason_codes, (REJECT_PROOF_REJECTED,))


class ExecutionBindingAttacks(Ma09Base):
    def test_e01_envelope_id_replaced(self) -> None:
        # The envelope id is not covered by any proof input, so both proofs stay
        # valid; only the operation-id / fingerprint binding can catch this.
        wire = self.manifest()
        mutated = json.loads(json.dumps(self.request_a))
        mutated["authorization_request_id"] = SWAPPED_OP
        result = self.run_attack("E-01", wire=wire, request_a=mutated)
        self.assertEqual(result.reason_codes, (REJECT_CHILD_OPERATION_ID,))
        self.assertEqual(RECORDS["E-01"].cli_outcomes, ("VALID", "VALID"))

    def test_e02_operation_id_replaced(self) -> None:
        wire = self.manifest()
        wire["execution_binding"]["child_operation_ids"] = [SWAPPED_OP, OP_B]
        result = self.run_attack("E-02", wire=wire)
        self.assertEqual(result.reason_codes, (REJECT_CHILD_OPERATION_ID,))

    def test_e03_fingerprint_replaced(self) -> None:
        wire = self.manifest()
        wire["execution_binding"]["child_request_fingerprints"] = ["00" * 32, "11" * 32]
        result = self.run_attack("E-03", wire=wire)
        self.assertEqual(result.reason_codes, (REJECT_CHILD_FINGERPRINT,))

    def test_e04_requests_swapped(self) -> None:
        result = self.run_attack(
            "E-04", request_a=self.request_b, request_b=self.request_a
        )
        self.assertEqual(result.outcome, REJECT)
        self.assertEqual(result.reason_codes, (REJECT_PROOF_REJECTED,))

    def test_e05_mutation_during_cli_call(self) -> None:
        """Snapshot immutability control: the correct outcome is ACCEPT.

        A wrapper mutates the caller's mapping *after* the composition verifier has
        serialised the request but *before* the real CLI sees those bytes. The
        verified bytes must still be the pre-mutation snapshot.
        """
        pristine = canonical_child_request_bytes(self.request_a)
        pristine_fingerprint = child_request_fingerprint(self.request_a)
        wire = self.manifest()
        mutated_flag = {"done": False}

        def mutate() -> None:
            mutated_flag["done"] = True
            self.request_a["r_auth_proof"] = flip_b64(self.request_a["r_auth_proof"])

        counter_a = _CountingRunner()
        self.fresh_runner("a", counter_a)
        mutator = _InFlightMutator(counter_a, mutate)
        counter_b = _CountingRunner()
        self.fresh_runner("b", counter_b)
        verifier = self.make_verifier(mutator, counter_b)

        result = verifier.verify(
            manifest=wire,
            manifest_signature=self.sign(wire),
            child_a=ChildProofBundle(OP_A, self.request_a),
            child_b=ChildProofBundle(OP_B, self.request_b),
        )
        self.assertTrue(mutated_flag["done"], "the mutation must happen during the call")
        self.assertEqual(result.outcome, ACCEPT, result.reason_codes)
        # The CLI verified exactly the snapshot bytes.
        self.assertEqual(mutator.received[0], pristine)
        self.assertEqual(counter_a.payloads[0], pristine)
        # The same bytes reproduce the fingerprint bound by the manifest.
        self.assertEqual(
            hashlib.sha256(
                b"P6_C_2_2_CHILD_REQUEST_FINGERPRINT_V1" + b"\x00" + counter_a.payloads[0]
            ).hexdigest(),
            pristine_fingerprint,
        )
        # And the caller's mapping really did change afterwards.
        self.assertNotEqual(child_request_fingerprint(self.request_a), pristine_fingerprint)

        self.record(
            "E-05",
            DIM_SNAPSHOT,
            result=result,
            cli_outcomes=tuple(counter_a.outcomes + counter_b.outcomes),
            proof_calls=counter_a.calls + counter_b.calls,
            note=(
                "in-flight mapping mutation cannot change the verified bytes; "
                "ACCEPT here is the correct outcome for a snapshot control"
            ),
        )

    def test_e06_duplicate_fingerprint(self) -> None:
        wire = self.manifest()
        fingerprints = wire["execution_binding"]["child_request_fingerprints"]
        wire["execution_binding"]["child_request_fingerprints"] = [
            fingerprints[0],
            fingerprints[0],
        ]
        result = self.run_attack("E-06", wire=wire)
        self.assertEqual(result.reason_codes, (REJECT_EXECUTION_BINDING,))

    def test_e07_collaboration_operation_id_changed(self) -> None:
        wire = self.manifest()
        signature = self.sign(wire)
        wire["execution_binding"]["collaboration_operation_id"] = (
            "33333333-3333-4333-8333-333333333333"
        )
        result = self.run_attack("E-07", wire=wire, signature=signature)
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
        result = self.run_attack("C-01", dimension=DIM_DISPATCH, delegations=forged)
        self.assertEqual(result.outcome, ACCEPT)
        self.assertTrue(result.authorization_reference_binding_checked)
        eligible, reason = self.dispatch_probe(result)
        self.assertFalse(eligible)
        self.assertIn("C8", reason)

    def test_c02_no_delegations(self) -> None:
        result = self.run_attack("C-02", dimension=DIM_DISPATCH)
        self.assertEqual(result.outcome, ACCEPT)
        self.assertFalse(result.authorization_reference_binding_checked)
        self.assertFalse(self.dispatch_probe(result)[0])

    def test_c03_accept_then_dispatch(self) -> None:
        result = self.run_attack("C-03", dimension=DIM_DISPATCH)
        with self.assertRaises(CompositionNotDispatchEligible):
            result.require_dispatch_eligible()

    def test_c04_caller_invented_enable_flag(self) -> None:
        from online_budget import collaboration_composition as module

        result = self.run_attack("C-04", dimension=DIM_DISPATCH)
        for name in (
            "C8_DELEGATION_AUTHENTICITY_INTEGRATED",
            "C8_INTEGRATED",
            "c8_integrated",
        ):
            setattr(module, name, True)
            try:
                with self.assertRaises(CompositionNotDispatchEligible):
                    result.require_dispatch_eligible()
            finally:
                delattr(module, name)


class MatrixIntegrityTests(Ma09Base):
    def test_zz_matrix_matches_actual_execution(self) -> None:
        declared = {spec.attack_id for spec in ATTACK_MATRIX}
        self.assertEqual(declared - set(RECORDS), set(), "declared attacks that never ran")
        for spec in ATTACK_MATRIX:
            entry = RECORDS[spec.attack_id]
            with self.subTest(attack=spec.attack_id):
                # -- evidence dimension ----------------------------------
                self.assertEqual(entry.dimension, spec.dimension)

                # -- composition dimension -------------------------------
                if spec.dimension == DIM_COMPOSITION:
                    self.assertEqual(entry.composition_outcome, spec.expect_outcome)
                    if spec.expect_outcome == REJECT:
                        self.assertEqual(entry.composition_layer, spec.expect_layer)
                        self.assertTrue(entry.reason_codes)
                    if spec.expect_outcome == ACCEPT:
                        self.assertEqual(entry.reason_codes, ())
                elif spec.dimension == DIM_SNAPSHOT:
                    self.assertEqual(entry.composition_outcome, ACCEPT)
                elif spec.dimension == DIM_AUTHORITY_API:
                    self.assertEqual(entry.composition_outcome, "NOT_APPLICABLE")
                    self.assertEqual(entry.composition_layer, "")
                    self.assertTrue(entry.reason_codes)
                elif spec.dimension == DIM_DISPATCH:
                    self.assertEqual(entry.composition_outcome, ACCEPT)

                # -- CLI evidence must agree with the proof-call count ----
                self.assertEqual(entry.proof_calls, len(entry.cli_outcomes))
                self.assertLessEqual(entry.proof_calls, 2)
                if entry.proof_calls == 0:
                    self.assertEqual(entry.cli_outcomes, ())
                else:
                    self.assertTrue(entry.cli_outcomes)

                # -- dispatch dimension ----------------------------------
                self.assertIn(
                    entry.dispatch_state,
                    (DISPATCH_REFUSED, DISPATCH_PERMITTED, DISPATCH_NOT_APPLICABLE),
                )
                if spec.dimension == DIM_AUTHORITY_API:
                    # No composition result existed, so dispatch was never
                    # attempted and must not be reported as a refusal.
                    self.assertEqual(entry.dispatch_state, DISPATCH_NOT_APPLICABLE)
                    self.assertEqual(entry.cli_outcomes, ())
                    self.assertEqual(entry.proof_calls, 0)
                else:
                    self.assertEqual(entry.dispatch_state, DISPATCH_REFUSED)
                    self.assertTrue(entry.dispatch_reason)

    def test_zzz_every_row_is_written_exactly_once(self) -> None:
        """No row may be produced twice, so no result can be rewritten in place."""
        self.assertEqual(len(WRITES), len(ATTACK_MATRIX))
        for attack_id, count in WRITES.items():
            with self.subTest(attack=attack_id):
                self.assertEqual(count, 1)
        # The tokens are assembled at runtime so the guard cannot match itself.
        body = Path(__file__).read_text(encoding="utf-8").split('"""', 2)[-1]
        for forbidden in ("outcome" + "_override", "layer" + "_override"):
            with self.subTest(parameter=forbidden):
                self.assertNotIn(forbidden + "=", body)

    def test_zzzz_emit_matrix_artifact(self) -> None:
        rows = [
            "| Attack | Dimension | Composition | Layer | Reason codes | CLI verdicts | Proof calls | Dispatch | Note |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
        for spec in ATTACK_MATRIX:
            entry = RECORDS[spec.attack_id]
            rows.append(
                f"| {entry.attack_id} | {entry.dimension} | {entry.composition_outcome} | "
                f"{entry.composition_layer or '-'} | "
                f"`{','.join(entry.reason_codes) or '-'}` | "
                f"{','.join(entry.cli_outcomes) or '-'} | {entry.proof_calls} | "
                f"{entry.dispatch_state} | "
                f"{spec.mutation}{('; ' + entry.note) if entry.note else ''} |"
            )
        target = Path(os.environ.get("TEMP", ".")) / "p6c23_matrix.md"
        target.write_text("\n".join(rows) + "\n", encoding="utf-8")
        self.assertEqual(len(RECORDS), len(ATTACK_MATRIX))
        self.assertTrue(target.exists())
