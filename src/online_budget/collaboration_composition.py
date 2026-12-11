"""P6-C-2-2 Dual-Group Three-Proof Composition Verifier.

The frozen Multi-Agent model (``research/p6/P6_C_1_MULTI_AGENT_MODEL.md``
sections 4.1-4.5 and 6) requires that one collaboration is authorised only when
*two* children each hold their own valid three-proof bundle for the *same*
trusted root task and the *same* parent agent, with each child individually
bound to its own subtask, assignment and agent identity.

This module implements that decision. It does not re-implement Groth16: each
child's three proofs are verified by the existing ``ProofCliRunner`` (one
official Rust CLI process per child), and the composition layer consumes the
resulting public inputs.

What this module does:

1. Strictly parses a :class:`CollaborationManifest` wire object and verifies its
   Ed25519 signature against a deployment-pinned signer key set. The request can
   never contribute its own public key as a trust root.
2. Runs the existing three-proof verifier once per child and requires both to
   return ``VALID`` (each group therefore keeps its own six cross-proof
   equality checks plus one trusted root anchor comparison).
3. Performs the cross-group checks: equal root task, equal parent agent,
   per-child child/subtask/assignment binding, pairwise distinct identities,
   distinct subtasks and assignments, and an exact 2-of-2 participant set.
4. Binds the signed ``execution_binding`` to the requests that were actually
   verified: each child's operation id and request fingerprint are recomputed
   from the submitted request and compared positionally with the manifest.
5. Re-verifies the root task binding against the P6-C-2-1 Trusted Root Task
   Mapping Authority for *each* child independently.

Wire encoding note: section 4.1 freezes the manifest *fields* but not a wire
encoding. This module fixes one explicitly: a versioned, domain-separated,
length-prefixed binary preimage (see :func:`manifest_signed_bytes`) shared by the
signature and the manifest digest, with fixed test vectors. Nothing about the
encoding is implicit.

Result semantics are binary: ``ACCEPT`` only when every check passes, otherwise
``REJECT`` with stable reason codes. "Six proofs verified" alone never implies
"collaboration accepted".

Explicitly not claimed here: cross-database atomicity, atomicity of child
external effects, race-free revocation-to-dispatch, or one-time consumption of
``manifest_nonce``. Those belong to later state and attack stages.

Also not claimed: authenticity of the ``authorization_reference`` delegations
(C8). This module accepts an optional :class:`ParentDelegationContext` per child
and checks it against the manifest and proofs, but that is a *field binding*
check only: ``ParentDelegationContext`` is ordinary data any caller can build, so
a match says nothing about Registry signature, validity window or revocation.
The result therefore reports ``authorization_reference_binding_checked`` and
never "verified", and :meth:`CompositionResult.require_dispatch_eligible` refuses
every result while :data:`C8_DELEGATION_AUTHENTICITY_INTEGRATED` is ``False``.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
import uuid
from dataclasses import dataclass
from typing import Any, Callable, Final, Mapping, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .root_task_mapping_authority import (
    RootTaskMappingAuthority,
    RootTaskMappingError,
)

__all__ = [
    "ACCEPT",
    "C8_DELEGATION_AUTHENTICITY_INTEGRATED",
    "CHILD_LAYOUTS",
    "CHILD_REQUEST_FINGERPRINT_DOMAIN",
    "MANIFEST_DIGEST_DOMAIN",
    "MANIFEST_SCHEMA_VERSION",
    "MANIFEST_SIGNATURE_DOMAIN",
    "PI_ASSIGNMENT",
    "PI_CHILD_AGENT",
    "PI_PARENT_AGENT",
    "PI_ROOT_TASK",
    "PI_SUBTASK",
    "REJECT",
    "REJECT_ASSIGNMENT_BINDING",
    "REJECT_AUTHORITY",
    "REJECT_CHILD_AGENT_BINDING",
    "REJECT_CHILD_FINGERPRINT",
    "REJECT_CHILD_OPERATION_ID",
    "REJECT_DELEGATION",
    "REJECT_EXECUTION_BINDING",
    "REJECT_IDENTITY_COLLISION",
    "REJECT_MANIFEST_EXPIRED",
    "REJECT_MANIFEST_MALFORMED",
    "REJECT_MANIFEST_SIGNATURE",
    "REJECT_PARENT_AGENT",
    "REJECT_PARTICIPANT_COUNT",
    "REJECT_PROOF_REJECTED",
    "REJECT_PROOF_RUNTIME",
    "REJECT_ROOT_TASK",
    "REJECT_SIGNER_NOT_PINNED",
    "REJECT_SUBTASK_BINDING",
    "REJECT_SUBTASK_NOT_UNIQUE",
    "ChildProofBundle",
    "CollaborationCompositionVerifier",
    "CollaborationManifest",
    "CompositionCheck",
    "CompositionNotDispatchEligible",
    "CompositionResult",
    "ExecutionBinding",
    "ManifestParticipant",
    "ParentDelegationContext",
    "PinnedCollaborationSigner",
    "PinnedCollaborationSigners",
    "canonical_child_request_bytes",
    "child_request_fingerprint",
    "child_request_operation_id",
    "manifest_digest",
    "manifest_signed_bytes",
]

ACCEPT: Final[str] = "ACCEPT"
REJECT: Final[str] = "REJECT"

MANIFEST_SCHEMA_VERSION: Final[int] = 1
MANIFEST_SIGNATURE_DOMAIN: Final[bytes] = b"P6_C_2_2_COLLABORATION_MANIFEST_V1"
MANIFEST_DIGEST_DOMAIN: Final[bytes] = b"P6_C_2_2_COLLABORATION_MANIFEST_DIGEST_V1"
CHILD_REQUEST_FINGERPRINT_DOMAIN: Final[bytes] = (
    b"P6_C_2_2_CHILD_REQUEST_FINGERPRINT_V1"
)
EXPECTED_PARTICIPANT_COUNT: Final[int] = 2

# C8 is the requirement that the two ParentDelegation credentials are verified
# by the Registry (signature, validity window, revocation). That verification is
# not part of this module, so the constant stays False and
# CompositionResult.require_dispatch_eligible() refuses every result. Flip it
# only together with the real Runtime wiring, never to make a test pass.
C8_DELEGATION_AUTHENTICITY_INTEGRATED: Final[bool] = False

# 0-based positions of `RAuthPublicInputs::as_vec()`. These are vector indices,
# not the 1-based logical input numbers, and must not be mixed.
PI_ROOT_TASK: Final[int] = 2
PI_SUBTASK: Final[int] = 3
PI_ASSIGNMENT: Final[int] = 4
PI_PARENT_AGENT: Final[int] = 6
PI_CHILD_AGENT: Final[int] = 15

CHILD_LAYOUTS: Final[tuple[str, str]] = ("child_a", "child_b")

REJECT_MANIFEST_MALFORMED: Final[str] = "MANIFEST_MALFORMED"
REJECT_MANIFEST_SIGNATURE: Final[str] = "MANIFEST_SIGNATURE_INVALID"
REJECT_SIGNER_NOT_PINNED: Final[str] = "SIGNER_NOT_PINNED"
REJECT_MANIFEST_EXPIRED: Final[str] = "MANIFEST_OUTSIDE_VALIDITY_WINDOW"
REJECT_PARTICIPANT_COUNT: Final[str] = "PARTICIPANT_COUNT_INVALID"
REJECT_IDENTITY_COLLISION: Final[str] = "IDENTITY_COLLISION"
REJECT_SUBTASK_NOT_UNIQUE: Final[str] = "SUBTASK_NOT_UNIQUE"
REJECT_EXECUTION_BINDING: Final[str] = "EXECUTION_BINDING_INVALID"
REJECT_CHILD_OPERATION_ID: Final[str] = "CHILD_OPERATION_ID_MISMATCH"
REJECT_CHILD_FINGERPRINT: Final[str] = "CHILD_REQUEST_FINGERPRINT_MISMATCH"
REJECT_DELEGATION: Final[str] = "AUTHORIZATION_REFERENCE_MISMATCH"
REJECT_PROOF_REJECTED: Final[str] = "THREE_PROOF_REJECTED"
REJECT_PROOF_RUNTIME: Final[str] = "THREE_PROOF_RUNTIME_FAILURE"
REJECT_ROOT_TASK: Final[str] = "ROOT_TASK_MISMATCH"
REJECT_PARENT_AGENT: Final[str] = "PARENT_AGENT_MISMATCH"
REJECT_CHILD_AGENT_BINDING: Final[str] = "CHILD_AGENT_BINDING_MISMATCH"
REJECT_SUBTASK_BINDING: Final[str] = "SUBTASK_BINDING_MISMATCH"
REJECT_ASSIGNMENT_BINDING: Final[str] = "ASSIGNMENT_BINDING_MISMATCH"
REJECT_AUTHORITY: Final[str] = "ROOT_TASK_AUTHORITY_REJECTED"

_MAX_REF = 256
_HEX32 = re.compile(r"^[0-9a-f]{64}$")
_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_FORBIDDEN = frozenset(b'"\\')

_MANIFEST_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "schema_version",
        "manifest_id",
        "signer_key_id",
        "manifest_nonce",
        "not_before",
        "expires_at",
        "root_task_commit",
        "web_root_task_ref",
        "parent_agent_commit",
        "participant_count",
        "execution_binding",
        "participants",
    }
)
_BINDING_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "collaboration_operation_id",
        "child_operation_ids",
        "child_request_fingerprints",
    }
)
_PARTICIPANT_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "child_agent_commit",
        "subtask_commit",
        "assignment_commit",
        "authorization_reference",
    }
)


class ManifestFormatError(ValueError):
    """Raised while parsing a manifest; mapped to ``MANIFEST_MALFORMED``."""


def _bad(message: str) -> ManifestFormatError:
    return ManifestFormatError(message)


def _u32(out: list[bytes], value: int) -> None:
    out.append(value.to_bytes(4, "big"))


def _lp(out: list[bytes], value: str) -> None:
    raw = value.encode("utf-8")
    _u32(out, len(raw))
    out.append(raw)


def _u64(out: list[bytes], value: int) -> None:
    out.append(value.to_bytes(8, "big"))


def _text(name: str, value: object, *, maximum: int = _MAX_REF) -> str:
    if not isinstance(value, str):
        raise _bad(f"{name} must be a string")
    raw = value.encode("utf-8")
    if not raw or len(raw) > maximum:
        raise _bad(f"{name} must be 1..{maximum} bytes")
    for byte in raw:
        if byte < 0x20 or byte > 0x7E or byte in _FORBIDDEN:
            raise _bad(f"{name} must be printable ASCII without quotes or backslashes")
    return value


def _hex32(name: str, value: object) -> str:
    if not isinstance(value, str) or not _HEX32.fullmatch(value):
        raise _bad(f"{name} must be 64 lowercase hex characters")
    return value


def _uuid(name: str, value: object) -> str:
    if not isinstance(value, str) or not _UUID_RE.fullmatch(value):
        raise _bad(f"{name} must be a canonical lowercase UUID")
    return value


def _uint(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise _bad(f"{name} must be an unsigned integer")
    if not 0 <= value < (1 << 64):
        raise _bad(f"{name} must fit in u64")
    return value


def _strict(payload: object, allowed: frozenset[str], where: str) -> Mapping[str, Any]:
    if not isinstance(payload, Mapping):
        raise _bad(f"{where} must be an object")
    unknown = set(payload) - allowed
    if unknown:
        raise _bad(f"{where} contains unknown fields: {sorted(unknown)}")
    missing = allowed - set(payload)
    if missing:
        raise _bad(f"{where} is missing required fields: {sorted(missing)}")
    return payload


def _exact_sequence(payload: object, length: int, where: str) -> Sequence[Any]:
    if not isinstance(payload, (list, tuple)) or len(payload) != length:
        raise _bad(f"{where} must be a list of exactly {length} entries")
    return payload


@dataclass(frozen=True)
class ManifestParticipant:
    child_agent_commit: str
    subtask_commit: str
    assignment_commit: str
    authorization_reference: str


@dataclass(frozen=True)
class ExecutionBinding:
    collaboration_operation_id: str
    child_operation_ids: tuple[str, str]
    child_request_fingerprints: tuple[str, str]


@dataclass(frozen=True)
class CollaborationManifest:
    """Parsed manifest. Holds no authority of its own: verification is a call."""

    manifest_id: str
    signer_key_id: str
    manifest_nonce: str
    not_before: int
    expires_at: int
    root_task_commit: str
    web_root_task_ref: str
    parent_agent_commit: str
    execution_binding: ExecutionBinding
    participants: tuple[ManifestParticipant, ManifestParticipant]
    schema_version: int = MANIFEST_SCHEMA_VERSION

    @property
    def participant_count(self) -> int:
        return len(self.participants)


def parse_manifest(payload: object) -> CollaborationManifest:
    """Strictly parse the manifest wire object; unknown fields are rejected."""

    body = _strict(payload, _MANIFEST_FIELDS, "manifest")
    schema_version = _uint("schema_version", body["schema_version"])
    if schema_version != MANIFEST_SCHEMA_VERSION:
        raise _bad(f"unsupported schema_version {schema_version}")

    binding = _strict(body["execution_binding"], _BINDING_FIELDS, "execution_binding")
    operation_ids = _exact_sequence(
        binding["child_operation_ids"], EXPECTED_PARTICIPANT_COUNT, "child_operation_ids"
    )
    fingerprints = _exact_sequence(
        binding["child_request_fingerprints"],
        EXPECTED_PARTICIPANT_COUNT,
        "child_request_fingerprints",
    )

    raw_participants = _exact_sequence(
        body["participants"], EXPECTED_PARTICIPANT_COUNT, "participants"
    )
    participants = []
    for index, item in enumerate(raw_participants):
        entry = _strict(item, _PARTICIPANT_FIELDS, f"participants[{index}]")
        participants.append(
            ManifestParticipant(
                child_agent_commit=_hex32(
                    f"participants[{index}].child_agent_commit", entry["child_agent_commit"]
                ),
                subtask_commit=_hex32(
                    f"participants[{index}].subtask_commit", entry["subtask_commit"]
                ),
                assignment_commit=_hex32(
                    f"participants[{index}].assignment_commit", entry["assignment_commit"]
                ),
                authorization_reference=_text(
                    f"participants[{index}].authorization_reference",
                    entry["authorization_reference"],
                ),
            )
        )

    participant_count = _uint("participant_count", body["participant_count"])
    if participant_count != EXPECTED_PARTICIPANT_COUNT:
        raise _bad("participant_count must be exactly 2")
    if len(participants) != participant_count:
        raise _bad("participants length does not equal participant_count")

    not_before = _uint("not_before", body["not_before"])
    expires_at = _uint("expires_at", body["expires_at"])
    if expires_at <= not_before:
        raise _bad("expires_at must be greater than not_before")

    return CollaborationManifest(
        manifest_id=_uuid("manifest_id", body["manifest_id"]),
        signer_key_id=_text("signer_key_id", body["signer_key_id"], maximum=128),
        manifest_nonce=_hex32("manifest_nonce", body["manifest_nonce"]),
        not_before=not_before,
        expires_at=expires_at,
        root_task_commit=_hex32("root_task_commit", body["root_task_commit"]),
        web_root_task_ref=_uuid("web_root_task_ref", body["web_root_task_ref"]),
        parent_agent_commit=_hex32("parent_agent_commit", body["parent_agent_commit"]),
        execution_binding=ExecutionBinding(
            collaboration_operation_id=_uuid(
                "collaboration_operation_id", binding["collaboration_operation_id"]
            ),
            child_operation_ids=tuple(
                _uuid(f"child_operation_ids[{index}]", value)
                for index, value in enumerate(operation_ids)
            ),
            child_request_fingerprints=tuple(
                _hex32(f"child_request_fingerprints[{index}]", value)
                for index, value in enumerate(fingerprints)
            ),
        ),
        participants=(participants[0], participants[1]),
        schema_version=schema_version,
    )


def manifest_signed_bytes(manifest: CollaborationManifest) -> bytes:
    """Canonical, domain-separated, length-prefixed signed preimage.

    Layout (no padding, no trailing bytes)::

        SIGNATURE_DOMAIN || 0x00 || u8(schema_version)
        || u32be(len)||manifest_id
        || u32be(len)||signer_key_id
        || u32be(len)||manifest_nonce
        || u64be(not_before) || u64be(expires_at)
        || root_task_commit(32 raw) || u32be(len)||web_root_task_ref
        || parent_agent_commit(32 raw)
        || u8(participant_count)
        || u32be(len)||collaboration_operation_id
        || repeat(u32be(len)||child_operation_id)      x2
        || repeat(child_request_fingerprint(32 raw))   x2
        || repeat(u32be(len)||child_agent_commit 32 raw
                  || u32be(len)||subtask_commit 32 raw
                  || u32be(len)||assignment_commit 32 raw
                  || u32be(len)||authorization_reference)  x2
    """

    out: list[bytes] = [
        MANIFEST_SIGNATURE_DOMAIN,
        b"\x00",
        bytes((manifest.schema_version,)),
    ]
    _lp(out, manifest.manifest_id)
    _lp(out, manifest.signer_key_id)
    _lp(out, manifest.manifest_nonce)
    _u64(out, manifest.not_before)
    _u64(out, manifest.expires_at)
    out.append(bytes.fromhex(manifest.root_task_commit))
    _lp(out, manifest.web_root_task_ref)
    out.append(bytes.fromhex(manifest.parent_agent_commit))
    out.append(bytes((manifest.participant_count,)))
    _lp(out, manifest.execution_binding.collaboration_operation_id)
    for operation_id in manifest.execution_binding.child_operation_ids:
        _lp(out, operation_id)
    for fingerprint in manifest.execution_binding.child_request_fingerprints:
        out.append(bytes.fromhex(fingerprint))
    for participant in manifest.participants:
        out.append(bytes.fromhex(participant.child_agent_commit))
        out.append(bytes.fromhex(participant.subtask_commit))
        out.append(bytes.fromhex(participant.assignment_commit))
        _lp(out, participant.authorization_reference)
    return b"".join(out)


def manifest_digest(manifest: CollaborationManifest) -> str:
    """``SHA-256`` over the domain-separated signed preimage, lowercase hex."""

    return hashlib.sha256(
        MANIFEST_DIGEST_DOMAIN + b"\x00" + manifest_signed_bytes(manifest)
    ).hexdigest()


def canonical_child_request_bytes(request: Mapping[str, Any]) -> bytes:
    """Canonical serialization of a child request.

    This is byte-for-byte the serialization ``ProofCliRunner`` sends to the CLI
    (``sort_keys=True``, ``separators=(",", ":")``, UTF-8, no ASCII escaping), so
    a fingerprint taken over these bytes commits to exactly what was verified.
    """

    if not isinstance(request, Mapping):
        raise ManifestFormatError("child request must be a mapping")
    try:
        return json.dumps(
            dict(request),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ManifestFormatError(f"child request is not serializable: {exc}") from None


def child_request_fingerprint(request: Mapping[str, Any]) -> str:
    """Domain-separated ``SHA-256`` over the canonical child request bytes."""

    return hashlib.sha256(
        CHILD_REQUEST_FINGERPRINT_DOMAIN
        + b"\x00"
        + canonical_child_request_bytes(request)
    ).hexdigest()


def child_request_operation_id(request: Mapping[str, Any]) -> str:
    """The child sub-operation id carried by the request envelope."""

    if not isinstance(request, Mapping):
        raise ManifestFormatError("child request must be a mapping")
    value = request.get("authorization_request_id")
    if not isinstance(value, str) or not _UUID_RE.fullmatch(value):
        raise ManifestFormatError(
            "child request authorization_request_id must be a canonical lowercase UUID"
        )
    return value


@dataclass(frozen=True)
class PinnedCollaborationSigner:
    """One deployment-pinned collaboration authorisation key."""

    key_id: str
    public_key: Ed25519PublicKey
    not_before: int = 0
    not_after: int = (1 << 63) - 1
    revoked_at: int | None = None


class PinnedCollaborationSigners:
    """Pinned signer key set. A request-supplied key is never a trust root."""

    def __init__(self, signers: Sequence[PinnedCollaborationSigner]) -> None:
        if not signers:
            raise ValueError("at least one pinned collaboration signer is required")
        table: dict[str, PinnedCollaborationSigner] = {}
        for signer in signers:
            if not isinstance(signer, PinnedCollaborationSigner):
                raise TypeError("signers must be PinnedCollaborationSigner instances")
            if signer.key_id in table:
                raise ValueError(f"duplicate pinned signer key_id {signer.key_id}")
            table[signer.key_id] = signer
        self._table = table

    def get(self, key_id: str) -> PinnedCollaborationSigner | None:
        return self._table.get(key_id)

    def __len__(self) -> int:
        return len(self._table)


@dataclass(frozen=True)
class ChildProofBundle:
    """One child's three-proof request plus the id used for the CLI call."""

    request_id: str
    request: Mapping[str, Any]

    def __post_init__(self) -> None:
        if not isinstance(self.request_id, str):
            raise TypeError("request_id must be a string")
        if not isinstance(self.request, Mapping):
            raise TypeError("request must be a mapping")


@dataclass(frozen=True)
class ParentDelegationContext:
    """Caller-supplied delegation fields for one child.

    This is plain data: any caller can construct one, so a matching context
    proves **only** that the manifest and the proofs agree on these three
    values. It says nothing about whether the delegation credential was ever
    signed by the Registry, is within its validity window, or has been revoked.
    Do not treat this object as evidence of delegation authenticity.
    """

    authorization_reference: str
    parent_agent_commit: str
    child_agent_commit: str


@dataclass(frozen=True)
class CompositionCheck:
    name: str
    passed: bool
    detail: str = ""


@dataclass(frozen=True)
class CompositionResult:
    outcome: str
    checks: tuple[CompositionCheck, ...] = ()
    reason_codes: tuple[str, ...] = ()
    manifest_digest: str | None = None
    root_task_commit: str | None = None
    child_public_inputs: tuple[Mapping[str, Any], ...] = ()
    authorization_reference_binding_checked: bool = False

    @property
    def accepted(self) -> bool:
        return self.outcome == ACCEPT

    def failed_checks(self) -> tuple[CompositionCheck, ...]:
        return tuple(check for check in self.checks if not check.passed)

    def require_dispatch_eligible(self) -> None:
        """Gate for any future Runtime entry point. Currently refuses everything.

        ``authorization_reference_binding_checked`` only means the manifest,
        the proofs and the caller-supplied delegation fields agree. It is *not*
        delegation authenticity: Registry signature, validity window and
        revocation are checked by the Runtime's delegation verifier, which is not
        wired into this module yet. While
        :data:`C8_DELEGATION_AUTHENTICITY_INTEGRATED` is ``False`` this method
        refuses every result, including ``ACCEPT`` with matching contexts.
        """

        if self.outcome != ACCEPT:
            raise CompositionNotDispatchEligible(
                "composition outcome is not ACCEPT: " + ",".join(self.reason_codes)
            )
        if not C8_DELEGATION_AUTHENTICITY_INTEGRATED:
            raise CompositionNotDispatchEligible(
                "C8 delegation authenticity is not integrated: field binding "
                "alone cannot authorise dispatch"
            )
        if not self.authorization_reference_binding_checked:
            raise CompositionNotDispatchEligible(
                "authorization reference fields were not bound to the manifest"
            )


class CompositionNotDispatchEligible(RuntimeError):
    """Raised by :meth:`CompositionResult.require_dispatch_eligible`."""


class _Rejected(Exception):
    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


class CollaborationCompositionVerifier:
    """Decides whether two three-proof bundles form one authorised collaboration.

    ``proof_runner`` is the existing :class:`web.proof_cli.ProofCliRunner`. A
    single runner can be supplied, or a mapping keyed by ``"child_a"`` /
    ``"child_b"`` when each child has its own server-pinned configuration (for
    example two different signed Root Records). Either way the proof bundle
    never supplies a VK.
    """

    def __init__(
        self,
        *,
        signers: PinnedCollaborationSigners,
        authority: RootTaskMappingAuthority,
        proof_runner: Any,
        clock: Callable[[], int] | None = None,
    ) -> None:
        if not isinstance(signers, PinnedCollaborationSigners):
            raise TypeError("signers must be PinnedCollaborationSigners")
        if not isinstance(authority, RootTaskMappingAuthority):
            raise TypeError("authority must be a RootTaskMappingAuthority")
        if isinstance(proof_runner, Mapping):
            missing = [label for label in CHILD_LAYOUTS if label not in proof_runner]
            if missing:
                raise TypeError(f"proof_runner is missing runners for {missing}")
            runners = {label: proof_runner[label] for label in CHILD_LAYOUTS}
            for label, runner in runners.items():
                if not hasattr(runner, "verify"):
                    raise TypeError(f"proof_runner[{label}] must expose verify()")
        elif hasattr(proof_runner, "verify"):
            runners = {label: proof_runner for label in CHILD_LAYOUTS}
        else:
            raise TypeError("proof_runner must expose verify(request, request_id)")
        self._signers = signers
        self._authority = authority
        self._runners = runners
        self._clock = clock or (lambda: int(time.time()))

    # -- manifest ---------------------------------------------------------

    def _verify_manifest(
        self, manifest_wire: object, signature: object
    ) -> tuple[CollaborationManifest, str]:
        try:
            manifest = parse_manifest(manifest_wire)
        except ManifestFormatError as exc:
            raise _Rejected(REJECT_MANIFEST_MALFORMED, str(exc)) from None

        # Ed25519 signatures are 64 bytes, i.e. 128 lowercase hex characters.
        if not isinstance(signature, str) or len(signature) != 128:
            raise _Rejected(REJECT_MANIFEST_MALFORMED, "signature must be 128 hex chars")
        try:
            raw_signature = bytes.fromhex(signature)
        except ValueError:
            raise _Rejected(REJECT_MANIFEST_MALFORMED, "signature must be hex") from None
        if len(raw_signature) != 64:
            raise _Rejected(REJECT_MANIFEST_MALFORMED, "signature must be 64 bytes")

        signer = self._signers.get(manifest.signer_key_id)
        if signer is None:
            raise _Rejected(
                REJECT_SIGNER_NOT_PINNED, f"signer_key_id {manifest.signer_key_id}"
            )

        now = self._clock()
        if signer.revoked_at is not None and now >= signer.revoked_at:
            raise _Rejected(REJECT_SIGNER_NOT_PINNED, "signer key is revoked")
        if now < signer.not_before or now > signer.not_after:
            raise _Rejected(REJECT_SIGNER_NOT_PINNED, "signer key outside validity window")
        if now < manifest.not_before or now > manifest.expires_at:
            raise _Rejected(
                REJECT_MANIFEST_EXPIRED,
                f"now={now} outside [{manifest.not_before}, {manifest.expires_at}]",
            )

        try:
            signer.public_key.verify(raw_signature, manifest_signed_bytes(manifest))
        except (InvalidSignature, ValueError):
            raise _Rejected(REJECT_MANIFEST_SIGNATURE) from None

        self._check_participant_set(manifest)
        return manifest, manifest_digest(manifest)

    @staticmethod
    def _check_participant_set(manifest: CollaborationManifest) -> None:
        if manifest.participant_count != EXPECTED_PARTICIPANT_COUNT:
            raise _Rejected(REJECT_PARTICIPANT_COUNT)

        first, second = manifest.participants
        identities = (
            manifest.parent_agent_commit,
            first.child_agent_commit,
            second.child_agent_commit,
        )
        if len(set(identities)) != len(identities):
            raise _Rejected(
                REJECT_IDENTITY_COLLISION,
                "parent and child agent commitments must be pairwise distinct",
            )
        if first.subtask_commit == second.subtask_commit:
            raise _Rejected(REJECT_SUBTASK_NOT_UNIQUE, "subtask_commit values collide")
        if first.assignment_commit == second.assignment_commit:
            raise _Rejected(REJECT_SUBTASK_NOT_UNIQUE, "assignment_commit values collide")

        binding = manifest.execution_binding
        if binding.child_operation_ids[0] == binding.child_operation_ids[1]:
            raise _Rejected(REJECT_EXECUTION_BINDING, "child operation ids collide")
        if binding.child_request_fingerprints[0] == binding.child_request_fingerprints[1]:
            raise _Rejected(REJECT_EXECUTION_BINDING, "child request fingerprints collide")
        if binding.collaboration_operation_id in binding.child_operation_ids:
            raise _Rejected(
                REJECT_EXECUTION_BINDING,
                "collaboration operation id must differ from child operation ids",
            )
        if first.authorization_reference == second.authorization_reference:
            raise _Rejected(
                REJECT_EXECUTION_BINDING, "authorization references must differ"
            )

    # -- proofs -----------------------------------------------------------

    def _verify_child(
        self, child: ChildProofBundle, label: str
    ) -> tuple[Mapping[str, Any], str, str]:
        # Take one immutable snapshot of the request and derive everything from
        # it: the bytes handed to the CLI, the public inputs, the sub-operation
        # id and the fingerprint. Nothing reads the caller's mutable mapping
        # again, so a concurrent mutation cannot make the CLI verify different
        # bytes than the ones the manifest fingerprint commits to.
        try:
            snapshot = canonical_child_request_bytes(child.request)
            parsed = json.loads(snapshot.decode("utf-8"))
        except (ManifestFormatError, UnicodeDecodeError, ValueError) as exc:
            raise _Rejected(REJECT_EXECUTION_BINDING, f"{label}: {exc}") from None
        if not isinstance(parsed, Mapping):
            raise _Rejected(REJECT_EXECUTION_BINDING, f"{label}: request is not an object")

        try:
            result = self._runners[label].verify(snapshot, child.request_id)
        except Exception as exc:  # fail closed on any runner failure
            raise _Rejected(
                REJECT_PROOF_RUNTIME, f"{label}: {type(exc).__name__}"
            ) from None
        outcome = getattr(result, "outcome", None)
        if outcome != "VALID":
            raise _Rejected(REJECT_PROOF_REJECTED, f"{label}: outcome={outcome}")

        public_inputs = parsed.get("r_auth_public_inputs")
        if not isinstance(public_inputs, Mapping):
            raise _Rejected(REJECT_PROOF_REJECTED, f"{label}: missing r_auth public inputs")
        for field_name in (
            "root_task_commit",
            "subtask_commit",
            "assignment_commit",
            "parent_agent_commit",
            "terminal_exec_agent_commit",
        ):
            value = public_inputs.get(field_name)
            if not isinstance(value, str) or not _HEX32.fullmatch(value):
                raise _Rejected(
                    REJECT_PROOF_REJECTED, f"{label}: r_auth_public_inputs.{field_name}"
                )
        try:
            operation_id = child_request_operation_id(parsed)
        except ManifestFormatError as exc:
            raise _Rejected(REJECT_EXECUTION_BINDING, f"{label}: {exc}") from None
        fingerprint = hashlib.sha256(
            CHILD_REQUEST_FINGERPRINT_DOMAIN + b"\x00" + snapshot
        ).hexdigest()
        return public_inputs, operation_id, fingerprint

    # -- composition ------------------------------------------------------

    def verify(
        self,
        *,
        manifest: object,
        manifest_signature: object,
        child_a: ChildProofBundle,
        child_b: ChildProofBundle,
        delegations: Sequence[ParentDelegationContext] | None = None,
    ) -> CompositionResult:
        """Return ``ACCEPT`` only when every manifest, proof and binding check passes.

        ``delegations`` is optional. When supplied, its fields are checked
        against the signed manifest and the proofs and the result reports
        ``authorization_reference_binding_checked = True``. That flag is a field
        binding, not delegation authenticity: Registry signature, validity window
        and revocation are not verified here, and
        :meth:`require_dispatch_eligible` refuses every result until C8 is wired
        into the Runtime.
        """

        checks: list[CompositionCheck] = []

        def record(name: str, passed: bool, detail: str = "") -> None:
            checks.append(CompositionCheck(name=name, passed=passed, detail=detail))

        def reject(code: str, detail: str = "") -> CompositionResult:
            return CompositionResult(
                outcome=REJECT,
                checks=tuple(checks),
                reason_codes=(code,),
                manifest_digest=digest_holder[0],
                root_task_commit=root_holder[0],
            )

        digest_holder: list[str | None] = [None]
        root_holder: list[str | None] = [None]

        try:
            verified_manifest, digest = self._verify_manifest(
                manifest, manifest_signature
            )
        except _Rejected as exc:
            record("manifest", False, exc.detail or exc.code)
            return CompositionResult(
                outcome=REJECT, checks=tuple(checks), reason_codes=(exc.code,)
            )
        digest_holder[0] = digest
        root_holder[0] = verified_manifest.root_task_commit
        record("manifest", True, f"digest={digest}")

        for child, label in ((child_a, CHILD_LAYOUTS[0]), (child_b, CHILD_LAYOUTS[1])):
            if not isinstance(child, ChildProofBundle):
                record(label, False, "bundle must be a ChildProofBundle")
                return CompositionResult(
                    outcome=REJECT,
                    checks=tuple(checks),
                    reason_codes=(REJECT_PROOF_REJECTED,),
                    manifest_digest=digest,
                    root_task_commit=verified_manifest.root_task_commit,
                )

        try:
            inputs_a, operation_id_a, fingerprint_a = self._verify_child(child_a, "child_a")
        except _Rejected as exc:
            record("child_a_three_proof", False, exc.detail or exc.code)
            return reject(exc.code, exc.detail)
        record("child_a_three_proof", True, "outcome=VALID")

        try:
            inputs_b, operation_id_b, fingerprint_b = self._verify_child(child_b, "child_b")
        except _Rejected as exc:
            record("child_b_three_proof", False, exc.detail or exc.code)
            return reject(exc.code, exc.detail)
        record("child_b_three_proof", True, "outcome=VALID")

        # ExecutionBinding must describe the requests that were actually verified,
        # not merely be internally well formed.
        binding = verified_manifest.execution_binding
        if operation_id_a != binding.child_operation_ids[0]:
            record("child_a_operation_id", False, "child A operation id mismatch")
            return reject(REJECT_CHILD_OPERATION_ID, "child_a operation id")
        if operation_id_b != binding.child_operation_ids[1]:
            record("child_b_operation_id", False, "child B operation id mismatch")
            return reject(REJECT_CHILD_OPERATION_ID, "child_b operation id")
        record("child_operation_ids_bound", True)

        if fingerprint_a != binding.child_request_fingerprints[0]:
            record("child_a_fingerprint", False, "child A request fingerprint mismatch")
            return reject(REJECT_CHILD_FINGERPRINT, "child_a request fingerprint")
        if fingerprint_b != binding.child_request_fingerprints[1]:
            record("child_b_fingerprint", False, "child B request fingerprint mismatch")
            return reject(REJECT_CHILD_FINGERPRINT, "child_b request fingerprint")
        record("child_request_fingerprints_bound", True)

        first, second = verified_manifest.participants

        # Cross-group equalities: same root task, same parent agent.
        if (
            inputs_a["root_task_commit"] != verified_manifest.root_task_commit
            or inputs_b["root_task_commit"] != verified_manifest.root_task_commit
            or inputs_a["root_task_commit"] != inputs_b["root_task_commit"]
        ):
            record("root_task_equal", False, "root_task_commit mismatch")
            return reject(REJECT_ROOT_TASK, "root_task_commit mismatch")
        record("root_task_equal", True)

        if (
            inputs_a["parent_agent_commit"] != verified_manifest.parent_agent_commit
            or inputs_b["parent_agent_commit"] != verified_manifest.parent_agent_commit
            or inputs_a["parent_agent_commit"] != inputs_b["parent_agent_commit"]
        ):
            record("parent_agent_equal", False, "parent_agent_commit mismatch")
            return reject(REJECT_PARENT_AGENT, "parent_agent_commit mismatch")
        record("parent_agent_equal", True)

        # Per-child bindings, positional: participants[0] <-> child_a.
        bindings = (
            ("child_a", inputs_a, first),
            ("child_b", inputs_b, second),
        )
        for label, inputs, participant in bindings:
            if inputs["terminal_exec_agent_commit"] != participant.child_agent_commit:
                record(f"{label}_child_agent", False, "child agent commit mismatch")
                return reject(REJECT_CHILD_AGENT_BINDING, f"{label} child agent")
            if inputs["subtask_commit"] != participant.subtask_commit:
                record(f"{label}_subtask", False, "subtask commit mismatch")
                return reject(REJECT_SUBTASK_BINDING, f"{label} subtask")
            if inputs["assignment_commit"] != participant.assignment_commit:
                record(f"{label}_assignment", False, "assignment commit mismatch")
                return reject(REJECT_ASSIGNMENT_BINDING, f"{label} assignment")
            record(f"{label}_bindings", True)

        # No duplicate proof pair: the two bundles must differ in the fields that
        # identify the child side of the collaboration.
        if inputs_a["terminal_exec_agent_commit"] == inputs_b["terminal_exec_agent_commit"]:
            record("child_agents_distinct", False)
            return reject(REJECT_IDENTITY_COLLISION, "both children report one agent")
        if inputs_a["subtask_commit"] == inputs_b["subtask_commit"]:
            record("subtasks_distinct", False)
            return reject(REJECT_SUBTASK_NOT_UNIQUE, "both children report one subtask")
        if inputs_a["assignment_commit"] == inputs_b["assignment_commit"]:
            record("assignments_distinct", False)
            return reject(REJECT_SUBTASK_NOT_UNIQUE, "both children report one assignment")
        if inputs_a["terminal_exec_agent_commit"] == inputs_a["parent_agent_commit"]:
            record("child_a_not_parent", False)
            return reject(REJECT_IDENTITY_COLLISION, "child A equals the parent")
        if inputs_b["terminal_exec_agent_commit"] == inputs_b["parent_agent_commit"]:
            record("child_b_not_parent", False)
            return reject(REJECT_IDENTITY_COLLISION, "child B equals the parent")
        record("cross_group_identity", True)

        # Optional C8 surface: bind the manifest authorization references to
        # caller-supplied delegation contexts. The delegation credential itself
        # is verified by the Runtime, not here.
        delegation_verified = False
        if delegations is not None:
            if not isinstance(delegations, (list, tuple)) or len(delegations) != 2:
                record("delegations", False, "exactly two delegation contexts required")
                return reject(REJECT_DELEGATION, "delegation count")
            for label, context, participant in zip(
                CHILD_LAYOUTS, delegations, (first, second)
            ):
                if not isinstance(context, ParentDelegationContext):
                    record(
                        f"{label}_delegation",
                        False,
                        "context must be a ParentDelegationContext",
                    )
                    return reject(REJECT_DELEGATION, f"{label} context type")
                if context.authorization_reference != participant.authorization_reference:
                    record(f"{label}_delegation", False, "authorization reference")
                    return reject(REJECT_DELEGATION, f"{label} authorization reference")
                if context.child_agent_commit != participant.child_agent_commit:
                    record(f"{label}_delegation", False, "delegated child agent")
                    return reject(REJECT_DELEGATION, f"{label} child agent")
                if context.parent_agent_commit != verified_manifest.parent_agent_commit:
                    record(f"{label}_delegation", False, "delegating parent agent")
                    return reject(REJECT_DELEGATION, f"{label} parent agent")
            if len({context.parent_agent_commit for context in delegations}) != 1:
                record("delegations", False, "delegations must share one parent")
                return reject(REJECT_DELEGATION, "shared parent")
            delegation_verified = True
            record("delegations", True, "authorization reference fields bound")

        # Trusted root task binding, re-verified per child by the Authority.
        ref = verified_manifest.web_root_task_ref
        for label, inputs in (("child_a", inputs_a), ("child_b", inputs_b)):
            try:
                self._authority.verify_proof_pi2(ref, inputs["root_task_commit"])
            except RootTaskMappingError as exc:
                record(f"{label}_authority", False, f"{exc.code}")
                return reject(REJECT_AUTHORITY, f"{label}: {exc.code}")
            record(f"{label}_authority", True, f"ref={ref}")

        return CompositionResult(
            outcome=ACCEPT,
            checks=tuple(checks),
            reason_codes=(),
            manifest_digest=digest,
            root_task_commit=verified_manifest.root_task_commit,
            child_public_inputs=(inputs_a, inputs_b),
            authorization_reference_binding_checked=delegation_verified,
        )
