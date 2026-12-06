"""CCJ Writer outer-frame signature verification (MVP-02-04-01).

This module verifies ONLY the Writer outer signature on every frame of an
already physically parsed :class:`~online_budget.iam_ccj.CcjPrefix`. It is a
pure verification layer: it never parses payload schemas, never verifies the
inner Witness / Decider signatures, never checks the genesis digest, never
reads a clock, and never emits any ``CONFIG_LAYER_*`` status.

Frozen signing rule (R3.2.9 §6.5 / §6.6, latest frozen chain):

    frame_signature = Ed25519(
        sk_writer, DOMAIN_SIGNATURE || frame_body_without_signature
    )

``CcjFrame.signature_input`` already equals ``DOMAIN_SIGNATURE ||
frame_body_without_signature`` (header through record_digest, excluding the
trailing 64-byte signature). That byte boundary is owned by the CCJ parser and
is reused here verbatim; no digest is recomputed and no frame byte is copied
into a new structure.

Writer identity is NEVER inferred from a frame payload. It is taken from the
Trust Root top-level ``writer_key_id`` and resolved against ``writer_keys``
only AFTER the full MVP-02-03 composition has verified that very Trust Root
object. There is no "already verified" shortcut parameter: the caller cannot
declare trust by assertion, because this function itself always runs
``verify_trust_root_configuration``.

R1 (TOCTOU fix) / R2 (strict normalization): before verification, the caller's
mutable ``anchor`` and ``trust_root`` are normalized into independent snapshots
composed ONLY of exact ``dict`` / ``list`` containers and immutable scalar
types (``str``, ``int``, ``bool``, ``bytes``, ``None``). R2 never invokes a
user-defined ``__deepcopy__`` / ``__copy__`` hook: custom Mappings, container
subclasses, arbitrary objects, unsupported scalars, non-``str`` dict keys and
cyclic references are all rejected fail-closed. Both the MVP-02-03 composition
and every subsequent ``writer_key_id`` / ``writer_keys`` / ``public_key`` /
``writer_id`` read use ONLY these snapshots; the caller's original objects are
never read again after snapshot creation. This removes the verified-vs-read
object-identity gap. It does NOT claim full linearisability: the caller MUST
NOT mutate the inputs concurrently while the snapshot is being created.

Empty-prefix contract: an empty CCJ prefix is valid. The Trust Root
composition still runs first; with zero frames there is nothing to verify, so
a successful result carries an empty ``verified_frames`` tuple. This is not a
claim that any COMMIT exists (no ``CONFIG_LAYER_*`` output).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from online_budget.canonical import b64decode, b64encode
from online_budget.iam_ccj import (
    SUPPORTED_FRAME_TYPES,
    CcjFrame,
    CcjPrefix,
)
from online_budget.iam_trust_root import RAW32_LEN
from online_budget.iam_trust_root_verifier import (
    TrustRootConfigurationVerificationResult,
    verify_trust_root_configuration,
)

__all__ = [
    "CcjWriterSignatureVerificationResult",
    "CcjWriterSignatureError",
    "CcjWriterSignatureInputError",
    "TrustRootSnapshotError",
    "WriterKeyLookupError",
    "WriterPublicKeyError",
    "WriterFrameSignatureError",
    "verify_ccj_writer_signatures",
]


# --- fail-closed error taxonomy ------------------------------------------------


class CcjWriterSignatureError(ValueError):
    """Base class for every deterministic Writer-signature failure."""


class CcjWriterSignatureInputError(CcjWriterSignatureError):
    """Illegal prefix object, or an unsupported frame type reached here."""


class TrustRootSnapshotError(CcjWriterSignatureError):
    """A caller's anchor/trust_root could not be snapshotted; fail closed."""


class WriterKeyLookupError(CcjWriterSignatureError):
    """``writer_key_id`` does not hit the verified ``writer_keys`` table."""


class WriterPublicKeyError(CcjWriterSignatureError):
    """Writer public_key is not strict canonical Base64 of exactly 32 bytes."""


class WriterFrameSignatureError(CcjWriterSignatureError):
    """At least one frame's Writer outer Ed25519 signature is invalid."""


# --- frozen result --------------------------------------------------------------


@dataclass(frozen=True)
class CcjWriterSignatureVerificationResult:
    """Immutable evidence of a successful Writer-signature verification pass.

    ``trust_root`` retains the very :class:`TrustRootConfigurationVerificationResult`
    produced inside this call; the underlying verification result objects are
    kept as-is. ``verified_frames`` holds the original frozen frame objects in
    prefix order. No digest is recomputed and no input object is mutated.
    """

    trust_root: TrustRootConfigurationVerificationResult
    writer_key_id: str
    writer_id: str
    verified_frames: tuple[CcjFrame, ...]


# --- helpers --------------------------------------------------------------------


# Basic immutable scalar types that may be reused verbatim in a snapshot.
# ``type(x) in _BASIC_SCALARS`` is an EXACT type match: bool is listed
# explicitly and int subclasses (e.g. IntEnum) are intentionally rejected.
_BASIC_SCALARS = (str, int, bool, bytes, type(None))


def _normalize_snapshot(value: Any, label: str, active: set[int]) -> Any:
    """Recursively rebuild ``value`` from exact built-in containers/scalars.

    This never calls ``__deepcopy__`` / ``__copy__`` or any other user hook:
    item access is performed only on objects whose ``type`` is exactly
    ``dict`` or ``list``. A custom Mapping, a dict/list subclass, an arbitrary
    object, an unsupported scalar, a non-``str`` dict key (including int/bool/
    bytes/None and str subclasses), or a cyclic reference is rejected
    fail-closed with :class:`TrustRootSnapshotError`.
    """
    value_type = type(value)

    # Immutable basic scalars are safe to reuse as-is.
    if value_type in _BASIC_SCALARS:
        return value

    # Containers must be EXACT built-in types. Subclasses could override item
    # access / iteration with side effects, which R2 must not trust.
    if value_type is dict:
        object_id = id(value)
        if object_id in active:
            raise TrustRootSnapshotError(f"cyclic reference while snapshotting {label}")
        active.add(object_id)
        try:
            rebuilt: dict[Any, Any] = {}
            for key, item in value.items():
                # R2.1: dict keys must be EXACTLY ``str``. Trust Root / Anchor
                # are canonical-JSON objects whose keys are strings; int/bool/
                # bytes/None, str subclasses and custom key objects are all
                # rejected fail-closed. No conversion hook is ever invoked.
                if type(key) is not str:
                    raise TrustRootSnapshotError(
                        f"unsupported dict key type {type(key).__name__} in {label}: "
                        "only exact str keys are allowed"
                    )
                rebuilt[key] = _normalize_snapshot(item, f"{label}[{key!r}]", active)
            return rebuilt
        finally:
            active.remove(object_id)

    if value_type is list:
        object_id = id(value)
        if object_id in active:
            raise TrustRootSnapshotError(f"cyclic reference while snapshotting {label}")
        active.add(object_id)
        try:
            return [
                _normalize_snapshot(item, f"{label}[{index}]", active)
                for index, item in enumerate(value)
            ]
        finally:
            active.remove(object_id)

    raise TrustRootSnapshotError(
        f"unsupported type {value_type.__name__} in {label}: only exact "
        "dict/list and str/int/bool/bytes/None are allowed"
    )


def _snapshot(value: Any, label: str) -> Any:
    """Return an independent, strictly normalized snapshot; fail closed.

    Nested tables are rebuilt into brand-new plain ``dict``/``list`` objects,
    so no alias to any caller-owned mutable container survives. Any failure
    (including an unexpected recursion error) is converted to
    :class:`TrustRootSnapshotError`; this layer never falls back to the
    original object, which would re-open the verified-vs-read gap.
    """
    try:
        return _normalize_snapshot(value, label, set())
    except TrustRootSnapshotError:
        raise
    except Exception as exc:
        raise TrustRootSnapshotError(
            f"cannot create independent snapshot of {label}: "
            f"{type(exc).__name__}: {exc}"
        ) from exc


def _decode_writer_public_key(value: Any) -> bytes:
    """Strict Base64 -> raw32 -> canonical re-encoding check.

    MVP-02-02 already validated every writer record, so this is a defensive
    re-check at the exact point where the key material is consumed; it keeps
    this layer fail closed even if a caller supplies a non-conforming mapping.
    """
    if not isinstance(value, str):
        raise WriterPublicKeyError(
            f"writer public_key must be a str, got {type(value).__name__}"
        )
    try:
        raw = b64decode(value)
    except (ValueError, TypeError) as exc:
        raise WriterPublicKeyError("writer public_key is not strict Base64") from exc
    if len(raw) != RAW32_LEN:
        raise WriterPublicKeyError(
            f"writer public_key must decode to exactly {RAW32_LEN} bytes, got {len(raw)}"
        )
    if b64encode(raw) != value:
        raise WriterPublicKeyError(
            "writer public_key is not canonical Base64 (re-encode mismatch)"
        )
    return raw


# --- public API -----------------------------------------------------------------


def verify_ccj_writer_signatures(
    prefix: CcjPrefix,
    anchor: Any,
    trust_root: Any,
    *,
    current_time: int,
    current_epoch: int,
) -> CcjWriterSignatureVerificationResult:
    """Verify the Writer outer signature on every frame of ``prefix``.

    Fixed order:

    1. take independent snapshots of ``anchor`` and ``trust_root``;
    2. ``verify_trust_root_configuration(anchor_snapshot, trust_root_snapshot,
       ...)`` -- the snapshot used below is the one this function verifies;
    3. resolve ``writer_key_id`` -> ``writer_keys[writer_key_id]`` from that
       same snapshot and decode its ``public_key`` to a raw32 Ed25519 key;
    4. for each frame in prefix order, verify
       ``frame.frame_signature`` over ``frame.signature_input``.

    The caller's original objects are never read again after step 1, so a
    mutation between verification and key consumption cannot change which
    Trust Root state is used. Snapshots are built by strict structural
    normalization (NOT ``copy.deepcopy``): only exact built-in containers and
    basic scalars are accepted, and no user-defined copy hook is invoked.
    This is NOT a full linearisability guarantee -- the caller MUST NOT mutate
    the inputs concurrently while the snapshot is being created. Underlying
    Trust Root / key-record exceptions are propagated unchanged. No partial
    result is ever returned: any failed frame raises and the function produces
    no result object at all.
    """
    if not isinstance(prefix, CcjPrefix):
        raise CcjWriterSignatureInputError(
            f"prefix must be a CcjPrefix, got {type(prefix).__name__}"
        )

    # Detach caller-owned mutable state BEFORE verification. Every later read
    # comes from these snapshots, never from the original objects again.
    anchor_snapshot = _snapshot(anchor, "anchor")
    trust_root_snapshot = _snapshot(trust_root, "trust_root")

    configuration = verify_trust_root_configuration(
        anchor_snapshot,
        trust_root_snapshot,
        current_time=current_time,
        current_epoch=current_epoch,
    )

    # All reads below use the SAME verified snapshot, not the caller's objects.
    writer_key_id = trust_root_snapshot["writer_key_id"]
    writer_keys = trust_root_snapshot["writer_keys"]
    if not isinstance(writer_key_id, str) or writer_key_id not in writer_keys:
        raise WriterKeyLookupError(
            f"writer_key_id {writer_key_id!r} does not hit writer_keys"
        )
    record = writer_keys[writer_key_id]
    if not isinstance(record, dict):
        raise WriterKeyLookupError(
            f"writer_keys[{writer_key_id!r}] is not a mapping"
        )

    raw_public = _decode_writer_public_key(record["public_key"])
    try:
        public_key = Ed25519PublicKey.from_public_bytes(raw_public)
    except (ValueError, TypeError) as exc:
        raise WriterPublicKeyError("writer public_key is not a valid Ed25519 key") from exc
    writer_id = record["writer_id"]

    verified: list[CcjFrame] = []
    for index, frame in enumerate(prefix.frames):
        if frame.frame_type not in SUPPORTED_FRAME_TYPES:
            raise CcjWriterSignatureInputError(
                f"frame #{index} has unsupported type={frame.frame_type}"
            )
        try:
            public_key.verify(frame.frame_signature, frame.signature_input)
        except (InvalidSignature, ValueError) as exc:
            raise WriterFrameSignatureError(
                f"frame #{index} (sequence={frame.sequence}, offset={frame.offset}, "
                f"type={frame.frame_type}) has an invalid Writer signature"
            ) from exc
        verified.append(frame)

    return CcjWriterSignatureVerificationResult(
        trust_root=configuration,
        writer_key_id=writer_key_id,
        writer_id=writer_id,
        verified_frames=tuple(verified),
    )
