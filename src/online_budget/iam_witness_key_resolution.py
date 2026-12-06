"""Witness Trust-Root key resolution for the IAM config-trust chain (B5).

This module adds ONE thing on top of already-reviewed layers:

    verified anchor + Trust Root  ->  immutable VerifiedTrustRootSnapshot
    ->  external_witness_id -> witness_id -> witness_key_id (exact binding)
    ->  raw 32-byte Ed25519 witness public key
    ->  existing B3 ``verify_receipt_v2``

It does NOT implement Ed25519 itself, does NOT re-implement Receipt TLV
encoding, does NOT parse CCJ, does NOT resolve Trust Root public keys from a
file/system, and does NOT add counter / COMMIT / JointDecision semantics.

DEC01-DEC04 stay BLOCKED. No identity, revocation, epoch or ``witness_decision``
protocol decision is made here: those are inherited from the already verified
Trust Root snapshot produced by ``verify_trust_root_configuration``.

Snapshot discipline (mirrors the reviewed Writer R2.1 approach, without
modifying that module):

* caller-owned ``anchor`` and ``trust_root`` are normalized into independent
  snapshots built ONLY from exact ``dict`` / ``list`` containers and immutable
  scalar types (``str``, ``int``, ``bool``, ``bytes``, ``None``);
* no ``copy.deepcopy`` / ``__deepcopy__`` / ``__copy__`` hook is ever invoked;
  dict/list subclasses, custom Mappings, arbitrary objects, unsupported
  scalars, non-``str`` dict keys and cyclic references are rejected fail-closed;
* the full Trust Root verification runs ON the normalized snapshot, and every
  later key/identity read uses THAT SAME verified snapshot (never the caller's
  original objects again);
* after successful verification the Trust Root is recursively frozen into
  ``MappingProxyType`` / ``tuple`` so no caller can mutate the verified state.

CONCURRENCY BOUNDARY: while the snapshot is being created the caller MUST NOT
concurrently mutate the original ``anchor`` or ``trust_root``. This module does
NOT claim full linearisability against concurrent mutation. A snapshot records
the verification context (``current_time`` / ``current_epoch``) supplied at
creation; it does NOT automatically observe revocations or expiries that happen
afterwards. Callers needing a newer time/epoch judgement MUST create a new
verified snapshot.

The controlled snapshot constructor is a PYTHON MODULE-INTERNAL API convention
(a module-private construction token), NOT a security sandbox against malicious
same-process code.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Mapping

from online_budget.canonical import b64decode, b64encode
from online_budget.iam_trust_root import RAW32_LEN
from online_budget.iam_trust_root_verifier import (
    TrustRootConfigurationVerificationResult,
    verify_trust_root_configuration,
)
from online_budget.iam_witness_receipt import WitnessReceiptV2
from online_budget.iam_witness_receipt_verifier import (
    WitnessReceiptVerificationResult,
    verify_receipt_v2,
)

# --- frozen constants ----------------------------------------------------------

WITNESS_RECEIPT_PURPOSE: str = "witness_receipt"

# Immutable scalars that may be reused verbatim in a snapshot. Exact-type
# matching: bool is listed explicitly, int subclasses (e.g. IntEnum) are
# intentionally rejected.
_BASIC_SCALARS = (str, int, bool, bytes, type(None))


class _ConstructionToken:
    """Private singleton token gating snapshot construction."""

    __slots__ = ()
    _instance: "_ConstructionToken | None" = None

    def __new__(cls) -> "_ConstructionToken":
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance


_SNAPSHOT_TOKEN = _ConstructionToken()


# --- fail-closed error taxonomy ------------------------------------------------


class WitnessKeyResolutionError(ValueError):
    """Base class for every deterministic Witness key-resolution failure."""


class VerifiedTrustRootRequiredError(WitnessKeyResolutionError):
    """A verified, immutable snapshot was not supplied where required."""


class WitnessKeyBindingError(WitnessKeyResolutionError):
    """The verified snapshot's identity/key tables are structurally unusable."""


class WitnessTrustRootSnapshotError(WitnessKeyResolutionError):
    """Caller's anchor/trust_root could not be snapshotted; fail closed."""


class WitnessIdentityNotFoundError(WitnessKeyResolutionError):
    """external_witness_id or witness_id does not hit the verified tables."""


class WitnessIdentityMismatchError(WitnessKeyResolutionError):
    """External entry points to a witness_id different from the Receipt's."""


class WitnessKeyNotFoundError(WitnessKeyResolutionError):
    """witness_id / witness_key_id double lookup did not hit exactly."""


class WitnessKeyPurposeError(WitnessKeyResolutionError):
    """Selected key record's key_purpose is not ``witness_receipt``."""


class WitnessKeyEncodingError(WitnessKeyResolutionError):
    """Selected public_key is not strict canonical Base64 of exactly 32 bytes."""


# --- frozen result types -------------------------------------------------------


@dataclass(frozen=True)
class VerifiedTrustRootSnapshot:
    """Immutable evidence of a fully verified Trust Root at fixed time/epoch.

    ``trust_root`` is a recursively frozen structure (``MappingProxyType`` for
    every dict, ``tuple`` for every list). ``verification`` is the exact result
    object produced by ``verify_trust_root_configuration`` on the independent
    snapshot. Instances can only be created through
    :func:`create_verified_trust_root_snapshot`; the module-private token makes
    ordinary public construction fail closed.
    """

    trust_root: Mapping[str, Any]
    verification: TrustRootConfigurationVerificationResult
    current_time: int
    current_epoch: int
    _construction_token: object = field(default=None, repr=False, compare=False)

    def __post_init__(self) -> None:
        if self._construction_token is not _SNAPSHOT_TOKEN:
            raise VerifiedTrustRootRequiredError(
                "VerifiedTrustRootSnapshot must be created through "
                "create_verified_trust_root_snapshot()"
            )


@dataclass(frozen=True)
class WitnessPublicKeyResolutionResult:
    """Immutable result of a successful three-way identity/key binding."""

    witness_id: str
    external_witness_id: str
    witness_key_id: str
    public_key: bytes


@dataclass(frozen=True)
class WitnessReceiptTrustRootVerificationResult:
    """Immutable combined result of Trust-Root-bound key resolution and B3."""

    resolution: WitnessPublicKeyResolutionResult
    verification: WitnessReceiptVerificationResult


# --- strict snapshot normalization --------------------------------------------


def _normalize_snapshot(value: Any, label: str, active: set[int]) -> Any:
    """Recursively rebuild ``value`` from exact built-in containers/scalars.

    No user-defined copy hook is invoked: item access happens only on objects
    whose ``type`` is exactly ``dict`` or ``list``.
    """
    value_type = type(value)
    if value_type in _BASIC_SCALARS:
        return value
    if value_type is dict:
        object_id = id(value)
        if object_id in active:
            raise WitnessTrustRootSnapshotError(
                f"cyclic reference while snapshotting {label}"
            )
        active.add(object_id)
        try:
            rebuilt: dict[Any, Any] = {}
            for key, item in value.items():
                if type(key) is not str:
                    raise WitnessTrustRootSnapshotError(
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
            raise WitnessTrustRootSnapshotError(
                f"cyclic reference while snapshotting {label}"
            )
        active.add(object_id)
        try:
            return [
                _normalize_snapshot(item, f"{label}[{index}]", active)
                for index, item in enumerate(value)
            ]
        finally:
            active.remove(object_id)
    raise WitnessTrustRootSnapshotError(
        f"unsupported type {value_type.__name__} in {label}: only exact "
        "dict/list and str/int/bool/bytes/None are allowed"
    )


def _snapshot(value: Any, label: str) -> Any:
    """Return an independent strictly normalized snapshot; fail closed."""
    try:
        return _normalize_snapshot(value, label, set())
    except WitnessTrustRootSnapshotError:
        raise
    except Exception as exc:
        raise WitnessTrustRootSnapshotError(
            f"cannot create independent snapshot of {label}: "
            f"{type(exc).__name__}: {exc}"
        ) from exc


def _deep_freeze(value: Any) -> Any:
    """Recursively freeze a normalized structure into immutable containers."""
    value_type = type(value)
    if value_type in _BASIC_SCALARS:
        return value
    if value_type is dict:
        return MappingProxyType(
            {key: _deep_freeze(item) for key, item in value.items()}
        )
    if value_type is list:
        return tuple(_deep_freeze(item) for item in value)
    raise WitnessTrustRootSnapshotError(
        f"cannot freeze unsupported type {value_type.__name__}"
    )


# --- public API: verified snapshot ---------------------------------------------


def create_verified_trust_root_snapshot(
    anchor: Any,
    trust_root: Any,
    *,
    current_time: int,
    current_epoch: int,
) -> VerifiedTrustRootSnapshot:
    """Create an immutable Trust Root snapshot after full verification.

    Fixed order:

    1. independent strict snapshots of caller-owned ``anchor`` / ``trust_root``;
    2. ``verify_trust_root_configuration(anchor_snapshot, trust_root_snapshot,
       current_time=..., current_epoch=...)`` -- underlying exceptions are
       propagated unchanged (nothing is swallowed or translated);
    3. only on success, recursively freeze ``trust_root_snapshot`` and return a
       ``VerifiedTrustRootSnapshot`` bound to the supplied time/epoch.

    All later reads come from the frozen snapshot, never from the caller's
    original objects. No system clock is read and no epoch is derived.
    """
    anchor_snapshot = _snapshot(anchor, "anchor")
    trust_root_snapshot = _snapshot(trust_root, "trust_root")
    verification = verify_trust_root_configuration(
        anchor_snapshot,
        trust_root_snapshot,
        current_time=current_time,
        current_epoch=current_epoch,
    )
    frozen_trust_root = _deep_freeze(trust_root_snapshot)
    return VerifiedTrustRootSnapshot(
        trust_root=frozen_trust_root,
        verification=verification,
        current_time=current_time,
        current_epoch=current_epoch,
        _construction_token=_SNAPSHOT_TOKEN,
    )


# --- public API: key resolution ------------------------------------------------


def _decode_witness_public_key(value: Any) -> bytes:
    """Strict Base64 -> raw32 -> canonical re-encoding check (defensive)."""
    if type(value) is not str:
        raise WitnessKeyEncodingError(
            f"witness public_key must be a str, got {type(value).__name__}"
        )
    try:
        raw = b64decode(value)
    except (ValueError, TypeError) as exc:
        raise WitnessKeyEncodingError("witness public_key is not strict Base64") from exc
    if len(raw) != RAW32_LEN:
        raise WitnessKeyEncodingError(
            f"witness public_key must decode to exactly {RAW32_LEN} bytes, "
            f"got {len(raw)}"
        )
    if b64encode(raw) != value:
        raise WitnessKeyEncodingError(
            "witness public_key is not canonical Base64 (re-encode mismatch)"
        )
    return raw


def resolve_witness_receipt_public_key(
    receipt: WitnessReceiptV2,
    snapshot: VerifiedTrustRootSnapshot,
) -> WitnessPublicKeyResolutionResult:
    """Resolve a Receipt's witness public key from a verified snapshot.

    Exact binding order (no global key search, no fallback):

    1. ``external_witness_map[receipt.external_witness_id]`` must exist and its
       ``witness_id`` must equal ``receipt.witness_id``;
    2. ``witness_identity[receipt.witness_id]`` must exist;
    3. ``witness_keys[receipt.witness_id][receipt.witness_key_id]`` must hit;
    4. ``key_purpose`` must be exactly ``"witness_receipt"`` and ``public_key``
       must be strict canonical Base64 of exactly 32 bytes.

    Validity windows, revocation and epoch state are inherited from the
    already verified snapshot; they are not re-derived here.
    """
    if type(snapshot) is not VerifiedTrustRootSnapshot:
        raise VerifiedTrustRootRequiredError(
            f"snapshot must be VerifiedTrustRootSnapshot, got {type(snapshot).__name__}"
        )
    if type(receipt) is not WitnessReceiptV2:
        raise WitnessKeyResolutionError(
            f"receipt must be WitnessReceiptV2, got {type(receipt).__name__}"
        )

    trust_root = snapshot.trust_root

    external_map = trust_root["external_witness_map"]
    if receipt.external_witness_id not in external_map:
        raise WitnessIdentityNotFoundError(
            f"external_witness_id {receipt.external_witness_id!r} not in verified "
            "external_witness_map"
        )
    external_entry = external_map[receipt.external_witness_id]
    if not isinstance(external_entry, Mapping) or "witness_id" not in external_entry:
        raise WitnessKeyBindingError("external witness entry is structurally unusable")
    bound_witness_id = external_entry["witness_id"]
    if bound_witness_id != receipt.witness_id:
        raise WitnessIdentityMismatchError(
            f"external_witness_id {receipt.external_witness_id!r} maps to "
            f"{bound_witness_id!r}, not Receipt witness_id {receipt.witness_id!r}"
        )

    identity_map = trust_root["witness_identity"]
    if receipt.witness_id not in identity_map:
        raise WitnessIdentityNotFoundError(
            f"witness_id {receipt.witness_id!r} not in verified witness_identity"
        )

    witness_keys = trust_root["witness_keys"]
    if receipt.witness_id not in witness_keys:
        raise WitnessKeyNotFoundError(
            f"witness_id {receipt.witness_id!r} not in verified witness_keys"
        )
    inner = witness_keys[receipt.witness_id]
    if not isinstance(inner, Mapping) or receipt.witness_key_id not in inner:
        raise WitnessKeyNotFoundError(
            f"witness_key_id {receipt.witness_key_id!r} not bound to "
            f"witness_id {receipt.witness_id!r}"
        )
    key_record = inner[receipt.witness_key_id]
    if not isinstance(key_record, Mapping) or "key_purpose" not in key_record:
        raise WitnessKeyBindingError("selected witness key record is structurally unusable")
    if key_record["key_purpose"] != WITNESS_RECEIPT_PURPOSE:
        raise WitnessKeyPurposeError(
            f"witness key_purpose must be {WITNESS_RECEIPT_PURPOSE!r}, "
            f"got {key_record['key_purpose']!r}"
        )
    if "public_key" not in key_record:
        raise WitnessKeyBindingError("selected witness key record has no public_key")
    public_key = _decode_witness_public_key(key_record["public_key"])

    return WitnessPublicKeyResolutionResult(
        witness_id=receipt.witness_id,
        external_witness_id=receipt.external_witness_id,
        witness_key_id=receipt.witness_key_id,
        public_key=public_key,
    )


# --- public API: combined entry point ------------------------------------------


def verify_receipt_v2_with_trust_root(
    receipt: WitnessReceiptV2,
    snapshot: VerifiedTrustRootSnapshot,
) -> WitnessReceiptTrustRootVerificationResult:
    """Resolve the witness key from a verified snapshot, then reuse B3.

    The Ed25519 check is delegated verbatim to
    ``online_budget.iam_witness_receipt_verifier.verify_receipt_v2`` -- no
    signature logic is duplicated and no signing domain is changed. Inputs are
    never mutated; a failure yields no result object at all.
    """
    if type(receipt) is not WitnessReceiptV2:
        raise WitnessKeyResolutionError(
            f"receipt must be WitnessReceiptV2, got {type(receipt).__name__}"
        )
    resolution = resolve_witness_receipt_public_key(receipt, snapshot)
    verification = verify_receipt_v2(receipt, resolution.public_key)
    return WitnessReceiptTrustRootVerificationResult(
        resolution=resolution,
        verification=verification,
    )


__all__ = [
    "WITNESS_RECEIPT_PURPOSE",
    "WitnessKeyResolutionError",
    "VerifiedTrustRootRequiredError",
    "WitnessKeyBindingError",
    "WitnessTrustRootSnapshotError",
    "WitnessIdentityNotFoundError",
    "WitnessIdentityMismatchError",
    "WitnessKeyNotFoundError",
    "WitnessKeyPurposeError",
    "WitnessKeyEncodingError",
    "VerifiedTrustRootSnapshot",
    "WitnessPublicKeyResolutionResult",
    "WitnessReceiptTrustRootVerificationResult",
    "create_verified_trust_root_snapshot",
    "resolve_witness_receipt_public_key",
    "verify_receipt_v2_with_trust_root",
]
