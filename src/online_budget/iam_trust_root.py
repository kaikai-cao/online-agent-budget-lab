"""Fixed Bootstrap Root verification core for the IAM MVP (MVP-02-01).

This module is a *pure verification* layer. It does not read or write files,
generate keys, install configuration, replace roots at runtime, or emit any
``CONFIG_LAYER_*`` result. It only validates an eight-field bootstrap anchor
and verifies a fifteen-field Trust Root against the anchor's fixed Ed25519
public key.

Scope boundary (from MVP-02-00 / R3.2.9 / R3.2.10 / R3.2.10-R1):

* one fixed bootstrap root; no ``TrustRootUpdate``, no dynamic root rotation;
* only the root key digest and the overall Trust Root digest are checked;
* ``root_cert_digest`` keeps its schema semantics but is never used as a
  substitute for ``root_key_digest`` and is not independently validated here;
* key-table purpose/validity/revocation checks are left to MVP-02-02;
* every deterministic failure raises a fail-closed exception; there is no
  fallback that converts UNKNOWN/INVALID into success.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from online_budget.canonical import b64decode, canonical_json_bytes, is_sha256

# --- frozen protocol constants (MVP-02-00 PROTOCOL-FREEZE, R3.2.9 §10.1) ---

DOMAIN_TRUST_ROOT: bytes = b"IAM2-TRUST-ROOT-v1\x00"  # exactly 19 bytes
BOOTSTRAP_VERSION: int = 1
SCHEMA: str = "IAM2-TRUST-ROOT-v1"
ALGORITHM_SUITE: str = "Ed25519-SHA256-v1"

UINT64_MAX: int = 2**64 - 1
RAW32_LEN: int = 32
SIGNATURE_LEN: int = 64

ANCHOR_FIELDS: frozenset[str] = frozenset(
    {
        "bootstrap_version",
        "deployment_id_expected",
        "root_public_key",
        "root_key_digest_expected",
        "bootstrap_root_digest",
        "current_trust_root_digest",
        "algorithm_suite_expected",
        "bootstrap_epoch",
    }
)

TRUST_ROOT_FIELDS: frozenset[str] = frozenset(
    {
        "schema",
        "deployment_id",
        "root_key_digest",
        "root_cert_digest",
        "min_base",
        "algorithm_suite",
        "witness_identity",
        "decider_keys",
        "actor_keys",
        "writer_key_id",
        "writer_keys",
        "witness_keys",
        "external_witness_map",
        "trust_root_version",
        "trust_root_signature",
    }
)

# Field 15 is the signature and must never enter the canonical signing bytes.
TRUST_ROOT_SIGNED_FIELDS: frozenset[str] = TRUST_ROOT_FIELDS - {"trust_root_signature"}


# --- fail-closed error taxonomy ------------------------------------------------


class TrustRootVerificationError(ValueError):
    """Base class for every deterministic verification failure."""


class AnchorValidationError(TrustRootVerificationError):
    """Bootstrap Anchor structure, type, or frozen-value violation."""


class TrustRootStructureError(TrustRootVerificationError):
    """Trust Root top-level field set or field type violation."""


class TrustRootBindingError(TrustRootVerificationError):
    """deployment_id / algorithm_suite / schema / version binding violation."""


class TrustRootDigestError(TrustRootVerificationError):
    """Domain-separated digest mismatch or format violation."""


class TrustRootSignatureError(TrustRootVerificationError):
    """Signature decode failure or Ed25519 verification failure."""


@dataclass(frozen=True)
class TrustRootVerificationResult:
    """Auditable evidence of a successful fixed-root verification.

    This is intentionally not a ``CONFIG_LAYER_*`` value. Digest fields are
    raw32 bytes produced by the domain-separated computation; they let a
    caller audit what was verified without re-deriving it.
    """

    deployment_id: str
    trust_root_version: int
    root_key_digest: bytes
    trust_root_digest: bytes


# --- small validation helpers --------------------------------------------------


def _require_mapping(value: Any, label: str, error: type[TrustRootVerificationError]) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise error(f"{label} must be a mapping, got {type(value).__name__}")
    return value


def _require_exact_fields(
    obj: Mapping[str, Any],
    expected: frozenset[str],
    label: str,
    error: type[TrustRootVerificationError],
) -> None:
    actual = frozenset(obj.keys())
    missing = sorted(expected - actual)
    extra = sorted(actual - expected)
    if missing or extra:
        raise error(f"{label} field set mismatch: missing={missing}, extra={extra}")


def _require_uint64(
    value: Any,
    field: str,
    error: type[TrustRootVerificationError],
) -> int:
    # bool is a subclass of int in Python; True/False are NOT valid uint64.
    if not isinstance(value, int) or isinstance(value, bool):
        raise error(f"{field} must be an int (bool rejected)")
    if not 0 <= value <= UINT64_MAX:
        raise error(f"{field} out of uint64 range 0..2^64-1")
    return value


def _require_raw32(value: Any, field: str, error: type[TrustRootVerificationError]) -> bytes:
    # Strict: reject bytearray, memoryview, hex/Base64 text, and int subclasses.
    if type(value) is not bytes:
        raise error(f"{field} must be bytes, got {type(value).__name__}")
    if len(value) != RAW32_LEN:
        raise error(f"{field} must be exactly {RAW32_LEN} bytes, got {len(value)}")
    return value


def _require_nonempty_str(value: Any, field: str, error: type[TrustRootVerificationError]) -> str:
    if not isinstance(value, str) or not value:
        raise error(f"{field} must be a non-empty str")
    return value


def _domain_sha256(raw: bytes) -> bytes:
    """SHA-256(DOMAIN_TRUST_ROOT || raw), returned as raw32 bytes."""
    if type(raw) is not bytes:
        raise TrustRootVerificationError("domain digest input must be bytes")
    return hashlib.sha256(DOMAIN_TRUST_ROOT + raw).digest()


def _decode_sha256_text(value: str, field: str, error: type[TrustRootVerificationError]) -> bytes:
    if not is_sha256(value):
        raise error(f"{field} must be 'sha256:' + 64 lower-hex characters")
    return bytes.fromhex(value[7:])


# --- public API ----------------------------------------------------------------


def validate_bootstrap_anchor(anchor: Any) -> None:
    """Validate the eight-field bootstrap anchor; raise on any violation.

    The anchor's raw32 public key and digests are the only trusted inputs for
    this MVP. PEM, Base64, hex strings, bytearray and memoryview are rejected.
    """
    a = _require_mapping(anchor, "BOOTSTRAP_ANCHOR", AnchorValidationError)
    _require_exact_fields(a, ANCHOR_FIELDS, "BOOTSTRAP_ANCHOR", AnchorValidationError)

    bootstrap_version = _require_uint64(
        a["bootstrap_version"], "bootstrap_version", AnchorValidationError
    )
    if bootstrap_version != BOOTSTRAP_VERSION:
        raise AnchorValidationError(
            f"unsupported bootstrap_version: expected {BOOTSTRAP_VERSION}, got {bootstrap_version}"
        )

    _require_nonempty_str(
        a["deployment_id_expected"], "deployment_id_expected", AnchorValidationError
    )
    _require_raw32(a["root_public_key"], "root_public_key", AnchorValidationError)
    _require_raw32(
        a["root_key_digest_expected"], "root_key_digest_expected", AnchorValidationError
    )
    _require_raw32(a["bootstrap_root_digest"], "bootstrap_root_digest", AnchorValidationError)
    _require_raw32(
        a["current_trust_root_digest"], "current_trust_root_digest", AnchorValidationError
    )

    suite = a["algorithm_suite_expected"]
    if not isinstance(suite, str) or suite != ALGORITHM_SUITE:
        raise AnchorValidationError(f"unsupported algorithm_suite_expected: {suite!r}")

    _require_uint64(a["bootstrap_epoch"], "bootstrap_epoch", AnchorValidationError)


def verify_trust_root(anchor: Any, trust_root: Any) -> TrustRootVerificationResult:
    """Verify a Trust Root against the fixed bootstrap anchor, fail closed.

    Order of checks: anchor validation -> Trust Root field set/types ->
    binding values -> domain-separated digests -> Ed25519 signature. All
    applicable checks must pass; a digest match never substitutes for a valid
    signature.
    """
    validate_bootstrap_anchor(anchor)
    tr = _require_mapping(trust_root, "Trust Root", TrustRootStructureError)
    _require_exact_fields(tr, TRUST_ROOT_FIELDS, "Trust Root", TrustRootStructureError)

    # --- structure / types (no key-table content validation in this MVP) ---
    schema = _require_nonempty_str(tr["schema"], "schema", TrustRootStructureError)
    deployment_id = _require_nonempty_str(
        tr["deployment_id"], "deployment_id", TrustRootStructureError
    )
    root_key_digest_text = _require_nonempty_str(
        tr["root_key_digest"], "root_key_digest", TrustRootStructureError
    )
    # root_cert_digest keeps its schema semantics: present and textual, but
    # its value is not validated and it is never used as a substitute.
    if not isinstance(tr["root_cert_digest"], str):
        raise TrustRootStructureError("root_cert_digest must be a str")
    algorithm_suite = _require_nonempty_str(
        tr["algorithm_suite"], "algorithm_suite", TrustRootStructureError
    )
    min_base = _require_uint64(tr["min_base"], "min_base", TrustRootStructureError)
    trust_root_version = _require_uint64(
        tr["trust_root_version"], "trust_root_version", TrustRootStructureError
    )
    for map_field in (
        "witness_identity",
        "decider_keys",
        "actor_keys",
        "writer_keys",
        "witness_keys",
        "external_witness_map",
    ):
        if not isinstance(tr[map_field], Mapping):
            raise TrustRootStructureError(f"{map_field} must be a mapping")
    _require_nonempty_str(tr["writer_key_id"], "writer_key_id", TrustRootStructureError)
    signature_text = _require_nonempty_str(
        tr["trust_root_signature"], "trust_root_signature", TrustRootStructureError
    )

    # --- binding checks ---
    if schema != SCHEMA:
        raise TrustRootBindingError(f"schema mismatch: expected {SCHEMA!r}, got {schema!r}")
    if algorithm_suite != ALGORITHM_SUITE:
        raise TrustRootBindingError(
            f"algorithm_suite mismatch: expected {ALGORITHM_SUITE!r}, got {algorithm_suite!r}"
        )
    if deployment_id != anchor["deployment_id_expected"]:
        raise TrustRootBindingError("deployment_id does not match anchor")
    if trust_root_version < min_base:
        raise TrustRootBindingError(
            f"trust_root_version {trust_root_version} < min_base {min_base}"
        )

    # --- canonical bytes: fields 1-14 only (field 15 excluded) ---
    unsigned: dict[str, Any] = {k: tr[k] for k in TRUST_ROOT_SIGNED_FIELDS}
    trust_root_bytes = canonical_json_bytes(unsigned)

    # --- domain-separated digests (never digest()/public_key_digest()) ---
    root_public_key = anchor["root_public_key"]  # already checked raw32
    computed_key_digest = _domain_sha256(root_public_key)
    if computed_key_digest != anchor["root_key_digest_expected"]:
        raise TrustRootDigestError("root public key digest does not match anchor expectation")
    if computed_key_digest != _decode_sha256_text(
        root_key_digest_text, "root_key_digest", TrustRootDigestError
    ):
        raise TrustRootDigestError("root_key_digest does not match recomputed key digest")

    computed_trust_root_digest = _domain_sha256(trust_root_bytes)
    if anchor["bootstrap_root_digest"] != anchor["current_trust_root_digest"]:
        raise TrustRootDigestError(
            "bootstrap_root_digest != current_trust_root_digest (fixed-root MVP requires equality)"
        )
    if computed_trust_root_digest != anchor["bootstrap_root_digest"]:
        raise TrustRootDigestError("Trust Root digest does not match anchor")
    if computed_trust_root_digest != anchor["current_trust_root_digest"]:
        raise TrustRootDigestError("Trust Root digest does not match current anchor digest")

    # --- real Ed25519 verification with domain-prefixed signing input ---
    try:
        signature = b64decode(signature_text)
    except (ValueError, TypeError) as exc:
        raise TrustRootSignatureError("trust_root_signature is not strict Base64") from exc
    if len(signature) != SIGNATURE_LEN:
        raise TrustRootSignatureError(
            f"decoded signature must be {SIGNATURE_LEN} bytes, got {len(signature)}"
        )
    signing_input = DOMAIN_TRUST_ROOT + trust_root_bytes
    try:
        public_key = Ed25519PublicKey.from_public_bytes(root_public_key)
        public_key.verify(signature, signing_input)
    except (InvalidSignature, ValueError) as exc:
        raise TrustRootSignatureError("Ed25519 verification failed") from exc

    return TrustRootVerificationResult(
        deployment_id=deployment_id,
        trust_root_version=trust_root_version,
        root_key_digest=computed_key_digest,
        trust_root_digest=computed_trust_root_digest,
    )
