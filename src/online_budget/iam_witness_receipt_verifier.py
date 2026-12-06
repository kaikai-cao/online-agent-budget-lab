"""WitnessReceipt v2 Ed25519 signature verifier (B3).

Scope / frozen inputs:

* Signature message is exactly
  ``DOMAIN_WITNESS_RECEIPT_V2 || build_unsigned_bytes(receipt)``.
  ``DOMAIN_WITNESS_RECEIPT_V2 = b"IAM2-WITNESS-RECEIPT-v2\\x00"``.
* ``build_unsigned_bytes`` is reused from the B2 codec; this module never
  re-implements TLV encoding and never includes the signature suffix in the
  signing input.
* ``witness_public_key`` must be an already-resolved raw 32-byte Ed25519
  public key. This module does NOT look up, authenticate, or bind the key to
  a Trust Root; that responsibility stays with the upstream caller.
* No CCJ payload parsing, Writer signature verification, Trust Root parsing,
  Witness identity mapping, counter/COMMIT/JointDecision binding, or
  ``witness_decision`` enum semantics is implemented here. DEC01-DEC04 stay
  BLOCKED and are not implicitly resolved by this module.

Every deterministic failure is fail-closed: malformed public keys raise
``WitnessReceiptPublicKeyError``, failed signatures raise
``WitnessReceiptSignatureError``, and invalid receipt input propagates the
existing B1/B2 ``WitnessReceiptFieldError`` taxonomy. No partial result is
ever returned.
"""

from __future__ import annotations

from dataclasses import dataclass, fields

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from online_budget.iam_witness_receipt import (
    WitnessReceiptFieldError,
    WitnessReceiptV2,
    build_unsigned_bytes,
)

# --- frozen constants ----------------------------------------------------------

DOMAIN_WITNESS_RECEIPT_V2: bytes = b"IAM2-WITNESS-RECEIPT-v2\x00"
PUBLIC_KEY_LEN: int = 32


# --- fail-closed error taxonomy ------------------------------------------------


class WitnessReceiptVerificationError(ValueError):
    """Base class for B3 verifier-layer failures."""


class WitnessReceiptPublicKeyError(WitnessReceiptVerificationError):
    """Public key is not exact ``bytes`` of exactly 32 bytes."""


class WitnessReceiptSignatureError(WitnessReceiptVerificationError):
    """Signature does not verify under the frozen v2 domain."""


@dataclass(frozen=True)
class WitnessReceiptVerificationResult:
    """Immutable success result; returned only after a valid signature."""

    receipt: WitnessReceiptV2
    witness_public_key: bytes


# --- helpers -------------------------------------------------------------------


def _revalidate_receipt(receipt: object) -> WitnessReceiptV2:
    """Re-run B1 field validation through construction; never mutate input."""
    if type(receipt) is not WitnessReceiptV2:
        raise WitnessReceiptFieldError(
            f"receipt must be WitnessReceiptV2; got {type(receipt).__name__}"
        )
    return WitnessReceiptV2(
        **{f.name: getattr(receipt, f.name) for f in fields(WitnessReceiptV2)}
    )


def _validate_public_key(value: object) -> bytes:
    """Require an already-resolved raw 32-byte Ed25519 public key."""
    if type(value) is not bytes:
        raise WitnessReceiptPublicKeyError(
            f"witness_public_key must be exact bytes; got {type(value).__name__}"
        )
    if len(value) != PUBLIC_KEY_LEN:
        raise WitnessReceiptPublicKeyError(
            f"witness_public_key must be exactly {PUBLIC_KEY_LEN} bytes; got {len(value)}"
        )
    return value


# --- public entry point --------------------------------------------------------


def verify_receipt_v2(
    receipt: WitnessReceiptV2,
    witness_public_key: bytes,
) -> WitnessReceiptVerificationResult:
    """Verify a WitnessReceipt v2 signature against a resolved public key.

    The caller must have already resolved and authenticated ``witness_public_key``
    from a verified Trust Root. This function only performs the cryptographic
    check over ``DOMAIN_WITNESS_RECEIPT_V2 || build_unsigned_bytes(receipt)``.

    Returns an immutable result on success; raises fail-closed exceptions on
    any malformed input or signature mismatch.
    """
    key = _validate_public_key(witness_public_key)
    checked = _revalidate_receipt(receipt)

    # Reuse the B2 canonical encoding verbatim. The signature suffix is never
    # part of this message.
    unsigned = build_unsigned_bytes(checked)
    signing_input = DOMAIN_WITNESS_RECEIPT_V2 + unsigned

    try:
        public_key = Ed25519PublicKey.from_public_bytes(key)
    except (ValueError, TypeError) as exc:
        raise WitnessReceiptPublicKeyError(f"invalid Ed25519 public key: {exc}") from exc

    try:
        public_key.verify(checked.witness_signature, signing_input)
    except InvalidSignature as exc:
        raise WitnessReceiptSignatureError(
            "witness receipt signature does not verify under v2 domain"
        ) from exc

    return WitnessReceiptVerificationResult(receipt=checked, witness_public_key=key)


__all__ = [
    "DOMAIN_WITNESS_RECEIPT_V2",
    "PUBLIC_KEY_LEN",
    "WitnessReceiptVerificationError",
    "WitnessReceiptPublicKeyError",
    "WitnessReceiptSignatureError",
    "WitnessReceiptVerificationResult",
    "verify_receipt_v2",
]
