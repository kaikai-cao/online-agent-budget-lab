"""Binding encoding helpers for Runtime <-> ZKP commitments (I1.3-C-IMPL-002).

Implements only the frozen contract ``I1.3-B-DESIGN-001-R3.2.1`` §5:

- ``expand_message_xmd`` (RFC 9380 §5.3.1) with SHA-256;
- project-specific instantiation to the BLS12-381 scalar field ``Fr``
  (``L = 48``, ``m = 1``), i.e. ``hash_to_fr``;
- strict Fr parsing/serialization for Runtime (32-byte big-endian) and
  C1 ``CanonicalFr`` (32-byte little-endian).

Rules enforced here:

- ``SHA-256(...) mod r`` is **not** used (deprecated);
- no Pallas ``Fp`` helpers from ``e1_encoding`` are used;
- the DST is always supplied by the caller (no implicit/default domain);
- encodings ``>= r`` and wrong lengths are rejected.
"""

from __future__ import annotations

import hashlib
from typing import Final

__all__ = [
    "FR_LENGTH",
    "FR_MODULUS",
    "BindingEncodingError",
    "c1_le_to_runtime_be",
    "expand_message_xmd",
    "fr_value_to_runtime_be",
    "hash_to_fr",
    "runtime_be_to_c1_le",
    "runtime_be_to_fr_value",
]

# BLS12-381 scalar field modulus (must match runtime_binding.FR_MODULUS).
FR_MODULUS: Final[int] = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001
FR_LENGTH: Final[int] = 32
_HASH_LEN: Final[int] = 32  # SHA-256 output, b_in_bytes
_BLOCK_LEN: Final[int] = 64  # SHA-256 block size, s_in_bytes
_EXPAND_LENGTH: Final[int] = 48  # L for the 255-bit Fr with k = 128


class BindingEncodingError(ValueError):
    """Raised when an input violates the frozen encoding rules."""

    def __init__(self, code: str, message: str | None = None) -> None:
        self.code = code
        super().__init__(message or code)


def _i2osp(value: int, length: int) -> bytes:
    return value.to_bytes(length, "big")


def _os2ip(data: bytes) -> int:
    return int.from_bytes(data, "big")


def _xor(left: bytes, right: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(left, right))


def expand_message_xmd(message: bytes, dst: bytes, output_length: int) -> bytes:
    """RFC 9380 ``expand_message_xmd`` instantiated with SHA-256."""

    if not isinstance(message, (bytes, bytearray)):
        raise BindingEncodingError("INVALID_MESSAGE_TYPE")
    if not isinstance(dst, (bytes, bytearray)):
        raise BindingEncodingError("INVALID_DST_TYPE")
    dst_bytes = bytes(dst)
    if len(dst_bytes) > 255:
        raise BindingEncodingError("DST_TOO_LONG")
    if isinstance(output_length, bool) or not isinstance(output_length, int):
        raise BindingEncodingError("INVALID_OUTPUT_LENGTH")
    if not 0 <= output_length <= 0xFFFF:
        raise BindingEncodingError("INVALID_OUTPUT_LENGTH")
    msg = bytes(message)
    ell = -(-output_length // _HASH_LEN)  # ceil
    if ell > 255:
        raise BindingEncodingError("OUTPUT_LENGTH_TOO_LONG")

    dst_prime = dst_bytes + _i2osp(len(dst_bytes), 1)
    z_pad = bytes(_BLOCK_LEN)
    l_i_b_str = _i2osp(output_length, 2)
    msg_prime = z_pad + msg + l_i_b_str + _i2osp(0, 1) + dst_prime

    b_0 = hashlib.sha256(msg_prime).digest()
    b_vals = [hashlib.sha256(b_0 + _i2osp(1, 1) + dst_prime).digest()]
    for index in range(2, ell + 1):
        b_vals.append(
            hashlib.sha256(
                _xor(b_0, b_vals[-1]) + _i2osp(index, 1) + dst_prime
            ).digest()
        )
    return b"".join(b_vals)[:output_length]


def hash_to_fr(message: bytes, dst: bytes) -> bytes:
    """Return the 32-byte big-endian Fr element for ``message`` and ``dst``."""

    uniform_bytes = expand_message_xmd(message, dst, _EXPAND_LENGTH)
    value = _os2ip(uniform_bytes) % FR_MODULUS
    return value.to_bytes(FR_LENGTH, "big")


def runtime_be_to_fr_value(encoded: bytes) -> int:
    """Parse a 32-byte big-endian Fr; reject wrong lengths and ``>= r``."""

    if not isinstance(encoded, (bytes, bytearray)):
        raise BindingEncodingError("INVALID_INPUT_TYPE")
    raw = bytes(encoded)
    if len(raw) != FR_LENGTH:
        raise BindingEncodingError("INVALID_FR_LENGTH")
    value = _os2ip(raw)
    if value >= FR_MODULUS:
        raise BindingEncodingError("NON_CANONICAL_FR")
    return value


def fr_value_to_runtime_be(value: int) -> bytes:
    """Serialize an Fr numeric value as 32-byte big-endian."""

    if isinstance(value, bool) or not isinstance(value, int):
        raise BindingEncodingError("INVALID_FR_VALUE_TYPE")
    if not 0 <= value < FR_MODULUS:
        raise BindingEncodingError("NON_CANONICAL_FR")
    return value.to_bytes(FR_LENGTH, "big")


def c1_le_to_runtime_be(encoded: bytes) -> bytes:
    """C1 ``CanonicalFr`` (little-endian) -> Runtime Fr (big-endian)."""

    if not isinstance(encoded, (bytes, bytearray)):
        raise BindingEncodingError("INVALID_INPUT_TYPE")
    raw = bytes(encoded)
    if len(raw) != FR_LENGTH:
        raise BindingEncodingError("INVALID_FR_LENGTH")
    value = _os2ip(raw[::-1])
    if value >= FR_MODULUS:
        raise BindingEncodingError("NON_CANONICAL_FR")
    return value.to_bytes(FR_LENGTH, "big")


def runtime_be_to_c1_le(encoded: bytes) -> bytes:
    """Runtime Fr (big-endian) -> C1 ``CanonicalFr`` (little-endian)."""

    value = runtime_be_to_fr_value(encoded)
    return value.to_bytes(FR_LENGTH, "little")
