"""Runtime Commitment mapping for Agent and Resource identifiers (I1.3-C-004-001).

Implements the B.1 identifier commitment already used by the R_auth native
circuit:

    digest = SHA256(domain_utf8 || 0x00 || identifier_utf8)
    field_value = Fr::from_le_bytes_mod_order(digest)
    runtime_bytes = 32-byte big-endian canonical Fr

Rules enforced here:

- raw UTF-8 input bytes are used; no Unicode NFC/NFKC normalization and no
  case folding are performed;
- the SHA-256 digest is interpreted little-endian and reduced into the
  BLS12-381 scalar field ``Fr``;
- the returned value is always a 32-byte big-endian canonical ``Fr``;
- this is **not** RFC 9380 ``expand_message_xmd`` and it does not call the
  C-002 ``runtime_binding_encoding.hash_to_fr`` helper used by the RFC 9380
  resource root mappings below.

This module also provides ``resource_root_commit``: an RFC 9380
``expand_message_xmd`` hash-to-field mapping of a C1-verified Resource Root
(32-byte big-endian canonical Fr) with a caller-supplied DST. It is a distinct
Runtime Binding primitive: it is neither the C1 Poseidon ``root_commitment`` /
R_auth PI 13 ``resource_edge_root_commit`` nor the ``P2_5_1_ID_V1`` identifier
commitment above. The A2 primitive keeps DST as an explicit caller parameter.

``resource_root_commit_v2`` is the versioned static Root object commitment used
by Runtime Binding. Its frozen 57-byte preimage is::

    schema_version (u8 = 0x01)
    || resource_edge_root (32-byte canonical Fr, big-endian)
    || mapping_version (u64 big-endian)
    || map_epoch (u64 big-endian)
    || ledger_state_version (u64 big-endian)

It binds Root content together with the three C.1 freshness versions. It is a
Host-computed binding commitment, not a circuit-verified commitment and not a
replacement for the C1 Poseidon ``root_commitment``. It carries no ``root_id``
or ``scope_id``: RootId is a replaceable publisher-governed alias, and scope
separation is the responsibility of the AllocationBinding ``scope_commit``.
The frozen production DST for V2 is ``RESOURCE_ROOT_DST_V2`` (protocol
``OA-RT-RESOURCE-v1``); tests use their own DST.

This module only provides the deterministic mapping. It does not prove that a
resource exists or who owns it; authenticity remains the responsibility of the
trusted Resource Registry, Root Trust, and the proof relation.
"""

from __future__ import annotations

import hashlib
from typing import Final

from .runtime_binding_encoding import hash_to_fr, runtime_be_to_fr_value

__all__ = [
    "AGENT_COMMIT_DOMAIN",
    "FR_LENGTH",
    "FR_MODULUS",
    "RESOURCE_COMMIT_DOMAIN",
    "RESOURCE_ROOT_DST_V2",
    "RESOURCE_ROOT_PREIMAGE_V2_LENGTH",
    "RESOURCE_ROOT_SCHEMA_VERSION_V2",
    "RuntimeCommitmentError",
    "resource_root_commit",
    "resource_root_commit_v2",
    "resource_root_preimage_v2",
    "terminal_exec_agent_commit",
    "terminal_resource_commit",
]

# BLS12-381 scalar field modulus (must match runtime_binding_encoding.FR_MODULUS).
FR_MODULUS: Final[int] = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001
FR_LENGTH: Final[int] = 32

AGENT_COMMIT_DOMAIN: Final[str] = "P2_5_1_AGENT_COMMIT_V1"
# Resource commitments reuse the R_auth identifier mapping DOMAIN_ID
# ("P2_5_1_ID_V1"); there is no independent resource hash domain.
RESOURCE_COMMIT_DOMAIN: Final[str] = "P2_5_1_ID_V1"


class RuntimeCommitmentError(ValueError):
    """Raised when an identifier cannot be mapped to a Runtime commitment."""

    def __init__(self, code: str, message: str | None = None) -> None:
        self.code = code
        super().__init__(message or code)


def _identifier_bytes(identifier: str, field: str) -> bytes:
    if not isinstance(identifier, str):
        raise RuntimeCommitmentError(
            f"INVALID_{field}_TYPE", f"{field} must be a str"
        )
    if not identifier:
        raise RuntimeCommitmentError(f"EMPTY_{field}", f"{field} must not be empty")
    try:
        return identifier.encode("utf-8")
    except UnicodeEncodeError:
        raise RuntimeCommitmentError(
            f"INVALID_{field}_UTF8", f"{field} must be valid UTF-8"
        ) from None


def _commit(domain: str, identifier: str, field: str) -> bytes:
    data = _identifier_bytes(identifier, field)
    digest = hashlib.sha256(domain.encode("utf-8") + b"\x00" + data).digest()
    value = int.from_bytes(digest, "little") % FR_MODULUS
    if not 0 <= value < FR_MODULUS:
        raise RuntimeCommitmentError("FR_OUT_OF_RANGE", "Fr value is not canonical")
    encoded = value.to_bytes(FR_LENGTH, "big")
    if len(encoded) != FR_LENGTH:
        raise RuntimeCommitmentError("INVALID_FR_LENGTH", "Fr must encode to 32 bytes")
    return encoded


def terminal_exec_agent_commit(subject_id: str) -> bytes:
    """Map a verified Execution Grant subject identity to Agent commitment bytes.

    ``subject_id`` must come from an already verified Execution Grant. It is
    not an ``executor_id`` and must not be taken from Planner arguments, a Web
    request body, or any caller-supplied substitute identity.
    """

    return _commit(AGENT_COMMIT_DOMAIN, subject_id, "SUBJECT_ID")


def terminal_resource_commit(resource_id: str) -> bytes:
    """Map a trusted resource identifier to Resource commitment bytes.

    This reuses the R_auth identifier domain ``P2_5_1_ID_V1``
    (``hash_to_fr(DOMAIN_ID, resource_id)``); no independent resource hash
    domain is introduced.

    ``resource_id`` must come from the deployment operator or a trusted
    Resource Registry. It is not ``resource_root_id``, ``resource_scope_id``,
    or an allocation ``scope_id``.
    """

    return _commit(RESOURCE_COMMIT_DOMAIN, resource_id, "RESOURCE_ID")


def resource_root_commit(resource_edge_root_be: bytes, *, dst: bytes) -> bytes:
    """Commit a C1-verified Resource Root with RFC 9380 XMD hash-to-field.

    The message is exactly the 32-byte big-endian canonical Fr produced by the
    O9 projection (C1 canonical LE -> Runtime BE). ``hash_to_fr`` applies
    ``expand_message_xmd`` with a 48-byte output, reduces it modulo the
    BLS12-381 scalar field and returns 32 big-endian bytes.

    ``dst`` is mandatory and explicit: this module defines no production DST
    and must not freeze ``OA-RT-RESOURCE-v1``. Only ``OA-RT-TEST-RESOURCE-v1``
    is used by tests.

    This is a Runtime Binding commitment primitive only. It is deliberately
    distinct from:

    - the C1 Poseidon ``root_commitment``, which is R_auth public input 13
      ``resource_edge_root_commit``;
    - :func:`terminal_resource_commit`, the ``P2_5_1_ID_V1`` identifier
      commitment.

    Root authenticity and freshness are not established here; they remain the
    responsibility of C1 Root Trust.
    """
    if not isinstance(resource_edge_root_be, bytes):
        raise RuntimeCommitmentError(
            "INVALID_RESOURCE_ROOT_TYPE", "resource_edge_root_be must be bytes"
        )
    if len(resource_edge_root_be) != FR_LENGTH:
        raise RuntimeCommitmentError(
            "INVALID_RESOURCE_ROOT_LENGTH",
            f"resource_edge_root_be must be exactly {FR_LENGTH} bytes",
        )
    if not isinstance(dst, bytes):
        raise RuntimeCommitmentError("INVALID_DST_TYPE", "dst must be bytes")
    if not dst:
        raise RuntimeCommitmentError("EMPTY_DST", "dst must not be empty")
    if len(dst) > 255:
        raise RuntimeCommitmentError("DST_TOO_LONG", "dst must be at most 255 bytes")
    try:
        runtime_be_to_fr_value(resource_edge_root_be)
    except ValueError:
        raise RuntimeCommitmentError(
            "NON_CANONICAL_RESOURCE_ROOT",
            "resource_edge_root_be must be a canonical Fr encoding (< r)",
        ) from None
    return hash_to_fr(resource_edge_root_be, dst)


# Frozen V2 protocol constants (I1.3-C-004-004-A3-A1 design gate).
RESOURCE_ROOT_SCHEMA_VERSION_V2: Final[int] = 0x01
RESOURCE_ROOT_PREIMAGE_V2_LENGTH: Final[int] = 57
RESOURCE_ROOT_DST_V2: Final[bytes] = b"OA-RT-RESOURCE-v1"
_U64_MAX: Final[int] = (1 << 64) - 1


def _require_u64(value: object, field: str, code: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise RuntimeCommitmentError(f"INVALID_{code}_TYPE", f"{field} must be an int")
    if not 0 <= value <= _U64_MAX:
        raise RuntimeCommitmentError(
            f"INVALID_{code}_RANGE", f"{field} must be an unsigned 64-bit value"
        )
    return value


def resource_root_preimage_v2(
    resource_edge_root_be: bytes,
    *,
    schema_version: int,
    mapping_version: int,
    map_epoch: int,
    ledger_state_version: int,
) -> bytes:
    """Return the frozen 57-byte V2 canonical preimage.

    Layout (no padding, no trailing bytes)::

        schema_version(u8) || resource_edge_root(32B BE Fr)
        || mapping_version(u64 BE) || map_epoch(u64 BE)
        || ledger_state_version(u64 BE)
    """
    if not isinstance(resource_edge_root_be, bytes):
        raise RuntimeCommitmentError(
            "INVALID_RESOURCE_ROOT_TYPE", "resource_edge_root_be must be bytes"
        )
    if len(resource_edge_root_be) != FR_LENGTH:
        raise RuntimeCommitmentError(
            "INVALID_RESOURCE_ROOT_LENGTH",
            f"resource_edge_root_be must be exactly {FR_LENGTH} bytes",
        )
    try:
        runtime_be_to_fr_value(resource_edge_root_be)
    except ValueError:
        raise RuntimeCommitmentError(
            "NON_CANONICAL_RESOURCE_ROOT",
            "resource_edge_root_be must be a canonical Fr encoding (< r)",
        ) from None
    if (
        isinstance(schema_version, bool)
        or not isinstance(schema_version, int)
        or schema_version != RESOURCE_ROOT_SCHEMA_VERSION_V2
    ):
        raise RuntimeCommitmentError(
            "UNSUPPORTED_RESOURCE_ROOT_SCHEMA_VERSION",
            f"schema_version must be {RESOURCE_ROOT_SCHEMA_VERSION_V2}",
        )
    mapping = _require_u64(mapping_version, "mapping_version", "MAPPING_VERSION")
    epoch = _require_u64(map_epoch, "map_epoch", "MAP_EPOCH")
    ledger = _require_u64(
        ledger_state_version, "ledger_state_version", "LEDGER_STATE_VERSION"
    )
    preimage = (
        bytes((RESOURCE_ROOT_SCHEMA_VERSION_V2,))
        + resource_edge_root_be
        + mapping.to_bytes(8, "big")
        + epoch.to_bytes(8, "big")
        + ledger.to_bytes(8, "big")
    )
    if len(preimage) != RESOURCE_ROOT_PREIMAGE_V2_LENGTH:
        raise RuntimeCommitmentError("INVALID_PREIMAGE_LENGTH")
    return preimage


def resource_root_commit_v2(
    resource_edge_root_be: bytes,
    *,
    schema_version: int,
    mapping_version: int,
    map_epoch: int,
    ledger_state_version: int,
    dst: bytes,
) -> bytes:
    """Commit a verified Resource Root object with the frozen V2 preimage.

    The preimage binds content and the three C.1 freshness versions, so a
    version-only change yields a different commitment. It does not bind
    ``root_id`` or ``scope_id``; those are handled by C.1 identity binding and
    the AllocationBinding ``scope_commit`` respectively.

    ``dst`` must be supplied explicitly (no default). Production callers use
    :data:`RESOURCE_ROOT_DST_V2`; tests use their own DST.

    This is a Host-computed RFC 9380 XMD commitment. It is not circuit-verified,
    is not the C1 Poseidon ``root_commitment`` / R_auth PI 13, and does not
    replace them. Root authenticity/freshness remain C.1 responsibilities.
    """
    preimage = resource_root_preimage_v2(
        resource_edge_root_be,
        schema_version=schema_version,
        mapping_version=mapping_version,
        map_epoch=map_epoch,
        ledger_state_version=ledger_state_version,
    )
    if not isinstance(dst, bytes):
        raise RuntimeCommitmentError("INVALID_DST_TYPE", "dst must be bytes")
    if not dst:
        raise RuntimeCommitmentError("EMPTY_DST", "dst must not be empty")
    if len(dst) > 255:
        raise RuntimeCommitmentError("DST_TOO_LONG", "dst must be at most 255 bytes")
    return hash_to_fr(preimage, dst)
