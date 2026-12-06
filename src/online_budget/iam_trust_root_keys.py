"""Trust Root key-record validation for the IAM MVP (MVP-02-02).

This is the layer AFTER ``verify_trust_root()`` (MVP-02-01): it assumes the
Trust Root already passed fixed-root Ed25519 verification and validates the
authorisation state of the six nested record types inside it. It does NOT
replace Bootstrap Root verification, does NOT emit ``CONFIG_LAYER_*``, and
does NOT read the system clock or derive an epoch.

Scope / frozen protocol sources:

* R3.2.7 / R3.2.8 / R3.2.9 §11.1 - six nested record schemas and cross-table
  rules (key_purpose isolation, writer_key_id binding, witness_keys global
  uniqueness, external_witness_map injective + witness_identity binding).
* MVP-02-00-R2 - public_key Base64, integer-second times, uint64 epoch,
  display_name as display-only metadata.
* MVP-02-00 (R1) - uint64 semantics (int, no bool, 0..2**64-1).

Every deterministic failure raises a fail-closed exception. No invalid record
is silently filtered; the whole validation fails on the first violation.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from online_budget.canonical import b64decode, b64encode

# --- frozen constants ----------------------------------------------------------

UINT64_MAX: int = 2**64 - 1
RAW32_LEN: int = 32

# Six nested record schemas (R3.2.7/8/9 §11.1). Exact field sets, no extras.
DECIDER_RECORD_FIELDS: frozenset[str] = frozenset(
    {
        "decider_id",
        "public_key",
        "key_purpose",
        "not_before",
        "expiry",
        "revoked",
        "revocation_epoch",
    }
)
ACTOR_RECORD_FIELDS: frozenset[str] = frozenset(
    {
        "actor_id",
        "public_key",
        "key_purpose",
        "not_before",
        "expiry",
        "revoked",
        "revocation_epoch",
    }
)
WRITER_RECORD_FIELDS: frozenset[str] = frozenset(
    {
        "writer_id",
        "public_key",
        "key_purpose",
        "not_before",
        "expiry",
        "revoked",
        "revocation_epoch",
    }
)
WITNESS_KEY_RECORD_FIELDS: frozenset[str] = frozenset(
    {
        "public_key",
        "key_purpose",
        "not_before",
        "expiry",
        "revoked",
        "revocation_epoch",
    }
)
WITNESS_IDENTITY_FIELDS: frozenset[str] = frozenset(
    {
        "witness_id",
        "display_name",
        "not_before",
        "expiry",
        "revoked",
        "revocation_epoch",
    }
)
EXTERNAL_WITNESS_ENTRY_FIELDS: frozenset[str] = frozenset({"witness_id"})

# key_purpose per table (R3.2.9 §11.1 / §8.9.6).
DECIDER_PURPOSES: frozenset[str] = frozenset({"decision", "activation_revocation"})
ACTOR_PURPOSES: frozenset[str] = frozenset({"activation_confirmation"})
WRITER_PURPOSES: frozenset[str] = frozenset({"writer_frame"})
WITNESS_PURPOSES: frozenset[str] = frozenset({"witness_receipt"})

# Top-level map fields consumed by this layer.
KEY_TABLE_FIELDS: tuple[str, ...] = (
    "witness_identity",
    "decider_keys",
    "actor_keys",
    "writer_keys",
    "witness_keys",
    "external_witness_map",
)


# --- fail-closed error taxonomy ------------------------------------------------


class KeyRecordValidationError(ValueError):
    """Base class for every deterministic key-record validation failure."""


class KeyRecordStructureError(KeyRecordValidationError):
    """Field-set mismatch, non-mapping, or wrong identity-field type."""


class KeyRecordEncodingError(KeyRecordValidationError):
    """public_key Base64 / length / canonical re-encoding violation."""


class KeyRecordTimeError(KeyRecordValidationError):
    """not_before / expiry / current_time type or validity-window violation."""


class KeyRecordRevocationError(KeyRecordValidationError):
    """revoked / revocation_epoch / current_epoch type or revocation rule."""


class KeyRecordPurposeError(KeyRecordValidationError):
    """key_purpose is missing, unknown, or does not match its table role."""


class KeyRecordReferenceError(KeyRecordValidationError):
    """Cross-table key ID collision, missing reference, or injectivity failure."""


@dataclass(frozen=True)
class KeyRecordValidationResult:
    """Auditable counts for a successful key-table validation.

    Not a ``CONFIG_LAYER_*`` value. No claim about the trustworthiness of the
    caller-supplied ``current_time``/``current_epoch`` is implied.
    """

    decider_key_count: int
    actor_key_count: int
    writer_key_count: int
    witness_key_count: int
    witness_identity_count: int
    external_witness_count: int

    def as_dict(self) -> dict[str, int]:
        return {
            "decider_key_count": self.decider_key_count,
            "actor_key_count": self.actor_key_count,
            "writer_key_count": self.writer_key_count,
            "witness_key_count": self.witness_key_count,
            "witness_identity_count": self.witness_identity_count,
            "external_witness_count": self.external_witness_count,
        }


# --- small validation helpers --------------------------------------------------


def _require_mapping(value: Any, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise KeyRecordStructureError(
            f"{label} must be a mapping, got {type(value).__name__}"
        )
    return value


def _require_exact_fields(
    obj: Mapping[str, Any],
    expected: frozenset[str],
    label: str,
) -> None:
    actual = frozenset(obj.keys())
    missing = sorted(expected - actual)
    extra = sorted(actual - expected)
    if missing or extra:
        raise KeyRecordStructureError(
            f"{label} field set mismatch: missing={missing}, extra={extra}"
        )


def _require_nonempty_str(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise KeyRecordStructureError(f"{label} must be a non-empty str")
    return value


def _require_uint64(value: Any, label: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise KeyRecordRevocationError(f"{label} must be an int (bool rejected)")
    if not 0 <= value <= UINT64_MAX:
        raise KeyRecordRevocationError(f"{label} out of uint64 range 0..2^64-1")
    return value


def _require_unix_seconds(value: Any, label: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise KeyRecordTimeError(f"{label} must be an int (bool rejected)")
    return value


def _decode_public_key(value: Any, label: str) -> bytes:
    """Strict Base64 -> raw32 -> canonical re-encoding check (MVP-02-00-R2)."""
    if not isinstance(value, str):
        raise KeyRecordEncodingError(f"{label} must be a str, got {type(value).__name__}")
    try:
        raw = b64decode(value)
    except (ValueError, TypeError) as exc:
        raise KeyRecordEncodingError(f"{label} is not strict Base64") from exc
    if len(raw) != RAW32_LEN:
        raise KeyRecordEncodingError(
            f"{label} must decode to exactly {RAW32_LEN} bytes, got {len(raw)}"
        )
    if b64encode(raw) != value:
        raise KeyRecordEncodingError(f"{label} is not canonical Base64 (re-encode mismatch)")
    return raw


def _check_validity_window(record: Mapping[str, Any], label: str, current_time: int) -> None:
    not_before = _require_unix_seconds(record["not_before"], f"{label}.not_before")
    expiry = _require_unix_seconds(record["expiry"], f"{label}.expiry")
    if not not_before <= current_time <= expiry:
        raise KeyRecordTimeError(
            f"{label} outside validity window: {not_before} <= {current_time} <= {expiry} failed"
        )


def _check_revocation(record: Mapping[str, Any], label: str, current_epoch: int) -> None:
    revoked = record["revoked"]
    if not isinstance(revoked, bool):
        raise KeyRecordRevocationError(f"{label}.revoked must be a bool")
    revocation_epoch = _require_uint64(
        record["revocation_epoch"], f"{label}.revocation_epoch"
    )
    if revoked or current_epoch >= revocation_epoch:
        raise KeyRecordRevocationError(f"{label} is revoked at current_epoch={current_epoch}")


def _check_purpose(value: Any, allowed: frozenset[str], label: str) -> str:
    if not isinstance(value, str) or value not in allowed:
        raise KeyRecordPurposeError(
            f"{label}.key_purpose must be one of {sorted(allowed)}, got {value!r}"
        )
    return value


def _validate_key_record(
    record: Any,
    expected_fields: frozenset[str],
    allowed_purposes: frozenset[str],
    identity_field: str | None,
    label: str,
    current_time: int,
    current_epoch: int,
) -> str:
    """Validate one key record; return its public key (unused here, audited)."""
    r = _require_mapping(record, label)
    _require_exact_fields(r, expected_fields, label)
    if identity_field is not None:
        _require_nonempty_str(r[identity_field], f"{label}.{identity_field}")
    _decode_public_key(r["public_key"], f"{label}.public_key")
    _check_purpose(r["key_purpose"], allowed_purposes, label)
    _check_validity_window(r, label, current_time)
    _check_revocation(r, label, current_epoch)
    return ""  # public key content is validated, not consumed in this MVP


def _validate_identity_record(record: Any, label: str, current_time: int, current_epoch: int) -> str:
    r = _require_mapping(record, label)
    _require_exact_fields(r, WITNESS_IDENTITY_FIELDS, label)
    witness_id = _require_nonempty_str(r["witness_id"], f"{label}.witness_id")
    # display_name: display-only metadata. Type/UTF-8 string check only; never
    # used for identity, authorisation, signature, revocation or reference.
    if not isinstance(r["display_name"], str):
        raise KeyRecordStructureError(f"{label}.display_name must be a str")
    _check_validity_window(r, label, current_time)
    _check_revocation(r, label, current_epoch)
    return witness_id


# --- public API ----------------------------------------------------------------


def validate_trust_root_key_records(
    trust_root: Any,
    *,
    current_time: int,
    current_epoch: int,
) -> KeyRecordValidationResult:
    """Validate the six nested Trust Root key tables, fail closed.

    ``current_time`` (UTC Unix integer seconds) and ``current_epoch`` (uint64)
    MUST be supplied by the caller; this module never reads a clock or derives
    an epoch, and it does not prove the caller's values are trustworthy.
    """
    tr = _require_mapping(trust_root, "Trust Root")
    now = _require_unix_seconds(current_time, "current_time")
    epoch = _require_uint64(current_epoch, "current_epoch")

    tables: dict[str, Mapping[str, Any]] = {}
    for field in KEY_TABLE_FIELDS:
        tables[field] = _require_mapping(tr[field], field)

    witness_identity = tables["witness_identity"]
    decider_keys = tables["decider_keys"]
    actor_keys = tables["actor_keys"]
    writer_keys = tables["writer_keys"]
    witness_keys = tables["witness_keys"]
    external_witness_map = tables["external_witness_map"]

    # --- per-record validation (six schemas) ---------------------------------
    for key_id, record in decider_keys.items():
        _require_nonempty_str(key_id, "decider_keys key")
        _validate_key_record(
            record,
            DECIDER_RECORD_FIELDS,
            DECIDER_PURPOSES,
            "decider_id",
            f"decider_keys[{key_id!r}]",
            now,
            epoch,
        )
    for key_id, record in actor_keys.items():
        _require_nonempty_str(key_id, "actor_keys key")
        _validate_key_record(
            record,
            ACTOR_RECORD_FIELDS,
            ACTOR_PURPOSES,
            "actor_id",
            f"actor_keys[{key_id!r}]",
            now,
            epoch,
        )
    for key_id, record in writer_keys.items():
        _require_nonempty_str(key_id, "writer_keys key")
        _validate_key_record(
            record,
            WRITER_RECORD_FIELDS,
            WRITER_PURPOSES,
            "writer_id",
            f"writer_keys[{key_id!r}]",
            now,
            epoch,
        )

    identity_ids: set[str] = set()
    for map_key, record in witness_identity.items():
        _require_nonempty_str(map_key, "witness_identity key")
        witness_id = _validate_identity_record(
            record, f"witness_identity[{map_key!r}]", now, epoch
        )
        # WitnessIdentityRecord.witness_id must equal its map key (§11.1).
        if witness_id != map_key:
            raise KeyRecordReferenceError(
                f"witness_identity[{map_key!r}].witness_id={witness_id!r} mismatches map key"
            )
        identity_ids.add(witness_id)

    # witness_keys: map<witness_id, map<witness_key_id, WitnessKeyRecord>>.
    all_witness_key_ids: set[str] = set()
    witness_key_count = 0
    for outer_id, inner in witness_keys.items():
        _require_nonempty_str(outer_id, "witness_keys key")
        if outer_id not in identity_ids:
            raise KeyRecordReferenceError(
                f"witness_keys[{outer_id!r}] does not hit witness_identity"
            )
        inner_map = _require_mapping(inner, f"witness_keys[{outer_id!r}]")
        for key_id, record in inner_map.items():
            _require_nonempty_str(key_id, "witness_key_id")
            if key_id in all_witness_key_ids:
                raise KeyRecordReferenceError(f"duplicate witness_key_id {key_id!r}")
            all_witness_key_ids.add(key_id)
            _validate_key_record(
                record,
                WITNESS_KEY_RECORD_FIELDS,
                WITNESS_PURPOSES,
                None,
                f"witness_keys[{outer_id!r}][{key_id!r}]",
                now,
                epoch,
            )
            witness_key_count += 1

    for external_id, entry in external_witness_map.items():
        _require_nonempty_str(external_id, "external_witness_map key")
        e = _require_mapping(entry, f"external_witness_map[{external_id!r}]")
        _require_exact_fields(e, EXTERNAL_WITNESS_ENTRY_FIELDS, f"external_witness_map[{external_id!r}]")
        target = _require_nonempty_str(
            e["witness_id"], f"external_witness_map[{external_id!r}].witness_id"
        )
        if target not in identity_ids:
            raise KeyRecordReferenceError(
                f"external_witness_map[{external_id!r}] -> {target!r} not in witness_identity"
            )

    # --- cross-table rules ----------------------------------------------------
    decider_ids = set(decider_keys)
    actor_ids = set(actor_keys)
    writer_ids = set(writer_keys)
    pairs: tuple[tuple[str, set[str], set[str]], ...] = (
        ("decider/actor", decider_ids, actor_ids),
        ("decider/writer", decider_ids, writer_ids),
        ("decider/witness", decider_ids, all_witness_key_ids),
        ("actor/writer", actor_ids, writer_ids),
        ("actor/witness", actor_ids, all_witness_key_ids),
        ("writer/witness", writer_ids, all_witness_key_ids),
    )
    for label, left, right in pairs:
        overlap = left & right
        if overlap:
            raise KeyRecordReferenceError(
                f"cross-role key_id collision ({label}): {sorted(overlap)}"
            )

    writer_key_id = _require_nonempty_str(tr.get("writer_key_id"), "writer_key_id")
    if writer_key_id not in writer_ids:
        raise KeyRecordReferenceError("writer_key_id does not hit writer_keys")

    # external_witness_map injectivity: distinct external id -> same witness_id.
    mapped_targets: dict[str, str] = {}
    for external_id, entry in external_witness_map.items():
        target = entry["witness_id"]
        if target in mapped_targets and mapped_targets[target] != external_id:
            raise KeyRecordReferenceError(
                f"external_witness_map is not injective: {target!r} <- "
                f"{mapped_targets[target]!r} and {external_id!r}"
            )
        mapped_targets[target] = external_id

    return KeyRecordValidationResult(
        decider_key_count=len(decider_keys),
        actor_key_count=len(actor_keys),
        writer_key_count=len(writer_keys),
        witness_key_count=witness_key_count,
        witness_identity_count=len(witness_identity),
        external_witness_count=len(external_witness_map),
    )
