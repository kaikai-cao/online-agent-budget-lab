"""B1-4.6-C2-D-R1 -- historical Allocation Snapshot canonicalization & binding.

Implements the frozen C2-D-B-R2 contract.  A snapshot is content-addressed:

    snapshot_id = canonical_digest("agent-allocation-trust-snapshot-v1", S_body)

``S_body`` is a pure JSON-serializable structure whose public keys are the
64-char lowercase hex of the raw 32-byte Ed25519 key.  Two input forms are
accepted so that the Service (raw deployment mapping) and the Executor
(parsed, in-memory mapping) reach the SAME ``S_body``:

  * ``form="raw"``    -- ``{"allowed_coordinators": {cid: {"trusted_keys":
                          {kid: <base64 str>}}}}``
  * ``form="parsed"`` -- ``{cid: {"trusted_keys": {kid: Ed25519PublicKey}}}``

Base64 canonicality (strict decode, 32 bytes, re-encode byte equality) is
enforced ONLY for the raw form, which is the actual JSON-ingested deployment
path.  The parsed form holds already-parsed key objects and therefore cannot
re-check an original base64 spelling; it still participates fully in the
content-address check via the hex body.

Duplicate JSON object keys are rejected at the JSON PARSE layer, never by a
plain ``dict`` afterwards (a dict has already lost the duplicate).  This is
why :func:`strict_json_loads` uses ``object_pairs_hook``.

This module never creates trust from a receipt: it only verifies that the
deployment-supplied snapshot content matches the deployment-supplied id.
"""

from __future__ import annotations

import json
from typing import Any, Mapping

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .canonical import b64decode, b64encode, is_sha256, public_key_bytes
from .e1_encoding import canonical_digest

SNAPSHOT_DOMAIN = "agent-allocation-trust-snapshot-v1"


class AllocationSnapshotError(ValueError):
    """A snapshot failed canonicalization or content binding; fail closed."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


def _ascii_identifier(value: Any, label: str) -> str:
    """Non-empty ASCII str only; reject unicode, empty, null and other types."""
    if not isinstance(value, str) or not value or not value.isascii():
        raise AllocationSnapshotError(
            "SNAPSHOT_ID_NON_ASCII", f"{label} must be a non-empty ASCII string"
        )
    return value


def _public_key_hex(value: Any) -> str:
    """Return the canonical 64-char lowercase hex of a 32-byte Ed25519 key."""
    if isinstance(value, Ed25519PublicKey):
        raw = public_key_bytes(value)
        if len(raw) != 32:  # defensive; Ed25519 public keys are always 32 bytes
            raise AllocationSnapshotError("SNAPSHOT_KEY_LENGTH", "public key is not 32 bytes")
        return raw.hex()
    if isinstance(value, str):
        try:
            raw = b64decode(value)  # validate=True: rejects whitespace / urlsafe / bad padding
        except Exception as exc:  # noqa: BLE001 - surface a stable fail-closed code
            raise AllocationSnapshotError("SNAPSHOT_BASE64_INVALID", "key is not strict base64") from exc
        if len(raw) != 32:
            raise AllocationSnapshotError("SNAPSHOT_KEY_LENGTH", "decoded key is not 32 bytes")
        if b64encode(raw) != value:
            raise AllocationSnapshotError(
                "SNAPSHOT_BASE64_NONCANONICAL", "base64 re-encoding differs from input"
            )
        return raw.hex()
    raise AllocationSnapshotError("SNAPSHOT_KEY_TYPE", "key must be base64 str or Ed25519PublicKey")


def canonicalize_snapshot(snapshot: Mapping[str, Any], *, form: str) -> dict[str, Any]:
    """Canonicalize one snapshot into a pure-JSON ``S_body``.

    ``form`` must be ``"raw"`` (deployment mapping) or ``"parsed"`` (in-memory
    mapping).  Every layer is checked for exact field set, mapping type and
    value type; unknown fields, empty mappings, null and unexpected types are
    rejected.  Output never contains ``bytes``.
    """
    if form not in ("raw", "parsed"):
        raise AllocationSnapshotError("SNAPSHOT_FORM", "form must be 'raw' or 'parsed'")
    if not isinstance(snapshot, Mapping):
        raise AllocationSnapshotError("SNAPSHOT_SHAPE", "snapshot must be a mapping")

    if form == "raw":
        if set(snapshot) != {"allowed_coordinators"}:
            raise AllocationSnapshotError(
                "SNAPSHOT_FIELDS", "raw snapshot must contain exactly allowed_coordinators"
            )
        coords = snapshot["allowed_coordinators"]
    else:
        coords = snapshot

    if not isinstance(coords, Mapping) or not coords:
        raise AllocationSnapshotError("SNAPSHOT_EMPTY", "coordinators must be a non-empty mapping")

    out_coords: dict[str, Any] = {}
    for coordinator_id, coord in coords.items():
        _ascii_identifier(coordinator_id, "coordinator_id")
        if not isinstance(coord, Mapping) or set(coord) != {"trusted_keys"}:
            raise AllocationSnapshotError(
                "SNAPSHOT_COORDINATOR_FIELDS", "coordinator must contain exactly trusted_keys"
            )
        keys = coord["trusted_keys"]
        if not isinstance(keys, Mapping) or not keys:
            raise AllocationSnapshotError("SNAPSHOT_EMPTY", "trusted_keys must be a non-empty mapping")
        out_keys: dict[str, str] = {}
        for key_id, key_value in keys.items():
            _ascii_identifier(key_id, "key_id")
            out_keys[key_id] = _public_key_hex(key_value)
        out_coords[coordinator_id] = {"trusted_keys": out_keys}

    return {"allowed_coordinators": out_coords}


def compute_snapshot_id(s_body: Mapping[str, Any]) -> str:
    """The single digest entry point for a canonical snapshot body."""
    return canonical_digest(SNAPSHOT_DOMAIN, s_body)


def snapshot_id_from_parts(*, coordinator_id: str, key_id: str, key_b64: str) -> str:
    """Content-addressed id for a one-key raw snapshot (test/deploy helper)."""
    raw = {"allowed_coordinators": {coordinator_id: {"trusted_keys": {key_id: key_b64}}}}
    return compute_snapshot_id(canonicalize_snapshot(raw, form="raw"))


def validate_snapshot_binding(
    snapshot_id: Any, snapshot: Mapping[str, Any], *, form: str
) -> dict[str, Any]:
    """Verify ``computed_snapshot_id == configured_snapshot_id``; fail closed."""
    if not is_sha256(snapshot_id):
        raise AllocationSnapshotError("SNAPSHOT_ID_FORMAT", "snapshot_id must be a sha256 digest")
    s_body = canonicalize_snapshot(snapshot, form=form)
    computed = compute_snapshot_id(s_body)
    if computed != snapshot_id:
        raise AllocationSnapshotError(
            "SNAPSHOT_DIGEST_MISMATCH", "snapshot_id does not match canonical content"
        )
    return s_body


def validate_allocation_trust_snapshots(
    trust_snapshots: Mapping[str, Any], *, form: str
) -> None:
    """Validate the ID↔content binding of every snapshot in a trust mapping.

    An empty mapping is allowed (it means "no Allocation trust enrolled").
    Any malformed snapshot fails closed.
    """
    if trust_snapshots is None:
        return
    if not isinstance(trust_snapshots, Mapping):
        raise AllocationSnapshotError("TRUST_SNAPSHOTS_SHAPE", "trust snapshots must be a mapping")
    for snapshot_id, snapshot in trust_snapshots.items():
        validate_snapshot_binding(snapshot_id, snapshot, form=form)


def _reject_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """object_pairs_hook: reject any repeated object key at every JSON level."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise AllocationSnapshotError("JSON_DUPLICATE_KEY", f"duplicate JSON object key: {key}")
        result[key] = value
    return result


def strict_json_loads(text: str) -> Any:
    """JSON parser that rejects duplicate object keys at the parse layer."""
    return json.loads(text, object_pairs_hook=_reject_duplicate_pairs)


__all__ = [
    "SNAPSHOT_DOMAIN",
    "AllocationSnapshotError",
    "canonicalize_snapshot",
    "compute_snapshot_id",
    "snapshot_id_from_parts",
    "validate_snapshot_binding",
    "validate_allocation_trust_snapshots",
    "strict_json_loads",
]
