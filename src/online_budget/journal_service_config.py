"""E1.9-B -- Journal Service configuration (fixed registries).

This module holds the immutable, deployment-time configuration of the
independent Journal Service:

  * ``os_identity -> allowed executor_id`` mapping (B.3 OS identity binding);
  * ``executor_id -> public_key`` registry (B.3/B.4 Receipt signature root);
  * the pipe name, the frozen Journal DB path and the service-owned idempotency
    DB path.

Design rules (E1.9-B2 design doc, B2.1/B2.2):
  * the registries are initialised by ``ADMIN`` at deploy time and are FIXED for
    the lifetime of the process.  There is deliberately NO runtime API to add,
    replace or upload a key or identity mapping -- a client cannot smuggle in
    its own public key;
  * R-A2 / A2-1: an OS SID maps to EXACTLY ONE ``executor_id``.  Configuration
    loading rejects empty/multi-valued mappings; SID is the sole primary key,
    an account name is never used to resolve identity.  The request-supplied
    ``executor_id`` is a *claim* checked for strict equality against the SID
    mapping -- it is never an authenticated fact;
  * no mapping / no public key -> fail closed.

This module never opens a database or performs IO beyond parsing; it only
validates configuration shape and exposes immutable views.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any, Mapping

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .canonical import b64decode, public_key_from_b64, public_key_digest, is_sha256
from .allocation_snapshot import (
    AllocationSnapshotError,
    validate_allocation_trust_snapshots,
)


class ServiceConfigError(ValueError):
    """Raised when a deployment configuration is invalid or incomplete."""


@dataclass(frozen=True)
class ServiceConfig:
    """Immutable service configuration with pre-parsed Ed25519 public keys."""

    pipe_name: str
    journal_db_path: Path
    idempotency_db_path: Path
    journal_signing_key_b64: str
    journal_verify_key_b64: str
    allowed_client_sids: tuple[str, ...]
    os_identity_to_executor_ids: Mapping[str, frozenset[str]]
    executor_public_keys: Mapping[str, Ed25519PublicKey]
    # B-F2 private-file isolation.  Empty means "not configured": the service
    # prints a warning instead of silently assuming the ACL is safe.
    journal_service_sid: str = ""
    executor_account_sids: tuple[str, ...] = ()
    # B1-4.5: deployment-enrolled historical Allocation trust.  Empty means
    # no Allocation RESULT can be verified; receipts never create trust.
    allocation_trust_snapshots: Mapping[str, Mapping[str, Mapping[str, Ed25519PublicKey]]] = field(
        default_factory=lambda: MappingProxyType({})
    )

    # -- constructors -----------------------------------------------------------
    @classmethod
    def from_dict(cls, data: Mapping[str, Any], *, base_dir: str | Path | None = None) -> "ServiceConfig":
        """Parse and validate a deployment config mapping.

        Expected keys::

            pipe_name                    str
            journal_db_path              str (path)
            idempotency_db_path          str (path)
            journal_signing_key_b64      str (base64, 32-byte Ed25519 seed)
            journal_verify_key_b64       str (base64, 32-byte Ed25519 pubkey)
            allowed_client_sids          list[str]  (SID strings for the pipe ACL)
            os_identity_to_executor_ids  dict[str, list[str]]
            executor_public_keys         dict[str, str(base64 pubkey)]
            journal_service_sid          str  (optional, B-F2: service account SID owning key/DB)
            executor_account_sids        list[str]  (optional, B-F2: SIDs denied key/DB access)
        """
        if not isinstance(data, Mapping):
            raise ServiceConfigError("config must be a mapping")
        root = Path(base_dir) if base_dir is not None else Path(".")

        pipe_name = data.get("pipe_name")
        if not isinstance(pipe_name, str) or not pipe_name or "\\" in pipe_name:
            raise ServiceConfigError("pipe_name must be a non-empty string without backslashes")

        def _path(key: str) -> Path:
            value = data.get(key)
            if not isinstance(value, str) or not value:
                raise ServiceConfigError(f"{key} must be a non-empty path string")
            p = Path(value)
            return p if p.is_absolute() else root / p

        journal_path = _path("journal_db_path")
        idem_path = _path("idempotency_db_path")
        if journal_path == idem_path:
            raise ServiceConfigError("journal_db_path and idempotency_db_path must differ")

        sign_b64 = data.get("journal_signing_key_b64")
        verify_b64 = data.get("journal_verify_key_b64")
        for key, value in (("journal_signing_key_b64", sign_b64), ("journal_verify_key_b64", verify_b64)):
            if not isinstance(value, str) or not value:
                raise ServiceConfigError(f"{key} must be a non-empty base64 string")
            try:
                raw = b64decode(value)
            except Exception as exc:  # noqa: BLE001 - surface config error
                raise ServiceConfigError(f"{key} is not valid base64: {exc}") from exc
            if len(raw) != 32:
                raise ServiceConfigError(f"{key} must decode to 32 bytes")

        sids = data.get("allowed_client_sids")
        if not isinstance(sids, (list, tuple)) or not sids or not all(isinstance(s, str) and s for s in sids):
            raise ServiceConfigError("allowed_client_sids must be a non-empty list of SID strings")

        raw_map = data.get("os_identity_to_executor_ids")
        if not isinstance(raw_map, Mapping) or not raw_map:
            raise ServiceConfigError("os_identity_to_executor_ids must be a non-empty mapping")
        identity_map: dict[str, frozenset[str]] = {}
        for os_identity, exec_ids in raw_map.items():
            if not isinstance(os_identity, str) or not os_identity:
                raise ServiceConfigError("OS identity keys must be non-empty strings")
            if not isinstance(exec_ids, (list, tuple)) or not exec_ids or not all(
                isinstance(e, str) and e for e in exec_ids
            ):
                raise ServiceConfigError(f"executor id list for {os_identity!r} must be non-empty strings")
            # R-A2.1 / D2 §1.3: cardinality is a CODE-LEVEL invariant, not a
            # deployment convention.  Empty or multi-valued mappings are
            # rejected at config-load time (fail closed, no service start).
            if len(exec_ids) != 1:
                raise ServiceConfigError(
                    f"OS identity {os_identity!r} must map to exactly one executor_id "
                    f"(got {len(exec_ids)})"
                )
            identity_map[os_identity] = frozenset(exec_ids)

        raw_keys = data.get("executor_public_keys")
        if not isinstance(raw_keys, Mapping) or not raw_keys:
            raise ServiceConfigError("executor_public_keys must be a non-empty mapping")
        pubkeys: dict[str, Ed25519PublicKey] = {}
        for exec_id, key_b64 in raw_keys.items():
            if not isinstance(exec_id, str) or not exec_id:
                raise ServiceConfigError("executor public-key ids must be non-empty strings")
            if not isinstance(key_b64, str) or not key_b64:
                raise ServiceConfigError(f"public key for {exec_id!r} must be a base64 string")
            try:
                pubkeys[exec_id] = public_key_from_b64(key_b64)
            except Exception as exc:  # noqa: BLE001
                raise ServiceConfigError(f"public key for {exec_id!r} is invalid: {exc}") from exc

        # Every executor_id referenced by the identity map must have a registry key.
        referenced = set().union(*identity_map.values())
        missing = referenced - set(pubkeys)
        if missing:
            raise ServiceConfigError(f"identity map references executor ids without a public key: {sorted(missing)}")

        # B1-4.5: historical Allocation trust is explicit and immutable.
        raw_trust = data.get("allocation_trust_snapshots", {})
        if not isinstance(raw_trust, Mapping):
            raise ServiceConfigError("allocation_trust_snapshots must be a mapping")
        # B1-4.6-C2-D-R1: verify the snapshot_id <-> canonical-content binding
        # at the real Service config-loading path (raw deployment form).
        try:
            validate_allocation_trust_snapshots(raw_trust, form="raw")
        except AllocationSnapshotError as exc:
            raise ServiceConfigError(f"allocation trust snapshot: {exc.message}") from exc
        trust: dict[str, Mapping[str, Mapping[str, Ed25519PublicKey]]] = {}
        for snapshot_id, snapshot in raw_trust.items():
            if not is_sha256(snapshot_id):
                raise ServiceConfigError("allocation trust snapshot ids must be sha256 digests")
            if not isinstance(snapshot, Mapping) or set(snapshot) != {"allowed_coordinators"}:
                raise ServiceConfigError(
                    f"allocation trust snapshot {snapshot_id!r} must contain exactly allowed_coordinators"
                )
            raw_coords = snapshot["allowed_coordinators"]
            if not isinstance(raw_coords, Mapping) or not raw_coords:
                raise ServiceConfigError(
                    f"allocation trust snapshot {snapshot_id!r} needs non-empty allowed_coordinators"
                )
            coords: dict[str, Mapping[str, Ed25519PublicKey]] = {}
            for coordinator_id, coord in raw_coords.items():
                if not isinstance(coordinator_id, str) or not coordinator_id:
                    raise ServiceConfigError("allocation trust coordinator ids must be non-empty strings")
                if not isinstance(coord, Mapping) or set(coord) != {"trusted_keys"}:
                    raise ServiceConfigError(
                        f"allocation trust coordinator {coordinator_id!r} must contain exactly trusted_keys"
                    )
                raw_trust_keys = coord["trusted_keys"]
                if not isinstance(raw_trust_keys, Mapping) or not raw_trust_keys:
                    raise ServiceConfigError(
                        f"allocation trust coordinator {coordinator_id!r} needs non-empty trusted_keys"
                    )
                keys: dict[str, Ed25519PublicKey] = {}
                for key_id, key_b64 in raw_trust_keys.items():
                    if not isinstance(key_id, str) or not key_id:
                        raise ServiceConfigError("allocation trust key ids must be non-empty strings")
                    if not isinstance(key_b64, str) or not key_b64:
                        raise ServiceConfigError(
                            f"allocation trust key {key_id!r} must be a base64 string"
                        )
                    try:
                        keys[key_id] = public_key_from_b64(key_b64)
                    except Exception as exc:  # noqa: BLE001 - surface config error
                        raise ServiceConfigError(
                            f"allocation trust key {key_id!r} is invalid: {exc}"
                        ) from exc
                coords[coordinator_id] = MappingProxyType({"trusted_keys": MappingProxyType(keys)})
            trust[snapshot_id] = MappingProxyType(coords)

        # B-F2 optional private-file isolation settings.  Absent fields are OK
        # (backward compatible) but the service then warns instead of claiming
        # the file ACL boundary is enforced.
        svc_sid = data.get("journal_service_sid", "")
        if not isinstance(svc_sid, str):
            raise ServiceConfigError("journal_service_sid must be a string when present")
        raw_exec_sids = data.get("executor_account_sids", [])
        if not isinstance(raw_exec_sids, (list, tuple)) or not all(
            isinstance(s, str) and s for s in raw_exec_sids
        ):
            raise ServiceConfigError("executor_account_sids must be a list of SID strings when present")

        return cls(
            pipe_name=pipe_name,
            journal_db_path=journal_path,
            idempotency_db_path=idem_path,
            journal_signing_key_b64=sign_b64,
            journal_verify_key_b64=verify_b64,
            allowed_client_sids=tuple(sids),
            os_identity_to_executor_ids=MappingProxyType(identity_map),
            executor_public_keys=MappingProxyType(pubkeys),
            journal_service_sid=svc_sid,
            executor_account_sids=tuple(raw_exec_sids),
            allocation_trust_snapshots=MappingProxyType(trust),
        )

    # -- helpers ----------------------------------------------------------------
    def executor_id_for_sid(self, sid: str) -> str:
        """R-A2.1: resolve the unique executor_id bound to an OS SID.

        SID is the ONLY primary key.  Account names, request claims and any
        other alias can never resolve identity here.  Missing, empty or
        multi-valued bindings fail closed.
        """
        if not isinstance(sid, str) or not sid:
            raise ServiceConfigError("OS SID must be a non-empty string")
        allowed = self.os_identity_to_executor_ids.get(sid)
        if allowed is None:
            raise ServiceConfigError(f"no executor_id mapping for OS SID {sid!r}")
        if len(allowed) != 1:
            raise ServiceConfigError(
                f"OS SID {sid!r} has {len(allowed)} executor_id bindings (expected exactly 1)"
            )
        executor_id = next(iter(allowed))
        if not isinstance(executor_id, str) or not executor_id:
            raise ServiceConfigError(f"invalid executor_id binding for OS SID {sid!r}")
        # Fixed public key must exist; absence fails closed (B.3 rule 6).
        self.public_key_for(executor_id)
        return executor_id

    def public_key_for(self, executor_id: str) -> Ed25519PublicKey:
        """Look up the fixed public key for an executor id; fail closed."""
        key = self.executor_public_keys.get(executor_id)
        if key is None:
            raise ServiceConfigError(f"no fixed public key registered for executor_id={executor_id!r}")
        return key

    def public_key_digests(self) -> dict[str, str]:
        """Return ``executor_id -> sha256 fingerprint`` for reporting/audit."""
        return {eid: public_key_digest(key) for eid, key in self.executor_public_keys.items()}

    def redacted_dict(self) -> dict[str, Any]:
        """Return a report-safe view (no private key material)."""
        return {
            "pipe_name": self.pipe_name,
            "journal_db_path": str(self.journal_db_path),
            "idempotency_db_path": str(self.idempotency_db_path),
            "allowed_client_sids": list(self.allowed_client_sids),
            "os_identity_to_executor_ids": {
                k: sorted(v) for k, v in self.os_identity_to_executor_ids.items()
            },
            "executor_public_key_fingerprints": self.public_key_digests(),
            "journal_service_sid": self.journal_service_sid,
            "executor_account_sids": list(self.executor_account_sids),
            "allocation_trust_snapshots": {
                sid: {
                    cid: {
                        kid: public_key_digest(key)
                        for kid, key in coord.get("trusted_keys", {}).items()
                    }
                    for cid, coord in snapshot.items()
                }
                for sid, snapshot in self.allocation_trust_snapshots.items()
            },
        }




def allocation_keys_for(
    snapshots: Mapping[str, Any] | None, snapshot_id: Any, coordinator_id: Any
) -> Mapping[str, Ed25519PublicKey] | None:
    """Return ONLY the explicitly enrolled key-id mapping; never a default."""
    if not isinstance(snapshots, Mapping) or not snapshots:
        return None
    if not isinstance(snapshot_id, str) or not isinstance(coordinator_id, str):
        return None
    snapshot = snapshots.get(snapshot_id)
    if not isinstance(snapshot, Mapping):
        return None
    coordinator = snapshot.get(coordinator_id)
    if not isinstance(coordinator, Mapping):
        return None
    keys = coordinator.get("trusted_keys")
    if not isinstance(keys, Mapping) or not keys:
        return None
    return keys
__all__ = ["ServiceConfig", "ServiceConfigError", "allocation_keys_for"]
