"""Real provisioning for P6-D-2.

Creates the artefacts a real benchmark run needs, from the real proof fixture and real
signing keys. Nothing here fabricates a proof, a signature or an Authority record: keys
are generated once and persisted, the Authority record is issued through
`RootTaskMappingAuthority.issue`, and the manifest is signed with Ed25519 over the
production canonical encoding.

Two properties are asserted rather than assumed:

* the Fr derived from the root task description must equal the `root_task_commit` baked
  into both bundles - otherwise the fixture and the Authority disagree and no run may
  proceed;
* the manifest participants must line up with the bundles' public inputs.

A provisioning directory is self-describing: `provision.json` records the fixture
digest, key ids, root task ref and commit, and the manifest digest, so a later run can
prove what it measured.
"""

from __future__ import annotations

import json
import shutil
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import fixture as fixture_module
from online_budget.collaboration_composition import (
    PinnedCollaborationSigner,
    PinnedCollaborationSigners,
    child_request_fingerprint,
    child_request_operation_id,
    manifest_digest,
    manifest_signed_bytes,
    parse_manifest,
)
from online_budget.root_task_mapping_authority import (
    RootTaskDescription,
    RootTaskMappingAuthority,
    root_task_commit_from_commitment,
    web_root_task_commitment,
)

ISSUER_KEY_ID = "p6-d-2-authority-issuer"
SIGNER_KEY_ID = "p6-d-2-collaboration-signer"
DELEGATION_A = "p6-d-2-delegation-a"
DELEGATION_B = "p6-d-2-delegation-b"

#: The immutable root task description. Fixed so the derived Fr can be compared with
#: the value baked into the frozen fixture.
ROOT_TASK_FIELDS: dict[str, Any] = {
    "root_task_ref": "3f2b9c14-7d51-4a0e-9b62-1c8de5f40a71",
    "op": "Collaborate",
    "target": "ledger://acme/settlement",
    "resource": "acct-0001",
    "role": None,
    "requested_cost": 100,
    "arguments_digest": "0f" * 32,
    "created_at": "2026-12-11T00:00:00Z",
}


class ProvisioningError(RuntimeError):
    """Raised when the real environment cannot be made consistent."""


@dataclass(frozen=True)
class ProvisionedEnvironment:
    directory: Path
    fixture_dir: Path
    fixture_digest: str
    authority_db: Path
    issuer_key_id: str
    issuer_public_key_hex: str
    signer_key_id: str
    signer_public_key_hex: str
    root_task_ref: str
    root_task_commit: str
    manifest: dict[str, Any]
    manifest_signature: str
    manifest_digest: str
    request_ids: dict[str, str]
    child_requests: dict[str, dict[str, Any]]
    config_dirs: dict[str, Path]
    state_dirs: dict[str, Path]

    def pinned_signers(self) -> PinnedCollaborationSigners:
        return PinnedCollaborationSigners(
            [
                PinnedCollaborationSigner(
                    self.signer_key_id,
                    Ed25519PrivateKey.from_private_bytes(
                        bytes.fromhex(self.signer_key_path().read_text(encoding="utf-8").strip())
                    ).public_key(),
                )
            ]
        )

    def signer_key_path(self) -> Path:
        return self.directory / "keys" / "collaboration_signer.hex"

    def issuer_key_path(self) -> Path:
        return self.directory / "keys" / "authority_issuer.hex"


def _key(path: Path) -> Ed25519PrivateKey:
    """Load a persisted key, or create and persist one. Never silently regenerated."""

    if path.is_file():
        return Ed25519PrivateKey.from_private_bytes(
            bytes.fromhex(path.read_text(encoding="utf-8").strip())
        )
    key = Ed25519PrivateKey.generate()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(key.private_bytes_raw().hex() + "\n", encoding="utf-8")
    return key


def _public_hex(key: Ed25519PrivateKey) -> str:
    return key.public_key().public_bytes_raw().hex()


def child_requests(fixture: fixture_module.BenchFixture) -> dict[str, dict[str, Any]]:
    """Per-child request copies carrying distinct, deterministic request ids.

    The frozen fixture stores the same `authorization_request_id` in both bundles. That
    field is part of the request envelope and is not constrained by the proofs (C-2-2-R1
    verified the CLI still returns VALID after it changes), so provisioning assigns one
    id per child, derived from the fixture digest. Using the stored id twice would make
    the two children indistinguishable at the binding layer.
    """

    assigned: dict[str, dict[str, Any]] = {}
    for child in ("child_a", "child_b"):
        request = fixture.request(child)
        request["authorization_request_id"] = str(
            uuid.uuid5(uuid.NAMESPACE_URL, f"p6-d-2:{fixture.digest}:{child}")
        )
        assigned[child] = request
    return assigned


def build_manifest(
    requests: dict[str, dict[str, Any]],
    *,
    root_task_ref: str,
    root_task_commit: str,
    collaboration_operation_id: str,
    now: int,
) -> dict[str, Any]:
    """Manifest wire matching the production field set exactly."""

    request_a = requests["child_a"]
    request_b = requests["child_b"]
    pi_a = request_a["r_auth_public_inputs"]
    pi_b = request_b["r_auth_public_inputs"]
    return {
        "schema_version": 1,
        "manifest_id": str(uuid.uuid5(uuid.NAMESPACE_URL, f"p6-d-2:manifest:{root_task_commit}")),
        "signer_key_id": SIGNER_KEY_ID,
        "manifest_nonce": "0123456789abcdef" * 4,
        "not_before": now - 600,
        "expires_at": now + 3600,
        "root_task_commit": root_task_commit,
        "web_root_task_ref": root_task_ref,
        "parent_agent_commit": pi_a["parent_agent_commit"],
        "participant_count": 2,
        "execution_binding": {
            "collaboration_operation_id": collaboration_operation_id,
            "child_operation_ids": [
                child_request_operation_id(request_a),
                child_request_operation_id(request_b),
            ],
            "child_request_fingerprints": [
                child_request_fingerprint(request_a),
                child_request_fingerprint(request_b),
            ],
        },
        "participants": [
            {
                "child_agent_commit": pi_a["terminal_exec_agent_commit"],
                "subtask_commit": pi_a["subtask_commit"],
                "assignment_commit": pi_a["assignment_commit"],
                "authorization_reference": DELEGATION_A,
            },
            {
                "child_agent_commit": pi_b["terminal_exec_agent_commit"],
                "subtask_commit": pi_b["subtask_commit"],
                "assignment_commit": pi_b["assignment_commit"],
                "authorization_reference": DELEGATION_B,
            },
        ],
    }


def check_alignment(
    fixture: fixture_module.BenchFixture,
    *,
    root_task_commit: str,
    manifest: dict[str, Any],
) -> list[str]:
    """Cross-checks that must hold before any measurement is taken."""

    problems: list[str] = []
    pi = {
        child: fixture.request(child)["r_auth_public_inputs"]
        for child in ("child_a", "child_b")
    }
    for child, inputs in pi.items():
        if inputs["root_task_commit"] != root_task_commit:
            problems.append(
                f"{child} root_task_commit {inputs['root_task_commit']} != "
                f"authority {root_task_commit}"
            )
    if pi["child_a"]["parent_agent_commit"] != pi["child_b"]["parent_agent_commit"]:
        problems.append("children disagree on parent_agent_commit")
    for field_name in ("terminal_exec_agent_commit", "subtask_commit", "assignment_commit"):
        if pi["child_a"][field_name] == pi["child_b"][field_name]:
            problems.append(f"children share {field_name}")
    if manifest["parent_agent_commit"] != pi["child_a"]["parent_agent_commit"]:
        problems.append("manifest parent_agent_commit does not match the bundles")
    if parse_manifest(manifest).root_task_commit != root_task_commit:
        problems.append("manifest root_task_commit does not match the authority")
    return problems


def _reuse_or_sign(
    document_path: Path,
    fixture: fixture_module.BenchFixture,
    requests: dict[str, dict[str, Any]],
    signer_key: Ed25519PrivateKey,
    *,
    root_task_ref: str,
    root_task_commit: str,
    collaboration_operation_id: str,
    now: int,
) -> tuple[dict[str, Any], str]:
    """Reuse the existing signed manifest, or build and sign a fresh one.

    Re-signing on every invocation would rotate the trust material the raw records
    were taken against, so a stored manifest is reused while it is still inside its
    validity window *and* re-verifies against the pinned key. Otherwise it is rebuilt
    and signed again.
    """

    if document_path.is_file():
        previous = json.loads(document_path.read_text(encoding="utf-8"))
        manifest = previous.get("manifest")
        signature = previous.get("manifest_signature")
        if (
            previous.get("fixture_digest") == fixture.digest
            and isinstance(manifest, dict)
            and isinstance(signature, str)
            and manifest.get("signer_key_id") == SIGNER_KEY_ID
            and manifest.get("not_before", now) <= now < manifest.get("expires_at", now)
        ):
            try:
                signer_key.public_key().verify(
                    bytes.fromhex(signature),
                    manifest_signed_bytes(parse_manifest(manifest)),
                )
            except Exception:  # noqa: BLE001 - a stale signature is replaced, not trusted
                pass
            else:
                return manifest, signature

    manifest = build_manifest(
        requests,
        root_task_ref=root_task_ref,
        root_task_commit=root_task_commit,
        collaboration_operation_id=collaboration_operation_id,
        now=now,
    )
    signature = signer_key.sign(manifest_signed_bytes(parse_manifest(manifest))).hex()
    return manifest, signature


def provision(
    fixture_dir: Path | str,
    directory: Path | str,
    *,
    fixture_sha256: str | None = None,
    now: int | None = None,
) -> ProvisionedEnvironment:
    """Create or reopen a provisioning directory, asserting real consistency."""

    fixture_dir = Path(fixture_dir).resolve()
    directory = Path(directory).resolve()
    directory.mkdir(parents=True, exist_ok=True)

    fixture = fixture_module.load_fixture(fixture_dir, fixture_sha256)
    now = int(time.time()) if now is None else now

    issuer_key = _key(directory / "keys" / "authority_issuer.hex")
    signer_key = _key(directory / "keys" / "collaboration_signer.hex")

    authority_db = directory / "authority.sqlite3"
    authority = RootTaskMappingAuthority(
        authority_db,
        issuer_key_id=ISSUER_KEY_ID,
        signing_key=issuer_key,
        trusted_issuer_keys={ISSUER_KEY_ID: issuer_key.public_key()},
    )

    description = RootTaskDescription(**ROOT_TASK_FIELDS)
    expected_commit = root_task_commit_from_commitment(
        web_root_task_commitment(description)
    )
    try:
        authority.issue(description, provenance="p6-d-2:provision")
    except Exception as exc:  # already issued by a previous run
        if "CONFLICT" not in str(exc).upper():
            raise
    lookup = authority.lookup(description.root_task_ref)
    if lookup.root_task_commit != expected_commit:
        raise ProvisioningError(
            "authority record does not match the description: "
            f"{lookup.root_task_commit} != {expected_commit}"
        )

    bundle_pi = fixture.request("child_a")["r_auth_public_inputs"]
    if bundle_pi["root_task_commit"] != expected_commit:
        raise ProvisioningError(
            "fixture and authority disagree on the root task commitment: "
            f"fixture {bundle_pi['root_task_commit']} != authority {expected_commit}"
        )

    requests = child_requests(fixture)
    manifest, signature = _reuse_or_sign(
        directory / "provision.json",
        fixture,
        requests,
        signer_key,
        root_task_ref=description.root_task_ref,
        root_task_commit=expected_commit,
        collaboration_operation_id=str(
            uuid.uuid5(uuid.NAMESPACE_URL, f"p6-d-2:operation:{fixture.digest}")
        ),
        now=now,
    )
    problems = check_alignment(
        fixture, root_task_commit=expected_commit, manifest=manifest
    )
    if child_request_operation_id(requests["child_a"]) == child_request_operation_id(
        requests["child_b"]
    ):
        problems.append("children still share an operation id")
    if problems:
        raise ProvisioningError("; ".join(problems))

    config_dirs: dict[str, Path] = {}
    state_dirs: dict[str, Path] = {}
    for child, suffix in (("child_a", "a"), ("child_b", "b")):
        config_dirs[child] = fixture_dir / f"config_{suffix}"
        state_dirs[child] = directory / f"state_{suffix}"
        if not state_dirs[child].is_dir():
            shutil.copytree(fixture_dir / f"state_{suffix}", state_dirs[child])

    document = {
        "schema": 1,
        "fixture_dir": str(fixture_dir),
        "fixture_digest": fixture.digest,
        "authority_db": authority_db.name,
        "issuer_key_id": ISSUER_KEY_ID,
        "issuer_public_key_hex": _public_hex(issuer_key),
        "signer_key_id": SIGNER_KEY_ID,
        "signer_public_key_hex": _public_hex(signer_key),
        "root_task_ref": description.root_task_ref,
        "root_task_commit": expected_commit,
        "manifest": manifest,
        "manifest_signature": signature,
        "manifest_digest": manifest_digest(parse_manifest(manifest)),
        "request_ids": {
            child: child_request_operation_id(requests[child])
            for child in ("child_a", "child_b")
        },
        "note": (
            "Benchmark deployment keys generated once by provision.py and pinned "
            "through this file. They are not a production trust root."
        ),
    }
    (directory / "provision.json").write_text(
        json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    return ProvisionedEnvironment(
        directory=directory,
        fixture_dir=fixture_dir,
        fixture_digest=fixture.digest,
        authority_db=authority_db,
        issuer_key_id=ISSUER_KEY_ID,
        issuer_public_key_hex=_public_hex(issuer_key),
        signer_key_id=SIGNER_KEY_ID,
        signer_public_key_hex=_public_hex(signer_key),
        root_task_ref=description.root_task_ref,
        root_task_commit=expected_commit,
        manifest=manifest,
        manifest_signature=signature,
        manifest_digest=manifest_digest(parse_manifest(manifest)),
        request_ids=document["request_ids"],
        child_requests=requests,
        config_dirs=config_dirs,
        state_dirs=state_dirs,
    )
