#!/usr/bin/env python3
"""S1.4-P1: Runtime Delegation overhead benchmark (single-hop ParentDelegation).

This script is experiment-only. It imports the frozen production modules from
``src/`` and ``web/`` without modifying them. It measures:

* B1 ``RuntimeExecutionService.prepare_task`` DIRECT vs DELEGATED_VALID;
* B2 ``verify_parent_delegation_runtime`` in isolation (a component of B1, so
  B1 and B2 must never be added together);
* B3 ``RuntimeProofGate.enforce`` DIRECT vs DELEGATED with a lightweight
  Verifier Spy that returns VALID without any cryptography (HOST_GATE_ONLY);
* six fail-closed negative controls.

All timings use ``time.perf_counter_ns()``. Every state file lives under a
dedicated run directory; no other worktree's Registry or Revocation state is
read or written. Keys are deterministic, test-only Ed25519 keys derived from
public labels; they are never production keys and no private key is written to
the repository.
"""
from __future__ import annotations

import csv
import ctypes
import hashlib
import json
import math
import os
import platform
import random
import shutil
import statistics
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping

REPO_ROOT = Path(__file__).resolve().parents[2]
for entry in (REPO_ROOT, REPO_ROOT / "src"):
    if str(entry) not in sys.path:
        sys.path.insert(0, str(entry))

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.backends.openssl.backend import backend as openssl_backend  # noqa: E402

from online_budget.agent_runtime import (  # noqa: E402
    AgentToolRuntime,
    DelegatedAgentIdentity,
    RuntimeProofGate,
    terminal_arguments_commit,
)
from online_budget.executor import LocalToolRegistry  # noqa: E402
from online_budget.grants import ToolPermission, issue_online_lease_grant  # noqa: E402
from online_budget.parent_delegation import (  # noqa: E402
    ParentDelegation,
    Scope,
    encode_parent_delegation_wire,
    encode_signed_message,
)
from online_budget.parent_delegation_runtime import (  # noqa: E402
    ENV_PARENT_DELEGATION_CONFIG,
    ParentDelegationDenied,
    load_parent_delegation_trust_config,
    verify_parent_delegation_runtime,
)
from online_budget.parent_registry import (  # noqa: E402
    AgentRecord,
    AuthorityKeyPin,
    KeyRecord,
    ParentKeyRegistry,
    encode_registry_signed_bytes,
    encode_registry_wire,
)
from online_budget.runtime_commitments import (  # noqa: E402
    terminal_exec_agent_commit,
    terminal_resource_commit,
)
from online_budget.tool_binding import arguments_digest  # noqa: E402
from web.runtime_execution import RuntimeExecutionService, RuntimeProfile  # noqa: E402

# ---------------------------------------------------------------------------
# Fixed experiment constants
# ---------------------------------------------------------------------------

FIXED_CLOCK = 1_800_000_000
SEED_DEFAULT = 20261209
WARMUP_DEFAULT = 20
MEASURED_DEFAULT = 200

ROOT_ID = "44444444-4444-4444-8444-444444444444"
PARENT_AGENT = "11111111-1111-4111-8111-111111111111"
CHILD_AGENT = "22222222-2222-4222-8222-222222222222"
PARENT_SUBJECT = "agent-s1-4-parent"
CHILD_SUBJECT = "agent-s1-4-child"
RESOURCE_ID = "resource-s1-4"
TOOL_NAME = "invoice_review"
TARGET = "invoice"
TARGET_OTHER = "other-target"
VK_SET_ID = "vk-main-rauth17-v1"
SCOPE_ID = "scope-s1-4"
AUTHORITY_KEY_ID = "s1-4-test-authority"
GATEWAY_ID = "gateway-s1-4"
COORDINATOR_ID = "coordinator-s1-4"
COORDINATOR_KEY_ID = "coordinator-key-s1-4"
GLOBAL_BUDGET_ID = "budget-s1-4"
DELEGATION_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
ARGUMENTS = {"invoice_id": "INV-S14"}

# PI2 value used by the Envelope and the matching proof fixture. It is a
# canonical 32-byte big-endian Fr value; the CLI wire form is the byte reverse.
PI2_COMMIT = bytes.fromhex("02" + "00" * 31)
PI7_COMMIT = terminal_exec_agent_commit(PARENT_SUBJECT)
PI16_COMMIT = terminal_exec_agent_commit(CHILD_SUBJECT)

SCHEMA = LocalToolRegistry().schema_hash(TOOL_NAME)

_KEY_LABEL_PREFIX = b"S1.4-P1/TEST-ONLY-ED25519/"


def deterministic_key(label: str) -> Ed25519PrivateKey:
    """Derive a deterministic, explicitly test-only Ed25519 key.

    The input is a public label, never a deployment secret. No private key
    bytes are stored in the repository, fixtures, or logs.
    """

    seed = hashlib.sha256(_KEY_LABEL_PREFIX + label.encode("utf-8")).digest()
    return Ed25519PrivateKey.from_private_bytes(seed)


def public_hex(key: Ed25519PrivateKey) -> str:
    return key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ).hex()


def _fr(hex_text: str) -> str:
    return hex_text + "00" * (32 - len(hex_text) // 2)


def wire_fr(value: bytes) -> str:
    return value[::-1].hex()


# ---------------------------------------------------------------------------
# Fixture construction
# ---------------------------------------------------------------------------


@dataclass
class FixtureBundle:
    root: Path
    keys: dict[str, Ed25519PrivateKey]
    registry_wire: bytes
    delegation_wire: bytes
    config_path: Path
    lease: Any
    profile: RuntimeProfile
    manifest: dict[str, Any]
    _task_counter: int = field(default=0)

    def direct_task(self) -> dict[str, Any]:
        return self._task(delegated=False)

    def delegated_task(self) -> dict[str, Any]:
        return self._task(delegated=True)

    def _task(self, *, delegated: bool) -> dict[str, Any]:
        self._task_counter += 1
        return {
            "id": str(uuid.uuid4()),
            "delegation_id": DELEGATION_ID if delegated else None,
            "assigned_agent_id": CHILD_AGENT,
            "op": TOOL_NAME,
            "target": TARGET,
            "resource": RESOURCE_ID,
            "role": None,
            "requested_cost": 1,
        }


def _registry(keys: Mapping[str, Ed25519PrivateKey], *, revision: int = 7) -> ParentKeyRegistry:
    agents = sorted(
        (
            AgentRecord(PARENT_AGENT, PARENT_SUBJECT, PI7_COMMIT),
            AgentRecord(CHILD_AGENT, CHILD_SUBJECT, PI16_COMMIT),
        ),
        key=lambda record: record.agent_id.encode("utf-8"),
    )
    keys_records = (
        KeyRecord(
            PARENT_AGENT,
            "primary",
            keys["parent"].public_key().public_bytes_raw(),
            FIXED_CLOCK - 1_000,
            FIXED_CLOCK + 100_000,
            None,
        ),
    )
    return ParentKeyRegistry(
        revision=revision,
        authority_key_id=AUTHORITY_KEY_ID,
        issued_at=FIXED_CLOCK - 10,
        valid_until=FIXED_CLOCK + 1_000,
        agents=tuple(agents),
        keys=keys_records,
        revocations=(),
    )


def _delegation(
    *,
    scope_target: str = TARGET,
    cost_cap: int = 1,
) -> ParentDelegation:
    return ParentDelegation(
        delegation_id=DELEGATION_ID,
        delegation_serial="00112233445566778899aabbccddeeff",
        parent_agent_id=PARENT_AGENT,
        parent_agent_commitment=PI7_COMMIT.hex(),
        parent_key_id="primary",
        child_agent_id=CHILD_AGENT,
        child_agent_commitment=PI16_COMMIT.hex(),
        child_terminal_credential_commitment=PI2_COMMIT.hex(),
        root_id=ROOT_ID,
        root_authorization_commit=_fr("03"),
        scope=Scope(
            op=(TOOL_NAME,),
            target=(scope_target,),
            resource=(RESOURCE_ID,),
            role=None,
        ),
        tool_name=TOOL_NAME,
        tool_schema_hash=SCHEMA,
        policy_version=1,
        path_depth=1,
        max_depth=1,
        remaining_depth=0,
        cost_cap=cost_cap,
        issued_at=FIXED_CLOCK - 10,
        not_before=FIXED_CLOCK - 100,
        expires_at=FIXED_CLOCK + 1_000,
        credential_nonce="00112233445566778899aabbccddeeff",
    )


def _lease(keys: Mapping[str, Ed25519PrivateKey]) -> Any:
    return issue_online_lease_grant(
        keys["issuer"],
        issuer_id="issuer-s1-4",
        grant_id="grant-s1-4",
        lease_id="lease-s1-4",
        nonce="nonce-s1-4",
        global_budget_id=GLOBAL_BUDGET_ID,
        quota_limit=5,
        issued_at=0,
        expires_at=4_102_444_800,
        coordinator_audience=COORDINATOR_ID,
        allowed_gateway_ids=(GATEWAY_ID,),
        subject_id=CHILD_SUBJECT,
        context_digest="sha256:" + hashlib.sha256(b"s1-4-context").hexdigest(),
        allowed_tools=(ToolPermission(TOOL_NAME, SCHEMA),),
    )


def _profile(
    keys: Mapping[str, Ed25519PrivateKey], root: Path, *, requested_cost: int = 1
) -> RuntimeProfile:
    lease = _lease(keys)
    return RuntimeProfile.from_dict(
        {
            "agent_id": CHILD_AGENT,
            "subject_id": CHILD_SUBJECT,
            "executor_id": "executor-s1-4",
            "root_id": ROOT_ID,
            "scope_id": SCOPE_ID,
            "resource_id": RESOURCE_ID,
            "vk_set_id": VK_SET_ID,
            "requested_cost": requested_cost,
            "allowed_tools": [TOOL_NAME],
            "coordinator_url": "http://127.0.0.1:9",
            "coordinator_id": COORDINATOR_ID,
            "coordinator_key_id": COORDINATOR_KEY_ID,
            "global_budget_id": GLOBAL_BUDGET_ID,
            "gateway_id": GATEWAY_ID,
            "gateway_private_key_hex": _private_hex(keys["gateway"]),
            "coordinator_public_key_hex": public_hex(keys["coordinator"]),
            "issuer_public_key_hex": public_hex(keys["issuer"]),
            "issuer_private_key_hex": _private_hex(keys["issuer"]),
            "executor_private_key_hex": _private_hex(keys["executor"]),
            "lease_grant": lease.as_dict(),
            "execution_grant": {
                "issuer_id": "issuer-s1-4",
                "grant_id": "grant-s1-4",
                "context_digest": lease.context_digest,
                "issued_at": 0,
                "expires_at": 4_102_444_800,
                "quota_limit": 5,
                "nonce": lease.nonce,
                "parent_authorization_digest": hashlib.sha256(
                    b"s1-4-parent-authorization"
                ).hexdigest(),
                "parent_authorization_nonce": "parent-nonce-s1-4",
            },
            "database_dir": str(root / "runtime"),
        },
        base_dir=root,
    )


def _private_hex(key: Ed25519PrivateKey) -> str:
    return key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    ).hex()


def build_fixture_bundle(root: Path) -> FixtureBundle:
    """Create an isolated fixture tree under ``root`` (dedicated state only)."""

    root.mkdir(parents=True, exist_ok=True)
    keys = {
        "authority": deterministic_key("authority"),
        "parent": deterministic_key("parent"),
        "wrong_parent": deterministic_key("wrong-parent"),
        "issuer": deterministic_key("issuer"),
        "gateway": deterministic_key("gateway"),
        "coordinator": deterministic_key("coordinator"),
        "executor": deterministic_key("executor"),
    }
    registry = _registry(keys)
    registry_wire = encode_registry_wire(
        registry, keys["authority"].sign(encode_registry_signed_bytes(registry))
    )
    envelope = _delegation()
    delegation_wire = encode_parent_delegation_wire(
        envelope, keys["parent"].sign(encode_signed_message(envelope))
    )
    fixtures_dir = root / "fixtures"
    fixtures_dir.mkdir(parents=True, exist_ok=True)
    registry_path = fixtures_dir / "registry_wire.bin"
    delegation_path = fixtures_dir / "delegation_wire.bin"
    registry_path.write_bytes(registry_wire)
    delegation_path.write_bytes(delegation_wire)
    config_path = fixtures_dir / "parent_delegation_config.json"
    config_path.write_text(
        json.dumps(
            {
                "registry_wire_path": registry_path.name,
                "state_dir": "../runtime_state/parent_registry",
                "authority_key_pins": [
                    {
                        "key_id": AUTHORITY_KEY_ID,
                        "public_key_hex": public_hex(keys["authority"]),
                        "not_after": None,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    profile = _profile(keys, root)
    manifest = {
        "generation": {
            "fixed_clock": FIXED_CLOCK,
            "registry_revision": 7,
            "delegation_id": DELEGATION_ID,
            "pi2_commitment_be_hex": PI2_COMMIT.hex(),
            "pi7_commitment_be_hex": PI7_COMMIT.hex(),
            "pi16_commitment_be_hex": PI16_COMMIT.hex(),
            "key_derivation": "sha256('S1.4-P1/TEST-ONLY-ED25519/' + label); test-only",
            "public_keys": {name: public_hex(key) for name, key in keys.items() if name != "wrong_parent"},
        },
        "files": {
            "registry_wire.bin": _sha256_file(registry_path),
            "delegation_wire.bin": _sha256_file(delegation_path),
            "parent_delegation_config.json": _sha256_file(config_path),
        },
    }
    return FixtureBundle(
        root=root,
        keys=keys,
        registry_wire=registry_wire,
        delegation_wire=delegation_wire,
        config_path=config_path,
        lease=profile.lease,
        profile=profile,
        manifest=manifest,
    )


def trust_config(bundle: FixtureBundle):
    return load_parent_delegation_trust_config(
        {ENV_PARENT_DELEGATION_CONFIG: str(bundle.config_path)}, bundle.root
    )


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


# ---------------------------------------------------------------------------
# Proof Gate fixture / spies
# ---------------------------------------------------------------------------


class CountingVerifier:
    """Verifier Spy: returns VALID, never performs a cryptographic proof check."""

    def __init__(self) -> None:
        self.calls = 0
        self.elapsed_ns: list[int] = []

    def verify(self, payload, request_id):  # noqa: ARG002 - interface compatibility
        import types

        start = time.perf_counter_ns()
        self.calls += 1
        elapsed = time.perf_counter_ns() - start
        self.elapsed_ns.append(elapsed)
        return types.SimpleNamespace(outcome="VALID")


class FakeGateway:
    def __init__(self) -> None:
        import types

        self.client = types.SimpleNamespace(gateway_id=GATEWAY_ID)
        self.coordinator_id = COORDINATOR_ID
        self.consumed: list[str] = []
        self.receipt = object()

    def consume_for_grant(self, execution_grant, *, operation_id, request_digest) -> None:
        self.consumed.append(operation_id)

    def coordinator_receipt_for_operation(self, operation_id):
        return self.receipt if self.consumed else None


class FakeExecutor:
    authorization_policy = "none"

    def __init__(self) -> None:
        import types

        self.registry = types.SimpleNamespace(schema_hash=lambda name: SCHEMA)
        self.prepared: list[dict] = []
        self.executed: list[dict] = []

    def clock(self) -> int:
        return FIXED_CLOCK

    def prepare_tool_call(self, **kwargs):
        self.prepared.append(kwargs)
        return kwargs["arguments"]

    def execute(self, **kwargs):
        self.executed.append(kwargs)
        return {"payload": {"status": "SUCCEEDED"}}


def build_gate_payload(
    *,
    arguments: Mapping[str, Any] | None = None,
    pi2: bytes = PI2_COMMIT,
    pi7: bytes = PI7_COMMIT,
    pi16: bytes = PI16_COMMIT,
) -> dict[str, Any]:
    arguments = dict(arguments or ARGUMENTS)
    return {
        "authorization_request_id": str(uuid.uuid4()),
        "vk_set_id": VK_SET_ID,
        "resource_edge_root_id": ROOT_ID,
        "o2_proof": "ZmFrZQ==",
        "r_auth_proof": "ZmFrZQ==",
        "b318_proof": "ZmFrZQ==",
        "o2_public_inputs": {"approval_tag": "0" * 64},
        "b318_public_inputs": {"expected_allocation_state_commit": "0" * 64},
        "r_auth_public_inputs": {
            "terminal_arguments_commit": wire_fr(
                terminal_arguments_commit(arguments_digest(arguments))
            ),
            "terminal_requested_cost": wire_fr((1).to_bytes(32, "big")),
            "terminal_exec_agent_commit": wire_fr(pi16),
            "terminal_resource_commit": wire_fr(terminal_resource_commit(RESOURCE_ID)),
            "terminal_credential_commitment": wire_fr(pi2),
            "parent_agent_commit": wire_fr(pi7),
        },
    }


def delegated_identity_from_context(context) -> DelegatedAgentIdentity:
    return DelegatedAgentIdentity(
        parent_agent_commitment=context.trusted_parent_agent_commitment,
        child_agent_commitment=context.trusted_child_agent_commitment,
        child_terminal_credential_commitment=bytes.fromhex(
            context.verified_envelope.child_terminal_credential_commitment
        ),
    )


# ---------------------------------------------------------------------------
# Statistics
# ---------------------------------------------------------------------------


def p95_nearest_rank(values: Iterable[int]) -> float:
    ordered = sorted(values)
    if not ordered:
        raise ValueError("p95 requires at least one sample")
    rank = math.ceil(0.95 * len(ordered))
    return float(ordered[rank - 1])


def p50_nearest_rank(values: Iterable[int]) -> float:
    ordered = sorted(values)
    if not ordered:
        raise ValueError("p50 requires at least one sample")
    rank = math.ceil(0.50 * len(ordered))
    return float(ordered[rank - 1])


def _quantile(ordered: list[float], q: float) -> float:
    """Linear interpolation (documented) for IQR only; p50/p95 use nearest-rank."""

    if len(ordered) == 1:
        return ordered[0]
    position = (len(ordered) - 1) * q
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return ordered[lower]
    fraction = position - lower
    return ordered[lower] * (1 - fraction) + ordered[upper] * fraction


def describe(values: Iterable[int]) -> dict[str, Any]:
    data = [float(value) for value in values]
    if not data:
        raise ValueError("cannot describe an empty sample")
    ordered = sorted(data)
    q1 = _quantile(ordered, 0.25)
    q3 = _quantile(ordered, 0.75)
    return {
        "n": len(data),
        "median_ms": statistics.median(data) / 1e6,
        "p50_ms": p50_nearest_rank(data) / 1e6,
        "p95_ms": p95_nearest_rank(data) / 1e6,
        "min_ms": min(data) / 1e6,
        "max_ms": max(data) / 1e6,
        "range_ms": (max(data) - min(data)) / 1e6,
        "stddev_ms_sample": (
            statistics.stdev(data) / 1e6 if len(data) > 1 else 0.0
        ),
        "iqr_ms": (q3 - q1) / 1e6,
    }


# ---------------------------------------------------------------------------
# Environment
# ---------------------------------------------------------------------------


def _cpu_model() -> str:
    if sys.platform == "win32":
        try:
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
            ) as key:
                return str(winreg.QueryValueEx(key, "ProcessorNameString")[0]).strip()
        except OSError:
            pass
    return platform.processor() or platform.machine() or "unknown"


def _physical_memory_bytes() -> int | None:
    if sys.platform == "win32":
        class _MemoryStatus(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong),
                ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]

        status = _MemoryStatus()
        status.dwLength = ctypes.sizeof(_MemoryStatus)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
            return int(status.ullTotalPhys)
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("MemTotal:"):
                return int(line.split()[1]) * 1024
    except OSError:
        pass
    return None


def _git(*args: str) -> str:
    try:
        completed = subprocess.run(
            ["git", "-C", str(REPO_ROOT), *args],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )
        return completed.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return "UNAVAILABLE"


def collect_environment(*, seed: int, warmup: int, measured: int, fixture_manifest: Mapping[str, Any], command: str, started: str) -> dict[str, Any]:
    return {
        "commit_sha": _git("rev-parse", "HEAD"),
        "git_status": _git("status", "--porcelain") or "CLEAN",
        "os_version": platform.platform(),
        "cpu_model": _cpu_model(),
        "logical_processors": os.cpu_count(),
        "physical_memory_bytes": _physical_memory_bytes(),
        "python_version": sys.version,
        "package_versions": {
            "cryptography": _version("cryptography"),
            "online_budget": "local-worktree",
        },
        "cryptography_version": _version("cryptography"),
        "openssl_version": openssl_backend.openssl_version_text(),
        "benchmark_command": command,
        "random_seed": seed,
        "fixed_clock": FIXED_CLOCK,
        "warmup_count": warmup,
        "measured_count": measured,
        "sample_order": "paired, random per pair with seeded RNG; order recorded per row",
        "start_timestamp": started,
        "end_timestamp": _now(),
        "fixture_hashes": dict(fixture_manifest["files"]),
    }


def _version(name: str) -> str:
    try:
        from importlib.metadata import version

        return version(name)
    except Exception:  # pragma: no cover - metadata may be absent
        return "UNAVAILABLE"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


# ---------------------------------------------------------------------------
# Measurement
# ---------------------------------------------------------------------------


def _measure_pair_sequence(
    *, measured: int, seed: int, direct_call, delegated_call,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[int]]:
    rng = random.Random(seed)
    order_bits = [bool(rng.getrandbits(1)) for _ in range(measured)]
    direct_rows: list[dict[str, Any]] = []
    delegated_rows: list[dict[str, Any]] = []
    deltas: list[int] = []
    for pair_index, delegated_first in enumerate(order_bits):
        sequence = ("DELEGATED", "DIRECT") if delegated_first else ("DIRECT", "DELEGATED")
        timings: dict[str, int] = {}
        for position, group in enumerate(sequence):
            start = time.perf_counter_ns()
            if group == "DIRECT":
                direct_call()
            else:
                delegated_call()
            elapsed = time.perf_counter_ns() - start
            timings[group] = elapsed
            row = {
                "pair_index": pair_index,
                "position_in_pair": position,
                "order": "+".join(sequence),
                "group": group,
                "elapsed_ns": elapsed,
                "timestamp_ns": time.time_ns(),
            }
            (direct_rows if group == "DIRECT" else delegated_rows).append(row)
        deltas.append(timings["DELEGATED"] - timings["DIRECT"])
    return direct_rows, delegated_rows, deltas


def run_benchmark(
    *,
    run_root: Path,
    results_dir: Path,
    seed: int = SEED_DEFAULT,
    warmup: int = WARMUP_DEFAULT,
    measured: int = MEASURED_DEFAULT,
    keep_fixtures: bool = True,
) -> dict[str, Any]:
    started = _now()
    if results_dir.exists():
        shutil.rmtree(results_dir)
    results_dir.mkdir(parents=True, exist_ok=True)
    fixture_root = run_root / "fixtures_and_state"
    if fixture_root.exists():
        shutil.rmtree(fixture_root)
    bundle = build_fixture_bundle(fixture_root)

    service = RuntimeExecutionService(
        profiles={CHILD_AGENT: bundle.profile},
        verifier=CountingVerifier(),
        parent_delegation_trust=trust_config(bundle),
        clock=lambda: FIXED_CLOCK,
    )

    # Cold component initialization is recorded separately and never mixed
    # into the warm path samples.
    cold_start = time.perf_counter_ns()
    service._components(bundle.profile)
    cold_component_ms = (time.perf_counter_ns() - cold_start) / 1e6

    # Warm-up both paths before any measurement; the registry/revocation state
    # is provisioned here, not in the measured samples.
    for _ in range(warmup):
        service.prepare_task(task=bundle.direct_task())
    for _ in range(warmup):
        service.prepare_task(
            task=bundle.delegated_task(),
            delegation_credential_wire=bundle.delegation_wire,
        )

    direct_rows, delegated_rows, deltas = _measure_pair_sequence(
        measured=measured,
        seed=seed,
        direct_call=lambda: service.prepare_task(task=bundle.direct_task()),
        delegated_call=lambda: service.prepare_task(
            task=bundle.delegated_task(),
            delegation_credential_wire=bundle.delegation_wire,
        ),
    )
    _write_csv(results_dir / "prepare_task_raw.csv", direct_rows + delegated_rows)

    # B2: isolated ParentDelegation preflight (a component of B1, never added).
    for _ in range(warmup):
        verify_parent_delegation_runtime(
            task=bundle.delegated_task(),
            delegation_id=DELEGATION_ID,
            credential_wire=bundle.delegation_wire,
            runtime_profile=bundle.profile,
            trust_config=service.parent_delegation_trust,
            now=FIXED_CLOCK,
            tool_registry=LocalToolRegistry(),
        )
    preflight_ns: list[int] = []
    for _ in range(measured):
        start = time.perf_counter_ns()
        verify_parent_delegation_runtime(
            task=bundle.delegated_task(),
            delegation_id=DELEGATION_ID,
            credential_wire=bundle.delegation_wire,
            runtime_profile=bundle.profile,
            trust_config=service.parent_delegation_trust,
            now=FIXED_CLOCK,
            tool_registry=LocalToolRegistry(),
        )
        preflight_ns.append(time.perf_counter_ns() - start)
    _write_csv(
        results_dir / "parent_preflight_raw.csv",
        [
            {
                "sample_index": index,
                "group": "PARENT_PREFLIGHT",
                "elapsed_ns": value,
                "timestamp_ns": time.time_ns(),
            }
            for index, value in enumerate(preflight_ns)
        ],
    )

    # B3: host-side Proof Gate, DIRECT vs DELEGATED, Verifier Spy only.
    context = verify_parent_delegation_runtime(
        task=bundle.delegated_task(),
        delegation_id=DELEGATION_ID,
        credential_wire=bundle.delegation_wire,
        runtime_profile=bundle.profile,
        trust_config=service.parent_delegation_trust,
        now=FIXED_CLOCK,
        tool_registry=LocalToolRegistry(),
    )
    identity = delegated_identity_from_context(context)
    payload = build_gate_payload()
    subject = bundle.profile.subject_id
    arg_digest = arguments_digest(ARGUMENTS)
    direct_spy = CountingVerifier()
    delegated_spy = CountingVerifier()
    direct_gate = RuntimeProofGate(
        verifier=direct_spy,
        resource_id=RESOURCE_ID,
        requested_cost=1,
        vk_set_id=VK_SET_ID,
        trusted_root_id=ROOT_ID,
        delegated_identity=None,
    )
    delegated_gate = RuntimeProofGate(
        verifier=delegated_spy,
        resource_id=RESOURCE_ID,
        requested_cost=1,
        vk_set_id=VK_SET_ID,
        trusted_root_id=ROOT_ID,
        delegated_identity=identity,
    )
    for _ in range(warmup):
        direct_gate.enforce(
            payload=payload, request_id=str(uuid.uuid4()),
            subject_id=subject, arguments_digest=arg_digest,
        )
        delegated_gate.enforce(
            payload=payload, request_id=str(uuid.uuid4()),
            subject_id=subject, arguments_digest=arg_digest,
        )
    gate_direct_rows, gate_delegated_rows, gate_deltas = _measure_pair_sequence(
        measured=measured,
        seed=seed + 1,
        direct_call=lambda: direct_gate.enforce(
            payload=payload, request_id=str(uuid.uuid4()),
            subject_id=subject, arguments_digest=arg_digest,
        ),
        delegated_call=lambda: delegated_gate.enforce(
            payload=payload, request_id=str(uuid.uuid4()),
            subject_id=subject, arguments_digest=arg_digest,
        ),
    )
    _write_csv(
        results_dir / "proof_gate_host_raw.csv",
        gate_direct_rows + gate_delegated_rows,
    )
    spy_ns: list[int] = []
    for _ in range(measured):
        start = time.perf_counter_ns()
        direct_spy.verify(dict(payload), str(uuid.uuid4()))
        spy_ns.append(time.perf_counter_ns() - start)

    negative = run_negative_controls(bundle)
    (results_dir / "negative_controls.json").write_text(
        json.dumps(negative, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    direct_ns = [row["elapsed_ns"] for row in direct_rows]
    delegated_ns = [row["elapsed_ns"] for row in delegated_rows]
    gate_direct_ns = [row["elapsed_ns"] for row in gate_direct_rows]
    gate_delegated_ns = [row["elapsed_ns"] for row in gate_delegated_rows]
    summary = {
        "labels": {
            "OBSERVED": "raw timing samples in *_raw.csv",
            "ASSERTED_BY_TEST": "negative controls and benchmark unit tests",
            "SOURCE_VERIFIED": "frozen src/web modules imported without modification",
            "NOT_MEASURED": "real ZKP verification, Coordinator network, tool dispatch time",
        },
        "cold_component_init_ms": cold_component_ms,
        "prepare_task_direct": describe(direct_ns),
        "prepare_task_delegated": describe(delegated_ns),
        "prepare_task_paired_delta": describe(deltas),
        "parent_preflight": describe(preflight_ns),
        "proof_gate_direct": describe(gate_direct_ns),
        "proof_gate_delegated": describe(gate_delegated_ns),
        "proof_gate_paired_delta": describe(gate_deltas),
        "verifier_spy_calls": direct_spy.calls + delegated_spy.calls,
        "verifier_spy": describe(spy_ns),
        "notes": [
            "B2 is a component of B1 and must not be added to B1.",
            "Proof Gate numbers are HOST_GATE_ONLY; the Verifier Spy performs no cryptography.",
            "prepare_task excludes Proof Gate verification, budget consumption and dispatch.",
        ],
    }
    (results_dir / "summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    environment = collect_environment(
        seed=seed,
        warmup=warmup,
        measured=measured,
        fixture_manifest=bundle.manifest,
        command=" ".join([Path(sys.executable).name, *sys.argv]),
        started=started,
    )
    (results_dir / "environment.json").write_text(
        json.dumps(environment, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    run_manifest = {
        "seed": seed,
        "warmup": warmup,
        "measured": measured,
        "pairing": "independent pairs; random order per pair; seed recorded",
        "fixture_manifest": bundle.manifest,
        "outputs": [],
        "negative_controls_passed": all(case["passed"] for case in negative["cases"]),
    }
    (results_dir / "REPORT.md").write_text(
        render_report(summary, environment, run_manifest), encoding="utf-8"
    )
    run_manifest["outputs"] = sorted(
        [path.name for path in results_dir.iterdir()] + ["SHA256SUMS.txt"]
    )
    (results_dir / "run_manifest.json").write_text(
        json.dumps(run_manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    _write_sha256sums(results_dir)
    if not keep_fixtures:
        shutil.rmtree(fixture_root)
    return {"summary": summary, "negative": negative, "results_dir": str(results_dir)}


def _write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def _write_sha256sums(results_dir: Path) -> None:
    names = [
        "environment.json",
        "run_manifest.json",
        "prepare_task_raw.csv",
        "parent_preflight_raw.csv",
        "proof_gate_host_raw.csv",
        "negative_controls.json",
        "summary.json",
        "REPORT.md",
    ]
    lines = [f"{_sha256_file(results_dir / name)}  {name}" for name in names]
    manifest = REPO_ROOT / "experiments" / "s1_4_runtime_benchmark" / "fixtures" / "fixture_manifest.json"
    if manifest.exists():
        lines.append(f"{_sha256_file(manifest)}  ../fixtures/fixture_manifest.json")
    (results_dir / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


# ---------------------------------------------------------------------------
# Negative controls
# ---------------------------------------------------------------------------


def run_negative_controls(bundle: FixtureBundle) -> dict[str, Any]:
    cases: list[dict[str, Any]] = []

    def preflight_case(
        name: str,
        envelope: ParentDelegation,
        *,
        signer_key=None,
        expected_prefix: str | None = None,
        profile: RuntimeProfile | None = None,
        requested_cost: int = 1,
    ) -> None:
        service = RuntimeExecutionService(
            profiles={CHILD_AGENT: profile or bundle.profile},
            verifier=CountingVerifier(),
            parent_delegation_trust=trust_config(bundle),
            clock=lambda: FIXED_CLOCK,
        )
        wire = encode_parent_delegation_wire(
            envelope,
            (signer_key or bundle.keys["parent"]).sign(encode_signed_message(envelope)),
        )
        task = bundle.delegated_task()
        task["requested_cost"] = requested_cost
        error_code = None
        rejected = False
        prepared_returned = False
        try:
            prepared = service.prepare_task(
                task=task, delegation_credential_wire=wire
            )
            prepared_returned = prepared is not None
        except ParentDelegationDenied as exc:
            rejected = True
            error_code = exc.code
        except Exception as exc:  # unexpected failure type is still a failure
            error_code = f"UNEXPECTED:{type(exc).__name__}"
        components_initialized = bool(service._clients)
        passed = (
            rejected
            and not prepared_returned
            and not components_initialized
            and (expected_prefix is None or str(error_code).startswith(expected_prefix))
        )
        cases.append(
            {
                "case": name,
                "expected_location": "ParentDelegation Preflight",
                "rejected": rejected,
                "prepared_task_returned": prepared_returned,
                "runtime_components_initialized": components_initialized,
                "error_code": error_code,
                "passed": passed,
            }
        )

    preflight_case(
        "BAD_PARENT_SIGNATURE",
        _delegation(),
        signer_key=bundle.keys["wrong_parent"],
        expected_prefix="PARENT_SIGNATURE",
    )
    preflight_case("SCOPE_VIOLATION", _delegation(scope_target=TARGET_OTHER), expected_prefix="SCOPE")
    cost_profile = _profile(
        bundle.keys, bundle.root / "cost_profile", requested_cost=2
    )
    preflight_case(
        "COST_EXCEEDED",
        _delegation(cost_cap=1),
        expected_prefix="COST",
        profile=cost_profile,
        requested_cost=2,
    )

    # Proof Gate cases: exercise the real AgentToolRuntime.run_tool_call path.
    service = RuntimeExecutionService(
        profiles={CHILD_AGENT: bundle.profile},
        verifier=CountingVerifier(),
        parent_delegation_trust=trust_config(bundle),
        clock=lambda: FIXED_CLOCK,
    )
    prepared = service.prepare_task(
        task=bundle.delegated_task(),
        delegation_credential_wire=bundle.delegation_wire,
    )

    identity = delegated_identity_from_context(prepared.delegation_context)

    def gate_case(name: str, payload: dict[str, Any]) -> None:
        verifier = CountingVerifier()
        gateway = FakeGateway()
        executor = FakeExecutor()
        runtime = AgentToolRuntime(
            gateway_adapter=gateway,
            executor=executor,
            online_lease_grant=bundle.lease,
            execution_grant=prepared.execution_grant,
            executor_id=bundle.profile.executor_id,
            allocation_admission=None,
            proof_gate=RuntimeProofGate(
                verifier=verifier,
                resource_id=RESOURCE_ID,
                requested_cost=1,
                vk_set_id=VK_SET_ID,
                trusted_root_id=ROOT_ID,
                delegated_identity=identity,
            ),
        )
        rejected = False
        error = None
        try:
            runtime.run_tool_call(
                tool_name=TOOL_NAME, arguments=ARGUMENTS, proof_bundle=payload
            )
        except Exception as exc:
            rejected = True
            error = str(exc)
        passed = (
            rejected
            and verifier.calls == 0
            and gateway.consumed == []
            and executor.executed == []
        )
        cases.append(
            {
                "case": name,
                "expected_location": "Proof Gate",
                "rejected": rejected,
                "error": error,
                "verifier_invocations": verifier.calls,
                "coordinator_consume_calls": len(gateway.consumed),
                "executor_dispatch_calls": len(executor.executed),
                "passed": passed,
            }
        )

    gate_case("PI2_MISMATCH", build_gate_payload(pi2=bytes.fromhex("05" + "00" * 31)))
    gate_case("PI7_MISMATCH", build_gate_payload(pi7=bytes.fromhex("05" + "00" * 31)))
    gate_case("PI16_MISMATCH", build_gate_payload(pi16=bytes.fromhex("05" + "00" * 31)))

    # Positive control proves the harness itself can reach all three effects.
    verifier = CountingVerifier()
    gateway = FakeGateway()
    executor = FakeExecutor()
    runtime = AgentToolRuntime(
        gateway_adapter=gateway,
        executor=executor,
        online_lease_grant=bundle.lease,
        execution_grant=prepared.execution_grant,
        executor_id=bundle.profile.executor_id,
        allocation_admission=None,
        proof_gate=RuntimeProofGate(
            verifier=verifier,
            resource_id=RESOURCE_ID,
            requested_cost=1,
            vk_set_id=VK_SET_ID,
            trusted_root_id=ROOT_ID,
            delegated_identity=identity,
        ),
    )
    runtime.run_tool_call(
        tool_name=TOOL_NAME, arguments=ARGUMENTS, proof_bundle=build_gate_payload()
    )
    positive = {
        "case": "POSITIVE_CONTROL",
        "verifier_invocations": verifier.calls,
        "coordinator_consume_calls": len(gateway.consumed),
        "executor_dispatch_calls": len(executor.executed),
        "passed": (
            verifier.calls == 1
            and len(gateway.consumed) == 1
            and len(executor.executed) == 1
        ),
    }
    return {"cases": cases, "positive_control": positive}


# ---------------------------------------------------------------------------
# Report rendering
# ---------------------------------------------------------------------------


def _fmt(value: float) -> str:
    return f"{value:.3f}"


def render_report(summary: Mapping[str, Any], environment: Mapping[str, Any], run_manifest: Mapping[str, Any]) -> str:
    def block(title: str, stats: Mapping[str, Any]) -> list[str]:
        return [
            f"### {title}",
            "",
            "| n | median (ms) | p50 (ms) | p95 (ms) | min (ms) | max (ms) | range (ms) | stddev n-1 (ms) | IQR (ms) |",
            "|---|---|---|---|---|---|---|---|---|",
            f"| {stats['n']} | {_fmt(stats['median_ms'])} | {_fmt(stats['p50_ms'])} | "
            f"{_fmt(stats['p95_ms'])} | {_fmt(stats['min_ms'])} | {_fmt(stats['max_ms'])} | "
            f"{_fmt(stats['range_ms'])} | {_fmt(stats['stddev_ms_sample'])} | {_fmt(stats['iqr_ms'])} |",
            "",
        ]

    lines = [
        "# S1.4-P1 Runtime Delegation Overhead — Results",
        "",
        f"- Commit: `{environment['commit_sha']}`",
        f"- Seed: `{environment['random_seed']}`; warm-up `{environment['warmup_count']}`; "
        f"measured `{environment['measured_count']}`",
        f"- Fixed clock: `{environment['fixed_clock']}`",
        f"- CPU: {environment['cpu_model']}; logical processors: {environment['logical_processors']}",
        f"- Python: {environment['python_version'].splitlines()[0]}",
        f"- cryptography: {environment['cryptography_version']}",
        f"- OpenSSL: {environment['openssl_version']}",
        "",
        "## Measurement scope",
        "",
        "- `prepare_task` excludes Proof Gate verification, budget consumption and dispatch.",
        "- `parent_preflight` is one component of the delegated `prepare_task`; B1 and B2 must never be added.",
        "- Proof Gate figures are **HOST_GATE_ONLY**; the Verifier Spy performs no cryptography.",
        "",
        f"Cold `_components()` initialization: **{_fmt(summary['cold_component_init_ms'])} ms** (excluded from warm samples).",
        "",
    ]
    lines += block("B1 prepare_task DIRECT", summary["prepare_task_direct"])
    lines += block("B1 prepare_task DELEGATED_VALID", summary["prepare_task_delegated"])
    lines += block("B1 paired delta (delegated - direct)", summary["prepare_task_paired_delta"])
    lines += block("B2 ParentDelegation Preflight (component of B1)", summary["parent_preflight"])
    lines += block("B3 Proof Gate DIRECT (HOST_GATE_ONLY)", summary["proof_gate_direct"])
    lines += block("B3 Proof Gate DELEGATED (HOST_GATE_ONLY)", summary["proof_gate_delegated"])
    lines += block("B3 paired delta (HOST_GATE_ONLY)", summary["proof_gate_paired_delta"])
    lines += block("Verifier Spy alone (HOST_GATE_ONLY)", summary["verifier_spy"])
    lines += [
        "## Evidence labels",
        "",
        "- `OBSERVED`: raw samples in `prepare_task_raw.csv`, `parent_preflight_raw.csv`, `proof_gate_host_raw.csv`.",
        "- `ASSERTED_BY_TEST`: six negative controls and the benchmark unit tests.",
        "- `SOURCE_VERIFIED`: frozen `src/` and `web/` modules were imported unchanged.",
        "- `NOT_MEASURED`: real ZKP verification time, Coordinator network latency, tool dispatch time.",
        "",
        "## Explicit non-claims",
        "",
        "- No production performance guarantee is made.",
        "- Multi-hop delegation is not measured.",
        "- Verifier Spy time is not real ZKP verification time.",
        "- No Groth16/PLONK/Halo2 ranking is changed or implied.",
        "",
        "## Negative controls",
        "",
        "See `negative_controls.json`; all six rejection cases must be `passed: true`.",
        "",
        "## Reproduction",
        "",
        "```",
        "set PYTHONPATH=%CD%\\src",
        "python experiments/s1_4_runtime_benchmark/fixtures/generate_fixtures.py --output <temp-dir>",
        "python experiments/s1_4_runtime_benchmark/benchmark.py --run-root <temp-dir> "
        "--results-dir experiments/s1_4_runtime_benchmark/results",
        "```",
        "",
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    import argparse
    import tempfile

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-root", type=Path, default=None)
    parser.add_argument(
        "--results-dir",
        type=Path,
        default=REPO_ROOT / "experiments" / "s1_4_runtime_benchmark" / "results",
    )
    parser.add_argument("--seed", type=int, default=SEED_DEFAULT)
    parser.add_argument("--warmup", type=int, default=WARMUP_DEFAULT)
    parser.add_argument("--measured", type=int, default=MEASURED_DEFAULT)
    args = parser.parse_args(argv)
    run_root = args.run_root or Path(tempfile.mkdtemp(prefix="s1-4-benchmark-"))
    result = run_benchmark(
        run_root=run_root,
        results_dir=args.results_dir,
        seed=args.seed,
        warmup=args.warmup,
        measured=args.measured,
    )
    summary = result["summary"]
    print(json.dumps({
        "direct_median_ms": summary["prepare_task_direct"]["median_ms"],
        "delegated_median_ms": summary["prepare_task_delegated"]["median_ms"],
        "paired_delta_median_ms": summary["prepare_task_paired_delta"]["median_ms"],
        "preflight_median_ms": summary["parent_preflight"]["median_ms"],
        "gate_delta_median_ms": summary["proof_gate_paired_delta"]["median_ms"],
        "negative_controls_passed": all(
            case["passed"] for case in result["negative"]["cases"]
        ),
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
