"""P6-D benchmark harness (implements P6-D-0-R3).

Scope: measurement entry points for D-01 … D-07, the fixed iteration order
(`first_call`, 5 warm-up, then counted samples), and the two pairing scopes. This
module never computes statistics - that is :mod:`summarize`.

Two deliberate design constraints:

* The production wiring is built by :func:`build_production_components`, which fails
  closed with :class:`HarnessConfigError` when the CLI executable or the fixture
  bundles are not present. The real wiring is exercised by
  ``RealProductionWiringTests``, which skips with an explicit ``BLOCKED`` reason when
  the fixture, the provisioning directory or the binary is unavailable. No mock is
  substituted for a missing prerequisite.
* Every measurement takes its probes by injection, so the measurement boundaries can
  be exercised without a real proof set while keeping the boundaries themselves in
  one place.

Pairing rule (P6-D-0-R3 §6.2): a pair exists only inside one interleaved block, and
only for **counted** iterations. `first_call` and warm-up records carry
`pair_id = null`, because they are excluded from every statistic and a pair with an
excluded member is not a valid resampling unit.
"""

from __future__ import annotations

import json
import time
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

import fixture as fixture_module

SCOPE_D01_D02 = "D01_D02"
SCOPE_D06_D01 = "D06_D01"

MODE_FIRST_CALL = "first_call"
MODE_WARM = "warm_process"

STATUS_OK = "ok"
STATUS_UNEXPECTED = "unexpected_outcome"
STATUS_TIMEOUT = "timeout"
STATUS_PROCESS_ERROR = "process_error"
STATUS_HARNESS_ERROR = "harness_error"

DEFAULT_WARMUP = 5
DEFAULT_COUNTED = 30

#: Frozen experiment matrix (P6-D-0-R3 §3). ``cli_invocations`` and
#: ``proofs_verified`` are the values the harness must be able to prove per call, and
#: ``expect_outcome`` is the result that actually counts as success. A probe that
#: returns normally but produces anything else is an unexpected outcome, not a sample.
#:
#: The expected outcome depends on the level that is measured, not on the experiment
#: family. D-01 and D-02 time a single ``ProofCliRunner.verify`` call, whose result in
#: this system is ``VALID``. D-06 times the collaboration composition verifier, which
#: reports ``ACCEPT`` (or ``REJECT``) at the composition level and never ``VALID``;
#: expecting ``VALID`` there would reject every genuinely successful composition.
EXPERIMENTS: dict[str, dict[str, Any]] = {
    "D-01": {"cli_invocations": 1, "proofs_verified": 3, "expect_outcome": "VALID"},
    "D-02": {"cli_invocations": 2, "proofs_verified": 6, "expect_outcome": "VALID"},
    "D-03": {"cli_invocations": 0, "proofs_verified": 0, "expect_outcome": "OK"},
    "D-04": {"cli_invocations": 0, "proofs_verified": 0, "expect_outcome": "OK"},
    "D-05": {"cli_invocations": 0, "proofs_verified": 0, "expect_outcome": "OK"},
    "D-06": {"cli_invocations": 2, "proofs_verified": 6, "expect_outcome": "ACCEPT"},
    "D-07": {"cli_invocations": 1, "proofs_verified": 0, "expect_outcome": "WIRE_ERROR"},
}

#: Which two experiments share an interleaved block, and under which scope.
BLOCKS: dict[str, tuple[str, str, str]] = {
    SCOPE_D01_D02: ("D-01", "D-02", SCOPE_D01_D02),
    SCOPE_D06_D01: ("D-01", "D-06", SCOPE_D06_D01),
}


class HarnessConfigError(RuntimeError):
    """Raised when the harness cannot be wired to a faithful measurement."""


@dataclass
class Measurement:
    duration_ns: int
    status: str = STATUS_OK
    outcome: str = ""
    cli_invocations: int = 0
    proofs_verified: int = 0
    spawn_observed: bool = False
    components_ns: dict[str, int] = field(default_factory=dict)


@dataclass(frozen=True)
class MeasurementSpec:
    experiment: str
    probe: Callable[[], Measurement]


def _now_ns() -> int:
    return time.perf_counter_ns()


class RecordWriter:
    """Append-only JSONL writer. One file per raw series group."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, record: dict[str, Any]) -> None:
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, sort_keys=True) + "\n")


class Harness:
    def __init__(
        self,
        *,
        run_id: str,
        fixture_id: str,
        fixture_sha256: str,
        harness_sha: str,
        host: dict[str, Any],
        writer: RecordWriter,
        clock: Callable[[], int] = _now_ns,
        wall_clock: Callable[[], str] | None = None,
    ) -> None:
        self.run_id = run_id
        self.fixture_id = fixture_id
        self.fixture_sha256 = fixture_sha256
        self.harness_sha = harness_sha
        self.host = host
        self.writer = writer
        self.clock = clock
        self._wall_clock = wall_clock or (
            lambda: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        )

    # -- measurement -----------------------------------------------------

    def measure(self, spec: MeasurementSpec) -> Measurement:
        """Run one probe and validate it against the frozen matrix.

        Validation is part of the measurement entry point, not an optional step for
        the caller: call counts, spawn expectations and the expected outcome are all
        checked here. D-07 additionally passes through :meth:`verify_d07`, so the
        strict `WIRE_ERROR` rule cannot be skipped by forgetting to call it.
        """

        started = self.clock()
        measurement = spec.probe()
        elapsed = self.clock() - started
        measurement.duration_ns = measurement.duration_ns or elapsed

        expected = EXPERIMENTS[spec.experiment]
        if measurement.status == STATUS_OK:
            if measurement.cli_invocations != expected["cli_invocations"]:
                measurement.status = STATUS_HARNESS_ERROR
                measurement.outcome = (
                    f"cli_invocations {measurement.cli_invocations} != "
                    f"{expected['cli_invocations']}"
                )
            elif measurement.proofs_verified != expected["proofs_verified"]:
                measurement.status = STATUS_HARNESS_ERROR
                measurement.outcome = (
                    f"proofs_verified {measurement.proofs_verified} != "
                    f"{expected['proofs_verified']}"
                )
            elif expected["cli_invocations"] == 0 and measurement.spawn_observed:
                measurement.status = STATUS_HARNESS_ERROR
                measurement.outcome = "unexpected process spawn"

        if spec.experiment == "D-07":
            self.verify_d07(measurement)

        if measurement.status == STATUS_OK and measurement.outcome != expected["expect_outcome"]:
            measurement.status = STATUS_UNEXPECTED
            measurement.outcome = (
                f"expected {expected['expect_outcome']}, got {measurement.outcome!r}"
            )
        return measurement

    def verify_d07(self, measurement: Measurement) -> Measurement:
        """D-07 is valid only if the Rust CLI answered with `WIRE_ERROR`.

        A Python-side rejection raises before spawning, so it produces no parsed
        response; that is recorded as `harness_error`, never as a measurement.
        """

        if measurement.status != STATUS_OK:
            return measurement
        if not measurement.spawn_observed:
            measurement.status = STATUS_HARNESS_ERROR
            measurement.outcome = "no spawn observed; Python rejected before spawn"
            return measurement
        if measurement.outcome != "WIRE_ERROR":
            measurement.status = STATUS_UNEXPECTED
            measurement.outcome = f"expected WIRE_ERROR, got {measurement.outcome!r}"
        return measurement

    # -- convenience -----------------------------------------------------

    def run_experiment(
        self, experiment: str, probe: Callable[[], Measurement]
    ) -> Measurement:
        """Validated single shot. The only supported way to obtain a measurement."""

        return self.measure(MeasurementSpec(experiment, probe))

    # -- record ----------------------------------------------------------

    def build_record(
        self,
        *,
        experiment: str,
        iteration: int,
        mode: str,
        warmup: bool,
        measurement: Measurement,
        pair_id: str | None,
        pair_scope: str | None,
    ) -> dict[str, Any]:
        record = {
            "run_id": self.run_id,
            "experiment": experiment,
            "mode": mode,
            "pair_id": pair_id,
            "pair_scope": pair_scope,
            "iteration": iteration,
            "warmup": warmup,
            "status": measurement.status,
            "outcome": measurement.outcome,
            "duration_ns": measurement.duration_ns,
            "components_ns": measurement.components_ns,
            "cli_invocations": measurement.cli_invocations,
            "proofs_verified": measurement.proofs_verified,
            "spawn_observed": measurement.spawn_observed,
            "harness_sha": self.harness_sha,
            "fixture_id": self.fixture_id,
            "fixture_sha256": self.fixture_sha256,
            "started_at": self._wall_clock(),
            "host": self.host,
        }
        return record

    # -- scheduling ------------------------------------------------------

    def run_block(
        self,
        scope: str,
        probes: dict[str, Callable[[], Measurement]],
        *,
        counted: int = DEFAULT_COUNTED,
        warmup: int = DEFAULT_WARMUP,
        stop_after: int | None = None,
    ) -> dict[str, Any]:
        """Execute one interleaved block under the fixed iteration order.

        Iteration 1 is `first_call`, iterations 2 … (1+warmup) are warm-up, and the
        remaining iterations are counted. Both members of the block run in every
        iteration, in the fixed order given by :data:`BLOCKS`.

        `stop_after` interrupts the block after N iterations. An interrupted block
        invalidates pairing for the whole scope: every record written by this call
        is rewritten with `pair_id = null`, and the returned plan reports
        `pairing_used = "independent"`.
        """

        if scope not in BLOCKS:
            raise HarnessConfigError(f"unknown pairing scope: {scope}")
        first, second, _ = BLOCKS[scope]
        for name in (first, second):
            if name not in probes:
                raise HarnessConfigError(f"block {scope} requires a probe for {name}")

        total = 1 + warmup + counted
        if stop_after is not None:
            total = min(total, stop_after)

        records: list[dict[str, Any]] = []
        for iteration in range(1, total + 1):
            if iteration == 1:
                mode, is_warmup = MODE_FIRST_CALL, False
            elif iteration <= 1 + warmup:
                mode, is_warmup = MODE_WARM, True
            else:
                mode, is_warmup = MODE_WARM, False

            pair_id = None
            if not is_warmup and mode == MODE_WARM:
                pair_id = str(uuid.uuid4())

            for experiment in (first, second):
                measurement = self.measure(
                    MeasurementSpec(experiment, probes[experiment])
                )
                records.append(
                    self.build_record(
                        experiment=experiment,
                        iteration=iteration,
                        mode=mode,
                        warmup=is_warmup,
                        measurement=measurement,
                        pair_id=pair_id,
                        pair_scope=scope if pair_id else None,
                    )
                )

        interrupted = stop_after is not None and total < 1 + warmup + counted
        if interrupted:
            self._drop_pairing(records, scope)
        # Records are written after the interruption decision: an interrupted block
        # must never leave paired rows on disk.
        for record in records:
            self.writer.write(record)
        return {
            "scope": scope,
            "iterations": total,
            "counted_iterations": max(0, total - 1 - warmup),
            "interrupted": interrupted,
            "pairing_used": "independent" if interrupted else "paired",
        }

    @staticmethod
    def _drop_pairing(records: Sequence[dict[str, Any]], scope: str) -> None:
        """Pairing is all-or-nothing per scope (P6-D-0-R3 §6.3)."""

        for record in records:
            if record.get("pair_scope") == scope:
                record["pair_id"] = None
                record["pair_scope"] = None


EXPERIMENTS_PROOFS_PER_CALL = 3


class CountingRunner:
    """Delegates to a real ``ProofCliRunner`` and counts the calls that reached it.

    A probe can therefore report the CLI invocations it actually caused instead of
    the number it expected. The wrapped runner is the production one; nothing here
    produces a result of its own.
    """

    def __init__(self, inner: Any) -> None:
        self.inner = inner
        self.calls = 0

    def reset(self) -> None:
        self.calls = 0

    def verify(self, payload: Any, request_id: str) -> Any:
        self.calls += 1
        return self.inner.verify(payload, request_id)


def _observed(measurement: Measurement, runner: CountingRunner) -> Measurement:
    """Replace declared call counts with the ones the runner actually observed."""

    calls = runner.calls
    proofs = 0
    if measurement.status == STATUS_OK:
        proofs = EXPERIMENTS_PROOFS_PER_CALL * calls
    return replace(
        measurement,
        cli_invocations=calls,
        proofs_verified=proofs,
        spawn_observed=calls > 0,
    )


def group_probe(runner: Any, payload: bytes, request_id: str) -> Measurement:
    """D-01 / D-02 probe: one runner call carrying one three-proof group."""

    try:
        result = runner.verify(payload, request_id)
    except TimeoutError as exc:
        return Measurement(
            duration_ns=0, status=STATUS_TIMEOUT, outcome=str(exc), cli_invocations=1
        )
    except Exception as exc:  # noqa: BLE001 - classified, not swallowed
        return Measurement(
            duration_ns=0,
            status=STATUS_PROCESS_ERROR,
            outcome=f"{type(exc).__name__}: {exc}",
            cli_invocations=1,
        )
    return Measurement(
        duration_ns=0,
        status=STATUS_OK,
        outcome=result.outcome,
        cli_invocations=1,
        proofs_verified=3,
        spawn_observed=True,
    )


def wire_error_probe(runner: Any, payload: bytes, request_id: str) -> Measurement:
    """D-07 probe: must actually spawn and be rejected by the Rust wire parser.

    A Python-side rejection (`ProofCliInputError`) happens before `Popen`, so it is
    reported as `harness_error` rather than as a measurement of process overhead.
    """

    try:
        result = runner.verify(payload, request_id)
    except TimeoutError as exc:
        return Measurement(
            duration_ns=0, status=STATUS_TIMEOUT, outcome=str(exc), cli_invocations=1
        )
    except Exception as exc:  # noqa: BLE001
        return Measurement(
            duration_ns=0,
            status=STATUS_HARNESS_ERROR,
            outcome=f"{type(exc).__name__}: rejected before spawn ({exc})",
        )
    return Measurement(
        duration_ns=0,
        status=STATUS_OK,
        outcome=result.outcome,
        cli_invocations=1,
        proofs_verified=0,
        spawn_observed=True,
    )


def build_production_components(
    fixture_dir: Path | str,
    provision_dir: Path | str,
    cli_executable: Path | str | None,
    *,
    fixture_sha256: str | None = None,
) -> dict[str, Callable[[], Measurement]]:
    """Wire D-01 … D-07 to the real components, or refuse.

    Every prerequisite is checked, the fixture and the Authority are made to agree on
    the root task commitment, and the manifest is signed with the persisted deployment
    key. No probe substitutes a synthetic result: D-06 returns whatever the real
    collaboration verifier returns, including its own rejections.
    """

    import provision as provision_module
    from online_budget.collaboration_composition import (
        ChildProofBundle,
        CollaborationCompositionVerifier,
        canonical_child_request_bytes,
        child_request_fingerprint,
        child_request_operation_id,
        manifest_signed_bytes,
        parse_manifest,
    )
    from online_budget.root_task_mapping_authority import RootTaskMappingAuthority
    from web.proof_cli import ProofCliConfig, ProofCliRunner

    fixture_dir = Path(fixture_dir)
    provision_dir = Path(provision_dir)
    missing: list[str] = []
    if cli_executable is None:
        missing.append("--cli-executable")
    elif not Path(cli_executable).is_file():
        missing.append(f"cli executable not found: {cli_executable}")
    if not (fixture_dir / "bundle_a.json").is_file():
        missing.append("fixture item missing: bundle_a.json")
    if not (fixture_dir / "bundle_b.json").is_file():
        missing.append("fixture item missing: bundle_b.json")
    if missing:
        raise HarnessConfigError(
            "cannot wire production components: " + "; ".join(missing)
        )

    env = provision_module.provision(
        fixture_dir, provision_dir, fixture_sha256=fixture_sha256
    )
    fixture = fixture_module.load_fixture(fixture_dir, fixture_sha256)

    runners: dict[str, Any] = {}
    for child, suffix in (("child_a", "a"), ("child_b", "b")):
        anchor_key = (fixture_dir / f"signer_{suffix}.txt").read_text(encoding="utf-8").strip()
        runners[child] = ProofCliRunner(
            ProofCliConfig(
                executable=Path(cli_executable).resolve(),
                config_dir=env.config_dirs[child].resolve(),
                state_dir=env.state_dirs[child].resolve(),
                signer_public_key_hex=anchor_key,
            )
        )

    issuer_key = env.issuer_key_path()
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    issuer = Ed25519PrivateKey.from_private_bytes(
        bytes.fromhex(issuer_key.read_text(encoding="utf-8").strip())
    )
    authority = RootTaskMappingAuthority(
        env.authority_db,
        issuer_key_id=env.issuer_key_id,
        signing_key=issuer,
        trusted_issuer_keys={env.issuer_key_id: issuer.public_key()},
    )
    counted = {child: CountingRunner(runners[child]) for child in ("child_a", "child_b")}
    verifier = CollaborationCompositionVerifier(
        signers=env.pinned_signers(),
        authority=authority,
        proof_runner=dict(counted),
        clock=lambda: int(time.time()),
    )

    requests = dict(env.child_requests)
    payloads = {
        child: canonical_child_request_bytes(requests[child])
        for child in ("child_a", "child_b")
    }
    manifest = parse_manifest(env.manifest)
    signature = env.manifest_signature

    def d01() -> Measurement:
        runner = counted["child_a"]
        runner.reset()
        return _observed(
            group_probe(runner, payloads["child_a"], env.request_ids["child_a"]), runner
        )

    def d02() -> Measurement:
        first_runner, second_runner = counted["child_a"], counted["child_b"]
        first_runner.reset()
        second_runner.reset()
        first = group_probe(first_runner, payloads["child_a"], env.request_ids["child_a"])
        second = group_probe(second_runner, payloads["child_b"], env.request_ids["child_b"])
        calls = first_runner.calls + second_runner.calls
        if first.status != STATUS_OK or second.status != STATUS_OK:
            return Measurement(
                duration_ns=0,
                status=first.status if first.status != STATUS_OK else second.status,
                outcome=first.outcome if first.status != STATUS_OK else second.outcome,
                cli_invocations=calls,
            )
        both_valid = first.outcome == "VALID" and second.outcome == "VALID"
        return Measurement(
            duration_ns=0,
            status=STATUS_OK,
            outcome="VALID" if both_valid else "REJECTED",
            cli_invocations=calls,
            proofs_verified=EXPERIMENTS_PROOFS_PER_CALL * calls,
            spawn_observed=calls > 0,
        )

    def d03() -> Measurement:
        signed = manifest_signed_bytes(manifest)
        signer = env.pinned_signers().get(manifest.signer_key_id)
        if signer is None:
            return Measurement(
                duration_ns=0,
                status=STATUS_UNEXPECTED,
                outcome=f"signer {manifest.signer_key_id!r} is not pinned",
            )
        try:
            signer.public_key.verify(bytes.fromhex(signature), signed)
        except Exception as exc:  # noqa: BLE001
            return Measurement(duration_ns=0, status=STATUS_UNEXPECTED, outcome=str(exc))
        return Measurement(duration_ns=0, outcome="OK")

    def d04() -> Measurement:
        try:
            authority.verify_proof_pi2(env.root_task_ref, env.root_task_commit)
        except Exception as exc:  # noqa: BLE001
            return Measurement(duration_ns=0, status=STATUS_UNEXPECTED, outcome=str(exc))
        return Measurement(duration_ns=0, outcome="OK")

    def d05() -> Measurement:
        fingerprints = [child_request_fingerprint(requests[c]) for c in requests]
        operations = [child_request_operation_id(requests[c]) for c in requests]
        if fingerprints[0] == fingerprints[1] or operations[0] == operations[1]:
            return Measurement(duration_ns=0, status=STATUS_UNEXPECTED, outcome="identical children")
        return Measurement(duration_ns=0, outcome="OK")

    def d06() -> Measurement:
        for runner in counted.values():
            runner.reset()
        result = verifier.verify(
            manifest=env.manifest,
            manifest_signature=signature,
            child_a=ChildProofBundle(env.request_ids["child_a"], requests["child_a"]),
            child_b=ChildProofBundle(env.request_ids["child_b"], requests["child_b"]),
        )
        calls = sum(runner.calls for runner in counted.values())
        return Measurement(
            duration_ns=0,
            status=STATUS_OK,
            outcome=result.outcome,
            cli_invocations=calls,
            proofs_verified=EXPERIMENTS_PROOFS_PER_CALL * calls,
            spawn_observed=calls > 0,
        )

    def d07() -> Measurement:
        runner = counted["child_a"]
        runner.reset()
        measurement = wire_error_probe(
            runner, b'{"not":"a valid proof bundle"}', str(uuid.uuid4())
        )
        return replace(
            measurement,
            cli_invocations=runner.calls,
            proofs_verified=0,
            spawn_observed=runner.calls > 0,
        )

    return {
        "D-01": d01,
        "D-02": d02,
        "D-03": d03,
        "D-04": d04,
        "D-05": d05,
        "D-06": d06,
        "D-07": d07,
    }


def main(argv: list[str] | None = None) -> int:
    """Command-line entry point.

    `--dry-run` prints the frozen matrix and the iteration budget per scope and
    exits 0 without touching a fixture. A real run requires the fixture digest, the
    provisioning directory and the CLI executable; it wires D-01 … D-07 to the real
    components and prints what was wired. It performs no timing run: the formal
    experiment belongs to P6-D-3.
    """

    import argparse

    parser = argparse.ArgumentParser(description="P6-D benchmark harness")
    parser.add_argument("--dry-run", action="store_true", help="print the plan and exit")
    parser.add_argument("--fixture", help="fixture root directory")
    parser.add_argument("--fixture-sha256", help="expected fixture digest")
    parser.add_argument("--cli-executable", help="Rust proof-verify CLI binary")
    parser.add_argument("--provision", help="provisioning directory")
    parser.add_argument("--raw-out", help="raw jsonl output path")
    parser.add_argument("--counted", type=int, default=DEFAULT_COUNTED)
    parser.add_argument("--warmup", type=int, default=DEFAULT_WARMUP)
    args = parser.parse_args(argv)

    if args.dry_run:
        print("experiment  cli_invocations  proofs_verified")
        for name, spec in EXPERIMENTS.items():
            print(f"{name:<11} {spec['cli_invocations']:>15} {spec['proofs_verified']:>16}")
        print()
        total = 1 + args.warmup + args.counted
        for scope, (first, second, _) in BLOCKS.items():
            print(
                f"scope {scope}: {total} iterations "
                f"(1 first_call + {args.warmup} warmup + {args.counted} counted) "
                f"x {{ {first}, {second} }}"
            )
        return 0

    for required in ("fixture", "fixture_sha256", "raw_out"):
        if getattr(args, required) is None:
            parser.error(f"--{required.replace('_', '-')} is required for a real run")

    if args.provision is None:
        parser.error("--provision is required for a real run")
    probes = build_production_components(
        Path(args.fixture),
        Path(args.provision),
        Path(args.cli_executable) if args.cli_executable else None,
        fixture_sha256=args.fixture_sha256,
    )
    print("wired: " + ", ".join(sorted(probes)))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
