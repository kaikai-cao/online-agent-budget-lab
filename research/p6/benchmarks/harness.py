"""P6-D benchmark harness (implements P6-D-0-R3).

Scope: measurement entry points for D-01 … D-07, the fixed iteration order
(`first_call`, 5 warm-up, then counted samples), and the two pairing scopes. This
module never computes statistics - that is :mod:`summarize`.

Two deliberate design constraints:

* The production wiring is built by :func:`build_production_components`, which fails
  closed with :class:`HarnessConfigError` when the source tree, the CLI executable or
  the fixture bundles are not all present. It is not executed during tests, because a
  real fixture and a built CLI binary are not part of the repository.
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
from dataclasses import dataclass, field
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


def build_production_components(fixture_root: Path, cli_executable: Path | None):
    """Wire the harness to the real implementation, or refuse.

    Called only by the CLI entry point in P6-D-2. Every prerequisite is checked here
    so a missing piece becomes a loud error instead of a silent substituted
    measurement.
    """

    fixture_root = Path(fixture_root)
    missing: list[str] = []
    if cli_executable is None:
        missing.append("--cli-executable")
    elif not Path(cli_executable).is_file():
        missing.append(f"cli executable not found: {cli_executable}")
    for name in ("bundle_a.json", "bundle_b.json", "config_a", "state_a",
                 "config_b", "state_b"):
        if not (fixture_root / name).exists():
            missing.append(f"fixture item missing: {name}")
    if missing:
        raise HarnessConfigError(
            "cannot wire production components: " + "; ".join(missing)
        )
    raise HarnessConfigError(
        "prerequisites present, but production wiring is intentionally deferred to "
        "P6-D-2: a real run also needs a provisioned Authority database, a pinned "
        "signer key and a signed collaboration manifest, none of which belong in a "
        "harness-implementation stage"
    )


def main(argv: list[str] | None = None) -> int:
    """Command-line entry point.

    `--dry-run` prints the frozen matrix and the iteration budget per scope and
    exits 0 without touching a fixture. A real run requires the fixture digest and
    the CLI executable, and still refuses at the wiring step until P6-D-2.
    """

    import argparse

    parser = argparse.ArgumentParser(description="P6-D benchmark harness")
    parser.add_argument("--dry-run", action="store_true", help="print the plan and exit")
    parser.add_argument("--fixture", help="fixture root directory")
    parser.add_argument("--fixture-sha256", help="expected fixture digest")
    parser.add_argument("--cli-executable", help="Rust proof-verify CLI binary")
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

    loaded = fixture_module.load_fixture(args.fixture, args.fixture_sha256)
    build_production_components(
        loaded.root, Path(args.cli_executable) if args.cli_executable else None
    )
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
