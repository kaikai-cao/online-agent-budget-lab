"""P6-D-3 formal experiment runner.

Schedules the frozen matrix (P6-D-0-R3) as one formal run and renders the report from
the artefacts it produced. Nothing here re-implements measurement: probes come from
``harness.build_production_wiring``, iterations from ``harness.run_block`` and
``Harness.measure``, statistics from ``summarize.py``.

Two deliberate properties:

* Raw JSONL keeps every iteration, including failed counted attempts. A series that
  produced a ``harness_error`` is reported as invalid rather than silently rerun, and
  rerunning never appends to the same file.
* The report is rendered from ``benchmark_summary.json`` and the environment record, so
  no number in it is typed by hand.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import platform
import sqlite3
import subprocess
import sys
import time
import uuid
from collections import Counter
from pathlib import Path
from typing import Any

import fixture as fixture_module
import harness as harness_module
import summarize as summarize_module
from harness import (
    BLOCKS,
    MODE_FIRST_CALL,
    MODE_WARM,
    SCOPE_D01_D02,
    SCOPE_D06_D01,
    STATUS_HARNESS_ERROR,
    STATUS_OK,
    Harness,
    MeasurementSpec,
    RecordWriter,
)

DEFAULT_COUNTED = 100
DEFAULT_WARMUP = 5
MINIMUM_COUNTED = 30

#: Raw file per scope block. The two D-01 baselines are separate runs and never share
#: a file, so a reader can see that neither was reused.
SCOPE_FILES = {
    SCOPE_D01_D02: "D01_D02.jsonl",
    SCOPE_D06_D01: "D06_D01.jsonl",
}
SERIES_FILE = "D03_D04_D05_D07.jsonl"
SERIES_EXPERIMENTS = ("D-03", "D-04", "D-05", "D-07")


class FormalRunError(RuntimeError):
    """Raised when the formal run cannot produce faithful data."""


# -- small utilities -----------------------------------------------------


def sha256_file(path: Path | str) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _git_sha(repo: Path) -> str:
    try:
        return subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=repo,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
    except Exception:  # noqa: BLE001 - recorded as unknown, never guessed
        return "unknown"


def _command_version(command: list[str]) -> str:
    try:
        result = subprocess.run(command, capture_output=True, text=True, check=False)
    except Exception:  # noqa: BLE001
        return "unavailable"
    text = (result.stdout or result.stderr).strip().splitlines()
    return text[0].strip() if text else "unavailable"


class _MemoryStatusEx(ctypes.Structure):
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


def _total_ram_bytes() -> int | None:
    if os.name != "nt":  # pragma: no cover - the formal run is on Windows
        return None
    try:
        status = _MemoryStatusEx()
        status.dwLength = ctypes.sizeof(_MemoryStatusEx)
        if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
            return None
        return int(status.ullTotalPhys)
    except Exception:  # noqa: BLE001
        return None


def collect_environment(
    *,
    run_id: str,
    repo: Path,
    cli_executable: Path,
    fixture_dir: Path,
    fixture_digest: str,
    background_load: str,
    started_at: str,
) -> dict[str, Any]:
    """Record the conditions the numbers depend on."""

    cli = Path(cli_executable)
    return {
        "run_id": run_id,
        "started_at": started_at,
        "cpu": os.environ.get("PROCESSOR_IDENTIFIER") or platform.processor() or "unknown",
        "cpu_count": os.cpu_count(),
        "ram_bytes": _total_ram_bytes(),
        "os": platform.platform(),
        "python_version": platform.python_version(),
        "rust_version": _command_version(["rustc", "--version"]),
        "sqlite_version": sqlite3.sqlite_version,
        "release_build": {
            "path": str(cli),
            "sha256": sha256_file(cli),
            "size_bytes": cli.stat().st_size,
            "modified_at": time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime(cli.stat().st_mtime)
            ),
        },
        "power_mode": _command_version(["powercfg", "/getactivescheme"]),
        "background_load": background_load,
        "fixture_dir": str(fixture_dir),
        "fixture_sha256": fixture_digest,
        "harness_commit": _git_sha(repo),
        "runner_source": {
            "path": str(Path(__file__).resolve()),
            "sha256": sha256_file(Path(__file__).resolve()),
            "commit": _git_sha(repo),
        },
        "host_label": platform.node(),
    }


# -- scheduling ----------------------------------------------------------


def run_series(
    harness: Harness,
    experiment: str,
    probe: Any,
    *,
    counted: int,
    warmup: int,
) -> dict[str, Any]:
    """One independent series: 1 first_call, `warmup` warm-up, `counted` counted.

    Every iteration is written as it completes, including failures, so an interrupt
    leaves the finished attempts on disk instead of losing them with the block. An
    interrupted series is reported as such and the caller stops scheduling.
    """

    total = 1 + warmup + counted
    written = 0
    interrupted = False
    try:
        for iteration in range(1, total + 1):
            if iteration == 1:
                mode, is_warmup = MODE_FIRST_CALL, False
            elif iteration <= 1 + warmup:
                mode, is_warmup = MODE_WARM, True
            else:
                mode, is_warmup = MODE_WARM, False
            measurement = harness.measure(MeasurementSpec(experiment, probe))
            harness.writer.write(
                harness.build_record(
                    experiment=experiment,
                    iteration=iteration,
                    mode=mode,
                    warmup=is_warmup,
                    measurement=measurement,
                    pair_id=None,
                    pair_scope=None,
                )
            )
            written += 1
    except KeyboardInterrupt:
        interrupted = True

    plan = _series_plan(experiment, _read_records(harness.writer.path), warmup)
    plan["interrupted"] = interrupted
    plan["written"] = written
    return plan


def run_block_durable(
    harness: Harness,
    scope: str,
    probes: dict[str, Any],
    *,
    counted: int,
    warmup: int,
) -> dict[str, Any]:
    """The interleaved block of `Harness.run_block`, durable after every iteration.

    `Harness.run_block` buffers the block and writes it once at the end, which is
    correct for a completed run but loses everything on an interrupt. The iteration
    order, record shape and pairing rule all come from the frozen harness (``BLOCKS``,
    ``measure``, ``build_record``, ``Harness._drop_pairing``); only the write point
    moves to the end of each iteration.

    A partially executed block is not a block: on interrupt every row already written
    for this scope has its pairing removed, and the plan reports `interrupted` and
    `pairing_used = "independent"` (§6.3).
    """

    if scope not in BLOCKS:
        raise FormalRunError(f"unknown pairing scope: {scope}")
    first, second, _ = BLOCKS[scope]
    for name in (first, second):
        if name not in probes:
            raise FormalRunError(f"block {scope} requires a probe for {name}")

    total = 1 + warmup + counted
    written = 0
    interrupted = False
    try:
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
                measurement = harness.measure(
                    MeasurementSpec(experiment, probes[experiment])
                )
                harness.writer.write(
                    harness.build_record(
                        experiment=experiment,
                        iteration=iteration,
                        mode=mode,
                        warmup=is_warmup,
                        measurement=measurement,
                        pair_id=pair_id,
                        pair_scope=scope if pair_id else None,
                    )
                )
                written += 1
    except KeyboardInterrupt:
        interrupted = True

    if interrupted:
        _drop_pairing_on_disk(harness.writer.path, scope)

    return {
        "scope": scope,
        "iterations": written // 2,
        "counted_per_experiment": max(0, written // 2 - 1 - warmup),
        "pairing_used": "independent" if interrupted else "paired",
        "interrupted": interrupted,
        "written": written,
        "statuses": _status_counts(_read_records(harness.writer.path)),
    }


def _status_counts(records: list[dict[str, Any]]) -> dict[str, int]:
    counted = [
        record
        for record in records
        if not record["warmup"] and record["mode"] == MODE_WARM
    ]
    return dict(sorted(Counter(str(record["status"]) for record in counted).items()))


def _drop_pairing_on_disk(path: Path, scope: str) -> None:
    """Remove pairing from a partially written block.

    Reuses the frozen un-pairing rule instead of restating it: a partial block must
    not be able to look like a complete one.
    """

    records = _read_records(path)
    Harness._drop_pairing(records, scope)
    path.write_text(
        "".join(json.dumps(record, sort_keys=True) + "\n" for record in records),
        encoding="utf-8",
    )


def _series_plan(
    experiment: str, records: list[dict[str, Any]], warmup: int
) -> dict[str, Any]:
    """Plan for one series, counted over that series' own records only.

    The four independent series share one JSONL file, so the records read back from
    disk contain the earlier series as well. Without this filter an interrupted or
    failing series would inherit its predecessors' attempts and statuses.
    """

    own = [record for record in records if record["experiment"] == experiment]
    counted = [
        record
        for record in own
        if not record["warmup"] and record["mode"] == MODE_WARM
    ]
    statuses = Counter(str(record["status"]) for record in counted)
    return {
        "experiment": experiment,
        "iterations": len(own),
        "counted": len(counted),
        "warmup": warmup,
        "statuses": dict(sorted(statuses.items())),
        "failed_counted": sum(
            count for status, count in statuses.items() if status != STATUS_OK
        ),
        "harness_errors": statuses.get(STATUS_HARNESS_ERROR, 0),
    }


def _read_records(path: Path) -> list[dict[str, Any]]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _block_summary(plan: dict[str, Any]) -> dict[str, Any]:
    """Add the failed/harness-error counters to a block plan."""

    statuses = plan["statuses"]
    plan["failed_counted"] = sum(
        count for status, count in statuses.items() if status != STATUS_OK
    )
    plan["harness_errors"] = statuses.get(STATUS_HARNESS_ERROR, 0)
    return plan


def _smoke(wiring: harness_module.ProductionWiring, results_dir: Path) -> dict[str, Any]:
    """One unrecorded shot per experiment, so a broken wiring is caught first."""

    probe_log = results_dir / "summaries" / "smoke.jsonl"
    probe_log.parent.mkdir(parents=True, exist_ok=True)
    if probe_log.exists():
        probe_log.unlink()
    harness = Harness(
        run_id="smoke",
        fixture_id=wiring.fixture.fixture_id,
        fixture_sha256=wiring.fixture.digest,
        harness_sha=_git_sha(Path(__file__).resolve().parents[3]),
        host={"os": platform.platform()},
        writer=RecordWriter(probe_log),
    )
    results: dict[str, Any] = {}
    for experiment in harness_module.EXPERIMENTS:
        if experiment not in wiring.probes:
            results[experiment] = {"status": "missing"}
            continue
        measurement = harness.run_experiment(experiment, wiring.probes[experiment])
        results[experiment] = {
            "status": measurement.status,
            "outcome": measurement.outcome,
            "cli_invocations": measurement.cli_invocations,
            "proofs_verified": measurement.proofs_verified,
            "spawn_observed": measurement.spawn_observed,
        }
    probe_log.unlink(missing_ok=True)
    return results


def run_formal(args: argparse.Namespace) -> int:
    fixture_dir = Path(args.fixture).resolve()
    provision_dir = Path(args.provision).resolve()
    cli = Path(args.cli_executable).resolve()
    raw_dir = Path(args.raw_dir).resolve()
    results_dir = raw_dir.parent

    if args.counted < MINIMUM_COUNTED:
        raise FormalRunError(
            f"--counted {args.counted} is below the protocol minimum {MINIMUM_COUNTED}"
        )
    for label, path in (
        ("--fixture", fixture_dir),
        ("--provision", provision_dir),
        ("--cli-executable", cli),
    ):
        if not path.exists():
            raise FormalRunError(f"{label} does not exist: {path}")

    digest = fixture_module.fixture_digest(fixture_dir)
    if args.fixture_sha256 and digest != args.fixture_sha256:
        raise FormalRunError(
            f"fixture digest mismatch: expected {args.fixture_sha256}, got {digest}"
        )

    raw_dir.mkdir(parents=True, exist_ok=True)
    existing = sorted(path.name for path in raw_dir.glob("*.jsonl"))
    if existing and not args.force:
        raise FormalRunError(
            f"raw directory already holds {existing}; rerun with --force or a new "
            "--raw-dir. Old data is preserved, never overwritten in place."
        )

    wiring = harness_module.build_production_wiring(
        fixture_dir, provision_dir, cli, fixture_sha256=args.fixture_sha256
    )
    started_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    repo = Path(__file__).resolve().parents[3]
    harness_sha = _git_sha(repo)
    host = {"os": platform.platform(), "cpu_count": os.cpu_count()}

    smoke = _smoke(wiring, results_dir)
    bad = {name: shot for name, shot in smoke.items() if shot.get("status") != STATUS_OK}
    if bad:
        raise FormalRunError(f"smoke failed, no formal data recorded: {bad}")

    def new_harness(writer_path: Path) -> Harness:
        return Harness(
            run_id=args.run_id,
            fixture_id=wiring.fixture.fixture_id,
            fixture_sha256=wiring.fixture.digest,
            harness_sha=harness_sha,
            host=host,
            writer=RecordWriter(writer_path),
        )

    plans: dict[str, Any] = {}
    for scope, filename in SCOPE_FILES.items():
        target = raw_dir / filename
        if args.force and target.exists():
            target.unlink()
        harness = new_harness(target)
        plans[scope] = _block_summary(
            run_block_durable(
                harness,
                scope,
                wiring.probes,
                counted=args.counted,
                warmup=args.warmup,
            )
        )
        if plans[scope]["interrupted"]:
            break

    series_target = raw_dir / SERIES_FILE
    if args.force and series_target.exists():
        series_target.unlink()
    if not any(plan["interrupted"] for plan in plans.values()):
        series_harness = new_harness(series_target)
        for experiment in SERIES_EXPERIMENTS:
            plan = run_series(
                series_harness,
                experiment,
                wiring.probes[experiment],
                counted=args.counted,
                warmup=args.warmup,
            )
            plan["failed_counted"] = sum(
                count
                for status, count in plan["statuses"].items()
                if status != STATUS_OK
            )
            plan["harness_errors"] = plan["statuses"].get(STATUS_HARNESS_ERROR, 0)
            plans[experiment] = plan
            if plan["interrupted"]:
                break

    environment = collect_environment(
        run_id=args.run_id,
        repo=repo,
        cli_executable=cli,
        fixture_dir=fixture_dir,
        fixture_digest=digest,
        background_load=args.background_load,
        started_at=started_at,
    )
    environment_dir = results_dir / "environment"
    environment_dir.mkdir(parents=True, exist_ok=True)
    (environment_dir / "benchmark_environment.json").write_text(
        json.dumps(environment, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    invalid = {
        name: plan
        for name, plan in plans.items()
        if plan.get("harness_errors") or plan.get("interrupted")
    }
    interrupted = any(plan.get("interrupted") for plan in plans.values())
    raw_files = {
        path.name: sha256_file(path) for path in sorted(raw_dir.glob("*.jsonl"))
    }
    manifest = {
        "run_id": args.run_id,
        "started_at": started_at,
        "finished_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "parent_commit": harness_sha,
        "runner_source": environment["runner_source"],
        "fixture_digest": digest,
        "cli_sha256": environment["release_build"]["sha256"],
        "counted_target": args.counted,
        "warmup": args.warmup,
        "sample_scale": "target" if args.counted >= DEFAULT_COUNTED else "minimum",
        "plans": plans,
        "raw_files": raw_files,
        "smoke": smoke,
        "invalid_series": invalid,
        "interrupted": interrupted,
        "status": "invalid" if invalid else "valid",
    }
    manifest_dir = results_dir / "manifest"
    manifest_dir.mkdir(parents=True, exist_ok=True)
    (manifest_dir / "run_manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    print(json.dumps(manifest, indent=2, sort_keys=True))
    return run_status(invalid, interrupted)


def run_status(invalid: dict[str, Any], interrupted: bool) -> int:
    """Non-zero when the run cannot be treated as a complete formal run.

    Both an invalid series (a counted `harness_error`) and an interrupted run leave
    data on disk, and neither may be mistaken for a finished experiment.
    """

    return 2 if (invalid or interrupted) else 0


# -- summary -------------------------------------------------------------


def build_summaries(results_dir: Path, seed: int = 0) -> dict[str, Any]:
    """Write the prescribed summary plus one per scope block.

    The directory summary is the protocol's own artefact. The per-block summaries
    exist because D-01 runs twice as two independent baselines: pooling them into a
    single per-experiment block is correct for the matrix but hides which baseline a
    ratio used, so each block's own statistics are kept alongside.
    """

    raw_dir = results_dir / "raw"
    summaries_dir = results_dir / "summaries"
    summaries_dir.mkdir(parents=True, exist_ok=True)
    outputs: dict[str, Any] = {}
    targets = {"benchmark_summary": raw_dir}
    for scope, filename in SCOPE_FILES.items():
        targets[f"block_{scope}"] = raw_dir / filename
    targets["series"] = raw_dir / SERIES_FILE

    for name, path in targets.items():
        records = summarize_module.load_raw([path])
        summary = summarize_module.summarise_records(records, seed=seed)
        destination = summaries_dir / f"{name}.json"
        destination.write_text(
            json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        outputs[name] = summary
    return outputs


# -- report --------------------------------------------------------------


def _us(value: float | None) -> str:
    if value is None:
        return "n/a"
    return f"{value / 1_000:.3f} µs"


def _ms(value: float | None) -> str:
    if value is None:
        return "n/a"
    return f"{value / 1_000_000:.3f} ms"


def _ci(block: dict[str, Any], formatter: Any = None) -> str:
    ci = block.get("ci")
    if not ci:
        return "n/a"
    format_value = formatter or _ms
    return f"[{format_value(ci[0])}, {format_value(ci[1])}]"


def _ratio(value: float | None) -> str:
    if value is None:
        return "n/a"
    return f"{value:.4f}"


def _experiment_table(experiments: dict[str, Any]) -> list[str]:
    lines = [
        "| 实验 | n | P50 | P95 | Mean ± SD | Min | Max | 成功率 | 失败 | Outliers |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for name in sorted(experiments):
        block = experiments[name]
        failed = block["attempted"] - block["succeeded"]
        lines.append(
            f"| {name} | {block['count']} | {_us(block['p50'])} | {_us(block['p95'])} | "
            f"{_us(block['mean'])} ± {_us(block['std'])} | {_us(block['min'])} | "
            f"{_us(block['max'])} | {block['success_rate']:.4f} | {failed} | "
            f"{len(block['outlier_indices'])} |"
        )
    return lines


def _scope_section(summary: dict[str, Any], scope: str) -> list[str]:
    block = summary["pairing"][scope]
    ratio = block["ratio"]
    extra = block["multiagent_extra_ns"]
    lines = [
        f"### {scope}",
        "",
        f"- 分子 / 分母：{block['numerator']} / {block['denominator']}",
        f"- 配对状态：`{block['pairing_used']}`"
        + (f"（{block['reason']}）" if block.get("reason") else ""),
    ]
    if "pair_count" in block:
        lines.append(f"- 配对数：{block['pair_count']}")
    if "attempted_pairs" in block:
        lines.append(
            f"- 尝试配对：{block['attempted_pairs']}，可用配对：{block.get('usable_pairs')}"
        )
    lines += [
        f"- 比值点估计：{_ratio(ratio.get('point'))}",
        f"- 比值 95% CI：{_ci(ratio, _ratio)}",
        f"- 差值点估计：{_ms(extra.get('point'))}",
        f"- 差值 95% CI：{_ci(extra)}",
        f"- bootstrap：`{ratio.get('method')}`，resamples={ratio.get('resamples')}",
        "",
    ]
    return lines


def render_report(
    *,
    summary_path: Path,
    environment: dict[str, Any],
    manifest: dict[str, Any],
    results_dir: Path,
    scope_summaries: dict[str, dict[str, Any]],
    runner_provenance: dict[str, Any] | None = None,
) -> str:
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    experiments = summary["experiments"]
    component = summary["measured_component_sum_ns"]
    raw_files = {
        path.name: sha256_file(path)
        for path in sorted((results_dir / "raw").glob("*.jsonl"))
    }
    runner = manifest.get("runner_source") or environment.get("runner_source") or {}
    if not runner and runner_provenance:
        runner = runner_provenance

    lines: list[str] = []
    lines += [
        "# P6-D-3 正式多 Agent 性能实验报告",
        "",
        "本报告由 `research/p6/benchmarks/run_formal.py --mode report` 从 "
        "`benchmark_summary.json`、`benchmark_environment.json` 与 `run_manifest.json` "
        "渲染生成，所有数值均来自原始记录，无手工填写。",
        "",
        "## 1. 实验目标与环境",
        "",
        "回答三个问题：单 Agent 三证明验证耗时；双 Agent 证明验证与组合验证耗时；"
        "Manifest、Authority、ExecutionBinding 等非证明组件的可测量成本。",
        "",
        "| 项 | 值 |",
        "| --- | --- |",
        f"| Run ID | `{environment['run_id']}` |",
        f"| 开始时间 (UTC) | {environment['started_at']} |",
        f"| CPU | {environment['cpu']} |",
        f"| 逻辑核数 | {environment['cpu_count']} |",
        f"| 内存 | {_fmt_bytes(environment.get('ram_bytes'))} |",
        f"| OS | {environment['os']} |",
        f"| Python | {environment['python_version']} |",
        f"| Rust | {environment['rust_version']} |",
        f"| SQLite | {environment['sqlite_version']} |",
        f"| 电源模式 | {environment['power_mode']} |",
        f"| 后台负载 | {environment['background_load']} |",
        "",
        "## 2. 信任材料与版本标识",
        "",
        "| 项 | 值 |",
        "| --- | --- |",
        f"| Harness commit | `{environment['harness_commit']}` |",
        f"| 执行入口 | `{runner.get('path', 'run_formal.py')}` |",
        f"| 执行入口 SHA-256 | `{runner.get('sha256', 'not recorded')}` |",
        f"| 执行入口来源 | {runner.get('method', 'recorded at run time')} |",
        f"| Fixture digest | `{environment['fixture_sha256']}` |",
        f"| CLI binary SHA-256 | `{environment['release_build']['sha256']}` |",
        f"| CLI binary 路径 | `{environment['release_build']['path']}` |",
        f"| CLI 构建时间 | {environment['release_build']['modified_at']} |",
        "",
        "## 3. 实验矩阵与执行次数",
        "",
        "| 组 | 迭代 | 计入样本 | 状态统计 | 配对 |",
        "| --- | --- | --- | --- | --- |",
    ]
    for name, plan in manifest["plans"].items():
        statuses = ", ".join(f"{k}={v}" for k, v in plan["statuses"].items())
        pairing = plan.get("pairing_used", "independent")
        lines.append(
            f"| {name} | {plan['iterations']} | "
            f"{plan.get('counted', plan.get('counted_per_experiment'))} | "
            f"{statuses} | {pairing} |"
        )
    lines += [
        "",
        f"样本规模：counted={manifest['counted_target']}，warmup={manifest['warmup']}，"
        f"标注为 `{manifest['sample_scale']}`。",
        "",
        "## 4. 原始数据",
        "",
        "| 文件 | SHA-256 |",
        "| --- | --- |",
    ]
    for name, digest in sorted(raw_files.items()):
        lines.append(f"| `raw/{name}` | `{digest}` |")
    lines += [
        "",
        f"结果目录：`{results_dir}`。原始数据、环境记录与 summary 均不进入 Git。",
        "",
        "## 5. 单项统计（计入样本）",
        "",
    ]
    lines += _experiment_table(experiments)
    lines += [
        "",
        "D-01 在两个 Scope 中各独立执行一次；上表中该行为两次基线的合并（n=200），"
        "分基线数值见 §7。两个基线未复用。",
        "",
        "## 6. D01_D02 配对分析",
        "",
        "D-01 与 D-02 在同一 interleaved block 内交替执行，因此使用配对 bootstrap。",
        "",
    ]
    lines += _scope_section(summary, SCOPE_D01_D02)
    lines += ["## 7. D06_D01 配对分析", ""]
    lines += _scope_section(summary, SCOPE_D06_D01)
    lines += [
        "### 两个独立 D-01 基线",
        "",
        "两个 Scope 的 D-01 各自独立执行，不复用。各自 block 内的统计如下。",
        "",
        "| 基线 | n | P50 | P95 | Mean |",
        "| --- | --- | --- | --- | --- |",
    ]
    for scope, data in scope_summaries.items():
        block = data["experiments"].get("D-01")
        if block:
            lines.append(
                f"| {scope} | {block['count']} | {_us(block['p50'])} | "
                f"{_us(block['p95'])} | {_us(block['mean'])} |"
            )
    lines += [
        "",
        "## 8. 组件成本",
        "",
        "```",
        "T_measured_component_sum = P50(D-03) + 2 × P50(D-04) + P50(D-05)",
        "```",
        "",
        "| 项 | 值 |",
        "| --- | --- |",
    ]
    for name, value in component["components_ns"].items():
        lines.append(f"| P50({name}) | {_us(value)} |")
    lines += [
        f"| **合计** | **{_us(component['total_ns'])}** |",
        "",
        "`t_authority_lookup` 是 `t_authority` 的嵌套观测，未重复相加。D-07 是诊断性"
        "实验，不参与组件成本求和。",
        "",
        "## 9. 失败、异常与 Outlier",
        "",
    ]
    failures = {
        name: block for name, block in experiments.items() if block["attempted"] != block["succeeded"]
    }
    if failures:
        lines += ["| 实验 | 尝试 | 成功 | 状态分布 |", "| --- | --- | --- | --- |"]
        for name, block in sorted(failures.items()):
            statuses = ", ".join(f"{k}={v}" for k, v in block["statuses"].items())
            lines.append(
                f"| {name} | {block['attempted']} | {block['succeeded']} | {statuses} |"
            )
    else:
        lines.append("本轮所有计入尝试均成功，无失败样本。")
    lines += ["", "Outlier 仅标记、不剔除。排除 Outlier 的敏感性分析：", ""]
    lines += [
        "| 实验 | 剔除数 | 剩余 P50 | 剩余 Mean |",
        "| --- | --- | --- | --- |",
    ]
    for name in sorted(experiments):
        block = experiments[name]["sensitivity_excluding_outliers"]
        lines.append(
            f"| {name} | {block['removed']} | {_us(block['p50'])} | {_us(block['mean'])} |"
        )
    lines += [
        "",
        "## 10. 实验限制与可支持的结论",
        "",
        "本阶段支持的结论仅限于：在上述环境、上述 fixture 与 CLI 下，D-01 … D-07 "
        "各自的可测耗时，以及两个 Scope 的配对比值与组件成本合计。",
        "",
        "以下结论**不在**本阶段证据范围内：单个 Groth16 证明的独立验证时间；纯证明耗时"
        "或纯进程启动耗时；完整 Runtime 端到端延迟；Dispatch 成本；并发吞吐量；"
        "多于两个 Child 的扩展性；跨机器普遍性能；Halo2 与 Groth16 的性能优劣。",
        "",
        "统计口径：仅计入 counted attempts，`first_call` 与 warm-up 全部排除；成功率的分母"
        "包含失败的计入尝试；配对被判定为不完整时整个 Scope 回退到独立 bootstrap。",
        "",
    ]
    return "\n".join(lines)


def _fmt_bytes(value: int | None) -> str:
    if not value:
        return "unknown"
    return f"{value / (1024 ** 3):.2f} GiB"


def build_report(args: argparse.Namespace) -> int:
    results_dir = Path(args.results).resolve()
    summaries_dir = results_dir / "summaries"
    summary_path = summaries_dir / "benchmark_summary.json"
    if not summary_path.is_file():
        raise FormalRunError(f"missing summary: {summary_path}")
    environment = json.loads(
        (results_dir / "environment" / "benchmark_environment.json").read_text(
            encoding="utf-8"
        )
    )
    manifest = json.loads(
        (results_dir / "manifest" / "run_manifest.json").read_text(encoding="utf-8")
    )
    scope_summaries = {}
    for scope in SCOPE_FILES:
        path = summaries_dir / f"block_{scope}.json"
        if path.is_file():
            scope_summaries[scope] = json.loads(path.read_text(encoding="utf-8"))
    provenance_path = results_dir / "manifest" / "runner_provenance.json"
    runner_provenance = (
        json.loads(provenance_path.read_text(encoding="utf-8"))
        if provenance_path.is_file()
        else None
    )
    text = render_report(
        summary_path=summary_path,
        environment=environment,
        manifest=manifest,
        results_dir=results_dir,
        scope_summaries=scope_summaries,
        runner_provenance=runner_provenance,
    )
    destination = Path(args.report).resolve()
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(text, encoding="utf-8")
    print(f"report: {destination}")
    return 0


# -- CLI -----------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="P6-D-3 formal experiment runner")
    parser.add_argument("--mode", choices=("run", "report"), default="run")
    parser.add_argument("--fixture", help="fixture root directory")
    parser.add_argument("--fixture-sha256", help="expected fixture digest")
    parser.add_argument("--provision", help="provisioning directory")
    parser.add_argument("--cli-executable", help="release proof-verify CLI binary")
    parser.add_argument("--raw-dir", help="raw output directory (outside the repository)")
    parser.add_argument("--run-id", help="unique id for this run")
    parser.add_argument("--counted", type=int, default=DEFAULT_COUNTED)
    parser.add_argument("--warmup", type=int, default=DEFAULT_WARMUP)
    parser.add_argument(
        "--background-load",
        default="not recorded",
        help="free-text note about other load on the machine",
    )
    parser.add_argument("--force", action="store_true", help="replace raw files in place")
    parser.add_argument("--results", help="results directory (report mode)")
    parser.add_argument("--report", help="report destination (report mode)")
    parser.add_argument("--seed", type=int, default=0)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.mode == "report":
        if not args.results or not args.report:
            parser.error("--results and --report are required in report mode")
        return build_report(args)

    for required in ("fixture", "provision", "cli_executable", "raw_dir", "run_id"):
        if not getattr(args, required):
            parser.error(f"--{required.replace('_', '-')} is required")
    status = run_formal(args)
    results_dir = Path(args.raw_dir).resolve().parent
    build_summaries(results_dir, seed=args.seed)
    print(f"summaries: {results_dir / 'summaries'}")
    return status


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())

