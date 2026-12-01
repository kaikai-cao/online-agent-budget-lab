#!/usr/bin/env python3
"""P2.4.5-B orchestrator: isolated release build, warmup, formal drivers, setup and build probe."""

from __future__ import annotations

import ctypes
import json
import os
import platform
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
EXP = HERE.parent
RESULTS = EXP / "results"
LOG_PATH = RESULTS / "run_log.txt"
MANIFEST_PATH = RESULTS / "run_manifest.json"

REPO = Path(
    subprocess.check_output(
        ["git", "-C", str(EXP), "rev-parse", "--show-toplevel"], text=True
    ).strip()
)
ROOT = REPO.parent

SOURCE_COMMITS = {
    "groth16": "cf4e271534ad334643079fcfaf6983772e87e2ad",
    "plonk": "69fc1943555264b27e4e36ce04d4e99243cf4893",
    "halo2": "7c3945c9ef1105eb6aa610a4f77701151d7ad371",
    "groth16_setup": "66cede059bd0e9569afb6e1133c256afc321a2a8",
}
SOURCE_PATHS = {
    "groth16": ROOT / "online-agent-budget-lab-p2-4-5-b-src-groth16",
    "plonk": ROOT / "online-agent-budget-lab-p2-4-5-b-src-plonk",
    "halo2": ROOT / "online-agent-budget-lab-p2-4-5-b-src-halo2",
    "groth16_setup": ROOT / "online-agent-budget-lab-p2-4-5-b-src-groth16-setup",
}
CRATE_PATHS = {
    "groth16": SOURCE_PATHS["groth16"] / "experiments" / "agent_iam_zkp_ac1_perf",
    "plonk": SOURCE_PATHS["plonk"] / "experiments" / "plonk_o2_relation",
    "halo2": SOURCE_PATHS["halo2"] / "experiments" / "halo2_o2_relation",
    "groth16_setup": SOURCE_PATHS["groth16_setup"] / "experiments" / "agent_iam_zkp_ac1_b1_1",
    "build_probe": EXP / "build_probe",
}
BIN_NAMES = {
    "groth16": "perf_benchmark",
    "plonk": "plonk_o2_measure",
    "halo2": "halo2_o2_measure",
    "groth16_setup": "setup_benchmark",
    "build_probe": "p2-4-5-b-build-probe",
}
TARGET_ROOT = ROOT / "online-agent-budget-lab-p2-4-5-b-target"
WARMUP_ROOT = ROOT / "online-agent-budget-lab-p2-4-5-b-warmup"
ARTIFACT_ROOT = ROOT / "online-agent-budget-lab-p2-4-5-b-artifacts"
COOLDOWN_SECONDS = 10

EVENTS: list[dict] = []


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )


def append_log(line: str) -> None:
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    with LOG_PATH.open("a", encoding="utf-8") as handle:
        handle.write(line + "\n")


def ensure_parent(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)


def tool_version(command: list[str]) -> str:
    try:
        return subprocess.check_output(command, text=True, stderr=subprocess.STDOUT).strip()
    except Exception:
        return "NOT_MEASURED"


def cpu_model() -> str:
    try:
        output = subprocess.check_output(
            ["wmic", "cpu", "get", "Name"], text=True, stderr=subprocess.DEVNULL
        )
        lines = [line.strip() for line in output.splitlines() if line.strip()]
        if len(lines) > 1:
            return lines[1]
    except Exception:
        pass
    return os.environ.get("PROCESSOR_IDENTIFIER", "NOT_MEASURED")


def total_memory_bytes() -> object:
    if os.name != "nt":
        return "NOT_MEASURED"

    class MemoryStatusEx(ctypes.Structure):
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

    status = MemoryStatusEx()
    status.dwLength = ctypes.sizeof(MemoryStatusEx)
    if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
        return "NOT_MEASURED"
    return int(status.ullTotalPhys)


def source_heads() -> dict[str, str]:
    heads = {}
    for key, path in SOURCE_PATHS.items():
        heads[key] = subprocess.check_output(
            ["git", "-C", str(path), "rev-parse", "HEAD"], text=True
        ).strip()
    return heads


def capture_environment() -> None:
    cargo_config = Path.home() / ".cargo" / "config.toml"
    env_keys = [
        "RUSTFLAGS",
        "CARGO_BUILD_RUSTFLAGS",
        "CARGO_TARGET_DIR",
        "RUSTC_BOOTSTRAP",
    ]
    document = {
        "schema": "P2_4_5_B_ENVIRONMENT_V1",
        "captured_at": utc_now(),
        "repository": str(REPO),
        "rustc": tool_version(["rustc", "--version"]),
        "cargo": tool_version(["cargo", "--version"]),
        "git": tool_version(["git", "--version"]),
        "platform": {
            "system": platform.system(),
            "release": platform.release(),
            "version": platform.version(),
            "machine": platform.machine(),
            "processor": cpu_model(),
            "processor_identifier": os.environ.get("PROCESSOR_IDENTIFIER", "NOT_MEASURED"),
            "logical_processors": os.cpu_count(),
            "total_memory_bytes": total_memory_bytes(),
        },
        "relevant_environment": {key: os.environ.get(key) for key in env_keys},
        "cargo_config_path": str(cargo_config),
        "cargo_config_content": (
            cargo_config.read_text(encoding="utf-8", errors="replace")
            if cargo_config.exists()
            else "NOT_PRESENT"
        ),
        "source_worktrees": {
            key: {
                "path": str(path),
                "expected_commit": SOURCE_COMMITS[key],
                "actual_head": source_heads()[key],
            }
            for key, path in SOURCE_PATHS.items()
        },
        "cargo_target_dirs": {key: str(TARGET_ROOT / key) for key in BIN_NAMES},
        "external_artifact_dirs": {
            "warmup": str(WARMUP_ROOT),
            "formal_groth16_keys": str(ARTIFACT_ROOT / "groth16_formal"),
        },
        "profile": "release",
        "offline": True,
    }
    write_json(RESULTS / "environment.json", document)


def run_process(
    event_id: str,
    phase: str,
    system: str,
    invocation: str,
    cwd: Path,
    command: list[object],
    env_extra: dict[str, object] | None = None,
) -> dict:
    process_order = sum(1 for event in EVENTS if event.get("type") == "process") + 1
    env = os.environ.copy()
    for key, value in (env_extra or {}).items():
        env[str(key)] = str(value)

    stdout_path = RESULTS / "logs" / f"{event_id}.stdout.log"
    stderr_path = RESULTS / "logs" / f"{event_id}.stderr.log"
    stdout_path.parent.mkdir(parents=True, exist_ok=True)

    event = {
        "type": "process",
        "event_id": event_id,
        "phase": phase,
        "system": system,
        "invocation": invocation,
        "process_order": process_order,
        "command": [str(item) for item in command],
        "cwd": str(cwd),
        "env_extra": {str(k): str(v) for k, v in (env_extra or {}).items()},
        "stdout_log": str(stdout_path),
        "stderr_log": str(stderr_path),
        "started_at": utc_now(),
    }
    started = time.perf_counter()
    with stdout_path.open("w", encoding="utf-8") as out, stderr_path.open(
        "w", encoding="utf-8"
    ) as err:
        completed = subprocess.run(
            [str(item) for item in command], cwd=str(cwd), env=env, stdout=out, stderr=err
        )
    event["finished_at"] = utc_now()
    event["wall_seconds"] = round(time.perf_counter() - started, 6)
    event["exit_code"] = completed.returncode
    EVENTS.append(event)
    append_log(json.dumps(event, ensure_ascii=False))

    if completed.returncode != 0:
        tail = ""
        try:
            tail = "\n".join(stderr_path.read_text(encoding="utf-8").splitlines()[-20:])
        except Exception:
            pass
        raise RuntimeError(f"{event_id} failed with exit={completed.returncode}: {tail}")
    return event


def cooldown(after_event_id: str) -> None:
    started = time.perf_counter()
    started_at = utc_now()
    time.sleep(COOLDOWN_SECONDS)
    event = {
        "type": "cooldown",
        "event_id": f"cooldown_after_{after_event_id}",
        "after": after_event_id,
        "configured_seconds": COOLDOWN_SECONDS,
        "actual_seconds": round(time.perf_counter() - started, 6),
        "started_at": started_at,
        "finished_at": utc_now(),
    }
    EVENTS.append(event)
    append_log(json.dumps(event, ensure_ascii=False))


def resolve_binary(target_dir: Path, name: str) -> Path:
    direct = target_dir / "release" / name
    if direct.exists():
        return direct
    windows = direct.with_name(name + ".exe")
    if windows.exists():
        return windows
    raise FileNotFoundError(f"binary not found for {name} under {target_dir}")


def build_all() -> dict[str, str]:
    binaries = {}
    build_specs = [
        ("groth16", CRATE_PATHS["groth16"], BIN_NAMES["groth16"], ["--bin", BIN_NAMES["groth16"]]),
        ("plonk", CRATE_PATHS["plonk"], BIN_NAMES["plonk"], ["--bin", BIN_NAMES["plonk"]]),
        ("halo2", CRATE_PATHS["halo2"], BIN_NAMES["halo2"], ["--bin", BIN_NAMES["halo2"]]),
        (
            "groth16_setup",
            CRATE_PATHS["groth16_setup"],
            BIN_NAMES["groth16_setup"],
            ["--bin", BIN_NAMES["groth16_setup"]],
        ),
        ("build_probe", CRATE_PATHS["build_probe"], BIN_NAMES["build_probe"], []),
    ]
    for key, cwd, binary, extra in build_specs:
        target_dir = TARGET_ROOT / key
        run_process(
            f"build_{key}",
            "build",
            key,
            "release_offline_build",
            cwd,
            ["cargo", "build", "--release", "--offline", *extra],
            {"CARGO_TARGET_DIR": str(target_dir)},
        )
        binaries[key] = str(resolve_binary(target_dir, binary))
    return binaries


def copy_groth16_formal_outputs() -> list[str]:
    source = ARTIFACT_ROOT / "groth16_formal"
    destination = RESULTS / "groth16"
    destination.mkdir(parents=True, exist_ok=True)
    copied = []
    names = ["benchmark.csv", "benchmark_summary.csv", "cross_key.csv", "constraint_profile.csv"]
    for name in names:
        path = source / name
        if path.exists():
            shutil.copy2(path, destination / name)
            copied.append(name)
    for path in sorted(source.glob("*-params.json")):
        shutil.copy2(path, destination / path.name)
        copied.append(path.name)
    return copied


def run_benchmarks(binaries: dict[str, str]) -> dict:
    formal_artifacts = ARTIFACT_ROOT / "groth16_formal"
    formal_artifacts.mkdir(parents=True, exist_ok=True)
    (WARMUP_ROOT / "groth16").mkdir(parents=True, exist_ok=True)

    run_process(
        "groth16_warmup",
        "warmup",
        "Groth16 O2",
        "warmup",
        CRATE_PATHS["groth16"],
        [binaries["groth16"]],
        {"AC1_PERF_RESULTS_DIR": str(WARMUP_ROOT / "groth16")},
    )
    cooldown("groth16_warmup")

    run_process(
        "groth16_formal",
        "formal",
        "Groth16 O2",
        "formal_driver_invocation",
        CRATE_PATHS["groth16"],
        [binaries["groth16"]],
        {"AC1_PERF_RESULTS_DIR": str(formal_artifacts)},
    )
    cooldown("groth16_formal")

    ensure_parent(RESULTS / "warmup" / "plonk" / "raw.json")
    run_process(
        "plonk_warmup",
        "warmup",
        "PLONK O2",
        "warmup",
        CRATE_PATHS["plonk"],
        [binaries["plonk"], str(RESULTS / "warmup" / "plonk" / "raw.json")],
    )
    cooldown("plonk_warmup")

    ensure_parent(RESULTS / "plonk" / "raw.json")
    run_process(
        "plonk_formal",
        "formal",
        "PLONK O2",
        "formal_driver_invocation",
        CRATE_PATHS["plonk"],
        [binaries["plonk"], str(RESULTS / "plonk" / "raw.json")],
    )
    cooldown("plonk_formal")

    ensure_parent(RESULTS / "warmup" / "halo2" / "raw.json")
    run_process(
        "halo2_warmup",
        "warmup",
        "Halo2-derived O2",
        "warmup",
        CRATE_PATHS["halo2"],
        [binaries["halo2"], str(RESULTS / "warmup" / "halo2" / "raw.json")],
    )
    cooldown("halo2_warmup")

    ensure_parent(RESULTS / "halo2" / "raw.json")
    run_process(
        "halo2_formal",
        "formal",
        "Halo2-derived O2",
        "formal_driver_invocation",
        CRATE_PATHS["halo2"],
        [binaries["halo2"], str(RESULTS / "halo2" / "raw.json")],
    )
    cooldown("halo2_formal")

    run_process(
        "groth16_setup",
        "setup",
        "Groth16 O2",
        "independent_setup_driver_invocation",
        CRATE_PATHS["groth16_setup"],
        [binaries["groth16_setup"]],
        {"B1_1_RESULTS_DIR": str(RESULTS / "groth16")},
    )
    cooldown("groth16_setup")

    ensure_parent(RESULTS / "warmup" / "build_probe" / "warmup.json")
    run_process(
        "groth16_build_probe_warmup",
        "build_probe_warmup",
        "Groth16 O2",
        "warmup",
        CRATE_PATHS["build_probe"],
        [
            binaries["build_probe"],
            "warmup",
            str(RESULTS / "warmup" / "build_probe" / "warmup.json"),
        ],
    )
    cooldown("groth16_build_probe_warmup")

    for sample_id in [f"s{i}" for i in range(1, 6)]:
        ensure_parent(RESULTS / "build_probe" / f"{sample_id}.json")
        run_process(
            f"groth16_build_probe_{sample_id}",
            "build_probe_formal",
            "Groth16 O2",
            sample_id,
            CRATE_PATHS["build_probe"],
            [
                binaries["build_probe"],
                sample_id,
                str(RESULTS / "build_probe" / f"{sample_id}.json"),
            ],
        )
        if sample_id != "s5":
            cooldown(f"groth16_build_probe_{sample_id}")

    copied = copy_groth16_formal_outputs()
    formal_order = [
        event["system"]
        for event in EVENTS
        if event.get("type") == "process" and event["phase"] == "formal"
    ]
    return {
        "schema": "P2_4_5_B_RUN_MANIFEST_V1",
        "generated_at": utc_now(),
        "cooldown_seconds": COOLDOWN_SECONDS,
        "formal_driver_order": formal_order,
        "formal_driver_invocations": len(formal_order),
        "expected_formal_driver_order": ["Groth16 O2", "PLONK O2", "Halo2-derived O2"],
        "warmup_policy": "one untimed warmup per system; excluded from formal statistics",
        "groth16_b11_variant_order": ["old", "ac1_original", "o1", "o2"],
        "setup_layer_note": "Groth16 Setup uses the B.1.1 driver; PLONK and Halo2 setup samples are extracted from their formal drivers.",
        "build_probe_note": "circuit_build_probe is a new metric; it does not overwrite circuit_build.",
        "external_groth16_formal_artifacts": str(formal_artifacts),
        "external_warmup_root": str(WARMUP_ROOT),
        "copied_groth16_formal_files": copied,
        "binaries": binaries,
        "events": EVENTS,
    }


def main() -> None:
    RESULTS.mkdir(parents=True, exist_ok=True)
    LOG_PATH.write_text("", encoding="utf-8")
    capture_environment()
    binaries = build_all()
    manifest = run_benchmarks(binaries)
    write_json(MANIFEST_PATH, manifest)
    print(
        "P2_4_5_B_ORCHESTRATION=PASS "
        f"formal_drivers={manifest['formal_driver_invocations']} "
        f"process_events={sum(1 for e in EVENTS if e.get('type') == 'process')} "
        f"cooldowns={sum(1 for e in EVENTS if e.get('type') == 'cooldown')}"
    )


if __name__ == "__main__":
    main()
