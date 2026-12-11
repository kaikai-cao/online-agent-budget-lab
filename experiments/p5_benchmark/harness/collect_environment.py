"""Collect the environment record required by the frozen P5-A protocol."""

from __future__ import annotations

import platform
import re
import sqlite3
import subprocess
import sys
from pathlib import Path


def _powershell(script: str) -> str:
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-Command", script],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        return result.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def _command(args: list[str]) -> str:
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=30, check=False)
        return (result.stdout or result.stderr).strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def arkworks_versions(repo_root: Path) -> str:
    lock = repo_root / "experiments" / "p2_5_2_private_invocation_proof" / "Cargo.lock"
    if not lock.is_file():
        lock = repo_root / "Cargo.lock"
    if not lock.is_file():
        return "unknown"
    text = lock.read_text(encoding="utf-8", errors="replace")
    versions = {}
    for name in ("ark-groth16", "ark-bls12-381", "ark-ff", "ark-serialize"):
        match = re.search(rf'name = "{name}"\nversion = "([^"]+)"', text)
        if match:
            versions[name] = match.group(1)
    return ", ".join(f"{name}={version}" for name, version in sorted(versions.items()))


def collect(repo_root: Path) -> dict:
    cpu = _powershell(
        "(Get-CimInstance Win32_Processor | "
        "Select-Object -First 1 Name,NumberOfCores,NumberOfLogicalProcessors | "
        "ConvertTo-Json -Compress)"
    )
    ram = _powershell(
        "[math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory/1GB,1)"
    )
    power = _powershell("(powercfg /getactivescheme) -replace '.*\\((.*)\\).*','$1'")
    return {
        "cpu": cpu or platform.processor() or "unknown",
        "physical_cores": _powershell(
            "(Get-CimInstance Win32_Processor | Select-Object -First 1 -ExpandProperty NumberOfCores)"
        ),
        "logical_cores": str(__import__("os").cpu_count() or ""),
        "ram_gb": ram or "unknown",
        "os": platform.platform(),
        "rustc": _command(["rustc", "-V"]),
        "cargo_profile": "release (opt-level default, no lto override)",
        "python": sys.version.split()[0],
        "arkworks": arkworks_versions(repo_root),
        "sqlite": sqlite3.sqlite_version,
        "power_plan": power or "unknown",
        "background_load": "shared desktop; not isolated",
        "cold_or_warm": "warm (rust binaries and artifacts pre-built before measurement)",
        "notes": "Single machine run; see run_manifest.json for protocol deviations.",
    }


def write_yaml(path: Path, env: dict) -> None:
    lines = []
    for key, value in env.items():
        text = str(value).replace("\n", " ").strip()
        lines.append(f'{key}: "{text}"')
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
