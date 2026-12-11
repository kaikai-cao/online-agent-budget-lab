"""Shared filesystem / provenance helpers for the P5 harness."""

from __future__ import annotations

import csv
import hashlib
import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
RESULTS_ROOT = REPO_ROOT / "results" / "p5"
BENCH_ROOT = REPO_ROOT / "experiments" / "p5_benchmark"


def git_sha(cwd: Path | None = None) -> str:
    result = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=str(cwd or REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    return result.stdout.strip() or "unknown"


def git_branch(cwd: Path | None = None) -> str:
    result = subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=str(cwd or REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    return result.stdout.strip() or "unknown"


def new_run_id() -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{stamp}-{git_sha()[:7]}"


def run_logged(
    command: list[str],
    log_path: Path,
    *,
    cwd: Path | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess:
    result = subprocess.run(
        command,
        cwd=str(cwd or REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    with log_path.open("a", encoding="utf-8", newline="\n") as log:
        log.write(f"$ {' '.join(command)}\n")
        log.write(result.stdout)
        if result.stderr:
            log.write("[stderr]\n" + result.stderr)
        log.write(f"[exit] {result.returncode}\n")
    if check and result.returncode != 0:
        raise RuntimeError(
            f"command failed ({result.returncode}): {' '.join(command)}\n{result.stderr[-2000:]}"
        )
    return result


def parse_metric_lines(text: str) -> list[dict]:
    rows = []
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("{"):
            rows.append(json.loads(line))
    return rows


def write_rows(path: Path, rows: list[dict]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=["metric", "sample", "value_us", "operation_id"],
            lineterminator="\n",
        )
        writer.writeheader()
        for row in rows:
            writer.writerow(
                {
                    "metric": row["metric"],
                    "sample": row["sample"],
                    "value_us": f"{float(row['value_us']):.3f}",
                    "operation_id": row.get("operation_id", ""),
                }
            )


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def harness_source_hashes() -> dict[str, str]:
    """Bind a run to the exact harness sources that produced it."""
    files: list[Path] = []
    files.extend(sorted((BENCH_ROOT / "harness").glob("*.py")))
    files.extend(sorted((BENCH_ROOT / "rust" / "src").rglob("*.rs")))
    files.append(BENCH_ROOT / "rust" / "Cargo.toml")
    files.append(BENCH_ROOT / "rust" / "Cargo.lock")
    return {
        path.relative_to(BENCH_ROOT).as_posix(): sha256_file(path)
        for path in files
        if path.is_file()
    }


def write_sha256sums(run_dir: Path) -> None:
    lines = []
    for path in sorted(run_dir.rglob("*")):
        if not path.is_file() or path.name == "SHA256SUMS.txt":
            continue
        lines.append(f"{sha256_file(path)}  {path.relative_to(run_dir).as_posix()}")
    (run_dir / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def write_manifest(run_dir: Path, manifest: dict) -> None:
    payload = {
        "git_sha": git_sha(),
        "branch": git_branch(),
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        **manifest,
    }
    files = {}
    for path in sorted(run_dir.rglob("*")):
        if path.is_file() and path.name != "run_manifest.json":
            files[path.relative_to(run_dir).as_posix()] = sha256_file(path)
    payload["result_files_sha256"] = files
    (run_dir / "run_manifest.json").write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n"
    )
