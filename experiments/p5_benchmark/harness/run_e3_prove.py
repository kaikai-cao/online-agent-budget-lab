"""E3-Prove: independent proof-generation cost, one shared setup per k."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

HARNESS = Path(__file__).resolve().parents[1]
REPO = HARNESS.parents[1]
sys.path.insert(0, str(REPO / "src"))
sys.path.insert(0, str(REPO / "tests"))
sys.path.insert(0, str(HARNESS))

import collect_environment
import statistics
from common import (
    BENCH_ROOT,
    REPO_ROOT,
    RESULTS_ROOT,
    harness_source_hashes,
    new_run_id,
    parse_metric_lines,
    run_logged,
    sha256_file,
    write_manifest,
    write_rows,
    write_sha256sums,
)


def release_binary(name: str) -> Path:
    base = BENCH_ROOT / "rust" / "target" / "release"
    for candidate in (base / f"{name}.exe", base / name):
        if candidate.is_file():
            return candidate
    raise FileNotFoundError(f"missing release binary: {name}")


def slope_per_sample(values: list[float]) -> float:
    n = len(values)
    if n < 2:
        return 0.0
    mean_x = (n - 1) / 2
    mean_y = sum(values) / n
    numerator = sum((index - mean_x) * (value - mean_y) for index, value in enumerate(values))
    denominator = sum((index - mean_x) ** 2 for index in range(n))
    return numerator / denominator


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--k", type=int, default=1)
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--samples", type=int, default=100)
    parser.add_argument("--warmup", type=int, default=3)
    parser.add_argument(
        "--bundle-dir",
        default=None,
        help="Reuse an existing setup/proving key instead of creating a new one.",
    )
    parser.add_argument(
        "--keep-proving-key",
        action="store_true",
        help="Keep proving_key.bin so later k blocks can share the same setup.",
    )
    args = parser.parse_args()

    shared = (
        Path(args.bundle_dir).resolve()
        if args.bundle_dir
        else RESULTS_ROOT / f"{new_run_id()}-e3p-bundle"
    )
    bundle_path = shared / "bundle_manifest.json"
    if bundle_path.is_file():
        bundle_manifest = json.loads(bundle_path.read_text(encoding="utf-8"))
        setup_us = float(bundle_manifest["setup_us"])
        pk_sha256 = bundle_manifest["proving_key_sha256"]
        vk_sha256 = bundle_manifest["verification_key_sha256"]
        bundle_manifest["reused"] = True
        bundle_manifest["setup_reused_for_k"] = sorted(
            set(bundle_manifest.get("setup_reused_for_k", [])) | {args.k}
        )
    else:
        shared.mkdir(parents=True, exist_ok=False)
        setup_history = shared / "command_history.txt"
        run_logged(
            ["cargo", "build", "--release", "--manifest-path", "experiments/p5_benchmark/rust/Cargo.toml"],
            setup_history,
        )
        e1_bin = release_binary("e1_crypto")
        setup = run_logged([str(e1_bin), "setup", str(shared / "artifacts"), "1", "0"], setup_history)
        setup_us = float(parse_metric_lines(setup.stdout)[0]["us"])
        pk_sha256 = sha256_file(shared / "artifacts" / "proving_key.bin")
        vk_sha256 = sha256_file(shared / "artifacts" / "verification_key.bin")
        bundle_manifest = {
            "experiment": "E3_PROVE_BUNDLE",
            "created_at_utc": datetime.now(timezone.utc).isoformat(),
            "setup_us": setup_us,
            "verification_key_sha256": vk_sha256,
            "proving_key_sha256": pk_sha256,
            "setup_reused_for_k": [args.k],
            "reused": False,
            "deviations": [
                "One setup and one proving key are shared by every E3-Prove run of every k block.",
                "proving_key.bin is deleted after the last k block; its SHA256 is recorded here and in each run manifest.",
                "The test setup is a CSPRNG one-shot setup, not a production trusted setup.",
            ],
        }
    (shared / "bundle_manifest.json").write_text(
        json.dumps(bundle_manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n"
    )
    e1_bin = release_binary("e1_crypto")

    run_dirs: list[Path] = []
    for run_index in range(1, args.runs + 1):
        run_id = f"{new_run_id()}-e3p-k{args.k}-run{run_index}"
        run_dir = RESULTS_ROOT / run_id
        run_dir.mkdir(parents=True, exist_ok=False)
        logs = run_dir / "logs"
        logs.mkdir()
        history = run_dir / "command_history.txt"
        prove = run_logged(
            [
                str(e1_bin),
                "prove",
                str(shared / "artifacts"),
                str(args.samples),
                str(args.warmup),
            ],
            history,
        )
        rows = []
        for index, item in enumerate(parse_metric_lines(prove.stdout)):
            rows.append({"metric": "T_prove", "sample": index, "value_us": item["us"]})
        write_rows(run_dir / "raw_e3_prove.csv", rows)
        values = [float(row["value_us"]) for row in rows]
        cumulative = []
        running = 0.0
        for value in values:
            running += value
            cumulative.append(running)
        summary = {
            "run_id": run_id,
            "k": args.k,
            "run_index": run_index,
            "samples": {"T_prove": len(values)},
            "metrics": {"T_prove": statistics.summarize(values)},
            "cumulative": {
                "prove_us_total": round(running, 3),
                "prove_slope_us_per_sample": round(slope_per_sample(cumulative), 3),
            },
            "setup": {"shared_setup_us": setup_us, "proving_key_sha256": pk_sha256},
        }
        (run_dir / "summary.json").write_text(
            json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n"
        )
        env = collect_environment.collect(REPO_ROOT)
        collect_environment.write_yaml(run_dir / "env.yaml", env)
        write_manifest(
            run_dir,
            {
                "experiment": "E3_PROVE",
                "protocol": "reports/P5_A_PERFORMANCE_PROTOCOL.md",
                "k": args.k,
                "run_index": run_index,
                "measured": {"T_prove": args.samples, "warmup": args.warmup},
                "harness_source_sha256": harness_source_hashes(),
                "proving_key_sha256": pk_sha256,
                "verification_key_sha256": vk_sha256,
                "shared_setup_us": setup_us,
                "shared_bundle": shared.name,
                "setup_reused": bool(args.bundle_dir),
                "deviations": [
                    "One setup and one proving key are shared by every E3-Prove run of every k block.",
                    "Witness construction is excluded from T_prove.",
                    "Proof generation is independent of Runtime, SQLite and WAL; no storage conclusions may be drawn from this series.",
                    "The test setup is a CSPRNG one-shot setup, not a production trusted setup.",
                ],
            },
        )
        write_sha256sums(run_dir)
        run_dirs.append(run_dir)
        print(run_dir)

    if not args.keep_proving_key:
        (shared / "artifacts" / "proving_key.bin").unlink()
    bundle_files = [
        path
        for path in sorted(shared.rglob("*"))
        if path.is_file() and path.name not in ("proving_key.bin", "SHA256SUMS.txt")
    ]
    (shared / "SHA256SUMS.txt").write_text(
        "\n".join(f"{sha256_file(path)}  {path.relative_to(shared).as_posix()}" for path in bundle_files) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
