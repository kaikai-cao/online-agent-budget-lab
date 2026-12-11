"""E1 cryptography baseline measurement (P5-A frozen protocol)."""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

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

from online_budget.p252_verifier import RustGroth16Verifier


def release_binary(name: str) -> Path:
    base = BENCH_ROOT / "rust" / "target" / "release"
    for candidate in (base / f"{name}.exe", base / name):
        if candidate.is_file():
            return candidate
    raise FileNotFoundError(f"missing release binary: {name}")


def adapter_cli() -> Path:
    base = REPO_ROOT / "experiments" / "p3_a_runtime_proof_admission" / "target" / "release"
    for candidate in (base / "p3-a-runtime-proof-admission.exe", base / "p3-a-runtime-proof-admission"):
        if candidate.is_file():
            return candidate
    raise FileNotFoundError("missing p3-a-runtime-proof-admission release binary")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--samples", type=int, default=30)
    parser.add_argument("--setups", type=int, default=10)
    parser.add_argument("--warmup", type=int, default=3)
    parser.add_argument("--run-id", default=None)
    parser.add_argument(
        "--setup-only",
        action="store_true",
        help="Standalone Setup retest with crypto warm-up; does not reuse R1 samples.",
    )
    args = parser.parse_args()

    run_id = args.run_id or new_run_id()
    run_dir = RESULTS_ROOT / run_id
    artifacts = run_dir / "artifacts" / "e1"
    logs = run_dir / "logs"
    run_dir.mkdir(parents=True, exist_ok=False)
    logs.mkdir(parents=True)
    history = run_dir / "command_history.txt"

    run_logged(
        ["cargo", "build", "--release", "--manifest-path", "experiments/p5_benchmark/rust/Cargo.toml"],
        history,
    )
    run_logged(
        [
            "cargo",
            "build",
            "--release",
            "--manifest-path",
            "experiments/p3_a_runtime_proof_admission/Cargo.toml",
            "--bin",
            "p3-a-runtime-proof-admission",
        ],
        history,
    )

    e1_bin = release_binary("e1_crypto")
    rows: list[dict] = []
    source_hashes = harness_source_hashes()

    setup = run_logged(
        [str(e1_bin), "setup", str(artifacts), str(args.setups), str(args.warmup)], history
    )
    for index, item in enumerate(parse_metric_lines(setup.stdout)):
        rows.append({"metric": "T_setup", "sample": index, "value_us": item["us"]})

    if args.setup_only:
        write_rows(run_dir / "raw_e1.csv", rows)
        values = [float(row["value_us"]) for row in rows]
        summary = {
            "run_id": run_id,
            "warmup": args.warmup,
            "samples": {"T_setup": len(values)},
            "metrics": {"T_setup": statistics.summarize(values)},
        }
        (run_dir / "summary.json").write_text(
            json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        env = collect_environment.collect(REPO_ROOT)
        collect_environment.write_yaml(run_dir / "env.yaml", env)
        write_manifest(
            run_dir,
            {
                "experiment": "E1_SETUP_RETEST",
                "protocol": "reports/P5_A_PERFORMANCE_PROTOCOL.md",
                "measured": {"T_setup": args.setups},
                "setup_warmup": args.warmup,
                "harness_source_sha256": source_hashes,
                "verification_key_sha256": sha256_file(artifacts / "verification_key.bin"),
                "deviations": [
                    "Standalone Setup retest: 3 crypto warm-up setups are executed but not timed; only the 10 timed samples are recorded.",
                    "This run is separate from the R1 E1 run; R1 Setup samples used warm-up=0 and are non-steady.",
                    "The test setup is a CSPRNG one-shot setup, not a production trusted setup.",
                ],
            },
        )
        write_sha256sums(run_dir)
        print(str(run_dir))
        return 0

    prove = run_logged(
        [str(e1_bin), "prove", str(artifacts), str(args.samples), str(args.warmup)], history
    )
    for index, item in enumerate(parse_metric_lines(prove.stdout)):
        rows.append({"metric": "T_prove", "sample": index, "value_us": item["us"]})

    # The proving key is a throw-away test artifact and is not kept in results.
    pk_path = artifacts / "proving_key.bin"
    pk_sha256 = sha256_file(pk_path)
    pk_path.unlink()

    core = run_logged(
        [str(e1_bin), "verify-core", str(artifacts), str(args.samples), str(args.warmup)],
        history,
    )
    for index, item in enumerate(parse_metric_lines(core.stdout)):
        rows.append({"metric": "T_verify_core", "sample": index, "value_us": item["us"]})

    public_inputs = tuple(
        int(value)
        for value in json.loads(
            (artifacts / "public_inputs.json").read_text(encoding="utf-8")
        )["public_inputs"]
    )
    proof = (artifacts / "proof.bin").read_bytes()
    vk_path = artifacts / "verification_key.bin"
    verifier = RustGroth16Verifier(str(adapter_cli()), str(vk_path))
    for _ in range(args.warmup):
        if not verifier.verify(public_inputs, proof):
            raise RuntimeError("warm-up CLI verification failed")
    for index in range(args.samples):
        start = time.perf_counter_ns()
        verified = verifier.verify(public_inputs, proof)
        elapsed = (time.perf_counter_ns() - start) / 1_000.0
        if not verified:
            raise RuntimeError(f"CLI verification failed at sample {index}")
        rows.append({"metric": "T_verify_cli", "sample": index, "value_us": elapsed})

    write_rows(run_dir / "raw_e1.csv", rows)

    grouped: dict[str, list[float]] = {}
    for row in rows:
        grouped.setdefault(row["metric"], []).append(float(row["value_us"]))
    summary = {
        "run_id": run_id,
        "warmup": args.warmup,
        "samples": {metric: len(values) for metric, values in grouped.items()},
        "metrics": {metric: statistics.summarize(values) for metric, values in grouped.items()},
    }
    (run_dir / "summary.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )

    env = collect_environment.collect(REPO_ROOT)
    collect_environment.write_yaml(run_dir / "env.yaml", env)
    write_manifest(
        run_dir,
        {
            "experiment": "E1",
            "protocol": "reports/P5_A_PERFORMANCE_PROTOCOL.md",
            "setup_warmup": args.warmup,
            "harness_source_sha256": source_hashes,
            "measured": {
                "T_setup": args.setups,
                "T_prove": args.samples,
                "T_verify_core": args.samples,
                "T_verify_cli": args.samples,
            },
            "verification_key_sha256": sha256_file(vk_path),
            "proving_key_sha256": pk_sha256,
            "proving_key_deleted": True,
            "proof_sha256": sha256_file(artifacts / "proof.bin"),
            "proof_size_bytes": len(proof),
            "deviations": [
                "T_verify_cli uses the P3-A CLI bridge and includes process start and protocol IO (E6 mode A).",
                "T_verify_core is timed inside the Rust benchmark binary, not inside the Runtime process.",
                "The test setup is a CSPRNG one-shot setup, not a production trusted setup.",
                "Harness sources are bound by harness_source_sha256; the git SHA alone does not identify the executed harness revision.",
            ],
        },
    )
    write_sha256sums(run_dir)
    print(str(run_dir))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
