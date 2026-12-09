#!/usr/bin/env python3
"""Generate the deterministic S1.4-P1 fixtures into an isolated directory.

The generated files contain only public artifacts (Registry wire, signed
ParentDelegation wire, trust configuration). Private keys are derived at run
time from public test labels by ``benchmark.deterministic_key`` and are never
written to disk.

Usage:
    python experiments/s1_4_runtime_benchmark/fixtures/generate_fixtures.py \
        --output <isolated-directory>
"""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve()
EXPERIMENT_DIR = HERE.parents[1]
if str(EXPERIMENT_DIR) not in sys.path:
    sys.path.insert(0, str(EXPERIMENT_DIR))

from benchmark import REPO_ROOT, build_fixture_bundle  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=None)
    parser.add_argument(
        "--manifest",
        type=Path,
        default=REPO_ROOT
        / "experiments"
        / "s1_4_runtime_benchmark"
        / "fixtures"
        / "fixture_manifest.json",
    )
    args = parser.parse_args(argv)
    output = args.output or Path(tempfile.mkdtemp(prefix="s1-4-fixtures-"))
    bundle = build_fixture_bundle(output)
    args.manifest.parent.mkdir(parents=True, exist_ok=True)
    args.manifest.write_text(
        json.dumps(bundle.manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(json.dumps({
        "output": str(output),
        "manifest": str(args.manifest),
        "files": bundle.manifest["files"],
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
