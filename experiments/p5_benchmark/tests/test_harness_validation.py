from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

HARNESS = Path(__file__).resolve().parents[1] / "harness"
sys.path.insert(0, str(HARNESS))

import statistics
import validate_results


def build_run(run_dir: Path) -> None:
    metrics = ["T_setup", "T_prove", "T_verify_core", "T_verify_cli"]
    counts = {"T_setup": 10, "T_prove": 30, "T_verify_core": 30, "T_verify_cli": 30}
    lines = ["metric,sample,value_us,operation_id"]
    grouped: dict[str, list[float]] = {}
    for metric in metrics:
        for index in range(counts[metric]):
            value = 100.0 + index
            lines.append(f"{metric},{index},{value:.3f},")
            grouped.setdefault(metric, []).append(value)
    (run_dir / "raw_e1.csv").write_text("\n".join(lines) + "\n", encoding="utf-8")
    summary = {
        "run_id": "synthetic",
        "warmup": 0,
        "samples": {metric: len(values) for metric, values in grouped.items()},
        "metrics": {metric: statistics.summarize(values) for metric, values in grouped.items()},
    }
    (run_dir / "summary.json").write_text(json.dumps(summary), encoding="utf-8")
    (run_dir / "env.yaml").write_text('cpu: "synthetic"\n', encoding="utf-8")
    manifest = {
        "git_sha": "0" * 40,
        "branch": "synthetic",
        "generated_at_utc": "2026-12-11T00:00:00+00:00",
        "experiment": "E1",
        "measured": {"T_setup": 10},
        "deviations": [],
    }
    (run_dir / "run_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    lines = []
    for path in sorted(run_dir.rglob("*")):
        if path.is_file() and path.name != "SHA256SUMS.txt":
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            lines.append(f"{digest}  {path.relative_to(run_dir).as_posix()}")
    (run_dir / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


def build_setup_retest(run_dir: Path, with_source_hashes: bool = True) -> None:
    lines = ["metric,sample,value_us,operation_id"]
    values = [300000.0 + index for index in range(10)]
    for index, value in enumerate(values):
        lines.append(f"T_setup,{index},{value:.3f},")
    (run_dir / "raw_e1.csv").write_text("\n".join(lines) + "\n", encoding="utf-8")
    summary = {
        "run_id": "synthetic-retest",
        "warmup": 3,
        "samples": {"T_setup": len(values)},
        "metrics": {"T_setup": statistics.summarize(values)},
    }
    (run_dir / "summary.json").write_text(json.dumps(summary), encoding="utf-8")
    (run_dir / "env.yaml").write_text('cpu: "synthetic"\n', encoding="utf-8")
    manifest = {
        "git_sha": "0" * 40,
        "branch": "synthetic",
        "generated_at_utc": "2026-12-11T00:00:00+00:00",
        "experiment": "E1_SETUP_RETEST",
        "measured": {"T_setup": 10},
        "setup_warmup": 3,
        "deviations": ["setup retest"],
    }
    if with_source_hashes:
        manifest["harness_source_sha256"] = {"harness/run_e1.py": "0" * 64}
    (run_dir / "run_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    lines = []
    for path in sorted(run_dir.rglob("*")):
        if path.is_file() and path.name != "SHA256SUMS.txt":
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            lines.append(f"{digest}  {path.relative_to(run_dir).as_posix()}")
    (run_dir / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


class HarnessValidationTests(unittest.TestCase):
    def test_valid_run_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp)
            build_run(run_dir)
            self.assertEqual(validate_results.validate_run(run_dir), [])

    def test_tampered_raw_file_fails_hash_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp)
            build_run(run_dir)
            raw = run_dir / "raw_e1.csv"
            raw.write_text(raw.read_text(encoding="utf-8") + "T_setup,10,1.000,\n", encoding="utf-8")
            errors = validate_results.validate_run(run_dir)
            self.assertTrue(any("sha256 mismatch" in error for error in errors))

    def test_setup_retest_run_passes_with_source_hashes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp)
            build_setup_retest(run_dir)
            self.assertEqual(validate_results.validate_run(run_dir), [])

    def test_setup_retest_requires_source_hashes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp)
            build_setup_retest(run_dir, with_source_hashes=False)
            errors = validate_results.validate_run(run_dir)
            self.assertTrue(any("harness_source_sha256" in error for error in errors))

    def test_missing_manifest_key_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp)
            build_run(run_dir)
            manifest = json.loads((run_dir / "run_manifest.json").read_text(encoding="utf-8"))
            del manifest["deviations"]
            (run_dir / "run_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            errors = validate_results.validate_run(run_dir)
            self.assertTrue(any("deviations" in error for error in errors))


if __name__ == "__main__":
    unittest.main()
