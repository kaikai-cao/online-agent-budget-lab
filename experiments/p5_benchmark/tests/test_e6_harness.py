from __future__ import annotations

import hashlib
import sys
import tempfile
import unittest
from collections import defaultdict
from pathlib import Path

HARNESS = Path(__file__).resolve().parents[1] / "harness"
sys.path.insert(0, str(HARNESS))

import analyze_e6  # noqa: E402
import validate_e6  # noqa: E402


class E6InputTests(unittest.TestCase):
    def test_e2_input_integrity(self) -> None:
        rows = analyze_e6.load_rows(analyze_e6.E2_DIR / "raw_e2.csv")
        self.assertEqual(len(rows), 9 * 100)
        by_metric = defaultdict(list)
        for row in rows:
            by_metric[row["metric"]].append(row)
        for metric in analyze_e6.E2_RAW_METRICS:
            self.assertEqual(len(by_metric[metric]), 100, metric)
        self.assertEqual(validate_e6.validate_e2_input(), [])

    def test_sample_sets_and_operation_ids_are_aligned(self) -> None:
        rows = analyze_e6.load_rows(analyze_e6.E2_DIR / "raw_e2.csv")
        operations = defaultdict(dict)
        for row in rows:
            operations[row["metric"]][int(row["sample"])] = row["operation_id"]
        base_metric = analyze_e6.E2_RAW_METRICS[0]
        base_samples = set(operations[base_metric])
        self.assertEqual(len(base_samples), 100)
        for metric in analyze_e6.E2_RAW_METRICS:
            self.assertEqual(set(operations[metric]), base_samples, metric)
            for sample in base_samples:
                self.assertEqual(
                    operations[metric][sample],
                    operations[base_metric][sample],
                    f"{metric}/{sample}",
                )

    def test_derived_admission_keeps_negative_samples(self) -> None:
        pivot = analyze_e6.pivot_e2()
        leaves = analyze_e6.derive_e2_leaves(pivot)
        admission = leaves["T_admission_excl"]
        negatives = [value for value in admission if value < 0]
        self.assertEqual(len(negatives), 2)
        self.assertLess(min(negatives), 0.0)
        self.assertAlmostEqual(min(negatives), -1478.0, places=3)


class E6DecompositionTests(unittest.TestCase):
    def test_leaf_means_sum_to_e2e_mean(self) -> None:
        result = analyze_e6.compute_single_agent()
        check = result["decomposition_check"]
        self.assertLessEqual(check["max_sample_abs_error_us"], 0.001)
        self.assertAlmostEqual(check["leaf_mean_sum_minus_e2e_us"], 0.0, places=3)
        self.assertAlmostEqual(check["share_sum_pct"], 100.0, places=2)
        self.assertEqual(result["e2e"]["mean_us"], 35225.175)

    def test_mode_a_leaf_set_has_no_split_verify_nodes(self) -> None:
        result = analyze_e6.compute_single_agent()
        leaves = set(result["leaf_nodes"])
        self.assertEqual(leaves, set(analyze_e6.E6_LEAF_ORDER))
        self.assertTrue(leaves.isdisjoint(validate_e6.FORBIDDEN_MODE_A_LEAVES))
        self.assertEqual(result["mode"], "A")


class E6ConcurrencyTests(unittest.TestCase):
    def test_e4_matrix_is_complete(self) -> None:
        result = analyze_e6.compute_concurrency()
        self.assertEqual(result["concurrencies"], [1, 2, 4, 8])
        self.assertEqual(set(result["by_c"]), {"1", "2", "4", "8"})
        self.assertEqual(validate_e6.validate_e4_matrix(result), [])

    def test_e4_sample_counts_match_success_counts(self) -> None:
        result = analyze_e6.compute_concurrency()
        expected = {1: 60, 2: 120, 4: 240, 8: 480}
        for c, n in expected.items():
            block = result["by_c"][str(c)]
            self.assertEqual(block["operations_total"], n)
            self.assertEqual(block["success"], n)
            for metric in analyze_e6.E4_METRICS:
                self.assertEqual(block["metrics"][metric]["n"], n)

    def test_experiments_are_not_merged(self) -> None:
        single = analyze_e6.compute_single_agent()
        concurrency = analyze_e6.compute_concurrency()
        self.assertEqual(single["experiment"], "E2_SINGLE_AGENT")
        self.assertEqual(concurrency["experiment"], "E4_CONCURRENCY")
        self.assertEqual(
            set(concurrency["by_c"]["1"]["metrics"]),
            set(analyze_e6.E4_METRICS),
        )
        self.assertNotIn("T_verify_core", single["leaf_nodes"])

    def test_concurrency_trend_matches_recorded_components(self) -> None:
        result = analyze_e6.compute_concurrency()
        c8 = result["by_c"]["8"]
        self.assertGreater(c8["throughput"]["ratio_vs_c1"], 3.5)
        self.assertLess(c8["metrics"]["T_verify_cli"]["p95_us_ratio_vs_c1"], 1.1)
        self.assertGreater(c8["metrics"]["T_reserve"]["p95_us_ratio_vs_c1"], 3.9)
        self.assertGreater(c8["metrics"]["T_complete"]["p95_us_ratio_vs_c1"], 6.0)
        self.assertGreater(c8["metrics"]["T_e2e_inc"]["p95_us_ratio_vs_c1"], 2.9)


class E6IntegrityTests(unittest.TestCase):
    def test_input_hashes_detect_tamper(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "input.json"
            target.write_text('{"a": 1}\n', encoding="utf-8")
            expected = {"input.json": analyze_e6.sha256_file(target)}
            self.assertEqual(validate_e6.validate_input_hashes(expected, root), [])
            target.write_text('{"a": 2}\n', encoding="utf-8")
            errors = validate_e6.validate_input_hashes(expected, root)
            self.assertTrue(any("sha256 mismatch" in error for error in errors))

    def test_aggregate_hash_check_detects_tamper(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            target = directory / "e6_summary.json"
            target.write_text("{}\n", encoding="utf-8")
            digest = hashlib.sha256(target.read_bytes()).hexdigest()
            (directory / "SHA256SUMS.txt").write_text(
                f"{digest}  e6_summary.json\n", encoding="utf-8"
            )
            self.assertEqual(validate_e6.validate_hashes(directory), [])
            target.write_text('{"changed": true}\n', encoding="utf-8")
            errors = validate_e6.validate_hashes(directory)
            self.assertTrue(any("sha256 mismatch" in error for error in errors))


if __name__ == "__main__":
    unittest.main()
