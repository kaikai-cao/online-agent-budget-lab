from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "harness"))

import analyze_e3
import validate_results


def rows(metric: str, count: int, operation_ids: bool = False) -> list[dict]:
    return [
        {
            "metric": metric,
            "sample": str(index),
            "value_us": f"{100.0 + index:.3f}",
            "operation_id": f"{index:032x}" if operation_ids else "",
        }
        for index in range(count)
    ]


class ResultSchemaTests(unittest.TestCase):
    def test_e2_minimums_exclude_withdrawn_metric(self) -> None:
        self.assertNotIn("T_admission_excl_derived", validate_results.E2_MIN)
        self.assertIn("T_commit_standalone", validate_results.E2_MIN)

    def test_e2_rows_without_withdrawn_metric_pass(self) -> None:
        data: list[dict] = []
        for metric in validate_results.E2_MIN:
            data.extend(rows(metric, 100, operation_ids=True))
        self.assertEqual(validate_results.validate_rows(data, validate_results.E2_MIN, True), [])

    def test_short_sample_rejected(self) -> None:
        errors = validate_results.validate_rows(rows("T_setup", 9), {"T_setup": 10}, False)
        self.assertTrue(any("T_setup" in error for error in errors))

    def test_duplicate_operation_id_rejected(self) -> None:
        data = rows("T_e2e_inc", 100, operation_ids=True)
        data[1]["operation_id"] = data[0]["operation_id"]
        errors = validate_results.validate_rows(data, {"T_e2e_inc": 100}, True)
        self.assertTrue(any("duplicate operation_id" in error for error in errors))

    def test_missing_operation_id_rejected(self) -> None:
        data = rows("T_e2e_inc", 100, operation_ids=True)
        data[0]["operation_id"] = ""
        errors = validate_results.validate_rows(data, {"T_e2e_inc": 100}, True)
        self.assertTrue(any("missing operation_id" in error for error in errors))

    def test_contiguous_indices_required(self) -> None:
        data = rows("T_glue_derived", 3)
        data[2]["sample"] = "7"
        errors = validate_results.validate_rows(data, {"T_glue_derived": 3}, False)
        self.assertTrue(any("contiguous" in error for error in errors))

    def test_e3_minimums_cover_runtime_and_prove_metrics(self) -> None:
        self.assertEqual(
            set(validate_results.E3_RUNTIME_MIN),
            {"T_e2e_inc", "T_verify_cli", "T_reserve", "T_complete"},
        )
        self.assertEqual(set(validate_results.E3_PROVE_MIN), {"T_prove"})
        data: list[dict] = []
        for metric in validate_results.E3_RUNTIME_MIN:
            data.extend(rows(metric, 100, operation_ids=True))
        self.assertEqual(validate_results.validate_rows(data, validate_results.E3_RUNTIME_MIN, True), [])
        self.assertNotEqual(validate_results.validate_rows(rows("T_prove", 99), validate_results.E3_PROVE_MIN, False), [])

    def test_e3_sizes_row_count_must_match_e2e_samples(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp)
            (run_dir / "raw_e3_sizes.csv").write_text(
                "sample,db_bytes,wal_bytes,cum_verify_us,cum_e2e_us\n0,4096,0,100.000,200.000\n",
                encoding="utf-8",
            )
            data = rows("T_e2e_inc", 2, operation_ids=True) + rows("T_verify_cli", 2, operation_ids=True)
            errors = validate_results.validate_e3_sizes(run_dir, data)
            self.assertTrue(any("raw_e3_sizes.csv has 1 rows" in error for error in errors))

    def test_e3_sizes_cumulative_must_recompute(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp)
            (run_dir / "raw_e3_sizes.csv").write_text(
                "sample,db_bytes,wal_bytes,cum_verify_us,cum_e2e_us\n0,4096,0,999.000,999.000\n",
                encoding="utf-8",
            )
            data = rows("T_e2e_inc", 1, operation_ids=True) + rows("T_verify_cli", 1, operation_ids=True)
            errors = validate_results.validate_e3_sizes(run_dir, data)
            self.assertTrue(any("cum_verify_us mismatch" in error for error in errors))
            self.assertTrue(any("cum_e2e_us mismatch" in error for error in errors))

    def test_e3_runtime_k_is_sequence_length(self) -> None:
        semantics = analyze_e3.series_semantics()
        self.assertIn("sequence length", semantics["runtime_k"])
        self.assertIn("grouping", semantics["runtime_k"])

    def test_e3_prove_k_is_collection_block_label(self) -> None:
        semantics = analyze_e3.series_semantics()
        self.assertIn("collection-block label", semantics["prove_k"])
        self.assertIn("no k-effect fit", semantics["prove_k"])

    def test_e3_fits_cover_runtime_only(self) -> None:
        runtime = {
            str(k): {
                "pooled": {
                    "T_e2e_inc": {"p50_us": 33682.1},
                    "T_verify_cli": {"p50_us": 14164.9},
                    "T_reserve": {"p50_us": 5572.1},
                }
            }
            for k in (1, 10, 50)
        }
        fits = analyze_e3.build_fits(runtime, [1, 10, 50])
        self.assertFalse(any("prove" in key for key in fits))
        self.assertIn("runtime_e2e_p50_vs_sequence_length", fits)

    def test_e3_prove_block_spread_has_no_k_slope(self) -> None:
        prove = {
            str(k): {"pooled": {"p50_us": value}}
            for k, value in ((1, 398026.0), (10, 421257.9), (50, 404144.4))
        }
        spread = analyze_e3.build_prove_block_spread(prove, [1, 10, 50])
        self.assertNotIn("slope_us_per_k", spread)
        self.assertEqual(spread["blocks"], [1, 10, 50])
        self.assertEqual(spread["max_minus_min_us"], 23231.9)


if __name__ == "__main__":
    unittest.main()
