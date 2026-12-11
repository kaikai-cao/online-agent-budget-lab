from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "harness"))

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


if __name__ == "__main__":
    unittest.main()
