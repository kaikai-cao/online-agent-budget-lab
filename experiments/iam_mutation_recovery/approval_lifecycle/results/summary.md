# S5.2-E.2.1 — Approval Lifecycle Closure

OVERALL = PASS

## Acceptance

| Field | Result |
|---|---|
| INITIAL_TARGET_SATISFIED_SKIPS | PASS |
| OLD_APPROVAL_UNCONSUMED_AFTER_SKIP | PASS |
| EXTERNAL_DRIFT_VIA_PROVIDER | PASS |
| STALE_APPROVAL_REJECTED_AFTER_DRIFT | PASS |
| STALE_APPROVAL_NO_DISPATCH_NO_JOURNAL_NO_MUTATION | PASS |
| OLD_APPROVAL_NOT_REBOUND | PASS |
| FRESH_APPROVAL_SUCCEEDS_FOR_CURRENT_ETAG | PASS |
| FRESH_APPROVAL_CAUSES_ONE_MUTATION | PASS |

## Stages

| Stage | Outcome | Target OK | Dispatch | Mutation | Journal INTENT/RESULT | Approval status | Consumed | ETag before → after |
|---|---|---:|---:|---:|---|---|---:|---|
| TARGET_SATISFIED_SKIPPED | TARGET_ALREADY_SATISFIED | True | 0 | 0 | 0/0 | ACTIVE | False | "v2" → "v2" |
| STALE_APPROVAL_REJECTED_AFTER_DRIFT | FAIL_CLOSED | False | 0 | 0 | 0/0 | ACTIVE | False | "v3" → "v3" |
| FRESH_APPROVAL_CURRENT_ETAG | APPLIED | True | 1 | 1 | 1/1 | ACTIVE | True | "v3" → "v4" |

## Test Commands

| Name | Exit code | Result | Log |
|---|---:|---|---|
| approval_lifecycle_tests | 0 | 5 passed | `lifecycle_tests_output.txt` |
| e2_comparison_tests | 0 | 8 passed | `e2_tests_output.txt` |
| iam_mutation_recovery_tests | 0 | 32 passed | `iam_tests_output.txt` |
| core_full_suite | 0 | Ran 312 tests; OK (skipped=64) | `core_suite_output.txt` |
| extended_pytest_all_experiments | 1 | 2 failed, 311 passed, 64 skipped; E.1.1.1 race and D10 concurrent replay hit Windows SQLite readonly-database flake; both were rerun independently below | `extended_pytest_output.txt` |
| extended_pytest_failure_rerun_e1_1_1 | 0 | 6 passed | `full_suite_rerun_e1_1_1_output.txt` |
| extended_pytest_failure_rerun_d10 | 0 | 40 passed | `full_suite_rerun_d10_output.txt` |

## E.2 Naming Note

The E.2 field RUNNER_REPRODUCIBLE_COUNTS is interpreted in this stage as EXPECTED_RECORD_COUNTS only: it checks expected record counts, not full reproducibility. E.2 frozen raw data was not regenerated or overwritten.

## Boundaries

- One isolated SQLite ProviderStore with freshly generated Ed25519 keys is used.
- Initial target satisfaction is set with the existing bootstrap helper; the later ETag drift is performed by ProviderSimulator.dispatch, not by direct database writes.
- The old request_ref, old request_digest and signed old approval are retained unchanged while the current ETag differs.
- Target satisfaction, Provider dispatch, state mutation, Journal INTENT/RESULT and approval consumption are reported separately.
- No Hybrid rewrite, Provider type, multi-tenant extension, ZKP/Halo2/Groth16, literature review, performance optimization or new abstraction layer is added.
