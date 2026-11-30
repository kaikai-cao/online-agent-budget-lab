# S5.2-E.3 — Hybrid Execution Boundary Validation

OVERALL = PASS

## Acceptance

| Field | Result |
|---|---|
| STATIC_BOUNDARY_PASS | PASS |
| H1_NO_EXECUTION_EVIDENCE | PASS |
| H2_SINGLE_EXECUTOR_PATH | PASS |
| H2_EVIDENCE_BOUND | PASS |
| H3_ORIGINAL_INSTANCE_RECOVERY | PASS |
| H3_NO_SECOND_MUTATION | PASS |
| H4_STALE_REJECTED | PASS |
| H4_FRESH_EXECUTES | PASS |
| CAUSAL_METRICS_SEPARATE | PASS |

## Scenarios

| Scenario / Phase | Target OK | Cause | Consumed | Dispatch | Mutation | Journal I/R | Evidence | Executor calls | Dispatches via executor |
|---|---:|---:|---:|---:|---:|---|---:|---:|---:|
| H1/TARGET_SATISFIED | True | False | False | 0 | 0 | 0/0 | False | 0 | True |
| H2/TARGET_UNSATISFIED | True | True | True | 1 | 1 | 1/1 | True | 1 | True |
| H3/RESPONSE_LOST_RECOVERY | True | True | True | 2 | 1 | 1/1 | True | 2 | True |
| H4/STALE_APPROVAL_REJECTED | False | False | False | 0 | 0 | 0/0 | False | 1 | True |
| H4/FRESH_APPROVAL_EXECUTED | True | True | True | 1 | 1 | 1/1 | True | 1 | True |

## Test Commands

| Name | Exit code | Result | Log |
|---|---:|---|---|
| hybrid_validation_tests | 0 | 6 passed | `hybrid_tests_output.txt` |
| e2_comparison_tests | 0 | 8 passed | `e2_tests_output.txt` |
| e2_1_lifecycle_tests | 0 | 5 passed | `e2_1_tests_output.txt` |
| iam_mutation_recovery_tests | 0 | 32 passed | `iam_tests_output.txt` |
| core_full_suite | 0 | Ran 312 tests; OK (skipped=64) | `core_suite_output.txt` |
| extended_pytest_all_experiments | 0 | 319 passed, 64 skipped, 4 warnings, 90 subtests passed | `extended_pytest_output.txt` |

## Source Boundary

all_pass = True

- RECONCILER_NO_DIRECT_PROVIDER_DISPATCH: True
- RECONCILER_READS_STATE: True
- RECONCILER_CONSTRUCTS_REQUEST: True
- RECONCILER_CALLS_COMMAND_EXECUTOR: True
- EXECUTOR_VERIFIES_APPROVAL: True
- EXECUTOR_CONSUMES_NONCE: True
- EXECUTOR_WRITES_JOURNAL_INTENT: True
- EXECUTOR_DISPATCHES_PROVIDER: True
- EXECUTOR_VERIFIES_PROVIDER_EVIDENCE: True
- EXECUTOR_WRITES_JOURNAL_RESULT: True

## Boundaries

- The source audit is read-only; no production executor or reconciler was rewritten.
- Test-only instrumentation wraps executor.execute and provider.dispatch to record call paths.
- H1 and H4 verify the Hybrid call boundary rather than duplicating E.2.1 assertions.
- H3 keeps the E.1 command recovery protocol and checks its reconciliation boundary; it does not claim a new recovery protocol.
- Target satisfaction, approval consumption, Provider dispatch, state mutation, Journal INTENT/RESULT, provider evidence and approval-caused mutation are separate metrics.
- No ZKP/Halo2/Groth16, new Provider type, multi-tenant extension, performance optimization or new literature review is added.
- The extended pytest command was green in this run; E.2.1 previously recorded Windows SQLite concurrency flakes, which were not reproduced here and were not handled by deleting or skipping tests.
