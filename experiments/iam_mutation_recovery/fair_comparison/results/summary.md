# S5.2-E.2 — Command-Driven vs Desired-State Fair Comparison

OVERALL = PASS

Samples per scenario = 30; total records = 330

## Acceptance

| Field | Result |
|---|---|
| NORMAL_COMPLETION | PASS |
| TARGET_SATISFIED_NO_REPEAT | PASS |
| RESPONSE_LOST_DISTINCTION | PASS |
| PRECOMMIT_CRASH_NO_DUPLICATE | PASS |
| ETAG_BOUNDARY_EXPOSED | PASS |
| RUNNER_REPRODUCIBLE_COUNTS | PASS |
| DISTINCT_CAUSAL_METRICS | PASS |

## Aggregates

| Scenario / Strategy | n | Target OK | Approval-caused | Dispatch | Mutations | Journal INTENT/RESULT | Total ms | Duplicate | Recovery OK |
|---|---:|---:|---:|---:|---:|---|---:|---:|---:|
| TARGET_SATISFIED/COMMAND | 30 | 1.0 | 0.0 | 1.0 | 0.0 | 1.0/1.0 | 146.085 | 0 | 1.0 |
| TARGET_SATISFIED/DESIRED | 30 | 1.0 | 0.0 | 0.0 | 0.0 | 0.0/0.0 | 17.057 | 0 | 1.0 |
| NORMAL_ADD/COMMAND | 30 | 1.0 | 1.0 | 1.0 | 1.0 | 1.0/1.0 | 162.227 | 0 | 1.0 |
| NORMAL_ADD/DESIRED | 30 | 1.0 | 1.0 | 1.0 | 1.0 | 1.0/1.0 | 186.563 | 0 | 1.0 |
| RESPONSE_LOST/COMMAND | 30 | 1.0 | 1.0 | 2.0 | 1.0 | 1.0/1.0 | 239.68 | 0 | 1.0 |
| RESPONSE_LOST/DESIRED | 30 | 1.0 | 1.0 | 1.0 | 1.0 | 1.0/0.0 | 129.79 | 0 | 1.0 |
| PRECOMMIT_CRASH/COMMAND | 30 | 1.0 | 1.0 | 2.0 | 1.0 | 1.0/1.0 | 234.575 | 0 | 1.0 |
| PRECOMMIT_CRASH/DESIRED | 30 | 1.0 | 1.0 | 2.0 | 1.0 | 1.0/1.0 | 229.421 | 0 | 1.0 |
| ETAG_CHANGED/COMMAND_ORIGINAL_APPROVAL | 30 | 0.0 | 0.0 | 1.0 | 0.0 | 1.0/1.0 | 321.327 | 0 | 0.0 |
| ETAG_CHANGED/DESIRED_ORIGINAL_APPROVAL | 30 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0/0.0 | 149.769 | 0 | 0.0 |
| ETAG_CHANGED/DESIRED_REAUTHORIZED | 30 | 1.0 | 1.0 | 1.0 | 1.0 | 1.0/1.0 | 310.977 | 0 | 1.0 |

## Key Observations

- Command-driven execution keeps one Journal RESULT across instance recovery.
- After Provider response loss, Desired-State observes the already-satisfied target and does not append a second RESULT.
- Both strategies retry after a pre-commit crash without duplicate state mutation.
- After an external ETag change, the original command conflicts and Desired-State cannot reuse the old approval; a freshly bound approval is required.
- Target satisfaction, instance recovery, and approval-caused mutation are reported as separate metrics.

## Honest Boundaries

- Each case uses an independent SQLite database and freshly generated Ed25519 keys.
- Timing values are local simulator microbenchmarks only; no production performance is claimed.
- Desired-State target satisfaction is not reported as approval-caused mutation.
- The ETag experiment uses a separate external mutation with a different request_ref; it is excluded from strategy mutation counts.
- No ZKP, Halo2, Groth16, real SCIM deployment, new literature review or production test is added.
