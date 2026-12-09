# S1.5-P1 — PC-1A T5 Security Attack Coverage (Real HTTP Supplement)

Baseline: `a461636e7100f2d8559b5fce996f9330c7a776fe` (parent
`d9fa734...`). Production code, circuits, Grant v2, R_auth public inputs and
the P2.4.5 experiments were not modified. Only
`tests/test_web_runtime_http_e2e.py` was extended and
`experiments/s1_5_pc1a_t5_security_coverage/` was added.

## What was added

Eleven real-HTTP ParentDelegation attack cases, all rejected before the Proof
CLI, Coordinator Consume and Executor Dispatch:

| PC | Attack | Observed rejection |
|---|---|---|
| PC-1 | forged Parent signature | `PARENT_SIGNATURE_INVALID` |
| PC-2 | persisted Task/Envelope child substitution | `CHILD_MISMATCH` |
| PC-3 | Parent commitment substitution | `PARENT_COMMITMENT_MISMATCH` |
| PC-4 | Scope expansion | `SCOPE_VIOLATION` |
| PC-5 | Requested cost above cap (profile cost 2, cap 1) | `COST_EXCEEDED` |
| PC-6 | expired Delegation | `CREDENTIAL_EXPIRED` |
| PC-7 | revoked Delegation serial | `DELEGATION_REVOKED` |
| PC-13 | `not_before` in the future | `CREDENTIAL_NOT_YET_VALID` |
| PC-14 | restricted role vs `Task.role=null` | `ROLE_REQUIRED` |
| PC-28 | Agent ID / ZKP Subject mapping mismatch | `AGENT_SUBJECT_MISMATCH` |
| PC-30 | validly signed alternate Parent identity | `PI7_MISMATCH` at the Gate |

Every case asserts HTTP 403, audit `DENIED` with the specific reason, Proof CLI
calls `0`, budget delta `0` and dispatch calls `[]`. All scenarios use
generated test keys and isolated Registry/Revocation state; no deployment key
is used.

### PC-2 construction note

Real HTTP task creation rejects `assigned_agent_id != envelope.child_agent_id`
with 400 as a data-association check. To exercise the deeper preflight rule, the
test creates the Task for the Envelope child and then tampers the persisted
`tasks.assigned_agent_id`; the authorize request itself remains real HTTP and
ends in `CHILD_MISMATCH` before CLI/budget/dispatch.

### Code naming note

PC-7 is observed as `DELEGATION_REVOKED`, the code emitted by
`parent_registry`. The design document's `CREDENTIAL_REVOKED` label is not the
implemented constant; no production code was changed.

## Results

```
REAL_HTTP E2E (official Rust Proof CLI, Cargo build executed)   35 tests OK
Regressions (5 modules)                                        370 tests OK, 75 skipped
Failures                                                        0
```

Commands and full output: `results/test_output.txt`. Machine and dependency
record: `results/environment.json`.

## PC-1..PC-42 evidence matrix

`PC_MATRIX.csv` has exactly 42 rows. Evidence distribution:

| Level | Count |
|---|---|
| `REAL_HTTP_REAL_CLI_VERIFIED` | 19 |
| `REAL_HTTP_PRECLI_VERIFIED` | 7 |
| `UNIT_TEST_VERIFIED` | 6 |
| `SOURCE_VERIFIED` | 2 |
| `BLOCKED` | 6 |
| `NOT_VERIFIED` | 2 |

- `REAL_HTTP_REAL_CLI_VERIFIED`: the real HTTP stack runs; for rejection
  cases the Proof CLI is deliberately not invoked (`CLI=0`), which is the
  property under test. Existing real-CLI success/rejection tests remain in the
  same suite.
- `REAL_HTTP_PRECLI_VERIFIED`: real HTTP server and state machine
  (`PC-8/18/23/24/33/34/41`), no real Proof CLI.
- `UNIT_TEST_VERIFIED`: module-level tests only (`PC-9/15/21/22/27/32/35`);
  HTTP layer not exercised.
- `SOURCE_VERIFIED`: `PC-31` compound `(agent_id, key_id)` lookup; a wire-level
  ambiguous compound lookup cannot be constructed, and duplicate identical
  pairs are rejected earlier as `PARENT_KEY_REUSED`.
- `BLOCKED`: `PC-17/20` (P-3), `PC-19/25` (P-2B), `PC-26/36` (P-1).
- `NOT_VERIFIED`: `PC-40` (not run), `PC-42` (no dedicated fault-injection
  test).

## Explicit non-claims

- PC-1..PC-42 are **not** all real-E2E verified; the matrix states the exact
  level per row.
- PC-15/22 registry/revocation monotonicity is not promoted to HTTP evidence.
- PC-31 and PC-32 are not claimed as real-HTTP verified.
- P-1, P-2B and P-3 remain open; no other passing test closes them.
- No production performance or multi-hop guarantee is made.
