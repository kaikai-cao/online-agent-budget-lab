# Contribution–Evidence Map V1

```text
Baseline: e4dd3e19c31cbb86267be4d443da8a198cd2b0f3
Purpose: bind every paper claim to evidence before drafting
Status:  FROZEN FOR DRAFTING
```

Status labels:

- `VERIFIED` — direct source, test or measurement evidence exists.
- `REPORTED` — supported only by a delivered report or by a cited paper.
- `BLOCKED` — the required evidence is missing or gated by an open blocker.
- `NOT_CLAIMED` — deliberately excluded from the paper.

Rule: if a sentence in the manuscript is not backed by a `VERIFIED` or
explicitly `REPORTED` row below, it is removed or demoted.

## C1 — Runtime Parent Delegation over an unchanged ZK relation

| ID | Claim | Code / implementation evidence | Experimental evidence | Related-work contrast | Prohibited extension | Status |
|---|---|---|---|---|---|---|
| C1.1 | A Parent-signed delegation envelope carries child commitment, scope, cost, tools, validity, depth and revocation serial. | `src/online_budget/parent_delegation.py`; canonical encoding and signature | `tests/test_parent_delegation.py` (59 tests) | AIP-02 chain model [R3]; SUDP redemption [R4] | Not a new delegation standard | VERIFIED |
| C1.2 | Admission is signature-first: unauthenticated fields are only selectors until the Parent signature verifies. | `src/online_budget/parent_delegation_runtime.py` `verify_parent_delegation_runtime` | `tests/test_runtime_parent_delegation_gate.py` (58 tests) | Progent/MCP-Secure enforce policy, not signatures [R7][R8] | Does not prove signature scheme security | VERIFIED |
| C1.3 | Parent keys and revocation live in an independent Registry with revision and validity state. | `src/online_budget/parent_registry.py` | `tests/test_parent_registry.py` (93 tests) | Sun et al. credential-level revocation [R5] | Not a production PKI | VERIFIED |
| C1.4 | The Runtime Gate checks PI2, PI7 and PI16 equality in the delegated path. | `src/online_budget/agent_runtime.py` `RuntimeProofGate`; `web/runtime_execution.py` | T4a/T4b real-HTTP tests; `tests/test_web_runtime_http_e2e.py` | CVA binds request/context but not these runtime checks [R1] | Not circuit-enforced PI equality | VERIFIED |
| C1.5 | v1 accepts only Parent → Child (`path_depth=1`); deeper chains are rejected. | depth policy in `parent_delegation_runtime.py` | `test_runtime_parent_delegation_gate.py` depth tests | AIP-02 supports multi-hop [R3]; PC-1A does not | No multi-hop performance or safety claim | VERIFIED |
| C1.6 | The current Runtime path does not bind PI1 to a deployed Anchor; this non-integration is verified. Completing PI1 integration and deployment remains blocked (P-2B). | `root_authorization_anchor.py` docstring; `agent_runtime.py` `_check_root_id` binds a bundle root, not PI1 | Anchor module tests; no Runtime integration test | P-2B open | Never claim integrated PI1 enforcement; PI1 integration remains blocked | VERIFIED (non-integration); BLOCKED (integration) |

## C2 — Authorization and dispatch failure semantics

| ID | Claim | Code / implementation evidence | Experimental evidence | Related-work contrast | Prohibited extension | Status |
|---|---|---|---|---|---|---|
| C2.1 | Budget consumption is recorded before dispatch, with a signed receipt. | `web/store.py` states; `web/server.py` `_execute_fresh` | S1.5-P2 PC-42; `test_web_authorization_state_machine.py` E2E | CapLease durable admission [R11] | Not exactly-once | VERIFIED |
| C2.2 | Dispatch intent is monotonic; it cannot regress to `NOT_ATTEMPTED`. | `web/store.py` trigger `authorization_dispatch_intent_monotonic` | S1.5-P2 PC-40-B | R12 shows intent/effect evidence differ [R12] | Not a sink-side guarantee | VERIFIED |
| C2.3 | After a real dispatch with lost evidence, restart keeps `UNKNOWN` and does not redispatch; re-authorization returns 409. | `web/server.py` `_recover_budget_submitting`, `_inspect_failed_terminal`; `web/store.py` terminal states | PC-40-B test: one dispatch, no second consume | R12 ambiguous crash-after-effect [R12] | Not proof that dispatch did not happen | VERIFIED |
| C2.4 | A Coordinator charge whose response is lost can be recovered by a signed Lookup receipt bound to the operation ID. | `RuntimeExecutionService.lookup_budget_receipt_for_task`; `OnlineBudgetClient.lookup_operation` | PC-42 test; `tests/test_web_delegated_budget_lookup_recovery.py` (10 tests) | CapLease crash recovery [R11] | Lookup proves a charge, not dispatch absence | VERIFIED (single-run) |
| C2.5 | A final local admission denial, provably before `execute_once`, may be recorded as `FAILED_TERMINAL` with `CONFIRMED_NOT_APPLIED`. | `executor.py` `DispatchAdmissionDenied` at `_verify_admission`; `web/server.py` `_mark_dispatch_admission_denied` | `test_pc40_a_executor_final_admission_rejects_before_execute_once` | No direct prior equivalent | Only typed boundary; not all `ToolExecutionDenied` | VERIFIED |
| C2.6 | Malformed intent evidence (missing event/task ID, mismatched operation ID) falls back to `UNKNOWN`. | same classifier; strict payload checks | `test_pc40_a_missing_dispatch_intent_task_id_falls_back_to_unknown`; `test_pc40_a_mismatched_dispatch_intent_operation_id_falls_back_to_unknown` | Evidence discipline [R13] | Not a general integrity proof | VERIFIED |
| C2.7 | The system does not claim exactly-once or sink-level duplicate-effect prevention. | `web/store.py` at-most-once terminal states; no sink oracle | S1.5-P2 P2.1 reports | CapLease needs an idempotent sink [R11] | Never claim exactly-once | NOT_CLAIMED |

## C3 — Graded security evidence and empirical evaluation

| ID | Claim | Code / implementation evidence | Experimental evidence | Related-work contrast | Prohibited extension | Status |
|---|---|---|---|---|---|---|
| C3.1 | Delegation preflight dominates measured `prepare_task` latency. | `experiments/s1_4_runtime_benchmark/benchmark.py` | 200 paired samples, 20 warm-ups: direct 0.1586 ms, delegated 5.28315 ms, delta 5.12185 ms, preflight 5.0259 ms | No prior paired delegation benchmark found | Not production latency | VERIFIED (one machine) |
| C3.2 | The Proof Gate host-check delta is sub-millisecond in the spy setup. | same benchmark, B3 | `proof_gate_host_raw.csv`; Spy returns VALID | — | Not real ZKP verification time | VERIFIED (HOST_GATE_ONLY) |
| C3.3 | The 42-case attack matrix is mixed-evidence: 19 real-HTTP+CLI, 7 real-HTTP pre-CLI, 6 unit, 2 source, 6 blocked, 2 unverified. | `experiments/s1_5_pc1a_t5_security_coverage/PC_MATRIX.csv` | P1 E2E: 35 executed/passed; regression 370 discovered / 295 passed / 75 skipped | CVA lacks such an audit [R1]; R13 motivates claim/evidence mapping [R13] | Never say "all 42 real HTTP" | VERIFIED (distribution); REPORTED (individual rows) |
| C3.4 | Real-HTTP/CLI failure windows: budget charged then admission denied; dispatch then lost evidence; charge then Web crash then Lookup recovery. | tests + fault injection | S1.5-P2 (43 E2E OK) and P2.1-R2 (48 E2E OK) | CapLease [R11]; R12 [R12] | No full cold-process restart claim for PC-42 | VERIFIED |
| C3.5 | Results are reproducible from committed scripts, raw CSVs, manifests and SHA256 sums. | benchmark/test scripts; `SHA256SUMS.txt`; manifests | S1.4/S1.5 artifacts | R13 evidence discipline [R13] | Not a third-party replication | VERIFIED (artifacts) |
| C3.6 | Cross-machine replication and real cryptographic verification timing. | — | — | — | Not claimed | BLOCKED |
| C3.7 | All attack cases were exercised over real HTTP with the official CLI. | — | — | — | Explicitly false | NOT_CLAIMED |

## 4. Contribution-level summary

| Contribution | Strongest verified claim | Weakest link | Manuscript must say |
|---|---|---|---|
| C1 | Signature-first preflight + Registry + PI2/PI7/PI16 equality in a real HTTP path | PI1 not integrated; single-hop only | "Reuses R_auth; does not close PI1 or multi-hop" |
| C2 | Conservative `UNKNOWN` + typed pre-dispatch non-effect + Lookup recovery without a second consume | No sink observation; single-run crash window | "At-most-once authorization/dispatch; not exactly-once" |
| C3 | Paired benchmark + 42-case mixed matrix + fault-injection evidence | One machine; no real ZKP timing; no replication | "Graded evidence; not production guarantees" |

## 5. Claims that must never appear

1. First ZK agent authorization, first agent delegation, first runtime
   enforcement.
2. Exactly-once execution, or sink-level duplicate-effect prevention.
3. Full ZK/delegation binding (PI2 opening vs envelope scope).
4. Integrated PI1-to-deployed-Anchor enforcement.
5. Multi-hop delegation support or multi-hop performance.
6. "All 42 attacks passed real HTTP/CLI."
7. Real ZKP verification cost equal to the Verifier Spy measurement.
8. Production latency guarantee from the S1.4 numbers.
9. Budget Lookup proves that the external tool did not execute.
10. Formal soundness proof or machine-checked model.

## 6. Maintenance rule

Any claim added during drafting must first add a row here with a status. Any
claim whose evidence changes from `VERIFIED` to `BLOCKED` must be removed from
the manuscript, not softened in place.
