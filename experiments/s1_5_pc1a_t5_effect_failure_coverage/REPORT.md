# S1.5-P2 — External Effect Failure Evidence

Baseline: `8e944e0115bb59e8e7e15d4586a53ea0b1b5ee71` (parent `a461636...`).
Only `tests/test_web_authorization_state_machine.py` was extended and
`experiments/s1_5_pc1a_t5_effect_failure_coverage/` was added. No production,
circuit, Grant v2, R_auth public input or OpenAPI file was modified.

## New experiments

| Test | Window | Evidence level |
|---|---|---|
| `test_pc40_a_executor_final_admission_rejects_before_execute_once` | Budget consumed; Executor's second `_verify_admission` rejects before `ExecutionStore.execute_once` | `REAL_HTTP_REAL_CLI_VERIFIED` |
| `test_pc40_b_after_dispatch_persistence_failure_stays_unknown_no_redispatch` | Real dispatch; `after_dispatch` success-evidence commit crashes; restart | `REAL_HTTP_REAL_CLI_VERIFIED` |
| `test_pc42_coordinator_response_processing_crash_recovers_lookup_receipt` | Real Coordinator consume; Web crashes before receipt persistence; restart Lookup | `REAL_HTTP_COORDINATOR_FAULT_INJECTED` |

The Proof CLI is the official Rust CLI built with Cargo. PC-40-A and PC-40-B
use real HTTP, real Runtime, real Gate, real Coordinator and real Executor;
only the target fault is injected from the test layer. PC-42 injects the crash
in `OnlineBudgetClient._post`, after the real Coordinator request completed and
before the successful response reached the Web runtime.

## Answers to the required questions

1. **Can PC-40-A be reproduced over real HTTP + CLI + Coordinator?**
   Yes. The authorize request returns HTTP 403 `EXECUTION_DENIED`; the Proof CLI
   ran once and returned VALID; the Coordinator budget increased by exactly 1.

2. **Is there independent evidence that `execute_once()` was not called?**
   Yes. A counted wrapper around `ExecutionStore.execute_once` observed **0**
   calls, and `LocalToolRegistry.dispatch` observed **0** calls. The denial
   comes from `TrustedToolExecutor.execute()`'s second `_verify_admission`,
   which precedes `execute_once()` in the pinned source.

3. **What does the production state machine actually persist for PC-40-A?**
   `state=UNKNOWN`, `budget_effect_status=CONFIRMED_APPLIED`,
   `dispatch_effect_status=UNKNOWN`, `last_error_code=GATE_DENIED`.
   It does **not** persist `FAILED_TERMINAL` / `CONFIRMED_NOT_APPLIED`.
   Result: `PC-40-A = IMPLEMENTATION_GAP_IDENTIFIED`; the protocol's refined
   failure classification is not implemented. This is deliberately not fixed
   in this phase.

4. **Does PC-40-B prevent redispatch after a dispatch whose confirmation was
   lost?**
   Yes. The tool really dispatched once (`dispatch_calls=['invoice_review']`,
   budget used 1). Before restart the attempt is `DISPATCH_SUBMITTING` with
   `dispatch_effect_status=INTENT_RECORDED`. After restart it is `UNKNOWN` with
   `budget_effect_status=CONFIRMED_APPLIED` and
   `dispatch_effect_status=UNKNOWN`. Re-authorizing the same Task returns 409,
   with no second Consume and no second Dispatch.

5. **Does PC-42 prove the budget was charged, using the real Coordinator?**
   Yes. The real `/v1/allocation/consume` request completed at the Coordinator
   (`global_used_count=1`) before the injected crash discarded the response in
   Web. (This build's Runtime uses the Allocation Admission consume endpoint;
   the same client `_post` path is used.)

6. **Does restart recover the budget-success evidence from a real signed
   Lookup receipt?**
   Yes. Recovery moves `BUDGET_SUBMITTING -> BUDGET_CONSUMED`, persists a
   `LOOKUP_RECEIPT` evidence row with `verification_status=VERIFIED`, a
   `lookup_operation_id` equal to the Task operation ID, a non-empty evidence
   digest, and the operation ID inside the payload. Recovery performs no
   Consume (consume count stays 1).

7. **Does the whole recovery use exactly one Consume and one Dispatch?**
   Yes. Consume count = 1, final state `COMPLETED`, dispatch count = 1, budget
   used count = 1.

## Test results

```
Real HTTP E2E class (43 tests, official Rust CLI + Cargo)   43 OK (107.2 s)
Specified regressions (5 modules)                          373 OK, 78 skipped
Failures                                                    0
```

Commands and full output: `results/test_output.txt`. Machine record:
`results/environment.json`.

## Evidence boundaries

- PC-42 is a Web-side successful-response-processing crash, not a demonstration
  that the network layer dropped a packet.
- PC-40-B proves the conservative safety property (unknown is not treated as
  failure and is not re-dispatched); it does not prove the refined protocol
  classification for a *pre-execution* admission denial.
- PC-40-A's spy shows the test window is before `execute_once`; production does
  not persist `CONFIRMED_NOT_APPLIED`, so the observation is reported as an
  implementation gap rather than a protocol success.
- No production code, state database or evidence row was modified to make any
  expectation hold.
- P-1 (PC-26/36), P-2B (PC-19/25) and P-3 (PC-17/20) remain blocked and are not
  affected by this phase.
