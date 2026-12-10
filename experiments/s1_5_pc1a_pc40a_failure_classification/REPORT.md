# S1.5-P2.1 — PC-40-A Failure Classification Refinement

Baseline: `81e4d9672d647e95a370ab94a0bb6ae2ab5bebad` (parent `8e944e0...`).

## 1. Research question

When the final Executor admission has denied the call and dispatch provably has
not started, can Web record `dispatch_effect_status=CONFIRMED_NOT_APPLIED`
instead of the conservative `UNKNOWN`, without reclassifying any exception that
may follow a real dispatch?

## 2. Original P2 result

P2 observed HTTP 403, Proof CLI=1, budget +1, `execute_once=0`, dispatch=0, but
persisted `state=UNKNOWN` / `budget=CONFIRMED_APPLIED` / `dispatch=UNKNOWN`
(`IMPLEMENTATION_GAP_IDENTIFIED`). The cause was one shared exception type for
both pre-dispatch and post-dispatch denials.

## 3. New exception and exact conversion point

`src/online_budget/executor.py`:

- Added `DispatchAdmissionDenied(ToolExecutionDenied)` with the documented
  meaning "final admission rejected before execute_once or tool dispatch".
- In `TrustedToolExecutor.execute()` only the `_verify_admission(...)` call is
  wrapped. `prepare_tool_call`, `_dispatch_and_seal`, `store.execute_once` and
  `registry.dispatch` are outside the conversion and keep the plain type.

## 4. Executor call chain

```
execute()
  prepare_tool_call()            (pre-budget preflight; plain denial)
  _verify_admission()            <-- only site converted to DispatchAdmissionDenied
  _DispatchCapability(...)       (one-shot token)
  _dispatch_and_seal()
      store.execute_once(...)    <-- external dispatch callback
      verify_execution_receipt() (post-dispatch; plain denial by design)
```

## 5. Web classification and CAS constraints

`web/server.py` imports the subclass and catches it before `ToolExecutionDenied`
in both `_execute_fresh()` and `_resume_dispatch()`.

`_mark_dispatch_admission_denied()` re-reads the database and requires:

```
state == DISPATCH_SUBMITTING
budget_effect_status == CONFIRMED_APPLIED
dispatch_effect_status == INTENT_RECORDED
at least one DISPATCH INTENT_RECORDED evidence row
no DISPATCH evidence with any other status (no CONFIRMED_APPLIED, no UNKNOWN)
intent payload event == DISPATCH_INTENT_COMMITTED
intent payload task_id exactly equals the current Task
intent payload operation_id exactly equals the current attempt operation
```

Then, in one `BEGIN IMMEDIATE` transaction with CAS on state/state_version:

```
DISPATCH_SUBMITTING -> FAILED_TERMINAL
budget_effect_status  = CONFIRMED_APPLIED     (unchanged)
dispatch_effect_status = CONFIRMED_NOT_APPLIED
last_error_code = DISPATCH_ADMISSION_DENIED
```

and appends `DISPATCH / CONFIRMED_NOT_APPLIED / DEFINITE_REJECTION` with
`verification_status=NOT_VERIFIED`. Any failed precondition or CAS returns
`FALLBACK_TO_UNKNOWN`; the caller then uses the original `_mark_unknown`
path. No evidence is deleted or overwritten.

`NOT_VERIFIED` is intentional: this is a local trusted-execution-chain
observation, not a Coordinator receipt or cryptographic proof.

## 6. State changes

| | P2 | P2.1 |
|---|---|---|
| state | `UNKNOWN` | `FAILED_TERMINAL` |
| budget effect | `CONFIRMED_APPLIED` | `CONFIRMED_APPLIED` |
| dispatch effect | `UNKNOWN` | `CONFIRMED_NOT_APPLIED` |
| error code | `GATE_DENIED` | `DISPATCH_ADMISSION_DENIED` |

## 7. Forward test

`test_pc40_a_executor_final_admission_rejects_before_execute_once`

- HTTP 403, Proof CLI=1, Coordinator consume=1 (+1), `execute_once=0`,
  `registry.dispatch=0`.
- State `FAILED_TERMINAL`, budget `CONFIRMED_APPLIED`, dispatch
  `CONFIRMED_NOT_APPLIED`.
- Evidence contains the preserved `INTENT_RECORDED` row and the new
  `DEFINITE_REJECTION / NOT_VERIFIED` row; no `CONFIRMED_APPLIED` dispatch
  evidence exists.
- Re-authorize returns 409; budget and dispatch counts are unchanged.

## 8. Reverse tests

`test_pc40_a_pre_execute_plain_tool_denial_remains_unknown`: the second
`prepare_tool_call()` raises plain `ToolExecutionDenied` in the same
`DISPATCH_SUBMITTING` state. `execute_once=0`, dispatch=0, but the result stays
`UNKNOWN` with dispatch `UNKNOWN` and no `DEFINITE_REJECTION` evidence.

`test_pc40_a_post_dispatch_receipt_denial_remains_unknown`: dispatch really
happens (`execute_once=1`, `dispatch=[invoice_review]`), then
`verify_execution_receipt` is patched to fail. The plain denial stays `UNKNOWN`;
re-authorize returns 409 with no second consume or dispatch.

## 9. Resume test

`test_pc40_a_resume_dispatch_final_admission_denial_is_confirmed_not_applied`:
the first request crashes before `before_dispatch`, leaving
`BUDGET_CONSUMED / CONFIRMED_APPLIED / NOT_ATTEMPTED` and consume=1. A second
authorize enters `_resume_dispatch`, where the final admission denial is
classified as `FAILED_TERMINAL / CONFIRMED_NOT_APPLIED`; consume stays 1,
dispatch stays 0, Proof CLI calls go 1 -> 2. A third authorize returns 409 and
the CLI count stays 2 (terminal state does not reach the Proof Gate).

## 9a. Strict evidence binding (R1)

The classifier now requires the intent evidence payload to carry
`event=DISPATCH_INTENT_COMMITTED`, the exact current `task_id`, and the exact
current `operation_id`. Two tests tamper only the DISPATCH intent payload at
append time:

- `test_pc40_a_missing_dispatch_intent_task_id_falls_back_to_unknown`
- `test_pc40_a_mismatched_dispatch_intent_operation_id_falls_back_to_unknown`

Both observe HTTP 403, CLI=1, budget +1, `execute_once=0`, dispatch=0, but the
result is `UNKNOWN` with dispatch `UNKNOWN`; a `UNKNOWN` diagnostic evidence row
is appended, and no `DEFINITE_REJECTION` evidence exists. Re-authorize returns
409 with no extra consume or dispatch.

## 10. Observed counts

| Test | CLI | Consume | execute_once | Dispatch | HTTP |
|---|---|---|---|---|---|
| forward | 1 | 1 | 0 | 0 | 403 |
| plain pre-execute | 1 | 1 | 0 | 0 | 403 |
| post-dispatch | 1 | 1 | 1 | 1 | 403 |
| resume (initial -> resume -> terminal reauth) | 1 -> 2 -> 2 | 1 | 0 | 0 | 403 / 403 / 409 |
| missing task_id | 1 | 1 | 0 | 0 | 403 |
| mismatched operation_id | 1 | 1 | 0 | 0 | 403 |

## 11. Regression

```
Real HTTP E2E (official Rust CLI, Cargo build):
    DISCOVERED = 48
    EXECUTED   = 48
    PASSED     = 48
    SKIPPED    = 0
    FAILED     = 0

Specified regressions:
    DISCOVERED = 378
    EXECUTED   = 295
    PASSED     = 295
    SKIPPED    = 83
    FAILED     = 0

378 = 295 executed + 83 skipped; skipped is not counted as passed.
```

These counts come from the preserved R1 log (`Ran 378 tests`, `OK (skipped=83)`);
R2 did not re-execute the test suite.

Full raw output: `results/test_output.txt`; machine and toolchain:
`results/environment.json`.

## 12. Evidence boundary

The new evidence row is `NOT_VERIFIED`. It records a deterministic local
control-flow fact, not an external signature. The Web HTTP status, audit and
budget semantics are unchanged.

## 13. E1 scope

```
E1_PATH=OUT_OF_SCOPE
E1_FAILURE_CLASSIFICATION=UNCHANGED_CONSERVATIVE
```

`execute_e1()` was not modified; its admission denials remain `UNKNOWN`.

## 14. Known limitations

- The refinement covers the ordinary `TrustedToolExecutor.execute()` path used
  by the Web Runtime. E1 admission remains conservative.
- A `ToolExecutionDenied` raised after `execute_once` (e.g. Execution Receipt
  verification failure) intentionally remains `UNKNOWN`.
- No automatic retry, compensation or refund is introduced.
- The system still contains `UNKNOWN` as a first-class state.

## 15. Blockers

P-1 (PC-26/36), P-2B (PC-19/25) and P-3 (PC-17/20) remain blocked and were not
modified by this phase.

## 16. R2 Delivery Record Correction

R2 does not change production code or test logic.

Corrections:
- PC_MATRIX_DELTA.csv records Resume CLI count as 2.
- Run manifest distinguishes R2 delivery parent from original content parent.
- environment.json is restored byte-for-byte to the R1 parent version.
- Regression statistics distinguish discovered, executed, passed and skipped tests.

R2 is an evidence and delivery-record correction only.
The R1 implementation and test execution evidence remain unchanged.
