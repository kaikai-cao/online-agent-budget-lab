# S1.4-P1 Experiment Protocol — Runtime Delegation Overhead

Pre-registered before measurement. Only `experiments/s1_4_runtime_benchmark/`
is added; frozen `src/`, `web/`, `tests/`, `paper/` and other experiments are
not modified.

## Fixed configuration

| Item | Value |
|---|---|
| Repository | `D:\Research\_publish\online-agent-budget-lab` |
| Parent SHA | `d9fa734ba6aa5d5a2ba9cf16521f1aa5dc9fcf54` |
| Branch | `s1-4-runtime-delegation-overhead` |
| Scope | single-hop ParentDelegation |
| Proof interface | existing O2 / R_auth interface, unchanged |

## Research questions

- **RQ1** How much latency does a valid single-hop ParentDelegation add to
  `RuntimeExecutionService.prepare_task()` relative to the direct path?
- **RQ2** How much host-side time do the PI2/PI7/PI16 bindings add inside
  `RuntimeProofGate.enforce()`, measured separately from cryptographic proof
  verification?
- **RQ3** Are invalid credentials and mismatched proof public inputs rejected
  before the Proof CLI, Coordinator Consume and Executor Dispatch?

## Measurements

| ID | Measurement | Metric |
|---|---|---|
| B1 | `prepare_task()` DIRECT vs DELEGATED_VALID | paired latency delta |
| B2 | `verify_parent_delegation_runtime()` alone | `parent_preflight_ms` |
| B3 | `RuntimeProofGate.enforce()` DIRECT vs DELEGATED | host-gate delta |
| B4 | Six negative controls | rejection location and counters |

### Non-negotiable measurement rules

1. Warm-up: 20 per group; measured: 200 per group; serial execution.
2. Timer: `time.perf_counter_ns()`.
3. DIRECT and DELEGATED use the same Runtime Profile, Agent, Tool, Resource,
   Requested Cost, `LocalToolRegistry` and component cache.
4. Every `prepare_task` call uses a unique Task ID.
5. Per-pair order is randomized with a recorded seed; each row records order
   and timestamp.
6. Cold `_components()` initialization is recorded separately and excluded
   from warm samples.
7. B2 is a component of B1 and must never be added to B1.
8. The Verifier Spy performs no cryptography. B3 is labelled
   `HOST_GATE_ONLY`; it is not real ZKP verification time.
9. All Registry/Revocation state lives under a dedicated run directory.
10. Outliers are retained; no samples are deleted.

## Statistics

For each metric: n, median, p50, p95, min, max, range, sample standard
deviation (denominator n-1), IQR, and all raw samples.

p50/p95 use the nearest-rank definition `P_q = x[ceil(q*n)]` (1-based).
IQR uses linear interpolation between order statistics and is reported only as
a descriptive spread measure.

## Negative controls

| Case | Rejection location |
|---|---|
| BAD_PARENT_SIGNATURE | ParentDelegation Preflight |
| SCOPE_VIOLATION | ParentDelegation Preflight |
| COST_EXCEEDED | ParentDelegation Preflight |
| PI2_MISMATCH | Runtime Proof Gate |
| PI7_MISMATCH | Runtime Proof Gate |
| PI16_MISMATCH | Runtime Proof Gate |

Preflight cases must prove `prepare_task()` returns no `PreparedTask` and does
not initialize Runtime components. Gate cases must exercise the real
`AgentToolRuntime.run_tool_call()` path and assert:
`verifier_invocations = 0`, `coordinator_consume_calls = 0`,
`executor_dispatch_calls = 0`. Negative samples are excluded from the
performance samples.

## Evidence labels

- `OBSERVED` — raw measured values.
- `ASSERTED_BY_TEST` — negative controls and unit tests.
- `SOURCE_VERIFIED` — behaviour fixed by the pinned source tree.
- `NOT_MEASURED` — real ZKP verification, Coordinator network, dispatch time.

## Explicit non-claims

No production performance guarantee; no multi-hop result; no concurrency
scaling result; Verifier Spy time is not real proof verification time; no
Groth16/PLONK/Halo2 ranking is changed.
