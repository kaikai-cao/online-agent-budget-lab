# PAPER-PC1A — Evidence Baseline

```text
Baseline revision: PAPER-PC1A-P0
Source snapshot:  bb6bb9ef338f7e30ff44c3c6a14e2e8772898fc2
Content parent:   81e4d9672d647e95a370ab94a0bb6ae2ab5bebad
Status:           EVIDENCE BASELINE FROZEN FOR OUTLINE
```

This document is the source of truth for factual claims in the manuscript.
Every quantitative or behavioural statement carries an evidence class and a
source. Design proposals are never promoted to implemented facts.

## 0. Evidence classes

| Class | Meaning |
|---|---|
| `SOURCE_VERIFIED` | Read directly from the pinned source tree (code or frozen document). |
| `TEST_VERIFIED` | Unit/integration test assertion in the pinned tree. |
| `REAL_HTTP_E2E_VERIFIED` | Real HTTP gateway, Runtime, Coordinator, Executor; official Rust Proof CLI where stated. |
| `MEASURED` | Numeric measurement with raw samples or recorded distribution. |
| `REPORTED` | Stated by a prior experiment report, not independently re-derived in this phase. |
| `NOT_VERIFIED` | Behaviour not demonstrated by the available evidence. |
| `BLOCKED` | Cannot be verified until a named pre-implementation blocker is closed. |
| `DESIGN_ONLY` | Protocol text or plan; not implemented or not executed. |

## 1. System and protocol facts

| # | Fact | Evidence | Source |
|---|---|---|---|
| F1 | R_auth is an existing 17-public-input relation; the paper reuses it without a new SNARK, circuit or setup. | `SOURCE_VERIFIED` | `docs/research/PAPER_PC_1A_PARENT_DELEGATION_PROTOCOL_DESIGN.md` §3.6, §4 |
| F2 | The four delegation-relevant public inputs are PI1 `root_authorization_commit`, PI2 `terminal_credential_commitment`, PI7 `parent_agent_commit`, PI16 `terminal_exec_agent_commit`. | `SOURCE_VERIFIED` | protocol design §3.9 |
| F3 | R_auth PI1 is the root authorization commitment. The standalone `root_authorization_anchor` module verifies signed Anchor wire, trust pins, freshness and revision. The Runtime Proof Gate does **not** currently consume this module to compare PI1 with a deployed Anchor; `_check_root_id` binds bundle `resource_edge_root_id` to the configured `trusted_root_id`, which is not a PI1 `root_authorization_commit` check. | Module: `SOURCE_VERIFIED` / `TEST_VERIFIED`; integrated PI1 binding: `NOT_VERIFIED`; deployment: `BLOCKED` (P-2B) | `src/online_budget/root_authorization_anchor.py`; `tests/test_root_authorization_anchor.py`; `src/online_budget/agent_runtime.py:305-319`; protocol design §3.9, §7.6 |
| F4 | PI2 is checked by host-side equality against the Parent-signed `child_terminal_credential_commitment`. | `SOURCE_VERIFIED` | `src/online_budget/agent_runtime.py` (`RuntimeProofGate`); T4b test |
| F5 | PI7 is checked against the Registry `(parent_agent_id, parent_key_id)` AgentRecord commitment. | `SOURCE_VERIFIED` | `src/online_budget/parent_delegation_runtime.py`; T4a tests |
| F6 | PI16 is checked against the Registry AgentRecord of the terminal execution agent and the deployment Profile subject mapping. | `SOURCE_VERIFIED` | `src/online_budget/parent_delegation_runtime.py`; T4a tests |
| F7 | ParentDelegation is a canonical, Parent-signed Envelope, separate from the ZK credential and the Grant v2 execution grant. | `SOURCE_VERIFIED` | protocol design §6; `src/online_budget/parent_delegation.py` |
| F8 | An independent Parent Key Registry records AgentRecord and KeyRecord, with PoP, revision, validity and revocation. | `SOURCE_VERIFIED` | `src/online_budget/parent_registry.py`; protocol design §7 |
| F9a | A standalone Root Authorization Anchor protocol module is implemented: canonical encoding/decoding, Root Authority key pin and signature verification, freshness/validity checks, monotonic revision and persistent state. | `SOURCE_VERIFIED` / `TEST_VERIFIED` | `src/online_budget/root_authorization_anchor.py`; `tests/test_root_authorization_anchor.py` |
| F9b | The Anchor module is deliberately not wired into the Runtime Gate, CLI, Budget, Dispatch, Web endpoints or ParentDelegation integration. | `SOURCE_VERIFIED` | module docstring; `agent_runtime.py:305-319` |
| F9c | The first production Root Authorization Anchor deployment ceremony has not been executed. | `BLOCKED` (P-2B) | protocol design §7.6.2 |
| F10 | The normative eight-step authorization order (Registry Trust → unauthenticated parse → compound key lookup → Parent Signature → issuance-time validity → current validity → revocation → authorization binding) is frozen as protocol text. | `DESIGN_ONLY` (normative) | protocol design §9.4, §11 |
| F10a | T4a implements Registry, Parent-signature, key-validity, revocation, identity and Scope/Cost checks in the delegated preflight. This is implementation evidence for those steps, not for all eight steps and not for PI1. | `SOURCE_VERIFIED` / `REAL_HTTP_E2E_VERIFIED` | `src/online_budget/parent_delegation_runtime.py`; T4a tests |
| F10b | T4b implements host-side PI2 equality; PI7/PI16 runtime bindings are implemented and tested. PI1 binding to an external deployed Anchor is not part of these checks. | `SOURCE_VERIFIED` / `REAL_HTTP_E2E_VERIFIED` | `agent_runtime.py:229-260`; T4a/T4b tests |
| F11 | v1 accepts only direct Parent → Child delegation: `path_depth=1`, `max_depth=1`, `remaining_depth=0`; a child cannot delegate further at runtime. | `SOURCE_VERIFIED` | protocol design §10; runtime depth check |
| F12 | Authorization is **at-most-once**, not exactly-once: after `BUDGET_SUBMITTING` or `DISPATCH_SUBMITTING`, automatic retry is forbidden; `UNKNOWN` is terminal for retry purposes. | `SOURCE_VERIFIED` | `web/store.py` terminal states; `web/server.py`; protocol design §9.5 |
| F13 | Authorization state and external-effect evidence are separate fields: `budget_effect_status` and `dispatch_effect_status`, backed by append-only `authorization_effect_evidence`. | `SOURCE_VERIFIED` | `web/store.py` schema, triggers, `transition_authorization` |
| F14 | Dispatch intent is monotonic: `dispatch_intent_ever_recorded` cannot be cleared, and the dispatch effect cannot regress to `NOT_ATTEMPTED`. | `SOURCE_VERIFIED` | `web/store.py` trigger `authorization_dispatch_intent_monotonic` |
| F15 | A Coordinator Lookup receipt is read-only evidence; `found=false` is not proof that no charge occurred. | `SOURCE_VERIFIED` | `web/server.py` recovery paths; `online_budget/client.py` |
| F16 | `ExecutionReceipt status=FAILED` means `execute()` was invoked and raised; it does not prove that no external dispatch occurred. | `SOURCE_VERIFIED` | `src/online_budget/executor.py`; `src/online_budget/execution_store.py` |
| F17 | A typed `DispatchAdmissionDenied` now distinguishes the final local admission rejection before `execute_once`. | `SOURCE_VERIFIED` / `REAL_HTTP_E2E_VERIFIED` | `src/online_budget/executor.py`; S1.5-P2.1-R2 tests |

## 2. R_auth public inputs (17)

From `experiments/p2_5_1_b3_3_1_auth_scope_chain/src/native.rs` and `circuit.rs`
as catalogued in protocol design §3.6:

| PI | Name | Circuit role | Legacy Gate |
|---|---|---|---|
| 1 | `root_authorization_commit` | root witness Poseidon hash | not checked |
| 2 | `terminal_credential_commitment` | terminal credential Poseidon hash | not checked |
| 3–6 | root / subtask / assignment / task commitments | witness | not checked |
| 7 | `parent_agent_commit` | previous-hop subject commitment | not checked |
| 8–13 | o2 / allocation / edge / resource-root commitments | witness | not checked |
| 14 | `terminal_arguments_commit` | binding | checked |
| 15 | `terminal_requested_cost` | binding | checked |
| 16 | `terminal_exec_agent_commit` | terminal subject | checked |
| 17 | `terminal_resource_commit` | binding | checked |

The legacy Gate checks PI14–PI17 only. The delegated Runtime Gate adds host-side
checks for PI2, PI7 and PI16 **outside** the circuit. PI1 is a separate boundary:
the circuit produces the root authorization commitment, and a standalone Anchor
module can verify a signed Anchor document, but the Runtime Gate does not
currently consume that module to bind PI1 to a deployed Anchor. That separation
is the central system contribution and must remain visible in the manuscript.

## 3. Trust-boundary layers

| Layer | Responsibility | Not responsible for |
|---|---|---|
| R_auth circuit | Witness consistency for the credential chain, scope/state commitments and PI14–PI17 bindings. | Delegation authenticity, Registry freshness, budget state, dispatch. |
| Runtime Proof Gate (delegated path) | PI2, PI7 and PI16 equality and identity mapping; Delegation signature, validity, revocation, Scope/Cost/Tool limits; depth policy. | PI1-to-deployed-Anchor binding (not integrated). |
| Anchor protocol module | Standalone signed Anchor wire verification, Root Authority trust pin, freshness, monotonic revision and persistent state. | Runtime Gate, CLI, Budget, Dispatch, Web endpoints or ParentDelegation integration. |
| Root Authorization Anchor deployment | Format and ceremony procedure specified (P-2A). | First production generation/signing/deployment ceremony (P-2B, pending). |
| Trusted Registry services | AgentRecord/KeyRecord, revision, revocation. | Executing tools or charging budget. |
| Coordinator | Budget reservation/consume and signed receipts; read-only Lookup. | Tool dispatch. |
| Executor | Final admission, one-shot dispatch capability, execution receipt, local registry dispatch. | Proving global exactly-once semantics. |
| Web state machine | Authorization states, effect evidence, recovery and terminal decisions. | Cryptographic proof verification. |

## 4. Hard limitations (must appear in the paper)

### P-1 — PI2 equality vs PI2 opening

PI2 equality comparison is implemented and tested (T4b). The system does **not**
verify that the credential Scope inside the PI2 opening equals the plaintext
Scope in the ParentDelegation Envelope. PC-26 and PC-36 remain blocked. The
paper must not describe the ParentDelegation/ZKP binding as fully closed.
Evidence: `BLOCKED`; protocol design §11.1, §14.

### P-2B — first Root Authorization Anchor ceremony

The Anchor document format, signature message and rotation rules are designed
(P-2A). The first generation, signing and deployment ceremony has not been
executed. Tests use locally generated anchors. Evidence: `BLOCKED`; protocol
design §7.6.2.

### P-3 — Scope label mapping

The formal mapping from Web `op`/`target` labels to circuit IDs is not frozen:
the repository uses numeric domains `{1,2}` and `{1,2,3}` without a production
label table. PC-17 and PC-20 remain blocked. Evidence: `BLOCKED`; protocol
design §9.2, §14.

```text
PI1_RUNTIME_BINDING:
The Anchor protocol module exists, but its consumption by the
ParentDelegation Runtime Proof Gate is not demonstrated.
Do not claim integrated PI1-to-deployed-Anchor enforcement.
```

## 5. Runtime-overhead evidence (S1.4)

Source: `experiments/s1_4_runtime_benchmark/results/summary.json`,
`run_manifest.json`, `REPORT.md`.

| Item | Value | Class |
|---|---|---|
| Warm-up | 20 per group | `MEASURED` |
| Formal samples | 200 paired samples | `MEASURED` |
| Fixed clock | 1800000000 | `MEASURED` |
| Random seed | 20261209 | `MEASURED` |
| Direct `prepare_task` median | 0.1586 ms | `MEASURED` |
| Delegated `prepare_task` median | 5.28315 ms | `MEASURED` |
| Paired median delta | 5.12185 ms | `MEASURED` |
| Parent preflight median | 5.0259 ms | `MEASURED` |
| Cold component init | 22.7649 ms (recorded separately) | `MEASURED` |
| B3 Proof Gate | HOST_GATE_ONLY, Verifier Spy returns VALID | `MEASURED` (non-cryptographic) |

Interpretation limits:

- B2 (parent preflight) is a component of B1 delegated `prepare_task`; the two
  numbers must not be added.
- `prepare_task` excludes Proof Gate verification, Coordinator consumption and
  tool dispatch.
- Real ZKP verification time, Coordinator network latency and dispatch latency
  were **not measured** by S1.4 (`NOT_MEASURED`).
- The numbers are one machine, one build, one fixed clock; they are not a
  production latency guarantee.

## 6. Security-coverage evidence (S1.5-P1)

Source: `experiments/s1_5_pc1a_t5_security_coverage/PC_MATRIX.csv`,
`REPORT.md`.

| Evidence level | Rows |
|---|---|
| `REAL_HTTP_REAL_CLI_VERIFIED` | 19 |
| `REAL_HTTP_PRECLI_VERIFIED` | 7 |
| `UNIT_TEST_VERIFIED` | 6 |
| `SOURCE_VERIFIED` | 2 |
| `BLOCKED` | 6 |
| `NOT_VERIFIED` | 2 |
| Total | 42 |

P1-run counts (as reported at that revision):

```text
Real HTTP E2E:      35 executed / 35 passed / 0 skipped / 0 failed
Regressions:        DISCOVERED=370
                    EXECUTED=295
                    PASSED=295
                    SKIPPED=75
                    FAILED=0
```

Skipped tests are not counted as passed. The 42-row matrix mixes evidence
levels; it is not a claim that all attacks were exercised over real HTTP or the
official CLI.

## 7. External-effect failure evidence (S1.5-P2 / P2.1-R2)

Latest delivered revision: `bb6bb9e` (P2.1-R2).

```text
Real HTTP E2E:
DISCOVERED=48
EXECUTED=48
PASSED=48
SKIPPED=0
FAILED=0

Regression:
DISCOVERED=378
EXECUTED=295
PASSED=295
SKIPPED=83
FAILED=0
```

These are R1 execution results; R2 is a documentation/metadata correction and
did not rerun tests.

### PC-40-A refinement

- `DispatchAdmissionDenied` is raised only by the final `_verify_admission`
  call in `TrustedToolExecutor.execute()`, before capability creation,
  `execute_once` and `registry.dispatch`.
- Web converts it to `FAILED_TERMINAL` with
  `dispatch_effect_status=CONFIRMED_NOT_APPLIED` and
  `last_error_code=DISPATCH_ADMISSION_DENIED`, preserving
  `budget_effect_status=CONFIRMED_APPLIED`.
- The transition requires: `DISPATCH_SUBMITTING`, budget `CONFIRMED_APPLIED`,
  dispatch `INTENT_RECORDED`, an intent evidence payload with
  `event=DISPATCH_INTENT_COMMITTED`, the exact Task ID and the exact
  `operation_id`, and no conflicting dispatch evidence.
- Any missing/malformed binding or CAS failure falls back to `UNKNOWN` and
  appends `UNKNOWN` diagnostic evidence.
- New evidence is `NOT_VERIFIED`: a local trusted control-flow observation, not
  a Coordinator receipt or cryptographic proof.
- Resume CLI count is `1 -> 2 -> 2`; consume remains 1 and dispatch 0.
- No retry, refund, compensation or exactly-once claim is introduced.

### PC-40-B

After a real dispatch, losing the success evidence leaves the attempt `UNKNOWN`
with dispatch `UNKNOWN`; restart does not redispatch and re-authorization
returns 409. `ExecutionReceipt FAILED` is not used to infer "not dispatched".
Evidence: `REAL_HTTP_E2E_VERIFIED`.

### PC-42

A Web-side crash after a real Coordinator consume can be recovered by a signed
Lookup receipt (`LOOKUP_RECEIPT`, `VERIFIED`, matching operation ID): the
attempt returns to `BUDGET_CONSUMED` and completes with one consume and one
dispatch. Limitations:

- The experiment simulates a Web response-processing crash, not proof of
  network packet loss.
- It does **not** establish a full cold-process restart of the entire gateway;
  it restarts the gateway object over the same environment.
- Budget Lookup proves a charge, **not** that dispatch did not happen.

## 8. Claim ledger

| # | Candidate claim | Evidence | Allowed wording | Prohibited wording |
|---|---|---|---|---|
| C1 | PC-1A wraps an existing ZK authorization relation with a host-enforced delegation layer. | `SOURCE_VERIFIED` | "reuses R_auth" | "new ZK protocol" |
| C2 | The circuit proves witness consistency for its own credential chain. | `SOURCE_VERIFIED` | "the circuit proves its witness relation" | "the circuit proves delegation authenticity" |
| C3 | Parent signature is validated before delegation fields are trusted. | `TEST_VERIFIED` / `REAL_HTTP_E2E_VERIFIED` | "signature-first preflight" | "circuit-verified parent signature" |
| C4 | PI7 binds Registry parent commitment; PI16 binds terminal execution agent. | `SOURCE_VERIFIED` / `REAL_HTTP_E2E_VERIFIED` | "host-side PI7/PI16 equality" | "circuit-enforced PI7/PI16" |
| C5 | PI2 equality between Gate input and signed Envelope is implemented. | `REAL_HTTP_E2E_VERIFIED` | "PI2 equality binding" | "PI2 opening consistency proven" |
| C6 | v1 rejects depth > 1. | `TEST_VERIFIED` | "v1 accepts direct parent→child only" | "multi-hop delegation supported" |
| C7 | Invalid signatures, scope, cost, time, revocation and identity are rejected before CLI/budget/dispatch. | `REAL_HTTP_E2E_VERIFIED` | "specific PC cases were rejected pre-CLI" | "all PC cases verified end-to-end" |
| C8 | Parent preflight adds about 5.03 ms median in the measured setup. | `MEASURED` | "measured on the S1.4 machine and build" | "production overhead is 5 ms" |
| C9 | Delegated `prepare_task` median is about 5.28 ms vs 0.16 ms direct. | `MEASURED` | "paired benchmark result" | "end-to-end task latency" |
| C10 | Proof Gate host checks add sub-millisecond overhead in the spy setup. | `MEASURED` (HOST_GATE_ONLY) | "host-gate-only cost" | "real ZKP verification cost" |
| C11 | A final admission denial can be classified `CONFIRMED_NOT_APPLIED`. | `REAL_HTTP_E2E_VERIFIED` | "typed local admission denial" | "any ToolExecutionDenied means not applied" |
| C12 | Post-dispatch uncertainty remains `UNKNOWN`. | `REAL_HTTP_E2E_VERIFIED` | "conservative unknown" | "failed receipt proves no dispatch" |
| C13 | Budget Lookup recovers a signed consumed receipt after a Web crash. | `REAL_HTTP_E2E_VERIFIED` | "single-run recovery evidence" | "full cold-process crash recovery" |
| C14 | Authorization is at-most-once. | `SOURCE_VERIFIED` + tests | "at-most-once with terminal UNKNOWN" | "exactly-once execution" |
| C15 | Dispatch intent evidence is monotonic and non-reversible. | `SOURCE_VERIFIED` | "append-only intent history" | "intent can be rolled back" |
| C16 | The 42-case matrix is a mixed-evidence audit. | `REPORTED` | "evidence-level distribution" | "all 42 attacks passed real HTTP" |
| C17 | Root Anchor deployment ceremony is not executed. | `BLOCKED` / `DESIGN_ONLY` | "format designed; ceremony pending" | "anchors deployed" |
| C18 | Scope label mapping is not frozen. | `BLOCKED` | "numeric domains used in tests" | "formal label mapping complete" |
| C19 | PI2 opening-to-Envelope Scope consistency is unverified. | `BLOCKED` | "unresolved boundary" | "delegation/ZKP binding closed" |
| C20 | The prototype demonstrates system-level failure semantics. | `REAL_HTTP_E2E_VERIFIED` | "prototype evidence" | "production-proven guarantees" |
| C21 | A standalone Anchor protocol module verifies signed Anchor documents, trust pins and revision. | `SOURCE_VERIFIED` / `TEST_VERIFIED` | "standalone Anchor verification module" | "Runtime enforces PI1 against a deployed Anchor" |

## 9. Negative claims (must not appear in the manuscript)

1. No exactly-once execution guarantee.
2. No multi-hop delegation in v1.
3. No claim that ZKP alone guarantees current Registry/key state freshness.
4. No claim that a Budget Receipt signature proves external tool execution.
5. No claim that the Envelope Scope equals the Scope inside the PI2 opening.
6. No claim that every row of the security matrix has real-HTTP evidence.
7. No production-wide latency guarantee from S1.4.
8. No new SNARK construction, new relation or formal soundness proof.
9. No claim that PC-42 establishes a full cold-process restart.
10. No claim that `ExecutionReceipt FAILED` implies no dispatch.
11. No claim that the current ParentDelegation Runtime binds PI1 to a
    deployed Root Authorization Anchor; only the standalone module is
    implemented, and the first deployment ceremony is pending (P-2B).

## 10. Source index

```text
docs/research/PAPER_PC_1A_PARENT_DELEGATION_PROTOCOL_DESIGN.md
research/p2_5_1_multi_agent_minimal_relation/MINIMAL_AUTHORIZATION_RELATION.md
research/p2_5_1_multi_agent_minimal_relation/PROOF_RELATION_AND_SYSTEM_INTEGRATION.md
research/p2_5_1_multi_agent_minimal_relation/TRUST_BOUNDARY_AND_HOLDER_BINDING.md

src/online_budget/root_authorization_anchor.py
tests/test_root_authorization_anchor.py

experiments/s1_4_runtime_benchmark/{EXPERIMENT_PROTOCOL.md,results/REPORT.md,
  results/summary.json,results/negative_controls.json}

experiments/s1_5_pc1a_t5_security_coverage/{REPORT.md,PC_MATRIX.csv,
  results/run_manifest.json,results/test_output.txt}

experiments/s1_5_pc1a_t5_effect_failure_coverage/{REPORT.md,PC_MATRIX_DELTA.csv,
  results/test_output.txt}

experiments/s1_5_pc1a_pc40a_failure_classification/{REPORT.md,PC_MATRIX_DELTA.csv,
  results/run_manifest.json,results/test_output.txt}
```
