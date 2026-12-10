# PAPER_OUTLINE_V0

## Proposed title

**From ZK Authorization Proofs to Runtime-Enforced Agent Delegation: A
ParentDelegation Design and Failure-Semantics Study**

```text
Evidence baseline: research/paper_pc1a/PAPER_EVIDENCE_BASELINE.md
Source snapshot:   bb6bb9ef338f7e30ff44c3c6a14e2e8772898fc2
Status:            OUTLINE V0 (not a manuscript draft)
```

## Abstract (preliminary, 150–250 words)

Zero-knowledge authorization proofs can establish that an agent's credential
chain satisfies a circuit-defined relation, but they do not by themselves
authenticate a parent agent's delegation, bind the current runtime identity, or
define what happens when budget consumption or tool dispatch fails midway. This
paper studies that gap between a ZK authorization relation and the runtime that
executes an agent's action. We present ParentDelegation, a runtime-enforced
design that wraps an existing R_auth relation with a Parent-signed delegation
envelope, an independent parent key registry, and host-side checks of three
public-input bindings (PI2, PI7 and PI16); a separate root-anchor module exists
but is not yet integrated with the runtime gate. The design keeps the circuit,
setup and public-input layout unchanged, and makes the boundary between
circuit-proven conditions, host-enforced conditions, trusted services and
execution evidence explicit. We further introduce an at-most-once authorization
model with append-only external-effect evidence, distinguishing confirmed
failure from genuinely unknown outcomes after budget consumption or dispatch.
We evaluate the prototype through paired runtime-overhead measurements, a
42-case attack-evidence audit, crash/recovery experiments, and a refinement that
classifies a final local admission denial as a definite non-effect. Results
show that delegation preflight dominates measured preparation latency, that
selected attack cases with corresponding real-HTTP evidence are rejected before
proof-CLI, budget and dispatch, and that unknown effects remain conservative.
Four limitations remain open: PI2 opening consistency, PI1 runtime-anchor
integration, the first root-anchor deployment ceremony, and the scope-label
mapping.

## 1. Introduction

- Motivation: multi-agent systems increasingly delegate actions; ZK proofs
  cover credential relations but not runtime delegation authenticity.
- Concrete problem: an agent runtime must decide whether a child action is
  authorized by a specific, currently valid parent, and must remain safe when
  external effects partially complete.
- Research question (verbatim from the task): how can a runtime enforce
  authentic Parent-to-Child delegation around an existing ZK authorization
  proof system, while maintaining explicit trust boundaries and safe failure
  semantics across budget consumption and tool dispatch?
- Contributions:
  - C1: a runtime-enforced ParentDelegation architecture layered on an
    unchanged R_auth relation.
  - C2: explicit separation of circuit-proven, host-enforced, trusted-service
    and execution-evidence facts.
  - C3: an at-most-once authorization and effect-evidence model with
    conservative `UNKNOWN` states.
  - C4: engineering evidence from four experiments (overhead, attack coverage,
    failure/recovery, PC-40-A refinement).
- Non-claims stated up front: no new SNARK, no full ZK/delegation closure, no
  exactly-once, no multi-hop, no production latency guarantee.

## 2. Background and System Model

- 2.1 Agent delegation and action authorization.
- 2.2 ZK authorization proof and public inputs; the R_auth relation (17 PIs,
  PI14–PI17 legacy bindings).
- 2.3 ParentDelegation envelope and Parent Key Registry.
- 2.4 Runtime execution chain: Web gateway → Runtime service → Proof Gate →
  Coordinator budget → Executor → local tool registry.
- 2.5 Trust assumptions (local state, Registry operator, Anchor authority,
  Coordinator, Executor).

## 3. Threat Model and Security Objectives

- 3.1 Adversary capabilities: forged parent signature, substituted child or
  parent commitment, expanded scope, cost overrun, expired/revoked credentials,
  PI input mismatch, replay, response loss, crash at effect boundaries.
- 3.2 Trusted components and assumptions.
- 3.3 Objectives: authentic delegation, identity binding, fail-closed preflight,
  at-most-once external effects, auditable uncertainty.
- 3.4 Out of scope: multi-hop, global exactly-once, full PI2 opening proof,
  production anchor ceremony, label mapping.

## 4. Design

- 4.1 ParentDelegation Envelope: canonical encoding, Parent signature, child
  commitment, Scope/Cost/Tool limits, depth policy.
- 4.2 Registry: AgentRecord/KeyRecord, PoP, revision, revocation, freshness.
- 4.3 Root Authorization Anchor: document format and rotation (mechanism only;
  ceremony pending — P-2B).
- 4.4 Identity commitments: circuit PI1 relation; Runtime PI2/PI7/PI16
  bindings; the standalone Anchor module and its unintegrated PI1 boundary.
- 4.5 Runtime admission order: the frozen eight steps; signature-first
  semantics; pre-signature fields treated as untrusted selectors.
- 4.6 Authorization state machine and external-effect evidence:
  `BUDGET_SUBMITTING`, `DISPATCH_SUBMITTING`, `UNKNOWN`, `FAILED_TERMINAL`,
  effect-status fields, append-only evidence.
- 4.7 Component responsibilities:
  - Circuit-enforced: witness consistency and PI14–PI17 bindings.
  - Host-enforced by the Runtime Gate: PI2/PI7/PI16 equality, signature,
    time, revocation, scope/cost/depth. PI1 external-Anchor binding is not
    integrated.
  - Standalone Anchor module: signed Anchor verification and persistence; not
    consumed by the Runtime Gate.
  - Trusted services: Registry, Coordinator; Anchor deployment pending (P-2B).
  - Execution evidence: Executor admission, `execute_once`, dispatch, receipts.

## 5. Implementation

- 5.1 What is implemented: Web state machine, Runtime delegated preflight,
  Proof Gate PI2/PI7/PI16 equality, standalone Anchor protocol module,
  Registry, Executor typed admission denial, SQLite evidence store with CAS
  and monotonic triggers.
- 5.2 What is protocol design only: normative admission order text, anchor
  deployment ceremony, scope-label mapping.
- 5.3 What is deliberately unchanged: R_auth circuit, Groth16 setup, VK,
  manifest, Grant v2, public-input layout, official CLI.
- 5.4 Testing surfaces: unit, real HTTP, official Rust CLI, fault injection.

## 6. Evaluation

### E1 — Runtime delegation overhead (S1.4)

- RQ: how much latency does delegation preflight add to `prepare_task`?
- Setup: 20 warm-ups, 200 paired samples, fixed clock 1800000000, seed
  20261209, serial execution, perf_counter_ns.
- Metrics: direct median 0.1586 ms; delegated median 5.28315 ms; paired delta
  5.12185 ms; parent preflight 5.0259 ms; cold init 22.7649 ms.
- Evidence: `MEASURED` (summary.json, raw CSVs).
- Limits: single machine/build; excludes real ZKP verification, Coordinator
  network and dispatch; B2 is inside B1 and must not be added; B3 is
  HOST_GATE_ONLY.

### E2 — Security attack coverage (S1.5-P1)

- RQ: are specified delegation attacks rejected before CLI, budget and
  dispatch?
- Setup: real HTTP gateway and Runtime path; official Rust CLI toolchain is
  built/available as part of the suite; isolated Registry/revocation state;
  test-only keys.
- Metrics: 42-row matrix with 19 real-HTTP-real-CLI, 7 real-HTTP-pre-CLI,
  6 unit, 2 source, 6 blocked, 2 not verified. E2E: 35 executed / 35 passed /
  0 skipped / 0 failed. Regression: DISCOVERED=370, EXECUTED=295, PASSED=295,
  SKIPPED=75, FAILED=0.
- Evidence: `REAL_HTTP_E2E_VERIFIED` per row, `REPORTED` for the distribution.
- CLI wording: the real HTTP Runtime path is exercised, and the official CLI is
  available in the suite; the negative cases assert CLI calls = 0. This is
  evidence of pre-CLI rejection, not proof that every negative case invoked the
  CLI.
- Limits: mixed evidence levels; blocked cases remain blocked; PC-2 required a
  persisted-field tamper after real task creation.

### E3 — External-effect crash/recovery behavior (S1.5-P2)

- RQ: when a confirmation is lost after budget or dispatch, does the system
  stay safe and auditable?
- Setup: real HTTP/CLI/Coordinator; test-side fault injection at
  `after_dispatch` and at the client response boundary.
- Metrics: PC-40-B dispatch=1, state `UNKNOWN`, no redispatch, no second
  consume; PC-42 one consume, Lookup recovery to `BUDGET_CONSUMED`, one
  dispatch.
- Evidence: `REAL_HTTP_E2E_VERIFIED`; crash is a Web-processing fault, not
  proof of packet loss; no full cold-process restart.
- Limits: `UNKNOWN` remains terminal for retry; Lookup does not prove absence
  of dispatch.

### E4 — PC-40-A failure-classification refinement (S1.5-P2.1/R2)

- RQ: can a provably pre-dispatch admission denial be recorded as
  `CONFIRMED_NOT_APPLIED` without weakening unknown semantics?
- Setup: typed `DispatchAdmissionDenied` at the second `_verify_admission`;
  strict intent evidence binding (event, task ID, operation ID); real HTTP.
- Metrics: 48 E2E executed/passed; 378 regression discovered, 295 executed,
  295 passed, 83 skipped, 0 failed; resume CLI `1 → 2 → 2`; consume 1;
  dispatch 0.
- Evidence: `REAL_HTTP_E2E_VERIFIED` + `SOURCE_VERIFIED`.
- Limits: ordinary `ToolExecutionDenied` and post-dispatch failures remain
  `UNKNOWN`; `execute_e1` admission is out of scope; new evidence row is
  `NOT_VERIFIED` (local control flow).

## 7. Discussion

- Independent Registry vs embedding trust in the credential.
- Host-side Scope enforcement and the cost of duplicated semantics.
- At-most-once vs exactly-once: why conservative `UNKNOWN` is a design choice.
- Evidence granularity: control-flow facts vs cryptographic receipts.
- Portability: fixed clocks, test keys, anchor deployment assumptions.
- Engineering trade-off: richer failure classification requires typed
  exceptions at precise boundaries.

## 8. Limitations and Open Problems

- P-1: PI2 opening vs Envelope Scope consistency.
- P-2B: first Root Authorization Anchor ceremony.
- P-3: op/target label mapping.
- v1 direct-only delegation.
- No real ZKP verification, Coordinator network or dispatch latency
  measurement.
- Unverified or blocked security cases (PC-17/19/20/25/26/36 and others in the
  matrix).
- PI1 runtime binding: the standalone Anchor module exists, but consumption by
  the Runtime Proof Gate is not demonstrated; the first deployment ceremony is
  pending (P-2B).
- No production deployment evidence.

## 9. Related Work

Headings and search themes only; no citations are asserted in this phase.

- 9.1 Delegation and capability-based authorization for agents.
- 9.2 ZK proofs for credential and policy satisfaction.
- 9.3 Runtime enforcement and reference monitors.
- 9.4 Exactly-once and at-most-once semantics in distributed effect execution.
- 9.5 Auditability and failure semantics for autonomous tool use.

## 10. Conclusion

Summarize the prototype: an unchanged ZK relation plus a runtime delegation
layer with explicit trust boundaries, conservative failure semantics and
measured engineering evidence. Restate P-1/P-2B/P-3 and avoid expanding the
security claim.

## Figures and tables plan

| Item | Content | Required source evidence |
|---|---|---|
| Fig. 1 | Overall architecture: circuit, host checks, Registry/Anchor, Coordinator, Executor | Protocol design §3–§9; `web/runtime_execution.py`; `src/online_budget/agent_runtime.py` |
| Fig. 2 | Runtime authorization sequence (8-step preflight + Gate + budget + dispatch) | Protocol design §9.4/§11; `parent_delegation_runtime.py`; `web/server.py` |
| Fig. 3 | State transition and effect-evidence diagram | `web/store.py` state graph and triggers; S1.5-P2/P2.1 tests |
| Table 1 | R_auth 17 public inputs and which layer checks them | Protocol design §3.6; `native.rs`/`circuit.rs` references |
| Table 2 | PI1 circuit/Anchor boundary and PI2/PI7/PI16 Runtime binding semantics with evidence class | Protocol design §3.9, §7.6; T4a/T4b tests; `root_authorization_anchor.py` |
| Table 3 | Security evidence matrix (42 rows summarized by level) | `PC_MATRIX.csv`; S1.5-P1 report |
| Fig. 4 | Runtime overhead: direct vs delegated distributions and paired delta | `summary.json`; `prepare_task_raw.csv` |
| Fig. 5 | PC-40-A/B and PC-42 failure/recovery timeline | S1.5-P2 and P2.1-R2 test output; `PC_MATRIX_DELTA.csv` |
| Table 4 | Claim ledger summary (allowed vs prohibited wording) | `PAPER_EVIDENCE_BASELINE.md` §8 |
| Table 5 | Limitations and blocking status (P-1/P-2B/P-3) | Protocol design §14; baseline §4 |
