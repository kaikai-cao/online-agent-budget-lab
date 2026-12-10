# PAPER_OUTLINE_V1

```text
Baseline: e4dd3e19c31cbb86267be4d443da8a198cd2b0f3
Supersedes: PAPER_OUTLINE_V0.md (frozen P0)
Companion: CONTRIBUTION_EVIDENCE_MAP_V1.md
Status: STRUCTURE FROZEN FOR DRAFTING
```

## 0. Working title and research question

**Title (working):**
*Runtime-Enforced Parent Delegation Around an Unchanged ZK Authorization
Relation: Design, Failure Semantics, and Evidence*

**Research question (verbatim from P1):**

> How can an agent runtime enforce an authentic, currently valid Parent-to-Child
> delegation around an **unchanged** zero-knowledge authorization relation,
> while keeping trust boundaries explicit and maintaining auditable, at-most-once
> semantics when budget consumption or tool dispatch fails partway?

Three sub-questions:

- RQ1 (boundary): which facts are established by the circuit, by the runtime
  host, by trusted services, and by effect evidence?
- RQ2 (cost): what does delegation preflight add to task preparation, measured
  separately from real ZK verification and Coordinator network time?
- RQ3 (failure): under lost confirmations, what can the system prove, what must
  remain `UNKNOWN`, and does it avoid unsafe retry?

## 1. Argument chain (chapter-to-chapter logic)

```text
S1 gap: ZK proves a relation, not delegation authenticity or effect outcome
  ↓
S2 prior work: CVA/AIP/SUDP/Progent/CapLease/R12 cover parts, not the boundary
  ↓
S3 model: principals, Registry, Coordinator, Runtime, Executor, external tool
  ↓
S4 design: envelope + registry + admission order + budget/dispatch state
  ↓
S5 implementation: what exists, what is reused unchanged, what is not wired
  ↓
S6 analysis: why each attack/failure window is rejected or kept UNKNOWN
  ↓
S7 evaluation: overhead + mixed-evidence attack audit + crash/recovery
  ↓
S8 limits: PI1, P-1, P-2B, P-3, single-hop, no sink oracle
  ↓
S9 conclusion: bounded claims only
```

Every chapter must end by naming which claim in the evidence map it supports.
No chapter may introduce a claim absent from `CONTRIBUTION_EVIDENCE_MAP_V1.md`.

## 2. Section blueprint

### 1. Introduction

**Goal.** Establish the gap between a ZK authorization proof and the runtime that
executes an agent action; state RQ and three contributions; state non-claims.

**Key claims.**

- K1: A ZK proof over a credential relation does not authenticate who delegated
  to whom, nor whether a delegation is current, nor what happened to budget or
  dispatch.
- K2: The gap can be closed at the runtime host without changing the circuit,
  setup, VK or public-input layout.
- K3: Partial failures require explicit effect semantics, not optimistic retry.

**Logic.** End with a one-paragraph roadmap that mirrors the argument chain.

**Related work to cite.** R1 CVA (closest ZK framing), R3 AIP-02, R4 SUDP
(delegation mechanics), R7 Progent, R8 MCP-Secure (runtime enforcement), R11
CapLease, R12 Idempotency Is Not Recovery (failure semantics).

**PC-1A evidence.** None new; cite the evidence map and forward-reference S7.

**Limitations to disclose up front.** Single-hop v1; PI1 not integrated; no
exactly-once; no sink observation.

### 2. Background and Related Work

**Goal.** Give the minimum background and position the work; do not re-run the
literature survey.

**Key claims.**

- K4: Prior ZK agent-authorization work (CVA) formalizes the relation but does
  not report a complete runtime delegation chain.
- K5: Delegation-chain standards (AIP-02) and secret-use protocols (SUDP) cover
  multi-hop/secret mechanics but not ZK authorization or dispatch evidence.
- K6: Runtime enforcement work (Progent, MCP-Secure, PACT, CaMeL/FIDES) is
  policy/provenance oriented, not cryptographic delegation.
- K7: Durable-consumption and recovery work (CapLease; R12) is the closest on
  replay and effect uncertainty, but neither addresses ZK delegation.

**Logic.** Move from ZK → delegation → runtime enforcement → durable effects;
each subsection ends with the exact gap PC-1A fills.

**Related work.** R1–R13 from `RELATED_WORK_MATRIX_V1.md`. R2 Lineage stays
uncited until a DOI is supplied; if still unresolved at submission, state that a
supplied reference could not be verified and omit it.

**PC-1A evidence.** None; this chapter is positioning only.

**Limitations.** `NOT_REPORTED` must be stated as absence of discussion, never as
proof of absence. The table must retain evidence-level marks.

### 3. System Model and Threat Model

**Goal.** Fix principals, components, trust assumptions and attacker capability.

**Key claims.**

- K8: The model has seven roles: Parent, Child, Registry, Coordinator, Runtime
  (Web + Gate), Executor, External Tool. Executor and External Tool are distinct
  trust subjects; the boundary between them is part of the paper's contribution.
- K9: Trust is asymmetric: the circuit is trusted for its relation; the Registry
  for key state; the Coordinator for budget; the Executor for local admission;
  the external tool is untrusted and unobserved.
- K10: The attacker may forge signatures, substitute identities or commitments,
  widen scope, exceed cost, replay expired/revoked credentials, tamper with PI
  inputs, drop responses, or crash the Web process at effect boundaries.

**Logic.** Define each component's "can prove" and "cannot prove" column; this
table is reused in S6.

**Related work.** R1 (principal/request/context binding), R3 (attenuation),
R11 (durable admission), R12 (interrupted effects).

**PC-1A evidence.** `docs/research/PAPER_PC_1A_PARENT_DELEGATION_PROTOCOL_DESIGN.md`;
`web/store.py` state graph; `web/runtime_execution.py` component roles.

**Limitations.** No Byzantine Registry/Coordinator model; single host; no
hardware-rooted runtime.

### 4. Design

**Goal.** Present the mechanism, not the code listing.

**Key claims.**

- K11: The parent-signed envelope carries child commitment, scope, cost, tools,
  validity, depth and revocation serial.
- K12: Admission is signature-first; pre-signature fields are untrusted
  selectors.
- K13: The Gate checks PI2/PI7/PI16 equality; PI1 remains a separate Anchor
  boundary.
- K14: Budget and dispatch are tracked as separate effect dimensions with
  monotonic intent.
- K15: Failure classification distinguishes definite local non-effect from
  `UNKNOWN` after an effect may have occurred.

**Logic.** Envelope → Registry → admission order → budget → dispatch → failure
classification. Each subsection names the failure it prevents.

**Related work.** R1 (relation framing), R3 (per-hop budget limits), R5
(delegation/revocation credential), R11 (Issue–Prepare–Commit analogue), R12
(why idempotency is not recovery).

**PC-1A evidence.** `src/online_budget/parent_delegation.py`,
`parent_registry.py`, `parent_delegation_runtime.py`, `agent_runtime.py`
(`RuntimeProofGate`), `web/store.py` (triggers), `executor.py`
(`DispatchAdmissionDenied`).

**Limitations.** PI1 not wired; v1 depth = 1; no cumulative multi-hop budget
accounting.

### 5. Implementation

**Goal.** State exactly what was built, what was reused unchanged, what is not
integrated.

**Key claims.**

- K16: R_auth, Groth16 setup, VK, manifest, Grant v2 and PI layout are unchanged.
- K17: The delegation layer is implemented in Python around the existing Web
  gateway, Runtime service, Coordinator client and Rust Proof CLI.
- K18: The Anchor protocol module exists but is not consumed by the Runtime Gate.
- K19: Effect evidence is persisted in SQLite with CAS transitions and monotonic
  triggers.

**Logic.** Reused → added → deliberately not wired. This ordering prevents
reviewers from assuming a monolithic new system.

**Related work.** R7/R8 (host-side enforcement), R11 (durable state).

**PC-1A evidence.** `src/online_budget/root_authorization_anchor.py` docstring;
`web/server.py`; `web/store.py`; `tests/test_root_authorization_anchor.py`.

**Limitations.** Test keys only; no production anchor; no cross-language
delegation verifier beyond the existing Gate.

### 6. Security Analysis

**Goal.** Argue security properties by attack class; separate circuit, host,
trusted service and evidence claims.

**Key claims.**

- K20: Invalid parent signatures, identity substitutions, scope/cost violations,
  expiry, revocation and not-yet-valid credentials are rejected before CLI,
  budget and dispatch (evidenced by PC-1..PC-14, PC-28, PC-30).
- K21: PI2/PI7/PI16 mismatches are rejected before verifier, consume and
  dispatch (PC-10/11/12; plus typed identity tests).
- K22: PI1-to-deployed-Anchor enforcement is **not** claimed.
- K23: Post-dispatch uncertainty remains `UNKNOWN`; `ExecutionReceipt FAILED`
  does not imply no dispatch.
- K24: A final local admission denial, provably before `execute_once`, may be
  recorded as `CONFIRMED_NOT_APPLIED`; any weaker evidence falls back to
  `UNKNOWN`.

**Logic.** One subsection per attack family; each ends with "what this does not
prove".

**Related work.** R3/R4/R5 (delegation/revocation), R7/R8/R9/R10 (runtime
enforcement), R12 (uncertainty).

**PC-1A evidence.** `PC_MATRIX.csv` (42 rows), `tests/test_web_runtime_http_e2e.py`,
`tests/test_runtime_parent_delegation_gate.py`,
`tests/test_web_authorization_state_machine.py`.

**Limitations.** Mixed evidence levels; blocked cases (PC-17/19/20/25/26/36);
no formal machine-checked proof.

### 7. Evaluation

**Goal.** Report measurements and experiments with explicit scope.

**Key claims.**

- K25: Delegation preflight dominates measured `prepare_task` cost: direct
  median 0.1586 ms, delegated 5.28315 ms, paired delta 5.12185 ms, parent
  preflight 5.0259 ms (n=200 pairs, 20 warm-ups, fixed clock).
- K26: The 42-case matrix contains 19 real-HTTP+real-CLI, 7 real-HTTP pre-CLI,
  6 unit, 2 source-only, 6 blocked, 2 unverified.
- K27: After a real Coordinator charge and a Web response-processing crash, a
  signed Lookup receipt restores `BUDGET_CONSUMED` and the task completes with
  one consume and one dispatch.
- K28: After a real dispatch with lost success evidence, restart keeps `UNKNOWN`
  and does not redispatch; re-authorization returns 409.
- K29: A typed admission denial yields `FAILED_TERMINAL` with
  `CONFIRMED_NOT_APPLIED`, CLI `1 → 2 → 2`, consume 1, dispatch 0.

**Logic.** E1 overhead → E2 attack coverage → E3 failure/recovery → E4
classification refinement. Every experiment states what it does **not** measure.

**Related work.** R11 (replay/crash comparisons), R12 (fault injection numbers),
R13 (claim/evidence discipline).

**PC-1A evidence.** `experiments/s1_4_runtime_benchmark/results/`,
`experiments/s1_5_pc1a_t5_security_coverage/`,
`experiments/s1_5_pc1a_t5_effect_failure_coverage/`,
`experiments/s1_5_pc1a_pc40a_failure_classification/`.

**Limitations.** One machine/build; real ZKP verification, Coordinator network
and dispatch latency not measured; no second-machine replication; no sink oracle.

### 8. Discussion and Limitations

**Goal.** Convert limitations into a research agenda rather than hiding them.

**Key claims.**

- K30: The boundary between circuit and runtime is the actual design object; PI1
  shows how easily that boundary can be overstated.
- K31: At-most-once authorization/dispatch is a deliberate choice. A robust
  exactly-once external-effect guarantee generally requires sink-side
  idempotency or deduplication, transactional coordination, or an equivalent
  target-side mechanism; sink participation alone is not sufficient.
- K32: Evidence granularity matters: control-flow facts, signed receipts and
  sink observations are different evidence classes.

**Logic.** Design trade-offs → open boundaries → future work.

**Related work.** R1, R11, R12, R13.

**PC-1A evidence.** Cross-reference S6/S7; no new data.

**Limitations to state explicitly.** PI1 runtime binding; P-1 (PI2 opening vs
envelope scope); P-2B (first anchor ceremony); P-3 (scope-label mapping);
single-hop; no sink oracle; no cross-machine replication.

### 9. Conclusion

**Goal.** Restate the bounded contribution and future work.

**Key claims.** K33: A runtime delegation layer around an unchanged ZK relation
is feasible and measurable; its failure semantics are conservative and
auditable; three boundaries remain open.

**Must not appear.** First-work claims, exactly-once, full ZK/delegation binding,
production guarantees.

## 3. Cross-section consistency rules

1. Every "verified" statement names its evidence class or points to the evidence
   map.
2. The 42-case matrix is always described by its level distribution, never as
   "all real HTTP".
3. "Delegation" in CVA is described as conceptual discussion, not as a complete
   evaluated chain.
4. PC-1A evidence wording uses **authorization/dispatch at-most-once** and
   **dispatch-state evidence**, never sink-level duplicate-effect prevention.
5. PI1 is described as "standalone module, not integrated into the Runtime Gate".
6. Any change to a claim requires updating `CONTRIBUTION_EVIDENCE_MAP_V1.md`
   first.

## 4. Figure and table plan (updated from V0)

| Item | Placement | Content | Evidence |
|---|---|---|---|
| Fig. 1 | S3 | Components and trust boundaries | protocol design; `web/runtime_execution.py` |
| Fig. 2 | S4 | Admission sequence and effect states | protocol design §9.4/§11; `web/store.py` |
| Fig. 3 | S7 | Direct vs delegated latency distributions | S1.4 summary + raw CSV |
| Table 1 | S2 | Related-work comparison (10 dimensions) | `RELATED_WORK_MATRIX_V1.md` |
| Table 2 | S4 | PI2/PI7/PI16 bindings and PI1 boundary | `agent_runtime.py`; T4a/T4b tests |
| Table 3 | S6 | 42-case evidence distribution | `PC_MATRIX.csv` |
| Table 4 | S7 | Failure/recovery scenarios and outcomes | S1.5-P2/P2.1 artifacts |
| Table 5 | S8 | Open boundaries and consequences | evidence baseline §4 |
