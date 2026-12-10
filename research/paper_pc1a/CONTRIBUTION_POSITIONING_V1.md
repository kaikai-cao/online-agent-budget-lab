# Contribution Positioning V1

```text
Baseline: 525fa1de83621e3a5008e4587790a92ef5a0c42b
Companion: research/paper_pc1a/RELATED_WORK_MATRIX_V1.md
Status:    V1 — positioning constraints for drafting
```

## 1. Revised research question

> How can an agent runtime enforce an authentic, currently valid Parent-to-Child
> delegation around an **unchanged** zero-knowledge authorization relation,
> while keeping trust boundaries explicit and maintaining auditable, at-most-once
> semantics when budget consumption or tool dispatch fails partway?

Sub-questions:

1. Which facts are established by the circuit, which by the runtime host, which
   by trusted services, and which are only effect evidence?
2. What latency does delegation preflight add, measured separately from real ZK
   verification and Coordinator network time?
3. When an external effect may or may not have occurred, does the system remain
   conservative, auditable and non-redispatching?

## 2. Candidate titles

1. *Runtime-Enforced Parent Delegation Around an Unchanged ZK Authorization
   Relation: Design, Failure Semantics, and Evidence.*
2. *From Proof to Effect: Delegation Enforcement and At-Most-Once Failure
   Semantics for Tool-Using Agents.*
3. *Where the Circuit Ends: Trust Boundaries and Effect Evidence in
   Cryptographically Authorized Agent Delegation.*

Preferred: title 1. It states the layer (runtime), the non-claim (unchanged ZK
relation) and the empirical content (failure semantics and evidence).

## 3. Contributions (ranked, maximum three)

### Contribution 1 — A runtime delegation layer with explicit, defended boundaries

**Prior work.** CVA [R1] formalizes a ZK authorization relation for agents but
does not report a Parent/Child delegation envelope, registry or runtime
admission. AIP-02 [R3] and SUDP [R4] address delegation/secret-use mechanics but
not ZK authorization. Progent [R7] and MCP-Secure [R8] enforce tool policies but
not cryptographic delegation authenticity.

**PC-1A.** A Parent-signed envelope plus an independent Parent Key Registry,
verified in a fixed admission order, with host-side PI2/PI7/PI16 equality and a
single-hop (`path_depth=1`) policy. The R_auth circuit, setup, VK and public-input
layout are unchanged.

**Cannot claim.**

- Not the first ZK agent authorization (CVA).
- Not the first agent delegation or delegation-chain design (AIP-02, SUDP).
- Not the first runtime tool enforcement (Progent, MCP-Secure, PACT).
- Not a new SNARK, relation or formal soundness proof.
- Not full PI binding: PI1 is not integrated into the Runtime Gate.

**Minimum evidence.** Implemented preflight + real-HTTP tests showing
signature/registry/identity/scope/cost/time/revocation rejection before CLI,
budget and dispatch. **Status:** available (`SOURCE_VERIFIED`,
`REAL_HTTP_E2E_VERIFIED`).

### Contribution 2 — At-most-once authorization and dispatch with explicit effect evidence

**Prior work.** CapLease [R11] establishes durable authorization state and
replay resistance, and conditions duplicate-effect prevention on an idempotent
sink. Idempotency Is Not Recovery [R12] shows idempotency and reconciliation are
different requirements.

**PC-1A.** Separate append-only evidence for budget and dispatch, monotonic
dispatch intent, terminal `UNKNOWN`, and a typed `DispatchAdmissionDenied` that
permits `CONFIRMED_NOT_APPLIED` only when the rejection is provably before
`execute_once`. Strict intent-evidence binding (event, task ID, operation ID)
prevents over-classification; any mismatch falls back to `UNKNOWN`. The claim is
at-most-once **authorization admission and dispatch**, not exactly-once and not
sink-level duplicate-effect prevention. Two evidence classes must stay separate:
**dispatch-state evidence** (what PC-1A persists about intent, execution and
local rejection) and **sink-observed effect evidence** (what the external target
confirms). PC-1A provides the former only; it has no sink observation.

**Cannot claim.**

- Not exactly-once execution, and not duplicate-effect prevention at the sink.
- Not durable-consumption novelty (CapLease).
- Not recovery in the sense of R12: no sink oracle, no reconciliation loop, no
  target-side idempotency.
- Not a proof that `UNKNOWN` effects did not occur.

**Minimum evidence.** Real HTTP + real Coordinator + CLI tests for: budget
charged then admission denied; dispatch executed then evidence lost; Coordinator
charge then Web crash then signed Lookup recovery; one consume and at most one
dispatch. **Status:** available for the tested paths
(`REAL_HTTP_E2E_VERIFIED`); general exactly-once **not available**.

### Contribution 3 — An empirical evidence package with graded claims

**Prior work.** The Authorization Assurance Review [R13] argues for linking
claim scope, obligations, enforcement, evidence and residual assumptions; CVA
[R1] offers a PoC but not a mixed-evidence attack audit.

**PC-1A.** (a) Paired `prepare_task` benchmark (200 samples, 20 warm-ups, fixed
clock/seed) separating direct vs delegated preparation and separately measuring
Parent preflight; (b) a 42-case attack matrix with six evidence levels; (c) real
HTTP/CLI failure and recovery experiments; (d) a claim ledger with prohibited
wording.

**Cannot claim.**

- Real ZKP verification cost; S1.4 used a `HOST_GATE_ONLY` spy.
- Production latency guarantees from one machine/build.
- That all 42 attack cases were exercised over real HTTP and the official CLI;
  the matrix is mixed.
- End-to-end task latency: `prepare_task` excludes Gate, budget and dispatch.

**Minimum evidence.** Raw samples, manifests, environment records, rerunnable
scripts, reproducible SHA256 fixtures. **Status:** available; missing a
second-machine replication and real cryptographic verification timing.

## 4. Prohibited statements

1. "First zero-knowledge agent authorization." (CVA exists.)
2. "First agent delegation / first delegation chain." (AIP-02, SUDP, others.)
3. "First runtime enforcement for agents." (Progent, MCP-Secure, PACT, CaMeL.)
4. "Exactly-once execution."
5. "The delegation certificate is fully bound to the ZK credential." (P-1 open.)
6. "PI1 is enforced against a deployed Root Authorization Anchor at runtime."
   (Module exists; integration not demonstrated; P-2B open.)
7. "The scope-label mapping is formalized end to end." (P-3 open.)
8. "Multi-hop delegation is supported." (v1 is direct-only.)
9. "All 42 PC cases passed real HTTP." (Mixed evidence levels.)
10. "Real ZK verification costs 0.03 ms." (Spy is `HOST_GATE_ONLY`.)
11. "~5 ms is the production authorization overhead."
12. "Budget Lookup proves the tool did not execute."
13. "The system recovers from arbitrary crashes." (Tested windows are limited.)
14. "Sink-side idempotency is provided." (Explicitly open.)

## 5. Open boundaries

| Boundary | Status | Consequence for claims |
|---|---|---|
| PI1 Runtime binding (Anchor module → Gate) | Not integrated; P-2B open | Do not claim integrated PI1 enforcement |
| P-1: PI2 opening vs Envelope Scope | Blocked (PC-26/36) | Do not claim full ZK/delegation binding |
| P-2B: first Anchor deployment ceremony | Blocked | No production anchor claim |
| P-3: `op`/`target` → circuit ID mapping | Blocked (PC-17/20) | No formal label-mapping claim |
| External sink idempotency | Not implemented | No duplicate-effect prevention claim; at-most-once only |

## 6. Minimum evidence per contribution and current gaps

| Contribution | Minimum evidence | Available | Missing |
|---|---|---|---|
| C1 | Source + real-HTTP negative tests for signature, registry, identity, scope, cost, time, revocation, depth | Yes | PI1 integration; multi-hop (out of scope) |
| C2 | Real HTTP + real Coordinator + CLI failure/recovery; evidence rows; no-redispatch test | Yes for tested windows | Full cold-process restart; sink oracle; reconciliation |
| C3 | Raw samples, manifests, environment, rerunnable scripts, claim ledger | Yes | Second machine; real ZK verification timing; Coordinator network timing; dispatch timing |

## 7. Positioning judgment

**Choice: systems security evaluation with an implementation contribution**
(empirical systems security), not a pure engineering case study and not a
protocol-design paper.

Reasons:

1. The main object is a running system whose behaviour is measured: real HTTP,
   real Coordinator charging, official Rust CLI, fault injection and crash
   recovery. That is evaluation, not a deployment narrative.
2. The design contribution is real but bounded: an unchanged ZK relation wrapped
   by a runtime delegation layer with explicit boundaries. Calling it a "new
   protocol design" would overstate it; calling it "just engineering" would
   understate the adversarial evidence.
3. The closest neighbors occupy distinct spaces: CVA formalizes the relation,
   CapLease covers durable consumption, Idempotency Is Not Recovery covers
   reconciliation. PC-1A's defensible space is the boundary accounting and
   at-most-once authorization/dispatch evidence around a reused ZK relation.
4. A pure case-study framing would invite "so what?" questions; a formal-methods
   framing would be unsupported because there is no machine-checked model. The
   empirical systems-security framing matches the evidence actually collected.

Resulting paper contract: claim exactly what the claim ledger allows, mark mixed
evidence levels explicitly, and keep PI1/P-1/P-2B/P-3 plus sink idempotency as
open boundaries rather than contributions.
