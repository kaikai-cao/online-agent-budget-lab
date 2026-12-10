# MANUSCRIPT_DRAFT_V0

```text
Baseline: 655eeb674a36943ad32623422bce769994ee31b7
Draft:    PAPER-PC1A-P3.2 (Sections 1–3)
Status:   FIRST DRAFT — sections 4–9 intentionally absent
```

Working title: *Runtime-Enforced Parent Delegation Around an Unchanged ZK
Authorization Relation: Design, Failure Semantics, and Evidence*

---

## 1. Introduction

Autonomous agents increasingly act on a user's behalf: they invoke tools, spend
budgets, and operate on protected resources. As these systems move from a single
agent calling a single tool to a parent agent delegating part of its authority to
a child agent, two questions become inseparable. First, is the child's action
covered by a delegation that the parent actually issued, and is that delegation
still valid now? Second, if the action consumes budget or reaches an external
tool, what does the system know about the outcome when confirmation is lost?

Existing zero-knowledge (ZK) authorization designs answer a narrower question.
They can prove that a credential chain satisfies a circuit-defined relation for a
specific request, and they can do so without revealing private attributes
[R1], [R6]. That is a substantial capability, but it is not the same as proving
that a particular parent delegated to this particular child at this time. A
proof can be valid while the delegation is forged, the child identity is
substituted, the scope is wider than what was signed, or the parent key has
already been revoked. Nor does a proof say anything about what happens after
authorization: whether budget was charged, whether a tool was dispatched, or
whether an external effect occurred.

This gap is not merely a missing feature. It is a boundary problem. The circuit
is the right place to establish its own relation; it is not the right place to
decide whether a registry record is fresh, whether a signature belongs to the
current parent, or whether a dispatch should be retried after a crash. Those
decisions require state and control flow that sit outside the proof system. If
the boundary is not made explicit, a system can easily appear to enforce more
than it actually does.

Prior work covers parts of this space. CVA formalizes agent authorization as a
cryptographically verifiable relation that binds a principal, a request, an
execution context and policy satisfaction, and reports a proof of concept [R1].
It discusses delegation conceptually, but does not report implementing or
evaluating a complete parent/child delegation chain. Delegation-chain standards
such as AIP-02 specify how authority can be attenuated along multiple hops
without an authorization server on the path [R3]; SUDP shows how a user can
authorize a bounded secret use that a custodian redeems once [R4]; and
delegatable credential constructions provide partial-attribute delegation and
revocation at the credential layer [R5]. Runtime-enforcement work takes a
different angle: Progent controls which tool calls an agent may make [R7],
MCP-Secure mediates MCP tool invocations with scoped access and approval-gated
elevation [R8], PACT constrains which arguments may be bound by untrusted data
[R9], and CaMeL/FIDES enforce information-flow policies around the model
[R10]. On the failure side, CapLease shows that durable authorization state,
rather than token representation alone, is needed to resist semantic replay,
and that preventing duplicate external effects additionally depends on an
idempotent sink [R11]. A fault-injection study of agent tool actions shows that
idempotency is not recovery: without reconciliation, crash-after-effect cases
remain ambiguous [R12].

What remains missing is a system-level account that combines three things around
an **unchanged** ZK authorization relation: (i) an authentic parent-to-child
delegation layer with an independent key registry, (ii) runtime admission checks
that bind the proof's terminal identity to the delegation, and (iii) explicit
failure semantics for budget consumption and tool dispatch. This paper studies
that combination.

**Research question.**

> How can an agent runtime enforce an authentic, currently valid Parent-to-Child
> delegation around an **unchanged** zero-knowledge authorization relation,
> while keeping trust boundaries explicit and maintaining auditable, at-most-once
> semantics when budget consumption or tool dispatch fails partway?

We answer it with ParentDelegation, a runtime layer that wraps an existing
R_auth relation. The circuit, setup, verification key and public-input layout are
reused without modification. A parent signs a canonical delegation envelope
covering the child commitment, scope, cost ceiling, allowed tools, validity
window and depth. An independent registry tracks parent agent records, key
records, revisions and revocation. At execution time, the runtime performs a
signature-first preflight, then the proof gate checks the terminal identity
bindings PI2, PI7 and PI16 against the signed envelope and the registry. Budget
consumption and dispatch are recorded as separate effect dimensions, and
failures are classified conservatively: a definite local rejection before any
dispatch may be recorded as a non-effect, while an outcome that may have reached
the external tool remains `UNKNOWN`.

The paper makes three contributions, matching the frozen contribution map.

**C1 — A runtime delegation layer with explicit trust boundaries.** We show how
an authentic, currently valid single-hop delegation can be enforced outside an
unchanged ZK relation, using a parent-signed envelope, an independent registry,
and a fixed admission order. We separate what the circuit proves, what the
runtime host checks, what trusted services assert, and what is only effect
evidence. PI2, PI7 and PI16 are checked by the host; PI1 remains a separate
anchor boundary and is not integrated into the runtime path.

**C2 — Authorization and dispatch failure semantics.** We introduce an
at-most-once model for authorization admission and dispatch. Budget and dispatch
evidence are append-only; dispatch intent is monotonic; an unresolved outcome is
terminal for retry purposes. A typed final-admission denial allows
`CONFIRMED_NOT_APPLIED` only when the rejection is provably before
`execute_once`; every weaker case falls back to `UNKNOWN`. The claim is
at-most-once authorization and dispatch, not exactly-once execution and not
sink-level duplicate-effect prevention.

**C3 — Graded evidence from implementation and experiment.** We report paired
task-preparation measurements that separate delegation preflight from the proof
gate, a 42-case attack-evidence audit with explicit evidence levels, and real
HTTP/CLI fault-injection experiments covering lost Coordinator responses and
dispatch-without-confirmation, plus a verified typed pre-dispatch rejection
test. Each claim is tied to its evidence class rather than pooled into a single
"verified" label [R13].

**Scope and non-claims.** The prototype supports direct parent-to-child
delegation only; multi-hop chains are rejected in v1. PI1 is not bound to a
deployed anchor in the current runtime path, and the first anchor deployment
ceremony has not been executed. The system has no sink oracle and no
reconciliation loop, so it cannot observe whether an external tool actually
performed an action. It does not provide exactly-once execution, does not prove
that `UNKNOWN` effects did not occur, and does not offer production latency
guarantees. The relation between the ZK credential scope and the envelope scope
remains an open boundary.

**Roadmap.** Section 2 positions the work against the literature summarized
above. Section 3 fixes the system and threat model. Section 4 presents the
design, Section 5 the implementation, and Section 6 the security analysis.
Section 7 reports the evaluation, Section 8 discusses limitations, and Section 9
concludes.

---

## 2. Related Work

Four research threads meet at the problem we study: zero-knowledge authorization
for agents, credential-based delegation, runtime enforcement of tool use, and
failure semantics for external effects. We compare them by the question each
thread answers, not by paper-by-paper summary. The comparison also marks where a
thread does not discuss a property; absence of discussion is not evidence that
the property is unsupported.

### 2.1 Zero-Knowledge Authorization for AI Agents

CVA is the closest framing to ours [R1]. It models an agent request as a
cryptographically verifiable relation among a principal, the request itself, the
execution context and policy satisfaction, and reports a proof-of-concept
implementation. Its contribution is to make the authorization statement itself
checkable without disclosing the underlying attributes. It discusses delegation
conceptually, but it does not report implementing or evaluating a complete
parent/child delegation chain, and its abstract does not report a key registry,
budget accounting, dispatch evidence or fault injection. Generic anonymous
credential systems such as zk-creds [R6] provide the cryptographic substrate for
this style of proof but do not address agent runtime behaviour at all.

The distinction matters for positioning. We do not propose another authorization
relation. The R_auth relation, its circuit, setup, verification key and public
input layout are reused unchanged. What remains outside this relation in our
setting is the runtime enforcement of delegation and the recording of
dispatch-state evidence after authorization. In that sense our work is
complementary rather than competing: a CVA-style relation could sit underneath
the runtime layer we describe, and our design would still be needed to decide
whether a given child may act on a given parent's authority now.

### 2.2 Delegation and Credential-Based Agent Authorization

Delegation has been studied mainly at the credential and chain layers. AIP-02,
an Internet-Draft rather than an adopted standard, specifies how an agent's
authority can be attenuated across multiple hops without an authorization server
on the request path [R3]. It defines per-hop budget limits and scope narrowing,
but it does not define cumulative spend accounting across a chain, and it does
not report a runtime implementation that enforces a remaining balance before
each action. That difference is concrete: a per-hop ceiling constrains what one
hop may request, whereas a cumulative ledger constrains what the whole chain has
already spent. Our v1 does not attempt the multi-hop case at all; it accepts one
parent-to-child hop and rejects deeper chains.

SUDP approaches delegation from the secret-use side [R4]. A user authorizes a
bounded use of a secret; a custodian holds the secret and releases derived
material only if a policy check succeeds; a requester redeems a single-use
authorization. The protocol reports sub-millisecond overhead and offline
verification, and it explicitly separates policy evaluation from secret release.
This is a different object from agent authorization: SUDP protects a secret, not
a tool invocation, and its redemption counter is not a budget ledger. Its
single-use redemption discipline is nonetheless instructive for our dispatch
semantics, because it illustrates how authorization consumption can be separated
from the lifetime of the presented grant.

Credential-level delegation and revocation are addressed by delegatable
attribute credentials such as the construction of Sun et al. [R5], which supports
partial attribute delegation, revocation and updates, and is evaluated at the
credential layer. Such work tells us how a child can hold a narrower credential
than its parent and how revocation propagates. It does not tell us how a runtime
should treat a credential that is valid as a signature but presented after the
parent key has been revoked, nor how runtime budget consumption should be
accounted for consistently under retries and partial failures.
Our registry and preflight exist to answer those runtime questions; they do not
replace credential-layer revocation.

Across this thread, three comparisons recur. First, multi-hop attenuation is
better specified than single-hop runtime admission; our work treats the
single-hop case rigorously and does not generalize. Second, delegation
constraints are usually expressed statically, whereas budget consumption is
dynamic and cumulative. Third, credential validity and runtime admission are
different checks: a credential can be well formed and still be unusable at a
given moment. PC-1A binds these layers by checking signature, registry state,
validity window and revocation in a fixed order before any execution, but it
does not claim to resolve the relationship between the envelope's scope and the
credential's scope, which remains an open boundary.

### 2.3 Runtime Authorization and Tool Enforcement

A second thread enforces policy at the point of tool use. Progent constrains
which tool calls an agent may make through a policy language with deterministic
enforcement, and evaluates privilege-control attacks across agent benchmarks
[R7]. MCP-Secure mediates MCP tool invocations with scoped access control,
approval-gated elevation and host-side enforcement, evaluated over a large
number of host-mediated executions [R8]. PACT adds argument-level provenance so
that capability constraints can be enforced on the data that actually reaches a
tool, rather than only on the tool name [R9]. CaMeL and FIDES take an
information-flow view, tracking how untrusted content influences model decisions
and restricting where that influence may flow [R10].

These systems share our concern with the gap between what an agent is allowed to
do and what it actually invokes. Their primary enforcement mechanisms are policy
constraints, capability checks or information-flow controls. The reviewed works
do not report the specific combination of a Parent-signed delegation envelope and
an independent Parent Key Registry used in PC-1A. A policy engine can
say "this agent may call this tool with these arguments"; it does not by itself
establish that the caller is the child named in a parent's signed delegation, or
that the parent key was valid at signing time. Conversely, a signature over an
envelope does not decide whether a particular argument is policy-compliant. Our
design combines both: a parent-signed envelope for authenticity, an independent
registry for key validity and revocation, and a runtime gate for identity binding
and admission order. We do not claim to be the first runtime enforcement system,
and we do not replace policy engines; the two layers are complementary.

A further difference is observability. Runtime enforcement work typically
assumes the mediator sees the tool call and can block it. That assumption holds
for the executor's local admission in our system, but it stops at the external
tool boundary. Once a dispatch leaves the executor, neither a policy engine nor
our gate observes the tool's internal completion. This is why Section 2.4 is a
separate thread rather than a corollary of runtime enforcement.

### 2.4 Failure Semantics and External-Effect Evidence

CapLease studies durable authorization state [R11]. Its Issue–Prepare–Commit
protocol separates a durable consumption step from the retryable work around it
and uses a stable idempotency key to close replay, retry, concurrency, crash and
semantic-replay windows. Critically, it reports that preventing duplicate
external effects also depends on an idempotent sink: durable state alone removes
some windows, but the target must still deduplicate. A fault-injection study of
agent tool actions reaches a compatible conclusion from a different direction
[R12]. Across ten fault classes and thousands of trials on two operating systems,
it observes that crash-after-effect cases are not resolved by retrying; in its
crash/replay pairs, the naive replay path produced duplicate effects in 117 of
200 pairs, while a reconciliation path produced none. The paper's title states
the lesson directly: idempotency is not recovery.

Both results shape our failure model. We distinguish three things that are easy
to conflate. A **dispatch intent** records that the runtime decided to invoke a
tool. A **dispatch-state** record captures whether the executor started the
dispatch and whether success evidence was persisted. An **external effect** is
what the tool actually did, which we cannot observe. Keeping an intent does not
mean the tool ran; losing a success record does not mean the tool did not run.

Accordingly, PC-1A exposes two explicitly different outcomes. `CONFIRMED_NOT_APPLIED`
is recorded only when the rejection is provably local and occurs before
`execute_once`, for example a final admission denial that is typed at the exact
boundary where no dispatch capability has been created. `UNKNOWN` is recorded
whenever execution may have reached the tool but confirmation was lost, including
a crash after dispatch or an unverifiable budget lookup. `UNKNOWN` is not a
synonym for failure, and it is terminal for automatic retry purposes.

The boundary is equally explicit. PC-1A has no sink oracle, no sink-side
deduplication and no reconciliation loop. It does not provide exactly-once
execution and cannot prove that a tool did not perform an action after an
`UNKNOWN` outcome. What it provides is at-most-once authorization and dispatch,
together with evidence that is sufficient to avoid unsafe retry. Closing the
remaining gap would require target-side participation of the kind CapLease and
[R12] describe; that is future work, not a capability we claim.

### 2.5 Security Assurance and Research Positioning

The final thread concerns how security claims are supported. An authorization
assurance review proposes separating a claim, the artifact that supports it, the
assumption it depends on and the evidence that the artifact behaves as claimed
[R13]. This is directly relevant to a system assembled from a circuit, a
signature layer, trusted services and effect records, because a single "verified"
label would hide which component establishes which fact. We therefore grade
claims rather than systems: source-verified behaviour, unit-test evidence,
real-HTTP pre-CLI evidence, real-HTTP plus real-CLI evidence, blocked items and
unverified items are reported separately, and a claim that lacks its required
evidence is removed rather than softened.

This discipline also determines how we present our contributions. C1 is a
runtime delegation layer with explicit trust boundaries; its evidence is the
signature-first preflight, the registry state machine and the PI2/PI7/PI16 host
checks exercised over real HTTP. C2 is a failure-semantics contribution; its
evidence is the budget and dispatch state machine, the `UNKNOWN` versus
`CONFIRMED_NOT_APPLIED` distinction, and fault-injection experiments. C3 is an
evidence contribution; its value lies in pairing a 42-case attack audit and
paired latency measurements with explicit levels, not in the raw count of tests.
None of these contributions redefines the research question, and none closes the
open boundaries around PI1, the PI2 opening, multi-hop delegation or sink-side
effects.

Taken together, the four threads leave a specific space: an unchanged ZK
relation, an authentic and current single-hop delegation, and a conservative
account of what is known after budget consumption or dispatch. Section 3 fixes
the entities and trust boundaries needed to reason about that space; Section 4
then presents the design that occupies it.

---

## 3. System Model and Threat Model

This section fixes the entities, the trust boundaries and the adversary. The
goal is not to describe every deployment detail, but to make precise which
component is trusted for which fact, so that later security claims cannot
silently cross a boundary.

### 3.1 Roles

The model has seven roles. Executor and External Tool are deliberately kept
separate: the executor decides whether a dispatch may start, while the external
tool is the party that may actually change the world. The boundary between them
is central to the failure semantics in Section 4.

| Role | Responsibility |
|---|---|
| Parent | Holds authority, issues and signs the delegation envelope. |
| Child | Receives the delegation and requests execution of a concrete action. |
| Registry | Stores parent agent records and key records, including revision, validity and revocation state. |
| Coordinator | Owns budget state; reserves and consumes budget and returns signed receipts; answers read-only lookups. |
| Runtime | Web gateway and runtime gate: verifies the delegation, enforces admission order, and persists authorization and effect state. |
| Executor | Performs the final local dispatch admission, creates a one-shot dispatch capability, and invokes the tool adapter. |
| External Tool | Receives the actual external operation. It is outside the system's control and provides no reliable effect oracle. |

### 3.2 Trust boundaries

The design assumes that the ZK circuit is sound for its own relation and that the
cryptographic primitives behave as specified. It does not assume that a valid
proof implies delegation authenticity, registry freshness, budget state or
dispatch outcome. Those are established at different layers.

| Layer | Trusted for | Not trusted for |
|---|---|---|
| ZK circuit (R_auth) | Its witness/public-input relation, including PI14–PI17 bindings, under the stated cryptographic assumptions. | Delegation authenticity, key freshness, revocation, budget, dispatch, or the PI2 opening's scope matching the envelope. |
| Runtime gate | Signature-first delegation preflight; PI2/PI7/PI16 equality; scope, cost, tool, time and depth checks; admission order. | PI1-to-anchor enforcement (not integrated); proof of external effects. |
| Anchor module | Standalone verification of signed anchor documents, trust pins, freshness and monotonic revision. | Runtime consumption: it is not wired into the gate, CLI, budget or dispatch path. |
| Registry | Agent/key records, revision, validity and revocation, within its own consistency model. | Honesty under Byzantine compromise; global freshness beyond its revision protocol. |
| Coordinator | Budget reservation/consumption and signed receipts; read-only lookup. | Whether a tool executed. A receipt proves a charge, not an effect. |
| Executor | Final local admission and one-shot dispatch capability. | Whether the external tool actually performed the operation. |
| External tool | Nothing by default. | Any guarantee of idempotency, observability or non-duplication. |

Two consequences follow. First, a valid proof plus a valid signature does not
close the PI2-opening-versus-envelope-scope question; that boundary remains open.
Second, the absence of a dispatch receipt is not evidence that no dispatch
occurred, because the tool is outside the system's observation.

### 3.3 Adversary capabilities

The adversary may control the child agent, the request content, the network
between components, and the timing of crashes. It may also attempt to influence
the parent's signing environment, but it does not obtain the parent's private key
in the base model. Concretely, the adversary can:

- **A1 — Forge or alter a delegation.** Modify any signed field, substitute a
  signature, or present a delegation signed by a different key.
- **A2 — Substitute identities.** Replace the child agent, the parent commitment,
  or the terminal execution agent with another identity that has a valid record.
- **A3 — Widen scope.** Request a tool, resource, operation or argument class that
  the signed envelope does not cover.
- **A4 — Exceed cost.** Request an amount above the delegated cost ceiling.
- **A5 — Replay stale authority.** Present an expired delegation, a delegation
  whose `not_before` has not arrived, or one whose serial has been revoked.
- **A6 — Tamper with public inputs.** Supply PI2, PI7 or PI16 values that do not
  match the signed commitment or the registry record.
- **A7 — Drop or delay responses.** Let the Coordinator consume budget but
  prevent the runtime from processing the success response.
- **A8 — Crash at an effect boundary.** Interrupt the runtime after budget
  consumption or after dispatch but before success evidence is persisted.
- **A9 — Trigger repeated authorization attempts.** Re-submit the same task or a
  semantically equivalent task after a failure, hoping to obtain a second
  consume or a second dispatch.

### 3.4 What the adversary cannot do (in this model)

The base model does not give the adversary the following capabilities. These
are explicit non-goals, not claims of invulnerability:

- Break the soundness of the ZK relation, the signature scheme, the hash
  function or the randomness of the proof system.
- Compromise the Registry or Coordinator as a Byzantine party, or roll back
  their persisted state arbitrarily.
- Obtain root on the runtime host, read process memory, or mount OS-level
  side-channel attacks.
- Control the external tool's implementation or force it to be idempotent.
- Observe the external tool's internal state through a trusted oracle.
- Compromise the parent's signing key or the anchor authority's private key.

A host-level attacker who can rewrite the runtime's database or intercept all
local calls is outside the model. The paper studies protocol-level and
boundary-level behaviour, not full host integrity.

### 3.5 Security objectives

The design aims at five objectives. Section 6 argues each one against the
adversary above and states what remains unproven.

- **O1 — Authentic delegation.** A delegation is accepted only when it is signed
  by the claimed parent over the exact child commitment and envelope constraints.
  This authenticates the envelope's contents; it does not prove that those
  constraints equal the scope of the ZK credential.
- **O2 — Current validity.** Expired, not-yet-valid and revoked delegations are
  rejected before execution.
- **O3 — Identity binding.** PI2, PI7 and PI16 must match the signed envelope and
  the registry records before the verifier, budget or dispatch is reached. This
  is a host-side equality check; equivalence between the PI2 opening and the
  delegation envelope scope is **not** established (open boundary).
- **O4 — At-most-once authorization and dispatch.** The system does not
  automatically retry after a possibly effective operation, and a second
  authorization attempt cannot silently produce a second consume or dispatch.
- **O5 — Auditable uncertainty.** When the outcome may have occurred but cannot
  be confirmed, the system records `UNKNOWN` rather than inventing success or
  failure.

### 3.6 Non-goals

The paper does not claim: exactly-once external effects; sink-side deduplication;
multi-hop delegation; PI1 enforcement against a deployed anchor; a formal
soundness proof of the composed system; production performance; or resistance to
a compromised host, registry or coordinator. These exclusions are revisited in
Section 8.

---

*Sections 4–9 are intentionally omitted from this revision. Citations use
the verified identifiers from `RELATED_WORK_MATRIX_V1.md`; no new references are
introduced.*
