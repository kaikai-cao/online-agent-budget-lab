# MANUSCRIPT_DRAFT_V0

```text
Baseline: 655eeb674a36943ad32623422bce769994ee31b7
Draft:    PAPER-PC1A-P3.9-R4 (Sections 1–9, front matter)
Status:   FIRST DRAFT — abstract, keywords and references added; awaiting review
```

Working title: *Runtime-Enforced Parent Delegation Around an Unchanged ZK
Authorization Relation: Design, Failure Semantics, and Evidence*

---

## Abstract

Zero-knowledge authorization can prove that an agent request satisfies a
circuit-defined relation without revealing private attributes, but it does not
establish that a parent issued a child's delegation, that the delegation is still
valid at runtime, or what happened when an external effect's confirmation was
lost. We study a runtime layer built around an unchanged relation: the same
circuit, Groth16 setup, verification key and seventeen public inputs are reused,
while a signed ParentDelegation envelope, an independent key registry and an
ordered admission preflight are enforced on the host. Verification is followed by
separate budget consumption and dispatch, each with its own evidence dimension; a
typed final-admission denial is classified as a confirmed non-dispatch only under
exact evidence binding, while any ambiguous dispatch outcome remains `UNKNOWN` and
is not automatically retried. Delegated task preparation adds about 5.1 ms to a
0.16 ms direct median on one host and build. A 42-case audit mixes real HTTP and
CLI, pre-CLI, unit, source, blocked and unverified evidence. Fault-injection
experiments examine signed-budget-receipt recovery after a Web-side
response-processing crash (PC-42), lost post-dispatch success evidence (PC-40-B)
and a narrowly evidenced pre-dispatch admission denial (PC-40-A). The design does not provide exactly-once external effects, sink-side
idempotency or reconciliation; PI1 integration, the PI2 opening-to-scope
equivalence, production anchor deployment and the label-to-circuit mapping remain
open, and delegation is single-hop.

**Keywords:** zero-knowledge authorization; AI agent security; delegated
authorization; runtime enforcement; authorization state machine; failure
semantics; effect evidence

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
[R9], and CaMeL and FIDES enforce information-flow policies around the model
[R10], [R14]. On the failure side, CapLease shows that durable authorization
state, rather than token representation alone, is needed to resist semantic
replay, and that preventing duplicate external effects additionally depends on
an idempotent sink [R11]. A fault-injection study of agent tool actions shows that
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

Table 1 summarises the comparison across the ten dimensions used in this chapter.
Symbols follow the frozen matrix: ● means discussed and evaluated, ◐ discussed
only, ○ not discussed, and ? marks an entry that remains unresolved.

**Table 1.** Related work against the ten comparison dimensions. `R2` is retained
as unresolved and is not scored.

| Work | ZK auth. | Deleg. | Multi-hop | Privacy | Runtime | Budget | Durable | Dispatch evid. | Sink idem. | Fault inj. |
|---|---|---|---|---|---|---|---|---|---|---|
| R1 CVA | ● | ◐ | ○ | ◐ | ◐ | ○ | ○ | ○ | ○ | ○ |
| R2 Lineage | ? | ? | ? | ? | ? | ? | ? | ? | ? | ? |
| R3 AIP-02 | ○ | ● | ● | ◐ | ◐ | ● (per-hop) | ○ | ○ | ○ | ○ |
| R4 SUDP | ○ | ◐ | ○ | ◐ | ● | ◐ | ● | ○ | ○ | ◐ |
| R5 Sun et al. | ● | ● | ◐ | ● | ○ | ○ | ○ | ○ | ○ | ○ |
| R6 zk-creds | ● | ○ | ○ | ● | ○ | ○ | ○ | ○ | ○ | ○ |
| R7 Progent | ○ | ○ | ○ | ○ | ● | ○ | ○ | ○ | ○ | ○ |
| R8 MCP-Secure | ○ | ○ | ○ | ○ | ● | ○ | ◐ | ○ | ○ | ○ |
| R9 PACT | ○ | ○ | ○ | ○ | ● | ○ | ○ | ◐ | ○ | ○ |
| R10 CaMeL | ○ | ○ | ○ | ◐ | ● | ○ | ○ | ○ | ○ | ○ |
| R14 FIDES | ○ | ○ | ○ | ◐ | ● | ○ | ○ | ○ | ○ | ○ |
| R11 CapLease | ○ | ◐ | ○ | ○ | ● | ● | ● | ◐ | ● | ● |
| R12 Idempotency | ○ | ○ | ○ | ○ | ● | ○ | ◐ | ● | ● | ● |
| R13 Assurance Review | ○ | ○ | ○ | ○ | ◐ | ○ | ○ | ◐ | ○ | ○ |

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
and restricting where that influence may flow [R10], [R14].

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

## 4. Design

### 4.1 Design overview

ParentDelegation sits between an existing zero-knowledge authorization relation
and the runtime that executes an agent action. The relation answers whether a
credential satisfies a circuit-defined predicate for a request. ParentDelegation
and its runtime preflight determine whether this child may act on this parent's
authority now. A separate authorization state machine records what the system
knows about budget consumption and dispatch, while the external tool's actual
effect remains unobserved.

The seven roles from Section 3 divide the work as follows. The parent issues and
signs a delegation envelope. The child submits a task that references the stored
envelope. The registry supplies parent agent records, key records, revision and
revocation state. The coordinator owns budget and returns signed receipts. The
runtime, a web gateway plus a runtime gate, verifies the delegation, fixes the
admission order and persists authorization state. The executor performs the final
local dispatch admission and creates a one-shot dispatch capability. The external
tool receives the operation and is not observed by the system.

![Figure 1](figures/fig1_system_trust_boundaries.svg)

**Figure 1.** Components and trust boundaries. The parent signing authority and
the deployment-pinned registry keys form one boundary; the runtime host, which
performs the delegation preflight and the host-side PI2/PI7/PI16 comparisons,
forms another. The R_auth relation and the Rust proof CLI are reused unchanged.
The anchor module is drawn as implemented but not wired: PI1 remains outside the
runtime gate. The external tool is shown separately because its effect is not
observed by the system.

A task moves through five stages:

```text
issuance:  parent signs envelope -> stored as the task's credential_wire
admission: signature-first preflight -> identity binding -> gate decision
budget:    reserve/consume at the coordinator -> signed receipt
dispatch:  intent -> final local admission -> execute_once -> tool call
evidence:  budget status, dispatch status and audit trail persisted
```

Two separations define the design. First, the circuit and the runtime are
distinct: the circuit is not modified, and the runtime does not claim to prove
what the circuit proves. Second, authorization state, dispatch state and external
effect are distinct: recording that a charge occurred does not imply that a tool
ran, and recording that a dispatch started does not imply that the tool finished.
Section 4.5 turns this second separation into explicit states.

The web gateway is the only component that reads the stored credential. A task
record carries the delegation id, the assigned agent id, the requested cost and
the operation name, while the envelope itself is stored once as the task's
`credential_wire`. Envelopes are never accepted from the HTTP request body. This
prevents a caller from substituting a different delegation at request time and
makes the preflight's `delegation_id` binding a comparison against persisted
state rather than against client input.

### 4.2 The ParentDelegation envelope

The envelope is a canonical, domain-separated structure signed by the parent key.
Its fields fall into five groups:

- **Identity.** `delegation_id`, `delegation_serial`, `parent_agent_id`,
  `parent_agent_commitment`, `parent_key_id`, `child_agent_id`,
  `child_agent_commitment`, `child_terminal_credential_commitment`.
- **Root binding.** `root_id`, `root_authorization_commit`.
- **Scope.** `scope` with `op`, `target`, `resource` and an optional `role`, plus
  `tool_name` and `tool_schema_hash`.
- **Depth and policy.** `path_depth`, `max_depth`, `remaining_depth`,
  `policy_version`.
- **Validity and cost.** `cost_cap`, `issued_at`, `not_before`, `expires_at`,
  `credential_nonce`.

The signature covers the canonical encoding of these fields under a fixed domain
and schema version. The child commitment ties the envelope to a specific child
agent, and `child_terminal_credential_commitment` ties it to the terminal
credential that the proof will present. This is what allows the gate to compare a
proof's terminal identity against a signed value rather than against an
unauthenticated request field.

In v1, `path_depth` is one: a parent delegates directly to a child, and deeper
chains are rejected by the preflight. The envelope nonetheless carries
`max_depth` and `remaining_depth` so that the rejection is explicit rather than
implicit. `root_id` and `root_authorization_commit` are carried and signed, but
they are not checked against a deployed root anchor; that boundary is discussed
in Section 4.4 and remains open.

The signature establishes that the claimed parent authorised these exact
constraints. It does not establish that these constraints are equivalent to the
scope of the ZK credential presented later. The two scopes are related by
construction, not by a proof, and the equivalence is an open boundary rather than
a claimed property.

### 4.3 Parent key registry

The registry is a signed, revisioned document plus a local revocation store. A
`ParentKeyRegistry` instance contains a monotonic `revision`, an
`authority_key_id`, an `issued_at`/`valid_until` window, and three record sets:
agent records (agent id, ZK subject id, commitment), key records (agent id, key
id, public key, `not_before`, `not_after`, `revoked_at`) and registry revocations
(parent agent, parent key, delegation serial, revocation time).

At runtime the verifier is configured with a pinned trust configuration: the
registry authority key, an expected digest, a maximum age and a state directory.
Validation proceeds in a fixed order. The registry signature, revision and
freshness are checked against the trust configuration; envelope parsing and the
compound `(parent_agent_id, parent_key_id)` lookup follow only after that
succeeds. The parent key must be valid at issuance and at verification time, and
both key-wide revocation (`revoked_at`) and serial-level revocation are checked
against the revocation store. The revision is persisted so that a rollback to an
older registry document is rejected rather than silently accepted.

Two boundaries are explicit. First, the registry is trusted for key state, not
for honesty under Byzantine compromise; Section 3 already excludes that case.
Second, the anchor that would authorise the registry's own trust root in a
production deployment has not been deployed. The standalone anchor module can
verify a signed anchor document, its trust pins, freshness and monotonic
revision, and it is unit tested, but it is not consumed by the runtime gate, the
CLI, the budget or the dispatch path. Provisioning the first deployment anchor
remains an open item.

### 4.4 Runtime admission and identity binding

Admission is signature-first. Untrusted request fields are selectors until the
parent signature verifies; only then are they used to bind the stored task to the
envelope. The ordered preflight is:

1. deployment trust configuration present, credential wire present, delegation
   id available, runtime time valid;
2. registry trust, revision, freshness and revocation-store integrity;
3. envelope parse, compound-key lookup, parent signature, key validity at
   issuance and now, key and serial revocation;
4. stored `delegation_id` equal to the envelope and to the task's record;
5. delegation self time window (`not_before`, `expires_at`, issuance skew);
6. parent agent record and parent commitment match the registry;
7. child agent record, child commitment, runtime profile `agent_id` and
   `subject_id` match the registry, and the registry commitment equals the
   terminal commitment derived from the profile subject;
8. scope, cost cap, tool name and tool schema hash match the signed values.

Failures at any step return a typed denial and do not reach the proof CLI, the
coordinator or the executor. This ordering is the mechanism behind the
pre-CLI attack cases in Section 7.

After the delegation is trusted, the runtime gate performs three host-side
equality checks on the proof's public inputs:

- **PI2** — the proof's `terminal_credential_commitment` must equal the signed
  `child_terminal_credential_commitment`;
- **PI7** — the proof's `parent_agent_commit` must equal the parent commitment
  recorded in the registry;
- **PI16** — the proof's `terminal_exec_agent_commit` must equal the Child
  AgentRecord commitment, which the preflight has already checked against
  `AgentCommit(Runtime Profile.subject_id)`.

These are byte-level comparisons performed by the host before the verifier,
budget or dispatch is reached. They are not circuit constraints, and they do not
prove that the PI2 opening corresponds to the envelope's scope. That equivalence
is the P-1 boundary: the gate checks a commitment, not the opening's semantics.
The gate is also not a PI1 check. `_check_root_id` compares a resource-edge root
identifier with a configured `trusted_root_id`; it does not compare the R_auth
PI1 value with a deployed anchor. PI1 therefore remains outside the runtime path.

The R_auth relation itself is unchanged: same circuit, same setup, same
verification key, same public-input layout. The design adds checks around the
relation, not inside it.

Figure 2 relates the admission order to the authorization state machine. Table 2
records which public inputs the gate touches and what each check does and does
not establish.

![Figure 2](figures/fig2_admission_effect_states.svg)

**Figure 2.** (a) The signature-first admission sequence: a typed denial at any
step returns before the proof CLI, the coordinator or the executor is reached.
(b) The authorization state machine and the two effect-evidence dimensions.
`UNKNOWN` is terminal for automatic retry; `CONFIRMED_NOT_APPLIED` is reserved for
a local rejection with exact evidence binding. The two dimensions are recorded
separately, and neither is an observation of the external effect itself.

**Table 2.** Public-input bindings touched by the runtime gate. Only PI2, PI7 and
PI16 are host-side equality checks.

| PI | Bound object | Checked where | Boundary |
|---|---|---|---|
| PI1 | Root authorization anchor | not checked by the runtime gate | standalone module; P-2B open |
| PI2 | `terminal_credential_commitment` | host-side equality before verification | commitment only; P-1 open |
| PI7 | `parent_agent_commit` | host-side equality before verification | registry binding |
| PI16 | `terminal_exec_agent_commit` | host-side equality before verification | child identity binding |

### 4.5 Budget consumption and dispatch failure semantics

Budget and dispatch are modelled as separate effect dimensions, each with its own
status and evidence. `UNKNOWN` is a state of the authorization attempt;
`budget_effect_status` and `dispatch_effect_status` remain separate
effect-evidence fields and are not interchangeable.

Budget has three relevant states: not started, submitting, and consumed. A
consumption produces a signed receipt bound to the operation id. If the runtime
crashes after the coordinator charged but before the receipt was persisted, the
task remains in `BUDGET_SUBMITTING`; on restart the runtime performs a read-only
lookup bound to the stored operation id. A valid receipt restores
`BUDGET_CONSUMED` with `CONFIRMED_APPLIED` only when no dispatch intent has been
recorded. If a dispatch intent already exists, recovery leaves the authorization
attempt in `UNKNOWN`, because the dispatch outcome cannot be safely inferred and
resumed. A missing receipt, an invalid signature, an operation-id mismatch or a
lookup failure also leaves the state `UNKNOWN`, and a previously confirmed budget
effect is never downgraded to a weaker status. The system never infers "not
charged" from a missing response, and it never issues a second consumption to
resolve the ambiguity.

Dispatch has a monotonic intent. Before any execution the intent is
`NOT_ATTEMPTED`; once the runtime decides to dispatch it becomes
`INTENT_RECORDED`, and a store-level trigger forbids regression to
`NOT_ATTEMPTED`. The executor then performs a final local admission, creates a
one-shot dispatch capability and calls `execute_once`, which invokes the tool
adapter.

Three outcomes are distinguished:

- **Definite local non-effect.** If the final admission rejects before
  `execute_once`, no capability has been created and no tool call can have
  occurred. The executor raises a typed denial at exactly that boundary. The
  runtime records `FAILED_TERMINAL`, keeps `budget_effect_status` at
  `CONFIRMED_APPLIED`, and sets `dispatch_effect_status` to
  `CONFIRMED_NOT_APPLIED`. This classification is applied only when the intent
  evidence belongs to the current task and operation and when no successful or
  unknown dispatch evidence exists; otherwise the runtime falls back to
  `UNKNOWN`.
- **Ambiguous after dispatch.** If the process fails after `execute_once` may
  have run, or after dispatch but before success evidence is persisted, the task
  becomes `UNKNOWN` with `dispatch_effect_status=UNKNOWN`. `UNKNOWN` is not a
  claim that the tool did not run.
- **Definite completion.** With persisted dispatch success evidence the task
  reaches `COMPLETED`.

`UNKNOWN` is terminal for retry purposes. A re-authorization of the same task is
rejected; the system does not automatically re-dispatch, and it does not perform
a compensating action. This is at-most-once authorization and dispatch. The
design has no sink oracle, no sink-side deduplication and no reconciliation
loop, and it does not claim exactly-once external effects.

Every state transition is written with a compare-and-set against the expected
state, and effect changes append audit records rather than overwriting earlier
ones. A rejected admission, a lookup result and an uncertain terminal therefore
leave a trail that can be inspected after the fact. That trail records what the
runtime decided and persisted; it does not record what the external tool did.
The distinction is what allows the security analysis in Section 6 to reason about
safety without relying on an observation the system does not possess.

### 4.6 Design rationale and security boundaries

Four choices follow from the boundary analysis.

*Keep the ZK relation unchanged.* Reusing the circuit avoids a new setup and
keeps the existing verification story intact. It also makes the contribution
falsifiable: any enforcement we claim must be visible outside the relation, in
the host checks and in the state machine.

*Enforce delegation in the runtime.* Registry freshness, key validity,
revocation, child identity and tool schema are stateful facts. They cannot be
established by a signature over a credential alone, and they change after
issuance. A runtime layer is the only place where they can be checked at the
moment of action.

*Separate authorization, dispatch and external effect.* A single "success"
flag would conflate a charge, a dispatch decision and an observed effect. Three
states allow the system to say precisely what it knows and to avoid the unsafe
inference that a missing receipt means no effect.

*Treat recovery as evidence-gated, not as re-execution.* When the outcome is
uncertain, re-running is the risky action. The design therefore prefers a
terminal `UNKNOWN` with an audit trail over an automatic retry that might
duplicate an effect.

Supported by implementation and experiment: signature-first preflight and its
ordered rejections; registry revision, freshness and revocation checks; host-side
PI2/PI7/PI16 equality; single-hop depth rejection; budget receipt persistence and
lookup-based recovery; monotonic dispatch intent; typed pre-dispatch
non-effect classification; terminal `UNKNOWN` without re-dispatch.

Open boundaries: PI1 is not bound to a deployed anchor; the PI2 opening is not
proven equivalent to the envelope scope; multi-hop delegation is not supported;
the external tool is not observed and no sink-side deduplication exists. Section
6 analyses what these boundaries imply for each security objective, and Section 8
states them as limitations rather than as future capabilities already present.

---

## 5. Implementation

This section states what was built, what was reused unchanged, and what is
deliberately not wired into the execution path. It follows the order
**reused → added → deliberately not wired**, so that the runtime layer is read as
an addition around an existing system rather than as a replacement for it.

### 5.1 Implementation overview

The prototype runs on a single host. A Python web gateway exposes a token-guarded
HTTP API and binds to a loopback address only; task, delegation and authorization
records live in a local SQLite database. A runtime execution service loads
server-side runtime profiles, and each proof verification runs the existing Rust
proof CLI as one bounded subprocess. The parent-delegation layer is implemented
entirely in Python around these components. The artifacts are listed below with
their status; the list is not a numbered table.

- **Web gateway** (`web/server.py`): token-guarded HTTP API, record storage and
  the authorization endpoint; reused and extended.
- **Runtime execution service** (`web/runtime_execution.py`): loads runtime
  profiles and orchestrates preflight, gate, CLI, budget and executor; added.
- **Proof CLI adapter** (`web/proof_cli.py`): one Rust process per verification
  with fixed input, output and time bounds; added.
- **Coordinator client** (`src/online_budget/client.py`): signed budget
  reserve/consume and read-only lookup; reused.
- **R_auth relation and proof CLI**
  (`experiments/p2_5_1_b3_3_1_auth_scope_chain`, Rust adapter): 17-input
  relation and Groth16 proof; reused unchanged.
- **ParentDelegation codec** (`src/online_budget/parent_delegation.py`): canonical
  encoding, domain separation and Ed25519 sign/verify; added.
- **Parent key registry** (`src/online_budget/parent_registry.py`): agent and key
  records, revision and revocation store; added.
- **Delegation preflight** (`src/online_budget/parent_delegation_runtime.py`):
  ordered admission checks and the trusted identity context; added.
- **Proof gate** (`src/online_budget/agent_runtime.py`): PI2/PI7/PI16 host
  comparisons, PI14–PI17 bindings and the VK-set pin; reused and extended.
- **Executor** (`src/online_budget/executor.py`, `execution_store.py`): final
  admission, one-shot capability and a single execution record; reused and
  extended.
- **Authorization state** (`web/store.py`, `web/server.py`): states,
  compare-and-set transitions, effect evidence and recovery; added.
- **Root anchor module** (`src/online_budget/root_authorization_anchor.py`):
  standalone anchor verification; added, not wired.

A delegated authorization proceeds in one pass. The gateway accepts
`POST /tasks/{id}/authorize` with only `arguments` and `proof_bundle`; agent
identity, root, cost, grants and gate configuration come from the server-side
runtime profile. The gateway reads the persisted `credential_wire` of the task and
calls the runtime execution service. The service runs the delegation preflight,
constructs the trusted identity context, invokes the proof gate, starts the Rust
CLI subprocess, forwards a verified result to the coordinator client for budget
consumption, and passes the receipt to the executor. The executor performs its
final admission and records the execution; the gateway persists the resulting
authorization state and effect evidence. No step in this chain accepts identity,
scope, cost or grant material from the request body.

Deployment assumptions are explicit. The prototype uses test signing keys, a
local registry wire file, a local revocation state directory and operator-pinned
authority keys supplied through the parent-delegation configuration; it is not a
production PKI deployment. The registry is a file plus a local store rather than a
networked directory service, and the coordinator and executor are local services
on the same host.

### 5.2 Reusing the existing ZK authorization stack

The authorization relation is not rebuilt. The R_auth circuit, its Groth16
setup, its verification key, the proof manifest and its signer pin, the Grant v2
and Execution Grant structures, and the 17-public-input layout are the artifacts
that already existed and are consumed as they are. No new SNARK, circuit or
trusted setup is introduced, and the Rust sources that define the relation and
the CLI are not modified; the Python adapter only repeats the CLI's numeric
limits and protocol version as constants.

The delegated path extends the gate rather than the relation. The inherited gate
bindings remain in force, and the delegated gate adds the three host-side
comparisons described in Section 6.4 outside the circuit. Because the circuit is
unchanged, its public-input positions keep their original meaning: PI2, PI7 and
PI16 are compared by the host against signed or registered commitments, and they
are not turned into new constraints.

Evidence for reuse is the pinned source tree itself, together with the real
proof-CLI end-to-end suite and the 19 matrix rows that execute over real HTTP with
the official CLI. Those runs exercise the unchanged relation; they are not
evidence for any relation that this work would have added.

### 5.3 Parent delegation runtime implementation

The delegation layer consists of three Python modules. `parent_delegation.py`
defines the envelope, encodes it as canonical TLV under the domain string
`P2_5_1_PARENT_DELEGATION_V1`, rejects non-canonical UUIDs and field elements,
and implements Ed25519 signing and verification over the encoded signed message.
The same module fixes the v1 depth policy at construction and decode time: an
envelope whose `path_depth` is not 1, whose `max_depth` is not 1, or whose
`remaining_depth` is not 0 is rejected, so deeper delegation cannot be
represented in an accepted envelope.

`parent_delegation_runtime.py` loads the deployment trust configuration, derives
the trusted registry for the current time, runs the ordered preflight and returns
a context containing the verified envelope plus the parent and child agent
records. The preflight checks the parent signature through the compound key
lookup, the key's validity at issuance and at admission, key and serial
revocation, the envelope's own validity window, the delegation-id binding to the
stored task, parent and child identity, the runtime profile mapping, scope, cost
cap, tool name and tool schema hash. Each rejection carries a stable code, and no
rejection reaches the CLI, the coordinator or the executor.

`web/runtime_execution.py` is the integration point. Its `prepare_task` method
calls the preflight when a delegation is present, converts the resulting records
into the three trusted identity values consumed by the gate, and returns a
prepared task. The gate in `agent_runtime.py` then compares PI2, PI7 and PI16
against those values and verifies PI14–PI17 against trusted runtime bindings
before the CLI process is started. The gateway stores the returned authorization
state; it does not re-derive identity from the request.

This implementation covers the checks listed above. It does not implement PI1
binding, and it does not verify that the scope inside the PI2 opening equals the
envelope scope; both remain outside the code path, as Sections 6.3 and 6.4 state.
The corresponding tests are `tests/test_parent_delegation.py`,
`tests/test_parent_registry.py`, `tests/test_runtime_parent_delegation_gate.py`
and `tests/test_agent_runtime.py`.

### 5.4 Registry and runtime admission

The registry module stores agent records and key records. An agent record carries
the agent identifier, its commitment and the zero-knowledge subject identifier;
a key record carries the public key, its validity window and an optional
revocation timestamp. A registry object also carries a revision, an issuance
window and serial-level revocation entries. The wire is signed by a pinned
authority key, and the acceptance routine verifies that signature, the pin's own
expiry, the registry window, the 300-second maximum age, revision monotonicity
against persisted state, and the integrity digest of the revocation store. The
registry is re-read for each delegated authorization rather than cached.

Admission follows the order implemented in the preflight: trust configuration and
credential presence, registry acceptance, envelope parse and signature, key and
serial revocation, delegation-id binding, envelope validity, parent identity,
child identity and profile mapping, scope, cost, tool and schema. Only after this
sequence does the proof gate run, and only after the gate does the coordinator
consume budget and the executor admit the dispatch.

The registry here is a software component with a file-backed wire and a local
SQLite revocation store. Authority is established by operator-pinned public keys,
not by a production certificate hierarchy; the first production root-anchor
ceremony is not part of this implementation (Section 5.6). v1 accepts a single
parent-to-child hop, and the depth fields are validated when the envelope is
constructed or decoded.

### 5.5 Budget, dispatch and persistent effect state

Authorization state is persisted in SQLite with a compare-and-set discipline. Each
attempt carries a state, a monotonically incremented version, a budget effect
status and a dispatch effect status. Transitions are applied only when the
expected state and version match, so two writers cannot move an attempt twice.
The budget and dispatch dimensions are separate columns, and the effect log is an
append-only table: row-level triggers reject updates and deletes, and a dispatch
trigger prevents the dispatch status from regressing to `NOT_ATTEMPTED`.

For the current deterministic, side-effect-free local demonstration tool,
`ExecutionStore.execute_once` runs the tool callback and persists its execution
record and signed receipt within one `BEGIN IMMEDIATE` transaction keyed by the
operation id. A matching retry reads the durable receipt rather than invoking the
callback again. This transaction pattern is explicitly limited to local functions
without external side effects; it is not suitable for network/API tools and does
not establish external-effect deduplication. A rejection at the final
admission boundary is raised as a typed `DispatchAdmissionDenied`, which the
gateway may convert into `FAILED_TERMINAL` with `CONFIRMED_NOT_APPLIED` under the
narrow conditions given in Section 6.6. Any weaker case is recorded as `UNKNOWN`.
After a crash during budget submission, the gateway performs a read-only lookup
against the coordinator, accepts a receipt only when its operation id matches the
stored attempt, and restores `BUDGET_CONSUMED` only when no dispatch intent has
been recorded.

These records describe what the runtime decided and persisted. A confirmed budget
status is a receipt for a charge; a dispatch status records whether a dispatch was
intended or started. Neither is a record of what the external tool did. This
separation is implemented in the schema and enforced by the triggers, not only by
convention. Tests are `tests/test_web_authorization_state_machine.py`, the
fault-injection experiments PC-40-A/B and PC-42, and the real-HTTP end-to-end
suite.

### 5.6 Deliberately unintegrated components

`root_authorization_anchor.py` implements the standalone Anchor protocol layer:
canonical wire encoding and decoding, verification of the signed anchor against
pinned authority keys, freshness and monotonic revision checks, conflict
detection and persistent anchor state. The module deliberately does not
reimplement Poseidon; the commitment is produced by the existing Rust helper. Its
docstring states the boundary directly: it does not implement the runtime gate,
the CLI, budget, dispatch, web endpoints, the parent key registry or parent
delegation.

Three facts follow and should not be merged. First, the standalone anchor module
is implemented and tested (`tests/test_root_authorization_anchor.py`). Second, PI1
integration into the runtime proof gate is not implemented: the gate does not
consume the anchor module, and its root check compares the bundle's resource-edge
root identifier with a configured root, which is a different comparison. Third,
the production anchor deployment ceremony has not been completed (P-2B), so even
the standalone module has been exercised only with locally generated anchors.

The same discipline applies to the rest of the prototype. There is no multi-hop
delegation path, no sink adapter with an idempotency contract and no
reconciliation loop. The coordinator is used for budget state and signed receipts,
not as an effect oracle. These absences are implementation facts, not planned
capabilities, and Section 6 treats them as boundaries on what the system
establishes.

---

## 6. Security Analysis

### 6.1 Security goals and analysis method

This section argues the five objectives fixed in Section 3.5 against the
adversary of Section 3.3. It is not an inventory of mechanisms. For each
objective we state the intended property, the adversary capability that
threatens it, the enforcement point, the evidence class and the residual
limitation that survives enforcement. The order follows the objectives rather
than the code layout, because one code path can serve two objectives while
leaving different residuals, and because a mechanism that looks strong in
isolation may depend on a trusted party that the objective does not assume.

Evidence is graded rather than pooled. `SOURCE_VERIFIED` means the behaviour was
read from the pinned source tree; `TEST_VERIFIED` means a unit or integration
test asserts it; `REAL_HTTP_E2E_VERIFIED` means the case was exercised through
the real gateway, runtime, coordinator and executor, with the official proof CLI
where stated. `BLOCKED` and `NOT_VERIFIED` items are reported as such and are
never counted as passed. A case that was not executed is not evidence that the
attack is impossible.

| Objective | Adversary | Enforcement point | Evidence | Residual |
|---|---|---|---|---|
| O1 authentic delegation | A1 | signature-first preflight | real HTTP pre-CLI, unit | signature covers envelope, not credential scope (P-1) |
| O2 current validity | A5 | registry trust, key and envelope windows, revocation | real HTTP, unit | trusted registry; anchor ceremony pending (P-2B) |
| O3 identity binding | A2, A6 | host PI2/PI7/PI16 equality | real HTTP, unit | host-level comparison, not a circuit constraint |
| O4 at-most-once | A3, A4, A9 | scope/cost checks, intent, capability, CAS | mixed | at-most-once authorization and dispatch only |
| O5 auditable uncertainty | A7, A8 | effect evidence, terminal `UNKNOWN` | fault injection | `UNKNOWN` is not a non-effect observation |

Two boundaries cut across all five rows and are stated once. First, the circuit
enforces its own relation and nothing about delegation: placing a host check next
to a verifier does not move that check inside the circuit. Second, the system
never observes the external tool: no state record becomes an observation of what
the tool did. Each subsection returns to these boundaries where the objective
touches them.

### 6.2 Authentic delegation (O1)

**Intended property.** A delegation is accepted only when it is signed by the
claimed parent key over the exact child commitment and envelope constraints, and
only when the accepted envelope is the one stored for the task.

**Enforcement.** The envelope is a canonical TLV structure prefixed with the
domain string `P2_5_1_PARENT_DELEGATION_V1`; the parent signs the encoded signed
message with Ed25519 and the wire appends the 64-byte signature. The decoder
rejects non-canonical UUIDs, non-canonical field elements and any encoding that
does not round-trip, so a valid signature cannot be attached to a structure the
verifier would read differently from the signer. At admission the runtime selects
the key by the pair (`parent_agent_id`, `parent_key_id`) from the already-trusted
registry, verifies the signature, and only then treats envelope fields as
selectors for the remaining checks. The stored `delegation_id` is compared with
the envelope and the task record after this point, not before. The web gateway
never accepts an envelope from the HTTP request body; it reads the single
persisted `credential_wire`, so a caller cannot substitute a delegation at
request time.

**Attack paths and checkpoints.** A1 covers modification of any signed field,
signature substitution and presentation of a delegation signed by another key.
Modification breaks the signature and is rejected as `PARENT_SIGNATURE_INVALID`
before scope, cost, identity or tool checks run. A substituted key resolves to a
different `KeyRecord`, and verification fails against that key. A substituted
envelope cannot enter through the request body; a task whose stored wire carries
a different `delegation_id` is rejected as `DELEGATION_ID_MISMATCH`.
Non-canonical encodings are rejected at decode.

**Evidence.** Signature, delegation-id and envelope-substitution cases are part
of the preflight unit suite and of the pre-CLI rows of the 42-case matrix; they
are rejected before the proof CLI, the coordinator or the executor is reached.

**Residual.** A signature establishes that the holder of `parent_key_id` signed
this byte string. It does not establish that the scope in the envelope equals the
scope inside the ZK credential; that is the P-1 boundary. It also does not
survive compromise of the parent key, which is outside the base model. The
mapping from web `op` and `target` labels to circuit identifiers is not frozen
(P-3), so scope enforcement is meaningful at the label level that the envelope
signs, not as a statement about circuit identifiers.

### 6.3 Current validity and revocation (O2)

**Intended property.** A delegation that is expired, not yet valid, signed by a
key outside its validity window, or revoked is rejected before any execution.

**Enforcement.** Three clocks are checked in a fixed order. The registry is
accepted only through a deployment-pinned authority key: pins come from the
operator configuration, never from the registry wire, the HTTP request or agent
CRUD. The registry signature is verified; a pinned key past its own `not_after`
is rejected; the registry must satisfy `issued_at <= now < valid_until` and must
not exceed `MAX_REGISTRY_AGE` of 300 seconds. The accepted revision is persisted
atomically with a digest, and a later read rejects a lower revision
(`REGISTRY_REVISION_ROLLBACK`) or the same revision with a different digest
(`REGISTRY_DIGEST_CONFLICT`), so a restart cannot silently accept an older
registry. Revocation state lives in a store whose persisted integrity digest is
validated on construction, so a corrupted store fails closed rather than
appearing empty. The registry wire is re-read for each delegated authorization
instead of being cached indefinitely.

Within that trusted registry the parent key must have been valid at issuance and
must be valid now, and the key must not carry a revocation timestamp that has
passed, either in the registry record or in the persisted revocation store. The
delegation serial is checked against serial revocations in both places. The
envelope's own `not_before` and `expires_at` are checked, with a 60-second skew
allowance for `issued_at`.

**Attack paths and checkpoints.** A5 covers expired, not-yet-valid and revoked
presentations. Each maps to a distinct rejection: `CREDENTIAL_EXPIRED`,
`CREDENTIAL_NOT_YET_VALID`, `CREDENTIAL_ISSUED_IN_FUTURE`,
`PARENT_KEY_EXPIRED`, `PARENT_KEY_NOT_YET_VALID`, `PARENT_KEY_REVOKED`,
`DELEGATION_REVOKED` and `REGISTRY_STALE`. None of these paths reaches the
verifier, the coordinator or the executor.

**Evidence.** Revision rollback, digest conflict and revocation-store integrity
are covered by unit tests; expired, not-yet-valid and revoked delegations are
covered over real HTTP in the 42-case matrix.

**Residual.** The registry is a trusted service. The protocol does not resist a
Byzantine registry, and freshness is bounded by `MAX_REGISTRY_AGE` and by how
quickly a revocation becomes visible; a deployment that delays registry updates
widens the window, which is a deployment property rather than a protocol
guarantee. Root-authority authenticity currently rests on deployment-pinned
registry keys. A standalone anchor module verifies signed anchor documents,
trust pins, freshness and monotonic revision, but it is not consumed by the
runtime gate, the CLI, the budget path or dispatch, and the first production
anchor ceremony has not been executed (P-2B). For the same reason O2 says nothing
about PI1: the runtime does not compare the circuit's root authorization
commitment with a deployed anchor.

### 6.4 Identity binding (O3)

**Intended property.** A proof is accepted only when the terminal identity it
commits to is the child named by the signed envelope and recorded in the
registry, and when the parent commitment in the proof is the parent that signed.

**Enforcement.** The preflight establishes a chain of equalities before the
verifier is invoked: the parent agent record and commitment equal the envelope
fields; the child agent record equals the task's assigned agent and the runtime
profile's `agent_id`; the profile's `subject_id` equals the registry
`zkp_subject_id`; the envelope's child commitment equals the registry commitment;
and `AgentCommit(profile.subject_id)` equals that same registry commitment. The
proof gate then performs three byte-level comparisons on the public inputs: PI2
equals the signed `child_terminal_credential_commitment`, PI7 equals the registry
parent commitment, and PI16 equals the child agent-record commitment that the
preflight has already tied to the profile subject. All three run after the
delegation is trusted and before the verifier, the coordinator and the executor
are reached.

**Attack paths and checkpoints.** A2 covers identity substitution and A6 covers
public-input tampering. A child swap is rejected as `CHILD_MISMATCH` or
`CHILD_COMMITMENT_MISMATCH`; a profile-to-registry mismatch is
`AGENT_SUBJECT_MISMATCH`; a parent mismatch is `PARENT_COMMITMENT_MISMATCH`; and
substituted proof values are rejected as `PI2_MISMATCH`, `PI7_MISMATCH` or
`PI16_MISMATCH` before the proof verifier is called.

**Evidence.** The identity chain is covered by T4a tests and the PI2 binding by
T4b; identity and PI substitution cases appear in the 42-case matrix, including
real-HTTP executions.

**Residual.** These are host-side equalities. They do not become circuit
constraints because they run next to the verifier, and they check a commitment,
not the semantics of its opening. In particular, PI2 equality does not prove that
the credential scope inside the opening equals the envelope scope (P-1). The gate
is also not a PI1 check: `_check_root_id` compares the bundle's resource-edge
root identifier with a configured root, which is not a comparison of
`root_authorization_commit` against an anchor. PI1 therefore remains outside the
runtime path.

### 6.5 At-most-once authorization and dispatch (O4)

**Intended property.** The system does not automatically retry after an operation
that may have taken effect, and a second submission of the same authorization
cannot silently produce a second consume or a second dispatch.

**Enforcement.** Three layers must be separated, because O4 covers only the first
two. An *authorization attempt* is the state-machine record; a *dispatch
decision* is the runtime's intent to invoke the tool; an *external effect* is
what the tool did. Intent is monotonic: before execution it is `NOT_ATTEMPTED`,
it becomes `INTENT_RECORDED` when the runtime decides to dispatch, and a
store-level trigger forbids regression to `NOT_ATTEMPTED`. The executor performs
a final local admission and raises a typed `DispatchAdmissionDenied` at the exact
boundary before the one-shot capability is created; the capability is bound to
the executor, the tool-call binding digest and the budget receipt digest, and can
be consumed once. Every authorization transition is a compare-and-set against
the expected state and version, so concurrent or replayed writers cannot move an
attempt twice. `COMPLETED`, `FAILED_TERMINAL` and `UNKNOWN` are terminal;
resubmitting a task in a terminal state returns HTTP 409 with
`AUTHORIZATION_IN_TERMINAL_STATE`, and resubmitting while in flight returns the
existing attempt rather than starting a new consume.

**Attack paths and checkpoints.** A9 covers repeated submissions after failure.
A completed task returns the stored result without a new consume; an in-flight
task returns its current attempt; a terminal task is refused. A rejection at the
typed final-admission boundary is recorded as `FAILED_TERMINAL` with
`CONFIRMED_NOT_APPLIED`; a failure after `execute_once` may have started is
recorded as `UNKNOWN` and is not retried.

**Evidence.** Fault-injection experiments cover the typed pre-dispatch rejection
(PC-40-A), the loss of success evidence after a real dispatch (PC-40-B) and the
recovery of a signed budget receipt after a web-side crash (PC-42); the
real-HTTP suite executes 48 cases with no failures at the delivered revision.

**Residual.** The property is scoped to one authorization attempt. The system
does not prevent a client from submitting a different task that the parent has
separately authorized, and it does not prevent the same operation from being
performed twice outside this path. It has no sink oracle, no sink-side
deduplication and no reconciliation, so it cannot show that an external effect
occurred at most once; [R11] and [R12] make the same point from the durable-state
and fault-injection sides. What is claimed is at-most-once authorization and
dispatch, not exactly-once execution.

### 6.6 Auditable uncertainty (O5)

**Intended property.** When an outcome may have occurred but cannot be confirmed,
the system records `UNKNOWN` rather than inventing success or failure.

**Enforcement.** Budget and dispatch are separate effect dimensions with separate
status fields, backed by append-only evidence rows that reject update and delete.
The budget status distinguishes `NOT_ATTEMPTED`, `INTENT_RECORDED`,
`CONFIRMED_APPLIED` and `UNKNOWN`; the dispatch status additionally admits
`CONFIRMED_NOT_APPLIED`. Recovery after a crash during budget submission is a
read-only lookup bound to the stored operation id. A verified receipt with a
matching operation id establishes `CONFIRMED_APPLIED` and restores
`BUDGET_CONSUMED` only when no dispatch intent has been recorded. If a dispatch
intent already exists, the attempt becomes `UNKNOWN`, because the dispatch
outcome cannot be inferred from budget evidence and must not be resumed. A
missing receipt, an invalid signature, an operation-id mismatch or a lookup error
also produce `UNKNOWN`, and a previously confirmed effect is never downgraded.

`CONFIRMED_NOT_APPLIED` has a deliberately narrow admission condition: the
attempt is `DISPATCH_SUBMITTING`, the budget is `CONFIRMED_APPLIED`, dispatch is
`INTENT_RECORDED`, the intent evidence names the exact task and operation, and no
successful or unknown dispatch evidence exists. Any mismatch falls back to
`UNKNOWN`. This is why the classification applies only to a typed local rejection
before `execute_once`, and not to a generic execution failure.

**Attack paths and checkpoints.** A7 covers a consumed budget whose response is
lost; A8 covers a crash after dispatch. Neither can be converted into a
non-effect claim: a missing response is not evidence of no charge, and a failed
execution receipt is not evidence of no dispatch. `UNKNOWN` is terminal for
automatic retry, so ambiguity is not resolved by trying again.

**Evidence.** PC-40-A/B and PC-42 exercise these paths over real HTTP; PC-42
additionally records one consume and one dispatch across recovery.

**Residual.** `UNKNOWN` is a state of the authorization attempt, not an
observation of the external tool; the attempt's uncertainty is precisely a
statement that the effect is unobserved. PC-42 simulates a web
response-processing crash over the same environment rather than a full
cold-process restart, so the recovery evidence is narrower than crash-safe
recovery. The audit trail records what the runtime decided and persisted, not
what the tool did.

### 6.7 Security limitations

The objectives above are constrained by four open boundaries and one
architectural choice. Each delimits a claim rather than merely qualifying it.

- **P-1 — PI2 opening versus envelope scope.** Host-side PI2 equality binds the
  proof input to the signed commitment. It does not prove that the credential
  scope inside the opening equals the envelope scope. O1 and O3 therefore
  support envelope-scope enforcement, not credential-scope enforcement.
- **P-2B — Root Authorization Anchor deployment.** The anchor module verifies
  signed documents, but it is not wired into the runtime and the first
  production ceremony has not run. Authority authenticity currently rests on
  deployment-pinned registry keys, and PI1 is not enforced at runtime.
- **P-3 — Scope label mapping.** The mapping from web `op` and `target` labels to
  circuit identifiers is not frozen. Scope checks are meaningful for the labels
  the envelope signs; they are not a statement about circuit-level identifiers.
- **Single-hop delegation.** Only direct parent-to-child delegation is accepted;
  deeper paths are rejected. Nothing in this section supports chained
  attenuation, and the budget model is per attempt rather than cumulative across
  hops.
- **No sink participation.** The system has no sink oracle, no idempotency
  contract with the tool and no reconciliation loop. O4 and O5 are therefore
  statements about authorization and evidence, not about external effects.

These boundaries also fix what the section does not claim. It does not claim
exactly-once execution, absence of duplicate external effects, resistance to a
compromised host, registry or coordinator, or a formal soundness proof of the
composition. The evidence is system-level and graded: some behaviour is
source-verified, some is unit-tested, some is exercised over real HTTP with fault
injection, and some remains blocked. Taken together, the objectives support a
bounded statement: around an unchanged ZK relation, PC-1A rejects forged, stale
and mis-bound delegations before execution, and it refuses to invent an outcome
when the external effect is unknown.

---

## 7. Evaluation

This section evaluates the implementation in Section 5 through four evidence
groups: E1 runtime delegation overhead, E2 attack-coverage evidence, E3 budget and
dispatch failure/recovery, and E4 the later refinement of one admission-denial
classification. The experiments are the committed artifacts of the project; no
new experiment was run for this manuscript.

### 7.1 Experimental setup and evidence scope

The evaluation combines a paired latency benchmark with three security
experiments. E1 measures `prepare_task` with and without a delegation on one
machine. E2 audits 42 attack cases and assigns each an evidence level. E3 reports
fault-injection runs for a lost budget response and for a dispatch whose success
evidence was lost. E4 reports a later refinement of the classification of a final
local admission denial. E2 and E3/E4 come from different phases and are never
pooled into a single pass count.

The benchmark environment is recorded in the committed artifacts: an Intel Core
i7-14700 (28 logical processors), a Windows 11 build recorded in
`results/environment.json`, Python 3.14.7, cryptography 50.0.2 and OpenSSL 4.0.3.
Timing uses `time.perf_counter_ns()` under a fixed clock of `1800000000`, a fixed
seed of `20261209`, 20 warm-up samples per group and 200 measured samples per
group. Direct and delegated runs are paired with randomized order inside each
pair. The benchmark imports the frozen runtime modules without modification and
uses isolated fixtures with test-only deterministic keys; cold component
initialization of 22.7649 ms is recorded separately and excluded from the warm
samples.

The chapter-level evidence grades are defined in Section 6.1. The
benchmark-specific labels used below (`OBSERVED`, `ASSERTED_BY_TEST`,
`SOURCE_VERIFIED` and `NOT_MEASURED`) follow the terminology of the S1.4
benchmark artifacts and describe the provenance and scope of the measurements.
`OBSERVED` refers to raw samples in the
`*_raw.csv` files, `ASSERTED_BY_TEST` to negative controls and unit assertions,
`SOURCE_VERIFIED` to behaviour read from the pinned modules, and `NOT_MEASURED` to
quantities the experiments did not time. Real proof-system verification,
Coordinator network latency and tool dispatch latency are not measured anywhere in
this chapter.

*Claims supported: none directly; this subsection fixes the evidence scope for
K25–K29 and C3.1–C3.4.*

### 7.2 Runtime delegation overhead (E1)

The benchmark measures a single-hop delegation. `prepare_task` covers task
preparation and the delegation preflight; it excludes proof-gate verification,
budget consumption and dispatch.

Median and p95 values over the 200 pairs are:

| Measurement | Median | p95 |
|---|---|---|
| Direct `prepare_task` | 0.1586 ms | 0.2176 ms |
| Delegated `prepare_task` | 5.28315 ms | 5.9801 ms |
| Paired delta (delegated − direct) | 5.12185 ms | 5.8211 ms |
| Parent preflight (component of delegated) | 5.0259 ms | 5.7025 ms |

The preflight accounts for about 98% of the paired delta in this setup
(5.0259 / 5.12185). This is a statement about one measured decomposition, not a
claim that the preflight is the only possible source of overhead. The preflight
is already part of delegated `prepare_task`; the two medians must not be added
together.

Figure 3 plots the full distribution of both groups rather than summary bars.

![Figure 3](figures/fig3_prepare_task_latency.svg)

**Figure 3.** Empirical CDF of `prepare_task` latency per raw sample, direct
versus delegated (200 samples per group; horizontal axis on a log scale). Warm-up
iterations and cold initialization are excluded. Medians and p95 values shown in
the figure are read from `results/summary.json`, and
`figures/fig3_prepare_task_latency.py` recomputes them from the raw CSV before
plotting. Source data:
`experiments/s1_4_runtime_benchmark/results/prepare_task_raw.csv`. The figure
reports measured preparation time on one machine and build; it excludes proof
verification, coordinator network time and dispatch time, and it is not a
production-latency claim.

The proof gate is measured separately and is labelled `HOST_GATE_ONLY`. With the
Verifier Spy returning VALID without any cryptographic verification, the paired
delta median is 0.0046 ms (direct 0.021 ms, delegated 0.026 ms, p95 delta
0.0132 ms, 640 spy calls). This value measures host-side gate work in the spy
setup. It is not Groth16 verification time, not real ZKP verification overhead and
not end-to-end authorization latency, and it should not be compared with
proof-system benchmarks.

Six negative controls guard the benchmark: `BAD_PARENT_SIGNATURE`,
`SCOPE_VIOLATION`, `COST_EXCEEDED`, `PI2_MISMATCH`, `PI7_MISMATCH` and
`PI16_MISMATCH`. All six passed. For the three preflight cases the invalid task
was rejected before a prepared task was returned and before runtime component
initialization. For the three gate cases the experiment asserted zero verifier
invocations, zero Coordinator consume calls and zero executor dispatch calls.
These are correctness assertions, not six additional performance measurements.

The limitations are part of the result: one machine and one software
environment; no production latency guarantee; no multi-hop measurement; no
concurrency or scaling experiment; real ZKP verification, Coordinator network and
tool dispatch latency not measured; no cross-machine replication.

*Claims supported: K25 / C3.1 and C3.2.*

### 7.3 Attack-coverage evidence (E2)

The original `PC_MATRIX.csv` contains 42 cases. Table 3 gives their evidence
distribution; the six levels are not interchangeable.

**Table 3.** Evidence distribution across the 42 attack cases.

| Evidence level | Cases |
|---|---|
| `REAL_HTTP_REAL_CLI_VERIFIED` | 19 |
| `REAL_HTTP_PRECLI_VERIFIED` | 7 |
| `UNIT_TEST_VERIFIED` | 6 |
| `SOURCE_VERIFIED` | 2 |
| `BLOCKED` | 6 |
| `NOT_VERIFIED` | 2 |
| Total | 42 |

The levels mean different things. For a real-HTTP plus real-CLI row, the real
HTTP stack and the official Rust proof CLI are part of the tested path; for
rejection cases the CLI is deliberately not invoked, because rejection before the
CLI is the property under test. A real-HTTP pre-CLI row exercises the HTTP server
and state machine without the real proof CLI. A unit row covers module behaviour
only. A source row is established by inspection, not by a complete HTTP
execution. A blocked row depends on P-1, P-2B or P-3. An unverified row has no
demonstrated evidence at that stage.

The original P1 run reported 35 real-HTTP end-to-end tests executed and passed.
The accompanying regression run is reported as 370 discovered, 295
executed/passed, 75 skipped and 0 failed. Discovered, executed and skipped counts
are kept separate; skipped tests are not counted as passed. The matrix is a
mixed-evidence audit, not a uniform real-HTTP campaign, and this paper never
describes it as "all 42 attacks tested over real HTTP" or as a completeness
result.

The six blocked cases remain open and map to the stated boundaries: PC-26 and
PC-36 to P-1, PC-19 and PC-25 to P-2B, and PC-17 and PC-20 to P-3. PC-40 and
PC-42 were supplemented later; they are reported in Section 7.4 and are not
folded into the distribution above.

*Claims supported: K26 / C3.3.*

### 7.4 Failure and recovery experiments (E3, E4)

The failure experiments inject one fault at a time into an otherwise real path.
Table 4 summarises the scenarios; the text states what each one establishes.

| Scenario | Window | `execute_once` | Dispatch | Persisted result | Evidence | Key limitation |
|---|---|---|---|---|---|---|
| PC-42 budget response-processing crash | real consume completed, Web response discarded | 0 before restart | 1 total | `BUDGET_CONSUMED` via Lookup, then `COMPLETED` | `REAL_HTTP_COORDINATOR_FAULT_INJECTED` | Web-side processing crash, not packet loss or cold restart |
| PC-40-B lost post-dispatch evidence | success evidence commit after real dispatch | 1 | 1 | `UNKNOWN`, no redispatch, re-auth 409 | `REAL_HTTP_REAL_CLI_VERIFIED` | Does not show the external effect failed |
| PC-40-A typed final admission denial | final `_verify_admission`, before `execute_once` | 0 | 0 | `FAILED_TERMINAL`, `CONFIRMED_NOT_APPLIED` | `REAL_HTTP_REAL_CLI_VERIFIED` | Local trusted-chain observation (`NOT_VERIFIED`) |
| Plain pre-`execute_once` denial | `prepare_tool_call` in `DISPATCH_SUBMITTING` | 0 | 0 | `UNKNOWN` | test evidence | Not classified as non-effect |
| Post-dispatch receipt denial | `verify_execution_receipt` after dispatch | 1 | 1 | `UNKNOWN` | test evidence | May have taken effect |
| Malformed intent evidence | intent payload tampered | 0 | 0 | `UNKNOWN` | test evidence | Fails closed to uncertainty |

**PC-42.** The real Coordinator consume request completed and budget usage became
1. The injected crash occurred in the Web response path after the request
completed but before the successful response was persisted. On restart the
gateway performed a read-only Lookup, verified a signed receipt bound to the task
operation id, and recovered the attempt from `BUDGET_SUBMITTING` to
`BUDGET_CONSUMED`. Recovery performed no second consume, and the task completed
with one consume and one dispatch. This is a Web-side successful-response
processing crash. It is not a demonstration that the network dropped a packet,
and not a full cold-process gateway restart. A lookup establishes budget-charge
evidence; it does not prove that the external tool did not execute.

**PC-40-B.** The tool dispatched once and the budget was consumed once. The
persistence path for dispatch success failed after the dispatch. Before restart
the attempt was `DISPATCH_SUBMITTING` with `INTENT_RECORDED`; after restart it
became `UNKNOWN`. Re-authorization returned HTTP 409, with no second consume and
no second dispatch. The state machine preserves uncertainty and refuses unsafe
redispatch; this is a conservative at-most-once authorization/dispatch property,
not proof of the external tool's final effect, and the system does not claim that
the external action failed.

**PC-40-A, original observation.** The earlier experiment observed HTTP 403, one
CLI call returning VALID, a budget increase of one, zero `execute_once` calls and
zero dispatch calls, while the persisted state remained `UNKNOWN`. That gap
motivated E4 and is reported here rather than erased.

**PC-40-A, refined behaviour.** P2.1 introduced a typed `DispatchAdmissionDenied`
raised only at the final `_verify_admission` call in `execute()`, before the
one-shot capability and `execute_once`. The Web classifier requires strict
evidence binding before it reclassifies: the exact `DISPATCH_INTENT_COMMITTED`
event, the exact current task id, the exact operation id, the expected state and
effect statuses, and no conflicting dispatch evidence. Only then does the attempt
move to `FAILED_TERMINAL` with `budget_effect_status=CONFIRMED_APPLIED` and
`dispatch_effect_status=CONFIRMED_NOT_APPLIED`, appending `DEFINITE_REJECTION`
evidence with `verification_status=NOT_VERIFIED`. Any missing or mismatched
binding falls back to `UNKNOWN`. The `NOT_VERIFIED` label is deliberate: this is a
local trusted-execution-chain observation, not a Coordinator receipt, a signature
or an independent sink observation.

The resume path exercises the same boundary from a different entry point: the
first request crashes before dispatch, the second is classified at the final
admission denial, and the third returns 409 in the terminal state. Proof CLI
calls go 1 → 2 → 2, consume stays 1, dispatch stays 0, and the terminal state
does not re-enter the proof gate.

The P2.1-R1 run reported 48 end-to-end tests discovered, executed and passed with
0 skipped and 0 failed, and a regression run of 378 discovered, 295
executed/passed, 83 skipped and 0 failed. P2.1-R2 corrected evidence and manifest
consistency only; it did not rerun tests or change test logic.

The refinement applies to the ordinary `TrustedToolExecutor.execute()` path. The
E1 execution path remains outside this scope and conservative, and
`CONFIRMED_NOT_APPLIED` is not generalised to every `ToolExecutionDenied`, every
pre-execute exception or every external effect.

*Claims supported: K27, K28 and K29; C3.4, C2.5 and C2.6.*

### 7.5 Evaluation summary

Four results summarise the chapter. First, the delegation preflight is the
dominant measured overhead in the tested preparation path, with the paired delta
concentrated in that component. Second, the attack matrix provides graded rather
than uniform evidence, and its blocked cases are the same boundaries that
Sections 3 and 6 leave open. Third, the recovery experiments show conservative
handling of selected budget and dispatch failure windows, including a
charge-then-crash case that recovers from signed evidence and a
dispatch-then-lost-evidence case that stays `UNKNOWN`. Fourth, the typed admission
refinement improves one narrow local classification without weakening `UNKNOWN`
for ambiguous or post-dispatch failures.

The evaluation does not establish production-scale performance, multi-hop
delegation, real ZK verification overhead, cross-machine reproducibility, a
sink-side observation oracle, exactly-once external effects, closure of P-1,
P-2B or P-3, or a formal machine-checked security proof. It also does not
establish that the reported numbers transfer to another machine or build.

*Claims supported: K25–K29 taken together; no new claim is introduced.*

---

## 8. Discussion and Limitations

This section steps back from the per-mechanism arguments of Sections 6 and 7. It
explains why the design takes the shape it does, states which boundaries remain
open and what each one costs, and orders the future work that could close them.
No new evidence is introduced, and no item below is presented as a current
capability.

### 8.1 Design trade-offs

**Leaving the ZK relation unchanged.** Keeping R_auth, the Groth16 setup, the
verification key, the proof manifest, the Grant v2 structures and the 17-input
layout fixed is the most consequential choice in the design. It preserves the
existing proof artifacts and their trust pins, keeps the audit surface of the
circuit constant, and means that no new trusted setup has to be justified or
deployed. The cost is that the circuit cannot express anything about delegation:
it proves what it always proved [R1], and every delegation constraint must be
enforced by the host around it. The alternative, a new relation with delegation
constraints compiled in, would have required a new setup, a new verification key,
a new manifest and a new proof pipeline, and would still have needed an external
anchor to tie the circuit to a deployed root of authority. The trade-off buys
continuity at the price of an explicit host-side boundary, and that boundary is
where P-1 sits.

**Enforcing delegation at the host and runtime layer.** ParentDelegation, the
parent key registry and runtime admission are placed outside the circuit because
they carry information the circuit does not have: which parent key is current,
which delegation serial has been revoked, and which child identity the runtime
profile names. Placing these checks before verification makes failure modes
inspectable, since every rejection has a stable code and a known checkpoint. The
measured cost is concentrated in the preflight, and Section 7.2 reports it as
preparation overhead rather than proof overhead. The trade-off is trust: host
checks are not cryptographic constraints, and their correctness depends on the
runtime, its configuration and the registry, so a compromised host can skip them.
The paper therefore claims enforcement at a checkpoint, not in the relation.

**Single-hop delegation.** Restricting v1 to a direct parent-to-child hop keeps
the authority model auditable. Multi-hop delegation needs attenuation rules,
per-hop revocation propagation and cumulative budget accounting, and each of those
changes the threat model rather than extending the code. The depth policy rejects
envelopes that would represent a chain, and no cumulative budget across hops is
implemented. Single-hop is a boundary of the delivered version, not a solved case
shown in isolation.

**Conservative failure semantics.** Treating `UNKNOWN` as terminal for automatic
retry costs availability: a task may remain unresolved even when a retry might
have succeeded. The alternative, retrying whenever success evidence is missing,
risks a second charge and a second dispatch for an operation that may already have
taken effect, which is the outcome the design is built to avoid. The system
prefers preserving uncertainty to restoring liveness. The single narrow exception,
the typed final-admission denial, is admitted only when the evidence identifies
the exact task, operation and admission point, and it is labelled as a local
observation rather than a sink observation. This is an at-most-once policy at the
authorization and dispatch boundary, not an exactly-once guarantee for external
effects [R11], [R12].

### 8.2 Open boundaries

Table 5 summarises the boundaries; the text states what each one removes from the
set of current claims.

**Table 5 — Open Boundaries and Consequences**

| Boundary | Current status | Consequence |
|---|---|---|
| PI1 | Not integrated | Runtime does not enforce a deployed Anchor |
| P-1 | Unresolved | Envelope-scope enforcement; credential-scope equivalence not established |
| P-2B | Not executed | No production Anchor ceremony claim |
| P-3 | Not frozen | Label-to-circuit mapping remains open |
| Multi-hop | Not implemented | No multi-hop or cumulative budget claim |
| Sink oracle | Absent | No exactly-once external-effect claim |
| Cross-machine evaluation | Not performed | No general performance claim |

**PI1.** The root authorization anchor module exists as a standalone verifier,
but the runtime gate does not consume it. The gate's root check compares the
bundle's resource-edge root identifier with a configured root, which is not a
comparison of `root_authorization_commit` against a deployed anchor. Until that
comparison exists, the runtime cannot claim to enforce an anchor.

**P-1.** PI2 is compared on the host against the signed terminal commitment. That
comparison binds the proof input to the commitment; it does not prove that the
credential scope inside the opening equals the envelope scope. The paper claims
envelope-scope enforcement and leaves credential-scope equivalence open.

**P-2B.** The first production anchor generation, signing and deployment ceremony
has not been performed, and all anchor verification to date uses locally generated
material. No claim about a production root of authority follows from the
standalone module.

**P-3.** The mapping from web `op` and `target` labels to circuit identifiers is
not frozen. Scope checks are meaningful for the labels the envelope signs; they
are not yet a statement about circuit-level identifiers.

**Single-hop.** No multi-hop path and no cumulative multi-hop budget accounting
are implemented, and no attenuation claim is made.

**External effects.** There is no sink oracle, no idempotency contract with the
tool, no sink-side deduplication and no reconciliation loop. The authorization and
dispatch state machine records intentions and local decisions; it does not observe
what the tool did. `UNKNOWN` is a state of the authorization attempt, not evidence
that no external effect occurred.

**Evaluation.** The measurements come from one machine and one software build.
Real proof-system verification time, Coordinator network latency and dispatch
latency are not measured, and no cross-machine replication exists. The latency
numbers characterise this prototype rather than general performance.

**Three evidence layers.** The system produces evidence at three distinct layers,
and the paper keeps them separate. The first is control-flow and state-machine
evidence: which checkpoint rejected a request, which transition was applied, which
code was returned. The second is trusted-service evidence: signed budget receipts
and their binding to an operation id, which show that a service recorded a charge.
The third would be sink observation: a statement, from the tool or the target
system, about what actually happened. The implemented system stops at the second
layer [R13]. Signatures, receipts and audit rows are not sink observations, and no
layer can stand in for another.

### 8.3 Future work

The remaining work is ordered by dependency rather than convenience.

The anchor path comes first. Executing the production anchor ceremony (P-2B)
creates material that PI1 can compare against, so integrating the anchor into the
runtime gate is only meaningful afterwards. Until both are done, root-authority
checks in the runtime remain configuration-based.

Credential-scope binding comes second. Closing P-1 requires either moving the
equivalence into the relation or proving a reduction from the host comparison to
credential semantics. Until then, claims remain at envelope scope.

Third is the label mapping (P-3). Freezing the mapping from web labels to circuit
identifiers would let scope statements refer to circuit-level objects rather than
signed labels.

Multi-hop delegation follows only after the single-hop boundary is fully
characterised. Attenuation, per-hop revocation and cumulative budget accounting
each require new threat analysis; adding them without that analysis would weaken
rather than extend the current argument.

Sink participation is a separate track. Idempotency keys, sink-side deduplication
or transactional coordination could support stronger effect guarantees, but sink
participation alone does not give exactly-once behaviour: a sink that observes a
duplicate cannot undo the first effect unless it provides deduplication or
compensation. The system would also need a reconciliation procedure for `UNKNOWN`
attempts, which does not exist today.

The evaluation would finally need multiple machines and builds, real
proof-verification timing, Coordinator and dispatch latency, and concurrency,
before any general performance statement could be made.

None of these items is a present capability. They identify the conditions under
which the boundaries in Table 5 could be closed, so that the current claims can be
read as bounded rather than provisional.

---

## 9. Conclusion

### 9.1 Research problem and approach

This paper asked how delegated authority can be constrained at runtime when a
parent agent authorizes a child agent to act on its behalf, and how the resulting
execution can be recorded without overstating what the system observes. The
approach was not to design a new SNARK. It was to build a runtime delegation layer
around an existing zero-knowledge authorization relation: the circuit, its setup,
its verification key, the proof manifest and the 17-input layout are consumed as
they were, and delegation constraints are enforced by the host before and around
verification.

### 9.2 Main findings

Three findings have evidence in this draft. First, a runtime delegation layer can
be built and measured without changing the existing R_auth relation, its Groth16
setup, verification key or public-input layout (Section 5.2; Section 7.2). Second,
ParentDelegation, the parent key registry and runtime admission provide auditable
runtime control over delegated authority: each rejection has a stable code at a
known checkpoint, and host-side identity and commitment bindings are checked
before proof verification (Sections 6.2–6.4). Third, the conservative failure
semantics distinguish a confirmed local rejection from a dispatch whose outcome
is unknown, and the system records the latter as `UNKNOWN` rather than as success
or failure (Sections 6.5–6.6; Section 7.4).

### 9.3 Evaluation summary

The evaluation measured a small but consistent difference between direct and
delegated `prepare_task`, concentrated in the preflight, on one machine and one
build; the gate measurement is host-side only and is not a proof-system timing.
Attack coverage is graded rather than uniform: 19 of 42 cases carry the
`REAL_HTTP_REAL_CLI_VERIFIED` evidence label; within this group, some rejection
cases deliberately assert that the CLI is not invoked. Six cases remain blocked
by the open boundaries. The failure experiments showed recovery from a signed
budget receipt after a Web-side response-processing crash, `UNKNOWN` without
redispatch after lost post-dispatch evidence, and a narrow typed admission denial
that is reclassified as a confirmed local rejection only under exact evidence
binding. Section 7 reports the numbers and their limits.

### 9.4 Limitations and closing statement

The boundaries stated throughout the paper also bound this conclusion. PI1 is not
integrated into the runtime gate; P-1, P-2B and P-3 remain open; only a single
parent-to-child hop is supported; and there is no sink oracle, no sink-side
deduplication and no reconciliation. The evaluation is not multi-machine, and no
exactly-once guarantee for external effects is claimed. These are not caveats
attached to a finished system; they mark where the current evidence stops.

What the work does establish is a disciplined separation between what a
zero-knowledge proof shows, what a runtime checkpoint enforces, and what an
external effect can be known to have happened. That boundary, rather than any
single mechanism, is the part of the design we expect to remain relevant: agent
security systems will keep combining cryptographic authorization with runtime
policy, and how far each layer's guarantee extends will keep mattering.

---

## References

[R1] M. Llambí-Morillas and D. Fernández-Fernández, "Cryptographically verifiable
authorization for autonomous AI agents: a falsifiable hypothesis and proof of
concept," Frontiers in Computer Science, vol. 8, 2026.
DOI: 10.3389/fcomp.2026.1966725. Preprint: arXiv:2607.21325.

[R3] S. Prakash, "Agent Identity Protocol (AIP): Verifiable Delegation for AI
Agent Systems," IETF Internet-Draft, draft-prakash-aip-02, October 2026.
https://datatracker.ietf.org/doc/draft-prakash-aip/

[R4] X. Yu, H. Geng, X. Zeng and W. Knottenbelt, "SUDP: Secret-Use Delegation
Protocol for Agentic Systems," arXiv:2604.24920, 2026.

[R5] M. Sun, J. Lai, W. Wu, Y. Yang, C.-K. Chu and R. H. Deng, "How to Securely
Delegate and Revoke Partial Authorization Credentials," IEEE Transactions on
Dependable and Secure Computing, vol. 22, no. 2, pp. 979–996, 2025.
DOI: 10.1109/TDSC.2024.3424520.

[R6] M. Rosenberg, J. White, C. Garman and I. Miers, "zk-creds: Flexible
Anonymous Credentials from zkSNARKs and Existing Identity Infrastructure," in
IEEE Symposium on Security and Privacy (S&P), 2023.
DOI: 10.1109/SP46215.2023.10179430.

[R7] T. Shi, J. He, Z. Wang, H. Li, L. Wu, W. Guo and D. Song, "Progent:
Securing AI Agents with Privilege Control," arXiv:2504.11703, 2025.

[R8] G. Singh and V. K. Madisetti, "MCP-Secure: A Runtime Access Control Layer
for Privilege-Aware LLM Agent Tooling," IEEE Open Journal of the Computer
Society, vol. 7, pp. 504–513, 2026. DOI: 10.1109/OJCS.2026.3664314.

[R9] L. Fan, Z. Li, Y. Tian, Y. Wang, R. Li and X. Wang, "The Granularity
Mismatch in Agent Security: Argument-Level Provenance Solves Enforcement and
Isolates the LLM Reasoning Bottleneck," arXiv:2605.11039, 2026.
DOI: 10.48550/arXiv.2605.11039.

[R10] E. Debenedetti, I. Shumailov, T. Fan, J. Hayes, N. Carlini, D. Fabian,
C. Kern, C. Shi, A. Terzis and F. Tramèr, "Defeating Prompt Injections by
Design," arXiv:2503.18813, v2, 2025.

[R11] J. Xu, L. Fan, Z. Wang, X. Li and H. Liu, "Beyond Single-Use Tokens:
Durable Authorization State for Replay-Resistant LLM Agent Actions,"
arXiv:2608.01710, 2026.

[R12] S. Xu, "Idempotency Is Not Recovery: A Fault-Injection Study of
Language-Model Agent Tool Actions," arXiv:2611.23353, 2026.

[R13] M. A. Elmasry, "Authorization assurance for tool-using LLM agents: a
structured review of enforcement semantics and effect-level security evidence,"
International Journal of Information Security, 2026.
DOI: 10.1007/s10207-026-01343-w.

[R14] M. Costa, B. Köpf, A. Kolluri, A. Paverd, M. Russinovich, A. Salem,
S. Tople, L. Wutschitz and S. Zanella-Béguelin, "Securing AI Agents with
Information-Flow Control," arXiv:2505.23643, v2, 2025.

R2 (Lineage) remains `REFERENCE_UNRESOLVED`: no verified public record was
retrieved, it is retained only as an unresolved row in Table 1, and it is not
listed here.
