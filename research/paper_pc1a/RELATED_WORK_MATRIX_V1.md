# Related Work Matrix V1

```text
Baseline: 525fa1de83621e3a5008e4587790a92ef5a0c42b
Scope:    literature positioning for PAPER-PC1A
Status:   V1 — bibliographic entries verified against public indexes
```

Citation policy: every resolved entry below points to a DOI, publisher page,
arXiv abstract, or IETF Datatracker page. Where a public record could not be
verified, the row is marked `REFERENCE_UNRESOLVED` and **no metadata is
invented**. `NOT_REPORTED` (the paper does not discuss a mechanism) is never
converted into `NOT_SUPPORTED` (the paper proves the mechanism impossible).

## 1. Reference records

### R1 — CVA

```text
Title:    Cryptographically verifiable authorization for autonomous AI agents:
          a falsifiable hypothesis and proof of concept
Authors:  Mar Llambí-Morillas; Daniel Fernández-Fernández
Venue:    Frontiers in Computer Science, Vol. 8, 24 September 2026
Status:   Peer-reviewed journal (Hypothesis and Theory article)
DOI:      10.3389/fcomp.2026.1966725
Preprint: arXiv:2607.21325
Link:     https://doi.org/10.3389/fcomp.2026.1966725
```

- Problem: agent authentication/authorization establishes identity and delegated
  authority, but does not by itself produce cryptographic evidence that a
  concrete agent request satisfies an applicable policy in a concrete context.
- Mechanism: formal hypothesis `R_CVA` binding agent principal, authorization
  request, execution context and policy satisfaction, with selective
  confidentiality of private authorization attributes; a preliminary formal
  abstraction plus a proof-of-concept implementation.
- Evaluation: hypothesis/theory paper with a PoC; candidate security properties
  include authorization soundness and principal binding (per abstract).
- Overlap with PC-1A: ZK-based authorization for agent actions; CVA also
  discusses delegation at the conceptual level, but it does not report
  implementing or evaluating a complete parent/child delegation chain.
- Difference: PC-1A reuses an existing R_auth relation and adds an independent
  ParentDelegation layer, Parent Key Registry, budget consumption and
  dispatch-effect evidence. CVA does not report a registry, budget ceiling or
  external-effect ledger.
- Evidence status of the difference: PC-1A side is `SOURCE_VERIFIED` /
  `REAL_HTTP_E2E_VERIFIED`; CVA delegation discussion is `REPORTED` as partial
  (conceptual, not a full implemented chain); absence of budget/effect ledgers
  is `NOT_REPORTED` (not proof of absence).

### R2 — Lineage

```text
Title:    Lineage (as supplied in the task package)
Authors:  not verifiable
Venue:    IEEE Access, 2026 (as supplied)
Status:   REFERENCE_UNRESOLVED
DOI:      none found
Link:     none
```

No public record matching this title/venue/description could be retrieved.
Metadata is therefore not asserted. The nearest verifiable work on delegation
ancestry is arXiv:2608.30387 ("Attesting Outputs and Delegation Ancestry in
Multi-Agent AI Systems"), which is cited separately as R2-note, not as a
substitute identity.

- Problem (per task description): signed multi-hop delegation for agents.
- Mechanism: `NOT_VERIFIED` (no retrievable text).
- Overlap with PC-1A: multi-hop signed delegation is adjacent to PC-1A's
  single-hop envelope.
- Difference: cannot be stated beyond PC-1A's documented v1 scope.
- Evidence status: `UNRESOLVED`; must not appear as a validated comparator in
  the manuscript until a DOI or publisher record is supplied.

### R3 — AIP-02 (IETF)

```text
Title:    Agent Identity Protocol (AIP): Verifiable Delegation for AI Agent
          Systems
Authors:  Sunil Prakash
Venue:    IETF Internet-Draft, draft-prakash-aip-02, October 2026
Status:   Internet-Draft (not peer reviewed)
DOI:      none (IETF draft)
Link:     https://datatracker.ietf.org/doc/draft-prakash-aip/
```

- Problem: convey delegated authority along a chain of agents when no
  authorization server is on the path.
- Mechanism: encoding-neutral delegation-chain model with a single attenuation
  invariant; each hop must not widen what it received; intended to compose with
  AIMS.
- Evaluation: specification text; no empirical security evaluation.
- Overlap: multi-hop delegation, scope attenuation, and per-hop budget limits.
- Budget distinction: AIP-02 specifies per-hop budget limits, but does not
  report cumulative spend accounting across the whole chain.
- Difference: PC-1A v1 is deliberately single-hop and uses a ZK authorization
  relation, an independent key registry, Coordinator-backed budget consumption
  and dispatch-effect evidence. AIP-02 specifies neither ZK authorization, a
  key registry, nor runtime dispatch-effect evidence, and it addresses per-hop
  budgets rather than cumulative accounting.
- Evidence status: overlap and difference are `SOURCE_VERIFIED` on the PC-1A
  side and `SOURCE_VERIFIED` (spec reading) on the AIP side; no experimental
  comparison exists.

### R4 — SUDP

```text
Title:    SUDP: Secret-Use Delegation Protocol for Agentic Systems
Authors:  Xiaohang Yu; Hejia Geng; Xinmeng Zeng; William Knottenbelt
Venue:    arXiv:2604.24920, April 2026
Status:   Preprint
DOI:      none (arXiv)
Link:     https://arxiv.org/abs/2604.24920
```

- Problem: agents should exercise user-enrolled secret-bearing authority without
  receiving reusable secrets.
- Mechanism: requester proposes a canonical operation; the user authorizes with
  a fresh authenticator-backed grant; a custodian redeems the grant once.
- Evaluation: formal properties under standard cryptographic assumptions (six of
  seven; runtime-memory confidentiality by composition) plus a reference
  implementation with sub-millisecond protocol overhead per mediated call.
- Overlap: single-use delegation of authority, bounded redemption.
- Difference: SUDP protects secret use, not ZK credential authorization; no
  parent signed delegation chain, no budget ledger or dispatch evidence.
- Evidence status: PC-1A differences `SOURCE_VERIFIED`; SUDP properties
  `REPORTED` from the abstract.

### R5 — Sun et al.

```text
Title:    How to Securely Delegate and Revoke Partial Authorization Credentials
Authors:  Meng Sun; Junzuo Lai; Wei Wu; Ye Yang; Cheng-Kang Chu;
          Robert H. Deng
Venue:    IEEE Transactions on Dependable and Secure Computing,
          Vol. 22, No. 2, pp. 979–996, 2025
Status:   Peer-reviewed journal
DOI:      10.1109/TDSC.2024.3424520
Link:     https://doi.org/10.1109/TDSC.2024.3424520
```

- Problem: delegatable attribute-based credentials should support partial
  attribute delegation, efficient revocation, and selective disclosure.
- Mechanism: delegatable and revocable attribute-based credential built on a new
  purgeable-signature primitive.
- Evaluation: formal construction and security analysis (per venue).
- Overlap: delegation and revocation of cryptographic credentials.
- Difference: operates at the credential layer; does not define agent runtime
  admission, budget consumption, or tool-dispatch effect evidence.
- Evidence status: PC-1A side `SOURCE_VERIFIED`; R5 mechanism `REPORTED` from the
  publisher abstract.

### R6 — zk-creds

```text
Title:    zk-creds: Flexible Anonymous Credentials from zkSNARKs and Existing
          Identity Infrastructure
Authors:  Michael Rosenberg; Jacob White; Christina Garman; Ian Miers
Venue:    IEEE Symposium on Security and Privacy (S&P), 2023
Status:   Peer-reviewed conference
DOI:      10.1109/SP46215.2023.10179430
Link:     https://ieeexplore.ieee.org/document/10179430
```

- Problem: anonymous credentials tied to existing identity documents without
  issuer key custody.
- Mechanism: general-purpose zkSNARK toolkit over existing identity
  infrastructure; composable identity statements.
- Evaluation: implementation and benchmarks (identity assertions under 150 ms in
  a reported scenario).
- Overlap: ZK credential presentation.
- Difference: no agent delegation, runtime enforcement, budget or dispatch
  semantics.
- Evidence status: `REPORTED`.

### R7 — Progent

```text
Title:    Progent: Securing AI Agents with Privilege Control
Authors:  Tianneng Shi; Jingxuan He; Zhun Wang; Hongwei Li; Linyu Wu;
          Wenbo Guo; Dawn Song
Venue:    arXiv:2504.11703 (v1 April 2025; v3 May 2026)
Status:   Preprint
DOI:      none (arXiv)
Link:     https://arxiv.org/abs/2504.11703
```

- Problem: over-privileged tool access in LLM agents.
- Mechanism: domain-specific language for tool-call privilege policies,
  deterministic runtime enforcement, fallback actions, dynamic policy updates.
- Evaluation: AgentDojo, ASB, AgentPoison; reports reducing attack success rates
  to 0% while preserving utility.
- Overlap: host-side runtime tool-call enforcement.
- Difference: policy enforcement, not cryptographic authorization or parent
  delegation; no ZK relation, key registry, budget consumption or durable
  effect evidence.
- Evidence status: `REPORTED`.

### R8 — MCP-Secure

```text
Title:    MCP-Secure: A Runtime Access Control Layer for Privilege-Aware LLM
          Agent Tooling
Authors:  Gamini Singh; Vijay K. Madisetti
Venue:    IEEE Open Journal of the Computer Society, Vol. 7, pp. 504–513, 2026
Status:   Peer-reviewed journal
DOI:      10.1109/OJCS.2026.3664314
Link:     https://doi.org/10.1109/OJCS.2026.3664314
          https://store.computer.org/csdl/journal/oj/2026/01/11394790/2e3da5BN2wg
```

- Problem: static allowlists and isolation are insufficient for evolving
  multi-step tool workflows.
- Mechanism: host-side MCP enforcement with scoped access, read-only defaults,
  approval-gated elevation, session-level permission state machine.
- Evaluation: 1,080 executions across models/tasks/adversarial simulations.
- Overlap: runtime mediation of every tool invocation.
- Difference: MCP access control, not ZK authorization or signed parent
  delegation; no budget ledger, durable consumption or effect-evidence model.
- DOI verified against the IEEE Computer Society CSDL record and the dblp entry;
  both agree on title, authors, venue (Vol. 7, pp. 504–513, 2026) and DOI.
- Evidence status: `REPORTED`.

### R9 — PACT

```text
Title:    The Granularity Mismatch in Agent Security: Argument-Level Provenance
          Solves Enforcement and Isolates the LLM Reasoning Bottleneck
Authors:  Linfeng Fan; Ziwei Li; Yuan Tian; Yichen Wang; Rongsheng Li;
          Xiong Wang
Venue:    arXiv:2605.11039, 2026
Status:   Preprint
DOI:      10.48550/arXiv.2605.11039
Link:     https://arxiv.org/abs/2605.11039
```

- Problem: whole-call defenses cannot express which data may bind
  authority-bearing arguments.
- Mechanism: Provenance-Aware Capability Contracts; semantic roles per argument;
  provenance tracking across tool-call chains; pre-invocation trust checks.
- Evaluation: three levels of evidence (per abstract).
- Overlap: runtime tool-call enforcement with structural constraints.
- Difference: argument provenance, not credential authorization or delegation
  authenticity; no ZK proof, registry or budget ledger.
- DOI and metadata verified against the arXiv abstract page (title, six authors,
  cs.CR). Mechanism and evaluation remain `REPORTED` from the abstract, not from
  a full-text review.
- Evidence status: `REPORTED`.

### R10 — CaMeL

```text
Title:    Defeating Prompt Injections by Design
Authors:  Edoardo Debenedetti; Ilia Shumailov; Tianqi Fan; Jamie Hayes;
          Nicholas Carlini; Daniel Fabian; Christoph Kern; Chongyang Shi;
          Andreas Terzis; Florian Tramèr
Venue:    arXiv:2503.18813, v2 (revised 24 Jun 2025)
Status:   Preprint
DOI:      10.48550/arXiv.2503.18813
Link:     https://arxiv.org/abs/2503.18813
```

- Problem: prompt injection and unsafe control or data flow in tool-using
  agents.
- Mechanism: explicit control and data flow extracted from the trusted query, a
  custom interpreter, and capabilities that enforce security policies on tool
  calls.
- Evaluation: AgentDojo; the current version reports 77% of tasks solved with
  provable security (the earlier version reported 67%). `REPORTED`.
- Overlap: runtime information-flow and capability enforcement.
- Difference: no cryptographic delegation chain, no ZK authorization, no
  budget/dispatch effect ledger.
- Evidence status: `REPORTED`; metadata verified against the arXiv abstract page.

### R11 — CapLease

```text
Title:    Beyond Single-Use Tokens: Durable Authorization State for
          Replay-Resistant LLM Agent Actions
Authors:  Jinghan Xu; Longze Fan; Zeyuan Wang; Xinjin Li; Hankai Liu
Venue:    arXiv:2608.01710, 2026
Status:   Preprint
DOI:      none (arXiv)
Link:     https://arxiv.org/abs/2608.01710
```

- Problem: identifier-local single-use tokens allow semantic replay through
  fresh identifiers for the same authorization.
- Mechanism: authorization-consumption layer binding canonical action,
  authenticated confirmation and execution budget; atomic
  Issued → Prepared → COMMITTED transitions; stable idempotency key.
- Evaluation: replanning, retry, delegation, concurrency, confirmation replay and
  crash recovery; CapLease and an equally stateful server ledger prevent
  duplicate admission; duplicate external effects are prevented **with an
  idempotent sink**.
- Overlap: durable authorization consumption, budget ceiling, replay resistance.
- Difference: no ZK relation, no Parent-signed delegation envelope or independent
  key registry; effect safety explicitly depends on sink idempotency, whereas
  PC-1A separates authorization evidence from sink behavior and leaves sink
  idempotency open.
- Evidence status: `REPORTED`; comparison boundaries `SOURCE_VERIFIED` on PC-1A.

### R12 — Idempotency Is Not Recovery

```text
Title:    Idempotency Is Not Recovery: A Fault-Injection Study of
          Language-Model Agent Tool Actions
Authors:  Song Xu
Venue:    arXiv:2611.23353, 2026
Status:   Preprint
DOI:      none (arXiv)
Link:     https://arxiv.org/abs/2611.23353
```

- Problem: an interrupted tool call may already have changed an external system;
  retry risks duplication, assuming success may hide a missing action.
- Mechanism: controlled runtime with authorization, action ledger, target-side
  idempotency, reconciliation and evidence sealing.
- Evaluation: ten single-host fault classes; four configurations and three
  ablations; 7,513 trials per OS (Windows, Linux); 96 captured model responses
  from 24 constructed cases; in 200 known crash/replay pairs the full
  configuration recorded 0/200 repeated effects versus 117/200 for simpler
  baselines.
- Overlap: external-effect uncertainty, fault injection, recovery evidence.
- Difference: no ZK authorization or signed parent delegation; relies on a
  target-side oracle and reconciliation, which PC-1A does not implement.
- Evidence status: `REPORTED`.

### R13 — Authorization Assurance Review

```text
Title:    Authorization assurance for tool-using LLM agents: a structured
          review of enforcement semantics and effect-level security evidence
Authors:  Mohamed Abbas Elmasry
Venue:    International Journal of Information Security (Springer),
          published 10 November 2026
Status:   Peer-reviewed journal (review article)
DOI:      10.1007/s10207-026-01343-w
Link:     https://doi.org/10.1007/s10207-026-01343-w
```

- Problem: authorization claims for tool-using agents are often stated without
  linking obligations, enforcement and effect-level evidence.
- Mechanism: Authorization Assurance Claim Model connecting claim scope,
  obligations, enforcement, evidence, protected effect and residual assumptions.
- Evaluation: structured literature review (79 references).
- Overlap: evidence-graded claim discipline; PC-1A's claim ledger follows the
  same spirit.
- Difference: review/methodology, not an implemented delegation system.
- Evidence status: `REPORTED`.

### R14 — FIDES

```text
Title:    Securing AI Agents with Information-Flow Control
Authors:  Manuel Costa; Boris Köpf; Aashish Kolluri; Andrew Paverd;
          Mark Russinovich; Ahmed Salem; Shruti Tople; Lukas Wutschitz;
          Santiago Zanella-Béguelin
Venue:    arXiv:2505.23643, v2 (revised 3 Sep 2025)
Status:   Preprint
DOI:      10.48550/arXiv.2505.23643
Link:     https://arxiv.org/abs/2505.23643
```

- Problem: prompt injection and unsafe information flows in agent planners.
- Mechanism: a formal model of planner security, deterministic enforcement of
  confidentiality and integrity labels, and primitives for selectively hiding
  information (the Fides planner).
- Evaluation: AgentDojo; the abstract reports a broad task range completed with
  security guarantees. `REPORTED` (per abstract).
- Overlap: runtime information-flow enforcement around the model.
- Difference: no cryptographic delegation chain, no ZK authorization, no
  budget/dispatch effect ledger; enforcement is at the planner level rather
  than in a signed parent-to-child delegation.
- Evidence status: `REPORTED`; metadata verified against the arXiv abstract page.

### R2-note — Delegation Ancestry (adjacent, not a substitute for R2)

```text
Title:    Attesting Outputs and Delegation Ancestry in Multi-Agent AI Systems
Venue:    arXiv:2608.30387, 2026
Link:     https://arxiv.org/abs/2608.30387
```

Two-layer attestation for dynamic delegation; compares signed linked list,
Merkle chain and co-signed DAG; shows single-signer designs permit unauthorized
parent binding after child-key compromise. Relevant to multi-hop ancestry but
not ZK-based and not a budget/effect system.

## 2. Comparison matrix

Legend: ● explicit mechanism/evaluation; ◐ partial or adjacent; ○ not addressed
or out of scope; ? unresolved reference. `○` means `NOT_REPORTED`, not
`NOT_SUPPORTED`.

| Work | ZK auth | Parent/child delegation | Multi-hop | Credential privacy | Runtime enforcement | Budget ceiling | Durable auth consumption | External-effect / dispatch evidence | Sink idempotency | Fault injection/recovery |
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
| **PC-1A** | ● | ● | ○ (v1) | ◐ | ● | ● | ● | ◐ | ○ (open) | ● |

Reading notes:

- PC-1A's ZK marker refers to reusing R_auth, not to a new circuit.
- PC-1A's credential privacy is partial: the credential relation is ZK, but the
  delegation envelope contains plaintext scope and identity fields.
- PC-1A's dispatch-state evidence is partial: it records budget and dispatch
  intent/evidence and a typed local non-effect, but it has no sink-observed
  effect evidence, no sink oracle, no reconciliation loop and no target-side
  observation of the external system.
- PC-1A's sink idempotency is explicitly open; it does not claim it.
- R2 is unresolved, so every cell is `?`; it must not be used as a comparator.

## 3. Deep comparison — CVA

**What CVA does.** CVA formalizes agent authorization as a relation `R_CVA` that
binds principal, request, execution context and policy satisfaction, with
selective confidentiality, and reports a proof-of-concept. It is the closest
prior work because it, too, treats agent authorization as a cryptographic
relation rather than a bearer token.

**What PC-1A does differently.**

1. PC-1A does not propose a new relation. It reuses an existing 17-public-input
   R_auth relation and keeps circuit, setup, VK and public-input layout
   unchanged.
2. PC-1A adds an independent Parent-signed delegation envelope and Parent Key
   Registry, i.e. an authenticity layer outside the circuit.
3. PC-1A adds runtime budget consumption and dispatch-effect evidence with
   at-most-once semantics.

**What cannot be claimed.** CVA discusses delegation conceptually, but does not
report implementing or evaluating a complete parent/child delegation chain. Its
abstract also does not report multi-hop chain evaluation, a registry, budget
ceilings, dispatch evidence or fault injection. That is `NOT_REPORTED`, not
evidence that CVA cannot support them. PC-1A must not be framed as "the first
cryptographically verifiable agent authorization"; CVA occupies that space.

**Evidence status.** PC-1A differences are `SOURCE_VERIFIED` and
`REAL_HTTP_E2E_VERIFIED`; CVA details are `REPORTED` from the published abstract
and front matter.

## 4. Deep comparison — CapLease

**What CapLease does.** CapLease identifies semantic replay: a fresh identifier
can re-authorize the same action even when each token is single-use. It binds a
canonical action, an authenticated confirmation and an execution budget into
durable state with atomic Issue–Prepare–Commit transitions and a stable
idempotency key. It evaluates replanning, retry, delegation, concurrency,
confirmation replay and crash recovery, and reports that durable state (not token
representation) prevents duplicate admission. Preventing duplicate external
effects additionally requires an idempotent sink.

**What PC-1A does differently.**

1. PC-1A's authorization object is a ZK credential plus a Parent-signed
   delegation envelope, not a user confirmation token; the replay surface
   includes credential/PI binding, Registry revocation and delegation expiry.
2. PC-1A records effect evidence in two separate fields (budget and dispatch)
   and distinguishes `CONFIRMED_APPLIED`, `CONFIRMED_NOT_APPLIED` and `UNKNOWN`,
   including a typed pre-dispatch admission denial.
3. PC-1A explicitly does **not** require or provide sink idempotency; it chooses
   at-most-once plus conservative `UNKNOWN` instead of claiming duplicate-effect
   prevention.

**What cannot be claimed.** PC-1A cannot claim novelty for durable authorization
consumption, budget-bound replay prevention or crash-recovery evaluation;
CapLease covers those. PC-1A also cannot claim stronger effect guarantees than
CapLease, because CapLease explicitly conditions duplicate-effect prevention on
an idempotent sink, while PC-1A leaves the sink open.

**Evidence status.** CapLease facts are `REPORTED`; PC-1A effect semantics are
`SOURCE_VERIFIED` and `REAL_HTTP_E2E_VERIFIED`.

## 5. Deep comparison — Idempotency Is Not Recovery

**What it does.** A fault-injection study of interrupted agent tool actions with
authorization, an action ledger, target-side idempotency, reconciliation and
evidence sealing. Ten fault classes, four configurations, three ablations,
7,513 trials per OS, 96 captured responses across 24 cases. In 200 known
crash/replay pairs, the full configuration had 0/200 repeated effects versus
117/200 for simpler baselines; without reconciliation, crash-after-effect pairs
remained ambiguous.

**What PC-1A does differently.**

1. PC-1A studies authorization-level effects (budget consumption, dispatch
   intent) rather than a target-side action ledger with an external oracle.
2. PC-1A's recovery uses a Coordinator-signed Lookup receipt, not target-side
   reconciliation; it can confirm a charge but cannot confirm whether a tool
   effect occurred.
3. PC-1A deliberately keeps `UNKNOWN` terminal and forbids automatic retry,
   matching the paper's finding that idempotency alone is not recovery, but
   without claiming reconciliation.

**What cannot be claimed.** PC-1A cannot claim to solve recovery in the sense of
this paper: it has no sink oracle, no reconciliation loop, and no target-side
idempotency. Its contribution is narrower: conservative, auditable effect
classification under lost confirmation.

**Evidence status.** R12 numbers `REPORTED`; PC-1A behavior `REAL_HTTP_E2E_VERIFIED`.

## 6. Positioning summary

- Closest conceptual neighbor: R1 CVA (ZK agent authorization).
- Closest systems neighbor on durable consumption: R11 CapLease.
- Closest empirical neighbor on failure semantics: R12 Idempotency Is Not
  Recovery.
- PC-1A's defensible space: a runtime-enforced single-hop delegation layer
  around an **unchanged** ZK authorization relation, with explicit trust-boundary
  accounting and at-most-once authorization/dispatch evidence, validated through real HTTP,
  official CLI, and fault-injection experiments.
- Unresolved comparator: R2 Lineage; must not be cited until a DOI is supplied.

## 7. Reference numbering map

- R1 CVA; R2 Lineage (`REFERENCE_UNRESOLVED`); R3 AIP-02; R4 SUDP;
  R5 Sun et al.; R6 zk-creds; R7 Progent; R8 MCP-Secure
  (DOI `10.1109/OJCS.2026.3664314`); R9 PACT
  (DOI `10.48550/arXiv.2605.11039`); R10 CaMeL; R11 CapLease;
  R12 Idempotency Is Not Recovery; R13 Authorization Assurance Review;
  R14 FIDES.
- R2 remains unresolved and is not a validated comparator. R2-note
  (arXiv:2608.30387) is an adjacent work and is not a substitute identity for R2.
- R10 and R14 are distinct records: CaMeL is arXiv:2503.18813 and FIDES is
  arXiv:2505.23643. The earlier combined `R10 — CaMeL / FIDES` entry and the
  incorrect FIDES identifier arXiv:2505.22852 are withdrawn.
- Resolved in P3.9-R2: `MANUSCRIPT_DRAFT_V0.md` now cites `[R10]` for CaMeL and
  `[R14]` for FIDES separately in both Related Work locations; no other citation
  numbers changed.
