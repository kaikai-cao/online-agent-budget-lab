# P6-F-2 — Experimental Results and Discussion

Stage: **P6-F-2**
Status: **READY_FOR_INDEPENDENT_REVIEW**
Parent: `5f4df0aa542afd9edc48f8438b9e23632b1f8d50` (P6-E-2-R1)
Branch: `research/p6-f-2-experimental-results-discussion`
Scope: paper-level synthesis of P6-B, P6-C, P6-D and P6-E evidence. One new document.
No experiment was run, no raw datum, circuit, protocol or earlier report was modified.

Language note: sections 1–8 are written in formal academic English as the paper-ready
draft. Appendices A–E are internal traceability material and are written in English with
Chinese annotations where a reader of this repository needs them.

---

## 1. Experimental Setup

### 1.1 Four experiment classes, deliberately kept separate

The evaluation reported here consists of four classes of evidence that differ in object,
in integration level and in statistical treatment. They are never pooled.

| Class | Object | Integration level | Evidence |
| --- | --- | --- | --- |
| E1 Single-agent runtime E2E | one agent, one proof bundle through the runtime gate | CLI + Python runtime | P2.5.1-B.3.2, P6-A §B |
| E2 Multi-agent offline composition | two child budgets, one parent, one root task, offline | library level, no runtime dispatch | P6-C-2-2 / C-2-3 |
| E3 Multi-agent attack validation | 47 crafted requests through the production composition verifier | library level | P6-C-2-3 |
| E4 Backend microbenchmark | one relation (O2), two proving backends | library level | P6-E-1 / E-2 |

The system under test is therefore **not** a fully integrated multi-agent runtime. E1
exercises a single agent end to end; E2 and E3 exercise the composition layer offline; E4
exercises a single relation in isolation. Any statement that spans classes is labelled a
design implication rather than a measurement.

### 1.2 Three-proof verification architecture

Each child budget is represented by three Groth16 relations over BN254:

| Relation | Role |
| --- | --- |
| O2 | authorisation identity: approval tag, request commitment, policy version, operation digest, nullifier |
| R_auth | delegation from the parent authority to the child agent, with attenuation |
| B.3.1.8 | allocation state: the resource being spent is in the claimed state |

Verification of one child proceeds in two layers. **Intra-group** checks bind the three
proofs to each other: six public-input equalities plus one comparison against the trusted
`ResourceEdgeRoot` anchor. **Inter-group** checks, performed by
`CollaborationCompositionVerifier`, bind the two children to the same root task and parent,
require distinct child/subtask/assignment identities, and re-verify the root task mapping
through `RootTaskMappingAuthority`. The composition result is binary: `ACCEPT` or `REJECT`.
The per-child result of `ProofCliRunner.verify` is a different object and is `VALID` or
invalid; the two vocabularies are never interchanged.

### 1.3 Multi-agent test model

The frozen model is one root task, one parent delegation, and two child budgets. The root
task commitment is produced by `web_root_task_commitment` and persisted by
`RootTaskMappingAuthority.issue`; `verify_proof_pi2` re-verifies the mapping against the
persisted record rather than trusting a caller-supplied view object. Requests are serialised
by `canonical_child_request_bytes`, and each child carries a distinct request identifier;
reusing one identifier for both children collapses the execution binding and was observed
during wiring as a producer of spurious `REJECT`.

### 1.4 Backend comparison setting

The backend comparison uses the O2 relation only, with the frozen identifier
`p2-3-2-2-b-ac1-identity-direct-v1`. Both backends consume the same witness and public-input
types. The control backend is a **Halo2-derived** implementation built on Midnight Proofs
(PSE Halo2 lineage) with KZG over BLS12-381; it is not upstream Halo2 and is not described as
such. The main line remains Groth16.

### 1.5 Statistical treatment

- Percentiles are nearest-rank: for n = 30, p50 is the 15th smallest sample.
- Confidence intervals for paired ratios use a percentile bootstrap with 10 000 resamples
  and a fixed seed.
- Success rate is computed over counted attempts, not over successful samples.
- Warm-up iterations and the first call are recorded but excluded from counted samples.
- Outliers are flagged by the Tukey 1.5 IQR rule and reported, never removed; the primary
  statistics are computed on the full counted set.

### 1.6 Provenance and reproducibility

Every table in this document is traceable to a committed report or a hashed raw file; see
Appendix A. No figure here was re-measured for this stage. Where a number comes from a
single run, the text says so.

---

## 2. System Functionality and Proof Composition

### 2.1 What each relation commits to

O2 binds the approval to a specific request and policy version and carries a nullifier.
R_auth binds the delegating authority to the delegate and to the scope that remains after
attenuation. B.3.1.8 binds the allocation state of the resource. Individually, each proof
can be valid while the three describe incompatible worlds: a valid O2 for one request, a
valid R_auth for a different delegate, and a valid allocation proof for a third resource.

### 2.2 Two distinct layers

This distinction matters for the paper's central claim and is often blurred.

- **Intra-group.** Six public-input equalities bind O2, R_auth and B.3.1.8 of the *same*
  child; one further comparison binds them to the trusted `ResourceEdgeRoot` anchor. These
  checks establish that one child's three proofs describe one coherent authorisation event.
- **Inter-group.** The composition verifier then checks that the two children share a root
  task and parent, that child, subtask and assignment identities are pairwise distinct, that
  the signed manifest binds both children, and that the root task mapping is authentic.

The six equalities and the anchor comparison are **not** cross-agent checks. Cross-agent
constraints live exclusively in the second layer.

### 2.3 Manifest and mapping authority

A signed `CollaborationManifest` carries the root task reference, the parent delegation
context, the two child request fingerprints and operation identifiers, and the execution
binding. Its signature is verified against a pinned signer public key with a validity
window. The mapping authority is an independent trust source: the manifest states *which
children collaborate*, while the authority states *which root task exists and who may map
to it*. Both are required; neither substitutes for the other.

### 2.4 Why composition is not redundant

If each child's proofs are valid and the six equalities hold, the remaining risk is
relational: two individually valid authorisations may belong to different tasks, different
parents, or the same child identity used twice. Composition closes that gap by making the
relational predicates part of the acceptance decision. In the attack matrix (§3), the cases
that survive all per-child proof checks but are still rejected are precisely the ones that
motivate this layer.

### 2.5 Boundaries

- Composition `ACCEPT` is **not** dispatch eligibility. `require_dispatch_eligible()` remains
  fail-closed; a successful composition does not authorise execution.
- C8 delegation-registry authenticity is not integrated into the dispatch path.
- The runtime gate is not wired to the full multi-agent composition chain.
- Cross-database atomicity, one-time nullifier consumption, and revocation-versus-dispatch
  races are not solved.

---

## 3. Multi-Agent Security Evaluation

### 3.1 Design

The MA-09 matrix contains 47 records across four dimensions: composition (40), snapshot (1),
dispatch (5) and authority API (1). Each record states the composition outcome, the dispatch
status, and the layer at which rejection occurred. Positive controls are included so that a
blanket-reject implementation cannot pass.

### 3.2 Results

| Dimension | Records | Composition outcome | Dispatch status |
| --- | ---: | --- | --- |
| Composition | 40 | 39 `REJECT`, 1 `ACCEPT` (`CTRL-01`) | `REFUSED` |
| Snapshot | 1 | 1 `ACCEPT` (`E-05`) | `REFUSED` |
| Dispatch | 5 | 5 `ACCEPT` (`CTRL-02`, `C-01`–`C-04`) | `REFUSED` |
| Authority API | 1 | `NOT_APPLICABLE` (`A-06`) | `NOT_APPLICABLE` |
| **Total** | **47** | 7 `ACCEPT`, 39 `REJECT`, 1 `NOT_APPLICABLE` | 46 `REFUSED`, 1 `NOT_APPLICABLE`, 0 `PERMITTED` |

Rejection layers among the 39 `REJECT`: manifest 13, signer pinning 1, per-child proofs 18,
execution binding 3, cross-group 2, root-task authority 2.

### 3.3 Reading these numbers correctly

Five qualifications are part of the result, not footnotes to it.

1. **46 `REFUSED` is not 46 independently verified C8 authenticity attacks.** The 46
   refusals lie on top of 39 `REJECT` and 7 `ACCEPT`; they measure dispatch refusal, not
   registry authenticity.
2. **Different attacks are stopped at different layers.** 18 of the 39 rejections occur at
   per-child proof verification, before composition reasoning begins. Attributing all 39 to
   the composition layer would overstate it.
3. **`E-05` is a positive control** for the snapshot dimension: it is *intended* to be
   accepted and is not an attack rejection.
4. **`A-06` is `NOT_APPLICABLE`** and must not be counted as a successful rejection.
5. **What is demonstrated is fail-closed behaviour inside the tested boundary**, not
   comprehensive attack coverage.

### 3.4 Security properties exercised

| Property | Evidence | Status |
| --- | --- | --- |
| Each child's three proofs are individually valid | control cases | verified |
| Proofs of one child are bound to each other | 6 equalities, tamper cases | verified |
| Proofs are bound to the trusted anchor | anchor mismatch cases | verified |
| Children share root task and parent | cross-group cases | verified |
| Child identities are distinct | duplicate-identity cases | verified |
| Manifest integrity | 13 manifest-layer rejections | verified |
| Signer pinning | 1 signer-pin-layer rejection | verified |
| Root task mapping authenticity | 2 authority-layer rejections | verified |
| Dispatch refuses on non-acceptable composition | 46 refusals | verified for tested set |

### 3.5 Not covered

Attacks outside the matrix — compromised signer keys, manifest replay across epochs,
authority database tampering, nullifier reuse after successful dispatch, timing side
channels, and collusion between two genuinely authorised children — are **not** tested and
are listed in §7.

---

## 4. Performance Evaluation

### 4.1 Matrix and sample sizes

Seven experiments, all on one machine, one CLI release binary, two independent child
configurations:

| ID | Measurement | Expected outcome |
| --- | --- | --- |
| D-01 | one child, three Groth16 proofs, via CLI | `VALID` |
| D-02 | two children, six proofs, via CLI | `VALID` |
| D-03 | manifest production verification path | `OK` |
| D-04 | authority PI2 verification | `OK` |
| D-05 | two children's execution bindings | `OK` |
| D-06 | full dual-group composition | `ACCEPT` |
| D-07 | wire diagnostic (malformed payload) | `WIRE_ERROR` |

Sample sizes: D-01 200 (two independent baselines of 100), D-02 100, D-03 to D-07 100 each.
Each series is 1 first call, 5 warm-up iterations and 100 counted iterations.

### 4.2 Results

| Exp | Mean | P50 | P95 |
| --- | ---: | ---: | ---: |
| D-01 | 28.183 ms | 27.611 ms | 32.376 ms |
| D-02 | 55.921 ms | 55.089 ms | 60.519 ms |
| D-03 | 94.071 µs | 89.000 µs | 111.500 µs |
| D-04 | 543.026 µs | 500.100 µs | 771.200 µs |
| D-05 | 29.059 µs | 28.600 µs | 31.800 µs |
| D-06 | 58.839 ms | 58.061 ms | 66.251 ms |
| D-07 | 16.398 ms | 16.188 ms | 18.023 ms |

All 800 counted iterations succeeded; the success rate is 1.0000 in every series.

### 4.3 Paired analysis

Pairing is defined over two scopes executed as separate blocks; a `pair_id` belongs to
exactly one scope.

| Scope | Ratio | 95% bootstrap CI | Pairs |
| --- | ---: | --- | ---: |
| D-02 / D-01 | 2.0233 | [1.9966, 2.0450] | 100 |
| D-06 / D-01 | 2.0818 | [2.0576, 2.1009] | 100 |

Doubling the number of children slightly more than doubles the cost. The two baselines are
independent (27.213 ms and 27.896 ms p50) and are not shared.

### 4.4 Component costs

The frozen component sum is

```text
T_measured_component_sum = p50(D-03) + 2·p50(D-04) + p50(D-05)
                         = 89.000 + 2×500.100 + 28.600 = 1 117.800 µs
```

`t_authority_lookup` is a nested observation inside D-04 and is never added again. D-07 is
diagnostic and excluded from the sum.

### 4.5 How the measured components relate to call cost

Two observations, both measured rather than inferred:

1. **The three measured components total 1.1178 ms at p50**, against a D-06 p50 of
   58.061 ms — a factor of roughly 52. This is a statement about two separately measured
   quantities, not a cost decomposition. The three components cover manifest verification,
   authority verification and execution binding; they do not cover the six Groth16
   verifications inside D-06, and they are not a complete account of non-proof work. The
   protocol therefore forbids attributing the remaining difference to process startup, JSON
   encoding, or any other specific source.
2. **D-01 is one CLI invocation verifying three proofs.** Dividing 27.611 ms by three would
   produce a quantity that was never measured; the protocol forbids it, and this document
   does not report such a number anywhere.

### 4.6 Boundaries

Single machine, single release binary, one fixture pair, no concurrency. D-07 measures a
deliberately malformed request and is not a success path. None of these numbers is an
end-to-end runtime latency: the runtime gate is not on the measured path.

---

## 5. Groth16 and Halo2-derived Comparison

### 5.1 Setting

Both backends implement the same O2 relation and consume the same witness and public-input
types. The comparable metric is `verify_from_bytes_ns`: serialised proof bytes are in
memory, and the timer stops when verification returns. Two distinct kinds of verifying-key
work must not be conflated. **One-off work** — key generation and its serialisation — is
performed before the timed region and is outside the timer on both sides. **Per-verification
preparation** is inside the timer on both sides: Groth16 calls `verify_raw`, which internally
re-runs `prepare_verifying_key` on every verification, and Halo2-derived runs
`CircuitTranscript::init_from_bytes`, `prepare`, and `Guard::verify(&params.verifier_params())`
inside the timed region. The Halo2-derived parameters and SRS are constructed once before the
run and only borrowed during verification; the timed path does not regenerate them. The
comparison therefore includes each backend's own per-call preparation path; it excludes only
one-off key generation, not repeated preparation. Thirty counted samples per backend per
metric, alternating order within one process after three warm-up iterations.

### 5.2 Results

| Metric | Groth16 | Halo2-derived |
| --- | ---: | ---: |
| Verify mean | 2.848 ms | 2.132 ms |
| Verify P50 | 2.813 ms | 2.083 ms |
| Verify P95 | 3.145 ms | 2.735 ms |
| Prove mean | 238.799 ms | 220.296 ms |
| Proof size | 192 B | 2 580 B |
| VK size | 632 B | 3 170 B |
| PK size | 2.82 MB | 17.30 MB |
| SRS | not applicable | 3.15 MB |

*Boundary note.* The two `Prove mean` figures are observations under **different API
boundaries**: the Groth16 figure times its own proving API including internal synthesis, and
the Halo2-derived figure times `create_proof` including that implementation's synthesis
(separately observed at 3.21 ms p50 but not fully separable from the rest). The pair is
therefore reported as two measured values from one run, **not** as a comparison of core
proving speed, and no percentage advantage is derived from it.

Paired verification ratio (Groth16 / Halo2-derived): mean 1.3504, bootstrap 95% CI
[1.2922, 1.4045], median 1.3499. Per-pair ratios range from 0.9425 to 1.5882, so individual
iterations are not uniformly ordered.

### 5.3 Tail behaviour

The mean gap is 25.1% while the p95 gap is 13.1%. Relative tail, p95/p50, is 1.118 for
Groth16 and 1.313 for Halo2-derived. A reader who compares only means will overstate the
advantage under latency constraints. No p95 interval estimate or quantile test was
performed, so the p95 comparison is a point-estimate observation, not a significance claim.

### 5.4 Resource costs

The resource picture inverts the timing picture and does not depend on any timer boundary:
proofs are 13.4× larger, verifying keys 5.0× larger, proving keys 6.1× larger, and the
Halo2-derived backend additionally needs a 3.15 MB SRS. Setup costs are **not** ranked:
per-circuit trusted setup and a universal SRS are different objects. The SRS used here is a
local `unsafe_setup(K = 14)`, not a ceremony product.

### 5.5 Interpretation limits

Evidence covers O2 only. Nothing here implies how R_auth, B.3.1.8 or the three-proof chain
would perform on the control backend; that migration has not been implemented. Memory and
concurrency were not measured on either side. The control backend is Halo2-derived, and its
design lineage must be stated whenever these numbers are cited.

---

## 6. Discussion

### RQ1 — Can the proposed proof composition enforce multi-agent authorization constraints?

Composition enforces them as relational predicates: shared root task and parent, distinct
child/subtask/assignment identities, a manifest that binds the specific child requests, and
an independently authenticated root task mapping. The six public-input equalities are a
necessary but insufficient condition — they bind one child's proofs to one another, not two
children to each other. This layering is the mechanism contribution, and it is verified by
the composition controls and by cases that pass every per-child check yet are rejected.

### RQ2 — Can the system reject malformed or inconsistent authorization attempts?

Within the tested matrix, yes: 39 of 40 composition-dimension cases are rejected, with
rejections distributed across manifest, signer pinning, per-child proofs, execution binding,
cross-group and authority layers. The correct reading is fail-closed behaviour within a
specified boundary, not comprehensive attack coverage. Two-specific qualifications belong to
the claim: rejections at per-child proof layer (18) are not evidence about composition, and
dispatch refusal (46) is not evidence about registry authenticity.

### RQ3 — What is the performance cost of proof-based authorization?

At the call level the two measured series answer different questions and are reported
separately. D-01 (27.611 ms p50) verifies one child's three proofs in one CLI invocation.
D-02 (55.089 ms p50) verifies **six proofs for two children** and is a pure doubling of the
verification work; its paired ratio is 2.0233 [1.9966, 2.0450] against the D-01 baseline.
D-06 (58.061 ms p50) is the **full dual-group composition**, which includes the six
verifications plus manifest, authority and cross-group checks; its paired ratio against an
independent D-01 baseline is 2.0818 [2.0576, 2.1009]. The two ratios therefore measure
different things: the first isolates the effect of adding a second child to the verification
path, the second adds composition on top of it.

At the component level, the three measured non-proof components total 1.1178 ms, about 52×
below the D-06 call. That gap cannot be decomposed with the available evidence: the
protocol excludes inferring proving time, process startup or encoding time from these
measurements, and the six verifications inside D-06 were never measured in isolation. What
can be said is that the three components are small in absolute terms and that the call-level
cost is dominated by work outside their measured boundary — without attributing it to a
specific mechanism.

### RQ4 — How should the proving backend be selected?

Conditionally, and against deployment constraints rather than a single score. Where the
verification key must reside on constrained devices and deployment artefacts must be small,
Groth16's 192 B proofs, 632 B keys and 2.82 MB proving keys dominate. Where a universal SRS
can be reused across many circuits, the control backend's structure is attractive, but this
study does not demonstrate that advantage because the SRS used was a local development
parameter set. Tail latency differences are smaller than mean differences and were not
tested for significance. For the current three-proof chain, no end-to-end benefit of
migration was measured, so the main line remains Groth16.

### Cross-cutting observations

**Composition checks are small relative to the call, though the remainder is unattributed.**
The composition layer adds checks measured in hundreds of microseconds, while a complete
call is measured in tens of milliseconds. Because the protocol forbids decomposing the
difference, the claim is limited to scale: adding the measured composition checks does not
by itself account for the call-level cost, and the evidence does not establish which
mechanism accounts for the rest.

**Proof systems and the authorisation protocol divide labour.** Groth16 supplies
succinctness; the protocol supplies relational semantics. Neither alone yields the property
demonstrated in §3.

**Composition increases system complexity, not cryptographic hardness.** The hard part is
identifying which relational predicates must be checked, and by which trust source, not
evaluating the pairing equations.

**Distance to a production system is measurable and non-trivial:** dispatch remains
fail-closed by construction, registry authenticity is absent from the dispatch path, and the
runtime is not wired to the multi-agent composition chain.

---

## 7. Limitations

1. Single-agent runtime E2E and multi-agent composition verification are not fully joined.
2. C8 delegation-registry authenticity is not integrated into dispatch.
3. The 47-record attack matrix is not a comprehensive security audit.
4. Cross-database atomicity and one-time nullifier consumption are unsolved.
5. Revocation-versus-dispatch races have no unconditional guarantee.
6. All performance data come from a single machine and a single release binary.
7. The backend comparison covers O2 only.
8. The Halo2-derived SRS is a development parameter set without ceremony guarantees.
9. Memory, concurrent throughput and scaling beyond two children were not measured.
10. Relation-level functional agreement over a 114-case corpus is not formal circuit
    equivalence and not a proof-system security argument.

These are stated as open, not as future work already completed.

---

## 8. Open Problems

- Wiring `require_dispatch_eligible()` to an authenticated delegation registry without
  reintroducing a fail-open path.
- Atomic composition of root-task mapping, allocation state and dispatch across stores.
- Nullifier consumption as a linearisable step with respect to dispatch.
- Multi-agent runtimes beyond the frozen two-child, one-parent, one-root-task model.
- Concurrent load and multi-tenant behaviour of the CLI verification path.
- Whether the composition layer's guarantees survive migration to a different proving system
  with a different setup model.

---

## Appendix A — Evidence Traceability Matrix

| Claim area | Source | Commit (last change to that file) | Raw artefact |
| --- | --- | --- | --- |
| Three-proof chain, runtime E2E | `research/p2_5_1_multi_agent_minimal_relation/P2_5_1_B_3_2_END_TO_END_PROOF_COMPOSITION.md` | `30a2ec69f3bf53c29370950291249ae68f130061` | experiment logs in that directory |
| Trusted resource anchor | `experiments/p2_5_1_c1_resource_edge_root_trust/README.md` | `38e0db4f7828117ac3644eadce2d9cbf01c31fdc` | experiment logs in that directory |
| Chain boundaries and evidence map | `research/p6/P6_A_SCOPE_AND_EVIDENCE_MAP.md` §B | `93286cf3d096d860b0a37914810245536ef1e82d` | document |
| Multi-agent model and threat boundary | `research/p6/P6_C_1_MULTI_AGENT_MODEL.md` | `bb2733028e6ec776907119a97fcf5360563eda8b` | document |
| Composition verifier behaviour | `src/online_budget/collaboration_composition.py`; `tests/test_collaboration_composition.py` | `ff2fecfe6d8b23865ac4aa4131e8809df0d383ea` | tests |
| Attack matrix | `research/p6/P6_C_2_3_MA09_ATTACK_VALIDATION.md` | `798067cd45e734464358a08a7dd1acf6c89aeb99` | matrix table |
| Measurement protocol | `research/p6/P6_D_0_MULTI_AGENT_PERFORMANCE_PROTOCOL.md` | `24dfef2a827fef0d49f5a63fb655e87583ec92c0` | document |
| Formal performance run | `research/p6/P6_D_3_FORMAL_PERFORMANCE_REPORT.md` | `49ab5f76b420cced6ac6d289baa02486e15c9d38` | `D:\Research\p6-d-3-results\raw\*.jsonl` |
| Backend scope and inventory | `research/p6/P6_E_0_HALO2_COMPARISON_SCOPE.md` | `38b20c219c5bd836edd9b098ba4c41564edc5370` | document |
| Backend measurements | `experiments/p6_e1_o2_fairness/results/` | `561ce96856b140b2684b36454c17b111c0864563` | `samples_interleaved.jsonl`, `corpus_check.jsonl`, `SHA256SUMS.txt` |
| Backend analysis | `research/p6/P6_E_2_HALO2_COMPARISON_ANALYSIS.md` | `5f4df0aa542afd9edc48f8438b9e23632b1f8d50` | document |

Phase 0 note: the P6-B material exists under the P2.5.1 paths above rather than under a
`P6_B_*` filename; its content matches what `P6_A_SCOPE_AND_EVIDENCE_MAP.md` §B cites.
This is a naming discrepancy, not a missing evidence chain, and it is recorded here rather
than silently resolved.

## Appendix B — Claim-to-Evidence Mapping

| # | Claim | Evidence | Type | Boundary |
| --- | --- | --- | --- | --- |
| C1 | Each child's three proofs are bound to one another and to the anchor | 6 equalities; anchor cases | measured | intra-child only |
| C2 | Two children are bound to one root task and parent | cross-group cases | measured | two-child model |
| C3 | Manifest binds specific child requests and its signature is checked against a pinned key | 13 manifest-layer rejections, 1 signer-pin rejection | measured | test keys |
| C4 | Root task mapping is authenticated independently | `verify_proof_pi2`; 2 authority rejections | measured | single SQLite store |
| C5 | Malformed requests are refused before dispatch | 46 `REFUSED` | measured | tested set only |
| C6 | One child call costs 27.6 ms, two cost 55.1 ms | D-01, D-02 | measured | one machine |
| C7 | The three measured components sum to 1.1178 ms at p50 | D-03–D-05 | derived by frozen formula | measured boundary; not a decomposition of D-06 |
| C8 | Control backend verifies faster on this relation | E-1 paired ratio 1.35 [1.29, 1.40] | measured | O2 only |
| C9 | Control backend needs materially larger artefacts | 13.4× / 5.0× / 6.1× | measured | encoding differs |
| C10 | Backend choice should follow deployment constraints | C8 + C9 | design implication | not a ranking |

## Appendix C — Limitations Checklist

| # | Check | Status |
| --- | --- | --- |
| 1 | Single-agent vs multi-agent never conflated | pass |
| 2 | `ACCEPT` never equated with dispatch eligibility | pass |
| 3 | `REFUSED` never equated with independently verified authenticity attacks | pass |
| 4 | O2 microbenchmark never extrapolated to the full chain | pass |
| 5 | Corpus agreement never called formal equivalence | pass |
| 6 | Single-machine data never generalised | pass |
| 7 | D-01 never divided by three | pass |
| 8 | Nested lookup never double-counted | pass |
| 9 | D-07 never included in the component sum | pass |
| 10 | Historical millisecond data never merged with nanosecond data | pass |

## Appendix D — Paper-ready Summary

> We evaluate a ZKP-based authorisation architecture for multi-agent systems in four
> settings that we keep deliberately distinct: a single-agent runtime end-to-end path, an
> offline two-child composition layer, a 47-case attack matrix against that layer, and a
> single-relation backend microbenchmark. Composition enforces relational constraints that
> no individual proof can express — shared root task and parent, distinct child identities, a
> signer-pinned manifest binding both requests, and an independently authenticated root-task
> mapping. In the attack matrix, 39 of 40 composition-dimension cases are rejected across six
> rejection layers; the correct reading is fail-closed behaviour within the tested boundary,
> not comprehensive coverage. On the measured call path, one child costs 27.6 ms and two
> children 55.1 ms (p50, paired ratio 2.02); the three measured authorisation components
> account for 1.1178 ms at p50, roughly 52× below a full composition call, although that gap
> cannot be attributed to a specific mechanism with the measurements taken. On the
> same O2 relation, a Halo2-derived control backend verifies faster in this run (paired ratio
> 1.35, 95% CI 1.29–1.40) with a smaller p95 gap, but requires 13.4× larger proofs, 5.0×
> larger verifying keys and 6.1× larger proving keys plus a universal SRS. Backend selection
> is therefore a deployment trade-off, not a single-score decision.

## Appendix E — Open Problems

See §8. Listed separately there so the paper body can end on a discussion section without
implying that any of these are solved.

---

## 交付

| 项 | 值 |
| --- | --- |
| Parent | `5f4df0aa542afd9edc48f8438b9e23632b1f8d50` |
| 新增文件 | `research/p6/P6_F_2_EXPERIMENTAL_RESULTS_AND_DISCUSSION.md` |
| 修改文件 | 无 |
| 新实验 | 无 |

**状态：P6_F_2 = READY_FOR_INDEPENDENT_REVIEW**。提交推送后停止，不合并，不修改 `main`，不启动 P6-F-3。
