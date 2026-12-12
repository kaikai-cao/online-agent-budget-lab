# P6-F-3 — Paper Structure and Claim Alignment

Stage: **P6-F-3**
Status: **READY_FOR_INDEPENDENT_REVIEW**
Parent: `bc2ebd18cefc5658842bdde033b43fa7128058bb` (P6-F-2-R2)
Branch: `research/p6-f-3-paper-structure-claim-alignment`
Scope: alignment review and paper outline. One new document. No experiment, no raw datum,
no earlier report was modified.

Inputs read at the pinned commits below; nothing was read from a moving branch.

| Input | Commit |
| --- | --- |
| P6-F-0 Claim and Evidence Matrix | `02fac0613b10085d3ef3d9b86674e936384f2751` |
| P6-F-1 Related Work and Positioning | `731a05b0aa9819ab145aff87df278fafc63faaf6` |
| P6-F-2 Experimental Results and Discussion | `bc2ebd18cefc5658842bdde033b43fa7128058bb` |

---

## A. Candidate Contributions

Four contributions survive the evidence test. Each is stated with what it solves, what
exists, which experiment supports it, how it differs from prior work, and what may not be
claimed. Modules that merely implement something are not listed separately.

### C-1 (verification mechanism) Cross-subject composition layer

- **Problem.** A set of individually valid per-agent authorisations does not establish that
  the agents are collaborating on the same task under the same parent with distinct roles.
- **Implementation.** `CollaborationCompositionVerifier.verify()`; binary `ACCEPT`/`REJECT`;
  intra-group binding of each child's three proofs, then inter-group relational checks.
- **Evidence.** Composition controls and cross-group rejection cases in the 47-record matrix
  (P6-C-2-3); P6-F-2 §2.2, §3.2.
- **Difference from prior work (within the related-work scope reviewed in P6-F-1).** ZKP
  access-control systems in that scope prove a *single* subject's predicate; delegation
  systems in that scope authenticate a chain but not a multi-child relational state. Closest
  neighbours (blind Groth16 multi-proof linkage for one holder, chained delegation tokens)
  either link proofs for one holder or carry delegation state outside a proof. This is a
  statement about the reviewed literature, not about the field as a whole.
- **Not supported.** Formal equivalence of circuits; soundness beyond the tested corpus;
  generalisation past two children.

### C-2 (system) Root task binding through a mapping authority

- **Problem.** A manifest can assert that two children share a root task; assertion is not
  authenticity.
- **Implementation.** `RootTaskMappingAuthority.issue/lookup/verify_proof_pi2` with a
  persisted SQLite record; the root task commitment is bound into the O2 public input `PI[2]`.
- **Evidence.** Authority-layer rejections in the matrix; P6-F-2 §2.3.
- **Difference.** Transparency-log identity systems, in the related-work scope reviewed here,
  bind *issuance* events. Concretely, zk-creds `[1]` uses a public bulletin board to record
  credential issuance facts. This work instead binds a *task-to-agent mapping* that the
  verifier re-checks against persisted state rather than a caller-supplied object.
- **Not supported.** Delegation-registry authenticity (C8); cross-store atomicity.

### C-3 (system) Separation of composition verdict and dispatch authorisation

- **Problem.** Equating "the composition is valid" with "execution may proceed" collapses
  two distinct trust decisions.
- **Implementation.** `require_dispatch_eligible()` remains fail-closed; the attack matrix
  records dispatch status separately from composition outcome.
- **Evidence.** 46 `REFUSED` / 1 `NOT_APPLICABLE` / 0 `PERMITTED` with 7 `ACCEPT`
  compositions (P6-C-2-3; P6-F-2 §3.2–3.3).
- **Difference.** Conventional designs treat verification success as authorisation. Here the
  separation is a designed, observable boundary.
- **Not supported.** That dispatch authorisation is complete: registry authenticity is absent,
  so the current behaviour is refusal by construction, not a satisfiable policy.

### C-4 (evaluation) Reproducible cost measurement for composed authorisation

- **Problem.** Claims about "the cost of multi-agent authorisation" are frequently
  unverifiable, mixing process overhead with cryptography.
- **Implementation.** Frozen protocol (P6-D-0), harness with real component wiring, guarded
  counters, paired scopes, bootstrap CIs, digest-pinned fixtures.
- **Evidence.** D-01…D-07 with 800 counted iterations; ratios 2.0233 and 2.0818 with CIs.
- **Difference.** Reports boundaries and refuses forbidden derivations (no division of the
  three-proof call, no decomposition of the call/component gap).
- **Not supported.** Attributing the component-to-call gap to any mechanism; end-to-end
  runtime latency; concurrency.

Deliberately **not** listed as contributions: the choice of Groth16, the Poseidon parameter
set, the CLI wire format, the deployment key generator, and the Halo2-derived control
backend. These are implementation decisions or comparison instruments.

---

## B. Cross-Document Consistency Review

Status vocabulary: `CONSISTENT` / `INCONSISTENT` / `INSUFFICIENT_EVIDENCE` /
`NEEDS_CLARIFICATION`.

| # | Item | Finding | Status |
| --- | --- | --- | --- |
| 1 | MA09 47 records and dimension split | F-0 §D.2 (post-R1): composition 40 (39 `REJECT`, 1 `ACCEPT`), snapshot 1 (`E-05`), dispatch 5, authority 1. F-2 §3.2 identical. Sum 47. | CONSISTENT |
| 2 | Manifest / signer-pin / authority layer duties | F-0 rejection-layer table: manifest 13, signer pin 1, per-child proofs 18, execution binding 3, cross-group 2, authority 2 = 39. F-2 §3.2 and §3.4 (split into two rows) match. | CONSISTENT |
| 3 | Composition `ACCEPT` vs dispatch eligibility | F-0 §B.2 and C.3; F-1 §5.4; F-2 §2.5, §3.3. All three state `ACCEPT` does not authorise dispatch and that `require_dispatch_eligible()` is fail-closed. | CONSISTENT |
| 4 | D-01 / D-02 / D-06 objects and statistics | F-0 §E.2: D-01 one child three proofs, D-02 two children six proofs, D-06 full composition. F-2 §4.1 and §6 RQ3 (post-R1) state the same and keep the two ratios apart. | CONSISTENT |
| 5 | 1117.8 µs component sum vs ~52× gap to D-06 | F-0 §E.5 states the sum only ("89.000 + 2×500.100 + 28.600 = 1 117.800 µs") and forbids substitution among five number classes. F-2 post-R1 states ~52× and explicitly refuses any decomposition. | CONSISTENT (F-2 adds the explicit prohibition; F-0 does not contradict) |
| 6 | Groth16 / Halo2-derived measurement boundaries | F-2 §5.1 post-R2 names one-off keygen (outside timer) versus per-call preparation (inside timer, including `prepare_verifying_key`). Consistent with P6-E-0 §3.3 limitation 2 and the P6-E-1 protocol definition; E-2 does not contradict it. | CONSISTENT |
| 7 | Halo2 O2 result not extended to the three-proof chain | F-1 §7.1, F-2 §5.5, E-2 §8.1 all state O2-only. | CONSISTENT |
| 8 | Related work scope descriptions | F-1 §3 uses `UNKNOWN` where abstract-level evidence is insufficient; F-2 cites no external performance number. No claim in F-2 depends on a `否（模型外）` cell. | CONSISTENT |
| 9 | RQ set across documents | F-0 has RQ1–RQ3, F-1 has RQ1–RQ4, F-2 uses RQ1–RQ4. The three sets are not the same partition; see the per-item mapping below. | NEEDS_CLARIFICATION |
| 10 | Contribution numbering | F-0 §C.1–C.4 and F-1 §5.2 buckets describe the same work in different groupings; no contradiction, but the paper needs one numbering. | NEEDS_CLARIFICATION |
| 11 | F-0 RQ3 wording "which components dominate the cost" | This phrasing presupposes a component attribution that F-2 post-R1 explicitly refuses to make. The wording, not the data, conflicts. | INCONSISTENT (wording) |
| 12 | Single-agent runtime E2E coverage | F-2 §1.1 lists E1 citing P2.5.1-B.3.2, but F-0's evidence matrix does not carry an E1 row. | NEEDS_CLARIFICATION (evidence-matrix coverage gap, not an evidence gap) |

### Resolutions

- **#9** — adopt the F-2/F-3 four-question set as canonical and record the per-item mapping,
  because the three documents do **not** partition the same evidence the same way:

| F-0 | F-1 | F-3 (canonical) | Note |
| --- | --- | --- | --- |
| RQ1 composition mechanism | RQ1 root-task/child/agent binding; RQ2 cross-subject consistency conditions | **RQ1** | two F-1 questions merge into one F-3 question |
| RQ2 attack rejection | RQ3 rejection under attack | **RQ2** | 1:1 |
| RQ3 cost of composition | RQ4 verification and authorisation overhead | **RQ3** | 1:1 |
| — | — | **RQ4 backend choice** | new in F-3; neither F-0 nor F-1 poses it, and it is supported only by P6-E-1 / E-2 |

  F-0's RQ3 therefore maps straight to RQ3; it does **not** split into a backend question.
  F-1's RQ4 maps to RQ3, not to RQ4. RQ4 exists because P6-E was added after F-0 and F-1,
  and the paper must present it as such rather than retrofit it into older documents.
- **#10** — contribution numbering follows §A (C-1…C-4) in the paper. F-1 §5.2's
  system-mechanism bucket covers the items numbered C-1, C-2 and C-3 here, and its
  experimental-evaluation bucket covers C-4. No new contribution is created by the
  renumbering; the four boundaries in §A are unchanged.
- **#11** — F-0 is frozen and may not be edited. The paper must use the rephrasing: *"How is
  the cost of composed authorisation distributed across measurable components, and which
  parts are not attributable with the measurements taken?"* F-2's wording governs; F-0's
  wording is superseded, and this document records the supersession explicitly rather than
  leaving two live formulations.
- **#12** — this is an evidence-matrix coverage gap, not an evidence gap: the experiment
  exists and is readable. The paper cites `P2_5_1_B_3_2_END_TO_END_PROOF_COMPOSITION.md`
  directly for E1 instead of the matrix. No new evidence is created, and no statement should
  suggest single-agent E2E lacks experimental support.

---

## C. Paper Outline

Ten sections; each states its goal, its central claim and the evidence it may cite.

| § | Section | Goal | Central claim | Evidence |
| --- | --- | --- | --- | --- |
| 1 | Introduction | State the cross-agent gap and the contribution | Individually valid proofs do not establish a collaboration relation | F-0 §A; F-1 §4 |
| 2 | Background and Related Work | Position against four literatures with explicit `UNKNOWN`s | Prior work covers single-subject ZKP authorisation, delegation chains, and agent isolation, but not composed multi-child relational verification | F-1 §2–§3 |
| 3 | System Model and Threat Model | Fix the two-child/one-parent/one-root-task model and the adversary | Scope is a frozen two-child model; C8 authenticity is out of scope | F-0 §A.3; P6-C-1 |
| 4 | ZKP-based Authorization Architecture | Explain O2, R_auth, B.3.1.8 and intra-group binding | Six public-input equalities plus the trusted anchor bind one child's three proofs | F-0 §B.1; F-2 §1.2, §2.1–2.2 |
| 5 | Multi-Agent Authorization and Composition | Explain manifest, mapping authority, inter-group checks | Composition adds relational predicates that no per-child proof encodes | F-2 §2.3–2.4; C-1, C-2 |
| 6 | Security Evaluation | Report 47-record matrix with layer decomposition | Fail-closed within the tested boundary; 39 rejections across six layers | F-2 §3; P6-C-2-3 |
| 7 | Performance Evaluation | Report D-01…D-07 with frozen statistics | 27.6 ms per child call, 55.1 ms for two, ratio 2.02; components total 1.1178 ms with no attribution | F-2 §4; P6-D-0, P6-D-3 |
| 8 | Backend Comparison (supplementary) | Report Groth16 vs Halo2-derived on O2 only | Verification ratio 1.35 [1.29, 1.40]; resource inversion; p95 gap smaller than mean gap | F-2 §5; P6-E-1, E-2 |
| 9 | Discussion and Limitations | Convert results into implications and limits | Backend choice is conditional; dispatch authorisation remains incomplete | F-2 §6–8 |
| 10 | Conclusion | Restate contributions without enlargement | Four contributions, each bounded as in §A | this document §A, §D |

Writing constraints carried into the draft:

1. §4 distinguishes intra-group from inter-group; the six equalities are never presented as
   cross-agent checks.
2. §6 never converts 46 `REFUSED` into "46 attacks prevented".
3. §7 never divides the D-01 call by three and never decomposes the call/component gap.
4. §8 states "Halo2-derived" on first use and never extrapolates to the three-proof chain.
5. §9 lists the ten limitations as open, not as future work completed.

---

## D. Research Question ↔ Contribution ↔ Evidence Mapping

| RQ | Question | Contribution | Evidence | Support level | Remaining limits |
| --- | --- | --- | --- | --- | --- |
| RQ1 | Can composition enforce cross-agent authorisation constraints? | C-1, C-2 | composition controls; cross-group and authority rejections | **Supported** for the frozen two-child model | no formal equivalence; two children only |
| RQ2 | Can malformed or inconsistent attempts be rejected? | C-1, C-3 | 47 records: 39 `REJECT`, 7 `ACCEPT`, 1 `N.A.`; 46 `REFUSED` | **Supported** within the tested set | not an audit; C8 and replay untested |
| RQ3 | What does composed authorisation cost, and what is measurable? | C-4 | D-01…D-07, 800 counted iterations, two paired ratios | **Supported** for call and component boundaries | gap to call cost unattributed; single machine |
| RQ4 | How should the proving backend be selected? | **Supplementary engineering evaluation** — not one of C-1…C-4 | P6-E-1 O2 paired ratio 1.3504 [1.2922, 1.4045]; sizes 13.4×/5.0×/6.1×; SRS 3.15 MB | **Partially supported** | O2 only; no memory/concurrency; dev SRS |

RQ4 is deliberately not attached to C-4. C-4 measures the cost of composed authorisation
(P6-D); RQ4 compares two backends on a single relation (P6-E). Sharing the label
"evaluation" does not make them one contribution, and attaching RQ4 to C-4 would claim
novelty for a backend comparison that is an engineering study.

Mapping rules applied: a design goal is never placed in the "Evidence" column; rejection
counts are never converted into a count of defeated attack classes; the O2 comparison never
appears as evidence for RQ3's three-proof cost.

---

## E. Unresolved Issues

1. **Dispatch authorisation is incomplete by construction.** C8 registry authenticity is not
   integrated, so `REFUSED` reflects a closed gate, not a satisfiable policy.
2. **Runtime integration.** The multi-agent composition chain is not wired into the runtime
   gate; only single-agent E2E exists.
3. **Atomicity and replay.** Cross-store atomicity, one-time nullifier consumption and
   revocation-versus-dispatch races are unsolved.
4. **Scale.** Two children, one parent, one root task; no evidence beyond this shape.
5. **Backend scope.** O2 only; no measurement of a migrated chain.
6. **Attribution.** The component-to-call gap is measured but not decomposed, and cannot be
   with the current instrument.
7. **Two frozen documents disagree in wording** (B #11) and one under-describes E1 (B #12);
   both resolutions are recorded above, neither is silently applied.

---

## 交付

```text
P6_F_3 = READY_FOR_INDEPENDENT_REVIEW

Parent:   bc2ebd18cefc5658842bdde033b43fa7128058bb
Commit:   <见提交后报告>
Branch:   research/p6-f-3-paper-structure-claim-alignment
Worktree: D:\Research\worktrees\p6-f-3-paper-structure-claim-alignment

Changed files: research/p6/P6_F_3_PAPER_STRUCTURE_AND_CLAIM_ALIGNMENT.md (new only)

Consistency findings:
  CONSISTENT            8 items (#1-#8)
  NEEDS_CLARIFICATION   3 items (#9 RQ partitions, #10 contribution numbering,
                        #12 evidence-matrix coverage gap for E1)
  INCONSISTENT          1 item  (#11 F-0 RQ3 wording presupposes attribution)

Candidate contributions: C-1 composition layer; C-2 mapping authority;
  C-3 verdict/dispatch separation; C-4 reproducible cost measurement

Paper outline: 10 sections with goal/claim/evidence per section

Research question mapping: RQ1-RQ4 with support level and limits

Unresolved issues: 7 items (dispatch incomplete, runtime integration, atomicity/replay,
  scale, backend scope, attribution, frozen-document wording)
```

**状态：P6_F_3 = READY_FOR_INDEPENDENT_REVIEW**。提交推送后停止，不启动 P6-F-4。
