# PAPER-S1.3 — Security Evidence Matrix & Claim Freeze

**Status:** `PAPER-S1.3 = READY_FOR_INDEPENDENT_REVIEW`
**Type:** read-only audit + report. No production code, circuit, protocol, test or
proof public input was modified. The only added file is this report.

| Item | Value |
| --- | --- |
| Repository | `kaikai-cao/online-agent-budget-lab` |
| Parent SHA | `40afd9e70e246cdb013319b9aa1534602b4340fc` |
| Publish Root | `84fbb342910015acfdc2d293c4f6b5e37a3995a2` |
| Branch | `paper-s1-3-security-evidence-matrix` |
| Worktree | `D:\Research\online-agent-budget-lab-paper-s1-3-security-evidence-matrix` |

Evidence classes: `SOURCE_VERIFIED`, `TEST_VERIFIED`, `REAL_E2E_VERIFIED`,
`REPORTED`, `NOT_VERIFIED`. Existence of a check is never upgraded to an
experimentally verified rejection.

## 1. Executive Summary

The first paper can freeze three contributions with different evidence
strengths:

| Claim | Frozen wording | Strongest evidence | Boundary |
| --- | --- | --- | --- |
| **C1 Trusted resource state** | The Runtime and the official Rust CLI reject an authorization whose Resource Root identity, publisher signature/validity or anchor freshness is untrusted, before budget admission and tool dispatch. | `REAL_E2E_VERIFIED` for expired publisher key, rolled-back signed config, and stale record vs newer anchor; `SOURCE_VERIFIED` for the commitment recompute branch | Root-commitment substitution (A2) is `NOT_VERIFIED`; the stale-record experiment seeds the newer anchor state; root **membership** is not wired into the Web Runtime |
| **C2 Runtime ↔ ZKP context binding** | The Runtime rebuilds the four terminal task bindings from trusted server context and compares them with the R_auth public inputs before the official three-proof Groth16 CLI; rejection precedes budget and dispatch. | `REAL_E2E_VERIFIED` (HTTP 200/VALID happy path; 403/400/409 attacks with 0 budget / 0 dispatch); `TEST_VERIFIED` for Gate ordering | Gate/profile rejection is not the same as a cryptographic proof failure; per-request latency is unmeasured |
| **C3 Multi-Agent authorization relation** | The auth-scope-chain circuit enforces identity, path-depth, credential-hash-chain and scope relations. | `TEST_VERIFIED` (138 Rust tests passed in S1.3) | **No Web Runtime Parent → Child trusted authorization chain**: delegation records are unsigned and `parent_authorization_digest/nonce` are not consumed (S1.2) |

The paper's core is C2. C1 is a real but bounded trust-chain result. C3 must be
stated as circuit-level evidence only.

## 2. Phase 0 Git gate

| Check | Result |
| --- | --- |
| Parent `40afd9e` exists | exit 0 (`PAPER-S1.2-PHASE0: audit parent-child authorization gap`) |
| Publish Root ancestor of Parent | exit 0 |
| Local branch `paper-s1-3-security-evidence-matrix` | did not exist |
| Remote branch | did not exist |
| Worktree path | did not exist |
| S1.2 worktree | HEAD `40afd9e`, clean |
| S1.1 worktree | HEAD `fb84c63`, clean |
| S1.0 worktree | HEAD `fd238f9`, clean |
| Publish worktree | HEAD `84fbb34`, clean |

No dirty historical worktree was cleaned. The worktree was created only after
all gates passed:

```
git worktree add -b paper-s1-3-security-evidence-matrix \
  D:\Research\online-agent-budget-lab-paper-s1-3-security-evidence-matrix \
  40afd9e70e246cdb013319b9aa1534602b4340fc
```

## 3. C1 — Trusted resource-state verification

### 3.1 Claim under audit

A tool call is authorized only if the Resource Root identity is the Runtime's
trusted Root, the Root record carries a valid publisher signature within the
publisher-key validity window, the record's declared Root commitment equals the
recomputed commitment, and (where an anchor state already exists) the record is
not stale relative to the persisted anchor.

### 3.2 Implementation and source evidence (`SOURCE_VERIFIED`)

| Property | Implementation | Source |
| --- | --- | --- |
| Trusted Root ID pinned before the CLI | `RuntimeProofGate._check_root_id` | `src/online_budget/agent_runtime.py:168`, `:209-230` |
| Root record schema/domain and publisher signature | `TrustAdapter::verify_root_record` | `experiments/p2_5_1_c1_resource_edge_root_trust/src/verifier_adapter.rs:144-155` |
| Publisher key validity window | `PublisherKeyRegistry::lookup(..., now)` | `publisher_registry.rs:98-106`; call at `verifier_adapter.rs:146` |
| Declared vs recomputed Root commitment | `recomputed_root_commitment()` comparison | `verifier_adapter.rs:157-160`; constructor also rejects mismatch in `record.rs:201-230` |
| Freshness / anti-rollback | `decide_freshness` + `commit_identity` | `freshness.rs:65-95`; `anchor_store.rs:136-190`, `:271-373` |
| Manifest-to-anchor binding (config rollback) | `open_for_manifest` fingerprint/generation check | `config.rs:389`; `anchor_store.rs:158-187` |
| PI13 vs trusted projection | `check_resource_edge_root_commit` | `experiments/p2_5_1_b3_cross_proof_verifier/src/lib.rs:285-293` |
| Rejection before budget/dispatch | Gate runs before `consume_*` and `execute` | `agent_runtime.py:314` vs `:354-367`; `web/server.py:244-279` |

### 3.3 Experiment evidence

| Experiment | Input | Observed | Class |
| --- | --- | --- | --- |
| S1.1 A3-1 | publisher key `valid_until = 1`, record/binding signatures unchanged | HTTP 403 `EXECUTION_DENIED`; CLI started once, `ROOT_UNTRUSTED`; budget 0; dispatch 0; audit `DENIED` | `REAL_E2E_VERIFIED` (re-run in S1.3) |
| S1.1 A3-2a | re-signed manifest with `map_epoch = 9` after baseline committed `10` | HTTP 403; CLI started, process failure (`ProofCliProcessError`) at the anchor config binding; budget/dispatch unchanged | `REAL_E2E_VERIFIED` (re-run in S1.3) |
| S1.1 A3-2b | baseline record replayed against anchor seeded to `map_epoch = 11` | HTTP 403; CLI started, `ROOT_UNTRUSTED` (`StaleMapEpoch`); budget/dispatch unchanged | `REAL_E2E_VERIFIED` (anchor precondition seeded) |
| S1.1 A2 | declared commitment ≠ recomputed commitment with a valid signature | attack input cannot be constructed; exporter panics with `RootCommitmentMismatch` | `NOT_VERIFIED` |
| M1.2-B Root mismatch | bundle `resource_edge_root_id` differs | 403; CLI 0 calls; budget 0 | `REAL_E2E_VERIFIED` (re-run in S1.3) |

**Boundary rules frozen for writing**

* A3-1 proves the **publisher-key time-validity** branch. The Root record schema
  has no record-level `expires` field; do not describe A3-1 as record expiry.
* A3-2a is rejected by the **anchor config binding** (manifest fingerprint), not
  by `map_epoch` freshness, and the CLI surfaces it as a process failure.
* A3-2b exercises the freshness branch, but the newer anchor state is seeded by
  the test because one immutable manifest is bound per anchor database.
* A2 remains `NOT_VERIFIED`. Do not replace it with a signature-failure test.
* Root **membership** (which resources belong to the Root) has no production
  consumer in the current Web Runtime; only `terminal_resource_commit` from the
  profile is bound.

## 4. C2 — Runtime ↔ ZKP authorization-context binding

### 4.1 Claim under audit

The Runtime derives the task's terminal bindings from trusted server-side
context, compares them byte-for-byte with the R_auth public inputs, and only then
invokes the official three-proof Groth16 CLI. A mismatch rejects before budget
admission and tool dispatch.

### 4.2 Implementation and source evidence (`SOURCE_VERIFIED`)

| Property | Implementation | Source |
| --- | --- | --- |
| Arguments commitment | `terminal_arguments_commit(arguments_digest)` | `agent_runtime.py:180`, `:189-194` |
| Requested cost commitment | `_canonical_cost_bytes(requested_cost)` | `agent_runtime.py:181` |
| Terminal executor agent commitment | `terminal_exec_agent_commit(subject_id)` | `agent_runtime.py:182` |
| Terminal resource commitment | `terminal_resource_commit(resource_id)` | `agent_runtime.py:183` |
| Trusted Root ID | `_check_root_id` | `agent_runtime.py:168`, `:209-230` |
| VK set pin | equality with `self.vk_set_id` | `agent_runtime.py:169-171` |
| Gate before budget/dispatch | `proof_gate.enforce` at `:314`; `consume_*` at `:354-363`; `execute` at `:367` | `agent_runtime.py:280-371` |
| Profile-level task checks | tool / resource / cost | `web/runtime_execution.py:414-419` |
| Web arguments digest check | stored task digest comparison | `web/server.py:244-252` |
| Three-proof order | O2 → R_auth → B3.18 | `experiments/p2_5_1_b3_cross_proof_verifier/src/lib.rs:417-442` |
| Cross-proof equality | PI13, request commit, allocation commit, edge binding | `lib.rs:444-460`; trusted-root comparison `:285-293` |

### 4.3 Experiment evidence

| Experiment | Attack / path | HTTP | CLI | Budget Δ | Dispatch Δ | Audit | Rejection layer | Class |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| M1.2-B happy | valid bundle | 200 | 1 × `VALID` | +1 | 1 | `EXECUTED` | — | `REAL_E2E_VERIFIED` |
| M1.2-B crypto | tamper O2 `approval_tag` | 403 | 1 × `PROOF_INVALID` | 0 | 0 | `DENIED` | Rust Groth16 verifier | `REAL_E2E_VERIFIED` |
| M1.2-B root | wrong Root ID | 403 | 0 | 0 | 0 | `DENIED` | Python Gate (Root ID) | `REAL_E2E_VERIFIED` |
| S1.1 A4 | forged `terminal_exec_agent_commit` | 403 | 0 | 0 | 0 | `DENIED` | Python Gate (terminal binding) | `REAL_E2E_VERIFIED` |
| S1.1 A5 | forged arguments, stored digest kept | 400 | 0 | 0 | 0 | `DENIED` | Web digest check | `REAL_E2E_VERIFIED` |
| S1.1 A6 | task cost 2 vs profile 1 | 409 | 0 | 0 | 0 | `DENIED` | Runtime Profile | `REAL_E2E_VERIFIED` |
| S1.1 A7 | task resource `resource-evil` | 409 | 0 | 0 | 0 | `DENIED` | Runtime Profile | `REAL_E2E_VERIFIED` |
| S1.1 A8 | forged `vk_set_id` | 403 | 0 | 0 | 0 | `DENIED` | Python Gate (VK set) | `REAL_E2E_VERIFIED` |

All S1.1 rows were re-executed in this S1.3 worktree
(`Ran 14 tests ... OK`, 131.125 s; the wall time covers fixture export and CLI
build and is not a per-request latency).

**Boundary rules frozen for writing**

* A4/A8 and the Root-ID mismatch are **Proof Gate** rejections; they are not
  cryptographic proof failures.
* A6/A7 are **Runtime Profile** rejections; they never reach the Gate or the CLI.
* A5 is a **Web request-validation** rejection.
* Only the M1.2-B crypto row demonstrates a real `PROOF_INVALID` from Groth16.
* The Gate checks the four terminal inputs and Root/VK, but does **not** check
  `parent_agent_commit` or `root_authorization_commit` (see C3).

## 5. C3 — Multi-Agent authorization relation

### 5.1 Frozen limited claim

The auth-scope-chain circuit proves, inside R1CS, that a terminal credential is
connected to a root authorization through a depth-bounded credential/delegation
hash chain whose parent/child agent commitments and scopes are consistent. It does
**not** prove that a real Parent signed/authorized the Child at the Web Runtime
boundary.

### 5.2 Implementation and test evidence

| Property | Implementation | Evidence | Class |
| --- | --- | --- | --- |
| Credential structure (subject, parent credential, scope, delegation state, nonce, active) | `native.rs:122-147` | — | `SOURCE_VERIFIED` |
| Delegation edge (parent/child agent and scope commitments) | `native.rs:149-168`; derived at `:912-925` | — | `SOURCE_VERIFIED` |
| Parent agent commitment PI | `native.rs:505`; `circuit.rs:635`; `web/proof_service.py:68-88`; `web/spec/openapi.yaml:700-708` | — | `SOURCE_VERIFIED` |
| Depth constraints | `neg_path_depth_does_not_increment`, `neg_path_depth_exceeds_max_depth`, `neg_remaining_depth_*` | 133 tests passed | `TEST_VERIFIED` |
| Parent/child identity relation | `neg_first_delegation_parent_agent_mismatch`, `neg_parent_agent_public_input_is_tampered`, `neg_root_agent_cannot_impersonate_direct_parent_at_depth_gt_one` | tests `auth_scope_chain.rs:660`, `:667`, `:735` | `TEST_VERIFIED` |
| Scope constraints | `neg_task_operation_not_in_terminal_scope`, `neg_task_target_not_in_terminal_scope`, `neg_task_resource_not_in_terminal_scope`, `neg_task_role_not_in_terminal_scope`, `neg_first_delegation_parent_scope_mismatch` | tests passed | `TEST_VERIFIED` |
| Bypass / chain-edge completeness | `neg_bypass_one_delegation_edge` | `auth_scope_chain.rs:760` | `TEST_VERIFIED` |
| Positive chain for every allowed depth | `positive_chain_is_satisfied_for_every_allowed_depth` | `auth_scope_chain.rs:400` | `TEST_VERIFIED` |
| Parent signature trust anchor | `host.rs:3`: module does not verify signatures and is not part of R1CS | none | `NOT_VERIFIED` |
| Web Runtime Parent → Child authorization | delegation records unsigned; digest/nonce not consumed; profile has no parent; Gate does not check parent PI | S1.2 Phase 0 audit | `NOT_VERIFIED` |

S1.3 Rust run:

```
cargo test --manifest-path experiments/p2_5_1_b3_3_1_auth_scope_chain/Cargo.toml
```

Observed: `auth_scope_chain` 133 passed, `runtime_commitment_vectors` 5 passed,
0 failed, 159.11 s.

**Boundary rules frozen for writing**

* Allowed: "Circuit-level identity/path/scope relations are enforced and tested."
* Forbidden: "The Web Runtime completes a trusted Parent → Child authorization
  loop." S1.2 establishes the opposite: the delegation record is an unsigned CRUD
  record, `parent_authorization_digest/nonce` are issuer-signed but unresolved,
  the Runtime Profile has no parent, and the Gate does not bind
  `parent_agent_commit`.
* `parent_agent_commit` being internally consistent inside the proof is not
  evidence of Parent consent.

## 6. Unified security evidence matrix

| Claim | Security property | Implementation | Source evidence | Test evidence | E2E evidence | Attack coverage | Runtime outcome | Budget outcome | Dispatch outcome | Evidence level | Limitation |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| C1 | Trusted Root ID pinned | `agent_runtime.py:168,209-230` | SOURCE | `test_web_runtime_execution` (30 pass) | M1.2-B root mismatch | A1 | 403, CLI 0 | 0 | 0 | `REAL_E2E_VERIFIED` | Root ID ≠ commitment authenticity |
| C1 | Publisher signature + key window | `verifier_adapter.rs:144-155`; `publisher_registry.rs:98-106` | SOURCE | Rust trust tests (`TEST_VERIFIED` per S1.0) | S1.1 A3-1 | A3-1 | 403, `ROOT_UNTRUSTED` | 0 | 0 | `REAL_E2E_VERIFIED` | Publisher-key validity, not record expiry |
| C1 | Root commitment recompute | `verifier_adapter.rs:157-160`; `record.rs:201-230` | SOURCE | constructor rejects mismatch | none | A2 | n/a | n/a | n/a | `NOT_VERIFIED` | Attack input unrepresentable with valid signature |
| C1 | Freshness / anti-rollback | `freshness.rs:65-95`; `anchor_store.rs:136-190,271-373` | SOURCE | Rust trust tests | S1.1 A3-2a/A3-2b | A3-2 | 403; process failure or `ROOT_UNTRUSTED` | 0 | 0 | `REAL_E2E_VERIFIED` (A3-2b seeded) | Config binding precedes freshness; newer anchor seeded |
| C1 | PI13 vs trusted root projection | `b3/lib.rs:285-293` | SOURCE | Rust verifier tests | M1.2-B happy path | Positive-path cross-proof binding (M1.2-B) | accepted only on valid proof | +1 | 1 | `REAL_E2E_VERIFIED` | Requires trusted projection input |
| C2 | Arguments commitment | `agent_runtime.py:180`; `server.py:244-252` | SOURCE | Gate tests | S1.1 A5 | A5 | 400 | 0 | 0 | `REAL_E2E_VERIFIED` | Web check is digest equality on stored task |
| C2 | Requested cost commitment | `agent_runtime.py:181`; `runtime_execution.py:418` | SOURCE | Gate/profile tests | S1.1 A6 | A6 | 409 | 0 | 0 | `REAL_E2E_VERIFIED` | Profile rejection, not ZKP failure |
| C2 | Terminal executor agent commitment | `agent_runtime.py:182` | SOURCE | Gate tests | S1.1 A4 | A4 | 403 | 0 | 0 | `REAL_E2E_VERIFIED` | Child only; no parent binding |
| C2 | Terminal resource commitment | `agent_runtime.py:183`; `runtime_execution.py:416` | SOURCE | Gate/profile tests | S1.1 A7 | A7 | 409 | 0 | 0 | `REAL_E2E_VERIFIED` | Membership not proven |
| C2 | VK set pin | `agent_runtime.py:169-171` | SOURCE | Gate tests | S1.1 A8 | A8 | 403 | 0 | 0 | `REAL_E2E_VERIFIED` | — |
| C2 | Gate before budget/dispatch | `agent_runtime.py:314,354-367` | SOURCE | unit tests | all S1.1 rejection rows | A4-A8 | denied before settlement | 0 | 0 | `REAL_E2E_VERIFIED` | — |
| C2 | Three-proof order O2→R_auth→B3.18 | `b3/lib.rs:417-442` | SOURCE | Rust verifier tests | M1.2-B happy/crypto | Positive-path cross-proof binding (M1.2-B); A9 (tamper a proof) | `VALID` / `PROOF_INVALID` | +1 / 0 | 1 / 0 | `REAL_E2E_VERIFIED` | No per-request latency |
| C3 | Credential/delegation hash chain | `native.rs:122-168,904-925` | SOURCE | 133 Rust tests | none | A10 | circuit accepts/rejects | n/a | n/a | `TEST_VERIFIED` | Circuit-level only |
| C3 | Depth and scope constraints | `native.rs`; `auth_scope_chain.rs` | SOURCE | negative/positive tests | none | A10 | circuit rejects | n/a | n/a | `TEST_VERIFIED` | No Web chain |
| C3 | Parent signature trust anchor | none | `host.rs:3` | none | none | — | n/a | n/a | n/a | `NOT_VERIFIED` | No signed delegation object |
| C3 | Web Parent → Child authorization | none | S1.2 report | none | none | PC-1..PC-9 | n/a | n/a | n/a | `NOT_VERIFIED` | Design gap; not implemented |
| C2 | Replay settlement | `runtime_execution.py:420`; `adapter.py:123-133,207-230`; `executor.py:407` | SOURCE | replay unit tests | S1.1 R1/R2/R3 | A11 | 200/200, same operation | 1 | 1 | `REAL_E2E_VERIFIED` | Duplicate audit rows; race window not forced |

## 7. Attack coverage matrix

| # | Attack | Coverage | Observed / status | Class |
| --- | --- | --- | --- | --- |
| A1 | Replace `resource_edge_root_id` | M1.2-B + S1.3 rerun | 403, CLI 0, budget 0 | `REAL_E2E_VERIFIED` |
| A2 | Replace Root Commitment | S1.1 attempt | unrepresentable with valid signature; `RootCommitmentMismatch` at construct time | `NOT_VERIFIED` |
| A3-1 | Expired publisher key | S1.3 rerun | 403, CLI 1, `ROOT_UNTRUSTED` | `REAL_E2E_VERIFIED` |
| A3-2a | Rolled-back signed config | S1.3 rerun | 403, CLI started, process failure at anchor binding | `REAL_E2E_VERIFIED` |
| A3-2b | Stale record vs newer anchor | S1.3 rerun | 403, CLI 1, `ROOT_UNTRUSTED` | `REAL_E2E_VERIFIED` (seeded) |
| A4 | Swap agent commitment | S1.3 rerun | 403, CLI 0 | `REAL_E2E_VERIFIED` |
| A5 | Tamper arguments | S1.3 rerun | 400, CLI 0 | `REAL_E2E_VERIFIED` |
| A6 | Change requested cost | S1.3 rerun | 409, CLI 0 | `REAL_E2E_VERIFIED` |
| A7 | Swap resource | S1.3 rerun | 409, CLI 0 | `REAL_E2E_VERIFIED` |
| A8 | Swap VK set | S1.3 rerun | 403, CLI 0 | `REAL_E2E_VERIFIED` |
| A9 | Tamper a proof | S1.3 rerun | 403, CLI 1, `PROOF_INVALID` | `REAL_E2E_VERIFIED` |
| A10 | Parent/Child chain mismatch | circuit tests | circuit rejects wrong parent/depth/scope/bypass | `TEST_VERIFIED` |
| A11 | Replay a request | S1.3 rerun | 200/200, budget 1, dispatch 1 | `REAL_E2E_VERIFIED` |
| A12 | All rejection paths | aggregate | every tested rejection has 0 budget / 0 dispatch / `DENIED` audit | `REAL_E2E_VERIFIED` for A1/A3-A9/A11; others as above |
| PC-1..PC-9 | Parent→Child allow/replace/scope/budget/missing cases | not implemented | no runtime parent authorization to attack | `NOT_VERIFIED` |

## 8. Existing performance data and gaps

### 8.1 Data that exists (`REPORTED`)

Source: `experiments/unified_release_benchmark_p2_4_5/results/groth16/benchmark_summary.csv`
and `results/environment.json`. Environment: Windows 11 `10.0.26320`, Intel
Family 6 Model 183, 28 logical CPUs, 31.7 GiB RAM, rustc/cargo 1.98.1, release
build, offline, 5 samples + warmup.

| Variant | Constraints | Setup ms (median) | Prove ms (median) | Verify ms (median) | Proof bytes | PK bytes | VK bytes | Public inputs |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `old_p2_1_1` | 4038 | 110 | 138 | 2 | 192 | 1,167,840 | 632 | 5 |
| `ac1_original` (O2) | 8850 | 213 | 269 | 2 | 192 | 2,914,464 | 632 | 5 |
| `ac1_policy_poly` (O2) | 8845 | 203 | 265 | 3 | 192 | 2,913,504 | 632 | 5 |
| `ac1_identity_direct` (O2) | 8455 | 207 | 257 | 3 | 192 | 2,819,664 | 632 | 5 |

These are **O2-relation** measurements only. They must not be presented as
three-proof system performance.

### 8.2 Data that does not exist

| Metric | Status |
| --- | --- |
| R_auth (17 PI) setup/prove/verify time, proof/PK/VK size | not recorded |
| B3.18 setup/prove/verify time, proof/PK/VK size | not recorded |
| Three-proof combined CLI verification time | not recorded; S1.3 suite wall time 131.125 s covers export + build + 14 scenarios and is not a latency metric |
| Runtime Gate overhead | not measured |
| HTTP end-to-end authorization latency (per request) | not measured |
| Coordinator / Executor overhead | not measured |
| Parent→Child circuit verification cost | not measured; only circuit shape reported fixed across depth (`circuit_shape_is_fixed_across_depth`) |
| Scaling with 1/2/4/8 agents | not measured; only a two-independent-profile unit scenario (not a chain) |

## 9. Paper contribution boundary (frozen)

| Contribution | Frozen claim | Boundary |
| --- | --- | --- |
| **C1** Trusted resource-state verification | Root identity, publisher signature/key window, anchor freshness and trusted root projection are enforced before budget/dispatch; rejected attacks consume no budget and dispatch no tool | A2 `NOT_VERIFIED`; A3-2b seeds the newer anchor; root membership not wired; config rollback fails as a CLI process error |
| **C2** Runtime ↔ ZKP context binding | Core contribution: four terminal bindings are rebuilt from trusted context and compared before the official three-proof CLI; Gate rejection precedes budget and dispatch | Gate/profile/web rejections are distinct mechanisms and must not be merged into "ZKP failure"; no latency claims |
| **C3** Multi-Agent authorization relation | Circuit-level identity, depth, credential-chain and scope relations are enforced and tested | **Not** a Web Runtime Parent → Child authorization loop; no Parent signature trust anchor; `parent_agent_commit` internally consistent only |

Explicitly **out of scope** for the first paper:

* complete Parent → Child Runtime authorization loop (S1.2 stopped at Phase 0);
* complete Coordinator state machine;
* A3-A2;
* B.3.3 extensions;
* 4D scope circuitization;
* Nova / Folding / Recursive Proof;
* production distributed Agent scheduling;
* commercial-grade IAM features.

S1.2 Option B (signed `ParentDelegation`) is not implemented in this phase and
must not appear as a result.

## 10. Unverified items

| Item | Reason | Label |
| --- | --- | --- |
| A2 Root-commitment substitution with valid signature | frozen constructor rejects mismatch; attack input unrepresentable | `NOT_VERIFIED` |
| A3-2b legitimate newer-anchor commit | one immutable manifest per anchor DB; newer state seeded by the test | `NOT_VERIFIED` (for the legitimate-history interpretation) |
| PC-1..PC-9 | no signed Parent authorization / runtime chain | `NOT_VERIFIED` |
| C3 parent signature trust anchor | `host.rs` explicitly not signature-verifying | `NOT_VERIFIED` |
| R3 deterministic race interleaving | only observed; race window not forced | `REPORTED` observation, invariant `REAL_E2E_VERIFIED` |
| Root membership | no production consumer in Web Runtime | `NOT_VERIFIED` |
| R_auth/B3.18/three-proof timing, Gate/HTTP/Coordinator overhead, agent scaling | no measurements | `NOT_VERIFIED` |
| Audit duplication on replay (two `EXECUTED` rows) | observed, intentionally not fixed | `REAL_E2E_VERIFIED` observation |

## 11. S1.4 performance experiment recommendations

Do not run a generic benchmark. Measure only what the paper needs:

1. **Per-proof primitives** (release build, ≥5 samples + 1 warmup):
   O2 (5 PI), R_auth (17 PI), B3.18 (3 PI). Report setup/prove/verify median,
   p95, proof/PK/VK bytes, constraint count, fixed hardware.
2. **Three-proof CLI verification**: end-to-end `verify` of the combined bundle;
   separate parse/verify time if the CLI exposes it; report median/p95 and
   stdout size.
3. **Runtime Gate overhead**: time of `RuntimeProofGate.enforce` excluding the
   CLI subprocess, for valid and each rejected class.
4. **HTTP authorization latency**: per request, split into Web validation,
   Gate, CLI subprocess, Coordinator, Executor; ≥5 samples, report median/p95.
5. **Coordinator / Executor overhead**: consume/budget receipt and dispatch
   timing separately from proof verification.
6. **Agent scaling**: 1/2/4/8 independent profiles, same hardware, report
   throughput and latency; state clearly that this is not a chain.
7. **Parent→Child circuit cost** (if C3 stays in the paper): depth 1–4 prove and
   verify time; otherwise omit.

All raw outputs must be stored as JSON/CSV with environment metadata; suite wall
time is not a substitute for any of the above.

## 12. Reproduction

Environment used for S1.3: Windows, Python 3.14.7, rustc/cargo 1.98.1.

```
$env:PYTHONPATH="$PWD\src;$PWD"
python -m unittest tests.test_web_runtime_execution -v

$env:P2_5_1_RUNTIME_HTTP_E2E = "1"
python -m unittest tests.test_web_runtime_http_e2e -v
Remove-Item Env:P2_5_1_RUNTIME_HTTP_E2E

cargo test --manifest-path experiments\p2_5_1_b3_3_1_auth_scope_chain\Cargo.toml
```

Observed in this worktree:

* runtime execution: `Ran 30 tests ... OK` (2.540 s);
* real HTTP E2E: `Ran 14 tests ... OK` (131.125 s, includes fixture export and
  CLI build; not a latency metric);
* auth scope chain: 133 + 5 passed, 0 failed (159.11 s).

No test or production file was modified. The S1.1 14-test suite and the S1.3
Rust run are the current independently reproduced evidence; older O2 benchmark
files are `REPORTED` only.
