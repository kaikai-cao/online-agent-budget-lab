# PAPER-S1.0 — Security Claim and Attack Coverage Audit

**Status:** `PAPER_S1_0 = READY_FOR_INDEPENDENT_REVIEW`
**Type:** read-only audit. No production code, circuit or test was modified.

| Item | Value |
| --- | --- |
| Repository | `kaikai-cao/online-agent-budget-lab` |
| Parent SHA | `fb0d625b11eef073caf658d1903aecc7f97321fd` |
| Branch | `paper-s1-0-security-claim-coverage-audit` |
| Worktree | `D:\Research\online-agent-budget-lab-paper-s1-0-security-claim-coverage-audit` |
| Publish Root | `84fbb342910015acfdc2d293c4f6b5e37a3995a2` |

Evidence classes used below: `SOURCE_VERIFIED`, `TEST_VERIFIED`,
`REAL_E2E_VERIFIED`, `NOT_VERIFIED`, `NOT_APPLICABLE`. "Source exists" is never
upgraded to "experimentally verified".

## 1. Paper security claims

| ID | Claim |
| --- | --- |
| C1 | A tool call executes only after a **real** Groth16 verification of the O2, R_auth and B3.18 proofs by the official Rust verifier. |
| C2 | The executed subject, resource, cost and arguments are exactly the values committed in the verified R_auth proof (four terminal bindings). |
| C3 | Verification is evaluated against a server-trusted Resource Root record whose publisher signature, recomputed commitment and freshness/anti-rollback state are enforced. |
| C4 | The R_auth public input PI13 equals the trusted `resource_edge_root_commit` projected from that record. |
| C5 | Any verification failure leaves Coordinator budget and Executor/tool side effects unchanged (fail-closed). |
| C6 | Parent → Child credential chains bind the terminal credential to the executing Agent (multi-Agent authorization). |
| C7 | Retrying the same operation does not double-consume budget or double-execute the tool. |

C1/C2/C3/C4/C5 are in the first-paper core. C6 is only partially supported
(circuit level). C7 is supported at runtime-unit level only.

## 2. Seven-property matrix

Legend: `S` = SOURCE_VERIFIED, `T` = TEST_VERIFIED, `E` = REAL_E2E_VERIFIED,
`N` = NOT_VERIFIED.

| ID | Property | Implementation evidence | Class |
| --- | --- | --- | --- |
| S1 | Resource Root Trust | `experiments/p2_5_1_c1_resource_edge_root_trust/src/verifier_adapter.rs:130-166` `verify_root_record`: `binding.verify_signature` (:151), `record.recomputed_root_commitment()` (:157), `FreshnessState::from_record` + `commit_identity` (:162-164); `freshness.rs:65` `decide_freshness`; `anchor_store.rs:575,587,668` monotonic clock/anti-rollback. Entry point per authorization: `experiments/p2_5_1_web_proof_adapter/src/lib.rs:156-169` → `verify_three_proof_with_root_id` (`verifier_adapter.rs:228-235`, reads `RootRecordDirectory` + `RootIdentityBindingDirectory` then calls the trust adapter). | S + T (Rust), E (happy path only) |
| S2 | Root context consistency | (a) Root ID: `src/online_budget/agent_runtime.py:168` `_check_root_id(payload)` runs **before** the verifier call at `:196`; implementation `:209-230`; allocation root must equal gate root at `:265-269`. (b) Root commitment: recomputed inside C1 (`verifier_adapter.rs:157`) and compared to PI13 at `experiments/p2_5_1_b3_cross_proof_verifier/src/lib.rs:287-291` (error `:343-345`). The Runtime Gate never sees the commitment; only the CLI does. | (a) S + T + E; (b) S + T (Rust), E happy path only |
| S3 | Agent identity binding | `agent_runtime.py:182` `terminal_exec_agent_commit(subject_id)` is compared to the R_auth terminal input inside `enforce` (:150-207); wired from the trusted profile via `web/runtime_execution.py:367+` `_components`. | S + T (FakeVerifier), E happy path |
| S4 | Call-content binding | `agent_runtime.py:180-183` builds `terminal_arguments_commit` / `terminal_requested_cost` / `terminal_exec_agent_commit` / `terminal_resource_commit` from the trusted side and compares them to the bundle payload before the verifier; Web additionally rejects a wrong arguments digest before the Gate (`web/server.py:244-252`, 400). | S + T (unit/HTTP Fake), E happy path |
| S5 | Proof integrity | `experiments/p2_5_1_b3_cross_proof_verifier/src/lib.rs:398-437`: Groth16 verify order O2 (:417-421) → R_auth (:424-431) → B3.18 (:434+); cross-proof equality checks at `:250-291` (PI13, allocation commit, request commit, edge binding, policy version, op digest). CLI outcome mapping in `p2_5_1_web_proof_adapter/src/lib.rs:169+`; Python side `web/proof_cli.py` defines `VALID` / `PROOF_INVALID` / `WIRE_ERROR`. | S + T + E |
| S6 | Multi-Agent chain | Circuit/native: `experiments/p2_5_1_b3_3_1_auth_scope_chain/tests/auth_scope_chain.rs:400-805`, e.g. `neg_assignment_commit_rejects_wrong_exec_agent` (:630), `neg_assignment_commit_rejects_nonterminal_credential` (:645), `neg_root_agent_cannot_impersonate_direct_parent_at_depth_gt_one` (:667), `neg_bypass_one_delegation_edge` (:760). No `src/` or `web/` module references the chain crate (grep: no matches). Web runtime executes one profile per task; `test_parent_and_child_execute_through_real_runtime` uses two independent profiles/bundles (`tests/test_web_runtime_execution.py:237-262`), not a credential chain. | Circuit: S + T; Web chain: N |
| S7 | Ordering / rejection safety | `agent_runtime.py` `run_tool_call` enforces the Gate (`RuntimeProofGate.enforce`, :150) before budget admission and dispatch; `web/runtime_execution.py:404-448` calls `runtime.run_tool_call` and only then returns the receipt; `web/server.py:249,260,266,272` audits `DENIED` / `EXECUTED`. | S + T + E |

### 2.1 The two root propositions are separate

- **Root ID equality** is enforced in Python before the CLI (`agent_runtime.py:168`,
  `209-230`) and proven by `test_root_mismatch_is_rejected_before_cli`
  (verifier calls `0`, budget `0`) and by M1.2-B path 3 (CLI calls `0`).
- **Root commitment authenticity** is enforced only inside the Rust CLI
  (`verifier_adapter.rs:130-166` plus PI13 equality `lib.rs:287-291`). The Python
  Gate has no access to the commitment, so "Root ID matches" alone must never be
  presented as "Root commitment verified".
- **Resource membership** (which resources belong to the root) is projected by
  `resource_root_projection.py:168` and the C1 projection; it has **no production
  consumer in `src/` or `web/`** (grep: only a doc reference). Membership is
  therefore not established by the current Web path; the Runtime binds
  `terminal_resource_commit` from the profile's `resource_id` only.

## 3. Attack coverage matrix

All rows below were inspected at the Parent commit; nothing was modified.

| # | Attack | Source location | Existing test | Verifier | Expected / actual | Budget / dispatch | Conclusion |
| --- | --- | --- | --- | --- | --- | --- | --- |
| A1 | Replace `resource_edge_root_id` | `agent_runtime.py:168,209-230` | `test_web_runtime_execution.py:275` (`verifier.calls==0`); M1.2-B path 3 | Fake + **Real CLI** | 403/DENIED; CLI calls 0 | 0 / 0 | REAL_E2E_VERIFIED |
| A2 | Replace Root Commitment | `verifier_adapter.rs:157`; `b3/lib.rs:287-291` | `adapter_boundary.rs:202` (Rust) | Real Rust trust adapter | rejected | n/a | TEST_VERIFIED (Rust), no Web E2E |
| A3 | Expired / rolled-back Root | `freshness.rs:65`; `anchor_store.rs:575,587,668`; `projection.rs:360`; `adapter_boundary.rs:242` | same Rust tests | Real Rust | rejected | n/a | TEST_VERIFIED (Rust), no Web E2E |
| A4 | Swap Agent identity | `agent_runtime.py:182` | `test_runtime_proof_gate.py:231,300`; `test_web_runtime_execution.py:685` | Fake | rejected before verifier | 0 / 0 | TEST_VERIFIED (Fake); no real-CLI attack |
| A5 | Tamper Arguments | `agent_runtime.py:180`; `server.py:244-252` | `test_runtime_proof_gate.py:211`; `test_web_task_authorize.py:133`; `test_web_runtime_execution.py:685` | Fake / HTTP Fake | 400 or rejected before verifier | 0 / 0 | TEST_VERIFIED (unit/HTTP Fake) |
| A6 | Change `requested_cost` | `agent_runtime.py:181`; allocation checks `:371,402` in tests | `test_runtime_proof_gate.py:221,371,402` | Fake | rejected | 0 / 0 | TEST_VERIFIED (Fake) |
| A7 | Swap `resource` | `agent_runtime.py:183` | `test_runtime_proof_gate.py:241`; `test_web_runtime_execution.py:685` | Fake | rejected before verifier | 0 / 0 | TEST_VERIFIED (Fake) |
| A8 | Swap VK Set | `agent_runtime.py:169-171`; `adapter_boundary.rs:258` | `test_runtime_proof_gate.py:283`; `test_web_runtime_execution.py:714` | Fake + Real Rust | rejected | 0 / 0 | TEST_VERIFIED (both); no Web E2E |
| A9 | Tamper any proof | `b3/lib.rs:417-437` | M1.2-B path 2 (`o2.approval_tag`) | **Real CLI** | 403, `PROOF_INVALID` | 0 / 0 | REAL_E2E_VERIFIED |
| A10 | Parent/Child chain mismatch | `auth_scope_chain.rs:630,645,667,760` | circuit/native tests | Real circuits | rejected in circuit | n/a | TEST_VERIFIED (circuit); Web N |
| A11 | Replay a request | `executor.py` execution dedupe; adapter receipt cache; `web/runtime_execution.py:420` (`operation_id = task_id`) | `test_web_runtime_execution.py:264`; executor replay tests | Fake | same receipt, budget 1 | 0 extra / 0 extra | TEST_VERIFIED (Fake); no real-CLI/HTTP replay E2E |
| A12 | All rejection paths | Gate order + `server.py:249-272` | M1.2-B paths 2/3; Gate unit tests | Fake + Real CLI | denied, no side effects | 0 / 0 | REAL_E2E_VERIFIED (for A1/A9); others unit |

## 4. FakeVerifier vs real-CLI evidence boundary

| Test asset | Verifier | What it proves | What it does **not** prove |
| --- | --- | --- | --- |
| `tests/test_runtime_proof_gate.py` | Fake (`_Verifier` style, never Groth16) | Gate ordering, four terminal comparisons, root/VK pre-checks, budget/dispatch side-effect blocking | cryptographic soundness, wire encoding against Rust |
| `tests/test_web_runtime_execution.py` | `_Verifier` (`:41-48`, returns a canned `outcome`) | Web service wiring, profiles, coordinator budget, executor dispatch, replay dedupe, audit | any real proof verification |
| `tests/test_web_runtime_http_e2e.py` | `_CountingProofCli` wrapping the official `ProofCliRunner` (real subprocess, config/state/signer pinned) | real three-proof verification, real `PROOF_INVALID`, real root trust on the happy path | malicious mutation of root record/commitment, chain attacks, latency |
| `tests/test_web_real_proof_cli_e2e.py` | official `ProofCliRunner` | gate + real CLI accept the runtime-aligned bundle; four values byte-identical; export coverage guard | HTTP/Coordinator/Executor path |

The M1.2-B real E2E is the only current evidence that the Python Gate, the Rust
CLI, the Coordinator and the Executor cooperate on a real proof. It uses
`web/runtime_execution.py` + `WebGatewayServer` (real HTTP).

## 5. Multi-Agent Parent → Child coverage

- Circuit and native host tests cover depth, scope, parent links, terminal
  assignment, impersonation and bypass (`auth_scope_chain.rs:400-805`).
- **No production integration exists**: neither `src/` nor `web/` imports the
  chain crate; `RuntimeProfile` carries a single `subject_id` / `agent_id` and an
  `execution_grant` with a `parent_authorization_digest` field that is validated
  for shape only.
- `test_parent_and_child_execute_through_real_runtime` executes two **independent**
  profiles with two independent proof bundles and a FakeVerifier; it is not a
  credential-chain test.
- Therefore a paper claim of "multi-Agent Parent → Child authorization enforced
  end-to-end in the Web runtime" is **not supported**. The supported claim is
  circuit-level correctness of the chain relation.

## 6. Performance data inventory (existing data only)

| Item | Value | Source | Samples | Environment | Reproducible |
| --- | --- | --- | --- | --- | --- |
| Groth16 O2 AC-1 (original) | 8850 constraints; setup 213 ms; prove 269 ms; verify 2 ms; proof 192 B; pk 2,914,464 B; vk 632 B; 5 public inputs | `experiments/unified_release_benchmark_p2_4_5/results/groth16/benchmark_summary.csv` row `ac1_original` | 5 valid + 1 warmup (driver-internal) | Windows 11 10.0.26320, rustc 1.98.1, 28 logical CPUs, 32 GB RAM, `cargo build --release --offline` | Yes, `BENCHMARK_REPORT.md` |
| Groth16 O2 (policy-poly / identity-direct) | 8845 / 8455 constraints; 203 / 207 ms setup; 265 / 257 ms prove; 3 / 3 ms verify; 192 B proof; vk 632 B | same CSV | same | same | Yes |
| Legacy Groth16 relation | 4038 constraints; 110 ms setup; 138 ms prove; 2 ms verify; 192 B | same CSV | same | same | Yes |
| Single O2 integration E2E | authorization 1455.8 ms; execution 55.6 ms; prover 239 ms; verifier 3 ms; 192 B proof | `experiments/o2_agent_iam_integration_231/results/e2e/performance.json` + `P2_3_2_3_1_REPORT.md:114-124` | single runner run (explicitly not a general claim) | derived from that stage | Partially |
| R_auth (17 PI) prove/verify time, pk/vk size | **not recorded** | — | — | — | — |
| B3.18 prove/verify time, pk/vk size | **not recorded** | — | — | — | — |
| Three-proof combined CLI verification time | **not recorded**; M1.2-B whole-module wall time `126.424 s` covers fixture export + cargo build + 3 scenarios and must not be read as per-request latency | `tests/test_web_runtime_http_e2e.py` run log | 3 tests | this machine | Yes, but not a latency metric |
| Runtime Gate overhead | **not measured** | — | — | — | — |
| HTTP end-to-end authorization latency | **not measured** per request | — | — | — | — |
| Coordinator / Executor overhead | **not measured** | — | — | — | — |
| Multi-agent scale (2/4/8 agents) | **not measured**; only a 2-agent unit scenario | — | — | — | — |

`paper/p1_method_experiment_consolidation` contains the earlier IAM/SCIM
consolidation; per the task it is not evidence for the current ZKP three-proof
claims and is excluded.

## 7. Key open questions

1. A2/A3/A4/A5/A6/A7/A8/A10 have **no real-CLI + Web-HTTP attack run**. The Rust
   unit tests prove the verifier rejects them; they do not prove the full HTTP →
   Runtime → CLI → budget/dispatch chain rejects them with zero side effects.
2. Root **membership** (`project_resource_root`) has no production consumer; the
   Runtime binds `resource_id` from the profile, not from a verified projection.
   Whether the selected resource actually belongs to the proven root is not
   established by code.
3. Root freshness/anti-rollback has never been exercised through the Web path
   (M1.2-B always starts from an empty anchor state).
4. No multi-Agent credential-chain E2E; the Web runtime cannot express “child”.
5. Replay at the HTTP level was not tested with a real CLI (runtime dedupe is
   FakeVerifier-only).
6. No per-proof or per-request latency/size data for the R_auth and B3.18
   circuits, and no three-proof verification benchmark on the current hardware.

## 8. Minimal supplementary experiments

| ID | Experiment | Covers | Acceptance |
| --- | --- | --- | --- |
| E1 | Web HTTP attack matrix with the real CLI: A2 root commitment, A3 stale/rolled-back root, A4 wrong subject, A5 wrong arguments, A6 wrong cost, A7 wrong resource, A8 wrong VK set, A10 wrong chain | closes real-E2E gaps | each 403/DENIED, CLI call policy documented, budget 0, dispatch 0, audit reason |
| E2 | Multi-Agent chain E2E: depth-2 chain proofs, parent and child profiles, valid child execution + wrong terminal identity + bypass attack | S6 / C6 | valid child executes; wrong/broken chain rejected; budget unchanged on rejection |
| E3 | Performance protocol: per-proof prove/verify, proof/pk/vk sizes for O2 (17-PI R_auth, B3.18), combined CLI verification, Gate overhead, HTTP request latency, Coordinator/Executor overhead; ≥5 samples + warmup, fixed hardware, report median/p95 | performance claims | reproducible script + raw JSON, no suite-wall-time substitution |
| E4 | HTTP-level replay: authorize the same task twice with the real CLI; then a second task with the same proof bundle | C7 / A11 | second call does not consume budget or dispatch; audit shows one effective execution |

E1 + E3 are required before submission. E2 is required only if the paper keeps
the multi-Agent chain claim. E4 is small and closes an explicit reviewer
question.

## 9. GO / NO-GO

**GO — with a restricted claim set.** The first paper can claim, with current
evidence: real three-proof Groth16 verification by the official Rust verifier
(S5), four terminal bindings from the trusted Runtime context (S3/S4, unit-level
plus real happy path), server-trusted Root signature/commitment/freshness inside
the verifier (S1/S2, Rust-level plus real happy path), and fail-closed budget and
execution on `PROOF_INVALID` and Root-ID mismatch (S7/A12, real E2E) — **after**
running E1 (real-CLI attack matrix) and E3 (performance protocol) to close the
two explicit evidence gaps.

**NO-GO** for: (a) any claim that Parent → Child credential chains are enforced
end-to-end in the Web runtime (S6/A10; circuit-only evidence); (b) any
performance claim for R_auth/B3.18 or three-proof verification from current data
(not measured); (c) any claim that the Runtime verifies resource **membership**
in the root (no production consumer of the projection).

## 10. Commands executed in this read-only stage

```powershell
python -m unittest tests.test_runtime_binding tests.test_runtime_binding_encoding `
  tests.test_runtime_commitments tests.test_runtime_proof_gate `
  tests.test_resource_root_projection -v          # Ran 110 tests ... OK

python -m unittest tests.test_web_runtime_execution tests.test_web_task_authorize -v
                                                   # Ran 35 tests ... OK

$env:P2_5_1_RUNTIME_HTTP_E2E="1"
python -m unittest tests.test_web_runtime_http_e2e -v
                                                   # Ran 3 tests in 126.424s ... OK
```

`tests/test_web_real_proof_cli_e2e.py` was inspected but not re-executed in this
stage because the real HTTP suite already builds and drives the same official
CLI; the file's purpose and test methods are listed in §4. No production file,
circuit, or test was changed; the only repository addition is this report.
