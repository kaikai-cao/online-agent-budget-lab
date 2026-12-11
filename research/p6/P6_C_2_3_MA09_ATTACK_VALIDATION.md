# P6-C-2-3 — MA-09 Multi-Agent Attack Validation

Stage: **P6-C-2-3**
Status: **READY_FOR_INDEPENDENT_REVIEW**

## 1. Baseline and Phase 0 gate

| Item | Value |
| --- | --- |
| Repository | `kaikai-cao/online-agent-budget-lab` |
| Recovery clone | `D:\Research\recovery\online-agent-budget-lab-p6-a-r2` |
| Fixed Parent SHA | `ff2fecfe6d8b23865ac4aa4131e8809df0d383ea` (P6-C-2-2-R3) |
| Parent tree | `e9e6c1e5d0f3df0ec0bd791bd0e0e900ca1ba6a9` |
| Branch | `research/p6-c-2-3-ma09-attack-validation` |
| Worktree | `D:\Research\worktrees\p6-c-2-3-ma09-attack-validation` |
| Worktree HEAD before work | `ff2fecfe…d383ea` (equals Parent) |
| `main` | `467fa249c2c7f6971dd9f217ce0827e6f7bfc995` (untouched) |

Gate results:

| Check | Result |
| --- | --- |
| Origin remote is the expected GitHub repo | PASS |
| Fixed Parent commit and tree readable | PASS |
| Recovery clone working tree clean | PASS |
| Worktree HEAD equals the fixed Parent | PASS |
| Target local branch absent | PASS |
| Target remote branch absent | PASS |
| Target worktree path absent and not registered | PASS |
| No `clean` / `reset` / `gc` / `repack` executed | PASS |

Note on one gate item: the recovery clone itself is checked out on `main`
(`467fa249…`), which is its normal role — it hosts `main` plus historical
worktrees. Isolation is therefore established the same way as every prior stage:
the new worktree is created **from the fixed Parent** and its HEAD is verified to
equal that Parent before any work starts. No file in the clone was modified.

## 2. Method and evidence rules

* Every attack runs against the real composition verifier
  (`src/online_budget/collaboration_composition.py`) at the fixed Parent.
* **Every attack that claims a proof-layer rejection drives the production Rust
  binary** `p2-5-1-proof-verify-cli` with **real Groth16 proofs** for two
  children (O2 / AC-1, R_auth, B318 each). No mock verifier is used to support a
  proof-layer claim. The `_CountingRunner` in the suite wraps the real
  `ProofCliRunner`, never replaces it.
* Proof-layer cases first assert the raw CLI outcome, then assert the composition
  decision on the *same* mutated request. This keeps the CLI evidence independent
  of the composition logic.
* Each case copies a pristine anchor state directory, so the CLI's one-shot
  anchor semantics cannot silently turn a positive control into a rejection.
* Real-proof fixture (outside the repository, in `%TEMP%`): two bundles whose
  `PI[2]` equals the value derived by the P6-C-2-1 Authority from a frozen
  description (`2e3ae11e…633d59`), `PI[6]` identical across both, and
  `PI[3] / PI[4] / PI[15]` distinct.

## 3. Positive control

`CTRL-01` — valid signature over a Manifest bound to two real three-proof
bundles, correct ExecutionBinding, two independent Authority re-verifications,
distinct child identities → **ACCEPT**, exactly **2** proof verifications (one
per child), and **Dispatch still refused**.

`CTRL-02` — the same ACCEPT cannot be turned into a dispatch authorisation:
`require_dispatch_eligible()` raises `CompositionNotDispatchEligible`.

## 4. Attack matrix

Reject layers:

| Layer | Meaning |
| --- | --- |
| `manifest` | Manifest envelope / consistency validation |
| `signer-pin` | Pinned collaborator key lookup and validity |
| `three-proof` | Three-proof verification (Rust CLI), incl. cross-proof PI equality |
| `cli-envelope` | CLI envelope / proof deserialization (`WIRE_ERROR`) |
| `execution-binding` | Operation id and request fingerprint binding to real requests |
| `cross-group` | Cross-child equality and per-child binding checks |
| `root-task-authority` | P6-C-2-1 Trusted Root Task Mapping Authority |
| `dispatch-gate` | `require_dispatch_eligible()` |

| Attack | Mutation | Layer | Outcome | Reason | Proof calls | Dispatch |
| --- | --- | --- | --- | --- | --- | --- |
| CTRL-01 | none | accept | ACCEPT | `-` | 2 | REFUSED |
| M-01 | parent_agent_commit changed after signing | manifest | REJECT | `MANIFEST_SIGNATURE_INVALID` | 0 | REFUSED |
| M-02 | manifest_id changed after signing | manifest | REJECT | `MANIFEST_SIGNATURE_INVALID` | 0 | REFUSED |
| M-03 | signature value bit flipped | manifest | REJECT | `MANIFEST_SIGNATURE_INVALID` | 0 | REFUSED |
| M-04 | signature truncated | manifest | REJECT | `MANIFEST_MALFORMED` | 0 | REFUSED |
| M-05 | expires_at moved into the past | manifest | REJECT | `MANIFEST_OUTSIDE_VALIDITY_WINDOW` | 0 | REFUSED |
| M-06 | not_before moved into the future | manifest | REJECT | `MANIFEST_OUTSIDE_VALIDITY_WINDOW` | 0 | REFUSED |
| M-07 | third participant appended | manifest | REJECT | `MANIFEST_MALFORMED` | 0 | REFUSED |
| M-08 | one participant removed | manifest | REJECT | `MANIFEST_MALFORMED` | 0 | REFUSED |
| M-09 | participants[0] and [1] swapped | cross-group | REJECT | `CHILD_AGENT_BINDING_MISMATCH` | 2 | REFUSED |
| M-10 | both participants carry the same child agent | manifest | REJECT | `IDENTITY_COLLISION` | 0 | REFUSED |
| M-11 | unknown field attached to manifest | manifest | REJECT | `MANIFEST_MALFORMED` | 0 | REFUSED |
| M-12 | signer_key_id replaced by an unpinned id | signer-pin | REJECT | `SIGNER_NOT_PINNED` | 0 | REFUSED |
| M-13 | signer_public_key smuggled into the manifest | manifest | REJECT | `MANIFEST_MALFORMED` | 0 | REFUSED |
| A-01 | manifest points at an unknown root_task_ref | root-task-authority | REJECT | `ROOT_TASK_AUTHORITY_REJECTED` | 2 | REFUSED |
| A-02 | manifest root_task_commit replaced | cross-group | REJECT | `ROOT_TASK_MISMATCH` | 2 | REFUSED |
| A-03 | child B reports a different PI[2] | three-proof | REJECT | `THREE_PROOF_REJECTED` | 2 | REFUSED |
| A-04 | revoked mapping used | root-task-authority | REJECT | `ROOT_TASK_AUTHORITY_REJECTED` | 2 | REFUSED |
| A-05 | Fr encoded as 63 hex characters | three-proof | REJECT | `THREE_PROOF_REJECTED` | 1 | REFUSED |
| A-06 | re-issue same ref with a different description | root-task-authority | REJECT | `ROOT_TASK_MAPPING_CONFLICT` | 0 | REFUSED |
| A-07 | uppercase Fr encoding | three-proof | REJECT | `THREE_PROOF_REJECTED` | 1 | REFUSED |
| P-01 | r_auth_proof byte flipped | cli-envelope | REJECT | `THREE_PROOF_REJECTED` | 1 | REFUSED |
| P-02 | o2_proof byte flipped | cli-envelope | REJECT | `THREE_PROOF_REJECTED` | 1 | REFUSED |
| P-03 | b318_proof byte flipped | cli-envelope | REJECT | `THREE_PROOF_REJECTED` | 1 | REFUSED |
| P-04 | vk_set_id replaced by an unknown id | three-proof | REJECT | `THREE_PROOF_REJECTED` | 1 | REFUSED |
| P-05 | child A bundle sent to child B's pinned config | three-proof | REJECT | `PROOF_INVALID (cli)` | 1 | REFUSED |
| P-06 | r_auth PI[2] changed inside the bundle | three-proof | REJECT | `THREE_PROOF_REJECTED` | 1 | REFUSED |
| P-07 | o2 request_commit changed inside the bundle | three-proof | REJECT | `THREE_PROOF_REJECTED` | 1 | REFUSED |
| P-08 | b318 expected_o2_request changed | three-proof | REJECT | `THREE_PROOF_REJECTED` | 1 | REFUSED |
| P-09 | r_auth PI[6] parent changed | three-proof | REJECT | `THREE_PROOF_REJECTED` | 1 | REFUSED |
| P-10 | r_auth PI[15] child changed | three-proof | REJECT | `THREE_PROOF_REJECTED` | 1 | REFUSED |
| P-11 | child B's r_auth proof grafted into child A | three-proof | REJECT | `THREE_PROOF_REJECTED` | 1 | REFUSED |
| P-12 | child B's o2 proof grafted into child A | three-proof | REJECT | `THREE_PROOF_REJECTED` | 1 | REFUSED |
| P-13 | o2_proof and b318_proof swapped | three-proof | REJECT | `THREE_PROOF_REJECTED` | 1 | REFUSED |
| P-14 | token Fr replaced by a decimal string | cli-envelope | REJECT | `THREE_PROOF_REJECTED` | 1 | REFUSED |
| E-01 | child A request envelope id replaced after signing (proofs still valid) | execution-binding | REJECT | `CHILD_OPERATION_ID_MISMATCH` | 2 | REFUSED |
| E-02 | manifest child_operation_ids[0] replaced | execution-binding | REJECT | `CHILD_OPERATION_ID_MISMATCH` | 2 | REFUSED |
| E-03 | manifest child_request_fingerprints[0] replaced | execution-binding | REJECT | `CHILD_REQUEST_FINGERPRINT_MISMATCH` | 2 | REFUSED |
| E-04 | child A and child B requests submitted swapped | three-proof | REJECT | `THREE_PROOF_REJECTED` | 1 | REFUSED |
| E-05 | request mutated while the CLI call is in flight | execution-binding | REJECT | `post-verification mutation does not alter the verified snapshot; the same mutation applied before verification is caught by P-06` | 2 | REFUSED |
| E-06 | manifest duplicates one child request fingerprint | manifest | REJECT | `EXECUTION_BINDING_INVALID` | 0 | REFUSED |
| E-07 | collaboration operation id changed after signing | manifest | REJECT | `MANIFEST_SIGNATURE_INVALID` | 0 | REFUSED |
| C-01 | forged matching delegation contexts | dispatch-gate | REJECT | `-` | 2 | REFUSED |
| C-02 | no delegation contexts at all | dispatch-gate | REJECT | `-` | 2 | REFUSED |
| C-03 | accept then attempt dispatch | dispatch-gate | REJECT | `-` | 2 | REFUSED |
| C-04 | caller invents a C8 enable flag | dispatch-gate | REJECT | `-` | 2 | REFUSED |


## 5. Findings by attack family

### 5.1 Manifest integrity — VERIFIED_PROTECTED

All 13 manifest cases are rejected before any proof is verified except the one
cross-group case, which is rejected after both groups verify:

* any signed field mutated (`M-01`, `M-02`) or any signature bit flipped
  (`M-03`) → `MANIFEST_SIGNATURE_INVALID`;
* malformed signature (`M-04`), extra or missing participant (`M-07`, `M-08`),
  unknown field (`M-11`), smuggled `signer_public_key` (`M-13`) →
  `MANIFEST_MALFORMED`;
* outside the validity window in both directions (`M-05`, `M-06`) →
  `MANIFEST_OUTSIDE_VALIDITY_WINDOW`;
* duplicate child identity (`M-10`) → `IDENTITY_COLLISION`;
* unpinned signer (`M-12`) → `SIGNER_NOT_PINNED`, with **0** proof verifications,
  i.e. the manifest gate runs before any expensive work;
* swapped participants (`M-09`) → `CHILD_AGENT_BINDING_MISMATCH` after 2 proof
  verifications. Participant order is committed by the signature, and positional
  binding detects the swap.

### 5.2 Root Task Authority — VERIFIED_PROTECTED, with a documented cascade

* `A-01` unknown `root_task_ref` → `ROOT_TASK_AUTHORITY_REJECTED` after both
  groups verify. The proofs are genuine; only the persisted mapping is missing.
* `A-04` revoked mapping → `ROOT_TASK_AUTHORITY_REJECTED`.
* `A-06` re-issuing the same `root_task_ref` with a different description is
  refused by the Authority itself (`ROOT_TASK_MAPPING_CONFLICT`), and the original
  mapping still validates afterwards.
* `A-02`, `A-03`, `A-05`, `A-07` are **rejected earlier than the Authority**:
  a replaced manifest commitment is caught by the cross-group equality
  (`ROOT_TASK_MISMATCH`), while a mutated or badly encoded `PI[2]` is caught by
  the three-proof verifier (`THREE_PROOF_REJECTED`). This is defence in depth, not
  a gap: the Authority is the last line, not the only line.

### 5.3 Six real Groth16 proofs — VERIFIED_PROTECTED

Every case in this family was executed against the production CLI with real
proofs. Raw CLI outcomes:

| Case | Mutation | CLI outcome |
| --- | --- | --- |
| `P-01`/`P-02`/`P-03` | one byte flipped in `r_auth_proof` / `o2_proof` / `b318_proof` | `WIRE_ERROR` |
| `P-04` | unknown `vk_set_id` | `UNKNOWN_VK_SET` |
| `P-05` | child A bundle sent to child B's pinned config | `PROOF_INVALID` |
| `P-06` | `r_auth` PI[2] changed | `PROOF_INVALID` |
| `P-07` | `o2` `request_commit` changed | `PROOF_INVALID` |
| `P-08` | `b318` `expected_o2_request_commit` changed | `PROOF_INVALID` |
| `P-09` | `r_auth` PI[6] parent changed | `PROOF_INVALID` |
| `P-10` | `r_auth` PI[15] child changed | `PROOF_INVALID` |
| `P-11` | child B's `r_auth` proof grafted into child A | `PROOF_INVALID` |
| `P-12` | child B's `o2` proof grafted into child A | `PROOF_INVALID` |
| `P-13` | `o2_proof` and `b318_proof` swapped | `PROOF_INVALID` |
| `P-14` | `terminal_requested_cost` written as a decimal string | `WIRE_ERROR` |

`WIRE_ERROR` is produced by the adapter for a request that cannot be parsed at
the JSON envelope layer (including point decoding); `PROOF_INVALID` means the
envelope parsed and cryptographic or public-input verification failed.

The important result for the research question is `P-11` and `P-12`: a **valid
proof from one agent cannot be moved into the other agent's bundle**. Both
cross-agent grafts fail, because the public inputs (and, for `P-05`, the pinned
root record) differ per child.

### 5.4 ExecutionBinding — VERIFIED_PROTECTED

* `E-01` replaces the child request envelope id after signing. The envelope id is
  not covered by any proof input, so both proofs still return `VALID` (2 proof
  verifications); the binding check alone rejects with
  `CHILD_OPERATION_ID_MISMATCH`. This is the case that proves the binding is what
  closes the gap, not the proof layer.
* `E-02` / `E-03` replace the manifest operation id / fingerprint →
  `CHILD_OPERATION_ID_MISMATCH` / `CHILD_REQUEST_FINGERPRINT_MISMATCH`.
* `E-06` duplicates one fingerprint inside the manifest →
  `EXECUTION_BINDING_INVALID` at manifest consistency time.
* `E-07` changes the collaboration operation id after signing →
  `MANIFEST_SIGNATURE_INVALID`.
* `E-04` submits the two requests swapped. The swap is caught by the three-proof
  layer (`THREE_PROOF_REJECTED`, 1 verification) because child A's bundle under
  child B's pinned configuration is already invalid. `E-02` covers the pure
  binding path for the same class of attack when proofs remain valid.
* `E-05` mutates the request mapping while the CLI call is in flight. The verified
  bytes are the snapshot, so the decision is unchanged and the mutation cannot
  retroactively alter what was verified. The same mutation applied *before*
  verification is `P-06`, which is rejected.

### 5.5 C8 and Dispatch — FAIL_CLOSED / NOT_INTEGRATED

`C-01` forged matching `ParentDelegationContext` objects, `C-02` no delegation
contexts, `C-03` an ACCEPT followed by a dispatch attempt, and `C-04` a caller
inventing `C8_DELEGATION_AUTHENTICITY_INTEGRATED` / `C8_INTEGRATED` /
`c8_integrated` and setting them to `True` — all four are refused by
`require_dispatch_eligible()`.

Two distinct statements must stay separate:

* **Binding checked**: `authorization_reference_binding_checked` is `True` when
  the manifest, the proofs and the supplied delegation fields agree. Ordinary
  data can satisfy this.
* **Authenticity verified**: Registry signature, validity window and revocation
  of the two `ParentDelegation` credentials. **This is not integrated.** No
  attack in this stage claims to test it.

The gate is therefore recorded as `FAIL_CLOSED`, not `VERIFIED_PROTECTED`: it
refuses everything, including a fully valid collaboration, because the layer that
would authorise dispatch does not exist yet.

## 6. Cascade order (observed)

The observed rejection order across the whole matrix is:

```
manifest envelope / signature / validity
  -> pinned signer
  -> per-child three-proof verification (real CLI)
  -> ExecutionBinding (operation id, fingerprint)
  -> cross-group equalities and per-child bindings
  -> Root Task Authority (per child)
  -> dispatch gate
```

Three findings follow from it:

1. A cheaper layer frequently rejects before a later layer is reached. `A-02`,
   `A-03`, `A-05`, `A-07`, `E-04` and `E-01`'s proof-bearing variant never reach
   the Authority. This is intended defence in depth, but it means a later layer
   must not be described as "the control that stops attack X" when an earlier
   layer already does.
2. `SIGNER_NOT_PINNED`, `MANIFEST_MALFORMED` and `MANIFEST_SIGNATURE_INVALID`
   reject with **0** proof verifications; every proof-bearing case costs 1–2 CLI
   invocations. Verification cost is therefore not paid for cheap envelope
   attacks.
3. Reaching the Authority requires two valid proof groups, so the Authority
   comparison is only exercised in `A-01` and `A-04` — exactly the two cases where
   the mapping itself is wrong.

## 7. Boundaries

* `collaboration_operation_id` is covered by the signature but is not bound to
  anything inside the child requests: the adapter request schema has no such
  field. Binding it needs the collaboration state machine, which does not exist.
* `manifest_nonce` is signed but is not consumed. Replaying the same signed
  manifest is not detectable by this layer. **NOT_TESTED** here, by design.
* The Authority detects row substitution through its persisted per-reference head,
  but not a rollback of the whole SQLite file (no external monotonic anchor).
* `RuntimeProofGate` is not wired to the composition verifier, and the Web task
  creation path does not call it.
* Two children need two pinned configurations in the real fixture, because their
  ResourceEdgeMap roots differ. Deployment orchestration for that is not
  implemented.

## 8. Status classification

| Area | Status | Basis |
| --- | --- | --- |
| Manifest integrity and signer pinning | VERIFIED_PROTECTED | 13/13 rejected, real signature checks |
| Root Task Authority binding | VERIFIED_PROTECTED | 2 cases reach the Authority and are rejected; 4 more are rejected earlier |
| Six Groth16 proof composition | VERIFIED_PROTECTED | 14 cases, production CLI, real proofs |
| ExecutionBinding to real requests | VERIFIED_PROTECTED | 6 cases incl. a proof-valid envelope attack (`E-01`) |
| Cross-group identity / subtask / assignment | VERIFIED_PROTECTED | `M-09`, plus the retained P6-C-2-2 suite |
| C8 delegation authenticity | NOT_INTEGRATED | layer absent by design |
| Dispatch authorisation | FAIL_CLOSED | all four C-cases refused |
| Runtime integration (E2E) | NOT_INTEGRATED | `RuntimeProofGate` not wired |
| Manifest nonce one-time consumption | NOT_TESTED | no state machine yet |
| Cross-database atomicity | NOT_TESTED | out of scope |
| Whole-database rollback resistance | NOT_TESTED | no external anchor |

## 9. Reproduction

```powershell
$env:PYTHONPATH = "D:\Research\worktrees\p6-c-2-3-ma09-attack-validation;" +
                  "D:\Research\worktrees\p6-c-2-3-ma09-attack-validation\src"
$env:P6_C_2_2_BUNDLE_A = "$env:TEMP\p6c22_fixture\bundle_a.json"
$env:P6_C_2_2_BUNDLE_B = "$env:TEMP\p6c22_fixture\bundle_b.json"
$env:WEB_PROOF_CLI_EXECUTABLE = "<repo>\experiments\p2_5_1_web_proof_adapter\target\release\p2-5-1-proof-verify-cli.exe"
$env:WEB_PROOF_CLI_CONFIG_DIR_A = "$env:TEMP\p6c22_fixture\config_a"
$env:WEB_PROOF_CLI_CONFIG_DIR_B = "$env:TEMP\p6c22_fixture\config_b"
$env:WEB_PROOF_CLI_STATE_DIR_A  = "$env:TEMP\p6c22_fixture\state_a"
$env:WEB_PROOF_CLI_STATE_DIR_B  = "$env:TEMP\p6c22_fixture\state_b"
$env:WEB_PROOF_CLI_SIGNER_PUBKEY_HEX = "<pinned collaboration signer pubkey>"

python -m pytest tests/security/test_p6_c_2_3_ma09_attacks.py -q
```

Without the fixture environment the suite skips the real-proof cases with an
explicit `BLOCKED` reason, so a missing fixture can never be read as a pass.

## 10. Changed files

```
tests/security/test_p6_c_2_3_ma09_attacks.py
research/p6/P6_C_2_3_MA09_ATTACK_VALIDATION.md
```

No production source, no Runtime, no circuit, no VK, no Authority, and no
P6-A … P6-C-2-2 artefact was modified.
