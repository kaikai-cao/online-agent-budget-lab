# P6-C-2-3-R1 — MA-09 Attack Evidence Integrity Correction

Stage: **P6-C-2-3-R1**
Status: **READY_FOR_INDEPENDENT_REVIEW**
Supersedes: P6-C-2-3 (`23c5923`, NEEDS_REVISION)

## 1. What was wrong before

Independent review found that three rows of the previous 46-case matrix were not
produced by the code they claimed to describe:

| Case | Previous claim | Actual behaviour |
| --- | --- | --- |
| `P-05` | composition `REJECT` | composition `ACCEPT`; only a *separate* CLI call was rejected, then the row was overwritten |
| `E-05` | composition `REJECT` at binding layer | mutation happened **after** verification returned, so nothing was attacked; row overwritten |
| `A-06` | composition `REJECT` | `Authority.issue()` raised, then a normal composition run `ACCEPT`ed; row overwritten |

`C-01` … `C-04` additionally collapsed two different outcomes into one field:
the composition genuinely `ACCEPT`ed while dispatch was genuinely refused.

Because rows were written twice, the old completeness test could only prove that
*the rewritten records* matched the declared matrix — not that the declared matrix
matched what executed. That is the defect this revision removes.

## 2. Structural fixes (not test-by-test patching)

1. **One write path.** `_write()` increments a per-case write counter.
   `test_zzz_every_row_is_written_exactly_once` fails if any case is written more
   than once, so a result can no longer be replaced after the fact.
2. **No overrides.** The `outcome_override` / `layer_override` parameters are
   gone. A guard test assembles those token names at runtime and asserts no such
   keyword argument appears in the file, so the pattern cannot be reintroduced
   silently.
3. **Dimensions separated** — a case declares which question it answers, and the
   recorded row answers exactly that question:

   | Dimension | Question | Allowed outcome |
   | --- | --- | --- |
   | `composition` | what did the dual-group verifier decide, and where did it reject | `ACCEPT` / `REJECT` + layer |
   | `authority_api` | what did the Authority API do on a direct call | `NOT_APPLICABLE` + reason code |
   | `dispatch` | did `require_dispatch_eligible()` permit dispatch | `REFUSED` |
   | `snapshot` | did the CLI verify exactly the bytes the fingerprint committed to | `ACCEPT` (immutability control) |

4. **Raw CLI verdicts recorded next to the composition decision.** A reader can
   now see, per case, whether the Rust CLI or the composition layer produced the
   rejection. `WIRE_ERROR` is visible as such instead of being flattened into
   "proof rejected".

## 3. The three corrected cases

**`P-05` — now a real composition rejection.** The composition verifier is driven
with child A bound to child B's pinned `(config, state)` pair. Recorded:
composition `REJECT` / `three-proof` / `THREE_PROOF_REJECTED`, CLI verdict
`PROOF_INVALID`, 1 proof call. Child A is verified first and fails, so child B is
never submitted — that is why only one verdict is recorded.

While fixing this, a harness constraint was found and is now enforced by
`fresh_runner()`: the CLI's anchor store is bound to the configuration it was
created with, so mixing `config_a` with `state_b` makes the CLI exit 1. That is a
harness error, not an attack result. Configurations and states are now paired.

**`E-05` — now a true in-flight mutation, recorded as `ACCEPT`.** A wrapper
intercepts the already-serialised bytes, mutates the caller's mapping at that
moment, then hands the *received bytes* to the real `ProofCliRunner`. Asserted:

* the mutation really happened during the call (`mutated_flag`);
* the composition returned `ACCEPT` — correct, because the snapshot is the request
  and it is valid;
* `mutator.received[0] == canonical_child_request_bytes(request)` taken before the
  mutation, and equal to `counter_a.payloads[0]`, i.e. the bytes the real CLI saw;
* `sha256(DOMAIN || 0x00 || those bytes)` equals the fingerprint the manifest bound;
* the caller's mapping did change afterwards, so the check is not vacuous.

This is a **snapshot-immutability positive control**, not a rejected attack. The
same mutation applied *before* verification is `P-06`, which is rejected.

**`A-06` — separated in `authority_api`** with composition `NOT_APPLICABLE`. The
recorded fact is `ROOT_TASK_MAPPING_CONFLICT` from `Authority.issue()` with 0
proof calls, plus an explicit assertion that the pre-existing mapping still
validates through `verify_proof_pi2`. It no longer masquerades as a composition
rejection.

**`C-01` … `C-04`** are recorded with composition `ACCEPT` and dispatch `REFUSED`,
each with the refusal reason. `CTRL-02` now has its own row instead of reusing
`CTRL-01`'s.

## 4. Baseline

| Item | Value |
| --- | --- |
| Repository | `kaikai-cao/online-agent-budget-lab` |
| Parent SHA | `23c59232ed0a23479db5448290c2895e3f337fb4` (P6-C-2-3) |
| Branch | `research/p6-c-2-3-r1-attack-evidence-integrity` |
| Worktree | `D:\Research\worktrees\p6-c-2-3-r1-attack-evidence-integrity` |
| Worktree HEAD before work | `23c59232…3fb4` (equals Parent) |
| `main` | `467fa249…9595` (untouched) |

Gate: Parent readable, recovery clone clean, target branch absent locally and on
the remote, worktree path absent and unregistered, no `clean` / `reset` / `gc` /
`repack`. The recovery clone stays checked out on `main`, as in every prior
stage; isolation comes from creating the worktree at the fixed Parent and
verifying its HEAD.

## 5. Positive controls

| Case | Composition | CLI verdicts | Proof calls | Dispatch |
| --- | --- | --- | --- | --- |
| `CTRL-01` | `ACCEPT` | `VALID, VALID` | 2 | `REFUSED` |
| `CTRL-02` | `ACCEPT` | `VALID, VALID` | 2 | `REFUSED` |
| `E-05` | `ACCEPT` | `VALID, VALID` | 2 | `REFUSED` |

`CTRL-01` is the full collaboration: valid signature over a manifest bound to two
real three-proof bundles, correct ExecutionBinding, two independent Authority
re-verifications, distinct child identities.

## 6. Complete matrix

| Attack | Dimension | Composition | Layer | Reason codes | CLI verdicts | Proof calls | Dispatch | Note |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| CTRL-01 | composition | ACCEPT | - | `-` | VALID,VALID | 2 | REFUSED | all bindings correct |
| CTRL-02 | dispatch | ACCEPT | - | `-` | VALID,VALID | 2 | REFUSED | ACCEPT then dispatch attempt |
| M-01 | composition | REJECT | manifest | `MANIFEST_SIGNATURE_INVALID` | - | 0 | REFUSED | parent_agent_commit changed after signing |
| M-02 | composition | REJECT | manifest | `MANIFEST_SIGNATURE_INVALID` | - | 0 | REFUSED | manifest_id changed after signing |
| M-03 | composition | REJECT | manifest | `MANIFEST_SIGNATURE_INVALID` | - | 0 | REFUSED | signature value bit flipped |
| M-04 | composition | REJECT | manifest | `MANIFEST_MALFORMED` | - | 0 | REFUSED | signature truncated |
| M-05 | composition | REJECT | manifest | `MANIFEST_OUTSIDE_VALIDITY_WINDOW` | - | 0 | REFUSED | expires_at moved into the past |
| M-06 | composition | REJECT | manifest | `MANIFEST_OUTSIDE_VALIDITY_WINDOW` | - | 0 | REFUSED | not_before moved into the future |
| M-07 | composition | REJECT | manifest | `MANIFEST_MALFORMED` | - | 0 | REFUSED | third participant appended |
| M-08 | composition | REJECT | manifest | `MANIFEST_MALFORMED` | - | 0 | REFUSED | one participant removed |
| M-09 | composition | REJECT | cross-group | `CHILD_AGENT_BINDING_MISMATCH` | VALID,VALID | 2 | REFUSED | participants[0] and [1] swapped |
| M-10 | composition | REJECT | manifest | `IDENTITY_COLLISION` | - | 0 | REFUSED | duplicate child agent identity |
| M-11 | composition | REJECT | manifest | `MANIFEST_MALFORMED` | - | 0 | REFUSED | unknown field attached |
| M-12 | composition | REJECT | signer-pin | `SIGNER_NOT_PINNED` | - | 0 | REFUSED | unpinned signer_key_id |
| M-13 | composition | REJECT | manifest | `MANIFEST_MALFORMED` | - | 0 | REFUSED | signer_public_key smuggled in |
| A-01 | composition | REJECT | root-task-authority | `ROOT_TASK_AUTHORITY_REJECTED` | VALID,VALID | 2 | REFUSED | unknown root_task_ref |
| A-02 | composition | REJECT | cross-group | `ROOT_TASK_MISMATCH` | VALID,VALID | 2 | REFUSED | manifest root_task_commit replaced |
| A-03 | composition | REJECT | three-proof | `THREE_PROOF_REJECTED` | VALID,PROOF_INVALID | 2 | REFUSED | child B reports a different PI[2] |
| A-04 | composition | REJECT | root-task-authority | `ROOT_TASK_AUTHORITY_REJECTED` | VALID,VALID | 2 | REFUSED | revoked mapping |
| A-05 | composition | REJECT | three-proof | `THREE_PROOF_REJECTED` | WIRE_ERROR | 1 | REFUSED | PI[2] encoded as 63 hex characters |
| A-06 | authority_api | NOT_APPLICABLE | - | `ROOT_TASK_MAPPING_CONFLICT` | - | 0 | REFUSED | re-issue same ref with a different description; Authority API experiment: re-issue refused, original mapping still validates via verify_proof_pi2 |
| A-07 | composition | REJECT | three-proof | `THREE_PROOF_REJECTED` | WIRE_ERROR | 1 | REFUSED | uppercase PI[2] encoding |
| P-01 | composition | REJECT | three-proof | `THREE_PROOF_REJECTED` | WIRE_ERROR | 1 | REFUSED | r_auth_proof byte flipped |
| P-02 | composition | REJECT | three-proof | `THREE_PROOF_REJECTED` | WIRE_ERROR | 1 | REFUSED | o2_proof byte flipped |
| P-03 | composition | REJECT | three-proof | `THREE_PROOF_REJECTED` | WIRE_ERROR | 1 | REFUSED | b318_proof byte flipped |
| P-04 | composition | REJECT | three-proof | `THREE_PROOF_REJECTED` | UNKNOWN_VK_SET | 1 | REFUSED | unknown vk_set_id |
| P-05 | composition | REJECT | three-proof | `THREE_PROOF_REJECTED` | PROOF_INVALID | 1 | REFUSED | child A verified under child B's pinned config |
| P-06 | composition | REJECT | three-proof | `THREE_PROOF_REJECTED` | PROOF_INVALID | 1 | REFUSED | r_auth PI[2] changed |
| P-07 | composition | REJECT | three-proof | `THREE_PROOF_REJECTED` | PROOF_INVALID | 1 | REFUSED | o2 request_commit changed |
| P-08 | composition | REJECT | three-proof | `THREE_PROOF_REJECTED` | PROOF_INVALID | 1 | REFUSED | b318 expected_o2_request changed |
| P-09 | composition | REJECT | three-proof | `THREE_PROOF_REJECTED` | PROOF_INVALID | 1 | REFUSED | r_auth PI[6] parent changed |
| P-10 | composition | REJECT | three-proof | `THREE_PROOF_REJECTED` | PROOF_INVALID | 1 | REFUSED | r_auth PI[15] child changed |
| P-11 | composition | REJECT | three-proof | `THREE_PROOF_REJECTED` | PROOF_INVALID | 1 | REFUSED | child B r_auth proof grafted into child A |
| P-12 | composition | REJECT | three-proof | `THREE_PROOF_REJECTED` | PROOF_INVALID | 1 | REFUSED | child B o2 proof grafted into child A |
| P-13 | composition | REJECT | three-proof | `THREE_PROOF_REJECTED` | PROOF_INVALID | 1 | REFUSED | o2_proof and b318_proof swapped |
| P-14 | composition | REJECT | three-proof | `THREE_PROOF_REJECTED` | WIRE_ERROR | 1 | REFUSED | Fr written as a decimal string |
| E-01 | composition | REJECT | execution-binding | `CHILD_OPERATION_ID_MISMATCH` | VALID,VALID | 2 | REFUSED | envelope id replaced after signing |
| E-02 | composition | REJECT | execution-binding | `CHILD_OPERATION_ID_MISMATCH` | VALID,VALID | 2 | REFUSED | manifest child_operation_ids[0] replaced |
| E-03 | composition | REJECT | execution-binding | `CHILD_REQUEST_FINGERPRINT_MISMATCH` | VALID,VALID | 2 | REFUSED | manifest child fingerprint replaced |
| E-04 | composition | REJECT | three-proof | `THREE_PROOF_REJECTED` | PROOF_INVALID | 1 | REFUSED | child A and child B requests swapped |
| E-05 | snapshot | ACCEPT | - | `-` | VALID,VALID | 2 | REFUSED | request mapping mutated during the CLI call; in-flight mapping mutation cannot change the verified bytes; ACCEPT here is the correct outcome for a snapshot control |
| E-06 | composition | REJECT | manifest | `EXECUTION_BINDING_INVALID` | - | 0 | REFUSED | duplicate child request fingerprint |
| E-07 | composition | REJECT | manifest | `MANIFEST_SIGNATURE_INVALID` | - | 0 | REFUSED | collaboration operation id changed |
| C-01 | dispatch | ACCEPT | - | `-` | VALID,VALID | 2 | REFUSED | forged matching delegation contexts |
| C-02 | dispatch | ACCEPT | - | `-` | VALID,VALID | 2 | REFUSED | no delegation contexts |
| C-03 | dispatch | ACCEPT | - | `-` | VALID,VALID | 2 | REFUSED | accept then dispatch |
| C-04 | dispatch | ACCEPT | - | `-` | VALID,VALID | 2 | REFUSED | caller invents a C8 enable flag |

Every row above is produced at run time. `tests/security/test_p6_c_2_3_ma09_attacks.py`
asserts each declared case's dimension, outcome and layer against the recorded
value, and asserts that no case is written twice.

## 7. Findings

### 7.1 Manifest integrity — VERIFIED_PROTECTED

13 cases, 12 of them rejected with **0** proof verifications. Signature
mutations (`M-01`, `M-02`, `M-03`) and the collaboration-operation-id change
(`E-07`) give `MANIFEST_SIGNATURE_INVALID`; malformed envelopes (`M-04`, `M-07`,
`M-08`, `M-11`, `M-13`) and duplicate bindings (`E-06`) give `MANIFEST_MALFORMED`
or `EXECUTION_BINDING_INVALID`; the validity window is enforced in both directions
(`M-05`, `M-06`); an unpinned signer (`M-12`) is rejected before any proof work.
`M-09` (participants swapped) is the only case that reaches the proofs — 2 calls,
then `CHILD_AGENT_BINDING_MISMATCH`.

### 7.2 Root Task Authority — VERIFIED_PROTECTED

`A-01` (unknown ref) and `A-04` (revoked) are the two cases that actually reach
the Authority: both `ACCEPT` at the proof layer (`VALID, VALID`) and are then
rejected with `ROOT_TASK_AUTHORITY_REJECTED`. That is the Authority doing the
work, not an earlier layer.

`A-02` is caught by cross-group equality (`ROOT_TASK_MISMATCH`) before the
Authority is consulted. `A-03`, `A-05`, `A-07` are caught by the three-proof
verifier. `A-06` is an Authority API experiment: re-issuing a bound reference is
refused and the original mapping still validates.

### 7.3 Six real Groth16 proofs — VERIFIED_PROTECTED

All 14 cases were executed against the production Rust CLI with real proofs. The
recorded CLI verdicts are of three kinds:

* `WIRE_ERROR` — the request could not be parsed at the JSON envelope layer
  (`P-01`, `P-02`, `P-03`, `P-14`, and `A-05`/`A-07` with a malformed Fr);
* `UNKNOWN_VK_SET` — `P-04`;
* `PROOF_INVALID` — the envelope parsed and cryptographic or public-input
  verification failed (`P-05` … `P-13`, `A-03`).

The research-relevant result is `P-11` and `P-12`: a **valid proof from one agent
cannot be grafted into the other agent's bundle**. Both cross-agent grafts are
rejected, and `P-05` shows the same at the configuration level — child A's bundle
is not valid under child B's pinned pair.

### 7.4 ExecutionBinding — VERIFIED_PROTECTED

`E-01` is the case that isolates the binding: only the envelope id changes, both
proofs still return `VALID` (2 calls), and the rejection is
`CHILD_OPERATION_ID_MISMATCH`. Without the binding layer this attack would pass.

`E-02` and `E-03` likewise reject with 2 `VALID` verdicts. `E-04` (requests
swapped) is caught earlier, by the proof layer, because child A's bundle under
child B's configuration is already invalid; `E-02` covers the pure binding path
for the same attack class.

### 7.5 C8 and Dispatch — FAIL_CLOSED / NOT_INTEGRATED

| Case | Composition | Dispatch |
| --- | --- | --- |
| `C-01` forged matching contexts | `ACCEPT` (binding checked) | `REFUSED` |
| `C-02` no contexts | `ACCEPT` (binding not checked) | `REFUSED` |
| `C-03` accept then dispatch | `ACCEPT` | `REFUSED` |
| `C-04` caller-invented flag | `ACCEPT` | `REFUSED` |

Two statements stay separate and are now separate columns:

* `authorization_reference_binding_checked` — the manifest, the proofs and the
  supplied delegation fields agree. Ordinary data can satisfy this.
* Delegation authenticity — Registry signature, validity window and revocation for
  the two `ParentDelegation` credentials. **Not integrated.** No case in this stage
  claims to test it.

The gate is recorded as `FAIL_CLOSED`, not `VERIFIED_PROTECTED`: it refuses
everything, including a fully valid collaboration.

## 8. Cascade order (observed)

```
manifest envelope / signature / validity
  -> pinned signer
  -> per-child three-proof verification (real CLI)
  -> ExecutionBinding (operation id, fingerprint)
  -> cross-group equalities and per-child bindings
  -> Root Task Authority (per child)
  -> dispatch gate
```

Consequences a reader should keep in mind:

1. A later layer must not be described as the control that stops an attack which
   an earlier layer already stops. The matrix now shows the layer per case.
2. Envelope attacks cost 0 proof verifications; proof-bearing cases cost 1–2 CLI
   invocations. Cheap attacks do not buy expensive work.
3. Only `A-01` and `A-04` reach the Authority, because reaching it requires two
   valid proof groups.

## 9. Status classification

| Area | Status | Basis |
| --- | --- | --- |
| Manifest integrity and signer pinning | VERIFIED_PROTECTED | 13 cases, 12 with 0 proof calls |
| Root Task Authority binding | VERIFIED_PROTECTED | 2 cases reach the Authority; 4 more rejected earlier |
| Six Groth16 proof composition | VERIFIED_PROTECTED | 14 cases, production CLI, real proofs |
| ExecutionBinding to real requests | VERIFIED_PROTECTED | 6 cases incl. proof-valid envelope attack |
| Snapshot immutability | VERIFIED_PROTECTED | `E-05`, in-flight mutation cannot change verified bytes |
| Cross-group identity / subtask / assignment | VERIFIED_PROTECTED | `M-09` plus the retained C-2-2 suite |
| C8 delegation authenticity | NOT_INTEGRATED | layer absent by design |
| Dispatch authorisation | FAIL_CLOSED | 4 cases refused |
| Runtime integration (E2E) | NOT_INTEGRATED | `RuntimeProofGate` not wired |
| Manifest nonce one-time consumption | NOT_TESTED | no state machine |
| Cross-database atomicity | NOT_TESTED | out of scope |
| Whole-database rollback resistance | NOT_TESTED | no external anchor |

## 10. Boundaries

* `collaboration_operation_id` is signed but not bound to anything inside the
  child requests: the adapter request schema has no such field.
* `manifest_nonce` is signed but not consumed; replay is not detectable at this
  layer.
* The Authority detects row substitution through its persisted per-reference head,
  not a rollback of the whole SQLite file.
* `RuntimeProofGate` is not wired to the composition verifier, and the Web task
  creation path does not call it.
* Two children need two pinned `(config, state)` pairs because their
  ResourceEdgeMap roots differ. Deployment orchestration for that is not
  implemented.
* The real-proof fixture lives outside the repository; without it the suite skips
  with an explicit `BLOCKED` reason, so a missing fixture can never be read as a
  pass.

## 11. Reproduction

```powershell
$env:PYTHONPATH = "<worktree>;<worktree>\src"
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

The run writes the matrix to `%TEMP%\p6c23_matrix.md`; the table in section 6 is
that artifact, not a hand transcription.

## 12. Changed files

```
tests/security/test_p6_c_2_3_ma09_attacks.py
research/p6/P6_C_2_3_MA09_ATTACK_VALIDATION.md
```

No production source, Runtime, circuit, VK, Authority, or earlier P6 artefact was
modified. The real-proof fixture is unchanged.
