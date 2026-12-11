# P6-C-2-3-R2 — Dispatch Evidence Applicability Correction

Stage: **P6-C-2-3-R2**
Status: **READY_FOR_INDEPENDENT_REVIEW**
Supersedes: P6-C-2-3 (`23c5923`) and P6-C-2-3-R1 (`be42190`)

## 1. What this revision changes

R1 fixed the three rows that had been rewritten after the fact. One residual
defect remained: `A-06` carried a hard-coded

```python
dispatch_eligible=False,
dispatch_reason="dispatch refused (C8 not integrated)",
```

That experiment never produced a composition result, so it never called
`require_dispatch_eligible()`. Writing `False` there asserted a refusal that was
never observed.

The root cause is the field shape. A boolean can only express "yes" or "no"; it
cannot distinguish *observed refusal*, *observed permission*, *not attempted* and
*not applicable*. `A-06` is exactly the case a boolean cannot represent.

### 1.1 Dispatch is now a state, not a boolean

| State | Meaning |
| --- | --- |
| `REFUSED` | `require_dispatch_eligible()` was called on a real result and raised |
| `PERMITTED` | `require_dispatch_eligible()` was called on a real result and did not raise |
| `NOT_APPLICABLE` | the experiment produced no composition result, so dispatch was never attempted |

`AttackRecord` no longer has `dispatch_eligible`. `record()` derives the state
only by calling the gate on a result that exists; the Authority-API path writes
`NOT_APPLICABLE` and additionally requires `proof_calls == 0` and
`cli_outcomes == ()`.

`A-06` is now recorded as `NOT_APPLICABLE` with the reason:

> no composition result was produced by this experiment, so dispatch was neither
> attempted nor observed

### 1.2 A second write now fails immediately

`_write()` previously counted writes and the guard test checked the totals at the
end of the session. It now raises on the second write for the same case, so a
rewrite fails at the point it happens rather than after the run.

### 1.3 The matrix check is symmetric across dimensions

`test_zz_matrix_matches_actual_execution` now asserts, for **every** row:

| Assertion | Applies to |
| --- | --- |
| declared dimension equals recorded dimension | all |
| composition outcome equals the declared outcome | all |
| rejected rows carry the declared layer and a non-empty reason code | `composition` |
| accepted rows carry no reason code | `composition`, `snapshot`, `dispatch` |
| `authority_api` is `NOT_APPLICABLE` with empty layer and a reason code | `authority_api` |
| `proof_calls == len(cli_outcomes)` | all |
| `proof_calls <= 2` | all |
| `proof_calls == 0` implies no CLI verdicts, and vice versa | all |
| dispatch state is one of the three legal values | all |
| `authority_api` dispatch state is `NOT_APPLICABLE` with 0 proof calls and no CLI verdicts | `authority_api` |
| every other dispatch state is `REFUSED` with a non-empty reason | the rest |

The CLI/count agreement is new: a row can no longer claim two proof calls while
recording one verdict, or one verdict with no call.

## 2. Baseline

| Item | Value |
| --- | --- |
| Repository | `kaikai-cao/online-agent-budget-lab` |
| Parent SHA | `be42190f186e5d87d3807337d24055f036c48c79` (P6-C-2-3-R1) |
| Branch | `research/p6-c-2-3-r2-dispatch-evidence-applicability` |
| Worktree | `D:\Research\worktrees\p6-c-2-3-r2-dispatch-evidence-applicability` |
| Worktree HEAD before work | `be42190f…c48c79` (equals Parent) |
| `main` | `467fa249…` (untouched) |

Gate: Parent readable, recovery clone clean, target branch absent locally and on
the remote, worktree path absent and unregistered, no `clean` / `reset` / `gc` /
`repack`. The recovery clone remains checked out on `main`, as in every prior
stage; isolation comes from creating the worktree at the fixed Parent and
verifying its HEAD.

## 3. Positive controls

| Case | Composition | CLI verdicts | Proof calls | Dispatch |
| --- | --- | --- | --- | --- |
| `CTRL-01` | `ACCEPT` | `VALID, VALID` | 2 | `REFUSED` |
| `CTRL-02` | `ACCEPT` | `VALID, VALID` | 2 | `REFUSED` |
| `E-05` | `ACCEPT` | `VALID, VALID` | 2 | `REFUSED` |

`CTRL-01` is the full collaboration: valid signature over a manifest bound to two
real three-proof bundles, correct ExecutionBinding, two independent Authority
re-verifications, distinct child identities. `E-05` is the snapshot-immutability
control: a mutation during the CLI call cannot change the verified bytes.

## 4. Complete matrix

Dispatch state is `REFUSED` for 46 rows and `NOT_APPLICABLE` for 1; no row reports
`PERMITTED`, which is the expected consequence of a fail-closed gate.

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
| A-06 | authority_api | NOT_APPLICABLE | - | `ROOT_TASK_MAPPING_CONFLICT` | - | 0 | NOT_APPLICABLE | re-issue same ref with a different description; Authority API experiment: re-issue refused, original mapping still validates via verify_proof_pi2 |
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

Every row above is produced at run time by `tests/security/test_p6_c_2_3_ma09_attacks.py`,
which writes the table to `%TEMP%\p6c23_matrix.md`. The table is the artifact, not
a transcription.

## 5. Findings

### 5.1 Manifest integrity — VERIFIED_PROTECTED

12 of 13 cases are rejected with **0** proof verifications: signature mutations
(`M-01`, `M-02`, `M-03`) and the collaboration-operation-id change (`E-07`) give
`MANIFEST_SIGNATURE_INVALID`; malformed envelopes (`M-04`, `M-07`, `M-08`, `M-11`,
`M-13`) and duplicate bindings (`E-06`) give `MANIFEST_MALFORMED` /
`EXECUTION_BINDING_INVALID`; the validity window is enforced in both directions
(`M-05`, `M-06`); an unpinned signer (`M-12`) is rejected before any proof work.
`M-09` (participants swapped) is the only case that reaches the proofs — 2 calls,
then `CHILD_AGENT_BINDING_MISMATCH`.

### 5.2 Root Task Authority — VERIFIED_PROTECTED

`A-01` (unknown ref) and `A-04` (revoked) are the two cases that actually reach the
Authority: both accept at the proof layer (`VALID, VALID`, 2 calls) and are then
rejected with `ROOT_TASK_AUTHORITY_REJECTED`. That is the Authority doing the work,
not an earlier layer.

`A-02` is caught by cross-group equality (`ROOT_TASK_MISMATCH`) before the Authority
is consulted. `A-03`, `A-05`, `A-07` are caught by the three-proof verifier.

`A-06` is an `authority_api` experiment: re-issuing a bound reference raises
`ROOT_TASK_MAPPING_CONFLICT`, zero proof calls, the original mapping still
validates through `verify_proof_pi2`, and dispatch is `NOT_APPLICABLE` because no
composition result exists in that experiment.

### 5.3 Six real Groth16 proofs — VERIFIED_PROTECTED

All 14 cases ran against the production Rust CLI with real proofs. Recorded CLI
verdicts:

* `WIRE_ERROR` — request rejected at the JSON envelope layer (`P-01`, `P-02`,
  `P-03`, `P-14`, plus `A-05`/`A-07` with a malformed Fr);
* `UNKNOWN_VK_SET` — `P-04`;
* `PROOF_INVALID` — envelope parsed, cryptographic or public-input verification
  failed (`P-05` … `P-13`, `A-03`).

The research-relevant result is `P-11` and `P-12`: a **valid proof from one agent
cannot be grafted into the other agent's bundle**. `P-05` shows the same at the
configuration level: child A's bundle is not valid under child B's pinned
`(config, state)` pair, and that rejection comes from the composition verifier
itself, driven with the wrong pair.

### 5.4 ExecutionBinding — VERIFIED_PROTECTED

`E-01` isolates the binding: only the envelope id changes, both proofs still return
`VALID` (2 calls), and the rejection is `CHILD_OPERATION_ID_MISMATCH`. Without the
binding layer this attack would pass.

`E-02` and `E-03` likewise reject with 2 `VALID` verdicts. `E-04` (requests
swapped) is caught earlier by the proof layer, because child A's bundle under child
B's configuration is already invalid; `E-02` covers the pure binding path for the
same attack class.

`E-05` is the snapshot-immutability control: the mutation happens inside the call,
the CLI verifies the pre-mutation bytes, the composition `ACCEPT`s, and the bytes
carried by the fingerprint equal the bytes the CLI saw.

### 5.5 C8 and Dispatch — FAIL_CLOSED / NOT_INTEGRATED

| Case | Composition | Dispatch | Basis |
| --- | --- | --- | --- |
| `C-01` forged matching contexts | `ACCEPT` (binding checked) | `REFUSED` | gate called on a real result |
| `C-02` no contexts | `ACCEPT` (binding not checked) | `REFUSED` | gate called on a real result |
| `C-03` accept then dispatch | `ACCEPT` | `REFUSED` | gate called on a real result |
| `C-04` caller-invented flag | `ACCEPT` | `REFUSED` | gate called on a real result |

Two statements stay separate:

* `authorization_reference_binding_checked` — manifest, proofs and supplied
  delegation fields agree. Ordinary data can satisfy this.
* Delegation authenticity — Registry signature, validity window, revocation for the
  two `ParentDelegation` credentials. **Not integrated.** No case here claims to
  test it.

The gate is `FAIL_CLOSED`, not `VERIFIED_PROTECTED`: it refuses everything,
including a fully valid collaboration.

## 6. Cascade order (observed)

```
manifest envelope / signature / validity
  -> pinned signer
  -> per-child three-proof verification (real CLI)
  -> ExecutionBinding (operation id, fingerprint)
  -> cross-group equalities and per-child bindings
  -> Root Task Authority (per child)
  -> dispatch gate
```

Consequences:

1. A later layer must not be described as the control that stops an attack an
   earlier layer already stops. The layer per case is recorded.
2. Envelope attacks cost 0 proof verifications; proof-bearing cases cost 1–2 CLI
   invocations.
3. Only `A-01` and `A-04` reach the Authority, because reaching it requires two
   valid proof groups.

## 7. Status classification

| Area | Status | Basis |
| --- | --- | --- |
| Manifest integrity and signer pinning | VERIFIED_PROTECTED | 13 cases, 12 with 0 proof calls |
| Root Task Authority binding | VERIFIED_PROTECTED | 2 cases reach the Authority; 4 rejected earlier |
| Six Groth16 proof composition | VERIFIED_PROTECTED | 14 cases, production CLI, real proofs |
| ExecutionBinding to real requests | VERIFIED_PROTECTED | 6 cases incl. a proof-valid envelope attack |
| Snapshot immutability | VERIFIED_PROTECTED | `E-05`, in-flight mutation cannot change verified bytes |
| Cross-group identity / subtask / assignment | VERIFIED_PROTECTED | `M-09` plus the retained C-2-2 suite |
| C8 delegation authenticity | NOT_INTEGRATED | layer absent by design |
| Dispatch authorisation | FAIL_CLOSED | 4 cases refused on a real result |
| Dispatch evidence applicability | VERIFIED (this stage) | `NOT_APPLICABLE` only where nothing was attempted |
| Runtime integration (E2E) | NOT_INTEGRATED | `RuntimeProofGate` not wired |
| Manifest nonce one-time consumption | NOT_TESTED | no state machine |
| Cross-database atomicity | NOT_TESTED | out of scope |
| Whole-database rollback resistance | NOT_TESTED | no external anchor |

## 8. Boundaries

* `collaboration_operation_id` is signed but not bound to anything inside the child
  requests: the adapter request schema has no such field.
* `manifest_nonce` is signed but not consumed; replay is not detectable here.
* The Authority detects row substitution through its persisted per-reference head,
  not a rollback of the whole SQLite file.
* `RuntimeProofGate` is not wired to the composition verifier, and the Web task
  creation path does not call it.
* Two children need two pinned `(config, state)` pairs because their ResourceEdgeMap
  roots differ; deployment orchestration for that is not implemented.
* The real-proof fixture lives outside the repository. Without it the suite skips
  all 50 tests with an explicit `BLOCKED` reason, never a pass.

## 9. Reproduction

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

## 10. Changed files

```
tests/security/test_p6_c_2_3_ma09_attacks.py
research/p6/P6_C_2_3_MA09_ATTACK_VALIDATION.md
```

No production source, Runtime, circuit, VK, Authority, pinned key, or earlier P6
artefact was modified. The real-proof fixture is unchanged, and no Groth16 proof
was regenerated.
