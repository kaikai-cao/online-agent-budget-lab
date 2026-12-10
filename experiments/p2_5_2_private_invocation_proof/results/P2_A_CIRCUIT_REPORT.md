# P2.5.2-P2-A Circuit Report

Status: **READY_FOR_INDEPENDENT_REVIEW**

## 1. Git baseline and branch evidence

| Item | Value |
| --- | --- |
| Worktree | `D:/Research/worktrees/p2-5-2-private-invocation-proof` |
| Branch | `research/p2-5-2-private-invocation-proof` |
| Parent commit | `b0c1e514b44e8f66f57ecd6306b741c655f7a187` |
| Reference commit | `9c24dc4ed62050b9ce98e7c51056885baff7bb49` |
| Implementation commit | `7b56520e389ce35f54c2c015477e123ccc41e6ff` |
| Push | NONE |
| Main worktree | untouched; its 13 untracked items were not modified |

Only `experiments/p2_5_2_private_invocation_proof/` was added.

## 2. Implemented files

| File | Purpose |
| --- | --- |
| `Cargo.toml`, `Cargo.lock` | Arkworks 0.5 / BLS12-381 crate |
| `src/public_inputs.rs` | Frozen 9 public inputs |
| `src/witness.rs` | Parent scope, delegation, credential, invocation witness |
| `src/commitments.rs` | Native Poseidon commitments, domain tags |
| `src/relation.rs` | Native R1 + R2 validation |
| `src/circuit.rs` | R1CS constraints |
| `src/gadgets/poseidon.rs` | Poseidon hash gadget |
| `src/gadgets/integer.rs` | u64 range, `<=`, `<` gadgets |
| `src/gadgets/membership.rs` | Slot structure and pair membership |
| `src/native.rs` | Native entry points |
| `src/bin/p2_a_benchmark.rs` | Constraint and timing benchmark |
| `tests/*` | 24 tests (see §7) |

## 3. Public inputs and witness

Public inputs (frozen order, 9):

1. `parent_commit`
2. `child_commit`
3. `parent_scope_commit`
4. `delegation_commit`
5. `attribute_credential_commit`
6. `invocation_commit`
7. `policy_version`
8. `now`
9. `nullifier`

Witness groups:

- Parent identity: member, group, tenant, provider, client, parent blinding.
- Parent scope: 4 × `(tool_id, schema_id, enabled)`, quota, valid_from/until, policy_version, 128-bit nonce.
- Child identity: member, group, tenant, provider, client, identity blinding.
- Delegation: tool, schema, quota, valid_from/until, policy_version, 128-bit nonce.
- Credential: clearance, 3 bits, attribute blinding, holder secret/blinding, 128-bit nonce, valid_from/until, policy_version.
- Invocation: 5 arguments, cost, 128-bit operation tag.
- `now` and top-level `policy_version`.

## 4. Commitments

| Commitment | Fr inputs | Status |
| --- | --- | --- |
| `parent_commit` | 7 | Implemented |
| `parent_scope_commit` | 20 | Implemented (P1-R1-FINAL count) |
| `delegation_commit` | 11 | Implemented |
| `credential_commit` | 9 | Implemented |
| `invocation_commit` | 11 | Implemented |
| `nullifier` | 5 | Implemented |

All use the frozen Poseidon configuration (`rate 2`, `capacity 1`, `8 full / 57 partial`, `alpha 17`) from `agent_iam_zkp::relation`. No SHA-256 is used inside the circuit.

## 5. R1 / R2 constraints

| ID | Constraint | Enforcement |
| --- | --- | --- |
| R1-C1 | Parent identity commitment | Poseidon equality with PI |
| R1-C2 | Parent scope commitment (20) | Poseidon equality with PI |
| R1-C3 | Delegation commitment (11) | Poseidon equality with PI |
| R1-C4 | Parent/child binding | Delegation recomputed with PI commitments |
| R1-C5 | Tool/schema membership | One-hot selector + equality + enabled slot |
| R1-C5a | Slot structure | Boolean, disabled-zero, enabled prefix, strict lex order |
| R1-C6 | Quota | `delegation.quota <= parent_quota` |
| R1-C7 | Validity | scope contains delegation; `from < until`; `now` in all windows |
| R2-C1 | Credential | identity/attribute/holder/credential commitments; clearance ∈ {3,4,5} |
| R2-C2 | Policy | scope = delegation = credential = PI |
| R2-C3 | Invocation | 11-element Poseidon equality with PI |
| R2-C4 | Cost | `cost <= delegation.quota` |
| R2-C5 | Nullifier | 5-element Poseidon equality with PI |

## 6. Native relation results

`cargo test --test native_relation`: **16 passed**.

Covers valid witness plus tampering of parent scope, delegation, child identity, credential attribute, holder secret, tool, schema, cost, arguments, operation tag, policy version, validity, disabled slot, duplicate slot, and nullifier PI.

## 7. Test results

| Suite | Tests | Result |
| --- | --- | --- |
| `commitment_vectors` | 3 | PASS |
| `native_relation` | 16 | PASS |
| `circuit_constraints` | 3 | PASS |
| `groth16_integration` | 1 | PASS |
| `adversarial_cases` | 1 (20 cases) | PASS |

Full run: **24 tests, 0 failed**.

## 8. Groth16 results

| Metric | Value |
| --- | --- |
| Curve | BLS12-381 |
| Constraints | **21,329** |
| Instance variables | **10** (9 PI + constant) |
| Witness variables | **21,264** |
| Setup | **335.156 ms** |
| Prove p50 / p95 | **409.843 / 420.017 ms** |
| Verify p50 / p95 | **2.083 / 2.933 ms** |
| Proof size | **192 bytes** |

Measured in release mode with 3 warm-up proofs and 10 measured proofs/verifications.
Environment: Intel Core i7-14700, 32 GB RAM, Windows, `rustc 1.98.1`, Arkworks `0.5.0`.

A valid proof verifies; changing any one of the 9 public inputs makes verification fail; compressed proof serialization round-trips and still verifies.

## 9. Attack matrix

| # | Case | Result |
| --- | --- | --- |
| 1 | Valid parent/child/delegation | Accepted |
| 2 | Parent scope commitment tamper | Rejected |
| 3 | Delegation commitment tamper | Rejected |
| 4 | Parent identity replacement | Rejected |
| 5 | Child identity replacement | Rejected |
| 6 | Tool replacement | Rejected |
| 7 | Schema replacement | Rejected |
| 8 | Disabled slot used | Rejected |
| 9 | Duplicate scope slot | Rejected |
| 10 | Delegation quota over parent | Rejected |
| 11 | Invocation cost over quota | Rejected |
| 12 | Credential attribute forgery | Rejected |
| 13 | Holder secret replacement | Rejected |
| 14 | Credential expired | Rejected |
| 15 | Delegation expired | Rejected |
| 16 | Policy version replacement | Rejected |
| 17 | Invocation argument replacement | Rejected |
| 18 | Operation tag replacement | Rejected |
| 19 | Nullifier replacement | Rejected |
| 20 | Any single public input tamper | Groth16 verification fails |

Rejection is by R1CS constraints for witness tampering and by Groth16 public-input binding for PI tampering. `now` is constrained to the validity window; changing it to another in-window value remains satisfiable by design, while any out-of-window value is rejected.

## 10. Known limitations

- R3 runtime binding is not implemented; Ed25519 signatures, registry, revocation and trusted time remain host-side.
- No global nullifier store or cross-executor replay claim.
- No budget-state transition or global budget conservation.
- One fixed tool/schema and five fixed arguments; no arbitrary JSON.
- Slot ordering is limited to four lexicographically sorted pairs.
- Poseidon parameters are prototype parameters, not production-audited.
- Cross-language Python/Rust commitment vectors are not yet implemented in this phase.
- Circuit constraints include range checks for every u64 witness; constraint count is not optimized.

## 11. Evidence labels

- **VERIFIED**: code compiled; 24 tests passed; Groth16 setup/prove/verify executed; performance measured in this worktree.
- **REPORTED**: none of the P2-A numbers are copied from AC-1 or P2.5.1.

## 12. Commit

Implementation commit: `7b56520e389ce35f54c2c015477e123ccc41e6ff`

## 13. Final status

**READY_FOR_INDEPENDENT_REVIEW**

No push, no merge, no rebase, no reset. Main worktree untouched. Awaiting independent review; P3 not started.
