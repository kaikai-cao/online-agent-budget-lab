# P2.5.2-P2-A — R1 + R2 Groth16 circuit

Independent experiment crate for the frozen P2.5.2 v1 relation:

- **R1**: parent scope → single-hop child delegation authorization.
- **R2**: private attribute credential and invocation compliance.
- **R3** (runtime binding) is intentionally **not** implemented here.

## Build and test

```bash
cargo test
cargo run --release --bin p2_a_benchmark
```

## Layout

- `src/public_inputs.rs` — frozen 9 public inputs.
- `src/witness.rs` — parent scope, delegation, credential, invocation witness.
- `src/commitments.rs` — native Poseidon commitments and domain tags.
- `src/relation.rs` — native R1 + R2 validation.
- `src/circuit.rs` — R1CS constraints.
- `src/gadgets/` — Poseidon, u64 range/compare, slot membership.
- `tests/` — commitment vectors, native relation, constraints, Groth16, adversarial matrix.
- `results/P2_A_CIRCUIT_REPORT.md` — measured results and limits.

## Frozen boundaries

- Single parent → child hop; no recursive delegation.
- Four `(tool_id, schema_id)` slots; no arbitrary tool sets.
- One fixed invocation schema with five u64 arguments.
- Ed25519 signatures, registry trust, revocation and time source are host-side (P3).
- No global nullifier store, no cross-executor replay claim, no budget-state proof.
- No external tool effect / exactly-once claim.
