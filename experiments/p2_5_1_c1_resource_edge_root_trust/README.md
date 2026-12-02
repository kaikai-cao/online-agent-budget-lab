# P2.5.1-C.1 ResourceEdgeRoot Trust Adapter

This crate adds a server-side trust boundary around the frozen `O2RAuthB318ThreeProofVerifier`. It does not change R1CS, Groth16 proving/verifying keys, the frozen verifier, Host canonical encoding, Web contracts, or Python implementations.

## RootRecord fields and canonical encoding

`ResourceEdgeRootRecord` is constructed only through `from_input`, which checks:

- `domain` equals the frozen `D_RESOURCE_EDGE_ROOT_RECORD_SIGNATURE`;
- `schema` equals `RESOURCE_EDGE_ROOT_RECORD_SIGNATURE_SCHEMA`;
- all Fr fields are exactly 32-byte little-endian canonical encodings;
- `mapping_version`, `map_epoch`, `ledger_state_version` are canonical decimal `u64` strings in `0..=18446744073709551615`;
- the declared `root_commitment` equals `resource_edge_root_commit_native(...)`;
- the Ed25519 signature is exactly 64 bytes and parses strictly.

The canonical signature message is produced by calling the existing Host function `resource_edge_root_record_signature_message`. The adapter does not copy or reinterpret its byte layout. API decimal strings, signature message bytes, and the Poseidon RootCommit relation are distinct layers.

## Publisher Registry trust source

`PublisherKeyRegistry::new` accepts only server-selected `PublisherKeyRecord`s. A RootRecord has no public-key field and cannot establish trust from a key it carries. Lookup checks key id, revocation, validity window, and that the record's `publisher_commitment` matches the trusted key record. `PublisherKeyRegistry::unavailable` makes outage paths fail closed.

Rotation is expressed by installing multiple key ids with explicit validity windows and revoking old keys. There is no distributed PKI in this stage.

## Signature verification

`verify_canonical_message` verifies the full canonical message with an Ed25519 public key taken only from the trusted registry. Malformed keys or signatures, verification failures, and registry failures are distinct fail-closed errors. Signature success is never treated as RootCommitment equality; both are checked separately.

## Freshness and anti-rollback

`FreshnessState` compares `map_epoch`, `mapping_version`, and `ledger_state_version` as strict `u64`. Any decrease is rejected. Equal versions with different content are rejected. Identical content is idempotent. Higher versions in any protected field with no decrease advance the anchor.

`SqliteAnchorStore` persists anchors in SQLite. u64 values are stored as canonical decimal TEXT because SQLite INTEGER is signed 64-bit. Each commit uses `BEGIN IMMEDIATE`, reads current state inside the write transaction, computes the freshness decision, then performs a guarded `UPDATE ... WHERE` on the old state (transaction CAS) or an `ON CONFLICT DO NOTHING` insert protected by `PRIMARY KEY`. Commit failure or lost CAS race never returns verification success. Restart restores state from the database.

## `VerifiedRootRecord`

Fields are private. There is no public constructor and no public setter for a trusted commitment. `TrustAdapter::verify_root_record` creates it only after canonical validation, domain/schema validation, registry lookup and status/validity checks, Ed25519 signature verification, RootCommit recomputation, and persistent anti-rollback commit all succeed. Its only commitment accessor is read-only.

## Three-proof verifier adaptation

`UntrustedThreeProofBundle` has proofs and typed public inputs but no trusted root commitment. `ThreeProofRootAdapter::verify_three_proof_with_root_id` looks up the RootRecord by server-side root id, runs the trust adapter, extracts the commitment from `VerifiedRootRecord`, constructs a fresh `ThreeProofBundle`, and calls the frozen `verify_three_proof`. It returns the verified root object and a separate proof verification result; no opaque boolean is produced.

The adapter never accepts a caller-supplied trusted root commitment and never uses `R_auth.PI[12]` as the trust source.

## Errors

`TrustError` covers canonical encoding, domain/schema, signature, registry, root commitment, and persistence/CAS failures. `ThreeProofAdapterError` separates root trust failures from frozen-verifier proof failures.

## Implemented and not implemented

Implemented: canonical RootRecord validation, trusted server registry, strict Ed25519 verification, persistent SQLite anti-rollback CAS, unforgeable `VerifiedRootRecord`, and a three-proof adapter that removes caller-supplied trusted root input.

Not implemented: Registry governance, distributed PKI, Web API service, Allocation Ledger CAS, Executor/Journal integration, cross-service atomicity, formal cryptographic soundness, or any claim that resource mapping is authentic beyond the configured publisher trust root.

This adapter does not prove:
- Publisher Registry governance is globally correct.
- Allocation Ledger CAS is implemented.
- Cross-service atomicity.
- External resource mapping authenticity beyond the configured Publisher trust root.
- Full protocol security or formal cryptographic soundness.
