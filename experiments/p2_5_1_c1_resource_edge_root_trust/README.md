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

## Publisher-signed root identity binding

The frozen RootRecord signature message does not cover `RootId`. Therefore a `RootId` is only a server-side lookup key, not a stable resource identity. R1 adds a separate Publisher-signed `RootIdentityBinding` with its own domain and schema:

- domain: `P2_5_1_RESOURCE_IDENTITY_BINDING_SIGNATURE_V1`
- schema: `1`

Its canonical message is:

```text
L32("domain") || domain ||
L32("schema") || schema_le ||
L32("root_id") || root_id_utf8 ||
L32("resource_scope_id") || resource_scope_id_utf8 ||
L32("publisher_key_id") || publisher_key_id_utf8 ||
L32("publisher_commitment") || publisher_commitment_32b_le
```

`L32` is a 4-byte little-endian length prefix. The independent domain/schema and all identity fields are signed, so mutating a RootId, scope, key id, or commitment without a fresh Publisher signature is rejected. `RootIdentityBinding::from_input` validates encodings but does not establish trust; `verify_signature` must verify the bytes with a key from the trusted registry, and `check_consistency_with_record` must bind the object to the exact RootRecord. There is no public unchecked constructor.

`resource_scope_id` is the stable logical resource identity governed by the Publisher trust root. Cryptography cannot decide whether two scope strings name the same real-world resource; that governance decision remains external. One scope may have multiple RootIds over time, but one RootId can never be rebound to another scope.

## API layering for trusted mutation

The public surface is deliberately split by authority:

- `RootIdentityBinding::from_input()` only parses fields and checks canonical encoding. It does **not** prove Publisher identity and does not authorize any state change.
- `RootIdentityBinding::verify_signature()` authenticates the binding with an Ed25519 key taken from the server registry. It must also be paired with `check_consistency_with_record()` to bind the object to the exact RootRecord.
- `TrustAdapter::verify_root_record()` is the only business entry that produces `VerifiedRootRecord`: it runs the trusted clock, registry lookup, both signature checks, RootCommit recomputation, freshness decision, and the persistent anchor commit in order.
- `SqliteAnchorStore::commit_identity()` is a `pub(crate)` storage primitive invoked only by `TrustAdapter` after all verification succeeds. It is not a public API, has no public wrapper, trait, or `#[doc(hidden)]` bypass, and `FreshnessState::from_parts()` is likewise crate-internal.

Therefore an unverified binding produced by `from_input()` cannot be handed to a public writer to occupy a RootId or plant a freshness anchor. Failed verification exits before the commit stage and leaves both the identity map and the scope anchor unchanged.

## Publisher Registry trust source

`PublisherKeyRegistry::new` accepts only server-selected `PublisherKeyRecord`s. A RootRecord has no public-key field and cannot establish trust from a key it carries. Lookup checks key id, revocation, validity window, and that the record's `publisher_commitment` matches the trusted key record. `PublisherKeyRegistry::unavailable` makes outage paths fail closed.

Rotation is expressed by installing multiple key ids with explicit validity windows and revoking old keys. Validity is the half-open interval `[valid_from, valid_until)`: `now < valid_from` is not-yet-valid, `now >= valid_until` is expired, and `valid_from >= valid_until` is rejected at key construction. There is no distributed PKI in this stage.

## Signature verification

`verify_canonical_message` verifies the full canonical message with an Ed25519 public key taken only from the trusted registry. Malformed keys or signatures, verification failures, and registry failures are distinct fail-closed errors. Signature success is never treated as RootCommitment equality; both are checked separately.

## Freshness and anti-rollback

`FreshnessState` compares `map_epoch`, `mapping_version`, and `ledger_state_version` as strict `u64`. Any decrease is rejected. Equal versions with different content are rejected. Identical content is idempotent. Higher versions in any protected field with no decrease advance the anchor.

Anchors are keyed by the Publisher-signed `resource_scope_id`, never by the replaceable `RootId`. The SQLite schema has three tables:

- `resource_root_identity(root_id PRIMARY KEY, resource_scope_id, publisher_key_id, binding_fingerprint)` — the signed RootId-to-scope map;
- `resource_scope_anchor(resource_scope_id PRIMARY KEY, map_epoch, mapping_version, ledger_state_version, content_fingerprint)` — the freshness anchor shared by every RootId in the same scope;
- `trust_clock_high_water_mark(singleton CHECK(singleton=1), observed_unix_time)` — persisted clock high-water mark.

u64 values are stored as canonical decimal TEXT because SQLite INTEGER is signed 64-bit. The crate-internal `commit_identity` uses one `BEGIN IMMEDIATE` transaction: (1) load or insert the signed identity mapping, rejecting a RootId that tries to move to another scope; (2) load the scope anchor inside the transaction; (3) compute the freshness decision; (4) perform a guarded `UPDATE ... WHERE` against the old anchor state, or an `ON CONFLICT DO NOTHING` insert protected by `PRIMARY KEY`; (5) commit. Identity mapping and anchor update therefore cannot half-commit. A lost CAS race or commit failure never returns verification success. Restart restores state from the database.

Databases containing legacy `resource_edge_root_anchor` rows fail closed with `LegacyAnchorRequiresMigration`; they must be explicitly migrated to scope-keyed anchors before this adapter will accept them.

## Trusted clock

`TrustAdapter::new(registry, anchor_store)` is the only production constructor. It has no time parameter; time always comes from the private `system_clock_unix_time` function reading `SystemTime::now()`. A crate-internal `#[cfg(test)]` constructor accepts only a private `ClockFn` function pointer for deterministic tests; there is no public `new_with_clock`, no `#[doc(hidden)]` bypass, and `SqliteAnchorStore::observe_time` is crate-internal rather than a public request path.

Every verification first reads the trusted clock and updates the persisted high-water mark. A value below the high-water mark returns `ClockRollback` before any trust capability is produced. The high-water mark survives restart and concurrent observation never moves it backwards. Key validity uses that same trusted value with the half-open interval described above.

This does not defend against an attacker who can roll back both the SQLite database and the host system clock, nor does it establish a distributed trusted time source.

## `VerifiedRootRecord`

Fields are private. There is no public constructor and no public setter for a trusted commitment. `TrustAdapter::verify_root_record(record, binding)` creates it only after canonical validation, trusted clock observation, registry lookup and status/validity checks, both identity and RootRecord Ed25519 signature verification, RootCommit recomputation, and persistent scope-keyed anti-rollback commit all succeed. It exposes the Publisher-signed `resource_scope_id`; the only commitment accessor is read-only.

## Three-proof verifier adaptation

`UntrustedThreeProofBundle` has proofs and typed public inputs but no trusted root commitment, time, scope id, or public key. `ThreeProofRootAdapter::verify_three_proof_with_root_id` accepts only a server-side root id, looks up both the RootRecord and its signed identity binding, runs the trust adapter, extracts the commitment from `VerifiedRootRecord`, constructs a fresh `ThreeProofBundle`, and calls the frozen `verify_three_proof`. There is no path that reaches the frozen verifier before both signatures and the scope-keyed anchor commit succeed. It returns the verified root object and a separate proof verification result; no opaque boolean is produced.

The adapter never accepts a caller-supplied trusted root commitment and never uses `R_auth.PI[12]` as the trust source.

## Errors

`TrustError` covers canonical encoding, domain/schema, identity binding, signature, registry, key validity, trusted clock, legacy migration, root commitment, and persistence/CAS failures. `ThreeProofAdapterError` separates root trust failures from frozen-verifier proof failures.

## Implemented and not implemented

Implemented: canonical RootRecord validation, Publisher-signed RootId/scope binding, trusted server registry with half-open key validity, strict Ed25519 verification for both objects, service-owned clock with persisted high-water mark, persistent scope-keyed SQLite anti-rollback CAS, unforgeable `VerifiedRootRecord`, and a three-proof adapter that removes caller-supplied trusted root or time input.

Not implemented: Registry governance, distributed PKI, distributed trusted time, Web API service, Allocation Ledger CAS, Executor/Journal integration, cross-service atomicity, formal cryptographic soundness, or any claim that resource mapping is authentic beyond the configured publisher trust root.

This adapter does not prove:
- Publisher Registry governance is globally correct.
- Two scope strings denote the same real-world resource without Publisher governance.
- The host clock or SQLite database is independently tamper-proof.
- Allocation Ledger CAS is implemented.
- Cross-service atomicity.
- External resource mapping authenticity beyond the configured Publisher trust root.
- Full protocol security or formal cryptographic soundness.
