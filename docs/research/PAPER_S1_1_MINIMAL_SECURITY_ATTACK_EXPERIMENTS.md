# PAPER-S1.1 — Minimal Security Attack Experiments

**Status:** `PAPER_S1.1 = READY_FOR_INDEPENDENT_REVIEW`
**Type:** test/experiment layer. No production code, circuit, verifier, adapter,
authorization protocol or proof public input was modified.

| Item | Value |
| --- | --- |
| Repository | `kaikai-cao/online-agent-budget-lab` |
| Parent SHA | `fd238f957ae94dcd822de24ade2c2e6dd085f5c6` |
| Publish Root | `84fbb342910015acfdc2d293c4f6b5e37a3995a2` |
| Branch | `paper-s1-1-minimal-security-attacks` |
| Worktree | `D:\Research\online-agent-budget-lab-paper-s1-1-minimal-security-attacks` |
| Changed files | `tests/test_web_runtime_http_e2e.py`, `experiments/p2_5_1_web_proof_adapter/tests/runtime_aligned_fixture_export.rs`, this report |

Evidence classes: `SOURCE_VERIFIED`, `TEST_VERIFIED`, `REAL_E2E_VERIFIED`,
`REPORTED`, `NOT_VERIFIED`. "The source contains a check" is never upgraded to
"the attack was experimentally rejected".

## 1. Environment

| Item | Value |
| --- | --- |
| OS / shell | Windows, PowerShell 7 |
| Python | 3.14.7 |
| Rust / Cargo | 1.98.1 |
| CLI package | `p2-5-1-web-proof-adapter` 0.1.0, binary `p2-5-1-proof-verify-cli` |
| CLI build | `cargo build --manifest-path experiments/p2_5_1_web_proof_adapter/Cargo.toml --bin p2-5-1-proof-verify-cli` (debug) |
| CLI protocol | `protocol_version = "1"`, one process per verification, 30 s deadline |
| Web path | real `WebGatewayServer` + real `CoordinatorHTTPServer` on `127.0.0.1`, ephemeral ports, real `HTTPConnection` |
| State isolation | every test method gets its own `tempfile.mkdtemp` scenario: `fixture/`, `state/`, `runtime/`, `coordinator.sqlite3`, `gateway.sqlite3` |

The fixture is exported once per class by the ignored Rust test
`export_runtime_aligned_fixture`. It contains the baseline `config/` plus two
signed attack configurations produced by `export_attack_configs`:

| Configuration | Difference from baseline | Signature state |
| --- | --- | --- |
| `config/` | none | baseline record, identity binding and manifest signatures valid |
| `config_expired_publisher_key` | publisher key `valid_from = "0"`, `valid_until = "1"` | record/binding signatures unchanged, manifest re-signed by the pinned signer |
| `config_stale_map_epoch` | same Root record with `map_epoch = baseline - 1` | record/binding signatures unchanged, manifest re-signed by the pinned signer |

Baseline trusted values (`native.rs:941`): `mapping_version = 1`,
`map_epoch = 10`, `ledger_state_version = 7`.

## 2. E1-A — Root Trust attacks through the real Rust CLI

### 2.1 Result matrix

Zero for a rejected request means "no increment over the already committed
baseline scenario".

| ID | Attack input | HTTP | CLI | Budget Δ | Dispatch Δ | Audit | Rejection layer | Class |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| A3-1 | publisher key `valid_until = 1`, valid record signature | 403 `EXECUTION_DENIED` | 1 call, `ROOT_UNTRUSTED` | 0 | 0 | `DENIED`, reason contains `ROOT_UNTRUSTED` | Rust trust adapter, publisher key time validity | `REAL_E2E_VERIFIED` |
| A3-2a | signed manifest with `map_epoch = 9` after baseline committed `map_epoch = 10` | 403 `EXECUTION_DENIED` | 2 calls: `VALID`, then process failure | 0 | 0 | `DENIED`, reason `proof verification failed` | Anchor Store config binding (manifest fingerprint) | `REAL_E2E_VERIFIED` |
| A3-2b | baseline record replayed against an anchor already holding `map_epoch = 11` | 403 `EXECUTION_DENIED` | 2 calls: `VALID`, then `ROOT_UNTRUSTED` | 0 | 0 | `DENIED`, reason contains `ROOT_UNTRUSTED` | Anchor freshness comparison (`StaleMapEpoch`) | `REAL_E2E_VERIFIED` (anchor precondition seeded) |
| A2 | declared `root_commitment` ≠ recomputed commitment, valid record signature | not sent | not started | n/a | n/a | n/a | record constructor (`RootCommitmentMismatch`) | `NOT_VERIFIED` |

The control scenario (same stack, unmodified bundle) returns HTTP 200, one CLI
call `VALID`, budget `1`, dispatch `["invoice_review"]`, audit `EXECUTED`.

### 2.2 A2 — why a valid-signature attack input cannot be constructed

`ResourceEdgeRootRecord::from_input` (`experiments/p2_5_1_c1_resource_edge_root_trust/src/record.rs:201-230`)
recomputes the Root commitment from the record fields and rejects a declared
value that differs from the recomputed one with `RootCommitmentMismatch`
(`:227-230`) **before** any signature is checked. The trusted config loader uses
that constructor for every manifest record
(`experiments/p2_5_1_web_proof_adapter/src/config.rs:512-530`). The exporter
therefore cannot emit a signed record whose declared commitment is wrong: the
construction panics with `signed record: RootCommitmentMismatch`
(`tests/common/mod.rs:519`).

Consequences:

* the runtime comparison `verifier_adapter.rs:157-160` is defense in depth but is
  **not reachable** through the production config path;
* changing the commitment inside the request bundle only changes an R_auth
  public input, which is a proof-integrity attack (already covered as A9 by
  `test_cryptographic_rejection_reaches_cli_without_budget`, `PROOF_INVALID`),
  not a Root Commitment substitution;
* the attempt is recorded as `NOT_VERIFIED` rather than downgrading the
  experiment to a signature-failure test.

### 2.3 A3-1 — expired publisher key (time validity, not record expiry)

The attack keeps the Root record and identity-binding signatures valid and only
sets the publisher key window to `[0, 1]`. `TrustAdapter::verify_root_record`
resolves the key with the current server time
(`verifier_adapter.rs:146`) and the registry enforces the half-open validity
interval (`publisher_registry.rs:98-106`). The real CLI returns the semantic
outcome `ROOT_UNTRUSTED` (exit 0); the Gate maps it to 403 and writes one
`DENIED` audit entry.

The record schema has no per-record expiry field, so this experiment proves the
publisher-key time-validity branch, not a record-level expiry branch.

### 2.4 A3-2a — rolled-back signed configuration

After the baseline authorization commits `map_epoch = 10` into
`state/anchor.sqlite3`, the test installs `config_stale_map_epoch` (a valid,
re-signed manifest declaring `map_epoch = 9`). The CLI starts and loads the
configuration, but `SqliteAnchorStore::open_for_manifest`
(`anchor_store.rs:136-190`) compares the SHA-256 fingerprint of the full signed
manifest envelope (`config.rs:389`) with the fingerprint bound to the database
and fails closed with `ConfigBindingMismatch` (`anchor_store.rs:161-163`). The
CLI exits non-zero; `ProofCliRunner` raises `ProofCliProcessError`
(`web/proof_cli.py:463-464`); the Gate maps the exception to
`proof verification failed` and returns 403.

This is an Anchor anti-rollback rejection, but the observed layer is the
config-to-anchor binding, **not** the `map_epoch` freshness comparison. It also
demonstrates that a validly signed older configuration cannot be substituted
against an existing state database.

### 2.5 A3-2b — stale record against a newer anchor state

The production CLI pins one immutable manifest per anchor database, so a
legitimate newer commit cannot be produced from a second signed config. To reach
the freshness branch, the test seeds the persisted `resource_scope_anchor` row to
`map_epoch = 11`, `mapping_version = 2`, `ledger_state_version = 8` after the
baseline commit. This is the state a rollback attacker replays an older record
against: the record itself is the genuine baseline record (`map_epoch = 10`).

The second authorization reaches the real CLI, `decide_freshness`
(`freshness.rs:65-95`) rejects the decreasing epoch with `StaleMapEpoch`
(`:73-75`) through `commit_identity` (`verifier_adapter.rs:162-164`), the CLI
returns `ROOT_UNTRUSTED` (exit 0), and the Gate returns 403. The newer-state
precondition is seeded out of band; this is stated explicitly and is not
presented as a legitimate second commit.

## 3. E1-B — Runtime / Gate context attacks

These attacks must be rejected before the CLI, the Coordinator or the Executor.
All five start from the valid baseline bundle/task.

| ID | Attack input | HTTP | CLI | Budget Δ | Dispatch Δ | Audit | Rejection layer | Class |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| A4 | replace `r_auth_public_inputs.terminal_exec_agent_commit` with `02` + 31 zero bytes | 403 `EXECUTION_DENIED` | 0 calls | 0 | 0 | `DENIED`, reason names `terminal_exec_agent_commit` | `RuntimeProofGate.enforce` terminal comparison | `REAL_E2E_VERIFIED` |
| A5 | submit `{"invoice_id":"INV-EVIL"}` while the task digest binds `INV-M12` | 400 `BAD_REQUEST` | 0 calls | 0 | 0 | `DENIED`, reason contains `arguments digest` | Web request validation before the Runtime | `REAL_E2E_VERIFIED` |
| A6 | create a task with `requested_cost = 2` (profile pins `1`) | 409 `RUNTIME_PROFILE_REJECTED` | 0 calls | 0 | 0 | `DENIED`, reason names `requested_cost` | Runtime profile admission | `REAL_E2E_VERIFIED` |
| A7 | create a task with `resource = "resource-evil"` | 409 `RUNTIME_PROFILE_REJECTED` | 0 calls | 0 | 0 | `DENIED`, reason names `resource` | Runtime profile admission | `REAL_E2E_VERIFIED` |
| A8 | replace `proof_bundle.vk_set_id` with `vk-evil` | 403 `EXECUTION_DENIED` | 0 calls | 0 | 0 | `DENIED`, reason names `vk_set_id` | `RuntimeProofGate.enforce` VK-set check | `REAL_E2E_VERIFIED` |

Ordering evidence (`SOURCE_VERIFIED`):

* `RuntimeProofGate.enforce` checks Root ID (`agent_runtime.py:168`), VK set
  (`:169-171`) and the four terminal bindings (`:180-183`) before calling the
  verifier (`:196`);
* `RuntimeExecutionService.execute` checks allowed tool, `resource` and
  `requested_cost` (`web/runtime_execution.py:414-419`) before constructing the
  Gate (`:424-430`) and before `run_tool_call` (`:444`);
* the Web server records `DENIED` before returning 400/403/409
  (`web/server.py:244-269`) and records `EXECUTED` only on success (`:271-279`).

## 4. E4 — HTTP-level replay

All replay requests use the same operation (task) and the same valid proof
bundle; only the request sequencing and the `Idempotency-Key` differ.

| Scenario | HTTP responses | CLI calls | Budget used | Dispatch count | Audit | Same `operation_id` |
| --- | --- | --- | --- | --- | --- | --- |
| R1 same `Idempotency-Key`, sequential | 200, 200 | 2 | 1 | 1 | 2 × `EXECUTED` | yes (`task.id`) |
| R2 different `Idempotency-Key`, sequential | 200, 200 | 2 | 1 | 1 | 2 × `EXECUTED` | yes (`task.id`) |
| R3 concurrent, two connections | 200, 200 (observed) | not asserted | 1 | 1 | 2 (observed) | yes (`task.id`) |

Both responses return the same receipt/result. The second request is verified
again by the CLI (the Gate has no receipt cache), but it does not consume budget
and does not dispatch a second tool call.

Mechanisms that prevent duplicate settlement (`SOURCE_VERIFIED`):

* one operation identity per task: `operation_id = str(task["id"])`
  (`web/runtime_execution.py:420`);
* Coordinator receipt cache keyed by `operation_id`
  (`adapter.py:123-127`, lookup `:207-230`);
* binding table with `operation_id TEXT NOT NULL UNIQUE`
  (`adapter.py:130-133`);
* Executor dedupe on `operation_id + binding_digest` (D10.7,
  `executor.py:407`).

Answer to the reviewed question: replay does **not** double-charge or
double-execute. It does produce one audit row per HTTP request (two `EXECUTED`
rows for the same operation in R1/R2). This is an audit-trail duplication, not a
second budget settlement or a second tool dispatch; it is recorded here for the
independent reviewer rather than classified as a security defect.

## 5. Baselines, regressions and commands

Baseline HTTP E2E (unchanged scenarios): 3 tests pass.

Attack suite:

```
$env:PYTHONPATH="$PWD\src;$PWD"
$env:P2_5_1_RUNTIME_HTTP_E2E = "1"
python -m unittest tests.test_web_runtime_http_e2e -v
Remove-Item Env:P2_5_1_RUNTIME_HTTP_E2E
```

Observed result: `Ran 14 tests ... OK` (86.743 s, includes fixture export and CLI
build; the wall time is not a per-request latency measurement).

Regression:

```
$env:PYTHONPATH="$PWD\src;$PWD"
python -m unittest tests.test_web_task_authorize tests.test_web_runtime_execution -v
```

Observed result: `Ran 35 tests ... OK`.

An earlier A2 export attempt failed before any request was sent
(`fixture-export[root_commitment_mismatch] failed with exit 101`,
`RootCommitmentMismatch`); the variant was removed and A2 is reported as
`NOT_VERIFIED`.

## 6. Limits of this experiment

1. A2 has no executable attack input: the frozen record constructor makes a
   valid-signature/commitment-mismatch record unrepresentable. The runtime
   recompute-and-compare branch is `SOURCE_VERIFIED` only.
2. A3-2a is rejected by the Anchor config binding, not by the freshness
   comparison, and surfaces as a CLI process failure rather than
   `ROOT_UNTRUSTED`.
3. A3-2b requires seeding the persisted anchor state; a legitimate newer commit
   cannot be produced with one immutable manifest per database.
4. R3 does not force a deterministic interleaving; the observed run produced two
   200 responses and a single settlement, but the race window is not proven.
5. Root membership (does the resource belong to the proven Root), multi-Agent
   Parent → Child chains and performance remain out of scope for S1.1.
6. Audit duplication on replay (two `EXECUTED` rows for one operation) is
   reported, not fixed, per the no-production-change rule.

## 7. Security conclusion

For the tested matrix, every rejected attack satisfied the invariant:

* budget increment `0`;
* Executor dispatch `0`;
* one `DENIED` audit entry whose reason identifies the rejecting layer.

A4–A8, A5 (arguments), A6/A7 (profile) and A8 never start the Rust CLI. A3-1 and
A3-2b reach the real CLI and are rejected by the Rust trust layer
(`ROOT_UNTRUSTED`). A3-2a is rejected one layer earlier by the Anchor config
binding. Replay of a valid authorization is settled once even when the CLI
re-verifies each request.

These results close the S1.0 gaps for A4–A8 and HTTP replay, and partially close
A3. A2 remains `NOT_VERIFIED` because the attack cannot be represented without
changing production code.
