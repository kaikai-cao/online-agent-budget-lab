# PAPER-S1.2 — Parent → Child Runtime Binding: Phase 0 Audit

**Status:** `PAPER-S1.2-PHASE0 = STOPPED_FOR_INDEPENDENT_REVIEW`
**Type:** read-only protocol/Source audit. No production code, test, circuit,
verifier, adapter, grant schema or proof public input was modified. The only file
added is this report.

| Item | Value |
| --- | --- |
| Repository | `kaikai-cao/online-agent-budget-lab` |
| Parent SHA | `fb84c63e90b53cffe0661ea015687619d7b2233d` |
| Publish Root | `84fbb342910015acfdc2d293c4f6b5e37a3995a2` |
| Branch | `paper-s1-2-parent-child-runtime-binding` |
| Worktree | `D:\Research\online-agent-budget-lab-paper-s1-2-parent-child-runtime-binding` |

Evidence classes: `SOURCE_VERIFIED`, `TEST_VERIFIED`, `REAL_E2E_VERIFIED`,
`REPORTED`, `NOT_VERIFIED`.

## 1. Phase 0 Git gate (all passed before the audit)

| Check | Result |
| --- | --- |
| `git cat-file -e fb84c63^{commit}` | exit 0 |
| Parent commit subject | `PAPER-S1.1: run minimal real security attack experiments` |
| `git merge-base --is-ancestor 84fbb34 fb84c63` | exit 0 |
| Local branch `paper-s1-2-parent-child-runtime-binding` | did not exist |
| Remote branch `paper-s1-2-parent-child-runtime-binding` | did not exist |
| Worktree path | did not exist |
| S1.1 worktree | HEAD `fb84c63`, clean |
| S1.0 worktree | HEAD `fd238f9`, clean |
| Publish worktree | HEAD `84fbb34`, clean |

The worktree was created only after every gate passed:

```
git worktree add -b paper-s1-2-parent-child-runtime-binding \
  D:\Research\online-agent-budget-lab-paper-s1-2-parent-child-runtime-binding \
  fb84c63e90b53cffe0661ea015687619d7b2233d
```

## 2. Executive answer

The Web Runtime has **no verifiable Parent authorization object**. The only
signed objects on the current path are the Online Lease Grant, the Execution
Grant v2, the Executor Authorization and the Resource Root Record; all are
issued/verified against an **issuer or publisher key, not against a Parent
agent's authorization of a Child**. The `delegations` table is an unauthenticated
CRUD record whose own response says `cryptographic_authorization_verified: false`
(`web/server.py:445`), and `parent_authorization_digest` /
`parent_authorization_nonce` inside the issuer-signed Execution Grant are opaque,
static template values with no resolver and no nonce state.

Therefore Phase 0 stop conditions 1 and 2 are met:

1. the existing parent-authorization object has no verifiable authenticity
   source;
2. the existing signed fields cannot express "Parent authorized this Child with
   this scope".

Implementing S1.2 as specified would require inventing a new signed Parent
Authorization object or changing grant semantics. That is a protocol change and
is outside the approved whitelist, so implementation stops here.

## 3. P0-1 — What is the real Parent → Child authorization object?

### 3.1 Web layer: unsigned delegation record

`web/store.py:31-46` defines `delegations(id, parent_agent_id, child_agent_id,
credential_id, parent_credential_commitment, path_depth, remaining_depth,
max_depth, expiry, policy_version, cost_cap, scope_json, status, created_at)`.

`web/server.py:400-448` creates the record from unauthenticated HTTP JSON:

* `parent_agent_id`, `child_agent_id`, `credential_id`, scope, depth, expiry,
  `cost_cap` all come from the request body (`:403-413`);
* when no `parent_credential_commitment` is supplied, the server derives one from
  the fixed domain string `P2_5_1_WEB1A_UNVERIFIED_PARENT_CREDENTIAL_REF_V1` and
  the caller-supplied `credential_id` (`:414-418`);
* the response explicitly states `"cryptographic_authorization_verified": False`
  (`:445`).

The test suite codifies this behaviour:
`tests/test_web_gateway.py:225` is named
`test_delegation_record_created_without_crypto_verification` and asserts
`record["cryptographic_authorization_verified"] is False` (`:247`).

No signature, no parent key, no parent-signed scope envelope exists on this
record. This is a **record**, not an authorization proof.

### 3.2 Task layer: `parent_task_id` is a tree edge only

`web/server.py:450-533` accepts `parent_task_id` (and `assigned_agent_id`) and
uses the parent only to inherit `root_task_commitment` and compute
`subtask_commitment` (`:471-500`). There is no delegation lookup, no parent-agent
scope comparison, and no authorization reference. The response also states
`"cryptographic_authorization_verified": False` (`:528-530`).

### 3.3 Grant layer: issuer-signed but parent-opaque

Execution Grant v2 contains `parent_authorization_digest` and
`parent_authorization_nonce` (`src/online_budget/grants.py:243-281`,
`:284-324`). These fields are covered by the **issuer's** Ed25519 signature
(`:275-280`), and the digest is only format-checked as 64 lowercase hex
(`:259-261`). Nothing in `src/online_budget` resolves the digest to a parent
object, checks that the parent signed anything, or consumes the nonce
(`grep` over `src/online_budget` finds the two names only in `grants.py`).

The test profiles make the placeholder nature explicit:

* `tests/test_web_runtime_execution.py:184-185`:
  `parent_authorization_digest = sha256(subject)`,
  `parent_authorization_nonce = f"parent-{subject}"`;
* `tests/test_web_runtime_http_e2e.py:369-374`:
  `sha256(b"parent-m12-http")` / `"parent-nonce-m12-http"`.

### 3.4 Circuit layer: hash-chain relation, not signed consent

The R_auth public-input schema already contains `parent_agent_commit`
(`web/proof_service.py:68-88`, `web/spec/openapi.yaml:700-708`), and the
auth-scope-chain witness carries `credentials`, `delegations` and
`parent_agent_commit` (`experiments/p2_5_1_b3_3_1_auth_scope_chain/src/native.rs:122-156`,
`:149-156`, `:505`, `:912-925`). Circuit/native tests already cover wrong parent,
non-terminal credential, depth and bypass cases (`tests/auth_scope_chain.rs:630-760`,
reported in `PAPER_S1_0...:45-46`).

However:

* `experiments/p2_5_1_b3_3_1_auth_scope_chain/src/host.rs:3` states the module
  **does not verify signatures and is not part of the R1CS relation**;
* credentials and delegation edges are witness fields, not signed objects;
* the root authorization commitment is a witness-derived value with no runtime
  trust anchor.

So the circuit proves an internal hash-chain/scope relation. It does **not** prove
that a real Parent signed/authorized the Child. `parent_agent_commit` is only
internally consistent inside the proof.

## 4. P0-2 — Are `parent_authorization_digest` / `nonce` signed, verified and consumed?

| Property | Result | Evidence |
| --- | --- | --- |
| Signed | Yes, indirectly, by the **issuer** key as part of Execution Grant v2 | `grants.py:275-280`, `:303-324` |
| Semantically verified | No. Only signature + 64-hex format + non-empty text | `grants.py:259-261`, `web/runtime_execution.py:168-175` |
| Consumed | No. No resolver, no parent lookup, no nonce store, no replay check | `grep` in `src/online_budget`: only `grants.py`; `executor_authorization.py:353-365` expected map does not include them |
| Replay protection value | None. The nonce is a static profile template value reused for every operation | `web/runtime_execution.py:50-60`, `:302-323` |

An issuer signature over an arbitrary digest does not establish Parent consent.
It only proves that the trusted issuer signed the value; the issuer is the same
party that configures the Runtime Profile.

## 5. P0-3 — Can the Child Runtime determine the Parent from trusted config?

**No.**

* `RuntimeProfile` has no parent field: the allowed keys are `agent_id`,
  `subject_id`, `executor_id`, root/resource/VK/cost/tools, endpoints,
  keys, `lease_grant`, `execution_grant`, `database_dir`
  (`web/runtime_execution.py:62-85`).
* `execute()` selects the profile by `task["assigned_agent_id"]`
  (`web/runtime_execution.py:411-412`).
* `assigned_agent_id` is supplied in the HTTP task-creation body
  (`web/server.py:457`) and only checked for existence (`:468-469`, `:517`).
* `parent_task_id` is never passed to `RuntimeExecutionService.execute()`
  (`web/server.py:257` passes only `task`, `arguments`, `proof_bundle`).
* No code reads `get_delegation()` outside the server's own GET/list handlers
  (`web/server.py:541,552`).

A request can therefore assign any existing Agent to a task; the parent identity
is whatever the task tree or profile happens to say, not a verified delegation.

## 6. P0-4 — Can Parent scope (tools / resource / budget) be compared with the Child Task?

**No.**

* `delegations.scope_json` and `delegations.cost_cap` exist
  (`web/store.py:42-43`) but are never read by the Runtime, Gate, Coordinator or
  Executor.
* `RuntimeExecutionService.execute()` compares the task only against the
  **profile**: tool in `profile.allowed_tools` (`:414-415`), resource equals
  `profile.resource_id` (`:416-417`), cost equals `profile.requested_cost`
  (`:418-419`).
* `profile.allowed_tools` is constrained by the **Online Lease Grant**, not by a
  parent delegation (`:292-294`).
* The Execution Grant's `allowed_tools` and cost are built from the profile
  template (`:302-323`).

No `Tools_child ⊆ Tools_parent`, `Resources_child ⊆ Resources_parent` or
`Cost_child ≤ RemainingBudget_parent` comparison exists anywhere on the execution
path.

## 7. P0-5 — Does the Proof Gate bind the Child identity? Is the chain broken?

**Child terminal identity is bound; the Parent link is not.**

* `RuntimeProofGate` has fields `verifier`, `resource_id`, `requested_cost`,
  `vk_set_id`, `trusted_root_id` only (`agent_runtime.py:113-148`).
* `enforce()` checks Root ID, VK set and the four terminal bindings
  `terminal_arguments_commit`, `terminal_requested_cost`,
  `terminal_exec_agent_commit`, `terminal_resource_commit`
  (`agent_runtime.py:168-194`), then calls the verifier (`:196`).
* `subject_id` comes from the Execution Grant (`agent_runtime.py:309-319`), which
  the profile sets to `profile.subject_id` (`web/runtime_execution.py:312`).
* `parent_agent_commit` and `root_authorization_commit` are **not** checked by
  the Gate; the CLI verifies them only for internal proof consistency.
* The Executor Authorization verification has no parent field in its expected
  map (`executor_authorization.py:353-365`).

The identity chain is therefore broken at the trust boundary: the proof may carry
any internally consistent parent commitment, while the Runtime has no trusted
value to compare it against. A prover able to produce the proof can choose a
self-consistent parent witness; the runtime would still accept it.

## 8. Stop-condition determination

| Condition | Triggered? | Reason |
| --- | --- | --- |
| 1. Parent authorization object has no verifiable authenticity source | **YES** | Delegation records are unsigned HTTP JSON with `cryptographic_authorization_verified: false`; `parent_authorization_digest` is an issuer-signed opaque value |
| 2. Existing signature fields cannot express Parent → Child authorization | **YES** | Issuer signs the digest, not the Parent; no parent key, scope envelope, expiry or nonce state is bound |
| 3. Circuit or public-input change is required | No | R_auth already exposes `parent_agent_commit` and the scope chain |
| 4. New Coordinator state machine is required | No | Budget/Grant path can stay unchanged |

Because conditions 1 and 2 hold, implementation stops per the task rules. No
"JSON-only trusted Parent Authorization" was invented.

## 9. Minimal protocol gap

The missing piece is a **signed Parent delegation credential**, not a runtime
branch. It must bind, under a key that the runtime trusts as the Parent:

* parent agent commitment and child agent commitment;
* allowed tool set and schema hashes;
* resource scope;
* per-operation and/or remaining cost cap;
* expiry, policy version, depth bounds;
* a per-delegation nonce/serial and the parent signature.

The runtime then needs three checks before budget admission:

1. resolve and verify the delegation with the Parent's trusted key;
2. compare the Child Task (tool, resource, cost) and the Child profile against the
   delegation scope;
3. bind the proof's `parent_agent_commit` (and, if desired,
   `root_authorization_commit`) to the verified delegation values in
   `RuntimeProofGate`.

This is a new signed protocol object. It cannot be implemented by editing only
`web/runtime_execution.py`, `src/online_budget/agent_runtime.py`, and the two test
files.

## 10. Alternatives for independent review

### Option A — Keep the circuit-level claim only (no new protocol)

Report C3 as `TEST_VERIFIED` at the circuit/native level using the existing
auth-scope-chain tests; explicitly state that the Web Runtime does not yet wire a
Parent → Child authorization chain. No code change, no over-claim.

This is the only option fully inside the current scope and whitelist. It preserves
the S1.0 boundary ("circuit S+T; Web chain N").

### Option B — Add a signed `ParentDelegation` object (recommended if C3 E2E is required)

Define a domain-separated canonical Ed25519 message and a signed delegation
credential with the fields in section 9. Verify it in the Web server/Runtime,
compare the Child Task scope, and add Gate comparison for `parent_agent_commit`.
This requires:

* a new verification module (and possibly a Parent key registry);
* a new signed wire object and its canonical serialization;
* explicit approval to expand the whitelist and freeze the new object schema.

It does not require changing the R_auth circuit or its 17 public inputs, because
`parent_agent_commit` already exists.

### Option C — Extend the existing issuer-signed grant semantics

Make `parent_authorization_digest` resolvable to an issuer-signed parent
authorization envelope, and require the Runtime/Executor to resolve and compare
it. This changes the Execution Grant v2 meaning/serialization and the issuer trust
model (issuer attests Parent consent). It needs protocol review before any code.

### Option D — Pin Parent subject/scope in the Runtime Profile (config-only)

Rejected as a primary solution: it is exactly "a JSON configuration treated as a
trusted Parent Authorization". It could only be a deployment policy layered on
Option B/C after the Parent consent is independently verifiable.

## 11. Recommended next step

1. Accept this Phase 0 audit as the S1.2 baseline.
2. For the first paper, use Option A: keep C3 at circuit-level `TEST_VERIFIED`
   and do not claim a Web Runtime Parent → Child E2E.
3. If the paper needs C3 E2E, open a separate reviewed protocol task for Option B
   (signed `ParentDelegation`) with an explicit new whitelist, before touching
   `web/runtime_execution.py` or `src/online_budget/agent_runtime.py`.

## 12. Reproduction

```
git -C D:\Research\online-agent-budget-lab-paper-s1-2-parent-child-runtime-binding rev-parse HEAD
git -C D:\Research\online-agent-budget-lab-paper-s1-2-parent-child-runtime-binding status --short
```

Read-only source anchors used above:

* `web/server.py:400-448`, `:450-533`, `:228-289`
* `web/store.py:31-46`
* `web/runtime_execution.py:50-85`, `:136-181`, `:302-323`, `:404-453`
* `src/online_budget/grants.py:243-281`, `:284-324`
* `src/online_budget/agent_runtime.py:113-148`, `:150-207`, `:289-319`
* `src/online_budget/executor_authorization.py:285-375`
* `experiments/p2_5_1_b3_3_1_auth_scope_chain/src/native.rs:122-156`, `:505`, `:912-925`
* `experiments/p2_5_1_b3_3_1_auth_scope_chain/src/host.rs:3`
* `tests/test_web_gateway.py:225-254`
* `tests/test_web_runtime_execution.py:184-185`, `:237-262`
* `tests/test_web_runtime_http_e2e.py:369-374`
* `web/proof_service.py:68-88`, `web/spec/openapi.yaml:700-708`

No test was run for this audit because no code changed. The S1.1 suite remains the
latest executed evidence (`14 tests OK` for the real HTTP attack suite, `35 tests
OK` for the runtime regressions).
