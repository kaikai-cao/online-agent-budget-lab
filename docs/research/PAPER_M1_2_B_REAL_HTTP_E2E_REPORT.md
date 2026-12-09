# PAPER-M1.2-B — Real HTTP End-to-End Acceptance Report

**Status:** `PAPER_M1_2_B = READY_FOR_INDEPENDENT_REVIEW`

## 1. Fixed baseline

| Item | Value |
| --- | --- |
| Repository | `kaikai-cao/online-agent-budget-lab` |
| Parent SHA | `a47f2edde684a00bb2fd37a5d1c115f1fc7aa29b` |
| Branch | `i1-3-paper-m1-2-b-real-http-e2e` |
| Worktree | `D:\Research\online-agent-budget-lab-paper-m1-2-b-real-http-e2e` |
| Publish Root | `84fbb342910015acfdc2d293c4f6b5e37a3995a2` |

Allowed change set (exactly two new files, no production change):

- `tests/test_web_runtime_http_e2e.py`
- `docs/research/PAPER_M1_2_B_REAL_HTTP_E2E_REPORT.md`

`web/server.py`, `web/runtime_execution.py`, `src/online_budget/agent_runtime.py`, the
Rust adapter, circuits and CLI wire protocol were not modified.

## 2. Phase 0 read-only gate

Executed in the Publish Root before creating the worktree.

| Check | Command | Result |
| --- | --- | --- |
| Publish Root HEAD | `git rev-parse HEAD` | `84fbb342910015acfdc2d293c4f6b5e37a3995a2` |
| Publish Root clean | `git status --short` | empty |
| Parent exists | `git cat-file -e a47f2ed…^{commit}` | exit 0 |
| Parent identity | `git show --no-patch --format=fuller a47f2ed…` | `PAPER-M1.2-A: normalize CLI little-endian wire at proof gate` |
| Parent lineage | `git merge-base --is-ancestor 84fbb34… a47f2ed…` | exit 0 (Publish Root is an ancestor of Parent) |
| Local target branch | `git branch --list i1-3-paper-m1-2-b-real-http-e2e` | absent |
| Remote target branch | `git ls-remote --heads origin i1-3-paper-m1-2-b-real-http-e2e` | empty |
| Worktree path | `Test-Path D:\Research\…-paper-m1-2-b-real-http-e2e` | `False` |
| F1 worktree | `git -C …-f1-runtime-aligned-fixtures status --porcelain` | clean, HEAD `c6e2115a1388ea4f92cc2e04e41b5b05e1aa7c47` |
| F1-R1 worktree | `git -C …-f1-r1-export-no-overwrite status --porcelain` | clean, HEAD `ad753ff953a126d6e354a8d7645663486133ae8a` |
| M1.2-A worktree | `git -C …-m1-2-a-fr-wire-normalization status --porcelain` | clean, HEAD `a47f2edde684a00bb2fd37a5d1c115f1fc7aa29b` |

The worktree was created with `git worktree add -b <branch> <path> a47f2ed…`; no
reset, clean, rebase or force operation was used at any point.

## 3. Implementation

`tests/test_web_runtime_http_e2e.py` is a single opt-in integration module
(`P2_5_1_RUNTIME_HTTP_E2E=1`). When the variable is unset all three tests are
skipped, so `run-tests.ps1` never builds Rust or proves Groth16.

### 3.1 Shared framework

- One ignored cargo run of
  `experiments/p2_5_1_web_proof_adapter/tests/runtime_aligned_fixture_export.rs`
  (`export_runtime_aligned_fixture`) into a fresh temporary directory in
  `setUpClass`; the official CLI binary is built once from the same manifest.
- Every scenario copies that exported fixture into its own directory and owns
  its own `gateway.sqlite3`, `coordinator.sqlite3`, `runtime/` (Gateway receipt
  cache + Executor store) and CLI `state/` directory. The Web store,
  Coordinator store, Executor store and CLI anchor state are therefore disjoint
  per scenario.
- A real `OnlineBudgetCoordinator` is served by a real `CoordinatorHTTPServer`
  on loopback; a real `RuntimeExecutionService` builds `AgentToolRuntime`,
  `OnlineBudgetExecutionAdapter`, `TrustedToolExecutor` and `RuntimeProofGate`.
- `WebGatewayServer` is started on loopback and every scenario goes through
  `POST /agents`, `POST /tasks` and `POST /tasks/{id}/authorize` with an
  `http.client.HTTPConnection` bearer-authenticated request. No test calls
  `_authorize_task()` or `RuntimeExecutionService.execute()` directly.
- Counting wrappers do not simulate anything:
  - `_CountingProofCli` increments a counter and then calls the official
    `ProofCliRunner.verify`, which spawns the real Rust CLI;
  - the tool counter wraps the instance `LocalToolRegistry.dispatch` and still
    calls `validate` + the registered tool.
- Fixture identity matches the existing runtime-aligned fixture:
  Subject `agent-m12-runtime`, Resource `resource-m12-runtime`, Root
  `bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb`, VK Set `vk-main-rauth17-v1`,
  Arguments `{"invoice_id":"INV-M12"}`, Requested Cost `1`. The Web Agent is
  created through HTTP and its generated UUID keys the Runtime Profile
  (`agent_id`); the trusted `subject_id` remains `agent-m12-runtime`.

### 3.2 Path 1 — authorized execution

`POST /tasks/{task_id}/authorize` with the exported proof bundle as a JSON
object. Asserted: HTTP `200`, `operation_id == task_id`, `status EXECUTED`,
`result.payload.result.decision == APPROVED`, non-empty Execution Receipt
signature, exactly **1** CLI call with outcome `VALID`, exactly **1**
`invoice_review` dispatch, Coordinator `global_used_count == 1`, and one
`AUTHORIZE_TASK / EXECUTED` audit containing `agent_id`, `root_id`,
`tool_name` and `gate_decision: ALLOW` but no proof field, proof bytes or
signature material.

### 3.3 Path 2 — cryptographic rejection after the Gate

The bundle is deep-copied from the valid fixture; the four R_auth terminal
inputs, Root ID and VK Set are untouched. Only the non-Gate O2 public input is
semantically tampered:

```python
bundle["o2_public_inputs"]["approval_tag"] = "01" + "00" * 31
```

This is a canonical little-endian Fr value, not malformed hex. Asserted: the
four terminal bindings pass, the real CLI is invoked exactly **1** time and
returns `PROOF_INVALID` (recorded in the counting wrapper), HTTP `403
EXECUTION_DENIED`, **0** tool dispatches, `global_used_count == 0`, and one
`AUTHORIZE_TASK / DENIED` audit whose reason contains `PROOF_INVALID`. A
`WIRE_ERROR`, CLI start failure or protocol error would fail these assertions.

### 3.4 Path 3 — Root mismatch

The valid bundle is reused with only `resource_edge_root_id` replaced by
`cccccccc-cccc-4ccc-8ccc-cccccccccccc`. Asserted: HTTP `403
EXECUTION_DENIED`, **0** CLI calls (the Gate rejects before the verifier),
**0** dispatches, `global_used_count == 0`, and one `AUTHORIZE_TASK / DENIED`
audit whose reason is the Root mismatch rejection.

## 4. Test evidence

All commands were run from the worktree root with `PYTHONPATH=<root>/src;<root>`.

| Command | Outcome |
| --- | --- |
| `python -m unittest tests.test_web_runtime_http_e2e -v` (env unset) | `Ran 3 tests … OK (skipped=3)` — opt-in gate works |
| `$env:P2_5_1_RUNTIME_HTTP_E2E="1"; python -m unittest tests.test_web_runtime_http_e2e -v` | `Ran 3 tests in 84.464s … OK` (all three real paths) |
| `python -m unittest tests.test_web_task_authorize tests.test_web_runtime_execution -v` | `Ran 35 tests in 4.370s … OK` |
| `.\run-tests.ps1` | `Ran 1634 tests in 94.584s … OK (skipped=75)` |
| `git diff --check` | exit 0 |

The `run-tests.ps1` log contains a `ConnectionAbortedError` traceback emitted by
an existing malformed-request HTTP test; the suite still reports `OK`, and the
new opt-in module contributed three skips in that run.

## 5. Result classification

| Item | Class | Basis |
| --- | --- | --- |
| Web HTTP → Runtime → Gate → official CLI → Coordinator → Executor → Audit loop works for a valid bundle | VERIFIED | Opt-in run `OK`; assertions on HTTP body, CLI count/outcome, budget row, dispatch count and audit rows |
| Cryptographic rejection reaches the CLI and returns `PROOF_INVALID` without budget or dispatch | VERIFIED | Counting wrapper recorded exactly one call and `PROOF_INVALID`; Coordinator row `0`; audit `DENIED` with `PROOF_INVALID` |
| Root mismatch never invokes the CLI | VERIFIED | Counting wrapper recorded `0` calls; budget `0`; audit `DENIED` |
| Per-scenario isolation of Web/Coordinator/Executor/CLI state | VERIFIED | Each test creates its own temp directory, SQLite files and CLI state dir; fixture data is copied read-only |
| Regression suite unaffected | VERIFIED | 35 targeted tests and 1634 full-suite tests `OK` |
| No production code change | VERIFIED | `git status --short` lists only the two new files in the whitelist |
| Commit / remote SHA equality, clean worktree after push | REPORTED | Recorded in the delivery message; cannot be embedded in the commit it describes |
| Independent review | NOT_VERIFIED | Pending reviewer |

## 6. Git delivery

Before committing: `git diff --check` exit 0; `git status --short` lists only
`tests/test_web_runtime_http_e2e.py` and this report. The `cargo build` output
directory created under the fixture crate was removed before staging so no
build artifact is tracked or left untracked.

Staging is explicit (no `git add -A`), a single commit is created on
`i1-3-paper-m1-2-b-real-http-e2e` and pushed to `origin`. The Publish Root
`84fbb342910015acfdc2d293c4f6b5e37a3995a2` and the F1 / F1-R1 / M1.2-A
worktrees are not touched.

## 7. Out of scope (unchanged)

Web UI, Agent CRUD extension, Parent → Child Credential Chain, Coordinator
State Machine, A3-A2, B.3.3, Nova/folding/recursive proofs and additional proof
system comparisons remain out of scope for this stage.
