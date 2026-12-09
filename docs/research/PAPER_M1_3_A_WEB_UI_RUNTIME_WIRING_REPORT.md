# PAPER-M1.3-A — Web UI Real Runtime Wiring Report

**Status:** `PAPER_M1_3_A = READY_FOR_INDEPENDENT_REVIEW`

## 1. Fixed baseline

| Item | Value |
| --- | --- |
| Repository | `kaikai-cao/online-agent-budget-lab` |
| Parent SHA | `6ee438eb5414b145e7e8ec873eea8382e14ba4f0` |
| Branch | `i1-3-paper-m1-3-a-web-ui-runtime-wiring` |
| Worktree | `D:\Research\online-agent-budget-lab-paper-m1-3-a-web-ui-runtime-wiring` |
| Publish Root | `84fbb342910015acfdc2d293c4f6b5e37a3995a2` |

Change set (exactly five files):

| File | Change |
| --- | --- |
| `web/app/index.html` | Execution tab, Arguments JSON input, digest preview, result/audit areas |
| `web/app/app.js` | Canonical JSON + digest, authorize call, result rendering, logout scrubbing |
| `web/app/style.css` | Execution panel, digest line and result grid styles |
| `tests/test_web_ui_runtime_wiring.py` | Cross-language digest, static wiring and headless-browser E2E tests |
| `docs/research/PAPER_M1_3_A_WEB_UI_RUNTIME_WIRING_REPORT.md` | This report |

No backend file (`web/server.py`, `web/runtime_execution.py`,
`src/online_budget/agent_runtime.py`), Rust, circuit, CLI, Coordinator or Runtime
Profile configuration was modified.

## 2. Phase 0 read-only gate

| Check | Result |
| --- | --- |
| Publish Root HEAD / clean | `84fbb342910015acfdc2d293c4f6b5e37a3995a2`, empty `git status --short` |
| Parent exists / identity | `6ee438eb…`, `PAPER-M1.2-B: verify real HTTP end-to-end authorization paths` |
| Publish Root is parent ancestor | `git merge-base --is-ancestor 84fbb34… 6ee438e…` exit 0 |
| Local target branch | absent |
| Remote target branch | absent (`git ls-remote --heads origin …` empty) |
| Worktree path | `Test-Path` → `False` |
| F1 / F1-R1 / M1.2-A / M1.2-B worktrees | clean at `c6e2115`, `ad753ff9`, `a47f2ed`, `6ee438e` |

Worktree created with `git worktree add -b <branch> <path> 6ee438e…`; no reset,
clean, rebase or force operation was used.

## 3. Implementation

### 3.1 Canonical JSON and digest

`app.js` exposes `globalThis.__p251Canonical` with `canonicalJson`,
`sha256Hex`, `canonicalDigest` and `argumentsDigestHex`.

- Objects are serialized with keys sorted by **Unicode code point** (a custom
  comparator), matching Python `json.dumps(sort_keys=True, separators=(",", ":"),
  ensure_ascii=False)`; the default JS sort (UTF-16 code units) orders astral
  characters incorrectly.
- Strings use `JSON.stringify` escaping (equivalent to `ensure_ascii=False` for
  valid strings); arrays/objects are compact; integers and decimals are emitted
  as their shortest round-trip decimal.
- Numeric magnitudes outside the plain-decimal window Python repr uses
  (`|x| < 1e-4` or `>= 1e16`, non-integers) **fail closed** with an explicit
  error instead of producing a divergent digest.

**Important wiring detail found during implementation.** The Task digest stored
by `POST /tasks` is not a bare SHA-256 of the arguments. The server compares
`online_budget.tool_binding.arguments_digest(arguments)`, which hashes

```json
{"domain":"agent-tool-arguments-v1","canonicalization_version":"python-canonical-json-v1","arguments":{…}}
```

The first browser run returned `400 arguments do not match…` because the page
submitted a bare digest. `app.js` now mirrors the same domain wrapper in
`argumentsDigestHex()`, so the page computes exactly the value the backend
stores. No server code was changed.

### 3.2 UI wiring

- **Agents**: unchanged CRUD, plus a note that an Agent record alone does not
  grant Runtime execution and that Root / VK Set / Executor identity / keys /
  budget come from the server-side Runtime Profile.
- **Tasks**: the manual `arguments_digest` input is removed. The form now takes
  an Arguments JSON object, shows the computed digest live, and submits
  `arguments_digest` to `POST /tasks`. `op` / `target` / `resource` /
  `requested_cost` defaults match the trusted M1.2 fixture.
- **Execution tab**: select a Task (summary shows id, agent, op, target,
  resource, cost, digest), the Arguments are auto-filled from what was created
  in this session, a Proof Bundle is pasted, and
  `POST /tasks/{id}/authorize` is sent as
  `{"arguments": {...}, "proof_bundle": {...}}` with the in-memory Bearer token.
  Before sending, the page recomputes the digest and refuses to submit if it
  differs from the selected Task.
- **Results**: success renders `task_id`, `operation_id`, `agent_id`,
  `root_id`, `tool_name`, `status` and the receipt `result` returned by the
  backend. Rejections render HTTP status, backend error code, message and
  `request_id`. A local "request sent" state is never presented as proof
  validity.
- **Gate / Audit**: the Execution panel renders `GET /audit` rows for the
  selected Task (`AUTHORIZE_TASK` result and `details`, including
  `gate_decision` or the CLI rejection reason). No proof fields are invented
  because the Audit API does not expose them.

### 3.3 Security behaviour

- Bearer token lives only in the `token` closure variable; the input is cleared
  on login and logout.
- Logout clears token, Arguments, Proof Bundle, result grid, execution audit
  rows and the in-memory Task→Arguments map.
- No `localStorage`, `sessionStorage`, cookies, IndexedDB, `location` or
  `history` use; the Proof Bundle is never stringified for storage (only placed
  in the request body) and never logged.
- All server text is written with `textContent` / `<pre>` text nodes; there is
  no `innerHTML` or `insertAdjacentHTML` anywhere in `app.js`.
- The execution form contains no Root, VK Set, Executor, Gateway or key inputs,
  so the page cannot override the trusted Runtime Profile.
- All API calls require a non-null in-memory token; there is no unauthenticated
  action.

## 4. Test evidence

All commands run from the worktree root with `PYTHONPATH=<root>/src;<root>`.

| Command | Result |
| --- | --- |
| `python -m unittest tests.test_web_ui_runtime_wiring -v` | `Ran 12 tests in 0.197s … OK (skipped=1)` (browser skipped) |
| `$env:P2_5_1_WEB_UI_E2E="1"; python -m unittest tests.test_web_ui_runtime_wiring -v` | `Ran 12 tests in 50.472s … OK` (headless Chromium E2E included) |
| `python -m unittest tests.test_web_task_authorize tests.test_web_runtime_execution -v` | `Ran 35 tests in 4.396s … OK` |
| `.\run-tests.ps1` | `Ran 1646 tests in 96.009s … OK (skipped=76)` |
| `git diff --check` | exit 0 |

The browser test drives the real page in headless Chromium (Playwright, with a
cached Playwright Chromium executable); `playwright` was installed as a local
test dependency only, and no repository file other than the whitelist changed.

### 4.1 Cross-language digest evidence

The Node harness runs the exact shipped `app.js` with `document` undefined and
compares against Python for: key ordering, strings, integers, booleans, null,
arrays, nested objects, empty object/array, decimals, Unicode text, and astral
keys (`{"\ufffd":1,"𝄞":2}`), plus a fail-closed check for `1e-9`. The Task
digest test compares against the authoritative
`online_budget.tool_binding.arguments_digest(ARGUMENTS)`.

### 4.2 Browser end-to-end evidence

One real stack per run (fresh exported O2 / R_auth / B3.18 fixture, real
official CLI, real Coordinator, real Gateway, real `LocalToolRegistry`):

| Step | Observed |
| --- | --- |
| Login via page | agents/tasks/audit loaded from the backend |
| Agent creation via page | one real Agent row |
| Task creation via page | digest preview equals Python digest; Task stored |
| Authorize with real bundle | HTTP 200, one CLI call `VALID`, budget `1`, tool `APPROVED`, audit `AUTHORIZE_TASK / EXECUTED` |
| Authorize with tampered `approval_tag` | HTTP 403 `EXECUTION_DENIED` shown with `request_id`; CLI `PROOF_INVALID`; budget stays `1`; no `APPROVED` |
| Root mismatch (real HTTP in the same session) | 403, CLI call count unchanged, audit reason `resource_edge_root_id does not match` |
| Storage probe | `localStorage = sessionStorage = 0`, `document.cookie = ""` |
| Logout | token, Arguments, Proof Bundle and result cleared; all table bodies empty |

## 5. Result classification

| Item | Class | Basis |
| --- | --- | --- |
| Canonical JSON bytes and bare SHA-256 match Python for the covered domain | VERIFIED | Node harness over 11 value shapes, all equal |
| Task `arguments_digest` computed by the UI equals the backend digest | VERIFIED | Comparison with `tool_binding.arguments_digest`, plus successful authorize |
| Real UI-originated authorization success (HTTP 200, CLI VALID, budget, tool, audit) | VERIFIED | Headless-browser run `OK` |
| 403 presentation for cryptographic rejection with backend error fields | VERIFIED | Browser assertions on HTTP status, code, `request_id`, CLI outcome |
| Root mismatch rejected before CLI | VERIFIED | CLI count unchanged, 403, audit reason |
| Logout scrubs token and execution inputs; no browser persistence | VERIFIED | Browser probes |
| Trusted Profile fields cannot be entered from the page | VERIFIED | Static wiring test on the execution form |
| Regression suites unaffected | VERIFIED | 35 targeted and 1646 full-suite tests `OK` |
| Floats outside the plain-decimal window | NOT_VERIFIED | Deliberately fail closed; no cross-language equality is claimed |
| Commit / remote SHA equality, clean worktree | REPORTED | Recorded in the delivery message; cannot be embedded in the commit itself |
| Independent review | NOT_VERIFIED | Pending reviewer |

## 6. Git delivery

Before committing: `git diff --check` exit 0; `git status --short` lists only
the four changed/new whitelist files after removing the untracked `cargo`
`target/` build directory. Files are staged explicitly (no `git add -A`), one
commit is created on `i1-3-paper-m1-3-a-web-ui-runtime-wiring` and pushed. The
Publish Root `84fbb34…` and the F1 / F1-R1 / M1.2-A / M1.2-B worktrees are not
touched.

## 7. Out of scope (unchanged)

Backend/API changes, online Agent Profile management, multi-user accounts,
production authorization management, client-side proof construction,
Parent → Child Credential Chain, Coordinator State Machine, Nova / folding /
recursive proofs. Browser-based acceptance of the wider UI remains in M1.3-B.

---

# PAPER-M1.3-A-R1 — Arguments Type Contract and Logout Scrub

**Status:** `PAPER_M1_3_A_R1 = READY_FOR_INDEPENDENT_REVIEW`

## R1.1 Parent SHA

`409a32bef7791d60f7317ce536a4cad0a2501d39` (verified with `git show --no-patch
--format=fuller`; message `PAPER-M1.3-A: wire the web dashboard to real runtime
authorization`).

## R1.2 Commit SHA

Reported in the delivery message after `git push` (the commit cannot embed its
own SHA).

## R1.3 Branch

`i1-3-paper-m1-3-a-r1-argument-profile-logout-scrub`

## R1.4 Worktree

`D:\Research\online-agent-budget-lab-paper-m1-3-a-r1-argument-profile-logout-scrub`

## R1.5 Changed files

Only the three whitelist files:

- `web/app/app.js`
- `tests/test_web_ui_runtime_wiring.py`
- `docs/research/PAPER_M1_3_A_WEB_UI_RUNTIME_WIRING_REPORT.md`

`index.html`, `style.css`, all backend files, Rust, Coordinator and Runtime
Profile configuration are unchanged.

## R1.6 Arguments 类型校验修复

Read from the Parent source (`src/online_budget/tool_binding.py`):

- `arguments_digest()` calls `snapshot_arguments()`, which enforces
  `_validate_json_value()`: `null` / string / bool / integer, arrays and
  string-keyed objects only; **every float is rejected**, integers must be
  signed 64-bit, and strings/keys must be strict UTF-8 encodable.
- `canonical_json_bytes()` uses `sort_keys=True`, compact separators and
  UTF-8, wrapped in `agent-tool-arguments-v1` /
  `python-canonical-json-v1`.

`app.js` now ships `validateArgumentsValue(value, path = "$")`, exported on
`__p251Canonical`:

| Input | Behaviour |
| --- | --- |
| string (well-formed) | accept |
| boolean / null | accept |
| safe integer (−(2^53−1) … 2^53−1) | accept |
| any float (`1.5`, `-1.5`) | reject |
| `NaN`, `Infinity`, `-Infinity` | reject |
| `9007199254740992` / `-9007199254740992` | reject |
| arrays / nested objects | recursive validation |
| nested float in object/array | reject |
| lone-surrogate string or key | reject |

Rejection happens before `POST /tasks` and before
`POST /tasks/{id}/authorize`; the same validator gates the digest preview, Task
creation and authorization. Invalid input never produces a digest, never
reaches the network and is never coerced into an integer or string.

Note: `1.0` parsed by `JSON.parse` is indistinguishable from `1`, so it is
accepted as the integer `1` and sent as `1`; this is the documented JSON data
model limitation from the task brief.

## R1.7 Logout 清理修复

`clearSensitiveExecutionState()` now also calls `clearTaskArgumentsInput()`,
which empties `#task-form textarea[name="arguments"]` and resets the digest
preview to `—`. Logout therefore clears:

- Task creation Arguments and digest preview;
- Execution Arguments;
- Proof Bundle;
- execution result rows and status text;
- the in-memory Task → Arguments map;
- execution-audit rows and every table body.

Server-side Agents, Tasks and Audit records are untouched; after re-login they
are loaded again, while all previously typed Arguments and Proof Bundle remain
empty.

## R1.8 新增测试及覆盖范围

`tests/test_web_ui_runtime_wiring.py`:

- `ArgumentContractValidationTests`: supported values (0, ±1, ±MAX_SAFE_INTEGER,
  strings/bools/null, nested), floats at any depth, special numbers and ±2^53,
  lone surrogates; all executed through Node against the shipped `app.js`.
- `StaticUiWiringTests.test_validation_gates_both_submission_paths`: the same
  validator is called by the digest preview, Task creation and authorization.
- `StaticUiWiringTests.test_logout_scrubs_sensitive_execution_state`: logout
  body clears Task Arguments, Execution Arguments, Proof Bundle and results.
- Browser E2E additions: invalid Task Arguments produce no Task and no
  CLI/budget activity; invalid Execution Arguments produce no request; a
  pre-logout Task Arguments value is scrubbed; re-login shows persisted records
  but no restored input.

## R1.9 定向测试结果

| Command | Result |
| --- | --- |
| `python -m unittest tests.test_web_ui_runtime_wiring -v` | `Ran 17 tests in 0.366s … OK (skipped=1)` (browser skipped) |
| `$env:P2_5_1_WEB_UI_E2E="1"; python -m unittest tests.test_web_ui_runtime_wiring -v` | `Ran 17 tests in 79.550s … OK` |

## R1.10 浏览器 E2E 结果

Real stack (fresh exported three-proof fixture, official CLI, Coordinator,
Gateway) driven in headless Chromium:

- Task form with `{"amount": 1.5}` → digest shows `仅支持安全整数`, Task count
  stays `0`, CLI calls `0`, budget `0`, no HTTP Task creation.
- Execution form with `{"amount": 1.5}` → error displayed, CLI calls `0`,
  budget `0`, result grid stays hidden, no authorize request.
- Valid bundle → HTTP 200, CLI `VALID`, budget `1`, tool `APPROVED`, audit
  `AUTHORIZE_TASK / EXECUTED`.
- Tampered `approval_tag` → 403 `EXECUTION_DENIED` with `request_id`, CLI
  `PROOF_INVALID`, no extra budget, no `APPROVED`.
- Root mismatch via real HTTP → 403, CLI count unchanged, audit reason
  `resource_edge_root_id does not match`.
- Logout: Task Arguments `""`, digest `—`, Execution Arguments `""`, Proof
  Bundle `""`, status `""`, result hidden, all `tbody` rows `0`,
  `localStorage + sessionStorage = 0`.
- Re-login: Agent/Task rows reloaded from the backend; Task Arguments, digest,
  Execution Arguments and Proof Bundle remain empty.

## R1.11 全量测试结果

| Command | Result |
| --- | --- |
| `python -m unittest tests.test_web_task_authorize tests.test_web_runtime_execution -v` | `Ran 35 tests in 4.580s … OK` |
| `.\run-tests.ps1` | `Ran 1651 tests in 96.549s … OK (skipped=76)` |

## R1.12 Git 门禁结果

`git diff --check` exit 0; `git status --short` lists only the three whitelist
files after removing the untracked `cargo` `target/` directory; staging is
explicit (no `git add -A`); one commit
`PAPER-M1.3-A-R1: align argument validation and logout cleanup`; worktree clean
after push; local HEAD equals the remote branch SHA (reported in the delivery
message).

## R1.13 Publish Root 检查结果

`D:\Research\_publish\online-agent-budget-lab` remains at
`84fbb342910015acfdc2d293c4f6b5e37a3995a2` with a clean `git status`.

## R1.14 历史 Worktree 检查结果

F1 `c6e2115`, F1-R1 `ad753ff9`, M1.2-A `a47f2ed`, M1.2-B `6ee438e`,
M1.3-A `409a32b`: all clean and unchanged (checked before and after delivery).

## R1.15 Classification

| Item | Class |
| --- | --- |
| Frontend validator rejects floats / NaN / Infinity / unsafe integers / lone surrogates | VERIFIED |
| Same validator gates preview, Task creation and authorization | VERIFIED |
| Invalid input issues no HTTP request (Task and authorize) | VERIFIED |
| Valid digests unchanged; cross-language equality still passes | VERIFIED |
| Logout clears Task Arguments, digest preview, Execution Arguments, Proof Bundle, results, map and audit rows | VERIFIED |
| Re-login keeps server records but restores no input | VERIFIED |
| Browser E2E executed on a real page | VERIFIED |
| Regression suites | VERIFIED |
| Commit/remote SHA equality | REPORTED (delivery message) |
| Independent review | NOT_VERIFIED |

## R1.16 Known limitations

- `JSON.parse("1.0")` and `JSON.parse("1")` are identical, so `1.0` is accepted
  as integer `1`; the backend receives `1`.
- The frontend enforces JavaScript safe integers (±(2^53−1)), a strict subset
  of the backend's signed 64-bit range; unsupported large integers are rejected
  rather than rounded.
- The browser E2E needs a local `playwright` package and a cached Playwright
  Chromium executable; both are test-environment dependencies only and are not
  vendored into the repository.

---

# PAPER-M1.3-A-R1.1 — Digest Preview Generation Guard

**Status:** `PAPER_M1_3_A_R1_1 = READY_FOR_INDEPENDENT_REVIEW`

## R1.1.1 Parent SHA

`71841178d9e55ceb599f74ad52eedc76702df64f` (message
`PAPER-M1.3-A-R1: align argument validation and logout cleanup`).

## R1.1.2 Commit SHA

Reported in the delivery message after `git push` (a commit cannot embed its own
SHA).

## R1.1.3 Branch and Worktree

- Branch: `i1-3-paper-m1-3-a-r1-1-digest-preview-generation-guard`
- Worktree: `D:\Research\online-agent-budget-lab-paper-m1-3-a-r1-1-digest-preview-generation-guard`

## R1.1.4 Changed files

Only the three whitelist files:

- `web/app/app.js`
- `tests/test_web_ui_runtime_wiring.py`
- `docs/research/PAPER_M1_3_A_WEB_UI_RUNTIME_WIRING_REPORT.md`

`index.html`, `style.css`, all backend files, Rust, Coordinator, Proof Gate and
Runtime Profile configuration are unchanged.

## R1.1.5 Generation Guard implementation

`app.js` adds a module-local counter `digestPreviewGeneration` (initialised to
`0`). `refreshDigestPreview()` now:

1. increments the counter and captures `generation = ++digestPreviewGeneration`;
2. reads and validates the current Arguments;
3. computes the digest asynchronously;
4. before writing the digest, returns without touching the DOM when
   `generation !== digestPreviewGeneration`;
5. applies the same guard inside the `catch` branch, so a stale failure can no
   longer overwrite a newer state either.

The empty-input branch (`—`) runs synchronously after the increment, so it also
invalidates every earlier in-flight computation.

## R1.1.6 Logout invalidation

`clearTaskArgumentsInput()` increments `digestPreviewGeneration` before it
clears the Task Arguments textarea and resets the preview to `—` (and removes
the `bad` class). Therefore any digest computation started before Logout (or
before a form reset) can no longer write into the page, even if it resolves
afterwards.

## R1.1.7 Race test results

All four scenarios run in real headless Chromium. The test installs a wrapper
around `crypto.subtle.digest` that queues digest computations, so completion
order is controlled explicitly and released out of order; no static string
assertions stand in for behaviour.

| Scenario | Result |
| --- | --- |
| C — normal inputs (two sequential edits) | VERIFIED: each digest equals the Python `arguments_digest()` value and the latest input wins |
| B — stale valid computation vs newer invalid input | VERIFIED: error message remains, no 64-hex digest, `bad` class true, input unchanged |
| D — three rapid inputs (valid A, valid B, invalid C), released B then A | VERIFIED: only the invalid C state remains; stale digests never appear |
| A — Logout during an in-flight computation | VERIFIED: Arguments `""`, preview `—`, no `bad` class after the old promise resolves |

The test also asserts that none of these race scenarios created a Task, called
the proof CLI or consumed Coordinator budget (`0 / 0 / 0`).

## R1.1.8 Targeted test results

| Command | Result |
| --- | --- |
| `python -m unittest tests.test_web_ui_runtime_wiring` | `Ran 18 tests in 0.631s … OK (skipped=2)` (browser skips) |
| `$env:P2_5_1_WEB_UI_E2E="1"; python -m unittest tests.test_web_ui_runtime_wiring -v` | `Ran 18 tests in 139.589s … OK` |

## R1.1.9 Real browser E2E results

`BROWSER_E2E = VERIFIED`. Both browser tests ran on a real page against the
real stack: the existing authorization flow (200 / CLI `VALID` / budget 1 /
`APPROVED`, tampered proof 403 with `PROOF_INVALID`, Root mismatch before the
CLI, logout scrub, re-login reload) and the new generation-guard race test
described above.

## R1.1.10 Full test results

| Command | Result |
| --- | --- |
| `python -m unittest tests.test_web_task_authorize tests.test_web_runtime_execution` | `Ran 35 tests in 5.105s … OK` |
| `.\run-tests.ps1` | `Ran 1652 tests in 128.088s … OK (skipped=77)` |

## R1.1.11 Git gates

`git diff --check` exit 0; staging is explicit (three whitelist files, no
`git add -A`); one commit
`PAPER-M1.3-A-R1.1: guard async digest preview state`; worktree clean after
push; local HEAD equals the remote branch SHA (delivery message).

## R1.1.12 Publish Root check

`84fbb342910015acfdc2d293c4f6b5e37a3995a2`, clean, unchanged.

## R1.1.13 Historical worktrees

F1 `c6e2115`, F1-R1 `ad753ff9`, M1.2-A `a47f2ed`, M1.2-B `6ee438e`, M1.3-A
`409a32b`, M1.3-A-R1 `7184117`: all clean and unchanged.

## R1.1.14 Classification

| Item | Class |
| --- | --- |
| Stale success result cannot overwrite a newer state or Logout reset | VERIFIED |
| Stale exception result cannot overwrite a newer state | VERIFIED |
| Normal digest preview still equals the Python digest | VERIFIED |
| Out-of-order completion of three rapid inputs keeps only the latest state | VERIFIED |
| No Task creation / CLI call / budget consumption from invalid or stale previews | VERIFIED |
| Browser E2E executed (not simulated) | VERIFIED |
| Regression suites | VERIFIED |
| Commit/remote SHA equality | REPORTED (delivery message) |
| Independent review | NOT_VERIFIED |

## R1.1.15 Known limitations

- Only the Task-creation Digest Preview is guarded. The authorize request does
  not use a digest preview; it recomputes and compares the digest synchronously
  within the submit handler, so no asynchronous preview state is involved.
- The guard is an in-memory counter scoped to one page load; a full reload
  discards all pending computations with the page.
- Race tests depend on the local `playwright` package and cached Playwright
  Chromium, as in M1.3-A.
