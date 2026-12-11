# P6-D-0 — Multi-Agent Performance Measurement Protocol (FROZEN)

Stage: **P6-D-0**
Status: **READY_FOR_INDEPENDENT_REVIEW**
Baseline: `798067cd45e734464358a08a7dd1acf6c89aeb99` (P6-C-2-3-R2)

This document freezes *what* P6-D measures, *where* each measurement starts and
stops, and *what the resulting numbers will not be allowed to claim*. It contains
no performance results: no experiment was run and no timing was recorded while
producing it.

---

## 1. Question and scope

The question P6-D answers:

> How much extra verification cost does a two-child-agent collaboration add on top
> of a single-agent authorisation, and how much of that extra cost is cryptographic
> proof verification versus system composition?

P6-D does **not** compare proving systems. Halo2 belongs to P6-E. P6-D measures
only the existing Groth16-based path already frozen in P6-A … P6-C.

### 1.1 In scope

* Verification cost of a single three-proof group versus two groups.
* Cost of the composition layers that do no cryptography: manifest signature
  verification, Root Task Authority lookup, ExecutionBinding fingerprinting.
* Subprocess startup cost of the Rust CLI, measured separately and reported
  separately.
* Cold-process and warm-procedure behaviour, reported separately.

### 1.2 Out of scope

* Proof generation, key generation, trusted setup.
* Multi-process or multi-machine concurrency (already covered by P5-B-E4).
* Runtime end-to-end latency: `RuntimeProofGate` is not wired to the composition
  verifier, so there is no end-to-end path to measure.
* Any change to production code, circuits, VK/PK, the Authority, or approved
  P6-A … P6-C artefacts.

---

## 2. Frozen experimental object (verified from source, not inferred)

The call path below was read out of the tree at the baseline commit. Line numbers
refer to that commit.

### 2.1 One child group = exactly one CLI subprocess

`CollaborationCompositionVerifier._verify_child`
(`src/online_budget/collaboration_composition.py:738`) performs, per child:

| Step | Code | Nature |
| --- | --- | --- |
| 1 | `canonical_child_request_bytes(child.request)` | in-process JSON canonicalisation |
| 2 | `json.loads(snapshot)` | in-process parse |
| 3 | `self._runners[label].verify(snapshot, child.request_id)` (`:755`) | **one subprocess** |
| 4 | public-input extraction from the snapshot | in-process |
| 5 | operation id + `SHA-256` fingerprint over the same bytes | in-process |

Step 3 is `ProofCliRunner.verify` (`web/proof_cli.py:374`), which serialises the
request (`:314`) and calls `subprocess.Popen` (`:283`) — **one process per call**,
with a 30 s total timeout (`CLI_TOTAL_TIMEOUT_SECS`) and a 2 s reader-join grace
(`READER_JOIN_GRACE_SECS`).

That single request carries **all three proofs** of the group (O2/AC-1, R_auth,
B318) plus their public inputs. Therefore:

* a single-agent three-proof verification = **1** CLI invocation;
* a two-child six-proof verification = **2** CLI invocations.

There is no batching and no process reuse: `ProofCliRunner` spawns a fresh
process for every `verify()` call. This is a property of the frozen
implementation, and P6-D must measure it as it is rather than optimise it.

### 2.2 The composition layers

`CollaborationCompositionVerifier.verify`
(`src/online_budget/collaboration_composition.py:790`), in order:

| Order | Work | Cryptography | Process |
| --- | --- | --- | --- |
| 1 | `parse_manifest` (`:311`) + `manifest_signed_bytes` (`:391`) + Ed25519 verify against a pinned signer + validity window | Ed25519 verify | none |
| 2 | child A group (`_verify_child`) | 3 Groth16 verifies | 1 spawn |
| 3 | child B group (`_verify_child`) | 3 Groth16 verifies | 1 spawn |
| 4 | ExecutionBinding: recompute operation id and `SHA-256` fingerprint per child (`:469`) and compare positionally | SHA-256 | none |
| 5 | cross-group equalities and per-child bindings | none | none |
| 6 | `RootTaskMappingAuthority.verify_proof_pi2` (`root_task_mapping_authority.py:646`) **once per child** → each call does `lookup` (`:594`): SQLite read, persisted-head check, Ed25519 verify of the mapping record, Fr recomputation | Ed25519 verify ×2 + SQLite | none |
| 7 | `require_dispatch_eligible` (`:579`) — currently refuses unconditionally | none | none |

Two facts matter for the protocol:

* the Authority is consulted **twice** per composition, once per child, not once;
* step 7 always raises, so a "full composition to dispatch" measurement does not
  exist as a successful path. P6-D measures step 1–6 and stops there.

### 2.3 Pre-generated proofs

All verification experiments use the frozen two-bundle fixture already used by
P6-C (one bundle per child, three real Groth16 proofs each, generated once). Proof
generation is never part of a verification measurement.

---

## 3. Frozen experiment matrix

| ID | Experiment | Proofs | Process spawns | Purpose |
| --- | --- | --- | --- | --- |
| D-01 | Single-agent three-proof group | 3 | 1 | Baseline group cost |
| D-02 | Two-child six-proof groups | 6 | 2 | Group cost at double scale |
| D-03 | Manifest verification only | 0 | 0 | Signature + envelope cost |
| D-04 | Root Task Authority lookup | 0 | 0 | Persistence + mapping-signature cost |
| D-05 | ExecutionBinding only | 0 | 0 | Canonicalisation + fingerprint cost |
| D-06 | Full composition (steps 1–6) | 6 | 2 | System total |
| D-07 | CLI process startup ceiling | 0 | 1 | Startup cost, upper bound |

D-07 exists because the CLI reports no internal timing. It submits a request that
fails envelope parsing (`WIRE_ERROR`), so the process pays startup, stdin write and
JSON parse but performs no Groth16 verification. This is a **ceiling** for
process overhead, not an exact startup figure — see §9.

D-03, D-04 and D-05 are measured as isolated in-process microbenchmarks so that
their cost is never folded into "Groth16 time". D-06 is the only experiment whose
number may be described as the system total.

D-04 is measured twice over: `verify_proof_pi2` (the composed operation) and
`lookup` alone, so a reader can see whether the SQLite read or the signature check
dominates.

---

## 4. Metric definitions (exact boundaries)

Every timer starts immediately before the first statement of the measured block
and stops immediately after its last statement, on the same thread, using
`time.perf_counter_ns()`. Durations are recorded in nanoseconds as integers and
converted for reporting only.

| Metric | Start | Stop | Includes |
| --- | --- | --- | --- |
| `t_group` | before `ProofCliRunner.verify(...)` | after it returns | request serialisation, `Popen`, stdin write, CLI verify of 3 proofs, stdout read, response parse |
| `t_spawn_ceiling` | before `verify(...)` with a malformed envelope | after the `WIRE_ERROR` result returns | process start, stdin write, envelope parse, process exit |
| `t_manifest` | before `parse_manifest` | after signature + window checks | envelope parse, canonical byte build, Ed25519 verify |
| `t_authority` | before `verify_proof_pi2` | after it returns or raises | SQLite read, head check, Ed25519 verify, Fr recompute |
| `t_authority_lookup` | before `lookup` | after it returns | SQLite read, head check, Ed25519 verify, Fr recompute |
| `t_binding` | before the two `child_request_fingerprint` calls | after both return | 2 × canonical JSON + SHA-256 |
| `t_composition` | before `verify(...)` | after it returns | steps 1–6 above |
| `t_build_verify_call` | (not measured) | — | none |

`t_composition` is the only metric comparable to "end-to-end verification". It
excludes fixture loading, manifest construction, signature *creation*, database
setup and process teardown outside the call.

Explicitly excluded from every metric: proof generation, fixture file I/O,
authority database creation, Python interpreter startup, and test-framework
overhead.

### 4.1 Derived quantities

```
T_proof_group      = t_group − t_spawn_ceiling        (upper bound on in-CLI verification)
T_multiagent_extra = t_composition(D-06) − t_group(D-01)
T_system_overhead  = t_manifest + t_authority(×2) + t_binding
```

`T_proof_group` is an **upper bound**: subtracting a startup ceiling can only
under-subtract. It must always be reported with that qualifier.

### 4.2 Ratio

Reported as `t_composition(D-06) / t_group(D-01)` with a bootstrap CI. It is a
ratio of medians, not a ratio of means, and the CI comes from resampling paired
samples.

---

## 5. Cold versus warm

| Mode | Definition | What is "cold" |
| --- | --- | --- |
| `cold_process` | each measured CLI call runs in a freshly started process, and the operating-system page cache for the CLI binary is not warmed by a previous iteration | the CLI process only |
| `warm_process` | the Python harness process is reused across iterations and the CLI binary is resident in page cache | nothing is cold |

Rules:

* Every CLI invocation is its own process in **both** modes. "Warm" never means a
  reused CLI process, because the frozen implementation cannot reuse one.
* "Cold" never means a cold Python interpreter; interpreter start is excluded from
  all metrics. If interpreter start is to be reported it must be a separate,
  clearly named metric.
* The first 5 iterations of every warm series are discarded as warm-up and are
  still written to the raw file, marked `warmup=true`, but excluded from
  statistics. Cold series have no warm-up discard.
* The mode is a mandatory field on every raw record. Mixed-mode aggregation is
  forbidden.

---

## 6. Repetitions, statistics and outliers

* Minimum **30** valid repetitions per (experiment, mode); target **100**.
* Interleaving: when two experiments are compared (D-01 vs D-02), iterations
  alternate A/B/A/B rather than running one block then the other, so a slow period
  on the machine cannot systematically bias one side.
* Percentiles use the nearest-rank definition on sorted samples:
  `index = ceil(p/100 × n) − 1`. `p50` is the median. No interpolation.
* Dispersion: report mean, standard deviation, min, max, and the full sorted
  sample vector.
* Confidence intervals: 10 000 bootstrap resamples over the sample vector,
  percentile method, seed recorded per run. This is the same method used in P5-A.
* **Outliers are never removed.** Every sample is written. A separate
  `outlier_flag` may be computed with Tukey's 1.5 × IQR rule, and summaries must be
  published both with and without flagged samples. Deleting a slow sample is a
  protocol violation.
* Failures are recorded, not filtered. See §7.

---

## 7. Failure and exception handling

Every attempted repetition produces exactly one raw record with one of:

| `status` | Meaning |
| --- | --- |
| `ok` | measurement completed and the expected outcome was observed |
| `unexpected_outcome` | call returned, but not the outcome the experiment expects |
| `timeout` | the CLI exceeded its 30 s budget (`CLI_TIMEOUT`) |
| `process_error` | the CLI exited non-zero or produced unparseable output |
| `harness_error` | the harness itself misconfigured something (for example a config/state pair mismatch) |

Rules:

* `harness_error` invalidates the series; it must be fixed and the series re-run,
  and the failed run is reported as a run, not silently dropped.
* `timeout` and `process_error` are findings, not noise. If they occur, the success
  rate is reported next to every latency number.
* Timing fields are still written for failed attempts where the timer ran.

---

## 8. Data artefacts

Target layout, created in P6-D-1, not in this stage:

```
research/p6/benchmarks/
├── raw/
│   ├── single_agent.jsonl
│   ├── dual_agent.jsonl
│   └── component_overhead.jsonl
├── summaries/
│   └── benchmark_summary.json
└── environment/
    └── benchmark_environment.json
```

Raw record schema (one JSON object per line, append-only):

```json
{
  "run_id": "uuid",
  "experiment": "D-01",
  "mode": "warm_process",
  "iteration": "<int>",
  "warmup": "<bool>",
  "status": "ok",
  "outcome": "VALID",
  "duration_ns": "<int>",
  "components_ns": {"<component>": "<int>"},
  "cli_invocations": "<int>",
  "proofs_verified": "<int>",
  "harness_sha": "<40 hex>",
  "fixture_id": "p6c22-dual-bundle-v1",
  "fixture_sha256": "<64 hex>",
  "started_at": "2026-...Z",
  "host": {"cpu": "...", "ram_gb": "<int>", "os": "...", "python": "3.12.x", "rust": "1.x", "sqlite": "3.x", "build": "release"}
}
```

`environment/benchmark_environment.json` records the same host block once per run
plus power mode, background-load note and the exact CLI binary hash.

Summaries are **derived** from raw files by a script; no summary number may be
typed by hand. The script must be committed and its seed recorded.

---

## 9. What these numbers will not be allowed to claim

| Not claimable | Why |
| --- | --- |
| Per-proof Groth16 verification time | the CLI emits no internal timing, so only the group total and a startup ceiling exist |
| Exact subprocess startup cost | `t_spawn_ceiling` is an upper bound, obtained from a failing request |
| Runtime end-to-end latency | `RuntimeProofGate` is not wired to the composition verifier |
| Dispatch-path cost | `require_dispatch_eligible()` refuses unconditionally; there is no successful dispatch path |
| Concurrency or throughput | single-process, serial measurement only; see P5-B-E4 for concurrency |
| Cross-machine generality | measurements come from one host; hardware is recorded, not generalised |
| Proving-system comparison | out of scope; P6-E |
| That overhead is "constant" in the number of agents | only one and two children are measured |

Any statement of the form "multi-agent costs X % more" must name the experiment
IDs, the mode, the sample size and the CI it comes from.

---

## 10. Reproducibility obligations for P6-D-1 onward

1. The harness must accept the frozen fixture and refuse to run if the fixture
   hash differs from `fixture_sha256`.
2. Config and anchor-state directories stay paired, as established in P6-C-2-3-R1;
   mixing them makes the CLI exit non-zero and must be reported as
   `harness_error`.
3. Every run writes `run_id`, seed and binary hash before the first measurement.
4. Re-running the same command must reproduce the same experiment plan; timings
   will differ, the plan must not.
5. The summary script must be deterministic given the raw files.

---

## 11. Acceptance checklist for P6-D-0

| Item | Status |
| --- | --- |
| Call path verified from source, not inferred from class names | done (§2) |
| Prompt states how many CLI invocations per group and why | done (§2.1) |
| Each experiment has a stated measurement boundary | done (§4) |
| Component overheads isolated from Groth16 time | done (§3, §4.1) |
| Cold and warm defined without conflating interpreter, process and page cache | done (§5) |
| Repeat count, percentile rule, CI method fixed | done (§6) |
| Outlier and failure policy fixed | done (§6, §7) |
| Data schema and derivation rule fixed | done (§8) |
| Non-claimable conclusions enumerated | done (§9) |
| No production code, circuit, VK, Authority or approved artefact touched | done |
| No performance result produced in this stage | done |

---

## 12. Changed files

```
research/p6/P6_D_0_MULTI_AGENT_PERFORMANCE_PROTOCOL.md
```

Nothing else. No experiment was executed; no timing value appears in this
document.
