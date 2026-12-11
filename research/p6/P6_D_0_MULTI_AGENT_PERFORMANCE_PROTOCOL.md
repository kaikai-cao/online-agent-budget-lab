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
| D-07 | `WIRE_ERROR` round-trip diagnostic | 0 | 1 | Round-trip for a request the Rust wire parser rejects; diagnostic only |

D-07 exists because the CLI reports no internal timing: it gives an observable
process round-trip that performs no Groth16 verification. It is a **diagnostic
observation only** and is never subtracted from D-01 or D-02, for the reasons in
§4.1.

D-07 is only valid under all four of the following conditions:

1. the submitted payload is a JSON **object** that `ProofCliRunner`
   `_serialize_request` accepts, i.e. it passes the Python-side checks
   (valid UTF-8 JSON, a dict, under 8 MiB, no embedded `request_id`);
2. the rejection therefore happens in the Rust CLI's wire-protocol parsing and the
   returned outcome is `WIRE_ERROR`;
3. a process spawn actually occurred — evidenced by a parsed CLI response, not by
   an exception. `ProofCliInputError` raised *before* `Popen` means no spawn and
   invalidates the record;
4. the raw record stores the returned status and `spawn_observed`, not an
   inference from an exception type.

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
| `t_group` | before `ProofCliRunner.verify(...)` | after it returns | request serialisation, `Popen`, stdin write, CLI verify of 3 proofs, stdout read, response parse — **the group cost including CLI subprocess overhead** |
| `t_wire_error_roundtrip` | before `verify(...)` with a wire-invalid but JSON-valid object | after the `WIRE_ERROR` result returns | process start, stdin write, Rust parse rejection, process exit — diagnostic only |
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

Only two derived quantities are permitted, and both are descriptive:

```
T_multiagent_extra = median(D-06 t_composition) − median(D-01 t_group)
ratio              = median(D-06 t_composition) / median(D-01 t_group)
```

`T_multiagent_extra` is the **only** permitted difference between two measurements,
and it is descriptive only. It is not a proof-time estimate and not an overhead
decomposition: it contains the second child's three-proof verification, the second
Authority call, the binding work for both children, and the cross-group
comparisons, none of which are separable from it by arithmetic on totals.

Both quantities compare **D-06 against D-01**, so their uncertainty comes from the
`D06_D01` pairing defined in §6.2. They never use the `D01_D02` pairing.

#### No subtracted proof-time estimate

There is deliberately no `T_proof_group = t_group − t_wire_error_roundtrip`
quantity. Two reasons, both fatal to that construction:

1. subtracting an overhead **ceiling** from a total yields a **lower** bound on the
   remaining work, not an upper bound — the sign of the inference is backwards;
2. a `WIRE_ERROR` round-trip is not proven to bound the startup cost of a *valid*
   request's path, so even the premise is unestablished.

`t_group` is therefore reported as it is: the time to verify three proofs
**including** CLI subprocess overhead. Component cost is expressed by measuring the
components directly (D-03, D-04, D-05) and by the single permitted D-06/D-01
difference, never by subtracting one measurement from another to isolate proof or
startup time.

#### Component sum

```
T_measured_component_sum = t_manifest + t_authority(per child) × 2 + t_binding
```

The name says exactly what it is: the sum of the components this protocol measures.
It is **not** total system overhead. It excludes the cross-group comparisons, the
per-child binding checks beyond the two fingerprint computations, the Authority's
second call's effect on scheduling, and any work not listed here.

`t_authority_lookup` is measured **nested inside** `t_authority` — it is a
sub-component observation, not an additive one. It must never be added to
`t_authority` or to `T_measured_component_sum`; doing so would double-count.

### 4.2 Ratio

Reported as `t_composition(D-06) / t_group(D-01)`. It is a ratio of medians, not a
ratio of means, and its CI uses **pair resampling within the `D06_D01` scope** as
defined in §6.2. If that scope has no valid pairs, the ratio is reported with an
independent-sample bootstrap instead, and the summary must name which one was used.

---

## 5. Cold versus warm

A "cold" measurement requires control over the operating-system file cache. This
project has no reproducible cross-platform way to force that, so the protocol does
not claim to measure cold behaviour.

| Mode | Status | Definition |
| --- | --- | --- |
| `warm_process` | the only mode used for formal comparison | the Python harness process is reused across iterations and the CLI binary is expected to be resident in the page cache after the first call |
| `first_call` | descriptive only, never compared | iteration 1 of a series, recorded separately and excluded from every statistic |

### 5.1 Iteration budget and ordering (unambiguous)

`first_call` and warm-up are **different iterations**, not the same one. Every series
follows exactly this order:

| Iterations | `mode` | `warmup` | In statistics |
| --- | --- | --- | --- |
| 1 | `first_call` | `false` | no — single descriptive observation |
| 2 – 6 | `warm_process` | `true` | no — warm-up |
| 7 onward | `warm_process` | `false` | **yes** |

A series therefore needs at least `1 + 5 + 30 = 36` iterations to yield the
required 30 counted samples; the target of 100 counted samples needs 106.

The `iteration` field is 1-based and continuous across all three phases, so a reader
can reconstruct the order from the raw file alone.

Rules:

* Every CLI invocation is its own process in **both** modes. "Warm" never means a
  reused CLI process, because the frozen implementation cannot reuse one.
* Interpreter start is excluded from every metric. It is not "cold start".
* Warm-up records are still written with `warmup=true` and excluded from statistics.
* `first_call` records are written with `mode="first_call"`, `warmup=false`, and
  reported as a single observation per series: no percentile, no CI, no comparison.
* `first_call` is never counted toward the 30-sample minimum, and it is never
  counted as one of the 5 warm-up iterations either.
* A `cold_process` mode may be reinstated only when a later stage adds a
  reproducible cache-control procedure **and** records evidence that it ran. A field
  named `cold_process` without that evidence must not be produced, and a series of
  consecutive calls must not be labelled cold merely because it is the first block
  executed.

## 6. Repetitions, statistics and outliers

* Minimum **30** valid repetitions per (experiment, mode); target **100**.
* Interleaving: for each comparison scope, the two experiments alternate A/B/A/B
  rather than running one whole block then the other, so a slow period on the machine
  cannot systematically bias one side. This applies to `D01_D02` and `D06_D01`
  separately; see §6.1.
* Percentiles use the nearest-rank definition on sorted samples:
  `index = ceil(p/100 × n) − 1`. `p50` is the median. No interpolation.
* Dispersion: report mean, standard deviation, min, max, and the full sorted
  sample vector.
* CI method: 10 000 bootstrap resamples, percentile method, seed recorded per run
  (the same method as P5-A). Pairing is defined in §6.1 and §6.2.

### 6.1 Two comparisons, two pairing scopes

Interleaving is not by itself statistical pairing, and a pair belongs to exactly one
comparison. The protocol therefore defines two scopes, each with its own `pair_id`
namespace:

| Scope | Members of a pair | Used by |
| --- | --- | --- |
| `D01_D02` | one D-01 record and one D-02 record | the group-cost comparison (second proof group) |
| `D06_D01` | one D-06 record and one D-01 record | `ratio` and `T_multiagent_extra` (§4.1, §4.2) |

A `pair_id` is valid only if it contains exactly one record from each of the two
experiments named by its scope, and every record in it carries the same `pair_scope`.

### 6.2 How a pair is formed

1. Both members of a pair execute **back-to-back inside one predefined interleaved
   block**, with the block order fixed before the run starts (D-01 then D-02 for
   `D01_D02`; D-01 then D-06 for `D06_D01`).
2. Both members carry the same `pair_id` and the same `pair_scope`.
3. A record carries at most one `pair_id`. An iteration therefore belongs to at most
   one comparison.

Consequence: the D-01 baseline used by `D06_D01` is a **separate series** from the
D-01 baseline used by `D01_D02`. They are not shared, and neither may stand in for
the other. This is what makes the recorded pairing reconstructible from the raw
files.

### 6.3 Fallback when pairing cannot be guaranteed

If back-to-back execution cannot be guaranteed for **any** pair in a scope — for
example because a block was interrupted, or an iteration was retried out of order —
then for that entire scope:

* every affected record keeps `pair_id = null`;
* pairing is abandoned for the whole scope, not partially applied;
* the CI is computed with an independent-sample bootstrap;
* `benchmark_summary.json` records `pairing_used: "paired" | "independent"` per
  scope, and every reported ratio names the choice.

Partial pairing across a scope is forbidden: a CI that mixes paired and unpaired
resampling is not a defined statistic.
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
  "mode": "warm_process | first_call",
  "pair_id": "<uuid | null>",
  "pair_scope": "D01_D02 | D06_D01 | null",
  "iteration": "<int>",
  "warmup": "<bool>",
  "status": "ok",
  "outcome": "VALID",
  "duration_ns": "<int>",
  "components_ns": {"<component>": "<int>"},
  "cli_invocations": "<int>",
  "proofs_verified": "<int>",
  "spawn_observed": "<bool>",
  "harness_sha": "<40 hex>",
  "fixture_id": "p6c22-dual-bundle-v1",
  "fixture_sha256": "<64 hex>",
  "started_at": "2026-...Z",
  "host": {"cpu": "...", "ram_gb": "<int>", "os": "...", "python": "3.12.x", "rust": "1.x", "sqlite": "3.x", "build": "release"}
}
```

`pair_id` is `null` exactly when `pair_scope` is `null`. A non-null `pair_id` is
unique to one scope, so a reader can group records by `(pair_scope, pair_id)` and
recover the real pairing without consulting the harness.

`environment/benchmark_environment.json` records the same host block once per run
plus power mode, background-load note and the exact CLI binary hash.

Summaries are **derived** from raw files by a script; no summary number may be
typed by hand. The script must be committed and its seed recorded.

---

## 9. What these numbers will not be allowed to claim

| Not claimable | Why |
| --- | --- |
| Per-proof Groth16 verification time | the CLI emits no internal timing, so only the three-proof group total exists; the `WIRE_ERROR` round-trip is a separate diagnostic, not a startup measurement |
| Exact subprocess startup cost | `t_wire_error_roundtrip` is a diagnostic round-trip, not a startup measurement |
| Runtime end-to-end latency | `RuntimeProofGate` is not wired to the composition verifier |
| Dispatch-path cost | `require_dispatch_eligible()` refuses unconditionally; there is no successful dispatch path |
| Complete non-proof system overhead | `T_measured_component_sum` covers only the listed components; cross-group checks are not separately measured |
| A proof-only Groth16 figure obtained by subtraction | no subtraction is defined, and the sign of any such bound is wrong |
| Cold-start cost | cold mode is not measured in this stage |
| That D-06 − D-01 isolates multi-agent overhead from the second proof group | the difference mixes extra verification, an extra Authority call and binding |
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
| Subtraction is forbidden to isolate proof or startup time; the single descriptive D-06/D-01 difference is explicitly permitted | done (§4.1) |
| D-07 spawn validity conditions stated | done (§3) |
| Cold mode either controlled or dropped | dropped, with the reinstatement condition (§5) |
| Iteration order for `first_call`, warm-up and counted samples is stated with counts | done (§5.1) |
| Statistical pairing defined before use | done (§6.1–§6.3) |
| Derived metrics and pairing target refer to the same comparison | done — both use `D06_D01` (§4.1, §4.2, §6.2) |
| Pairing fallback is all-or-nothing per scope and is recorded in the summary | done (§6.3) |
| Pairing reconstructible from raw records alone | done — `pair_scope` + `pair_id` (§8) |
| Nested measurement marked non-additive | done (§4.1) |
| Cold and warm defined without conflating interpreter, process and page cache | done (§5) |
| Repeat count, percentile rule, CI method fixed | done (§6) |
| Outlier and failure policy fixed | done (§6, §7) |
| Data schema and derivation rule fixed | done (§8) |
| Non-claimable conclusions enumerated | done (§9) |
| No production code, circuit, VK, Authority or approved artefact touched | done |
| No performance result produced in this stage | done |

---

## 12. Revision notes

### 12.1 P6-D-0-R3 — pairing target consistency

| Defect | Correction |
| --- | --- |
| `ratio` and `T_multiagent_extra` compare D-06 against D-01, but §6 defined `pair_id` for D-01/D-02, so a nominally paired CI would have resampled the wrong linkage | pairing is split into two explicit scopes, `D01_D02` and `D06_D01`; the derived metrics use `D06_D01` (§4.1, §4.2, §6.1) |
| nothing prevented one `pair_id` from being reused across comparisons | a `pair_id` belongs to exactly one scope, contains exactly one record per named experiment, and a record carries at most one `pair_id`; the two D-01 baselines are separate series (§6.2) |
| the fallback rule did not say whether pairing could be partially applied | fallback is all-or-nothing per scope, recorded as `pairing_used` in the summary; mixed resampling is forbidden (§6.3) |
| raw records could not show which comparison a pair belonged to | schema gains `pair_scope`, with `pair_id` null exactly when `pair_scope` is null (§8) |

### 12.2 P6-D-0-R2 — internal consistency

| Defect | Correction |
| --- | --- |
| §9 still described a "startup ceiling" that R1 had retired | reworded to the group total plus an independent `WIRE_ERROR` round-trip diagnostic (§9) |
| §4.1 permitted a difference while §11 forbade "subtracting one measurement from another" | §4.1 names `T_multiagent_extra` as the single permitted descriptive difference and denies it is a proof-time estimate or decomposition; §11 now forbids subtraction only for isolating proof or startup time (§4.1, §11) |
| §4.1 called the difference "D-01/D-02" | corrected to D-06/D-01 (§4.1) |
| whether `first_call` counted as one of the 5 warm-up iterations was undefined | §5.1 fixes the order and the counts: 1 `first_call`, then iterations 2–6 warm-up, then counted samples from 7, requiring 36 iterations for 30 measured samples |

### 12.3 P6-D-0-R1 — measurement semantics

Independent review of `03bdeab` found four measurement-semantics defects. All four
are corrected above; the experiment matrix keeps D-01 … D-07 unchanged.

| Defect | Correction |
| --- | --- |
| `T_proof_group` claimed an upper bound while the arithmetic yields a lower bound | metric deleted; `t_group` reported as the group cost including subprocess overhead (§4.1) |
| D-07 could measure a Python-side rejection instead of a Rust wire rejection | four validity conditions added, including proof of spawn (§3) |
| cold/warm had no executable cache-control definition | `cold_process` removed from formal comparison; `first_call` recorded separately (§5) |
| pairing assumed from interleaving, component sum misnamed, nested measurement addable | `pair_id` and pair-bootstrap defined, `T_measured_component_sum` named and scoped, `t_authority_lookup` marked non-additive (§4.1, §6) |

## 13. Changed files

```
research/p6/P6_D_0_MULTI_AGENT_PERFORMANCE_PROTOCOL.md
```

Nothing else. No experiment was executed; no timing value appears in this
document.
