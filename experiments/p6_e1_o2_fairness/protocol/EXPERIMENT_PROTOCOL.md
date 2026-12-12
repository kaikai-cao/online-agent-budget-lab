# P6-E-1 — Frozen measurement protocol

Experiment id: `p6-e-1-o2-fairness-reproduction`
Relation id: `p2-3-2-2-b-ac1-identity-direct-v1` (frozen O2 "identity direct")
Crate: `experiments/p6_e1_o2_fairness/`

This file is the protocol. It was written before the first measurement and is
kept current with a dated **deviations and corrections** log (§9) instead of
silent edits. Everything below is a commitment about *how* the numbers are
produced, not a claim about what the numbers are.

---

## 0. Scope and execution model

Two backends are measured on the same frozen relation, the same V0–V7 corpus and
the same public inputs:

| Label in data | Backend | Source |
| --- | --- | --- |
| `groth16` | Groth16 over BLS12-381 (arkworks 0.5) | `experiments/agent_iam_zkp_ac1_perf/src/opt_identity_direct.rs` |
| `halo2` | Halo2-derived, Midnight Proofs @ `4575056ad96a2e70321f0bd8577dea2cd8d8b2e3` | `experiments/halo2_o2_relation/src/lib.rs` |

The `halo2` label always means **Halo2-derived (Midnight Proofs, PSE Halo2 v0.3
lineage)**. It never means upstream Halo2, and no upstream-Halo2 number is
produced or implied anywhere in this crate.

Both backends consume the *same* public-input values: `halo2_o2_relation::expected_public`
is a re-export of `agent_iam_zkp_ac1_perf::opt_identity_direct::public_inputs_from_witness`,
and the V0–V7 witnesses are rebuilt from a copy of the frozen helper in
`src/lib.rs::vector_witness`.

### Cohorts

The data on disk is split into two **cohorts**, which are never merged:

| Cohort | Binary | Status | Files |
| --- | --- | --- | --- |
| `interleaved` | `src/bin/interleaved_probe.rs` | **formal** — carries all statistics | `*_interleaved.jsonl` |
| `separate_process` | `src/bin/groth16_probe.rs`, `src/bin/halo2_probe.rs` | **superseded** — supplementary consistency check only | `samples_<backend>.jsonl`, `setup_<backend>.jsonl`, `artifacts_<backend>.jsonl`, `warmup_<backend>.jsonl` |

In the formal cohort **one process** builds both backends' artifacts and then
alternates the two backends *inside every formal iteration* (see §3). Each sample
row carries `cohort` and, in the interleaved cohort, `position_in_iteration`
(1 = measured first in that iteration, 2 = measured second).

## 1. Preparation phase (outside every timer)

Per backend, exactly once per process, before any timed iteration:

* `groth16`: `opt_identity_direct::setup(rng)` → `ProvingKey`, `VerifyingKey`.
  This single arkworks call produces the circuit-specific SRS *and* both keys;
  there is no separable SRS phase, so `srs_setup_ns` is recorded as
  `NOT_MEASURED` with that reason.
* `halo2`: `ParamsKZG::<Bls12>::unsafe_setup(K = 14, rng)` → `params`;
  `keygen_vk_with_k(&params, shape, 14)` → `vk`; `keygen_pk(vk, shape)` → `pk`.
  `params` is kept alive until the process exits and is reused by every
  verification, exactly as a deployed verifier would hold its SRS.

Preparation durations are recorded as **one-shot** rows (`setup_ns`,
`srs_setup_ns`) in `results/raw/setup_<cohort>.jsonl`. They carry
`sample_count_note: "measured once per protocol; not a 30-sample metric"` and are
never aggregated with the sampled metrics.

Artifact sizes are recorded in `results/raw/artifacts_<cohort>.jsonl` (proving
key, verifying key, SRS, proof, and the structural shape). Sizes are bytes for
the stated serialization format; they are recorded once and are not timed.

## 2. Metric boundaries

Every row carries a `boundary` field containing the literal text below, so a raw
row is self-describing.

### `verify_from_bytes_ns` — primary comparable metric

Definition, identical on both sides: **serialized proof bytes are in memory →
verification returns a boolean.**

| | Groth16 | Halo2-derived |
| --- | --- | --- |
| Inside the timer | `Proof::<Bls12_381>::deserialize_with_mode(Compress::Yes, Validate::No)` then `verify_raw(vk, public_vec, proof)` | `CircuitTranscript::<Blake2b256>::init_from_bytes(proof)` then `prepare::<Fq, KZG>(vk, &[], instances, transcript)` then `Guard::verify(&params.verifier_params())` |
| Outside the timer | setup, proof serialization, public-input derivation | SRS setup, `keygen_vk`/`keygen_pk`, `create_proof`, `transcript.finalize()`, instance conversion |
| Prebuilt key | `vk` built once in preparation, out of the timer | `vk` built once in preparation, out of the timer |
| Deserialization | inside the timer | inside the timer (transcript init) |

Known asymmetry, recorded rather than hidden: `verify_raw` internally calls
`prepare_verifying_key(vk)` on every invocation, so Groth16 pays a
verifying-key preprocessing step inside the timer that the Halo2-derived path
amortises in keygen. The Halo2-derived path instead pays transcript
initialisation inside the timer. These are the cheapest correct definitions each
API allows; neither side is given a shortcut the other does not get.

The timer result is recorded whether verification returns `true` or `false`:
the metric is "returns a boolean", so a rejection is a completed measurement with
`success: false`.

### `verify_core_ns` — secondary, never merged with the primary

* `groth16`: `verify_raw(vk, public_vec, proof)` only, with the `Proof` already
  deserialized into a local variable outside the timer.
* `halo2`: **`same_as_primary`**. The Halo2-derived API cannot verify without
  first initialising the transcript from proof bytes, so no independent core
  number exists. A duplicate measurement of primary is recorded with
  `boundary` marking it `same_as_primary`; it must not be read as an independent
  metric.

### `prove_total_ns` — secondary

* `groth16`: `Groth16::<Bls12_381>::prove(pk, circuit, rng)`, which fuses
  constraint generation and proving.
* `halo2`: `create_proof::<Fq, KZGCommitmentScheme<Bls12>, _, _>(...)`,
  excluding `transcript.init()` (created before the timer) and
  `transcript.finalize()` (called after the timer).

### `synthesis_ns` — secondary

* `groth16`: `NOT_MEASURED`. arkworks exposes no separable synthesis phase or
  counter; a standalone `generate_constraints()` call would not be the synthesis
  that `prove()` actually performs, so no substitute number is fabricated.
* `halo2`: `O2Circuit::synthesis_ns()`, the circuit's own `AtomicU64` counter,
  read immediately after `create_proof` returns.

### One-shot metrics

`setup_ns` (both backends, §1) and `srs_setup_ns` (Halo2 only). Reported as
`n = 1` with an explicit insufficient-sample note; not used for any inference.

## 3. Sampling and alternation

* **3 untimed warm-up iterations** per backend. They perform a complete
  prove → serialize → verify cycle but no duration is recorded
  (`value_ns: null` in `results/raw/warmup_<cohort>.jsonl`). Their verification
  result is recorded so a broken corpus cannot hide in the warm-up.
* **30 formal iterations** per backend per sampled metric.
* Every formal row carries: `run_id`, `backend`, `metric`, `iteration`, `cohort`,
  `position_in_iteration`, `order`, `timestamp_utc` (ISO-8601, millisecond
  precision, real wall clock), `value_ns`, `success`, `error`.
* One `timestamp_utc` is taken per row (after the measurement returns), so the
  realised order is inspectable from the raw data.

### Alternation (formal cohort)

Both backends are measured **inside the same formal iteration, in one process**:

```
iteration odd  -> position 1: groth16   position 2: halo2      (order = "G_first")
iteration even -> position 1: halo2     position 2: groth16    (order = "H_first")
```

`position_in_iteration` is the authoritative field: it records where in the
iteration the measurement actually happened. `order` is the derived label of the
iteration's ordering. Warm-up iterations follow the same alternation.

## 4. Failure handling

* Failures are data. A failed attempt produces a row with `success: false` and a
  non-null `error` string. Rows are never deleted, retried or overwritten.
* `n_attempts` counts formal rows; `n_success` counts `success: true`.
* If a metric ends with fewer than 30 successful attempts, the shortfall is
  reported as-is (`sample_count_sufficient: false`) and is never padded.
* If `prove` fails in an iteration, the dependent verify metrics are recorded as
  `value_ns: null`, `success: false` with the reason `not attempted`, so that
  `n_attempts` still accounts for the iteration.
* A metric that a backend cannot expose is recorded as a `not_measured` row with
  `status: "NOT_MEASURED"` and a `reason`. It is excluded from all statistics and
  never counted as a failure.

## 5. Corpus check (run before the probes)

`corpus_check` verifies the same 8 vectors V0–V7 on both backends, writing one
JSON line per case to `results/raw/corpus_check.jsonl`:

1. honest proof is accepted (expected `true`);
2. for each of the 5 public inputs, `+1` in the scalar field is applied to that
   input only and the honest proof must be rejected (expected `false`) — 5 cases;
3. the honest proof verified under a wrong verifying key must be rejected
   (expected `false`). The wrong key comes from a second independent setup
   (Groth16) / a second independent `unsafe_setup` SRS (Halo2-derived).

Plus one shape row per backend: Groth16 constraint/instance/witness counts and
Halo2-derived rows / advice columns / fixed columns / selectors / K.

The corpus check is not timed and is cohort-free (it is a precondition, not a
timing measurement).

## 6. Statistics (`tools/summarize.py`, Python stdlib only, deterministic)

Formal statistics are computed **only** from the `interleaved` cohort. The
`separate_process` cohort is summarised with the same code paths and reported
separately as a supplementary consistency check; the two cohorts are never
pooled, averaged or concatenated.

Per `(backend, metric)`, over the formal rows of the formal cohort:

* `n_attempts`, `n_success`;
* `mean`, sample standard deviation with `n-1`, `min`, `max` — over successful
  values only;
* `p50`, `p95` by **nearest rank**: sorted index `= ceil(p/100 * n) - 1`. With
  `n = 30` this makes `p50` the **15th smallest** sample (index 14), not the
  average of the 15th and 16th; the summariser states this convention in its
  output;
* 95% CI of the mean by **normal approximation**
  `mean ± 1.96 · sd / sqrt(n)` (explicitly labelled as a normal approximation, not
  a bootstrap or t-interval);
* outliers by **Tukey 1.5·IQR** on the same values; quartiles use linear
  interpolation between order statistics at position `(n-1)·q`;
* `p50`/`p95` recomputed with Tukey outliers removed — **sensitivity only**, the
  main statistics stay on the full successful set.

Paired analysis for `verify_from_bytes_ns` only: rows are paired by `iteration`
index, giving per-pair ratio `G/H` and difference `H-G`; the reported statistics
are the mean and median of the ratio plus a 95% bootstrap CI of the mean ratio
with **10 000 resamples and fixed seed 0**.

`tools/summarize.py` also owns `--write-sums` (SHA-256 of every file under
`results/`, excluding `results/manifests/SHA256SUMS.txt` itself) and `--render`
(generates the report from `summary.json` so the prose cannot drift from the
data).

## 7. Build and execution profile

* `cargo build --release --offline` only. If a dependency is missing from the
  local cargo cache the build must stop and the run is reported BLOCKED; no
  network fetch is used silently.
* The same profile (`release`, default `rustflags`) is used for both backends.
* Distinct deterministic RNG seeds per backend per phase, frozen in `src/lib.rs`.

## 8. What this protocol does not do

* It does not compare against upstream Halo2, PLONK, or any third system.
* It does not use a trusted SRS ceremony; `unsafe_setup` is a local
  research-test generator and every Halo2-derived number inherits that caveat.
* It does not measure across machines, sessions or CPU frequency states.
* It does not claim any backend is faster or better. It reports the numbers, the
  interval and the boundary caveats required to read them.

## 9. Deviations and corrections

| # | Deviation | Correction |
| --- | --- | --- |
| 1 | The first execution ran the two backends in **separate processes** (`groth16_probe`, `halo2_probe`), so the required alternation was only a recorded label, not realised execution. | `src/bin/interleaved_probe.rs` was added: one process, both backends prepared once, then alternated inside every formal iteration. The formal statistics were recomputed from that cohort. §0 and §3 above describe the interleaved execution that actually produced the numbers. |
| 2 | The pre-existing per-backend files had no cohort field. | They were re-labelled with `cohort: "separate_process"`. Only that key was added; every measured `value_ns`, timestamp and success flag is unchanged, and the relabel script asserts the rows are otherwise byte-identical. They are marked superseded in `results/manifests/run_manifest.json` and appear only in the supplementary section of the report. |
| 3 | The first `groth16_probe` run had a typo in a `NOT_MEASURED` reason string. | The probe was re-run before the report; no measured value from the earlier run survives on disk, and the manifest lists the superseded run. |
| 4 | The first `interleaved_probe` invocation had its output pipe closed early by the calling shell's `Select-Object`, terminating the process. | The probe was re-run with full log capture; `samples_interleaved.jsonl` was rewritten from the complete run and no partial row survives. The manifest records both invocations. |

The protocol text itself was updated in this same commit-window to describe the
interleaved execution; the boundaries in §2, the sample counts in §3, the
statistics in §6 and the failure rules in §4 were **not** changed by any
deviation correction.
