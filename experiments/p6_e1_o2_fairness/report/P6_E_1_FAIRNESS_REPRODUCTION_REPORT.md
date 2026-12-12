# P6-E-1 — O2 fairness reproduction report

Backends: **Groth16 (arkworks, BLS12-381)** and **Halo2-derived (Midnight Proofs)**, measured on the same frozen relation `p2-3-2-2-b-ac1-identity-direct-v1`.

Summary generated (UTC): `2026-12-12T02:03:37.709Z`; this report was rendered from `results/summaries/summary.json` by `tools/summarize.py --render`.

> Every number in this report is read from the artifacts written by this run (`results/raw/*.jsonl` → `results/summaries/summary.json`). Nothing is typed, rounded up, padded or reconstructed from memory. Values shown in tables are displayed with one decimal; the machine-readable file keeps full precision.

## 1. Protocol summary

| item | value |
| --- | --- |
| relation id | `p2-3-2-2-b-ac1-identity-direct-v1` |
| corpus | V0–V7, rebuilt from the frozen witness helper (copy kept in `src/lib.rs`) |
| preparation | once per backend, outside every timer |
| execution model | one process (`interleaved_probe`) builds both backends' artifacts, then alternates them inside every iteration |
| warm-up | 3 untimed iterations per backend, in the same alternating order, durations not recorded |
| formal samples | 30 per backend per sampled metric, cohort `interleaved` |
| alternation | odd iteration Groth16 at position 1 and Halo2-derived at position 2; even iteration the reverse |
| primary metric | `verify_from_bytes_ns` |
| timer | `std::time::Instant::elapsed().as_nanos()` |
| profile | release, `cargo build --release --offline` |
| statistics | `tools/summarize.py`, Python stdlib, deterministic |

Warm-up rows recorded in the formal cohort: `groth16` 3 (all verified: True), `halo2` 3 (all verified: True).

Supplementary cohort `separate_process` (one process per backend) is kept on disk and reported in §5 only; it is superseded and is never merged with the formal cohort.

## 2. Timing boundaries (what each timer includes and excludes)

### `verify_from_bytes_ns` — primary

Definition, identical on both sides: **serialized proof bytes are in memory → verification returns a boolean.**

| | Groth16 | Halo2-derived |
| --- | --- | --- |
| inside timer | `Proof::deserialize_with_mode(Compress::Yes, Validate::No)` + `verify_raw(vk, public_vec, proof)` | `CircuitTranscript::<Blake2b256>::init_from_bytes(proof)` + `prepare(vk, &[], instances, transcript)` + `Guard::verify(&params.verifier_params())` |
| outside timer | setup, proof serialization, public-input derivation | SRS setup, `keygen_vk`/`keygen_pk`, `create_proof`, `transcript.finalize()`, instance conversion |
| verifying key | prebuilt in preparation, out of the timer | prebuilt in preparation, out of the timer |
| deserialization | inside the timer | inside the timer (transcript init) |

Recorded asymmetry: `verify_raw` re-runs `prepare_verifying_key(vk)` inside the timer, whereas the Halo2-derived path amortises vk preprocessing in keygen and instead pays transcript initialisation inside the timer. These are the cheapest correct definitions each API allows; neither side receives a shortcut the other does not.

### `verify_core_ns` — secondary

| backend | boundary |
| --- | --- |
| `groth16` | `verify_raw` only, `Proof` already deserialized outside the timer |
| `halo2` | `same_as_primary` — the API cannot verify without transcript init, so the duplicate is recorded and marked, not invented |

### `prove_total_ns`, `synthesis_ns`, `setup_ns`, `srs_setup_ns` — secondary

- `prove_total_ns`: Groth16 `Groth16::prove` (constraint generation fused with proving); Halo2-derived `create_proof` excluding `transcript.init()` and `transcript.finalize()`.
- `synthesis_ns`: Halo2-derived `O2Circuit::synthesis_ns()` counter read right after `create_proof`; Groth16 is NOT_MEASURED (arkworks exposes no separable synthesis phase).
- `setup_ns` / `srs_setup_ns`: one-shot, n = 1, outside every other timer.

## 3. Per-metric results (nanoseconds, cohort `interleaved`)

Percentile convention: nearest-rank: sorted index = ceil(p/100*n)-1, so with n=30 the p50 is the 15th smallest sample (index 14), not the average of samples 15 and 16.

### Groth16 (arkworks, BLS12-381)

| metric | n_attempts | n_success | mean | std (n-1) | p50 | p95 | min | max |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `verify_from_bytes_ns` | 30 | 30 | 2,847,826.7 | 182,528.3 | 2,813,200.0 | 3,145,200.0 | 2,521,400.0 | 3,365,800.0 |
| `verify_core_ns` | 30 | 30 | 2,597,536.7 | 243,754.5 | 2,499,200.0 | 3,102,100.0 | 2,344,100.0 | 3,104,700.0 |
| `prove_total_ns` | 30 | 30 | 238,798,940.0 | 4,856,292.4 | 237,400,800.0 | 248,902,200.0 | 230,115,600.0 | 251,834,800.0 |
| `synthesis_ns` (NOT_MEASURED) | 0 | 0 | NOT_MEASURED | NOT_MEASURED | NOT_MEASURED | NOT_MEASURED | NOT_MEASURED | NOT_MEASURED |

| metric | 95% CI of the mean (normal approx.) | Tukey outliers | p50 excl. outliers | p95 excl. outliers |
| --- | --- | --- | --- | --- |
| `verify_from_bytes_ns` | [2,782,509.8, 2,913,143.6] | 1 | 2,813,200.0 | 3,088,700.0 |
| `verify_core_ns` | [2,510,310.2, 2,684,763.1] | 0 | 2,499,200.0 | 3,102,100.0 |
| `prove_total_ns` | [237,061,138.1, 240,536,741.9] | 1 | 237,400,800.0 | 247,778,300.0 |
| `synthesis_ns` (NOT_MEASURED) | NOT_MEASURED | 0 | NOT_MEASURED | NOT_MEASURED |

### Halo2-derived (Midnight Proofs)

| metric | n_attempts | n_success | mean | std (n-1) | p50 | p95 | min | max |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `verify_from_bytes_ns` | 30 | 30 | 2,132,263.3 | 245,466.5 | 2,083,200.0 | 2,734,600.0 | 1,819,000.0 | 2,938,200.0 |
| `verify_core_ns` | 30 | 30 | 2,007,150.0 | 128,363.4 | 1,999,300.0 | 2,260,700.0 | 1,743,800.0 | 2,263,600.0 |
| `prove_total_ns` | 30 | 30 | 220,295,526.7 | 6,441,968.1 | 217,465,400.0 | 234,333,500.0 | 212,937,300.0 | 236,678,700.0 |
| `synthesis_ns` | 30 | 30 | 3,434,926.7 | 979,295.1 | 3,214,600.0 | 6,932,900.0 | 2,860,200.0 | 7,002,600.0 |

| metric | 95% CI of the mean (normal approx.) | Tukey outliers | p50 excl. outliers | p95 excl. outliers |
| --- | --- | --- | --- | --- |
| `verify_from_bytes_ns` | [2,044,424.3, 2,220,102.4] | 2 | 2,047,500.0 | 2,354,100.0 |
| `verify_core_ns` | [1,961,215.8, 2,053,084.2] | 0 | 1,999,300.0 | 2,260,700.0 |
| `prove_total_ns` | [217,990,298.0, 222,600,755.4] | 5 | 217,306,700.0 | 223,889,600.0 |
| `synthesis_ns` | [3,084,490.4, 3,785,362.9] | 2 | 3,187,000.0 | 3,532,300.0 |

### One-shot measurements (n = 1, not used for inference)

| cohort | backend | metric | value (ns) |
| --- | --- | --- | --- |
| `interleaved` | `groth16` | `setup_ns` | 201,020,600.0 |
| `interleaved` | `halo2` | `setup_ns` | 344,413,800.0 |
| `interleaved` | `halo2` | `srs_setup_ns` | 201,855,300.0 |
| `separate_process` | `groth16` | `setup_ns` | 205,037,100.0 |
| `separate_process` | `halo2` | `setup_ns` | 352,176,600.0 |
| `separate_process` | `halo2` | `srs_setup_ns` | 236,814,100.0 |

### NOT_MEASURED

- `separate_process` / `groth16` / `srs_setup_ns`: NOT_MEASURED — Groth16::setup on BLS12-381 produces its circuit-specific SRS together with pk/vk inside one arkworks call; there is no separable SRS phase to time. The SRS cost is therefore inside setup_ns and cannot be reported as its own metric.
- `separate_process` / `groth16` / `synthesis_ns`: NOT_MEASURED — arkworks Groth16::prove fuses constraint generation with proving and exposes no separable synthesis phase or counter, so the metric is NOT_MEASURED. No substitute timer is recorded because a standalone generate_constraints() call would not be the synthesis performed by prove().
- `interleaved` / `groth16` / `srs_setup_ns`: NOT_MEASURED — Groth16::setup on BLS12-381 produces its circuit-specific SRS together with pk/vk inside one arkworks call; there is no separable SRS phase to time. The SRS cost is therefore inside setup_ns.
- `interleaved` / `groth16` / `synthesis_ns`: NOT_MEASURED — arkworks Groth16::prove fuses constraint generation with proving and exposes no separable synthesis phase or counter, so the metric is NOT_MEASURED. No substitute timer is recorded because a standalone generate_constraints() call would not be the synthesis performed by prove().

## 4. Paired analysis of the primary metric

- pairs: 30 (paired by iteration index)
- ratio definition: G/H = groth16 verify_from_bytes_ns / halo2 verify_from_bytes_ns
- ratio mean: 1.3504 · median: 1.3499 · min: 0.9425 · max: 1.5882
- difference (H-G = halo2 verify_from_bytes_ns - groth16 verify_from_bytes_ns): mean -715,563.3 ns · median -740,800.0 ns
- 95% bootstrap CI of the mean ratio: [1.2922, 1.4045] (10000 resamples, seed 0, percentile bootstrap of the mean ratio, nearest-rank 2.5/97.5)

| iteration | order | groth16 ns | halo2 ns | ratio G/H | difference H-G ns |
| --- | --- | --- | --- | --- | --- |
| 1 | G_first | 2,983,000.0 | 1,961,200.0 | 1.5210 | -1,021,800.0 |
| 2 | H_first | 2,602,800.0 | 1,917,800.0 | 1.3572 | -685,000.0 |
| 3 | G_first | 2,738,300.0 | 2,354,100.0 | 1.1632 | -384,200.0 |
| 4 | H_first | 2,653,800.0 | 1,915,600.0 | 1.3854 | -738,200.0 |
| 5 | G_first | 2,770,500.0 | 1,893,800.0 | 1.4629 | -876,700.0 |
| 6 | H_first | 2,846,900.0 | 2,043,600.0 | 1.3931 | -803,300.0 |
| 7 | G_first | 2,886,100.0 | 2,371,400.0 | 1.2170 | -514,700.0 |
| 8 | H_first | 2,769,300.0 | 2,938,200.0 | 0.9425 | 168,900.0 |
| 9 | G_first | 2,663,200.0 | 2,241,800.0 | 1.1880 | -421,400.0 |
| 10 | H_first | 3,066,400.0 | 2,283,800.0 | 1.3427 | -782,600.0 |
| 11 | G_first | 2,964,100.0 | 1,866,300.0 | 1.5882 | -1,097,800.0 |
| 12 | H_first | 2,788,800.0 | 2,213,600.0 | 1.2598 | -575,200.0 |
| 13 | G_first | 2,626,000.0 | 1,971,500.0 | 1.3320 | -654,500.0 |
| 14 | H_first | 2,781,100.0 | 1,923,100.0 | 1.4462 | -858,000.0 |
| 15 | G_first | 2,867,600.0 | 2,159,200.0 | 1.3281 | -708,400.0 |
| 16 | H_first | 2,950,700.0 | 1,973,100.0 | 1.4955 | -977,600.0 |
| 17 | G_first | 2,996,200.0 | 1,995,400.0 | 1.5016 | -1,000,800.0 |
| 18 | H_first | 2,521,400.0 | 2,117,500.0 | 1.1907 | -403,900.0 |
| 19 | G_first | 2,904,800.0 | 2,047,500.0 | 1.4187 | -857,300.0 |
| 20 | H_first | 2,813,200.0 | 1,819,000.0 | 1.5466 | -994,200.0 |
| 21 | G_first | 2,597,000.0 | 1,946,900.0 | 1.3339 | -650,100.0 |
| 22 | H_first | 3,145,200.0 | 2,198,300.0 | 1.4307 | -946,900.0 |
| 23 | G_first | 2,761,700.0 | 2,734,600.0 | 1.0099 | -27,100.0 |
| 24 | H_first | 3,365,800.0 | 2,129,200.0 | 1.5808 | -1,236,600.0 |
| 25 | G_first | 2,994,400.0 | 2,187,300.0 | 1.3690 | -807,100.0 |
| 26 | H_first | 2,775,200.0 | 2,083,200.0 | 1.3322 | -692,000.0 |
| 27 | G_first | 2,758,300.0 | 2,179,800.0 | 1.2654 | -578,500.0 |
| 28 | H_first | 3,088,700.0 | 1,984,000.0 | 1.5568 | -1,104,700.0 |
| 29 | G_first | 2,820,000.0 | 2,326,200.0 | 1.2123 | -493,800.0 |
| 30 | H_first | 2,934,300.0 | 2,190,900.0 | 1.3393 | -743,400.0 |

The ratio and interval describe this run. They are not a ranking, and no claim of superiority is made here — see §11 and §13.

## 5. Supplementary cohort (`separate_process`)

The first execution of this experiment ran one process per backend (`groth16_probe`, `halo2_probe`), which does not interleave execution. Those rows are kept on disk with `cohort: "separate_process"` and reported here as a consistency check only. They are superseded by the interleaved cohort and are never merged into the formal statistics of §3 and §4.

| backend | metric | interleaved p50 | separate-process p50 | difference (separate - interleaved) |
| --- | --- | --- | --- | --- |
| `groth16` | `verify_from_bytes_ns` | 2,813,200.0 | 2,770,800.0 | -42,400.0 |
| `groth16` | `verify_core_ns` | 2,499,200.0 | 2,648,600.0 | 149,400.0 |
| `groth16` | `prove_total_ns` | 237,400,800.0 | 239,008,600.0 | 1,607,800.0 |
| `groth16` | `synthesis_ns` | NOT_MEASURED | NOT_MEASURED | NOT_MEASURED |
| `halo2` | `verify_from_bytes_ns` | 2,083,200.0 | 2,072,200.0 | -11,000.0 |
| `halo2` | `verify_core_ns` | 1,999,300.0 | 1,966,100.0 | -33,200.0 |
| `halo2` | `prove_total_ns` | 217,465,400.0 | 218,931,900.0 | 1,466,500.0 |
| `halo2` | `synthesis_ns` | 3,214,600.0 | 3,296,600.0 | 82,000.0 |

Both cohorts use the same p50 convention (nearest rank), the same boundaries and the same corpus. Agreement or disagreement between the two p50 values is a property of this machine at these two moments; neither cohort is treated as ground truth.

## 6. Artifact sizes and shapes

| cohort | backend | artifact | value | unit | note |
| --- | --- | --- | --- | --- | --- |
| `interleaved` | `groth16` | `constraint_system` | {"num_constraints": 8455, "num_instance_variables": 6, "num_witness_variables": 8464, "public_inputs": 5} | count | IdentityDirectCircuit::setup_shape(V0) constraint system |
| `interleaved` | `groth16` | `proof` | 192 | bytes | CanonicalSerialize, Compress::Yes, interleaved iteration 1 |
| `interleaved` | `groth16` | `proving_key` | 2819664 | bytes | CanonicalSerialize, Compress::Yes |
| `interleaved` | `groth16` | `verifying_key` | 632 | bytes | CanonicalSerialize, Compress::Yes |
| `interleaved` | `halo2` | `circuit_shape` | {"advice_columns": 6, "domain_size": 16384, "fixed_columns": 18, "k": 14, "rows": 4545, "selectors": 6} | count | O2Circuit::rows() after create_proof of vector V0, interleaved iteration 1 |
| `interleaved` | `halo2` | `proof` | 2580 | bytes | transcript.finalize(), interleaved iteration 1 |
| `interleaved` | `halo2` | `proving_key` | 17304814 | bytes | ProvingKey::to_bytes(SerdeFormat::RawBytes) |
| `interleaved` | `halo2` | `srs_params` | 3146116 | bytes | ParamsKZG<Bls12>::write(SerdeFormat::RawBytes) |
| `interleaved` | `halo2` | `verifying_key` | 3170 | bytes | VerifyingKey::to_bytes(SerdeFormat::RawBytes) |
| `separate_process` | `groth16` | `constraint_system` | {"num_constraints": 8455, "num_instance_variables": 6, "num_witness_variables": 8464, "public_inputs": 5} | count | IdentityDirectCircuit::setup_shape(V0) constraint system |
| `separate_process` | `groth16` | `proof` | 192 | bytes | CanonicalSerialize, Compress::Yes, iteration 1 |
| `separate_process` | `groth16` | `proving_key` | 2819664 | bytes | CanonicalSerialize, Compress::Yes |
| `separate_process` | `groth16` | `verifying_key` | 632 | bytes | CanonicalSerialize, Compress::Yes |
| `separate_process` | `halo2` | `circuit_shape` | {"advice_columns": 6, "domain_size": 16384, "fixed_columns": 18, "k": 14, "rows": 4545, "selectors": 6} | count | O2Circuit::rows() after create_proof of vector V0, iteration 1 |
| `separate_process` | `halo2` | `proof` | 2580 | bytes | transcript.finalize(), iteration 1 |
| `separate_process` | `halo2` | `proving_key` | 17304814 | bytes | ProvingKey::to_bytes(SerdeFormat::RawBytes) |
| `separate_process` | `halo2` | `srs_params` | 3146116 | bytes | ParamsKZG<Bls12>::write(SerdeFormat::RawBytes) |
| `separate_process` | `halo2` | `verifying_key` | 3170 | bytes | VerifyingKey::to_bytes(SerdeFormat::RawBytes) |

## 7. Corpus check (V0–V7, both backends)

Cases: 114 · passed: 114 · failed: 0.

| backend | cases | passed |
| --- | --- | --- |
| `groth16` | 57 | 57 |
| `halo2` | 57 | 57 |

| check | cases | passed |
| --- | --- | --- |
| `circuit_shape` | 1 | 1 |
| `structural_counts` | 1 | 1 |
| `tampered_public_input_rejects` | 80 | 80 |
| `valid_proof_accepts` | 16 | 16 |
| `wrong_verifying_key_rejects` | 16 | 16 |

| backend | shape |
| --- | --- |
| `groth16` | structural_counts: `{"num_constraints": 8455, "num_instance_variables": 6, "num_witness_variables": 8464, "public_inputs": 5}` |
| `halo2` | circuit_shape: `{"advice_columns": 6, "domain_size": 16384, "fixed_columns": 18, "k": 14, "rows": 4545, "selectors": 6}` |

No case failed. Each vector accepts its honest proof, rejects each of the five single-input tamperings, and rejects verification under a wrong verifying key.

## 8. Environment

| key | value |
| --- | --- |
| cpu_model | `Intel(R) Core(TM) i7-14700` |
| logical_cores | `28` |
| total_ram_bytes | `34031325184` |
| os_version | `Microsoft Windows 11 Home Insider Preview China 10.0.26320 build 26320` |
| rustc | `rustc 1.98.1 (48a229cea 2026-09-01)` |
| cargo | `cargo 1.98.1 (797e8a9bc 2026-08-05)` |
| python | `Python 3.14.7` |
| build_profile | `release (cargo build --release --offline)` |
| rustflags | `null` |
| source_sha_groth16_crate | `e66b1921b785b7b86eadcc290a0d7f27d93e20e6` |
| source_sha_halo2_crate | `9ae99615ad747f0260a2f66c72b23dac27741e56` |
| source_sha_this_experiment | `untracked at run time` |

Additional recorded fields:

- `cargo_build_rustflags`: `null`
- `cargo_target_dir`: `null`
- `cohort_note`: `"formal statistics use results/raw/samples_interleaved.jsonl (cohort=interleaved, one process alternating both backends inside every iteration); the per-backend probe files carry cohort=separate_process and are superseded"`
- `experiment_id`: `"p6-e-1-o2-fairness-reproduction"`
- `formal_cohort`: `"interleaved"`
- `git_branch`: `"research/p6-e-1-fairness-reproduction"`
- `git_head`: `"38b20c219c5bd836edd9b098ba4c41564edc5370"`
- `git_worktree`: `"D:\\Research\\worktrees\\p6-e-1-fairness-reproduction"`
- `halo2_backend_classification`: `"Halo2-derived (Midnight Proofs, PSE Halo2 v0.3 lineage)"`
- `halo2_k`: `14`
- `host_timezone`: `"Asia/Shanghai (timestamps in artifacts are UTC)"`
- `midnight_proofs_commit`: `"4575056ad96a2e70321f0bd8577dea2cd8d8b2e3"`
- `os_caption`: `"Microsoft Windows 11 Home Insider Preview China"`
- `physical_cores`: `20`
- `recorded_utc`: `"2026-12-12T02:01:46.802Z"`
- `relation_id`: `"p2-3-2-2-b-ac1-identity-direct-v1"`
- `schema`: `"p6_e1_environment_v1"`
- `srs_note`: `"ParamsKZG::unsafe_setup is a local research-test SRS generator, not a trusted ceremony"`
- `supplementary_cohort`: `"separate_process"`
- `this_experiment_file_sha256`: `{".gitignore": "306fd52e74fca6746e12acc750f232de15e71da917756a1270d74c91f5eb7368", "Cargo.lock": "d88af58f6ce4a577304369e38f647c0719ae6ed7da7a890ba77f274cc06d29d9", "Cargo.toml": "11bf42a93440b37a24d32be60f146ca065fde3f9069ed69ac14c6f49758a7d20", "README.md": "7885c4b743f1dd9b50bfda83e4740c6daef512c5f513301f13372333e18c9c74", "protocol/EXPERIMENT_PROTOCOL.md": "87cc8ef17204bba7b6085e700a52d40cf2b6ff6c66773a4644f0b2ba15df5c29", "src/bin/corpus_check.rs": "92605fa36db7fe1074aad6ccb9bf0c3a9c68001bc67b4e39edee6a5ec7bc4626", "src/bin/groth16_probe.rs": "410d5771333f1f9052a993ef36417146bf4e45497128894f7dd66b4f55eda483", "src/bin/halo2_probe.rs": "681fa1c99756271f5ee69b1569bff900de362b904b8f46b5b85eb26273bba639", "src/bin/interleaved_probe.rs": "05ee3fdfd6a1c98571bf74052cc2fd45a820694a9cf968291e98d152267d3040", "src/lib.rs": "e4ed5d5a0a9bfe4425e2bf231dd422407711068500a6a642420113d3aba47ab0", "tools/summarize.py": "2e553c79efff076ec7aec4298f44da23b7ae93bf1b04bce8c7bcfc5227ec5ccf"}`
- `this_experiment_file_sha256_scope`: `"crate source and config files only; results/ and report/ are covered by results/manifests/SHA256SUMS.txt"`

## 9. Run manifest

- start (UTC): `2026-12-12T01:47:05.384Z`
- end (UTC): `2026-12-12T02:01:46.805Z`

| command | exit code |
| --- | --- |
| `cargo build --release --offline` | 101 |
| `cargo build --release --offline` | 0 |
| `target\release\corpus_check.exe <abs>\results\raw` | 0 |
| `target\release\groth16_probe.exe <abs>\results\raw` | 0 |
| `target\release\halo2_probe.exe <abs>\results\raw` | 0 |
| `cargo build --release --offline` | 0 |
| `target\release\groth16_probe.exe <abs>\results\raw` | 0 |
| `cargo build --release --offline` | 0 |
| `cargo build --release --offline` | 0 |
| `python <temp>\p6e1_relabel_cohort.py` | 0 |
| `target\release\interleaved_probe.exe <abs>\results\raw` | not_observed |
| `target\release\interleaved_probe.exe <abs>\results\raw` | 0 |
| `python tools\summarize.py` | 0 |
| `python tools\summarize.py --write-sums` | 0 |
| `python tools\summarize.py --render` | 0 |

| raw file | rows |
| --- | --- |
| `results/raw/artifacts_groth16.jsonl` | 4 |
| `results/raw/artifacts_halo2.jsonl` | 5 |
| `results/raw/artifacts_interleaved.jsonl` | 9 |
| `results/raw/corpus_check.jsonl` | 114 |
| `results/raw/samples_groth16.jsonl` | 90 |
| `results/raw/samples_halo2.jsonl` | 120 |
| `results/raw/samples_interleaved.jsonl` | 210 |
| `results/raw/setup_groth16.jsonl` | 3 |
| `results/raw/setup_halo2.jsonl` | 2 |
| `results/raw/setup_interleaved.jsonl` | 5 |
| `results/raw/warmup_groth16.jsonl` | 3 |
| `results/raw/warmup_halo2.jsonl` | 3 |
| `results/raw/warmup_interleaved.jsonl` | 6 |

## 10. Raw files and SHA-256

| sha256 | file |
| --- | --- |
| `0eb57ee645e2167cc3b8f507578d40e91d05d62156c7a9b3f27c11e41594c765` | `results/manifests/environment.json` |
| `3bd185d525d5bd3d30507ab1341b01585de3c356c4e7f88c3b2dd66e17265dd4` | `results/manifests/run_manifest.json` |
| `b80b768a37be6e6f2a612a8277bb713a375b9880dbf88302012b699567b504ef` | `results/raw/artifacts_groth16.jsonl` |
| `4881d118fda5e7d082d31132a3cd72e726e1beefd4339e0c10e653e463454476` | `results/raw/artifacts_halo2.jsonl` |
| `9c4ab51e656399229db68d8320a70faffe450cc7449f639b361f1debdde255a8` | `results/raw/artifacts_interleaved.jsonl` |
| `3bdbff270db8dbf0abfb08c16250e19c5b32d8ffd3c275d067ea57234b6c8115` | `results/raw/corpus_check.jsonl` |
| `844bb341399c994d1531969de3ff2a99fd442abb9919bc92c4644a13e5e528b2` | `results/raw/samples_groth16.jsonl` |
| `cf3ced7c7e21d09b76c89e42eaa17dd34f95f72447e26a739fa08bdc90474ee5` | `results/raw/samples_halo2.jsonl` |
| `5452bc19bb0f9299b81ee39b409c929d22140779c9dd0292228c359489c11c1d` | `results/raw/samples_interleaved.jsonl` |
| `cf767ddca94696e87c74323b8bc7ceb5ab15843570260b8d7736f4900cc29ae6` | `results/raw/setup_groth16.jsonl` |
| `953f5f6053d6db2f80329e24b14fbdb14c8dbca7e0dd7459021f38c1b1f09fb7` | `results/raw/setup_halo2.jsonl` |
| `00691f082c2533ee457a763f5af97ec212c5eb8c6cb3f0e257c17e5e697a0c61` | `results/raw/setup_interleaved.jsonl` |
| `bf119e58068840b37add3e828362df36162126c3db41c76a8028c98a8a65ea10` | `results/raw/warmup_groth16.jsonl` |
| `fbc5361effcd116213a83384b65e8f0bcb9d4729d88929ad5ee68602ae6baf44` | `results/raw/warmup_halo2.jsonl` |
| `7dca7548743fc2ee1356caba3708749cb491ae09da4759eacbb599080f4d7911` | `results/raw/warmup_interleaved.jsonl` |
| `1db6245dcb62b7d46de3a11ea244f50ae2c6f55a3ca7794f84062b839140d1a3` | `results/summaries/summary.json` |
| `7ce57448787c8fc91bfa9d96efda127d81e0e7288a8285dc778607587056c376` | `results/summaries/summary.md` |

`results/manifests/SHA256SUMS.txt` covers every file under `results/` except itself.

## 11. Comparable / not comparable

| metric | comparable across backends? | why |
| --- | --- | --- |
| `verify_from_bytes_ns` | yes, with the §2 caveats | same input (proof bytes in memory), same output (boolean), same exclusions (vk prebuilt, serialization out), same inclusions (deserialization/transcript init in) |
| `verify_core_ns` | no (Groth16 only) | Halo2-derived has no separable core; its `verify_core_ns` is a marked duplicate of the primary |
| `prove_total_ns` | yes, with the §2 caveats | both timers cover the full proving call including synthesis; Halo2 excludes transcript finalize |
| `synthesis_ns` | no | Groth16 does not expose a separable synthesis phase (NOT_MEASURED) |
| `setup_ns` | no | different objects: Groth16 setup includes its own SRS and both keys in one call; Halo2 measured keygen only, SRS separate |
| `srs_setup_ns` | no | Groth16 has no separable SRS phase; Halo2 uses a local `unsafe_setup` generator |
| artifact sizes | descriptive only | different serialization formats and different key structures; not a cost metric |

## 12. Deviations and corrections

| # | what happened | how it was corrected |
| --- | --- | --- |
| 1 | The first execution of this experiment ran the two backends in **separate processes** (`groth16_probe`, `halo2_probe`). That does not interleave execution, so the `order` field was a protocol slot rather than an observed interleaving. | A single-process `interleaved_probe` was added; it builds both backends' artifacts and alternates them inside every formal iteration. The formal statistics now come from that cohort. |
| 2 | The pre-existing per-backend rows were re-labelled with `cohort: "separate_process"` (key added only; every measured value and timestamp is unchanged). | Those files are kept on disk, marked superseded in `results/manifests/run_manifest.json`, and reported in §5 as a consistency check only. They are never merged with the formal cohort. |
| 3 | The first `groth16_probe` run contained a typo in a `NOT_MEASURED` reason string and was re-run before this report. | No measured value from that run survives on disk; the re-run and its timestamps are recorded in the run manifest. |

## 13. Limitations

1. **Only the O2 relation** (`p2-3-2-2-b-ac1-identity-direct-v1`) is measured. Nothing here generalises to other relations, access-control policies or proof sizes.
2. **Halo2-derived is not upstream Halo2.** The `halo2` numbers come from Midnight Proofs at commit `4575056ad96a2e70321f0bd8577dea2cd8d8b2e3` (PSE Halo2 v0.3 lineage), not from the upstream Halo2 project. No upstream-Halo2 number is produced.
3. **The SRS is not a ceremony.** `ParamsKZG::unsafe_setup(K=14)` is a local research-test generator; every Halo2-derived number inherits that caveat, including `setup_ns` and `srs_setup_ns`.
4. **Single machine, single run per cohort.** One host, one OS image, one frequency/power state, no repetition across sessions. The intervals describe within-run variation only.
5. **Interleaving is now real but coarse.** Both backends alternate inside every formal iteration in one process, but each iteration still takes hundreds of milliseconds per backend, so slow drift shorter than one iteration is averaged rather than cancelled; `timestamp_utc` per row documents the realised order.
6. **Timer ordering inside an iteration.** On the Groth16 side the primary measurement is taken before `verify_core_ns`, so the core measurement runs with warm caches; `verify_core_ns` is secondary and is not used for any cross-backend statement.
7. **Normal-approximation CI** for the mean assumes approximate normality of the sample mean; with n = 30 that assumption is stated, not proven.
8. **No causal interpretation.** The two backends implement the same relation with different arithmetisation, different curves' serialization formats and different verification algorithms; a ratio of verify times is a property of these two artefacts, not of the proof-system families in general.
9. **Cross-cohort agreement is not validation.** §5 compares two runs of the same code on the same machine; a small p50 difference between cohorts means the measurement is stable enough to compare, not that either cohort is correct.

## 14. Statement about the numbers

All values in this report were produced by a single interleaved execution of this crate on this machine and were read back from the files listed in §10. They are not a benchmark result for any other configuration, and no backend is described as faster or better anywhere in this document: the report states durations, an interval and the boundary caveats needed to interpret them.
