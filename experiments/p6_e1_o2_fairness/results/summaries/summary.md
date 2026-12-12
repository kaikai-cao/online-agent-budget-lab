# P6-E-1 — summary statistics

Generated (UTC): `2026-12-12T02:03:37.709Z`

Relation: `p2-3-2-2-b-ac1-identity-direct-v1` · primary metric: `verify_from_bytes_ns`

Scope: successful formal samples of the interleaved cohort only; failures counted separately.

## Row counts

| kind | rows |
| --- | --- |
| sample_rows_interleaved | 210 |
| sample_rows_separate_process | 210 |
| warmup_rows | 12 |
| one_shot_rows | 6 |
| not_measured_rows | 4 |
| artifact_rows | 18 |
| corpus_rows | 114 |

## Per-metric statistics (nanoseconds, cohort `interleaved`)

Percentile convention: nearest-rank: sorted index = ceil(p/100*n)-1, so with n=30 the p50 is the 15th smallest sample (index 14), not the average of samples 15 and 16.

### Groth16 (arkworks, BLS12-381) (`groth16`)

| metric | n_attempts | n_success | mean | std (n-1) | p50 | p95 | min | max | 95% CI of mean |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `verify_from_bytes_ns` | 30 | 30 | 2,847,826.7 | 182,528.3 | 2,813,200.0 | 3,145,200.0 | 2,521,400.0 | 3,365,800.0 | [2,782,509.8, 2,913,143.6] |
| `verify_core_ns` | 30 | 30 | 2,597,536.7 | 243,754.5 | 2,499,200.0 | 3,102,100.0 | 2,344,100.0 | 3,104,700.0 | [2,510,310.2, 2,684,763.1] |
| `prove_total_ns` | 30 | 30 | 238,798,940.0 | 4,856,292.4 | 237,400,800.0 | 248,902,200.0 | 230,115,600.0 | 251,834,800.0 | [237,061,138.1, 240,536,741.9] |
| `synthesis_ns` (NOT_MEASURED) | 0 | 0 | NOT_MEASURED | NOT_MEASURED | NOT_MEASURED | NOT_MEASURED | NOT_MEASURED | NOT_MEASURED | NOT_MEASURED |

| metric | Tukey outliers | p50 excl. outliers | p95 excl. outliers | n after filter | sufficient |
| --- | --- | --- | --- | --- | --- |
| `verify_from_bytes_ns` | 1 | 2,813,200.0 | 3,088,700.0 | 29 | True |
| `verify_core_ns` | 0 | 2,499,200.0 | 3,102,100.0 | 30 | True |
| `prove_total_ns` | 1 | 237,400,800.0 | 247,778,300.0 | 29 | True |
| `synthesis_ns` (NOT_MEASURED) | 0 | NOT_MEASURED | NOT_MEASURED | 0 | False |

### Halo2-derived (Midnight Proofs) (`halo2`)

| metric | n_attempts | n_success | mean | std (n-1) | p50 | p95 | min | max | 95% CI of mean |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `verify_from_bytes_ns` | 30 | 30 | 2,132,263.3 | 245,466.5 | 2,083,200.0 | 2,734,600.0 | 1,819,000.0 | 2,938,200.0 | [2,044,424.3, 2,220,102.4] |
| `verify_core_ns` | 30 | 30 | 2,007,150.0 | 128,363.4 | 1,999,300.0 | 2,260,700.0 | 1,743,800.0 | 2,263,600.0 | [1,961,215.8, 2,053,084.2] |
| `prove_total_ns` | 30 | 30 | 220,295,526.7 | 6,441,968.1 | 217,465,400.0 | 234,333,500.0 | 212,937,300.0 | 236,678,700.0 | [217,990,298.0, 222,600,755.4] |
| `synthesis_ns` | 30 | 30 | 3,434,926.7 | 979,295.1 | 3,214,600.0 | 6,932,900.0 | 2,860,200.0 | 7,002,600.0 | [3,084,490.4, 3,785,362.9] |

| metric | Tukey outliers | p50 excl. outliers | p95 excl. outliers | n after filter | sufficient |
| --- | --- | --- | --- | --- | --- |
| `verify_from_bytes_ns` | 2 | 2,047,500.0 | 2,354,100.0 | 28 | True |
| `verify_core_ns` | 0 | 1,999,300.0 | 2,260,700.0 | 30 | True |
| `prove_total_ns` | 5 | 217,306,700.0 | 223,889,600.0 | 25 | True |
| `synthesis_ns` | 2 | 3,187,000.0 | 3,532,300.0 | 28 | True |

## Paired analysis (`verify_from_bytes_ns`)

- pairing: paired by iteration index (both backends share the frozen alternation rule)
- pairs: 30
- ratio G/H: mean 1.3504, median 1.3499, min 0.9425, max 1.5882
- difference H-G: mean -715,563.3 ns, median -740,800.0 ns
- bootstrap 95% CI of the mean ratio: [1.2922, 1.4045] (10000 resamples, seed 0)

## One-shot measurements

| cohort | backend | metric | value (ns) | success | note |
| --- | --- | --- | --- | --- | --- |
| `interleaved` | `groth16` | `setup_ns` | 201,020,600.0 | True | measured once per protocol; not a 30-sample metric |
| `interleaved` | `halo2` | `setup_ns` | 344,413,800.0 | True | measured once per protocol; not a 30-sample metric |
| `interleaved` | `halo2` | `srs_setup_ns` | 201,855,300.0 | True | measured once per protocol; not a 30-sample metric |
| `separate_process` | `groth16` | `setup_ns` | 205,037,100.0 | True | measured once per protocol; not a 30-sample metric |
| `separate_process` | `halo2` | `setup_ns` | 352,176,600.0 | True | measured once per protocol; not a 30-sample metric |
| `separate_process` | `halo2` | `srs_setup_ns` | 236,814,100.0 | True | measured once per protocol; not a 30-sample metric |

## NOT_MEASURED

| cohort | backend | metric | status | reason |
| --- | --- | --- | --- | --- |
| `separate_process` | `groth16` | `srs_setup_ns` | NOT_MEASURED | Groth16::setup on BLS12-381 produces its circuit-specific SRS together with pk/vk inside one arkworks call; there is no separable SRS phase to time. The SRS cost is therefore inside setup_ns and cannot be reported as its own metric. |
| `separate_process` | `groth16` | `synthesis_ns` | NOT_MEASURED | arkworks Groth16::prove fuses constraint generation with proving and exposes no separable synthesis phase or counter, so the metric is NOT_MEASURED. No substitute timer is recorded because a standalone generate_constraints() call would not be the synthesis performed by prove(). |
| `interleaved` | `groth16` | `srs_setup_ns` | NOT_MEASURED | Groth16::setup on BLS12-381 produces its circuit-specific SRS together with pk/vk inside one arkworks call; there is no separable SRS phase to time. The SRS cost is therefore inside setup_ns. |
| `interleaved` | `groth16` | `synthesis_ns` | NOT_MEASURED | arkworks Groth16::prove fuses constraint generation with proving and exposes no separable synthesis phase or counter, so the metric is NOT_MEASURED. No substitute timer is recorded because a standalone generate_constraints() call would not be the synthesis performed by prove(). |

## Supplementary cohort (`separate_process`) vs formal cohort (`interleaved`)

The two cohorts are kept apart and never merged. This table exists only as a consistency check.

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

## Artifact sizes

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

## Corpus check

Total cases: 114, passed: 114, failed: 0.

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
