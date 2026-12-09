# S1.4-P1 Runtime Delegation Overhead — Results

- Commit: `d9fa734ba6aa5d5a2ba9cf16521f1aa5dc9fcf54`
- Seed: `20261209`; warm-up `20`; measured `200`
- Fixed clock: `1800000000`
- CPU: Intel(R) Core(TM) i7-14700; logical processors: 28
- Python: 3.14.7 (tags/v3.14.7:823f032, Aug  5 2026, 10:51:32) [MSC v.1944 64 bit (AMD64)]
- cryptography: 50.0.2
- OpenSSL: OpenSSL 4.0.3 29 Sep 2026

## Measurement scope

- `prepare_task` excludes Proof Gate verification, budget consumption and dispatch.
- `parent_preflight` is one component of the delegated `prepare_task`; B1 and B2 must never be added.
- Proof Gate figures are **HOST_GATE_ONLY**; the Verifier Spy performs no cryptography.

Cold `_components()` initialization: **22.765 ms** (excluded from warm samples).

### B1 prepare_task DIRECT

| n | median (ms) | p50 (ms) | p95 (ms) | min (ms) | max (ms) | range (ms) | stddev n-1 (ms) | IQR (ms) |
|---|---|---|---|---|---|---|---|---|
| 200 | 0.159 | 0.159 | 0.218 | 0.123 | 0.430 | 0.307 | 0.032 | 0.035 |

### B1 prepare_task DELEGATED_VALID

| n | median (ms) | p50 (ms) | p95 (ms) | min (ms) | max (ms) | range (ms) | stddev n-1 (ms) | IQR (ms) |
|---|---|---|---|---|---|---|---|---|
| 200 | 5.283 | 5.283 | 5.980 | 4.058 | 6.559 | 2.500 | 0.473 | 0.627 |

### B1 paired delta (delegated - direct)

| n | median (ms) | p50 (ms) | p95 (ms) | min (ms) | max (ms) | range (ms) | stddev n-1 (ms) | IQR (ms) |
|---|---|---|---|---|---|---|---|---|
| 200 | 5.122 | 5.117 | 5.821 | 3.904 | 6.417 | 2.514 | 0.480 | 0.626 |

### B2 ParentDelegation Preflight (component of B1)

| n | median (ms) | p50 (ms) | p95 (ms) | min (ms) | max (ms) | range (ms) | stddev n-1 (ms) | IQR (ms) |
|---|---|---|---|---|---|---|---|---|
| 200 | 5.026 | 5.025 | 5.702 | 3.880 | 6.169 | 2.289 | 0.450 | 0.661 |

### B3 Proof Gate DIRECT (HOST_GATE_ONLY)

| n | median (ms) | p50 (ms) | p95 (ms) | min (ms) | max (ms) | range (ms) | stddev n-1 (ms) | IQR (ms) |
|---|---|---|---|---|---|---|---|---|
| 200 | 0.021 | 0.021 | 0.031 | 0.017 | 0.059 | 0.041 | 0.005 | 0.004 |

### B3 Proof Gate DELEGATED (HOST_GATE_ONLY)

| n | median (ms) | p50 (ms) | p95 (ms) | min (ms) | max (ms) | range (ms) | stddev n-1 (ms) | IQR (ms) |
|---|---|---|---|---|---|---|---|---|
| 200 | 0.026 | 0.026 | 0.039 | 0.021 | 0.100 | 0.078 | 0.008 | 0.005 |

### B3 paired delta (HOST_GATE_ONLY)

| n | median (ms) | p50 (ms) | p95 (ms) | min (ms) | max (ms) | range (ms) | stddev n-1 (ms) | IQR (ms) |
|---|---|---|---|---|---|---|---|---|
| 200 | 0.005 | 0.005 | 0.013 | -0.028 | 0.081 | 0.108 | 0.008 | 0.002 |

### Verifier Spy alone (HOST_GATE_ONLY)

| n | median (ms) | p50 (ms) | p95 (ms) | min (ms) | max (ms) | range (ms) | stddev n-1 (ms) | IQR (ms) |
|---|---|---|---|---|---|---|---|---|
| 200 | 0.002 | 0.002 | 0.003 | 0.002 | 0.033 | 0.031 | 0.002 | 0.000 |

## Evidence labels

- `OBSERVED`: raw samples in `prepare_task_raw.csv`, `parent_preflight_raw.csv`, `proof_gate_host_raw.csv`.
- `ASSERTED_BY_TEST`: six negative controls and the benchmark unit tests.
- `SOURCE_VERIFIED`: frozen `src/` and `web/` modules were imported unchanged.
- `NOT_MEASURED`: real ZKP verification time, Coordinator network latency, tool dispatch time.

## Explicit non-claims

- No production performance guarantee is made.
- Multi-hop delegation is not measured.
- Verifier Spy time is not real ZKP verification time.
- No Groth16/PLONK/Halo2 ranking is changed or implied.

## Negative controls

See `negative_controls.json`; all six rejection cases must be `passed: true`.

## Reproduction

```
set PYTHONPATH=%CD%\src
python experiments/s1_4_runtime_benchmark/fixtures/generate_fixtures.py --output <temp-dir>
python experiments/s1_4_runtime_benchmark/benchmark.py --run-root <temp-dir> --results-dir experiments/s1_4_runtime_benchmark/results
```
