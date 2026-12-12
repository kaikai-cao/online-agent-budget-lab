# P6-E-1 — O2 fairness reproduction (Groth16 vs Halo2-derived)

Additive experiment crate. It measures the **same** frozen relation

```
p2-3-2-2-b-ac1-identity-direct-v1
```

on two backends — **Groth16 (arkworks)** and **Halo2-derived (Midnight Proofs)** —
under one written protocol, with nanosecond timers, identical timing boundaries,
30 formal samples per backend per metric, **both backends alternating inside
every formal iteration in a single process**, and a generated report.

Nothing outside this directory is modified. The frozen sources are consumed as
path dependencies.

The protocol is `protocol/EXPERIMENT_PROTOCOL.md`. Read it before reading any
number: it defines exactly what is inside and outside each timer, and it carries
a deviations log.

Two cohorts exist on disk and are never merged:

* `interleaved` — **formal**, from `src/bin/interleaved_probe.rs`. All statistics.
* `separate_process` — **superseded**, from `groth16_probe` / `halo2_probe`.
  Supplementary consistency check only.

## Build

```powershell
cd experiments/p6_e1_o2_fairness
cargo build --release --offline
```

Offline only. The two git dependencies are pinned to Midnight Proofs
`4575056ad96a2e70321f0bd8577dea2cd8d8b2e3` and must already be present in the
local cargo cache; if they are not, the build fails and the run is reported
BLOCKED instead of fetching over the network.

## Reproduce (order matters)

```powershell
# 0. results directories
New-Item -ItemType Directory -Force results/raw, results/summaries, results/manifests

# 1. corpus equivalence on V0..V7 (not timed; precondition for the probes)
cargo run --release --offline --bin corpus_check -- results/raw

# 2. the formal cohort: one process, both backends alternating per iteration
cargo run --release --offline --bin interleaved_probe -- results/raw

# 2b. optional: the superseded separate-process cohort (supplementary only)
# cargo run --release --offline --bin groth16_probe -- results/raw
# cargo run --release --offline --bin halo2_probe   -- results/raw

# 3. statistics -> results/summaries/summary.json + summary.md
python tools/summarize.py

# 4. SHA-256 of every file under results/
python tools/summarize.py --write-sums

# 5. render the report from summary.json + manifests
python tools/summarize.py --render
```

`tools/summarize.py` uses the Python standard library only and is deterministic:
nearest-rank percentiles, Tukey 1.5·IQR outliers, normal-approximation CI, and a
bootstrap with a fixed seed.

## Files

| Path | What it is |
| --- | --- |
| `Cargo.toml` | Own workspace (`[workspace]`), pinned dependencies, no network features |
| `src/lib.rs` | Protocol constants, V0–V7 corpus copy, JSONL/row writers, std-only UTC ISO-8601 clock, frozen timing-boundary strings |
| `src/bin/corpus_check.rs` | V0–V7 honest-proof / per-public-input tamper / wrong-VK cases on both backends, plus structural shapes |
| `src/bin/groth16_probe.rs` | Superseded cohort (`separate_process`): Groth16 only, 3 warm-ups + 30 formal iterations |
| `src/bin/halo2_probe.rs` | Superseded cohort (`separate_process`): Halo2-derived only, SRS + keygen once, 3 warm-ups + 30 formal iterations |
| `src/bin/interleaved_probe.rs` | **Formal cohort** (`interleaved`): one process prepares both backends, then alternates them inside every formal iteration |
| `tools/summarize.py` | Statistics, SHA-256 sums and report rendering |
| `protocol/EXPERIMENT_PROTOCOL.md` | The frozen protocol (boundaries, sample counts, alternation, statistics, failure handling) |
| `results/raw/*.jsonl` | Raw rows. One JSON object per line. Never edited after the run. |
| `results/summaries/summary.json` | Machine-readable statistics |
| `results/summaries/summary.md` | Same statistics as tables |
| `results/manifests/environment.json` | CPU, cores, RAM, OS, rustc/cargo/python versions, profile, RUSTFLAGS, source SHAs |
| `results/manifests/run_manifest.json` | Run start/end UTC, commands executed, per-file row counts |
| `results/manifests/SHA256SUMS.txt` | SHA-256 of every file under `results/` (excluding itself) |
| `report/P6_E_1_FAIRNESS_REPRODUCTION_REPORT.md` | Generated report |

## Raw row shapes

`results/raw/samples_interleaved.jsonl` — `kind: "sample"`, formal cohort:

```json
{"kind":"sample","backend":"groth16","metric":"verify_from_bytes_ns","iteration":1,
 "cohort":"interleaved","position_in_iteration":1,"order":"G_first",
 "timestamp_utc":"...","value_ns":123456,"success":true,
 "error":null,"boundary":"IN: ... OUT: ...","run_id":"..."}
```

`results/raw/samples_<backend>.jsonl` — same shape with `cohort: "separate_process"`
and `position_in_iteration: null` (superseded cohort).

`results/raw/setup_<cohort>.jsonl` — `kind: "one_shot"` (n = 1, explicitly marked)
and `kind: "not_measured"` (with `status` + `reason`, never counted as a failure).

`results/raw/artifacts_<cohort>.jsonl` — `kind: "artifact"`: key/SRS/proof sizes
in bytes and circuit shape, tagged with the cohort they were built in.

`results/raw/warmup_<cohort>.jsonl` — `kind: "warmup"`, `value_ns: null`.

`results/raw/corpus_check.jsonl` — `kind: "corpus"`: one line per case with
`expected`, `observed`, `pass` and a `detail` object.

## Caveats that travel with every number

* Only the O2 relation is covered.
* `halo2` means **Halo2-derived (Midnight Proofs)**, not upstream Halo2.
* The SRS comes from `ParamsKZG::unsafe_setup` — a local research-test generator,
  not a trusted ceremony.
* Single machine, single run. The numbers describe this run only.
