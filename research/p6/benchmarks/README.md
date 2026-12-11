# P6-D Benchmark Harness

Implementation of the measurement protocol frozen in
[P6_D_0_MULTI_AGENT_PERFORMANCE_PROTOCOL.md](../P6_D_0_MULTI_AGENT_PERFORMANCE_PROTOCOL.md)
(P6-D-0-R3). This directory contains the tooling only. **No benchmark result is
committed here**, and no production code is imported or modified.

## Files

| File | Role |
| --- | --- |
| `fixture.py` | Loads the frozen proof fixture and verifies its digest |
| `harness.py` | D-01 … D-07 measurement entry points, iteration order, pairing |
| `stats.py` | Nearest-rank percentiles, Tukey flags, paired and independent bootstrap |
| `summarize.py` | Raw JSONL → `benchmark_summary.json` |
| `tests/test_benchmark_harness.py` | Protocol-constraint tests |

## Usage

```powershell
# Print the frozen matrix and the iteration budget; touches no fixture
python research/p6/benchmarks/harness.py --dry-run

# Validate a fixture, then attempt to wire a real run
python research/p6/benchmarks/harness.py `
  --fixture D:\path\to\fixture `
  --fixture-sha256 <64 hex> `
  --cli-executable D:\path\to\p2-5-1-proof-verify-cli.exe `
  --raw-out D:\path\to\raw\dual_agent.jsonl

# Derive a summary from raw records
python research/p6/benchmarks/summarize.py --raw D:\path\to\raw --out summary.json --seed 0

# Tests
python -m pytest research/p6/benchmarks/tests -q
```

## Fixture

The proof fixture is **not in this repository**: it contains real Groth16 proofs and a
provisioned anchor state. The harness therefore takes the expected digest from the
caller and refuses a mismatch (`FixtureHashMismatch`). The digest is defined over every
regular file in the fixture root:

```
for each file, ordered by POSIX relative path ascending:
    "<relpath>\0<size>\0<sha256(contents)>\n"
digest = sha256(concatenation)
```

Expect the fixture to contain `bundle_a.json`, `bundle_b.json`, `config_a/`,
`state_a/`, `config_b/`, `state_b/`.

## Boundaries implemented here

* D-01 and D-02 each cost exactly one CLI subprocess carrying three proofs; D-02 costs
  two. `Harness.measure` marks a probe `harness_error` when its declared
  `cli_invocations` or `proofs_verified` disagree with the frozen matrix, so a
  mis-wired measurement cannot enter the raw file as a valid sample.
* Every experiment carries an `expect_outcome` in the matrix. The value follows the
  level being measured, not the experiment family:
  `VALID` for D-01/D-02 (one `ProofCliRunner.verify` call),
  `ACCEPT` for D-06 (the collaboration composition verifier, which never reports
  `VALID`), `OK` for the in-process components, `WIRE_ERROR` for D-07.
  A probe that returns normally but produces anything else is recorded as
  `unexpected_outcome` and never counts as a successful sample. Returning is not the
  same as verifying.
* D-07 is accepted only when the request survived Python-side validation, the Rust CLI
  answered `WIRE_ERROR`, and a spawn is evidenced by a parsed response. A rejection
  before `Popen` is recorded as `harness_error`, never as process overhead. This check
  runs inside `Harness.measure`, so the formal measurement path cannot skip it by
  forgetting to call `verify_d07`; callers use `run_experiment`, which is the same
  validated entry point.
* Iteration order is fixed: iteration 1 is `first_call`, iterations 2–6 are warm-up,
  counted samples start at iteration 7, so 36 iterations yield 30 counted samples.
* Pairing exists only inside an interleaved block and only for counted iterations.
  `first_call` and warm-up rows carry `pair_id = null`.
* An interrupted block drops pairing for the whole scope and the rows are written
  after that decision, so paired rows can never reach disk for an interrupted block.
* Pairing legality is re-validated when the summary is built: a pair must link exactly
  one record of each experiment named by its scope, and `pair_id` and `pair_scope`
  must be null together.
* Pairing completeness is judged on **attempts**, not successes. If a member of a pair
  failed, the pair cannot yield a latency pair, so the whole scope falls back to the
  independent bootstrap and reports `attempted_pairs` vs `usable_pairs`.
* `success_rate` is successful counted attempts divided by **all** counted attempts.
  `first_call` and warm-up are excluded from both numerator and denominator, and a
  failed counted attempt stays in the denominator.
* Outliers are flagged, never dropped. The full-sample statistics remain authoritative
  and `sensitivity_excluding_outliers` is a separately labelled descriptive control.
* `measured_component_sum` is `p50(D-03) + 2 × p50(D-04) + p50(D-05)`. It is the sum of
  measured components, not total system overhead, and `t_authority_lookup` is nested
  inside `t_authority` and is never added.

## Boundaries deliberately not implemented here

* `build_production_components` validates its prerequisites and then refuses, because a
  real run also needs a provisioned Authority database, a pinned signer key and a
  signed collaboration manifest. Those belong to P6-D-2 provisioning, not to harness
  implementation, and refusing is preferable to substituting a synthetic measurement.
* No cold-start mode: the protocol removed it (§5) because no reproducible cache
  control exists.
* No per-proof Groth16 timing: the CLI reports none.

## Tests that skip

`RealCliDiagnosticTests` runs D-07 against the real Rust CLI and is skipped with an
explicit `BLOCKED` reason when these are unset:

```
WEB_PROOF_CLI_EXECUTABLE
WEB_PROOF_CLI_CONFIG_DIR_A
WEB_PROOF_CLI_STATE_DIR_A
WEB_PROOF_CLI_SIGNER_PUBKEY_HEX
P6_C_2_2_BUNDLE_A
```

The skip is reported, not hidden: the remaining suite still verifies the probe
contract, and the real-CLI assertions are not replaced by mocks.
