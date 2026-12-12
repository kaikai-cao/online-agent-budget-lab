# P6-D Benchmark Harness

Implementation of the measurement protocol frozen in
[P6_D_0_MULTI_AGENT_PERFORMANCE_PROTOCOL.md](../P6_D_0_MULTI_AGENT_PERFORMANCE_PROTOCOL.md)
(P6-D-0-R3). This directory contains the tooling only. **No benchmark result is
committed here**, and no production code is imported or modified.

## Files

| File | Role |
| --- | --- |
| `fixture.py` | Loads the frozen proof fixture and verifies its digest |
| `harness.py` | D-01 … D-07 measurement entry points, iteration order, pairing, production wiring |
| `provision.py` | Builds the real experiment environment: Authority database, pinned signer, signed manifest |
| `stats.py` | Nearest-rank percentiles, Tukey flags, paired and independent bootstrap |
| `summarize.py` | Raw JSONL → `benchmark_summary.json` |
| `tests/test_benchmark_harness.py` | Protocol-constraint tests plus real-wiring tests |

## Usage

```powershell
# Print the frozen matrix and the iteration budget; touches no fixture
python research/p6/benchmarks/harness.py --dry-run

# Wire D-01 … D-07 to the real components and print what was wired
python research/p6/benchmarks/harness.py `
  --fixture D:\path\to\fixture `
  --fixture-sha256 <64 hex> `
  --provision D:\path\to\provisioning `
  --cli-executable D:\path\to\p2-5-1-proof-verify-cli.exe `
  --raw-out D:\path\to\raw\dual_agent.jsonl

# Derive a summary from raw records
python research/p6/benchmarks/summarize.py --raw D:\path\to\raw --out summary.json --seed 0

# Tests, including the real-wiring suite
$env:P6_D_FIXTURE_DIR = "D:\path\to\fixture"
$env:P6_D_PROVISION_DIR = "D:\path\to\provisioning"
$env:WEB_PROOF_CLI_EXECUTABLE = "D:\path\to\p2-5-1-proof-verify-cli.exe"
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

## Provisioning (`provision.py`)

The fixture carries two real Groth16 three-proof bundles and two independent
config/state pairs, but it does not carry the collaboration trust material. Provisioning
builds it from real components, once, into a directory outside the repository:

1. Load and digest the fixture (caller-supplied digest is enforced when given).
2. Load the two Ed25519 keys from `keys/`, generating and persisting them only on the
   first run. They are **benchmark deployment keys**, not a production trust root; the
   key IDs are `p6-d-2-authority-issuer` and `p6-d-2-collaboration-signer`.
3. Create a real `RootTaskMappingAuthority` over SQLite and `issue()` the root-task
   mapping, then `lookup()` it back.
4. Assert that the fixture's proof public input `PI[2]` equals the Fr derived from the
   root-task commitment. If it does not, provisioning raises instead of adjusting the
   request to fit, because a match produced after the fact would not be evidence.
5. Build the collaboration manifest, sign `manifest_signed_bytes(manifest)` with the
   signer key, and re-parse the signature.
6. Give each child its own `authorization_request_id` derived from the fixture digest.
   The fixture reuses one id across both bundles, which makes the two children
   indistinguishable at the binding layer; the derived ids keep the children distinct
   while staying reproducible.
7. Copy both anchor states into the provisioning directory and write `provision.json`
   recording the fixture digest, key IDs and public keys, root task ref and commit,
   manifest, signature, manifest digest and both request ids.

`build_production_components()` then reopens that environment: one `ProofCliRunner` per
child over its own `config_dir`/`state_dir`, a `RootTaskMappingAuthority` over the same
database, and one `CollaborationCompositionVerifier` bound to the pinned signers, the
authority and both runners. No synthetic object stands in for a real one.

## Boundaries implemented here

* D-01 … D-07 are wired to those real components and nothing else:
  D-01 one CLI three-proof group, D-02 two of them, D-03 the manifest-verification
  path, D-04 the Authority operation, D-05 the ExecutionBinding check, D-06 the real
  `CollaborationCompositionVerifier.verify()`, D-07 the strict wire diagnostic.
* D-03 times the production manifest-verification routine, so `t_manifest` covers what
  §4 requires — `parse_manifest`, canonical signed bytes, pinned-signer lookup,
  Ed25519 verification and the validity window — instead of the signature check alone.
  The benchmark calls the verifier's own routine rather than re-implementing those
  steps, because a second copy could drift from what production enforces. That
  routine also performs the participant-set well-formedness checks; they belong to the
  same production function and are therefore part of this measurement.
  A malformed, expired or wrongly signed manifest is `unexpected_outcome`, never a
  sample.
* D-04 times `verify_proof_pi2` and observes the lookup that this call performs
  itself. `verify_proof_pi2` does its own read, so the instance method is shadowed for
  the duration of the call and restored in a `finally`; a second standalone lookup
  after the call would time a different query with a different cache state and would
  say nothing about the operation's own read. `components_ns["t_authority_lookup"]` is
  that in-call measurement, `components_ns["lookup_calls"]` records how many lookups
  the operation performed (one), and `t_authority` contains the lookup plus the
  wrapper's own call overhead. It stays a nested observation (§4.1): never added to
  `t_authority` and never entering the component sum. The production Authority is not
  modified, and the shadow is removed on both the success and the rejection path.
* D-05 recomputes both children's operation ids and fingerprints and compares each one
  with its own entry in the signed manifest's `execution_binding`. Two children that
  merely differ from each other prove nothing about what the manifest committed to, so
  every one of the four comparisons must hold; any mismatch is `unexpected_outcome`
  naming the child and the field. `t_binding` is the two fingerprint computations;
  the comparison cost is recorded in `components_ns["t_binding_compare"]` and is not
  part of the component sum (§4.2).
* CLI call count and spawn evidence are separate observations. `cli_invocations`
  counts invocations of `ProofCliRunner.verify`; `spawn_observed` is true only when at
  least one call returned a parsed CLI result, which is the spawn evidence §3 accepts.
  A call that raised before `Popen` therefore increments the call count while leaving
  `spawn_observed` false, and its `proofs_verified` stays 0.
* D-06's success value comes from the composition verifier itself and is asserted as
  `ACCEPT`. `ACCEPT`/`REJECT` is the composition level; `VALID` belongs to
  `ProofCliRunner.verify`. Mixing the two would fail a genuinely accepted composition.
* D-01 and D-02 each cost exactly one CLI subprocess carrying three proofs; D-02 costs
  two. `Harness.measure` marks a probe `harness_error` when its observed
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

* No formal timing run. P6-D-2 wires and provisions; the experiment matrix is
  measured in P6-D-3. `--raw-out` is accepted by the CLI, and no raw record is committed
  to this repository.
* No cold-start mode: the protocol removed it (§5) because no reproducible cache
  control exists.
* No per-proof Groth16 timing: the CLI reports none.

## Test layout

`ManifestProbeTests`, `AuthorityProbeTests`, `BindingProbeTests` and
`CountingRunnerTests` pin the boundary classification without needing the real
fixture: a rejected or expired manifest, a delayed in-call lookup, a binding entry
that does not match the manifest, and a call that never spawned all have to be
recorded as such.

`RealAuthorityLookupTests` runs against the real `RootTaskMappingAuthority` over a
temporary SQLite database and needs no fixture or CLI. It proves that D-04 captures
the lookup performed inside `verify_proof_pi2` (including a delay injected into the
real lookup path), that exactly one lookup happens, and that the shadow is removed
again after both success and rejection.

`RealProductionWiringTests` additionally drives those boundaries against the real
verifier, Authority and manifest, including a tampered signature, a re-signed but
expired manifest, a manifest missing a required field, and a tampered
`execution_binding`.

## Formal experiment (P6-D-3)

`run_formal.py` schedules the frozen matrix as one formal run and renders the report
from what the run produced. It owns no measurement: probes come from
`build_production_wiring`, iterations from `run_block` and `Harness.measure`,
statistics from `summarize.py`.

```powershell
# One formal run: two paired blocks plus four independent series
python research/p6/benchmarks/run_formal.py --mode run `
  --fixture D:\path\to\fixture --fixture-sha256 <64 hex> `
  --provision D:\path\to\provisioning `
  --cli-executable D:\path\to\p2-5-1-proof-verify-cli.exe `
  --raw-dir D:\Research\p6-d-3-results\raw --run-id p6d3-<date> `
  --counted 100 --warmup 5 `
  --background-load "what else was running"

# Render the report from the artefacts (no number is typed by hand)
python research/p6/benchmarks/run_formal.py --mode report `
  --results D:\Research\p6-d-3-results `
  --report research/p6/P6_D_3_FORMAL_PERFORMANCE_REPORT.md
```

Behaviour that matters for trust:

* Two scope blocks, `D01_D02` and `D06_D01`, each with the full `1 first_call + 5
  warm-up + counted` schedule. The D-01 in each block is its own baseline: neither is
  reused, and they live in separate raw files.
* D-03, D-04, D-05 and D-07 run as independent series into one file, with `pair_id`
  and `pair_scope` null throughout.
* Every iteration is written as it completes, failures included. `run_block_durable`
  keeps `Harness.run_block`'s frozen order and record shape but writes each row
  immediately, because `run_block` itself buffers the whole block and would lose it on
  an interrupt. A `KeyboardInterrupt` leaves the finished attempts on disk, removes the
  pairing from the partial block (`Harness._drop_pairing`, so a partial block can never
  look complete), marks the series invalid in `run_manifest.json` and makes the run exit
  non-zero.
* A counted `harness_error` marks the series invalid the same way. The data is kept as
  evidence and a rerun uses `--force` or a new `--raw-dir`, never an append.
* `--counted` below the protocol minimum (30) is refused. The manifest records whether
  the run is `target` (100) or `minimum` (30) scale.
* A smoke shot of all seven probes runs first. If any of them is not `ok`, the run
  stops before recording anything.
* The environment record captures CPU, RAM, OS, Python, Rust, SQLite, power mode,
  background load, the CLI binary SHA-256, the fixture digest, the harness commit and
  the SHA-256 of `run_formal.py` itself. For runs made before that field existed, a
  `manifest/runner_provenance.json` can supply the executed commit's blob digest, and
  the report states that provenance method explicitly rather than presenting it as a
  run-time measurement.
* Raw JSONL, the environment record and the summaries stay outside the repository; the
  report cites their paths and SHA-256.

## Tests that skip

Two suites run against real components and skip with an explicit `BLOCKED` reason when
their environment is absent.

`RealProductionWiringTests` (D-01 … D-07 end to end) needs:

```
P6_D_FIXTURE_DIR
P6_D_PROVISION_DIR
WEB_PROOF_CLI_EXECUTABLE
```

`RealCliDiagnosticTests` (D-07 alone) needs:

```
WEB_PROOF_CLI_EXECUTABLE
WEB_PROOF_CLI_CONFIG_DIR_A
WEB_PROOF_CLI_STATE_DIR_A
WEB_PROOF_CLI_SIGNER_PUBKEY_HEX
P6_C_2_2_BUNDLE_A
```

The skip is reported, not hidden: the remaining suite still verifies the probe
contract, and the real assertions are not replaced by mocks.
