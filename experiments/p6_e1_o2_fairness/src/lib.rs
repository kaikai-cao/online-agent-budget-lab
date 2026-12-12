//! P6-E-1 — shared protocol machinery for the frozen O2 fairness reproduction.
//!
//! Everything in this module is bookkeeping around the measurement protocol:
//! frozen relation identifiers, the V0–V7 corpus, per-sample JSONL rows with
//! real UTC timestamps, and the exact timing-boundary strings that are attached
//! to every measured row so a reader never has to trust prose alone.
//!
//! No measurement logic lives here; the two probes and the corpus checker own
//! their own timers.

use agent_iam_zkp_ac1::ac1_relation::Scalar;
use agent_iam_zkp_ac1::ac1_witness::Ac1Witness;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Frozen O2 relation identifier; identical for both backends under test.
pub const RELATION_ID: &str = "p2-3-2-2-b-ac1-identity-direct-v1";
/// Experiment identifier used in every artifact row.
pub const EXPERIMENT_ID: &str = "p6-e-1-o2-fairness-reproduction";
/// Pinned Midnight Proofs commit (Halo2-derived backend).
pub const MIDNIGHT_BACKEND_COMMIT: &str = "4575056ad96a2e70321f0bd8577dea2cd8d8b2e3";
/// Backend classification; deliberately not "upstream Halo2".
pub const HALO2_BACKEND_CLASSIFICATION: &str =
    "Halo2-derived (Midnight Proofs, PSE Halo2 v0.3 lineage)";

pub const BACKEND_GROTH16: &str = "groth16";
pub const BACKEND_HALO2: &str = "halo2";

/// Execution cohort: one process alternating both backends inside every formal
/// iteration. This is the cohort that carries the formal statistics.
pub const COHORT_INTERLEAVED: &str = "interleaved";
/// Execution cohort: one process per backend. Superseded by the interleaved
/// cohort and kept on disk as a supplementary consistency check only.
pub const COHORT_SEPARATE: &str = "separate_process";

/// Halo2 `K` used for SRS / keygen / proving, fixed by the frozen protocol.
pub const HALO2_K: u32 = 14;
/// Untimed warm-up iterations per backend.
pub const WARMUP_ITERATIONS: u64 = 3;
/// Formal (recorded) iterations per backend per metric.
pub const FORMAL_ITERATIONS: u64 = 30;

pub const METRIC_VERIFY_FROM_BYTES: &str = "verify_from_bytes_ns";
pub const METRIC_VERIFY_CORE: &str = "verify_core_ns";
pub const METRIC_PROVE_TOTAL: &str = "prove_total_ns";
pub const METRIC_SYNTHESIS: &str = "synthesis_ns";
pub const METRIC_SETUP: &str = "setup_ns";
pub const METRIC_SRS_SETUP: &str = "srs_setup_ns";

// ---------------------------------------------------------------------------
// Timing boundaries. These literal strings are written into every row.
// ---------------------------------------------------------------------------

pub const BOUNDARY_G_VERIFY_FROM_BYTES: &str = concat!(
    "IN: CanonicalDeserialize<Compress::Yes, Validate::No> of Proof<Bls12_381> from in-memory ",
    "bytes, then verify_raw(vk, public_vec, proof) which internally re-runs ",
    "prepare_verifying_key(vk) and Groth16::verify_with_processed_vk. ",
    "OUT: proof serialization, Groth16 setup (pk/vk generation), witness/public derivation, ",
    "timer overhead."
);

pub const BOUNDARY_G_VERIFY_CORE: &str = concat!(
    "IN: verify_raw(vk, public_vec, proof) only, with Proof already deserialized and held in a ",
    "local variable. Internally includes prepare_verifying_key(vk). ",
    "OUT: deserialization, proof serialization, setup, witness/public derivation."
);

pub const BOUNDARY_H_VERIFY_FROM_BYTES: &str = concat!(
    "IN: CircuitTranscript::<Blake2b256>::init_from_bytes(proof), then prepare::<Fq, KZG>(vk, &[], ",
    "instances, transcript) and Guard::verify(params.verifier_params()). ",
    "OUT: create_proof, transcript.finalize(), SRS unsafe_setup, keygen_vk/keygen_pk, ",
    "instance conversion, timer overhead."
);

pub const BOUNDARY_H_VERIFY_CORE: &str = concat!(
    "same_as_primary: the Halo2-derived API cannot verify without first initialising the ",
    "transcript from the proof bytes, so verify_core_ns equals verify_from_bytes_ns and is ",
    "recorded as a duplicate of the primary measurement rather than as an independent metric."
);

pub const BOUNDARY_G_PROVE: &str = concat!(
    "IN: Groth16::prove(pk, IdentityDirectCircuit::new(public, witness), rng), i.e. constraint ",
    "generation and proving fused in one arkworks call. OUT: setup, proof serialization, verify."
);

pub const BOUNDARY_H_PROVE: &str = concat!(
    "IN: create_proof::<Fq, KZGCommitmentScheme<Bls12>, _, _>(params, pk, circuit, 0, instances, ",
    "transcript, rng). OUT: transcript.init(), transcript.finalize(), SRS setup, keygen, verify."
);

pub const BOUNDARY_H_SYNTHESIS: &str = concat!(
    "IN: O2Circuit::synthesize() wall time as recorded by the circuit's own AtomicU64 counter ",
    "during create_proof (region assignment only). OUT: keygen synthesis, quotient computation, ",
    "MSM, verify."
);

pub const BOUNDARY_G_SETUP: &str = concat!(
    "IN: Groth16::<Bls12_381>::setup(IdentityDirectCircuit::setup_shape(public), rng), i.e. the ",
    "circuit-specific SRS, proving key and verifying key are produced in this single call. ",
    "Measured once per protocol (not a 30-sample metric)."
);

pub const BOUNDARY_H_SETUP: &str = concat!(
    "IN: keygen_vk_with_k(params, O2Circuit::setup_shape(public), K=14) followed immediately by ",
    "keygen_pk(vk, shape). Excludes the SRS (see srs_setup_ns). Measured once per protocol."
);

pub const BOUNDARY_H_SRS_SETUP: &str = concat!(
    "IN: ParamsKZG::<Bls12>::unsafe_setup(K=14, rng) — a research-test-only local SRS generator, ",
    "not a multi-party ceremony. Measured once per protocol."
);

// ---------------------------------------------------------------------------
// Iteration ordering
// ---------------------------------------------------------------------------

/// Frozen alternation rule: odd iterations run Groth16 first, even iterations
/// run the Halo2-derived backend first. The label is a pure function of the
/// iteration index so both probes and the summarizer agree without coordination.
pub fn order_for_iteration(iteration: u64) -> &'static str {
    if iteration % 2 == 1 {
        "G_first"
    } else {
        "H_first"
    }
}

// ---------------------------------------------------------------------------
// Timestamps (std-only UTC ISO-8601, millisecond precision)
// ---------------------------------------------------------------------------

fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = if month <= 2 { year + 1 } else { year };
    (year, month, day)
}

/// Format a `SystemTime` as `YYYY-MM-DDThh:mm:ss.mmmZ`.
pub fn utc_iso8601(time: SystemTime) -> String {
    let since_epoch = match time.duration_since(UNIX_EPOCH) {
        Ok(d) => d,
        Err(_) => return "NOT_MEASURED".to_string(),
    };
    let secs = since_epoch.as_secs();
    let millis = since_epoch.subsec_millis();
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        year,
        month,
        day,
        rem / 3_600,
        (rem % 3_600) / 60,
        rem % 60,
        millis
    )
}

/// Current UTC timestamp in ISO-8601 form.
pub fn utc_now() -> String {
    utc_iso8601(SystemTime::now())
}

/// Compact UTC stamp suitable for a run identifier, e.g. `20261212T101500Z`.
pub fn utc_compact_now() -> String {
    let iso = utc_now();
    format!("{}Z", iso[..19].replace(['-', ':'], ""))
}

// ---------------------------------------------------------------------------
// JSONL output
// ---------------------------------------------------------------------------

/// Line-oriented JSON writer that flushes every row, so partial runs still
/// leave usable evidence on disk.
pub struct JsonlOut {
    file: BufWriter<File>,
}

impl JsonlOut {
    pub fn create<P: AsRef<Path>>(path: P) -> std::io::Result<Self> {
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)?;
        Ok(Self {
            file: BufWriter::new(file),
        })
    }

    pub fn append(&mut self, row: serde_json::Value) -> std::io::Result<()> {
        let line = serde_json::to_string(&row).expect("row must serialize");
        self.file.write_all(line.as_bytes())?;
        self.file.write_all(b"\n")?;
        self.file.flush()
    }
}

/// One recorded timing sample.
///
/// `cohort` distinguishes the two execution cohorts. Formal statistics in the
/// report use `interleaved` only; `separate_process` is kept on disk as a
/// supplementary cohort and is never merged with the interleaved rows.
#[allow(clippy::too_many_arguments)]
pub fn sample_row(
    run_id: &str,
    backend: &str,
    metric: &str,
    iteration: u64,
    cohort: &str,
    position_in_iteration: Option<u64>,
    value_ns: Option<u64>,
    success: bool,
    error: Option<&str>,
    boundary: &str,
) -> serde_json::Value {
    serde_json::json!({
        "kind": "sample",
        "experiment_id": EXPERIMENT_ID,
        "relation_id": RELATION_ID,
        "run_id": run_id,
        "backend": backend,
        "metric": metric,
        "iteration": iteration,
        "cohort": cohort,
        "position_in_iteration": position_in_iteration,
        "order": order_for_iteration(iteration),
        "timestamp_utc": utc_now(),
        "value_ns": value_ns,
        "success": success,
        "error": error,
        "boundary": boundary,
    })
}

/// A one-shot measurement (setup / SRS setup): recorded with n = 1 and marked
/// explicitly so the summarizer never pretends it carries 30 samples.
#[allow(clippy::too_many_arguments)]
pub fn one_shot_row(
    run_id: &str,
    backend: &str,
    metric: &str,
    cohort: &str,
    value_ns: Option<u64>,
    success: bool,
    error: Option<&str>,
    boundary: &str,
) -> serde_json::Value {
    serde_json::json!({
        "kind": "one_shot",
        "experiment_id": EXPERIMENT_ID,
        "relation_id": RELATION_ID,
        "run_id": run_id,
        "backend": backend,
        "metric": metric,
        "iteration": 0,
        "cohort": cohort,
        "position_in_iteration": null,
        "order": null,
        "timestamp_utc": utc_now(),
        "value_ns": value_ns,
        "success": success,
        "error": error,
        "boundary": boundary,
        "sample_count_note": "measured once per protocol; not a 30-sample metric",
    })
}

/// A metric that this backend cannot expose under the protocol. Recorded with
/// `value_ns: null` and an explicit reason instead of a surrogate number.
pub fn not_measured_row(
    run_id: &str,
    backend: &str,
    metric: &str,
    cohort: &str,
    reason: &str,
) -> serde_json::Value {
    serde_json::json!({
        "kind": "not_measured",
        "experiment_id": EXPERIMENT_ID,
        "relation_id": RELATION_ID,
        "run_id": run_id,
        "backend": backend,
        "metric": metric,
        "iteration": 0,
        "cohort": cohort,
        "position_in_iteration": null,
        "order": null,
        "timestamp_utc": utc_now(),
        "value_ns": null,
        "status": "NOT_MEASURED",
        "reason": reason,
    })
}

/// An artifact size / shape record (bytes, rows, columns).
#[allow(clippy::too_many_arguments)]
pub fn artifact_row(
    run_id: &str,
    backend: &str,
    cohort: &str,
    artifact: &str,
    value: serde_json::Value,
    unit: &str,
    note: &str,
) -> serde_json::Value {
    serde_json::json!({
        "kind": "artifact",
        "experiment_id": EXPERIMENT_ID,
        "relation_id": RELATION_ID,
        "run_id": run_id,
        "backend": backend,
        "cohort": cohort,
        "artifact": artifact,
        "value": value,
        "unit": unit,
        "timestamp_utc": utc_now(),
        "note": note,
    })
}

// ---------------------------------------------------------------------------
// Frozen V0–V7 corpus
//
// Copied verbatim from `experiments/halo2_o2_relation/src/lib.rs`
// (`vector_witness`) so this crate never depends on a mutable helper and the
// original crate is left untouched. The deltas are the frozen O2 vectors used
// by `experiments/halo2_o2_relation/tests/o2_equivalence.rs`.
// ---------------------------------------------------------------------------

pub const VECTOR_NAMES: [&str; 8] = ["V0", "V1", "V2", "V3", "V4", "V5", "V6", "V7"];

pub fn vector_witness(name: &str) -> Ac1Witness {
    let mut w = agent_iam_zkp_ac1::ac1_witness::valid_witness();
    match name {
        "V0" | "base" => {}
        "V1" | "rho_req_plus1" => w.rho_req += Scalar::from(1u64),
        "V2" | "rho_tag_plus1" => w.rho_tag += Scalar::from(1u64),
        "V3" | "identity_blinding_plus1" => w.identity_blinding += Scalar::from(1u64),
        "V4" | "holder_secret_plus1" => w.holder_secret += Scalar::from(1u64),
        "V5" | "anchor_tag_plus1" => w.anchor_tag += Scalar::from(1u64),
        "V6" | "op2_authorized" => {
            w.authorized_op = Scalar::from(2u64);
            w.op = Scalar::from(2u64);
        }
        "V7" | "target2_authorized" => {
            w.authorized_target = Scalar::from(2u64);
            w.target = Scalar::from(2u64);
        }
        other => panic!("unknown O2 vector {other}"),
    }
    w
}

/// Frozen public-input names, in the order both backends expose them.
pub const PUBLIC_INPUT_NAMES: [&str; 5] = [
    "approval_tag",
    "request_commit",
    "policy_version",
    "op_digest",
    "nullifier",
];

/// Resolve the output directory from argv\[1\], defaulting to `results/raw`.
pub fn output_dir() -> std::path::PathBuf {
    std::env::args()
        .nth(1)
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("results/raw"))
}

/// Deterministic RNG seeds, frozen by the protocol so reruns are comparable.
pub const SEED_GROTH16_SETUP: u64 = 0x5036_4531_4753_4554;
pub const SEED_GROTH16_WRONG_SETUP: u64 = 0x5036_4531_4757_524f;
pub const SEED_GROTH16_PROVE_BASE: u64 = 0x5036_4531_4750_0000;
pub const SEED_HALO2_SRS: u64 = 0x5036_4531_4853_5253;
pub const SEED_HALO2_SRS_WRONG: u64 = 0x5036_4531_4857_524f;
pub const SEED_HALO2_PROVE_BASE: u64 = 0x5036_4531_4850_0000;
