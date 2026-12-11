//! Shared helpers for the P5 benchmark binaries.

use agent_iam_zkp::relation::Scalar;
use ark_ff::PrimeField;
use p2_5_2_private_invocation_proof::witness::Witness;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;

pub const BASE_TAG: u128 = 0x0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f;
/// The circuit enforces `delegation.quota <= parent_quota` (default 1000),
/// and `cost <= quota`. 100 measured calls plus 5 warm-ups must fit in budget.
pub const E2_QUOTA: u64 = 1000;
pub const E2_COST: u64 = 9;

pub fn base_witness(quota: u64, cost: u64) -> Witness {
    let mut witness = Witness::valid();
    witness.delegation.quota = quota;
    witness.cost = cost;
    witness
}

pub fn args_for(index: usize) -> [u64; 5] {
    [11, 22, 33, 44, 55 + (index as u64 % 1000)]
}

pub fn operation_tag(index: usize) -> u128 {
    BASE_TAG + index as u128
}

pub fn decimal(value: &Scalar) -> String {
    value.into_bigint().to_string()
}

#[allow(dead_code)]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

pub fn emit(metric: &str, value_us: f64) {
    println!("{}", json!({ "metric": metric, "us": value_us }));
}

pub fn write_public_inputs(path: &Path, values: &[String]) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(&json!({ "public_inputs": values }))
        .map_err(|e| e.to_string())?;
    fs::write(path, bytes).map_err(|e| e.to_string())
}
