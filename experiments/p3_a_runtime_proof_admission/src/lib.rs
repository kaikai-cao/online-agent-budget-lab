//! P3-A Runtime Proof Admission adapter.
//!
//! This crate only loads a verifying key, verifies a Groth16 proof and
//! exposes deterministic Poseidon parameters. It does not modify the P2-A
//! circuit and does not perform any runtime admission decision.

pub const ADAPTER_VERSION: &str = "p3-a-runtime-admission-v1";
pub const PI_COUNT: usize = 9;
