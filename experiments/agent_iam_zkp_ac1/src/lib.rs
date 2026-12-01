//! P2.3.2.2-A: AC-1 minimal Groth16 relation on BLS12-381.
//!
//! This crate is intentionally separate from `agent_iam_zkp` (P2.1.1).
//! It reuses the same Arkworks versions, curve and Poseidon implementation,
//! but defines a new relation and therefore requires a new setup.

pub mod ac1_circuit;
pub mod ac1_io;
pub mod ac1_public_inputs;
pub mod ac1_relation;
pub mod ac1_witness;

pub const AC1_RELATION_ID: &str = "p2-3-2-2-a-ac1-v1";
pub const AC1_SCHEMA_VERSION: &str = "ac1-relation-v1";
pub const AC1_CURVE: &str = "BLS12-381";
pub const AC1_ARKWORKS_VERSION: &str = "0.5.0";
