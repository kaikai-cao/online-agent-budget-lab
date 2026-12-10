//! P2.5.2-P2-A: R1 + R2 private invocation authorization circuit.

pub mod circuit;
pub mod commitments;
pub mod gadgets;
pub mod native;
pub mod public_inputs;
pub mod relation;
pub mod witness;

pub use public_inputs::PublicInputs;
pub use witness::{CredentialWitness, DelegationWitness, Slot, Witness};

pub const RELATION_ID: &str = "p2-5-2-private-invocation-v1";
pub const CURVE: &str = "BLS12-381";
pub const ARKWORKS_VERSION: &str = "0.5.0";
pub const CANONICALIZATION_VERSION: &str = "p252-invocation-v1";
