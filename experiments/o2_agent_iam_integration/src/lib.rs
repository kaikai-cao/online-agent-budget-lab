//! P2.3.2.3 — O2 Groth16 × Agent IAM execution-chain integration adapter.
//!
//! This crate is deliberately additive. It reuses the frozen A/B/B.1/B.1.1
//! Groth16 relation and the frozen IAM integration modules through path
//! dependencies, but does not modify any frozen project.

pub mod ac1_anchor;
pub mod ac1_bridge;
pub mod tags;
pub mod verifier_config;

pub const PHASE_ID: &str = "p2-3-2-3-o2-agent-iam-integration";
pub const O2_RELATION_ID: &str = agent_iam_zkp_ac1_perf::opt_identity_direct::RELATION_ID;
