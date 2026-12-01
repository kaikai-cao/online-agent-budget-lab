//! P2.5.1-B.3.1.1 — Groth16 circuit feasibility spike.
//!
//! This crate is an isolated experimental crate. It validates native/gadget
//! Poseidon conformance, u64 range and checked-subtraction gadgets, and a
//! minimal path-edge membership gadget. It deliberately does not implement a
//! full 255-level SMT, batch update, budget transition, or a production circuit.

pub mod circuit;
pub mod native;
