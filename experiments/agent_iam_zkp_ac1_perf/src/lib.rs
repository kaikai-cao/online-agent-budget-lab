//! P2.3.2.2-B: AC-1 constraint profiling, randomization tests and
//! data-driven optimization experiments. A-stage sources are read-only.

pub mod bench;
pub mod opt_identity_direct;
pub mod opt_policy_poly;
pub mod profiling;

pub const AC1_PERF_RELATION_PREFIX: &str = "p2-3-2-2-b-ac1-perf";
pub const AC1_PERF_SCHEMA_VERSION: &str = "ac1-performance-v1";
