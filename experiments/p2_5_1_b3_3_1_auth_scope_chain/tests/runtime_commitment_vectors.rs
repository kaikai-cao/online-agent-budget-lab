//! Fixed cross-language vectors for Runtime Agent/Resource commitments
//! (I1.3-C-004-001).
//!
//! These tests call the real native helpers `agent_commit` / `resource_commit`
//! and compare their 32-byte big-endian canonical Fr encoding against vectors
//! that the Python implementation must reproduce byte-for-byte.

use ark_bls12_381::Fr;
use ark_ff::{BigInteger, PrimeField};
use p2_5_1_b3_3_1_auth_scope_chain::native::{
    agent_commit, resource_commit, DOMAIN_RESOURCE_COMMIT,
};

const AGENT_DOMAIN: &str = "P2_5_1_AGENT_COMMIT_V1";

fn be_hex(value: Fr) -> String {
    let bytes = value.into_bigint().to_bytes_be();
    assert_eq!(bytes.len(), 32, "Fr must encode to 32 bytes");
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn agent_commit_matches_frozen_vectors() {
    for (label, expected) in [
        (
            "agent-007",
            "1b63ec70d281be0afc1965a53b3b9f63b257cabaaa7cb3e29680d92463720fed",
        ),
        (
            "agent-\u{03b1}",
            "4dcd87fb1fea83756e69e17fcbfffccfae929fce7b16075b33c9e3ee1f2218c8",
        ),
    ] {
        assert_eq!(be_hex(agent_commit(label)), expected, "{label}");
    }
}

#[test]
fn resource_commit_matches_frozen_vectors() {
    for (label, expected) in [
        (
            "resource://vault/customer-records",
            "1b7b61c96ce95488ec39025d8b24179ef4cdb90bc6b5300d097fcc609927fbb1",
        ),
        (
            "resource-001",
            "2ed85d66fc10d48536a039409a959a974ac1713ebfdc6861c66abb8814c6a857",
        ),
    ] {
        assert_eq!(be_hex(resource_commit(label)), expected, "{label}");
    }
}

#[test]
fn commitment_domains_are_frozen_and_separated() {
    assert_eq!(AGENT_DOMAIN, "P2_5_1_AGENT_COMMIT_V1");
    assert_eq!(DOMAIN_RESOURCE_COMMIT, "OA-RT-RESOURCE-v1");
    assert_ne!(AGENT_DOMAIN, DOMAIN_RESOURCE_COMMIT);
    // The same identifier under the two domains must not collide.
    assert_ne!(agent_commit("shared-id"), resource_commit("shared-id"));
}

#[test]
fn commitments_are_deterministic_and_identifier_sensitive() {
    assert_eq!(agent_commit("agent-007"), agent_commit("agent-007"));
    assert_eq!(
        resource_commit("resource-001"),
        resource_commit("resource-001")
    );
    assert_ne!(agent_commit("agent-007"), agent_commit("agent-008"));
    assert_ne!(
        resource_commit("resource-001"),
        resource_commit("resource-002")
    );
}
