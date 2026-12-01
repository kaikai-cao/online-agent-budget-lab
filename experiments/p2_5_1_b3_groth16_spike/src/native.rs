//! Native B.1 encoding helpers for the P2.5.1-B.3.1.1 feasibility spike.
//!
//! This module is a native reference implementation only. It does not prove
//! anything in a circuit and does not validate raw UTF-8 sorting or duplicate
//! edge IDs; those checks remain host-side responsibilities under B.1/B.3.0.

use ark_bls12_381::Fr;
use ark_crypto_primitives::sponge::poseidon::{
    find_poseidon_ark_and_mds, PoseidonConfig, PoseidonSponge,
};
use ark_crypto_primitives::sponge::{CryptographicSponge, FieldBasedCryptographicSponge};
use ark_ff::PrimeField;
use sha2::{Digest, Sha256};
use std::str::FromStr;

pub type Scalar = Fr;

pub const DOMAIN_ID: &str = "P2_5_1_ID_V1";
pub const DOMAIN_STATE_ACCOUNT: &str = "P2_5_1_STATE_ACCOUNT_V1";
pub const DOMAIN_EDGE_SET: &str = "P2_5_1_EDGE_SET_V1";
pub const DOMAIN_ALLOCATION_STATE: &str = "P2_5_1_ALLOCATION_STATE_V1";

pub const ACCOUNT_STATUS_ACTIVE: u64 = 1;
pub const ACCOUNT_STATUS_FROZEN: u64 = 2;
pub const ACCOUNT_STATUS_CLOSED: u64 = 3;

pub const EDGE_STATUS_ACTIVE: u64 = 1;
pub const EDGE_STATUS_PENDING: u64 = 2;
pub const EDGE_STATUS_SUSPENDED: u64 = 3;
pub const EDGE_STATUS_EXPIRED: u64 = 4;
pub const EDGE_STATUS_REVOKED: u64 = 5;
pub const EDGE_STATUS_CLOSED_RECLAIMED: u64 = 6;

pub const TV1_STATE_COMMIT_DEC: &str =
    "18912840317538739577424479416131682824097310760032223732903286481774386327848";
pub const TV1_EDGE_SET_COMMIT_DEC: &str =
    "32197595840327656795957200049275500218507528967654611003787492994435081491792";
pub const TV1_ALLOCATION_STATE_COMMIT_DEC: &str =
    "24418152768489073143006486419461776852448634047983966200634009743903238390740";

/// Parse a canonical decimal field element used by the B.1 report.
pub fn fr_dec(value: &str) -> Scalar {
    Scalar::from_str(value).expect("decimal value must be a valid BLS12-381 Fr")
}

/// Frozen B.1 Poseidon parameter family: BLS12-381 Fr, rate 2, capacity 1,
/// 8 full rounds, 57 partial rounds, alpha 17, skip_matrices 0.
pub fn poseidon_parameters() -> PoseidonConfig<Scalar> {
    let rate = 2usize;
    let capacity = 1usize;
    let full_rounds = 8usize;
    let partial_rounds = 57usize;
    let alpha = 17u64;
    let skip_matrices = 0u64;
    let (ark, mds) = find_poseidon_ark_and_mds::<Scalar>(
        Scalar::MODULUS_BIT_SIZE as u64,
        rate,
        full_rounds as u64,
        partial_rounds as u64,
        skip_matrices,
    );
    PoseidonConfig::new(full_rounds, partial_rounds, alpha, mds, ark, rate, capacity)
}

/// Native Poseidon call used by B.1: absorb all inputs in order, squeeze one Fr.
pub fn poseidon_hash_native(values: &[Scalar]) -> Scalar {
    let params = poseidon_parameters();
    let mut sponge = PoseidonSponge::<Scalar>::new(&params);
    sponge.absorb(&values.to_vec());
    sponge.squeeze_native_field_elements(1)[0]
}

/// Domain tags are absorbed as their raw ASCII bytes interpreted little-endian.
pub fn domain_fr(domain: &str) -> Scalar {
    Scalar::from_le_bytes_mod_order(domain.as_bytes())
}

/// B.1 string-ID mapping: SHA256(domain || 0x00 || value_utf8) to Fr.
/// Raw UTF-8 bytes are used; no Unicode normalization or case folding.
pub fn hash_to_fr(domain: &str, value: &str) -> Scalar {
    let mut hasher = Sha256::new();
    hasher.update(domain.as_bytes());
    hasher.update([0u8]);
    hasher.update(value.as_bytes());
    Scalar::from_le_bytes_mod_order(&hasher.finalize())
}

#[derive(Clone, Debug)]
pub struct AccountState {
    pub allocation_id: String,
    pub parent_id: Option<String>,
    pub a: u64,
    pub c: u64,
    pub d: u64,
    pub l: u64,
    pub q: u64,
    pub f: u64,
    pub r: u64,
    pub version: u64,
    pub epoch: u64,
    pub status: u64,
}

impl AccountState {
    /// The 15 Poseidon inputs frozen by B.1 §3.1.
    pub fn poseidon_inputs(&self) -> Vec<Scalar> {
        let (parent_present, parent_id) = match &self.parent_id {
            Some(id) => (Scalar::from(1u64), hash_to_fr(DOMAIN_ID, id)),
            None => (Scalar::from(0u64), Scalar::from(0u64)),
        };
        vec![
            domain_fr(DOMAIN_STATE_ACCOUNT),
            Scalar::from(1u64),
            hash_to_fr(DOMAIN_ID, &self.allocation_id),
            parent_present,
            parent_id,
            Scalar::from(self.a),
            Scalar::from(self.c),
            Scalar::from(self.d),
            Scalar::from(self.l),
            Scalar::from(self.q),
            Scalar::from(self.f),
            Scalar::from(self.r),
            Scalar::from(self.version),
            Scalar::from(self.epoch),
            Scalar::from(self.status),
        ]
    }

    pub fn commit(&self) -> Scalar {
        poseidon_hash_native(&self.poseidon_inputs())
    }
}

#[derive(Clone, Debug)]
pub struct Edge {
    pub edge_id: String,
    pub child_id: String,
    pub status: u64,
    pub version: u64,
    pub closed_present: bool,
    pub closed_version: u64,
}

impl Edge {
    /// Six B.1 per-edge Fr fields. `parent_id` is an array-level field and is
    /// deliberately not repeated here.
    pub fn poseidon_inputs(&self) -> [Scalar; 6] {
        [
            hash_to_fr(DOMAIN_ID, &self.edge_id),
            hash_to_fr(DOMAIN_ID, &self.child_id),
            Scalar::from(self.status),
            Scalar::from(self.version),
            Scalar::from(if self.closed_present { 1u64 } else { 0u64 }),
            Scalar::from(if self.closed_present {
                self.closed_version
            } else {
                0
            }),
        ]
    }
}

#[derive(Clone, Debug)]
pub struct EdgeSet {
    pub parent_id: String,
    pub edges: Vec<Edge>,
}

impl EdgeSet {
    /// B.1 §3.2 inputs. This function assumes the caller already supplied a
    /// B.1-canonical Fr array; it does not sort or de-duplicate raw IDs.
    pub fn poseidon_inputs(&self) -> Vec<Scalar> {
        let mut inputs = vec![
            domain_fr(DOMAIN_EDGE_SET),
            Scalar::from(1u64),
            hash_to_fr(DOMAIN_ID, &self.parent_id),
            Scalar::from(self.edges.len() as u64),
        ];
        for edge in &self.edges {
            inputs.extend_from_slice(&edge.poseidon_inputs());
        }
        inputs
    }

    pub fn commit(&self) -> Scalar {
        poseidon_hash_native(&self.poseidon_inputs())
    }
}

/// B.1 §3.4 derived commitment.
pub fn allocation_state_commit(
    allocation_id: &str,
    state_commit: Scalar,
    edge_set_commit: Scalar,
) -> Scalar {
    poseidon_hash_native(&[
        domain_fr(DOMAIN_ALLOCATION_STATE),
        Scalar::from(1u64),
        hash_to_fr(DOMAIN_ID, allocation_id),
        state_commit,
        edge_set_commit,
    ])
}

pub fn tv1_account() -> AccountState {
    AccountState {
        allocation_id: "root/agent-A/child-B".to_string(),
        parent_id: Some("root/agent-A".to_string()),
        a: 100,
        c: 30,
        d: 10,
        l: 50,
        q: 20,
        f: 15,
        r: 5,
        version: 12,
        epoch: 1000,
        status: ACCOUNT_STATUS_ACTIVE,
    }
}

pub fn tv1_edge_set() -> EdgeSet {
    EdgeSet {
        // B.1 TV1 reference generator calls edge_inputs(base.id, ...), i.e. the
        // edge-set array parent field is the account whose child edges are
        // committed: root/agent-A/child-B.
        parent_id: "root/agent-A/child-B".to_string(),
        edges: vec![Edge {
            edge_id: "edge-a-b".to_string(),
            child_id: "root/agent-A/child-B".to_string(),
            status: EDGE_STATUS_ACTIVE,
            version: 7,
            closed_present: false,
            closed_version: 0,
        }],
    }
}

pub fn tv1_edge_set_two() -> EdgeSet {
    EdgeSet {
        parent_id: "root/agent-A/child-B".to_string(),
        edges: vec![
            Edge {
                edge_id: "edge-a-b".to_string(),
                child_id: "root/agent-A/child-B".to_string(),
                status: EDGE_STATUS_ACTIVE,
                version: 7,
                closed_present: false,
                closed_version: 0,
            },
            Edge {
                edge_id: "edge-a-c".to_string(),
                child_id: "root/agent-A/child-C".to_string(),
                status: EDGE_STATUS_ACTIVE,
                version: 3,
                closed_present: false,
                closed_version: 0,
            },
        ],
    }
}
