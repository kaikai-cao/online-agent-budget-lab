//! P2.4.2 — PLONK implementation of the frozen O2 / AC-1 relation.
//!
//! This crate is additive. It reuses the frozen Arkworks 0.5 witness and
//! native public-input helpers, and expresses the same algebraic relation with
//! the vanilla PLONK gate of the pinned `catmcgee/rust-plonk` backend.

use agent_iam_zkp::relation::{poseidon_parameters, Scalar};
use agent_iam_zkp_ac1::ac1_public_inputs::Ac1PublicInputs;
use agent_iam_zkp_ac1::ac1_relation::domain_fr;
use agent_iam_zkp_ac1::ac1_witness::Ac1Witness;
use agent_iam_zkp_ac1_perf::opt_identity_direct::public_inputs_from_witness;
use ark_ff::One;
use plonk::{Circuit, Variable};

pub const PLONK_O2_RELATION_ID: &str = "p2-3-2-2-b-ac1-identity-direct-v1";
pub const PLONK_BACKEND_COMMIT: &str = "b4a219942e904b56d617b42720f19a3adf48f943";

pub type PlonkCircuit = Circuit<Scalar>;

/// Poseidon sponge gadget over vanilla PLONK gates.
///
/// It follows the frozen Arkworks 0.5 sponge order: absorb into rate lanes,
/// permute after each full rate chunk, permute once before squeezing, and
/// return the first rate element (`state[capacity]`).
pub struct PoseidonGadget {
    rate: usize,
    capacity: usize,
    full_rounds: usize,
    partial_rounds: usize,
    ark: Vec<Vec<Scalar>>,
    mds: Vec<Vec<Scalar>>,
}

impl PoseidonGadget {
    pub fn from_frozen_params() -> Self {
        let params = poseidon_parameters();
        assert_eq!(params.alpha, 17, "frozen O2 Poseidon alpha must be 17");
        Self {
            rate: params.rate,
            capacity: params.capacity,
            full_rounds: params.full_rounds,
            partial_rounds: params.partial_rounds,
            ark: params.ark.clone(),
            mds: params.mds.clone(),
        }
    }

    /// x^17 with five multiplication gates.
    fn s_box(c: &mut PlonkCircuit, x: Variable) -> Variable {
        let x2 = c.mul(x, x);
        let x4 = c.mul(x2, x2);
        let x8 = c.mul(x4, x4);
        let x16 = c.mul(x8, x8);
        c.mul(x16, x)
    }

    fn permute(&self, c: &mut PlonkCircuit, mut state: [Variable; 3]) -> [Variable; 3] {
        let rounds = self.full_rounds + self.partial_rounds;
        let half_full = self.full_rounds / 2;
        for round in 0..rounds {
            for i in 0..3 {
                state[i] = c.add_const(state[i], self.ark[round][i]);
            }
            let is_full = round < half_full || round >= half_full + self.partial_rounds;
            if is_full {
                for i in 0..3 {
                    state[i] = Self::s_box(c, state[i]);
                }
            } else {
                state[0] = Self::s_box(c, state[0]);
            }
            let mut next = [Variable::ZERO; 3];
            for i in 0..3 {
                let term0 = c.mul_const(state[0], self.mds[i][0]);
                let term1 = c.mul_const(state[1], self.mds[i][1]);
                let term2 = c.mul_const(state[2], self.mds[i][2]);
                let acc01 = c.add(term0, term1);
                next[i] = c.add(acc01, term2);
            }
            state = next;
        }
        state
    }

    pub fn hash(&self, c: &mut PlonkCircuit, values: &[Variable]) -> Variable {
        assert_eq!(self.rate, 2, "frozen O2 Poseidon rate must be 2");
        assert_eq!(self.capacity, 1, "frozen O2 Poseidon capacity must be 1");

        let mut state = [Variable::ZERO, Variable::ZERO, Variable::ZERO];
        let mut idx = 0usize;
        while idx < values.len() {
            let take = std::cmp::min(self.rate, values.len() - idx);
            for j in 0..take {
                state[self.capacity + j] = c.add(state[self.capacity + j], values[idx + j]);
            }
            idx += take;
            if take == self.rate {
                state = self.permute(c, state);
            }
        }
        // Arkworks squeeze always permutes from Absorbing mode.
        state = self.permute(c, state);
        state[self.capacity]
    }
}

fn domain_var(c: &mut PlonkCircuit, domain: &str) -> Variable {
    c.constant(domain_fr(domain))
}

/// Build the frozen O2 relation as a vanilla PLONK circuit.
pub fn build_o2_circuit(witness: &Ac1Witness, public: &Ac1PublicInputs) -> PlonkCircuit {
    let mut c = PlonkCircuit::new();
    let one = c.constant(Scalar::one());
    let zero = Variable::ZERO;

    // Public inputs are allocated first and in frozen order.
    let approval_tag_pub = c.public_input(public.approval_tag);
    let request_commit_pub = c.public_input(public.request_commit);
    let policy_version_pub = c.public_input(public.policy_version);
    let op_digest_pub = c.public_input(public.op_digest);
    let nullifier_pub = c.public_input(public.nullifier);

    // 23 private witness fields in frozen order.
    let member_id = c.alloc(witness.member_id);
    let group_id = c.alloc(witness.group_id);
    let tenant_id = c.alloc(witness.tenant_id);
    let provider_id = c.alloc(witness.provider_id);
    let client_id = c.alloc(witness.client_id);
    let identity_blinding = c.alloc(witness.identity_blinding);
    let clearance = c.alloc(witness.clearance);
    let bit0 = c.alloc(witness.bit0);
    let bit1 = c.alloc(witness.bit1);
    let bit2 = c.alloc(witness.bit2);
    let attribute_blinding = c.alloc(witness.attribute_blinding);
    let authorized_op = c.alloc(witness.authorized_op);
    let authorized_target = c.alloc(witness.authorized_target);
    let approval_digest_fr = c.alloc(witness.approval_digest_fr);
    let approval_nonce = c.alloc(witness.approval_nonce);
    let holder_secret = c.alloc(witness.holder_secret);
    let holder_blinding = c.alloc(witness.holder_blinding);
    let request_ref = c.alloc(witness.request_ref);
    let rho_req = c.alloc(witness.rho_req);
    let rho_tag = c.alloc(witness.rho_tag);
    let anchor_tag = c.alloc(witness.anchor_tag);
    let op = c.alloc(witness.op);
    let target = c.alloc(witness.target);

    // Policy v1: real in-circuit constraints, not native-only constants.
    c.assert_equal(policy_version_pub, one);
    c.assert_bool(bit0);
    c.assert_bool(bit1);
    c.assert_bool(bit2);
    let b1x2 = c.mul_const(bit1, Scalar::from(2u64));
    let b2x4 = c.mul_const(bit2, Scalar::from(4u64));
    let b01 = c.add(bit0, b1x2);
    let reconstructed = c.add(b01, b2x4);
    c.assert_equal(reconstructed, clearance);
    let not_bit1 = c.sub(one, bit1);
    let not_bit2 = c.sub(one, bit2);
    let nb2_b1 = c.mul(not_bit2, bit1);
    let case3 = c.mul(nb2_b1, bit0);
    let case45 = c.mul(bit2, not_bit1);
    let cases = c.add(case3, case45);
    c.assert_equal(cases, one);

    let two = c.constant(Scalar::from(2u64));
    let three = c.constant(Scalar::from(3u64));
    let op_m1 = c.sub(op, one);
    let op_m2 = c.sub(op, two);
    let op_poly = c.mul(op_m1, op_m2);
    c.assert_equal(op_poly, zero);
    let t_m1 = c.sub(target, one);
    let t_m2 = c.sub(target, two);
    let t_m3 = c.sub(target, three);
    let t12 = c.mul(t_m1, t_m2);
    let t_poly = c.mul(t12, t_m3);
    c.assert_equal(t_poly, zero);
    c.assert_equal(op, authorized_op);
    c.assert_equal(target, authorized_target);

    let poseidon = PoseidonGadget::from_frozen_params();

    let d_attribute = domain_var(&mut c, "AC1_ATTRIBUTE_COMMIT_V1");
    let attribute_commit = poseidon.hash(
        &mut c,
        &[d_attribute, clearance, attribute_blinding],
    );

    let d_holder = domain_var(&mut c, "AC1_HOLDER_COMMIT_V1");
    let holder_commit = poseidon.hash(&mut c, &[d_holder, holder_secret, holder_blinding]);

    let d_request = domain_var(&mut c, "AC1_REQUEST_COMMIT_V1");
    let request_commit = poseidon.hash(&mut c, &[d_request, request_ref, rho_req]);

    let d_approval_digest = domain_var(&mut c, "AC1_APPROVAL_DIGEST_V1");
    let ad = poseidon.hash(
        &mut c,
        &[
            d_approval_digest,
            approval_digest_fr,
            member_id,
            group_id,
            tenant_id,
            provider_id,
            client_id,
            identity_blinding,
            attribute_commit,
            holder_commit,
            authorized_op,
            authorized_target,
            approval_nonce,
            policy_version_pub,
            request_commit,
        ],
    );

    let d_approval = domain_var(&mut c, "AC1_APPROVAL_TAG_V1");
    let approval_tag = poseidon.hash(&mut c, &[d_approval, ad, rho_tag]);

    let d_operation = domain_var(&mut c, "AC1_OP_DIGEST_V1");
    let op_digest = poseidon.hash(
        &mut c,
        &[d_operation, op, target, request_commit, anchor_tag],
    );

    let d_nullifier = domain_var(&mut c, "AC1_NULLIFIER_V1");
    let nullifier = poseidon.hash(&mut c, &[d_nullifier, approval_nonce, holder_secret]);

    c.assert_equal(request_commit, request_commit_pub);
    c.assert_equal(approval_tag, approval_tag_pub);
    c.assert_equal(op_digest, op_digest_pub);
    c.assert_equal(nullifier, nullifier_pub);
    c
}

/// Public inputs for a witness from the frozen native O2 helper.
pub fn expected_public(witness: &Ac1Witness) -> Ac1PublicInputs {
    public_inputs_from_witness(witness)
}

/// Witness variants V0–V7 from the frozen specification.
pub fn vector_witness(name: &str) -> Ac1Witness {
    let base = agent_iam_zkp_ac1::ac1_witness::valid_witness();
    let mut w = base.clone();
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

pub const VECTOR_NAMES: [&str; 8] = [
    "V0", "V1", "V2", "V3", "V4", "V5", "V6", "V7",
];
