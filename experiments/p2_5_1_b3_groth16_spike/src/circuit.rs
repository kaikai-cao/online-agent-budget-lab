//! Minimal Arkworks R1CS gadgets for the P2.5.1-B.3.1.x spikes.
//!
//! Scope: Poseidon commitment conformance, u64 range/checked arithmetic over
//! private FpVar witnesses, and a small edge-membership circuit. Nothing here
//! is a complete P2.5.1 circuit.

use ark_crypto_primitives::sponge::constraints::CryptographicSpongeVar;
use ark_crypto_primitives::sponge::poseidon::constraints::PoseidonSpongeVar;
use ark_crypto_primitives::sponge::poseidon::PoseidonConfig;
use ark_ff::{Field, PrimeField};
use ark_r1cs_std::alloc::AllocVar;
use ark_r1cs_std::boolean::Boolean;
use ark_r1cs_std::eq::EqGadget;
use ark_r1cs_std::fields::fp::FpVar;
use ark_r1cs_std::fields::FieldVar;
use ark_r1cs_std::R1CSVar;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};

use crate::native::{
    allocation_state_commit, domain_fr, fr_dec, hash_to_fr, poseidon_hash_native,
    poseidon_parameters, AccountState, EdgeSet, Scalar, ACCOUNT_STATUS_ACTIVE,
    ACCOUNT_STATUS_CLOSED, ACCOUNT_STATUS_FROZEN, DOMAIN_ALLOCATION_STATE, DOMAIN_EDGE_SET,
    DOMAIN_STATE_ACCOUNT, EDGE_STATUS_ACTIVE,
};

/// Same PoseidonSpongeVar call pattern as the frozen Groth16/Arkworks line:
/// absorb all values in order, then squeeze exactly one field element.
pub fn poseidon_hash_var(
    cs: ConstraintSystemRef<Scalar>,
    params: &PoseidonConfig<Scalar>,
    values: &[FpVar<Scalar>],
) -> Result<FpVar<Scalar>, SynthesisError> {
    let mut sponge = PoseidonSpongeVar::<Scalar>::new(cs, params);
    sponge.absorb(&values.to_vec())?;
    let squeezed = sponge.squeeze_field_elements(1)?;
    Ok(squeezed[0].clone())
}

/// Generic commitment circuit: expected commitment is public, preimage values
/// are private witness. Used for TV1 native/gadget conformance.
#[derive(Clone, Debug)]
pub struct CommitmentCircuit {
    pub inputs: Vec<Scalar>,
    pub expected: Scalar,
}

impl ConstraintSynthesizer<Scalar> for CommitmentCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Scalar>) -> Result<(), SynthesisError> {
        let params = poseidon_parameters();
        let expected = FpVar::new_input(cs.clone(), || Ok(self.expected))?;
        let mut input_vars = Vec::with_capacity(self.inputs.len());
        for value in &self.inputs {
            input_vars.push(FpVar::new_witness(cs.clone(), || Ok(*value))?);
        }
        let computed = poseidon_hash_var(cs, &params, &input_vars)?;
        computed.enforce_equal(&expected)?;
        Ok(())
    }
}

/// Dedicated typed witness for the B.1 15-input account state commitment.
///
/// Unlike `CommitmentCircuit`, this circuit does not accept a pre-built array
/// of native Fr values. Every semantic field is allocated as its own R1CS
/// witness and is reused directly in the Poseidon input list.
#[derive(Clone, Debug)]
pub struct AccountStateCommitmentCircuit {
    pub allocation_id_fr: Scalar,
    pub parent_present: bool,
    pub parent_allocation_id_fr: Scalar,

    pub a: Scalar,
    pub c: Scalar,
    pub d: Scalar,
    pub l: Scalar,
    pub q: Scalar,
    pub f: Scalar,
    pub r: Scalar,

    pub version: Scalar,
    pub epoch: Scalar,
    pub status: Scalar,

    pub expected_commit: Scalar,
}

impl ConstraintSynthesizer<Scalar> for AccountStateCommitmentCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Scalar>) -> Result<(), SynthesisError> {
        let expected = FpVar::new_input(cs.clone(), || Ok(self.expected_commit))?;
        let zero = FpVar::constant(Scalar::from(0u64));
        let one = FpVar::constant(Scalar::from(1u64));

        let allocation_id = FpVar::new_witness(cs.clone(), || Ok(self.allocation_id_fr))?;
        let parent_present = Boolean::new_witness(cs.clone(), || Ok(self.parent_present))?;
        let parent_id = FpVar::new_witness(cs.clone(), || Ok(self.parent_allocation_id_fr))?;

        // B.1 optional parent encoding: (1 - parent_present) * parent_id = 0.
        let not_parent_present = one.clone() - FpVar::from(parent_present.clone());
        (not_parent_present * parent_id.clone()).enforce_equal(&zero)?;

        let a = FpVar::new_witness(cs.clone(), || Ok(self.a))?;
        let c = FpVar::new_witness(cs.clone(), || Ok(self.c))?;
        let d = FpVar::new_witness(cs.clone(), || Ok(self.d))?;
        let l = FpVar::new_witness(cs.clone(), || Ok(self.l))?;
        let q = FpVar::new_witness(cs.clone(), || Ok(self.q))?;
        let f = FpVar::new_witness(cs.clone(), || Ok(self.f))?;
        let r = FpVar::new_witness(cs.clone(), || Ok(self.r))?;
        let version = FpVar::new_witness(cs.clone(), || Ok(self.version))?;
        let epoch = FpVar::new_witness(cs.clone(), || Ok(self.epoch))?;
        let status = FpVar::new_witness(cs.clone(), || Ok(self.status))?;

        // Each range check operates on a clone of the same FpVar that is later
        // passed to Poseidon. There is no second witness array for semantics.
        let _ = enforce_u64_range_for_var(cs.clone(), a.clone(), None)?;
        let _ = enforce_u64_range_for_var(cs.clone(), c.clone(), None)?;
        let _ = enforce_u64_range_for_var(cs.clone(), d.clone(), None)?;
        let _ = enforce_u64_range_for_var(cs.clone(), l.clone(), None)?;
        let _ = enforce_u64_range_for_var(cs.clone(), q.clone(), None)?;
        let _ = enforce_u64_range_for_var(cs.clone(), f.clone(), None)?;
        let _ = enforce_u64_range_for_var(cs.clone(), r.clone(), None)?;
        let _ = enforce_u64_range_for_var(cs.clone(), version.clone(), None)?;
        let _ = enforce_u64_range_for_var(cs.clone(), epoch.clone(), None)?;

        // Account status enum: status ∈ {ACTIVE, FROZEN, CLOSED}.
        let status_product = (status.clone()
            - FpVar::constant(Scalar::from(ACCOUNT_STATUS_ACTIVE)))
            * (status.clone() - FpVar::constant(Scalar::from(ACCOUNT_STATUS_FROZEN)))
            * (status.clone() - FpVar::constant(Scalar::from(ACCOUNT_STATUS_CLOSED)));
        status_product.enforce_equal(&zero)?;

        // B.1 §3.1: exact 15-input order. Domain and schema are fixed constants;
        // every remaining field is the constrained witness defined above.
        let poseidon_inputs = vec![
            FpVar::constant(domain_fr(DOMAIN_STATE_ACCOUNT)),
            one,
            allocation_id,
            FpVar::from(parent_present),
            parent_id,
            a,
            c,
            d,
            l,
            q,
            f,
            r,
            version,
            epoch,
            status,
        ];
        let computed = poseidon_hash_var(cs, &poseidon_parameters(), &poseidon_inputs)?;
        computed.enforce_equal(&expected)?;
        Ok(())
    }
}

pub fn state_commitment_circuit(
    account: &AccountState,
    expected: Scalar,
) -> AccountStateCommitmentCircuit {
    let parent_present = account.parent_id.is_some();
    let parent_allocation_id_fr = account
        .parent_id
        .as_ref()
        .map(|id| hash_to_fr(crate::native::DOMAIN_ID, id))
        .unwrap_or_else(|| Scalar::from(0u64));
    AccountStateCommitmentCircuit {
        allocation_id_fr: hash_to_fr(crate::native::DOMAIN_ID, &account.allocation_id),
        parent_present,
        parent_allocation_id_fr,
        a: Scalar::from(account.a),
        c: Scalar::from(account.c),
        d: Scalar::from(account.d),
        l: Scalar::from(account.l),
        q: Scalar::from(account.q),
        f: Scalar::from(account.f),
        r: Scalar::from(account.r),
        version: Scalar::from(account.version),
        epoch: Scalar::from(account.epoch),
        status: Scalar::from(account.status),
        expected_commit: expected,
    }
}

pub fn edge_set_commitment_circuit(edge_set: &EdgeSet, expected: Scalar) -> CommitmentCircuit {
    CommitmentCircuit {
        inputs: edge_set.poseidon_inputs(),
        expected,
    }
}

/// B.1 TV1 allocation-state derived commitment circuit, kept as an additional
/// conformance check alongside the two required commitment circuits.
pub fn allocation_state_commitment_circuit(
    allocation_id: &str,
    account: &AccountState,
    edge_set: &EdgeSet,
    expected: Scalar,
) -> CommitmentCircuit {
    let state_commit = account.commit();
    let edge_commit = edge_set.commit();
    CommitmentCircuit {
        inputs: vec![
            domain_fr(crate::native::DOMAIN_ALLOCATION_STATE),
            Scalar::from(1u64),
            hash_to_fr(crate::native::DOMAIN_ID, allocation_id),
            state_commit,
            edge_commit,
        ],
        expected,
    }
}

pub fn u64_bits(value: u64) -> [bool; 64] {
    let mut bits = [false; 64];
    for (i, bit) in bits.iter_mut().enumerate() {
        *bit = ((value >> i) & 1u64) == 1u64;
    }
    bits
}

fn bits_from_fr(value: Scalar) -> [bool; 64] {
    let limb = value.into_bigint().as_ref()[0];
    u64_bits(limb)
}

/// Enforce that `value_var` has a canonical 64-bit decomposition.
///
/// `bits_override` exists only for negative tests that deliberately provide an
/// inconsistent decomposition. Without an override the first 64-bit limb of
/// the field value is used; a field element above u64::MAX then fails the
/// recomposition constraint.
pub fn enforce_u64_range_for_var(
    cs: ConstraintSystemRef<Scalar>,
    value_var: FpVar<Scalar>,
    bits_override: Option<[bool; 64]>,
) -> Result<[Boolean<Scalar>; 64], SynthesisError> {
    let bits = bits_override.unwrap_or_else(|| {
        value_var
            .value()
            .map(bits_from_fr)
            .unwrap_or_else(|_| u64_bits(0))
    });
    let mut bools = Vec::with_capacity(64);
    for bit in bits {
        bools.push(Boolean::new_witness(cs.clone(), || Ok(bit))?);
    }
    let mut recomposed = FpVar::constant(Scalar::from(0u64));
    for (i, bit) in bools.iter().enumerate() {
        let weight = FpVar::constant(Scalar::from(1u64 << i));
        recomposed = recomposed + FpVar::from(bit.clone()) * weight;
    }
    recomposed.enforce_equal(&value_var)?;
    let array: [Boolean<Scalar>; 64] = bools.try_into().expect("64 bits");
    Ok(array)
}

pub fn enforce_u64_range(
    cs: ConstraintSystemRef<Scalar>,
    value: Scalar,
    bits_override: Option<[bool; 64]>,
) -> Result<[Boolean<Scalar>; 64], SynthesisError> {
    let value_var = FpVar::new_witness(cs.clone(), || Ok(value))?;
    enforce_u64_range_for_var(cs, value_var, bits_override)
}

fn borrow_bits(a: u64, b: u64) -> [bool; 65] {
    let mut borrows = [false; 65];
    let mut borrow = 0u128;
    for i in 0..64 {
        borrows[i] = borrow == 1;
        let a_bit = ((a >> i) & 1u64) as u128;
        let b_bit = ((b >> i) & 1u64) as u128;
        borrow = u128::from(a_bit < (b_bit + borrow));
    }
    borrows[64] = borrow == 1;
    borrows
}

/// Bitwise subtraction with explicit borrow. The returned final borrow must be
/// constrained to false by the caller to obtain a checked u64 subtraction.
/// No field-level wraparound is accepted: every limb is Boolean-constrained and
/// the per-bit carry equation is enforced in R1CS.
pub fn sub_with_borrow_gadget(
    cs: ConstraintSystemRef<Scalar>,
    a: u64,
    b: u64,
    diff_override: Option<u64>,
    borrow_override: Option<[bool; 65]>,
) -> Result<([Boolean<Scalar>; 64], Boolean<Scalar>), SynthesisError> {
    let a_bits = u64_bits(a);
    let b_bits = u64_bits(b);
    let diff = diff_override.unwrap_or_else(|| a.wrapping_sub(b));
    let diff_bits = u64_bits(diff);
    let borrows = borrow_override.unwrap_or_else(|| borrow_bits(a, b));

    let mut diff_vars = Vec::with_capacity(64);
    for bit in diff_bits {
        diff_vars.push(Boolean::new_witness(cs.clone(), || Ok(bit))?);
    }
    let mut borrow_vars = Vec::with_capacity(65);
    for bit in borrows {
        borrow_vars.push(Boolean::new_witness(cs.clone(), || Ok(bit))?);
    }

    // A checked subtraction starts with borrow_in = 0 at the least
    // significant limb. Without this constraint a forged borrow chain can
    // satisfy every per-bit equation while claiming a wrong difference.
    borrow_vars[0].enforce_equal(&Boolean::constant(false))?;

    let zero = FpVar::constant(Scalar::from(0u64));
    let two = FpVar::constant(Scalar::from(2u64));
    for i in 0..64 {
        // a_i + 2*borrow_out = b_i + borrow_in + diff_i
        let lhs = FpVar::from(Boolean::new_constant(cs.clone(), a_bits[i])?)
            + FpVar::from(borrow_vars[i + 1].clone()) * two.clone();
        let rhs = FpVar::from(Boolean::new_constant(cs.clone(), b_bits[i])?)
            + FpVar::from(borrow_vars[i].clone())
            + FpVar::from(diff_vars[i].clone());
        (lhs - rhs).enforce_equal(&zero)?;
    }

    let array: [Boolean<Scalar>; 64] = diff_vars.try_into().expect("64 bits");
    Ok((array, borrow_vars[64].clone()))
}

fn scalar_u64_value(value: Scalar) -> u64 {
    value.into_bigint().as_ref()[0]
}

fn fp_var_u64_value(value: &FpVar<Scalar>) -> u64 {
    value.value().map(scalar_u64_value).unwrap_or_else(|_| 0u64)
}

fn carry_bits(a: u64, b: u64) -> [bool; 65] {
    let mut carries = [false; 65];
    let mut carry = 0u128;
    for i in 0..64 {
        carries[i] = carry == 1;
        let a_bit = ((a >> i) & 1u64) as u128;
        let b_bit = ((b >> i) & 1u64) as u128;
        carry = (a_bit + b_bit + carry) >> 1;
    }
    carries[64] = carry == 1;
    carries
}

fn allocate_65_bool_witnesses(
    cs: ConstraintSystemRef<Scalar>,
    bits: [bool; 65],
) -> Result<Vec<Boolean<Scalar>>, SynthesisError> {
    let mut vars = Vec::with_capacity(65);
    for bit in bits {
        vars.push(Boolean::new_witness(cs.clone(), || Ok(bit))?);
    }
    Ok(vars)
}

/// Generic checked u64 subtraction over private FpVar operands.
///
/// Both operands and the returned difference are range-constrained to canonical
/// u64 values. The borrow chain starts and ends at zero, so underflow and field
/// wraparound are rejected by R1CS rather than by host pre-checks.
pub fn sub_u64_var(
    cs: ConstraintSystemRef<Scalar>,
    a: FpVar<Scalar>,
    b: FpVar<Scalar>,
    diff_override: Option<u64>,
    borrow_override: Option<[bool; 65]>,
) -> Result<FpVar<Scalar>, SynthesisError> {
    let a_value = fp_var_u64_value(&a);
    let b_value = fp_var_u64_value(&b);
    let diff_value = diff_override.unwrap_or_else(|| a_value.wrapping_sub(b_value));
    let borrows = borrow_override.unwrap_or_else(|| borrow_bits(a_value, b_value));

    let a_bits = enforce_u64_range_for_var(cs.clone(), a, None)?;
    let b_bits = enforce_u64_range_for_var(cs.clone(), b, None)?;
    let diff_var = FpVar::new_witness(cs.clone(), || Ok(Scalar::from(diff_value)))?;
    let diff_bits = enforce_u64_range_for_var(cs.clone(), diff_var.clone(), None)?;
    let borrow_vars = allocate_65_bool_witnesses(cs.clone(), borrows)?;

    borrow_vars[0].enforce_equal(&Boolean::constant(false))?;
    borrow_vars[64].enforce_equal(&Boolean::constant(false))?;

    let zero = FpVar::constant(Scalar::from(0u64));
    let two = FpVar::constant(Scalar::from(2u64));
    for i in 0..64 {
        // a_i + 2*borrow_out = b_i + borrow_in + diff_i
        let lhs =
            FpVar::from(a_bits[i].clone()) + FpVar::from(borrow_vars[i + 1].clone()) * two.clone();
        let rhs = FpVar::from(b_bits[i].clone())
            + FpVar::from(borrow_vars[i].clone())
            + FpVar::from(diff_bits[i].clone());
        (lhs - rhs).enforce_equal(&zero)?;
    }

    Ok(diff_var)
}

/// Generic checked u64 addition over private FpVar operands.
///
/// Both operands and the returned sum are range-constrained to canonical u64
/// values. The carry chain starts and ends at zero, so u64 overflow and field
/// wraparound are rejected by R1CS.
pub fn add_u64_var(
    cs: ConstraintSystemRef<Scalar>,
    a: FpVar<Scalar>,
    b: FpVar<Scalar>,
    sum_override: Option<u64>,
    carry_override: Option<[bool; 65]>,
) -> Result<FpVar<Scalar>, SynthesisError> {
    let a_value = fp_var_u64_value(&a);
    let b_value = fp_var_u64_value(&b);
    let sum_value = sum_override.unwrap_or_else(|| a_value.wrapping_add(b_value));
    let carries = carry_override.unwrap_or_else(|| carry_bits(a_value, b_value));

    let a_bits = enforce_u64_range_for_var(cs.clone(), a, None)?;
    let b_bits = enforce_u64_range_for_var(cs.clone(), b, None)?;
    let sum_var = FpVar::new_witness(cs.clone(), || Ok(Scalar::from(sum_value)))?;
    let sum_bits = enforce_u64_range_for_var(cs.clone(), sum_var.clone(), None)?;
    let carry_vars = allocate_65_bool_witnesses(cs.clone(), carries)?;

    carry_vars[0].enforce_equal(&Boolean::constant(false))?;
    carry_vars[64].enforce_equal(&Boolean::constant(false))?;

    let zero = FpVar::constant(Scalar::from(0u64));
    let two = FpVar::constant(Scalar::from(2u64));
    for i in 0..64 {
        // a_i + b_i + carry_in = sum_i + 2*carry_out
        let lhs = FpVar::from(a_bits[i].clone())
            + FpVar::from(b_bits[i].clone())
            + FpVar::from(carry_vars[i].clone());
        let rhs =
            FpVar::from(sum_bits[i].clone()) + FpVar::from(carry_vars[i + 1].clone()) * two.clone();
        (lhs - rhs).enforce_equal(&zero)?;
    }

    Ok(sum_var)
}

/// Reusable x > 0 gadget for private u64 witness values.
///
/// The value is range-constrained first; a nonzero inverse witness then forces
/// x != 0 in R1CS. Host-side positivity checks are not sufficient here.
pub fn enforce_positive_u64_var(
    cs: ConstraintSystemRef<Scalar>,
    x: FpVar<Scalar>,
) -> Result<(), SynthesisError> {
    let x_value = x.value().unwrap_or_else(|_| Scalar::from(0u64));
    let inverse_value = x_value.inverse().unwrap_or_else(|| Scalar::from(0u64));
    let inverse = FpVar::new_witness(cs.clone(), || Ok(inverse_value))?;
    let _ = enforce_u64_range_for_var(cs.clone(), x.clone(), None)?;
    (x * inverse).enforce_equal(&FpVar::constant(Scalar::from(1u64)))?;
    Ok(())
}

/// One B.1 six-field edge, already mapped to Fr by the host.
#[derive(Clone, Debug)]
pub struct CircuitEdge {
    pub edge_id: Scalar,
    pub child_id: Scalar,
    pub status: Scalar,
    pub version: u64,
    pub closed_present: bool,
    pub closed_version: u64,
}

impl From<&crate::native::Edge> for CircuitEdge {
    fn from(edge: &crate::native::Edge) -> Self {
        Self {
            edge_id: hash_to_fr(crate::native::DOMAIN_ID, &edge.edge_id),
            child_id: hash_to_fr(crate::native::DOMAIN_ID, &edge.child_id),
            status: Scalar::from(edge.status),
            version: edge.version,
            closed_present: edge.closed_present,
            closed_version: edge.closed_version,
        }
    }
}

/// Minimal edge-membership circuit.
///
/// `SLOTS` is the fixed selector/witness shape. `COUNT` is the actual B.1
/// `edge_set_commit` input count. A separate circuit instance is built for
/// each `(SLOTS, COUNT)` pair; padding rows are selector slots only and are
/// never fed into the Poseidon commitment.
#[derive(Clone, Debug)]
pub struct EdgeMembershipCircuit<const SLOTS: usize, const COUNT: usize> {
    pub edges: Vec<Option<CircuitEdge>>,
    pub array_parent_id: Scalar,
    pub expected_parent_id: Scalar,
    pub expected_child_id: Scalar,
    pub expected_commit: Scalar,
    pub index: usize,
    pub selectors: Vec<bool>,
    pub real_flags: Vec<bool>,
    pub index_bits: Option<[bool; 64]>,
}

impl<const SLOTS: usize, const COUNT: usize> EdgeMembershipCircuit<SLOTS, COUNT> {
    pub fn from_edge_set(edge_set: &EdgeSet, index: usize, child_id: &str) -> Self {
        assert!(COUNT <= SLOTS);
        assert_eq!(edge_set.edges.len(), COUNT);
        assert!(index < COUNT);
        let mut edges = Vec::with_capacity(SLOTS);
        for edge in &edge_set.edges {
            edges.push(Some(CircuitEdge::from(edge)));
        }
        while edges.len() < SLOTS {
            edges.push(None);
        }
        let mut selectors = vec![false; SLOTS];
        selectors[index] = true;
        let real_flags = (0..SLOTS).map(|j| j < COUNT).collect();
        let parent = hash_to_fr(crate::native::DOMAIN_ID, &edge_set.parent_id);
        Self {
            edges,
            array_parent_id: parent,
            expected_parent_id: parent,
            expected_child_id: hash_to_fr(crate::native::DOMAIN_ID, child_id),
            expected_commit: edge_set.commit(),
            index,
            selectors,
            real_flags,
            index_bits: None,
        }
    }
}

fn enforce_status_whitelist(status: FpVar<Scalar>) -> Result<(), SynthesisError> {
    let zero = FpVar::constant(Scalar::from(0u64));
    let mut product = FpVar::constant(Scalar::from(1u64));
    for value in 1u64..=6u64 {
        product = product * (status.clone() - FpVar::constant(Scalar::from(value)));
    }
    product.enforce_equal(&zero)
}

fn closed_reclaim_indicator(status: &FpVar<Scalar>) -> Result<FpVar<Scalar>, SynthesisError> {
    let mut product = FpVar::constant(Scalar::from(1u64));
    for value in 1u64..=5u64 {
        product = product * (status.clone() - FpVar::constant(Scalar::from(value)));
    }
    let denominator = Scalar::from(120u64)
        .inverse()
        .expect("120 is invertible in BLS12-381 Fr");
    Ok(product * FpVar::constant(denominator))
}

/// Apply the B.1 per-edge field rules to one set of R1CS variables.
///
/// The same variables are later reused either as a committed real edge row,
/// as the selected target edge, or both. There is no second witness array for
/// the semantic checks.
fn enforce_edge_semantics_for_vars(
    cs: ConstraintSystemRef<Scalar>,
    status: FpVar<Scalar>,
    version: FpVar<Scalar>,
    closed_present: Boolean<Scalar>,
    closed_version: FpVar<Scalar>,
) -> Result<(), SynthesisError> {
    enforce_status_whitelist(status.clone())?;
    let _ = enforce_u64_range_for_var(cs.clone(), version.clone(), None)?;
    let _ = enforce_u64_range_for_var(cs.clone(), closed_version.clone(), None)?;

    let one = FpVar::constant(Scalar::from(1u64));
    let zero = FpVar::constant(Scalar::from(0u64));
    let present = FpVar::from(closed_present);
    let not_present = one.clone() - present.clone();
    let is_closed_reclaimed = closed_reclaim_indicator(&status)?;

    // closed_present = 0 => closed_version = 0.
    (not_present.clone() * closed_version.clone()).enforce_equal(&zero)?;
    // CLOSED_RECLAIMED => closed_present = 1.
    (is_closed_reclaimed.clone() * not_present).enforce_equal(&zero)?;
    // status != CLOSED_RECLAIMED => closed_present = 0.
    ((one.clone() - is_closed_reclaimed.clone()) * present).enforce_equal(&zero)?;
    // CLOSED_RECLAIMED => closed_version = version.
    (is_closed_reclaimed * (closed_version - version)).enforce_equal(&zero)?;
    Ok(())
}

impl<const SLOTS: usize, const COUNT: usize> ConstraintSynthesizer<Scalar>
    for EdgeMembershipCircuit<SLOTS, COUNT>
{
    fn generate_constraints(self, cs: ConstraintSystemRef<Scalar>) -> Result<(), SynthesisError> {
        assert_eq!(self.edges.len(), SLOTS);
        assert_eq!(self.selectors.len(), SLOTS);
        assert_eq!(self.real_flags.len(), SLOTS);
        assert!(COUNT <= SLOTS);

        let expected_commit = FpVar::new_input(cs.clone(), || Ok(self.expected_commit))?;
        let expected_parent = FpVar::new_input(cs.clone(), || Ok(self.expected_parent_id))?;
        let expected_child = FpVar::new_input(cs.clone(), || Ok(self.expected_child_id))?;

        let mut selector_vars = Vec::with_capacity(SLOTS);
        for bit in &self.selectors {
            selector_vars.push(Boolean::new_witness(cs.clone(), || Ok(*bit))?);
        }
        let mut real_vars = Vec::with_capacity(SLOTS);
        for bit in &self.real_flags {
            real_vars.push(Boolean::new_witness(cs.clone(), || Ok(*bit))?);
        }

        // Cmt-7c: is_real_j is constrained to the fixed count boundary.
        for j in 0..SLOTS {
            real_vars[j].enforce_equal(&Boolean::constant(j < COUNT))?;
        }

        // Cmt-7b: one-hot selector.
        let one = FpVar::constant(Scalar::from(1u64));
        let zero = FpVar::constant(Scalar::from(0u64));
        let mut selector_sum = FpVar::constant(Scalar::from(0u64));
        let mut weighted_sum = FpVar::constant(Scalar::from(0u64));
        for j in 0..SLOTS {
            let sel = FpVar::from(selector_vars[j].clone());
            selector_sum = selector_sum + sel.clone();
            weighted_sum = weighted_sum + sel.clone() * FpVar::constant(Scalar::from(j as u64));

            // Cmt-7c: sel_{i,j} <= is_real_j, i.e. sel * (1 - is_real) = 0.
            (sel * (one.clone() - FpVar::from(real_vars[j].clone()))).enforce_equal(&zero)?;
        }
        selector_sum.enforce_equal(&one)?;

        // Cmt-7a and Cmt-7b1: index witness is range-checked and bound to the
        // one-hot selector position.
        let index_var = FpVar::new_witness(cs.clone(), || Ok(Scalar::from(self.index as u64)))?;
        let _ = enforce_u64_range_for_var(cs.clone(), index_var.clone(), self.index_bits)?;
        weighted_sum.enforce_equal(&index_var)?;

        // Allocate field variables for every slot. Padding slots are zero and
        // are never included in the B.1 commitment input list.
        let mut edge_id_vars = Vec::with_capacity(SLOTS);
        let mut child_id_vars = Vec::with_capacity(SLOTS);
        let mut status_vars = Vec::with_capacity(SLOTS);
        let mut version_vars = Vec::with_capacity(SLOTS);
        let mut present_vars = Vec::with_capacity(SLOTS);
        let mut closed_version_vars = Vec::with_capacity(SLOTS);

        for j in 0..SLOTS {
            match &self.edges[j] {
                Some(edge) => {
                    edge_id_vars.push(FpVar::new_witness(cs.clone(), || Ok(edge.edge_id))?);
                    child_id_vars.push(FpVar::new_witness(cs.clone(), || Ok(edge.child_id))?);
                    status_vars.push(FpVar::new_witness(cs.clone(), || Ok(edge.status))?);
                    let version_value =
                        FpVar::new_witness(cs.clone(), || Ok(Scalar::from(edge.version)))?;
                    let _ = enforce_u64_range_for_var(cs.clone(), version_value.clone(), None)?;
                    version_vars.push(version_value);
                    present_vars.push(Boolean::new_witness(
                        cs.clone(),
                        || Ok(edge.closed_present),
                    )?);
                    let closed_value =
                        FpVar::new_witness(cs.clone(), || Ok(Scalar::from(edge.closed_version)))?;
                    let _ = enforce_u64_range_for_var(cs.clone(), closed_value.clone(), None)?;
                    closed_version_vars.push(closed_value);
                }
                None => {
                    edge_id_vars.push(FpVar::constant(Scalar::from(0u64)));
                    child_id_vars.push(FpVar::constant(Scalar::from(0u64)));
                    status_vars.push(FpVar::constant(Scalar::from(0u64)));
                    version_vars.push(FpVar::constant(Scalar::from(0u64)));
                    present_vars.push(Boolean::constant(false));
                    closed_version_vars.push(FpVar::constant(Scalar::from(0u64)));
                }
            }
        }

        // Cmt-7d: ER fields are derived from the same ES rows by the selectors;
        // there is no independent ER field witness.
        let mut selected_edge_id = FpVar::constant(Scalar::from(0u64));
        let mut selected_child_id = FpVar::constant(Scalar::from(0u64));
        let mut selected_status = FpVar::constant(Scalar::from(0u64));
        let mut selected_version = FpVar::constant(Scalar::from(0u64));
        let mut selected_present = FpVar::constant(Scalar::from(0u64));
        let mut selected_closed_version = FpVar::constant(Scalar::from(0u64));
        for j in 0..SLOTS {
            let sel = FpVar::from(selector_vars[j].clone());
            selected_edge_id = selected_edge_id + sel.clone() * edge_id_vars[j].clone();
            selected_child_id = selected_child_id + sel.clone() * child_id_vars[j].clone();
            selected_status = selected_status + sel.clone() * status_vars[j].clone();
            selected_version = selected_version + sel.clone() * version_vars[j].clone();
            selected_present =
                selected_present + sel.clone() * FpVar::from(present_vars[j].clone());
            selected_closed_version =
                selected_closed_version + sel.clone() * closed_version_vars[j].clone();
        }

        // Cmt-7e/7f: parent_id is the B.1 array-level field; child_id comes
        // from the selected B.1 edge row.
        let array_parent_var = FpVar::new_witness(cs.clone(), || Ok(self.array_parent_id))?;
        array_parent_var.enforce_equal(&expected_parent)?;
        selected_child_id.enforce_equal(&expected_child)?;

        // Cmt-2: every real committed edge row must carry a legal B.1 enum.
        // An unselected row still enters edge_set_commit, so a whitelist that
        // only checks the selected edge would leave the committed array under-
        // constrained.
        for j in 0..COUNT {
            enforce_status_whitelist(status_vars[j].clone())?;
        }

        // Cmt-7g: keep the selected-row enum check explicit. It is implied by
        // the full-array check above but is retained for relation clarity.
        enforce_status_whitelist(selected_status.clone())?;
        (selected_present.clone() * (one.clone() - selected_present.clone()))
            .enforce_equal(&zero)?;
        ((one.clone() - selected_present.clone()) * selected_closed_version.clone())
            .enforce_equal(&zero)?;
        // B.1 optional-field semantics apply only to real committed edges.
        // Padding slots are selector placeholders; they do not enter the
        // Poseidon commitment and must not be interpreted as status=0 edges.
        for j in 0..COUNT {
            let present = FpVar::from(present_vars[j].clone());
            let not_present = one.clone() - present.clone();
            (not_present.clone() * closed_version_vars[j].clone()).enforce_equal(&zero)?;
            let is_closed_reclaimed = closed_reclaim_indicator(&status_vars[j])?;
            (is_closed_reclaimed.clone() * not_present).enforce_equal(&zero)?;
            // Complete the B.1 optional-field binding in both directions:
            // a non-CLOSED_RECLAIMED real edge must not carry closed fields.
            ((one.clone() - is_closed_reclaimed.clone()) * present).enforce_equal(&zero)?;
            (is_closed_reclaimed * (closed_version_vars[j].clone() - version_vars[j].clone()))
                .enforce_equal(&zero)?;
        }

        // Cmt-2: recompute B.1 edge_set_commit from the same R1CS variables
        // used by the membership selectors. There is deliberately no second
        // witness allocation from `self.edges` here: the commitment array and
        // the membership array must be the same witness by construction.
        // Padding rows are excluded from the Poseidon input list.
        let params = poseidon_parameters();
        let mut poseidon_inputs = vec![
            FpVar::constant(domain_fr(DOMAIN_EDGE_SET)),
            FpVar::constant(Scalar::from(1u64)),
            array_parent_var,
            FpVar::constant(Scalar::from(COUNT as u64)),
        ];
        for j in 0..COUNT {
            poseidon_inputs.push(edge_id_vars[j].clone());
            poseidon_inputs.push(child_id_vars[j].clone());
            poseidon_inputs.push(status_vars[j].clone());
            poseidon_inputs.push(version_vars[j].clone());
            poseidon_inputs.push(FpVar::from(present_vars[j].clone()));
            poseidon_inputs.push(closed_version_vars[j].clone());
        }
        let computed_commit = poseidon_hash_var(cs, &params, &poseidon_inputs)?;
        computed_commit.enforce_equal(&expected_commit)?;

        // Keep these variables used: they are the selected logical ER fields
        // referenced by Cmt-7d and are checked against B.1 row rules above.
        let _ = selected_edge_id;
        let _ = selected_version;

        Ok(())
    }
}

/// Typed B.1 edge-set row whose numeric fields are field elements.
///
/// Numeric fields are `Scalar` rather than `u64` so negative tests can inject
/// non-canonical u64 witnesses. Legal witnesses are produced from a native
/// `Edge` and carry canonical `u64` values.
#[derive(Clone, Debug)]
pub struct EdgeSetCircuitEdge {
    pub edge_id: Scalar,
    pub child_id: Scalar,
    pub status: Scalar,
    pub version: Scalar,
    pub closed_present: bool,
    pub closed_version: Scalar,
}

impl From<&crate::native::Edge> for EdgeSetCircuitEdge {
    fn from(edge: &crate::native::Edge) -> Self {
        Self {
            edge_id: hash_to_fr(crate::native::DOMAIN_ID, &edge.edge_id),
            child_id: hash_to_fr(crate::native::DOMAIN_ID, &edge.child_id),
            status: Scalar::from(edge.status),
            version: Scalar::from(edge.version),
            closed_present: edge.closed_present,
            // B.1 encodes an absent closed_version as zero, regardless of the
            // Rust struct's stale value.
            closed_version: if edge.closed_present {
                Scalar::from(edge.closed_version)
            } else {
                Scalar::from(0u64)
            },
        }
    }
}

/// Dedicated B.1 edge-set commitment plus one-hot membership circuit.
///
/// `SLOTS` is the fixed selector/witness shape. `COUNT` is the number of real
/// B.1 edge rows absorbed by Poseidon. A separate circuit instance is required
/// for each `(SLOTS, COUNT)` pair. Padding slots may exist for selectors but
/// are never absorbed into `edge_set_commit` and may never be selected.
///
/// The only public input is `expected_commit`. The target edge fields and the
/// parent ID are private witnesses. The target is bound to one committed row
/// by one-hot selectors and full-field equalities; it is never a second
/// independent edge array.
#[derive(Clone, Debug)]
pub struct EdgeSetCommitmentCircuit<const SLOTS: usize, const COUNT: usize> {
    pub parent_id: Scalar,
    pub edges: Vec<Option<EdgeSetCircuitEdge>>,
    pub target_parent_id: Scalar,
    pub target: EdgeSetCircuitEdge,
    pub expected_commit: Scalar,
    pub index: usize,
    pub selectors: Vec<bool>,
    pub real_flags: Vec<bool>,
}

impl<const SLOTS: usize, const COUNT: usize> EdgeSetCommitmentCircuit<SLOTS, COUNT> {
    pub fn from_edge_set(edge_set: &EdgeSet, index: usize) -> Self {
        assert!(SLOTS > 0);
        assert!(COUNT <= SLOTS);
        assert_eq!(edge_set.edges.len(), COUNT);
        assert!(index < COUNT);

        let parent = hash_to_fr(crate::native::DOMAIN_ID, &edge_set.parent_id);
        let edges = (0..SLOTS)
            .map(|j| edge_set.edges.get(j).map(EdgeSetCircuitEdge::from))
            .collect();
        let mut selectors = vec![false; SLOTS];
        selectors[index] = true;
        Self {
            parent_id: parent,
            edges,
            target_parent_id: parent,
            target: EdgeSetCircuitEdge::from(&edge_set.edges[index]),
            expected_commit: edge_set.commit(),
            index,
            selectors,
            real_flags: (0..SLOTS).map(|j| j < COUNT).collect(),
        }
    }
}

impl<const SLOTS: usize, const COUNT: usize> ConstraintSynthesizer<Scalar>
    for EdgeSetCommitmentCircuit<SLOTS, COUNT>
{
    fn generate_constraints(self, cs: ConstraintSystemRef<Scalar>) -> Result<(), SynthesisError> {
        assert!(SLOTS > 0);
        assert!(COUNT <= SLOTS);
        assert_eq!(self.edges.len(), SLOTS);
        assert_eq!(self.selectors.len(), SLOTS);
        assert_eq!(self.real_flags.len(), SLOTS);

        let expected_commit = FpVar::new_input(cs.clone(), || Ok(self.expected_commit))?;
        let one = FpVar::constant(Scalar::from(1u64));
        let zero = FpVar::constant(Scalar::from(0u64));

        let parent = FpVar::new_witness(cs.clone(), || Ok(self.parent_id))?;
        let target_parent = FpVar::new_witness(cs.clone(), || Ok(self.target_parent_id))?;
        target_parent.enforce_equal(&parent)?;

        let target_edge_id = FpVar::new_witness(cs.clone(), || Ok(self.target.edge_id))?;
        let target_child_id = FpVar::new_witness(cs.clone(), || Ok(self.target.child_id))?;
        let target_status = FpVar::new_witness(cs.clone(), || Ok(self.target.status))?;
        let target_version = FpVar::new_witness(cs.clone(), || Ok(self.target.version))?;
        let target_present = Boolean::new_witness(cs.clone(), || Ok(self.target.closed_present))?;
        let target_closed_version =
            FpVar::new_witness(cs.clone(), || Ok(self.target.closed_version))?;
        enforce_edge_semantics_for_vars(
            cs.clone(),
            target_status.clone(),
            target_version.clone(),
            target_present.clone(),
            target_closed_version.clone(),
        )?;

        // One-hot selector and real-row flags. Real flags are fixed by the
        // circuit shape; a selector on a padding slot is rejected by
        // sel * (1 - is_real) = 0.
        let mut selector_vars = Vec::with_capacity(SLOTS);
        for bit in &self.selectors {
            selector_vars.push(Boolean::new_witness(cs.clone(), || Ok(*bit))?);
        }
        let mut real_vars = Vec::with_capacity(SLOTS);
        for bit in &self.real_flags {
            real_vars.push(Boolean::new_witness(cs.clone(), || Ok(*bit))?);
        }
        for j in 0..SLOTS {
            real_vars[j].enforce_equal(&Boolean::constant(j < COUNT))?;
        }

        let mut selector_sum = FpVar::constant(Scalar::from(0u64));
        let mut weighted_sum = FpVar::constant(Scalar::from(0u64));
        for j in 0..SLOTS {
            let sel = FpVar::from(selector_vars[j].clone());
            selector_sum = selector_sum + sel.clone();
            weighted_sum = weighted_sum + sel.clone() * FpVar::constant(Scalar::from(j as u64));
            (sel * (one.clone() - FpVar::from(real_vars[j].clone()))).enforce_equal(&zero)?;
        }
        selector_sum.enforce_equal(&one)?;

        let index_var = FpVar::new_witness(cs.clone(), || Ok(Scalar::from(self.index as u64)))?;
        let _ = enforce_u64_range_for_var(cs.clone(), index_var.clone(), None)?;
        weighted_sum.enforce_equal(&index_var)?;

        // Allocate the committed edge rows once. Real rows receive the full
        // B.1 field semantics; padding rows are selector placeholders only.
        let mut edge_id_vars = Vec::with_capacity(SLOTS);
        let mut child_id_vars = Vec::with_capacity(SLOTS);
        let mut status_vars = Vec::with_capacity(SLOTS);
        let mut version_vars = Vec::with_capacity(SLOTS);
        let mut present_vars = Vec::with_capacity(SLOTS);
        let mut closed_version_vars = Vec::with_capacity(SLOTS);
        for j in 0..SLOTS {
            match &self.edges[j] {
                Some(edge) => {
                    edge_id_vars.push(FpVar::new_witness(cs.clone(), || Ok(edge.edge_id))?);
                    child_id_vars.push(FpVar::new_witness(cs.clone(), || Ok(edge.child_id))?);
                    status_vars.push(FpVar::new_witness(cs.clone(), || Ok(edge.status))?);
                    version_vars.push(FpVar::new_witness(cs.clone(), || Ok(edge.version))?);
                    present_vars.push(Boolean::new_witness(
                        cs.clone(),
                        || Ok(edge.closed_present),
                    )?);
                    closed_version_vars
                        .push(FpVar::new_witness(cs.clone(), || Ok(edge.closed_version))?);
                }
                None => {
                    edge_id_vars.push(FpVar::constant(Scalar::from(0u64)));
                    child_id_vars.push(FpVar::constant(Scalar::from(0u64)));
                    status_vars.push(FpVar::constant(Scalar::from(0u64)));
                    version_vars.push(FpVar::constant(Scalar::from(0u64)));
                    present_vars.push(Boolean::constant(false));
                    closed_version_vars.push(FpVar::constant(Scalar::from(0u64)));
                }
            }
            if j < COUNT {
                enforce_edge_semantics_for_vars(
                    cs.clone(),
                    status_vars[j].clone(),
                    version_vars[j].clone(),
                    present_vars[j].clone(),
                    closed_version_vars[j].clone(),
                )?;
            }
        }

        // Full-field membership binding. The target edge is private, but the
        // selected row must equal it on every B.1 field. These equalities use
        // the exact same row variables that feed Poseidon below.
        for j in 0..SLOTS {
            let sel = FpVar::from(selector_vars[j].clone());
            (sel.clone() * (target_parent.clone() - parent.clone())).enforce_equal(&zero)?;
            (sel.clone() * (target_edge_id.clone() - edge_id_vars[j].clone()))
                .enforce_equal(&zero)?;
            (sel.clone() * (target_child_id.clone() - child_id_vars[j].clone()))
                .enforce_equal(&zero)?;
            (sel.clone() * (target_status.clone() - status_vars[j].clone()))
                .enforce_equal(&zero)?;
            (sel.clone() * (target_version.clone() - version_vars[j].clone()))
                .enforce_equal(&zero)?;
            (sel.clone()
                * (FpVar::from(target_present.clone()) - FpVar::from(present_vars[j].clone())))
            .enforce_equal(&zero)?;
            (sel * (target_closed_version.clone() - closed_version_vars[j].clone()))
                .enforce_equal(&zero)?;
        }

        // Recompute the B.1 edge_set_commit from the same real-row variables.
        // Domain, schema and count are fixed constants; the parent ID is a
        // private witness bound to the target parent. Padding never appears.
        let params = poseidon_parameters();
        let mut poseidon_inputs = vec![
            FpVar::constant(domain_fr(DOMAIN_EDGE_SET)),
            FpVar::constant(Scalar::from(1u64)),
            parent,
            FpVar::constant(Scalar::from(COUNT as u64)),
        ];
        for j in 0..COUNT {
            poseidon_inputs.push(edge_id_vars[j].clone());
            poseidon_inputs.push(child_id_vars[j].clone());
            poseidon_inputs.push(status_vars[j].clone());
            poseidon_inputs.push(version_vars[j].clone());
            poseidon_inputs.push(FpVar::from(present_vars[j].clone()));
            poseidon_inputs.push(closed_version_vars[j].clone());
        }
        let computed_commit = poseidon_hash_var(cs, &params, &poseidon_inputs)?;
        computed_commit.enforce_equal(&expected_commit)?;
        Ok(())
    }
}

/// P2.5.1-B.3.1.7 request-binding domain separator and schema.
///
/// This domain is independent from the state, edge-set and allocation-state
/// domains frozen in B.1. It is defined here because native.rs is outside the
/// B.3.1.7 whitelist; both the gadget and its native test reference use the
/// same frozen constants.
pub const DOMAIN_REQUEST_EDGE_BINDING: &str = "P2_5_1_REQUEST_EDGE_BINDING_V1";
pub const REQUEST_EDGE_BINDING_SCHEMA: u64 = 1;

/// Native request-binding reference for tests and reports.
///
/// The circuit never accepts this native result as a witness. It only uses
/// this function to verify that the gadget recomputes the same Poseidon value.
pub fn request_binding_commit_native(edge_id: Scalar, nonce: Scalar) -> Scalar {
    poseidon_hash_native(&[
        domain_fr(DOMAIN_REQUEST_EDGE_BINDING),
        Scalar::from(REQUEST_EDGE_BINDING_SCHEMA),
        edge_id,
        nonce,
    ])
}

/// Request-binding gadget: binds the private target edge ID witness to a
/// private nonce and one public commitment.
fn enforce_request_binding_from_vars(
    cs: ConstraintSystemRef<Scalar>,
    edge_id: FpVar<Scalar>,
    nonce: FpVar<Scalar>,
    expected_commit: FpVar<Scalar>,
) -> Result<(), SynthesisError> {
    let params = poseidon_parameters();
    let inputs = vec![
        FpVar::constant(domain_fr(DOMAIN_REQUEST_EDGE_BINDING)),
        FpVar::constant(Scalar::from(REQUEST_EDGE_BINDING_SCHEMA)),
        edge_id,
        nonce,
    ];
    let computed = poseidon_hash_var(cs, &params, &inputs)?;
    computed.enforce_equal(&expected_commit)
}

/// One-hot edge membership constraints shared inside B.3.1.7.
///
/// The row arrays are the exact R1CS variables passed to the edge-set
/// Poseidon in the shared allocation commitment core. No second committed
/// edge array is allocated.
fn enforce_request_bound_membership_from_vars<const COUNT: usize>(
    cs: ConstraintSystemRef<Scalar>,
    edge_id_vars: &[FpVar<Scalar>],
    child_id_vars: &[FpVar<Scalar>],
    status_vars: &[FpVar<Scalar>],
    version_vars: &[FpVar<Scalar>],
    present_vars: &[Boolean<Scalar>],
    closed_version_vars: &[FpVar<Scalar>],
    target_edge_id: FpVar<Scalar>,
    target_child_id: FpVar<Scalar>,
    target_status: FpVar<Scalar>,
    target_version: FpVar<Scalar>,
    target_present: Boolean<Scalar>,
    target_closed_version: FpVar<Scalar>,
    index: usize,
    selectors: &[bool],
    real_flags: &[bool],
) -> Result<(), SynthesisError> {
    let zero = FpVar::constant(Scalar::from(0u64));
    let one = FpVar::constant(Scalar::from(1u64));

    let mut selector_vars = Vec::with_capacity(selectors.len());
    for bit in selectors {
        selector_vars.push(Boolean::new_witness(cs.clone(), || Ok(*bit))?);
    }
    let mut real_vars = Vec::with_capacity(real_flags.len());
    for bit in real_flags {
        real_vars.push(Boolean::new_witness(cs.clone(), || Ok(*bit))?);
    }
    for j in 0..real_vars.len() {
        real_vars[j].enforce_equal(&Boolean::constant(j < COUNT))?;
    }

    let mut selector_sum = FpVar::constant(Scalar::from(0u64));
    let mut weighted_sum = FpVar::constant(Scalar::from(0u64));
    for j in 0..selector_vars.len() {
        let sel = FpVar::from(selector_vars[j].clone());
        selector_sum = selector_sum + sel.clone();
        weighted_sum = weighted_sum + sel.clone() * FpVar::constant(Scalar::from(j as u64));
        (sel * (one.clone() - FpVar::from(real_vars[j].clone()))).enforce_equal(&zero)?;
    }
    selector_sum.enforce_equal(&one)?;

    let index_var = FpVar::new_witness(cs.clone(), || Ok(Scalar::from(index as u64)))?;
    let _ = enforce_u64_range_for_var(cs.clone(), index_var.clone(), None)?;
    weighted_sum.enforce_equal(&index_var)?;

    for j in 0..selector_vars.len() {
        let sel = FpVar::from(selector_vars[j].clone());
        (sel.clone() * (target_edge_id.clone() - edge_id_vars[j].clone())).enforce_equal(&zero)?;
        (sel.clone() * (target_child_id.clone() - child_id_vars[j].clone()))
            .enforce_equal(&zero)?;
        (sel.clone() * (target_status.clone() - status_vars[j].clone())).enforce_equal(&zero)?;
        (sel.clone() * (target_version.clone() - version_vars[j].clone())).enforce_equal(&zero)?;
        (sel.clone()
            * (FpVar::from(target_present.clone()) - FpVar::from(present_vars[j].clone())))
        .enforce_equal(&zero)?;
        (sel * (target_closed_version.clone() - closed_version_vars[j].clone()))
            .enforce_equal(&zero)?;
    }
    Ok(())
}

/// B.3.1.7: B.3.1.6 membership extended with a public request-binding
/// commitment over the same private target edge ID and a private nonce.
#[derive(Clone, Debug)]
pub struct RequestBoundMembershipCircuit<const SLOTS: usize, const COUNT: usize> {
    pub allocation_id_fr: Scalar,

    pub parent_present: bool,
    pub parent_allocation_id_fr: Scalar,

    pub a: Scalar,
    pub c: Scalar,
    pub d: Scalar,
    pub l: Scalar,
    pub q: Scalar,
    pub f: Scalar,
    pub r: Scalar,

    pub version: Scalar,
    pub epoch: Scalar,
    pub status: Scalar,

    pub edges: Vec<Option<EdgeSetCircuitEdge>>,
    pub target: EdgeSetCircuitEdge,
    pub index: usize,
    pub selectors: Vec<bool>,
    pub real_flags: Vec<bool>,

    pub target_edge_binding_nonce: Scalar,
    pub expected_allocation_state_commit: Scalar,
    pub expected_target_edge_binding_commit: Scalar,
}

impl<const SLOTS: usize, const COUNT: usize> RequestBoundMembershipCircuit<SLOTS, COUNT> {
    pub fn from_account_and_edge_set_with_request(
        account: &AccountState,
        edge_set: &EdgeSet,
        index: usize,
        nonce: Scalar,
    ) -> Self {
        assert!(SLOTS > 0);
        assert!(COUNT <= SLOTS);
        assert_eq!(edge_set.edges.len(), COUNT);
        assert!(index < COUNT);

        let parent_present = account.parent_id.is_some();
        let parent_allocation_id_fr = account
            .parent_id
            .as_ref()
            .map(|id| hash_to_fr(crate::native::DOMAIN_ID, id))
            .unwrap_or_else(|| Scalar::from(0u64));
        let edges = (0..SLOTS)
            .map(|j| edge_set.edges.get(j).map(EdgeSetCircuitEdge::from))
            .collect();
        let mut selectors = vec![false; SLOTS];
        selectors[index] = true;
        let target = EdgeSetCircuitEdge::from(&edge_set.edges[index]);

        Self {
            allocation_id_fr: hash_to_fr(crate::native::DOMAIN_ID, &account.allocation_id),
            parent_present,
            parent_allocation_id_fr,
            a: Scalar::from(account.a),
            c: Scalar::from(account.c),
            d: Scalar::from(account.d),
            l: Scalar::from(account.l),
            q: Scalar::from(account.q),
            f: Scalar::from(account.f),
            r: Scalar::from(account.r),
            version: Scalar::from(account.version),
            epoch: Scalar::from(account.epoch),
            status: Scalar::from(account.status),
            edges,
            target: target.clone(),
            index,
            selectors,
            real_flags: (0..SLOTS).map(|j| j < COUNT).collect(),
            target_edge_binding_nonce: nonce,
            expected_allocation_state_commit: allocation_state_commit(
                &account.allocation_id,
                account.commit(),
                edge_set.commit(),
            ),
            expected_target_edge_binding_commit: request_binding_commit_native(
                target.edge_id,
                nonce,
            ),
        }
    }
}

impl<const SLOTS: usize, const COUNT: usize> ConstraintSynthesizer<Scalar>
    for RequestBoundMembershipCircuit<SLOTS, COUNT>
{
    fn generate_constraints(self, cs: ConstraintSystemRef<Scalar>) -> Result<(), SynthesisError> {
        assert!(SLOTS > 0);
        assert!(COUNT <= SLOTS);
        assert_eq!(self.edges.len(), SLOTS);
        assert_eq!(self.selectors.len(), SLOTS);
        assert_eq!(self.real_flags.len(), SLOTS);

        let expected_allocation_state_commit =
            FpVar::new_input(cs.clone(), || Ok(self.expected_allocation_state_commit))?;
        let expected_target_edge_binding_commit =
            FpVar::new_input(cs.clone(), || Ok(self.expected_target_edge_binding_commit))?;
        let zero = FpVar::constant(Scalar::from(0u64));
        let one = FpVar::constant(Scalar::from(1u64));

        // The one and only allocation identity witness in this circuit.
        let allocation_id = FpVar::new_witness(cs.clone(), || Ok(self.allocation_id_fr))?;

        let parent_present = Boolean::new_witness(cs.clone(), || Ok(self.parent_present))?;
        let parent_id = FpVar::new_witness(cs.clone(), || Ok(self.parent_allocation_id_fr))?;
        let not_parent_present = one.clone() - FpVar::from(parent_present.clone());
        (not_parent_present * parent_id.clone()).enforce_equal(&zero)?;

        let a = FpVar::new_witness(cs.clone(), || Ok(self.a))?;
        let c = FpVar::new_witness(cs.clone(), || Ok(self.c))?;
        let d = FpVar::new_witness(cs.clone(), || Ok(self.d))?;
        let l = FpVar::new_witness(cs.clone(), || Ok(self.l))?;
        let q = FpVar::new_witness(cs.clone(), || Ok(self.q))?;
        let f = FpVar::new_witness(cs.clone(), || Ok(self.f))?;
        let r = FpVar::new_witness(cs.clone(), || Ok(self.r))?;
        let version = FpVar::new_witness(cs.clone(), || Ok(self.version))?;
        let epoch = FpVar::new_witness(cs.clone(), || Ok(self.epoch))?;
        let status = FpVar::new_witness(cs.clone(), || Ok(self.status))?;

        let _ = enforce_u64_range_for_var(cs.clone(), a.clone(), None)?;
        let _ = enforce_u64_range_for_var(cs.clone(), c.clone(), None)?;
        let _ = enforce_u64_range_for_var(cs.clone(), d.clone(), None)?;
        let _ = enforce_u64_range_for_var(cs.clone(), l.clone(), None)?;
        let _ = enforce_u64_range_for_var(cs.clone(), q.clone(), None)?;
        let _ = enforce_u64_range_for_var(cs.clone(), f.clone(), None)?;
        let _ = enforce_u64_range_for_var(cs.clone(), r.clone(), None)?;
        let _ = enforce_u64_range_for_var(cs.clone(), version.clone(), None)?;
        let _ = enforce_u64_range_for_var(cs.clone(), epoch.clone(), None)?;

        let status_product = (status.clone()
            - FpVar::constant(Scalar::from(ACCOUNT_STATUS_ACTIVE)))
            * (status.clone() - FpVar::constant(Scalar::from(ACCOUNT_STATUS_FROZEN)))
            * (status.clone() - FpVar::constant(Scalar::from(ACCOUNT_STATUS_CLOSED)));
        status_product.enforce_equal(&zero)?;

        let mut edge_id_vars = Vec::with_capacity(SLOTS);
        let mut child_id_vars = Vec::with_capacity(SLOTS);
        let mut status_vars = Vec::with_capacity(SLOTS);
        let mut version_vars = Vec::with_capacity(SLOTS);
        let mut present_vars = Vec::with_capacity(SLOTS);
        let mut closed_version_vars = Vec::with_capacity(SLOTS);
        for j in 0..SLOTS {
            match &self.edges[j] {
                Some(edge) => {
                    edge_id_vars.push(FpVar::new_witness(cs.clone(), || Ok(edge.edge_id))?);
                    child_id_vars.push(FpVar::new_witness(cs.clone(), || Ok(edge.child_id))?);
                    status_vars.push(FpVar::new_witness(cs.clone(), || Ok(edge.status))?);
                    version_vars.push(FpVar::new_witness(cs.clone(), || Ok(edge.version))?);
                    present_vars.push(Boolean::new_witness(
                        cs.clone(),
                        || Ok(edge.closed_present),
                    )?);
                    closed_version_vars
                        .push(FpVar::new_witness(cs.clone(), || Ok(edge.closed_version))?);
                }
                None => {
                    edge_id_vars.push(FpVar::constant(Scalar::from(0u64)));
                    child_id_vars.push(FpVar::constant(Scalar::from(0u64)));
                    status_vars.push(FpVar::constant(Scalar::from(0u64)));
                    version_vars.push(FpVar::constant(Scalar::from(0u64)));
                    present_vars.push(Boolean::constant(false));
                    closed_version_vars.push(FpVar::constant(Scalar::from(0u64)));
                }
            }
            if j < COUNT {
                enforce_edge_semantics_for_vars(
                    cs.clone(),
                    status_vars[j].clone(),
                    version_vars[j].clone(),
                    present_vars[j].clone(),
                    closed_version_vars[j].clone(),
                )?;
            }
        }

        enforce_allocation_commitments_from_vars::<COUNT>(
            cs.clone(),
            allocation_id,
            one,
            parent_present,
            parent_id,
            a,
            c,
            d,
            l,
            q,
            f,
            r,
            version,
            epoch,
            status,
            &edge_id_vars,
            &child_id_vars,
            &status_vars,
            &version_vars,
            &present_vars,
            &closed_version_vars,
            expected_allocation_state_commit,
        )?;

        // One private target edge. Its edge_id variable is allocated exactly
        // once here and reused by both membership and request binding.
        let target_edge_id = FpVar::new_witness(cs.clone(), || Ok(self.target.edge_id))?;
        let target_child_id = FpVar::new_witness(cs.clone(), || Ok(self.target.child_id))?;
        let target_status = FpVar::new_witness(cs.clone(), || Ok(self.target.status))?;
        let target_version = FpVar::new_witness(cs.clone(), || Ok(self.target.version))?;
        let target_present = Boolean::new_witness(cs.clone(), || Ok(self.target.closed_present))?;
        let target_closed_version =
            FpVar::new_witness(cs.clone(), || Ok(self.target.closed_version))?;
        enforce_edge_semantics_for_vars(
            cs.clone(),
            target_status.clone(),
            target_version.clone(),
            target_present.clone(),
            target_closed_version.clone(),
        )?;

        enforce_request_bound_membership_from_vars::<COUNT>(
            cs.clone(),
            &edge_id_vars,
            &child_id_vars,
            &status_vars,
            &version_vars,
            &present_vars,
            &closed_version_vars,
            target_edge_id.clone(),
            target_child_id,
            target_status,
            target_version,
            target_present,
            target_closed_version,
            self.index,
            &self.selectors,
            &self.real_flags,
        )?;

        let nonce = FpVar::new_witness(cs.clone(), || Ok(self.target_edge_binding_nonce))?;
        enforce_request_binding_from_vars(
            cs,
            target_edge_id,
            nonce,
            expected_target_edge_binding_commit,
        )?;

        Ok(())
    }
}

/// Shared B.1 §3.4 commitment core.
///
/// Both B.3.1.5 and B.3.1.6 call this helper. The three Poseidon evaluations
/// therefore have exactly one implementation: callers allocate the witness
/// variables (including the single shared allocation ID), enforce their field
/// semantics, and pass those same R1CS variables here. There is no native
/// precomputed intermediate commitment witness.
fn enforce_allocation_commitments_from_vars<const COUNT: usize>(
    cs: ConstraintSystemRef<Scalar>,
    allocation_id: FpVar<Scalar>,
    one: FpVar<Scalar>,
    parent_present: Boolean<Scalar>,
    parent_id: FpVar<Scalar>,
    a: FpVar<Scalar>,
    c: FpVar<Scalar>,
    d: FpVar<Scalar>,
    l: FpVar<Scalar>,
    q: FpVar<Scalar>,
    f: FpVar<Scalar>,
    r: FpVar<Scalar>,
    version: FpVar<Scalar>,
    epoch: FpVar<Scalar>,
    status: FpVar<Scalar>,
    edge_id_vars: &[FpVar<Scalar>],
    child_id_vars: &[FpVar<Scalar>],
    status_vars: &[FpVar<Scalar>],
    version_vars: &[FpVar<Scalar>],
    present_vars: &[Boolean<Scalar>],
    closed_version_vars: &[FpVar<Scalar>],
    expected_commit: FpVar<Scalar>,
) -> Result<(), SynthesisError> {
    let params = poseidon_parameters();

    let state_inputs = vec![
        FpVar::constant(domain_fr(DOMAIN_STATE_ACCOUNT)),
        one.clone(),
        allocation_id.clone(),
        FpVar::from(parent_present),
        parent_id,
        a,
        c,
        d,
        l,
        q,
        f,
        r,
        version,
        epoch,
        status,
    ];
    let computed_state_commit = poseidon_hash_var(cs.clone(), &params, &state_inputs)?;

    let mut edge_inputs = vec![
        FpVar::constant(domain_fr(DOMAIN_EDGE_SET)),
        one.clone(),
        allocation_id.clone(),
        FpVar::constant(Scalar::from(COUNT as u64)),
    ];
    for j in 0..COUNT {
        edge_inputs.push(edge_id_vars[j].clone());
        edge_inputs.push(child_id_vars[j].clone());
        edge_inputs.push(status_vars[j].clone());
        edge_inputs.push(version_vars[j].clone());
        edge_inputs.push(FpVar::from(present_vars[j].clone()));
        edge_inputs.push(closed_version_vars[j].clone());
    }
    let computed_edge_set_commit = poseidon_hash_var(cs.clone(), &params, &edge_inputs)?;

    let allocation_inputs = vec![
        FpVar::constant(domain_fr(DOMAIN_ALLOCATION_STATE)),
        one,
        allocation_id,
        computed_state_commit,
        computed_edge_set_commit,
    ];
    let computed_allocation_state_commit = poseidon_hash_var(cs, &params, &allocation_inputs)?;
    computed_allocation_state_commit.enforce_equal(&expected_commit)
}

/// Combined B.1 §3.4 relation: account state commitment, edge-set commitment
/// and derived allocation-state commitment in one R1CS circuit.
///
/// The allocation ID is allocated as a single private witness and reused in
/// all three Poseidon calls. There is deliberately no second edge-parent or
/// final-allocation ID field: identity binding is structural, not a test-only
/// equality assertion.
#[derive(Clone, Debug)]
pub struct AllocationStateCommitmentCircuit<const SLOTS: usize, const COUNT: usize> {
    pub allocation_id_fr: Scalar,

    pub parent_present: bool,
    pub parent_allocation_id_fr: Scalar,

    pub a: Scalar,
    pub c: Scalar,
    pub d: Scalar,
    pub l: Scalar,
    pub q: Scalar,
    pub f: Scalar,
    pub r: Scalar,

    pub version: Scalar,
    pub epoch: Scalar,
    pub status: Scalar,

    pub edges: Vec<Option<EdgeSetCircuitEdge>>,
    pub expected_commit: Scalar,
}

impl<const SLOTS: usize, const COUNT: usize> AllocationStateCommitmentCircuit<SLOTS, COUNT> {
    pub fn from_account_and_edge_set(account: &AccountState, edge_set: &EdgeSet) -> Self {
        assert_eq!(edge_set.edges.len(), COUNT);
        assert!(COUNT <= SLOTS);

        let parent_present = account.parent_id.is_some();
        let parent_allocation_id_fr = account
            .parent_id
            .as_ref()
            .map(|id| hash_to_fr(crate::native::DOMAIN_ID, id))
            .unwrap_or_else(|| Scalar::from(0u64));
        let edges = (0..SLOTS)
            .map(|j| edge_set.edges.get(j).map(EdgeSetCircuitEdge::from))
            .collect();

        // No assertion that edge_set.parent_id == account.allocation_id is
        // made here. If the host supplies a mismatched edge-set parent, the
        // native expected commitment differs from the circuit recomputation,
        // so the proof fails instead of being patched with a second witness.
        Self {
            allocation_id_fr: hash_to_fr(crate::native::DOMAIN_ID, &account.allocation_id),
            parent_present,
            parent_allocation_id_fr,
            a: Scalar::from(account.a),
            c: Scalar::from(account.c),
            d: Scalar::from(account.d),
            l: Scalar::from(account.l),
            q: Scalar::from(account.q),
            f: Scalar::from(account.f),
            r: Scalar::from(account.r),
            version: Scalar::from(account.version),
            epoch: Scalar::from(account.epoch),
            status: Scalar::from(account.status),
            edges,
            expected_commit: allocation_state_commit(
                &account.allocation_id,
                account.commit(),
                edge_set.commit(),
            ),
        }
    }
}

impl<const SLOTS: usize, const COUNT: usize> ConstraintSynthesizer<Scalar>
    for AllocationStateCommitmentCircuit<SLOTS, COUNT>
{
    fn generate_constraints(self, cs: ConstraintSystemRef<Scalar>) -> Result<(), SynthesisError> {
        assert!(COUNT <= SLOTS);
        assert_eq!(self.edges.len(), SLOTS);

        let expected_commit = FpVar::new_input(cs.clone(), || Ok(self.expected_commit))?;
        let zero = FpVar::constant(Scalar::from(0u64));
        let one = FpVar::constant(Scalar::from(1u64));
        // The single shared allocation ID witness. It is used by the state
        // commitment, as the edge-set parent, and by the final commitment.
        let allocation_id = FpVar::new_witness(cs.clone(), || Ok(self.allocation_id_fr))?;

        // Account state fields (B.3.1.3 semantics).
        let parent_present = Boolean::new_witness(cs.clone(), || Ok(self.parent_present))?;
        let parent_id = FpVar::new_witness(cs.clone(), || Ok(self.parent_allocation_id_fr))?;
        let not_parent_present = one.clone() - FpVar::from(parent_present.clone());
        (not_parent_present * parent_id.clone()).enforce_equal(&zero)?;

        let a = FpVar::new_witness(cs.clone(), || Ok(self.a))?;
        let c = FpVar::new_witness(cs.clone(), || Ok(self.c))?;
        let d = FpVar::new_witness(cs.clone(), || Ok(self.d))?;
        let l = FpVar::new_witness(cs.clone(), || Ok(self.l))?;
        let q = FpVar::new_witness(cs.clone(), || Ok(self.q))?;
        let f = FpVar::new_witness(cs.clone(), || Ok(self.f))?;
        let r = FpVar::new_witness(cs.clone(), || Ok(self.r))?;
        let version = FpVar::new_witness(cs.clone(), || Ok(self.version))?;
        let epoch = FpVar::new_witness(cs.clone(), || Ok(self.epoch))?;
        let status = FpVar::new_witness(cs.clone(), || Ok(self.status))?;

        let _ = enforce_u64_range_for_var(cs.clone(), a.clone(), None)?;
        let _ = enforce_u64_range_for_var(cs.clone(), c.clone(), None)?;
        let _ = enforce_u64_range_for_var(cs.clone(), d.clone(), None)?;
        let _ = enforce_u64_range_for_var(cs.clone(), l.clone(), None)?;
        let _ = enforce_u64_range_for_var(cs.clone(), q.clone(), None)?;
        let _ = enforce_u64_range_for_var(cs.clone(), f.clone(), None)?;
        let _ = enforce_u64_range_for_var(cs.clone(), r.clone(), None)?;
        let _ = enforce_u64_range_for_var(cs.clone(), version.clone(), None)?;
        let _ = enforce_u64_range_for_var(cs.clone(), epoch.clone(), None)?;

        let status_product = (status.clone()
            - FpVar::constant(Scalar::from(ACCOUNT_STATUS_ACTIVE)))
            * (status.clone() - FpVar::constant(Scalar::from(ACCOUNT_STATUS_FROZEN)))
            * (status.clone() - FpVar::constant(Scalar::from(ACCOUNT_STATUS_CLOSED)));
        status_product.enforce_equal(&zero)?;

        // Edge-set fields (B.3.1.4 semantics, without membership selectors).
        let mut edge_id_vars = Vec::with_capacity(SLOTS);
        let mut child_id_vars = Vec::with_capacity(SLOTS);
        let mut status_vars = Vec::with_capacity(SLOTS);
        let mut version_vars = Vec::with_capacity(SLOTS);
        let mut present_vars = Vec::with_capacity(SLOTS);
        let mut closed_version_vars = Vec::with_capacity(SLOTS);
        for j in 0..SLOTS {
            match &self.edges[j] {
                Some(edge) => {
                    edge_id_vars.push(FpVar::new_witness(cs.clone(), || Ok(edge.edge_id))?);
                    child_id_vars.push(FpVar::new_witness(cs.clone(), || Ok(edge.child_id))?);
                    status_vars.push(FpVar::new_witness(cs.clone(), || Ok(edge.status))?);
                    version_vars.push(FpVar::new_witness(cs.clone(), || Ok(edge.version))?);
                    present_vars.push(Boolean::new_witness(
                        cs.clone(),
                        || Ok(edge.closed_present),
                    )?);
                    closed_version_vars
                        .push(FpVar::new_witness(cs.clone(), || Ok(edge.closed_version))?);
                }
                None => {
                    edge_id_vars.push(FpVar::constant(Scalar::from(0u64)));
                    child_id_vars.push(FpVar::constant(Scalar::from(0u64)));
                    status_vars.push(FpVar::constant(Scalar::from(0u64)));
                    version_vars.push(FpVar::constant(Scalar::from(0u64)));
                    present_vars.push(Boolean::constant(false));
                    closed_version_vars.push(FpVar::constant(Scalar::from(0u64)));
                }
            }
            if j < COUNT {
                enforce_edge_semantics_for_vars(
                    cs.clone(),
                    status_vars[j].clone(),
                    version_vars[j].clone(),
                    present_vars[j].clone(),
                    closed_version_vars[j].clone(),
                )?;
            }
        }

        // All three Poseidon evaluations are emitted by the shared helper.
        // The arrays passed here are the exact variables that were range/
        // semantics-constrained above; no native intermediate commitments are
        // allocated as witnesses.
        enforce_allocation_commitments_from_vars::<COUNT>(
            cs,
            allocation_id,
            one,
            parent_present,
            parent_id,
            a,
            c,
            d,
            l,
            q,
            f,
            r,
            version,
            epoch,
            status,
            &edge_id_vars,
            &child_id_vars,
            &status_vars,
            &version_vars,
            &present_vars,
            &closed_version_vars,
            expected_commit,
        )?;
        Ok(())
    }
}

/// Native helper used by tests and the report to avoid duplicating TV1 values.
pub fn tv1_allocation_state_commit() -> Scalar {
    let account = crate::native::tv1_account();
    let edge_set = crate::native::tv1_edge_set();
    allocation_state_commit(&account.allocation_id, account.commit(), edge_set.commit())
}

pub fn tv1_state_expected() -> Scalar {
    fr_dec(crate::native::TV1_STATE_COMMIT_DEC)
}

pub fn tv1_edge_expected() -> Scalar {
    fr_dec(crate::native::TV1_EDGE_SET_COMMIT_DEC)
}

/// Sanity helper proving the circuit module uses the native Poseidon family.
pub fn native_hash_uses_frozen_parameters(values: &[Scalar]) -> Scalar {
    poseidon_hash_native(values)
}

pub fn active_edge_status() -> Scalar {
    Scalar::from(EDGE_STATUS_ACTIVE)
}

/// P2.5.1-B.3.1.8 domain separator and schema.
///
/// This code is intentionally appended at the end of circuit.rs: B.3.1.7's
/// source-structure test measures the interval from its domain declaration to
/// the shared commitment core. Appending here leaves that interval unchanged.
pub const DOMAIN_O2_REQUEST_EDGE_BINDING: &str = "P2_5_1_O2_REQUEST_EDGE_BINDING_V1";
pub const O2_REQUEST_EDGE_BINDING_SCHEMA: u64 = 1;

/// Native O2 request-edge binding reference used only by tests and reports.
/// The circuit never accepts this value as a witness.
pub fn o2_request_edge_binding_commit_native(
    request_commit: Scalar,
    edge_id: Scalar,
    nonce: Scalar,
) -> Scalar {
    poseidon_hash_native(&[
        domain_fr(DOMAIN_O2_REQUEST_EDGE_BINDING),
        Scalar::from(O2_REQUEST_EDGE_BINDING_SCHEMA),
        request_commit,
        edge_id,
        nonce,
    ])
}

/// Bind the frozen O2 public request_commit and the private target edge ID
/// into one public association commitment.
fn enforce_o2_request_edge_binding_from_vars(
    cs: ConstraintSystemRef<Scalar>,
    request_commit: FpVar<Scalar>,
    edge_id: FpVar<Scalar>,
    nonce: FpVar<Scalar>,
    expected_commit: FpVar<Scalar>,
) -> Result<(), SynthesisError> {
    let params = poseidon_parameters();
    let inputs = vec![
        FpVar::constant(domain_fr(DOMAIN_O2_REQUEST_EDGE_BINDING)),
        FpVar::constant(Scalar::from(O2_REQUEST_EDGE_BINDING_SCHEMA)),
        request_commit,
        edge_id,
        nonce,
    ];
    let computed = poseidon_hash_var(cs, &params, &inputs)?;
    computed.enforce_equal(&expected_commit)
}

/// B.3.1.8: B.3.1.7 membership with a second public association point that
/// carries O2.public_inputs[1] (the frozen O2 request_commit).
#[derive(Clone, Debug)]
pub struct O2RequestBoundMembershipCircuit<const SLOTS: usize, const COUNT: usize> {
    pub allocation_id_fr: Scalar,

    pub parent_present: bool,
    pub parent_allocation_id_fr: Scalar,

    pub a: Scalar,
    pub c: Scalar,
    pub d: Scalar,
    pub l: Scalar,
    pub q: Scalar,
    pub f: Scalar,
    pub r: Scalar,

    pub version: Scalar,
    pub epoch: Scalar,
    pub status: Scalar,

    pub edges: Vec<Option<EdgeSetCircuitEdge>>,
    pub target: EdgeSetCircuitEdge,
    pub index: usize,
    pub selectors: Vec<bool>,
    pub real_flags: Vec<bool>,

    pub target_edge_binding_nonce: Scalar,
    pub expected_allocation_state_commit: Scalar,
    pub expected_o2_request_commit: Scalar,
    pub expected_o2_edge_binding_commit: Scalar,
}

impl<const SLOTS: usize, const COUNT: usize> O2RequestBoundMembershipCircuit<SLOTS, COUNT> {
    pub fn from_account_and_edge_set_with_o2_request(
        account: &AccountState,
        edge_set: &EdgeSet,
        index: usize,
        o2_request_commit: Scalar,
        nonce: Scalar,
    ) -> Self {
        assert!(SLOTS > 0);
        assert!(COUNT <= SLOTS);
        assert_eq!(edge_set.edges.len(), COUNT);
        assert!(index < COUNT);

        let parent_present = account.parent_id.is_some();
        let parent_allocation_id_fr = account
            .parent_id
            .as_ref()
            .map(|id| hash_to_fr(crate::native::DOMAIN_ID, id))
            .unwrap_or_else(|| Scalar::from(0u64));
        let edges = (0..SLOTS)
            .map(|j| edge_set.edges.get(j).map(EdgeSetCircuitEdge::from))
            .collect();
        let mut selectors = vec![false; SLOTS];
        selectors[index] = true;
        let target = EdgeSetCircuitEdge::from(&edge_set.edges[index]);

        Self {
            allocation_id_fr: hash_to_fr(crate::native::DOMAIN_ID, &account.allocation_id),
            parent_present,
            parent_allocation_id_fr,
            a: Scalar::from(account.a),
            c: Scalar::from(account.c),
            d: Scalar::from(account.d),
            l: Scalar::from(account.l),
            q: Scalar::from(account.q),
            f: Scalar::from(account.f),
            r: Scalar::from(account.r),
            version: Scalar::from(account.version),
            epoch: Scalar::from(account.epoch),
            status: Scalar::from(account.status),
            edges,
            target: target.clone(),
            index,
            selectors,
            real_flags: (0..SLOTS).map(|j| j < COUNT).collect(),
            target_edge_binding_nonce: nonce,
            expected_allocation_state_commit: allocation_state_commit(
                &account.allocation_id,
                account.commit(),
                edge_set.commit(),
            ),
            expected_o2_request_commit: o2_request_commit,
            expected_o2_edge_binding_commit: o2_request_edge_binding_commit_native(
                o2_request_commit,
                target.edge_id,
                nonce,
            ),
        }
    }
}

impl<const SLOTS: usize, const COUNT: usize> ConstraintSynthesizer<Scalar>
    for O2RequestBoundMembershipCircuit<SLOTS, COUNT>
{
    fn generate_constraints(self, cs: ConstraintSystemRef<Scalar>) -> Result<(), SynthesisError> {
        assert!(SLOTS > 0);
        assert!(COUNT <= SLOTS);
        assert_eq!(self.edges.len(), SLOTS);
        assert_eq!(self.selectors.len(), SLOTS);
        assert_eq!(self.real_flags.len(), SLOTS);

        // Public input order is frozen for B.3.1.8:
        //   0 expected_allocation_state_commit
        //   1 expected_o2_request_commit        (maps to O2 public_inputs[1])
        //   2 expected_o2_edge_binding_commit
        let expected_allocation_state_commit =
            FpVar::new_input(cs.clone(), || Ok(self.expected_allocation_state_commit))?;
        let expected_o2_request_commit =
            FpVar::new_input(cs.clone(), || Ok(self.expected_o2_request_commit))?;
        let expected_o2_edge_binding_commit =
            FpVar::new_input(cs.clone(), || Ok(self.expected_o2_edge_binding_commit))?;
        let zero = FpVar::constant(Scalar::from(0u64));
        let one = FpVar::constant(Scalar::from(1u64));

        // The one and only allocation identity witness in this circuit.
        let allocation_id = FpVar::new_witness(cs.clone(), || Ok(self.allocation_id_fr))?;

        let parent_present = Boolean::new_witness(cs.clone(), || Ok(self.parent_present))?;
        let parent_id = FpVar::new_witness(cs.clone(), || Ok(self.parent_allocation_id_fr))?;
        let not_parent_present = one.clone() - FpVar::from(parent_present.clone());
        (not_parent_present * parent_id.clone()).enforce_equal(&zero)?;

        let a = FpVar::new_witness(cs.clone(), || Ok(self.a))?;
        let c = FpVar::new_witness(cs.clone(), || Ok(self.c))?;
        let d = FpVar::new_witness(cs.clone(), || Ok(self.d))?;
        let l = FpVar::new_witness(cs.clone(), || Ok(self.l))?;
        let q = FpVar::new_witness(cs.clone(), || Ok(self.q))?;
        let f = FpVar::new_witness(cs.clone(), || Ok(self.f))?;
        let r = FpVar::new_witness(cs.clone(), || Ok(self.r))?;
        let version = FpVar::new_witness(cs.clone(), || Ok(self.version))?;
        let epoch = FpVar::new_witness(cs.clone(), || Ok(self.epoch))?;
        let status = FpVar::new_witness(cs.clone(), || Ok(self.status))?;

        let _ = enforce_u64_range_for_var(cs.clone(), a.clone(), None)?;
        let _ = enforce_u64_range_for_var(cs.clone(), c.clone(), None)?;
        let _ = enforce_u64_range_for_var(cs.clone(), d.clone(), None)?;
        let _ = enforce_u64_range_for_var(cs.clone(), l.clone(), None)?;
        let _ = enforce_u64_range_for_var(cs.clone(), q.clone(), None)?;
        let _ = enforce_u64_range_for_var(cs.clone(), f.clone(), None)?;
        let _ = enforce_u64_range_for_var(cs.clone(), r.clone(), None)?;
        let _ = enforce_u64_range_for_var(cs.clone(), version.clone(), None)?;
        let _ = enforce_u64_range_for_var(cs.clone(), epoch.clone(), None)?;

        let status_product = (status.clone()
            - FpVar::constant(Scalar::from(ACCOUNT_STATUS_ACTIVE)))
            * (status.clone() - FpVar::constant(Scalar::from(ACCOUNT_STATUS_FROZEN)))
            * (status.clone() - FpVar::constant(Scalar::from(ACCOUNT_STATUS_CLOSED)));
        status_product.enforce_equal(&zero)?;

        let mut edge_id_vars = Vec::with_capacity(SLOTS);
        let mut child_id_vars = Vec::with_capacity(SLOTS);
        let mut status_vars = Vec::with_capacity(SLOTS);
        let mut version_vars = Vec::with_capacity(SLOTS);
        let mut present_vars = Vec::with_capacity(SLOTS);
        let mut closed_version_vars = Vec::with_capacity(SLOTS);
        for j in 0..SLOTS {
            match &self.edges[j] {
                Some(edge) => {
                    edge_id_vars.push(FpVar::new_witness(cs.clone(), || Ok(edge.edge_id))?);
                    child_id_vars.push(FpVar::new_witness(cs.clone(), || Ok(edge.child_id))?);
                    status_vars.push(FpVar::new_witness(cs.clone(), || Ok(edge.status))?);
                    version_vars.push(FpVar::new_witness(cs.clone(), || Ok(edge.version))?);
                    present_vars.push(Boolean::new_witness(
                        cs.clone(),
                        || Ok(edge.closed_present),
                    )?);
                    closed_version_vars
                        .push(FpVar::new_witness(cs.clone(), || Ok(edge.closed_version))?);
                }
                None => {
                    edge_id_vars.push(FpVar::constant(Scalar::from(0u64)));
                    child_id_vars.push(FpVar::constant(Scalar::from(0u64)));
                    status_vars.push(FpVar::constant(Scalar::from(0u64)));
                    version_vars.push(FpVar::constant(Scalar::from(0u64)));
                    present_vars.push(Boolean::constant(false));
                    closed_version_vars.push(FpVar::constant(Scalar::from(0u64)));
                }
            }
            if j < COUNT {
                enforce_edge_semantics_for_vars(
                    cs.clone(),
                    status_vars[j].clone(),
                    version_vars[j].clone(),
                    present_vars[j].clone(),
                    closed_version_vars[j].clone(),
                )?;
            }
        }

        enforce_allocation_commitments_from_vars::<COUNT>(
            cs.clone(),
            allocation_id,
            one,
            parent_present,
            parent_id,
            a,
            c,
            d,
            l,
            q,
            f,
            r,
            version,
            epoch,
            status,
            &edge_id_vars,
            &child_id_vars,
            &status_vars,
            &version_vars,
            &present_vars,
            &closed_version_vars,
            expected_allocation_state_commit,
        )?;

        // One private target edge. Its edge_id variable is allocated exactly
        // once here and reused by both membership and O2 request binding.
        let target_edge_id = FpVar::new_witness(cs.clone(), || Ok(self.target.edge_id))?;
        let target_child_id = FpVar::new_witness(cs.clone(), || Ok(self.target.child_id))?;
        let target_status = FpVar::new_witness(cs.clone(), || Ok(self.target.status))?;
        let target_version = FpVar::new_witness(cs.clone(), || Ok(self.target.version))?;
        let target_present = Boolean::new_witness(cs.clone(), || Ok(self.target.closed_present))?;
        let target_closed_version =
            FpVar::new_witness(cs.clone(), || Ok(self.target.closed_version))?;
        enforce_edge_semantics_for_vars(
            cs.clone(),
            target_status.clone(),
            target_version.clone(),
            target_present.clone(),
            target_closed_version.clone(),
        )?;

        enforce_request_bound_membership_from_vars::<COUNT>(
            cs.clone(),
            &edge_id_vars,
            &child_id_vars,
            &status_vars,
            &version_vars,
            &present_vars,
            &closed_version_vars,
            target_edge_id.clone(),
            target_child_id,
            target_status,
            target_version,
            target_present,
            target_closed_version,
            self.index,
            &self.selectors,
            &self.real_flags,
        )?;

        let nonce = FpVar::new_witness(cs.clone(), || Ok(self.target_edge_binding_nonce))?;
        enforce_o2_request_edge_binding_from_vars(
            cs,
            expected_o2_request_commit,
            target_edge_id,
            nonce,
            expected_o2_edge_binding_commit,
        )?;

        Ok(())
    }
}

/// B.3.1.6: B.3.1.5 allocation-state composition with one-hot edge membership
/// bound into the same R1CS instance.
///
/// The target edge is private. It is not an externally named edge ID: it is
/// bound field-by-field to one of the real rows that are absorbed into the
/// edge-set commitment E. The same shared allocation ID witness is used for
/// the account state commitment, as the edge-set parent, and in the final
/// allocation-state commitment. There is no separate parent/identity witness.
/// The only public input remains `expected_allocation_state_commit`.
#[derive(Clone, Debug)]
pub struct AllocationMembershipCompositionCircuit<const SLOTS: usize, const COUNT: usize> {
    pub allocation_id_fr: Scalar,

    pub parent_present: bool,
    pub parent_allocation_id_fr: Scalar,

    pub a: Scalar,
    pub c: Scalar,
    pub d: Scalar,
    pub l: Scalar,
    pub q: Scalar,
    pub f: Scalar,
    pub r: Scalar,

    pub version: Scalar,
    pub epoch: Scalar,
    pub status: Scalar,

    pub edges: Vec<Option<EdgeSetCircuitEdge>>,
    pub target: EdgeSetCircuitEdge,
    pub index: usize,
    pub selectors: Vec<bool>,
    pub real_flags: Vec<bool>,
    pub expected_commit: Scalar,
}

impl<const SLOTS: usize, const COUNT: usize> AllocationMembershipCompositionCircuit<SLOTS, COUNT> {
    pub fn from_account_and_edge_set_with_member(
        account: &AccountState,
        edge_set: &EdgeSet,
        index: usize,
    ) -> Self {
        assert!(SLOTS > 0);
        assert!(COUNT <= SLOTS);
        assert_eq!(edge_set.edges.len(), COUNT);
        assert!(index < COUNT);

        let parent_present = account.parent_id.is_some();
        let parent_allocation_id_fr = account
            .parent_id
            .as_ref()
            .map(|id| hash_to_fr(crate::native::DOMAIN_ID, id))
            .unwrap_or_else(|| Scalar::from(0u64));
        let edges = (0..SLOTS)
            .map(|j| edge_set.edges.get(j).map(EdgeSetCircuitEdge::from))
            .collect();
        let mut selectors = vec![false; SLOTS];
        selectors[index] = true;

        Self {
            allocation_id_fr: hash_to_fr(crate::native::DOMAIN_ID, &account.allocation_id),
            parent_present,
            parent_allocation_id_fr,
            a: Scalar::from(account.a),
            c: Scalar::from(account.c),
            d: Scalar::from(account.d),
            l: Scalar::from(account.l),
            q: Scalar::from(account.q),
            f: Scalar::from(account.f),
            r: Scalar::from(account.r),
            version: Scalar::from(account.version),
            epoch: Scalar::from(account.epoch),
            status: Scalar::from(account.status),
            edges,
            target: EdgeSetCircuitEdge::from(&edge_set.edges[index]),
            index,
            selectors,
            real_flags: (0..SLOTS).map(|j| j < COUNT).collect(),
            expected_commit: allocation_state_commit(
                &account.allocation_id,
                account.commit(),
                edge_set.commit(),
            ),
        }
    }
}

impl<const SLOTS: usize, const COUNT: usize> ConstraintSynthesizer<Scalar>
    for AllocationMembershipCompositionCircuit<SLOTS, COUNT>
{
    fn generate_constraints(self, cs: ConstraintSystemRef<Scalar>) -> Result<(), SynthesisError> {
        assert!(SLOTS > 0);
        assert!(COUNT <= SLOTS);
        assert_eq!(self.edges.len(), SLOTS);
        assert_eq!(self.selectors.len(), SLOTS);
        assert_eq!(self.real_flags.len(), SLOTS);

        let expected_commit = FpVar::new_input(cs.clone(), || Ok(self.expected_commit))?;
        let zero = FpVar::constant(Scalar::from(0u64));
        let one = FpVar::constant(Scalar::from(1u64));

        // The one and only allocation identity witness in this circuit.
        let allocation_id = FpVar::new_witness(cs.clone(), || Ok(self.allocation_id_fr))?;

        let parent_present = Boolean::new_witness(cs.clone(), || Ok(self.parent_present))?;
        let parent_id = FpVar::new_witness(cs.clone(), || Ok(self.parent_allocation_id_fr))?;
        let not_parent_present = one.clone() - FpVar::from(parent_present.clone());
        (not_parent_present * parent_id.clone()).enforce_equal(&zero)?;

        let a = FpVar::new_witness(cs.clone(), || Ok(self.a))?;
        let c = FpVar::new_witness(cs.clone(), || Ok(self.c))?;
        let d = FpVar::new_witness(cs.clone(), || Ok(self.d))?;
        let l = FpVar::new_witness(cs.clone(), || Ok(self.l))?;
        let q = FpVar::new_witness(cs.clone(), || Ok(self.q))?;
        let f = FpVar::new_witness(cs.clone(), || Ok(self.f))?;
        let r = FpVar::new_witness(cs.clone(), || Ok(self.r))?;
        let version = FpVar::new_witness(cs.clone(), || Ok(self.version))?;
        let epoch = FpVar::new_witness(cs.clone(), || Ok(self.epoch))?;
        let status = FpVar::new_witness(cs.clone(), || Ok(self.status))?;

        let _ = enforce_u64_range_for_var(cs.clone(), a.clone(), None)?;
        let _ = enforce_u64_range_for_var(cs.clone(), c.clone(), None)?;
        let _ = enforce_u64_range_for_var(cs.clone(), d.clone(), None)?;
        let _ = enforce_u64_range_for_var(cs.clone(), l.clone(), None)?;
        let _ = enforce_u64_range_for_var(cs.clone(), q.clone(), None)?;
        let _ = enforce_u64_range_for_var(cs.clone(), f.clone(), None)?;
        let _ = enforce_u64_range_for_var(cs.clone(), r.clone(), None)?;
        let _ = enforce_u64_range_for_var(cs.clone(), version.clone(), None)?;
        let _ = enforce_u64_range_for_var(cs.clone(), epoch.clone(), None)?;

        let status_product = (status.clone()
            - FpVar::constant(Scalar::from(ACCOUNT_STATUS_ACTIVE)))
            * (status.clone() - FpVar::constant(Scalar::from(ACCOUNT_STATUS_FROZEN)))
            * (status.clone() - FpVar::constant(Scalar::from(ACCOUNT_STATUS_CLOSED)));
        status_product.enforce_equal(&zero)?;

        let mut edge_id_vars = Vec::with_capacity(SLOTS);
        let mut child_id_vars = Vec::with_capacity(SLOTS);
        let mut status_vars = Vec::with_capacity(SLOTS);
        let mut version_vars = Vec::with_capacity(SLOTS);
        let mut present_vars = Vec::with_capacity(SLOTS);
        let mut closed_version_vars = Vec::with_capacity(SLOTS);
        for j in 0..SLOTS {
            match &self.edges[j] {
                Some(edge) => {
                    edge_id_vars.push(FpVar::new_witness(cs.clone(), || Ok(edge.edge_id))?);
                    child_id_vars.push(FpVar::new_witness(cs.clone(), || Ok(edge.child_id))?);
                    status_vars.push(FpVar::new_witness(cs.clone(), || Ok(edge.status))?);
                    version_vars.push(FpVar::new_witness(cs.clone(), || Ok(edge.version))?);
                    present_vars.push(Boolean::new_witness(
                        cs.clone(),
                        || Ok(edge.closed_present),
                    )?);
                    closed_version_vars
                        .push(FpVar::new_witness(cs.clone(), || Ok(edge.closed_version))?);
                }
                None => {
                    edge_id_vars.push(FpVar::constant(Scalar::from(0u64)));
                    child_id_vars.push(FpVar::constant(Scalar::from(0u64)));
                    status_vars.push(FpVar::constant(Scalar::from(0u64)));
                    version_vars.push(FpVar::constant(Scalar::from(0u64)));
                    present_vars.push(Boolean::constant(false));
                    closed_version_vars.push(FpVar::constant(Scalar::from(0u64)));
                }
            }
            if j < COUNT {
                enforce_edge_semantics_for_vars(
                    cs.clone(),
                    status_vars[j].clone(),
                    version_vars[j].clone(),
                    present_vars[j].clone(),
                    closed_version_vars[j].clone(),
                )?;
            }
        }

        // S/E/A are emitted by the same helper used by B.3.1.5. The arrays
        // passed here are the exact variables subsequently used by the
        // membership selector equalities.
        enforce_allocation_commitments_from_vars::<COUNT>(
            cs.clone(),
            allocation_id,
            one.clone(),
            parent_present,
            parent_id,
            a,
            c,
            d,
            l,
            q,
            f,
            r,
            version,
            epoch,
            status,
            &edge_id_vars,
            &child_id_vars,
            &status_vars,
            &version_vars,
            &present_vars,
            &closed_version_vars,
            expected_commit,
        )?;

        // Private target edge fields. They are checked with the B.1 edge
        // semantics and then bound to the selected committed row below.
        let target_edge_id = FpVar::new_witness(cs.clone(), || Ok(self.target.edge_id))?;
        let target_child_id = FpVar::new_witness(cs.clone(), || Ok(self.target.child_id))?;
        let target_status = FpVar::new_witness(cs.clone(), || Ok(self.target.status))?;
        let target_version = FpVar::new_witness(cs.clone(), || Ok(self.target.version))?;
        let target_present = Boolean::new_witness(cs.clone(), || Ok(self.target.closed_present))?;
        let target_closed_version =
            FpVar::new_witness(cs.clone(), || Ok(self.target.closed_version))?;
        enforce_edge_semantics_for_vars(
            cs.clone(),
            target_status.clone(),
            target_version.clone(),
            target_present.clone(),
            target_closed_version.clone(),
        )?;

        let mut selector_vars = Vec::with_capacity(SLOTS);
        for bit in &self.selectors {
            selector_vars.push(Boolean::new_witness(cs.clone(), || Ok(*bit))?);
        }
        let mut real_vars = Vec::with_capacity(SLOTS);
        for bit in &self.real_flags {
            real_vars.push(Boolean::new_witness(cs.clone(), || Ok(*bit))?);
        }
        for j in 0..SLOTS {
            real_vars[j].enforce_equal(&Boolean::constant(j < COUNT))?;
        }

        let mut selector_sum = FpVar::constant(Scalar::from(0u64));
        let mut weighted_sum = FpVar::constant(Scalar::from(0u64));
        for j in 0..SLOTS {
            let sel = FpVar::from(selector_vars[j].clone());
            selector_sum = selector_sum + sel.clone();
            weighted_sum = weighted_sum + sel.clone() * FpVar::constant(Scalar::from(j as u64));
            (sel * (one.clone() - FpVar::from(real_vars[j].clone()))).enforce_equal(&zero)?;
        }
        selector_sum.enforce_equal(&one)?;

        let index_var = FpVar::new_witness(cs.clone(), || Ok(Scalar::from(self.index as u64)))?;
        let _ = enforce_u64_range_for_var(cs.clone(), index_var.clone(), None)?;
        weighted_sum.enforce_equal(&index_var)?;

        // Full six-field binding. Each equality uses the same edge-row R1CS
        // variables that were passed to the edge-set Poseidon above. There is
        // no separate membership edge array.
        for j in 0..SLOTS {
            let sel = FpVar::from(selector_vars[j].clone());
            (sel.clone() * (target_edge_id.clone() - edge_id_vars[j].clone()))
                .enforce_equal(&zero)?;
            (sel.clone() * (target_child_id.clone() - child_id_vars[j].clone()))
                .enforce_equal(&zero)?;
            (sel.clone() * (target_status.clone() - status_vars[j].clone()))
                .enforce_equal(&zero)?;
            (sel.clone() * (target_version.clone() - version_vars[j].clone()))
                .enforce_equal(&zero)?;
            (sel.clone()
                * (FpVar::from(target_present.clone()) - FpVar::from(present_vars[j].clone())))
            .enforce_equal(&zero)?;
            (sel * (target_closed_version.clone() - closed_version_vars[j].clone()))
                .enforce_equal(&zero)?;
        }

        Ok(())
    }
}
