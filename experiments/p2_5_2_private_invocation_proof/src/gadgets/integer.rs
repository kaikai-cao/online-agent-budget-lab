use agent_iam_zkp::relation::Scalar;
use ark_ff::{Field, PrimeField};
use ark_r1cs_std::alloc::AllocVar;
use ark_r1cs_std::boolean::Boolean;
use ark_r1cs_std::eq::EqGadget;
use ark_r1cs_std::fields::fp::FpVar;
use ark_r1cs_std::fields::FieldVar;
use ark_r1cs_std::R1CSVar;
use ark_relations::r1cs::{ConstraintSystemRef, SynthesisError};
use std::ops::Not;

pub fn u64_bits(value: u64) -> [bool; 64] {
    let mut bits = [false; 64];
    for (i, bit) in bits.iter_mut().enumerate() {
        *bit = ((value >> i) & 1) == 1;
    }
    bits
}

pub fn fp_u64(value: &FpVar<Scalar>) -> u64 {
    value
        .value()
        .map(|v| v.into_bigint().as_ref()[0])
        .unwrap_or(0)
}

/// Canonical 64-bit decomposition. A field value above u64::MAX fails
/// recomposition; no implicit truncation is accepted.
pub fn enforce_u64_range_for_var(
    cs: ConstraintSystemRef<Scalar>,
    value_var: FpVar<Scalar>,
    bits_override: Option<[bool; 64]>,
) -> Result<[Boolean<Scalar>; 64], SynthesisError> {
    let bits = bits_override.unwrap_or_else(|| u64_bits(fp_u64(&value_var)));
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
    Ok(bools.try_into().expect("64 bits"))
}

pub fn alloc_u64(
    cs: ConstraintSystemRef<Scalar>,
    value: u64,
) -> Result<FpVar<Scalar>, SynthesisError> {
    let var = FpVar::new_witness(cs.clone(), || Ok(Scalar::from(value)))?;
    enforce_u64_range_for_var(cs.clone(), var.clone(), None)?;
    Ok(var)
}

/// Returns `a <= b` for canonical u64 witnesses.
///
/// `b + 2^64 - a` lies in (0, 2^65); its bit 64 is 1 exactly when a <= b.
pub fn u64_le_var(
    cs: ConstraintSystemRef<Scalar>,
    a: &FpVar<Scalar>,
    b: &FpVar<Scalar>,
) -> Result<Boolean<Scalar>, SynthesisError> {
    let av = fp_u64(a) as u128;
    let bv = fp_u64(b) as u128;
    let d = bv + (1u128 << 64) - av;
    let mut bits = Vec::with_capacity(65);
    for i in 0..65 {
        bits.push(Boolean::new_witness(cs.clone(), || Ok(((d >> i) & 1) == 1))?);
    }
    let mut recomposed = FpVar::constant(Scalar::from(0u64));
    for (i, bit) in bits.iter().enumerate() {
        let weight = FpVar::constant(Scalar::from(1u128 << i));
        recomposed = recomposed + FpVar::from(bit.clone()) * weight;
    }
    let target = FpVar::constant(Scalar::from(1u128 << 64)) + b.clone() - a.clone();
    recomposed.enforce_equal(&target)?;
    Ok(bits[64].clone())
}

pub fn u64_lt_var(
    cs: ConstraintSystemRef<Scalar>,
    a: &FpVar<Scalar>,
    b: &FpVar<Scalar>,
) -> Result<Boolean<Scalar>, SynthesisError> {
    Ok(u64_le_var(cs, b, a)?.not())
}

/// Constraints `x == 0` into a Boolean without a host-side branch.
pub fn is_zero_var(
    cs: ConstraintSystemRef<Scalar>,
    x: &FpVar<Scalar>,
) -> Result<Boolean<Scalar>, SynthesisError> {
    let value = x.value().unwrap_or_else(|_| Scalar::from(0u64));
    let is_zero = value == Scalar::from(0u64);
    let inverse_value = if is_zero { Scalar::from(0u64) } else { value.inverse().unwrap() };
    let inverse = FpVar::new_witness(cs.clone(), || Ok(inverse_value))?;
    let flag = Boolean::new_witness(cs.clone(), || Ok(is_zero))?;
    let one = FpVar::constant(Scalar::from(1u64));
    (x.clone() * inverse).enforce_equal(&(one - FpVar::from(flag.clone())))?;
    Ok(flag)
}
