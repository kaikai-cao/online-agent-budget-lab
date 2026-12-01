use ark_bls12_381::Fr;
use ark_r1cs_std::alloc::AllocVar;
use ark_r1cs_std::boolean::Boolean;
use ark_r1cs_std::eq::EqGadget;
use ark_r1cs_std::fields::fp::FpVar;
use ark_relations::r1cs::{
    ConstraintSynthesizer, ConstraintSystem, ConstraintSystemRef, SynthesisError,
};
use p2_5_1_b3_groth16_spike::circuit::{
    enforce_u64_range_for_var, sub_with_borrow_gadget, u64_bits,
};
use p2_5_1_b3_groth16_spike::native::Scalar;

#[derive(Clone, Debug)]
struct RangeCircuit {
    value: Scalar,
    bits: Option<[bool; 64]>,
}

impl ConstraintSynthesizer<Scalar> for RangeCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Scalar>) -> Result<(), SynthesisError> {
        let value_var = FpVar::new_witness(cs.clone(), || Ok(self.value))?;
        let _ = enforce_u64_range_for_var(cs, value_var, self.bits)?;
        Ok(())
    }
}

#[derive(Clone, Debug)]
struct SubCircuit {
    a: u64,
    b: u64,
    diff_override: Option<u64>,
    borrow_override: Option<[bool; 65]>,
    checked: bool,
}

impl ConstraintSynthesizer<Scalar> for SubCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Scalar>) -> Result<(), SynthesisError> {
        let (_, final_borrow) = sub_with_borrow_gadget(
            cs.clone(),
            self.a,
            self.b,
            self.diff_override,
            self.borrow_override,
        )?;
        if self.checked {
            final_borrow.enforce_equal(&Boolean::constant(false))?;
        }
        Ok(())
    }
}

fn satisfied(circuit: impl ConstraintSynthesizer<Scalar>) -> (bool, usize) {
    let cs = ConstraintSystem::new_ref();
    circuit.generate_constraints(cs.clone()).unwrap();
    let ok = cs.is_satisfied().unwrap();
    (ok, cs.num_constraints())
}

#[test]
fn u64_range_accepts_boundary_values() {
    for value in [0u64, 1u64, u64::MAX] {
        let (ok, constraints) = satisfied(RangeCircuit {
            value: Scalar::from(value),
            bits: None,
        });
        assert!(ok, "valid u64 {value} must satisfy range gadget");
        println!("U64_RANGE_OK_{value}_CONSTRAINTS={constraints}");
    }
}

#[test]
fn u64_range_rejects_field_element_above_u64_max() {
    let value = Scalar::from(u64::MAX) + Scalar::from(1u64);
    let (ok, _) = satisfied(RangeCircuit {
        value,
        bits: Some(u64_bits(u64::MAX)),
    });
    assert!(!ok, "field element above u64::MAX must be rejected");
}

#[test]
fn u64_range_rejects_wrong_bit_decomposition() {
    let (ok, _) = satisfied(RangeCircuit {
        value: Scalar::from(1u64),
        bits: Some([false; 64]),
    });
    assert!(!ok, "inconsistent 64-bit decomposition must be rejected");
}

#[test]
fn checked_subtraction_accepts_non_negative_differences() {
    for (a, b) in [
        (10u64, 3u64),
        (0u64, 0u64),
        (u64::MAX, u64::MAX),
        (u64::MAX, 1u64),
    ] {
        let (ok, constraints) = satisfied(SubCircuit {
            a,
            b,
            diff_override: None,
            borrow_override: None,
            checked: true,
        });
        assert!(ok, "checked subtraction {a} - {b} must satisfy");
        println!("CHECKED_SUB_OK_{a}_{b}_CONSTRAINTS={constraints}");
    }
}

#[test]
fn checked_subtraction_rejects_underflow() {
    let (ok, _) = satisfied(SubCircuit {
        a: 0,
        b: 1,
        diff_override: None,
        borrow_override: None,
        checked: true,
    });
    assert!(!ok, "0 - 1 must be rejected by final borrow constraint");
}

#[test]
fn checked_subtraction_rejects_forged_initial_borrow() {
    // Review regression: without constraining borrow[0] = 0, the equation
    // a_i + 2*borrow[i+1] = b_i + borrow[i] + diff_i accepts 5 - 3 = 1
    // with borrow[0..3] = [1, 1, 1] and final borrow 0.
    let mut borrows = [false; 65];
    for bit in borrows.iter_mut().take(3) {
        *bit = true;
    }
    let (ok, _) = satisfied(SubCircuit {
        a: 5,
        b: 3,
        diff_override: Some(1),
        borrow_override: Some(borrows),
        checked: true,
    });
    assert!(
        !ok,
        "forged borrow chain must not make 5 - 3 = 1 satisfiable"
    );
}

#[test]
fn checked_subtraction_rejects_field_wraparound_claim() {
    // Claiming 0 - 1 = u64::MAX still leaves final borrow = 1; requiring the
    // borrow to be zero makes the field-like wraparound unsatisfiable.
    let (ok, _) = satisfied(SubCircuit {
        a: 0,
        b: 1,
        diff_override: Some(u64::MAX),
        borrow_override: None,
        checked: true,
    });
    assert!(
        !ok,
        "domain wraparound must not be accepted as checked subtraction"
    );

    // Even if the borrow chain is also forged to zero, the per-bit equation at
    // limb 0 must fail.
    let (ok_forged, _) = satisfied(SubCircuit {
        a: 0,
        b: 1,
        diff_override: Some(u64::MAX),
        borrow_override: Some([false; 65]),
        checked: true,
    });
    assert!(!ok_forged);
}

#[test]
fn encoding_is_not_a_range_proof_without_bits() {
    let value = Scalar::from(Fr::from(u64::MAX) + Fr::from(1u64));
    // `FpVar::new_witness` only places the field element in the witness; the
    // range gadget is what rejects it. This test documents the separation.
    let (ok, _) = satisfied(RangeCircuit {
        value,
        bits: Some(u64_bits(u64::MAX)),
    });
    assert!(!ok);
}
