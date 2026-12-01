use ark_r1cs_std::alloc::AllocVar;
use ark_r1cs_std::fields::fp::FpVar;
use ark_relations::r1cs::{
    ConstraintSynthesizer, ConstraintSystem, ConstraintSystemRef, SynthesisError,
};
use p2_5_1_b3_groth16_spike::circuit::{
    add_u64_var, enforce_positive_u64_var, enforce_u64_range_for_var, sub_u64_var,
};
use p2_5_1_b3_groth16_spike::native::Scalar;

fn satisfied<C: ConstraintSynthesizer<Scalar>>(circuit: C) -> (bool, usize) {
    let cs = ConstraintSystem::new_ref();
    circuit.generate_constraints(cs.clone()).unwrap();
    let ok = cs.is_satisfied().unwrap();
    (ok, cs.num_constraints())
}

#[derive(Clone, Debug)]
struct RangeWitnessCircuit {
    value: Scalar,
    bits_override: Option<[bool; 64]>,
}

impl ConstraintSynthesizer<Scalar> for RangeWitnessCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Scalar>) -> Result<(), SynthesisError> {
        let value = FpVar::new_witness(cs.clone(), || Ok(self.value))?;
        let _ = enforce_u64_range_for_var(cs, value, self.bits_override)?;
        Ok(())
    }
}

#[derive(Clone, Debug)]
struct SubWitnessCircuit {
    a: u64,
    b: u64,
    diff_override: Option<u64>,
    borrow_override: Option<[bool; 65]>,
}

impl ConstraintSynthesizer<Scalar> for SubWitnessCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Scalar>) -> Result<(), SynthesisError> {
        let a = FpVar::new_witness(cs.clone(), || Ok(Scalar::from(self.a)))?;
        let b = FpVar::new_witness(cs.clone(), || Ok(Scalar::from(self.b)))?;
        let _ = sub_u64_var(cs, a, b, self.diff_override, self.borrow_override)?;
        Ok(())
    }
}

#[derive(Clone, Debug)]
struct AddWitnessCircuit {
    a: u64,
    b: u64,
    sum_override: Option<u64>,
    carry_override: Option<[bool; 65]>,
}

impl ConstraintSynthesizer<Scalar> for AddWitnessCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Scalar>) -> Result<(), SynthesisError> {
        let a = FpVar::new_witness(cs.clone(), || Ok(Scalar::from(self.a)))?;
        let b = FpVar::new_witness(cs.clone(), || Ok(Scalar::from(self.b)))?;
        let _ = add_u64_var(cs, a, b, self.sum_override, self.carry_override)?;
        Ok(())
    }
}

#[derive(Clone, Debug)]
struct PositiveWitnessCircuit {
    value: Scalar,
}

impl ConstraintSynthesizer<Scalar> for PositiveWitnessCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Scalar>) -> Result<(), SynthesisError> {
        let value = FpVar::new_witness(cs.clone(), || Ok(self.value))?;
        enforce_positive_u64_var(cs, value)
    }
}

#[test]
fn generic_range_accepts_private_witness_boundaries() {
    for value in [0u64, 1u64, u64::MAX] {
        let circuit = RangeWitnessCircuit {
            value: Scalar::from(value),
            bits_override: None,
        };
        let (ok, constraints) = satisfied(circuit);
        assert!(ok, "private u64 witness {value} must satisfy range gadget");
        println!("GENERIC_RANGE_OK_{value}_CONSTRAINTS={constraints}");
    }
}

#[test]
fn generic_range_rejects_field_element_above_u64() {
    let circuit = RangeWitnessCircuit {
        value: Scalar::from(u64::MAX) + Scalar::from(1u64),
        bits_override: None,
    };
    let (ok, _) = satisfied(circuit);
    assert!(!ok, "field element above u64::MAX must be rejected");
}

#[test]
fn generic_range_rejects_wrong_bit_decomposition() {
    let mut bits = [false; 64];
    // Claim 1 = 2 by moving the witness bit from position 0 to position 1.
    bits[1] = true;
    let circuit = RangeWitnessCircuit {
        value: Scalar::from(1u64),
        bits_override: Some(bits),
    };
    let (ok, _) = satisfied(circuit);
    assert!(!ok, "wrong bit decomposition must be rejected");
}

#[test]
fn generic_subtraction_accepts_private_witness_operands() {
    for (a, b) in [(10u64, 3u64), (0u64, 0u64), (u64::MAX, u64::MAX)] {
        let circuit = SubWitnessCircuit {
            a,
            b,
            diff_override: None,
            borrow_override: None,
        };
        let (ok, constraints) = satisfied(circuit);
        assert!(ok, "generic checked subtraction {a} - {b} must pass");
        println!("GENERIC_SUB_OK_{a}_{b}_CONSTRAINTS={constraints}");
    }
}

#[test]
fn generic_subtraction_rejects_underflow_forged_diff_and_borrow_chains() {
    let underflow = SubWitnessCircuit {
        a: 0,
        b: 1,
        diff_override: None,
        borrow_override: None,
    };
    let (ok, _) = satisfied(underflow);
    assert!(!ok, "0 - 1 must be rejected by the final borrow constraint");

    let forged_diff = SubWitnessCircuit {
        a: 10,
        b: 3,
        diff_override: Some(6),
        borrow_override: None,
    };
    let (ok, _) = satisfied(forged_diff);
    assert!(!ok, "forged difference must break the borrow equations");

    let mut forged_initial = [false; 65];
    forged_initial[0] = true;
    let initial_borrow = SubWitnessCircuit {
        a: 10,
        b: 3,
        diff_override: Some(7),
        borrow_override: Some(forged_initial),
    };
    let (ok, _) = satisfied(initial_borrow);
    assert!(!ok, "forged initial borrow must be rejected");

    let mut forged_final = [false; 65];
    forged_final[64] = true;
    let final_borrow = SubWitnessCircuit {
        a: 10,
        b: 3,
        diff_override: Some(7),
        borrow_override: Some(forged_final),
    };
    let (ok, _) = satisfied(final_borrow);
    assert!(!ok, "forged final borrow must be rejected");
}

#[test]
fn generic_addition_accepts_private_witness_operands() {
    for (a, b) in [(0u64, 0u64), (10u64, 3u64), (u64::MAX, 0u64)] {
        let circuit = AddWitnessCircuit {
            a,
            b,
            sum_override: None,
            carry_override: None,
        };
        let (ok, constraints) = satisfied(circuit);
        assert!(ok, "generic checked addition {a} + {b} must pass");
        println!("GENERIC_ADD_OK_{a}_{b}_CONSTRAINTS={constraints}");
    }
}

#[test]
fn generic_addition_rejects_overflow_forged_sum_and_carry_chain() {
    let overflow = AddWitnessCircuit {
        a: u64::MAX,
        b: 1,
        sum_override: None,
        carry_override: None,
    };
    let (ok, _) = satisfied(overflow);
    assert!(
        !ok,
        "u64::MAX + 1 must be rejected by the final carry constraint"
    );

    let forged_sum = AddWitnessCircuit {
        a: 10,
        b: 3,
        sum_override: Some(12),
        carry_override: None,
    };
    let (ok, _) = satisfied(forged_sum);
    assert!(!ok, "forged sum must break the carry equations");

    let forged_carry = AddWitnessCircuit {
        a: 10,
        b: 3,
        sum_override: Some(13),
        carry_override: Some([false; 65]),
    };
    let (ok, _) = satisfied(forged_carry);
    assert!(!ok, "forged carry chain must be rejected");
}

#[test]
fn generic_positive_gadget_accepts_positive_private_witnesses() {
    for value in [1u64, u64::MAX] {
        let circuit = PositiveWitnessCircuit {
            value: Scalar::from(value),
        };
        let (ok, constraints) = satisfied(circuit);
        assert!(ok, "positive private witness {value} must be accepted");
        println!("GENERIC_POSITIVE_OK_{value}_CONSTRAINTS={constraints}");
    }
}

#[test]
fn generic_positive_gadget_rejects_zero() {
    let circuit = PositiveWitnessCircuit {
        value: Scalar::from(0u64),
    };
    let (ok, _) = satisfied(circuit);
    assert!(!ok, "zero must be rejected by the x > 0 gadget");
}
