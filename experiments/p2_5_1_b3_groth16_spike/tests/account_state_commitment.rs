use ark_ff::PrimeField;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem};
use p2_5_1_b3_groth16_spike::circuit::{state_commitment_circuit, AccountStateCommitmentCircuit};
use p2_5_1_b3_groth16_spike::native::{
    domain_fr, fr_dec, hash_to_fr, poseidon_hash_native, tv1_account, AccountState, Scalar,
    ACCOUNT_STATUS_FROZEN, DOMAIN_ID, DOMAIN_STATE_ACCOUNT, TV1_STATE_COMMIT_DEC,
};

fn satisfied(circuit: impl ConstraintSynthesizer<Scalar>) -> (bool, usize) {
    let cs = ConstraintSystem::new_ref();
    circuit.generate_constraints(cs.clone()).unwrap();
    let ok = cs.is_satisfied().unwrap();
    (ok, cs.num_constraints())
}

fn fr_from_hex(hex: &str) -> Scalar {
    let raw = hex.strip_prefix("0x").unwrap_or(hex);
    assert_eq!(raw.len(), 64, "frozen B.1 value must be 32 bytes");
    let mut bytes = [0u8; 32];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&raw[2 * i..2 * i + 2], 16).unwrap();
    }
    Scalar::from_be_bytes_mod_order(&bytes)
}

fn tv1_commit() -> Scalar {
    fr_dec(TV1_STATE_COMMIT_DEC)
}

fn native_commit_from_parts(circuit: &AccountStateCommitmentCircuit) -> Scalar {
    poseidon_hash_native(&[
        domain_fr(DOMAIN_STATE_ACCOUNT),
        Scalar::from(1u64),
        circuit.allocation_id_fr,
        Scalar::from(u64::from(circuit.parent_present)),
        circuit.parent_allocation_id_fr,
        circuit.a,
        circuit.c,
        circuit.d,
        circuit.l,
        circuit.q,
        circuit.f,
        circuit.r,
        circuit.version,
        circuit.epoch,
        circuit.status,
    ])
}

fn b1_variant(name: &str) -> AccountState {
    let mut account = tv1_account();
    match name {
        "TV2" => {
            account.a = 30;
            account.c = 100;
        }
        "TV4" => account.allocation_id = "root/agent-A/child-C".to_string(),
        "TV5" => account.parent_id = Some("root/agent-Z".to_string()),
        "TV6" => {
            account.q = 21;
            account.f = 14;
        }
        "TV7" => account.version = 13,
        "TV8" => account.status = ACCOUNT_STATUS_FROZEN,
        other => panic!("unknown B.1 vector: {other}"),
    }
    account
}

fn set_field(circuit: &mut AccountStateCommitmentCircuit, field: &str, value: Scalar) {
    match field {
        "a" => circuit.a = value,
        "c" => circuit.c = value,
        "d" => circuit.d = value,
        "l" => circuit.l = value,
        "q" => circuit.q = value,
        "f" => circuit.f = value,
        "r" => circuit.r = value,
        "version" => circuit.version = value,
        "epoch" => circuit.epoch = value,
        other => panic!("unknown u64 account field: {other}"),
    }
}

#[test]
fn tv1_native_and_typed_r1cs_commitments_match_b1() {
    let account = tv1_account();
    let expected = tv1_commit();
    assert_eq!(account.commit(), expected);

    let (ok, constraints) = satisfied(state_commitment_circuit(&account, expected));
    assert!(ok, "TV1 typed account state circuit must be satisfied");
    println!("ACCOUNT_TV1_CONSTRAINTS={constraints}");

    let wrong = expected + Scalar::from(1u64);
    let (wrong_ok, _) = satisfied(state_commitment_circuit(&account, wrong));
    assert!(!wrong_ok, "wrong public commitment must be rejected");
}

#[test]
fn b1_diff_vectors_match_frozen_commitments_and_reject_tv1_commitment() {
    let vectors = [
        (
            "TV2",
            "0x6690916c8c1b76d829e765fad0f5aa595a390d89bd1504cdaa2162d9777b5b74",
        ),
        (
            "TV4",
            "0x675ab62b42a3dea56db7e34d9533eab366ea1c4bbf2af40190626241167df595",
        ),
        (
            "TV5",
            "0x2d46886706c0e985381d7ecfeb9ceaf8c34d35d3de687a7f84dda6389786624e",
        ),
        (
            "TV6",
            "0x7330de5a1abd8f5468962dc80ba50ab94683a61bf7307ba34d568efdaa06fa83",
        ),
        (
            "TV7",
            "0x64ac8250683181ba7a59d644a61b684a4ff1e4d3d85d6971a00f6eb40f8c2c83",
        ),
        (
            "TV8",
            "0x20c30d6b9ff681bdf635b39cb5af3df28c5f94f56135b5d242347d683039a69f",
        ),
    ];

    for (name, hex) in vectors {
        let account = b1_variant(name);
        let expected = fr_from_hex(hex);
        assert_eq!(account.commit(), expected, "{name} native commitment");
        assert_ne!(expected, tv1_commit(), "{name} must differ from TV1");

        let (ok, constraints) = satisfied(state_commitment_circuit(&account, expected));
        assert!(ok, "{name} typed circuit must be satisfied");
        println!("ACCOUNT_{name}_CONSTRAINTS={constraints}");

        let (stale_ok, _) = satisfied(state_commitment_circuit(&account, tv1_commit()));
        assert!(
            !stale_ok,
            "{name} must reject the stale TV1 public commitment"
        );
    }
}

#[test]
fn parent_optional_field_is_constrained_in_r1cs() {
    let with_parent = tv1_account();
    let (ok, _) = satisfied(state_commitment_circuit(&with_parent, with_parent.commit()));
    assert!(ok, "valid parent_present=true witness must pass");

    let mut without_parent = tv1_account();
    without_parent.parent_id = None;
    let (ok, _) = satisfied(state_commitment_circuit(
        &without_parent,
        without_parent.commit(),
    ));
    assert!(ok, "valid parent_present=false witness must pass");

    let mut bad = state_commitment_circuit(&tv1_account(), tv1_commit());
    bad.parent_present = false;
    bad.parent_allocation_id_fr = hash_to_fr(DOMAIN_ID, "root/agent-A");
    bad.expected_commit = native_commit_from_parts(&bad);
    let (bad_ok, _) = satisfied(bad);
    assert!(
        !bad_ok,
        "parent_present=false with nonzero parent ID must be rejected"
    );
}

#[test]
fn account_status_enum_accepts_1_2_3_and_rejects_0_4() {
    for status in [1u64, 2u64, 3u64] {
        let mut circuit = state_commitment_circuit(&tv1_account(), tv1_commit());
        circuit.status = Scalar::from(status);
        circuit.expected_commit = native_commit_from_parts(&circuit);
        let (ok, _) = satisfied(circuit);
        assert!(ok, "account status {status} must be accepted");
    }

    for status in [0u64, 4u64] {
        let mut circuit = state_commitment_circuit(&tv1_account(), tv1_commit());
        circuit.status = Scalar::from(status);
        circuit.expected_commit = native_commit_from_parts(&circuit);
        let (ok, _) = satisfied(circuit);
        assert!(!ok, "account status {status} must be rejected");
    }
}

#[test]
fn all_nine_u64_fields_are_range_constrained_in_the_state_commitment_circuit() {
    let fields = ["a", "c", "d", "l", "q", "f", "r", "version", "epoch"];
    let above_u64 = Scalar::from(u64::MAX) + Scalar::from(1u64);

    for field in fields {
        let mut good = state_commitment_circuit(&tv1_account(), tv1_commit());
        good.expected_commit = native_commit_from_parts(&good);
        let (ok, constraints) = satisfied(good.clone());
        assert!(ok, "TV1 value for {field} must be accepted");
        println!("ACCOUNT_RANGE_OK_{field}_CONSTRAINTS={constraints}");

        let mut bad = good;
        set_field(&mut bad, field, above_u64);
        bad.expected_commit = native_commit_from_parts(&bad);
        let (bad_ok, _) = satisfied(bad);
        assert!(!bad_ok, "above-u64 field {field} must be rejected");
    }
}

#[test]
fn account_state_circuit_has_only_the_expected_commitment_as_public_input() {
    let cs = ConstraintSystem::new_ref();
    state_commitment_circuit(&tv1_account(), tv1_commit())
        .generate_constraints(cs.clone())
        .unwrap();
    assert_eq!(
        cs.num_instance_variables(),
        2,
        "instance variables must be one implicit constant plus expected_state_commit"
    );
}
