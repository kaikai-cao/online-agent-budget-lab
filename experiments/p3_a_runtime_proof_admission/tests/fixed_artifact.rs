use std::fs;
use std::path::PathBuf;

use agent_iam_zkp::relation::Scalar;
use ark_bls12_381::Bls12_381;
use ark_groth16::{prepare_verifying_key, Groth16, Proof, VerifyingKey};
use ark_serialize::CanonicalDeserialize;
use ark_snark::SNARK;
use serde_json::Value;

fn testdata() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata")
}

fn load_inputs() -> Vec<Scalar> {
    let text = fs::read_to_string(testdata().join("public_inputs.json")).unwrap();
    let value: Value = serde_json::from_str(&text).unwrap();
    value["public_inputs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item.as_str().unwrap().parse::<Scalar>().unwrap())
        .collect()
}

#[test]
fn fixed_artifact_verifies_and_rejects_tampering() {
    let vk_bytes = fs::read(testdata().join("verification_key.bin")).unwrap();
    let proof_bytes = fs::read(testdata().join("valid_proof.bin")).unwrap();
    let vk = VerifyingKey::<Bls12_381>::deserialize_compressed(&vk_bytes[..]).unwrap();
    let proof = Proof::<Bls12_381>::deserialize_compressed(&proof_bytes[..]).unwrap();
    let pvk = prepare_verifying_key(&vk);
    let public = load_inputs();
    assert_eq!(public.len(), 9);
    assert!(matches!(
        Groth16::<Bls12_381>::verify_with_processed_vk(&pvk, &public, &proof),
        Ok(true)
    ));

    for index in 0..public.len() {
        let mut tampered = public.clone();
        tampered[index] += Scalar::from(1u64);
        assert!(!matches!(
            Groth16::<Bls12_381>::verify_with_processed_vk(&pvk, &tampered, &proof),
            Ok(true)
        ));
    }

    let mut bad_proof = proof_bytes.clone();
    *bad_proof.last_mut().unwrap() ^= 0xff;
    let decoded = Proof::<Bls12_381>::deserialize_compressed(&bad_proof[..]);
    if let Ok(decoded) = decoded {
        assert!(!matches!(
            Groth16::<Bls12_381>::verify_with_processed_vk(&pvk, &public, &decoded),
            Ok(true)
        ));
    }
}
