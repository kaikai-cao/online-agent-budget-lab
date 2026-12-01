//! Setup/prove/verify helpers and versioned artifact writing for AC-1.

use crate::ac1_circuit::Ac1Circuit;
use crate::ac1_public_inputs::Ac1PublicInputs;
use crate::ac1_relation::Scalar;
use crate::ac1_witness::Ac1Witness;
use crate::{AC1_ARKWORKS_VERSION, AC1_CURVE, AC1_RELATION_ID, AC1_SCHEMA_VERSION};
use ark_bls12_381::Bls12_381;
use ark_crypto_primitives::snark::{CircuitSpecificSetupSNARK, SNARK};
use ark_groth16::{prepare_verifying_key, Groth16, Proof, ProvingKey, VerifyingKey};
use ark_relations::r1cs::SynthesisError;
use ark_serialize::{CanonicalSerialize, Compress};
use ark_std::rand::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub struct Ac1SetupArtifacts {
    pub pk: ProvingKey<Bls12_381>,
    pub vk: VerifyingKey<Bls12_381>,
}

pub fn setup<R: RngCore + CryptoRng>(rng: &mut R) -> Result<Ac1SetupArtifacts, SynthesisError> {
    let public = Ac1PublicInputs::from_witness(&crate::ac1_witness::valid_witness());
    let circuit = Ac1Circuit::setup_shape(public);
    let (pk, vk) = Groth16::<Bls12_381>::setup(circuit, rng)?;
    Ok(Ac1SetupArtifacts { pk, vk })
}

pub fn prove<R: RngCore + CryptoRng>(
    pk: &ProvingKey<Bls12_381>,
    public: &Ac1PublicInputs,
    witness: &Ac1Witness,
    rng: &mut R,
) -> Result<Proof<Bls12_381>, SynthesisError> {
    let circuit = Ac1Circuit::new(*public, witness.clone());
    Groth16::<Bls12_381>::prove(pk, circuit, rng)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ac1VerifyError {
    ProofInvalid,
}

pub fn cryptographic_verify(
    vk: &VerifyingKey<Bls12_381>,
    public: &Ac1PublicInputs,
    proof: &Proof<Bls12_381>,
) -> Result<(), Ac1VerifyError> {
    if verify_raw(vk, &public.as_vec(), proof) {
        Ok(())
    } else {
        Err(Ac1VerifyError::ProofInvalid)
    }
}

/// Verification against a raw public input slice. Used by cross-key tests,
/// where the public inputs may belong to a different relation version.
pub fn verify_raw(
    vk: &VerifyingKey<Bls12_381>,
    public_inputs: &[Scalar],
    proof: &Proof<Bls12_381>,
) -> bool {
    let pvk = prepare_verifying_key(vk);
    matches!(
        Groth16::<Bls12_381>::verify_with_processed_vk(&pvk, public_inputs, proof),
        Ok(true)
    )
}

fn serialized<T: CanonicalSerialize>(value: &T) -> Vec<u8> {
    let mut bytes = Vec::new();
    value
        .serialize_with_mode(&mut bytes, Compress::Yes)
        .expect("serialization must succeed");
    bytes
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

pub struct ArtifactManifest {
    pub path: PathBuf,
    pub pk_sha256: String,
    pub vk_sha256: String,
}

#[allow(clippy::too_many_arguments)]
pub fn write_artifacts(
    out_dir: &Path,
    artifacts: &Ac1SetupArtifacts,
    num_constraints: usize,
    num_instance_variables: usize,
    num_witness_variables: usize,
) -> io::Result<ArtifactManifest> {
    fs::create_dir_all(out_dir)?;
    let pk_bytes = serialized(&artifacts.pk);
    let vk_bytes = serialized(&artifacts.vk);

    let pk_path = out_dir.join(format!("{AC1_RELATION_ID}-pk.bin"));
    let vk_path = out_dir.join(format!("{AC1_RELATION_ID}-vk.bin"));
    let manifest_path = out_dir.join(format!("{AC1_RELATION_ID}-params.json"));
    fs::write(&pk_path, &pk_bytes)?;
    fs::write(&vk_path, &vk_bytes)?;

    let pk_sha256 = sha256_hex(&pk_bytes);
    let vk_sha256 = sha256_hex(&vk_bytes);
    let manifest = format!(
        concat!(
            "{{\n",
            "  \"relation_id\": \"{}\",\n",
            "  \"schema_version\": \"{}\",\n",
            "  \"curve\": \"{}\",\n",
            "  \"arkworks_version\": \"{}\",\n",
            "  \"public_input_names\": [\"approval_tag\", \"request_commit\", \"policy_version\", \"op_digest\", \"nullifier\"],\n",
            "  \"num_constraints\": {},\n",
            "  \"num_instance_variables\": {},\n",
            "  \"num_witness_variables\": {},\n",
            "  \"pk_file\": \"{}\",\n",
            "  \"pk_sha256\": \"{}\",\n",
            "  \"vk_file\": \"{}\",\n",
            "  \"vk_sha256\": \"{}\"\n",
            "}}\n"
        ),
        AC1_RELATION_ID,
        AC1_SCHEMA_VERSION,
        AC1_CURVE,
        AC1_ARKWORKS_VERSION,
        num_constraints,
        num_instance_variables,
        num_witness_variables,
        pk_path.file_name().unwrap().to_string_lossy(),
        pk_sha256,
        vk_path.file_name().unwrap().to_string_lossy(),
        vk_sha256,
    );
    fs::write(&manifest_path, manifest.as_bytes())?;

    Ok(ArtifactManifest {
        path: manifest_path,
        pk_sha256,
        vk_sha256,
    })
}
