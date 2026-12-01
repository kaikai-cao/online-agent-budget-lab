use agent_iam_zkp_ac1::ac1_circuit::structural_counts;
use agent_iam_zkp_ac1::ac1_io::{prove, setup, verify_raw, write_artifacts};
use agent_iam_zkp_ac1::ac1_public_inputs::{Ac1PublicInputs, PUBLIC_INPUT_NAMES};
use agent_iam_zkp_ac1::ac1_witness::{valid_witness, WITNESS_FIELD_NAMES};
use agent_iam_zkp_ac1::{AC1_ARKWORKS_VERSION, AC1_CURVE, AC1_RELATION_ID, AC1_SCHEMA_VERSION};
use ark_serialize::{CanonicalSerialize, Compress};
use ark_std::rand::rngs::StdRng;
use ark_std::rand::SeedableRng;
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

fn csv_header() -> &'static str {
    "variant,repeat,setup_ms,prove_ms,verify_ms,proof_bytes,num_constraints,num_instance_variables,num_witness_variables,public_inputs,witness_fields,ok\n"
}

fn main() {
    let out_dir = PathBuf::from(
        std::env::var("AC1_RESULTS_DIR").unwrap_or_else(|_| "results/ac1".to_string()),
    );
    fs::create_dir_all(&out_dir).expect("results dir must be creatable");

    let witness = valid_witness();
    let public = Ac1PublicInputs::from_witness(&witness);
    let (num_constraints, num_instance_variables, num_witness_variables) =
        structural_counts(&public);

    let mut setup_rng = StdRng::seed_from_u64(0x41433100);
    let t_setup = Instant::now();
    let artifacts = setup(&mut setup_rng).expect("AC-1 setup must succeed");
    let setup_ms = t_setup.elapsed().as_millis();

    let manifest = write_artifacts(
        &out_dir,
        &artifacts,
        num_constraints,
        num_instance_variables,
        num_witness_variables,
    )
    .expect("versioned artifacts must be writable");

    let repeats = 3usize;
    let mut csv = String::from(csv_header());
    for repeat in 0..repeats {
        let mut prove_rng = StdRng::seed_from_u64(0x41439000 + repeat as u64);
        let t_prove = Instant::now();
        let proof = prove(&artifacts.pk, &public, &witness, &mut prove_rng)
            .expect("AC-1 prove must succeed for valid witness");
        let prove_ms = t_prove.elapsed().as_millis();

        let t_verify = Instant::now();
        let ok = verify_raw(&artifacts.vk, &public.as_vec(), &proof);
        let verify_ms = t_verify.elapsed().as_millis();
        let proof_bytes = proof.serialized_size(Compress::Yes);
        assert!(ok, "AC-1 verifier must accept its own valid proof");

        csv.push_str(&format!(
            "ac1_base,{},{},{},{},{},{},{},{},{},{},{}\n",
            repeat,
            setup_ms,
            prove_ms,
            verify_ms,
            proof_bytes,
            num_constraints,
            num_instance_variables,
            num_witness_variables,
            PUBLIC_INPUT_NAMES.len(),
            WITNESS_FIELD_NAMES.len(),
            ok
        ));
    }
    let csv_path = out_dir.join("benchmark.csv");
    fs::write(&csv_path, csv.as_bytes()).expect("benchmark.csv must be writable");

    // Cross-version key rejection. Old and new relations both have five public
    // inputs, but their meanings differ; neither VK should accept the other's proof.
    let mut old_setup_rng = StdRng::seed_from_u64(0x505f3241);
    let old_witness = agent_iam_zkp::relation::valid_witness();
    let old_public = old_witness.public_inputs(agent_iam_zkp::relation::approval_id());
    let old_artifacts = agent_iam_zkp::prover::setup(&old_public, 0, &mut old_setup_rng)
        .expect("old setup must succeed");
    let mut old_prove_rng = StdRng::seed_from_u64(0x505f9000);
    let old_proof = agent_iam_zkp::prover::prove(
        &old_artifacts.pk,
        &old_public,
        &old_witness,
        0,
        &mut old_prove_rng,
    )
    .expect("old prove must succeed");

    let mut new_prove_rng = StdRng::seed_from_u64(0x41439001);
    let new_proof = prove(&artifacts.pk, &public, &witness, &mut new_prove_rng)
        .expect("new prove must succeed");

    let old_vk_rejects_new = !verify_raw(&old_artifacts.vk, &public.as_vec(), &new_proof);
    let new_vk_rejects_old = !verify_raw(&artifacts.vk, &old_public.as_vec(), &old_proof);
    assert!(old_vk_rejects_new, "old VK must reject AC-1 proof");
    assert!(new_vk_rejects_old, "new VK must reject P2.1.1 proof");

    let cross = format!(
        concat!(
            "{{\n",
            "  \"relation_id\": \"{}\",\n",
            "  \"schema_version\": \"{}\",\n",
            "  \"curve\": \"{}\",\n",
            "  \"arkworks_version\": \"{}\",\n",
            "  \"old_vk_rejects_new_proof\": {},\n",
            "  \"new_vk_rejects_old_proof\": {},\n",
            "  \"params_manifest\": \"{}\",\n",
            "  \"pk_sha256\": \"{}\",\n",
            "  \"vk_sha256\": \"{}\"\n",
            "}}\n"
        ),
        AC1_RELATION_ID,
        AC1_SCHEMA_VERSION,
        AC1_CURVE,
        AC1_ARKWORKS_VERSION,
        old_vk_rejects_new,
        new_vk_rejects_old,
        manifest.path.file_name().unwrap().to_string_lossy(),
        manifest.pk_sha256,
        manifest.vk_sha256,
    );
    let cross_path = out_dir.join("cross_key.json");
    fs::write(&cross_path, cross.as_bytes()).expect("cross_key.json must be writable");

    println!("WROTE {}", csv_path.display());
    println!("WROTE {}", cross_path.display());
}
