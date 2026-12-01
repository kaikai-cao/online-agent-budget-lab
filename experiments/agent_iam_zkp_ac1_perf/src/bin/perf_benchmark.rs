use agent_iam_zkp_ac1::ac1_circuit::Ac1Circuit;
use agent_iam_zkp_ac1::ac1_io::{
    prove as ac1_prove, setup as ac1_setup, verify_raw as ac1_verify_raw,
};
use agent_iam_zkp_ac1::ac1_public_inputs::Ac1PublicInputs;
use agent_iam_zkp_ac1::ac1_witness::valid_witness;
use agent_iam_zkp_ac1_perf::bench::{median, BenchRow};
use agent_iam_zkp_ac1_perf::opt_identity_direct::{self, IdentityDirectCircuit};
use agent_iam_zkp_ac1_perf::opt_policy_poly::{self, PolicyPolyCircuit};
use agent_iam_zkp_ac1_perf::profiling;
use ark_bls12_381::Bls12_381;
use ark_groth16::{Proof, ProvingKey, VerifyingKey};
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem};
use ark_serialize::{CanonicalSerialize, Compress};
use ark_std::rand::rngs::StdRng;
use ark_std::rand::SeedableRng;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

const REPEATS: usize = 5;

fn serialized<T: CanonicalSerialize>(value: &T) -> Vec<u8> {
    let mut bytes = Vec::new();
    value
        .serialize_with_mode(&mut bytes, Compress::Yes)
        .expect("serialization must succeed");
    bytes
}

fn proof_bytes(proof: &Proof<Bls12_381>) -> usize {
    proof.serialized_size(Compress::Yes)
}

fn write_keys(
    out_dir: &Path,
    relation_id: &str,
    pk: &ProvingKey<Bls12_381>,
    vk: &VerifyingKey<Bls12_381>,
    counts: (usize, usize, usize),
) {
    let pk_bytes = serialized(pk);
    let vk_bytes = serialized(vk);
    let pk_name = format!("{relation_id}-pk.bin");
    let vk_name = format!("{relation_id}-vk.bin");
    fs::write(out_dir.join(&pk_name), &pk_bytes).expect("pk must be writable");
    fs::write(out_dir.join(&vk_name), &vk_bytes).expect("vk must be writable");
    let manifest = format!(
        concat!(
            "{{\n",
            "  \"relation_id\": \"{}\",\n",
            "  \"schema_version\": \"ac1-performance-v1\",\n",
            "  \"curve\": \"BLS12-381\",\n",
            "  \"arkworks_version\": \"0.5.0\",\n",
            "  \"num_constraints\": {},\n",
            "  \"num_instance_variables\": {},\n",
            "  \"num_witness_variables\": {},\n",
            "  \"pk_file\": \"{}\",\n",
            "  \"pk_bytes\": {},\n",
            "  \"vk_file\": \"{}\",\n",
            "  \"vk_bytes\": {}\n",
            "}}\n"
        ),
        relation_id,
        counts.0,
        counts.1,
        counts.2,
        pk_name,
        pk_bytes.len(),
        vk_name,
        vk_bytes.len(),
    );
    fs::write(
        out_dir.join(format!("{relation_id}-params.json")),
        manifest.as_bytes(),
    )
    .expect("params manifest must be writable");
}

fn main() {
    let out_dir = PathBuf::from(
        std::env::var("AC1_PERF_RESULTS_DIR").unwrap_or_else(|_| "results/perf".to_string()),
    );
    fs::create_dir_all(&out_dir).expect("results dir must be creatable");

    let witness = valid_witness();
    let public = Ac1PublicInputs::from_witness(&witness);

    // Constraint profile: exact prefix ablations of the frozen A-stage circuit.
    let rows = profiling::profile(&public);
    let mut profile_csv =
        String::from("module,marginal_constraints,cumulative_constraints,poseidon_inputs\n");
    for row in &rows {
        profile_csv.push_str(&format!(
            "{},{},{},{}\n",
            row.module,
            row.marginal_constraints,
            row.cumulative_constraints,
            row.poseidon_inputs
                .map(|v| v.to_string())
                .unwrap_or_else(|| "NA".to_string())
        ));
    }
    let full = rows
        .last()
        .expect("profile must be non-empty")
        .cumulative_constraints;
    let (a_constraints, _, _) = agent_iam_zkp_ac1::ac1_circuit::structural_counts(&public);
    assert_eq!(
        full, a_constraints,
        "ablation must reproduce A-stage constraints"
    );
    fs::write(
        out_dir.join("constraint_profile.csv"),
        profile_csv.as_bytes(),
    )
    .expect("constraint_profile.csv must be writable");

    let mut all_rows: Vec<BenchRow> = Vec::new();
    let mut cross_lines: Vec<String> = Vec::new();

    // Old P2.1.1 baseline.
    let old_witness = agent_iam_zkp::relation::valid_witness();
    let old_public = old_witness.public_inputs(agent_iam_zkp::relation::approval_id());
    let mut old_rng = StdRng::seed_from_u64(0x505f3241);
    let t_old_build = Instant::now();
    let cs = ConstraintSystem::new_ref();
    agent_iam_zkp::circuit::AuthorizationCircuit::setup_shape(old_public.clone(), 0)
        .generate_constraints(cs.clone())
        .expect("old shape must build");
    let old_build_ms = t_old_build.elapsed().as_millis();
    let old_counts = (
        cs.num_constraints(),
        cs.num_instance_variables(),
        cs.num_witness_variables(),
    );
    let t_old_setup = Instant::now();
    let old_artifacts =
        agent_iam_zkp::prover::setup(&old_public, 0, &mut old_rng).expect("old setup must succeed");
    let old_setup_ms = t_old_setup.elapsed().as_millis();
    let old_pk_bytes = serialized(&old_artifacts.pk).len();
    let old_vk_bytes = serialized(&old_artifacts.vk).len();
    let mut old_proof_opt: Option<Proof<Bls12_381>> = None;
    for repeat in 0..REPEATS {
        let mut rng = StdRng::seed_from_u64(0x505f9000 + repeat as u64);
        let setup_ms = old_setup_ms;
        let t_prove = Instant::now();
        let proof =
            agent_iam_zkp::prover::prove(&old_artifacts.pk, &old_public, &old_witness, 0, &mut rng)
                .expect("old prove must succeed");
        let prove_ms = t_prove.elapsed().as_millis();
        let t_verify = Instant::now();
        let ok =
            agent_iam_zkp::verifier::cryptographic_verify(&old_artifacts.vk, &old_public, &proof)
                .is_ok();
        let verify_ms = t_verify.elapsed().as_millis();
        if repeat == 0 {
            old_proof_opt = Some(proof.clone());
        }
        all_rows.push(BenchRow {
            variant: "old_p2_1_1".to_string(),
            repeat,
            setup_ms,
            prove_ms,
            verify_ms,
            circuit_build_ms: old_build_ms,
            proof_bytes: proof_bytes(&proof),
            pk_bytes: old_pk_bytes,
            vk_bytes: old_vk_bytes,
            num_constraints: old_counts.0,
            num_instance_variables: old_counts.1,
            num_witness_variables: old_counts.2,
            public_inputs: 5,
            witness_fields: 13,
            ok,
        });
    }
    let old_proof = old_proof_opt.expect("old proof must exist");

    // AC-1 original.
    let mut a_rng = StdRng::seed_from_u64(0x41433100);
    let t_a_build = Instant::now();
    let cs = ConstraintSystem::new_ref();
    Ac1Circuit::setup_shape(public)
        .generate_constraints(cs.clone())
        .expect("AC-1 shape must build");
    let a_build_ms = t_a_build.elapsed().as_millis();
    let a_counts = (
        cs.num_constraints(),
        cs.num_instance_variables(),
        cs.num_witness_variables(),
    );
    let t_a_setup = Instant::now();
    let a_artifacts = ac1_setup(&mut a_rng).expect("AC-1 setup must succeed");
    let a_setup_ms = t_a_setup.elapsed().as_millis();
    let a_pk_bytes = serialized(&a_artifacts.pk).len();
    let a_vk_bytes = serialized(&a_artifacts.vk).len();
    let mut a_proof_opt: Option<Proof<Bls12_381>> = None;
    for repeat in 0..REPEATS {
        let mut rng = StdRng::seed_from_u64(0x41439000 + repeat as u64);
        let t_prove = Instant::now();
        let proof = ac1_prove(&a_artifacts.pk, &public, &witness, &mut rng)
            .expect("AC-1 prove must succeed");
        let prove_ms = t_prove.elapsed().as_millis();
        let t_verify = Instant::now();
        let ok = ac1_verify_raw(&a_artifacts.vk, &public.as_vec(), &proof);
        let verify_ms = t_verify.elapsed().as_millis();
        if repeat == 0 {
            a_proof_opt = Some(proof.clone());
        }
        all_rows.push(BenchRow {
            variant: "ac1_original".to_string(),
            repeat,
            setup_ms: a_setup_ms,
            prove_ms,
            verify_ms,
            circuit_build_ms: a_build_ms,
            proof_bytes: proof_bytes(&proof),
            pk_bytes: a_pk_bytes,
            vk_bytes: a_vk_bytes,
            num_constraints: a_counts.0,
            num_instance_variables: a_counts.1,
            num_witness_variables: a_counts.2,
            public_inputs: 5,
            witness_fields: 23,
            ok,
        });
    }
    let a_proof = a_proof_opt.expect("AC-1 proof must exist");
    cross_lines.push(format!(
        "ac1_original,{},{}",
        agent_iam_zkp_ac1::ac1_io::verify_raw(&old_artifacts.vk, &public.as_vec(), &a_proof)
            == false,
        ac1_verify_raw(&a_artifacts.vk, &old_public.as_vec(), &old_proof) == false
    ));

    // O1: policy polynomial.
    let o1_public = public;
    let mut o1_rng = StdRng::seed_from_u64(0x4f313100);
    let t_o1_build = Instant::now();
    let cs = ConstraintSystem::new_ref();
    PolicyPolyCircuit::setup_shape(o1_public)
        .generate_constraints(cs.clone())
        .expect("policy-poly shape must build");
    let o1_build_ms = t_o1_build.elapsed().as_millis();
    let o1_counts = (
        cs.num_constraints(),
        cs.num_instance_variables(),
        cs.num_witness_variables(),
    );
    let t_o1_setup = Instant::now();
    let o1_artifacts = opt_policy_poly::setup(&mut o1_rng).expect("O1 setup must succeed");
    let o1_setup_ms = t_o1_setup.elapsed().as_millis();
    write_keys(
        &out_dir,
        opt_policy_poly::RELATION_ID,
        &o1_artifacts.pk,
        &o1_artifacts.vk,
        o1_counts,
    );
    let o1_pk_bytes = serialized(&o1_artifacts.pk).len();
    let o1_vk_bytes = serialized(&o1_artifacts.vk).len();
    let mut o1_proof_opt: Option<Proof<Bls12_381>> = None;
    for repeat in 0..REPEATS {
        let mut rng = StdRng::seed_from_u64(0x4f319000 + repeat as u64);
        let t_prove = Instant::now();
        let proof = opt_policy_poly::prove(&o1_artifacts.pk, &o1_public, &witness, &mut rng)
            .expect("O1 prove must succeed");
        let prove_ms = t_prove.elapsed().as_millis();
        let t_verify = Instant::now();
        let ok = opt_policy_poly::verify_raw(&o1_artifacts.vk, &o1_public.as_vec(), &proof);
        let verify_ms = t_verify.elapsed().as_millis();
        if repeat == 0 {
            o1_proof_opt = Some(proof.clone());
        }
        all_rows.push(BenchRow {
            variant: "ac1_policy_poly".to_string(),
            repeat,
            setup_ms: o1_setup_ms,
            prove_ms,
            verify_ms,
            circuit_build_ms: o1_build_ms,
            proof_bytes: proof_bytes(&proof),
            pk_bytes: o1_pk_bytes,
            vk_bytes: o1_vk_bytes,
            num_constraints: o1_counts.0,
            num_instance_variables: o1_counts.1,
            num_witness_variables: o1_counts.2,
            public_inputs: 5,
            witness_fields: 20,
            ok,
        });
    }
    let o1_proof = o1_proof_opt.expect("O1 proof must exist");
    cross_lines.push(format!(
        "ac1_policy_poly,{},{}",
        ac1_verify_raw(&old_artifacts.vk, &o1_public.as_vec(), &o1_proof) == false,
        opt_policy_poly::verify_raw(&o1_artifacts.vk, &old_public.as_vec(), &old_proof) == false
    ));

    // O2: identity direct absorption.
    let o2_public = opt_identity_direct::public_inputs_from_witness(&witness);
    let mut o2_rng = StdRng::seed_from_u64(0x4f323100);
    let t_o2_build = Instant::now();
    let cs = ConstraintSystem::new_ref();
    IdentityDirectCircuit::setup_shape(o2_public)
        .generate_constraints(cs.clone())
        .expect("identity-direct shape must build");
    let o2_build_ms = t_o2_build.elapsed().as_millis();
    let o2_counts = (
        cs.num_constraints(),
        cs.num_instance_variables(),
        cs.num_witness_variables(),
    );
    let t_o2_setup = Instant::now();
    let o2_artifacts = opt_identity_direct::setup(&mut o2_rng).expect("O2 setup must succeed");
    let o2_setup_ms = t_o2_setup.elapsed().as_millis();
    write_keys(
        &out_dir,
        opt_identity_direct::RELATION_ID,
        &o2_artifacts.pk,
        &o2_artifacts.vk,
        o2_counts,
    );
    let o2_pk_bytes = serialized(&o2_artifacts.pk).len();
    let o2_vk_bytes = serialized(&o2_artifacts.vk).len();
    let mut o2_proof_opt: Option<Proof<Bls12_381>> = None;
    for repeat in 0..REPEATS {
        let mut rng = StdRng::seed_from_u64(0x4f329000 + repeat as u64);
        let t_prove = Instant::now();
        let proof = opt_identity_direct::prove(&o2_artifacts.pk, &o2_public, &witness, &mut rng)
            .expect("O2 prove must succeed");
        let prove_ms = t_prove.elapsed().as_millis();
        let t_verify = Instant::now();
        let ok = opt_identity_direct::verify_raw(&o2_artifacts.vk, &o2_public.as_vec(), &proof);
        let verify_ms = t_verify.elapsed().as_millis();
        if repeat == 0 {
            o2_proof_opt = Some(proof.clone());
        }
        all_rows.push(BenchRow {
            variant: "ac1_identity_direct".to_string(),
            repeat,
            setup_ms: o2_setup_ms,
            prove_ms,
            verify_ms,
            circuit_build_ms: o2_build_ms,
            proof_bytes: proof_bytes(&proof),
            pk_bytes: o2_pk_bytes,
            vk_bytes: o2_vk_bytes,
            num_constraints: o2_counts.0,
            num_instance_variables: o2_counts.1,
            num_witness_variables: o2_counts.2,
            public_inputs: 5,
            witness_fields: 23,
            ok,
        });
    }
    let o2_proof = o2_proof_opt.expect("O2 proof must exist");
    cross_lines.push(format!(
        "ac1_identity_direct,{},{}",
        ac1_verify_raw(&old_artifacts.vk, &o2_public.as_vec(), &o2_proof) == false,
        opt_identity_direct::verify_raw(&o2_artifacts.vk, &old_public.as_vec(), &old_proof)
            == false
    ));

    // Write raw rows.
    let mut csv = String::from(BenchRow::csv_header());
    for row in &all_rows {
        assert!(row.ok, "all benchmark verifications must succeed");
        csv.push_str(&row.csv_line());
    }
    fs::write(out_dir.join("benchmark.csv"), csv.as_bytes())
        .expect("benchmark.csv must be writable");

    // Summary medians.
    let variants = [
        "old_p2_1_1",
        "ac1_original",
        "ac1_policy_poly",
        "ac1_identity_direct",
    ];
    let mut summary = String::from(
        "variant,constraints,instance_variables,witness_variables,setup_ms_median,prove_ms_median,verify_ms_median,circuit_build_ms,proof_bytes,pk_bytes,vk_bytes,public_inputs,witness_fields\n",
    );
    for variant in variants {
        let selected: Vec<&BenchRow> = all_rows.iter().filter(|r| r.variant == variant).collect();
        let first = selected[0];
        let mut setup = selected.iter().map(|r| r.setup_ms).collect::<Vec<_>>();
        let mut prove = selected.iter().map(|r| r.prove_ms).collect::<Vec<_>>();
        let mut verify = selected.iter().map(|r| r.verify_ms).collect::<Vec<_>>();
        summary.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{},{},{},{}\n",
            variant,
            first.num_constraints,
            first.num_instance_variables,
            first.num_witness_variables,
            median(&mut setup),
            median(&mut prove),
            median(&mut verify),
            first.circuit_build_ms,
            first.proof_bytes,
            first.pk_bytes,
            first.vk_bytes,
            first.public_inputs,
            first.witness_fields
        ));
    }
    fs::write(out_dir.join("benchmark_summary.csv"), summary.as_bytes())
        .expect("benchmark_summary.csv must be writable");

    let cross = format!(
        "variant,old_vk_rejects_variant_proof,variant_vk_rejects_old_proof\n{}\n",
        cross_lines.join("\n")
    );
    fs::write(out_dir.join("cross_key.csv"), cross.as_bytes())
        .expect("cross_key.csv must be writable");

    println!("WROTE {}", out_dir.join("constraint_profile.csv").display());
    println!("WROTE {}", out_dir.join("benchmark.csv").display());
    println!("WROTE {}", out_dir.join("benchmark_summary.csv").display());
    println!("WROTE {}", out_dir.join("cross_key.csv").display());
}
