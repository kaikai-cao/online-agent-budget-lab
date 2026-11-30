use agent_iam_zkp::circuit::AuthorizationCircuit;
use agent_iam_zkp::prover::{prove, setup};
use agent_iam_zkp::relation::{
    approval_id, valid_witness, PublicInputs, PUBLIC_INPUT_NAMES, WITNESS_FIELD_NAMES,
};
use agent_iam_zkp::verifier::{verify, InMemoryApprovalRegistry, NullifierLedger};
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem};
use ark_serialize::{CanonicalSerialize, Compress};
use ark_std::rand::rngs::StdRng;
use ark_std::rand::SeedableRng;
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

#[derive(Clone)]
struct BenchRow {
    variant: String,
    repeat: usize,
    extra_constraints: usize,
    setup_ms: u128,
    prove_ms: u128,
    verify_ms: u128,
    proof_bytes: usize,
    num_constraints: usize,
    num_instance_variables: usize,
    num_witness_variables: usize,
    public_inputs: usize,
    witness_fields: usize,
    ok: bool,
}

impl BenchRow {
    fn csv_header() -> &'static str {
        "variant,repeat,extra_constraints,setup_ms,prove_ms,verify_ms,proof_bytes,num_constraints,num_instance_variables,num_witness_variables,public_inputs,witness_fields,ok\n"
    }

    fn csv_line(&self) -> String {
        format!(
            "{},{},{},{},{},{},{},{},{},{},{},{},{}\n",
            self.variant,
            self.repeat,
            self.extra_constraints,
            self.setup_ms,
            self.prove_ms,
            self.verify_ms,
            self.proof_bytes,
            self.num_constraints,
            self.num_instance_variables,
            self.num_witness_variables,
            self.public_inputs,
            self.witness_fields,
            self.ok
        )
    }
}

fn structural_counts(public: &PublicInputs, extra: usize) -> (usize, usize, usize) {
    let cs = ConstraintSystem::new_ref();
    let circuit = AuthorizationCircuit::setup_shape(public.clone(), extra);
    circuit
        .generate_constraints(cs.clone())
        .expect("shape must build");
    (
        cs.num_constraints(),
        cs.num_instance_variables(),
        cs.num_witness_variables(),
    )
}

fn run_variant(variant: &str, extra: usize, repeats: usize) -> Vec<BenchRow> {
    let witness = valid_witness();
    let public: PublicInputs = witness.public_inputs(approval_id());
    let (num_constraints, num_instance_variables, num_witness_variables) =
        structural_counts(&public, extra);

    let mut rng = StdRng::seed_from_u64(0x505f3241 + extra as u64);
    let t_setup = Instant::now();
    let artifacts = setup(&public, extra, &mut rng).expect("setup must succeed");
    let setup_ms = t_setup.elapsed().as_millis();

    let mut rows = Vec::new();
    for repeat in 0..repeats {
        let mut prove_rng = StdRng::seed_from_u64(0x505f9000 + extra as u64 + repeat as u64);
        let t_prove = Instant::now();
        let proof = prove(&artifacts.pk, &public, &witness, extra, &mut prove_rng)
            .expect("prove must succeed");
        let prove_ms = t_prove.elapsed().as_millis();

        let mut registry = InMemoryApprovalRegistry::new();
        registry.insert(public.approval_id, public.approval_commit);
        let mut ledger = NullifierLedger::new();
        let t_verify = Instant::now();
        let verified = verify(&artifacts.vk, &public, &proof, &registry, &mut ledger).is_ok();
        let verify_ms = t_verify.elapsed().as_millis();

        let proof_bytes = proof.serialized_size(Compress::Yes);

        rows.push(BenchRow {
            variant: variant.to_string(),
            repeat,
            extra_constraints: extra,
            setup_ms,
            prove_ms,
            verify_ms,
            proof_bytes,
            num_constraints,
            num_instance_variables,
            num_witness_variables,
            public_inputs: PUBLIC_INPUT_NAMES.len(),
            witness_fields: WITNESS_FIELD_NAMES.len(),
            ok: verified,
        });
    }
    rows
}

fn main() {
    let out_dir =
        PathBuf::from(std::env::var("P2_1_RESULTS_DIR").unwrap_or_else(|_| "results".into()));
    fs::create_dir_all(&out_dir).expect("results dir must be creatable");

    let variants = [
        ("base", 0usize),
        ("plus_1000", 1000usize),
        ("plus_5000", 5000usize),
    ];
    let mut csv = String::from(BenchRow::csv_header());
    for (name, extra) in variants {
        for row in run_variant(name, extra, 3) {
            assert!(row.ok, "benchmark verification must succeed");
            csv.push_str(&row.csv_line());
        }
    }

    let path = out_dir.join("benchmark.csv");
    fs::write(&path, csv.as_bytes()).expect("benchmark.csv must be writable");
    println!("WROTE {}", path.display());
}
