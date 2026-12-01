//! Shared raw benchmark row format for P2.3.2.2-B.

#[derive(Clone, Debug)]
pub struct BenchRow {
    pub variant: String,
    pub repeat: usize,
    pub setup_ms: u128,
    pub prove_ms: u128,
    pub verify_ms: u128,
    pub circuit_build_ms: u128,
    pub proof_bytes: usize,
    pub pk_bytes: usize,
    pub vk_bytes: usize,
    pub num_constraints: usize,
    pub num_instance_variables: usize,
    pub num_witness_variables: usize,
    pub public_inputs: usize,
    pub witness_fields: usize,
    pub ok: bool,
}

impl BenchRow {
    pub fn csv_header() -> &'static str {
        "variant,repeat,setup_ms,prove_ms,verify_ms,circuit_build_ms,proof_bytes,pk_bytes,vk_bytes,num_constraints,num_instance_variables,num_witness_variables,public_inputs,witness_fields,ok\n"
    }

    pub fn csv_line(&self) -> String {
        format!(
            "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}\n",
            self.variant,
            self.repeat,
            self.setup_ms,
            self.prove_ms,
            self.verify_ms,
            self.circuit_build_ms,
            self.proof_bytes,
            self.pk_bytes,
            self.vk_bytes,
            self.num_constraints,
            self.num_instance_variables,
            self.num_witness_variables,
            self.public_inputs,
            self.witness_fields,
            self.ok
        )
    }
}

pub fn median(values: &mut [u128]) -> u128 {
    values.sort_unstable();
    let mid = values.len() / 2;
    if values.len() % 2 == 1 {
        values[mid]
    } else {
        (values[mid - 1] + values[mid]) / 2
    }
}
