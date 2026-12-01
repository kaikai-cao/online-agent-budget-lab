//! P2.4.3 — Halo2-derived (Midnight Proofs) implementation of the frozen O2 relation.
//!
//! This crate is additive. It reuses frozen Arkworks 0.5 witness/public helpers
//! and bridges field elements to `midnight_curves::Fq`, the BLS12-381 scalar
//! field used by the pinned Midnight Proofs backend.

use agent_iam_zkp::relation::{poseidon_parameters, Scalar};
use agent_iam_zkp_ac1::ac1_public_inputs::Ac1PublicInputs;
use agent_iam_zkp_ac1::ac1_relation::domain_fr;
use agent_iam_zkp_ac1::ac1_witness::Ac1Witness;
use agent_iam_zkp_ac1_perf::opt_identity_direct::public_inputs_from_witness;
use ark_ff::{BigInteger, PrimeField as ArkPrimeField};
use ff::{Field as MidnightField, PrimeField as MidnightPrimeField};
use midnight_curves::Fq as MidnightFr;
use midnight_proofs::{
    circuit::{AssignedCell, Layouter, Region, SimpleFloorPlanner, Value},
    plonk::{
        Advice, Circuit, Column, ConstraintSystem, Constraints, Error, Expression, Fixed, Instance,
        Selector,
    },
    poly::Rotation,
};
use std::sync::{
    atomic::{AtomicU64, AtomicUsize, Ordering},
    Arc,
};

/// Frozen relation identifier; unchanged across Groth16, PLONK and Halo2-derived.
pub const HALO2_O2_RELATION_ID: &str = "p2-3-2-2-b-ac1-identity-direct-v1";
/// Pinned upstream repository commit.
pub const MIDNIGHT_BACKEND_COMMIT: &str = "4575056ad96a2e70321f0bd8577dea2cd8d8b2e3";
/// Backend classification; deliberately not "upstream Halo2".
pub const BACKEND_CLASSIFICATION: &str = "Halo2-derived (Midnight Proofs, PSE Halo2 v0.3 lineage)";

/// Canonical little-endian BLS12-381 scalar modulus bytes.
pub const BLS12_381_FR_MODULUS_LE: [u8; 32] = [
    0x01, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0x02, 0xa4, 0xbd, 0x53,
    0x05, 0xd8, 0xa1, 0x09, 0x08, 0xd8, 0x39, 0x33, 0x48, 0x7d, 0x9d, 0x29, 0x53, 0xa7, 0xed, 0x73,
];

/// Convert a frozen Arkworks BLS12-381 scalar to the Midnight field by canonical LE bytes.
pub fn ark_to_midnight(value: Scalar) -> MidnightFr {
    let bytes: [u8; 32] = value
        .into_bigint()
        .to_bytes_le()
        .try_into()
        .expect("32-byte Fr");
    MidnightFr::from_repr(bytes).expect("canonical BLS12-381 Fr")
}

/// Convert a Midnight BLS12-381 scalar back to Arkworks by canonical LE bytes.
pub fn midnight_to_ark(value: MidnightFr) -> Scalar {
    Scalar::from_le_bytes_mod_order(&value.to_repr())
}

/// Frozen Poseidon parameters adapted to the Midnight field.
#[derive(Clone, Debug)]
pub struct FrozenPoseidonParams {
    pub rate: usize,
    pub capacity: usize,
    pub full_rounds: usize,
    pub partial_rounds: usize,
    pub alpha: u64,
    pub ark: Vec<Vec<MidnightFr>>,
    pub mds: Vec<Vec<MidnightFr>>,
}

impl FrozenPoseidonParams {
    pub fn from_frozen_source() -> Self {
        let params = poseidon_parameters();
        assert_eq!(params.alpha, 17, "frozen O2 Poseidon alpha must be 17");
        assert_eq!(params.rate, 2, "frozen O2 Poseidon rate must be 2");
        assert_eq!(params.capacity, 1, "frozen O2 Poseidon capacity must be 1");
        Self {
            rate: params.rate,
            capacity: params.capacity,
            full_rounds: params.full_rounds,
            partial_rounds: params.partial_rounds,
            alpha: params.alpha,
            ark: params
                .ark
                .iter()
                .map(|row| row.iter().copied().map(ark_to_midnight).collect())
                .collect(),
            mds: params
                .mds
                .iter()
                .map(|row| row.iter().copied().map(ark_to_midnight).collect())
                .collect(),
        }
    }

    fn s_box(x: MidnightFr) -> MidnightFr {
        let x2 = x * x;
        let x4 = x2 * x2;
        let x8 = x4 * x4;
        let x16 = x8 * x8;
        x16 * x
    }

    pub fn permute(&self, mut state: [MidnightFr; 3]) -> [MidnightFr; 3] {
        let rounds = self.full_rounds + self.partial_rounds;
        let half_full = self.full_rounds / 2;
        for round in 0..rounds {
            for i in 0..3 {
                state[i] += self.ark[round][i];
            }
            let is_full = round < half_full || round >= half_full + self.partial_rounds;
            if is_full {
                for i in 0..3 {
                    state[i] = Self::s_box(state[i]);
                }
            } else {
                state[0] = Self::s_box(state[0]);
            }
            let mut next = [MidnightFr::ZERO; 3];
            for i in 0..3 {
                next[i] = self.mds[i][0] * state[0]
                    + self.mds[i][1] * state[1]
                    + self.mds[i][2] * state[2];
            }
            state = next;
        }
        state
    }

    /// Native Midnight-field Poseidon matching the frozen Arkworks sponge order.
    pub fn hash(&self, values: &[MidnightFr]) -> MidnightFr {
        let mut state = [MidnightFr::ZERO, MidnightFr::ZERO, MidnightFr::ZERO];
        let mut idx = 0usize;
        while idx < values.len() {
            let take = std::cmp::min(self.rate, values.len() - idx);
            for j in 0..take {
                state[self.capacity + j] += values[idx + j];
            }
            idx += take;
            if take == self.rate {
                state = self.permute(state);
            }
        }
        state = self.permute(state);
        state[self.capacity]
    }
}

#[derive(Clone, Copy)]
pub struct SmokeConfig {
    a: Column<Advice>,
    b: Column<Advice>,
    c: Column<Advice>,
    instance: Column<Instance>,
    s_mul: Selector,
}

/// Minimal BLS12-381 Fr circuit used only for backend feasibility smoke testing.
#[derive(Clone)]
pub struct SmokeCircuit {
    pub a: Value<MidnightFr>,
    pub b: Value<MidnightFr>,
    pub expected: MidnightFr,
}

impl Default for SmokeCircuit {
    fn default() -> Self {
        Self {
            a: Value::unknown(),
            b: Value::unknown(),
            expected: MidnightFr::ZERO,
        }
    }
}

impl Circuit<MidnightFr> for SmokeCircuit {
    type Config = SmokeConfig;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self::default()
    }

    fn configure(meta: &mut ConstraintSystem<MidnightFr>) -> Self::Config {
        let a = meta.advice_column();
        let b = meta.advice_column();
        let c = meta.advice_column();
        let instance = meta.instance_column();
        meta.enable_equality(a);
        meta.enable_equality(b);
        meta.enable_equality(c);
        meta.enable_equality(instance);
        let s_mul = meta.selector();
        meta.create_gate("a*b=c", |meta| {
            let a = meta.query_advice(a, Rotation::cur());
            let b = meta.query_advice(b, Rotation::cur());
            let c = meta.query_advice(c, Rotation::cur());
            Constraints::with_selector(s_mul, vec![a * b - c])
        });
        SmokeConfig {
            a,
            b,
            c,
            instance,
            s_mul,
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<MidnightFr>,
    ) -> Result<(), Error> {
        let output = layouter.assign_region(
            || "smoke multiply",
            |mut region| {
                config.s_mul.enable(&mut region, 0)?;
                region.assign_advice(|| "a", config.a, 0, || self.a)?;
                region.assign_advice(|| "b", config.b, 0, || self.b)?;
                region.assign_advice(|| "a*b", config.c, 0, || self.a * self.b)
            },
        )?;
        layouter.constrain_instance(output.cell(), config.instance, 0)
    }
}

/// Public input vector for a SmokeCircuit instance.
pub fn smoke_instances(expected: MidnightFr) -> Vec<MidnightFr> {
    vec![expected]
}

#[derive(Clone, Copy)]
pub struct O2Config {
    adv: [Column<Advice>; 6],
    q_lin: [Column<Fixed>; 6],
    ark: [Column<Fixed>; 3],
    mds: [Column<Fixed>; 9],
    instance: Column<Instance>,
    s_mul: Selector,
    s_sbox: Selector,
    s_ark: Selector,
    s_mds: Selector,
    s_lin: Selector,
    s_bool: Selector,
}

#[derive(Clone)]
struct AssignedValue {
    cell: AssignedCell<MidnightFr, MidnightFr>,
    value: MidnightFr,
}

struct O2Gadget<'r> {
    region: Region<'r, MidnightFr>,
    config: O2Config,
    row: usize,
}

impl<'r> O2Gadget<'r> {
    fn next_row(&mut self) -> usize {
        let row = self.row;
        self.row += 1;
        row
    }

    fn assign_value(
        &mut self,
        label: &'static str,
        value: MidnightFr,
    ) -> Result<AssignedValue, Error> {
        let row = self.next_row();
        let cell =
            self.region
                .assign_advice(|| label, self.config.adv[0], row, || Value::known(value))?;
        Ok(AssignedValue { cell, value })
    }

    fn assign_constant(
        &mut self,
        label: &'static str,
        value: MidnightFr,
    ) -> Result<AssignedValue, Error> {
        let row = self.next_row();
        let cell =
            self.region
                .assign_advice_from_constant(|| label, self.config.adv[0], row, value)?;
        Ok(AssignedValue { cell, value })
    }

    fn assign_fixed(
        &mut self,
        column: Column<Fixed>,
        row: usize,
        value: MidnightFr,
    ) -> Result<(), Error> {
        self.region
            .assign_fixed(|| "fixed", column, row, || Value::known(value))
            .map(|_| ())
    }

    fn enable(&mut self, selector: Selector, row: usize) -> Result<(), Error> {
        selector.enable(&mut self.region, row)
    }

    fn lin_output(
        &mut self,
        label: &'static str,
        sources: [&AssignedValue; 3],
        q0: MidnightFr,
        q1: MidnightFr,
        q2: MidnightFr,
        q5: MidnightFr,
    ) -> Result<AssignedValue, Error> {
        let row = self.next_row();
        for (i, source) in sources.iter().enumerate() {
            source
                .cell
                .copy_advice(|| label, &mut self.region, self.config.adv[i], row)?;
        }
        let out = q0 * sources[0].value + q1 * sources[1].value + q2 * sources[2].value + q5;
        let cell =
            self.region
                .assign_advice(|| label, self.config.adv[3], row, || Value::known(out))?;
        self.assign_fixed(self.config.q_lin[0], row, q0)?;
        self.assign_fixed(self.config.q_lin[1], row, q1)?;
        self.assign_fixed(self.config.q_lin[2], row, q2)?;
        self.assign_fixed(self.config.q_lin[3], row, -MidnightFr::ONE)?;
        self.assign_fixed(self.config.q_lin[4], row, MidnightFr::ZERO)?;
        self.assign_fixed(self.config.q_lin[5], row, q5)?;
        self.enable(self.config.s_lin, row)?;
        Ok(AssignedValue { cell, value: out })
    }

    fn constrain_lin4(
        &mut self,
        label: &'static str,
        sources: [&AssignedValue; 4],
        q: [MidnightFr; 6],
    ) -> Result<(), Error> {
        let row = self.next_row();
        for (i, source) in sources.iter().enumerate() {
            source
                .cell
                .copy_advice(|| label, &mut self.region, self.config.adv[i], row)?;
        }
        for (i, coefficient) in q.iter().enumerate() {
            self.assign_fixed(self.config.q_lin[i], row, *coefficient)?;
        }
        self.enable(self.config.s_lin, row)
    }

    fn constrain_zero(&mut self, label: &'static str, value: &AssignedValue) -> Result<(), Error> {
        self.constrain_lin4(
            label,
            [value, value, value, value],
            [
                MidnightFr::ONE,
                MidnightFr::ZERO,
                MidnightFr::ZERO,
                MidnightFr::ZERO,
                MidnightFr::ZERO,
                MidnightFr::ZERO,
            ],
        )
    }

    fn constrain_bool(&mut self, label: &'static str, value: &AssignedValue) -> Result<(), Error> {
        let row = self.next_row();
        value
            .cell
            .copy_advice(|| label, &mut self.region, self.config.adv[0], row)?;
        self.enable(self.config.s_bool, row)
    }

    fn constrain_instance_cell(
        &mut self,
        label: &'static str,
        value: &AssignedValue,
        instance_row: usize,
    ) -> Result<(), Error> {
        let row = self.next_row();
        let loaded = self.region.assign_advice_from_instance(
            || label,
            self.config.instance,
            instance_row,
            self.config.adv[0],
            row,
        )?;
        self.region
            .constrain_equal(value.cell.cell(), loaded.cell())
    }

    fn mul(
        &mut self,
        label: &'static str,
        x: &AssignedValue,
        y: &AssignedValue,
    ) -> Result<AssignedValue, Error> {
        let row = self.next_row();
        x.cell
            .copy_advice(|| label, &mut self.region, self.config.adv[0], row)?;
        y.cell
            .copy_advice(|| label, &mut self.region, self.config.adv[1], row)?;
        let out = x.value * y.value;
        let cell =
            self.region
                .assign_advice(|| label, self.config.adv[2], row, || Value::known(out))?;
        self.enable(self.config.s_mul, row)?;
        Ok(AssignedValue { cell, value: out })
    }

    fn s_box(&mut self, source: &AssignedValue) -> Result<AssignedValue, Error> {
        let row = self.next_row();
        source
            .cell
            .copy_advice(|| "sbox input", &mut self.region, self.config.adv[0], row)?;
        let x = source.value;
        let x2 = x * x;
        let x4 = x2 * x2;
        let x8 = x4 * x4;
        let x16 = x8 * x8;
        let y = x16 * x;
        let out = self.region.assign_advice(
            || "sbox output",
            self.config.adv[5],
            row,
            || Value::known(y),
        )?;
        for (col, value) in [(1usize, x2), (2, x4), (3, x8), (4, x16)] {
            self.region.assign_advice(
                || "sbox chain",
                self.config.adv[col],
                row,
                || Value::known(value),
            )?;
        }
        self.enable(self.config.s_sbox, row)?;
        Ok(AssignedValue {
            cell: out,
            value: y,
        })
    }

    fn permute(
        &mut self,
        params: &FrozenPoseidonParams,
        state: [AssignedValue; 3],
    ) -> Result<[AssignedValue; 3], Error> {
        let mut state = state;
        let rounds = params.full_rounds + params.partial_rounds;
        let half_full = params.full_rounds / 2;
        for round in 0..rounds {
            let row = self.next_row();
            let mut ark_cells: [Option<AssignedValue>; 3] = [None, None, None];
            for i in 0..3 {
                let copied = state[i].cell.copy_advice(
                    || "ark input",
                    &mut self.region,
                    self.config.adv[i],
                    row,
                )?;
                let _ = copied;
                self.assign_fixed(self.config.ark[i], row, params.ark[round][i])?;
                let value = state[i].value + params.ark[round][i];
                let cell = self.region.assign_advice(
                    || "ark output",
                    self.config.adv[3 + i],
                    row,
                    || Value::known(value),
                )?;
                ark_cells[i] = Some(AssignedValue { cell, value });
            }
            self.enable(self.config.s_ark, row)?;

            let is_full = round < half_full || round >= half_full + params.partial_rounds;
            let mut after_sbox: [Option<AssignedValue>; 3] = [None, None, None];
            if is_full {
                for i in 0..3 {
                    let source = ark_cells[i].as_ref().unwrap();
                    after_sbox[i] = Some(self.s_box(source)?);
                }
            } else {
                after_sbox[0] = Some(self.s_box(ark_cells[0].as_ref().unwrap())?);
                for i in 1..3 {
                    after_sbox[i] = ark_cells[i].clone();
                }
            }

            let mds_row = self.next_row();
            let mut mds_inputs = [MidnightFr::ZERO; 3];
            for i in 0..3 {
                let source = after_sbox[i].as_ref().unwrap();
                let copied = source.cell.copy_advice(
                    || "mds input",
                    &mut self.region,
                    self.config.adv[i],
                    mds_row,
                )?;
                let _ = copied;
                mds_inputs[i] = source.value;
            }
            for i in 0..9 {
                self.assign_fixed(self.config.mds[i], mds_row, params.mds[i / 3][i % 3])?;
            }
            let mut mds_out_cells: [Option<AssignedCell<MidnightFr, MidnightFr>>; 3] =
                [None, None, None];
            let mut mds_out = [MidnightFr::ZERO; 3];
            for i in 0..3 {
                mds_out[i] = params.mds[i][0] * mds_inputs[0]
                    + params.mds[i][1] * mds_inputs[1]
                    + params.mds[i][2] * mds_inputs[2];
                mds_out_cells[i] = Some(self.region.assign_advice(
                    || "mds output",
                    self.config.adv[3 + i],
                    mds_row,
                    || Value::known(mds_out[i]),
                )?);
            }
            self.enable(self.config.s_mds, mds_row)?;
            state = [0, 1, 2].map(|i| AssignedValue {
                cell: mds_out_cells[i].clone().unwrap(),
                value: mds_out[i],
            });
        }
        Ok(state)
    }

    fn hash(
        &mut self,
        params: &FrozenPoseidonParams,
        values: &[AssignedValue],
    ) -> Result<AssignedValue, Error> {
        let zero0 = self.assign_value("zero state 0", MidnightFr::ZERO)?;
        let zero1 = self.assign_value("zero state 1", MidnightFr::ZERO)?;
        let zero2 = self.assign_value("zero state 2", MidnightFr::ZERO)?;
        let mut state = [zero0, zero1, zero2];
        let mut idx = 0usize;
        while idx < values.len() {
            let take = std::cmp::min(params.rate, values.len() - idx);
            for j in 0..take {
                state[params.capacity + j] = self.lin_output(
                    "absorb",
                    [
                        &state[params.capacity + j],
                        &values[idx + j],
                        &values[idx + j],
                    ],
                    MidnightFr::ONE,
                    MidnightFr::ONE,
                    MidnightFr::ZERO,
                    MidnightFr::ZERO,
                )?;
            }
            idx += take;
            if take == params.rate {
                state = self.permute(params, state)?;
            }
        }
        state = self.permute(params, state)?;
        Ok(state[params.capacity].clone())
    }
}

/// Full frozen O2 relation as a Halo2-derived circuit.
#[derive(Clone)]
pub struct O2Circuit {
    pub witness: Option<Ac1Witness>,
    pub public: Ac1PublicInputs,
    pub row_counter: Arc<AtomicUsize>,
    pub synth_ns: Arc<AtomicU64>,
}

impl O2Circuit {
    pub fn new(witness: Ac1Witness, public: Ac1PublicInputs) -> Self {
        Self {
            witness: Some(witness),
            public,
            row_counter: Arc::new(AtomicUsize::new(0)),
            synth_ns: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn setup_shape(public: Ac1PublicInputs) -> Self {
        Self {
            witness: None,
            public,
            row_counter: Arc::new(AtomicUsize::new(0)),
            synth_ns: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn rows(&self) -> usize {
        self.row_counter.load(Ordering::Relaxed)
    }

    pub fn synthesis_ns(&self) -> u64 {
        self.synth_ns.load(Ordering::Relaxed)
    }

    pub fn reset_metrics(&self) {
        self.row_counter.store(0, Ordering::Relaxed);
        self.synth_ns.store(0, Ordering::Relaxed);
    }
}

impl Circuit<MidnightFr> for O2Circuit {
    type Config = O2Config;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self {
            witness: None,
            public: self.public.clone(),
            row_counter: self.row_counter.clone(),
            synth_ns: self.synth_ns.clone(),
        }
    }

    fn configure(meta: &mut ConstraintSystem<MidnightFr>) -> Self::Config {
        let adv = [0; 6].map(|_| meta.advice_column());
        for column in adv {
            meta.enable_equality(column);
        }
        let q_lin = [0; 6].map(|_| meta.fixed_column());
        let ark = [0; 3].map(|_| meta.fixed_column());
        let mds = [0; 9].map(|_| meta.fixed_column());
        let constant = meta.fixed_column();
        meta.enable_constant(constant);
        let instance = meta.instance_column();
        meta.enable_equality(instance);
        let s_mul = meta.selector();
        let s_sbox = meta.selector();
        let s_ark = meta.selector();
        let s_mds = meta.selector();
        let s_lin = meta.selector();
        let s_bool = meta.selector();

        meta.create_gate("mul", |meta| {
            let a0 = meta.query_advice(adv[0], Rotation::cur());
            let a1 = meta.query_advice(adv[1], Rotation::cur());
            let a2 = meta.query_advice(adv[2], Rotation::cur());
            Constraints::with_selector(s_mul, vec![a0 * a1 - a2])
        });

        meta.create_gate("sbox x^17", |meta| {
            let x = meta.query_advice(adv[0], Rotation::cur());
            let x2 = meta.query_advice(adv[1], Rotation::cur());
            let x4 = meta.query_advice(adv[2], Rotation::cur());
            let x8 = meta.query_advice(adv[3], Rotation::cur());
            let x16 = meta.query_advice(adv[4], Rotation::cur());
            let y = meta.query_advice(adv[5], Rotation::cur());
            Constraints::with_selector(
                s_sbox,
                vec![
                    x2.clone() - x.clone() * x.clone(),
                    x4.clone() - x2.clone() * x2.clone(),
                    x8.clone() - x4.clone() * x4.clone(),
                    x16.clone() - x8.clone() * x8.clone(),
                    y - x16 * x,
                ],
            )
        });

        meta.create_gate("poseidon ark", |meta| {
            let mut constraints = Vec::new();
            for i in 0..3 {
                let input = meta.query_advice(adv[i], Rotation::cur());
                let output = meta.query_advice(adv[3 + i], Rotation::cur());
                let constant = meta.query_fixed(ark[i], Rotation::cur());
                constraints.push(output - input - constant);
            }
            Constraints::with_selector(s_ark, constraints)
        });

        meta.create_gate("poseidon mds", |meta| {
            let mut constraints = Vec::new();
            for i in 0..3 {
                let output = meta.query_advice(adv[3 + i], Rotation::cur());
                let mut sum = Expression::Constant(MidnightFr::ZERO);
                for j in 0..3 {
                    let coefficient = meta.query_fixed(mds[3 * i + j], Rotation::cur());
                    let input = meta.query_advice(adv[j], Rotation::cur());
                    sum = sum + coefficient * input;
                }
                constraints.push(output - sum);
            }
            Constraints::with_selector(s_mds, constraints)
        });

        meta.create_gate("linear / polynomial", |meta| {
            let mut a = Vec::new();
            for i in 0..4 {
                a.push(meta.query_advice(adv[i], Rotation::cur()));
            }
            let mut q = Vec::new();
            for i in 0..6 {
                q.push(meta.query_fixed(q_lin[i], Rotation::cur()));
            }
            let expr = q[0].clone() * a[0].clone()
                + q[1].clone() * a[1].clone()
                + q[2].clone() * a[2].clone()
                + q[3].clone() * a[3].clone()
                + q[4].clone() * a[0].clone() * a[1].clone()
                + q[5].clone();
            Constraints::with_selector(s_lin, vec![expr])
        });

        meta.create_gate("boolean", |meta| {
            let a = meta.query_advice(adv[0], Rotation::cur());
            Constraints::with_selector(
                s_bool,
                vec![a.clone() * (a - Expression::Constant(MidnightFr::ONE))],
            )
        });

        O2Config {
            adv,
            q_lin,
            ark,
            mds,
            instance,
            s_mul,
            s_sbox,
            s_ark,
            s_mds,
            s_lin,
            s_bool,
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<MidnightFr>,
    ) -> Result<(), Error> {
        let started = std::time::Instant::now();
        // Halo2 key generation calls `without_witnesses()`. The placeholder witness
        // is not committed into VK/PK; advice assignments only determine the
        // data-independent row layout, selectors, fixed columns and permutations.
        let witness = self
            .witness
            .as_ref()
            .cloned()
            .unwrap_or_else(agent_iam_zkp_ac1::ac1_witness::valid_witness);
        let params = FrozenPoseidonParams::from_frozen_source();
        let zero = MidnightFr::ZERO;
        let one = MidnightFr::ONE;
        let two = MidnightFr::from(2u64);
        let three = MidnightFr::from(3u64);
        let four = MidnightFr::from(4u64);
        let five = MidnightFr::from(5u64);

        let rows = layouter.assign_region(
            || "frozen O2 relation",
            |region| {
                let mut g = O2Gadget {
                    region,
                    config,
                    row: 0,
                };

                let member_id = g.assign_value("member_id", ark_to_midnight(witness.member_id))?;
                let group_id = g.assign_value("group_id", ark_to_midnight(witness.group_id))?;
                let tenant_id = g.assign_value("tenant_id", ark_to_midnight(witness.tenant_id))?;
                let provider_id =
                    g.assign_value("provider_id", ark_to_midnight(witness.provider_id))?;
                let client_id = g.assign_value("client_id", ark_to_midnight(witness.client_id))?;
                let identity_blinding = g.assign_value(
                    "identity_blinding",
                    ark_to_midnight(witness.identity_blinding),
                )?;
                let clearance = g.assign_value("clearance", ark_to_midnight(witness.clearance))?;
                let bit0 = g.assign_value("bit0", ark_to_midnight(witness.bit0))?;
                let bit1 = g.assign_value("bit1", ark_to_midnight(witness.bit1))?;
                let bit2 = g.assign_value("bit2", ark_to_midnight(witness.bit2))?;
                let attribute_blinding = g.assign_value(
                    "attribute_blinding",
                    ark_to_midnight(witness.attribute_blinding),
                )?;
                let authorized_op =
                    g.assign_value("authorized_op", ark_to_midnight(witness.authorized_op))?;
                let authorized_target = g.assign_value(
                    "authorized_target",
                    ark_to_midnight(witness.authorized_target),
                )?;
                let approval_digest_fr = g.assign_value(
                    "approval_digest_fr",
                    ark_to_midnight(witness.approval_digest_fr),
                )?;
                let approval_nonce =
                    g.assign_value("approval_nonce", ark_to_midnight(witness.approval_nonce))?;
                let holder_secret =
                    g.assign_value("holder_secret", ark_to_midnight(witness.holder_secret))?;
                let holder_blinding =
                    g.assign_value("holder_blinding", ark_to_midnight(witness.holder_blinding))?;
                let request_ref =
                    g.assign_value("request_ref", ark_to_midnight(witness.request_ref))?;
                let rho_req = g.assign_value("rho_req", ark_to_midnight(witness.rho_req))?;
                let rho_tag = g.assign_value("rho_tag", ark_to_midnight(witness.rho_tag))?;
                let anchor_tag =
                    g.assign_value("anchor_tag", ark_to_midnight(witness.anchor_tag))?;
                let op = g.assign_value("op", ark_to_midnight(witness.op))?;
                let target = g.assign_value("target", ark_to_midnight(witness.target))?;

                let one_cell = g.assign_constant("policy_version one", one)?;

                g.constrain_bool("bit0 bool", &bit0)?;
                g.constrain_bool("bit1 bool", &bit1)?;
                g.constrain_bool("bit2 bool", &bit2)?;
                g.constrain_lin4(
                    "clearance reconstruction",
                    [&bit0, &bit1, &bit2, &clearance],
                    [one, two, four, -one, zero, zero],
                )?;

                let c3 = g.lin_output(
                    "clearance minus 3",
                    [&clearance, &clearance, &clearance],
                    one,
                    zero,
                    zero,
                    zero - three,
                )?;
                let c4 = g.lin_output(
                    "clearance minus 4",
                    [&clearance, &clearance, &clearance],
                    one,
                    zero,
                    zero,
                    zero - four,
                )?;
                let c5 = g.lin_output(
                    "clearance minus 5",
                    [&clearance, &clearance, &clearance],
                    one,
                    zero,
                    zero,
                    zero - five,
                )?;
                let c34 = g.mul("clearance product 34", &c3, &c4)?;
                let c345 = g.mul("clearance product 345", &c34, &c5)?;
                g.constrain_zero("clearance range", &c345)?;

                let o1 =
                    g.lin_output("op minus 1", [&op, &op, &op], one, zero, zero, zero - one)?;
                let o2 =
                    g.lin_output("op minus 2", [&op, &op, &op], one, zero, zero, zero - two)?;
                let op_poly = g.mul("op range", &o1, &o2)?;
                g.constrain_zero("op range zero", &op_poly)?;

                let t1 = g.lin_output(
                    "target minus 1",
                    [&target, &target, &target],
                    one,
                    zero,
                    zero,
                    zero - one,
                )?;
                let t2 = g.lin_output(
                    "target minus 2",
                    [&target, &target, &target],
                    one,
                    zero,
                    zero,
                    zero - two,
                )?;
                let t3 = g.lin_output(
                    "target minus 3",
                    [&target, &target, &target],
                    one,
                    zero,
                    zero,
                    zero - three,
                )?;
                let t12 = g.mul("target product 12", &t1, &t2)?;
                let t123 = g.mul("target product 123", &t12, &t3)?;
                g.constrain_zero("target range zero", &t123)?;

                g.constrain_lin4(
                    "op authorized",
                    [&op, &authorized_op, &op, &authorized_op],
                    [one, -one, zero, zero, zero, zero],
                )?;
                g.constrain_lin4(
                    "target authorized",
                    [&target, &authorized_target, &target, &authorized_target],
                    [one, -one, zero, zero, zero, zero],
                )?;

                let d_attribute = g.assign_constant(
                    "domain attribute",
                    ark_to_midnight(domain_fr("AC1_ATTRIBUTE_COMMIT_V1")),
                )?;
                let d_holder = g.assign_constant(
                    "domain holder",
                    ark_to_midnight(domain_fr("AC1_HOLDER_COMMIT_V1")),
                )?;
                let d_request = g.assign_constant(
                    "domain request",
                    ark_to_midnight(domain_fr("AC1_REQUEST_COMMIT_V1")),
                )?;
                let d_approval_digest = g.assign_constant(
                    "domain approval digest",
                    ark_to_midnight(domain_fr("AC1_APPROVAL_DIGEST_V1")),
                )?;
                let d_approval = g.assign_constant(
                    "domain approval",
                    ark_to_midnight(domain_fr("AC1_APPROVAL_TAG_V1")),
                )?;
                let d_operation = g.assign_constant(
                    "domain operation",
                    ark_to_midnight(domain_fr("AC1_OP_DIGEST_V1")),
                )?;
                let d_nullifier = g.assign_constant(
                    "domain nullifier",
                    ark_to_midnight(domain_fr("AC1_NULLIFIER_V1")),
                )?;

                let attribute_commit =
                    g.hash(&params, &[d_attribute, clearance, attribute_blinding])?;
                let holder_commit =
                    g.hash(&params, &[d_holder, holder_secret.clone(), holder_blinding])?;
                let request_commit = g.hash(&params, &[d_request, request_ref, rho_req])?;
                let ad = g.hash(
                    &params,
                    &[
                        d_approval_digest,
                        approval_digest_fr,
                        member_id,
                        group_id,
                        tenant_id,
                        provider_id,
                        client_id,
                        identity_blinding,
                        attribute_commit.clone(),
                        holder_commit,
                        authorized_op,
                        authorized_target,
                        approval_nonce.clone(),
                        one_cell.clone(),
                        request_commit.clone(),
                    ],
                )?;
                let approval_tag = g.hash(&params, &[d_approval, ad, rho_tag])?;
                let op_digest = g.hash(
                    &params,
                    &[d_operation, op, target, request_commit.clone(), anchor_tag],
                )?;
                let nullifier = g.hash(&params, &[d_nullifier, approval_nonce, holder_secret])?;

                g.constrain_instance_cell("approval_tag instance", &approval_tag, 0)?;
                g.constrain_instance_cell("request_commit instance", &request_commit, 1)?;
                g.constrain_instance_cell("policy_version instance", &one_cell, 2)?;
                g.constrain_instance_cell("op_digest instance", &op_digest, 3)?;
                g.constrain_instance_cell("nullifier instance", &nullifier, 4)?;
                Ok(g.row)
            },
        )?;
        self.row_counter.store(rows, Ordering::Relaxed);
        self.synth_ns
            .store(started.elapsed().as_nanos() as u64, Ordering::Relaxed);
        Ok(())
    }
}

/// Public inputs from the frozen native O2 helper.
pub fn expected_public(witness: &Ac1Witness) -> Ac1PublicInputs {
    public_inputs_from_witness(witness)
}

/// Public inputs converted to Midnight BLS12-381 Fr in frozen order.
pub fn public_inputs_midnight(witness: &Ac1Witness) -> Vec<MidnightFr> {
    public_inputs_midnight_from_public(&expected_public(witness))
}

/// Convert an already computed public-input structure to Midnight BLS12-381 Fr.
pub fn public_inputs_midnight_from_public(public: &Ac1PublicInputs) -> Vec<MidnightFr> {
    vec![
        ark_to_midnight(public.approval_tag),
        ark_to_midnight(public.request_commit),
        ark_to_midnight(public.policy_version),
        ark_to_midnight(public.op_digest),
        ark_to_midnight(public.nullifier),
    ]
}

/// Frozen V0–V7 witness variants.
pub fn vector_witness(name: &str) -> Ac1Witness {
    let mut w = agent_iam_zkp_ac1::ac1_witness::valid_witness();
    match name {
        "V0" | "base" => {}
        "V1" | "rho_req_plus1" => w.rho_req += Scalar::from(1u64),
        "V2" | "rho_tag_plus1" => w.rho_tag += Scalar::from(1u64),
        "V3" | "identity_blinding_plus1" => w.identity_blinding += Scalar::from(1u64),
        "V4" | "holder_secret_plus1" => w.holder_secret += Scalar::from(1u64),
        "V5" | "anchor_tag_plus1" => w.anchor_tag += Scalar::from(1u64),
        "V6" | "op2_authorized" => {
            w.authorized_op = Scalar::from(2u64);
            w.op = Scalar::from(2u64);
        }
        "V7" | "target2_authorized" => {
            w.authorized_target = Scalar::from(2u64);
            w.target = Scalar::from(2u64);
        }
        other => panic!("unknown O2 vector {other}"),
    }
    w
}

pub const VECTOR_NAMES: [&str; 8] = ["V0", "V1", "V2", "V3", "V4", "V5", "V6", "V7"];
