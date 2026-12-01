# P2.4.2 — PLONK 后端可行性报告

## 1. 结论

选择 `catmcgee/rust-plonk`，按提交 `b4a219942e904b56d617b42720f19a3adf48f943` 通过 git dependency 固定。

理由：它是本轮候选中唯一直接使用 Arkworks 0.5、可直接复用 BLS12-381 `Fr` 与冻结 O2 参考实现字段语义的 PLONK 实现，且提供通用 vanilla PLONK gate 组合器、KZG 承诺、SRS 生成/加载、preprocess/prove/verify 全流程。

`BACKEND_SELECTION=FEASIBLE`，但仅作为研究原型；仓库 README 明示 “written to understand it / not audited / don't use for anything real”。本阶段不声称生产安全、形式化 soundness 或 zero-knowledge。

## 2. 候选比较

| 候选 | 版本 / 来源 | 字段库 | PCS | 兼容性判断 |
|---|---|---|---|---|
| `catmcgee/rust-plonk` | `b4a2199`, GitHub, MIT, rust-version 1.77 | `ark-ff/ark-ec/ark-poly 0.5`，dev-dep `ark-bls12-381 0.5` | KZG | 选定；与冻结 O2 的 Arkworks 0.5 字段和配置同版本 |
| `dusk-plonk` 0.24.0 | crates.io / dusk-network | `dusk-bls12_381 0.16`、`ff 0.13` | KZG | 不同字段实现，不能直接复用 O2 witness/config；不选 |
| `zero-plonk` 0.1.10 | crates.io / dusk-network | Dusk 系列字段 | KZG | 与 dusk-plonk 同源，旧分支；不选 |
| `tangle-network/ark-plonk` | GitHub `plonk 0.8.2` | Arkworks 0.3 | 泛型 PCS，示例 KZG | 字段/依赖版本与冻结 O2 0.5 不一致；不选 |
| `plonk`（Starkom） | crates.io 1.0.0 | 独立 arithmetization | 非本目标 SNARK 流程 | 不匹配冻结 O2 relation；不选 |

未采用“升级冻结 Groth16 代码以迁就 PLONK”的路线。PLONK 后端通过独立 crate 与独立依赖引入。

## 3. 选定后端事实

- `Circuit<F>` 提供 `alloc`、`public_input`、`gate`、`assert_equal`、`assert_bool`、`to_bits` 与 `is_satisfied`。
- 门方程：`q_L*a + q_R*b + q_O*c + q_M*a*b + q_C = 0`。
- 公共输入占前 `l` 行；verifier 按同样顺序接收 `Vec<F>`。
- `Srs<E>` 是 KZG powers-of-tau：`[1, tau, ..., tau^d]_1` 与 `[1, tau]_2`。
- `Srs::setup(max_degree, rng)` 本地采样 tau，仅用于测试；`Srs::from_ceremony_text` 可加载 c-kzg ceremony 输出。
- `preprocess(circuit, srs)` 生成 `ProverKey` 与 `VerifierKey`；required SRS degree 为 `domain_size(num_gates) + 5`。
- `prove(&srs, &pk, &circuit, rng)` 与 `verify(&vk, public_inputs, proof)` 是可执行接口。
- `Proof::to_bytes()` / `from_bytes()` 使用 Arkworks compressed canonical serialization 并验证点合法性。

## 4. Setup / PCS 元数据口径

| 字段 | 本阶段处理 |
|---|---|
| `proof_system` | `PLONK` |
| `polynomial_commitment_scheme` | `KZG10 over BLS12-381` |
| `setup_model` | Universal SRS，电路-specific preprocess |
| `setup_reusability` | SRS 可按最大 degree 复用；本阶段每轮独立生成以记录成本 |
| `trusted_setup_assumption` | 本地 `Srs::setup` 使用本地 tau，仅研究测试；非生产可信仪式 |
| `srs_source` | 本 crate 本地生成；后端亦支持 c-kzg ceremony 文本 |
| `srs_size_or_degree` | 由 `required_srs_degree(gate_count)` 决定，报告中记录实际值 |
| `prover_preprocessing` | `preprocess()` 生成 selector/permutation commitments |
| `verification_key_generation` | `preprocess()` 输出 `VerifierKey` |
| `parameter_generation_time` | 与 prove/verify 分开计时 |
| `parameter_artifact_size` | 记录 SRS/PK/VK/proof 的序列化大小 |

## 5. 与冻结 O2 的兼容性与额外工作

- 字段直接复用 `ark_bls12_381::Fr`，与冻结 Groth16 O2 同版本。
- witness/public inputs 复用冻结 `agent-iam-zkp-ac1` 与 `agent-iam-zkp-ac1-perf`。
- 后端没有现成 Poseidon gadget；本 crate 在 vanilla PLONK gate 上实现等价 Poseidon sponge/permutation gadget。
- Poseidon 参数直接来自冻结 `agent_iam_zkp::relation::poseidon_parameters()`；ARK/MDS 不从其他库猜测。
- 电路必须逐项验证 gadget 输出与冻结 native `public_inputs_from_witness()` 一致，才能进入 proof 测试。

## 6. 边界

本结论只说明后端可用于本阶段实验，不说明：

- PLONK 与 Groth16 有相同 trusted setup 假设；
- KZG SRS 已通过生产级可信仪式；
- 本实现具备形式化 soundness、零知识或生产安全；
- 跨系统性能优劣已经成立。

若后续无法在 vanilla gate 上精确复现 Poseidon 或 V0–V7，必须回退为 `BACKEND_FEASIBLE_BUT_RELATION_BLOCKED`，不得改字段、删约束或替换哈希。
