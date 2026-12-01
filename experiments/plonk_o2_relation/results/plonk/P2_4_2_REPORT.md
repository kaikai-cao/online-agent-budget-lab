# P2.4.2 — PLONK Implementation of the Frozen O2 Relation

## 1. 结论

本阶段在独立 crate `experiments/plonk_o2_relation/` 中实现了冻结 O2 / AC-1 关系 `p2-3-2-2-b-ac1-identity-direct-v1` 的 PLONK 版本，并在同一字段、同一 public inputs、同一 witness、同一 Poseidon 参数、同一 Policy v1 语义下完成了真实证明与验证测试。

```text
P2_4_2_IMPLEMENTATION=PASS
relation_equivalence_status=RELATION_EQUIVALENT
scope=TESTED_CORPUS_ONLY
production_readiness=NOT_ASSESSED
cross_system_performance_conclusion=NOT_MADE
```

`RELATION_EQUIVALENT` 的依据是 V0–V7 正向证明、五个 public input 单项篡改、13 个 F1 策略/约束负例、wrong VK 的 F3 负例、随机化行为对照、以及 circuit gadget 输出与冻结 native `public_inputs_from_witness()` 的逐项一致。该状态不表示形式化等价证明，也不把 Setup 模型差异纳入关系等价性判定。

本阶段不声称：

- PLONK 后端具备生产安全或经过审计；
- 本实现具备形式化 soundness、zero-knowledge 或匿名性；
- 本地 KZG SRS 来自生产级可信仪式；
- PLONK 相对 Groth16 已有普遍性能优势。

## 2. 阶段边界与 Git 门禁

| 项目 | 值 |
|---|---|
| 父分支 | `p2-4-1-1-relation-setup-separation` |
| 父提交 | `4f9791b847c44a008e02ed7d976fc0e9d1eddd22` |
| 新分支 | `p2-4-2-plonk-o2-relation` |
| worktree | `D:\Research\online-agent-budget-lab-p2-4-2-plonk-o2-relation` |
| 新增目录 | `experiments/plonk_o2_relation/` |
| 修改冻结源码 | 无 |
| 修改冻结规范 | 无 |
| 修改执行集成历史目录 | 无 |
| `git add -A` | 未使用 |

门禁已在实现前完成：父提交本地/远端一致；目标分支和 worktree 创建前不存在；P2.4.1、P2.4.1.1 与六个早期冻结 worktree clean 且 HEAD 未变；main/R2.4 三个未跟踪目录 343 个文件哈希一致。

## 3. 后端选型

选定 `catmcgee/rust-plonk`，pinned commit：

```text
b4a219942e904b56d617b42720f19a3adf48f943
```

选择理由：它是候选集中直接使用 Arkworks 0.5、可直接复用 BLS12-381 `Fr` 与冻结 O2 参考字段语义的 PLONK 实现，并提供 vanilla PLONK gate、KZG PCS、SRS 生成/加载、preprocess/prove/verify 全流程。详细候选比较见 `BACKEND_FEASIBILITY.md`。

```text
BACKEND_SELECTION=FEASIBLE
```

该结论只表示后端可用于本阶段研究实验，不表示生产就绪。

## 4. 冻结 O2 关系的实现映射

| 维度 | 冻结 O2 / AC-1 | 本 PLONK 实现 |
|---|---|---|
| relation id | `p2-3-2-2-b-ac1-identity-direct-v1` | 同 id，见 `PLONK_O2_RELATION_ID` |
| 字段 | BLS12-381 `Fr`，Arkworks 0.5 | 直接复用 `agent_iam_zkp::relation::Scalar` |
| public inputs | 5 个，顺序固定 | approval_tag、request_commit、policy_version、op_digest、nullifier，顺序一致 |
| private witness | 23 个 | 直接复用 `Ac1Witness` 的 23 个字段，顺序一致 |
| 身份吸收 | O2 身份字段直接进入 `ad` | 未恢复旧 `identity_commit` 语义 |
| Poseidon | rate=2, capacity=1, full=8, partial=57, alpha=17 | 参数从冻结 `poseidon_parameters()` 读取，在 vanilla gate 上手工实现 sponge/permutation 与 x^17 S-box |
| SHA256→Fr | 域分离后编码为域元素 | 复用冻结 native helper；电路只约束编码后的域元素关系，不证明 SHA256 原像 |
| Policy v1 | `policy_version=1`、`clearance∈{3,4,5}`、`op∈{1,2}`、`target∈{1,2,3}`、`op=authorized_op`、`target=authorized_target` | 全部为真实 in-circuit 约束；未把策略字段写成常量或未约束 witness |
| 随机化 | 盲因子改变应只影响指定公开承诺 | V1–V5 行为与冻结规范一致 |
| V6/V7 | 授权矩修改后仍证明 | `authorized_op` / `authorized_target` 与 `op` / `target` 同步变化，proof/verify 通过 |

实现入口：

- `src/lib.rs`：`PoseidonGadget`、`build_o2_circuit()`、`vector_witness()`。
- `tests/o2_equivalence.rs`：V0–V7、F1/F3/F4、随机化与 public input 篡改测试。
- `src/bin/plonk_o2_measure.rs`：五轮独立性能测量 driver。

## 5. 测试矩阵与结果

最终测试命令：

```bash
cargo test --offline --release \
  --manifest-path "D:/Research/online-agent-budget-lab-p2-4-2-plonk-o2-relation/experiments/plonk_o2_relation/Cargo.toml" \
  --test o2_equivalence -- --nocapture --test-threads=1
```

结果：

```text
test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 33.87s
```

原始输出见 `results/plonk/test_output.txt`。

### 5.1 正向测试

| 测试 | 覆盖 | 结果 |
|---|---|---|
| `v0_gadget_matches_frozen_native_and_circuit_shape` | V0 circuit 可满足；5 public inputs；23 witness；结构统计 | PASS |
| `v0_real_proof_verify_and_each_public_input_tamper_fails` | V0 真实证明；5 个 public input 单项篡改全部拒绝 | PASS |
| `all_frozen_vectors_v0_to_v7_prove_and_verify` | V0–V7 全部真实 proof/verify | PASS |
| `randomization_behaviors_match_frozen_spec` | V1–V5 随机化传播关系与冻结规范一致 | PASS |

结构统计：

```text
PLONK_V0_GATES=33147
PLONK_V0_VARIABLES=33167
required_srs_degree=65541
```

### 5.2 失败层分类

本阶段按 F1/F2/F3/F4 分层记录，不把所有失败统一写成 `verify_failed`。

| 层 | 测试 | 结果 | 说明 |
|---|---|---|---|
| F1 | 12 个 witness/constraint 负例：clearance_invalid、bit_decomposition_mismatch、op_out_of_range、target_out_of_range、authorized_op_mismatch、member_id_tamper、attribute_tamper、holder_tamper、request_ref_tamper、rho_req_tamper、rho_tag_tamper、anchor_tag_tamper | 12/12 PASS | `is_satisfied()==false`，且 `prove()` 返回错误；根因归 F1 |
| F1 | `policy_version_negative_is_f1` | PASS | `policy_version=2` 时 circuit 不可满足，prove 失败；证明 `policy_version=1` 是真实 in-circuit 约束 |
| F2 | 独立 F2 失败 | NOT_TRIGGERED | 本轮没有观察到与约束无关的 prover 崩溃或错误生成；所有 prove 失败均可归因至 F1 |
| F3 | 5 个 public input 单项篡改 | 5/5 PASS | 正确 proof 在篡改 public input 下 verify 失败 |
| F3 | `wrong_vk_is_f3` | PASS | 使用不同 SRS 生成的错误 VK 验证失败 |
| F4 | `f4_execution_tag_binding_rejects_wrong_anchor_tag` | PASS (LIMITED) | `anchor_tag` 改变会使 `execution_link_tag` 改变；正确 public inputs 下 proof 仍验证。本测试是 PLONK 接口层 tag-binding sanity，不重跑已冻结的完整 `ExecutionLinkRecord.recover()` 恢复路径 |

F4 边界说明：P2.3.2.3.1 已冻结完整执行恢复绑定测试；本阶段任务禁止修改执行集成历史目录，因此这里只在 PLONK 接口层验证 tag 绑定差异，不声称重新验收完整执行恢复链。

## 6. Setup / Commitment 元数据

按 P2.4.1.1 要求，Setup 模型与关系等价性分开记录。

| 字段 | 值 |
|---|---|
| `proof_system` | `PLONK` |
| `polynomial_commitment_scheme` | `KZG10 over BLS12-381` |
| `setup_model` | universal SRS + circuit-specific preprocess |
| `setup_reusability` | SRS 可按最大 degree 复用；本实验每轮独立生成 |
| `trusted_setup_assumption` | 本地 `Srs::setup()` 采样 tau，仅研究测试，不是生产可信仪式 |
| `srs_source` | 本 crate 本地生成；后端也支持 ceremony 文本加载 |
| `srs_size_or_degree` | `required_srs_degree=65541` |
| `prover_preprocessing` | `plonk::preprocess()` |
| `verification_key_generation` | 在 `preprocess()` 内生成，后端未暴露独立计时入口 |
| `parameter_generation_time` | 见第 7 节 SRS setup |
| `parameter_artifact_size` | 见第 7 节 SRS/VK/proof 大小 |

## 7. 性能测量

### 7.1 口径与环境

每项计时指标均为 5 次独立测量。每轮重新生成 circuit、SRS、PK/VK、proof，并使用不同确定性 RNG seed。统计口径：min、median、max、range、sample stddev（n-1）、IQR（Q3-Q1，线性插值分位数）。

| 项目 | 值 |
|---|---|
| CPU | Intel(R) Core(TM) i7-14700，20 cores / 28 logical processors |
| OS | Microsoft Windows 11 家庭版 Insider Preview 中文版，10.0.26320 / build 26320 |
| 架构 | x86_64 |
| Rust | `rustc 1.98.1 (48a229cea 2026-09-01)` |
| Cargo | `cargo 1.98.1 (797e8a9bc 2026-08-05)` |
| Git | `git version 2.55.0.windows.3` |
| Arkworks | 0.5.0 |
| PLONK backend | `catmcgee/rust-plonk @ b4a219942e904b56d617b42720f19a3adf48f943` |
| profile | release，本 crate 未设置额外 `[profile.release]` 覆盖 |

计时边界：

- `circuit_build`：仅 `build_o2_circuit()`，包含 Poseidon 参数加载和全部约束创建，不包含 native public inputs 计算。
- `SRS setup`：仅 `Srs::<Bls12_381>::setup(required_degree, rng)`。
- `preprocess`：仅 `plonk::preprocess(circuit, srs)`，包括 selector/permutation 多项式与全部 KZG commitments，VK 也在其中生成。
- `prove`：仅 `plonk::prove(srs, pk, circuit, rng)`，不包含 proof 序列化。
- `verify`：仅 `plonk::verify(vk, public_inputs, proof)`，不包含 proof 反序列化。
- `incremental build`：5 次 forced incremental rebuild，只重新编译本 crate，依赖缓存保持；不是冷启动全量编译。
- `VK generation time`：后端没有单独 API，`NOT_SEPARATELY_MEASURABLE_INCLUDED_IN_PREPROCESS`。
- `peak memory`：`NOT_MEASURED`。

### 7.2 时间指标

单位：秒（s）或毫秒（ms）。

| 指标 | 单位 | min | median | max | range | sample stddev | IQR |
|---|---:|---:|---:|---:|---:|---:|---:|
| incremental build | s | 3.827780 | 3.841595 | 3.883259 | 0.055479 | 0.023710 | 0.034074 |
| circuit build / init | ms | 5.017000 | 5.248400 | 5.487900 | 0.470900 | 0.169264 | 0.079100 |
| SRS setup | s | 5.239221 | 5.253430 | 5.285628 | 0.046406 | 0.017090 | 0.000910 |
| prover preprocessing | s | 1.218496 | 1.233799 | 1.242338 | 0.023842 | 0.010843 | 0.018873 |
| prove | s | 1.146490 | 1.154892 | 1.173417 | 0.026928 | 0.010400 | 0.008273 |
| verify | ms | 3.899800 | 4.403500 | 4.581000 | 0.681200 | 0.271784 | 0.299600 |

### 7.3 参数与证明产物大小

| 指标 | 单位 | min | median | max | range | sample stddev | IQR |
|---|---:|---:|---:|---:|---:|---:|---:|
| SRS ceremony text | bytes | 6,357,968 | 6,357,968 | 6,357,968 | 0 | 0 | 0 |
| VK compressed | bytes | 704 | 704 | 704 | 0 | 0 | 0 |
| proof | bytes | 624 | 624 | 624 | 0 | 0 | 0 |

说明：SRS 大小采用后端 `to_ceremony_text()` 的十六进制文本字节数，不是单一 canonical binary 对象大小。ProverKey 没有后端序列化入口，未记录为可交付 artifact 大小。

原始证据：

- `results/plonk/performance_raw.json`
- `results/plonk/build_times_raw.csv`
- `results/plonk/performance_summary.json`
- `results/plonk/performance_summary.csv`
- `results/plonk/environment.json`
- `results/plonk/summarize_performance.py`

## 8. 不成立的说法

本阶段结果不支持以下说法：

1. PLONK 已经证明比 Groth16 更快或更慢；本阶段没有运行同口径 Groth16 对照。
2. KZG SRS 可视为生产可信；本地 tau 只用于测试。
3. vanilla-gate Poseidon gadget 已形式化等价于冻结 Arkworks gadget；只有测试语料级证据。
4. 本实现具备生产级 soundness、zero-knowledge 或匿名性保证。
5. F4 已重新验收完整执行恢复链；本阶段只做 PLONK 接口层 tag-binding sanity。

## 9. 交付物

```text
experiments/plonk_o2_relation/.gitignore
experiments/plonk_o2_relation/Cargo.toml
experiments/plonk_o2_relation/Cargo.lock
experiments/plonk_o2_relation/src/lib.rs
experiments/plonk_o2_relation/src/bin/plonk_o2_measure.rs
experiments/plonk_o2_relation/tests/o2_equivalence.rs
experiments/plonk_o2_relation/results/plonk/BACKEND_FEASIBILITY.md
experiments/plonk_o2_relation/results/plonk/P2_4_2_REPORT.md
experiments/plonk_o2_relation/results/plonk/environment.json
experiments/plonk_o2_relation/results/plonk/performance_raw.json
experiments/plonk_o2_relation/results/plonk/build_times_raw.csv
experiments/plonk_o2_relation/results/plonk/performance_summary.json
experiments/plonk_o2_relation/results/plonk/performance_summary.csv
experiments/plonk_o2_relation/results/plonk/summarize_performance.py
experiments/plonk_o2_relation/results/plonk/test_output.txt
experiments/plonk_o2_relation/results/plonk/SHA256SUMS.txt
```

## 10. 停止点

按任务包要求，本阶段在提交、推送和远端核验后停止，等待独立审查；不自动进入 P2.4.3 Halo2，不新增规范审计轮次。
