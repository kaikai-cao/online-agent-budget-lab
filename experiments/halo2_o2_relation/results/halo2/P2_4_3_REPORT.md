# P2.4.3 — Halo2-derived × O2 同关系实现报告

## 1. 决策摘要

```text
proof_system=Halo2-derived (Midnight Proofs)
polynomial_commitment_scheme=KZG over BLS12-381
relation_equivalence_status=RELATION_EQUIVALENT
scope=TESTED_CORPUS_ONLY
production_readiness=NOT_ASSESSED
formal_soundness_claim=NOT_MADE
zero_knowledge_claim=NOT_MADE
cross_system_performance_conclusion=NOT_MADE
```

本阶段将冻结 O2 关系 `p2-3-2-2-b-ac1-identity-direct-v1` 迁移到 Midnight Proofs 的 Halo2-derived 电路架构，并在 BLS12-381 Fr / KZG / BLAKE2b-256 transcript 下完成真实 proof/verify、负例、随机化与性能测量。

后端必须继续按以下方式分类：

```text
Halo2-derived (Midnight Proofs, PSE Halo2 v0.3 lineage)
```

它不是原版 Zcash Halo2，也不是未经修改的 PSE Halo2 v0.3。Midnight 仓库记录其最初源自 PSE Halo2 v0.3，但已演化为独立实现。

## 2. Git 基线与范围

```text
父分支=p2-4-2-plonk-o2-relation
父提交=69fc1943555264b27e4e36ce04d4e99243cf4893
新分支=p2-4-3-halo2-o2-relation
唯一新增实验目录=experiments/halo2_o2_relation/
```

本阶段只新增 `experiments/halo2_o2_relation/`。未修改冻结 Groth16 / PLONK 源码、规范、执行集成、历史目录、main 或 R2.4 三个历史未跟踪目录。

## 3. 固定后端与字段桥接

```text
backend_repository=midnightntwrk/midnight-zk
backend_commit=4575056ad96a2e70321f0bd8577dea2cd8d8b2e3
midnight-proofs=0.9.0-rc.2
midnight-curves=0.4.0-rc.2
circuit_field=BLS12-381 Fr (Midnight Fq)
pcs=KZG over BLS12-381
transcript=BLAKE2b-256
```

字段桥接口径：

```text
ark_bls12_381::Fr -> canonical 32-byte LE -> midnight_curves::Fq
midnight_curves::Fq -> canonical 32-byte LE -> ark_bls12_381::Fr
```

已验证：

- 九组固定值 `0,1,2,3,5,17,23,29,Fr::MODULUS-1` 双向转换一致；
- Arkworks 模数字节与常量表一致；
- 冻结 Poseidon 的全部 ARK/MDS 逐项转换后数值一致；
- Midnight 域上的 native Poseidon 与冻结 Arkworks `poseidon_hash_native()` 在测试输入上一致。

## 4. O2 关系实现

关系标识保持：

```text
p2-3-2-2-b-ac1-identity-direct-v1
```

公开输入顺序保持为：

```text
approval_tag
request_commit
policy_version
op_digest
nullifier
```

23 个私有 witness 全部来自冻结 `Ac1Witness`，逐项进入 advice 分配。身份字段直接吸收进 `ad`，未恢复旧独立 `identity_commit`。

Poseidon 参数保持：

```text
rate=2
capacity=1
full_rounds=8
partial_rounds=57
alpha=17
skip_matrices=0
```

电路使用 Halo2 的 advice、fixed、instance、selector 与 copy-constraint 机制实现：

- ARK/MDS 为 fixed columns；
- witness 为 advice columns；
- 公开输入通过 instance column 与 advice 的 copy constraint 绑定；
- Poseidon sponge 吸收顺序、domain separation、输入元素数量与 squeeze 数量保持冻结规范；
- keygen 的 witnessless synthesis 使用同形占位 advice；这些 advice 值不进入 fixed/selector/VK/PK，仅用于满足当前 gadget 的具体值计算路径。

Policy v1 约束全部进入电路：

- `bit_i ∈ {0,1}`；
- `clearance = bit0 + 2*bit1 + 4*bit2`；
- `clearance ∈ {3,4,5}`；
- `op ∈ {1,2}`；
- `target ∈ {1,2,3}`；
- `op = authorized_op`；
- `target = authorized_target`；
- `policy_version = 1` 由电路内常数 one 与 instance copy constraint 绑定，而非仅在 native 侧写死。

## 5. 验收测试

最终 release 测试证据见 `test_output.txt`：

```text
backend_feasibility: 5 passed; 0 failed
o2_equivalence:      7 passed; 0 failed
```

覆盖内容：

| 类别 | 结果 |
|---|---|
| V0–V7 | 8 组真实 proof/verify 全部 PASS |
| F1 | 13 组非法 witness/策略负例全部被约束拒绝 |
| F3 | 5 个 public input 单项篡改全部验证失败 |
| F3 | wrong VK 验证失败 |
| 随机化 | 5 组行为符合冻结 O2 规范 |
| F4 | `execution_link_tag` 接口层绑定 sanity PASS |
| F2 | `NOT_TRIGGERED`；本阶段未构造独立证明系统故障 |

F1 覆盖 clearance、bit decomposition、op/target 范围、授权范围一致性，以及 member_id、attribute、holder、request_ref、rho_req、rho_tag、anchor_tag 等字段篡改。F4 仅做接口层 sanity，不重复宣称已重新验收冻结的完整 `recover()` 路径。

## 6. 结构统计

```text
HALO2_V0_ROWS=4545
HALO2_V0_ADVICE_COLUMNS=6
HALO2_V0_FIXED_COLUMNS=18
HALO2_V0_SELECTORS=6
K=14
domain_size=16384
```

Halo2 的 rows/domain/selectors 与 Groth16 的 R1CS constraints、vanilla PLONK 的 gate count 不是可互换指标。本报告不把 `4545 rows` 与 `8455 constraints` 或 `33147 gates` 做数值大小比较。

## 7. 性能测量

所有指标进行 5 次独立测量；完整统计见 `performance_summary.csv` 与 `performance_summary.json`，包括 median、min、max、range、sample stddev(n-1)、IQR、q1、q3 与 sample_count。

本地 SRS 使用：

```text
ParamsKZG::<Bls12>::unsafe_setup(k, rng)
```

这是后端明确标注的研究测试接口，不代表可信仪式，也不能解释成生产环境参数生成成本。

### 7.1 时间中位数

| 指标 | median |
|---|---:|
| KZG SRS `unsafe_setup` | 228.4235 ms |
| Circuit synthesis during keygen_vk | 4.3631 ms |
| Circuit synthesis during keygen_pk | 4.6528 ms |
| VK generation total | 197.0501 ms |
| VK generation excluding synthesis | 192.7282 ms |
| PK generation total | 183.1681 ms |
| PK generation excluding synthesis | 178.5153 ms |
| Prove total | 248.0719 ms |
| Prove excluding synthesis | 244.7090 ms |
| Verify | 2.3726 ms |

计时边界见 `environment.json`。VK/PK 的 “excluding synthesis” 是从后端总调用时间中扣除本 crate 内部观测到的 `O2Circuit::synthesize` 时间得到的派生口径。

### 7.2 产物大小

| 指标 | 大小 |
|---|---:|
| proof | 2,580 B |
| VK | 3,170 B |
| PK | 17,304,814 B |
| SRS | 3,146,116 B |

`peak_memory` 记为 `NOT_MEASURED`。

## 8. 结论边界

本阶段支持以下结论：

- 冻结 O2 关系可以在 Midnight Proofs 的 Halo2-derived 架构上以 BLS12-381 Fr 实现；
- 字段桥接、Poseidon 参数转换、V0–V7、F1/F3/F4 与随机化行为在测试语料内成立；
- 三套同关系实现现在都具备可复核证据：Groth16 R1CS、vanilla PLONK、Halo2-derived KZG。

本阶段不支持以下结论：

- 不声称形式化 soundness、zero-knowledge、匿名性或生产安全；
- 不声称本地 `unsafe_setup` SRS 具备生产可信性；
- 不声称 Halo2-derived 比 Groth16 或 PLONK 更快、更小或更安全；
- 不把 `scope=TESTED_CORPUS_ONLY` 扩展为普适关系等价证明。

下一步留给 P2.4.4 做系统性比较；本阶段提交推送后停止，等待独立审查。
