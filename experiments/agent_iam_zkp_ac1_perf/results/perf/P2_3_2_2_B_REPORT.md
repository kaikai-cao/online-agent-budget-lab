# P2.3.2.2-B — AC-1 Performance Profiling & Optimization

## 1. 范围与冻结边界

本阶段承接 P2.3.2.2-A 冻结提交 `5b01d53a3f3db4cf571ec7faf91b0fd198339cbd`，在独立 worktree `D:\Research\online-agent-budget-lab-p2-3-2-2-b-ac1-performance-profiling`、独立分支 `p2-3-2-2-b-ac1-performance-profiling` 上完成。

本阶段只新增 `experiments/agent_iam_zkp_ac1_perf/`，用于约束剖析、随机化正向测试、优化候选实验和真实性能测量。A 阶段 crate `experiments/agent_iam_zkp_ac1/`、旧 P2.1.1 relation、P2.2/P2.3 生产链代码均未修改；没有接入 IAM、ProviderEvent、Journal 或 Receipt；没有运行生产部署。

本阶段回答的问题不是“AC-1 是否已经可以替代旧方案”，而是：

1. A 阶段测得的 `8,850` constraints 由哪些逻辑模块贡献；
2. 身份/请求/标签随机材料是否按设计改变承诺，同时保持 nullifier 稳定；
3. 在不削弱已测安全性质的前提下，是否存在可测量的降本空间。

## 2. 约束剖析方法

使用真实 Arkworks `ConstraintSystem` 做前缀消融：按 A 阶段电路中模块出现的顺序，依次生成前 `k` 个模块；被跳过的 Poseidon 输出改为 witness 变量，使后续模块输入形状不变。每个模块的边际约束数是相邻前缀的真实差值，不按 Poseidon 调用次数平均分摊。

`constraint_profile.csv` 的边际列求和为 `8,850`，与 A 阶段 `structural_counts()` 完全一致。其中 `baseline_allocation=3` 来自三个布尔 witness 的基础分配约束；若不显式列出，命名模块边际和为 `8,847`。

| 模块 | 边际约束 | 占 8,850 | 累计约束 | Poseidon 输入数 |
|---|---:|---:|---:|---:|
| baseline_allocation | 3 | 0.03% | 3 | NA |
| policy_constraints | 13 | 0.15% | 16 | NA |
| identity_commitment | 1610 | 18.19% | 1626 | 7 |
| attribute_commitment | 800 | 9.04% | 2426 | 3 |
| holder_commitment | 800 | 9.04% | 3226 | 3 |
| request_commitment | 801 | 9.05% | 4027 | 3 |
| approval_digest | 2015 | 22.77% | 6042 | 10 |
| approval_tag | 801 | 9.05% | 6843 | 3 |
| operation_digest | 1206 | 13.63% | 8049 | 5 |
| nullifier | 801 | 9.05% | 8850 | 3 |

结论：`approval_digest`（10 输入 Poseidon）、`identity_commitment`（7 输入）和 `operation_digest`（5 输入）合计 `4,831` 条，占 `54.59%`；8 个 Poseidon 模块合计 `8,834` 条，占 `99.82%`。策略位约束本身仅 `13` 条，因此单纯替换策略检查不是主要降本点。

## 3. 随机化性质正向测试

`tests/randomization.rs` 对 A 阶段 relation 做三组正向测试，结果全部通过：

| 变化量 | 观察到的变化 | 不变量 | 结果 |
|---|---|---|---|
| `identity_blinding` | `identity_commit`、`approval_tag` 改变 | `request_commit`、`op_digest`、`nullifier` 不变 | PASS |
| `rho_tag` | `approval_tag` 改变 | `nullifier` 不变 | PASS |
| `rho_req` | `request_commit`、`approval_tag`、`op_digest` 改变 | `nullifier` 不变 | PASS |

三组变体均满足 R1CS，且 verifier 接受 proof。日志键为：

```text
RANDOMIZATION identity_blinding: proof_accepted=true
RANDOMIZATION rho_tag: proof_accepted=true
RANDOMIZATION rho_req: proof_accepted=true
NULLIFIER_STABILITY identity_blinding=true rho_tag=true rho_req=true
```

边界：这些结果只证明当前构造中的随机材料按设计影响相应承诺，并在 holder secret 与 approval nonce 固定时保持 nullifier 稳定。它们不是形式化匿名性、不可关联性或 ZK 性质证明。

## 4. 优化候选

共列出三个候选，最多两个进入独立实验；实际实现并测量 O1、O2。

| 候选 | 设计 | 是否实验 | 结论 |
|---|---|---|---|
| O1 | 用 `(clearance-3)(clearance-4)(clearance-5)=0` 替代 bit decomposition，移除 `bit0/bit1/bit2` | 是 | 约束 `8850→8845`，仅 `-0.06%`；收益在测量噪声附近，不推荐单独采用 |
| O2 | 把五个私有身份字段和 `identity_blinding` 直接吸收进 `ad`，移除独立 `identity_commit` Poseidon；身份仍为私有 witness 且仍影响公开 `approval_tag` | 是 | 约束 `8850→8455`，`-4.46%`；安全回归通过，可作为后续审查候选 |
| O3 | 把 tenant/provider/client 等静态字段折入 setup 常量，减少每次 Poseidon 输入 | 否 | 会把部署配置写入 relation 信任面，改变当前 A 阶段模型；本阶段不实现 |

O1/O2 均保持 5 个 public inputs 名称与顺序不变；由于 R1CS 改变，两者都需要独立 setup，不能复用 A 阶段 PK/VK。

## 5. 安全性质回归

`tests/security_regression.rs` 对 O1、O2 各执行：

1. `member_id` 篡改：R1CS 不满足，prove 被 Arkworks satisfaction assert 拒绝，verifier 无 proof 可验；
2. `clearance` 策略值篡改：同上；
3. `authorized_op` 授权范围篡改：同上；
4. `request_ref` 请求绑定篡改：同上；
5. `approval_tag` public input 篡改：同上；
6. `anchor_tag` 操作绑定篡改：同上；
7. `holder_secret` nullifier 绑定篡改：同上；
8. 合法 proof + verifier public `nullifier` 篡改：verifier 拒绝；
9. 旧 VK 与优化候选 proof 双向交叉拒绝。

所有 O1/O2 回归通过。Arkworks 0.5 的 `Groth16::prove` 在 witness 不满足约束时内部 panic；测试用 `catch_unwind` 将其归类为 `constraint=false, prove=false, verify_accept=false`，不把它误写成 verifier 拒绝的正常 proof。

## 6. 性能测量

所有测量为本机 `dev` profile（调试构建），每变体 5 次 prove/verify；setup 为每个变体执行一次并在 5 行中重复。验证器调用和电路构建时间也一并记录。原始数据在 `benchmark.csv`，汇总在 `benchmark_summary.csv`。

| 变体 | constraints | setup 中位数 ms | prove 中位数 ms | verify 中位数 ms | proof B | PK B | VK B |
|---|---:|---:|---:|---:|---:|---:|---:|
| old_p2_1_1 | 4038 | 892 | 902 | 58 | 192 | 1,167,840 | 632 |
| ac1_original | 8850 | 1775 | 1858 | 51 | 192 | 2,914,464 | 632 |
| ac1_policy_poly (O1) | 8845 | 1718 | 1814 | 53 | 192 | 2,913,504 | 632 |
| ac1_identity_direct (O2) | 8455 | 1703 | 1765 | 53 | 192 | 2,819,664 | 632 |

相对 AC-1 original：

- O1：constraints `-0.06%`，setup `-3.21%`，prove `-2.37%`，verify `+3.92%`；
- O2：constraints `-4.46%`，setup `-4.06%`，prove `-5.01%`，verify `+3.92%`。

相对旧 P2.1.1，AC-1 original 的约束为 `2.19×`（`+119.17%`），prove 为 `2.06×`，setup 为 `1.99×`。本次 verify 时间出现旧基线 `58 ms`、AC-1 `51 ms` 的反向结果；考虑调试构建、单次 setup 和短样本噪声，不把该差异解释为 AC-1 verify 性能优势。

跨密钥结果：`cross_key.csv` 中 `ac1_original`、`ac1_policy_poly`、`ac1_identity_direct` 均为 `old_vk_rejects_variant_proof=true` 且 `variant_vk_rejects_old_proof=true`。

## 7. 结论与边界

`P2_3_2_2_B_SCOPE=PASS`：完成真实约束剖析、随机化正向测试、三个候选设计比较、两个候选独立实验、5 次性能测量、O1/O2 安全回归和跨密钥验证。

工程判断：

- O1 不作为优化成果推荐；
- O2 是唯一有可测量降本且通过本阶段安全回归的候选，但仅进入后续独立审查，不接生产；
- AC-1 的成本主要来自 Poseidon 承诺，不是策略位检查。

不声称：形式化匿名性、形式化不可关联性、ZK soundness、生产安全、跨机器普遍性能优势、IAM/ProviderEvent/Journal/Receipt 端到端绑定，或任何论文层面的最终贡献成立。

## 8. 复现

```bash
cargo fmt --manifest-path experiments/agent_iam_zkp_ac1_perf/Cargo.toml -- --check

cargo test --manifest-path experiments/agent_iam_zkp_ac1_perf/Cargo.toml -- --nocapture

AC1_PERF_RESULTS_DIR="<absolute path>/experiments/agent_iam_zkp_ac1_perf/results/perf" \
cargo run --manifest-path experiments/agent_iam_zkp_ac1_perf/Cargo.toml --bin perf_benchmark
```

测试日志见 `test_output.txt`，基准运行日志见 `benchmark_run.txt`。所有交付文件的 SHA256 见 `SHA256SUMS.txt`；清单以 Git blob 字节为基准生成，避免 Windows CRLF 工作区差异。
