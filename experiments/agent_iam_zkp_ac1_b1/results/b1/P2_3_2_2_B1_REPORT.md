# P2.3.2.2-B.1 — O2 Randomization Validation & Performance Statistics Closure

## 1. 范围与冻结边界

本阶段从 B 阶段提交 `cf4e271534ad334643079fcfaf6983772e87e2ad` 创建独立分支 `p2-3-2-2-b1-o2-validation-closure` 与 worktree `D:\Research\online-agent-budget-lab-p2-3-2-2-b1-o2-validation-closure`，只处理用户独立审查指出的两个窄范围问题：

1. O2 identity-direct relation 自身缺少随机化正向证明测试；
2. B 阶段性能报告缺少 prove/verify 离散统计，且 setup 实际每个变体只测一次却被复制到五行。

本阶段新增独立 crate `experiments/agent_iam_zkp_ac1_b1/`。未修改 A 阶段 `experiments/agent_iam_zkp_ac1/`、B 阶段 `experiments/agent_iam_zkp_ac1_perf/` 原始文件、P2.2/P2.2.1、P2.3.1、ProviderEvent、Journal、Receipt 或任何冻结研究文档。没有新增优化候选，没有接 IAM Provider。

## 2. O2 随机化真实证明测试

测试文件：`tests/o2_randomization.rs`。

测试固定原始成员/组/租户/Provider/client 身份、授权范围、请求、holder secret 与 approval nonce，只逐项改变一个随机材料；每次都用 `opt_identity_direct::public_inputs_from_witness()` 重新计算 O2 public inputs，随后检查 R1CS 可满足性、实际生成 Groth16 proof、并用 O2 VK 验证。

| 变化字段 | approval_tag | request_commit | op_digest | nullifier | R1CS | proof | verify |
|---|---|---|---|---|---|---|---|
| `identity_blinding` | 改变 | 不变 | 不变 | 不变 | 满足 | 生成 | 接受 |
| `rho_tag` | 改变 | 不变 | 不变 | 不变 | 满足 | 生成 | 接受 |
| `rho_req` | 改变 | 改变 | 改变 | 不变 | 满足 | 生成 | 接受 |

三类变化均保持 `policy_version` 稳定，且 holder secret 与 approval nonce 固定时 nullifier 稳定。测试输出包含：

```text
O2_IDENTITY_RANDOMIZATION=PASS
O2_TAG_RANDOMIZATION=PASS
O2_REQUEST_RANDOMIZATION=PASS
O2_NULLIFIER_STABILITY=PASS
O2_REAL_PROOF_VERIFY=PASS
```

边界：这是 O2 relation 的随机材料正向行为测试，使用真实 proof/verify，不是仅比较 native hash 输出；但它不证明形式化匿名性、不可关联性或 ZK 属性。

## 3. 性能数据与统计口径

### 3.1 数据来源

- 原始 B 阶段 prove/verify 数据：`experiments/agent_iam_zkp_ac1_perf/results/perf/benchmark.csv`，未修改。
- B.1 新增独立 setup 数据：`results/b1/setup_benchmark.csv`，每变体 5 次独立 setup，种子不同并记录在 CSV 中。
- 统计输出：`results/b1/performance_stats.csv`、`results/b1/performance_stats.json`。
- 统计方法：median、min、max、range、mean、sample standard deviation（分母 n-1）、Tukey median-of-halves 的 Q1/Q3/IQR。

B 阶段原始 setup 数据是每变体一次测量后复制到五行，不能视为五次独立 setup。B.1 不删除或改写该数据，只另存独立 setup 补测，并在 JSON 元数据中写明两组口径。

### 3.2 基于 B 原始 benchmark.csv 的 prove/verify 离散统计

| 变体 | 指标 | median ms | min | max | range | sample stddev | IQR |
|---|---|---:|---:|---:|---:|---:|---:|
| old_p2_1_1 | prove | 902 | 865 | 947 | 82 | 38.017 | 75.500 |
| old_p2_1_1 | verify | 58 | 52 | 70 | 18 | 7.348 | 13.500 |
| ac1_original | prove | 1858 | 1825 | 1923 | 98 | 38.700 | 64.500 |
| ac1_original | verify | 51 | 47 | 54 | 7 | 2.881 | 5.000 |
| ac1_policy_poly | prove | 1814 | 1806 | 1834 | 28 | 11.454 | 21.000 |
| ac1_policy_poly | verify | 53 | 48 | 57 | 9 | 3.674 | 7.000 |
| ac1_identity_direct | prove | 1765 | 1762 | 1783 | 21 | 10.644 | 20.000 |
| ac1_identity_direct | verify | 53 | 49 | 56 | 7 | 3.000 | 5.500 |

观察：O2 prove 中位数比 AC-1 original 低 93 ms，但 AC-1 original 的 range 为 98 ms、IQR 为 64.5 ms，O2 的优势与本机测量噪声同量级。因此本阶段只记录“当前数据集上 O2 prove 中位数更低”，不把它升级为稳定或普遍性能优势。verify 四组 range 为 7–18 ms，也不支持跨架构 verify 优劣结论。

### 3.3 B.1 独立 setup 补测统计

| 变体 | median ms | min | max | range | sample stddev | IQR |
|---|---:|---:|---:|---:|---:|---:|
| old_p2_1_1 | 1308 | 1264 | 1323 | 59 | 25.965 | 49.500 |
| ac1_original | 2919 | 2811 | 2962 | 151 | 64.967 | 124.000 |
| ac1_policy_poly | 3022 | 2257 | 3147 | 890 | 359.124 | 467.000 |
| ac1_identity_direct | 2965 | 2894 | 2974 | 80 | 35.323 | 63.500 |

O1 存在一次明显低值 `2257 ms`，导致 range/IQR 远大于其他变体；不据此重排优化候选。B.1 setup 数据与 B 阶段单次 setup 时间不在同一次测量运行中，不能混用绝对值；本阶段只使用 B.1 内部数据描述 setup 离散程度。

## 4. 实测数据、统计结果与推断

- **实测数据**：三组 O2 随机化用例全部生成并验证 proof；B 原始 benchmark.csv 的五行 prove/verify；B.1 每变体五次独立 setup 原始 CSV。
- **统计结果**：上表中的 median/range/stddev/IQR，全部可由 `performance_stats.csv` 复算。
- **推断（受限）**：O2 在保留身份字段参与约束的前提下，随机化行为与当前 relation 一致；当前数据集上 O2 prove 中位数低于 AC-1 original，但差距与本机噪声同量级。未推断形式化隐私属性、稳定跨机器性能优势或生产适用性。

## 5. 自检与复现

```bash
cargo fmt --manifest-path experiments/agent_iam_zkp_ac1_b1/Cargo.toml -- --check
cargo test --manifest-path experiments/agent_iam_zkp_ac1_b1/Cargo.toml -- --nocapture

B1_RESULTS_DIR="<absolute path>/experiments/agent_iam_zkp_ac1_b1/results/b1" \
cargo run --manifest-path experiments/agent_iam_zkp_ac1_b1/Cargo.toml --bin setup_benchmark

B1_RESULTS_DIR="<absolute path>/experiments/agent_iam_zkp_ac1_b1/results/b1" \
B1_BASELINE_BENCHMARK="<absolute path>/experiments/agent_iam_zkp_ac1_perf/results/perf/benchmark.csv" \
cargo run --manifest-path experiments/agent_iam_zkp_ac1_b1/Cargo.toml --bin bench_stats
```

本轮 `cargo test`：1 passed / 0 failed；`cargo fmt --check`：0；`bench_stats`：12 行统计。SHA256 清单以 Git blob 原始字节为基准。

## 6. 验收结论

- `O2_IDENTITY_RANDOMIZATION=PASS`
- `O2_TAG_RANDOMIZATION=PASS`
- `O2_REQUEST_RANDOMIZATION=PASS`
- `O2_NULLIFIER_STABILITY=PASS`
- `O2_REAL_PROOF_VERIFY=PASS`
- `BENCHMARK_DISPERSION=PASS`
- `SETUP_MEASUREMENT_DISCLOSURE=PASS`
- `B_BASELINE_UNMODIFIED=PASS`

`P2_3_2_2_B1_SCOPE=PASS`。仍不声称形式化匿名性、不可关联性、ZK soundness、生产安全或普遍性能优势。停止，等待独立审查；不自动进入 P2.3.2.3。
