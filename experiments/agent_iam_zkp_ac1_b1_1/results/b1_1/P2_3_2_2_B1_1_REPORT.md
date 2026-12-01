# P2.3.2.2-B.1.1 — Setup Timing Boundary Correction & Final Closure

## 1. 范围

本阶段从 `01936ed3979850272264650b9fbb97de6200d232` 创建独立分支 `p2-3-2-2-b1-1-setup-timing-correction` 与 worktree `D:\Research\online-agent-budget-lab-p2-3-2-2-b1-1-setup-timing-correction`。

唯一目标是修正 B.1 独立 setup 补测的计时边界：B.1 的 `setup_benchmark.rs` 把 PK/VK 序列化大小统计纳入了 `setup_ms`；本阶段将纯 Groth16 Setup 时间与序列化统计分离。未重新设计 O2，未追加 Groth16 优化，未修改 B.1 原始实验数据，未接触 IAM Provider。

只允许新增 `experiments/agent_iam_zkp_ac1_b1_1/`。A、B、B.1 原始文件，P2.2/P2.2.1、P2.3.1、ProviderEvent、Journal、Receipt 和冻结研究文档均未修改。

## 2. 计时边界修正

修正后的计时代码在 `src/bin/setup_benchmark.rs`：

1. 初始化 RNG 与输入 circuit；
2. 开始计时；
3. 调用 `Groth16::<Bls12_381>::generate_random_parameters_with_reduction(circuit, &mut rng)`；
4. 该调用返回后立即 `started.elapsed()`；
5. 在计时区间外从返回的 PK 复制 VK，并做 PK/VK 序列化大小统计；
6. 写出 CSV 日志，不在计时区间内进行文件写入、哈希或日志输出。

因此 `setup_ms` 只表示纯 Groth16 参数生成调用耗时，不包含 `serialized_size()`、文件写入、哈希计算或日志输出。VK 复制发生在计时区间外。

## 3. 独立补测设计

- 变体：`old`、`ac1_original`、`o1`、`o2`。
- 每变体 5 次，共 20 行原始测量。
- 每次使用独立 seed，seed 记录在 `setup_benchmark.csv`。
- 同一 worktree、同一 `dev` profile、同一 Cargo.lock 依赖版本；四变体在同一次 `setup_benchmark` 进程中执行，避免混用不同构建模式。
- 不删除异常值；运行期间未记录到构建失败或环境异常。
- 不混入 B 阶段或 B.1 历史 setup 数据。

原始字段：

```text
variant,run_id,seed,setup_ms,pk_bytes,vk_bytes
```

## 4. 原始测量与统计

`setup_benchmark.csv` 的 20 行原始测量保留不变。异常观察：`ac1_original` 第一 run 为 `1638 ms`，其余四 run 为 `2514–2726 ms`；未发现构建或环境异常，因此不剔除，按原始值纳入统计。

统计方法：median、minimum、maximum、range、sample standard deviation（n-1 分母）、Tukey median-of-halves 的 Q1/Q3/IQR。结果见 `setup_stats.csv`。

| 变体 | median ms | min | max | range | sample stddev | IQR |
|---|---:|---:|---:|---:|---:|---:|
| old | 1211 | 1078 | 1302 | 224 | 80.488 | 128.000 |
| ac1_original | 2582 | 1638 | 2726 | 1088 | 438.879 | 584.500 |
| o1 | 2710 | 2697 | 2781 | 84 | 35.232 | 61.500 |
| o2 | 2594 | 2545 | 2635 | 90 | 34.066 | 62.000 |

PK/VK 序列化大小在每次运行中稳定：old `1,167,840 / 632` B；AC-1 original `2,914,464 / 632` B；O1 `2,913,504 / 632` B；O2 `2,819,664 / 632` B。

## 5. 三组 Setup 数据不得混用

| 数据集 | 口径 | 限制 |
|---|---|---|
| B 阶段原始 Setup | 每变体一次 setup call 计时，随后复制成五行 | 不是五次独立测量；不提供离散程度 |
| B.1 Setup | 计时区间包含 Groth16 Setup + PK/VK 序列化大小统计 | 与纯 Setup 口径不一致，不能与 B.1.1 直接比较 |
| B.1.1 Setup | 计时区间只包含 `generate_random_parameters_with_reduction` | 本阶段正式口径；每变体五次独立 seed |

本阶段只报告 B.1.1 内部统计。每组只有 5 次样本，不据此得出普遍性能优势、统计显著性或证明系统优劣结论。

## 6. 自检

- `cargo fmt --check`：0
- 新增 crate 完整测试：1 passed / 0 failed
- 四变体 × 五轮 Setup：20 行原始 CSV，20 个不同 seed
- CSV 与统计一致性：测试从原始 CSV 重算统计并与 `setup_stats.csv` 比对通过
- `git diff --cached --check`：0
- SHA256 清单：按 Git blob 原始字节生成并核验，0 mismatch

复现命令：

```bash
cargo fmt --manifest-path experiments/agent_iam_zkp_ac1_b1_1/Cargo.toml -- --check

B1_1_RESULTS_DIR="<absolute path>/experiments/agent_iam_zkp_ac1_b1_1/results/b1_1" \
cargo run --manifest-path experiments/agent_iam_zkp_ac1_b1_1/Cargo.toml --bin setup_benchmark

B1_1_RESULTS_DIR="<absolute path>/experiments/agent_iam_zkp_ac1_b1_1/results/b1_1" \
cargo run --manifest-path experiments/agent_iam_zkp_ac1_b1_1/Cargo.toml --bin setup_stats

cargo test --manifest-path experiments/agent_iam_zkp_ac1_b1_1/Cargo.toml -- --nocapture
```

## 7. 验收结论

- `SETUP_TIMER_BOUNDARY=PASS`
- `SERIALIZATION_OUTSIDE_TIMER=PASS`
- `FOUR_VARIANTS_FIVE_RUNS=PASS`
- `INDEPENDENT_RNG_SEEDS=PASS`
- `RAW_MEASUREMENTS_PRESERVED=PASS`
- `STATISTICS_REPRODUCIBLE=PASS`
- `B1_BASELINE_UNMODIFIED=PASS`
- `A_B_FROZEN_BOUNDARIES_UNMODIFIED=PASS`

`P2_3_2_2_B1_1_SCOPE=PASS`。

本阶段不声称匿名性、不可关联性、形式化隐私安全、生产部署要求，或某一证明系统具有普遍性能优势。B.1.1 完成后正式冻结 Groth16 优化实验；停止等待独立审查，不自动进入 P2.3.2.3。
