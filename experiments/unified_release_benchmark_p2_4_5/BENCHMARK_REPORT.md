# P2.4.5-B — 三套证明系统统一 Release 性能测量

## 0. 状态与边界

```text
PHASE=P2.4.5-B
FORMAL_BENCHMARK=RUN
FROZEN_IMPLEMENTATIONS=NOT_MODIFIED
A_AND_A1_DELIVERABLES=NOT_MODIFIED
P2_4_5_B_EXECUTION=PASS
NEXT_PHASE=STOP_FOR_INDEPENDENT_REVIEW
```

本阶段补齐固定硬件、统一 Release/Offline 条件下的原始性能证据。目标是补齐可复核证据，不是选出性能冠军。Groth16 主线决策不因单次基准结果改变。

## 1. 隔离与固定源码

- 仓库：`D:\Research\online-agent-budget-lab-p2-4-5-b-unified-release-benchmark`
- 父提交：`e270f449299e3e1b16b5d759acd3e5695ec6d742`
- 新分支：`p2-4-5-b-unified-release-benchmark`
- B worktree：`D:\Research\online-agent-budget-lab-p2-4-5-b-unified-release-benchmark`

| 组件 | 固定提交 | 实测 HEAD |
|---|---|---|
| groth16 | `cf4e271534ad334643079fcfaf6983772e87e2ad` | `cf4e271534ad334643079fcfaf6983772e87e2ad` |
| plonk | `69fc1943555264b27e4e36ce04d4e99243cf4893` | `69fc1943555264b27e4e36ce04d4e99243cf4893` |
| halo2 | `7c3945c9ef1105eb6aa610a4f77701151d7ad371` | `7c3945c9ef1105eb6aa610a4f77701151d7ad371` |
| groth16_setup | `66cede059bd0e9569afb6e1133c256afc321a2a8` | `66cede059bd0e9569afb6e1133c256afc321a2a8` |

四个源码 worktree 均为 detached，所有 `Cargo.toml`/`Cargo.lock`/旧 driver 均未修改。`SOURCE_PIN_MANIFEST.json` 与 A.1 冻结提交一致，未发现真实 pin 错误。

## 2. 现场环境

| 项 | 值 |
|---|---|
| rustc | rustc 1.98.1 (48a229cea 2026-09-01) |
| cargo | cargo 1.98.1 (797e8a9bc 2026-08-05) |
| git | git version 2.55.0.windows.3 |
| OS | Windows 11 10.0.26320 |
| CPU | Intel64 Family 6 Model 183 Stepping 1, GenuineIntel |
| 逻辑处理器 | 28 |
| 物理内存 | 34031325184 bytes |
| RUSTFLAGS | None |
| CARGO_BUILD_RUSTFLAGS | None |
| RUSTC_BOOTSTRAP | None |

Cargo 配置全文见 `results/environment.json`；三套系统及 Build Probe 的实际构建命令、构建日志和耗时见 `results/run_log.txt` 与 `results/logs/`。所有构建均为 `cargo build --release --offline`。

## 3. 执行顺序与采样模型

- 正式 proof/verify driver 调用总数：3
- 正式顺序：`Groth16 O2 → PLONK O2 → Halo2-derived O2`
- 进程间冷却：10 秒（实际时间戳见 `results/run_manifest.json`）
- 每系统：一次 untimed warmup，随后一次正式 driver 调用，五个有效样本来自 driver 内部迭代。
- 该顺序仅约束进程/驱动调用，不声称逐样本随机交错。
- Groth16 Setup driver 与 Build Probe 属于独立层，单独记录。

| process_order | event_id | phase | system | invocation | started_at | exit_code |
|---:|---|---|---|---|---|---:|
| 1 | `build_groth16` | build | groth16 | release_offline_build | 2026-12-01T07:58:37.194Z | 0 |
| 2 | `build_plonk` | build | plonk | release_offline_build | 2026-12-01T07:58:37.932Z | 0 |
| 3 | `build_halo2` | build | halo2 | release_offline_build | 2026-12-01T07:58:38.629Z | 0 |
| 4 | `build_groth16_setup` | build | groth16_setup | release_offline_build | 2026-12-01T07:58:39.444Z | 0 |
| 5 | `build_build_probe` | build | build_probe | release_offline_build | 2026-12-01T07:58:39.929Z | 0 |
| 6 | `groth16_warmup` | warmup | Groth16 O2 | warmup | 2026-12-01T07:58:40.439Z | 0 |
| 7 | `groth16_formal` | formal | Groth16 O2 | formal_driver_invocation | 2026-12-01T07:58:56.067Z | 0 |
| 8 | `plonk_warmup` | warmup | PLONK O2 | warmup | 2026-12-01T07:59:11.796Z | 0 |
| 9 | `plonk_formal` | formal | PLONK O2 | formal_driver_invocation | 2026-12-01T08:00:04.653Z | 0 |
| 10 | `halo2_warmup` | warmup | Halo2-derived O2 | warmup | 2026-12-01T08:00:57.773Z | 0 |
| 11 | `halo2_formal` | formal | Halo2-derived O2 | formal_driver_invocation | 2026-12-01T08:01:12.379Z | 0 |
| 12 | `groth16_setup` | setup | Groth16 O2 | independent_setup_driver_invocation | 2026-12-01T08:01:26.944Z | 0 |
| 13 | `groth16_build_probe_warmup` | build_probe_warmup | Groth16 O2 | warmup | 2026-12-01T08:01:40.661Z | 0 |
| 14 | `groth16_build_probe_s1` | build_probe_formal | Groth16 O2 | s1 | 2026-12-01T08:01:50.817Z | 0 |
| 15 | `groth16_build_probe_s2` | build_probe_formal | Groth16 O2 | s2 | 2026-12-01T08:02:00.889Z | 0 |
| 16 | `groth16_build_probe_s3` | build_probe_formal | Groth16 O2 | s3 | 2026-12-01T08:02:10.963Z | 0 |
| 17 | `groth16_build_probe_s4` | build_probe_formal | Groth16 O2 | s4 | 2026-12-01T08:02:21.034Z | 0 |
| 18 | `groth16_build_probe_s5` | build_probe_formal | Groth16 O2 | s5 | 2026-12-01T08:02:31.109Z | 0 |

## 4. Setup 分层证据

Setup 时间只作为各自模型内的原始观测，不做跨系统排名。

### 4.1 Groth16

- Driver 提交：`66cede059bd0e9569afb6e1133c256afc321a2a8`
- 四变体执行顺序：`old → ac1_original → o1 → o2`
- O2 为第 4 个变体，全局 run index：[16, 17, 18, 19, 20]
- O2 seeds：`[2981179392, 2981179393, 2981179394, 2981179395, 2981179396]`
- 旧 `benchmark.csv` 中复制到五行的单一 setup 值未用作独立样本。

### 4.2 PLONK

- 五次独立 SRS Setup 与 preprocess 来自同一正式 driver 的五个内部迭代；seed 见 `results/plonk/setup_raw.csv`。
- 样本数：5；局部 KZG SRS，不是可信仪式。

### 4.3 Halo2-derived

- 五次独立 `unsafe_setup`、VK/PK generation 来自同一正式 driver；seed 见 `results/halo2/setup_raw.csv`。
- 样本数：5；K=14，domain=16384；`unsafe_setup` 仅研究测试。

## 5. Groth16 circuit_build_probe

- 新增独立指标 `circuit_build_probe`，五次独立进程级正式样本；另有一次 untimed warmup。
- 计时边界：从 `ConstraintSystem::new_ref()` 前开始，到 `IdentityDirectCircuit::setup_shape(...).generate_constraints(cs)` 返回后停止。
- 原始 `circuit_build` 仅一次真实计时、复制到五行的事实未被覆盖或重命名。
- 原始 JSON 见 `results/build_probe/s1.json`–`s5.json`；汇总见 `results/build_probe/raw.json`。
- A.1 冻结的 `TIMING_BOUNDARIES.csv` 中该行仍标为 `NOT_MEASURED`，因为当时只是计划；B 阶段已在汇总与比较矩阵中将其覆盖为 `RAW_OBSERVATION`，未修改冻结 CSV。
- B.1 已把同一覆盖同步到 `results/build_probe/raw.json` 五条原始记录，并把 driver 修正为真实的 `build_probe/src/main.rs`；源码提交与 SHA256 独立记录，不混淆 Groth16 O2 关系实现来源。

## 6. 统计结果

统一统计：median、min、max、range、sample stddev（分母 `n-1`）、Tukey median-of-halves 的 Q1/Q3/IQR。单位均为 ms。

### Groth16 O2

| metric | n | median | min | max | range | stddev | Q1 | Q3 | IQR | class |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| circuit_build_probe | 5 | 11.124 | 11.005 | 11.899 | 0.893 | 0.370 | 11.021 | 11.533 | 0.512 | RAW_OBSERVATION |
| independent_setup | 5 | 181.000 | 176.000 | 185.000 | 9.000 | 3.391 | 178.000 | 184.000 | 6.000 | COMPARABLE_WITH_CAVEAT |
| prove_api | 5 | 257.000 | 253.000 | 260.000 | 7.000 | 2.739 | 254.500 | 259.500 | 5.000 | NOT_DIRECTLY_COMPARABLE |
| verify_api | 5 | 3.000 | 2.000 | 3.000 | 1.000 | 0.548 | 2.000 | 3.000 | 1.000 | RAW_OBSERVATION |

### Halo2-derived O2

| metric | n | median | min | max | range | stddev | Q1 | Q3 | IQR | class |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| pk_generation_total | 5 | 181.195 | 176.019 | 184.330 | 8.311 | 3.542 | 176.748 | 183.627 | 6.879 | COMPARABLE_WITH_CAVEAT |
| prove_excluding_synthesis | 5 | 239.120 | 237.385 | 246.811 | 9.427 | 4.564 | 238.142 | 246.709 | 8.567 | COMPARABLE_WITH_CAVEAT |
| prove_total | 5 | 242.384 | 240.889 | 250.846 | 9.958 | 4.809 | 241.475 | 250.486 | 9.011 | NOT_DIRECTLY_COMPARABLE |
| srs_setup | 5 | 221.757 | 219.126 | 227.698 | 8.571 | 3.262 | 220.224 | 225.924 | 5.700 | RAW_OBSERVATION |
| verify_api | 5 | 2.151 | 2.079 | 2.553 | 0.474 | 0.191 | 2.109 | 2.426 | 0.318 | RAW_OBSERVATION |
| vk_generation_total | 5 | 193.061 | 186.746 | 194.947 | 8.201 | 3.667 | 187.435 | 194.405 | 6.970 | COMPARABLE_WITH_CAVEAT |

### PLONK O2

| metric | n | median | min | max | range | stddev | Q1 | Q3 | IQR | class |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| circuit_build | 5 | 5.690 | 4.961 | 6.695 | 1.734 | 0.621 | 5.276 | 6.241 | 0.965 | RAW_OBSERVATION |
| circuit_specific_preprocess | 5 | 1368.375 | 1350.691 | 1373.331 | 22.639 | 8.789 | 1356.351 | 1371.107 | 14.755 | RAW_OBSERVATION |
| prove_api | 5 | 1291.597 | 1261.585 | 1306.057 | 44.472 | 19.172 | 1265.751 | 1302.778 | 37.027 | RAW_OBSERVATION |
| srs_setup | 5 | 5719.788 | 5658.859 | 5927.026 | 268.168 | 103.935 | 5679.257 | 5832.938 | 153.681 | RAW_OBSERVATION |
| verify_api | 5 | 4.761 | 4.614 | 5.222 | 0.608 | 0.241 | 4.641 | 4.998 | 0.357 | RAW_OBSERVATION |

## 7. 可比性边界

- Groth16 `prove_api` 包含 Arkworks 内部 circuit synthesis。
- PLONK `prove_api` 使用已构造 circuit，不包含 `circuit_build`。
- Halo2 `prove_total` 包含 `create_proof` 内部 synthesis；`prove_excluding_synthesis` 是派生字段。
- 三者未合并为同义 `prove_ms`，未生成性能冠军、普遍性能优势或统计显著性结论。
- 完整分类见 `comparability_matrix.csv` 与 `summary_by_metric.json`。

## 8. 产物大小

| system | field | median bytes | class |
|---|---|---:|---|
| Groth16 O2 | proof_bytes | 192.0 | COMPARABLE_WITH_CAVEAT |
| Groth16 O2 | pk_bytes | 2819664 | COMPARABLE_WITH_CAVEAT |
| Groth16 O2 | vk_bytes | 632 | COMPARABLE_WITH_CAVEAT |
| PLONK O2 | proof_bytes | 624 | COMPARABLE_WITH_CAVEAT |
| PLONK O2 | vk_compressed_bytes | 704 | COMPARABLE_WITH_CAVEAT |
| PLONK O2 | srs_ceremony_text_bytes | 6357968 | COMPARABLE_WITH_CAVEAT |
| Halo2-derived O2 | proof_bytes | 2580.0 | COMPARABLE_WITH_CAVEAT |
| Halo2-derived O2 | pk_bytes | 17304814.0 | COMPARABLE_WITH_CAVEAT |
| Halo2-derived O2 | vk_bytes | 3170.0 | COMPARABLE_WITH_CAVEAT |
| Halo2-derived O2 | srs_bytes | 3146116.0 | COMPARABLE_WITH_CAVEAT |

## 9. 验收结论

```text
FORMAL_DRIVER_INVOCATIONS=3
WARMUP_EXCLUDED=PASS
VERIFY_ALL_PASS=PASS
SETUP_INDEPENDENT_SAMPLES=PASS
BUILD_PROBE_SAMPLES=5
STATISTICS_TUKEY_N_MINUS_1=PASS
SOURCE_PIN_UNCHANGED=PASS
SHA256SUMS_B=PASS
FROZEN_BOUNDARIES=PASS
```

`P2_4_5_B_EXECUTION=PASS` 只表示本阶段工程执行与证据链闭合；不表示任何系统获得性能冠军，不声称统计显著性、形式化 soundness、zero-knowledge、匿名性或生产安全性。完成后停止，等待独立审查，不进入 P2.5。
