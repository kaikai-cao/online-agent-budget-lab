# P2.4.5-A — 统一 Release 基准测试协议

## 0. 状态与边界

本文件只定义协议，不产生正式性能样本。

```text
PHASE=P2.4.5-A
SCOPE=SOURCE_AUDIT_AND_PROTOCOL_DESIGN_ONLY
FORMAL_BENCHMARK=NOT_RUN
FROZEN_IMPLEMENTATIONS=NOT_MODIFIED
NEXT_PHASE=P2.4.5-B only after independent acceptance of this protocol
```

基线提交：`e7dea9f805cb5e8033eca881f6bb38664529f8a1`。三套实现一律从固定提交的 Git blob 读取，禁止把默认分支当前内容当作源码：

| 系统 | 固定提交 | crate |
|---|---|---|
| Groth16 O2 | `cf4e271534ad334643079fcfaf6983772e87e2ad` | `experiments/agent_iam_zkp_ac1_perf/` |
| PLONK O2 | `69fc1943555264b27e4e36ce04d4e99243cf4893` | `experiments/plonk_o2_relation/` |
| Halo2-derived O2 | `7c3945c9ef1105eb6aa610a4f77701151d7ad371` | `experiments/halo2_o2_relation/` |

Groth16 五次独立纯 Setup 另从固定提交 `66cede059bd0e9569afb6e1133c256afc321a2a8` 的 `experiments/agent_iam_zkp_ac1_b1_1/src/bin/setup_benchmark.rs` 读取。完整哈希见 `SOURCE_PIN_MANIFEST.json`。

## 1. 关系与测试向量门禁

冻结关系：`p2-3-2-2-b-ac1-identity-direct-v1`。5 个 public inputs，23 个 private witness。

源码门禁结论：

- Groth16 `perf_benchmark.rs` 对 O2 直接使用 `agent_iam_zkp_ac1::ac1_witness::valid_witness()`，并通过 `opt_identity_direct::public_inputs_from_witness(&witness)` 派生公开输入。
- PLONK `vector_witness("V0")` 是同一 `valid_witness()` 的无修改包装；`expected_public()` 直接调用同一 `public_inputs_from_witness()`。
- Halo2-derived `vector_witness("V0")` 也是同一 `valid_witness()` 的无修改包装；`expected_public()` 直接调用同一 `public_inputs_from_witness()`；公开输入再按规范字节桥接到 Midnight `Fq`。
- 四个共享源文件在三个固定提交中的 Git blob SHA256 完全相同：`ac1_witness.rs`、`ac1_public_inputs.rs`、`opt_identity_direct.rs`、`agent_iam_zkp/src/relation.rs`。

因此本阶段的 V0 一致性结论是：

```text
VECTOR_CONSISTENCY=BYTE_IDENTICAL_SHARED_SOURCE_FOR_V0
PUBLIC_INPUT_DERIVATION=SAME_O2_HELPER
HALO2_FIELD_BRIDGE=CANONICAL_BYTES_ONLY
FORMAL_RELATION_EQUIVALENCE=NOT_CLAIMED
```

正式 B 阶段仍须在每次运行中记录 relation id、V0 名、public input 数量、witness 数量和公开输入摘要，不能只因 relation id 相同就省略检查。

## 2. 统一编译条件

所有三套系统在正式阶段使用 `--release`。不得修改冻结 `Cargo.toml` 中的 profile；若存在 dev profile override，只记录，不用于统一 Release 测量。

必须记录：

- `rustc --version`、`cargo --version`、`git --version`；
- OS、版本、build、架构、CPU 型号、逻辑处理器数、物理内存；
- `RUSTFLAGS`、`CARGO_BUILD_RUSTFLAGS`、`CARGO_TARGET_DIR`、`RUSTC_BOOTSTRAP`；
- `~/.cargo/config.toml` 的 registry 替换与 `git-fetch-with-cli` 设置；
- 每个 crate 的 `Cargo.toml`、`Cargo.lock` SHA256；
- Git 依赖 URL 与 revision：PLONK `catmcgee/rust-plonk@b4a2199...`，Halo2 `midnightntwrk/midnight-zk@4575056...`（`midnight-curves` 与 `midnight-proofs` 两个包）；
- 实际命令、是否 `--offline`、是否使用 warmup、构建耗时和构建日志路径。

当前 preflight 环境（仅用于协议设计，不替代 B 阶段现场采集）：

```text
rustc 1.98.1 (48a229cea 2026-09-01)
cargo 1.98.1 (797e8a9bc 2026-08-05)
OS Windows 11 家庭版 Insider Preview 10.0.26320 build 26320
CPU Intel(R) Core(TM) i7-14700, 28 logical processors
memory 34031325184 bytes
RUSTFLAGS=None; CARGO_BUILD_RUSTFLAGS=None; CARGO_TARGET_DIR=None
cargo config: crates-io replaced by sparse+https://mirrors.ustc.edu.cn/crates.io-index/; git-fetch-with-cli=true
```

历史差异：Groth16 B 与 B.1.1 都是 `dev` profile；PLONK 与 Halo2-derived 是 `release`。B 阶段必须重新在 Release 下采集三套数据，禁止把历史 dev 数据混入统一排名。

## 3. Setup 模型分层

不同 Setup 模型不得直接排名：

| 系统 | Setup 组成 | 记录方式 |
|---|---|---|
| Groth16 | 电路专用 Setup，生成 PK/VK | 纯 Setup 单独计时；B.1.1 提供五次独立样本的正确口径 |
| PLONK | 本地 KZG SRS + 电路特定 preprocess | `srs_setup_ms` 与 `preprocess_ms` 分开；VK 时间记入 preprocess |
| Halo2-derived | 本地 KZG `unsafe_setup` + circuit-specific VK/PK generation | `srs_setup_ms`、`vk_generation_*`、`pk_generation_*` 分开记录 |

本地 `unsafe_setup` 与本地随机 SRS 都不是生产可信仪式。报告中必须保留研究测试属性。

## 4. 计时边界原则

逐项边界见 `TIMING_BOUNDARIES.csv`。核心不可混淆项：

1. **Groth16 prove 重新执行约束综合。** Arkworks 0.5 `Groth16::prove` 在内部创建新的 `ConstraintSystem` 并调用 `circuit.generate_constraints(cs)`；因此 `prove_api` 包含 synthesis、constraint inlining、QAP/MSM/FFT，不包含 proof 序列化。
2. **PLONK prove 使用已构造 circuit。** `prove_api` 不包含 `circuit_build`，也不包含 SRS/preprocess/proof 序列化。
3. **Halo2 `prove_total` 包含 create_proof 内部的 circuit synthesis。** 另外保留 `prove_excluding_synthesis` 作为派生字段；transcript finalization 与 proof 字节长度统计在计时区间外。
4. 不得把三套系统的 `prove_ms` 合并为同一字段后排序。统一输出必须保留 `prove_api`、`prove_total`、`prove_excluding_synthesis` 等来源字段原名的派生列，并在分类表中写明 `NOT_DIRECTLY_COMPARABLE` 或 `COMPARABLE_WITH_CAVEAT`。
5. proof、VK、PK、SRS 序列化只记录字节数，不把大小统计时间伪装成 API 时间。
6. Groth16 冻结 driver 的 `circuit_build` 只真实计时一次，并把同一值复制到五行 `benchmark.csv`。B 阶段若需要五项独立结构准备样本，只能在新增目录中实现 `circuit_build_probe`：五次独立进程级运行，每次重新创建 `ConstraintSystem` 并执行同逻辑边界的 witnessless synthesis；报告必须使用 `circuit_build_probe` 名称，不得覆盖或冒充原 `circuit_build`。本 A.1 阶段仅设计该指标，不实现、不测量。

## 5. 预热、独立样本与执行顺序

现有 driver 均没有显式 warmup 机制：

- Groth16 `perf_benchmark.rs`：`REPEATS=5`；setup 一次后复制五行；prove/verify 五次。
- Groth16 B.1.1 `setup_benchmark.rs`：`RUNS=5`；五个独立 seed；无 warmup。
- PLONK `plonk_o2_measure.rs`：固定 `iterations=5`；无 warmup 参数。
- Halo2 `halo2_o2_measure.rs`：固定 `0..5`；无 warmup 参数。

正式阶段只能在新增实验目录中建立 wrapper，不得修改旧 driver。唯一采样模型如下：

1. 每个系统先执行一次完整 untimed warmup，输出写到单独的 `warmup/` 目录并排除统计。
2. warmup 后，每个系统**只执行一次**正式 proof/verify driver 调用；五个有效样本来自该次 driver 调用内部的五次迭代。正式 proof/verify driver 调用总数为 3（Groth16、PLONK、Halo2-derived 各一次），不是 15 次，也不是五轮轮换。
3. Groth16 Setup 是独立的 Setup 层：使用 B.1.1 型纯 Setup driver 的五个独立 seed；不得使用 B `benchmark.csv` 中复制五次的一次 setup 值。该 Setup driver 调用单独记录，不计入上述 3 次 proof/verify driver 调用。
4. 预注册的跨系统进程级顺序固定为：Groth16 → PLONK → Halo2-derived。每个系统内部按“untimed warmup → 正式 proof/verify driver 调用”执行；Groth16 的 Setup driver 在其 proof/verify 调用之前执行。该顺序只约束进程/驱动调用，不代表逐样本交错。
5. 每次进程调用之间采用固定且预注册的冷却间隔（建议 10 秒），记录实际时间戳。进程串行执行，禁止并行跑三套系统。
6. 现有 driver 不支持逐样本种子覆盖。wrapper 只固定进程级顺序，不得声称已做到逐样本交错；若独立审查要求逐样本交错，必须在 B 阶段另行设计并重新审查 wrapper /library 调用路径，不能悄悄改写计时边界。
7. 所有样本必须 proof verify 成功；失败样本不得静默删除，必须记录失败原因并判定该次正式调用无效。
8. Groth16 `circuit_build_probe` 是结构准备层的独立指标，见 `TIMING_BOUNDARIES.csv`；它不增加 proof/verify driver 调用次数，也不得在报告中冒充原 `benchmark.csv` 中五行复用的 `circuit_build` 值。

## 6. 统计与输出

统一统计口径：

- 每项指标至少 5 次有效样本；
- median、min、max、range、sample stddev（分母 `n-1`）；
- Q1/Q3/IQR 使用 P2.4.1.1 冻结的 Tukey median-of-halves；
- 奇数样本剔除总体中位数后分上下半区，偶数样本等分；
- 不删除异常值；不把 5 样本解释为统计显著性或普遍性能优势。

正式 B 阶段建议产物（本阶段不生成）：

```text
experiments/unified_release_benchmark_p2_4_5/results/
├── environment.json
├── run_log.txt
├── groth16/raw.json
├── plonk/raw.json
├── halo2/raw.json
├── summary_by_metric.json
├── comparability_matrix.csv
├── BENCHMARK_REPORT.md
└── SHA256SUMS.txt
```

每条原始记录必须带：system、commit、crate、driver、relation_id、vector、seed 或 seed source、timestamp、order position、sample id、metric name、unit、timer boundary key、raw value、verify_ok。

禁止输出 `performance_winner`、`fastest_system`、`best_system` 或等价排名字段。跨系统只能在分类表中给出：

```text
RAW_OBSERVATION
COMPARABLE_WITH_CAVEAT
NOT_DIRECTLY_COMPARABLE
NOT_MEASURED
```

## 7. B 阶段进入条件

只有以下条件全部满足，才允许进入 P2.4.5-B：

1. 本阶段协议通过独立审查；
2. 三套源码与依赖仍与 `SOURCE_PIN_MANIFEST.json` 一致；
3. wrapper 在新增目录内实现，且不修改任何冻结 crate；
4. 现场环境、Release 编译命令、seed、顺序和预热输出全部可审计；
5. Setup 模型与计时边界按 `TIMING_BOUNDARIES.csv` 分层；
6. 统计口径保持 Tukey median-of-halves 与样本标准差 `n-1`；
7. 输出报告不把不可比指标汇总成性能排名。

本阶段结论不声称形式化 soundness、zero-knowledge、匿名性、生产安全性或任何跨系统普遍性能优势。
