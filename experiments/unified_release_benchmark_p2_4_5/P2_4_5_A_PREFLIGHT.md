# P2.4.5-A — 统一 Release 基准测试源码门禁与预检报告

## 1. 阶段结论

```text
PHASE=P2.4.5-A
GIT_GATE=PASS
SOURCE_PIN_GATE=PASS
VECTOR_CONSISTENCY_GATE=PASS_FOR_V0_SOURCE
TIMING_BOUNDARY_GATE=PASS
PROTOCOL_GATE=PASS
FORMAL_BENCHMARK=NOT_RUN
FROZEN_IMPLEMENTATIONS=NOT_MODIFIED
P2_4_5_B_READINESS=CONDITIONAL_GO
```

本阶段只完成源码核验、计时边界审计和协议设计。没有运行正式 benchmark，没有生成性能样本，没有修改三套冻结实现、旧 benchmark driver、P2.4.4/P2.4.4.1 文件或任何冻结规范。

## 2. Git 门禁与隔离

- 仓库：`D:\Research\online-agent-budget-lab`
- 基线：`e7dea9f805cb5e8033eca881f6bb38664529f8a1`
- 本地基线对象存在；远端 `refs/heads/p2-4-4-closure-fix` 的 SHA 与基线一致。
- 创建前：本地分支 `p2-4-5-a-benchmark-protocol` 不存在，远端同名分支不存在，目标 worktree 路径不存在。
- 创建前检查 30 个 worktree：除主/R2.4 worktree 的三个已知未跟踪目录外，全部 clean 且 HEAD 未变。
- 主/R2.4 worktree `30f7a338a95b3ff54d945ab199be3ffad7572b14`：tracked diff 为空；三个历史未跟踪目录共 343 个文件未触碰。
- 新 worktree：`D:\Research\online-agent-budget-lab-p2-4-5-a-benchmark-protocol`，HEAD 为基线，分支 `p2-4-5-a-benchmark-protocol`。
- A.1 父提交：`bc672b795064856426083e0dbf64ad994db8bbc9`；本地与远端 `refs/heads/p2-4-5-a-benchmark-protocol` 一致。
- A.1 创建前：本地/远端目标分支 `p2-4-5-a-closure-fix` 与目标 worktree 路径均不存在；所有现有 worktree 的 tracked 状态 clean；A 阶段 worktree HEAD 为父提交。
- A.1 新 worktree：`D:\Research\online-agent-budget-lab-p2-4-5-a-closure-fix`，HEAD 为父提交，分支 `p2-4-5-a-closure-fix`。

门禁结论：满足隔离要求，未自动清理任何异常目录。

## 3. 固定源码与依赖

完整 blob SHA256、字节数和角色见 `SOURCE_PIN_MANIFEST.json`。核心结果：

| 系统 | 提交 | crate 文件数 | Cargo.toml | Cargo.lock | Git 依赖 |
|---|---|---:|---|---|---|
| Groth16 | `cf4e271534ad334643079fcfaf6983772e87e2ad` | 26 | 存在 | 存在 | 无 Git 依赖 |
| PLONK | `69fc1943555264b27e4e36ce04d4e99243cf4893` | 16 | 存在 | 存在 | `plonk @ catmcgee/rust-plonk b4a219942e904b56d617b42720f19a3adf48f943` |
| Halo2-derived | `7c3945c9ef1105eb6aa610a4f77701151d7ad371` | 17 | 存在 | 存在 | `midnight-curves` 与 `midnight-proofs @ midnightntwrk/midnight-zk 4575056ad96a2e70321f0bd8577dea2cd8d8b2e3` |

Groth16 的 ark-groth16 是 crates.io 依赖 0.5.0，`Cargo.lock` checksum `88f1d0f3a534bb54188b8dcc104307db6c56cdae574ddc3212aec0625740fc7e`。

driver 与入口：

- Groth16：`experiments/agent_iam_zkp_ac1_perf/src/bin/perf_benchmark.rs`
- Groth16 独立 Setup：`66cede059bd0e9569afb6e1133c256afc321a2a8` 的 `experiments/agent_iam_zkp_ac1_b1_1/src/bin/setup_benchmark.rs`
- PLONK：`experiments/plonk_o2_relation/src/bin/plonk_o2_measure.rs`
- Halo2-derived：`experiments/halo2_o2_relation/src/bin/halo2_o2_measure.rs`

所有读取均按 `git show <commit>:<path>` 口径固定，未使用默认分支当前目录内容。

## 4. 测试向量一致性

四个共享源文件的 Git blob SHA256 在三个固定提交中完全相同：

| 文件 | 三提交一致 |
|---|---|
| `experiments/agent_iam_zkp_ac1/src/ac1_witness.rs` | 是 |
| `experiments/agent_iam_zkp_ac1/src/ac1_public_inputs.rs` | 是 |
| `experiments/agent_iam_zkp_ac1_perf/src/opt_identity_direct.rs` | 是 |
| `experiments/agent_iam_zkp/src/relation.rs` | 是 |

结论：

- Groth16 O2 使用 `valid_witness()`；
- PLONK `vector_witness("V0")` 无修改包装同一 `valid_witness()`；
- Halo2-derived `vector_witness("V0")` 无修改包装同一 `valid_witness()`；
- 三者的公开输入派生都调用同一 `opt_identity_direct::public_inputs_from_witness()`；
- Halo2 只是在公开输入进入电路前按规范字节桥接到 Midnight `Fq`。

本结论是 `BYTE_IDENTICAL_SHARED_SOURCE_FOR_V0`，不是形式化关系等价证明。正式 B 阶段仍需记录每个样本的关系 id、V0 和公开输入摘要。

## 5. 编译条件与历史差异

当前 preflight 环境：

```text
rustc 1.98.1 (48a229cea 2026-09-01)
cargo 1.98.1 (797e8a9bc 2026-08-05)
Windows 11 家庭版 Insider Preview 10.0.26320 build 26320
Intel(R) Core(TM) i7-14700, 28 logical processors
34031325184 bytes RAM
RUSTFLAGS / CARGO_BUILD_RUSTFLAGS / CARGO_TARGET_DIR = unset
~/.cargo/config.toml: crates-io replaced by USTC sparse registry; git-fetch-with-cli=true
```

历史差异：

- Groth16 B 与 B.1.1：dev profile、unoptimized + debuginfo，命令未带 `--release`。
- PLONK：release、`--offline`；crate 只有 `[profile.dev.package."*"] opt-level=3`，无 `[profile.release]` override。
- Halo2-derived：release、`--offline`、`cargo build --release --bin halo2_o2_measure`；同样只有 dev dependency override。
- 因此历史 Groth16 数据不能与 PLONK/Halo2 release 数据组成统一排名。

B 阶段必须在现场重新采集 rustc/cargo/OS/CPU/内存/RUSTFLAGS/命令/构建日志，并把这些字段写入 `environment.json`。

## 6. 计时边界关键发现

完整逐项边界见 `TIMING_BOUNDARIES.csv`。最关键的审计结果：

1. **Groth16 `prove_api` 包含 circuit synthesis。** `perf_benchmark.rs` 的计时包裹 `opt_identity_direct::prove()`，该函数调用 Arkworks 0.5 `Groth16::prove()`；其源码在 `ark-groth16-0.5.0/src/prover.rs` 185–192 行创建新的 `ConstraintSystem` 并执行 `circuit.generate_constraints(cs)`。因此不能把它描述成“对已构造 witness 的纯证明调用”。
2. Groth16 B 的 setup 只测一次并复制到五行；独立 Setup 必须使用 B.1.1 的五次独立 seed。
3. Groth16 B 的 `circuit_build` 同样只有一次真实计时，`o2_build_ms` 被复制到五行 `benchmark.csv`。A.1 只设计新增目录内的 `circuit_build_probe`：五次独立进程级运行、每次重新创建 `ConstraintSystem` 并复用同一逻辑计时边界；本阶段不实现、不测量，也不把它冒充原 `circuit_build`。
4. PLONK `prove_api` 使用已构造 `circuit`，不包含 `circuit_build`；VK 生成包含在 `preprocess`，无法独立计时。
5. Halo2 `prove_total` 包含 `create_proof` 内部 synthesis；另有派生的 `prove_excluding_synthesis`，但两者都不是 PLONK `prove_api` 的同义字段。
6. 三套系统的序列化只记录字节数，未计时；PK/SRS 产物含义不同。

分类结论：除 relation、artifact byte size（带 caveat）等有限项外，prove/verify/setup/preprocess/keygen 时间均不得形成跨系统排名。

## 7. 预热与采样风险

- 三个旧 driver 都没有 warmup 机制。
- PLONK/Halo2 driver 的迭代次数固定为 5；Groth16 B 为 5 次 prove/verify，B.1.1 Setup 为 5 次独立 seed。
- 旧 driver 不暴露逐样本种子覆盖参数；正式阶段 wrapper 只能做进程级 warmup 和固定顺序调用，不能声称已实现逐样本交错。
- 若独立审查要求更强的逐样本交错，必须在 B 阶段另行设计并审查新的 library 调用 wrapper，不能修改冻结 driver 或重写计时边界。

A.1 闭合后的唯一采样模型：每个系统一次 untimed warmup、随后一次正式 proof/verify driver 调用；五个有效样本全部来自该次 driver 调用内部迭代。正式 proof/verify driver 调用总数为 3，跨系统进程级顺序预注册为 Groth16 → PLONK → Halo2-derived。该顺序不等于逐样本交错；Groth16 Setup driver 和 Groth16 Build Probe 属于独立层，单独记录。

协议已给出：一次 untimed warmup、五个正式样本、固定进程级顺序、串行执行、固定冷却间隔、失败样本不删除、Tukey median-of-halves 与 `n-1` 标准差。

## 8. 未解决问题与条件

以下问题不构成 A 阶段阻塞，但必须在 B 阶段执行前落实：

1. `CONDITIONAL_GO-1`：wrapper 必须仅位于新增实验目录，且不得修改冻结 crate、Cargo.toml、Cargo.lock 或旧 driver。
2. `CONDITIONAL_GO-2`：现场环境必须重新记录；不得引用本 preflight 环境冒充 B 阶段现场数据。
3. `CONDITIONAL_GO-3`：Groth16 prove 与 Halo2 prove_total 含 synthesis，PLONK prove 不含 circuit build；报告必须保留不同字段名和可比性分类。
4. `CONDITIONAL_GO-4`：Groth16 Setup 必须使用五次独立纯 Setup；历史 B `benchmark.csv` 的重复 setup 值不得使用。
5. `CONDITIONAL_GO-5`：本地 SRS/unsafe_setup 只能写为研究测试参数，不得描述为生产可信仪式。
6. `CONDITIONAL_GO-6`：不得输出性能冠军或跨系统排名；不能把 5 样本外推为普遍性能优势。
7. `CONDITIONAL_GO-7`：若 B 阶段报告 Groth16 结构准备时间，必须新增 `circuit_build_probe` 五次独立进程级样本；原 `benchmark.csv` 中五行复用的单一 `circuit_build` 值只能作为历史事实说明，不得改写为五个独立样本。

## 9. 最终决策

本阶段通过源码门禁与协议设计验收：

```text
P2_4_5_A_PREFLIGHT=PASS
P2_4_5_B_READINESS=CONDITIONAL_GO
```

`CONDITIONAL_GO` 仅表示协议可执行且源码已固定，不表示 B 阶段已经运行，也不表示任何性能结论已经成立。完成后停止，等待独立审查；不进入 P2.4.5-B。
