# P6-E-0 — Halo2 Comparison Scope and Evidence Inventory

Stage: **P6-E-0**
Status: **READY_FOR_INDEPENDENT_REVIEW**
Parent: `731a05b0aa9819ab145aff87df278fafc63faaf6` (P6-F-1-R2)
Branch: `research/p6-e-0-halo2-comparison-scope`
Scope: evidence inventory and scope freeze only. One new document. No circuit, benchmark,
protocol, report or historical experiment was modified.

本阶段不产生任何新测量。文中所有数值均标注来源阶段与观测日期，属于历史观测；
不得在论文中表述为 P6-E 的新结果。

---

## 1. 任务与固定原则

```text
GROTH16 = MAIN LINE
HALO2   = CONTROL GROUP
P6_E_GOAL = supplementary comparison evidence, not a rewrite
```

三条硬约束：

1. 不把 Halo2-derived 写成未经限定的 upstream Halo2。
2. 不把旧 P2.4.3 / P2.4.5-B 的观测当成本阶段新测。
3. 不默认把比较扩展到 R_auth 与 B318；是否扩展必须给出成本与收益（§6）。

---

## 2. Phase 0 门禁结果

| 检查项 | 结果 | 证据 |
| --- | --- | --- |
| Parent SHA 精确匹配 | 通过 | `git rev-parse HEAD` = `731a05b0…` |
| 远端分支 `research/p6-e-0-halo2-comparison-scope` 不存在 | 通过 | `git ls-remote --heads` 空 |
| worktree 路径不存在 | 通过 | `Test-Path` = False，创建后 HEAD = Parent |
| 未修改 `main` | 通过 | 只在独立分支提交 |
| 未触碰历史 worktree | 通过 | 只读 `experiments/` |
| 未执行破坏性 git 命令 | 通过 | 仅 `worktree add`、`rev-parse`、`status`、`log` |
| 旧实验目录只读 | 通过 | 本轮仅读取 |

---

## 3. 证据盘点

### 3.1 已有代码实现

| 资产 | 路径 | 状态 |
| --- | --- | --- |
| Halo2-derived O2 电路 | `experiments/halo2_o2_relation/src/lib.rs:29`（`HALO2_O2_RELATION_ID = "p2-3-2-2-b-ac1-identity-direct-v1"`） | 实现存在，可直接读 |
| Halo2 测量 driver | `experiments/halo2_o2_relation/src/bin/halo2_o2_measure.rs` | 实现存在，ns 计时 |
| Halo2 后端测试 | `experiments/halo2_o2_relation/tests/{backend_feasibility,o2_equivalence}.rs` | 12 项测试 |
| Groth16 O2 关系实现 | `experiments/agent_iam_zkp_ac1`（电路）、`experiments/agent_iam_zkp_ac1_perf`（性能 driver） | 实现存在，ms 计时 |
| 统一基准协议 | `experiments/unified_release_benchmark_p2_4_5/BENCHMARK_PROTOCOL.md` | 已批准 |
| 计时边界表 | `experiments/unified_release_benchmark_p2_4_5/TIMING_BOUNDARIES.csv`（26 行） | 逐指标给出 driver 路径与行号 |
| 可比性矩阵 | `experiments/unified_release_benchmark_p2_4_5/comparability_matrix.csv` | 逐指标分级 |
| 源码 pin | `SOURCE_PIN_MANIFEST.json`（39 438 B） | 四个组件 commit |
| 另一套 Halo2 实验 | `experiments/d11_2_halo2_quota` | 存在，但关系不同（整数预算），**不可用于 O2 对照** |

当前 worktree 内两个目录的最近提交：`7c3945c`（P2.4.3 Halo2 O2）、`e38f037`（P2.4.5-B.1.1 元数据清理）。

### 3.2 已有真实测试（可复核，不需重跑即可引用）

| 测试 | 覆盖 | 证据 |
| --- | --- | --- |
| `backend_feasibility` 5 项 | 字段桥接双向、域常量、Poseidon 转换 | `results/halo2/test_output.txt` |
| `o2_equivalence` 7 项 | V0–V7 真实 proof/verify、13 组负例、5 个公开输入篡改、wrong VK、随机化 | 同上 |
| Groth16 cross-key | 三个 O2 变体的 VK 互拒对方 proof | `results/groth16/cross_key.csv`（3 行全 true） |

Halo2 侧结论口径（P2.4.3 §1）：`relation_equivalence_status=RELATION_EQUIVALENT`、
`scope=TESTED_CORPUS_ONLY`、`formal_soundness_claim=NOT_MADE`、
`zero_knowledge_claim=NOT_MADE`、`cross_system_performance_conclusion=NOT_MADE`。

### 3.3 已有正式实验数据（历史观测，非本阶段测量）

**A. P2.4.3（Halo2 单系统，5 个样本，2026-12-01 前后）**

| 指标 | median |
| --- | ---: |
| SRS `unsafe_setup` | 228.4235 ms |
| VK generation total | 197.0501 ms |
| PK generation total | 183.1681 ms |
| Prove total | 248.0719 ms |
| Prove excluding synthesis | 244.7090 ms |
| Verify | 2.3726 ms |
| proof / VK / PK / SRS | 2 580 B / 3 170 B / 17 304 814 B / 3 146 116 B |

结构：`HALO2_V0_ROWS=4545`、advice 6、fixed 18、selectors 6、`K=14`、domain 16 384。

**B. P2.4.5-B（三系统统一 Release，2026-12-01T07:58–08:02Z，每系统 5 个正式样本）**

| 指标（median） | Groth16 O2 | Halo2-derived O2 | 分级 |
| --- | ---: | ---: | --- |
| verify_api | 3.000 ms | 2.151 ms | 各自 RAW_OBSERVATION |
| prove（含 synthesis） | 257.000 ms | 242.384 ms | NOT_DIRECTLY_COMPARABLE |
| prove（Halo2 扣除 synthesis） | — | 239.120 ms | COMPARABLE_WITH_CAVEAT |
| setup / SRS | 181.000 ms | 221.757 ms | 模型不同，不可排名 |
| VK / PK generation | — | 193.061 / 181.195 ms | COMPARABLE_WITH_CAVEAT |
| circuit_build_probe | 11.124 ms | — | RAW_OBSERVATION |
| proof bytes | 192 | 2 580 | COMPARABLE_WITH_CAVEAT |
| vk bytes | 632 | 3 170 | COMPARABLE_WITH_CAVEAT |
| pk bytes | 2 819 664 | 17 304 814 | COMPARABLE_WITH_CAVEAT |
| SRS bytes | — | 3 146 116 | 系统内观测 |

Groth16 电路规模（`results/groth16/p2-3-2-2-b-ac1-identity-direct-v1-params.json`）：
`num_constraints=8455`、`num_instance_variables=6`、`num_witness_variables=8464`，
公开输入 5 个、witness 字段 23 个。

**必须同时记录的测量局限（本轮新发现，非旧报告结论）**

1. **计时分辨率不对称**：Groth16 driver 用 `as_millis()`（`perf_benchmark.rs:151,156`），
   Halo2 driver 用 `as_nanos()`。`Duration::as_millis()` 是**向下取整**而非四舍五入，
   因此记录值 `3 ms` 对应的真实耗时是 `[3, 4)` ms，记录值 `2 ms` 对应 `[2, 3)` ms。
   该指标的五个样本落在 `2`–`3`，即真实值分布在 `[2, 4)` ms 内且分辨率仅 1 ms，
   **不足以支撑"Halo2 验证更快"这一方向性判断**（也无法排除 Groth16 更慢的幅度更大）。
2. **verify 边界不完全一致**：Groth16 为 `prepare_verifying_key + verify`，不含 proof
   反序列化；Halo2 从 `CircuitTranscript::init_from_bytes(&proof)` 起算，包含 transcript
   初始化。两者都含验证核心，但一侧含一次字节解析。
3. **样本量 5**，无置信区间；P2.4.5-B 自身已声明不产生统计显著性结论。

### 3.4 仅有历史报告或设计记录

| 内容 | 位置 | 性质 |
| --- | --- | --- |
| P2.4.4 系统性比较 | 未在仓库中找到独立报告 | 未完成/未提交，**不可引用** |
| P6-B 三证明链的 Halo2 版本 | 不存在 | 设计层讨论，无实现 |
| Halo2 下的 R_auth / B318 | 不存在 | 未实现 |
| Halo2 接入 Runtime / 组合器 | 不存在 | 未实现 |

### 3.5 尚未验证的比较结论

- "Halo2-derived 验证更快"：受 §3.3 局限 1、2 限制，`NOT_VERIFIED`。
- "Halo2-derived proof 更大但验证更便宜"：前半可核查（2 580 B vs 192 B，13.4×），
  后半 `NOT_VERIFIED`。
- "两者证明成本相近"：`prove_total` 与 `prove_api` 边界不同，且都含 synthesis，
  只能作为各自观测，`NOT_VERIFIED`。
- 任何"更安全/更适合生产"的表述：`NOT_CLAIMED`。

---

## 4. Phase 2 冻结问题逐条回答

### Q1 旧 P2.4.5 Halo2 O2 与当前 P6 Groth16 O2 是否为同一个冻结关系？

**同一关系标识、同一 witness 结构；等价性为语料级，不是形式化等价。**

依据：

- Halo2 电路直接复用冻结类型：`use agent_iam_zkp_ac1::ac1_witness::Ac1Witness;`
  `use agent_iam_zkp_ac1::ac1_public_inputs::Ac1PublicInputs;`（`lib.rs:8,10`），
  关系标识同为 `p2-3-2-2-b-ac1-identity-direct-v1`（`lib.rs:29`）。
- 公开输入顺序一致（`approval_tag, request_commit, policy_version, op_digest, nullifier`），
  Poseidon 参数一致（rate 2 / capacity 1 / 8 full / 57 partial / alpha 17）。
- 等价性证据为 V0–V7 真实 proof/verify + F1/F3 负例，范围 `TESTED_CORPUS_ONLY`。

不能说的：

- 不能称"两个后端已证明等价"；没有形式化等价证明，也没有交叉验证（用 Groth16 的
  witness 生成 Halo2 proof 之外的反向映射）。
- 旧测量固定在 `7c3945c9…`，不是当前 HEAD；当前 HEAD 未重跑该等价性测试。

### Q2 旧实验的源码提交与环境能否追溯？

**能追溯，但不能声称已复现。**

可追溯证据：`SOURCE_PIN_MANIFEST.json` 记录四个组件 commit
（groth16 `cf4e2715…`、plonk `69fc1943…`、halo2 `7c3945c9…`、groth16_setup `66cede05…`），
`run_manifest.json` 记录 18 条带时间戳的执行事件与 10 s 冷却，
`TIMING_BOUNDARIES.csv` 给出 driver 路径与计时起止行号，`SHA256SUMS_B.txt` 覆盖产物。

未复现：本轮未重跑任何基准；`D:\Research\...` 下的四个 detached worktree 是否存在
未核查。因此状态是 **可追溯 VERIFIED / 可复现 REPORTED**。

### Q3 哪些指标可以直接比较，哪些只能作为各自观测？

见 §5 矩阵。一句话版本：**产物大小可比较（同意但有编码差异）；验证时间不可直接比较
（分辨率与边界不对称）；证明时间不可直接比较（synthesis 归属不同）；电路规模不可换算
（rows ≠ R1CS constraints ≠ gates）；setup 不可排名（信任模型不同）。**

### Q4 是否需要重新跑正式实验？

**需要，但只需要一次窄口径补充，不需要重做 P2.4.5。**

三条理由：

1. Groth16 的记录值以整毫秒向下取整，中位样本 `3` 实际代表 `[3, 4)` ms；
   在 1 ms 分辨率下无法分辨它与 Halo2 的 2.151 ms 的差异（§3.3 局限 1）。
2. Groth16 verify 与 Halo2 verify 的计时边界不完全一致（局限 2）。
3. 旧数据来自不同 worktree 提交，与当前 HEAD 的对应关系需要重新锚定。

建议的 P6-E-1 最小实验集：

| 项 | 设计 |
| --- | --- |
| 系统 | Groth16 O2 与 Halo2-derived O2，仅此两者（PLONK 可选，非必需） |
| 计时 | 两侧统一改为 ns（`as_nanos()`），verify 边界统一为"输入字节已就绪 → 验证结果返回" |
| 样本 | 每系统每指标 ≥30，另加 warm-up；交替顺序，记录时间戳 |
| 环境 | 单机固定 CPU、固定 release、记录 rustc/CPU/OS 与 CLI 无关（此实验不经 CLI） |
| 关系 | 重跑 V0–V7 + F3 五项公开输入篡改，确认当前 HEAD 仍语料等价 |
| 产物 | 重测 proof/vk/pk/srs 字节数并给 SHA-256 |
| 禁止 | 不新增电路、不改关系、不测三证明组合、不测 Runtime |

若补齐上述项，`verify` 可升级为"同边界、同分辨率、同机、同 commit 的可比较观测"；
即便如此，结论仍限于该关系与该实现。

### Q5 Halo2 的 KZG SRS 假设如何准确描述？

```text
PCS = KZG over BLS12-381
SRS = ParamsKZG::<Bls12>::unsafe_setup(K=14, rng)
性质 = 本地生成、开发/测试接口、无仪式、无 toxic waste 销毁证明
大小 = 3 146 116 B
```

准确表述：Groth16 需要**每电路**的可信设置；Halo2+KZG 需要**通用** SRS
（updatable/universal），本实验的 SRS 是本地 `unsafe_setup` 生成，**不是仪式产物**。
因此：

- 不能把 221.757 ms 的 `srs_setup` 读作"生产参数生成成本"；
- 两个系统的 setup 成本不是同一事物（per-circuit vs universal），不可排名；
- 生产部署下 Halo2 需要一个真实仪式或可验证的 universal SRS 来源，本仓库未提供。

### Q6 是否有必要把比较扩展到 R_auth、B318？

**建议不扩展（P6-E-1 范围内）。**

| 维度 | 扩展的成本 | 扩展的收益 |
| --- | --- | --- |
| 工程量 | R_auth 电路 84 445 R1CS 约束，B318 亦为独立电路；在 Halo2 中重写需重新做 gadget、Poseidon 桥接、负例语料 | 无新增论文论点：O2 已足以说明"同一关系换后端"的成本结构 |
| 风险 | 新电路引入实现缺陷，可能污染已批准的 P6-C 证据链 | 低：后端对比不需要三个关系都复刻 |
| 时间 | 远超 E-1 的窄口径补充 | 边际收益递减 |
| 替代方案 | 在论文限制节写"Halo2 仅覆盖 O2 关系，R_auth/B318 未迁移" | 诚实且可辩护 |

若未来必须扩展，触发条件应为：审稿人明确要求，或需要论证"组合层在 Halo2 下同样成立"。
后者是**新的研究阶段**，不是 P6-E 的对照实验。

---

## 5. 可比性矩阵

| 指标 | 可比较性 | 理由 | 论文中的表述方式 |
| --- | --- | --- | --- |
| proof 字节数 | 可比较（有编码差异） | 两者均为序列化证明对象；Groth16 192 B / Halo2 2 580 B | 可写"13.4×"，须注明编码不同 |
| vk 字节数 | 可比较（有编码差异） | 632 B vs 3 170 B | 同上 |
| pk 字节数 | 可比较（含义不同） | Groth16 PK 含电路专用设置；Halo2 PK 含固定列承诺 | 写数字，不写"更轻/更重" |
| SRS 字节数 | 仅系统内 | Groth16 无通用 SRS | 只描述 Halo2 |
| verify 时间 | **暂不可比较** | 3 ms 分辨率 + 边界不对称（§3.3） | E-1 前只写"各自观测" |
| prove 时间 | 不可比较 | synthesis 归属不同；PLONK 又不同 | 只写各自边界 |
| setup 时间 | 不可排名 | per-circuit vs universal | 分列，不比较 |
| 电路规模 | 不可换算 | rows(4545) ≠ R1CS(8455) ≠ gates | 各自给出并注明不可互换 |
| 内存峰值 | 不可用 | Halo2 `NOT_MEASURED` | 不写 |
| 三证明链路 | 不存在 | Halo2 只有 O2 | 明确写"未实现" |

补充一条常被误用的对照：P6-D-3 的 D-01 为 **27.611 ms**（一次 CLI 调用完成 3 个证明的
验证），不可除以 3 得到"单证明验证时间"，也不可与 Halo2 的 2.151 ms 并列。
两者测量对象不同（协议 §4.1 已禁止该除法）。

---

## 6. 对论文的可用结论与禁止结论

**可用（VERIFIED / 历史观测）**

- 同一冻结 O2 关系已在两个后端实现，且 Halo2-derived 侧具备真实 KZG prove/verify 与
  负例证据（语料级）。
- 产物大小差异（proof 13.4×、VK 5.0×、PK 6.1×）有可复核原始记录。
- Halo2-derived 的 PK（17.3 MB）与 SRS（3.1 MB）说明部署侧材料明显更重。
- 电路规模指标不可互换，这一点本身可作为方法学结论写入论文。

**禁止（NOT_CLAIMED / NOT_VERIFIED）**

- 不得写"两个后端性能相当"或"Halo2 验证更快"——现有分辨率不足以支撑。
- 不得写"Groth16 更优"，同样不成立。
- 不得把 Halo2-derived 写成 upstream Halo2 / Zcash Halo2。
- 不得把本地 `unsafe_setup` 当作生产可信设置。
- 不得把 O2 的对照结论外推到三证明组合或 Runtime。

---

## 7. 下一阶段建议（待审查冻结，不自动启动）

```text
P6-E-1 = Fairness & Reproduction (narrow)
  scope    = Groth16 O2 vs Halo2-derived O2, verify/prove/artifacts, ns timing, >=30 samples
  excludes = R_auth, B318, composition, Runtime, new circuits

P6-E-2 = Comparison Analysis
  output   = comparability-clean table + paper-ready caveats
```

P6-E-1 的进入条件：本文件经独立审查通过，且确认 §4 Q4 的最小实验集不再扩大。

---

## 8. 引用清单

| 用途 | 路径 |
| --- | --- |
| Halo2 关系与实现 | `experiments/halo2_o2_relation/src/lib.rs:8,10,29` |
| Halo2 计时实现 | `experiments/halo2_o2_relation/src/bin/halo2_o2_measure.rs:54,88,99,102,106,114` |
| Halo2 报告与统计 | `experiments/halo2_o2_relation/results/halo2/{P2_4_3_REPORT.md,performance_summary.json,performance_summary.csv,test_output.txt}` |
| Groth16 计时实现 | `experiments/agent_iam_zkp_ac1_perf/src/bin/perf_benchmark.rs:151,156` |
| Groth16 电路规模 | `experiments/unified_release_benchmark_p2_4_5/results/groth16/p2-3-2-2-b-ac1-identity-direct-v1-params.json` |
| 统一基准报告 | `experiments/unified_release_benchmark_p2_4_5/BENCHMARK_REPORT.md` §6–§8 |
| 计时边界 | `experiments/unified_release_benchmark_p2_4_5/TIMING_BOUNDARIES.csv` |
| 可比性分级 | `experiments/unified_release_benchmark_p2_4_5/comparability_matrix.csv` |
| 源码 pin | `experiments/unified_release_benchmark_p2_4_5/SOURCE_PIN_MANIFEST.json` |
| P6-D 协议与正式结果 | `research/p6/P6_D_0_MULTI_AGENT_PERFORMANCE_PROTOCOL.md` §4.1、`research/p6/P6_D_3_FORMAL_PERFORMANCE_REPORT.md` |
| P6-B 三证明链边界 | `research/p6/P6_A_SCOPE_AND_EVIDENCE_MAP.md` §B.2–B.3 |

---

## 交付

| 项 | 值 |
| --- | --- |
| Parent | `731a05b0aa9819ab145aff87df278fafc63faaf6` |
| 新增文件 | `research/p6/P6_E_0_HALO2_COMPARISON_SCOPE.md` |
| 修改文件 | 无 |
| 新测量 | 无（全部为历史观测引用） |

**状态：P6_E_0 = READY_FOR_INDEPENDENT_REVIEW**。提交推送后停止，不启动 P6-E-1。
