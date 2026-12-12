# P6-E-2 — Halo2 Comparison Analysis

Stage: **P6-E-2**
Status: **READY_FOR_INDEPENDENT_REVIEW**
Parent: `561ce96856b140b2684b36454c17b111c0864563` (P6-E-1)
Branch: `research/p6-e-2-halo2-comparison-analysis`
Scope: analysis only. One new document. No experiment was re-run, no raw data, no circuit,
no historical report was modified.

本文件不产生新测量。所有数值来自两处：P6-E-1 的 `results/summaries/summary.json`
（formal cohort = `interleaved`）与 P2.4.5-B 的历史报告。两者在文中始终分列，
不合并、不互相折算。

---

## 1. 数据来源与证据分层

| 来源 | 性质 | 本文中的用途 |
| --- | --- | --- |
| P6-E-1 `interleaved` cohort（2026-12-12，30 样本/后端/指标） | 本阶段可核查的正式测量 | 主分析 |
| P6-E-1 `separate_process` cohort | 同一 crate 的先前运行，已被交错运行取代 | 仅作一致性旁证（§3.5） |
| P2.4.5-B（2026-12-01，5 样本/系统） | 历史观测，ms 整数分辨率（向下取整） | 仅作方向性对照，**不与 E-1 合并** |
| P2.4.3（Halo2 单系统，5 样本） | 历史观测 | 结构统计与产物大小交叉核对 |

标注规则：`VERIFIED` = 可由原始文件重算；`REPORTED` = 本阶段未重跑；
`DESIGNED` = 设计而非测量；`NOT_VERIFIED` = 证据不足；`NOT_CLAIMED` = 不主张。

---

## 2. 实验数据总表

### 2.1 时间（ns，E-1 interleaved，n=30，全部成功）

| 指标 | Groth16 | Halo2-derived | 差值（G−H） | 相对 G |
| --- | ---: | ---: | ---: | ---: |
| verify mean | 2 847 826.7 | 2 132 263.3 | 715 563.4 | 25.13% |
| verify p50 | 2 813 200 | 2 083 200 | 730 000 | 25.95% |
| verify p95 | 3 145 200 | 2 734 600 | 410 600 | 13.05% |
| verify min / max | 2 521 400 / 3 365 800 | 1 819 000 / 2 938 200 | — | — |
| verify std（n−1） | 182 528.3 | 245 466.5 | — | — |
| verify_core mean | 2 597 536.7 | 2 007 150.0 | 590 386.7 | 22.73% |
| prove mean | 238 798 940 | 220 295 526.7 | 18 503 413 | 7.75% |
| prove p50 | 237 400 800 | 217 465 400 | 19 935 400 | 8.39% |
| prove p95 | 248 902 200 | 234 333 500 | 14 568 700 | 5.85% |
| prove std | 4 856 292.4 | 6 441 968.1 | — | — |
| synthesis（仅 Halo2） | NOT_MEASURED | 3 434 926.7（p50 3 214 600） | — | — |

`verify_core_ns` 与 primary 的差：Groth16 250 290 ns（proof 反序列化），
Halo2-derived 125 113 ns（transcript 初始化）。两者都只占各自 primary 的 9% 与 6%。

### 2.2 一次性开销（E-1 interleaved，各 1 次，非 30 样本指标）

| 项 | Groth16 | Halo2-derived |
| --- | ---: | ---: |
| setup | 201.0206 ms（每电路） | SRS `unsafe_setup` 201.8553 ms + keygen 344.4138 ms = 546.2691 ms |
| proof | 192 B | 2 580 B |
| VK | 632 B | 3 170 B |
| PK | 2 819 664 B | 17 304 814 B |
| SRS | 不适用 | 3 146 116 B |

### 2.3 结构（E-1 corpus_check / artifacts）

| 项 | Groth16 | Halo2-derived |
| --- | --- | --- |
| 电路规模 | 8 455 constraints，instance 6，witness 8 464 | 4 545 rows，advice 6，fixed 18，selectors 6，K=14，domain 16 384 |
| 公开输入 | 5 | 5 |

两类数字不可互换：rows ≠ R1CS constraints ≠ PLONK gates。

---

## 3. 性能差异分析（E2-1）

### 3.1 验证差距是否稳定？

**在本次运行内稳定，但不能外推。**

- 配对分析（n=30，按 iteration 配对）：G/H 比值 mean **1.3504**，median 1.3499，
  10 000 次 bootstrap（seed 0）95% CI **[1.2922, 1.4045]**，区间不跨 1。
- 平均差值：H 比 G 少 **715 563 ns（0.716 ms）**。
- 但单次比值范围是 [0.9425, 1.5882]：**存在个别 iteration 中 Groth16 更快**。
  因此"稳定"指分布位置，不指逐次必胜。
- 两侧 std 分别为 182.5 µs 与 245.5 µs，均小于 0.72 ms 的差，方向不依赖单个样本。

### 3.2 证明生成差距有多大？

- mean 差 18.50 ms（7.75%），p50 差 19.94 ms（8.39%）。
- 相对验证差距（25%）更小，且两侧绝对量级（约 220–239 ms）都远大于验证（约 2–3 ms）。
- 该指标边界不同：Groth16 的 `prove_api` 含 arkworks 内部 synthesis；Halo2 的
  `prove_total` 含 `create_proof` 内部 synthesis，并可扣除可观测的 synthesis
  （3.43 ms）得到派生值。扣除后 Halo2 仍低于 Groth16 的 mean，但**该比较含未观测部分**，
  只能作为 `REPORTED` 观察，不能作为"证明核心更快"的证据。

### 3.3 P95 是否呈现与 Mean 不同的趋势？

**是，且方向相反地收窄。**

- 验证：mean 差 25.1%，p95 差仅 13.1%；
  相对尾部 `p95/p50`：Groth16 1.118，Halo2-derived 1.313。
- 含义：Halo2-derived 的中位数更低，但尾部相对更长；在延迟敏感场景中，
  其优势会从约 26% 收窄到约 13%。
- 证明生成：p95 差 5.85% 小于 p50 差 8.39%，尾部趋势同样收窄。

这是本阶段最值得写进论文的一个细节：**只看均值会高估 Halo2-derived 在尾延迟上的优势。**

### 3.4 对实际 Agent 授权场景的意义

- 单次验证 2–3 ms 与单次证明 220–240 ms 相差两个数量级；而 P6-D-3 的 D-01
  （一次 CLI 调用验证三个证明）为 **27.611 ms**，其中进程启动与 JSON 编解码占主要部分
  （协议 §4.1 禁止将 27.611 除以 3）。
- 结论：在当前的授权验证路径上，**后端选择不是端到端延迟的主导项**；
  0.7 ms 的差异相对 27.6 ms 的调用链约为 2.6%。该百分比只是算术换算，
  不是协议定义的派生指标（`NOT_CLAIMED` 作为性能结论）。
- 反过来，证明生成侧 18.5 ms（7.75%）在批量签发场景中会被放大，
  但本实验没有测并发或批量，`NOT_CLAIMED`。

### 3.5 与历史数据的关系（不合并）

| 来源 | G verify | H verify |
| --- | ---: | ---: |
| P2.4.5-B（ms，整数截断） | 3（即 `[3,4)`） | 2.151 |
| P6-E-1（ns，正式） | 2.813（p50） | 2.083（p50） |

- 方向一致：两次独立运行都是 H 低于 G。
- 数值不可互换：旧 G 的 `3` 因向下取整落在 `[3,4)`，而 E-1 的 p50 为 2.813，
  说明旧数据无法与 E-1 拼接，也无法与 E-1 逐位比较。
- E-1 的 `separate_process` cohort p50（G 2.7708、H 2.0722）与 interleaved
  （G 2.8132、H 2.0832）相差 −42.4 µs 与 −11.0 µs，属于同量级波动；
  该 cohort 只作一致性旁证，不参与统计。

---

## 4. 证明系统资源成本（E2-2）

| 维度 | Groth16 | Halo2-derived | 可比较性 |
| --- | ---: | ---: | --- |
| proof | 192 B | 2 580 B（13.44×） | 可比较，编码不同 |
| VK | 632 B | 3 170 B（5.02×） | 可比较，编码不同 |
| PK | 2 819 664 B | 17 304 814 B（6.14×） | 可比较，含义不同（电路专用设置 vs 固定列承诺） |
| SRS | 无通用 SRS | 3 146 116 B | 仅 Halo2 有 |
| setup | 201.02 ms（每电路） | 546.27 ms（SRS + keygen） | **不可排名**：信任模型不同 |
| prover 内存 | NOT_MEASURED | NOT_MEASURED | 不可用 |
| verifier 内存 | NOT_MEASURED | NOT_MEASURED | 不可用 |

三点必须写明：

1. **部署材料的量级差**：若三个关系（O2 / R_auth / B318）都迁到 Halo2-derived，
   PK 规模按同比例外推约为 `17.30 MB × 3 ≈ 51.9 MB`（纯算术示意，未测量），
   外加一份 SRS；Groth16 侧对应的是 2.82 MB × 3 ≈ 8.46 MB。
   这是本分析中**唯一一个方向明确、且不依赖计时边界**的工程差异。
2. **setup 不是同一事物**：Groth16 需要每电路可信设置（201 ms 是本地一次性生成，
   生产需仪式）；Halo2+KZG 需要通用 SRS（本地 `unsafe_setup(K=14)`，**不是仪式**）。
   因此 546.27 ms 不能读作"生产参数成本"，也不能与 201.02 ms 排名。
3. **内存未测**：本文件不对内存作任何比较性陈述。

---

## 5. 关系一致性的证据边界（E2-3）

### 5.1 已完成的测试

| 类别 | 用例 | 结果 |
| --- | ---: | --- |
| V0–V7 真实证明接受（两后端） | 16 | 16 通过 |
| 五个公开输入逐一篡改后拒绝 | 80 | 80 通过 |
| 错误 VK 拒绝 | 16 | 16 通过 |
| 结构计数 / 电路形状 | 2 | 2 通过 |
| 合计 | 114 | 114 通过 |

### 5.2 四条边界，逐条说明能支持什么

| 主张 | 结论 | 理由 |
| --- | --- | --- |
| 测试语料一致性 | **VERIFIED** | 114 个用例的 expected/observed 全部记录在 `corpus_check.jsonl` |
| 关系级功能一致性 | **VERIFIED（限该语料）** | 同一关系标识、同一 witness 类型、同一公开输入顺序；两侧对同一输入的接受/拒绝行为一致 |
| 形式化电路等价 | **NOT_CLAIMED** | 没有等价性证明，也没有反向映射验证；语料一致不等于约束系统等价 |
| 证明系统安全性 | **NOT_CLAIMED** | 未做 soundness/ZK 分析；`unsafe_setup` 无仪式保障 |

特别提示：`RELATION_EQUIVALENT`（P2.4.3 用语）必须与 `scope=TESTED_CORPUS_ONLY`
一起引用，单独引用会被读成形式化结论。

---

## 6. 系统设计取舍（E2-4）

以下为基于 §2–§5 的推理，**不是**新测量结论。

### 6.1 Groth16 的现实优势

- 证明 192 B、VK 632 B：适合把 VK 内嵌进边缘设备或长期配置（`VERIFIED`）。
- PK 2.82 MB：部署材料轻，三个关系合计约 8.5 MB（算术换算）。
- 无通用 SRS：信任假设是"每电路仪式"，边界清晰，但需要为每个新电路重做仪式。

### 6.2 Halo2-derived 在本次实验中的表现

- 验证 p50 低 26%，但 p95 只低 13%——尾部优势收窄（`VERIFIED`）。
- 证明快 7.75%（边界不完全对齐，`REPORTED`）。
- proof 大 13.4×、PK 大 6.1×、额外 3.1 MB SRS（`VERIFIED`）。
- 通用 SRS 意味着"一次仪式，多电路复用"的潜在优势，但本仓库的 SRS 是本地
  `unsafe_setup`，**尚未体现**这一优势（`NOT_VERIFIED`）。

### 6.3 多证明组合带来的放大

- P6-B/P6-C 的路径是每组三个证明：验证次数 ×3、VK 数 ×3、证明字节 ×3。
- 若换后端，验证时间按 3×2.1≈6.3 ms（H）或 3×2.8≈8.4 ms（G）——但这两数
  不能与 D-01 的 27.6 ms 相减来估算"纯验证占比"（协议明确禁止）。
- 部署侧：3 个 Halo2 PK ≈ 51.9 MB 是真正会被放大的项（算术换算，未测量）。

### 6.4 选择建议（条件式，不给单一赢家）

| 条件 | 更合适 | 依据 |
| --- | --- | --- |
| 边缘设备、VK 需常驻、部署包要小 | Groth16 | proof / VK / PK 分别为 Halo2-derived 的 1/13.4、1/5.0、1/6.1（`VERIFIED`） |
| 延迟敏感且关注 p95 而非均值 | 当前证据不足以确认 P95 优势具有统计稳定性，需按实际负载复测 | 现有样本中 Halo2-derived 的 P95 低约 13%，但其相对尾部更宽（p95/p50 1.313 vs 1.118）；本阶段未做 P95 差值的区间估计或分位数检验，故不作"显著/不显著"判断 |
| 需要通用 SRS 复用、多电路迭代 | Halo2-derived（前提：真实仪式） | 通用 SRS 是结构性优势，但本仓库未验证（`NOT_VERIFIED`） |
| 证明吞吐为主 | 差异 7.75%，需批量实验才能定论 | 本实验未测并发/批量（`NOT_CLAIMED`） |
| 当前 P6 的三证明授权链 | 维持 Groth16 主线 | 改动成本高、无端到端收益证据（`NOT_CLAIMED`） |

---

## 7. 论文可用的结论段落

> 在同一冻结 O2 授权关系上，我们以统一计时边界、纳秒精度与 30 次交错采样比较了
> Groth16 与 Halo2-derived（Midnight Proofs，KZG/BLS12-381）两个后端。
> 验证耗时（含证明反序列化或 transcript 初始化）的中位数分别为 2.81 ms 与 2.08 ms，
> 配对比值 1.35（95% bootstrap CI 1.29–1.40）；证明生成中位数为 237.4 ms 与 217.5 ms。
> 差异在本次运行内稳定，但尾延迟差距明显小于中位数差距（p95 相差 13% 而非 26%）。
> 资源侧呈相反方向：Groth16 的证明与验证密钥分别为 192 B 与 632 B，
> Halo2-derived 为 2 580 B 与 3 170 B，证明密钥为 17.3 MB 对 2.82 MB，
> 且后者额外需要 3.1 MB 的通用 SRS。两个后端在 114 个一致性用例上表现一致，
> 该结果支持语料级功能一致性，不构成形式化等价或安全性证明。
> 因此，后端选择取决于部署约束而非单一性能指标：边缘部署倾向更小的证明与密钥，
> 需要通用 SRS 复用的场景则可能倾向 Halo2-derived，但后者需要真实仪式而非本地开发参数。

引用该段落时必须同时保留：单机、单关系、Halo2-derived ≠ upstream Halo2、
SRS 非仪式、内存未测。

---

## 8. 局限与后续研究问题

### 8.1 局限

1. 单一关系（O2），未覆盖 R_auth / B318。
2. 单机单次运行；虽为 30 样本交错，但没有跨机器重复。
3. Halo2-derived 是 Midnight Proofs（PSE Halo2 v0.3 谱系），**不是** upstream Halo2。
4. 库级测量，不经 CLI / Runtime；不可与 D-01 的 27.6 ms 相减。
5. 内存与并发未测；PK/SRS 的部署影响只有算术换算。
6. SRS 为本地 `unsafe_setup`，不具生产可信性。
7. 计时边界仍有残余不对称（Groth16 每次重跑 `prepare_verifying_key`），
   已记录但未消除。

### 8.2 后续问题

- 在 R_auth / B318 上重做同口径对照的成本是否值得（P6-E-0 §4 Q6 已论证：不建议）。
- 批量/并发签发下两个后端的吞吐与尾延迟。
- 使用真实仪式的 SRS 后，Halo2-derived 的启动与内存表现。
- 三证明组合在 Halo2 下的验证成本是否随组数线性增长（当前无实现，`NOT_CLAIMED`）。

---

## 9. 证据路径与哈希

| 用途 | 路径 | SHA-256 |
| --- | --- | --- |
| 汇总（统计源） | `experiments/p6_e1_o2_fairness/results/summaries/summary.json` | 见 `SHA256SUMS.txt` |
| 原始样本（正式） | `.../results/raw/samples_interleaved.jsonl` | `5452bc19bb0f9299b81ee39b409c929d22140779c9dd0292228c359489c11c1d` |
| 语料 | `.../results/raw/corpus_check.jsonl` | `3bdbff270db8dbf0abfb08c16250e19c5b32d8ffd3c275d067ea57234b6c8115` |
| 产物体积 | `.../results/raw/artifacts_interleaved.jsonl` | `9c4ab51e656399229db68d8320a70faffe450cc7449f639b361f1debdde255a8` |
| 一次性开销 | `.../results/raw/setup_interleaved.jsonl` | `00691f082c2533ee457a763f5af97ec212c5eb8c6cb3f0e257c17e5e697a0c61` |
| 全量校验 | `.../results/manifests/SHA256SUMS.txt` | 17 文件，独立复算 0 不匹配 |
| 历史对照 | `experiments/unified_release_benchmark_p2_4_5/BENCHMARK_REPORT.md` §6–§8 | 未修改 |
| 历史 Halo2 | `experiments/halo2_o2_relation/results/halo2/P2_4_3_REPORT.md` | 未修改 |

`summary.json` 与 `summary.md` 的哈希在 `SHA256SUMS.txt` 内；文件本身随渲染更新，
故此处不复制易失效的值。

---

## 交付

| 项 | 值 |
| --- | --- |
| Parent | `561ce96856b140b2684b36454c17b111c0864563` |
| 新增文件 | `research/p6/P6_E_2_HALO2_COMPARISON_ANALYSIS.md` |
| 修改文件 | 无 |
| 新测量 | 无；全部数值引自 P6-E-1 与 P2.4.5-B |

**状态：P6_E_2 = READY_FOR_INDEPENDENT_REVIEW**。提交推送后停止，不启动 P6-F-2，不合并，不修改 `main`。
