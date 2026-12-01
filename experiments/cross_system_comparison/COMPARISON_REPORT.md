# P2.4.4 / P2.4.4.1 — 三套证明后端系统性比较与证据闭合

> P2.4.4.1 只处理独立审查发现的三项闭合：统一 Tukey median-of-halves 统计口径、补齐 Setup/PCS/Trust Model 元数据、补充 Groth16 O2 历史完整执行恢复 F4 证据。没有重跑三套证明系统，没有修改冻结实现，也没有重新设计系统比较。

## 0. 总体判断

本阶段围绕冻结关系 `p2-3-2-2-b-ac1-identity-direct-v1`，比较三套已冻结实现：

| 实现 | 后端 | 主要结构 |
|---|---|---|
| Groth16 O2 | Arkworks Groth16 | R1CS |
| PLONK O2 | catmcgee/rust-plonk | Vanilla PLONK / KZG |
| Halo2-derived O2 | Midnight Proofs | Halo2-derived PLONK / KZG |

```text
RELATION_EQUIVALENT
scope=TESTED_CORPUS_ONLY
performance_ranking=NOT_MADE
unified_release_benchmark_required=YES
paper_experiment_chapter_performance_ready=NO
```

三套实现对同一冻结授权关系的测试语料级迁移已经完成，可以进入统一研究比较；但现有数据不足以支撑论文实验章节中的性能排名。原因不是数据无效，而是测量口径不同：Groth16 主要数据来自 `dev` profile，PLONK/Halo2 来自 `release`；Groth16 电路专用 Setup 与 KZG 通用 SRS Setup 不是同一种成本；各后端计时边界、序列化格式与密钥结构也不同。

本报告不评选性能冠军，不修改任何冻结实现，也不补跑三套系统。

## 1. 证据来源与边界

所有定量数据均从固定 commit 的 Git blob 读取，不读取随时间变化的默认分支：

- Groth16 主数据：`cf4e271534ad334643079fcfaf6983772e87e2ad`
- Groth16 独立 Setup 补测：`66cede059bd0e9569afb6e1133c256afc321a2a8`
- PLONK：`69fc1943555264b27e4e36ce04d4e99243cf4893`
- Halo2-derived：`7c3945c9ef1105eb6aa610a4f77701151d7ad371`
- P2.4.1.1 冻结关系与 Setup 规范：`4f9791b847c44a008e02ed7d976fc0e9d1eddd22`
- Groth16 F4 历史执行恢复证据：`29b5b08ee5aea6d173188dc7c101ba4e5b8aa17b`

完整路径、blob 大小、SHA256 与字段用途见 `SOURCE_MANIFEST.json`。P2.4.4.1 新增的 5 个 F4 源文件均来自固定 commit `29b5b08`，并由脚本通过 `git show <commit>:<path>` 读取。`rebuild_comparison.py` 可从这些固定 blob 重新生成 `COMPARISON_MATRIX.csv`、`PERFORMANCE_COMPARISON.json`、`SECURITY_TEST_MATRIX.csv` 和 `SOURCE_MANIFEST.json`；`test_comparison.py` 校验引用、样本数、统计值、比较分类与缺失字段处理。

分类标记严格使用：

```text
RAW_OBSERVATION
COMPARABLE_WITH_CAVEAT
NOT_DIRECTLY_COMPARABLE
NOT_MEASURED
```

## 2. 问题一：三套实现是否表达同一授权关系？

结论：在同一关系标识、字段顺序、witness 语义、哈希编码与 Policy v1 约束层面，三套实现可以视为同一冻结关系；此结论仅限 `TESTED_CORPUS_ONLY`，不是形式化关系等价证明。

| 维度 | Groth16 O2 | PLONK O2 | Halo2-derived O2 | 比较结论 |
|---|---|---|---|---|
| Relation id | `p2-3-2-2-b-ac1-identity-direct-v1` | 同左 | 同左 | RELATION_EQUIVALENT |
| 字段 | BLS12-381 Fr | BLS12-381 Fr | BLS12-381 Fr / Midnight `Fq` 规范字节桥接 | RELATION_EQUIVALENT |
| Public inputs | 5 | 5 | 5 | 顺序一致 |
| Private witness | 23 | 23 | 23 | 语义一致 |
| 身份吸收 | 直接吸收进 `ad` | 直接吸收进 `ad` | 直接吸收进 `ad` | 无旧 `identity_commit` |
| Poseidon | rate=2, capacity=1, full=8, partial=57, alpha=17 | 同左 | 同左，ARK/MDS 逐项规范转换 | 参数一致 |
| SHA256→Fr | 外部编码 | 外部编码 | 外部编码 | 电路不证明 SHA256 原像 |
| Policy v1 | clearance/op/target/scope/version 约束 | 同左 | 同左 | 关系层一致 |
| 授权绑定 | `op=authorized_op`、`target=authorized_target` | 同左 | 同左 | 关系层一致 |

必须保留的边界：

- SHA256→Fr 是外部编码，不属于电路内原像证明；
- Anchor 签名、ExecutionLinkRecord 恢复等执行链性质不在三套电路的 relation 中统一证明；
- F4 在 PLONK/Halo2 仅是接口层 sanity，不等于重新验收完整 `recover()` 路径。

## 3. 问题二：电路结构和约束表达有什么不同？

### 3.1 结构对照

| 维度 | Groth16 | PLONK | Halo2-derived |
|---|---|---|---|
| 电路表达 | R1CS | Vanilla gates | Advice / Fixed / Instance / Selector / Copy constraint |
| 约束组织 | 乘法约束 | Gate 与变量，copy constraint | Rows、selectors、fixed columns、copy constraints |
| 字段 | BLS12-381 Fr | BLS12-381 Fr | BLS12-381 Fr（Midnight `Fq`） |
| 公开输入 | 5 | 5 | 5 |
| 私有 witness | 23 | 23 | 23 |
| 结构观测值 | 8,455 constraints | 33,147 gates / 33,167 variables | 4,545 rows / k=14 / domain 16,384 |
| 其他结构参数 | 5 instance variables / 8,464 witness variables | required SRS degree 65,541 | 6 advice / 18 fixed / 6 selectors |

`8455 constraints`、`33147 gates`、`4545 rows` 不是同一种计量单位，不能直接按数字大小排列“电路谁更小”。它们分别属于 R1CS、vanilla PLONK gate 和 Halo2 row/domain 表达模型。

### 3.2 Poseidon 对三套结构的影响

Poseidon 是三套电路的共同主要成本来源，但体现方式不同：

- **Groth16/R1CS**：每次 permutation、S-box 和吸收都变成乘法约束。O2 将五个私有身份字段和 `identity_blinding` 直接吸收进 `ad`，移除独立 `identity_commit` Poseidon，约束从 AC-1 original 的 8,850 降到 8,455。这是同一 R1CS 表达内的结构优化。
- **Vanilla PLONK**：Poseidon 通过乘法 gate、常量 gate 与 copy constraint 展开；没有 lookup 或专用 gadget，所以 gate 数较高。其优势不是 gate 数小，而是 KZG SRS 模型带来的参数复用潜力。
- **Halo2-derived**：ARK/MDS 进入 fixed columns，S-box 与线性层按 row/selector 组织，witness 与 instance 通过 copy constraint 绑定。结构更规整，适合表达复杂状态与多阶段约束；但 rows/domain 不能与 PLONK gates 或 R1CS constraints 等价换算。

### 3.3 架构判断

- Groth16：结构紧凑、证明小，但每次 relation 改变都要重新 Setup。
- PLONK：gate 表达直接，KZG 通用 SRS 可复用；当前实现没有 lookup，Poseidon 成本直接体现在 gate 数上。
- Halo2-derived：fixed/selector/copy 结构更接近现代电路工程，适合复杂授权状态、逐步组合和未来递归研究；本阶段没有实现递归，也没有声称递归可行性。

## 4. 问题三：证明大小、VK、PK 与参数产物有何差异？

以下数字均为 `RAW_OBSERVATION`，只说明各自实现中的观测值。

| 指标 | Groth16 O2 | PLONK O2 | Halo2-derived O2 | 分类 |
|---|---:|---:|---:|---|
| Proof | 192 B | 624 B | 2,580 B | COMPARABLE_WITH_CAVEAT |
| VK | 632 B | 704 B（compressed） | 3,170 B | COMPARABLE_WITH_CAVEAT |
| PK | 2,819,664 B | NOT_MEASURED | 17,304,814 B | NOT_MEASURED / RAW_OBSERVATION |
| SRS / 参数 | NOT_APPLICABLE_CIRCUIT_SPECIFIC | 6,357,968 B（local ceremony text） | 3,146,116 B（RawBytes） | COMPARABLE_WITH_CAVEAT |

解释：

- Groth16 的 PK/VK 是电路专用参数，不能与 KZG SRS 当作同一类部署资产。
- PLONK 的 VK 是 compressed 序列化；PK 未在固定来源中提供，不能填 0 或推测。
- Halo2-derived 的 SRS 来自 `ParamsKZG::unsafe_setup`，PK 包含电路规模相关的大量数据；本地研究参数不等于生产 ceremony 参数。
- 序列化格式不同，字节大小可记录，但不能直接换算成“网络成本排名”。

### 4.1 Setup / PCS / Trust Model 元数据

完整机器可读字段见 `PERFORMANCE_COMPARISON.json` 的 `setup_metadata`，CSV 中逐列同步展示。冻结规范的 11 个字段均已填写；不存在的值明确写 `NOT_APPLICABLE` 或 `NOT_MEASURED`。

| 字段 | Groth16 O2 | PLONK O2 | Halo2-derived O2 |
|---|---|---|---|
| proof_system | Arkworks Groth16 0.5 | catmcgee/rust-plonk, Vanilla PLONK | Midnight Proofs, Halo2-derived PLONK variant |
| polynomial_commitment_scheme | NOT_APPLICABLE | KZG10 over BLS12-381 | KZG over BLS12-381 |
| setup_model | circuit-specific setup | universal SRS + circuit-specific preprocess | universal SRS + circuit-specific VK/PK generation |
| setup_reusability | 同电路可复用 PK/VK；不同关系需重新 Setup | SRS 在 degree 范围内复用；PK/VK 与电路绑定 | SRS 在容量范围内复用；VK/PK 与电路绑定 |
| trusted_setup_assumption | 电路专用可信设置；本地生成非多方仪式 | KZG toxic-waste 仪式假设；本地参数仅研究测试 | `unsafe_setup` 仅研究测试，不是可信仪式 |
| srs_source | NOT_APPLICABLE；本地 `generate_random_parameters_with_reduction` | 本地 `Srs::setup(required_degree, rng)` | `ParamsKZG::<Bls12>::unsafe_setup(K, OsRng)` |
| srs_size_or_degree | NOT_APPLICABLE | required degree 65,541 | K=14；domain=16,384 |
| prover_preprocessing | NOT_SEPARATELY_MEASURED | preprocess median 1233.7990 ms，含 VK 生成 | NOT_SEPARATELY_MEASURED |
| verification_key_generation | 包含在电路专用 Setup，未独立计时 | 包含在 preprocess，不独立暴露 | median 197.0501 ms，含 synthesis |
| parameter_generation_time | pure Setup median 2594 ms | SRS setup median 5253.4303 ms | SRS `unsafe_setup` median 228.4235 ms |
| parameter_artifact_size | PK 2,819,664 B；VK 632 B | SRS 6,357,968 B；VK 704 B；PK NOT_MEASURED | SRS 3,146,116 B；VK 3,170 B；PK 17,304,814 B |

这些参数生成时间不能脱离 Setup 模型进行排名。Groth16 生成的是电路专用 PK/VK；PLONK/Halo2 生成的是本地研究用途 KZG SRS，且真正与电路绑定的 preprocessing/VK/PK 成本另列。

## 5. 问题四：当前性能数据能支持哪些比较，哪些不能？

### 5.0 统一统计口径

P2.4.4.1 按 P2.4.1.1 冻结规范，把统一比较数据的分位数改为 Tukey median-of-halves：

```text
comparison_statistical_method=Tukey_median_of_halves
sample_stddev_denominator=n-1
```

奇数个样本排序后剔除总体中位数，再分别取上下半区中位数作为 Q1/Q3；偶数个样本排序后等分上下半区。标准差仍为样本标准差，分母 `n-1`。Groth16 O2 五次独立 Setup 的正确结果为：

| 指标 | 结果 |
|---|---:|
| Median | 2594 |
| Q1 | 2560.5 |
| Q3 | 2622.5 |
| IQR | 62 |
| sample stddev | 34.066112 |
| sample_count | 5 |

此前 P2.4.4 的线性插值口径给出 `Q1=2576`、`Q3=2610`、`IQR=34`，本阶段已在统一比较数据中纠正。PLONK/Halo2 的历史报告和汇总文件保留其原生线性插值统计，不作修改；统一比较只从原始样本重新计算 Tukey 统计，不要求历史 IQR 与统一 IQR 相等。

### 5.1 原始观测值

| 指标 | Groth16 O2 | PLONK O2 | Halo2-derived O2 |
|---|---:|---:|---:|
| Prove median | 1,765 ms | 1,154.8918 ms | 248.0719 ms |
| Verify median | 53 ms | 4.4035 ms | 2.3726 ms |
| Setup median | 2,594 ms（B.1.1 独立 Setup） | 5,253.4303 ms | 228.4235 ms |
| Profile | dev | release | release |

这些数字只能作为 `RAW_OBSERVATION` 保存。不能据此写出“Midnight 最快”或“Groth16 最慢”的结论。

### 5.2 可支持比较

有可靠证据支持的比较：

1. Groth16 在同一 `dev` 实验内部，O2 相对 AC-1 original 的结构和 prove 变化；
2. Groth16 B.1.1 的 O2 纯 Setup 五次独立样本统计；
3. PLONK 与 Halo2 各自在 `release` profile 下的五次独立测量统计；
4. 各后端的 proof/VK/PK/SRS 产物大小事实；
5. Setup 信任模型差异：电路专用 vs 通用 KZG SRS；
6. 结构表达差异：R1CS constraints vs PLONK gates vs Halo2 rows/domain。

### 5.3 不能成立的性能结论

```text
NOT_DIRECTLY_COMPARABLE:
  - Groth16 prove/verify 与 PLONK/Halo2 prove/verify 的快慢排名
  - 三套 Setup 时间的快慢排名
  - 8455 constraints / 33147 gates / 4545 rows 的大小排名
  - proof/VK/PK/SRS 字节数直接折算成的生产网络或存储成本排名

NOT_MEASURED:
  - PLONK PK size
  - 三套可比的 peak memory
  - 统一 release profile 下的全系统对照数据
```

Groth16 的 B 阶段 `benchmark.csv` 中 `setup_ms=1703` 在五行中重复出现，是一次 Setup 计时复制，不是五次独立 Setup。统一比较只采用 B.1.1 中 O2 变体的五次独立纯 Setup：2,610 / 2,576 / 2,545 / 2,635 / 2,594 ms，median 2,594 ms，Tukey Q1=2,560.5、Q3=2,622.5、IQR=62。

### 5.4 性能比较分类表

| 比较项 | 分类 | 理由 |
|---|---|---|
| Relation 字段与测试语料 | COMPARABLE_WITH_CAVEAT | 同一冻结关系，但不是形式化等价证明 |
| Prove/verify 时间 | NOT_DIRECTLY_COMPARABLE | dev vs release，计时边界不同 |
| Setup 时间 | NOT_DIRECTLY_COMPARABLE | 电路专用 vs 通用 KZG；本地研究参数 |
| 结构计数 | NOT_DIRECTLY_COMPARABLE | 不同结构单位 |
| proof/VK/PK/SRS 大小 | COMPARABLE_WITH_CAVEAT | 可记录事实，格式与信任模型不同 |
| peak memory | NOT_MEASURED | 固定来源没有可比数据 |

## 6. 问题五：三套测试覆盖与安全边界

统一测试矩阵见 `SECURITY_TEST_MATRIX.csv`。关键差异如下：

| 类别 | Groth16 O2 | PLONK O2 | Halo2-derived O2 |
|---|---|---|---|
| V0–V7 | NOT_MEASURED_UNDER_P2_4_1_LABELS | PASS | PASS |
| F1 | PASS，prove-time 约束拒绝 | PASS，13 组约束/prove 拒绝 | PASS，13 组 MockProver 约束拒绝 |
| F2 | NOT_TRIGGERED | NOT_TRIGGERED | NOT_TRIGGERED |
| F3 | public input/wrong VK 拒绝 | 5 tamper + wrong VK | 5 tamper + wrong VK |
| F4 | `PASS_EXECUTION_RECOVERY_INTEGRATION` | `PASS_INTERFACE_SANITY` | `PASS_INTERFACE_SANITY` |
| 随机化 | 3 组正向 | 5 组符合冻结规范 | 5 组符合冻结规范 |

`SECURITY_TEST_MATRIX.csv` 新增 `evidence_scope` 字段，避免把三种覆盖深度写成相同：

| 系统 | F4 evidence_scope | 含义 |
|---|---|---|
| Groth16 O2 | `full_agent_execution_recovery_integration` | P2.3.2.3.1 的历史完整 Agent 执行恢复集成证据 |
| PLONK O2 | `interface_layer_binding_sanity` | P2.4.2 的接口层 `execution_link_tag` sanity |
| Halo2-derived O2 | `interface_layer_binding_sanity` | P2.4.3 的接口层 `execution_link_tag` sanity |

Groth16 F4 的历史证据来自固定 commit `29b5b08`：E2E-08b 篡改 `nullifier`、E2E-08c 篡改 `op_digest`，两者都用真实 Executor 私钥重新签名、通过 `verify_link_record()`，再调用真实 `executor.recover()` 并断言因绑定不一致被拒绝；E2E-08d 正常 LinkRecord 恢复成功。报告、测试输出、runner、P2.3.2.3.1 bridge 与底层 `o2_integration.py` 均已进入 `SOURCE_MANIFEST.json`。限制是：测试通过替换测试环境的 `journal.client.get_entry` 返回篡改后的 RESULT 注入数据，不是直接修改持久化 Journal 字节；因此它证明的是恢复路径绑定检查，不是 Journal 存储层被篡改后的端到端防护。

特别注意：

- Groth16 的 witness 不满足时，`Groth16::prove` 会内部 panic/abort；固定报告用 `catch_unwind` 归类为 prove 拒绝，不能写成“verifier 正常拒绝了一个无效 proof”。
- PLONK/Halo2 的 F1 主要通过约束不满足或 MockProver 拒绝体现，失败层次与 Groth16 不同。
- PLONK/Halo2 的 F4 没有重新运行完整 `recover()`，不能与 Groth16 的完整历史集成证据等同。
- 三套实现都不由此声称形式化 soundness、zero-knowledge 或匿名性。

## 7. Agent 安全应用场景分析

结合已有执行链 `Anchor Issuance → Proof → Verifier → Nullifier Consume → Provider Mutation → Journal → Receipt`，三套后端的适用面不同。

### 7.1 Groth16 O2：小证明、低验证负载、稳定关系

适合：

- Verifier 部署在边缘节点、移动端或资源受限服务；
- proof 网络传输频繁，192 B proof 和 632 B VK 有明显工程价值；
- relation / policy 长期稳定，可以接受每个电路重新 Setup；
- 授权服务需要最小化验证端资产。

代价：

- 电路专用 Setup 与可信性负担；
- relation 或约束更新后必须重新生成参数；
- 复杂状态或多次证明组合的结构扩展性弱于 Halo2 风格系统。

### 7.2 PLONK O2：通用参数复用、关系迭代友好的 KZG 路线

适合：

- 多条授权关系或多次 relation 迭代希望复用同一 KZG SRS；
- 服务端可以承担中等 proof 与 preprocessing 成本；
- 需要清晰的 vanilla gate / copy constraint 审计路径；
- 后续计划引入更多 polynomial/gate 级优化。

代价：

- 当前 proof 624 B、VK 704 B，较 Groth16 大；
- PK 大小未测；
- 当前 vanilla PLONK 无 lookup，Poseidon 成本直接反映为 gate 数；
- 本地 SRS 仍需替换为正式 ceremony 参数才能讨论生产部署。

### 7.3 Halo2-derived O2：复杂电路组织、状态化授权与递归研究入口

适合：

- Agent IAM 从单次授权走向多步状态、多 Agent、多 epoch 或复杂策略组合；
- 需要 fixed columns、selectors、copy constraints 组织复杂 witness 关系；
- 服务端 Prover、高结构表达力和后续递归组合研究优先于最小 proof；
- 希望在统一关系上研究行数、列数、selector 使用与布局优化。

代价：

- proof 2,580 B、VK 3,170 B、PK 17.30 MB，部署与分发成本更高；
- `unsafe_setup` 只是研究测试 SRS；
- 当前只是 Halo2-derived 架构，不是原版 Zcash Halo2 或未修改 PSE Halo2；
- 尚未实现递归、lookup 或生产可信参数加载。

### 7.4 对现有执行链的实际影响

- **证明生成成本**位于 Agent 在线授权关键路径，直接影响用户等待时间和并发容量。
- **proof 大小**影响 Verifier 请求体、跨服务传播、日志/收据附带证据的体积。
- **VK/PK/SRS 体积**影响部署包、服务启动、缓存、版本管理和密钥轮换。
- **Setup 模型**影响策略更新成本：电路专用 Setup 会把每次 relation 变更变成部署事件；通用 SRS 则把成本前移到参数 ceremony 与 SRS 分发。
- **执行链完整性**仍由 ExecutionLinkRecord、Journal、Receipt 等执行层机制承担；ZK proof 不自动证明 Provider 真实执行。

## 8. 最终必须回答的问题

### 8.1 三套实现的关系是否足以进入统一研究比较？

是。三套实现在同一 relation id、字段、顺序、Poseidon 参数、Policy v1 和测试语料上一致，可以进入统一研究比较。限定为 `RELATION_EQUIVALENT` 与 `scope=TESTED_CORPUS_ONLY`，不写成形式化等价证明。

### 8.2 哪些架构和产物差异已经有可靠证据？

可靠证据包括：

- R1CS / vanilla PLONK gates / Halo2 row-selector-copy 三种结构表达不同；
- 三套 proof、VK、PK/SRS 产物大小事实；
- Setup 类型不同：Groth16 电路专用，PLONK/Halo2 本地 KZG 通用 SRS；
- 测试失败层次不同：Groth16 prove-time constraint abort 与 PLONK/Halo2 约束/验证拒绝不同；
- Halo2-derived 的后端分类必须是 Midnight lineage，不是原版 Halo2。

### 8.3 哪些性能结论目前不能成立？

不能成立：

- 任何跨三套系统的 prove/verify/setup 性能排名；
- Halo2-derived 或 PLONK 比 Groth16 快的结论；
- 结构计数直接比较得出的“电路更小”结论；
- 产物字节大小直接折算的生产网络/存储成本排名；
- 基于本地研究 SRS 的生产参数成本推断。

### 8.4 当前结果中最值得深入研究的系统差异？

最值得研究的是 **“电路表达结构 × 参数复用模型 × 执行链部署成本”** 的耦合，而不是单次 prove 的快慢：

- Groth16 的小 proof 与电路专用 Setup 之间的取舍；
- PLONK 通用 SRS 对多 relation / 多版本策略部署的潜在价值；
- Halo2-derived 的 fixed/selector/copy 结构对复杂状态化授权和多次证明组合的扩展性；
- proof/VK/PK/SRS 体积如何进入 Agent IAM 的 Verifier、Provider、Journal、Receipt 部署链路。

### 8.5 是否应该进一步做统一 `release` 环境下的跨系统重新基准测试？

应该。当前数据足以支撑架构与工程代价比较，但不足以支撑论文实验章节的性能排名。

```text
UNIFIED_RELEASE_BENCHMARK_REQUIRED=YES
PAPER_ARCHITECTURE_COMPARISON_READY=YES
PAPER_PERFORMANCE_RANKING_READY=NO
```

建议的未来实验设计（本阶段不执行）：

1. 三套实现全部使用同一主机、同一 `release` profile、固定依赖与固定关系 id；
2. 使用同一 V0–V7 输入生成器和相同公开输入语义；
3. 每项至少 5 次独立测量，按进程串行执行，避免并发干扰；
4. 明确分开 Setup、Preprocessing/PK、VK、Prove、Verify、序列化与反序列化边界；
5. Setup 按信任模型分层报告：电路专用 Setup、通用 KZG SRS、研究测试 SRS 不混排；
6. 统一记录 proof/VK/PK/SRS 的序列化格式、压缩格式和字节数；
7. 记录 CPU、OS、Rust 版本、依赖 commit、profile、样本数、median/min/max/range/sample stddev/IQR；
8. 尝试采集 peak memory；不可测则写 `NOT_MEASURED`；
9. 禁止为了对齐排名改写任一冻结关系、删减约束或更换哈希；
10. 结果只回答“在明确定义的工程条件下成本如何”，不外推为形式化安全或普遍性能优势。

## 9. 阶段结论

P2.4.4 完成的是有证据约束的系统比较：它确认三套实现可以作为同一关系的三组工程证据，澄清了架构、产物、测试覆盖与 Setup 模型差异，并明确指出当前性能数据不能形成排行榜。

P2.4.4.1 进一步完成三项闭合：统一统计为 Tukey median-of-halves，补齐 Setup/PCS/Trust Model 元数据，并把 Groth16 F4 更正为有历史源码与测试输出支撑的 `PASS_EXECUTION_RECOVERY_INTEGRATION`。这不推翻 P2.4.4，而是把比较材料收口为统计规范统一、参数信任模型完整、历史系统证据可追溯的研究材料。

本阶段不修改任何冻结实现，不重跑三套证明系统，不评性能冠军，不进入 P2.4.5。提交推送后停止，等待独立审查。
