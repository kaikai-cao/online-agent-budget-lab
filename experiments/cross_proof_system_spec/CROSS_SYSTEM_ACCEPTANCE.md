# P2.4.1 — 跨证明系统关系一致性与比较接受规范

## 1. 适用范围

本文件给出 P2.4.2（PLONK）和 P2.4.3（Halo2）实现 O2 关系后的最低验收门槛，以及 P2.4.4 统一比较必须记录的指标口径。它不是性能结论，也不批准任何实现提前进入比较表。

**Relation Equivalence 与 Setup / Commitment Model 是两个独立评价维度。** 关系一致性只按维度一判定；Setup 模型差异只记录在维度二。Setup 模型不同不应自动导致关系不等价，也不应自动排除有效的同关系性能比较。

只有满足维度一全部关系一致性要求的实现，才可标记为 `RELATION_EQUIVALENT`。关系本身不满足的实现，必须按关系不等价状态分表展示；Setup / Commitment 模型字段另表或另列完整记录，不得用来解释关系不等价。

### 1.1 维度一：Relation Equivalence

只判断以下项目：

- 标量域语义；
- public inputs 的数量、顺序及含义；
- private witness 的语义；
- SHA256→Fr 外部编码；
- Poseidon 参数、ARK/MDS 来源和输入顺序；
- policy v1 约束；
- 所有承诺和输出之间的代数关系；
- 正向与负向测试向量结果。

允许状态固定为：

| 状态 | 含义 |
|---|---|
| `RELATION_EQUIVALENT` | 同一 O2 关系全部一致性测试通过 |
| `NON_EQUIVALENT_FIELD` | 标量域语义不一致 |
| `NON_EQUIVALENT_ENCODING` | SHA256→Fr 或十进制编码不一致 |
| `NON_EQUIVALENT_HASH` | Poseidon / ARK/MDS / 输入顺序不一致 |
| `NON_EQUIVALENT_CONSTRAINT` | 承诺、输出或 policy 约束被删减、替换或语义改变 |
| `NOT_VERIFIED` | 尚未验证，或验证证据不足 |

Setup 模型差异**不得**写入上述关系等价性判定。

### 1.2 维度二：Setup / Commitment Model

每个实现必须单独记录以下字段，字段名与 `TRUST_BOUNDARY.md` 保持一致：

| 字段 | 要求 |
|---|---|
| `proof_system` | 如 Groth16 / PLONK / Halo2 |
| `polynomial_commitment_scheme` | 记录实际使用的承诺后端；Halo2 不得预设 KZG 或 IPA |
| `setup_model` | circuit-specific / universal / transparent / 其他 |
| `setup_reusability` | 是否可跨电路复用，复用范围 |
| `trusted_setup_assumption` | 是否存在可信生成方；transparent 必须明确不是 trusted setup |
| `srs_source` | SRS 生成命令、参与方或透明生成来源 |
| `srs_size_or_degree` | SRS 规模、最大 degree 或 `NOT_PINNED` |
| `prover_preprocessing` | 证明方预处理步骤与成本 |
| `verification_key_generation` | VK 生成方式与是否绑定电路 |
| `parameter_generation_time` | 参数生成时间及其计时边界 |
| `parameter_artifact_size` | 参数产物大小，注明 compressed / uncompressed |

未知字段统一写 `NOT_MEASURED` 或 `NOT_PINNED`，不得猜测。

### 1.3 比较原则

1. Setup 模型不同，不自动导致关系不等价。
2. 只有关系本身通过一致性测试，才允许进入同一关系的性能比较。
3. Setup 时间必须与 Setup 模型一起报告，不能脱离模型单独解释。
4. Universal SRS 的生成成本、复用范围与电路专用 Setup 不得混为一谈。
5. Transparent Setup 不得被错误标注为 trusted setup。
6. Halo2 必须记录实际使用的多项式承诺后端，不得预设 KZG 或 IPA。
7. 如果某个实现改变了哈希、字段、约束或 witness 语义，必须单独标记关系不等价，而不能用 Setup 差异解释。

## 2. 固定测试向量

### 2.1 向量来源

所有向量由冻结关系在父提交 `29b5b08` 上计算，使用：

- `agent_iam_zkp_ac1::ac1_witness::valid_witness()`；
- `agent_iam_zkp_ac1_perf::opt_identity_direct::public_inputs_from_witness()`；
- Poseidon 与 SHA256→Fr 编码见 `POSEIDON_PARAMETERS.md`。

十进制值为 `Fr` 的 big-integer 十进制表示，与 `fr_dec()` 一致。

### 2.2 V0：base witness

| 字段 | 十进制值 |
|---|---:|
| `member_id` | `49252311852720668001947665612898192666658616196819747919651229104216010858301` |
| `group_id` | `35545830957431744277994220991482676034527229703847291353730237731462634782984` |
| `tenant_id` | `22230887147425487660118760686622438066939024920171162998638694107052298920539` |
| `provider_id` | `158014093694284794574346398909874394546203226628650884745013417459311892718` |
| `client_id` | `30940675756111905144197371933479799787810548755308896720036946868531645548680` |
| `identity_blinding` | `29` |
| `clearance` | `4` |
| `bit0` | `0` |
| `bit1` | `0` |
| `bit2` | `1` |
| `attribute_blinding` | `23` |
| `authorized_op` | `1` |
| `authorized_target` | `1` |
| `approval_digest_fr` | `10852394802783074298022496208918496808781156588705928732318451776472351918959` |
| `approval_nonce` | `5` |
| `holder_secret` | `7` |
| `holder_blinding` | `11` |
| `request_ref` | `48939468013293391482844614509675299167512733954278654775179593829189686782207` |
| `rho_req` | `13` |
| `rho_tag` | `17` |
| `anchor_tag` | `19` |
| `op` | `1` |
| `target` | `1` |

V0 期望 public inputs：

| public input | 十进制值 |
|---|---:|
| `approval_tag` | `51278181846776243334807717991175068824295335337265081388829589439094834728342` |
| `request_commit` | `22835942738640213285601192490249747775905422157222369946653009758879417934139` |
| `policy_version` | `1` |
| `op_digest` | `10439655672239939818366238022463774977943876575597387323538372974209247214525` |
| `nullifier` | `28936070096019674714197627523321572367718196377490227637056889378894457621844` |

### 2.3 变体定义

除表中列出的修改外，所有变体的其余 witness 字段与 V0 完全相同。

| 向量 | 相对 V0 的修改 |
|---|---|
| V1 `rho_req_plus1` | `rho_req = 14` |
| V2 `rho_tag_plus1` | `rho_tag = 18` |
| V3 `identity_blinding_plus1` | `identity_blinding = 30` |
| V4 `holder_secret_plus1` | `holder_secret = 8` |
| V5 `anchor_tag_plus1` | `anchor_tag = 20` |
| V6 `op2_authorized` | `authorized_op = 2`, `op = 2` |
| V7 `target2_authorized` | `authorized_target = 2`, `target = 2` |

V6 / V7 同时修改授权范围与实际操作/目标，因此仍是策略合法变体。若只改 `op` 而不改 `authorized_op`，应按策略负例 P-N06 拒绝。

### 2.4 变体期望 public inputs

| 向量 | `approval_tag` | `request_commit` | `policy_version` | `op_digest` | `nullifier` |
|---|---|---|---:|---|---|
| V1 | `37297471564620245768073167480405343315193939864185451937614709005636754319643` | `10118896164465172338132352637131528095262013809720868835091619117350776735209` | `1` | `40899816320170401317222038659741135592249287026800777016744734853868971594009` | `28936070096019674714197627523321572367718196377490227637056889378894457621844` |
| V2 | `18575312839500235263948087867131242120028996100945955591890907532885184335719` | `22835942738640213285601192490249747775905422157222369946653009758879417934139` | `1` | `10439655672239939818366238022463774977943876575597387323538372974209247214525` | `28936070096019674714197627523321572367718196377490227637056889378894457621844` |
| V3 | `19344627519379219648058975381208796238746458086910176100318872433122199729862` | `22835942738640213285601192490249747775905422157222369946653009758879417934139` | `1` | `10439655672239939818366238022463774977943876575597387323538372974209247214525` | `28936070096019674714197627523321572367718196377490227637056889378894457621844` |
| V4 | `39800158141153277917014312146677839206181015935910464696179430552705790991303` | `22835942738640213285601192490249747775905422157222369946653009758879417934139` | `1` | `10439655672239939818366238022463774977943876575597387323538372974209247214525` | `13050927333536168270387315634128438020004695149576176156281226468979721076952` |
| V5 | `51278181846776243334807717991175068824295335337265081388829589439094834728342` | `22835942738640213285601192490249747775905422157222369946653009758879417934139` | `1` | `24272005150921361349077621918040171967668120160174724919453298044650467081615` | `28936070096019674714197627523321572367718196377490227637056889378894457621844` |
| V6 | `37469690969340820703499479444564150354413157755403560787933618280090544521396` | `22835942738640213285601192490249747775905422157222369946653009758879417934139` | `1` | `23627838222527770436825096865111315281312466807486578991934007644319861034824` | `28936070096019674714197627523321572367718196377490227637056889378894457621844` |
| V7 | `48343900734384703213990584966587638642348080374784111795835538537826265345108` | `22835942738640213285601192490249747775905422157222369946653009758879417934139` | `1` | `52267485325284663232214572869066104831352958426293140986446880144421792311811` | `28936070096019674714197627523321572367718196377490227637056889378894457621844` |

每个 V0–V7 必须满足：

- witness 可构造；
- R1CS / 等价约束系统可满足；
- proof 可生成（若该系统的 API 允许从满足的约束系统生成 proof）；
- 使用对应 VK 与表中 public inputs 验证通过；
- 任一 public input 被篡改后验证失败。

## 3. 负例测试

### 3.1 失败层分类

| 层 | 名称 | 定义 | 记录字段 |
|---|---|---|---|
| F1 | witness / constraint satisfaction failure | 约束系统不可满足；没有合法 witness | `constraint_satisfied=false` |
| F2 | proof generation failure | witness 满足约束，但 prover 因实现 / 资源原因无法产出 proof | `constraint_satisfied=true, prove_ok=false` |
| F3 | cryptographic verification failure | proof 已产出，但验证在错误 public input、错误 VK 或篡改 proof 下失败 | `proof_produced=true, verify_ok=false` |
| F4 | encoding / binding failure | 电路外编码、Anchor、标签或执行链绑定不一致 | `relation_ok=true, binding_ok=false` |

Arkworks 0.5 的 `Groth16::prove` 在 R1CS 不满足时会内部 panic。冻结测试用 `catch_unwind` 记录为 F1，不把它误写成 F3。其他证明系统若采用不同 API，必须把实际失败层映射到这四类，不得统一写成 `verify_failed`。

### 3.2 最小负例集合

| 类别 | 负例 | 期望层 |
|---|---|---|
| 策略 | `clearance ∈ {2,6}`、位模式不一致、`op=3`、`target=4` | F1 |
| 授权范围 | `op != authorized_op`、`target != authorized_target` | F1 |
| 身份 | 修改 `member_id` / `group_id` / `tenant_id` / `provider_id` / `client_id` 而不重算 public inputs | F1 |
| 属性 | 修改 `clearance` 或 `attribute_blinding` 而不重算 `approval_tag` | F1 |
| holder | 修改 `holder_secret` / `holder_blinding` 而不重算 `approval_tag` / `nullifier` | F1 |
| 请求 | 修改 `request_ref` / `rho_req` 而不重算 public inputs | F1 |
| 标签 | 修改 `rho_tag` / `anchor_tag` 而不重算 public inputs | F1 |
| 公开输入 | 对合法 proof 篡改 5 个 public inputs 中任意一个 | F3 |
| VK / PK | 旧 VK 验新 proof、新 VK 验旧 proof | F3 |
| 编码 | 改变 SHA256 domain、字节序或 canonical JSON 字段集合 | F4 |
| 执行绑定 | 签名有效但 `nullifier` / `op_digest` 与 LinkRecord 不一致 | F4 |

若一个证明系统无法生成某类 proof（例如 witness 不满足时 API 直接拒绝），仍必须填写 `constraint_satisfied` 的独立判定结果。

## 4. 随机化正向要求

以下变化必须通过，且与 `O2_RELATION_SPEC.md` 第 8 节一致：

| 变化 | 不变字段 | 变化字段 |
|---|---|---|
| `identity_blinding + 1` | `request_commit`, `op_digest`, `nullifier` | `approval_tag` |
| `rho_tag + 1` | `request_commit`, `op_digest`, `nullifier` | `approval_tag` |
| `rho_req + 1` | `nullifier` | `request_commit`, `approval_tag`, `op_digest` |
| `anchor_tag + 1` | `approval_tag`, `request_commit`, `nullifier` | `op_digest` |
| `holder_secret + 1` | `request_commit`, `op_digest` | `approval_tag`, `nullifier` |

这些要求只验证构造行为，不作为匿名性或不可关联性结论。

## 5. 统一比较指标口径

P2.4.4 的每个实现必须填写下列字段；缺失值写 `NOT_MEASURED`，不得填 0。

| 类别 | 字段 | 要求 |
|---|---|---|
| 关系 | `relation_id` | 必须为 `p2-3-2-2-b-ac1-identity-direct-v1` 或显式 `NON_EQUIVALENT_*` |
| 关系 | `equivalence_status` | `RELATION_EQUIVALENT` / `NON_EQUIVALENT_FIELD` / `NON_EQUIVALENT_ENCODING` / `NON_EQUIVALENT_HASH` / `NON_EQUIVALENT_CONSTRAINT` / `NOT_VERIFIED`；不得包含 Setup 模型差异 |
| 结构 | constraint / row 数量 | 必须说明统计口径：R1CS constraints、Halo2 rows、PLONK gates 等不可直接混写 |
| 结构 | public input 数量 | 必须为 5 |
| 结构 | proof size | 序列化后的字节数，注明 compressed / uncompressed |
| 结构 | PK size | 序列化字节数 |
| 结构 | VK size | 序列化字节数 |
| 性能 | setup time | 明确计时边界；Groth16 采用 B.1.1 纯 setup 口径 |
| 性能 | prove time | 至少 5 次，记录 median / min / max / range / sample stddev / IQR |
| 性能 | verify time | 至少 5 次，同样记录离散统计 |
| 性能 | peak memory | 记录采样工具与口径；不可用时 `NOT_MEASURED` |
| 性能 | circuit compile / init time | 与 setup 分开记录 |
| 方法 | 样本数 | 每个指标独立样本数 |
| 方法 | 统计方法 | median、min、max、range、sample stddev (n-1)、Tukey median-of-halves IQR |
| 方法 | 运行环境 | CPU、OS、Rust/库版本、build profile、是否串行 |
| Setup | `proof_system` | 实际证明系统名称 |
| Setup | `polynomial_commitment_scheme` | 实际承诺后端；未知写 `NOT_PINNED` |
| Setup | `setup_model` | circuit-specific / universal / transparent / 其他 |
| Setup | `setup_reusability` | 是否可跨电路复用，复用范围 |
| Setup | `trusted_setup_assumption` | 是否存在可信生成方；transparent 不得记为 trusted |
| Setup | `srs_source` | SRS 来源或透明生成来源 |
| Setup | `srs_size_or_degree` | SRS 规模或最大 degree；未知写 `NOT_PINNED` |
| Setup | `prover_preprocessing` | 证明方预处理步骤与成本 |
| Setup | `verification_key_generation` | VK 生成方式及是否绑定电路 |
| Setup | `parameter_generation_time` | 参数生成时间；必须与模型一起报告 |
| Setup | `parameter_artifact_size` | 参数产物大小，注明压缩口径 |
| 哈希 | Poseidon / 编码配置 | 与 `POSEIDON_PARAMETERS.md` 对照，差异必须显式列出 |

不得把不同结构口径（例如 R1CS constraints 与 Halo2 rows）直接放在同一数字列中解释为“约束更少”。如需同表，必须使用单独列并注明不可直接比较。

### 5.1 示例：同一关系、不同 Setup 模型的比较表结构

下表只是规范结构示例，不代表 PLONK / Halo2 已实现或已通过关系验收。

| Implementation | Relation status | Commitment scheme | Setup model      | SRS reusable | Relation benchmark eligible |
| -------------- | --------------- | ----------------- | ---------------- | ------------ | --------------------------- |
| Groth16 O2     | 待验收             | 待记录               | Circuit-specific | No           | 通过关系验收后                     |
| PLONK O2       | 待实现             | 待记录               | 待确认              | 待确认          | 通过关系验收后                     |
| Halo2 O2       | 待实现             | 待记录               | 待确认              | 待确认          | 通过关系验收后                     |

`Relation status` 只填写维度一的允许状态；`Setup model` / `Commitment scheme` / `SRS reusable` 只填写维度二字段。即使三行 Setup model 不同，只要关系状态均为 `RELATION_EQUIVALENT`，仍可进入同一关系的性能比较。

## 6. Groth16 O2 历史基线

以下数字来自冻结 Groth16 O2 实验，作为 P2.4.4 的参考基线，不是跨系统结论：

| 指标 | 值 | 来源与口径 |
|---|---:|---|
| constraints | `8455` | B 阶段 O2 R1CS `structural_counts()` |
| public inputs | `5` | 冻结顺序 |
| proof size | `192 B` | B 阶段 compressed proof |
| PK size | `2,819,664 B` | B 阶段 compressed PK |
| VK size | `632 B` | B 阶段 compressed VK |
| setup median | `2594 ms` | B.1.1 纯 `generate_random_parameters_with_reduction`，5 次独立 seed |
| setup min / max | `2545 / 2635 ms` | 同上 |
| setup sample stddev | `34.066 ms` | 同上 |
| setup IQR | `62.000 ms` | 同上 |
| prove median | `1765 ms` | B 原始 benchmark，5 次测量 |
| prove min / max | `1762 / 1783 ms` | 同上 |
| prove sample stddev | `10.644 ms` | 同上 |
| prove IQR | `20.000 ms` | 同上 |
| verify median | `53 ms` | B 原始 benchmark，5 次测量 |
| verify min / max | `49 / 56 ms` | 同上 |
| verify sample stddev | `3.000 ms` | 同上 |
| verify IQR | `5.500 ms` | 同上 |
| peak memory | `NOT_MEASURED` | 冻结阶段未统一采样 |
| circuit compile / init | `NOT_MEASURED` | 冻结阶段未独立计时 |

不得混用以下三组 setup 数据：

- B 原始 setup：每变体一次测量后复制五行；
- B.1 setup：计时包含 PK/VK 序列化统计；
- B.1.1 setup：只含纯 Groth16 setup 调用，正式口径。

## 7. 接受清单

P2.4.2 / P2.4.3 的实现只有全部满足以下条件才算关系通过：

- [ ] `relation_id` 一致；
- [ ] 5 个 public inputs 名称、顺序、编码一致；
- [ ] 23 个 witness 语义逐项可映射；
- [ ] O2 不计算独立 `identity_commit`；
- [ ] Poseidon 配置、domain、输入顺序、squeeze 规则一致；
- [ ] V0–V7 全部约束满足、proof 生成、验证通过；
- [ ] 每个 V0–V7 的 public input 篡改导致 F3 失败；
- [ ] 所有策略负例落入 F1；
- [ ] 授权范围不一致落入 F1；
- [ ] 签名有效但绑定错误的执行链负例落入 F4；
- [ ] 旧 VK / 新 proof 与新 VK / 旧 proof 双向拒绝；
- [ ] 每组性能数据注明样本数、统计方法与计时边界；
- [ ] `equivalence_status` 未写入 Setup 模型差异；
- [ ] Setup / Commitment Model 字段单独记录，未知值写 `NOT_MEASURED` / `NOT_PINNED`；
- [ ] 不同 Setup 模型未被误判为关系不等价；
- [ ] 未声称形式化匿名性、不可关联性、Provider 执行证明或跨系统普遍性能优势。

通过只意味着可以进入 P2.4.4 的统一测量与比较，不意味着论文结论成立或生产可用。
