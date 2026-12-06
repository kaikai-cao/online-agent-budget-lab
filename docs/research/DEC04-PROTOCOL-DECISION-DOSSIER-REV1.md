# P2.5.1-R5.1.8 — DEC04 Protocol Decision Dossier（REV1，按独立审查意见修订）

> 本文件是对 2026-12-06 会话中给出的 DEC04 草案（草案原文备份于 `D:/Research/_scratch/DEC04-dossier-original.md`）的**文字修订版**。
> 修订范围**仅限本 Dossier**：不修改任何规范源码、不进入 B6-C、不裁决 DEC01/DEC02/DEC03。
> 按用户"推送一下"指令，本文件从固定基线分出独立文档分支 `p2-5-1-r5-1-8-dec04-dossier-rev1` 提交；除此之外未改动任何源码或既有文档。
> 唯一证据源仍为固定提交 `da09731f45790ba15b53268ab7c41e8c9c51ff8f`；本版未引入新的协议字段、新的签名规则或新的验证逻辑。

---

## 1. 固定基线与只读门禁结果

```text
[VERIFIED] 发布仓：D:/Research/_publish/online-agent-budget-lab
[VERIFIED] origin：https://github.com/kaikai-cao/online-agent-budget-lab.git
[VERIFIED] 固定基线：da09731f45790ba15b53268ab7c41e8c9c51ff8f（cat-file -t = commit）
[VERIFIED] Tree：e74f1f92d656f4698dcfe491c9f6afc69793cb18
[VERIFIED] 提交信息：test(iam): add independent joint decision golden vector
[VERIFIED] 修订时发布仓 status：clean；未触碰任何既有分支/worktree；
           全程仅用 git show <commit>:<path> / git grep <commit> 读取规范原文
[VERIFIED] 本版唯一新增文件为本 Dossier（首次生成于 D:/Research/_publish/，后提交至本分支 docs/research/），未改动任何既有文件
```

门禁结论：**PASS**。七份规范全部存在于固定提交树中。独立审查对固定提交、Tree、R3.2.5 作废声明、R3.2.6 完整 JD 双签名要求、digest 派生语义、`actor_key_id` 解析路径、R3.2.10-R1 候选/最终判定分离均给出 `VERIFIED`；本地工作区状态由 Workbuddy 报告，未经审查方独立复现，仍标为 `REPORTED`。

## 2. 规范证据清单（均为固定提交实读）

| 文档 | 目标状态（均非实现/非审查通过） | 关键行号 |
|---|---|---|
| R3.2.4 | `READY_FOR_R3_2_4_INDEPENDENT_REVIEW`，纯协议设计修订 | §4.1.1:130-148；§4.3.1:271-283；§4.2:177-267；§5.1:336-345；§5.5:398；§12.2:762-803；§12.3:805-817 |
| R3.2.5 | `READY_FOR_R3_2_5_INDEPENDENT_REVIEW` | §7.1:304（作废声明）；§7.2:306（14 字段） |
| R3.2.6 | `READY_FOR_R3_2_6_INDEPENDENT_REVIEW` | §6.2:241-268；§6.5:304-309；§6.6:311-320；§7.1:338-340；§7.2:342-363；§7.3:365-382；§7.4:384-394；§7.5:396-412；§7.6:414-422；§7.7:424-429；§11:648-678；§12:682-686 |
| R3.2.7 | `READY_FOR_R3_2_7_INDEPENDENT_REVIEW` | §1.2:34；§7.1:425；§7.7:505；§11:809 |
| R3.2.8 | `READY_FOR_R3_2_8_INDEPENDENT_REVIEW` | §1.2:36；§7.7:531；§11:902 |
| R3.2.9 | `READY_FOR_R3_2_9_INDEPENDENT_REVIEW` | §1.2:35；§7.1:281；§7.6:303；§7.7:305 |
| R3.2.10 | `READY_FOR_R3_2_10_INDEPENDENT_REVIEW` | §1.2:33；§3.1:68-86 |
| R3.2.10-R1 | `READY_FOR_R3_2_10_R1_INDEPENDENT_REVIEW` | §1:18-31；§2:31-52；§4:74-101；§8:158-161 |

全部为 `ARCH` 设计层，`TEST-RUN` 为空；R3.2.10-R1:161 明示候选扫描、最终判定、阶段装配均为 `TODO`。

## 3. R3.2.4 / R3.2.6 冲突表

| # | 冲突点 | R3.2.4 旧表述 | R3.2.6+ 权威表述 | VERIFIED 证据 |
|---|---|---|---|---|
| C1 | digest 能否验签 | §4.3.1:281 `joint_decision_digest 用决定者公钥验签通过` | R3.2.5 §7.1:304 **明确"在本轮作废"**；R3.2.6 §7.1:340"是 SHA-256 摘要，不是签名，不是可验签对象"；§7.6:419"**不得把 digest 交给任何验签函数**" | 行号原文已核 |
| C2 | COMMIT 是否携带完整 JD | §4.1.1:130-148 仅有 `joint_decision_digest` + `decided_by`/`key_id`/时间字段，无 JD 对象 | §7.7:426"**必须携带完整 JointDecision 对象（含两签名）作为 payload 字段 `joint_decision`**……不得仅携带无法解析的 digest"；§7.6:422"COMMIT 携带完整 `jd_full_bytes`" | 行号原文已核 |
| C3 | E3 顶层槽位 | §12.2:793 / §12.3:811 列 `joint_decision_digest` | §11.2:665 列 **`joint_decision`**（8 槽位之一）；§11.1:654"对象 14 → 16 字段"；R3.2.7:809 / R3.2.8:902 / R3.2.9:672 一致 | 行号原文已核 |
| C4 | 字段数 | 无完整对象（仅 digest） | R3.2.5 §7.2:306 为 14；R3.2.6 §7.2:342-363 为 **16**（+`actor_id`/`actor_key_id`），R3.2.7/8/9 继承 | 行号原文已核 |
| C5 | `key_id` 语义 | §4.1.1:142"信任根已知 key"；§4.3.1:282 仅查已知且未撤销 | §7.4:393"E2 `key_id` **必须**等于 JD 字段 11 `actor_key_id`，`decided_by` **必须**等于字段 12 `decider_id`……两者是**同一标识**……验签始终以 `actor_key_id` 查表为准，COMMIT `key_id` 仅作一致性守卫，不独立指向另一把公钥" | 行号原文已核；层级拆分见 §4.1 |
| C6 | 决定者身份来源 | §4.3.1:280 `decided_by ∈ 决定者集合`（声明值检查） | §7.6:417"主体身份来自验签成功的信任根映射，**不是** `decider_id` 声明（S35）" | 行号原文已核 |
| C7 | 签名覆盖消息 | §4.1.1:140"决定者签名，激活主体转签确认"（未定义消息） | §7.3:371-377 精确公式；§7.3:380 转签覆盖 `unsigned + decision_signature`、**不含字段 15 自身** | 行号原文已核 |
| C8 | 最终判定顺序 | §4.2:177-267 阶段 1–7 一次完成 | R3.2.10-R1 §1:18-31/§4:90-101 候选清点与最终判定分离；候选**不得**输出 `VALID_COMMIT_PRESENT`；八项条件全过才可输出 | 行号原文已核 |

## 4. COMMIT / E2 / E3 / JointDecision 字段来源矩阵

分类：**P**=原始持久化输入，**D**=从完整签名对象派生，**M**=镜像/一致性守卫，**R**=运行时计算不持久化。

| 字段 | COMMIT | E2 | E3 | JD | 来源/派生规则 | 一致性检查 |
|---|---|---|---|---|---|---|
| `activation_id` | P §4.1.1:134 | P | R(引用) | P 字段3 | 激活主体输入 | 四方精确相等；仅 `==` 比较，禁排序 |
| `activation_sequence` | P :135 | P | R(引用) | P 字段4 | 激活主体输入 | 四方精确相等 + 阶段6单调 |
| `config_version` | P :136 | P | R(引用) | P 字段5 | ADMIN 清单 | 四方精确相等 + ≥min_base |
| `service_config_digest` | P :137 | P | 经 JD/引用 | P 字段6 | 清单签名 | JD元组 == COMMIT `config_content_identity` |
| `executor_config_digest` | P :138 | P | 经 JD/引用 | P 字段7 | 清单签名 | 同上 |
| `manifest_digest` | P :139 | P | 经 JD/引用 | P 字段8 | 清单签名 | 同上 |
| `joint_decision` | **P（完整16字段对象）§7.7:426** | 经 JD | **P 槽位 §11.2:665** | 自身 | COMMIT 携带，B6-B 验签 | 16 字段 strict decode + 双签名 |
| `joint_decision_digest` | **D（从 JD 派生）** | R(引用) | R :671"派生不计入" | **D §7.3:371** | `SHA256(DOMAIN_JOINT_DECISION||jd_unsigned_bytes)` | 与 JD 重算、Witness 字段10、SERVING_ADMITTED 按重算摘要原始字节比较；**不是签名对象** |
| `decider_id` | 经 JD | 经 JD | 经 JD | P 字段12 | 决定文档 | 与验签成功的信任根映射一致（非声明） |
| `decider_key_id` | 经 JD | 经 JD | 经 JD | P 字段13 | 决定文档 | 精确查 `decider_keys`，purpose=`decision` |
| `decided_by` | **P（COMMIT payload 字段实例）§4.1.1:141** | **P（E2 Activation State 字段实例）§12.2:782** | 经 JD | = JD 字段12（受签名保护） | 两处独立字段实例，均来自决定文档 | **M 守卫**：三方比较详见 §4.1；主体身份以验签成功映射为准 |
| `key_id` | **P（COMMIT payload 字段实例）§4.1.1:142** | **P（E2 Activation State 字段实例）§12.2:783** | 经 JD | = JD 字段11 `actor_key_id`（受签名保护） | 两处独立字段实例 | **M 守卫**：三方比较详见 §4.1；**不是第二把密钥，也不是公钥解析入口** |
| `actor_key_id` | 经 JD | 经 JD | 经 JD | P 字段11 | 决定文档 | **真正验签入口**：精确查 `actor_keys`，purpose=`activation_confirmation` §7.4:388-392 |
| `actor_id` | 经 JD | 经 JD | 经 JD | P 字段10 | 决定文档 | `== actor_keys[actor_key_id].actor_id` §7.4:391 |
| `not_before`/`expiry` | P :143 | P :784-785 | — | — | 决定者输入 | `not_before < expiry`；密钥记录有效期另查 §7.4:390 |
| `revocation_epoch` | P(可选) :144 | P :786 | — | — | ADMIN/决定者 | 缺省 0；撤销优先 §7.4:394 |
| `durability_level` | P :145 | — | P :665 | — | 激活主体声明 | ∈{0,1,2,3,4}；**非持久性证明** :398 |
| `commit_record_digest` | D(帧派生) | R(引用) | P :665 | — | `H(DOMAIN_RECORD||record_core)` §5.1:339-344 | 不可变派生；被 Witness 字段9/事件引用 |
| `commit_state` | — | — | P :665 | — | 激活主体 §4.3.1 | 状态判定，不进 payload |
| `confirmed_record_digest` | **禁止** :146 | — | P :665 | — | 见证服务镜像 §4.1.2:159 | **DEC03 未裁决，本阶段不定义镜像等式** |
| `witness_counter`(外层) | **禁止** :146 | — | M :665 | — | 内层字段8 的派生镜像 §11.1:656 | **DEC03 未裁决**；本阶段仅确认来源为内层已签字段 |
| `witness_receipt` | **禁止** :146 | — | P :665 | — | WITNESS_ACK payload 原文字节 §6.5:306 | 外层镜像与内层逐字节相等 §6.6:318 |

### 4.1 三方字段绑定表（COMMIT / E2 / JointDecision）

> 修订说明（回应审查问题二）：草案曾把 `key_id` / `decided_by` 同时列为两处原始输入并概括为"同一语义值实例"，容易被误读为同一个变量的三份拷贝。三者实际是**不同层级的独立字段实例**，必须分别存在、分别检查；不得以 E2 检查通过替代 COMMIT 字段检查，也不得以任一声明值替代验签来源。本表**不新增协议字段**，仅澄清已有字段的层级与来源。

| 字段 | COMMIT payload 字段实例 | E2 Activation State 字段实例 | JointDecision 受签名保护字段 | 验证规则 |
|---|---|---|---|---|
| `key_id` | R3.2.4 §4.1.1:142 必需 string（旧表述"信任根已知 key"）；方案 A 下仅作一致性守卫字段实例 | R3.2.4 §12.2:783 原始持久化字段，可轮换 | 字段 11 `actor_key_id`（opaque UTF-8，受 digest 与双签名覆盖） | 按 R3.2.6 §7.4 步 6 比较：E2 `key_id == JD.actor_key_id`，COMMIT `key_id` 亦须与 `JD.actor_key_id` 一致；**公钥只由 `actor_key_id → actor_keys` 精确解析**，禁止用 COMMIT/E2 `key_id` 查公钥、按 `actor_id` 模糊匹配、自动择一或回退 |
| `decided_by` | R3.2.4 §4.1.1:141 必需 string | R3.2.4 §12.2:782 原始持久化字段 | 字段 12 `decider_id`（受 digest 与双签名覆盖） | 按 R3.2.6 §7.4 步 6 比较：E2 `decided_by == JD.decider_id`，COMMIT `decided_by` 亦须与 `JD.decider_id` 一致；**决定者主体身份以 `decider_key_id` 验签成功的 Trust Root 映射为准**，不以任一 `decided_by` 声明值为准 |

补充边界：

1. COMMIT payload 中的字段实例与 E2 Activation State 中的字段实例各自独立持久化，均保留原有类型/约束；R3.2.6 §7.7 只替换 JointDecision 相关字段模型与旧验证步骤，不重写 R3.2.4 其余业务约束。
2. 查找语义只属于 JD 受签名字段：`actor_key_id → actor_keys`（purpose=`activation_confirmation`）、`decider_key_id → decider_keys`（purpose=`decision`）。COMMIT/E2 的 `key_id`、`decided_by` **只有比较语义，没有查找语义**。
3. 三者比较通过后仍需各自完成 §7.6 步骤 2–3 的验签与 Trust Root 检查；比较相等本身不构成身份或授权证明。

### 4.2 按字段类型的精确相等规则

> 修订说明（回应审查问题三）：草案称"逐字节相等"过于宽泛，会提前绑定 DEC01/DEC02 的物理序列化选择。各字段按规范类型执行**精确相等比较**，规则如下；禁止自动择一、隐式转换、截断、Unicode 归一化、大小写转换或模糊匹配。

| 字段类型 | 典型字段 | 精确比较规则 |
|---|---|---|
| opaque UTF-8 字符串 | `activation_id`、`decision_id`、`decision_policy_id`、`actor_id`、`actor_key_id`、`decider_id`、`decider_key_id`、`key_id`、`decided_by` | 按规范规定的精确字符串语义比较其 UTF-8 字节序列；不做大小写转换、不做 Unicode 归一化、不裁剪空白、不做前缀/后缀匹配；`activation_id` 继续遵守"仅 `==` 比较、禁排序"（§7.2:305） |
| uint64 BE / int64 BE / uint8 enum | `activation_sequence`、`config_version`、`epoch`、`sequence`、`not_before`、`expiry`、`revocation_epoch`、`witness_counter`、`decision`、`durability_level` | 按解析后的整数值比较；禁止按原始字节串或格式化文本比较 |
| raw 32 字节摘要 | `service_config_digest`、`executor_config_digest`、`manifest_digest`、`commit_record_digest`、`confirmed_record_digest` | 按完整 32 字节原始字节比较 |
| 派生 32 字节摘要 | `joint_decision_digest` | 先按 §7.3 canonical 公式从 `jd_unsigned_bytes` 重算，再与引用值按完整原始字节比较；不得直接采信声明值，不得对 digest 调用验签函数 |
| 64 字节 Ed25519 签名 | `decision_signature`、`activation_confirmation_signature`、Writer 外层签名 | 按完整 64 字节原始字节比较；验签只作用于规范定义的签名输入消息，不作用于签名自身 |
| 内嵌 JointDecision 对象 | `joint_decision` | 先按自身 canonical 规则严格解析（16 TLV、字段顺序 1→16、长度前缀 `u32be`、未知字段 fail closed）并按 §7.6 步骤 2–3 完成双验签，再在各层间比较对应字段；不得把对象当作不透明字节串只比 digest |

以上均为精确相等，不引入排序、范围近似或部分匹配；实例数与计数口径沿用 §11.2，本表不改变任何持久化字段总数。

## 5. 推荐决议（方案 A：R3.2.6 语义优先，完整 JD 入 COMMIT）

```text
[REPORTED] 决议要点：
① COMMIT payload 必含完整 16 字段 JointDecision 对象（字段 joint_decision），
   joint_decision_digest 仅为其 unsigned bytes 的派生比较值，不是独立签名对象。
② E2 保留 key_id / decided_by 作为一致性守卫，与 JD.actor_key_id / JD.decider_id 比较；
   激活确认公钥只经 actor_key_id → actor_keys 精确解析，不用 COMMIT key_id 取公钥。
③ E3 顶层槽位由 joint_decision_digest 改为 joint_decision 对象；digest 标为派生不持久化。
④ 决定者身份以验签成功的信任根映射为准，不以 decider_id 声明为准。
⑤ 最终 COMMIT 有效性仍由 R3.2.10-R1 候选清点 + 阶段一全过 + 最终判定给出，
   B6-C 不得直接输出 VALID_COMMIT_PRESENT。
```

逐项说明：

1. **字段结构**：COMMIT payload = R3.2.4 §4.1.1 业务字段 + `joint_decision`(16 字段)；`joint_decision_digest` 为派生镜像。
2. **字段来源**：见第 4 节矩阵、§4.1 三方绑定表与 §4.2 类型比较规则；原始输入只来自 COMMIT/JD/E2，digest/digest 链为派生。
3. **完整对象与派生值**：唯一权威输入是 `jd_unsigned_bytes`；digest 与两签名均由它派生（后者另含字段16），任一对象被替换即失配 §7.6:422。
4. **重复字段一致性（按类型精确比较）**：`activation_id`/`activation_sequence`/`config_version`/三个配置摘要/`joint_decision_digest`/`key_id`/`decided_by` 在 COMMIT、E2、E4* 与 JD 间为受约束的对应字段，按 §4.2 规定执行**精确相等比较**：固定长度摘要与签名按原始字节比较，整数按解析后的数值比较，opaque 字符串按规范规定的精确字符串语义比较，内嵌 JointDecision 先严格解析验签再比较对应字段。禁止自动择一、隐式转换或模糊匹配；该表述不提前绑定 DEC01/DEC02 的物理序列化格式。
5. **签名覆盖范围**：Decider = `DOMAIN_JOINT_DECISION||unsigned`；Actor = `DOMAIN_SIGNATURE||unsigned||TLV16||decision_signature`；Writer = `DOMAIN_SIGNATURE||frame_body_without_signature`；`jd_full_bytes` 不作任何签名输入 §7.3:382。
6. **Trust Root 解析路径**：`decider_key_id → decider_keys` (purpose=`decision`)；`actor_key_id → actor_keys` (purpose=`activation_confirmation`)；两表分离、不回退、不按名字模糊查 §7.4/§7.5。
7. **向后兼容影响**：R3.2.4 §4.1.1 字段表与 §12.2/§12.3 槽位需勘误；B1–B6-B.1 已有实现无数据结构改动，仅 B6-C 新增解析层。
8. **对 DEC01 影响**：COMMIT payload 的物理序列化须为完整 JD 对象预留内嵌字段（含两签名），不能只序列化 digest。
9. **对 DEC02 影响**：payload 层 TLV 规则须明确覆盖内嵌 JD 对象字段；**不得**直接套用 Receipt v2 或 JD 自身的 TLV 规则，除非 DEC02 明确裁决同层。
10. **对 B6-C 顺序影响（严格沿用 R3.2.6 §7.6，不重新设计顺序）**：
    1. 解析 JointDecision 全部 16 字段；缺失/超长/空值/未知字段 → `JOINT_DECISION_FIELD_INVALID`；
    2. 由 `decider_key_id` 查 `decider_keys`（未撤销/有效）验 `decision_signature`；主体身份来自验签成功的信任根映射，**不是** `decider_id` 声明（S35）；
    3. 按 §7.4 解析 `actor_key_id` 并验 `activation_confirmation_signature`，**同时**执行 COMMIT `key_id` / `decided_by` 一致性守卫；
    4. 重算 `joint_decision_digest`，与 COMMIT payload、Witness Receipt 字段 10、SERVING_ADMITTED 引用逐字节比较；**不得**把 digest 交给任何验签函数；
    5. 检查 `decision == ACTIVATE`、`activation_sequence`/`config_version` 与 COMMIT 相等、三个配置摘要与 COMMIT `config_content_identity` 逐项相等；
    6. 执行单调性与重放检查（沿用 R3.2.4 §4.2 阶段 6）。

    **顺序纪律**：第 3 步与第 4 步不得交换。B6-C 只负责单个 COMMIT 的解析、密码学调用与语义绑定，**不得**越过 R3.2.10-R1 的阶段一完整检查直接输出 `VALID_COMMIT_PRESENT`。

**必须逐项列出的替代关系**：

| 被替代原文 | 新规则权威来源 | 替代后保留的约束 | 需同步修订章节 |
|---|---|---|---|
| R3.2.4 §4.3.1 step 7:281"digest 验签" | R3.2.5 §7.1:304 作废声明 + R3.2.6 §7.1/§7.6 step4 | step 1–6、8–9 全部保留 | R3.2.4 §4.3.1 |
| R3.2.4 §4.1.1:130-148 字段表（无 JD 对象） | R3.2.6 §7.7:426 | 业务字段类型/约束/禁止字段保留 | R3.2.4 §4.1.1 |
| R3.2.4 §12.2:793 / §12.3:811 E3 槽位 `joint_decision_digest` | R3.2.6 §11.1:654 / §11.2:665 | 8 槽位总数不变，仅替换槽位名 | R3.2.4 §12.2、§12.3 |

## 6. 替代方案及拒绝理由

- **方案 B（保留 R3.2.4 扁平表，COMMIT 只带 digest，JD 另行传递）** — **拒绝**。违反 §7.7:426"不得仅携带无法解析的 digest"；§7.1 证明 digest 不是签名对象，只比 digest 无法证明双签名有效；与 R3.2.7/8/9 继承的 H4 冲突；不满足验收重点 1。
- **方案 C（携带完整 JD，但移除 E2 的 key_id/decided_by，全部从 JD 派生）** — **拒绝**。§7.4:393 明确这两个字段是"一致性守卫"且必须存在并比较；移除会失去"声明值 vs 验签来源"的交叉检查（S35），破坏验收重点 3。

### 6.1 独立审查认可的核心决议（本版保持不变）

以下八项为独立审查明确的认可范围，本版修订**不改变**其中任何一项：

1. COMMIT 必须携带完整的 16 字段 JointDecision 对象，包含两份签名。
2. `joint_decision_digest` 从 JD 的 canonical unsigned bytes 派生，不是签名对象。
3. 不允许对 digest 调用验签函数。
4. 决定者签名通过 `decider_key_id → decider_keys` 验证。
5. 激活主体签名通过 `actor_key_id → actor_keys` 验证。
6. COMMIT / E2 的 `key_id` 与 JD `actor_key_id` 的绑定按 R3.2.6 §7.4 执行；`key_id` 不能替代真正的 Trust Root 公钥解析入口。
7. COMMIT / E2 的 `decided_by` 与 JD `decider_id` 按规范执行一致性检查；决定者身份以验证成功的 Trust Root 映射为准。
8. B6-C 只完成其负责的 COMMIT 解析、密码学调用和语义绑定，不代表整个配置层已经有效。

## 7. 签名与 Trust Root 验证边界（三项验收重点闭合）

```text
[VERIFIED] 重点1 — R3.2.6 §7.7:426："COMMIT 必须携带完整 JointDecision 对象（含两签名）……
           不得仅携带无法解析的 digest"；§7.6:422"COMMIT 携带完整 jd_full_bytes"；
           R3.2.7:505 / R3.2.8:531 / R3.2.9:305 一致继承。
[VERIFIED] 重点2 — R3.2.6 §7.1:340 digest"不是签名，不是可验签对象"；
           §7.3:371 派生公式；§7.6:419"不得把 digest 交给任何验签函数"；
           R3.2.5 §7.1:304 已作废 R3.2.4 旧 step 7。
[VERIFIED] 重点3 — R3.2.6 §7.4:393 key_id==actor_key_id、decided_by==decider_id 为同一标识守卫；
           §7.4:388-392 真正公钥经 actor_key_id → actor_keys 精确解析（purpose/撤销/有效期/actor_id）；
           §7.4:389"不得回退到 decider_key_id/COMMIT key_id"；§12:686 签名主体只由信任根映射确定。
```

## 8. 安全性检查结果

| 检查 | 结论 | 依据 |
|---|---|---|
| 只比 digest 不验完整 JD 双签名的路径 | 不存在（方案 A 强制完整对象验签） | §7.7:426、§7.6:422 |
| 用 COMMIT `key_id` 替代 `actor_key_id` 取公钥 | 禁止，仅作守卫（三层实例见 §4.1） | §7.4:389/393 |
| `decided_by` 仅凭声明值 | 禁止，须验签成功映射 | §7.6:417、S35 |
| COMMIT 与 JD activation/config 不一致 | 禁止，按 §4.2 类型规则精确相等 | §7.6:420 |
| 未知字段静默忽略 | 禁止，fail closed | §7.3:381、R3.2.4:148 |
| 字段重复/替换致签名对象与业务字段分叉 | 禁止，绑定闭合证明 | §7.6:422、`DUPLICATE_CONTENT_MISMATCH`/`FORK_AT_SEQUENCE` |
| 确定性：唯一权威来源 | `jd_unsigned_bytes` 唯一；R3.2.4 与 R3.2.6 冲突项已裁定 | §7.3/§7.6 |
| 区分输入缺失/格式错误/语义冲突 | 由不同错误码区分（`MISSING_*`/`*_FIELD_INVALID`/`*_MISMATCH`） | R3.2.4 §4.3.1、§7.6 |

## 9–12. 对其他决策与 B6-C 接口的影响

- **DEC01**：须先冻结"COMMIT payload 携带完整 JD 对象"的字段模型，否则物理序列化 Format 会在 DEC04 变更后返工。
- **DEC02**：须明确 payload 层 TLV 的适用层级；内嵌 JD 的 `uint32 BE` 规则属 JD 对象层，不自动外推到 payload 层。
- **DEC03**：本阶段仅确认来源——`confirmed_record_digest` 属见证服务镜像（WITNESS_ACK），`commit_record_digest` 是帧派生，外层 `witness_counter` 是内层字段8 派生镜像；**镜像等式本身不裁决**。
- **B6-C 接口**：可直接复用 B5 `VerifiedTrustRootSnapshot`、B6-B `verify_joint_decision_v1`/`compute_joint_decision_digest`、Writer 验签与 CCJ parser；B6-C 只新增 COMMIT payload 解析 + 语义绑定，不重复实现签名逻辑；验证顺序严格按 §5 第 10 点的 R3.2.6 §7.6 六步执行；输出为语义判定，不是 `VALID_COMMIT_PRESENT`。DEC01–DEC03 仍 BLOCKED 时，B6-C 无法完成 payload decoder。

## 13. 仍未解决的问题

```text
[REPORTED] ① R3.2.4 §4.3.1 step 7 与 §4.1.1/§12 的勘误尚未由规范维护者正式写入；
            本草案只提出替代关系，不修改规范。
[REPORTED] ② E3 顶层 `joint_decision` 与 `joint_decision_digest` 的槽位表述在 R3.2.4/R3.2.6 间不统一，
            需用户裁决后同步计数口径（R3.2.6 §11.2:673 仍主张 33/61 实例数）。
[REPORTED] ③ R3.2.6 表格中字符串长度前缀写 uint16 BE（§7.2:347-358），canonical 公式用 u32be（§7.3:369）；
            此为已知历史遗留表述差异，B6-B 按 §7.3 canonical 实现。DEC04 不裁决此项。
[REPORTED] ④ DEC01/DEC02/DEC03 保持 BLOCKED；本草案不代为裁决。
[REPORTED] ⑤ 所有部署项为 DEPLOY-UNKNOWN/TODO，不得描述为已实现或已验证。
```

### 13.1 独立审查意见采纳记录（REV-1）

| 审查问题 | 原草案表述 | 本版修订位置 | 处理结果 |
|---|---|---|---|
| 问题一：B6-C 验证顺序与 R3.2.6 §7.6 不一致 | §5 第 10 点将 digest 比较置于守卫之前 | §5 第 10 点改为 §7.6 六步原文顺序；§9–12 B6-C 接口同步引用 | 已修订：第 3 步（actor 验签 + COMMIT 守卫）与第 4 步（digest 重算比较）不再交换；明确保留 B6-C 不得输出 `VALID_COMMIT_PRESENT` 的阶段边界 |
| 问题二：COMMIT / E2 的 `key_id` / `decided_by` 字段来源未拆清 | §4 矩阵将两处实例概括为同一语义值实例 | 新增 §4.1 三方绑定表；§4 矩阵两行改为显式 P 实例并指向 §4.1 | 已修订：区分 COMMIT payload 实例、E2 Activation State 实例、JD 受签名字段；明确比较语义与查找语义分离，禁止以 E2 通过跳过 COMMIT 检查 |
| 问题三："逐字节相等"未按类型细化 | §5 第 4 点笼统要求逐字节相等 | §5 第 4 点改写；新增 §4.2 类型规则表；§8 相应行同步 | 已修订：摘要/签名按原始字节、整数按解析值、opaque 字符串按精确字符串语义、派生 digest 先重算、内嵌 JD 先解析验签；禁止隐式转换与模糊匹配，不提前绑定 DEC01/DEC02 序列化 |

> 三项修订均为文字澄清；未改变 §6.1 所列八项核心决议，未新增字段/签名规则/验证步骤，未触碰规范源码。

## 14. 最终状态

```text
READY_FOR_PROTOCOL_RE_REVIEW
```

`READY_FOR_PROTOCOL_RE_REVIEW` 仅表示三项文字修订已完成、可供简短复核；**不代表 DEC04 已批准或冻结**。DEC01 / DEC02 / DEC03 继续 BLOCKED，正式规范冻结尚未发生。

---

三项验收重点仍以固定提交原文闭合：完整 JD 对象必须进入 COMMIT（§7.7:426）；`joint_decision_digest` 是从 canonical unsigned bytes 派生的比较值而非签名对象（§7.1/§7.3/§7.6）；`key_id` 与 `actor_key_id` 必须一致但真正公钥经 Trust Root `actor_keys` 解析（§7.4）。本版仅修订 Dossier 文本并作为独立文档分支提交；未改动规范源码、未进入 B6-C。该分支仅用于文档留痕，不代表 B6-C 或任何实现阶段已启动。等待简短复核后由协议负责人共同决定是否批准 DEC04。
