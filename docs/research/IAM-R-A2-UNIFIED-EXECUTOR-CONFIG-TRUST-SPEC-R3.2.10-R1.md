# IAM-R-A2-UNIFIED-EXECUTOR-CONFIG-TRUST-SPEC-R3.2.10-R1

**COMMIT_PRECHECK 顺序一致性修复：候选清点先于阶段一全量验证，最终 COMMIT 判定后于阶段一全量验证**

- **目标状态**：`R5_1_8_5_READY_FOR_INDEPENDENT_REVIEW`
- **文档性质**：R3.2.10 的**简短定向补充**。R3.2.10 原文件继续保留；本文仅对本轮涉及的 H5-C 阶段一顺序、最终 COMMIT 判定和真值向量具有补充及优先解释效力；其他章节继续遵循 R3.2.10 与 R3.2.9。
- **唯一修订问题**：R3.2.10 把 `COMMIT_PRECHECK` 放在阶段一原步骤 1–4 之后、步骤 5–7 之前，使候选清点结果可能被提前当作最终 COMMIT 有效性结论。本轮把 COMMIT 检查拆为“候选清点”和“最终判定”两个阶段。
- **仓库与分支**：`kaikai-cao/online-agent-budget-lab` / `p2-5-1-c-2-b2-3-1-b1-4-6-c2-c1-r1-r2-virgin-digest-binding`。
- **固定 BASE**：`ec4c4b686d79c95486de3f614e5017b133c6e208`；本文件 commit parent 必须等于该值。
- **R3.2.10 原文件**：`docs/research/IAM-R-A2-UNIFIED-EXECUTOR-CONFIG-TRUST-SPEC-R3.2.10.md`，在 BASE 中 Blob 为 `58085cdc641f083e0e59a9e48dedf85f1a73783b`，本轮保持不变。
- **R3.2.9 历史文件**：`docs/research/IAM-R-A2-UNIFIED-EXECUTOR-CONFIG-TRUST-SPEC-R3.2.9.md`，Blob 固定为 `6fa886764171b7f3adbe97eb17d3a892c9b00310`，本轮保持不变。
- **证据标记**：`ARCH`（设计定义）/ `TODO`（待实现）/ `TEST`（测试向量定义）/ `TEST-RUN: NOT RUN`（本轮未运行代码测试）/ `DEPLOY-UNKNOWN`（部署事实尚未建立）。

> **边界声明**：本文不修改 Activation Revocation 的 `PER_ACTIVATION` 限制，不修改固定 Bootstrap Root 的 MVP 边界，不实现源码，不声称形式化安全证明，不解除 H1′/H2 `DESIGN_HOLD`，不上调任何安全性质等级。

---

## 1. 顺序修复裁决

R3.2.10 §3.1 把 `COMMIT_PRECHECK` 放在阶段一原步骤 1–4 之后、步骤 5–7 之前。这会让“发现 COMMIT 帧存在”先于 Trust Root、密钥授权、deployment 绑定和引用完整性验证形成结论，存在把候选清点误当最终有效性的风险。独立审查发现的该矛盾成立。

**R1 裁决**：

1. `COMMIT_CANDIDATE_SCAN` 只做候选清点，永远不能输出最终 `VALID_COMMIT_PRESENT`，也永不作为锚点来源。
2. COMMIT 专属验证分两段：Stage B 逐帧单体验证产生 `CommitValidationFact`（只做单帧可独立完成检查，不读取 WITNESS_ACK / SERVING_ADMITTED / 其他 COMMIT）；Stage C 完成 COMMIT 专属全局检查。`ValidatedCommitIndex` 只在 Stage C 全部适用检查通过后由 Stage D 建立。
3. 对每条 WITNESS_ACK / SERVING_ADMITTED，按 sequence 前序前缀选择最新且唯一、已完成 Stage A–C 的 `ValidatedCommitAnchor`；该对象是逐帧内部事实，不是最终全局 `COMMIT_PRECHECK`。
4. 阶段一原步骤 1–7 的全部**适用**检查必须继续完成；不得因为内部锚点已可用而跳过 Trust Root、Bootstrap Anchor、deployment_id、密钥授权、有效期、撤销或引用检查。
5. 最终 `COMMIT_PRECHECK` 必须在阶段一全部适用检查完成之后（Stage F）执行；只有最终 `COMMIT_PRECHECK = VALID_COMMIT_PRESENT`，且阶段一输出 `CONFIG_LAYER_VALID`，才允许进入后续恢复分类。

---

## 2. COMMIT 候选清点（`ARCH`）

`COMMIT_CANDIDATE_SCAN` 仅允许：

- 清点 CCJ 是否为空；
- 识别是否存在 COMMIT 帧；
- 检查是否存在依赖 COMMIT 的记录；
- 对 COMMIT 帧进行初步结构识别；
- 产生候选状态。

它**不得**输出最终 `VALID_COMMIT_PRESENT`，也不代表配置层证据已通过验证。

R5.1.8 追加第二层内部对象 `ValidatedCommitAnchor`：

| 对象 | 来源 | 效力 |
|---|---|---|
| `COMMIT_CANDIDATE_SCAN` | 公共帧解析后的候选清点 | 只证明存在可识别候选；不是最终有效性 |
| `ValidatedCommitAnchor` | Stage D 的 `ValidatedCommitIndex`（仅在 Stage A–C 全过后建立）中，对某条依赖记录按 sequence 前序选取最新且唯一、已完整验证的 COMMIT | 逐帧内部锚点，供 WITNESS_ACK / SERVING_ADMITTED 绑定；不是最终全局 `COMMIT_PRECHECK` |
| `COMMIT_PRECHECK` | 阶段一全部适用检查完成后的最终判定 | 唯一可进入恢复分类前置守卫的全局结论 |

无有效锚点、应用全部规则后仍无法唯一确定或引用未来 COMMIT 均 fail closed；多个前序 COMMIT 本身不构成“锚点不唯一”。不得用 raw candidate、结构可识别但未验证的 COMMIT 或未来 COMMIT 替代锚点。完整选择算法见 R3.2.4 §18.2。

候选状态至少包括：

| 候选状态 | 含义 | 是否最终结论 |
|---|---|---|
| `EMPTY_CCJ` | CCJ 中无任何完整帧 | 否 |
| `NO_COMMIT_NO_DEPENDENCY` | 未发现 COMMIT 帧，也未发现依赖 COMMIT 的记录 | 否 |
| `NO_COMMIT_WITH_DEPENDENCY` | 未发现 COMMIT 帧，但存在依赖 COMMIT 的记录 | 否 |
| `COMMIT_CANDIDATE_PRESENT` | 发现至少一个初步结构可识别的 COMMIT 帧 | 否 |

R3.2.10 中 `NO_COMMIT_EMPTY`、`NO_COMMIT_NONDEPENDENT`、`MISSING_WITH_DEPENDENTS`、`INVALID_OR_CONFLICT` 的语义，在本轮统一通过上述候选状态与下方最终判定重新解释；任何候选名称都不得单独作为“有效 COMMIT 已成立”的证据。

---

## 3. 阶段一三值语义（`ARCH`）

H5-C 阶段一最终输出仍为：

`CONFIG_LAYER_VALID / CONFIG_LAYER_INVALID / CONFIG_LAYER_UNKNOWN`

| 输出 | 含义 | 允许进入后续分类 |
|---|---|---|
| `CONFIG_LAYER_VALID` | 所有适用的阶段一检查均已完成且通过 | 仅在最终 `COMMIT_PRECHECK = VALID_COMMIT_PRESENT` 或 `NO_COMMIT` 时按规则处理 |
| `CONFIG_LAYER_INVALID` | 存在已确定的结构错误、签名错误、摘要冲突、非法引用或其他确定性违规 | 否 |
| `CONFIG_LAYER_UNKNOWN` | 关键验证材料缺失、Trust Root 无法取得或验证状态不确定，且尚不能确定为 INVALID | 否 |

判定优先级为：**确定性 INVALID 高于 UNKNOWN，高于 VALID**。存在确定性违规时不得因为另有未知材料而降级为 UNKNOWN；不存在确定性违规但关键材料缺失时，不得把 UNKNOWN 静默转换成 VALID。

**EMPTY_CCJ 不等于 CONFIG_LAYER_VALID**。即使 CCJ 为空，仍必须执行适用的 Bootstrap Anchor、Trust Root 和 deployment_id 验证。空日志只表示没有 COMMIT 记录，不表示外部信任配置有效；若 Bootstrap 缺失或 Trust Root 无法验证，阶段一输出必须为 `CONFIG_LAYER_UNKNOWN`，不是 `CONFIG_LAYER_VALID`。

---

## 4. 最终 COMMIT_PRECHECK（`ARCH`）

最终 `COMMIT_PRECHECK` 在阶段一原步骤 1–7 全部适用检查完成后（Stage F）执行。`ValidatedCommitIndex` 只在 Stage C COMMIT 全局检查完成后由 Stage D 建立；Stage E 的逐帧 `ValidatedCommitAnchor` 仅供依赖记录绑定，不提前产生最终枚举。其输出为：

`VALID_COMMIT_PRESENT / NO_COMMIT / INVALID / UNKNOWN`

| 候选状态 | 阶段一结果 | 最终 COMMIT 结果 | 说明 |
|---|---|---|---|
| `EMPTY_CCJ` | `VALID` | `NO_COMMIT` | 空日志且外部信任配置全过；没有 COMMIT |
| `EMPTY_CCJ` | `UNKNOWN` | `UNKNOWN` | Bootstrap/Trust Root 等仍未知；不得判为 VALID |
| `NO_COMMIT_NO_DEPENDENCY` | `VALID` | `NO_COMMIT` | 无 COMMIT、无悬空依赖，且其他适用检查通过 |
| `NO_COMMIT_WITH_DEPENDENCY` | `INVALID` | `INVALID` | 依赖记录存在但被引用 COMMIT 不存在 |
| `COMMIT_CANDIDATE_PRESENT` | `VALID` | `VALID_COMMIT_PRESENT` | 仅在 COMMIT 结构、签名、摘要链、Schema、引用、密钥授权、Trust Root/Bootstrap、绑定与冲突检查全部通过时 |
| `COMMIT_CANDIDATE_PRESENT` | `INVALID` | `INVALID` | 签名、摘要、Schema、引用或分叉等确定性违规 |
| `COMMIT_CANDIDATE_PRESENT` | `UNKNOWN` | `UNKNOWN` | 关键验证材料缺失或验证状态不确定 |

输出 `VALID_COMMIT_PRESENT` 的必要条件全部满足：

1. COMMIT 帧存在；
2. 帧结构、签名、摘要链验证通过；
3. COMMIT Schema 验证通过；
4. COMMIT 所引用记录均合法；
5. 涉及的密钥授权、用途、有效期及撤销状态验证通过；
6. Bootstrap Anchor 和 Trust Root 验证通过；
7. deployment_id 等绑定检查通过；
8. 不存在分叉、冲突、悬空引用或其他完整性异常。

候选清点结果不得提前替代上述八项条件。

**Stage 边界**：上述条件中的 COMMIT 单帧可独立检查部分由 Stage B 的 `validate_commit_frame` 完成（不读取 WITNESS_ACK / SERVING_ADMITTED / 其他 COMMIT）；跨 COMMIT 的单调、内容冲突与唯一性由 Stage C 完成；`ValidatedCommitIndex` 只在 Stage C 之后建立；依赖记录的跨帧绑定由 Stage E 用 `ValidatedCommitAnchor` 完成；最终 `COMMIT_PRECHECK` 在 Stage F 才产出。

**三层对象边界（I1.0 D-2 同步）**：① **已验证前序 COMMIT anchor**（Stage E 逐帧事实）；② **当前 WITNESS_ACK 的无状态验证候选**（九步进行中）；③ **完成全部适用检查后的最终 COMMIT 有效性**（Stage F `COMMIT_PRECHECK`）。①成立**不等于**③完成；候选扫描或 anchor 预选结果**不得**升级为最终有效性结论；WITNESS_ACK 第 6 步依赖①，但**不得**绕过其他适用的最终有效性条件；某项检查未完成时保留 `UNKNOWN` / `BLOCKED`，**不得**默认 `VALID`。上述八项条件实质含义不变。

### 4.1 R5.1.8.2 时间边界

| 判断 | 输入 | 输出 | 禁止事项 |
|---|---|---|---|
| Stage B COMMIT 单帧有效性 | 单帧 COMMIT、适用验证时刻、Trust Root、部署上下文 | `CommitValidationFact` 或 fail closed | 不读取其他 COMMIT、依赖记录、activation revocation 或未来日志事件 |
| Stage C COMMIT 前缀全局结构 | Stage B 事实集合，按 COMMIT 日志顺序 | 有序 `CommitPrefixFact` 与逐位置前缀状态 | 不裁决当前撤销；不输出单一全日志布尔值；不建立提前索引 |
| Stage D 索引 | `CommitPrefixFact` | `Prefix-Aware ValidatedCommitIndex` | 不以 `current_valid: bool` 覆盖全部历史时刻 |
| Stage E 历史锚点 | D 的 sequence、Prefix-Aware 索引；已验签引用字段只在九步第 6 步做比较 | 唯一 `ValidatedCommitAnchor` 或 fail-closed 原因 | selector 不读取 Receipt 未验签字段；不读取 D 之后事件；多个正常前序 COMMIT 不自动等于歧义 |
| Stage F 当前判定 | 完整前缀、当前 Trust Root、当前撤销与有效期 | 完整日志检查 + 最终 `COMMIT_PRECHECK` | 不把历史锚点有效等同当前有效；不追溯改写历史事实 |

原规范未显式定义 activation revocation 的生效 sequence 与追溯效力；最小候选定义（待确认）为从撤销记录所在 sequence 起影响当前状态，不追溯否定更早前缀中的单帧签名与历史绑定。`HIST-KEY-TIME`（任意历史前缀的密钥状态重建）仍为规范缺口，本轮不补造历史密钥时间线。

### 4.2 R5.1.8.3 前缀隔离与 selector 契约

| 同步项 | 结论 |
|---|---|
| 历史前缀 | `P(D) = { frame \| frame.sequence < D.sequence }`；只使用该位置之前已成立的前缀事实，后续 COMMIT / 撤销 / 新 activation 不得倒灌 |
| 完整日志 | Stage F 独立执行完整日志全局检查；`C1 -> W1 -> C2(conflicting)` 可为历史绑定 ACCEPT、完整日志 REJECT |
| Stage C / D | Stage C 输出逐位置 `CommitPrefixFact`；Stage D 建立 Prefix-Aware Index，不保留单一 `current_valid` 布尔值 |
| selector 输入 | 只接受 `prefix_aware_index` 与 `dependency_sequence`；不读取 Receipt 字段 9/10、未验签 activation 三元组或 witness identity |
| 预选边界 | 候选预选不是字段绑定或接受判定；DEC03 九步顺序不变，最终 `COMMIT_PRECHECK` 未通过时不得提升候选锚点 |
| C-V34 | 重分类为 `INTERNAL_INDEX_INVARIANT_VIOLATION`；`AMBIGUOUS` 保留但合法日志下可达性受 Stage C 不变量严格限制 |
| 新增向量 | C-V38–C-V45 与 R3.2.10 同编号、同数量、同预期结果；C-V1–C-V37 编号与语义保留 |

### 4.3 R5.1.8.4 恢复阶段与最终 PRECHECK 关系

| 同步项 | 结论 |
|---|---|
| Stage B/C | 单帧结果以 `CommitValidationOutcome`（VALID / INVALID / UNKNOWN）承载；确定错误不伪装 UNKNOWN，单帧失败不抛全局异常；Stage C 按位置传播 `PREFIX_VALID` / `PREFIX_INVALID` / `PREFIX_UNKNOWN` 并保留错误来源 |
| Stage D | 索引 entry 保存 outcome、sequence、前缀状态、错误来源与候选资格；仅 VALID + PREFIX_VALID + 满足选择规则可进入合格候选集合；INVALID / UNKNOWN 条目保留但不可作锚点 |
| Stage E / F | 历史前缀查询只读 D 之前状态；Stage F 独立检查完整日志；`C1 -> W1 -> C2(invalid)` 为 W1 ACCEPT、完整日志 REJECT；`C1 -> C2(invalid) -> W1` 为 W1 REJECT、完整日志 REJECT；不得跳过无效 COMMIT 重拼前缀 |
| 不得误用 | 历史前缀 ACCEPT 不得用作最终恢复 ACCEPT；最终 `COMMIT_PRECHECK` 仍只在阶段一全部适用检查完成后产生；`VALID_COMMIT_PRESENT` 不得提前输出 |
| selector 错误分类 | 先检查索引内部不变量，破坏时 `INTERNAL_INDEX_INVARIANT_VIOLATION`；`COMMIT_ANCHOR_AMBIGUOUS` 仅限索引合法且规则穷尽；C-V34/C-V45/C-V49–C-V51 分类一致 |
| 向量继承 | C-V46–C-V52 与 R3.2.10 同编号、同预期；C-V1–C-V45 编号与语义保留 |

### 4.4 R5.1.8.5 `PREFIX_INVALID` selector → Stage E 传播闭合

| 同步项 | 结论 |
|---|---|
| 固定 parent | `92b69b9b58d8fc28e3b396b5b944ffb2a5b8c163`；parent tree `8cca62b52a1bc097c18e157221a3c984652d2799` |
| 传播链 | `CommitValidationOutcome` → `CommitPrefixFact` → `Prefix-Aware ValidatedCommitIndex` → `AnchorSelection` → Stage E fail-closed 决策；前缀失效事实不得在任一环丢失 |
| AnchorSelection | 返回 `invariant_violation`、`prefix_status`（`PREFIX_VALID` / `PREFIX_INVALID` / `PREFIX_UNKNOWN`）、`prefix_error_sources`、`unknown` / `unknown_code`、`status`（`SELECTED` / `MISSING` / `FUTURE` / `AMBIGUOUS`）、`anchor`；`prefix_status` 来自 D 的历史前缀事实，不由候选集合反推 |
| selector 冻结优先级 | ①索引内部不变量 → `INTERNAL_INDEX_INVARIANT_VIOLATION`；②确定性 INVALID → `PREFIX_INVALID`；③UNKNOWN；④MISSING；⑤FUTURE；⑥合法歧义 → `AMBIGUOUS`；⑦唯一 SELECTED；INVALID 与 UNKNOWN 并存时 `确定性 INVALID > UNKNOWN > VALID` |
| 新错误码 | `COMMIT_PREFIX_INVALID`：`prefix_status = PREFIX_INVALID` 且索引合法时 Stage E fail closed，携带 `prefix_error_sources`（源 COMMIT sequence + 原始错误码 / 类别）；不混为 MISSING / AMBIGUOUS / 普通签名错误；`PREFIX_UNKNOWN` 仍用 `unknown_code` |
| Stage E 伪代码 | 显式分支顺序：invariant_violation → PREFIX_INVALID → PREFIX_UNKNOWN → MISSING → FUTURE → AMBIGUOUS → 唯一 anchor；只有全部通过后才使用锚点 |
| 不回退 | `PREFIX_INVALID must never fall back to an earlier VALID COMMIT`；C-V47 精确断言 W1 的 `prefix_status = PREFIX_INVALID`、Stage E `COMMIT_PREFIX_INVALID`、源 `C2` 错误保留、不回退 `C1`、完整日志 REJECT |
| 两条路径 | WITNESS_ACK 与 SERVING_ADMITTED 共用同一 selector 与错误优先级：`same prefix facts => same selector result => same prefix failure classification` |
| 不得误用 | 历史前缀 ACCEPT 不得用作最终恢复 ACCEPT；`COMMIT_PRECHECK` 仍只在阶段一全部适用检查完成后产生；Stage E 的 `PREFIX_INVALID` 结果是历史 fail-closed 决策，不是最终 `VALID_COMMIT_PRESENT` |
| 向量继承 | 只细化 C-V47；C-V46、C-V48–C-V52 与 R3.2.10 同编号、同预期；C-V1–C-V46 编号与语义不变；本轮为规范定义，不运行或伪称运行时测试 |

---

## 5. 最终恢复分类规则（`ARCH`）

| 条件 | 分类/处置 | 目标 |
|---|---|---|
| 阶段一 `VALID` + 最终 `NO_COMMIT` | `LIFECYCLE_INITIAL`，不赋 `RECOVERY_CLASS`，不调用 #21–#25 | S1 |
| 阶段一 `VALID` + 最终 `VALID_COMMIT_PRESENT` | 进入 §8.5.2 阶段二；#21–#24 仍须各自守卫 | 按分类决定 |
| 阶段一 `INVALID` 或最终 `INVALID` | `CONFIG_INVALID`，#25 | S7 |
| 阶段一 `UNKNOWN` 或最终 `UNKNOWN` | 按既有 H5-C 步 0 fail closed 映射为 `CONFIG_INVALID`，#25；证据标签仍保留 `UNKNOWN` | S7 |
| 最终 `NO_COMMIT` 且存在依赖 COMMIT 的记录 | 不可能成立；该场景为最终 `INVALID` | S7 |

**硬约束**：

- `FULLY_RESOLVED` 与 #21 继续要求阶段一 `VALID`、最终 `VALID_COMMIT_PRESENT`、业务完整性 OK、结果层全 RESOLVED、无撤销。
- `VALID_COMMIT_PRESENT` 继续是 #21–#24 的必要前置条件。
- `CONFIG_LAYER_UNKNOWN` 不得进入 S2 或 S8；不得被描述成确定性 `INVALID` 的证据事实，只在恢复分类映射中保持 fail-closed。
- 不得因为 COMMIT 缺失而跳过阶段一其余验证。
- 不改变 S1、S7、S8 的含义，不改变其他状态转换。

---

## 6. 八个必补真值向量（`TEST`）

| 场景 | 候选清点结果 | 阶段一结果 | 最终 COMMIT 结果 | 最终状态/处置 |
|---|---|---|---|---|
| 空 CCJ，Bootstrap 有效 | `EMPTY_CCJ` | `VALID` | `NO_COMMIT` | S1，`LIFECYCLE_INITIAL` |
| 空 CCJ，Bootstrap 缺失 | `EMPTY_CCJ` | `UNKNOWN` | `UNKNOWN` | S7，#25 fail closed |
| 无 COMMIT、无依赖，Trust Root 有效 | `NO_COMMIT_NO_DEPENDENCY` | `VALID` | `NO_COMMIT` | S1，`LIFECYCLE_INITIAL` |
| 无 COMMIT、有依赖 | `NO_COMMIT_WITH_DEPENDENCY` | `INVALID` | `INVALID` | S7，#25 |
| COMMIT 存在但签名错误 | `COMMIT_CANDIDATE_PRESENT` | `INVALID` | `INVALID` | S7，#25 |
| COMMIT 存在但 Trust Root 未知 | `COMMIT_CANDIDATE_PRESENT` | `UNKNOWN` | `UNKNOWN` | S7，#25，不进 S2/S8 |
| COMMIT 有效、引用完整 | `COMMIT_CANDIDATE_PRESENT` | `VALID` | `VALID_COMMIT_PRESENT` | 允许进入后续分类，不直接定 S2 |
| COMMIT 存在但引用分叉 | `COMMIT_CANDIDATE_PRESENT` | `INVALID` | `INVALID` | S7，#25 |

> 八个向量逐项唯一。第二、第六向量明确 `UNKNOWN` 不提升为 `VALID`；第一、第三向量明确只有“候选清点 + 阶段一全过”才得到 `NO_COMMIT → S1`；第七向量只授权进入阶段二，仍需满足 #21–#24 各自守卫。

### 6.0 C-V1–C-V16 继承引用（与 R3.2.10 §3.4 一致）

下表逐字沿用 R3.2.10 §3.4 的 C-V1–C-V16，确保 R3.2.10 与 R3.2.10-R1 的编号、数量和预期结果一致；本轮不改动这些向量的既有含义。

| 向量 | 场景 | 输入 | 分类/处置 | 目标 | 副作用 |
|---|---|---|---|---|---|
| C-V1 | 空 CCJ，无 COMMIT | `P=VALID`，`CP=NO_COMMIT_EMPTY`，`VALID_COMMIT=false` | `LIFECYCLE_INITIAL` | S1 | 禁止 |
| C-V2 | 有合法帧但无 COMMIT，且无依赖 COMMIT 的帧 | `P=VALID`，`CP=NO_COMMIT_NONDEPENDENT`，`VALID_COMMIT=false` | `LIFECYCLE_INITIAL` | S1 | 禁止 |
| C-V3 | 存在有效 COMMIT，三层全过，无撤销 | `P=VALID`，`CP=VALID_COMMIT_PRESENT`，`B=true`，`E=true`，`R=false` | `FULLY_RESOLVED`（步 4，#21） | S2 | 仅经 S3→S4→S5 门控后准入 |
| C-V4 | 有 SERVING_ADMITTED 但引用的 COMMIT 不存在 | `P=INVALID`，`CP=MISSING_WITH_DEPENDENTS` | `CONFIG_INVALID`（步 0，#25） | S7 | 禁止 |
| C-V5 | COMMIT 帧签名失败或摘要链断裂 | `P=INVALID`，`CP=INVALID_OR_CONFLICT` | `CONFIG_INVALID`（步 0，#25） | S7 | 禁止 |
| C-V6 | 同 activation 两个不同摘要的 COMMIT，或撤销引用跨 deployment COMMIT | `P=INVALID`，`CP=INVALID_OR_CONFLICT` | `CONFIG_INVALID`（步 0，#25） | S7 | 禁止 |
| C-V7 | 有效 COMMIT 存在，但 BEJ 完整性失败 | `P=VALID`，`CP=VALID_COMMIT_PRESENT`，`B=false` | `BUSINESS_INVALID`（步 2，#23） | S7 | 禁止 |
| C-V8 | WITNESS_ACK 引用不存在的 COMMIT | `anchor=MISSING` | `CONFIG_LAYER_INVALID` / 最终 `INVALID` → #25 | S7 | 禁止；不得输出 `VALID_COMMIT_PRESENT` |
| C-V9 | WITNESS_ACK 引用未来 COMMIT | `anchor=FUTURE` | `CONFIG_LAYER_INVALID` / 最终 `INVALID` → #25 | S7 | 禁止 |
| C-V10 | WITNESS_ACK 引用未通过 COMMIT 专属验证的 candidate | `anchor=UNVALIDATED` | `CONFIG_LAYER_INVALID` / 最终 `INVALID` → #25 | S7 | 禁止；candidate 不构成锚点 |
| C-V11 | 前序 COMMIT 锚点不唯一或冲突 | `anchor=AMBIGUOUS` | `CONFIG_LAYER_INVALID` / 最终 `INVALID` → #25 | S7 | 禁止；不得择一 |
| C-V12 | Receipt 字段 9 ≠ COMMIT `record_digest` | `anchor=VALID`，`field9≠anchor.digest` | `CONFIG_LAYER_INVALID` / 最终 `INVALID` → #25 | S7 | 禁止 |
| C-V13 | 外层 `confirmed_record_digest` ≠ 内层字段 9 | `mirror mismatch` | `CONFIG_LAYER_INVALID` / 最终 `INVALID` → #25 | S7 | 禁止 |
| C-V14 | 外层身份或 counter 镜像不一致 | `mirror mismatch` | `CONFIG_LAYER_INVALID` / 最终 `INVALID` → #25 | S7 | 禁止 |
| C-V15 | Witness Trust Root 查询不唯一或未知 | `TRUST_ROOT_AMBIGUOUS/UNKNOWN` | `CONFIG_LAYER_UNKNOWN` → 步 0 fail closed | S7 | 禁止；不得提升为 VALID |
| C-V16 | Witness key 用途/有效期/撤销状态 UNKNOWN | `KEY_STATUS_UNKNOWN` | `CONFIG_LAYER_UNKNOWN` → 步 0 fail closed | S7 | 禁止；不得提升为 VALID |

### 6.1 R5.1.8.1 追加边界向量（C-V17–C-V26）

下列向量逐字继承 R3.2.10 §3.4 的 C-V17–C-V26（同场景、同输入、同预期结果与副作用），用于固定“单体验证 / 前缀全局检查 / 锚点 / 最终判定”边界。全部唯一 fail-closed，任何一向量都不得提前输出 `VALID_COMMIT_PRESENT`。

| 向量 | 场景 | 输入 | 分类/处置 | 目标 | 副作用 |
|---|---|---|---|---|---|
| C-V17 | COMMIT 单体验证失败（payload/JD 双签/绑定） | `fact=INVALID` | `CONFIG_LAYER_INVALID` → #25 | S7 | 禁止；不建立索引 |
| C-V18 | COMMIT 全局单调性失败（`activation_sequence`/`config_version` 回退） | `Stage C=INVALID` | `CONFIG_LAYER_INVALID` → #25 | S7 | 禁止；不建立索引 |
| C-V19 | `activation_id` 冲突（同 activation 多 COMMIT 不同摘要） | `Stage C=INVALID` | `CONFIG_LAYER_INVALID` → #25 | S7 | 禁止；不建立索引 |
| C-V20 | 相同 `config_version` 内容冲突 | `Stage C=INVALID` | `CONFIG_LAYER_INVALID` → #25 | S7 | 禁止；不建立索引 |
| C-V21 | 依赖记录仅命中 raw candidate（未通过 Stage B） | `anchor=UNVALIDATED` | `CONFIG_LAYER_INVALID` → #25 | S7 | 禁止；candidate 不构成锚点 |
| C-V22 | COMMIT 位于依赖记录之后（未来引用） | `anchor=FUTURE` | `CONFIG_LAYER_INVALID` → #25 | S7 | 禁止 |
| C-V23 | 前序存在多个合格 COMMIT，但应用 R3.2.4 §18.2 全部规则后仍无法唯一确定锚点 | `anchor=AMBIGUOUS`（仅在该条件成立后） | `CONFIG_LAYER_INVALID` → #25 | S7 | 禁止；不得择一。多个正常前序 COMMIT 且可唯一选出最新锚点时不得判 `AMBIGUOUS` |
| C-V24 | 唯一 COMMIT 通过 Stage B 单体验证但未通过 Stage C 全局检查 | `Stage C=INVALID`，无索引 | `CONFIG_LAYER_INVALID` → #25 | S7 | 禁止；不得入索引 |
| C-V25 | COMMIT 全局检查通过但 WITNESS_ACK 绑定失败（字段 9/10/三元组） | `anchor=VALID`，绑定失配 | `CONFIG_LAYER_INVALID` → #25 | S7 | 禁止 |
| C-V26 | 所有阶段一检查完成后才产出最终 `COMMIT_PRECHECK`；此前任何阶段不得输出 | `CP` 仅在 Stage F 出现 | 正常流程 / 无提前输出 | — | 证明最终判定未提前 |

**C-V27–C-V37（R5.1.8.2 新增）**：记号 `Ck` 为已通过 Stage B/C 的 COMMIT，`Wk` 为对 `Ck` 完成九步无状态验证的依赖记录，`RVk` 为有效 `PER_ACTIVATION` 撤销记录；日志序列按书写顺序递增，D 为被检查记录。

| 向量 | 最小日志序列 | 预期锚点 | 历史绑定结果 | 当前/最终结果 | 理由 |
|---|---|---|---|---|---|
| C-V27 | `C1, W1, C2, W2`；D = `W2` | `C2` | ACCEPT | 无撤销时允许 `VALID_COMMIT_PRESENT`，最终状态仍由阶段二决定 | 多个正常前序 COMMIT 不是歧义；`activation_sequence` 更大的 `C2` 唯一适用 |
| C-V28 | `C1, W1, C2, S2_event`；D = `S2_event`，字段绑定 `C2` | `C2` | ACCEPT | 当前配置为 `C2` | `C1` 保留为历史事实但已被后续有效 activation 替代，不作为当前锚点 |
| C-V29 | `W1`；D = `W1` | 无 | REJECT：`COMMIT_ANCHOR_MISSING` | `MISSING_WITH_DEPENDENTS` → S7 | 前序范围没有合格 COMMIT |
| C-V30 | `W1, C1`；D = `W1`，显式引用 `C1.record_digest` | 无 | REJECT：`COMMIT_ANCHOR_FUTURE` | `INVALID_OR_CONFLICT` → S7 | 未来 COMMIT 不得作为锚点 |
| C-V31 | `C1a, C1b, D`；`C1a.activation_sequence == C1b.activation_sequence` 且摘要不同 | 无 | REJECT：`ACTIVATION_SEQ_NOT_MONOTONIC` | `INVALID_OR_CONFLICT` → S7 | Stage C 全局单调性冲突；不得择一，也不降级为普通歧义 |
| C-V32 | `C1a, C1b, D`；同 `activation_id` 不同 `record_digest` | 无 | REJECT：`ACTIVATION_ID_CONFLICT` | `INVALID_OR_CONFLICT` → S7 | 同一 activation 多摘要是全局冲突，不建立索引 |
| C-V33 | `C1a, C1b, D`；同 `config_version` 但 `config_content_identity` 不同 | 无 | REJECT：`FORK_SAME_VERSION` | `INVALID_OR_CONFLICT` → S7 | 同版本内容冲突是 Stage C 确定性冲突 |
| C-V34 | `C1a, C1b, D`；两者均被错误写入索引且同等合格、同等最新，无规范可区分规则 | 无 | REJECT：`INTERNAL_INDEX_INVARIANT_VIOLATION` | `INVALID_OR_CONFLICT` → S7 | 正常 Stage C 不变量下合法索引不应出现双重同等最新；本向量测试索引损坏 / 内部不变量破坏，不作为正常合法日志的 `AMBIGUOUS` |
| C-V35 | `C1, W1, RV1`；D = `W1` | `C1` | ACCEPT（历史锚点按 `W1` 前缀判断） | 当前 `REVOKED` → S8 | 撤销只影响当前生命周期，不追溯否定 `W1` 的历史绑定 |
| C-V36 | `C1, W1, RV1`；重放 D = `W1` 时使用前缀 `C1, W1`，排除 `RV1` | `C1` | ACCEPT，且不得因 `RV1` 改写为失败 | 当前 `REVOKED` → S8 | 证明后续撤销记录不得倒灌到更早日志前缀 |
| C-V37 | `C1_unknown, W1`；`C1_unknown` 的候选状态 UNKNOWN | 无 | REJECT：`CONFIG_LAYER_UNKNOWN` 对应锚点不可确定 | `UNKNOWN` → #25 fail closed → S7 | 状态未知不得提升为合格锚点，也不得归入 `AMBIGUOUS` |

**C-V38–C-V45（R5.1.8.3 新增）**：沿用 C-V27–C-V37 记号；`C2(conflicting)` 表示在自身位置违反 Stage C 前缀全局不变量的 COMMIT；selector 输入仅记为 `(index, D.sequence)`。

| 向量 | 最小日志序列 | 预期锚点 | 历史绑定结果 | 当前/最终结果 | 理由 |
|---|---|---|---|---|---|
| C-V38 | `C1, W1, C2(conflicting)`；D = `W1` | `C1` | ACCEPT（历史前缀 `C1, W1`） | 完整日志 REJECT | 后续冲突 COMMIT 不反向污染 `W1` 历史前缀；最终状态仍拒绝 |
| C-V39 | `C1, C2(conflicting), W1`；D = `W1` | 无 | REJECT：按冲突类型对应 `ACTIVATION_SEQ_NOT_MONOTONIC` / `FORK_SAME_VERSION` / `ACTIVATION_ID_CONFLICT` | `INVALID_OR_CONFLICT` → S7 | `W1` 不得使用冲突前缀之后的无效锚点 |
| C-V40 | `C1, W1`；selector 输入仅 `(index, W1.sequence)` | `C1` | ACCEPT | 无撤销时允许 `VALID_COMMIT_PRESENT` | 证明 selector 不依赖 Receipt 未验签字段 |
| C-V41 | `C1, W1, C2`；Receipt field 9 指向 `C2` 但内层签名无效 | `C1` | REJECT：`WITNESS_SIGNATURE_INVALID` | `INVALID_OR_CONFLICT` → S7 | Trust Root / 内层验签阶段失败；不得通过未验签 field 9 改选 `C2` |
| C-V42 | `W1, C2(future)`；D = `W1`，selector 输入含未来 COMMIT | 无（`C2` 被排除） | REJECT：`COMMIT_ANCHOR_MISSING`；显式引用未来 digest 时为 `COMMIT_ANCHOR_FUTURE` | `INVALID_OR_CONFLICT` → S7 | 未来 COMMIT 不参与历史锚点选择 |
| C-V43 | `C1, W1, C2(conflicting)`；D = `W1` 与完整日志分别检查 | `C1` | 历史事实保留 ACCEPT | 完整日志 REJECT | 历史事实不等于最终恢复成功 |
| C-V44 | selector 发现索引包含未通过前缀检查的 COMMIT | 无 | REJECT：`INTERNAL_INDEX_INVARIANT_VIOLATION` | `INVALID_OR_CONFLICT` → S7 | 内部索引不变量破坏，fail closed |
| C-V45 | C-V34 的双重同等最新锚点来自索引损坏 | 无 | REJECT：`INTERNAL_INDEX_INVARIANT_VIOLATION` | `INVALID_OR_CONFLICT` → S7 | 不作为正常合法日志下的 `AMBIGUOUS` |

**C-V46–C-V52（R5.1.8.4 新增）**：`Ck(invalid single-frame)` 表示 COMMIT 单帧验证返回 `INVALID` outcome（`VALID` / `INVALID` / `UNKNOWN` 三值模型）；窗口前缀只含 `sequence < D.sequence` 的 COMMIT。C-V34/C-V45 与本段索引不变量向量同分类 `INTERNAL_INDEX_INVARIANT_VIOLATION`。C-V1–C-V45 的编号和原语义保留；其中 C-V11 等旧向量中宽泛的 `AMBIGUOUS` 表述按 R5.1.8.2/R5.1.8.4 收严解释为“索引合法且全部规则穷尽后仍无法唯一确定”，不覆盖本段的索引不变量分类。**R5.1.8.5 只细化 C-V47**：精确断言 selector 返回 `prefix_status = PREFIX_INVALID` + `prefix_error_sources`、Stage E 返回 `COMMIT_PREFIX_INVALID`、不得回退 `C1`、完整日志 REJECT；C-V46、C-V48–C-V52 的编号与原语义不变，C-V1–C-V46 语义不变。`COMMIT_PREFIX_INVALID` 是 R5.1.8.5 新增的最小明确错误码，仅用于前缀确定性失效且不回退的场景。

| 向量 | 最小日志序列 | 预期锚点 | 历史绑定结果 | 完整日志 / 最终结果 | 理由 |
|---|---|---|---|---|---|
| C-V46 | `C1(valid) -> W1(valid) -> C2(invalid single-frame validation)`；D = `W1` | `C1` | ACCEPT（历史前缀 `C1, W1`） | REJECT：`C2` 所在位置及之后 `PREFIX_INVALID`，完整日志 REJECT | 后续 COMMIT 单帧失败不反向污染 W1 历史前缀；历史 ACCEPT 不等于完整日志 ACCEPT |
| C-V47 | `C1(valid) -> C2(invalid single-frame validation) -> W1`；D = `W1` | 无（`C1` 历史事实保留但不得被选为回退锚点） | REJECT：selector 返回 `prefix_status = PREFIX_INVALID` 与 `prefix_error_sources`（源 `C2` sequence + 原始错误码 / 类别）；Stage E 返回 `COMMIT_PREFIX_INVALID`；不得跳过 `C2` 回退到 `C1` 重构造有效前缀 | REJECT | `PREFIX_INVALID must never fall back to an earlier VALID COMMIT`：C1 事实保留、C2 原始 INVALID outcome 保留、W1 依赖前缀为 PREFIX_INVALID、selector 与 Stage E 显式传播且不回退、完整日志拒绝；无效 COMMIT 不得静默删除 |
| C-V48 | `C1(valid) -> W1(valid) -> C2(invalid JD signature)`；D = `W1` | `C1` | ACCEPT，且 `C2` 错误保留 | REJECT；`C2` 错误类别 `JOINT_DECISION_SIGNATURE_INVALID` 与 sequence 保留 | 确定签名错误不得伪装为 UNKNOWN，也不得静默丢弃；完整日志仍拒绝 |
| C-V49 | selector 发现 `INVALID` COMMIT 被错误写入合格锚点集合 | 无 | REJECT：`INTERNAL_INDEX_INVARIANT_VIOLATION` | `INVALID_OR_CONFLICT` → S7 | 索引不变量破坏，fail closed；不得误报为普通 `AMBIGUOUS` |
| C-V50 | selector 发现 `PREFIX_INVALID` COMMIT 被错误标记为可选锚点 | 无 | REJECT：`INTERNAL_INDEX_INVARIANT_VIOLATION` | `INVALID_OR_CONFLICT` → S7 | 与 C-V34/C-V45 同分类，索引损坏不得混入合格候选 |
| C-V51 | selector 发现 index entry 与 `CommitPrefixFact` 不一致（或声称通过 Stage C 但缺前缀事实；或一个 prefix 内两个同等最新且均标合格） | 无 | REJECT：`INTERNAL_INDEX_INVARIANT_VIOLATION` | `INVALID_OR_CONFLICT` → S7 | 索引 entry 必须与逐位置前缀事实一致；破坏即 fail closed |
| C-V52 | 合法索引下应用全部选择规则后仍无法唯一确定锚点（防御性 selector 测试） | 无 | `COMMIT_ANCHOR_AMBIGUOUS`（仅在索引自身全部不变量通过后） | `INVALID_OR_CONFLICT` → S7 | 与 C-V34/C-V45 区别：那些是索引损坏，返回 `INTERNAL_INDEX_INVARIANT_VIOLATION`；若协议约束下合法日志不可构造本情形，则本向量仅为防御性 selector 测试，不得放宽协议不变量制造歧义 |

> C-V1 明确满足“`EMPTY_CCJ + NO_COMMIT` 不得分类为 `FULLY_RESOLVED`”。C-V4/C-V5/C-V6 均不是 `BUSINESS_INVALID`，而是配置层 fail closed。C-V7 说明有效 COMMIT 不能掩盖业务损坏。C-V17–C-V26 覆盖 COMMIT 单体/全局检查失败、candidate 误用、未来/歧义锚点、绑定失败与最终判定时机；C-V27–C-V37 覆盖正常多 COMMIT、旧锚点替代、缺失/未来/冲突/未知锚点及撤销时间语义；C-V38–C-V45 覆盖前缀隔离、selector 输入边界、未验签字段误用与内部索引不变量；C-V46–C-V52 覆盖单帧失败隔离、错误来源保留与索引不变量错误分类闭合；均不得提前输出 `VALID_COMMIT_PRESENT`。

---

## 7. 交叉一致性核查

| 检查对象 | R1 裁决 |
|---|---|
| R3.2.10 `COMMIT_PRECHECK` 定义 | 以本文 §2/§4 为准：候选清点与最终判定分离；候选不得输出 `VALID_COMMIT_PRESENT` |
| R5.1.8 三层边界 | `COMMIT_CANDIDATE_SCAN` / `ValidatedCommitAnchor` / `COMMIT_PRECHECK` 三类对象不得混用；锚点只是逐帧内部事实 |
| 单体验证边界 | `validate_commit_frame` 成功返回 `CommitValidationFact`（R5.1.8.4 起由 `CommitValidationOutcome` 承载），不读取 WITNESS_ACK / SERVING_ADMITTED / 其他 COMMIT；跨帧绑定只在 Stage E 用锚点执行 |
| 索引时机 | `Prefix-Aware ValidatedCommitIndex` 仅在 Stage C 逐位置前缀全局检查完成后建立；候选、未过前缀检查、冲突或状态未知的 COMMIT 不得入合格候选集合，且不保留单一 `current_valid` 布尔值 |
| WITNESS_ACK 依赖 | 使用当前 ACK 前序已验证前缀中的唯一 `ValidatedCommitAnchor`；不读取尚未产生的最终全局 `COMMIT_PRECHECK` |
| 阶段一适用检查 | 不得因内部锚点已可用而跳过其他帧类型、引用、密钥、Trust Root、Bootstrap、deployment 检查 |
| H5-C 阶段一原步骤 1–7 | 全部适用检查必须在最终 COMMIT 判定前完成；空日志不跳过 Trust Root/Bootstrap/deployment 检查 |
| H5-C 阶段二短路顺序 | 不变；`CONFIG_LAYER_UNKNOWN` 仍在步 0 fail closed |
| `FULLY_RESOLVED` 必要条件 | 不变且保留有效 COMMIT 条件；增加“最终 `VALID_COMMIT_PRESENT`”的明确表述 |
| #21–#25 转换守卫 | 不变；#21–#24 仍需 `VALID_COMMIT_PRESENT`，#25 承接 INVALID/UNKNOWN 的 fail-closed 映射 |
| Evidence Matrix | 本轮新增定义为 `ARCH`，向量为 `TEST`，实现为 `TODO`，部署事实为 `DEPLOY-UNKNOWN`，实际运行结果为 `TEST-RUN: NOT RUN` |
| UNKNOWN / TODO / DEPLOY-UNKNOWN | `UNKNOWN` 保持“材料缺失或状态不确定”，不改写为确定性 `INVALID` 证据；fail closed 只发生在恢复分类映射层 |
| R5.1.8.2 时间边界 | Stage B 单帧、Stage C 全局结构、Stage E 前序锚点、Stage F 当前判定严格分离；当前撤销不追溯改写历史绑定 |
| R5.1.8.2 锚点歧义 | `AMBIGUOUS` 仅用于应用全部规则后仍无法唯一确定；多个正常前序 COMMIT 且最新锚点唯一时必须接受 |
| R5.1.8.2 向量 | C-V27–C-V37 与 R3.2.10 同编号、同数量、同预期结果；C-V1–C-V26 编号保留，C-V23 仅修正错误宽泛判定 |
| R5.1.8.3 前缀隔离 | 历史前缀 ACCEPT 不等于完整日志 ACCEPT；Stage C 保留逐位置 `CommitPrefixFact`，Stage D 建立 Prefix-Aware Index |
| R5.1.8.3 selector | 只输入前缀索引与依赖记录 sequence；不读取 Receipt 未验签字段；预选不等于最终接受 |
| R5.1.8.3 C-V34 | 重分类为 `INTERNAL_INDEX_INVARIANT_VIOLATION`，不作为正常合法日志下的普通 `AMBIGUOUS` |
| R5.1.8.3 向量 | C-V38–C-V45 与 R3.2.10 同编号、同数量、同预期结果；C-V1–C-V37 编号与语义保留 |
| R5.1.8.4 单帧隔离 | Stage B 三值 outcome；Stage C 逐位置传播且错误来源可追溯；Stage D 索引保留失败事实但限制候选资格；Stage E/F 历史与完整日志分离 |
| R5.1.8.4 错误分类 | selector 先查索引内部不变量：`INTERNAL_INDEX_INVARIANT_VIOLATION`；`COMMIT_ANCHOR_AMBIGUOUS` 仅限索引合法且规则穷尽；C-V34/C-V45/C-V49–C-V51 一致 |
| R5.1.8.4 向量 | C-V46–C-V52 与 R3.2.10 同编号、同数量、同预期结果；C-V1–C-V45 编号与语义保留；C-V52 必要时如实标为防御性 selector 测试 |

额外确认：Activation Revocation 仍仅 `PER_ACTIVATION`，`ALL_FUTURE` 仍 `UNSUPPORTED` 且 fail closed；Trust Root MVP 仍固定 Bootstrap Root，不实现 `TrustRootUpdate`、动态轮换或旧根泄露恢复。

---

## 8. MVP 边界与 FUTURE WORK

- 本轮只闭合设计顺序：`COMMIT_CANDIDATE_SCAN` → H5-C 阶段一全部适用验证 → 最终 `COMMIT_PRECHECK` → 阶段二恢复分类。
- `COMMIT_CANDIDATE_SCAN`、最终 `COMMIT_PRECHECK`、阶段一/二装配均为 `TODO`。
- 带外 Bootstrap 分发、Trust Root 生产装配和真实部署状态仍为 `DEPLOY-UNKNOWN`。
- 不进入源码实现，不创建 R3.2.11，不扩展其他协议能力。

---

## 9. 自检与最终状态

- §6 的 C-V1–C-V16 继承引用、8 个 R1 既有向量与 36 个追加向量（C-V17–C-V52）全部存在；C-V17–C-V26 为 R5.1.8.1 边界向量，C-V27–C-V37 为 R5.1.8.2 撤销时间与锚点向量，C-V38–C-V45 为 R5.1.8.3 前缀隔离与 selector 边界向量，C-V46–C-V52 为 R5.1.8.4 单帧失败隔离与索引不变量向量；C-V1–C-V52 的编号与预期结果与 R3.2.10 一致。
- COMMIT 单体验证（Stage B）不读取跨帧对象；`ValidatedCommitIndex` 不早于 Stage C；最终 `COMMIT_PRECHECK` 不早于阶段一全部适用检查。
- 候选清点与最终 COMMIT 判定严格分离；没有任何文字暗示候选清点等于 COMMIT 验证成功。
- 空 CCJ 不会绕过 Bootstrap Anchor、Trust Root 或 deployment_id 验证。
- `CONFIG_LAYER_UNKNOWN` 不进入 S2/S8；仅在 H5-C 步 0 映射为 `CONFIG_INVALID` → S7。
- `FULLY_RESOLVED` 仍要求有效 COMMIT；#21–#24 仍以 `VALID_COMMIT_PRESENT` 为必要前置。
- R3.2.9 历史文件未修改；本轮按 R5.1.8 同步修订本文档及 R3.2.4/R3.2.6/R3.2.10/Integration Register 四个允许文件。
- R5.1.8.5 修正：`AnchorSelection` 显式携带 `prefix_status` / `prefix_error_sources`，selector 冻结七级优先级，Stage E 加入显式 `PREFIX_INVALID` / `PREFIX_UNKNOWN` 分支，新增 `COMMIT_PREFIX_INVALID`，C-V47 精确断言不回退 `C1`；其余向量语义不变；最终 `COMMIT_PRECHECK` 仍在阶段一全部适用检查完成后产生。
- `TEST-RUN: NOT RUN`。本轮未运行代码测试。

**最终状态：`R5_1_8_5_READY_FOR_INDEPENDENT_REVIEW`**。停止，等待独立审查；不进入源码实现、B6-C、WITNESS_ACK decoder 或后续设计轮次；不表示 APPROVED。


## 10. R5.1.8 同步修订记录

| 项目 | R5.1.8 裁决 |
|---|---|
| 候选清点 | 永远不输出最终 `VALID_COMMIT_PRESENT` |
| 内部锚点 | `ValidatedCommitAnchor` 是 Stage D `ValidatedCommitIndex`（仅 Stage A–C 全过后建立）中按当前依赖记录 sequence 前序与 R3.2.4 §18.2 规则唯一确定的已完整验证 COMMIT；多个正常前序 COMMIT 不自动构成歧义；不是最终全局 `COMMIT_PRECHECK` |
| 单体验证边界 | `validate_commit_frame` 返回 `CommitValidationOutcome`（VALID 持有 `CommitValidationFact`；失败持有确定错误码与源 sequence，不抛全局异常），不读取 WITNESS_ACK / SERVING_ADMITTED / 其他 COMMIT；跨帧绑定只在 Stage E |
| 索引时机 | Prefix-Aware `ValidatedCommitIndex` 不早于 Stage C；候选、未过前缀检查、冲突或状态未知的 COMMIT 不得入合格候选集合，且不保留单一 `current_valid` 布尔值 |
| 最终判定 | 阶段一所有适用检查完成后才计算；阶段一 INVALID/UNKNOWN 优先级与 fail-closed 规则不变 |
| 不得跳过 | Bootstrap、Trust Root、deployment_id、密钥用途、有效期、撤销与引用检查保留；内部锚点不能替代这些检查 |
| 状态 | `R5_1_8_5_READY_FOR_INDEPENDENT_REVIEW`；待独立审查，不表示 APPROVED。 |

### 10.1 R5.1.8.2 同步修订记录

| 项目 | 结论 |
|---|---|
| 时间语义 | Stage B 单帧、Stage C 全局结构、Stage E 前序锚点、Stage F 当前判定严格分离；当前撤销不追溯改写历史事实 |
| 规范缺口 | 原规范未显式定义 activation revocation 生效 sequence 与追溯效力；最小候选定义（待确认）为非追溯、从撤销记录所在 sequence 起影响当前状态 |
| C-V23 | 删除“多个前序 COMMIT 即歧义”的宽泛判定；`AMBIGUOUS` 仅用于应用全部规则后仍无法唯一确定 |
| 新增向量 | C-V27–C-V37 与 R3.2.10 完全一致；保留 C-V1–C-V26 编号 |
| 未改变 | COMMIT 13 TLV、完整 JD 双签、Receipt v2、DEC03 九步、counter 状态裁决与 WITNESS_ACK 外层 `BLOCKED` 不变；未运行 runtime tests |

### 10.2 R5.1.8.3 同步修订记录

| 项目 | 结论 |
|---|---|
| 固定 parent | `0288eb9cf933f9cad58c71075960578bb92fc372`；parent tree `f5f66095ac7d0a282806497c3f1eccd82a727e2d` |
| 历史前缀 vs 完整日志 | Stage C 逐位置前缀事实与 Stage F 完整日志最终检查分离；后续冲突不反向污染早前历史前缀 |
| Stage D 索引 | Prefix-Aware Index 保存单帧事实与逐位置前缀状态；不支持单一 `current_valid` 布尔值 |
| selector | 只输入前缀索引与依赖记录 sequence；不读取 Receipt 字段 9/10、未验签 activation 三元组或 witness identity；`AnchorSelection` 含 `prefix_status` / `prefix_error_sources`，冻结七级优先级，`PREFIX_INVALID` → `COMMIT_PREFIX_INVALID` 且不回退更早 VALID COMMIT |
| 预选边界 | 预选不是字段绑定或接受判定；DEC03 九步与 counter 裁决顺序不变 |
| C-V34 | `INTERNAL_INDEX_INVARIANT_VIOLATION`；`AMBIGUOUS` 保留但合法日志下可达性受 Stage C 不变量限制 |
| 新增向量 | C-V38–C-V45 与 R3.2.10 同编号、同数量、同预期结果；C-V1–C-V37 编号与语义保留 |
| 边界保持 | R5.1.8.2 撤销时间语义、`HIST-KEY-TIME` 缺口、COMMIT TLV、JD 双签、Receipt v2、DEC03 九步、WITNESS_ACK 外层 `BLOCKED` 均不变；未进入 B6-C，未运行 runtime tests |

### 10.3 R5.1.8.4 同步修订记录

| 项目 | 结论 |
|---|---|
| 固定 parent | `bbe0cff4ad5971768b9928e4601f41625584fa14`；parent tree `26fa344ed0636227158c6730d8910b39de33b3c8` |
| 单帧失败隔离 | Stage B 三值 outcome；后续 INVALID COMMIT 不阻断早期前缀判断，但完整日志必须 REJECT |
| Stage C/D | 逐位置前缀状态单调不改善、错误来源可追溯；索引 entry 保存 outcome、sequence、前缀状态、错误来源与候选资格 |
| Stage E/F | 历史前缀 ACCEPT 不得误用为最终恢复 ACCEPT；完整日志独立检查；`C1 -> W1 -> C2(invalid)` 为 W1 ACCEPT / 完整日志 REJECT；`C1 -> C2(invalid) -> W1` 为 W1 REJECT / 完整日志 REJECT |
| selector 错误分类 | `INTERNAL_INDEX_INVARIANT_VIOLATION` 与 `COMMIT_ANCHOR_AMBIGUOUS` 严格分离；C-V34/C-V45/C-V49–C-V51 一致；C-V52 仅限合法索引规则穷尽 |
| 向量 | C-V46–C-V52 与 R3.2.10 同编号、同预期；C-V1–C-V45 保留；C-V52 不可构造时如实标为防御性 selector 测试 |
| 边界保持 | 九步顺序、Receipt v2、COMMIT 13 TLV、JD 双签、counter 裁决、撤销时间语义候选定义、`HIST-KEY-TIME` 缺口与 WITNESS_ACK 外层 `BLOCKED` 不变；未运行 runtime tests |

### 10.4 R5.1.8.5 同步修订记录

| 项目 | 结论 |
|---|---|
| 固定 parent | `92b69b9b58d8fc28e3b396b5b944ffb2a5b8c163`；parent tree `8cca62b52a1bc097c18e157221a3c984652d2799` |
| 修正范围 | 只闭合 `PREFIX_INVALID` 从 Stage C → selector → Stage E 的显式传播；不重写 Stage A–F；DEC03 九步顺序不变 |
| AnchorSelection | `invariant_violation` / `prefix_status` / `prefix_error_sources` / `unknown` / `unknown_code` / `status` / `anchor`；`prefix_status` 来自 D 的历史前缀事实 |
| selector 冻结优先级 | ①内部不变量 → `INTERNAL_INDEX_INVARIANT_VIOLATION`；②确定性 INVALID → `PREFIX_INVALID`；③UNKNOWN；④MISSING；⑤FUTURE；⑥合法歧义 → `AMBIGUOUS`；⑦唯一 SELECTED；INVALID > UNKNOWN > VALID |
| 新错误码 | `COMMIT_PREFIX_INVALID`：Stage E 对 `prefix_status = PREFIX_INVALID` fail closed，携带 `prefix_error_sources`；不混为 MISSING / AMBIGUOUS / 普通签名错误 |
| Stage E 伪代码 | 显式分支顺序 invariant_violation → PREFIX_INVALID → PREFIX_UNKNOWN → MISSING → FUTURE → AMBIGUOUS → 唯一 anchor；不回退更早 VALID COMMIT |
| 两条路径 | WITNESS_ACK 与 SERVING_ADMITTED 共用同一 selector：`same prefix facts => same selector result => same prefix failure classification` |
| 向量 | 只细化 C-V47；C-V46、C-V48–C-V52 与 R3.2.10 同编号同预期；C-V1–C-V46 语义不变 |
| 边界保持 | 全部 R5.1.8.4 冻结项不变；最终 `COMMIT_PRECHECK` 仍在阶段一全部适用检查后产生；历史前缀 ACCEPT 不得误用为最终恢复 ACCEPT；未进入 B6-C，未运行 runtime tests |