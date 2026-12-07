# P2.5.1 — Stage E.1-P.1：Future Candidate Evidence & Status Closure
## 文档 3：引用绑定方案比较（A1 / A2 / B / C）

> `PROPOSED` 裁决材料。本阶段**不批准 E.1-P 方案 A、不冻结规范、不修改任何实现**。以下方案均为待审建议；任何"推荐"都不代表已获授权。

---

## 0. 问题重述（任务 §2）

> 当 D 显式引用未来 COMMIT 的 digest 时，后续绑定阶段如何可靠识别该未来 COMMIT，并区分其 VALID / INVALID / UNKNOWN 状态，同时不破坏 Receipt 验签顺序和 Stage B/C/D 职责边界？

三个事实必须分开（文档 1 §5.3 已给出当前实现证据）：
1. 某未来 COMMIT 记录存在 → Stage D 索引可确认（全部条目保留）。
2. 其**原始 digest** 与 Receipt 已验签字段 9 匹配 → VALID 条目可经 `fact.record_digest`；INVALID/UNKNOWN 条目**对象链无 digest**，当前不可仅凭 Stage B/C/D 完成。
3. 该 COMMIT 的语义/前缀验证结果 → 可经 outcome.status / prefix_status 读取，**前提是先用事实 2 定位到条目**。

---

## 1. 方案 A1：后续绑定阶段读取原始 COMMIT 记录（PROPOSED 分析）

### 1.1 设计描述
在 Receipt 完成九步第 5 步内层验签后：
- 以已验签字段 9 作为**引用身份**；
- 对 Stage A 已解析的原始 COMMIT 记录按冻结 `record_digest = SHA256(DOMAIN_RECORD || record_core)` 重算 digest（§5.3，冻结定义，非新算法）；
- 将匹配记录与 Stage B outcome / Stage C prefix fact 关联（经 sequence + identity，文档 1 §1.2）；
- 按冻结规则定案 FUTURE / INVALID / UNKNOWN / MISSING（未规定组合标 `UNSPECIFIED_BY_FROZEN_SPEC`）。

### 1.2 六项强制论证

| 论证项 | 结论 |
|---|---|
| 是否违反 selector 输入边界 | **不违反**：selector 仍只接受 `index` + `dependency_sequence`；A1 的全部动作在 selector 返回之后、九步验签阶段进行。§18.3.3 边界不变 |
| 是否违反 DEC03 九步顺序 | **顺序本身不变**（第 3 步解析、第 4 步定公钥、第 5 步验签、第 6 步比较）。但"重算 digest 并定位未来记录"发生在第 5 步之后、第 6 步之前，属于新增动作，是否属于"第 6 步比较"的一部分需协议层确认（PROPOSED） |
| 是否违反 Stage B/C/D 职责 | **不重做 B/C/D**：重算的是 Stage A 已定义的帧级 digest（§5.3），不重新做 JointDecision 验证、不重新传播前缀；关联仍用既有 outcome/fact 对象。符合"不重复实现 Stage B/C 已有验证" |
| TOCTOU / 记录身份替换风险 | **存在风险**：若"原始 COMMIT 记录"来自可变/未固定来源，重算 digest 可能对应不同记录。必须限定为 Stage A 在同一已验证 CCJ 前缀解析出的帧（冻结 `previous_record_digest` 链与 sequence 连续，§6.6 第 1 步），否则 attacker 可替换记录。**当前 `src/` 无生产装配点**（文档 1 §5.1），无法验证该约束是否已落实 |
| 如何确保原始记录与已验证日志位置一致 | 必须经 `CcjFrame.sequence` + `previous_record_digest` 链 + 帧签名验证（§6.6 第 1/2 步）绑定；字段 9 匹配后还需检查该记录的 `sequence >= D.sequence`（FUTURE 的定义），并检查其 outcome 状态。**PROPOSED**，非现有实现 |
| 是否需要新规范授权 | **需要**。冻结规范只授权 selector 读 index+sequence（§18.3.3）与第 6 步"字段 9 与预选 anchor 比较"（§6.6）；未授权"字段 9 验签后重算原始 frame digest 以定位未来记录"。且 §6.6 明令"不得由字段 9 反向挑选锚点"——A1 定位未来记录**不是挑选 anchor**（anchor 必须来自前序），但需在规范中明确该区分，避免被解释为绕过 |

### 1.3 可信数据来源（任务 §5-A1）

- **允许**：Stage A 已解析、已过 §6.6 第 1/2 步（帧结构 + 摘要链 + Writer 签名）的 `CcjFrame.raw_bytes` / `record_core`；已验签字段 9；既有 Stage B/C/D 对象。
- **禁止**：未验签 Receipt 字段（第 3 步之前）；未过 Stage A 结构验证的原始字节；未验签的 activation 三元组；witness identity 影响锚点选择。
- **不引入**：新信任根、新签名验证、新 digest 算法。

---

## 2. 方案 A2：调用方复用既有验证对象（PROPOSED 分析）

### 2.1 假设与实证核对
假设：调用方在同一冻结调用链中已持有原始 COMMIT 记录 + Stage B outcome + Stage C fact + Stage D index，则引用绑定阶段可直接关联，不需改 selector 接口。

**实证结果（VERIFIED，文档 1 §5.1）**：
- `src/` 全树中 `validate_commit_frame` / `validate_commit_prefixes` / `build_prefix_aware_commit_index` / `select_validated_commit_anchor` **只有定义，无生产调用点**（与 R-A2-R1 的 `PRODUCTION_WIRING_ABSENT` 同型）。
- 调用只出现在 `tests/test_iam_commit_*.py`。
- 因此"调用方已持有全部对象"在本基线**缺乏生产代码证据**。

### 2.2 即使假设调用方持有对象，仍存在的数据缺口
- Stage B VALID outcome 含 `fact.frame` 与 `fact.record_digest` → 可定位 VALID 未来 COMMIT。
- Stage B INVALID / UNKNOWN outcome `fact=None` → **无 digest、无 frame**；Stage C fact 无 digest 字段；Stage D 索引无按 digest 查询 API（文档 1 §2-§4）。
- 结论：**A2 单独不能闭合 F3 / F4 / F11 / F12**（INVALID/UNKNOWN 未来记录无法凭既有对象被字段 9 定位），除非补充 A1 的 Stage A frame 重算或方案 B 的索引扩展。

### 2.3 是否改变接口/顺序
- 接口：不改 selector（不增加参数、不读 Receipt）。
- 顺序：不改九步。
- 但**需要"调用方持有对象"这一调用链事实成立**，当前 `src/` 中不成立（必须先在协议层确认是否允许构建该调用链）。

---

## 3. 方案 B：扩展 Stage D 索引（备选，不实施）

| 维度 | 分析 |
|---|---|
| 是否需要保存原始 digest | 是：需在每条 index entry 增加 `record_digest`（含 INVALID/UNKNOWN 条目，从 Stage A frame 取），以支持按 digest 查询失败候选 |
| 是否需要保存失败候选身份信息 | 是：INVALID/UNKNOWN 当前只有 `source_sequence` + code；至少要保存可回指 Stage A frame 的标识或 digest 本身 |
| 是否改变索引语义 | **是**：当前索引语义是"Stage B outcome + Stage C fact 的配对与资格推导"（`iam_commit_index.py:107-116`）；增加 digest 字段使索引承担"身份反查"新职责 |
| 是否影响 Stage D 冻结边界 | **是**：`build_prefix_aware_commit_index(outcomes, prefix_facts)` 当前输入不含原始 frame，无法在 Stage D 内计算/获取 digest；需改输入签名或由调用方注入 → 违反 Stage D 「does NOT re-run Stage B or recompute Stage C」外的额外扩展，需新规范版本 |
| 是否影响 selector | 增加字段不直接改变 `select_validated_commit_anchor(index, sequence)` 的输入签名，但会改变索引 entry 结构，可能触发 `_validate_entries` 不变量扩展 |
| 是否需要新规范版本 | **需要**：R3.2.4 §18.2.3 索引内容、§18.3.3 输入边界、R5.1.8.5 索引不变量均需同步 |
| 本阶段动作 | **不实施、不修改索引**（任务 §11 禁止） |

---

## 4. 方案 C：其他方案（分类裁决，PROPOSED）

**C-1「限定 FUTURE 定案只在 VALID+PREFIX_VALID 未来记录上」**：
- 只有 F2（及 F8/F10 中匹配的 VALID 未来记录）可定案为 FUTURE；F3/F4/F5/F6/F11/F12 一律按各自冻结的 `UNVALIDATED` / `CONFIG_LAYER_UNKNOWN` / 前缀优先级处理，不进入 FUTURE。
- 优点：不 NEW 错误码、不改接口/顺序、不读未验签字段；与 §18.2.4 第 2 条「raw candidate 未过 B/C 不可作锚点」一致。
- 缺点：仍未解决"如何定位 INVALID/UNKNOWN 未来记录"——但**可以不需要定位**：若字段 9 未命中任何前序 anchor 且未命中任何 VALID 未来记录，则按 MISSING 或 `UNVALIDATED` fail closed，不强行推断未来引用（符合任务"不得把未找到有效候选当作引用了未来 COMMIT"）。
- 需要协议裁决：C-V42 明确要求"显式引用未来 digest → FUTURE"；若未来 COMMIT 是 INVALID，规范未定义（F3 `UNSPECIFIED_BY_FROZEN_SPEC`），C-1 采取 fail closed 不虚构 FUTURE，需审查确认。

**C-2「FUTURE 信号分级返回」**：selector 在 FUTURE 信号中附带未来条目的 `commit_sequence` 列表（不含 digest，不读 Receipt），供绑定阶段在九步第 5 步后按已验签字段 9 与这些 sequence 对应的 VALID 条目 digest 比较。
- 优点：不改输入签名（只在返回对象加字段，§18.3.3 允许"字段名可调整，语义必须全部表达"）；未来 sequence 来自 index 本身，不是 Receipt 字段。
- 缺点：绑定阶段仍需 VALID 条目的 digest（已有）；INVALID/UNKNOWN 条目即使给出 sequence 也无 digest（F3/F4/F11/F12 仍不闭合）；需规范明确返回字段语义。

---

## 5. 推荐裁决（PROPOSED，不自行冻结）

**推荐：A1 + C-1 的最小组合**，严格限定：
1. selector 接口、输入边界、七级优先级**完全不变**；selector 的 FUTURE 为**中间选择信号**（E.1-P PROPOSED 结论，本阶段不重新批准）。
2. 九步顺序不变；字段 9 只在第 5 步验签后用于**身份匹配**，且**不得反向挑选锚点**（§6.6 冻结原文）。
3. 原始 digest 重算只使用 Stage A 已验证帧的冻结 framing（§5.3），**不重做 Stage B/C**，不引入新信任根/签名。
4. 只有 **VALID + PREFIX_VALID 的未来记录**且 D 显式引用其 digest 时才定案 FUTURE（F2/F8/F10 中匹配的 VALID 未来记录）；F3/F4/F5/F6/F11/F12 按冻结的 fail-closed / 前缀优先级处理，`UNSPECIFIED_BY_FROZEN_SPEC` 项**留协议裁决**，不自行补造错误码。
5. 任何"未找到有效候选"都**不得**推断为"引用了未来 COMMIT"；任何"找到某条记录"都**不得**当作"该记录有效"。

**不推荐 A2 单独使用**（无生产调用链证据 + INVALID/UNKNOWN 数据缺口）；**不推荐 B 在本阶段实施**（需改 Stage D 冻结边界与新规范版本）；**C-2 作为可选增强**留审查决定。

---

## 6. 安全边界分析（任务 §8 交付要求之一，完整 10 项）

格式：`PROPERTY` / `CURRENT_EVIDENCE` / `RISK` / `PROPOSED_HANDLING`（非冻结） / `SPEC_AUTHORITY`

| # | PROPERTY | CURRENT_EVIDENCE | RISK | PROPOSED_HANDLING | SPEC_AUTHORITY |
|---|---|---|---|---|---|
| 1 | 未验签引用不能影响 selector | `iam_commit_anchor.py:281-298` 输入仅 index + sequence；无 Receipt 参数 | 无（接口层已闭合） | 保持冻结接口 | §18.3.3、§6.6 锚点预选边界 |
| 2 | 无效 COMMIT 不能成为有效 anchor | `_expected_eligibility` 要求 VALID + PREFIX_VALID（`iam_commit_index.py:124-141`） | 无（索引不变量强制） | 不放宽资格 | §18.2.4 第 2 条、§18.4.5 |
| 3 | UNKNOWN 不得静默降级为 MISSING | selector `:335-343` 单独返回 unknown_code；§18.3.3 明令不得混入 MISSING | 未来 UNKNOWN 的终局分类未规定（F4/F12） | 保留 UNKNOWN 分支；终局错误码待裁决 | §18.2.4 第 6 条、§18.3.3 |
| 4 | 原始 digest 匹配 ≠ 语义有效 | §5.3 digest 仅身份识别；`CommitValidationFact.frame` 只在 VALID（`:191-205`） | 把 digest 命中当有效性 | 身份匹配后必须读取 outcome.status / prefix_status | §5.3、§18.2.4 第 2 条 |
| 5 | 原始记录与验证 outcome 一一对应 | `fact.commit_validation_outcome is outcome`、`source_sequence == commit_sequence`（`iam_commit_index.py:268,272`） | 错配导致"匹配的 digest 属于另一 outcome" | 保持 identity + sequence 双校验；不另造关联键 | §18.2.3、R5.1.8.5 索引不变量 |
| 6 | 不因重算 digest 绕过 CCJ 链验证或 Writer 签名职责 | `iam_ccj.py:396-449` 摘要链与签名验证在 Stage A；重算 digest 用的是同一 `record_core` | 若从可变来源重算则身份替换 | 限定 Stage A 已验证帧来源；不重做验签但要求其已过 §6.6 第 1/2 步 | §5.3、§6.6 第 1/2 步 |
| 7 | 不重复实现 Stage B/C 已有验证 | Stage B/C/D 模块职责声明（文件头）明确不重做 | A1 可能被误解为重新验证语义 | 重算 digest 只做身份识别；语义状态直接读既有 outcome/fact | §4.3.1、§18.2.2 表 C |
| 8 | 不引入新的信任根 | 字段 9 用既有 Trust Root 第 4 步唯一公钥、第 5 步验签；digest 用冻结 DOMAIN_RECORD | 新字段/新签名方案 | 不增加参数、不增加签名域 | §6.6 第 4/5 步、§5.3 |
| 9 | 不改变 Receipt 签名验证顺序 | §6.6 九步顺序；第 5 步验签后第 6 步才比较字段 9 | 在验签前使用字段 9 | A1 动作限定在第 5 步成功之后；第 3 步仍只解析 | §6.6 第 3/5/6 步 |
| 10 | 不把未来记录存在误判为未来引用 | 当前 `iam_commit_anchor.py:312,348` 用 `future` 列表直接定 FUTURE（E.1-P 已标此缺陷） | 任意未来 COMMIT → FUTURE | E.1-P 方案 A PROPOSED 把 FUTURE 降为信号 + 已验签字段 9 定案；本阶段补充：只有匹配 VALID 未来记录才定案 | §18.2.4 第 6 条、C-V42 双分支 |

---

## 7. 结论与未决问题

- 本阶段**不批准** E.1-P 方案 A，**不冻结**任何规范。
- 推荐 A1+C-1 为 `PROPOSED` 最小改动路径；A2 需生产调用链证据；B 需新规范版本；F3/F4/F5/F6/F9/F11/F12 的终局分类保持 `UNSPECIFIED_BY_FROZEN_SPEC`。
- 最小待裁决问题：见文档 5 §未决问题（INVALID/UNKNOWN 未来引用的终局错误码 + 原始 digest 重算在绑定阶段的授权边界）。

`P2_5_1_STAGE_E_1_P_1 = READY_FOR_INDEPENDENT_REVIEW`。
