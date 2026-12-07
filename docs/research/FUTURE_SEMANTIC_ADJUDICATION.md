# P2.5.1 — Stage E.1-P：FUTURE 语义协议裁决

> 状态：`P2_5_1_STAGE_E_1_P = READY_FOR_INDEPENDENT_REVIEW`
> 性质：协议设计裁决材料（**PROPOSED**，非 FROZEN、非 APPROVED）。
> 固定基线：`a272463501176537039eaa126a0cdfcd1763fc48`（tree `e779aadc2c03146a0f73fc893bf7d1d0e2e922a5`，parent `6c6d33941d2ec5c38c0279a38e7dab17d95764ab`）。
> 本文只给出裁决建议与规范修订草案，不修改任何实现、不修改既有冻结规范文件。

---

## 1. 核心问题

`COMMIT_ANCHOR_FUTURE` 的完整触发条件要求两个事实同时成立：

1. 前序（`< D.sequence`）无合格锚点，且存在未来 COMMIT；
2. **D 显式引用了未来 COMMIT 的 digest**。

但 selector 的冻结接口 `select_validated_commit_anchor(prefix_aware_index, dependency_sequence)` **不允许**读取 Receipt 字段 9/10，因而无法独立判断事实 2。C-V42 的两个分支因此可能具有完全相同的 selector 输入，却要求不同的最终协议结果（MISSING vs FUTURE）。

待裁决的唯一问题：在保持 selector 接口不变的前提下，selector 返回的 FUTURE 应否从「最终协议错误状态」调整为「中间选择信号」，并把最终定案下移到引用绑定阶段？

---

## 2. 原文证据（逐条核对，均为固定基线 blob）

### 2.1 R3.2.4 §18.2.4 第 6 条（`IAM-R-A2-UNIFIED-EXECUTOR-CONFIG-TRUST-SPEC-R3.2.4.md`）

> 6. **无候选 / 未验证 / 未来 / 未知**：前序无合格 COMMIT → `COMMIT_ANCHOR_MISSING`；**只有未来 COMMIT 且 D 显式引用未来 digest → `COMMIT_ANCHOR_FUTURE`**；raw candidate 未通过 Stage B/C → `UNVALIDATED` fail closed；候选状态未知 → `CONFIG_LAYER_UNKNOWN` fail closed。

该条明确 FUTURE 是**合取条件**（未来 COMMIT ∧ 显式引用），不是单条件。

### 2.2 R3.2.4 §18.3.3 输入边界

> 该函数只接受前缀索引与依赖记录 sequence；不读取 Receipt 字段 9（`commit_record_digest`）、字段 10（`joint_decision_digest`）、未验签 activation 三元组、witness identity，也不得根据未验签 Receipt 字段挑选"最匹配"的 COMMIT。
>
> 冻结的 selector 判断优先级：1 索引内部不变量；2 `PREFIX_INVALID`；3 `PREFIX_UNKNOWN`；4 合法前序锚点→无则 `MISSING`；**5 检查未来引用 → `FUTURE`**；6 `AMBIGUOUS`；7 唯一 `SELECTED`。

同时该节原文写明：

> 锚点候选预选只依赖日志位置和已验证的 COMMIT 前缀索引；它是后续绑定的输入，不是字段绑定、接受判定或最终有效 COMMIT。Trust Root 验证、Witness 内层验签与三个外层镜像比较仍按 R3.2.6 §6.6 的 DEC03 九步顺序执行。

→ 原文已把 selector 结果定位为「预选输入」，而非最终判定。

### 2.3 R3.2.4 §18.4.5

> selector 输入边界仍冻结为 `select_validated_commit_anchor(prefix_aware_index, dependency_sequence)`，不增加 Receipt 字段、未验签 activation 三元组或 witness identity 输入。……缺失 / 未来分别按 `COMMIT_ANCHOR_MISSING` / `COMMIT_ANCHOR_FUTURE` 分类。

### 2.4 R3.2.4 §4.2 主流程伪代码（Stage E 段）

```python
if selection.status == "MISSING":                return RR("COMMIT_ANCHOR_MISSING")
if selection.status == "FUTURE":                 return RR("COMMIT_ANCHOR_FUTURE")
if selection.status == "AMBIGUOUS":              return RR("COMMIT_ANCHOR_AMBIGUOUS")
anchor = selection.anchor
if anchor is None:                               return RR("COMMIT_ANCHOR_MISSING")
if anchor.sequence >= fr.sequence:               return RR("COMMIT_ANCHOR_FUTURE")
```

→ 第 5 行 `if selection.status == "FUTURE": return RR("COMMIT_ANCHOR_FUTURE")` 把 selector 状态直接映射成最终错误码，是冲突的直接来源；紧随其后的 `if anchor.sequence >= fr.sequence` 是**已有的二次防线**：它证明规范本身已承认「拿到 anchor 后再判一次是否未来」是合法的两阶段结构。

### 2.5 R3.2.4 §18.2.2 表 C（四类判断时间边界）

> C. 历史锚点选择与依赖绑定 | Stage E | Prefix-Aware `ValidatedCommitIndex` 与依赖记录 D 的 `sequence`；**已验签引用字段只在九步顺序第 6 步做绑定比较，不参与候选选择** | 唯一 `ValidatedCommitAnchor` 或明确 fail-closed 原因 | … selector 不读取 Receipt 未验签字段 …

### 2.6 R3.2.6 §6.6 DEC03 九步顺序（锚点预选边界原文）

> **锚点预选与九步顺序的边界**：在下列九步之前，Stage E 可调用 `select_validated_commit_anchor(prefix_aware_index, dependency_sequence=fr.sequence)` 预选候选锚点；该函数只输入前缀索引与依赖记录 sequence，不读取 Receipt 字段 9/10、未验签 activation 三元组或 witness identity，也不按未验签字段挑选"最匹配"的 COMMIT。预选不是字段绑定、不是接受判定；其结果只在第 6 步参与比较……

九步顺序：1 帧结构 → 2 Writer 验签 → 3 Receipt 解析（**只解析与提取，不宣称内层签名验证成功**）→ 4 Trust Root/key 唯一公钥 → 5 Witness 内层验签 → 6 字段 9 与预选 anchor 比较 → 7/8/9 三个外层镜像。

> 第 6 步：将内层字段 9 与上一段预选得到的 `ValidatedCommitAnchor.record_digest` 比较……**不得由字段 9 反向挑选锚点**。

→ 字段 9 在**第 5 步验签成功后**才成为可信引用事实；第 6 步是首个可信使用点。

### 2.7 R3.2.10 / R3.2.10-R1 重点向量（两版原文一致）

| 向量 | 原文要旨 |
|---|---|
| C-V8 | WITNESS_ACK 引用不存在的 COMMIT → `anchor=MISSING` |
| C-V9 | WITNESS_ACK 引用未来 COMMIT → `anchor=FUTURE` |
| C-V12 | 字段 9 ≠ COMMIT `record_digest` → `anchor=VALID`，绑定失配 |
| C-V22 | COMMIT 位于依赖记录之后（未来引用）→ `anchor=FUTURE` |
| C-V25 | COMMIT 全局检查通过但绑定失败 → `anchor=VALID`，绑定失配 |
| C-V29 | `W1`；D=`W1` → `COMMIT_ANCHOR_MISSING` |
| C-V30 | `W1, C1`；D=`W1`，显式引用 `C1.record_digest` → `COMMIT_ANCHOR_FUTURE` |
| C-V41 | 字段 9 指向 `C2` 但内层签名无效 → `C1` 锚点，REJECT `WITNESS_SIGNATURE_INVALID`；不得通过未验签字段 9 改选 `C2` |
| C-V42 | `W1, C2(future)`，selector 输入含未来 COMMIT → 默认 `COMMIT_ANCHOR_MISSING`；**显式引用未来 digest 时为 `COMMIT_ANCHOR_FUTURE`** |

### 2.8 DEC01–DEC03 Integration Register 第 9 节

第 9 节登记 `selector 输入` 为「只接受 `prefix_aware_index` 与 `dependency_sequence`；不读取 Receipt 字段 9/10」，第 8.2 节职责边界表把「三方镜像集成」独立列为「外层 = 内层字段 9 = COMMIT `record_digest`」，与引用绑定职责分离。

---

## 3. 已知语义冲突（待裁决，非预授权结论）

| 要求 | 来源 | 冲突点 |
|---|---|---|
| A：FUTURE = 未来 COMMIT ∧ D 显式引用未来 digest | §18.2.4 第 6 条、C-V30、C-V42 | 需要 Receipt 引用事实 |
| B：selector 只读 index + sequence | §18.3.3、§18.4.5、Register §9 | 拿不到 Receipt 引用事实 |
| C：selector 接口不增加 Receipt 输入 | §18.4.5 | 不能靠加参数解决 |
| D：selector FUTURE 直接映射最终 FUTURE | §4.2 伪代码 | 把 B 的中间状态当成 A 的最终状态 |

C-V42 双分支对照（selector 输入完全相同：index 含 `C2(future)`、sequence = `W1.sequence`）：

| 情形 | 未来 COMMIT | D 显式引用未来 digest | selector 可见 | 规范预期 |
|---|---|---|---|---|
| A | 存在 | 否 | 相同 | `COMMIT_ANCHOR_MISSING` |
| B | 存在 | 是 | 相同 | `COMMIT_ANCHOR_FUTURE` |

结论：selector 在冻结接口内**不可能**区分 A/B；若坚持「selector FUTURE = 最终 FUTURE」，C-V42 分支 A 必被错判为 FUTURE。

---

## 4. 方案比较

### 4.1 方案 A：两阶段定案（推荐，PROPOSED）

- **第一阶段（Anchor Selector）**：保持接口与七级优先级不变。FUTURE 从「最终协议错误状态」降级为「**中间选择信号**」，其精确含义收严为：*前序无合格锚点，且索引中存在 `sequence >= D.sequence` 的 COMMIT 条目*。selector 不读 Receipt、不改变任何输入。
- **第二阶段（Receipt 引用绑定，九步第 6 步）**：调用方收到 FUTURE 信号后**不立即返回**，继续完成九步验签；在第 5 步 Witness 内层验签成功后，用已验签字段 9 判断 D 是否显式引用了某个未来 COMMIT 的 `record_digest`：
  - 命中未来 digest → `COMMIT_ANCHOR_FUTURE`；
  - 未命中 → `COMMIT_ANCHOR_MISSING`。
- **与既有防线的关系**：§4.2 已有的 `if anchor.sequence >= fr.sequence: return RR("COMMIT_ANCHOR_FUTURE")` 保留，作为拿到 anchor 路径下的独立防御；两阶段定案只处理「无锚点 + 有未来 COMMIT」路径。

**优点**：
1. selector 接口、字段、输入边界**完全不变**（满足 §18.3.3、§18.4.5、Register §9）。
2. 字段 9 仍在**第 5 步验签之后**才被使用（满足 §6.6；不提前解析、不改 Trust Root 顺序）。
3. 不使用字段 9 反向挑选锚点：FUTURE 信号阶段根本无 anchor；第二阶段只在两个 fail-closed 结果间分类，不产生新锚点（满足 C-V41）。
4. C-V42 双分支获得不同且正确的最终结果。
5. 所有涉及向量（C-V8/9/22/29/30/42）的最终结果均保持原值，无需改动向量预期。

**代价**：需要把 selector 的 FUTURE 语义在 §18.3.3/§18.4.5 中明确标为「中间信号」，并修改 §4.2 伪代码第 5 行的直接映射。属于**规范文字与调用语义修订**，不是接口变更、不是安全假设变更。

### 4.2 方案 B：扩展 selector 接口（不推荐）

让 selector 接收一个「D 是否显式引用未来 digest」的**已验证**布尔事实。

- 该事实只能由九步第 5 步之后的引用绑定阶段产生，但 selector 在九步**之前**调用（§6.6 原文）——直接违反调用时序。
- 引入新参数直接违反 §18.4.5「不增加 Receipt 字段输入」与 Register §9。
- 若改为「先验签再选择」，则改变九步顺序与锚点预选时点，牵动 Stage E 全流程。
- 若不验签就传入布尔，则等价于让未验签 Receipt 数据影响锚点选择，违反 C-V41 与 §6.6 第 6 步「不得由字段 9 反向挑选锚点」。

结论：仅增加普通布尔参数不能解决问题；方案 B 需要同时改接口、改时序、改安全边界，**不推荐**。

### 4.3 方案 C：合并为单一「选择失败 + 引用证据」返回对象（备选，不推荐）

让 selector 返回 `MISSING_OR_FUTURE` 复合状态，携带「是否存在未来 COMMIT」子字段，由调用方二次分类。

- 相比方案 A 多引入一个新枚举值，扩大 `AnchorSelection.status` 冻结集合。
- 仍需调用方在读得已验签引用后二次定案，本质与方案 A 相同，但改动面更大、兼容性更差。

---

## 5. 推荐裁决（PROPOSED，待独立审查）

**推荐方案 A**。核心裁决三问的答复：

1. **selector 的 FUTURE 是中间选择信号，不是最终协议错误状态。** 最终 `COMMIT_ANCHOR_FUTURE` / `COMMIT_ANCHOR_MISSING` 由引用绑定阶段定案。
2. **D 是否显式引用未来 COMMIT digest，由引用绑定阶段判断**，且必须使用已验签的 Receipt 字段 9（WITNESS_ACK，九步第 5–6 步）或等价的已验签 SERVING_ADMITTED 引用字段——不得使用未验签数据。
3. **MISSING / FUTURE / 绑定失败三类区分**：无前序锚点且未显式引用→MISSING；无前序锚点且显式引用未来 digest→FUTURE；有锚点但字段 9/10/三元组与锚点不符→对应绑定失败码（如 `WITNESS_COMMIT_BINDING_MISMATCH` / `ADMISSION_DANGLING_COMMIT`）。
4. **不破坏验签顺序**：方案 A 不改变九步顺序；字段 9 首次可信使用点仍为第 5 步验签之后、第 6 步绑定比较处；两阶段定案不引入循环依赖（见 `FUTURE_STATE_TRANSITION_TABLE.md` §4）。

该裁决为 **PROPOSED**，须经独立审查与协议层批准后才可标记 FROZEN；本文不代为冻结。

---

## 6. 安全边界分析

| 安全性质 | 方案 A 下是否保持 | 依据 |
|---|---|---|
| selector 不读未验签 Receipt | 保持 | 接口与输入边界不变；FUTURE 信号仅来自 index 中 `sequence >= D` 条目 |
| 字段 9 第 5 步验签后才可信使用 | 保持 | 第二阶段定案置于九步第 6 步，第 3 步只解析 |
| 不得由字段 9 反向挑选锚点 | 保持 | FUTURE 路径无 anchor 可选；第二阶段只做错误码分类，不产生/改选锚点 |
| C-V41 签名无效时不得改选 C2 | 保持 | 第 5 步验签失败即 REJECT `WITNESS_SIGNATURE_INVALID`，早于任何字段 9 定案 |
| PREFIX_INVALID 不回退 | 保持 | 七级优先级 1–3 不变，先于 FUTURE 信号判定 |
| 两条依赖路径分类一致 | 保持 | WITNESS_ACK / SERVING_ADMITTED 共用同一 selector 与同一定案规则 |
| 不提前输出 `VALID_COMMIT_PRESENT` / `COMMIT_PRECHECK` | 保持 | 方案 A 只调整 fail-closed 分类，未触及最终判定 |
| 未来 COMMIT 不作为锚点 | 保持 | 未来 COMMIT 仅作为 FUTURE 信号的触发事实，从不进入候选集合 |

**未改变**：Receipt v2、DEC03 九步顺序、Trust Root 唯一公钥规则、Writer/Witness 签名分离、counter 裁决、COMMIT 13 TLV、JD 双签、`HIST-KEY-TIME` 缺口、WITNESS_ACK 外层 `BLOCKED`。

---

## 7. 停止条件自检（任务 §8）

| # | 停止条件 | 结论 |
|---|---|---|
| 1 | 找不到冻结规范原文 | 未触发：§4.2/§4.3.2/§4.3.3/§18.2.2/§18.2.4/§18.3.3/§18.4.5、R3.2.6 §6.6、R3.2.10/R1、Register §9 全部找到并引用 |
| 2 | 版本间 FUTURE 定义冲突且无法确定权威版本 | 未触发：R3.2.10 与 R3.2.10-R1 的 C-V8/9/12/22/25/29/30/41/42 原文一致；R3.2.4 为 §18 权威定义；冲突是 selector 信息表达缺口，不是版本冲突 |
| 3 | C-V42 双分支无法在既有顺序内得到不同结果 | 未触发：方案 A 在九步第 5–6 步用已验签字段 9 区分，顺序不变 |
| 4 | 方案 A 需未授权改变冻结接口 | 未触发：函数签名、返回字段、输入边界均不变；只收严 FUTURE 语义（PROPOSED 修订） |
| 5 | 方案 B 需用未验签 Receipt 字段 | 不适用：方案 B 被否决，未采用 |
| 6 | 方案改变 Trust Root/Writer/Receipt 验签边界 | 未触发：九步顺序与验签边界不变 |
| 7 | 规范未授权修改错误码或测试向量 | 未触发：不新增/不改错误码；C-V42 双分支预期本就不同，方案 A 保持其原值（仅补注 selector 信号与最终结果的层次） |

全部停止条件未触发，裁决材料可进入独立审查。

---

## 8. 终态

```text
P2_5_1_STAGE_E_1_P = READY_FOR_INDEPENDENT_REVIEW
```

仅表示裁决材料已备妥、可供独立审查；**不代表**任何方案已获 APPROVED 或 FROZEN。完成后立即停止，不启动 Stage E.1 实现，不进入 Stage F。
