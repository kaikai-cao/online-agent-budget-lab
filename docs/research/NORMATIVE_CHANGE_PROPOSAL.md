# P2.5.1 — Stage E.1-P：规范修订草案（PROPOSED）

> **状态：PROPOSED**。本文不是已冻结规范；未经独立审查与协议层批准，不得标记 FROZEN。
> 基线：`a272463`。所有「原文」均逐字取自固定基线 blob；所有「修改后文本」为建议稿。
> 本阶段**不修改**任何规范文件本体；本文仅提交修订草案供审查。

---

## 总览

| # | 位置 | 修改性质 | 是否改变冻结接口 | 是否改变验证顺序 | 是否改变安全假设 |
|---|---|---|---|---|---|
| 1 | R3.2.4 §4.2 Stage E 伪代码 | 调用语义 | 否 | 否 | 否 |
| 2 | R3.2.4 §18.2.4 第 6 条 | 补注 | 否 | 否 | 否 |
| 3 | R3.2.4 §18.3.3 FUTURE 含义 | 语义收严 | 否 | 否 | 否 |
| 4 | R3.2.4 §18.4.5 错误分类 | 补注 | 否 | 否 | 否 |
| 5 | R3.2.6 §6.6 第 6 步 | 补注 | 否 | 否 | 否 |
| 6 | DEC01–DEC03 Register §8.2/§9 | 登记新增行 | 否 | 否 | 否 |
| 7 | C-V9/C-V22/C-V30/C-V42 | 注释补注 | 否 | 否 | 否 |

---

## 修订 1：R3.2.4 §4.2 Stage E 伪代码

**原文**：
```python
if selection.status == "MISSING":                return RR("COMMIT_ANCHOR_MISSING")
if selection.status == "FUTURE":                 return RR("COMMIT_ANCHOR_FUTURE")
if selection.status == "AMBIGUOUS":              return RR("COMMIT_ANCHOR_AMBIGUOUS")

# 7. 只有以上全部通过后才能使用锚点；不再从候选集合回退挑选。
anchor = selection.anchor
if anchor is None:                               return RR("COMMIT_ANCHOR_MISSING")
if anchor.sequence >= fr.sequence:               return RR("COMMIT_ANCHOR_FUTURE")
```

**修改后文本（PROPOSED）**：
```python
if selection.status == "MISSING":                return RR("COMMIT_ANCHOR_MISSING")
if selection.status == "AMBIGUOUS":              return RR("COMMIT_ANCHOR_AMBIGUOUS")

# FUTURE 是中间选择信号（前序无合格锚点 + 索引含未来 COMMIT），不是最终协议错误。
# 继续走九步验签；字段 9 在第 5 步验签后才可信。
if selection.status == "FUTURE":
    # 只分类，不挑选/改选锚点：本路径 anchor 为 None。
    if verified_field9_hits_future_commit_digest(validated_index, fr.sequence):
        return RR("COMMIT_ANCHOR_FUTURE")   # D 显式引用未来 digest
    return RR("COMMIT_ANCHOR_MISSING")      # 未显式引用未来 digest

# 7. 只有以上全部通过后才能使用锚点；不再从候选集合回退挑选。
anchor = selection.anchor
if anchor is None:                               return RR("COMMIT_ANCHOR_MISSING")
if anchor.sequence >= fr.sequence:               return RR("COMMIT_ANCHOR_FUTURE")  # 既有防线保留
```

**修改理由**：消除「selector FUTURE 直接映射最终 FUTURE」与 §18.2.4 合取条件的冲突；使 C-V42 双分支可区分。既有 `anchor.sequence >= fr.sequence` 防线保留不变。
**受影响向量**：C-V9、C-V22、C-V30、C-V42（终值不变）。
**接口/顺序/安全假设**：均不变。

---

## 修订 2：R3.2.4 §18.2.4 第 6 条

**原文**：
> 6. **无候选 / 未验证 / 未来 / 未知**：前序无合格 COMMIT → `COMMIT_ANCHOR_MISSING`；只有未来 COMMIT 且 D 显式引用未来 digest → `COMMIT_ANCHOR_FUTURE`；raw candidate 未通过 Stage B/C → `UNVALIDATED` fail closed；候选状态未知 → `CONFIG_LAYER_UNKNOWN` fail closed。

**修改后文本（PROPOSED，追加一句）**：
> 6. **无候选 / 未验证 / 未来 / 未知**：前序无合格 COMMIT → `COMMIT_ANCHOR_MISSING`；只有未来 COMMIT 且 D 显式引用未来 digest → `COMMIT_ANCHOR_FUTURE`；前序无合格 COMMIT、仅存在未来 COMMIT 但 D **未**显式引用未来 digest → `COMMIT_ANCHOR_MISSING`（未来 COMMIT 存在本身不构成 FUTURE）；raw candidate 未通过 Stage B/C → `UNVALIDATED` fail closed；候选状态未知 → `CONFIG_LAYER_UNKNOWN` fail closed。FUTURE 的最终判定在引用绑定阶段、字段 9 完成验签后作出。

**修改理由**：把隐含语义显式化；为修订 1 的 L3 定案提供规范依据。
**受影响向量**：C-V8、C-V29、C-V42 分支 A。
**接口/顺序/安全假设**：均不变。

---

## 修订 3：R3.2.4 §18.3.3 FUTURE 含义与返回表

**原文（冻结优先级第 5 步）**：
> 5. 检查未来引用 → `FUTURE`；

**原文（情况 D 表行）**：
> | D 合法索引下的选择失败 | 无可用前序锚点；引用未来 COMMIT；应用全部合法规则后仍无法唯一确定 | 分别 `COMMIT_ANCHOR_MISSING` / `COMMIT_ANCHOR_FUTURE` / `COMMIT_ANCHOR_AMBIGUOUS` |

**修改后文本（PROPOSED，分别替换并在表后追加说明）**：
> 5. 检查未来 COMMIT 存在性 → `FUTURE` **中间选择信号**（非最终协议错误；最终 FUTURE/MISSING 由引用绑定阶段在字段 9 验签后定案）；

> | D 合法索引下的选择失败 | 无可用前序锚点；索引含未来 COMMIT（FUTURE 中间信号）；应用全部合法规则后仍无法唯一确定 | 分别 `COMMIT_ANCHOR_MISSING` / 见下方 FUTURE 定案规则 / `COMMIT_ANCHOR_AMBIGUOUS` |

追加段落：
> `FUTURE` 中间信号的精确判据为「前序无合格锚点，且 Prefix-Aware 索引中存在 `sequence >= D.sequence` 的 COMMIT 条目」。它**不是** `COMMIT_ANCHOR_FUTURE` 的最终判定：调用方收到该信号后继续完成九步验签，仅在字段 9 于第 5 步验签成功后，据其是否命中未来 COMMIT `record_digest` 定案为 `COMMIT_ANCHOR_FUTURE`（命中）或 `COMMIT_ANCHOR_MISSING`（未命中）。selector 接口、返回字段、输入边界均不变。

**修改理由**：明确 L1 与 L3 的层次区分，保持接口冻结。
**受影响向量**：C-V9、C-V22、C-V30、C-V42。
**接口**：签名与字段**不变**；仅语义标注。
**顺序/安全假设**：不变。

---

## 修订 4：R3.2.4 §18.4.5 错误分类

**原文**：
> 只有索引自身全部不变量通过且前缀状态为 `PREFIX_VALID`、应用全部合法规则后仍无法唯一确定，才使用 `COMMIT_ANCHOR_AMBIGUOUS`；缺失 / 未来分别按 `COMMIT_ANCHOR_MISSING` / `COMMIT_ANCHOR_FUTURE` 分类，`PREFIX_INVALID` 按 `COMMIT_PREFIX_INVALID`、`PREFIX_UNKNOWN` 按对应 UNKNOWN fail-closed 错误分类。

**修改后文本（PROPOSED，替换「缺失 / 未来」子句）**：
> 只有索引自身全部不变量通过且前缀状态为 `PREFIX_VALID`、应用全部合法规则后仍无法唯一确定，才使用 `COMMIT_ANCHOR_AMBIGUOUS`；缺失按 `COMMIT_ANCHOR_MISSING` 分类；未来的最终分类遵循 §18.3.3 的两阶段定案：selector 返回 FUTURE 中间信号，字段 9 验签后显式引用未来 digest → `COMMIT_ANCHOR_FUTURE`，未显式引用 → `COMMIT_ANCHOR_MISSING`；`PREFIX_INVALID` 按 `COMMIT_PREFIX_INVALID`、`PREFIX_UNKNOWN` 按对应 UNKNOWN fail-closed 错误分类。

**修改理由**：与修订 1/3 保持一致；不改变任何错误码集合。
**受影响向量**：C-V42（终值不变）。
**接口/顺序/安全假设**：均不变。

---

## 修订 5：R3.2.6 §6.6 第 6 步

**原文**：
> 6. 将内层字段 9 与上一段预选得到的、该 WITNESS_ACK 前序已验证前缀中的 `ValidatedCommitAnchor.record_digest` 比较；同时保留字段 10 `joint_decision_digest` 和 activation 三元组与该 COMMIT 的绑定检查。只接受 Prefix-Aware Index 中按 R3.2.4 §18.2/§18.3 规则唯一确定的 COMMIT 锚点；不得使用 candidate，不得由字段 9 反向挑选锚点。多个正常前序 COMMIT 不构成歧义；D 之后的 activation revocation 不用于改写该历史锚点判断。

**修改后文本（PROPOSED，末尾追加一句；原句全部保留）**：
> ……（原文全部保留）。若 selector 返回 FUTURE 中间信号（前序无合格锚点、索引含未来 COMMIT），则本步改为：在字段 9 已于第 5 步验签成功的前提下，判定其是否命中某个 `sequence >= D.sequence` 的已验证 COMMIT `record_digest`；命中 → `COMMIT_ANCHOR_FUTURE`，未命中 → `COMMIT_ANCHOR_MISSING`。该分支只做错误分类，**不产生、不挑选、不修改锚点**。

**修改理由**：为 L3 定案指定唯一可信使用点（第 5 步之后），并复述「不得反向挑选锚点」约束。
**受影响向量**：C-V9、C-V22、C-V30、C-V42。
**接口/顺序/安全假设**：九步顺序不变；字段 9 首次可信使用点仍为第 5 步之后；不变。

---

## 修订 6：DEC01–DEC03 Integration Register §8.2 与 §9

**原文（§8.2 职责边界表节选）**：
> | 三方镜像集成 | 外层 = 内层字段 9 = COMMIT `record_digest` | 不新增信任根；不替代 COMMIT 验证 |

**修改后文本（PROPOSED，在 §8.2 表末追加一行）**：
> | FUTURE 两阶段定案（`PROPOSED`） | selector 产出 FUTURE 中间信号；引用绑定阶段在字段 9 验签后定案 `COMMIT_ANCHOR_FUTURE` / `COMMIT_ANCHOR_MISSING` | 不读取未验签 Receipt；不由字段 9 挑选锚点；不改变九步顺序与错误码集合 |

**原文（§9 状态汇总表节选）**：
> | selector 输入 | 只接受 `prefix_aware_index` 与 `dependency_sequence`；不读取 Receipt 字段 9/10、未验签 activation 三元组或 witness identity |

**修改后文本（PROPOSED，在其后追加一行）**：
> | FUTURE 语义裁决 | `PROPOSED`：selector FUTURE 为中间选择信号；最终 FUTURE/MISSING 由引用绑定阶段在字段 9 验签后定案；C-V42 双分支可在同一 selector 输入下分别得到 MISSING / FUTURE |

**修改理由**：登记阶段职责与调用关系，保持 Register 与规范同步。
**受影响向量**：C-V42。
**接口/顺序/安全假设**：均不变。

---

## 修订 7：C-V9 / C-V22 / C-V30 / C-V42 注释补注

以下向量**预期结果均不改**，仅在理由列补注层次说明（PROPOSED）：

| 向量 | 原理由 | 补注（PROPOSED） |
|---|---|---|
| C-V9 | 禁止（引用未来） | selector 返回 FUTURE 中间信号；最终 `COMMIT_ANCHOR_FUTURE` 在字段 9 验签后定案，终值不变 |
| C-V22 | 禁止（未来引用） | 同 C-V9；终值不变 |
| C-V30 | 未来 COMMIT 不得作为锚点 | 显式引用 `C1.record_digest`；两阶段定案得 FUTURE；终值不变 |
| C-V42 | 未来 COMMIT 不参与历史锚点选择 | 双分支 selector 输入相同，均返回 FUTURE 中间信号；分支 A（未显式引用）→ MISSING，分支 B（显式引用）→ FUTURE；终值与原文一致 |

**修改理由**：记录 selector 信号与最终结果的层次，不改变向量终值。
**接口/顺序/安全假设**：均不变。

---

## 未被修改的冻结项（显式声明）

- selector 函数签名 `select_validated_commit_anchor(prefix_aware_index, dependency_sequence)`；
- `AnchorSelection` 字段集合与 `status` 四值枚举（SELECTED/MISSING/FUTURE/AMBIGUOUS）；
- 七级冻结优先级次序（仅第 5 步语义标注调整）；
- 错误码集合（不新增、不删除、不改值）；
- DEC03 九步顺序与每一步职责；
- Trust Root 唯一公钥、Writer 外层验签、Witness 内层验签、三个外层镜像；
- Receipt v2 / DEC03 三方 digest raw32 精确比较 / counter 事务裁决；
- COMMIT 13 TLV、JD 双签、`joint_decision_digest` 重算；
- `HIST-KEY-TIME` 缺口、activation revocation 非追溯候选定义、WITNESS_ACK 外层 `BLOCKED`；
- 所有测试向量的最终预期结果。

---

## 终态

```text
NORMATIVE_CHANGE_PROPOSAL = PROPOSED / READY_FOR_INDEPENDENT_REVIEW
```
