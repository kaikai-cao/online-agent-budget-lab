# P2.5.1 — Stage E.1-P.1：Future Candidate Evidence & Status Closure
## 文档 4：C-V 向量逐项复核与 F2–F12 覆盖对照

> 向量原文逐字核对自 R3.2.10 与 R3.2.10-R1（两版语义一致，见文档 5）。"规范是否明确规定"列标 `UNSPECIFIED_BY_FROZEN_SPEC` 时表示冻结向量未覆盖该具体组合。

---

## 1. 九个重点向量逐项复核（任务 §7）

每列对应任务 §7 要求的一项。"原始 digest"指 §5.3 `record_digest = SHA256(DOMAIN_RECORD || record_core)`，在 Stage A 可计算。

| 向量 | 原始 COMMIT 存在 | 原始 digest 可计算 | Stage B 状态 | Stage C 状态 | Stage D 保留 | Receipt 验签 | 字段 9/10 可信 | 与未来记录 digest 匹配 | 最终结果 | 规范明确规定 |
|---|---|---|---|---|---|---|---|---|---|---|
| **C-V8** WITNESS_ACK 引用不存在 COMMIT | 否（被引用对象不存在） | N/A | N/A | N/A | 无可匹配条目 | 假设已完成 | 可信（验签后） | 否（不存在） | `REJECT: CONFIG_LAYER_INVALID` / `anchor=MISSING` | **是**：§18.2.4 第 6 条；R3.2.10(-R1) C-V8 原文 |
| **C-V9** WITNESS_ACK 引用未来 COMMIT | 是（未来） | 是（Stage A） | 向量未细分（默认 VALID） | 向量未细分（默认 PREFIX_VALID） | 是（全部条目保留） | 假设已完成 | 可信（验签后） | 是（显式引用） | `REJECT: CONFIG_LAYER_INVALID` / `anchor=FUTURE` | **部分**：FUTURE 终值明确；但未来 COMMIT 的 B/C 状态未细分 → F3/F4/F11/F12 未覆盖 |
| **C-V12** Receipt 字段 9 ≠ COMMIT record_digest | 是（前序 anchor） | 是 | VALID | PREFIX_VALID | 是 | 已完成 | 可信 | 否（与前序 anchor 不等） | `WITNESS_COMMIT_BINDING_MISMATCH` / `CONFIG_LAYER_INVALID` | **是**：§4.3.2 第 5 条、C-V12 原文；属于"有前序 anchor 但字段 9 不等"，与 F7「前序无 anchor」不同 |
| **C-V22** COMMIT 位于依赖记录之后（未来引用） | 是（未来） | 是 | 向量未细分（默认 VALID） | 向量未细分（默认 PREFIX_VALID） | 是 | 假设已完成 | 可信 | 是（显式引用） | `anchor=FUTURE` / `CONFIG_LAYER_INVALID` | **部分**：同 C-V9；未来记录语义状态未细分 |
| **C-V25** COMMIT 全局检查通过但 WITNESS_ACK 绑定失败（字段 9/10/三元组） | 是（前序） | 是 | VALID | PREFIX_VALID | 是 | 已完成 | 可信 | 否（绑定失配） | `CONFIG_LAYER_INVALID` → #25 | **是**：C-V25 原文、§4.3.2 第 5-6 条 |
| **C-V29** `W1`；D = `W1` | 否（前序无 COMMIT） | N/A | N/A | N/A | 无可匹配条目 | 假设已完成 | 可信 | 否 | `REJECT: COMMIT_ANCHOR_MISSING` | **是**：C-V29 原文、§18.2.4 第 6 条；F1 覆盖 |
| **C-V30** `W1, C1`；D = `W1`，显式引用 `C1.record_digest` | 是（`C1` 未来） | 是 | 向量未细分（默认 VALID） | 向量未细分（默认 PREFIX_VALID） | 是 | 假设已完成 | 可信 | **是**（显式引用 C1 未来 digest） | `REJECT: COMMIT_ANCHOR_FUTURE` | **部分**：FUTURE 终值明确；C1 的 Stage B/C 状态未细分（默认合格） |
| **C-V41** `C1, W1, C2`；字段 9 指向 C2 但内层签名无效 | 是（`C1` 前序 + `C2` 未来） | 是 | `C1` VALID；`C2` 未细分 | `C1` PREFIX_VALID；`C2` 未细分 | 是 | **失败**（第 5 步 `WITNESS_SIGNATURE_INVALID`） | **不可信**（字段 9 指向 C2 但签名无效） | 不可信匹配，不得采用 | `REJECT: WITNESS_SIGNATURE_INVALID`，anchor 仍为 `C1` | **是**：C-V41 原文、§6.6 第 5 步、§4.3.2 第 4 条"不得由字段 9 反向挑选锚点" |
| **C-V42** `W1, C2(future)`；D=`W1`；selector 输入含未来 COMMIT | 是（`C2` 未来） | 是 | `C2` 未细分（默认 VALID） | `C2` 未细分（默认 PREFIX_VALID） | 是 | 假设已完成 | 分支 A 无可信引用；分支 B 可信 | 分支 A 否；分支 B 是 | 分支 A `COMMIT_ANCHOR_MISSING`；分支 B `COMMIT_ANCHOR_FUTURE` | **部分**：双分支终值明确；但两分支 selector 输入相同，E.1-P PROPOSED 方案 A 负责在九步第 5 步后区分（本阶段不重新批准） |

### 1.1 C-V42 双分支对照（任务 §7 特别要求）

| 分支 | selector 输入 | selector 输出（当前实现） | 九步第 5 步后字段 9 | 匹配未来 `C2` digest | 最终协议结果 | 依据 |
|---|---|---|---|---|---|---|
| A（未显式引用） | `index(W1,C2)` + D.sequence | `FUTURE` 信号（因存在未来 COMMIT，`iam_commit_anchor.py:348`） | 可信，但引用 digest ≠ C2.record_digest（或未引用） | 否 | `COMMIT_ANCHOR_MISSING` | §18.2.4 第 6 条 + C-V42 原文；E.1-P PROPOSED 两阶段定案 |
| B（显式引用 C2 digest） | `index(W1,C2)` + D.sequence（与 A **完全相同**） | `FUTURE` 信号（同 A） | 可信，字段 9 = C2.record_digest | 是（若能定位 C2） | `COMMIT_ANCHOR_FUTURE` | 同上；C-V30 同型。定位 C2 依赖 VALID 条目的 `fact.record_digest`（文档 1 §2） |

**双分支可区分性（VERIFIED）**：两个分支的 selector 输入完全相同，必须在九步第 5 步后用**已验签**字段 9 区分；E.1-P 已给出该两阶段结构（PROPOSED），本阶段证据（§6.6 第 5/6 步）支持该结构在既有九步顺序内可实现，不触发停止条件 4。若 C2 为 INVALID/UNKNOWN，则属 F3/F4，本阶段标 `UNSPECIFIED_BY_FROZEN_SPEC`，不自行裁决。

---

## 2. F2–F12 与现有 C-V 向量覆盖对照（任务 §7）

`NO_FROZEN_VECTOR` 表示没有冻结向量精确覆盖该状态组合。

| 组合 | 简述 | 覆盖向量 | 覆盖状态 | 说明 |
|---|---|---|---|---|
| F2 | 未来 VALID+PREFIX_VALID，digest 匹配 | C-V9 / C-V22 / C-V30 / C-V42-B | **部分覆盖**：向量默认未来记录合格，未显式标注 `VALID+PREFIX_VALID` | FUTURE 终值有冻结依据；未来记录 B/C 状态是默认假设而非显式向量条件 |
| F3 | 未来 INVALID，digest 匹配 | 无 | `NO_FROZEN_VECTOR` | 冻结向量未定义"显式引用 INVALID 未来 COMMIT"；只有 `UNVALIDATED` 通用语义（§18.2.4 第 6 条） |
| F4 | 未来 UNKNOWN，digest 匹配 | 无 | `NO_FROZEN_VECTOR` | 未定义"显式引用 UNKNOWN 未来 COMMIT"终局码；只有 `CONFIG_LAYER_UNKNOWN` 通用语义 |
| F5 | 未来 VALID+PREFIX_INVALID，digest 匹配 | 无（C-V47 属前序 PREFIX_INVALID） | `NO_FROZEN_VECTOR` | C-V47 覆盖的是 D 的**历史前缀** PREFIX_INVALID，不是未来条目自身的前缀状态 |
| F6 | 未来 VALID+PREFIX_UNKNOWN，digest 匹配 | 无 | `NO_FROZEN_VECTOR` | 未定义未来条目 PREFIX_UNKNOWN 对 FUTURE 定案的作用 |
| F7 | 存在未来记录但 digest 不匹配 | C-V8（引用不存在 COMMIT） | **部分覆盖**：C-V8 是"被引用对象不存在"，F7 是"存在但未匹配" | MISSING 终值可由 §18.2.4 第 6 条推出；无专门向量 |
| F8 | 多条未来记录仅一条匹配 | 无 | `NO_FROZEN_VECTOR` | 冻结向量均为单未来记录（C1/C2）；多条未定义 |
| F9 | 多条未来记录相同 digest | 无 | `NO_FROZEN_VECTOR` | 索引保证 sequence 严格递增但不保证 digest 唯一；无冻结向量 |
| F10 | 同 digest 同时出现在前序与未来 | 无 | `NO_FROZEN_VECTOR` | 前序选择规则（§18.2.4 第 1/3 条）隐含处理，但无专门向量 |
| F11 | 未来结构可解析但语义 INVALID | 无 | `NO_FROZEN_VECTOR` | 同 F3；且当前 Stage B INVALID outcome 无 digest，身份识别路径未授权 |
| F12 | 未来语义 UNKNOWN（环境/依赖缺失） | 无 | `NO_FROZEN_VECTOR` | 同 F4；不得降级为 MISSING |

### 2.1 覆盖统计

- 完整覆盖：F1（C-V29）；部分覆盖：F2、F7；`NO_FROZEN_VECTOR`：F3、F4、F5、F6、F8、F9、F10、F11、F12（9 项）。
- **结论（REPORTED/PROPOSED）**：冻结向量对"未来 COMMIT 的语义/前缀状态细分"覆盖不足。本阶段不补造向量或错误码；9 个未覆盖组合在文档 2 中已逐项标注可确定部分与 `UNSPECIFIED_BY_FROZEN_SPEC` 部分。

---

## 3. 向量原文一致性核对（VERIFIED）

R3.2.10 与 R3.2.10-R1 中九个向量逐字核对（行号：R3.2.10 行 158/159/162/172/175/184/185/201/202；R3.2.10-R1 行 216/217/220/237/240/249/250/266/267）：

- C-V8 / C-V9 / C-V12 / C-V22 / C-V25：两版文本完全一致（`anchor=MISSING/FUTURE/VALID`、`CONFIG_LAYER_INVALID` → #25）。
- C-V29 / C-V30 / C-V42：两版文本完全一致（MISSING / FUTURE / C-V42 双分支）。
- C-V41：两版文本完全一致（`WITNESS_SIGNATURE_INVALID`，不得通过未验签字段 9 改选 C2）。
- 无(version conflict)，停止条件 8 不触发。

---

## 4. 终态

`P2_5_1_STAGE_E_1_P_1 = READY_FOR_INDEPENDENT_REVIEW`（PROPOSED 裁决材料；未覆盖组合已标 `NO_FROZEN_VECTOR`，不补造向量/错误码）。
