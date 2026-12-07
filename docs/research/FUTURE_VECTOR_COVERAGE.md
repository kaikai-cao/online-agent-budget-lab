# P2.5.1 — Stage E.1-P.1-R1：Protocol Evidence & Status Consistency Revision
## 文档 4：C-V 向量逐项复核与 F2–F12 覆盖对照（R1-4 / R1-5 修订版）

> 本文件为 R1 修订稿。相对 `0b9791a` 基线，本版按 R1-5 将 C-V42 双分支标为"信息上可区分、当前冻结流程授权未闭合"，按 R1-4 修正 F5/F6 的前缀语义（不外推历史前序优先级），并明确未来多重 digest 匹配不套用前序 AMBIGUOUS。
> 向量原文逐字核对自 R3.2.10 与 R3.2.10-R1（两版语义一致，见文档 5）。标 `UNSPECIFIED_BY_FROZEN_SPEC` 表示冻结向量未覆盖该具体组合。
> **R1-final 收紧修订（本轮）**：C-V42 分支 A 的 `MISSING` 仅为该向量给定"不匹配已确认"条件下的预期终值，不代表当前 selector 已能通用识别所有未来候选；F7 覆盖行同步加此前提。未改实现、测试或冻结规范。

---

## 1. 九个重点向量逐项复核（任务 §7）

"原始 digest"指 §5.3 `record_digest = SHA256(DOMAIN_RECORD || record_core)`，Stage A 可计算（但 FRAME_PARSED/CHAIN_CHECKED 不隐含 WRITER_SIGNATURE_VERIFIED）。

| 向量 | 原始 COMMIT 存在 | digest 可计算 | Stage B | Stage C | Stage D 保留 | Receipt 验签 | 字段 9/10 可信 | 与未来 digest 匹配 | 最终结果 | 规范明确规定 |
|---|---|---|---|---|---|---|---|---|---|---|
| **C-V8** 引用不存在 COMMIT | 否 | N/A | N/A | N/A | 无匹配条目 | 假设完成 | 可信 | 否（不存在） | `CONFIG_LAYER_INVALID` / `anchor=MISSING` | VERIFIED（冻结）：§18.2.4 第 6 条、C-V8 |
| **C-V9** 引用未来 COMMIT | 是（未来） | 是 | 未细分 | 未细分 | 是 | 假设完成 | 可信 | 是 | `CONFIG_LAYER_INVALID` / `anchor=FUTURE` | 部分：FUTURE 终值明确；未来记录 B/C 状态未细分（F3/F4/F11/F12 未覆盖）；定位 `BLOCKED_PENDING_PROTOCOL_AUTHORIZATION` |
| **C-V12** 字段 9 ≠ COMMIT record_digest | 是（前序） | 是 | VALID | PREFIX_VALID | 是 | 完成 | 可信 | 否（与前序不等） | `WITNESS_COMMIT_BINDING_MISMATCH` | VERIFIED（冻结）：§4.3.2 第 5 条、C-V12；属"有前序 anchor 但字段 9 不等"，与 F7 不同 |
| **C-V22** COMMIT 位于 D 之后 | 是（未来） | 是 | 未细分 | 未细分 | 是 | 假设完成 | 可信 | 是 | `anchor=FUTURE` / `CONFIG_LAYER_INVALID` | 部分：同 C-V9 |
| **C-V25** 全局检查通过但绑定失败 | 是（前序） | 是 | VALID | PREFIX_VALID | 是 | 完成 | 可信 | 否（绑定失配） | `CONFIG_LAYER_INVALID` → #25 | VERIFIED（冻结）：C-V25、§4.3.2 第 5-6 条 |
| **C-V29** `W1`；D=`W1` | 否（前序无 COMMIT） | N/A | N/A | N/A | 无匹配条目 | 假设完成 | 可信 | 否 | `COMMIT_ANCHOR_MISSING` | VERIFIED（冻结）：C-V29、§18.2.4 第 6 条；覆盖 F1 |
| **C-V30** `W1,C1`；显式引用 `C1.record_digest` | 是（`C1` 未来） | 是 | 未细分 | 未细分 | 是 | 假设完成 | 可信 | 是 | `COMMIT_ANCHOR_FUTURE` | 部分：FUTURE 终值明确；C1 的 B/C 状态默认合格；定位 `BLOCKED_PENDING_PROTOCOL_AUTHORIZATION` |
| **C-V41** 字段 9 指向 C2 但内层签名无效 | 是（`C1` 前序 + `C2` 未来） | 是 | `C1` VALID；`C2` 未细分 | `C1` PREFIX_VALID；`C2` 未细分 | 是 | **失败**（第 5 步 `WITNESS_SIGNATURE_INVALID`） | **不可信** | 不可信匹配，不得采用 | `WITNESS_SIGNATURE_INVALID`，anchor 仍为 `C1` | VERIFIED（冻结）：C-V41、§6.6 第 5 步、§4.3.2 "不得由字段 9 反向挑选锚点" |
| **C-V42** `W1,C2(future)`；D=`W1` | 是（`C2` 未来） | 是 | 未细分 | 未细分 | 是 | 假设完成 | 分支 A 无可信引用；分支 B 可信 | 分支 A 否；分支 B 是 | A: `MISSING`；B: `FUTURE` | 部分：双分支终值明确，但**信息上可区分、当前冻结流程授权未闭合**（`BLOCKED_PENDING_PROTOCOL_AUTHORIZATION`） |

### 1.1 C-V42 双分支对照（R1-5 核心修订）

| 分支 | selector 输入 | selector 输出（当前实现） | 第 5 步后字段 9 | 匹配未来 `C2` digest | 最终协议结果 | 标记 |
|---|---|---|---|---|---|---|
| A（未显式引用） | `index(W1,C2)` + D.sequence | FUTURE 信号（`iam_commit_anchor.py:348`） | 可信，引用 digest ≠ C2 | 否 | `COMMIT_ANCHOR_MISSING` | `COMMIT_ANCHOR_MISSING` 仅是**该向量给定"不匹配已确认"条件下**的预期终值（Verified，冻结）；**不代表当前 selector 已能识别所有未来候选或通用判定"未显式引用"**——当前实现无 digest 反查、不读 Receipt，通用判定能力 `BLOCKED_PENDING_PROTOCOL_AUTHORIZATION`。若 C2 为 INVALID/UNKNOWN 则按 F3/F4，不得推断为 MISSING |
| B（显式引用 C2 digest） | 与 A **完全相同** | FUTURE 信号（同 A） | 可信，字段 9 = C2.record_digest | 是（若可定位 C2） | `COMMIT_ANCHOR_FUTURE` | 终值 VERIFIED（冻结）；区分路径 `BLOCKED_PENDING_PROTOCOL_AUTHORIZATION` |

**双分支可区分性（R1-5 修订判定）**：两分支 selector 输入完全相同，必须在九步第 5 步后用**已验签**字段 9 区分。本版明确标记为：

- **信息上可区分**（VERIFIED）：字段 9 验签后可信，携带引用身份；
- **当前冻结流程授权未闭合**（`BLOCKED_PENDING_PROTOCOL_AUTHORIZATION`）：selector 不读 Receipt、Stage D 无 digest 反查接口；§6.6 明令"不得由字段 9 反向挑选锚点"，用字段 9 反向定位未来 COMMIT 是否属该禁令需协议裁决。
- **不得**标记为"已通过"或"可直接实施"。E.1-P 方案 A 仅为 `PROPOSED`，本阶段不重新批准。
- 若 C2 为 INVALID/UNKNOWN，则属 F3/F4，`UNSPECIFIED_BY_FROZEN_SPEC`，不得推断为 MISSING。

---

## 2. F2–F12 覆盖对照（任务 §7，R1-4 修订）

`NO_FROZEN_VECTOR` 表示无冻结向量精确覆盖该组合。

| 组合 | 覆盖向量 | 状态 | 说明（R1 修订） |
|---|---|---|---|
| F2 未来 VALID+PREFIX_VALID 匹配 | C-V9/C-V22/C-V30/C-V42-B | 部分覆盖 | 向量默认未来记录合格，未显式标注 VALID+PREFIX_VALID；FUTURE 终值有冻结依据；定位 `BLOCKED_PENDING_PROTOCOL_AUTHORIZATION` |
| F3 未来 INVALID 匹配 | 无 | `NO_FROZEN_VECTOR` | 终局码未定义；通用 `UNVALIDATED` 语义 ≠ 具体终局码（R1-3）；不得推断为 MISSING |
| F4 未来 UNKNOWN 匹配 | 无 | `NO_FROZEN_VECTOR` | 终局码未定义；UNKNOWN 不得降级为 MISSING |
| F5 未来 VALID+**PREFIX_INVALID** 匹配 | 无（C-V47 属前序 PREFIX_INVALID） | `NO_FROZEN_VECTOR` | **历史前序前缀优先级不得外推到未来候选**（R1-4）；C-V47 覆盖 D 的历史前缀，不是未来条目自身前缀 |
| F6 未来 VALID+**PREFIX_UNKNOWN** 匹配 | 无 | `NO_FROZEN_VECTOR` | 同 F5；不外推；UNKNOWN 不得降级 |
| F7 存在未来但 digest 不匹配 | C-V8（部分） | 部分覆盖 | C-V8 是"对象不存在"（F1，无需匹配），F7 是"存在未匹配"；F7 的 MISSING **仅在 digest 已被授权流程可靠识别且确认不相等时**由 §18.2.4 第 6 条推出；INVALID/UNKNOWN 无 digest 时不得推断为 MISSING，通用判定能力 `BLOCKED_PENDING_PROTOCOL_AUTHORIZATION` |
| F8 多条未来仅一条匹配 | 无 | `NO_FROZEN_VECTOR` | **不得套用前序 AMBIGUOUS**（R1-5）；冻结向量均单未来记录 |
| F9 多条未来相同 digest | 无 | `NO_FROZEN_VECTOR` | 不套用前序 AMBIGUOUS；索引不保证 digest 唯一；不补造错误码 |
| F10 同 digest 前序+未来 | 无 | `NO_FROZEN_VECTOR` | 前序规则隐含处理；无专门向量 |
| F11 结构可解析语义 INVALID | 无 | `NO_FROZEN_VECTOR` | 同 F3；FRAME_PARSED 不隐含验签；INVALID 无 digest；不得推断为 MISSING |
| F12 语义 UNKNOWN（环境/依赖缺失） | 无 | `NO_FROZEN_VECTOR` | 同 F4；不得降级为 MISSING |

### 2.1 覆盖统计

- 完整覆盖：F1（C-V29）；部分覆盖：F2、F7；`NO_FROZEN_VECTOR`：F3/F4/F5/F6/F8/F9/F10/F11/F12（9 项）。
- 本阶段不补造向量或错误码；9 项在文档 2 已逐项标注可确定部分与 `UNSPECIFIED_BY_FROZEN_SPEC`。

---

## 3. 向量原文一致性核对（VERIFIED，重新核对）

R3.2.10 与 R3.2.10-R1 九个向量逐字比对（行号：R3.2.10 158/159/162/172/175/184/185/201/202；R3.2.10-R1 216/217/220/237/240/249/250/266/267）：C-V8/9/12/22/25、C-V29/30/42、C-V41 两版文本完全一致；无版本冲突（停止条件 8 不触发）。

---

## 4. 终态

`P2_5_1_STAGE_E_1_P_1_R1 = READY_FOR_INDEPENDENT_REVIEW`（PROPOSED 裁决材料；C-V42 标授权未闭合；未覆盖组合标 `NO_FROZEN_VECTOR`，不补造向量/错误码）。
