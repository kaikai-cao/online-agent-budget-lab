# P2.5.1 — Stage E.1-P.1-R1：Protocol Evidence & Status Consistency Revision
## 文档 2：F1–F12 状态矩阵、优先级与未规定情况（R1-3 / R1-4 修订版）

> 本文件为 R1 修订稿。相对 `0b9791a` 基线，本版按审查意见 R1-3 修正停止条件 2/3/4 的判定，按 R1-4 修正 F5/F6 的前缀语义（历史前序前缀 ≠ 未来候选自身前缀）。
> 状态标记：`VERIFIED` / `REPORTED` / `PROPOSED` / `UNSPECIFIED_BY_FROZEN_SPEC` / `NOT_VERIFIED` / `BLOCKED_PENDING_PROTOCOL_AUTHORIZATION`。冻结规范未覆盖的组合一律标 `UNSPECIFIED_BY_FROZEN_SPEC`，不自行补造错误码或优先级。
> **R1-final 收紧紧急修订（本轮）**：F7 的 `COMMIT_ANCHOR_MISSING` 仅在"未来候选 digest 已经授权流程可靠识别且与已验签字段 9 确认不相等"时成立；INVALID/UNKNOWN（无 digest）不得推断为 MISSING。七级优先级第 4/5 项同步加此身份匹配前提，避免把"未显式引用"写成无需身份匹配即可判定的事实。未改实现、测试或冻结规范。

---

## 1. 四层状态模型（任务 §6）

```
Raw COMMIT Record（Stage A）
   │ record_digest = SHA256(DOMAIN_RECORD || record_core)  ← 身份识别；FRAME_PARSED/CHAIN_CHECKED 不隐含 WRITER_SIGNATURE_VERIFIED
   ▼
Stage B Validation → CommitValidationOutcome
   │ VALID: fact 含 record_digest + frame
   │ INVALID / UNKNOWN: fact=None → MISSING_INVALID_UNKNOWN_DIGEST
   ▼
Stage C Prefix Validation → CommitPrefixFact（无 digest 字段；单调）
   ▼
Stage D Index / Stage E Selection
   │ 全部条目保留；只按 sequence 关联；无 digest 反查 API；prefix_status 取 window[-1]
   ▼
Receipt Verification and Reference Binding（九步；第 5 步后字段 9 可信，但不自动授权反向定位）
   ▼
Final Protocol Result
```

**任务 §6 七项结论（R1 修订）**：

1. 原始 digest 识别允许发生在 Stage B 之前（§5.3 Stage A），**但仅身份识别，且 FRAME_PARSED/CHAIN_CHECKED 不等于 WRITER_SIGNATURE_VERIFIED**（R1-2）。
2. 未验签 Receipt 字段绝不参与锚点选择（§18.3.3、§6.6）。
3. 验签后字段 9 用于身份匹配**需要新协议授权**：`BLOCKED_PENDING_PROTOCOL_AUTHORIZATION`；不得由字段 9 反向挑选锚点（§6.6 第 6 步）。
4. INVALID/UNKNOWN 候选可识别为存在的记录，但不得当作有效 anchor（§18.2.4 第 2 条）。
5. **历史前序前缀** PREFIX_INVALID/PREFIX_UNKNOWN 必须阻止前序锚点定案；**未来候选自身**前缀是否阻止 FUTURE 定案 = `UNSPECIFIED_BY_FROZEN_SPEC`（R1-4，不外推）。
6. 多条记录匹配：前序按 activation_sequence 唯一选出（§18.2.4 第 3/7 条）；**未来记录的多重 digest 匹配不得套用前序 AMBIGUOUS 规则**（R1-5）。
7. 未覆盖组合标 `UNSPECIFIED_BY_FROZEN_SPEC`（F3/F4/F5/F6/F8/F9/F10/F11/F12）。

---

## 2. F1–F12 全状态矩阵（任务 §3）

| 编号 | 未来记录 | 引用 digest 匹配 | 最终结果 | 依据 / 标记 |
|---|---|---|---|---|
| **F1** | 不存在 | 无 | `COMMIT_ANCHOR_MISSING` | VERIFIED（冻结）：§18.2.4 第 6 条；C-V8、C-V29 |
| **F2** | VALID + PREFIX_VALID | 是 | 前序无锚点 → `COMMIT_ANCHOR_FUTURE`（**PROPOSED**，需协议授权才可由字段 9 定位） | 部分 VERIFIED：§18.2.4 第 6 条 / C-V9、C-V22、C-V30、C-V42；但定位路径 `BLOCKED_PENDING_PROTOCOL_AUTHORIZATION` |
| **F3** | INVALID | 是 | **可确定**：不能成为有效 anchor（§18.2.4 第 2 条）。**终局错误码 `UNSPECIFIED_BY_FROZEN_SPEC`**：通用 `UNVALIDATED` 语义 ≠ 具体终局码已冻结（R1-3） | INVALID outcome `fact=None` → `MISSING_INVALID_UNKNOWN_DIGEST`；不得推断为 MISSING |
| **F4** | UNKNOWN | 是 | **可确定**：UNKNOWN 不得静默降级为 MISSING（§18.2.4 第 6 条）。**终局码 `UNSPECIFIED_BY_FROZEN_SPEC`**：通用 `CONFIG_LAYER_UNKNOWN` ≠ 具体组合已冻结（R1-3） | UNKNOWN outcome `fact=None`；不得推断为 MISSING |
| **F5** | VALID + PREFIX_INVALID（未来候选自身） | 是 | `UNSPECIFIED_BY_FROZEN_SPEC`：未来候选自身 PREFIX_INVALID 是否阻止 FUTURE 定案，冻结规范未规定。**历史前序 PREFIX_INVALID 的优先级不得外推到未来候选**（R1-4） | 可确定部分：selector 的 `prefix_status` 取 `window[-1]`（前序），未来条目状态不进入该字段（VERIFIED） |
| **F6** | VALID + PREFIX_UNKNOWN（未来候选自身） | 是 | `UNSPECIFIED_BY_FROZEN_SPEC`：未来候选自身 PREFIX_UNKNOWN 是否阻止 FUTURE 定案，冻结规范未规定。**历史前序优先级不得外推**（R1-4）；UNKNOWN 不得降级为 MISSING | 同 F5；selector 不读未来条目 prefix |
| **F7** | 存在但 digest 不匹配 | 否 | `COMMIT_ANCHOR_MISSING`，**仅在适用前提成立时**：未来候选 digest 已由授权流程合法、可靠识别，且已验签字段 9 与该 digest 确实不相等 | 部分 VERIFIED：§18.2.4 第 6 条 + C-V42 分支 A，**仅在该向量给定的"不匹配已确认"条件下**（终值冻结）；C-V12 是"有前序 anchor 且字段 9 不等"，不同场景。**不适用**：若未来记录为 INVALID/UNKNOWN（`fact=None` → `MISSING_INVALID_UNKNOWN_DIGEST`）或 digest 不可用，当前流程无法证明"不匹配"，不得归 MISSING（R1-5：UNKNOWN 不得降级），按 F3/F4/F11/F12 处理；digest 反查能力 `BLOCKED_PENDING_PROTOCOL_AUTHORIZATION` |
| **F8** | 多条未来记录中仅一条 digest 匹配 | 是 | **可确定**：唯一匹配不构成歧义；匹配条目按 F2–F6 各自规则。**若 VALID+PREFIX_VALID 且显式引用 → FUTURE（PROPOSED，需授权）** | **未来记录的多重匹配不得套用前序 AMBIGUOUS 规则**（R1-5）；§18.2.4 第 7 条仅适用前序 |
| **F9** | 多条未来记录相同 digest | 是 | `UNSPECIFIED_BY_FROZEN_SPEC`：身份唯一性规则与错误码无冻结依据；**不得套用前序 AMBIGUOUS**（R1-5） | 索引只保证 sequence 严格递增，不保证 digest 唯一；无冻结向量；不补造 `DUPLICATE_COMMIT` 类错误码 |
| **F10** | 同 digest 同时出现在前序与未来 | 是 | 前序按正常规则选 anchor；字段 9 与前序 anchor.digest 相等 → 非 FUTURE 场景。结果取决于前序选择 | VERIFIED（冻结）：§18.2.4 第 1/3 条、§6.6 第 6 步。同一 digest 在未来重复不改变前序唯一性 |
| **F11** | 未来结构可解析但语义 INVALID | 是 | **可确定**：原始 digest 可用于身份识别（§5.3）。**是否允许以原始 digest 识别 INVALID 未来记录并据此定案 `UNSPECIFIED_BY_FROZEN_SPEC`**；若识别成功按 F3 处理 | FRAME_PARSED/CHAIN_CHECKED 不隐含 WRITER_SIGNATURE_VERIFIED；INVALID 无 digest（MISSING_INVALID_UNKNOWN_DIGEST）；不得推断为 MISSING |
| **F12** | 未来语义 UNKNOWN（环境/依赖缺失） | 是 | **可确定**：UNKNOWN 不得静默降级为 MISSING。**终局码 `UNSPECIFIED_BY_FROZEN_SPEC`** | 同 F4；不得推断为 MISSING |

---

## 3. 状态优先级（冻结层级，不得重排）

依据 §18.3.3 冻结七级优先级 + §18.4.5 + §4.2：

```
1. INTERNAL_INDEX_INVARIANT_VIOLATION      （索引不变量破坏）
2. COMMIT_PREFIX_INVALID                    （历史前序前缀 INVALID）
3. CONFIG_LAYER_UNKNOWN / unknown_code      （历史前序前缀 UNKNOWN）
4. COMMIT_ANCHOR_MISSING                    （前序无合格锚点，且无未来 COMMIT；或未来候选 digest 已由授权流程可靠识别并与字段 9 确认不相等）
5. COMMIT_ANCHOR_FUTURE                     （前序无合格锚点，且已验签字段 9 显式引用某未来 digest —— 定位需协议授权）
6. COMMIT_ANCHOR_AMBIGUOUS                  （仅前序：索引合法、前缀 VALID、规则穷尽后仍不唯一）
7. SELECTED → 九步第 6 步绑定比较
```

**重要限制（R1-4）**：层级 2/3 是**历史前序前缀**状态（§18.3.3 明确 `prefix_status` 来自 D 的历史前缀），**不得**作为通用优先级外推到未来候选自身的 PREFIX_INVALID/PREFIX_UNKNOWN（F5/F6）。

**MISSING/FUTURE 身份匹配前提（本轮 R1-final 收紧）**：层级 4 的 `COMMIT_ANCHOR_MISSING` 含两种**判定条件不同**的子情形——(a) 未来记录根本不存在（F1，无需身份匹配即可判定）；(b) 未来记录存在但字段 9 与其 digest 确认不相等（F7，**必须先经授权流程可靠识别 digest**，不能仅凭"存在未来记录却未选中"就判为未显式引用）。层级 5 的 `COMMIT_ANCHOR_FUTURE` 同样以"字段 9 显式引用某未来 digest"为前提，而非"存在任意未来 COMMIT"即成立。当前 selector 无 digest 反查接口、不读 Receipt，(b) 与层级 5 的定位能力均为 `BLOCKED_PENDING_PROTOCOL_AUTHORIZATION`；INVALID/UNKNOWN 未来记录（无 digest）既不能证明"不匹配"也不能证明"显式引用"，不得落入层级 4/5，按 F3/F4/F11/F12 处理。

**绑定阶段独立错误码**（不得与 FUTURE/MISSING 合并）：`WITNESS_COMMIT_BINDING_MISMATCH`（C-V12）、`WITNESS_SIGNATURE_INVALID`（C-V41）、`ADMISSION_DANGLING_COMMIT`（§4.3.3）、`ADMISSION_BINDING_MISMATCH`/`ADMISSION_SIGNATURE_INVALID`、`UNVALIDATED` fail closed（§18.2.4 第 6 条）。

**叠加场景（PROPOSED）**：历史前缀 INVALID 与未来引用冲突叠加时的次序，`UNSPECIFIED_BY_FROZEN_SPEC`，留协议裁决。

---

## 4. 停止条件判定修正（R1-3 核心修订）

| 停止条件 | 原版（0b9791a） | R1 修订判定 | 依据 |
|---|---|---|---|
| **SC2** 原始记录与 Stage B/C outcome 唯一关联 | 笼统标"未触发（关联可确认）" | **分层判定**：对象内部关联 `VERIFIED_OBJECT_ASSOCIATION` = VERIFIED；生产生命周期完整关联 `NOT_VERIFIED_PRODUCTION_WIRING` = NOT VERIFIED；INVALID/UNKNOWN digest = `MISSING_INVALID_UNKNOWN_DIGEST`。**不能笼统声称 SC2 完全未触发** | 文档 1 §1；`src/` 无生产调用点 |
| **SC3** INVALID/UNKNOWN 候选终局错误码依据 | 标"未触发（UNVALIDATED/CONFIG_LAYER_UNKNOWN 存在）" | **修正**：通用语义存在 ≠ 具体终局错误码已冻结；F3/F4/F11/F12 继续 `UNSPECIFIED_BY_FROZEN_SPEC`。**不得用通用错误语义替代具体状态裁决** | §18.2.4 第 6 条只给通用语义；无对应 C-V 向量 |
| **SC4** C-V42 双分支九步内可区分 | 标"未触发（信息层可区分 + E.1-P 方案 A）" | **修正为 `BLOCKED_PENDING_PROTOCOL_AUTHORIZATION`**：信息层面存在可区分性；但 selector 不读 Receipt、Stage D 无 digest 反查接口；第 5 步后字段 9 可信**不自动授权**通过字段 9 反向定位未来 COMMIT；"不得由字段 9 反向挑选锚点"继续遵守。**不得标记为已通过** | §6.6 第 5/6 步；`iam_commit_anchor.py:281-298`、`iam_commit_index.py:193-228` |

其余停止条件（1、5、6、7、8、9）判定见文档 5；本版不再出现 SC2/3/4 "完全未触发"的表述。

---

## 5. 显式标注未规定的组合汇总

| 组合 | 未规定内容 | 可确定的冻结部分 |
|---|---|---|
| F3 | 显式引用 INVALID 未来 COMMIT 的终局错误码 | 不能成为有效 anchor；`UNVALIDATED` 为通用语义（非具体码） |
| F4 | 显式引用 UNKNOWN 未来 COMMIT 的终局错误码 | UNKNOWN 不得降级为 MISSING |
| F5 | 未来候选自身 PREFIX_INVALID 对 FUTURE 定案的阻止作用 | 历史前序 PREFIX_INVALID 的优先级与不回退（不外推） |
| F6 | 未来候选自身 PREFIX_UNKNOWN 的优先级 | UNKNOWN 不得降级（不外推） |
| F8/F9 | 多条未来记录匹配的唯一性/歧义分类 | 不套用前序 AMBIGUOUS；都不进 eligible |
| F10 | 同 digest 前序+未来并存的专门向量 | 前序选择规则隐含处理 |
| F11 | 用原始 digest 识别 INVALID 未来记录身份的授权 | digest 可在 Stage A 计算且仅身份识别 |
| F12 | 环境/依赖缺失导致 UNKNOWN 的终局错误码 | 不得降级为 MISSING |

**禁止事项遵守声明**：未定义新错误码、未重排冻结优先级、未把 UNKNOWN 降级为 MISSING、未把 INVALID 当有效 anchor、未把历史前缀优先级外推到未来候选、未套用前序 AMBIGUOUS 到未来多重匹配。

---

## 6. 终态

`P2_5_1_STAGE_E_1_P_1_R1 = READY_FOR_INDEPENDENT_REVIEW`（PROPOSED 裁决材料；停止条件 2/3/4 已分层修正；未覆盖项显式标注）。
