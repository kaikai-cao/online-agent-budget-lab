# P2.5.1 — Stage E.1-P.1：Future Candidate Evidence & Status Closure
## 文档 2：F1–F12 状态矩阵、优先级与未规定情况

> `PROPOSED` 裁决材料。冻结错误码与优先级引用自 R3.2.4 / R3.2.6 / R3.2.10(-R1)；冻结规范未覆盖的组合一律标 `UNSPECIFIED_BY_FROZEN_SPEC`，不自行补造错误码或优先级。

---

## 1. 四层状态模型（任务 §6）

```
Raw COMMIT Record（Stage A）
   │ record_digest = SHA256(DOMAIN_RECORD || record_core)  ← 冻结 §5.3，身份识别用，非有效性证明
   ▼
Stage B Validation → CommitValidationOutcome
   │ VALID: fact 含 record_digest + frame
   │ INVALID / UNKNOWN: fact=None，无 digest        ← 核心证据缺口
   ▼
Stage C Prefix Validation → CommitPrefixFact
   │ PREFIX_VALID / PREFIX_INVALID / PREFIX_UNKNOWN（单调，不改善）
   │ 不新增 digest 字段
   ▼
Stage D Index / Stage E Selection
   │ 全部条目保留；只按 sequence 关联；无 digest 查询 API
   ▼
Receipt Verification and Reference Binding（九步，第 5 步后字段 9 可信）
   ▼
Final Protocol Result
```

**任务 §6 的 7 项强制结论**：

1. 原始 digest 识别**允许发生在 Stage B 之前**（§5.3 Stage A 即计算；仅身份识别）。
2. 未验签 Receipt 字段**绝不参与锚点选择**（§18.3.3、§6.6 锚点预选边界）。
3. Receipt 验签后（第 5 步成功），字段 9 **允许用于记录身份匹配**（第 6 步比较），但**不得由字段 9 反向挑选锚点**（§6.6 第 6 步冻结原文）。
4. INVALID / UNKNOWN 候选**可以被识别为存在的记录**，但**不得当作有效 anchor**（§18.2.4 第 2 条；索引 `eligible_anchor_candidate=False`）。
5. PREFIX_INVALID / PREFIX_UNKNOWN **必须阻止 FUTURE 定案**（§18.3.3「PREFIX_INVALID / PREFIX_UNKNOWN 不得混入 MISSING/AMBIGUOUS」+ 第 6 条 `CONFIG_LAYER_UNKNOWN` fail closed；详见 F5/F6）。
6. 多条记录匹配：**前序**多条正常 COMMIT 按 activation_sequence 唯一选出最新（§18.2.4 第 3/7 条）；同等最新均合格 → 索引不变量破坏 `INTERNAL_INDEX_INVARIANT_VIOLATION`（§18.4.5）；**未来**多条匹配的处理见 F8/F9，部分 `UNSPECIFIED_BY_FROZEN_SPEC`。
7. 冻结规范未覆盖的组合：F3、F4、F5、F6、F9、F11 的部分判定标 `UNSPECIFIED_BY_FROZEN_SPEC`。

---

## 2. F1–F12 全状态矩阵（任务 §3）

"最终结果"列严格区分：有冻结依据的结果写明确错误码；无依据的写 `UNSPECIFIED_BY_FROZEN_SPEC` 并说明可确定的部分。

| 编号 | 未来记录 | 引用 digest 匹配 | 最终结果 | 依据 / 可确定部分 |
|---|---|---|---|---|
| **F1** | 不存在 | 无 | `COMMIT_ANCHOR_MISSING` | **冻结**：§18.2.4 第 6 条前序无合格 COMMIT → MISSING；C-V8、C-V29（无未来 COMMIT 分支） |
| **F2** | VALID + PREFIX_VALID | 是 | 前序无锚点时 → `COMMIT_ANCHOR_FUTURE`（E.1-P 方案 A PROPOSED 定案）；冻结规范 §18.2.4 第 6 条要求同一结果 | **部分冻结**：§18.2.4 第 6 条「只有未来 COMMIT 且 D 显式引用未来 digest → FUTURE」；C-V9/C-V22/C-V30/C-V42 显式引用分支。注意：selector 输入无法区分显式引用，E.1-P 方案 A（PROPOSED）把最终定案下移到九步第 5 步之后 |
| **F3** | INVALID | 是 | **可确定**：该未来记录不能成为有效 anchor（§18.2.4 第 2 条 raw candidate 未过 B/C → `UNVALIDATED` fail closed）。**最终结果 `UNSPECIFIED_BY_FROZEN_SPEC`**：冻结规范未定义「显式引用一个 INVALID 未来 COMMIT」是报 FUTURE / UNVALIDATED / 绑定失败码中的哪一个 | §18.2.4 第 6 条 `UNVALIDATED` fail closed 存在，但未指明用于"未来引用"场景；C-V 无对应向量。当前实现 INVALID outcome 无 digest，F-b 身份匹配本身也需 Stage A frame 重算 |
| **F4** | UNKNOWN | 是 | **可确定**：UNKNOWN 不得静默降级为 MISSING（§18.2.4 第 6 条 `CONFIG_LAYER_UNKNOWN` fail closed；§18.3.3 unknown_code）。**最终结果 `UNSPECIFIED_BY_FROZEN_SPEC`**："显式引用 UNKNOWN 未来 COMMIT"的终局错误码无冻结向量 | 同 F3；C-V 无对应向量 |
| **F5** | VALID + PREFIX_INVALID | 是 | **可确定**：PREFIX_INVALID 状态必须优先传播，不得回退更早 VALID，不得混入 MISSING/AMBIGUOUS（§18.3.3、§18.4.5、C-V47）。**"未来条目 PREFIX_INVALID 是否阻止 FUTURE 定案" `UNSPECIFIED_BY_FROZEN_SPEC`** | §18.3.3 的 prefix_status 来自 D 的历史前缀事实（前序），非未来条目；未来的 prefix 状态能否参与 FUTURE 定案无冻结条款 |
| **F6** | VALID + PREFIX_UNKNOWN | 是 | **可确定**：UNKNOWN 不得降级为 MISSING（§18.2.4 第 6 条）。**"未来条目 PREFIX_UNKNOWN 的优先级" `UNSPECIFIED_BY_FROZEN_SPEC`** | 同 F5；selector 的 prefix_status 取自前序窗口最后一个 entry（`iam_commit_anchor.py:317-323`），未来条目状态不进入该字段 |
| **F7** | 存在，但 digest 不匹配 | 否 | `COMMIT_ANCHOR_MISSING` | **冻结**：引用 digest 未命中任何有效前序锚点且未显式引用未来 digest → MISSING（§18.2.4 第 6 条 + C-V42 未显式引用分支）；字段 9 ≠ anchor.digest 的绑定失败是 `WITNESS_COMMIT_BINDING_MISMATCH`（C-V12），但那是"有前序 anchor 且字段 9 不等"，与 F7「前序无 anchor」不同 |
| **F8** | 多条未来记录中只有一条 digest 匹配 | 是 | **可确定**：唯一匹配 → 不存在"多个未来候选"歧义；匹配条目的 Status 按 F2–F6 各自规则定案。**若该唯一匹配条目为 VALID+PREFIX_VALID 且 D 显式引用 → `COMMIT_ANCHOR_FUTURE`（同 F2，PROPOSED 定案）** | §18.2.4 第 7 条 AMBIGUOUS 只在前序"两个同等合格同等最新"时触发；未来记录不进入索引的 eligible 集合。多条未来记录中仅一条匹配不触发任何冻结歧义规则 |
| **F9** | 多条未来记录具有相同 digest | 是 | `UNSPECIFIED_BY_FROZEN_SPEC`：冻结规范未定义"同一 digest 对应多个未来 COMMIT 记录"的身份唯一性规则与最终错误码 | 索引只保证 sequence 严格递增（`iam_commit_index.py:262`），不保证 digest 唯一；C-V 无对应向量。不得自行补造 `DUPLICATE_COMMIT` 类错误码。可确定：这些记录都不在前序窗口，都不进入 eligible 集合 |
| **F10** | 同一 digest 同时出现在前序与未来记录 | 是 | 前序记录按正常规则选出 anchor；字段 9 与前序 anchor.digest 相等 → 非 FUTURE 场景。**最终结果取决于前序选择**（SELECTED 或按 §18.3.3 其他分支） | **冻结**：§18.2.4 第 1 条前序边界、第 3 条选出锚点必须与已验签字段相等；§6.6 第 6 步字段 9 与预选 anchor 比较。同一 digest 在未来重复出现不改变前序唯一性 |
| **F11** | 未来记录结构可解析，但语义验证 INVALID | 是 | **可确定**：原始 digest 可用于识别记录身份（§5.3 Stage A 计算，早于语义验证）。**是否允许以原始 digest 识别 INVALID 未来记录的身份并据此定案 `UNSPECIFIED_BY_FROZEN_SPEC`**；若识别成功则按 F3 处理 | §18.2.4 第 2 条 raw candidate 不得作为锚点；§5.3 digest 仅身份识别。当前 Stage B INVALID outcome 无 digest（文档 1 §2），身份识别需 Stage A frame 重算，规范未授权该重算路径用于绑定阶段 |
| **F12** | 未来记录语义验证 UNKNOWN，原因来自环境或依赖缺失 | 是 | **可确定**：UNKNOWN **不得**降级为 MISSING（§18.2.4 第 6 条 `CONFIG_LAYER_UNKNOWN` fail closed；§18.3.3）。**终局错误码 `UNSPECIFIED_BY_FROZEN_SPEC`** | 同 F4；§4.3.1 行 340「UNKNOWN 仅用于证据不足…确定签名错误不得伪装为 UNKNOWN」 |

---

## 3. 状态优先级（冻结层级，不得重排）

依据 §18.3.3 冻结七级优先级 + §18.4.5 + §4.2 伪代码，从高到低：

```
1. INTERNAL_INDEX_INVARIANT_VIOLATION      （索引不变量破坏）
2. COMMIT_PREFIX_INVALID                    （历史前缀 INVALID）
3. CONFIG_LAYER_UNKNOWN / unknown_code      （历史前缀 UNKNOWN）
4. COMMIT_ANCHOR_MISSING                    （前序无合格锚点，且无未来 COMMIT / 未显式引用）
5. COMMIT_ANCHOR_FUTURE                     （前序无合格锚点，且有未来 COMMIT 且 D 显式引用未来 digest）
6. COMMIT_ANCHOR_AMBIGUOUS                  （索引合法、前缀 VALID、规则穷尽后仍不唯一；仅前序）
7. SELECTED → 进入九步第 6 步绑定比较
```

**绑定阶段独立错误码（不得与 FUTURE/MISSING 合并且不改变上述优先级）**：
- `WITNESS_COMMIT_BINDING_MISMATCH`（C-V12：字段 9 ≠ anchor.digest）
- `WITNESS_SIGNATURE_INVALID`（C-V41：字段 9 指向 C2 但内层签名无效 → 不得反向选 C2，anchor 仍为 C1）
- `ADMISSION_DANGLING_COMMIT`（§4.3.3：SERVING_ADMITTED 的 commit_record_digest ≠ anchor.record_digest）
- `ADMISSION_BINDING_MISMATCH` / `ADMISSION_SIGNATURE_INVALID`（§4.3.3 第 5/6 条）
- `UNVALIDATED` fail closed（§18.2.4 第 6 条：raw candidate 未过 B/C）

**优先级冲突处理（PROPOSED，禁止冒充冻结）**：若某场景同时命中前序 PREFIX_INVALID 与未来引用冲突，冻结 §18.3.3 已规定历史前缀 INVALID 优先于普通 MISSING/AMBIGUOUS；未来引用的 INVALID/UNKNOWN（F3/F4/F5/F6）与历史前缀 INVALID 的叠加次序**未在冻结规范中给出**，标 `UNSPECIFIED_BY_FROZEN_SPEC`，留给协议裁决层。

---

## 4. 显式标注为未规定的组合汇总（任务 §3）

| 组合 | 未规定内容 | 可确定的冻结部分 |
|---|---|---|
| F3 | 显式引用 INVALID 未来 COMMIT 的终局错误码 | 不能成为有效 anchor；`UNVALIDATED` 语义存在 |
| F4 | 显式引用 UNKNOWN 未来 COMMIT 的终局错误码 | UNKNOWN 不得降级为 MISSING |
| F5 | 未来条目 PREFIX_INVALID 对 FUTURE 定案的阻止作用 | 历史前缀 INVALID 的优先级与不回退 |
| F6 | 未来条目 PREFIX_UNKNOWN 的优先级 | UNKNOWN 不得降级 |
| F9 | 多条未来记录相同 digest 的身份唯一性与错误码 | 都不进入 eligible 集合 |
| F11 | 用原始 digest 识别 INVALID 未来记录身份的授权 | digest 可在 Stage A 计算且仅用于身份识别 |
| F12 | 环境/依赖缺失导致 UNKNOWN 的终局错误码 | 不得降级为 MISSING |

**禁止事项遵守声明**：本文未定义新错误码，未重排冻结优先级，未把 UNKNOWN 降级为 MISSING，未把 INVALID 记录当作有效 anchor，未以"找到记录"替代"语义有效"。以上均为 `PROPOSED` 分析结论，等待独立审查。

---

## 5. 终态

`P2_5_1_STAGE_E_1_P_1 = READY_FOR_INDEPENDENT_REVIEW`（PROPOSED 裁决材料；冻结规范未覆盖项已显式标注）。
