# P2.5.1 — Stage E.1-P：FUTURE 测试向量逐项映射

> 状态：**PROPOSED**（非 FROZEN）。配套 `FUTURE_SEMANTIC_ADJUDICATION.md` 方案 A。
> 向量原文核对自固定基线 `a272463`：`IAM-R-A2-UNIFIED-EXECUTOR-CONFIG-TRUST-SPEC-R3.2.10.md` 与 `-R3.2.10-R1.md`，两版对下列 9 个向量语义一致。

---

## 1. 逐项映射表

字段说明：
- **未来 COMMIT**：日志中是否存在 `sequence >= D.sequence` 的 COMMIT。
- **显式引用未来 digest**：D 的已验签引用字段（Receipt 字段 9 / 等价 SERVING_ADMITTED 字段）是否命中未来 COMMIT 的 `record_digest`。
- **selector 应返回**：L1 中间选择信号（方案 A 语义）。
- **Receipt 验证阶段应返回**：L2/L3 最终协议结果。
- **是否修改预期**：相对现有向量文本。

| 向量 | 输入条件 | 未来 COMMIT | 显式引用未来 digest | selector 应返回（L1） | Receipt/绑定阶段（L2/L3） | 最终协议结果 | 是否修改向量预期 | 修改依据 |
|---|---|---|---|---|---|---|---|---|
| **C-V8** | WITNESS_ACK 引用不存在的 COMMIT；前序无合格锚点，索引中无该 digest 对应条目 | 否 | 否（引用不存在） | `MISSING` | 不进入绑定 | `COMMIT_ANCHOR_MISSING` | 否 | §18.2.4 第 6 条「前序无合格 COMMIT → MISSING」；两阶段定案未命中亦得 MISSING |
| **C-V9** | WITNESS_ACK 引用未来 COMMIT（已验签字段 9 命中未来 digest） | 是 | 是 | `FUTURE`（中间信号） | 九步 1–5 通过；第 6 步字段 9 命中未来 digest | `COMMIT_ANCHOR_FUTURE` | 否（补注层次） | 向量原文 `anchor=FUTURE` 指最终结果；方案 A 下 selector 返回中间信号，最终码由 L3 定案，终值不变 |
| **C-V12** | 前序有合格锚点；Receipt 字段 9 ≠ anchor.digest | 视日志 | 否（引用的是已有锚点但 digest 不符） | `SELECTED` | 九步 1–5 通过；第 6 步字段 9 ≠ anchor.digest | `WITNESS_COMMIT_BINDING_MISMATCH`（`CONFIG_LAYER_INVALID`） | 否 | 向量原文 `anchor=VALID, field9≠anchor.digest`；绑定失败与 FUTURE 分层，不混同 |
| **C-V22** | COMMIT 位于依赖记录之后（未来引用） | 是 | 是 | `FUTURE`（中间信号） | 九步 1–5 通过；第 6 步命中未来 digest | `COMMIT_ANCHOR_FUTURE` | 否（补注层次） | 同 C-V9；R3.2.10/R1 原文 `anchor=FUTURE` |
| **C-V25** | COMMIT 全局检查通过；WITNESS_ACK 绑定失败（字段 9/10/三元组） | 视日志 | 否 | `SELECTED` | 第 6 步字段 9/10/三元组任一失配 | 对应绑定失败码（`CONFIG_LAYER_INVALID`） | 否 | 向量原文 `anchor=VALID，绑定失配`；绑定失败独立于 FUTURE/MISSING |
| **C-V29** | `W1`；D = `W1`，前序范围无合格 COMMIT，无未来 COMMIT | 否 | 否 | `MISSING` | 不进入绑定 | `COMMIT_ANCHOR_MISSING` | 否 | 向量原文 `COMMIT_ANCHOR_MISSING`；§18.2.4 第 6 条 |
| **C-V30** | `W1, C1`；D = `W1`，显式引用 `C1.record_digest` | 是（C1） | 是 | `FUTURE`（中间信号） | 第 6 步字段 9 命中 C1（未来） | `COMMIT_ANCHOR_FUTURE` | 否（补注层次） | 向量原文已含「显式引用 C1.record_digest」；正是两阶段定案的分支 B |
| **C-V41** | `C1, W1, C2`；字段 9 指向 C2 但内层签名无效 | 是（C2） | 否（未验签，签名失败） | `SELECTED`（C1，前序唯一合格锚点） | 第 5 步 `WITNESS_SIGNATURE_INVALID`，不进入字段 9 定案 | `WITNESS_SIGNATURE_INVALID` | 否 | 向量原文「不得通过未验签 field 9 改选 C2」；方案 A 的字段 9 使用严格晚于验签，保持该性质 |
| **C-V42** | `W1, C2(future)`；D = `W1`，selector 输入含未来 COMMIT | 是（C2） | 分支 A 否 / 分支 B 是 | 两分支均 `FUTURE`（中间信号，输入相同） | 分支 A：字段 9 未命中未来 digest；分支 B：命中 C2 | 分支 A `COMMIT_ANCHOR_MISSING`；分支 B `COMMIT_ANCHOR_FUTURE` | 否（补充分支对照） | 向量原文已写「默认 MISSING；显式引用时为 FUTURE」；方案 A 使其可在同一 selector 输入下成立 |

---

## 2. C-V42 双分支对照（核心验证）

selector 输入在两分支中**完全相同**：
```text
prefix_aware_index = 含 C2(future) 的索引（C2.sequence >= W1.sequence）
dependency_sequence = W1.sequence
```
selector 只据此返回 `FUTURE` 中间信号（前序无合格锚点 + 索引存在未来 COMMIT 条目），**无法也不应**区分 A/B。

| 维度 | 分支 A（未显式引用） | 分支 B（显式引用未来 digest） |
|---|---|---|
| selector 输入 | 相同 | 相同 |
| L1 selector 状态 | `FUTURE`（中间信号） | `FUTURE`（中间信号） |
| L2 九步 1–5 | 通过（字段 9 验签成功） | 通过（字段 9 验签成功） |
| L3 字段 9 命中未来 COMMIT digest | 否 | 是（命中 C2.record_digest） |
| 最终协议结果 | `COMMIT_ANCHOR_MISSING` | `COMMIT_ANCHOR_FUTURE` |
| 与向量原文一致性 | 一致（「默认 MISSING」） | 一致（「显式引用时为 FUTURE」） |

**结论**：方案 A 使 C-V42 两分支在既有九步顺序内得到不同且正确的最终结果；这是「selector FUTURE = 中间信号」裁决的直接可验证收益。

---

## 3. 不变向量统计

| 项目 | 结论 |
|---|---|
| 向量预期结果是否改变 | 否。9 个向量的最终协议结果全部保持现有文本 |
| 需要改动的内容 | 仅为注释层次：在 C-V9/C-V22/C-V30/C-V42 补注「selector 返回中间信号 FUTURE，最终码由引用绑定阶段定案」 |
| 是否新增向量 | 否。方案 A 不改变错误码集合，不新增协议状态 |
| 是否放宽任何不变量 | 否。§18.2.4 合取条件、七级优先级、不回退规则全部不变 |
| C-V34/C-V45/C-V49–C-V51（索引不变量） | 不受影响：优先级 1 仍在 FUTURE 判定之前 |
| C-V47（PREFIX_INVALID 不回退） | 不受影响：优先级 2 仍在 FUTURE 判定之前 |

---

## 4. 终态

```text
FUTURE_VECTOR_MAPPING = PROPOSED / READY_FOR_INDEPENDENT_REVIEW
```
