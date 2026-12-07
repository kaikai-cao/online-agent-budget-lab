# P2.5.1 — Stage E.1-P：FUTURE 状态转换表

> 状态：**PROPOSED**（非 FROZEN）。配套 `FUTURE_SEMANTIC_ADJUDICATION.md` 方案 A（两阶段定案）。
> 本表所有「selector 状态」均为**中间选择信号**；「最终协议错误码」才是 Stage E 对外结果。

---

## 1. 三层状态模型

| 层次 | 名称 | 产生者 | 依据 | 是否对外错误码 |
|---|---|---|---|---|
| L1 | `AnchorSelection.status` / `prefix_status` / `invariant_violation` | Anchor Selector（九步之前） | 仅 index + dependency_sequence | 否（中间信号） |
| L2 | Receipt 验签状态（九步 1–5） | Receipt 验证阶段 | 帧、Trust Root、签名 | 否（中间状态） |
| L3 | 引用绑定状态（九步 6–9） | 引用绑定阶段 | 已验签字段 9/10/三元组 + L1 信号 | 是（final fail-closed 或 anchor 通过） |

铁律：**L1 不得读取 L2/L3 的数据；L3 不得反向修改 L1 的锚点选择。** 数据流单向 L1 → L2 → L3。

---

## 2. 主状态转换表（覆盖任务 §3.2 全部 10 项）

| # | 场景 | L1 selector 状态 | L2 Receipt 验签 | L3 引用绑定 | 最终协议结果 |
|---|---|---|---|---|---|
| 1 | 前序存在唯一合格锚点 | `SELECTED`（prefix=`PREFIX_VALID`） | 九步全通过 | 字段 9 == anchor.digest；字段 10/三元组一致；镜像一致 | 通过，使用 anchor（非最终 COMMIT_PRECHECK） |
| 2 | 前序无合格锚点，且无未来 COMMIT | `MISSING` | 不进入（直接 fail closed） | 不执行 | `COMMIT_ANCHOR_MISSING`（C-V8/C-V29） |
| 3 | 前序无合格锚点，有未来 COMMIT，D **未**显式引用 | `FUTURE`（中间信号） | 九步 1–5 通过（字段 9 验签成功） | 字段 9 未命中任何未来 COMMIT digest | `COMMIT_ANCHOR_MISSING`（C-V42 分支 A） |
| 4 | 前序无合格锚点，有未来 COMMIT，D **显式**引用 | `FUTURE`（中间信号） | 九步 1–5 通过 | 字段 9 命中某未来 COMMIT `record_digest` | `COMMIT_ANCHOR_FUTURE`（C-V9/C-V22/C-V30/C-V42 分支 B） |
| 5 | 前序存在合格锚点，但 D 引用 digest 与锚点不匹配 | `SELECTED` | 九步 1–5 通过 | 字段 9 ≠ anchor.digest | `WITNESS_COMMIT_BINDING_MISMATCH` / `ADMISSION_DANGLING_COMMIT`（C-V12） |
| 6 | 被引用 COMMIT 无效（单帧 INVALID / 未过 Stage C） | 前序前缀 `PREFIX_INVALID` 或无该条目 | 不进入或按前缀优先级短路 | 不执行 | `COMMIT_PREFIX_INVALID` / `UNVALIDATED` fail closed（C-V5/C-V6/C-V24） |
| 7 | 被引用 COMMIT 签名无效 | `SELECTED`（C1）或前缀 INVALID | 九步第 5 步失败 | 不执行（未到字段 9 定案） | `WITNESS_SIGNATURE_INVALID` / `ADMISSION_SIGNATURE_INVALID`（C-V41） |
| 8 | 前缀状态 INVALID | `PREFIX_INVALID`（优先级 2） | 不进入 | 不执行 | `COMMIT_PREFIX_INVALID`（携带 prefix_error_sources，不回退） |
| 9 | 前缀状态 UNKNOWN | `PREFIX_UNKNOWN`（优先级 3） | 不进入 | 不执行 | `CONFIG_LAYER_UNKNOWN`（unknown_code，不冒充 INVALID） |
| 10 | 索引违反内部不变量 | `invariant_violation=True`（优先级 1） | 不进入 | 不执行 | `INTERNAL_INDEX_INVARIANT_VIOLATION`（C-V34/C-V45/C-V49–C-V51） |

补充：合法索引、前缀 `PREFIX_VALID`、应用全部规则后仍无法唯一确定 → `AMBIGUOUS` → `COMMIT_ANCHOR_AMBIGUOUS`（C-V52，防御性）。

---

## 3. L1 → L3 定案判定逻辑（PROPOSED 伪代码）

```python
# ---- 第一阶段：Anchor Selector（九步之前，只读 index + sequence）----
selection = select_validated_commit_anchor(validated_index, fr.sequence)

if selection.invariant_violation:      return RR("INTERNAL_INDEX_INVARIANT_VIOLATION")
if selection.prefix_status == "PREFIX_INVALID":
    return RR("COMMIT_PREFIX_INVALID", source=selection.prefix_error_sources)
if selection.prefix_status == "PREFIX_UNKNOWN":
    return RR(selection.unknown_code, source=selection.prefix_error_sources)
if selection.status == "MISSING":      return RR("COMMIT_ANCHOR_MISSING")
if selection.status == "AMBIGUOUS":    return RR("COMMIT_ANCHOR_AMBIGUOUS")
# FUTURE 不再直接 return；它是中间信号，继续走九步验签。

# ---- 第二阶段：Receipt 引用绑定（九步 1–5 已完成，字段 9 现已验签）----
if selection.status == "FUTURE":
    # 只做分类，不挑选/改选锚点：FUTURE 路径下 anchor 为 None。
    if receipt.field9_hit_future_commit_digest(validated_index, fr.sequence):
        return RR("COMMIT_ANCHOR_FUTURE")
    return RR("COMMIT_ANCHOR_MISSING")

# ---- 正常锚点路径 ----
anchor = selection.anchor
if anchor is None:                     return RR("COMMIT_ANCHOR_MISSING")
if anchor.sequence >= fr.sequence:     return RR("COMMIT_ANCHOR_FUTURE")  # 既有防线保留
# 第 6 步字段 9 与 anchor 比较、字段 10/三元组绑定、镜像比较……
```

关键不变式：`field9_hit_future_commit_digest` 只在九步第 5 步**验签成功之后**调用；它只返回布尔分类结果，**不返回 anchor、不修改 selection**。

---

## 4. 验证顺序与循环依赖分析

逐步核对 R3.2.6 §6.6 九步顺序在方案 A 下的位置：

| 步骤 | 原文动作 | 方案 A 是否改变 | 字段 9 可否信 |
|---|---|---|---|
| 预选 | selector 在九步之前调用，只读 index | 不变（仅 FUTURE 语义降级为信号） | 不读取 |
| 1 | CCJ 帧结构/链/sequence | 不变 | 否 |
| 2 | Writer 外层验签 | 不变 | 否 |
| 3 | Receipt 解析、提取字段 9 | 不变（只解析，不宣称验签成功） | **否** |
| 4 | Trust Root/key 唯一公钥 | 不变 | 否 |
| 5 | Witness 内层验签 | 不变 | **是（本步之后）** |
| 6 | 字段 9 与预选 anchor 比较 | 不变；FUTURE 路径下改为「字段 9 命中未来 digest？」分类 | 是 |
| 7–9 | 三个外层镜像比较 | 不变 | 是 |

**首次可信使用点**：第 5 步 Witness 内层验签成功后（字段 9 被 witness_signature 覆盖，R3.2.6 §6.2 字段 9 定义）。第 3 步即使已解析出字段 9，也明确「不宣称内层签名验证成功」，故方案 A 不在第 3 步使用字段 9。

**第 5 步之前是否允许任何组件据字段 9 改变锚点选择**：不允许。方案 A 的 selector 在九步之前运行，不接触字段 9；FUTURE 信号仅来自 index 中 `sequence >= D.sequence` 的条目，与 Receipt 无关。

**第 5 步之后是否保留既有错误优先级**：保留。优先级 1（不变量）> 2（PREFIX_INVALID）> 3（PREFIX_UNKNOWN）> 4（MISSING）> 5（FUTURE 信号→定案）> 6（AMBIGUOUS）> 7（SELECTED）。FUTURE 定案失败为 MISSING 时，仍不降级为 AMBIGUOUS。

**循环依赖检查**：不存在。依赖图为单向：
```text
index ──(L1)──> selector 状态 ──> 调用方分支
                                      │
Receipt 验签(L2) ──> 已验签字段 9 ──┴──> L3 定案（FUTURE/MISSING/绑定失败/通过）
```
L3 不回写 L1；L1 不读取 L2/L3。无环。

**结论**：方案 A 可在**不改变既有九步验证顺序**的前提下实现；无需提前解析 Receipt、无需改 Trust Root 或 Writer 验签职责。

---

## 5. 错误码边界（不得合并）

| 错误码 | 触发层 | 触发条件 | 不得混同于 |
|---|---|---|---|
| `COMMIT_ANCHOR_MISSING` | L1（无未来 COMMIT）或 L3（FUTURE 信号未命中引用） | 无前序合格锚点，且未显式引用未来 digest | `COMMIT_ANCHOR_FUTURE`、`COMMIT_PREFIX_INVALID` |
| `COMMIT_ANCHOR_FUTURE` | L3（引用绑定）或 L1 既有防线（anchor.sequence >= D） | 显式引用未来 COMMIT digest；或 anchor 落在 D 之后 | 绑定失败码、`MISSING` |
| `WITNESS_COMMIT_BINDING_MISMATCH` / `ADMISSION_DANGLING_COMMIT` | L3 | 有锚点，字段 9 ≠ anchor.digest | `FUTURE`、`MISSING` |
| `WITNESS_SIGNATURE_INVALID` / `ADMISSION_SIGNATURE_INVALID` | L2（第 5 步） | 内层签名验签失败 | 任何锚点分类错误码 |
| `COMMIT_PREFIX_INVALID` | L1（优先级 2） | D 前缀确定性失效 | `MISSING`、`AMBIGUOUS` |
| `CONFIG_LAYER_UNKNOWN` | L1（优先级 3） | D 前缀证据不足 | `COMMIT_PREFIX_INVALID` |
| `INTERNAL_INDEX_INVARIANT_VIOLATION` | L1（优先级 1） | 索引内部事实破坏 | `AMBIGUOUS` |
| `COMMIT_ANCHOR_AMBIGUOUS` | L1（优先级 6） | 合法索引 + 前缀 VALID + 规则穷尽仍不唯一 | 上述所有内部不变量错误 |

---

## 6. 终态

```text
FUTURE_STATE_TRANSITION_TABLE = PROPOSED / READY_FOR_INDEPENDENT_REVIEW
```
