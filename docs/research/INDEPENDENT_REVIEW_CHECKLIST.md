# P2.5.1 — Stage E.1-P：独立审查清单

> 状态：**PROPOSED / READY_FOR_INDEPENDENT_REVIEW**。供独立审查逐项核验。
> 交付物集合：`FUTURE_SEMANTIC_ADJUDICATION.md`、`FUTURE_STATE_TRANSITION_TABLE.md`、`FUTURE_VECTOR_MAPPING.md`、`NORMATIVE_CHANGE_PROPOSAL.md`、本文件。

---

## 1. 关键结论 ↔ 规范位置对照

| # | 关键结论 | 规范位置（固定基线 `a272463`） | 核验状态 |
|---|---|---|---|
| K1 | FUTURE 是合取条件：未来 COMMIT ∧ D 显式引用未来 digest | R3.2.4 §18.2.4 第 6 条 | VERIFIED（原文已引） |
| K2 | selector 只读 index + sequence，不读 Receipt 字段 9/10 | R3.2.4 §18.3.3；§18.4.5；Register §9；R3.2.6 §6.6 预选边界 | VERIFIED |
| K3 | §4.2 把 selector FUTURE 直接映射最终 FUTURE，是冲突来源 | R3.2.4 §4.2 Stage E 伪代码第 5 行 | VERIFIED |
| K4 | §4.2 已有 `anchor.sequence >= fr.sequence` 二次防线，证明两阶段结构被规范承认 | R3.2.4 §4.2 紧随其后的行 | VERIFIED |
| K5 | 字段 9 首次可信使用点为九步第 5 步验签之后；第 3 步只解析 | R3.2.6 §6.6 第 3/5/6 步；§6.2 字段 9 定义 | VERIFIED |
| K6 | 不得由字段 9 反向挑选锚点 | R3.2.6 §6.6 第 6 步；C-V41 | VERIFIED |
| K7 | selector 结果是「预选输入」，不是字段绑定/接受判定 | R3.2.4 §18.3.3 末段；§18.2.2 表 C | VERIFIED |
| K8 | C-V42 双分支要求同一 selector 输入得不同最终结果 | R3.2.10 与 R3.2.10-R1 C-V42（原文一致） | VERIFIED |
| K9 | 9 个重点向量在两版规范中语义一致 | R3.2.10 / -R3.2.10-R1 C-V8/9/12/22/25/29/30/41/42 | VERIFIED |
| K10 | 职责边界把镜像集成与 selector 分离 | Register §8.2 职责边界表 | VERIFIED |

---

## 2. 接口 / 顺序 / 信任边界核验

| 核验项 | 方案 A 结论 | 依据 |
|---|---|---|
| 是否改变冻结 selector 接口 | **否**。签名 `select_validated_commit_anchor(prefix_aware_index, dependency_sequence)` 不变；`AnchorSelection` 字段集合不变；`status` 四值枚举不变 | `NORMATIVE_CHANGE_PROPOSAL.md` 修订 3、未被修改冻结项 |
| 是否增加 selector 参数 | **否** | 方案 B 被否决；本文未新增任何参数 |
| 是否改变 selector 输入边界 | **否**。仍不读 Receipt 字段 9/10、未验签 activation 三元组、witness identity | R3.2.4 §18.3.3/§18.4.5 保持 |
| 是否改变 DEC03 九步顺序 | **否**。九步 1–9 逐步保留；FUTURE 定案置于第 6 步，字段 9 首次使用仍在第 5 步验签之后 | `FUTURE_STATE_TRANSITION_TABLE.md` §4 逐步对照 |
| 是否改变 Trust Root / Writer 验签职责 | **否** | R3.2.6 §6.6 第 2/4 步不变 |
| 是否改变 Receipt 验签边界 | **否**。第 3 步只解析、第 5 步验签成功的边界不变 | R3.2.6 §6.6；§6.2 |
| 是否引入信任边界变化 | **否**。selector 仍不接触 Receipt；字段 9 仅在验签后被引用绑定阶段使用 | 裁决文档 §6 安全边界分析 |
| 是否引入循环依赖 | **否**。依赖单向 L1→L2→L3，L3 不回写 L1 | 状态转换表 §4 依赖图 |
| 是否新增/修改错误码 | **否**。错误码集合不变；仅把 FUTURE 的最终判定从 L1 移到 L3 | 状态转换表 §5 |
| 是否放宽 Stage C/D 不变量 | **否**。七级优先级、不回退、索引不变量全部不变 | 裁决文档 §6 |

---

## 3. 测试向量覆盖核验

| 向量 | 是否在映射表覆盖 | 最终结果是否改变 | 备注 |
|---|---|---|---|
| C-V8 | 是 | 否 | MISSING |
| C-V9 | 是 | 否 | FUTURE（补注层次） |
| C-V12 | 是 | 否 | 绑定失配 |
| C-V22 | 是 | 否 | FUTURE（补注层次） |
| C-V25 | 是 | 否 | 绑定失配 |
| C-V29 | 是 | 否 | MISSING |
| C-V30 | 是 | 否 | FUTURE（补注层次） |
| C-V41 | 是 | 否 | WITNESS_SIGNATURE_INVALID；未验签字段 9 不改选锚点 |
| C-V42 | 是 | 否 | 双分支对照：MISSING / FUTURE，selector 输入相同 |

补充覆盖：C-V34/C-V45/C-V49–C-V51（索引不变量，优先级 1）、C-V47（PREFIX_INVALID 不回退，优先级 2）、C-V52（合法歧义）均在状态转换表中明确保持不变。

**覆盖结论**：任务指定的 9 个向量全部覆盖；C-V42 双分支得到不同且正确的最终结果；无任何向量终值被修改。

---

## 4. 停止条件复核（任务 §8）

| # | 条件 | 结论 |
|---|---|---|
| 1 | 找不到冻结规范原文 | 未触发，10 处原文全部定位并引用 |
| 2 | 版本冲突且权威版本不定 | 未触发，两版向量一致，R3.2.4 为 §18 权威 |
| 3 | C-V42 双分支无法在既有顺序内得不同结果 | 未触发，方案 A 在九步内实现 |
| 4 | 方案 A 需未授权改冻结接口 | 未触发，接口不变 |
| 5 | 方案 B 需用未验签 Receipt | 方案 B 已否决，未采用 |
| 6 | 改变 Trust Root/Writer/Receipt 验签边界 | 未触发 |
| 7 | 规范未授权改错误码或向量 | 未触发，错误码与向量终值均不变 |

---

## 5. 待独立审查确认的问题（不自行裁决）

1. 是否接受「selector FUTURE = 中间选择信号」的语义收严（修订 3）？
2. 是否接受把 FUTURE/MISSING 的最终定案置于引用绑定阶段第 6 步（修订 1/5）？
3. 是否接受仅补注向量层次说明、不改任何向量终值（修订 7）？
4. 若否决方案 A，是否转向方案 B 并要求协议层明确授权接口扩展（本文不推荐、不实施）？

以上四项须由独立审查/协议层裁定；本文仅提供 PROPOSED 材料，不代为冻结。

---

## 6. 终态

```text
INDEPENDENT_REVIEW_CHECKLIST = PROPOSED / READY_FOR_INDEPENDENT_REVIEW
```
