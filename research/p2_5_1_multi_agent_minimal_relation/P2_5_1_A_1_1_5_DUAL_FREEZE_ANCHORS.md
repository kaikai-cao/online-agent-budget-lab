# P2_5_1_A_1_1_5_DUAL_FREEZE_ANCHORS

| 项 | 内容 |
|---|---|
| 阶段 | P2.5.1-A.1.1.5 — Dual Freeze Anchors & Recursive Reclaim Continuation |
| 基线提交 | `483086246544210afad1a8f3d6c0afca26385ce2` |
| 基线分支 | `p2-5-1-a-1-1-4-reclaim-inflow-atomicity` |
| 新分支 | `p2-5-1-a-1-1-5-dual-freeze-anchors` |
| worktree | `D:\Research\online-agent-budget-lab-p2-5-1-a-1-1-5-dual-freeze-anchors` |
| 状态 | `READY_FOR_INDEPENDENT_REVIEW` |
| 范围 | 仅双冻结锚点、冻结接收账户续接链、显式账户角色与唯一约束 |
| 提交 SHA | 见最终交付信息与 Git 记录；本报告不内嵌自身提交 SHA，避免自引用 |

本阶段只修复 A.1.1.4 独立审查发现的一项阻断性设计缺陷：`FREEZE_RECLAIM_INFLOW` 只携带单一 `freeze_event_id`，且用 `affected_accounts[0]` 隐式定位账户，导致多层预算树中付款账户冻结凭据与接收账户冻结凭据被混淆。预算模型、`R_i`、`A/C/D/L/Q/F/R` 语义、身份、父签名、Issuer、PoP、Scope、DelegationState、O2、Groth16 / PLONK / Halo2、Executor、Journal、Receipt 一律不变。不实现真实 Allocation Ledger，不声称 SQLite / PostgreSQL 实现测试，不声称形式化证明，不跑 benchmark，不进入 P2.5.1-B。

---

## 0. 结论摘要

- 付款账户使用 `source_freeze_event_id`，接收账户使用 `receiver_freeze_event_id`；两者绑定不同账户、不得相同或互换；
- `ACTIVE` 接收账户不需要 receiver 锚点；`FROZEN` 接收账户必须完成 receiver 冻结凭据验证后，才能执行入账、F→Q 与 `FREEZE_RECLAIM_INFLOW` 事件写入；
- `FREEZE_RECLAIM_INFLOW` 显式写入两个锚点、`reclaim_operation_id`、`payer_account_id`、`receiver_account_id`、`edge_id`、`amount`、`expected_versions.accounts`、`new_versions.accounts`、`before_commits` / `after_commits` 与摘要；
- 续接链查询改为按 `$.receiver_freeze_event_id` 与 `$.operation_fields.receiver_account_id` 筛选；唯一约束改为 `(receiver_freeze_event_id, receiver_account_id, reclaim_operation_id)`；
- 每条 `FREEZE_RECLAIM_INFLOW` 同时贡献 `expected_versions.accounts[<receiver>]` 与 `new_versions.accounts[<receiver>]` 两个版本；连续性检查必须覆盖入账后版本与重新冻结后版本，不能只看 `new_versions`；
- 保留 S1–S33，新增 S34–S39；设计级脚本输出 `ALL_THIRTY_NINE_SCENARIOS_PASS`。

---

## 1. 只读 Git 门禁与隔离

| 检查项 | 结果 |
|---|---|
| 基线分支本地 HEAD | `483086246544210afad1a8f3d6c0afca26385ce2` |
| 基线分支远端 HEAD | `483086246544210afad1a8f3d6c0afca26385ce2` |
| 目标分支与 worktree 创建前状态 | 均不存在 |
| 所有既有 worktree tracked 状态 | dirty = 0 |
| 主仓库 tracked 状态 | clean |
| 主仓库原有未跟踪文件 | 204 个，未清理、未移动、未覆盖 |
| P2.4.5-B.1.1、P2.5.0、P2.5.0-R1、P2.5.1-A、A.1、A.1.1、A.1.1.1、A.1.1.2、A.1.1.3、A.1.1.4 | 本地/远端全部 MATCH |
| 新 worktree HEAD | `483086246544210afad1a8f3d6c0afca26385ce2` |

门禁未发现冲突；未对旧工作区执行清理、覆盖或修复。

---

## 2. 双冻结锚点语义

| 锚点 | 绑定账户 | 用途 | 可为空 |
|---|---|---|---|
| `source_freeze_event_id` | 付款账户 `child` | 证明付款账户本次为何可以被关闭 | 否 |
| `receiver_freeze_event_id` | 接收账户 `parent` | 证明冻结接收账户的原始冻结状态，建立其冻结后版本链 | 仅 `ACTIVE` 接收方可为 `null` |

`FROZEN` 接收账户必须满足：

1. `receiver_freeze_event_id` 存在；
2. 对应冻结事件存在、类型合法、canonical payload 可重建；
3. 事件绑定账户等于当前接收账户，事件边状态符合冻结条件；
4. `payload_digest`、`event_digest` 与可用时的 `ledger_signature` 验证通过；
5. 当前接收账户版本等于锚点冻结版本，或具备从该锚点开始的连续 `FREEZE_RECLAIM_INFLOW` 链；
6. `receiver_freeze_event_id != source_freeze_event_id`；
7. 新写入的 `FREEZE_RECLAIM_INFLOW` 引用该 receiver 锚点。

付款账户关闭仍只使用 `source_freeze_event_id`，不得被接收账户冻结事件替代。

---

## 3. FREEZE_RECLAIM_INFLOW payload 与查询

### 3.1 显式字段

`FREEZE_RECLAIM_INFLOW` canonical payload 至少写入：

- `source_freeze_event_id`
- `receiver_freeze_event_id`
- `operation_fields.reclaim_operation_id`
- `operation_fields.payer_account_id`
- `operation_fields.receiver_account_id`
- `edge_id`
- `amount`
- `expected_versions.accounts`
- `new_versions.accounts`
- `before_commits` / `after_commits`
- `prev_event_digest`
- `payload_digest` / `event_digest`

并写入 `operation_fields.receiver_frozen_edge_id` 与 `receiver_frozen_edge_version`，用于证明接收账户自身冻结边未被 inflow 修改。`affected_accounts` 统一为 `[payer_account_id, receiver_account_id]`，但不得据此推断账户角色。

### 3.2 续接链查询

两条链分别查询：

```text
付款账户链：
  receiver_freeze_event_id = :source_freeze_event_id
  operation_fields.receiver_account_id = :child

接收账户链：
  receiver_freeze_event_id = :receiver_freeze_event_id
  operation_fields.receiver_account_id = :parent
```

应用层层逐条验证 UTF-8、canonical bytes、摘要、显式账户角色、边版本快照与版本连续性。每条 inflow 的版本贡献为：

```text
expected_versions.accounts[<account>]  -- 入账后版本
new_versions.accounts[<account>]       -- 重新冻结后版本
```

两值必须严格相邻，连续链必须无缺口、无重复、无越权账户、无边版本变化。禁止使用 `$.operation_fields.freeze_event_id`、`$.affected_accounts[0]` 或动态键路径拼接定位接收账户。

### 3.3 唯一约束

```sql
CREATE UNIQUE INDEX unique_reclaim_inflow_operation
ON allocation_events (
  json_extract(CAST(canonical_payload AS TEXT), '$.receiver_freeze_event_id'),
  json_extract(CAST(canonical_payload AS TEXT), '$.operation_fields.receiver_account_id'),
  json_extract(CAST(canonical_payload AS TEXT), '$.operation_fields.reclaim_operation_id')
)
WHERE event_type = 'FREEZE_RECLAIM_INFLOW';
```

不支持表达式索引时，使用等价的 `reclaim_operation_claim(receiver_freeze_event_id, receiver_account_id, reclaim_operation_id)` 主键声明行。不得再用付款账户 ID、`source_freeze_event_id` 或 `affected_accounts[0]` 代替 receiver 唯一键。

---

## 4. SQL 操作顺序核验

| 步骤 | 操作 | S34 | S35 第一段 / 第二段 | S36 | S37 | S38 | S39 |
|---|---|---|---|---|---|---|---|
| 1 | 验证 source 冻结事件 | PASS | PASS / PASS | PASS | PASS | 首次 PASS；重复声明前 PASS | PASS |
| 2 | 验证付款账户 source 续接链 | PASS | PASS / PASS | PASS | PASS | 首次 PASS；重复声明前 PASS | PASS |
| 3A | ACTIVE 接收方：不要求 receiver anchor | 不适用 | 不适用 / PASS | 不适用 | 不适用 | 不适用 | 不适用 |
| 3B | FROZEN 接收方：验证 receiver anchor 与续接链 | PASS | PASS / 不适用 | PASS | 锚点混用 ROLLBACK | 首次 PASS；重复声明前 PASS | PASS |
| 4 | 付款账户关闭 CAS | PASS | PASS / PASS | PASS | 不执行 | 首次 PASS；重复声明不进入 | 执行后回滚 |
| 5 | 接收账户入账 CAS | PASS | PASS / PASS | PASS | 不执行 | 首次 PASS；重复声明不进入 | 执行后回滚 |
| 6A | ACTIVE：不执行 F→Q、不写 inflow | 不适用 | 不适用 / PASS | 不适用 | 不适用 | 不适用 | 不适用 |
| 6B | FROZEN：执行 F→Q | PASS | PASS / 不适用 | PASS | 不执行 | 首次 PASS；重复声明不进入 | 执行后回滚 |
| 7 | FROZEN 分支插入 inflow | PASS | PASS / 不适用 | PASS | 不执行 | 首次 PASS；重复声明 ROLLBACK | 写入后校验失败，整体 ROLLBACK |
| 8 | 边关闭 CAS | PASS | PASS / PASS | PASS | 不执行 | 首次 PASS；重复声明不进入 | 不执行 |
| 9 | 插入 CLOSE_RECLAIM 并 COMMIT | PASS | PASS / PASS | PASS | 不执行 | 首次 COMMIT；重复声明 ROLLBACK | 不执行 |

该顺序来自设计级脚本记录的 `op_log`，不是仅凭文字描述。

---

## 5. 场景复核结果

### 5.1 S1–S33 保留结果

S1–S33 原断言未删除、未降低。脚本先调用 A.1.1.4 的 33 场景脚本并检查 `ALL_THIRTY_THREE_SCENARIOS_PASS`；S2 仍拆为 S2a/S2b，故 PASS 行数为 34。S28 等历史结果保留，不以 A.1.1.5 的新锚点口径静默覆盖。

### 5.2 S34–S39 新增结果

| 场景 | 验证内容 | 结果 |
|---|---|---|
| S34 | 三层账户 `B → Root`，B 为付款方、Root 为 FROZEN 接收方；inflow 引用 `fzRoot`，而不是 `fzB`；Root v8→v10 | COMMIT，守恒 PASS |
| S35 | Root 随后以 `fzRoot` 为 source 锚点向 Top 回收；S34 inflow 形成 Root 的有效续接链；Root 成功关闭至 v11，Top 为 ACTIVE | COMMIT，守恒 PASS |
| S36 | Root 连续接收 B1、B2 两笔 50 回收；两条 inflow 均引用 `fzRoot`，版本贡献为 `[9,10]` 与 `[11,12]`，无缺口 | 两次 COMMIT，守恒 PASS |
| S37 | 将 `fzB` 错误当作 receiver 锚点替代 `fzRoot` | ROLLBACK `ANCHOR_MIXUP`，无部分状态 |
| S38 | 同一 receiver anchor、receiver account、reclaim operation 并发重复 | 首次 COMMIT；第二次 ROLLBACK `DUPLICATE_RECLAIM_OPERATION`，仅一条 inflow |
| S39 | inflow 绑定错误 `receiver_account_id` | ROLLBACK `RECEIVER_ACCOUNT_MISMATCH`，无部分状态 |

### 5.3 设计级复核输出

```text
S1: PASS ... S33: PASS
S34: PASS
S35: PASS
S36: PASS
S37: PASS
S38: PASS
S39: PASS
TOTAL_PASS_LINES=40
ALL_THIRTY_NINE_SCENARIOS_PASS
```

---

## 6. 修改文件与一致性检查

| 文件 | 修改内容 |
|---|---|
| `BUDGET_ALLOCATION_AND_CONCURRENCY.md` | §7.4/§7.5 增加显式账户角色与双锚点 payload；§8.4.2 拆分 source/receiver 冻结凭据、续接链查询、版本连续性与唯一约束；§8.5 增加双锚点通用门禁 |
| `P2_5_1_A_1_1_4_RECLAIM_INFLOW_ATOMICITY.md` | 仅同步直接冲突：单 `freeze_event_id` 与 `affected_accounts[0]` 口径由 A.1.1.5 双锚点最终定义；历史场景结果保留 |
| `P2_5_1_A_1_1_5_DUAL_FREEZE_ANCHORS.md` | 新增本报告 |

全局搜索确认：主设计文档中续接链筛选不再使用 `$.operation_fields.freeze_event_id` 或 `$.affected_accounts[0]`；唯一约束不再以付款账户或 source 锚点代替 receiver 键；预算公式、`R_i` 语义与 `A/C/D/L/Q/F/R` 字段未改。

---

## 7. 验证级别与边界

本阶段包含：

- **文档设计检查**：schema、SQL 分支、账户角色、双锚点、事件链与唯一约束的一致性；
- **设计级状态机脚本验证**：S1–S39、SQL 操作顺序、版本推进、事件数量、双锚点、摘要校验、回滚与守恒。

本阶段不包含：

- **真实数据库测试**：未执行 SQLite / PostgreSQL 事务测试；
- **形式化证明**：脚本验证不是形式化证明；
- **零知识性质证明**：不涉及 soundness / ZK / 匿名性证明；
- **benchmark 或论文实验**。

未修改预算守恒公式、`R_i` 定义、字段语义、身份/PoP/Scope/DelegationState、O2、证明系统、Executor/Journal/Receipt、任何电路或实现代码。未进入 P2.5.1-B。

最终状态：

```text
P2_5_1_A_1_1_5 = READY_FOR_INDEPENDENT_REVIEW
```
