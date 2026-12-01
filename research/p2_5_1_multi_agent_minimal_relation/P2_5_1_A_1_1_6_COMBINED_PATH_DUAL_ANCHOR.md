# P2_5_1_A_1_1_6_COMBINED_PATH_DUAL_ANCHOR

| 项 | 内容 |
|---|---|
| 阶段 | P2.5.1-A.1.1.6 — Combined Path Dual-Anchor Closure |
| 基线提交 | `86168998079e99bca58d944697c6977a6ac65b07` |
| 基线分支 | `p2-5-1-a-1-1-5-dual-freeze-anchors` |
| 新分支 | `p2-5-1-a-1-1-6-combined-path-dual-anchor` |
| worktree | `D:\Research\online-agent-budget-lab-p2-5-1-a-1-1-6-combined-path-dual-anchor` |
| 状态 | `READY_FOR_INDEPENDENT_REVIEW` |
| 范围 | 仅统一 `COMBINED_FREEZE_THEN_CLOSE` 与 A.1.1.5 双锚点及事件链规则 |
| 提交 SHA | 见最终 Git 记录；本报告不内嵌自身提交 SHA，避免自引用 |

本阶段只修复 A.1.1.5 独立审查发现的唯一阻断项：主设计文档 §8.4 的 `COMBINED_FREEZE_THEN_CLOSE` 仍保留旧事务模板，未同步双冻结锚点与事件顺序规则。预算模型、`R_i`、`A/C/D/L/Q/F/R` 语义、身份、父签名、Issuer、PoP、Scope、DelegationState、O2、Groth16 / PLONK / Halo2、Executor、Journal、Receipt 一律不变。不实现真实 Allocation Ledger，不声称 SQLite / PostgreSQL 实现测试，不声称形式化证明，不跑 benchmark，不进入 P2.5.1-B。

---

## 0. 结论摘要

- `COMBINED_FREEZE_THEN_CLOSE` 的事件顺序固定为 `source FREEZE →（仅 FROZEN 接收方）FREEZE_RECLAIM_INFLOW → CLOSE_RECLAIM`；
- `source FREEZE` 是本事务内第一个事件，其 `event_id` 即 `:source_freeze_event_id`；
- `ACTIVE` 接收方：`receiver_freeze_event_id` 必须为 `null`，不验证 receiver 锚点、不执行 `F→Q`、不写 inflow，`CLOSE_RECLAIM.prev_event_digest = source_freeze_event_digest`；
- `FROZEN` 接收方：必须验证 receiver 冻结事件存在且与 source 锚点不同，写入完整双锚点 inflow，`inflow.prev_event_digest = source_freeze_event_digest`，`CLOSE_RECLAIM.prev_event_digest = inflow_event_digest`；
- 账户、边与事件仍在同一事务中，任一 UPDATE/INSERT、摘要、版本、状态或唯一约束失败即整体回滚；
- 保留 S1–S39，新增 S40、S41；设计级脚本输出 `ALL_FORTY_ONE_SCENARIOS_PASS`。

---

## 1. 只读 Git 门禁与隔离

门禁由仓库外脚本 `D:\Research\_a116_gate.py` 执行；该脚本不进入提交。

| 检查项 | 结果 |
|---|---|
| 基线本地 HEAD | `86168998079e99bca58d944697c6977a6ac65b07` |
| 基线父提交 | `483086246544210afad1a8f3d6c0afca26385ce2` |
| A.1.1.5 远端 HEAD | `86168998079e99bca58d944697c6977a6ac65b07` |
| 目标分支创建前状态 | 本地 / 远端均不存在 |
| 目标 worktree 创建前状态 | 不存在 |
| 既有 worktree tracked dirty 数 | 0 |
| 主仓库 tracked dirty 行数 | 0 |
| 主仓库原有未跟踪文件 | 204 个，未清理、未移动、未覆盖 |
| 冻结引用核验 | 11 / 11 本地与远端 MATCH |
| 总门禁 | `ALL_GATE_CHECKS_PASS=YES` |

冻结引用核验包括：

| 分支 | 锁定 SHA |
|---|---|
| `p2-4-5-b-1-1-final-metadata-cleanup` | `e38f037eb86adbf9dadf7c6eb4e83762de314326` |
| `p2-5-0-multi-agent-authorization-model` | `ebd97c47c2a711cad01849d5cd2ae9aa2701a313` |
| `p2-5-0-r1-model-review-corrections` | `f4c795a37d30abf99b4efd18171dbca77f879667` |
| `p2-5-1-a-minimal-multi-agent-relation` | `11f09acbc695f63a360c45425790b31b846cd0b7` |
| `p2-5-1-a-1-budget-conservation` | `03a77ca2bca1b23ab02f3f443b84e211aa8b0856` |
| `p2-5-1-a-1-1-reclaimed-semantics` | `6263190a0799825660ca814fa7ed18706d4fcfe1` |
| `p2-5-1-a-1-1-1-reclaim-sql-consistency` | `941607541f86e7609d92853c6eb4bfeab8361f0d` |
| `p2-5-1-a-1-1-2-edge-version-idempotency` | `056dbcf1ca828e9979e35988ad46b0ab12c14e53` |
| `p2-5-1-a-1-1-3-frozen-payload-closure` | `08975dd456297b6a2fcc6d5215f031a59a6fbd5e` |
| `p2-5-1-a-1-1-4-reclaim-inflow-atomicity` | `483086246544210afad1a8f3d6c0afca26385ce2` |
| `p2-5-1-a-1-1-5-dual-freeze-anchors` | `86168998079e99bca58d944697c6977a6ac65b07` |

门禁通过后创建独立 worktree；新 worktree HEAD 为 `86168998079e99bca58d944697c6977a6ac65b07`，分支为 `p2-5-1-a-1-1-6-combined-path-dual-anchor`，初始 tracked 状态 clean。

---

## 2. COMBINED_FREEZE_THEN_CLOSE 修正内容

`BUDGET_ALLOCATION_AND_CONCURRENCY.md` §8.4 由旧模板：

```text
source FREEZE INSERT
CLOSE_RECLAIM INSERT
FREEZE_RECLAIM_INFLOW INSERT
```

修正为：

```text
source FREEZE →（仅 FROZEN 接收方）FREEZE_RECLAIM_INFLOW → CLOSE_RECLAIM
```

### 2.1 source 锚点

- 账户 `ACTIVE → FROZEN`、边 `ACTIVE → SUSPENDED/EXPIRED/REVOKED` 同事务 CAS；
- 随后立即插入 `FREEZE` 事件，其 `event_id = :source_freeze_event_id`；
- 该事件 payload 显式写入 child/parent/edge 绑定、冻结前后账户版本与边版本；
- 同事务自检事件类型、canonical payload、摘要、edge 绑定与版本；
- 自检失败为 `ROLLBACK + REJECT_SOURCE_FREEZE_CREDENTIAL`。

### 2.2 ACTIVE 接收方分支

| 项 | 规则 |
|---|---|
| receiver 锚点 | `:receiver_freeze_event_id` 必须为 `null`；非 null 直接回滚 |
| 凭据验证 | 不查询 receiver 冻结事件，不查询 receiver 续接链 |
| 账户更新 | `L -= r, F += r, version += 1`，状态保持 `ACTIVE` |
| F→Q | 不执行 |
| inflow | 不写入 `FREEZE_RECLAIM_INFLOW` |
| 事件链 | 只有 `source FREEZE` 与 `CLOSE_RECLAIM` |
| close prev digest | `source_freeze_event_digest` |
| 版本增量 | 接收账户 `+1` |

### 2.3 FROZEN 接收方分支

| 项 | 规则 |
|---|---|
| receiver 锚点 | 必须存在，且不得等于 `:source_freeze_event_id` |
| 凭据验证 | 按 §8.4.2 验证 receiver 冻结事件、摘要、账户绑定、边状态、冻结边版本与连续续接链 |
| 账户更新 | 先 `L -= r, F += r, version += 1`，再 `F -= r, Q += r, version += 1` |
| F→Q | 必须执行且 `changed == 1` |
| inflow | 必须写入且仅写入一条完整双锚点 `FREEZE_RECLAIM_INFLOW` |
| inflow prev digest | `source_freeze_event_digest` |
| close prev digest | `inflow_event_digest` |
| 版本增量 | 接收账户 `+2` |

### 2.4 同事务边界

付款账户冻结、边冻结、source FREEZE 事件、接收账户入账、FROZEN 分支的 F→Q 与 inflow 事件、付款账户关闭、边关闭、CLOSE_RECLAIM 事件均在同一 `BEGIN IMMEDIATE` 事务中。任一 UPDATE `changed != 1`、状态与分支不一致、摘要或 canonical payload 校验失败、版本链断裂、唯一约束冲突或 `closed_version` 不等，均整体 `ROLLBACK`。

---

## 3. SQL 操作顺序核验

设计级脚本 `D:\Research\_a116_check.py` 记录 `op_log` 与新增事件顺序，不以文字描述代替执行顺序。

| 步骤 | 操作 | S40 | S41 |
|---|---|---|---|
| 1 | 同事务插入 source FREEZE 事件 | PASS | PASS |
| 2 | source 锚点自检 | PASS | PASS |
| 3A | ACTIVE：禁止 receiver 锚点 | PASS；非 null 时 ROLLBACK | 不适用 |
| 3B | FROZEN：验证 receiver 锚点与续接链 | 不适用 | PASS；锚点混用时 ROLLBACK |
| 4 | 接收账户入账 CAS | PASS | PASS |
| 5A | ACTIVE：不执行 F→Q、不写 inflow | PASS | 不适用 |
| 5B | FROZEN：执行 F→Q、写 inflow | 不适用 | PASS；inflow 失败时整体 ROLLBACK |
| 6 | 付款账户关闭 CAS | PASS | PASS |
| 7 | 边关闭 CAS | PASS | PASS |
| 8 | 插入 CLOSE_RECLAIM 并 COMMIT | PASS | PASS |
| 事件顺序 | 新增事件序列 | `c40fz,c40cl` | `c41fz,c41inf,c41cl` |

S40 的 `CLOSE_RECLAIM.prev_event_digest` 等于 `c40fz` 的 `event_digest`；S41 的 inflow `prev_event_digest` 等于 `c41fz` 的 `event_digest`，close `prev_event_digest` 等于 `c41inf` 的 `event_digest`。

---

## 4. 场景复核结果

### 4.1 S1–S39 保留结果

S1–S39 原断言未删除、未降低。脚本先调用 A.1.1.5 的 39 场景脚本并检查 `ALL_THIRTY_NINE_SCENARIOS_PASS`；S2 仍拆为 S2a / S2b，因此保留 PASS 行数为 40。

### 4.2 S40 / S41 新增结果

| 场景 | 验证内容 | 结果 |
|---|---|---|
| S40 | 组合路径 + ACTIVE 接收方；无 inflow；只有 source FREEZE 与 CLOSE_RECLAIM；close prev 指向 source digest；版本 +1 | COMMIT，守恒 PASS |
| S40 负例 | ACTIVE 接收方携带非 null receiver 锚点 | ROLLBACK `ACTIVE_RECEIVER_MUST_NOT_HAVE_ANCHOR`，无部分状态 |
| S41 | 组合路径 + FROZEN 接收方；双锚点不同且完整；inflow 在 close 之前；事件摘要链连续；版本 +2 | COMMIT，守恒 PASS |
| S41 负例 1 | FROZEN 接收方把 source 锚点误当 receiver 锚点 | ROLLBACK `ANCHOR_MIXUP`，无部分状态 |
| S41 负例 2 | FROZEN 分支 inflow 插入失败 | ROLLBACK `INFLOW_INSERT_FAILED`，无部分状态 |

### 4.3 设计级复核输出

```text
S1: PASS ... S39: PASS
RETAINED_PASS_LINES=40
S40: PASS
EVENT_ORDER_S40=c40fz,c40cl
S41: PASS
EVENT_ORDER_S41=c41fz,c41inf,c41cl
TOTAL_PASS_LINES=42
ALL_FORTY_ONE_SCENARIOS_PASS
```

---

## 5. 修改文件与一致性检查

| 文件 | 修改内容 |
|---|---|
| `BUDGET_ALLOCATION_AND_CONCURRENCY.md` | 仅 §8.4：统一组合路径双锚点、ACTIVE/FROZEN 互斥分支、事件顺序、分支 prev digest 与同事务回滚 |
| `P2_5_1_A_1_1_6_COMBINED_PATH_DUAL_ANCHOR.md` | 新增本报告 |

未修改 `P2_5_1_A_1_1_4_RECLAIM_INFLOW_ATOMICITY.md`、`P2_5_1_A_1_1_5_DUAL_FREEZE_ANCHORS.md` 或任何历史报告。

全局一致性自检：

- 主设计文档 §8.4 不再出现旧形式 `INSERT INTO allocation_events (...) VALUES (... :freeze_event_id ...)` 或无条件先写 CLOSE 再写 inflow 的模板；
- 主设计文档 §8.4 不再使用 `:expected_parent_version` 作为组合路径接收方版本；组合路径按状态使用 `:receiver_expected_version`；
- 主设计文档 §8.4 的 `CLOSE_RECLAIM.prev_event_digest` 已明确双分支；
- `P2_5_1_A_1_1_1_RECLAIM_SQL_STATE_TRANSITION.md` 中仍保留旧单锚点 SQL 快照，但这是冻结历史报告；A.1.1.4 与 A.1.1.5 已明确其口径由后续双锚点定义覆盖，本阶段不改写历史记录；
- 预算公式、`R_i` 语义与 `A/C/D/L/Q/F/R` 字段未改。

---

## 6. 验证级别与边界

本阶段包含：

- **文档设计检查**：组合路径 SQL 分支、双锚点、事件链、摘要链、版本推进与事务回滚；
- **设计级状态机脚本验证**：S1–S41、SQL 操作顺序、事件顺序、双锚点、摘要校验、回滚与守恒。

本阶段不包含：

- **真实数据库测试**：未执行 SQLite / PostgreSQL 事务测试；
- **形式化证明**：脚本验证不是形式化证明；
- **零知识性质证明**：不涉及 soundness / ZK / 匿名性证明；
- **benchmark 或论文实验**。

未修改预算守恒公式、`R_i` 定义、字段语义、身份/PoP/Scope/DelegationState、O2、证明系统、Executor/Journal/Receipt、任何电路或实现代码。未进入 P2.5.1-B。

最终状态：

```text
P2_5_1_A_1_1_6 = READY_FOR_INDEPENDENT_REVIEW
```
