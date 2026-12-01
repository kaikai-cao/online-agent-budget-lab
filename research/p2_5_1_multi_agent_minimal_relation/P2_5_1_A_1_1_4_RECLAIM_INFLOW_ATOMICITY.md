# P2_5_1_A_1_1_4_RECLAIM_INFLOW_ATOMICITY

| 项 | 内容 |
|---|---|
| 阶段 | P2.5.1-A.1.1.4 — Receiver-State Branching & Reclaim-Inflow Event Atomicity |
| 基线提交 | `08975dd456297b6a2fcc6d5215f031a59a6fbd5e` |
| 基线分支 | `p2-5-1-a-1-1-3-frozen-payload-closure` |
| 新分支 | `p2-5-1-a-1-1-4-reclaim-inflow-atomicity` |
| worktree | `D:\Research\online-agent-budget-lab-p2-5-1-a-1-1-4-reclaim-inflow-atomicity` |
| 状态 | `READY_FOR_INDEPENDENT_REVIEW` |
| 范围 | 仅接收账户 SQL 分支、回收流入事件原子性与 canonical payload 字段路径收敛 |
| 提交 SHA | 见最终交付信息与 Git 记录；本报告不内嵌自身提交 SHA，避免自引用 |

本阶段只修复 A.1.1.3 独立审查发现的两个 SQL 阻断项：

1. `ACTIVE` / `FROZEN` 接收账户必须走不同 SQL 分支，不能让 `ACTIVE` 账户执行预期影响 1 行、实际影响 0 行的 `FROZEN` 专属 UPDATE；
2. `FROZEN` 接收账户的 `FREEZE_RECLAIM_INFLOW` 必须有明确、可持久化、可验证的事件记录，并与账户状态更新及 `CLOSE_RECLAIM` 同事务原子提交。

同时统一续接链 SQL 与 canonical payload 字段路径，重新复核 S1–S26 并新增 S27–S33。预算模型、`R_i`、`A/C/D/L/Q/F/R` 语义、身份、父签名、Issuer、PoP、Scope、DelegationState、O2、Groth16 / PLONK / Halo2、Executor、Journal、Receipt 一律不变。不实现真实 Allocation Ledger，不声称 SQLite / PostgreSQL 实现测试，不声称形式化证明，不跑 benchmark，不进入 P2.5.1-B。

后续 A.1.1.5 独立审查进一步收紧：本报告 §3.2、§3.3、§4 中单 `freeze_event_id` 与 `affected_accounts[0]` 的续接口径存在付款方/接收方冻结锚点混淆，已由 A.1.1.5 的双冻结锚点最终定义。S1–S33 历史断言全部保留，不降低、不静默覆盖；A.1.1.5 在其上新增 S34–S39。

---

## 0. 结论摘要

- `CLOSE_AFTER_COMMITTED_FREEZE` 按 `parent_status` 强制互斥分支：`ACTIVE` 只执行入账 UPDATE，账户版本 `+1`，不执行 F→Q；`FROZEN` 执行入账 UPDATE 与 F→Q UPDATE，账户版本 `+2`，并产生恰好一条 `FREEZE_RECLAIM_INFLOW`；
- `FREEZE_RECLAIM_INFLOW` 与 `CLOSE_RECLAIM` 明确拆分：前者表示冻结接收方重新冻结本次回收流入，后者表示付款账户关闭、边关闭与父账户回收入账；
- SQL 顺序固定为：验证冻结事件 → 验证续接链 → 付款账户关闭 → 接收账户入账 → 条件性 F→Q → 条件性 inflow 事件 → 边关闭 → close 事件 → COMMIT；
- `canonical_payload` 保持 BLOB 原始 UTF-8 canonical bytes；SQLite 下先校验 UTF-8 再 `CAST(... AS TEXT)` 解析，禁止直接把 BLOB 交给 JSON 函数；
- `expected_versions` / `new_versions` 统一为 `accounts` / `edges` 映射，版本以十进制字符串存储、以整数排序；
- S1–S26 原断言保留并重跑；S27–S33 覆盖 ACTIVE / FROZEN 分支、事件插入失败回滚、并发重复回收、版本不一致和摘要损坏；
- 最终输出 `ALL_THIRTY_THREE_SCENARIOS_PASS`。

---

## 1. 只读 Git 门禁与隔离

| 检查项 | 结果 |
|---|---|
| 基线分支本地 HEAD | `08975dd456297b6a2fcc6d5215f031a59a6fbd5e` |
| 基线分支远端 HEAD | `08975dd456297b6a2fcc6d5215f031a59a6fbd5e` |
| 目标分支 `p2-5-1-a-1-1-4-reclaim-inflow-atomicity` | 创建前不存在 |
| 目标 worktree | 创建前不存在 |
| 所有既有 worktree tracked 状态 | dirty = 0 |
| 主仓库 tracked 状态 | clean |
| 主仓库原有未跟踪文件 | 204 个，未清理、未移动、未覆盖 |
| P2.4.5-B.1.1、P2.5.0、P2.5.0-R1、P2.5.1-A、A.1、A.1.1、A.1.1.1、A.1.1.2、A.1.1.3 | 本地/远端全部 MATCH |
| 新 worktree HEAD | `08975dd456297b6a2fcc6d5215f031a59a6fbd5e` |

门禁未发现冲突；未对旧工作区执行清理、覆盖或修复。

---

## 2. 修复项 A：ACTIVE / FROZEN 接收账户互斥分支

`BUDGET_ALLOCATION_AND_CONCURRENCY.md` §8.4.2 的接收账户处理已改为真实 SQL 分支：

| 接收方状态 | 入账 UPDATE | F→Q UPDATE | `FREEZE_RECLAIM_INFLOW` | 接收账户版本增量 |
|---|---|---|---|---|
| `ACTIVE` | 必须执行 | 不执行 | 不产生 | `+1` |
| `FROZEN` | 必须执行 | 必须执行，expected version 为入账后返回的 `parent_credit_version` | 必须产生且仅产生一条 | `+2` |

约束：

- `ACTIVE` 分支不执行 `FROZEN` 专属 UPDATE，避免 `changed == 0` 被误判为成功；
- 条件性 UPDATE 不再写成所有路径都必须成功的操作；
- 接收方状态或版本不匹配时立即 `ROLLBACK`，不进入边关闭和事件追加；
- 两条分支共享同一边关闭与 `CLOSE_RECLAIM` 事件追加流程；
- 两次账户 UPDATE 在同一 `BEGIN IMMEDIATE` 事务内，中间状态不可被其他事务观察。

---

## 3. 修复项 B：FREEZE_RECLAIM_INFLOW 事件原子性

### 3.1 事件语义

`FREEZE_RECLAIM_INFLOW` 表示已冻结的父账户收到子账户回收金额后，将新增自由余额重新冻结：

```text
L_parent -= r
F_parent += r
F_parent -= r
Q_parent += r

最终效果：
L_parent -= r, Q_parent += r, F_parent 不变,
status_parent 保持 FROZEN, version_parent += 2
```

该事件与 `CLOSE_RECLAIM` 严格区分：前者是冻结接收方的续接事件，后者是付款账户关闭、边关闭与父账户回收入账事件。

### 3.2 事件绑定字段

`FREEZE_RECLAIM_INFLOW` canonical payload 至少绑定：

- `event_id`、`event_type = FREEZE_RECLAIM_INFLOW`；
- `source_freeze_event_id`、`receiver_freeze_event_id`、`operation_fields.reclaim_operation_id`；A.1.1.5 起两个锚点不得混用，且不得由数组位置推断；
- `parent_allocation_id`、`child_allocation_id`、`edge_id`；
- `amount = r`；
- `expected_versions.accounts[parent]` = 入账后版本；
- `new_versions.accounts[parent]` = 重新冻结后版本；
- `before_commits` / `after_commits` = 入账后 commit 与重新冻结后 commit；
- `prev_event_digest`、`payload_digest`、`event_digest`；
- `schema_version`、`canonicalization_version`。

`CLOSE_RECLAIM` 至少绑定：

- 付款账户关闭前后版本；
- 接收账户最终版本；
- 边冻结版本与关闭版本、`closed_version`；
- `source_freeze_event_id`、FROZEN 分支的 `receiver_freeze_event_id`、`reclaim_operation_id`；
- FROZEN 分支的 `freeze_reclaim_inflow_event_id` 与 `freeze_reclaim_inflow_event_digest`。

### 3.3 幂等与并发

- 两个事件的 `event_id` 均为幂等键，主键唯一；
- 相同 `event_id` + 完全相同 canonical payload：返回原事件结果，不重复入账；
- 相同 `event_id` + 不同不可变字段：`REJECT_IDEMPOTENCY`；
- payload 或 digest 不一致：`STORAGE_INTEGRITY_ERROR`；
- 并发唯一约束冲突：重读原事件并完整比较，不得直接认定成功；
- A.1.1.5 起，同一 `receiver_freeze_event_id`、同一 `receiver_account_id`、同一 `reclaim_operation_id` 只能有一条有效 `FREEZE_RECLAIM_INFLOW`，通过表达式唯一索引或等价的 `reclaim_operation_claim` 主键声明实现。

---

## 4. 修复项 C：统一 canonical payload 与续接链查询

- `canonical_payload` 仍为 A.1.1.3 定义的 UTF-8 canonical bytes，SHA-256 域分隔不变；
- 解析顺序：读取 BLOB → 验证 UTF-8 → 解码文本 → 验证 canonical bytes → 重算 payload_digest / event_digest → 读取绑定字段 → 版本链检查；
- SQLite 中对 `CAST(canonical_payload AS TEXT)` 使用 JSON 函数，或在应用层解码后读取；不得直接把 BLOB 交给 JSON 函数；
- `expected_versions` 与 `new_versions` 统一为：

```json
{
  "accounts": {"<account-id>": "12"},
  "edges": {"<edge-id>": "4"}
}
```

- 动态账户 / 边 ID 作为 JSON 对象键，版本号为十进制字符串；
- 续接链排序先转整数再比较，禁止字符串字典序；
- A.1.1.5 起，续接链查询按 `$.receiver_freeze_event_id` 与 `$.operation_fields.receiver_account_id` 筛选；每条 inflow 的 `expected_versions.accounts[<receiver>]` 与 `new_versions.accounts[<receiver>]` 均参与整数排序与连续性检查，禁止使用 `$.operation_fields.freeze_event_id` 或 `$.affected_accounts[0]` 筛选接收账户。

---

## 5. SQL 操作顺序与场景结果核验表

| 步骤 | SQL / 事务操作 | ACTIVE 接收方 | FROZEN 接收方 | S27 / S30 | S28 | S29 | S31 | S32 | S33 |
|---|---|---|---|---|---|---|---|---|---|
| 1 | 验证冻结事件 canonical payload / digest / 绑定 | 执行 | 执行 | PASS | PASS | PASS 后继续 | 首次 PASS；第二次重复声明拒绝 | PASS | PASS |
| 2 | 验证冻结后账户版本续接链 | 执行 | 执行 | PASS | PASS | PASS | 首次 PASS；第二次重复声明拒绝 | PASS | PASS |
| 3 | 付款账户 `FROZEN→CLOSED` CAS | 执行，`changed=1` | 执行，`changed=1` | PASS | PASS | 执行后后续回滚 | 首次 PASS；第二次不进入 | PASS 后回滚 | PASS 后回滚 |
| 4 | 接收账户入账 CAS，`L-=r,F+=r,v+1` | 执行，最终 v+1 | 执行，得到 `parent_credit_version` | PASS | PASS | 执行后后续回滚 | 首次 PASS；第二次不进入 | PASS 后回滚 | PASS 后回滚 |
| 5A | ACTIVE 分支：不执行 F→Q，不写 inflow | 执行 | 不执行 | PASS | 不适用 | 不适用 | 不适用 | 不适用 | 不适用 |
| 5B | FROZEN 分支：F→Q CAS，`changed=1` | 不执行 | 执行，最终 v+2 | 不适用 | PASS | 执行后后续回滚 | 首次 PASS；第二次不进入 | PASS 后回滚 | PASS 后回滚 |
| 6 | FROZEN 分支插入 `FREEZE_RECLAIM_INFLOW` | 不产生 | 产生且仅一条 | 不适用 | PASS | 注入 INSERT 失败，整体 ROLLBACK | 首次 PASS；第二次因重复声明 ROLLBACK | 写入后版本检查失败，整体 ROLLBACK | 写入后摘要检查失败，整体 ROLLBACK |
| 7 | 边关闭 CAS，`CLOSED_RECLAIMED`，`closed_version` 正确 | 执行 | 执行 | PASS | PASS | 不执行 | 首次 PASS；第二次不进入 | 不执行 | 不执行 |
| 8 | 插入 `CLOSE_RECLAIM` 事件 | 执行 | 执行，`prev=inflow_event_digest` | PASS | PASS | 不执行 | 首次 PASS；第二次不进入 | 不执行 | 不执行 |
| 9 | COMMIT / ROLLBACK | COMMIT | COMMIT | COMMIT | COMMIT | ROLLBACK，状态/事件恢复 | 首次 COMMIT；第二次 ROLLBACK | ROLLBACK，状态/事件恢复 | ROLLBACK，状态/事件恢复 |

顺序来自设计级脚本实际记录的 `op_log`，不是仅凭文字描述。

---

## 6. 场景复核结果

### 6.1 S1–S26 保留结果

S1–S26 原断言未删除、未降低。复核脚本调用 A.1.1.3 的原 26 场景脚本并检查 `ALL_TWENTY_SIX_SCENARIOS_PASS`。S2 含 S2a/S2b 两个并发分支，故 PASS 行为 27 行但场景编号仍为 26。未发现与本轮修正冲突的场景；S17（ACTIVE root）、S25（并发幂等）均保持历史结果，未静默覆盖。

### 6.2 新增 S27–S33

记法：账户快照为 `(A,C,D,L,Q,F,R)`；边快照为 `(status, v, closed_v)`。

| 场景 | 初始 → 最终账户 / 边 | 事件 | 摘要 / 版本 | 结果 |
|---|---|---|---|---|
| S27 ACTIVE 接收方 | root `(100,0,0,100,0,0,0),v7,ACTIVE` → `(100,0,0,0,100,0,0),v8,ACTIVE`；B `FROZEN,v6` → `CLOSED,v7`；边 `SUSPENDED,v3` → `CLOSED_RECLAIMED,v4,closed=4` | `fz27,cl27`；无 inflow | freeze/close digest PASS；root +1 | COMMIT，守恒 PASS |
| S28 FROZEN 接收方 | root `(100,0,0,100,0,0,0),v7,FROZEN` → `(100,0,0,0,100,0,0),v9,FROZEN`；B `FROZEN,v6` → `CLOSED,v7`；边 v3 → v4 | `fz28,inf28,cl28` | 三个事件 digest PASS；root +2 | COMMIT，守恒 PASS |
| S29 inflow INSERT 失败 | 与 S28 初始相同；最终 root 仍 v7、B 仍 FROZEN v6、边仍 v3 | 仅原 `fz28` | 注入失败发生在步骤 6；无部分提交 | ROLLBACK，守恒 PASS |
| S30 ACTIVE 不产生 inflow | 与 S27 相同 | 仅 `fz30,cl30`；`FREEZE_RECLAIM_INFLOW` 数量 0 | close payload 中 inflow 字段为 null | COMMIT，守恒 PASS |
| S31 同一 reclaim operation 并发 | FROZEN 初始；首次成功，root v9、B CLOSED v7、边 v4 | 仅 `fz28,inf31,cl31` | 第二次在事务入口命中重复声明 | 首次 COMMIT；第二次 ROLLBACK，守恒 PASS |
| S32 inflow payload 最终版本不一致 | FROZEN 初始；最终状态不变 | 仅 `fz28` | inflow `new_versions.accounts[root]` 与最终 root v9 不符 | ROLLBACK `INFLOW_VERSION_MISMATCH`，守恒 PASS |
| S33 inflow 摘要损坏 | FROZEN 初始；最终状态不变 | 仅 `fz28` | inflow 写入后 `payload_digest` 校验失败 | ROLLBACK `STORAGE_INTEGRITY_ERROR`，守恒 PASS |

### 6.3 设计级复核输出

```text
S1: PASS ... S26: PASS
S27: PASS
S28: PASS
S29: PASS
S30: PASS
S31: PASS
S32: PASS
S33: PASS
ALL_THIRTY_THREE_SCENARIOS_PASS
```

脚本逐项记录 SQL 操作顺序；若任一 UPDATE、INSERT、版本条件、摘要校验或唯一约束失败，整体回滚且不调整预期结果掩盖失败。

---

## 7. 修改文件与一致性检查

| 文件 | 修改内容 |
|---|---|
| `BUDGET_ALLOCATION_AND_CONCURRENCY.md` | §7.5 统一 `expected_versions` / `new_versions` 为 accounts/edges 映射，补充 BLOB 解析流程；§8.4.2 改为 ACTIVE/FROZEN 互斥 SQL 分支，加入 `FREEZE_RECLAIM_INFLOW` 事件插入、unique index 与原子顺序 |
| `P2_5_1_A_1_1_3_FROZEN_PAYLOAD_CLOSURE.md` | 增加说明：接收账户分支与 canonical payload 字段路径由 A.1.1.4 最终定义 |
| `P2_5_1_A_1_1_4_RECLAIM_INFLOW_ATOMICITY.md` | 新增本报告 |

全局搜索确认：旧版扁平版本路径、直接对 BLOB 使用 JSON 函数、旧版无条件 FROZEN 专属 UPDATE 口径均已消除；预算公式、`R_i` 语义与 `A/C/D/L/Q/F/R` 字段未改。

---

## 8. 验证级别与边界

本阶段包含：

- **文档设计检查**：schema、SQL 分支、状态机、payload 与重放规则一致性；
- **设计级状态机脚本验证**：S1–S33、SQL 操作顺序、版本推进、事件数量、摘要校验、回滚与守恒。

本阶段不包含：

- **真实数据库测试**：未执行 SQLite / PostgreSQL 事务测试；
- **形式化证明**：脚本验证不是形式化证明；
- **零知识性质证明**：不涉及 soundness / ZK / 匿名性证明；
- **benchmark 或论文实验**。

未修改预算守恒公式、`R_i` 定义、字段语义、身份/PoP/Scope/DelegationState、O2、证明系统、Executor/Journal/Receipt、任何电路或实现代码。未进入 P2.5.1-B。

最终状态：

```text
P2_5_1_A_1_1_4 = READY_FOR_INDEPENDENT_REVIEW
```
