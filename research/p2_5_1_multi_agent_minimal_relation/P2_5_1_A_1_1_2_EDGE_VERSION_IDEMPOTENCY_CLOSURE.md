# P2_5_1_A_1_1_2_EDGE_VERSION_IDEMPOTENCY_CLOSURE

| 项 | 内容 |
|---|---|
| 阶段 | P2.5.1-A.1.1.2 — Edge Versioning, State Transition & Idempotency Closure |
| 基线提交 | `941607541f86e7609d92853c6eb4bfeab8361f0d` |
| 基线分支 | `p2-5-1-a-1-1-1-reclaim-sql-consistency` |
| 新分支 | `p2-5-1-a-1-1-2-edge-version-idempotency` |
| worktree | `D:\Research\online-agent-budget-lab-p2-5-1-a-1-1-2-edge-version-idempotency` |
| 状态 | `READY_FOR_INDEPENDENT_REVIEW` |
| 范围 | 仅数据库状态转换设计：边版本、账户—边原子状态链、canonical event payload 与幂等规则 |
| 提交 SHA | 见最终交付信息与 Git 记录；本报告不内嵌自身提交 SHA，避免自引用 |

本阶段只修复 A.1.1.1 独立审查发现的三个阻断项：

1. `allocation_edges` 版本字段与关闭 SQL 不一致；
2. `FREEZE / EXPIRE / REVOKE` 没有完整更新分配边状态；
3. `event_id` 幂等预检查没有定义完整 payload 比较规则。

预算模型、`R_i` 定义、`A/C/D/L/Q/F/R` 字段语义、身份、父签名、Issuer、PoP、Scope、DelegationState、O2、证明系统、Executor、Journal、Receipt 一律不变。

后续 A.1.1.3 独立审查进一步收紧：`BUDGET_ALLOCATION_AND_CONCURRENCY.md` §8.4 的组合模板只适用于同事务 `COMBINED_FREEZE_THEN_CLOSE`；已经提交的 `FREEZE/EXPIRE/REVOKE` 必须通过独立的 `CLOSE_AFTER_COMMITTED_FREEZE` 路径关闭，详细 SQL、冻结凭据验证与 canonical payload 持久化见 A.1.1.3 报告。本报告其余结论不变。

---

## 0. 结论摘要

- 边版本模型统一为：`version` 是当前边版本，`expected_version` 只作为事务输入且不再是表列，`closed_version` 只在关闭成功时写入并等于关闭后的 `version`；
- `COMMITTED` 不再作为独立边状态；`COMMIT(c)` 直接把 `PENDING` 转为 `ACTIVE`，与账户 `ACTIVE` 对齐；
- 所有边状态变化都通过 `version=:expected_edge_version` CAS，成功一次严格递增一次；
- `FREEZE/EXPIRE/REVOKE` 现在同时更新账户与边，并在同一事务追加事件；
- `CLOSE_RECLAIM` 同时检查账户冻结后版本与边冻结后版本，要求边处于 `SUSPENDED/EXPIRED/REVOKED`，关闭后写 `CLOSED_RECLAIMED` 和正确的 `closed_version`；
- canonical payload 明确字段顺序、数组语义、整数编码、null/缺失区分、digest 算法与幂等判定；不得只比较 `after_commits`；
- 设计级验证覆盖原八场景与新增场景 9–15。任务书枚举合计 15 项，详见 §7 的计数口径说明。

---

## 1. 只读 Git 门禁与隔离

| 检查项 | 结果 |
|---|---|
| A.1.1.1 本地 HEAD | `941607541f86e7609d92853c6eb4bfeab8361f0d` |
| A.1.1.1 远端 HEAD | `941607541f86e7609d92853c6eb4bfeab8361f0d` |
| 目标分支 `p2-5-1-a-1-1-2-edge-version-idempotency` | 创建前不存在 |
| 目标 worktree | 创建前不存在 |
| 所有既有 worktree tracked 状态 | dirty = 0 |
| 主仓库已有未跟踪文件 | 204 个，未清理、未移动、未覆盖 |
| P2.4.5、P2.5.0、P2.5.0-R1、P2.5.1-A、A.1、A.1.1、A.1.1.1 冻结引用 | 本地/远端全部 MATCH |
| 新 worktree HEAD | `941607541f86e7609d92853c6eb4bfeab8361f0d` |

门禁未发现冲突；未对旧工作区执行清理、覆盖或修复。

---

## 2. 修复项 A：allocation_edges 版本模型

### 2.1 最终 schema

```sql
CREATE TABLE allocation_edges (
  edge_id              TEXT PRIMARY KEY,
  parent_allocation_id TEXT NOT NULL,
  child_allocation_id  TEXT NOT NULL,
  original_amount      INTEGER NOT NULL CHECK (original_amount > 0),
  status               TEXT NOT NULL, -- PENDING/ACTIVE/SUSPENDED/EXPIRED/REVOKED/CLOSED_RECLAIMED
  version              INTEGER NOT NULL CHECK (version >= 1),
  closed_version       INTEGER,
  credential_commit    TEXT NOT NULL,
  delegation_commit    TEXT NOT NULL,
  created_epoch        INTEGER NOT NULL,
  closed_epoch         INTEGER,
  CHECK (closed_version IS NULL OR closed_version = version),
  CHECK ((status = 'CLOSED_RECLAIMED' AND closed_version IS NOT NULL)
         OR (status <> 'CLOSED_RECLAIMED' AND closed_version IS NULL))
);
```

### 2.2 字段含义

- `version`：边当前版本；创建时为 `1`；每次成功状态变化严格 `version = version + 1`；
- `expected_version`：不作为表列存在；只是调用方读取的当前版本，作为事务输入 `:expected_edge_version`；
- `closed_version`：关闭成功时记录的最终版本，必须等于关闭后的 `version`；非关闭状态必须为 `NULL`；
- `COMMITTED`：不再是合法边状态；`COMMIT(c)` 直接把 `PENDING` 转成 `ACTIVE`。

### 2.3 统一 CAS 规则

```sql
UPDATE allocation_edges
SET status = :new_status,
    version = version + 1
WHERE edge_id = :edge_id
  AND version = :expected_edge_version
  AND status IN (:allowed_old_statuses)
RETURNING version AS new_edge_version;
```

每条边 UPDATE 必须：

1. 指定 `edge_id`；
2. 指定 `version = :expected_edge_version`；
3. 指定允许的原状态集合；
4. 成功后版本严格递增一次；
5. `changed == 1`，否则整个事务回滚；
6. 关闭时 `closed_version` 必须等于关闭后的 `version`；
7. 不得引用 schema 中不存在的列。

---

## 3. 修复项 B：账户—边连续状态转移

### 3.1 完整状态路径

主路径：

```text
ACTIVE account + ACTIVE edge
  -- FREEZE -->
FROZEN account + SUSPENDED edge
  -- CLOSE_RECLAIM -->
CLOSED account + CLOSED_RECLAIMED edge
```

其他合法路径：

```text
ACTIVE account + ACTIVE edge -- EXPIRE --> FROZEN account + EXPIRED edge
ACTIVE account + ACTIVE edge -- REVOKE --> FROZEN account + REVOKED edge
PENDING child account + PENDING edge -- COMMIT --> ACTIVE account + ACTIVE edge
PENDING child account + PENDING edge -- CANCEL_PENDING --> CLOSED account + CLOSED_RECLAIMED edge
```

不允许隐式转换：

- 账户 `FROZEN` 而边仍 `ACTIVE`；
- 边 `SUSPENDED/EXPIRED/REVOKED` 而账户仍 `ACTIVE`；
- 账户 `CLOSED` 而边未 `CLOSED_RECLAIMED`；
- 事件已追加但账户或边更新失败；
- 边已关闭但账户或父账户未完成入账。

### 3.2 状态转移表

| 操作 | 账户状态 | 边状态 | 账户版本 | 边版本 | `state_commit` | 事件 |
|---|---|---|---|---|---|---|
| `RESERVE` | 父保持 `ACTIVE`；子 `PENDING` | 创建 `PENDING` | 父 `v++`；子 `v=1` | `edge_v=1` | 父推进；子写初始 commit | `RESERVE` |
| `COMMIT` | `PENDING→ACTIVE` | `PENDING→ACTIVE` | `v++` | `edge_v++` | 子账户推进 | `COMMIT` |
| `CANCEL_PENDING` | `PENDING→CLOSED` | `PENDING→CLOSED_RECLAIMED` | 子/父 `v++` | `edge_v++`，`closed_version=edge_v` | 子/父推进 | `CANCEL_PENDING` |
| `FREEZE` | `ACTIVE→FROZEN` | `ACTIVE→SUSPENDED` | `expected→expected+1` | `expected→expected+1` | 账户重算推进 | `FREEZE` |
| `EXPIRE` | `ACTIVE→FROZEN` | `ACTIVE→EXPIRED` | `expected→expected+1` | `expected→expected+1` | 账户重算推进 | `EXPIRE` |
| `REVOKE` | `ACTIVE→FROZEN` | `ACTIVE→REVOKED` | `expected→expected+1` | `expected→expected+1` | 账户重算推进 | `REVOKE` |
| `CLOSE_RECLAIM` | 付款 `FROZEN→CLOSED`；接收方 `ACTIVE/FROZEN` 保持 | `SUSPENDED/EXPIRED/REVOKED→CLOSED_RECLAIMED` | 付款用 `frozen_child_version→+1`；接收方 `+1` 或 FROZEN 路径 `+2` | `frozen_edge_version→+1`，`closed_version=edge_v` | 付款/接收账户推进 | `CLOSE_RECLAIM` |
| `FREEZE_RECLAIM_INFLOW` | `FROZEN→FROZEN` | 不变 | `parent_credit_version→+1` | 不变 | 接收方推进 | `FREEZE_RECLAIM_INFLOW` |

`state_commit` 是账户状态承诺；边状态和边版本通过同一事件的 canonical payload 绑定，不新增账户字段，也不另造 `edge_state_commit`。

### 3.3 CLOSE_RECLAIM 前置条件

关闭时必须同时满足：

- 付款账户 `status='FROZEN'`；
- 付款账户 `L=0`、`F=0`、`Q=r`、`A-D-R=r`；
- 边状态属于 `SUSPENDED/EXPIRED/REVOKED`；
- 账户版本等于 `frozen_child_version`；
- 边版本等于 `frozen_edge_version`；
- 接收账户状态为 `ACTIVE` 或 `FROZEN` 且版本匹配；
- 付款账户关闭、父账户入账、可选冻结流入、边关闭、事件追加在同一事务内提交。

保留 A.1.1.1 的冻结后版本链：不允许用冻结前账户版本或冻结前边版本直接关闭。

---

## 4. 修复项 C：canonical event payload 与幂等

### 4.1 canonical payload 字段

```json
{
  "canonicalization_version": "v1",
  "event_id": "...",
  "event_type": "FREEZE|EXPIRE|REVOKE|CLOSE_RECLAIM|FREEZE_RECLAIM_INFLOW|...",
  "affected_accounts": ["payer_account", "receiver_account"],
  "amount": "100",
  "expected_versions": {"account_id": "5", "edge_id": "2"},
  "new_versions": {"account_id": "6", "edge_id": "3"},
  "before_commits": {"account_id": "..."},
  "after_commits": {"account_id": "..."},
  "epoch": "1000",
  "prev_event_digest": "...",
  "edge": {
    "edge_id": "...",
    "old_status": "ACTIVE",
    "new_status": "SUSPENDED",
    "expected_edge_version": "2",
    "new_edge_version": "3",
    "closed_version": null
  },
  "operation_fields": {}
}
```

### 4.2 canonicalization 规则

1. 对象键按 Unicode code point 升序排列；无多余空白，UTF-8 编码；
2. 数组顺序保留语义，不排序。`affected_accounts` 固定为 `[付款账户, 接收账户]`；
3. 整数统一编码为十进制字符串且无前导零，`0` 写作 `"0"`；
4. 缺失字段与显式 `null` 严格区分；必需不可变字段缺失即 `REJECT_IDEMPOTENCY`；
5. `payload_digest = lowerhex(SHA256("p2_5_1_a_1_1_2_event_payload_v1\0" || canonical_json))`；
6. `event_digest = lowerhex(SHA256("p2_5_1_a_1_1_2_event_chain_v1\0" || payload_digest || "\0" || prev_event_digest || "\0" || event_id))`；
7. `ledger_signature` 签 `event_digest`；
8. `prev_event_digest` 参与不可变 payload；`event_digest`、`ledger_signature`、数据库插入顺序和展示字段不参与 payload digest；
9. `FREEZE/EXPIRE/REVOKE` 的 `operation_fields` 至少包含冻结金额与可信触发依据；`CLOSE_RECLAIM` 至少包含 `r`、付款/接收账户、账户与边新旧版本、`closed_version`；`FREEZE_RECLAIM_INFLOW` 至少包含 `r` 与接收账户两个版本。

### 4.3 幂等判定

| 情况 | 处理 |
|---|---|
| `event_id` 不存在 | 正常执行 |
| 完整 canonical payload 相同 | `COMMIT(no-op)`，返回原事件结果 |
| 任意不可变字段不同 | `ROLLBACK + REJECT_IDEMPOTENCY` |
| 边已 `CLOSED_RECLAIMED` | 返回原结果或 `REJECT_STATE`，不得再次入账 |
| 账户或边版本过期 | 整体回滚，拒绝执行 |

预检查必须在 `BEGIN IMMEDIATE` 事务内执行；`event_id` 主键唯一约束保证并发插入只能成功一个。规范 payload digest 与逐字段相等比较共同防止“同 ID 不同金额 / 不同版本 / 不同账户顺序”被误判为重试成功。

---

## 5. 修改文件与一致性检查

| 文件 | 修改内容 |
|---|---|
| `BUDGET_ALLOCATION_AND_CONCURRENCY.md` | 边 schema、状态转移表、§4.1 联合状态表、§7.5 canonical payload、§8.2/§8.4 SQL、审计规则 |
| `P2_5_1_A_1_1_1_RECLAIM_SQL_STATE_TRANSITION.md` | 将旧边 SQL 标记为由 A.1.1.2 收紧，修正 `closed_version` 与幂等规则 |
| `P2_5_1_A_1_BUDGET_CONSERVATION_CORRECTION.md` | 直接冲突修正：A.1 状态表仍写 `COMMITTED/ACTIVE`；按 A.1.1.2 改为账户 `ACTIVE`、边 `PENDING→ACTIVE` |
| `P2_5_1_A_1_1_2_EDGE_VERSION_IDEMPOTENCY_CLOSURE.md` | 新增本报告 |

全局检索 `allocation_edges`、`expected_version`、`closed_version`、`FREEZE`、`EXPIRE`、`REVOKE`、`CLOSE_RECLAIM`、`event_id` 后确认：

- `allocation_edges` schema 只有 `version`，无 `expected_version` 表列；
- 所有边 CAS 都使用 `version = :expected_edge_version`；
- 所有关闭 SQL 都写 `version = version + 1` 且 `closed_version = version + 1`；
- 边状态只使用 `PENDING/ACTIVE/SUSPENDED/EXPIRED/REVOKED/CLOSED_RECLAIMED`；
- 事件表新增 `payload_digest`，幂等不再只比较 `after_commits`；
- 预算公式、`R_i` 语义、`A/C/D/L/Q/F/R` 字段未改。

---

## 6. 场景复核结果

### 6.1 记法

- 账户快照：`(A,C,D,L,Q,F,R)`；账户版本写 `v`。
- 边快照：`(status, edge_v, closed_v)`。
- 事件数量只统计成功写入 `allocation_events` 的事件；`COMMIT(no-op)` 不新增事件。
- 守恒统一验证 `A_root = D_root + Σ(F+Q)`，以及每个账户 `A=D+L+Q+F+R`。

### 6.2 原八场景与新增七场景汇总

| 场景 | 初始账户/边 | 关键操作 | 最终账户/边 | 事件 | 结果 |
|---|---|---|---|---|---|
| S1 | B `(100,0,0,0,0,100,0),v5`；边 `ACTIVE,v2` | FREEZE→CLOSE | B `(100,0,0,0,0,0,100),v7,CLOSED`；边 `CLOSED_RECLAIMED,v4,closed=4` | freeze-B, close-B | COMMIT，守恒 PASS |
| S2a | B `(100,0,0,0,0,100,0),v5`；边 `ACTIVE,v2` | FREEZE 先，CONSUME 旧版 | B `(100,0,0,0,100,0,0),v6,FROZEN`；边 `SUSPENDED,v3` | freeze-B | freeze COMMIT；consume REJECT_STALE |
| S2b | B `(100,0,0,0,0,100,0),v5`；边 `ACTIVE,v2` | CONSUME 先，FREEZE 旧版 | B `(100,20,20,0,0,80,0),v6,ACTIVE`；边 `ACTIVE,v2` | consume-B | consume COMMIT；freeze REJECT_STALE |
| S3 | B `(100,0,20,0,80,0,0),v6,FROZEN`；边 `SUSPENDED,v3` | 相同 freeze event 重试 | 不变 | 无新增 | no-op；新 event REJECT_STATE |
| S4 | B `(100,0,40,30,0,30,0),v8`；D `(40,0,10,0,0,30,0),v6`；两边 `ACTIVE,v2` | L>0 拒绝关闭→先 D 后 B | B `(100,0,40,0,0,0,60),v12,CLOSED`；D `(40,0,10,0,0,0,30),v8,CLOSED`；两边 `CLOSED_RECLAIMED,v4,closed=4` | freeze-B, freeze-D, close-D, freeze-inflow-B, close-B | 首次关闭 ROLLBACK；最终 COMMIT |
| S5 | B `(100,0,60,0,40,0,0),v6,FROZEN`；边 `SUSPENDED,v3` | 部分回收 r=20 | 不变 | 无 | ROLLBACK，不提前 CLOSED |
| S6 | B `(100,0,0,0,0,0,100),v7,CLOSED`；边 `CLOSED_RECLAIMED,v4,closed=4` | 相同 event_id 重试 | 不变 | 无新增 | no-op / REJECT_IDEMPOTENCY |
| S7 | B `(100,0,30,50,0,20,0),v8`；D `(50,0,0,0,0,50,0),v5`；两边 `ACTIVE,v2` | D→B 回收，再 B→root | B `(100,0,30,0,0,0,70),v11,CLOSED`；D `(50,0,0,0,0,0,50),v7,CLOSED`；两边 `CLOSED_RECLAIMED,v4` | freeze-D, close-D, freeze-B, close-B | COMMIT；B.R=70，不含 D.R |
| S8 | B/C 各 `(50,0,0,0,50,0,0),v2,FROZEN`；两边 `SUSPENDED,v3` | 兄弟并发回收 | B/C 各 `CLOSED,v3,R=50`；两边 `CLOSED_RECLAIMED,v4` | close-B, close-C | 旧父版本一次 ROLLBACK；无超额入账 |
| S9 | B `(100,0,0,0,0,100,0),v5`；边 `ACTIVE,v2` | 完整正常链 | B `(100,0,0,0,0,0,100),v7`；边 `CLOSED_RECLAIMED,v4,closed=4` | freeze, close | COMMIT，守恒 PASS |
| S10 | B `(100,0,0,0,0,100,0),v5`；边 `ACTIVE,v2` | 账户 CAS 成功后边 CAS 失败 | B 仍 `ACTIVE,v5`；边仍 `ACTIVE,v2` | 无 | ROLLBACK，无部分提交 |
| S11 | B `(100,0,0,0,0,100,0),v5`；边 `ACTIVE,v2`；已有同 ID payload | 边 CAS 成功后事件冲突 | B 仍 `ACTIVE,v5`；边仍 `ACTIVE,v2` | 原 1 条 | ROLLBACK，账户/边一起回滚 |
| S12 | 成功后 close event amount=100 | 相同 event_id、amount=99 | 不变 | 原 1 条 | REJECT_IDEMPOTENCY |
| S13 | 成功后 close event expected_versions=v6/v2/v3 | 相同 event_id、不同 expected_versions | 不变 | 原 1 条 | REJECT_IDEMPOTENCY |
| S14 | 成功后 close event 顺序 `[B,root]` | 相同 event_id、顺序 `[root,B]` | 不变 | 原 1 条 | REJECT_IDEMPOTENCY，付款/接收未颠倒 |
| S15 | root `(50,0,0,50,0,0,0),v7`；B `(50,0,0,0,50,0,0),v2,FROZEN`；边 `SUSPENDED,v3` | 两个 CLOSE 竞争同一边 | root.F=50；B.R=50；边 `CLOSED_RECLAIMED,v4,closed=4` | close 仅 1 条 | 一个 COMMIT，一个 ROLLBACK |

### 6.3 新增场景详解

#### 场景 9：完整正常状态链

```text
初始：B (100,0,0,0,0,100,0), v5；边 eB (ACTIVE, v2, closed=NULL)
FREEZE：B -> FROZEN, v6, Q=100, F=0；eB -> SUSPENDED, v3
CLOSE：B -> CLOSED, v7, R=100；root.L=0, root.F=100, root.v=3
       eB -> CLOSED_RECLAIMED, v4, closed_version=4
```

事件 2 条：`freeze-B`、`close-B`。`B.R=100` 是付款账户自身回收流出；`root.R=0` 不变。全局 `100=0+100+0`，PASS。

#### 场景 10：账户冻结成功但边 CAS 失败

```text
账户 FREEZE CAS：expected v5 匹配，账户可写为 FROZEN v6
边 FREEZE CAS：expected_edge_version=1，但当前 edge_v=2 -> changed=0
事务结果：ROLLBACK
最终：B 仍 ACTIVE v5，F=100；eB 仍 ACTIVE v2；无 freeze 事件
```

证明账户与边不能部分提交。

#### 场景 11：边冻结成功但事件 INSERT 失败

```text
账户 FREEZE CAS 成功；边 FREEZE CAS 成功；
事件 INSERT 使用已存在的 event_id 但 payload 不同 -> REJECT_IDEMPOTENCY
事务结果：ROLLBACK
最终：账户与边均恢复到冻结前版本与状态；只有原 1 条事件
```

证明事件追加失败也必须撤销账户和边更新。

#### 场景 12：相同 event_id、不同 amount

原事件 `amount=100`，重试 `amount=99`。canonical payload 不同，`payload_digest` 不同，`add_event` 返回 `REJECT_IDEMPOTENCY`。账户和边不变，无第二次入账。

#### 场景 13：相同 event_id、不同 expected_versions

原 `expected_versions.payer_account=6`，重试改为 `5`。`expected_versions` 是不可变字段，digest 不同，拒绝。版本不回退，不重复入账。

#### 场景 14：相同 event_id、不同 affected_accounts 顺序

原顺序 `[B,root]` 表示付款账户在前、接收账户在后；重试顺序 `[root,B]` 会改变语义。数组顺序参与 canonical payload，digest 不同，返回 `REJECT_IDEMPOTENCY`。没有发生付款/接收账户颠倒。

#### 场景 15：两个 CLOSE_RECLAIM 并发竞争同一边

```text
初始：root A=50,L=50,v7；B Q=50,v2,FROZEN；eB SUSPENDED,v3
T1：账户 v2->3 CLOSED；边 v3->4 CLOSED_RECLAIMED，closed_version=4；root v7->8,F=50；事件 1
T2：携带同一账户/边旧版本，账户已 CLOSED 或边已 CLOSED_RECLAIMED -> ROLLBACK
最终：root.F=50，B.R=50，事件仅 1 条
```

没有第二次父账户入账，也没有第二个关闭事件。

---

## 7. 设计级复核输出与计数口径

设计级状态机脚本逐项检查：

- 单账户不变量 `A=D+L+Q+F+R`；
- 全局不变量 `A_root=D_root+Σ(F+Q)`；
- 账户和边版本 CAS；
- `closed_version == edge_v`；
- 事务回滚后状态、版本、事件均恢复；
- canonical payload digest 与逐字段比较；
- `event_id` 重复且字段不同必须拒绝；
- 同一边只允许一次成功关闭。

脚本输出：

```text
S1: PASS
S2a: PASS
S2b: PASS
S3: PASS
S4: PASS
S5: PASS
S6: PASS
S7: PASS
S8: PASS
S9: PASS
S10: PASS
S11: PASS
S12: PASS
S13: PASS
S14: PASS
S15: PASS
ALL_FIFTEEN_SCENARIOS_PASS
TASK_BOOK_COUNT_DISCREPANCY_NOTED: enumerated_scenarios=15
```

任务书末尾要求统一结果为 `ALL_FOURTEEN_SCENARIOS_PASS`，但其场景枚举为“原八场景 + 新增场景 9–15”，合计 15 项。为不删除任何任务书列出的场景，本阶段实际执行并报告 15 项；`ALL_FOURTEEN_SCENARIOS_PASS` 仅作为任务书原始口径记录，不作为 15 项全部通过的替代结论。

---

## 8. 验证级别与边界

本阶段属于设计级验证：

- 使用设计状态机脚本模拟账户、边、事件和事务回滚；
- 验证 canonical JSON 与 payload digest 计算规则；
- 验证状态、版本、余额、事件数量与幂等拒绝行为。

本阶段不是：

- 真实 SQLite / PostgreSQL 实现测试；
- 真实 Allocation Ledger 实现；
- 形式化证明；
- 密码学 soundness / ZK / 匿名性证明；
- ZKP 对当前账本状态的保证；
- benchmark 或论文实验。

未修改预算守恒公式、`R_i` 定义、`A/C/D/L/Q/F/R` 语义、身份/PoP/Scope/O2/Executor/Journal/Receipt、任何电路或证明系统。未进入 P2.5.1-B。

最终状态：

```text
P2_5_1_A_1_1_2 = READY_FOR_INDEPENDENT_REVIEW
```
