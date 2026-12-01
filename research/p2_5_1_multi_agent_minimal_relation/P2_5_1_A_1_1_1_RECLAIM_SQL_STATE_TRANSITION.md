# P2_5_1_A_1_1_1_RECLAIM_SQL_STATE_TRANSITION

| 项 | 内容 |
|---|---|
| 阶段 | P2.5.1-A.1.1.1 — Reclaim SQL State Transition Consistency |
| 父提交 | `6263190a0799825660ca814fa7ed18706d4fcfe1` |
| 父分支 | `p2-5-1-a-1-1-reclaimed-semantics` |
| 新分支 | `p2-5-1-a-1-1-1-reclaim-sql-consistency` |
| worktree | `D:\Research\online-agent-budget-lab-p2-5-1-a-1-1-1-reclaim-sql-consistency` |
| 状态 | `READY_FOR_INDEPENDENT_REVIEW` |
| 范围 | 仅回收路径的事务状态机与 SQL 条件；不重做预算模型，不改变 `R_i` 定义，不写电路、不改实现、不运行 benchmark |

后续 A.1.1.2 独立审查收紧了 `allocation_edges` 版本模型与 canonical payload 幂等规则；本报告 §3.4、§3.5 已按 A.1.1.2 口径同步，账户/边/事件原子链由 A.1.1.2 最终定义。

本阶段只处理一个窄问题：把 A.1.1 已经写清的数学状态转移落实为无矛盾的数据库事务状态链。重点不是“把 `status='FROZEN'` 补进第一条 UPDATE”，而是证明：

1. 冻结 UPDATE 在同一原子更新中完成 `ACTIVE → FROZEN`、`F→Q`、版本推进和 `state_commit` 推进；
2. 冻结后的第二条回收 UPDATE 使用冻结后的正确版本，而不是冻结前版本；
3. 完整回收、父账户入账、边状态关闭、事件追加在同一事务内成功或整体回滚；
4. 冻结、部分回收、重复事件、并发消费和兄弟并发回收都不会重复入账或提前关闭。

---

## 0. 结论摘要

本阶段完成：

- 冻结 UPDATE 已改为同时写 `status='FROZEN'`、`F -= f`、`Q += f`、`version = version + 1`、`state_commit = :new_frozen_commit`，并通过 `RETURNING` 取得 `frozen_child_version` 与 `frozen_q`；
- `CLOSE_RECLAIM` 的付款账户 UPDATE 使用 `frozen_child_version`，并要求 `status='FROZEN'`、`L=0`、`F=0`、`Q=:r`、`A-D-R=:r`；
- 接收账户入账不再限定为 `ACTIVE`。`ACTIVE` 路径仍只做 `L-=r,F+=r`；若接收账户原本为 `FROZEN`，同事务追加 `FREEZE_RECLAIM_INFLOW`，把刚收到的 `F` 全额转入 `Q` 并再次推进版本，接收账户 `R` 始终不变；
- 边状态 `CLOSED_RECLAIMED`、`event_id` 唯一约束、版本 CAS 与 `changed == 1` 共同保证幂等；
- 八个要求复核的状态场景全部通过设计级状态机脚本复核，输出为 `ALL_EIGHT_SCENARIOS_PASS`；
- 本阶段没有实现 Allocation Ledger，没有执行真实 SQLite 事务，没有新增 ZKP 关系；所有结论仅限于设计级事务语义。

---

## 1. 只读 Git 门禁与隔离

进入阶段前执行只读门禁并记录：

| 检查项 | 结果 |
|---|---|
| A.1.1 本地 HEAD | `6263190a0799825660ca814fa7ed18706d4fcfe1` |
| A.1.1 远端 HEAD | `6263190a0799825660ca814fa7ed18706d4fcfe1` |
| 目标分支 `p2-5-1-a-1-1-1-reclaim-sql-consistency` | 创建前不存在 |
| 目标 worktree `D:\Research\online-agent-budget-lab-p2-5-1-a-1-1-1-reclaim-sql-consistency` | 创建前不存在 |
| 所有既有 worktree tracked 状态 | dirty = 0 |
| 主仓库已有未跟踪文件 | 204 个，未清理、未移动、未覆盖 |
| P2.4.5、P2.5.0、R1、A、A.1、A.1.1 冻结引用 | 未变化 |
| 新 worktree HEAD | `6263190a0799825660ca814fa7ed18706d4fcfe1` |

门禁未发现冲突，未对任何既有工作区做清理或修复。

---

## 2. 原 SQL 状态链缺口

A.1.1 的数学状态转移已经给出 `ACTIVE → FROZEN → CLOSED`，但原 SQL 草案存在三处问题。

### 2.1 冻结与状态字段不在同一条 UPDATE

原第一条 UPDATE 只做 `F→Q`，没有同时把 `status` 从 `ACTIVE` 写成 `FROZEN`，也没有通过 `RETURNING` 暴露冻结后的版本。这样第二条 UPDATE 无法证明自己读的是冻结后的账户快照。

### 2.2 第二条 UPDATE 可能复用冻结前版本

若回收 UPDATE 仍使用 `expected_child_version`，则在冻结已成功的同一事务里，版本已经从 `v` 推进到 `v+1`。旧版本条件必然失败，或者若实现层绕过版本条件，则会产生状态链断裂。正确做法是把冻结 UPDATE 的 `RETURNING version` 作为回收 UPDATE 的显式输入。

### 2.3 部分回收可能提前关闭

原条件只要求 `Q >= :r`，因此 `Q=40,r=20` 时也可能通过。完整回收必须要求 `Q=:r`、`F=0`、`L=0` 且 `A-D-R=:r`，否则 `Q_child` 部分回收会把账户提前写成 `CLOSED`。

### 2.4 八场景复核时发现的额外缺口：FROZEN 接收账户

在复核场景 4（子账户尚有 `L_child>0`）和场景 7（先接收子账户流入、再向父账户回收）时发现：如果接收账户已经 `FROZEN`，而回收 SQL 只允许接收账户为 `ACTIVE`，那么合法的自底向上回收会失败。

本阶段的处理不是放宽为“冻结账户可以持有可消费 `F`”，而是增加明确的状态链：

```text
CLOSE_RECLAIM 的父账户入账动作：receiver.F += r，receiver.R 不变；
若 receiver 原本 FROZEN：
  同事务 FREEZE_RECLAIM_INFLOW：receiver.F -= r，receiver.Q += r，version++；
  receiver 仍为 FROZEN，后续向更上层回收使用冻结流入后的版本。
```

这保留了 A.1.1 的语义：同一笔回收在接收方是流入，只增加 `F` 或冻结路径下的 `Q`，不增加接收方 `R`；付款方的 `R` 才增加 `r`。

---

## 3. 修正后的事务状态机

### 3.1 冻结：同一 UPDATE 完成状态与余额推进

```sql
UPDATE allocation_accounts
SET F = F - :expected_freeze_amount,
    Q = Q + :expected_freeze_amount,
    version = version + 1,
    status = 'FROZEN',
    state_commit = :new_frozen_commit
WHERE allocation_id = :child
  AND version = :expected_child_version
  AND status = 'ACTIVE'
  AND F = :expected_freeze_amount
RETURNING version AS frozen_child_version, Q AS frozen_q;
```

要求：

- `changed == 1`；
- `frozen_child_version` 与 `frozen_q` 由 `RETURNING` 取得，不由应用层猜测；
- 已 `FROZEN` 账户不得再次执行 `ACTIVE→FROZEN` UPDATE；重复冻结请求必须按 A.1.1.3 §8.4.2 验证已提交冻结事件的 canonical payload、摘要、对象绑定与版本绑定，凭据无效则 `REJECT_STATE`；
- 冻结后禁止新的 `CONSUME` 与 `REDELEGATE`；
- 若 `L_child>0`，账户虽为 `FROZEN` 但不能进入 `CLOSE_RECLAIM`，必须先递归处理后代。

### 3.2 付款账户关闭：使用冻结后版本

```sql
UPDATE allocation_accounts
SET Q = Q - :r,
    R = R + :r,
    version = version + 1,
    status = 'CLOSED',
    state_commit = :new_child_closed_commit
WHERE allocation_id = :child
  AND version = :frozen_child_version
  AND status = 'FROZEN'
  AND L = 0
  AND F = 0
  AND Q = :r
  AND A - D - R = :r;
```

要求 `changed == 1`，否则整体回滚。`Q > r` 的部分回收不得把账户写成 `CLOSED`。

### 3.3 接收账户入账与可选的冻结流入

```sql
UPDATE allocation_accounts
SET L = L - :r,
    F = F + :r,
    version = version + 1,
    state_commit = :new_parent_credit_commit
WHERE allocation_id = :parent
  AND version = :expected_parent_version
  AND status IN ('ACTIVE', 'FROZEN')
  AND L >= :r
RETURNING version AS parent_credit_version, status AS parent_status;
```

若 `parent_status='FROZEN'`，同事务追加：

```sql
UPDATE allocation_accounts
SET F = F - :r,
    Q = Q + :r,
    version = version + 1,
    state_commit = :new_parent_refrozen_commit
WHERE allocation_id = :parent
  AND version = :parent_credit_version
  AND status = 'FROZEN'
  AND F = :r;
```

ACTIVE 接收方跳过第二条 UPDATE；FROZEN 接收方必须执行且 `changed == 1`。

### 3.4 边状态与事件（由 A.1.1.2 收紧）

A.1.1.1 初稿曾把 `closed_version = version + 1` 写在 `allocation_edges` 上，但当时 schema 中边表只有 `expected_version`，没有当前 `version` 列。A.1.1.2 已将边版本模型统一为 `version`（当前版本）+ `closed_version`（关闭后版本）；`expected_version` 只作为事务输入，不再是表列。以下为收紧后的口径：

```sql
UPDATE allocation_edges
SET status = 'CLOSED_RECLAIMED',
    version = version + 1,
    closed_version = version + 1,
    closed_epoch = :epoch
WHERE edge_id = :edge_id
  AND child_allocation_id = :child
  AND parent_allocation_id = :parent
  AND version = :frozen_edge_version
  AND status IN ('SUSPENDED', 'EXPIRED', 'REVOKED')
  AND closed_version IS NULL
RETURNING version AS closed_edge_version, closed_version AS returned_closed_version;

-- changed == 1 且 closed_edge_version == returned_closed_version。
INSERT INTO allocation_events (...) VALUES (... :freeze_event_id ...);
INSERT INTO allocation_events (...) VALUES (... :close_event_id ...);
-- 若接收账户原本 FROZEN，追加 FREEZE_RECLAIM_INFLOW 事件。
```

所有账户 UPDATE、边 UPDATE、事件 INSERT 都必须检查 `changed == 1`；任一失败则 `ROLLBACK`，不产生部分冻结、部分入账或部分事件。

### 3.5 幂等规则（由 A.1.1.2 收紧为 canonical payload）

| 情况 | 行为 |
|---|---|
| `event_id` 不存在 | 正常执行 |
| 完整 canonical payload 相同 | 返回原事件结果，不重复执行 |
| 任意不可变字段不同 | `ROLLBACK + REJECT_IDEMPOTENCY` |
| 边已 `CLOSED_RECLAIMED` | 返回原结果或 `REJECT_STATE`，不得再次入账 |
| 账户或边版本过期 | 整体回滚，拒绝执行 |
| 冻结前账户版本驱动关闭 | `ROLLBACK + REJECT_STALE` |
| 冻结前边版本驱动关闭 | `ROLLBACK + REJECT_STALE` |
| FROZEN 接收方使用父账户入账后的中间版本继续向上回收 | `ROLLBACK + REJECT_STALE` |
| 并发消费与冻结竞争同一账户旧版本 | 只有一个 CAS 成功，另一个 `REJECT_STALE` |
| 多个兄弟并发回收同一父账户版本或同一边版本 | 第一个成功，其余旧版本 CAS 失败并整体回滚 |

---

## 4. 重放与审计规则

`CLOSE_RECLAIM` 重放必须满足：

```text
payer.before.status == 'FROZEN'
payer.before.F == 0
payer.before.Q == r
payer.after.R  - payer.before.R == r
payer.after.L == 0, payer.after.Q == 0, payer.after.F == 0
payer.after.A == payer.after.D + payer.after.R
payer.after.version == payer.before.version + 1
receiver.after.R - receiver.before.R == 0

if receiver.before.status == 'ACTIVE':
  receiver.after.F - receiver.before.F == r
  receiver.after.version == receiver.before.version + 1

if receiver.before.status == 'FROZEN':
  receiver.after.F == receiver.before.F == 0
  receiver.after.Q - receiver.before.Q == r
  receiver.after.version == receiver.before.version + 2
  同一事务存在 event_type='FREEZE_RECLAIM_INFLOW'、amount=r 的事件
```

这些规则区分三个概念：

- `reclaim_event_amount = r`：单次事件金额；
- `account_reclaimed_outflow`：付款账户自身 `R` 的增量；
- `child_reclaim_inflow`：接收账户的入账动作，冻结路径下事务后落在 `Q`。

`R_child` 不进入 `R_parent`；`D.R=30` 不得累加进 `B.R`。

---

## 5. 八个状态场景复核

下表字段均为账户快照。`v` 是账户版本；边版本和事件 `event_id` 单独列出。全局校验统一为：

```text
A_root = D_root + Σ(F_i + Q_i)
```

### 5.1 场景 1：ACTIVE 账户正常冻结并完整回收

初始：

| 账户 | status | A | C | D | L | Q | F | R | v |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| root | ACTIVE | 100 | 0 | 0 | 100 | 0 | 0 | 0 | 2 |
| B | ACTIVE | 100 | 0 | 0 | 0 | 0 | 100 | 0 | 5 |

转移：

1. `FREEZE(B,f=100)`：B `F 100→0`、`Q 0→100`、`status=ACTIVE→FROZEN`、`v 5→6`；`changed=1`。
2. `CLOSE_RECLAIM(B→root,r=100)`：使用 `frozen_child_version=6`；B `Q 100→0`、`R 0→100`、`status=FROZEN→CLOSED`、`v 6→7`。
3. 父账户入账：root `L 100→0`、`F 0→100`、`v 2→3`。
4. 边 `root→B` 写 `CLOSED_RECLAIMED`；事件追加 `freeze-B`、`close-B`。

最终：

| 账户 | status | A | C | D | L | Q | F | R | v |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| root | ACTIVE | 100 | 0 | 0 | 0 | 0 | 100 | 0 | 3 |
| B | CLOSED | 100 | 0 | 0 | 0 | 0 | 0 | 100 | 7 |

结果：全部 `changed=1`，事务 `COMMIT`；全局 `100 = 0 + 100 + 0`，PASS。

### 5.2 场景 2：ACTIVE 账户消费与冻结并发

初始同场景 1，B 的旧版本为 `v=5`，两条请求都携带 `expected_child_version=5`。

#### 2a 冻结先成功

| 账户 | status | A | C | D | L | Q | F | R | v |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| root | ACTIVE | 100 | 0 | 0 | 100 | 0 | 0 | 0 | 2 |
| B | FROZEN | 100 | 0 | 0 | 0 | 100 | 0 | 0 | 6 |

- `FREEZE(B)` 成功，追加 `freeze-B`；
- `CONSUME(B,20)` 携带旧版本 `v=5`，因版本不符且 `status!='ACTIVE'` 被拒绝；
- 冻结事务 `COMMIT`，消费 `REJECT_STALE`，无消费事件；
- 全局 `100 = 0 + 0 + 100`，PASS。

#### 2b 消费先成功

| 账户 | status | A | C | D | L | Q | F | R | v |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| root | ACTIVE | 100 | 0 | 20 | 80 | 0 | 0 | 0 | 3 |
| B | ACTIVE | 100 | 20 | 20 | 0 | 0 | 80 | 0 | 6 |

- `CONSUME(B,20)` 成功：B `F 100→80`、`C/D 0→20`；root `D 0→20`、`L 100→80`；追加 `consume-B`；
- `FREEZE(B)` 携带旧版本 `v=5` 被拒绝；
- 消费事务 `COMMIT`，冻结 `REJECT_STALE`；
- 全局 `100 = 20 + 80 + 0`，PASS。

### 5.3 场景 3：已冻结账户重复冻结

初始：

| 账户 | status | A | C | D | L | Q | F | R | v |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| root | ACTIVE | 100 | 0 | 20 | 80 | 0 | 0 | 0 | 3 |
| B | FROZEN | 100 | 0 | 20 | 0 | 80 | 0 | 0 | 6 |

- 相同 `freeze_event_id` 且 `after_commits` 匹配：`COMMIT(no-op)`，返回原结果；B 仍 `Q=80,F=0,v=6`；
- 新 `freeze_event_id`：因 `status='FROZEN'`、`version` 条件不匹配而 `REJECT_STATE`；
- 不重复执行 `F→Q`，不增加事件，不改变 root；
- 全局 `100 = 20 + 0 + 80`，PASS。

### 5.4 场景 4：`L_child>0` 时拒绝关闭，先递归处理后代

初始：

| 账户 | status | A | C | D | L | Q | F | R | v |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| root | ACTIVE | 100 | 0 | 40 | 60 | 0 | 0 | 0 | 5 |
| B | ACTIVE | 100 | 0 | 40 | 30 | 0 | 30 | 0 | 8 |
| D | ACTIVE | 40 | 0 | 10 | 0 | 0 | 30 | 0 | 6 |

转移顺序：

1. `FREEZE(B,f=30)`：B `v 8→9`，`F 30→0`，`Q 0→30`，`status=FROZEN`。
2. `FREEZE(D,f=30)`：D `v 6→7`，`F 30→0`，`Q 0→30`，`status=FROZEN`。
3. 直接 `CLOSE_RECLAIM(B→root,r=60)` 被拒绝：`L_B=30>0` 且 `Q_B=30≠r`，事务 `ROLLBACK`，无关闭事件。
4. `CLOSE_RECLAIM(D→B,r=30)`：D 使用 `v=7`，`Q 30→0`、`R 0→30`、`v 7→8`、`status=CLOSED`；B 入账 `L 30→0`、`F 0→30`、`v 9→10`。
5. 因 B 原本 `FROZEN`，同事务 `FREEZE_RECLAIM_INFLOW(B,r=30)`：B `F 30→0`、`Q 30→60`、`v 10→11`，仍 `FROZEN`。
6. 再次 `CLOSE_RECLAIM(B→root,r=60)`：使用 `frozen_child_version=11`，B `Q 60→0`、`R 0→60`、`v 11→12`、`status=CLOSED`。
7. root 入账 `L 60→0`、`F 0→60`、`v 5→6`；边状态与事件同事务提交。

事件：

```text
freeze-B, freeze-D, close-D, freeze-inflow-B, close-B
```

被拒绝的第一次 B 关闭没有事件、没有状态变化。最终：

| 账户 | status | A | C | D | L | Q | F | R | v |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| root | ACTIVE | 100 | 0 | 40 | 0 | 0 | 60 | 0 | 6 |
| B | CLOSED | 100 | 0 | 40 | 0 | 0 | 0 | 60 | 12 |
| D | CLOSED | 40 | 0 | 10 | 0 | 0 | 0 | 30 | 8 |

结果：`B.R=60`，`D.R=30` 不聚合进 `B.R`；全局 `100 = 40 + 60 + 0`，PASS。

### 5.5 场景 5：`Q_child` 部分回收不得提前 CLOSED

初始：

| 账户 | status | A | C | D | L | Q | F | R | v |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| root | ACTIVE | 100 | 0 | 60 | 40 | 0 | 0 | 0 | 4 |
| B | FROZEN | 100 | 0 | 60 | 0 | 40 | 0 | 0 | 6 |

请求 `CLOSE_RECLAIM(B→root,r=20)`：

- `Q_B=40`，但 SQL 要求 `Q=:r=20`，失败；
- `A_B-D_B-R_B=40`，也要求等于 `r=20`，失败；
- `changed=0`，事务 `ROLLBACK`；
- B 仍 `FROZEN,Q=40,F=0,v=6`；root 不变；无关闭事件；
- 全局 `100 = 60 + 0 + 40`，PASS。

本阶段不定义部分回收的成功路径；若未来引入 `PARTIAL_RECLAIM`，必须保持 `status=FROZEN` 并单独推进版本，不得复用 `CLOSE_RECLAIM`。

### 5.6 场景 6：完整回收后再次提交相同 `event_id`

成功状态：

| 账户 | status | A | C | D | L | Q | F | R | v |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| root | ACTIVE | 100 | 0 | 0 | 0 | 0 | 100 | 0 | 3 |
| B | CLOSED | 100 | 0 | 0 | 0 | 0 | 0 | 100 | 7 |

重复提交：

| 提交形式 | 结果 |
|---|---|
| 相同 `close_event_id`，`after_commits` 一致 | `COMMIT(no-op)`，返回原 `close-B` 结果；root.F 仍 100，B.R 仍 100 |
| 相同 `close_event_id`，payload 不一致 | `ROLLBACK + REJECT_IDEMPOTENCY` |
| 新 `event_id`，但边已 `CLOSED_RECLAIMED` 或账户已 `CLOSED` | `ROLLBACK + REJECT_STATE` |

三种情况都不增加父账户 `F`，不增加付款账户 `R`。全局 `100 = 0 + 100 + 0`，PASS。

### 5.7 场景 7：同一账户先接收子账户流入，再向自己的父账户回收流出

初始：

| 账户 | status | A | C | D | L | Q | F | R | v |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| root | ACTIVE | 100 | 0 | 30 | 70 | 0 | 0 | 0 | 4 |
| B | ACTIVE | 100 | 0 | 30 | 50 | 0 | 20 | 0 | 8 |
| D | ACTIVE | 50 | 0 | 0 | 0 | 0 | 50 | 0 | 5 |

转移：

1. `FREEZE(D,f=50)`：D `v 5→6`，`F 50→0`，`Q 0→50`，`FROZEN`。
2. `CLOSE_RECLAIM(D→B,r=50)`：D `v 6→7`、`Q 50→0`、`R 0→50`、`CLOSED`；B 仍 `ACTIVE`，`L 50→0`、`F 20→70`、`v 8→9`，`B.R` 不变。
3. `FREEZE(B,f=70)`：B `v 9→10`，`F 70→0`，`Q 0→70`，`FROZEN`。
4. `CLOSE_RECLAIM(B→root,r=70)`：使用 `frozen_child_version=10`；B `v 10→11`、`Q 70→0`、`R 0→70`、`CLOSED`；root `L 70→0`、`F 0→70`、`v 4→5`。

事件：

```text
freeze-D, close-D, freeze-B, close-B
```

最终：

| 账户 | status | A | C | D | L | Q | F | R | v |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| root | ACTIVE | 100 | 0 | 30 | 0 | 0 | 70 | 0 | 5 |
| B | CLOSED | 100 | 0 | 30 | 0 | 0 | 0 | 70 | 11 |
| D | CLOSED | 50 | 0 | 0 | 0 | 0 | 0 | 50 | 7 |

结果：`B.R=70`，不是 `50+70=120`；`D.R=50` 不进入 `B.R`；全局 `100 = 30 + 70 + 0`，PASS。

### 5.8 场景 8：多个兄弟账户并发回收

初始：

| 账户 | status | A | C | D | L | Q | F | R | v |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| root | ACTIVE | 100 | 0 | 0 | 100 | 0 | 0 | 0 | 7 |
| B | FROZEN | 50 | 0 | 0 | 0 | 50 | 0 | 0 | 2 |
| C | FROZEN | 50 | 0 | 0 | 0 | 50 | 0 | 0 | 2 |

事务：

1. `T_B`：B 使用 `v=2` 关闭成功，`v 2→3`、`R 0→50`；root 使用 `expected_parent_version=7`，`L 100→50`、`F 0→50`、`v 7→8`；边与 `close-B` 事件提交。
2. `T_C` 使用旧版本 `7` 并发提交：父账户 UPDATE `changed=0`，整个事务 `ROLLBACK`；C 仍 `FROZEN,Q=50,v=2`；无 `close-C` 事件。
3. `T_C` 刷新为 `expected_parent_version=8` 后重试：C `v 2→3`、`R 0→50`、`CLOSED`；root `L 50→0`、`F 50→100`、`v 8→9`；边与 `close-C` 事件提交。

最终：

| 账户 | status | A | C | D | L | Q | F | R | v |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| root | ACTIVE | 100 | 0 | 0 | 0 | 0 | 100 | 0 | 9 |
| B | CLOSED | 50 | 0 | 0 | 0 | 0 | 0 | 50 | 3 |
| C | CLOSED | 50 | 0 | 0 | 0 | 0 | 0 | 50 | 3 |

结果：root.F 只增加两次共 100，没有超额入账；旧版本只成功一次；全局 `100 = 0 + 100 + 0`，PASS。

---

## 6. 八场景复核输出摘要

使用设计级状态机脚本逐场景检查：

- 单账户不变量：`A = D + L + Q + F + R`，所有字段非负；
- 全局不变量：`A_root = D_root + Σ(F_i + Q_i)`；
- 版本 CAS：成功路径版本递增，拒绝路径不改变状态；
- 幂等：相同 `event_id` 不重复入账；
- FROZEN 接收方：事务后 `F=0`、`Q+=r`、`R` 不变；
- 兄弟并发：旧父版本只成功一次。

输出：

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
ALL_EIGHT_SCENARIOS_PASS
```

该脚本验证的是本阶段文档定义的状态机口径，不是真实数据库实现，也不是形式化证明。

---

## 7. 修改文件与一致性检查

本阶段修改：

| 文件 | 修改内容 |
|---|---|
| `BUDGET_ALLOCATION_AND_CONCURRENCY.md` | 状态转移表、`FREEZE_RECLAIM_INFLOW`、§7.4 事件重放、§8.4 事务模板、§10 审计步骤 |
| `P2_5_1_A_1_1_RECLAIMED_AMOUNT_SEMANTICS.md` | 同步 `child_reclaim_inflow`、FROZEN 接收方重放、幂等规则 |
| `P2_5_1_A_1_BUDGET_CONSERVATION_CORRECTION.md` | 同步状态表与 §9.3 回收 SQL，补 FROZEN 接收方路径 |
| `P2_5_1_A_1_1_1_RECLAIM_SQL_STATE_TRANSITION.md` | 新增本报告 |

全目录检索确认：

- `R_i` 仍定义为账户 i 自身向直接父账户的回收流出；
- `D.R=30` 没有被累加进 `B.R`；
- `CLOSE_RECLAIM` 使用 `frozen_child_version`，未回退为冻结前版本；
- 接收账户 `R` 不变；
- 所有回收 UPDATE 都带版本、状态和余额条件；
- `CLOSED_RECLAIMED` 禁止再次回收；
- 未发现仍要求接收账户必须为 `ACTIVE` 的回收 SQL 残留。

---

## 8. 未解决与明确边界

本阶段不声称：

1. 已实现 Allocation Ledger 或真实数据库事务；
2. 已形式化证明 soundness、原子性、exactly-once 或跨服务一致性；
3. ZKP 已保证当前账本状态正确；
4. 消费、分配、冻结、回收四条路径已全部工程化；
5. 部分回收 `PARTIAL_RECLAIM` 的成功路径已定义；
6. `state_commit` 的域分隔、字段顺序和 Poseidon 编码已进入实现；
7. 已进入 P2.5.1-B。

本阶段只完成设计级事务状态机闭合，结论为：

```text
P2_5_1_A_1_1_1 = READY_FOR_INDEPENDENT_REVIEW
```
