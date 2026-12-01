# P2_5_1_A_1_1_RECLAIMED_AMOUNT_SEMANTICS

| 项 | 内容 |
|---|---|
| 阶段 | P2.5.1-A.1.1 — Reclaimed Amount Semantics Correction |
| 基线提交 | `03a77ca2bca1b23ab02f3f443b84e211aa8b0856` |
| 基线分支 | `p2-5-1-a-1-budget-conservation` |
| 新分支 | `p2-5-1-a-1-1-reclaimed-semantics` |
| 范围 | 仅统一 `R` 语义、修复案例 5、复核回收路径 |
| 状态 | 研究设计语义修正，未写电路、未实现 Ledger、未跑实验 |

本报告记录 P2.5.1-A.1 独立审查发现的 `R_i` 语义问题及修正。A.1 的预算模型不变；身份、父签名、Issuer、PoP、Scope、DelegationState 非预算字段、O2、Executor、Journal、Receipt 和证明系统均不动。

---

## 1. 独立审查发现的问题

A.1 主文档曾把 `R_i` 描述为“从该子树回收给父节点的累计额”，并在案例 5 中把 D 向 B 回收的 30 累计进 B 的 `R`：

```text
B: Q 40→0, R 30→70, CLOSED
```

这是错误的。`R_i` 若既表示“账户 i 自身向父账户的回收流出”，又隐含累计“子账户向 i 的回收流入”，就会造成：

1. 接收方把流入误记为自身流出；
2. 同一笔回收在接收方 `F` 和 `R` 中重复出现；
3. 多层逐级回收时，下游 `R_child` 被聚合进上游 `R_parent`；
4. 事件重放无法区分 `account_reclaimed_outflow` 与 `child_reclaim_inflow`。

但 A.1 的守恒公式本身不需要改写：

```text
A_i = D_i + L_i + Q_i + F_i + R_i
L_i = Σ (A_child - D_child - R_child)
```

问题在于 `R_i` 的归属，而不是公式。

---

## 2. 修正后的 `R_i` 定义

统一采用：

```text
R_i = 账户 i 自身已经返还给其直接父账户的累计金额
```

必须同时满足：

- `R_i` 只统计账户 i 向直接父账户的实际回收流出；
- 子账户向 i 回收的金额是 i 的 `child_reclaim_inflow`，父账户入账动作先体现在 `F_i`；若 i 原本已 `FROZEN`，同事务再转入 `Q_i`，但绝不累计进 `R_i`；
- `R_child` 不得自动累计进 `R_parent`；
- 同一笔回收在接收方 `F` 中出现后，不得再次作为接收方的 `R`；
- 历史回收事件金额是 `reclaim_event_amount`，与账户当前余额字段 `R_i` 区分；
- `R_root = 0`。

保持：

```text
N_i = A_i - D_i - R_i = L_i + Q_i + F_i
```

其中 `L_i = Σ(A_child-D_child-R_child)` 仍成立，这里 `R_child` 是子账户自身向其直接父账户（即 i）的回收流出。

---

## 3. 案例 5 修正

案例 5 继承前序状态：B 自身已消费 30，D 已消费 10，C 已回收 20；因此 `B.D=40`、`root.D=40`。

错误写法：

```text
D: Q 30→0, R 0→30, CLOSED
B: Q 40→0, R 30→70, CLOSED
```

修正写法：

```text
CLOSE_RECLAIM(D→B), r=30:
  付款账户 D: Q 30→0, R 0→30, CLOSED
  接收账户 B: L 30→0, F 10→40；B.R 不变（仍为 0）

CLOSE_RECLAIM(B→root), r=40:
  付款账户 B: Q 40→0, R 0→40, CLOSED
  接收账户 root: L 40→0, F 20→60；root.R 恒为 0
```

最终结果：

```text
D:   (A=40,C=10,D=10,L=0,Q=0,F=0,R=30)
B:   (A=80,C=30,D=40,L=0,Q=0,F=0,R=40)
C:   (A=20,C=0,D=0,L=0,Q=0,F=0,R=20)
root:(A=100,C=0,D=40,L=0,Q=0,F=60,R=0)
```

局部守恒：

```text
D:    40 = 10 + 30
B:    80 = 40 + 40
C:    20 = 0 + 20
root:100 = 40 + 60
```

全局守恒：

```text
100 = D_root 40 + F_root 60
```

关键结论：`D.R=30` 不得累加进 `B.R`。B 收到 30 是流入 `F_B`，不是 B 的回收流出。

---

## 4. 六个数值场景复核

记号：状态为 `(A,C,D,L,Q,F,R)`。`C` 是自身消费，`D` 是子树消费，`R` 是账户自身向直接父账户的回收流出。全局守恒检查 `A_root = D_root + Σ(F_v + Q_v)`。

所有场景均通过脚本化复核：非负约束、局部守恒、接收方 `R` 不变、全局守恒全部成立。

### 场景 1：单层子账户部分消费后回收

回收前（B 已冻结）：

```text
root = (100,0,30,70,0,0,0)
B    = (100,30,30,0,70,0,0)
```

回收事件：`CLOSE_RECLAIM(B→root, r=70)`，付款账户 B，接收账户 root。

回收后：

```text
root = (100,0,30,0,0,70,0)
B    = (100,30,30,0,0,0,70)
```

校验：

```text
root: 100 = D30 + F70 + R0
B:    100 = D30 + R70
全局: 100 = D_root 30 + F_root 70
```

接收方 root 的 `R` 保持 0。

### 场景 2：两层委托，孙节点消费后回收给父节点

回收前：

```text
root = (100,0,10,90,0,0,0)
B    = (80,0,10,30,0,40,0)
C    = (20,0,0,0,0,20,0)
D    = (40,10,10,0,30,0,0)
```

回收事件：`CLOSE_RECLAIM(D→B, r=30)`，付款账户 D，接收账户 B。

回收后：

```text
root = (100,0,10,90,0,0,0)
B    = (80,0,10,0,0,70,0)
C    = (20,0,0,0,0,20,0)
D    = (40,10,10,0,0,0,30)
```

校验：

```text
B:    80 = D10 + F70 + R0
D:    40 = D10 + R30
root:100 = D10 + L90
全局:100 = D_root 10 + F_B 70 + F_C 20
```

B 作为接收方，`R_B` 不变；30 只进入 `F_B`。

### 场景 3：三层委托逐级回收

继承状态：B 自身消费 30，D 消费 10，C 已回收 20。

```text
C→root, r=20:
  C:  (20,0,0,0,0,0,20)
  root F: 0→20

D→B, r=30:
  D:  (40,10,10,0,0,0,30)
  B:  (80,30,40,0,0,40,0)   // F 10→40，R_B 仍为 0

B→root, r=40:
  B:  (80,30,40,0,0,0,40)
  root:(100,0,40,0,0,60,0)
```

最终：

```text
root = (100,0,40,0,0,60,0)
B    = (80,30,40,0,0,0,40)
C    = (20,0,0,0,0,0,20)
D    = (40,10,10,0,0,0,30)
```

校验：

```text
D:    40 = 10 + 30
B:    80 = D40 + R40；D.R=30 不计入 B.R
C:    20 = 0 + 20
root:100 = 40 + 60
全局:100 = D_root 40 + F_root 60
```

`B.R=40`，不含 `D.R=30`。

### 场景 4：多个兄弟节点分别回收

回收前：

```text
root = (100,0,15,85,0,0,0)
B    = (40,10,10,0,30,0,0)
C    = (30,5,5,0,25,0,0)
D    = (30,0,0,0,30,0,0)
```

回收事件：

```text
B→root, r=30
C→root, r=25
D→root, r=30
```

回收后：

```text
root = (100,0,15,0,0,85,0)
B    = (40,10,10,0,0,0,30)
C    = (30,5,5,0,0,0,25)
D    = (30,0,0,0,0,0,30)
```

校验：

```text
root:100 = D15 + F85
B:    40 = D10 + R30
C:    30 = D5 + R25
D:    30 = D0 + R30
全局:100 = D_root 15 + F_root 85
```

root 接收三笔回收共 85，但 `R_root=0`。

### 场景 5：子账户部分消费后撤销，剩余预算回收

回收前：

```text
root = (100,0,20,40,0,40,0)
B    = (60,20,20,0,40,0,0)
```

回收事件：`B→root, r=40`，付款账户 B，接收账户 root。

回收后：

```text
root = (100,0,20,0,0,80,0)
B    = (60,20,20,0,0,0,40)
```

校验：

```text
root:100 = D20 + F80
B:    60 = D20 + R40
全局:100 = D_root 20 + F_root 80
```

### 场景 6：同一账户先收子账户回收流入，再自身回收流出

回收前：

```text
root = (100,0,15,85,0,0,0)
B    = (100,5,15,30,0,55,0)
D    = (40,10,10,0,30,0,0)
```

事件 1：`D→B, r=30`，付款 D，接收 B（B 的流入）。

```text
root = (100,0,15,85,0,0,0)
B    = (100,5,15,0,0,85,0)   // R_B 仍为 0
D    = (40,10,10,0,0,0,30)
```

事件 2：`B→root, r=85`，付款 B，接收 root（B 的流出）。

```text
root = (100,0,15,0,0,85,0)
B    = (100,5,15,0,0,0,85)
D    = (40,10,10,0,0,0,30)
```

校验：

```text
root:100 = D15 + F85
B:   100 = D15 + R85
D:    40 = D10 + R30
全局:100 = D_root 15 + F_root 85
```

`B.R=85` 只包含 B 自身向 root 的流出，不包含此前收到的 30。

---

## 5. 事件与账本语义

### 5.1 不新增按方向命名的派生列

A.1.1 阶段确认回收语义可由以下字段重放：

- `event_type = CLOSE_RECLAIM`；
- `affected_accounts` 固定为 `[payer_account, receiver_account]`；
- `amount = reclaim_event_amount = r`；
- `before_commits` / `after_commits` 提供付款方与接收方的状态前后快照；
- `event_id` 是回收幂等键；
- `prev_event_digest` / `event_digest` 维护事件链。

因此不新增 `account_reclaimed_outflow`、`child_reclaim_inflow` 等按方向命名的派生列；它们是重放推导量，而不是独立存储字段。A.1.1.3 进一步要求持久化完整 `canonical_payload` 并新增 `schema_version` / `canonicalization_version`，以支持逐字段幂等比较；这不改变本节的回收语义。

### 5.2 三个金额口径

| 名称 | 含义 | 存储位置 |
|---|---|---|
| `reclaim_event_amount` | 单次 `CLOSE_RECLAIM` 事件金额 `r` | `allocation_events.amount` |
| `account_reclaimed_outflow` | 付款账户自身 `R` 的增量，等于 `r` | 付款账户 `R` |
| `child_reclaim_inflow` | 父账户入账动作使接收账户 `F` 增加 `r`；`R` 不变；若接收账户原本 `FROZEN`，同事务 `FREEZE_RECLAIM_INFLOW` 将这笔 `F` 转入 `Q` | 接收账户 `F`，冻结路径下事务后落在 `Q` |

累计历史事件金额只能由事件表求和得出，不得写回账户 `R` 或覆盖状态快照。

### 5.3 重放校验

```text
payer = affected_accounts[0]
receiver = affected_accounts[1]
r = amount

payer.before.status == 'FROZEN'
payer.before.F == 0
payer.before.Q == r
payer.after.R  - payer.before.R    == r
payer.after.L == 0
payer.after.Q == 0
payer.after.F == 0
payer.after.A == payer.after.D + payer.after.R
payer.after.version == payer.before.version + 1
receiver.after.R - receiver.before.R == 0

if receiver.before.status == 'ACTIVE':
  receiver.after.F - receiver.before.F == r
  receiver.after.version == receiver.before.version + 1

if receiver.before.status == 'FROZEN':
  # CLOSE_RECLAIM 先使 F+=r，同事务 FREEZE_RECLAIM_INFLOW 再使 F-=r,Q+=r。
  receiver.after.F == receiver.before.F == 0
  receiver.after.Q - receiver.before.Q == r
  receiver.after.version == receiver.before.version + 2
  同一事务存在 event_type='FREEZE_RECLAIM_INFLOW'、amount=r 的事件
```

### 5.4 幂等与重复回收

- 同一 `event_id` 只能成功一次；
- `allocation_edges.status = CLOSED_RECLAIMED` 后不得再次发起该边的回收；
- 已 `FROZEN` 账户不得再次执行 `F→Q`；重复冻结请求必须按 A.1.1.3 §8.4.2 验证已提交冻结事件，凭据无效则拒绝，不产生重复回收；
- `CLOSE_RECLAIM` 必须使用冻结后版本 `v+1`；冻结前版本不能驱动关闭；
- 若接收账户原本 `FROZEN`，它向更上层回收必须使用 `FREEZE_RECLAIM_INFLOW` 后的版本，而不是父账户入账后的中间版本；
- 版本 CAS 防止旧快照重复提交；
- 重试返回原结果或 `REJECT_STATE`，不得再次增加接收方 `F`；
- 这些是数据库事务与幂等保证，不是数学不变量本身，也不是 ZKP 已证明的性质。

---

## 6. 修改文件清单

| 文件 | 修改内容 |
|---|---|
| `BUDGET_ALLOCATION_AND_CONCURRENCY.md`（759 行） | 固定 `R_i` 为自身回收流出；修复案例 5 的 `B.R`；补充事件付款/接收语义、重放规则、审计规则 |
| `P2_5_1_A_1_BUDGET_CONSERVATION_CORRECTION.md`（414 行） | 同步 `R_i` 定义与案例 5；补充接收方 `R` 不变约束 |
| `PROOF_RELATION_AND_SYSTEM_INTEGRATION.md`（192 行） | 明确 witness 中的 `reclaimed` 是当前账户自身回收流出，不聚合子账户 `R` |
| `P2_5_1_A_DESIGN_DECISION.md`（180 行） | 最终决策条件中补充 `R` 语义边界 |
| `P2_5_1_A_1_1_RECLAIMED_AMOUNT_SEMANTICS.md`（428 行） | 新增本报告 |

未修改 `MINIMAL_AUTHORIZATION_RELATION.md`、`TRUST_BOUNDARY_AND_HOLDER_BINDING.md`、`JOINT_ACTION_AND_PARTITIONED_SUBTASK.md`：全量检索确认三者没有 `R_i` 冲突定义或回收累计公式，只有一般性“自底向上回收”表述，与本报告一致。

A.1.1.1 仅进一步收紧 `CLOSE_RECLAIM` 的事务状态链：接收账户为 `FROZEN` 时增加同事务 `FREEZE_RECLAIM_INFLOW`，`R_i` 语义不变；详见 `P2_5_1_A_1_1_1_RECLAIM_SQL_STATE_TRANSITION.md`。

---

## 7. 尚未解决的问题

1. Allocation Ledger 的实际数据库实现、事务隔离级别与幂等键落库；
2. `event_id` 重试返回原结果的审计格式；
3. `R` 与 `child_reclaim_inflow` 是否进入公开承诺视图及其隐私代价；
4. Joint Action 多账户回收的付款/接收顺序扩展；
5. 事件链 checkpoint、抗回滚与跨库一致性；当前 E0 仍不提供抗回滚全局防重放；
6. 未来 ZKP 如何证明回收事件前后状态关系；本阶段不写电路、不作soundness/隐私声明。

---

## 8. 阶段结论

```text
P2_5_1_A_1_1 = READY_FOR_INDEPENDENT_REVIEW

成立范围：
- R_i 统一为账户自身向直接父账户的回收流出；
- 子账户回收流入只增加接收方 F，不累计到接收方 R；
- 案例 5 修正为 D.R=30、B.R=40、root.F=60；
- 六个数值场景全部满足局部守恒、全局守恒、非负约束和接收方 R 不变；
- CLOSE_RECLAIM 的付款/接收/事件重放语义一致；
- A.1 预算模型与其他已通过审查的机制未改。

不声称：
- 已实现 Allocation Ledger 或事件幂等；
- 已完成形式化证明；
- ZKP 已提供回收关系证明；
- 已改变身份、PoP、Scope、O2、Executor、Journal 或 Receipt；
- 已进入 P2.5.1-B。
```

完成后停止，等待独立审查。
