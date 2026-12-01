# BUDGET_ALLOCATION_AND_CONCURRENCY

| 项 | 内容 |
|---|---|
| 阶段 | P2.5.1-A.1 — Hierarchical Budget Conservation Correction |
| 基线 | P2.5.1-A: `f4c795a37d30abf99b4efd18171dbca77f879667` |
| A.1 基线 | `11f09acbc695f63a360c45425790b31b846cd0b` |
| 状态 | 研究设计修正，未实现电路、协议或业务代码 |
| 主题 | 层级预算守恒、Allocation Ledger、并发分配/消费/回收、CAS 与审计 |

本文档只修正 P2.5.1-A 的预算层级记账模型。身份认证、委托授权、Holder Binding、PoP、Scope 非扩张、Partitioned Subtask 优先等已通过审查的设计不在本阶段改动。

本阶段要回答的唯一标准是：

> 无论 Agent 委托多少层、消费多少次、何时撤销或过期，都能从账本中准确回答每一单位预算去了哪里。

---

## 0. 原模型缺口与修正原则

### 0.1 原模型

P2.5.1-A 使用：

```text
A_i = U_i + L_i + F_i
```

并定义：

- `A_i`：本节点总分配额度；
- `U_i`：本节点自身已实际消费；
- `L_i`：已锁定给子节点或回收流程的额度；
- `F_i`：当前可自由分配余额。

这个式子在“只有一层分配且子节点从未消费”时成立，但在任意深度委托下不完整。

### 0.2 三个具体缺口

1. **消费归属丢失。**
   B 从 A 得到 100 并消费 30。原模型只把 `U_B` 增加 30。若 A 的 `L_A` 仍为 100，A 的方程仍成立，但 A 的账本看不出这 30 已经被消费；若把 `L_A` 直接减 30，却不增加 A 子树消费，则 A 的方程变成 `100 = 0 + 70 + 0`，凭空少 30。

2. **`L_i` 被重载。**
   原 `L_i` 同时表示“活跃子节点额度”“过期/撤销未回收额度”“回收流程冻结额度”。子节点消费、父节点回收、撤销冻结都写同一个池子，无法区分“仍在子树中”与“已回到父节点可分配”。

3. **CAS 只校验版本，未显式校验余额条件。**
   原 SQL：
   ```sql
   UPDATE allocation_accounts
   SET F = F - :amount, L = L + :amount, version = version + 1
   WHERE allocation_id = :parent AND version = :expected_version
   ```
   版本一致只说明调用方看到的行未被别人改过，不能替代“当前 `F` 足够”的显式不变量。余额条件必须写在 UPDATE 的 WHERE 中，并由 `changed == 1` 确认。

### 0.3 修正原则

修正不是取消 `A_i = U_i + L_i + F_i`，而是把其中两个变量改成不再重载的语义，并补齐冻结/回收维度：

```text
A_i = D_i + L_i + Q_i + F_i + R_i
```

其中 `D_i` 是**子树消费**，`L_i` 是**对子节点的净额 lien**，`Q_i` 是冻结待回收，`R_i` 是**账户 i 自身已经返还给其直接父账户的累计回收流出**。每一单位预算在任意时刻只处于以下一种最终/当前状态：

```text
某个节点子树中已消费 D_root
某节点的自由余额 F_i
某节点的冻结余额 Q_i
已由某账户返还给其直接父账户，并成为该直接父账户的 F_parent
```

`R_i` 只统计账户 i 向直接父账户的流出；子账户向 i 回收的金额是 i 的流入，体现在 `F_i`，不累计进 `R_i`。同一笔回收在接收方 `F` 中出现后，不得再次作为接收方的 `R`。历史回收事件金额与账户自身的 `R_i` 必须区分。

---

## 1. 三种预算语义与六个账本字段必须分开

| 语义 | 字段 | 含义 | 是否等于实际消费 |
|---|---|---|---|
| 单次操作成本上限 | `single_op_cost_cap_i` | 一次动作允许的最大成本，属于 DelegationState | 否 |
| 分配本金 | `A_i` | 父节点划入该账户的总额度；根节点为初始授权预算 | 否 |
| 自身消费 | `C_i` | 节点 i 自己从 `F_i` 消费的部分 | 是，但只是子树消费的一部分 |
| 子树消费 | `D_i` | `C_i + Σ D_child`，整棵委托子树已实际消费的总量 | 是，递归口径 |
| 净额 lien | `L_i` | `Σ (A_child - D_child - R_child)`，其中 `R_child` 是子账户自身向其直接父账户的回收流出 | 否 |
| 冻结待回收 | `Q_i` | 因 PENDING / EXPIRED / REVOKED / SUSPENDED 不可再消费的余额 | 否 |
| 自由余额 | `F_i` | 当前可用于新分配或自身消费的余额 | 否 |
| 已回收额 | `R_i` | 账户 i 自身已返还给直接父账户的累计流出；接收方计入 `F_parent`，不计入 `R_parent` | 否 |

补充关系：

```text
N_i = A_i - D_i - R_i = L_i + Q_i + F_i
```

`N_i` 是该账户及其子树的净剩余预算；`F_i` 才是当前可继续分配或消费的余额。原文档中的“available_i = F_i”保留，但不再把 `F_i` 误称为全树的剩余预算。

沿用 P2.5.0-R1：

```text
State σ = (version, used, limit, consumed_nullifiers, epoch)
```

`State.used` 是 E3 共享状态模块的实际消费计数；A.1 账本中的 `D_i` 是层级委托树口径的子树消费。二者若由同一执行事务更新，必须原子一致；若分属不同服务，不能声称它们天然相等。当前阶段只定义账本语义，不实现跨服务一致性。

兄弟节点分配约束仍然是：

```text
Σ amount(child_i) <= F_parent_at_version
```

但子节点后续消费不再改变父节点对“已分配本金”的历史事实，而是通过 `D`/`L` 递归传播。

---

## 2. 修正后的账户不变量

### 2.1 单节点不变量

对任意账户 `i`：

```text
A_i = D_i + L_i + Q_i + F_i + R_i
```

且：

```text
D_i >= 0, L_i >= 0, Q_i >= 0, F_i >= 0, R_i >= 0
L_i = Σ_{c ∈ children(i)} (A_c - D_c - R_c)
state_commit_i = Commit(
  allocation_id_i, parent_allocation_id_i,
  A_i, C_i, D_i, L_i, Q_i, F_i, R_i,
  version_i, epoch_i, status_i
)
```

`C_i` 用于审计“谁自己动手消费”，`D_i` 用于守恒。`R_i` 只统计账户 i 自身向直接父账户的回收流出，不聚合任何后代账户的 `R`。根账户 `R_root = 0`。

### 2.2 递归守恒

把 `L_i` 展开：

```text
A_i = D_i + Q_i + F_i + R_i
    + Σ_{c ∈ children(i)} (A_c - D_c - R_c)
```

继续对每个子节点展开，直至叶子：

```text
A_root = D_root + Σ_{v ∈ V} (F_v + Q_v)
```

解释：

- `D_root` 是整棵树累计消费；
- `F_v` 是当前停留在某节点、尚未分配/消费的自由余额；
- `Q_v` 是当前冻结、等待回收或等待 COMMIT 的余额；
- 每个 `R_v` 只对应其直接父账户的一次 `F_parent` 增加；全局式只统计最终停留在各账户的 `F/Q`，不沿祖先链再次累加 `R`；
- 子账户的 `R_child` 不进入 `R_parent`；`R_parent` 只在 parent 自己向它的直接父账户实际回收时增加。

这就是任意深度的可对账标准。对于任意节点 `i`，同样有：

```text
A_i - R_i = D_i + Q_i + F_i
          + Σ_{c ∈ children(i)} (A_c - D_c - R_c)
```

### 2.3 父子消费传播

若后代 `v` 消费 `x`，必须在同一事务中执行：

```text
F_v -= x, C_v += x, D_v += x
对所有 ancestor a of v:
  D_a += x
  L_a -= x
```

因此父节点的 `L` 是**净额 lien**，不是“原始分配额快照”。原始分配额仍保存在子账户的 `A_child` 与分配事件的 `amount` 中，不会被消费改写。

---

## 3. 账本方案比较

| 方案 | 记号 | 优点 | 致命限制 | 本阶段判断 |
|---|---|---|---|---|
| 方案一：原始重载账户 | `A_i=U_i+L_i+F_i`，`U_i` 为自身消费，`L_i` 混合活跃/冻结/回收 | 字段少；一层分配直观 | 子节点消费后父节点无法同时保持方程与归属；撤销回收与并发消费会双花或丢账；不能回答任意深度每单位去向 | **不采用** |
| 方案二：修正账户树 + 子树消费 + 净额 lien | `A_i=D_i+L_i+Q_i+F_i+R_i`，`L_i=Σ(A_c-D_c-R_c)` | 字段可控；与现有 CAS/版本模型同构；任意深度可回收；能回答每单位预算当前位置 | 需要祖先传播与严格事务；`Q`/`R` 增加状态复杂度 | **采用** |
| 方案三：单位级 provenance / UTXO 账本 | 每单位预算一个 token，状态为 `FREE/LOCKED/CONSUMED/RECLAIMED`，带完整 owner 链 | 审计最强；天然回答“每一单位在哪里”；并发冲突可按 token 粒度处理 | 状态数量随预算单位增长；schema 与证明承诺成本更大；当前仓库没有对应原语 | **保留为未来强审计路线，不作为最小版** |

选择方案二的原因：它保留 P2.5.1-A 已审查的“原子服务 + 版本 CAS + 追加事件链 + 承诺绑定”结构，只修正记账语义，不引入新的证明系统，也不改变身份/PoP/Scope 机制。方案三可作为 P2.5.1-B 之后的强审计对照，但本阶段不实现。

---

## 4. 完整状态转移表

记 `a` 为分配金额，`x` 为消费金额，`r` 为回收金额。`v` 表示版本，每次成功更新必须推进版本并生成新 `state_commit`。

| 事件 | 前置条件 | 本节点更新 | 父/祖先更新 | 边/账户状态 | 失败条件 |
|---|---|---|---|---|---|
| `ROOT_INIT` | 根授权额度 `M` 确定 | `A=M,D=0,L=0,Q=0,F=M,R=0,v=1` | 无 | `ACTIVE` | 重复 root id |
| `RESERVE(p→c,a)` | 父账户 `ACTIVE`，`F_p>=a`，`v_p=expected` | `F_p-=a,L_p+=a,v_p++` | 祖先的 `A-D-R` 不变，不更新 | 创建 `c`: `A=a,Q=a,F=0,D=L=R=0`；边 `PENDING, edge_v=1` | `REJECT_STATE`：账户版本冲突或 `F_p<a` |
| `COMMIT(c)` | 边 `PENDING`，凭证/Issuer/Scope 通过；账户版本与边版本匹配 | `Q_c-=a,F_c+=a,v_c++` | 无 | 边 `PENDING→ACTIVE, edge_v++`；账户 `PENDING→ACTIVE` | 凭据、账户 CAS 或边 CAS 任一失败 |
| `CANCEL_PENDING(c)` | 边 `PENDING`，无执行记录；账户版本与边版本匹配 | `Q_c-=a,R_c+=a,v_c++`；父 `L_p-=a,F_p+=a,v_p++` | 祖先不变 | 边 `PENDING→CLOSED_RECLAIMED, edge_v++, closed_version=edge_v` | 已 COMMIT、账户/边版本冲突 |
| `CONSUME(c,x,operation_id)` | `c.status=ACTIVE`，`F_c>=x`，`x<=single_op_cost_cap_c`，`operation_id` 未用，版本当前 | `F_c-=x,C_c+=x,D_c+=x,v_c++` | 每个祖先 `D_a+=x,L_a-=x,v_a++` 且 `L_a>=x` | 边剩余额减少；写入唯一 `ConsumptionRecord` | `REJECT_STATE` 或 `REJECT_BINDING` |
| `REDELEGATE(c→g,a)` | 等价于 `RESERVE`，父为 `c` | `F_c-=a,L_c+=a`；创建/扩展 `g` | `c` 的祖先不变，因为 `A_c-D_c-R_c` 未变 | 子节点边 `PENDING` | `F_c<a` 或版本冲突 |
| `FREEZE(c)` | 账户 `ACTIVE`、边 `ACTIVE`，收到可信挂起；已 `FROZEN` 请求必须按 §8.4.2 验证已提交冻结事件，不执行 `ACTIVE→FROZEN` UPDATE | 同一 UPDATE 执行 `F_c-=f,Q_c+=f,status=FROZEN,v_c++`；边 `ACTIVE→SUSPENDED,edge_v++`；若 `L_c>0`，仍不能 `CLOSE_RECLAIM`，必须先递归处理后代 | 祖先 `D/L` 不变 | 账户 `FROZEN`，边 `SUSPENDED` | 账户或边版本冲突、冻结事件凭据无效、事件 INSERT 失败均整体回滚 |
| `EXPIRE(c)` | 账户 `ACTIVE`、边 `ACTIVE`，`epoch>expiry_c` 且可信 epoch | 同 `FREEZE`，边目标为 `EXPIRED`；禁止新 `CONSUME`/`REDELEGATE` | 祖先 `D/L` 不变 | 账户 `FROZEN`，边 `EXPIRED` | epoch 不可信或账户/边 CAS 失败 |
| `REVOKE(c)` | 账户 `ACTIVE`、边 `ACTIVE`，父/凭证/Issuer 撤销生效 | 同 `FREEZE`，边目标为 `REVOKED` | 祖先 `D/L` 不变 | 账户 `FROZEN`，边 `REVOKED` | 撤销未生效或账户/边 CAS 失败 |
| `CLOSE_RECLAIM(c→p)` | 付款账户 `FROZEN`，`L_c=0,F_c=0,Q_c=A_c-D_c-R_c=r`；边为 `SUSPENDED/EXPIRED/REVOKED`；账户与边版本均匹配；接收账户为 `ACTIVE` 或 `FROZEN` | 使用冻结后账户版本与冻结后边版本：`Q_c-=r,R_c+=r,status=CLOSED,v_c++`；边 `→CLOSED_RECLAIMED,edge_v++,closed_version=edge_v` | 接收账户先 `L_p-=r,F_p+=r,v_p++`；若接收账户原本 `FROZEN`，同事务 `F_p-=r,Q_p+=r,v_p++`，其 `R_p` 不变 | 账户 `CLOSED`，边 `CLOSED_RECLAIMED` | `L_c>0`、`Q_c≠r`、账户/边版本冲突、重复 event_id、事件 INSERT 失败均整体回滚 |
| `FREEZE_RECLAIM_INFLOW(p,r)` | 接收账户原本 `FROZEN`，刚在同一事务收到 `F_p+=r` | `F_p-=r,Q_p+=r,status` 保持 `FROZEN`,`v_p++` | 无 | 账户仍 `FROZEN` | `F_p≠r` 或版本冲突均回滚 |
| `REJECT_STALE` | 任一 expected version 不等于当前版本 | 无状态变化 | 无 | 记录审计拒绝事件 | 返回当前版本与原因码 |

关键约束：

1. `CONSUME` 的祖先传播必须在同一事务完成；禁止只更新子账户。
2. `CLOSE_RECLAIM` 只允许自底向上；子账户仍有 `L_c>0` 时不得回收，否则会把后代额度从父节点重复拿走。
3. `FREEZE/EXPIRE/REVOKE` 改变的是可消费性，不改变 `A-D-R`，所以祖先无需更新；但必须在同一 UPDATE 中把 `status` 从 `ACTIVE` 推进到 `FROZEN`，并把版本推进到 `v_c+1`。
4. `CLOSE_RECLAIM` 必须使用冻结后的版本 `v_c+1` 继续执行；它把 `L_p` 减少 `r` 而不是减少原始 `a`，已消费部分已经在 `D_p` 中，不能再次从父账户扣除。
5. 完整回收要求付款账户 `F=0`、`Q=A-D-R=r`、`L=0`；`Q>r` 的部分回收不得提前 `CLOSED`。
6. 接收账户可以是 `ACTIVE` 或 `FROZEN`，但不能是 `CLOSED`。`ACTIVE` 路径只执行 `L-=r,F+=r,v++`；`FROZEN` 路径必须同事务追加 `FREEZE_RECLAIM_INFLOW`，把刚收到的 `F` 全额转入 `Q` 并再次推进版本，避免冻结账户出现可消费余额。
7. 若接收账户原本 `FROZEN`，它向更上层回收时必须使用 `FREEZE_RECLAIM_INFLOW` 之后的版本，而不是冻结前版本或父账户入账后的中间版本。
8. 每次边状态变化都必须通过 `version = :expected_edge_version` CAS，`version` 严格递增一次；`closed_version` 只在关闭成功时写入，且必须等于关闭后的 `version`。
9. 账户与边的 CAS、事件 INSERT 同属一个 `BEGIN IMMEDIATE` 事务；任一 `changed != 1` 或唯一约束冲突都整体 `ROLLBACK`，禁止账户/边/事件部分提交。

### 4.1 账户—边联合状态转移表

下表中的 `edge_v` 是 `allocation_edges.version`。`state_commit` 只表示账户状态承诺；边状态与边版本通过同一事件的 canonical payload 绑定，不另造账户字段。事件 payload 规则见 §7.6。

| 操作 | 账户状态 | 边状态 | 版本条件与推进 | `state_commit` | 事件 |
|---|---|---|---|---|---|
| `RESERVE(p→c,a)` | 父 `ACTIVE→ACTIVE`；子创建为 `PENDING` | 创建 `PENDING` | 父账户 `v_p=expected→v_p+1`；子账户 `v=1`；边 `edge_v=1` | 父账户推进；子账户写初始 commit | `RESERVE`，payload 含子账户与边初始版本 |
| `COMMIT(c)` | `PENDING→ACTIVE` | `PENDING→ACTIVE` | 账户 `v_c=expected→v_c+1`；边 `edge_v=expected→edge_v+1` | 子账户重算并推进 | `COMMIT`，payload 含账户与边新旧版本 |
| `CANCEL_PENDING(c)` | `PENDING→CLOSED`；父保持 `ACTIVE` | `PENDING→CLOSED_RECLAIMED` | 子账户 `v_c++`；父账户 `v_p++`；边 `edge_v++`，`closed_version=edge_v` | 子账户与父账户均推进 | `CANCEL_PENDING` |
| `FREEZE(c)` | `ACTIVE→FROZEN` | `ACTIVE→SUSPENDED` | 账户 `v_c=expected→v_c+1`；边 `edge_v=expected→edge_v+1` | 账户重算并推进 | `FREEZE`，payload 含 `f`、账户/边版本 |
| `EXPIRE(c)` | `ACTIVE→FROZEN` | `ACTIVE→EXPIRED` | 账户 `v_c++`；边 `edge_v++` | 账户重算并推进 | `EXPIRE`，payload 含可信 `epoch` |
| `REVOKE(c)` | `ACTIVE→FROZEN` | `ACTIVE→REVOKED` | 账户 `v_c++`；边 `edge_v++` | 账户重算并推进 | `REVOKE`，payload 含撤销依据字段 |
| `CLOSE_RECLAIM(c→p)` | 付款账户 `FROZEN→CLOSED`；接收方 `ACTIVE/FROZEN` 保持 | `SUSPENDED/EXPIRED/REVOKED→CLOSED_RECLAIMED` | 付款账户使用 `frozen_child_version→+1`；边使用 `frozen_edge_version→+1`，`closed_version=edge_v`；接收账户 `+1` 或 FROZEN 路径 `+2` | 付款账户与接收账户推进 | `CLOSE_RECLAIM`，payload 含 `r`、双方账户与边版本 |
| `FREEZE_RECLAIM_INFLOW(p,r)` | `FROZEN→FROZEN` | 不变 | 接收账户 `parent_credit_version→+1` | 接收账户重算并推进 | `FREEZE_RECLAIM_INFLOW` |

不允许出现隐式转换：账户 `FROZEN` 而边仍 `ACTIVE`、边 `SUSPENDED` 而账户仍 `ACTIVE`、账户 `CLOSED` 而边未 `CLOSED_RECLAIMED`、事件已追加而账户或边 CAS 失败。

---

## 5. 可手工复核的数值案例

所有案例均以根节点 `A_root=100` 开始，且 `D_root` 表示整棵树累计消费。

### 案例 1：一层分配，兄弟合计正好 100

```text
ROOT_INIT: A=100, D=0, L=0, Q=0, F=100, R=0
RESERVE(B,80): root F=20,L=80; B A=80,Q=80,F=0
RESERVE(C,20): root F=0,L=100; C A=20,Q=20,F=0
COMMIT(B): B Q=0,F=80
COMMIT(C): C Q=0,F=20
```

校验：

```text
root: 100 = D 0 + L(80+20)=100 + Q 0 + F 0 + R 0
B:     80 = D 0 + L 0 + Q 0 + F 80 + R 0
C:     20 = D 0 + L 0 + Q 0 + F 20 + R 0
全局: 100 = D_root 0 + F_B 80 + F_C 20 + F_root 0
```

### 案例 2：B 消费 30

```text
CONSUME(B,30,op1):
  B:      F 80→50, C=30, D=30
  root:   D 0→30, L 100→70
```

校验：

```text
root: 100 = D 30 + L( B净剩 50 + C净剩 20 )=70 + F 0
B:     80 = D 30 + L 0 + F 50
C:     20 = D 0 + L 0 + F 20
全局: 100 = D_root 30 + F_root 0 + F_B 50 + F_C 20
```

### 案例 3：B 继续委托 40 给 D，D 消费 10

```text
RESERVE(B→D,40):
  B: F 50→10, L 0→40; D A=40,Q=40
COMMIT(D):
  D: Q 40→0, F 0→40
CONSUME(D,10,op2):
  D:      F 40→30, D=10
  B:      D 30→40, L 40→30
  root:   D 30→40, L 70→60
```

校验：

```text
root: 100 = D 40 + L( B净剩 40 + C净剩 20 )=60 + F 0
B:     80 = D 40 + L( D净剩 30 ) + F 10
D:     40 = D 10 + L 0 + F 30
C:     20 = D 0 + F 20
全局: 100 = D_root 40 + F_B 10 + F_D 30 + F_C 20
```

### 案例 4：C 撤销并回收 20

```text
REVOKE(C): C F 20→Q 20，祖先 D/L 不变
CLOSE_RECLAIM(C→root):
  C:   Q 20→0, R 0→20, status=CLOSED
  root: L 60→40, F 0→20
```

校验：

```text
root: 100 = D 40 + L( B净剩 40 )=40 + F 20
B:     80 = D 40 + L(D净剩 30) + F 10
D:     40 = D 10 + F 30
C:     20 = D 0 + R 20
全局: 100 = D_root 40 + F_root 20 + F_B 10 + F_D 30
```

注意：回收的 20 只作为 `root.F=20` 计入一次；`C.R=20` 记录 C 自身向 root 的回收流出，不与 `root.F` 重复求和。

### 案例 5：D 撤销回收 30，再由 B 回收 40

继承前面案例状态：B 自身已消费 30，D 已消费 10，C 已回收 20；因此 `B.D=40`、`root.D=40`，B 在 D 回收前有 `F=10`。

```text
REVOKE(D): D F 30→Q 30
CLOSE_RECLAIM(D→B), r=30:
  付款账户 D: Q 30→0, R 0→30, CLOSED
  接收账户 B: L 30→0, F 10→40；B.R 不变（仍为 0）
REVOKE(B): B F 40→Q 40
CLOSE_RECLAIM(B→root), r=40:
  付款账户 B: Q 40→0, R 0→40, CLOSED
  接收账户 root: L 40→0, F 20→60；root.R 恒为 0
```

校验：

```text
root: 100 = D 40 + L 0 + F 60 + R 0
B:     80 = D 40 + L 0 + Q 0 + F 0 + R 40
D:     40 = D 10 + L 0 + Q 0 + F 0 + R 30
C:     20 = D 0 + L 0 + Q 0 + F 0 + R 20
全局: 100 = D_root 40 + F_root 60
```

关键修正：`B.R = 40`，不是 `30→70`。D 向 B 回收的 30 是 B 的 `child_reclaim_inflow`，只增加 `B.F`；它不是 B 向 root 的回收流出，不能累计进 `B.R`。三层委托、两次消费、三次回收后，账本回答为：40 被消费，60 回到根节点可再用，`D.R=30`、`B.R=40` 分别记录各自向直接父账户的回收。

### 案例 6：B 已消费 30，A 回收剩余额时的并发

初始态：

```text
A(root): A=100, D=30, L=70, F=0
B:       A=100, D=30, L=0,  Q=0, F=70, status=ACTIVE→FROZEN
r = B.Q + B.F = 70
```

两种合法交错：

| 交错 | 先提交者 | 结果 | 另一请求 |
|---|---|---|---|
| R1 回收先 | `CLOSE_RECLAIM(B→A,70)` | `A: L=0,F=70`；`B: R=70,F=0,CLOSED` | B 的 `CONSUME(20)` 因 `status=CLOSED`、`F=0` 或版本冲突拒绝 |
| R1 消费先 | `CONSUME(B,20,op2)` | `B: F=50,D=50`；`A: D=50,L=50` | A 的 `CLOSE_RECLAIM(70)` 因 B 版本冲突拒绝；刷新后只能回收 `r=50` |

R1 消费先的最终态：

```text
A(root): A=100, D=50, L=0, F=50
B:       A=100, D=50, R=50, CLOSED
全局: 100 = D_root 50 + F_root 50
```

不存在“消费 20 后又回收 70”的状态，因为两个事务竞争同一账户版本与同一余额。

---

## 6. 100 / 80 / 80 并发反例复核

### 6.1 场景

```text
A(root): A=100, D=0, L=0, F=100, v=7
B 请求 RESERVE 80，expected_version=7
C 请求 RESERVE 80，expected_version=7
```

若 B、C 各自只做局部检查 `80 <= F_at_v7=100` 并各自本地通过，就会形成 160 的超额分配。

### 6.2 正确时序

| 步骤 | B 请求 | C 请求 | Ledger 状态 |
|---|---|---|---|
| 1 | 读 v=7,F=100 | 读 v=7,F=100 | `v=7,F=100,L=0,D=0` |
| 2 | 提交 `RESERVE(B,80,expected=7)` | — | `v=8,F=20,L=80,D=0`；B `PENDING` |
| 3 | — | 提交 `RESERVE(C,80,expected=7)` | CAS 失败：`REJECT_STATE` 版本冲突 |
| 4 | — | 刷新到 v=8，读 F=20 | `20 < 80`，拒绝 `REJECT_STATE` |
| 5 | 可选：C 改为 20 并用 expected=8 | — | `v=9,F=0,L=100` |

即使 C 的局部 proof 声称“在 v=7 下 80 ≤ 100”，执行门禁也必须检查 `state_commit`/`state_version` 是否为当前值；stale proof 不能覆盖 v=8 的事实。

### 6.3 必须同时具备的条件

1. 请求携带 `expected_parent_version` 与 `allocation_state_commit`；
2. 状态服务原子检查版本、`status=ACTIVE` 与 `F >= amount`；
3. 账户更新、子账户创建/扩展和事件追加在同一事务中完成；
4. 冲突返回明确 `REJECT_STATE` 和当前版本，调用方必须刷新后重新评估；
5. proof 绑定 `allocation_state_commit`，不能只绑定一个可重放的旧余额。

---

## 7. Allocation Ledger 数据模型

### 7.1 账户表

```sql
CREATE TABLE allocation_accounts (
  allocation_id        TEXT PRIMARY KEY,
  parent_allocation_id TEXT,
  root_allocation_id   TEXT NOT NULL,
  agent_id_commit      TEXT,
  credential_commit    TEXT,
  A                    INTEGER NOT NULL CHECK (A >= 0),
  C                    INTEGER NOT NULL DEFAULT 0 CHECK (C >= 0),
  D                    INTEGER NOT NULL DEFAULT 0 CHECK (D >= 0),
  L                    INTEGER NOT NULL DEFAULT 0 CHECK (L >= 0),
  Q                    INTEGER NOT NULL DEFAULT 0 CHECK (Q >= 0),
  F                    INTEGER NOT NULL DEFAULT 0 CHECK (F >= 0),
  R                    INTEGER NOT NULL DEFAULT 0 CHECK (R >= 0),
  version              INTEGER NOT NULL CHECK (version >= 1),
  epoch                INTEGER NOT NULL,
  status               TEXT NOT NULL, -- ACTIVE/FROZEN/CLOSED
  state_commit         TEXT NOT NULL,
  CHECK (A = D + L + Q + F + R)
);
```

约束：

- 根账户 `parent_allocation_id = NULL`，`R=0`；
- 只有 `status=ACTIVE` 的账户可以 `CONSUME` 或 `RESERVE`；
- `FROZEN` 账户只能进入 `CLOSE_RECLAIM`；
- `CLOSED` 账户必须 `L=0,Q=0,F=0` 且 `A=D+R`；
- `state_commit` 覆盖本节 §2.1 列出的全部字段。

### 7.2 分配边表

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

CREATE VIEW active_edge_residual AS
SELECT e.edge_id,
       e.child_allocation_id,
       c.A - c.D - c.R AS residual,
       e.status
FROM allocation_edges e
JOIN allocation_accounts c ON c.allocation_id = e.child_allocation_id
WHERE e.status <> 'CLOSED_RECLAIMED';
```

`L_parent` 必须等于 `active_edge_residual` 中父子关系匹配的 residual 之和。

边版本字段定义：

- `version` 是分配边当前版本，创建时为 `1`；每次边状态成功变化严格 `version = version + 1`；
- `expected_version` 不再是表列，只是事务输入 `:expected_edge_version`，由调用方从当前行读取，用于 CAS；不得把它解释为“当前版本”；
- `closed_version` 只在 `CLOSED_RECLAIMED` 时非空，且必须等于关闭成功后的 `version`；
- `COMMITTED` 不再作为独立边状态使用；`COMMIT(c)` 直接把 `PENDING` 转为 `ACTIVE`，以匹配账户 `ACTIVE`；
- 所有边 UPDATE 必须带 `edge_id`、`version = :expected_edge_version` 和允许的原状态 `status IN (...)`，并检查 `changed == 1`。

### 7.3 消费记录表

```sql
CREATE TABLE consumption_records (
  consumption_id   TEXT PRIMARY KEY,
  allocation_id    TEXT NOT NULL,
  operation_id     TEXT NOT NULL UNIQUE,
  amount           INTEGER NOT NULL CHECK (amount > 0),
  account_version  INTEGER NOT NULL,
  event_id         TEXT NOT NULL UNIQUE,
  credential_commit TEXT NOT NULL,
  request_commit   TEXT NOT NULL,
  created_epoch    INTEGER NOT NULL
);
```

`operation_id` 唯一约束防止同一操作重复消费。`consumption_id` 必须进入 Receipt/Journal 的绑定字段，但 Receipt 仍不是外部执行真实性证明。

### 7.4 事件表

```sql
CREATE TABLE allocation_events (
  event_id                TEXT PRIMARY KEY,
  schema_version          TEXT NOT NULL, -- payload schema, e.g. p2_5_1_a_1_1_3_event_v1
  canonicalization_version TEXT NOT NULL, -- e.g. v1
  canonical_payload       BLOB NOT NULL, -- exact UTF-8 bytes of canonical immutable payload
  event_type              TEXT NOT NULL, -- ROOT_INIT/RESERVE/COMMIT/CANCEL_PENDING/
                                         -- CONSUME/REDELEGATE/FREEZE/EXPIRE/REVOKE/
                                         -- CLOSE_RECLAIM/FREEZE_RECLAIM_INFLOW/REJECT_STALE
  payload_digest          TEXT NOT NULL, -- SHA256 over canonical_payload bytes
  affected_accounts       TEXT NOT NULL, -- canonical JSON array
  amount                  INTEGER NOT NULL CHECK (amount >= 0),
  expected_versions       TEXT NOT NULL, -- canonical JSON map
  new_versions            TEXT NOT NULL,
  before_commits          TEXT NOT NULL,
  after_commits           TEXT NOT NULL,
  consumption_id          TEXT,
  operation_id            TEXT,
  credential_commit       TEXT,
  reason_code             TEXT,
  epoch                   INTEGER NOT NULL,
  prev_event_digest       TEXT NOT NULL,
  event_digest            TEXT NOT NULL,
  ledger_signature        TEXT NOT NULL,
  CHECK (length(canonical_payload) > 0),
  CHECK (typeof(canonical_payload) = 'blob')
);
```

事件链只提供可重放审计，不提供并发顺序保证；顺序由事务与版本 CAS 决定。

`canonical_payload` 采用持久化方案 A：保存规范化后的完整不可变 payload 原始 UTF-8 字节，不使用 BOM、不附加尾部换行，也不依赖数据库文本排序规则。`payload_digest` 必须能从这些字节独立重算；仅保存 digest 不足以进行逐字段幂等比较。对 `CLOSE_RECLAIM`，不再增加按方向命名的派生列，完整语义由 `canonical_payload` 承载。约定如下：

- `event_type = CLOSE_RECLAIM` 与 `FREEZE_RECLAIM_INFLOW` 时，`affected_accounts` 的 canonical JSON 数组顺序固定为 `[payer_account, receiver_account]`，即付款账户在前、接收账户在后；该顺序只用于规范化显示与审计，不用于推断付款方或接收方；
- 付款方和接收方必须由显式字段 `operation_fields.payer_account_id` 与 `operation_fields.receiver_account_id` 给出，并要求 `affected_accounts == [payer_account_id, receiver_account_id]`；数组位置不一致时整体回滚；
- `amount = reclaim_event_amount = r`，是这一次回收事件的金额，不等于任何账户的累计 `R`；
- `account_reclaimed_outflow` 是重放时付款账户 `R` 的增量，必须等于 `r`；
- `child_reclaim_inflow` 是 `CLOSE_RECLAIM` 的父账户入账动作，接收账户 `F` 在该 UPDATE 中增加 `r`，但 `R` 的增量必须为 `0`；若接收账户原本为 `FROZEN`，同事务 `FREEZE_RECLAIM_INFLOW` 立即把这笔 `F` 转入 `Q`，因此事务后快照的 `F` 增量是 `0`、`Q` 增量是 `r`；
- 历史累计事件金额只能由事件表求和得出，不得写回账户 `R` 或覆盖状态快照；
- `event_id` 是回收幂等键，加上边状态 `CLOSED_RECLAIMED` 与版本 CAS，保证同一回收事件只能成功一次；重试若发现相同 `event_id` 或边已关闭，必须返回原结果或 `REJECT_STATE`，不得再次增加父账户 `F`。

重放校验规则：

```text
payer = operation_fields.payer_account_id
receiver = operation_fields.receiver_account_id
assert affected_accounts == [payer, receiver]
r = amount

payer.before.status == 'FROZEN'
payer.before.F == 0
payer.before.Q == r
payer.after.R  - payer.before.R   == r
payer.after.L == 0, payer.after.Q == 0, payer.after.F == 0
payer.after.A == payer.after.D + payer.after.R
payer.after.version == payer.before.version + 1
receiver.after.R - receiver.before.R == 0

if receiver.before.status == 'ACTIVE':
  receiver.after.F - receiver.before.F == r
  receiver.after.version == receiver.before.version + 1

if receiver.before.status == 'FROZEN':
  # 父账户入账使 F 短暂增加；同事务 FREEZE_RECLAIM_INFLOW 再把它转入 Q。
  receiver.after.F == receiver.before.F == 0
  receiver.after.Q - receiver.before.Q == r
  receiver.after.version == receiver.before.version + 2
  同一事务存在 event_type='FREEZE_RECLAIM_INFLOW'、amount=r 的事件，
  且该事件引用 source_freeze_event_id 与 receiver_freeze_event_id
```

这套约定明确区分了“账户自身回收流出”和“子账户回收流入”，避免把 `R_child` 聚合进 `R_parent`；同时禁止通过 `affected_accounts` 数组位置推断账户角色。

### 7.5 canonical event payload 持久化与幂等比较

幂等比较不得只看 `after_commits`，也不得只保存 digest。本阶段采用持久化方案 A：`allocation_events.canonical_payload` 保存规范化后的完整不可变 payload 原始 UTF-8 字节，事件重放必须从该字段读取业务字段。

```json
{
  "schema_version": "p2_5_1_a_1_1_3_event_v1",
  "canonicalization_version": "v1",
  "event_id": "...",
  "event_type": "FREEZE|EXPIRE|REVOKE|CLOSE_RECLAIM|FREEZE_RECLAIM_INFLOW|...",
  "source_freeze_event_id": null,
  "receiver_freeze_event_id": null,
  "affected_accounts": ["payer_account", "receiver_account"],
  "amount": "100",
  "expected_versions": {
    "accounts": {"B": "5", "root": "7"},
    "edges": {"eB": "2"}
  },
  "new_versions": {
    "accounts": {"B": "6", "root": "8"},
    "edges": {"eB": "3"}
  },
  "before_commits": {"account_id": "..."},
  "after_commits": {"account_id": "..."},
  "epoch": "1000",
  "prev_event_digest": "...",
  "edge": {
    "edge_id": "...",
    "parent_allocation_id": "...",
    "child_allocation_id": "...",
    "old_status": "ACTIVE",
    "new_status": "SUSPENDED",
    "expected_edge_version": "2",
    "new_edge_version": "3",
    "closed_version": null
  },
  "operation_fields": {
    "reclaim_operation_id": null,
    "payer_account_id": "B",
    "receiver_account_id": "root",
    "receiver_frozen_edge_id": null,
    "receiver_frozen_edge_version": null
  }
}
```

字段语义：

- `source_freeze_event_id` 是付款账户本次关闭所依据的原始冻结事件；
- `receiver_freeze_event_id` 是 `FROZEN` 接收账户自身此前的冻结事件，用于建立该账户冻结后的版本续接链；`ACTIVE` 接收方该字段必须为 `null`；
- 两个锚点分别绑定不同账户角色，不得互相替代，也不得通过 `affected_accounts` 数组位置推断；
- `operation_fields.payer_account_id` 与 `operation_fields.receiver_account_id` 是显式账户角色字段，`affected_accounts` 必须按顺序等于这两个字段组成的数组。

字段分类：

- **不可变业务/链字段**：上例全部字段，包括 `schema_version`、`canonicalization_version`、`source_freeze_event_id`、`receiver_freeze_event_id`、`affected_accounts`、`amount`、`expected_versions`、`new_versions`、`before_commits`、`after_commits`、`prev_event_digest`、`edge` 与 `operation_fields`；`prev_event_digest` 是事件创建时固定的链字段，参与 digest；
- **派生摘要字段**：`payload_digest`、`event_digest`，由持久化 payload 与链字段重算，不作为请求方输入；
- **签名字段**：`ledger_signature` 签 `event_digest`，不进入 canonical payload；
- **展示字段**：不进入 canonical payload；
- **数据库内部字段**：`rowid`、插入时间、排序规则、物理行号，不进入 payload digest 与幂等比较。

canonicalization 规则：

1. 对象键按 Unicode code point 升序排列；JSON 无多余空白，UTF-8 编码，无 BOM、无尾部换行；
2. 数组顺序保留语义。`affected_accounts` 固定为 `[付款账户, 接收账户]`；不得为了 digest 排序，也不得交换后仍视为等价；
3. 金额、版本、epoch 等整数统一编码为十进制字符串且无前导零，`0` 写作 `"0"`；负数不允许出现在这些字段；
4. 缺失字段与显式 `null` 严格区分。必需不可变字段缺失即 `REJECT_IDEMPOTENCY`；可选字段未出现用省略表示，显式 `null` 只在允许为 null 的字段中使用；
5. `payload_digest = lowerhex(SHA256("p2_5_1_a_1_1_2_event_payload_v1\0" || canonical_payload_bytes))`；
6. `event_digest = lowerhex(SHA256("p2_5_1_a_1_1_2_event_chain_v1\0" || payload_digest || "\0" || prev_event_digest || "\0" || event_id))`；`ledger_signature` 签 `event_digest`；
7. A.1.1.2 已定义的 SHA-256 域分隔保持不变：编码未发现密码学或编码缺陷，因此不修改域分隔字符串以保持兼容；
8. `canonicalization_version` 与 `schema_version` 必须显式参与 payload。未知版本必须 `REJECT_CANONICALIZATION_VERSION` 或按该历史版本的显式 normalizer 处理，禁止静默转换；若新增 `v2`，必须使用新的域分隔字符串，不得复用 `v1` 域；
9. `FREEZE/EXPIRE/REVOKE` 的 `operation_fields` 至少含冻结金额 `f` 和可信触发依据；`CLOSE_RECLAIM` 至少含 `r`、`source_freeze_event_id`、FROZEN 分支的 `receiver_freeze_event_id`、`reclaim_operation_id`、`operation_fields.payer_account_id`、`operation_fields.receiver_account_id`、付款/接收账户与边新旧版本、`closed_version`，FROZEN 分支还含 `freeze_reclaim_inflow_event_id` 与 `freeze_reclaim_inflow_event_digest`；
10. `FREEZE_RECLAIM_INFLOW` 至少含 `r`、`source_freeze_event_id`、`receiver_freeze_event_id`、`reclaim_operation_id`、`payer_account_id`、`receiver_account_id`、`edge_id`、`expected_versions.accounts`、`new_versions.accounts`、`before_commits`、`after_commits`、`prev_event_digest`，并嵌入接收账户冻结时的边快照 `operation_fields.receiver_frozen_edge_id` 与 `receiver_frozen_edge_version`；两个冻结锚点不得相同或互相替代，`ACTIVE` 接收方不得产生该事件；
11. `expected_versions` 与 `new_versions` 统一为 `{"accounts": {<account_id>: <decimal string>}, "edges": {<edge_id>: <decimal string>}}`。动态账户/边 ID 作为 JSON 对象键，版本号为十进制字符串；续接链排序必须先转成整数再比较，禁止字符串字典序。`affected_accounts` 在所有事件中统一为 `[payer_account_id, receiver_account_id]`，但账户角色不得由数组位置推断。

canonical payload 的解析流程：

```text
1. 从 allocation_events.canonical_payload 读取 BLOB；
2. 验证 UTF-8 合法性，解码为文本 payload_text；
3. 按 payload 中的 canonicalization_version 选择对应解析器；
4. 验证 payload_text 重新规范化后字节与 BLOB 完全相同；
5. 重算 payload_digest / event_digest；
6. 再读取 accounts/edges/freezing 绑定字段；
7. 最后才做版本链检查。
```

SQLite 中不得假定 JSON 函数直接接受 BLOB；只能对完成 UTF-8 校验后的文本执行 `json_extract(CAST(canonical_payload AS TEXT), path)`，或在应用层解码后读取。其他数据库须使用其明确的 JSON 文本类型/转换函数。续接链查询先用静态路径 `$.receiver_freeze_event_id` 与 `$.operation_fields.receiver_account_id` 筛选候选，再由应用层按 `new_versions.accounts[<receiver>]` 的整数值排序；禁止使用 `$.operation_fields.freeze_event_id`、`$.affected_accounts[0]` 或动态键路径拼接来定位接收账户续接事件。

写入前的幂等预检查：

```text
BEGIN IMMEDIATE;
SELECT event_id, schema_version, canonicalization_version, canonical_payload,
       payload_digest, event_digest, ledger_signature
FROM allocation_events WHERE event_id = :event_id;

若不存在：按正常状态机执行账户 CAS、边 CAS、事件 INSERT。
若存在：
  1. 校验 stored canonical_payload 为合法 UTF-8 且已规范化；
  2. 由 stored canonical_payload 重算 payload_digest，与 stored payload_digest 比较；
  3. 由 payload_digest、prev_event_digest、event_id 重算 event_digest，与 stored event_digest 比较；
  4. 校验 ledger_signature（若验签密钥可用）；
  5. 将请求 payload 按相同 canonicalization_version 规范化；
  6. 逐字段比较全部不可变业务字段，且比较规范化字节是否完全相同；
  7. 完全相同：COMMIT(no-op)，返回原事件结果与事件链摘要；
  8. 任意不可变字段不同：ROLLBACK + REJECT_IDEMPOTENCY；
  9. digest 不一致、payload 损坏或无法重建：ROLLBACK + STORAGE_INTEGRITY_ERROR，禁止降级为普通重试。
```

`event_id` 主键唯一约束保证并发插入只能成功一个；唯一约束冲突后必须重新读取已落库事件并执行上述完整比较，不得直接当作幂等成功。

| 情况 | 处理 |
|---|---|
| `event_id` 不存在 | 正常执行 |
| 完整 canonical payload 相同且摘要一致 | 返回原事件结果，不重复执行 |
| 任意不可变字段不同 | `REJECT_IDEMPOTENCY` |
| payload_digest / event_digest 与持久化 payload 不一致 | `STORAGE_INTEGRITY_ERROR` |
| canonicalization_version 不兼容 | `REJECT_CANONICALIZATION_VERSION` 或显式历史 normalizer |
| 边已 `CLOSED_RECLAIMED` | 返回原结果或 `REJECT_STATE`，不得再次入账 |
| 账户或边版本过期 | 整体回滚，拒绝执行 |

历史事件升级或 `schema_version` 变化时，必须为旧版本提供显式重建映射，并从旧字段重建完整 payload 后重算摘要；无法重建的事件标记为 `PAYLOAD_MIGRATION_REQUIRED`，不得删除不可变字段，也不得静默用新规范覆盖。

### 7.6 祖先索引

```sql
CREATE TABLE allocation_closure (
  ancestor_id   TEXT NOT NULL,
  descendant_id TEXT NOT NULL,
  depth         INTEGER NOT NULL CHECK (depth >= 0),
  PRIMARY KEY (ancestor_id, descendant_id)
);
```

`CONSUME` 的祖先传播使用 `allocation_closure` 获取全部 ancestor；深度任意时不依赖硬编码三层。

---

## 8. CAS 与事务约束修正

### 8.1 原 SQL 的问题

原分配 CAS：

```sql
UPDATE allocation_accounts
SET F = F - :amount, L = L + :amount, version = version + 1
WHERE allocation_id = :parent AND version = :expected_version
```

问题：

- 没有显式 `F >= :amount`，余额不足只能依赖调用方先读后算；
- 没有约束 `status`，`FROZEN` 账户也可能被更新；
- 没有把子账户创建与事件追加写入同一事务；
- 消费与回收没有对应的版本/余额条件。

### 8.2 修正后的分配 CAS

```sql
BEGIN IMMEDIATE;

UPDATE allocation_accounts
SET F = F - :amount,
    L = L + :amount,
    version = version + 1,
    state_commit = :new_parent_commit
WHERE allocation_id = :parent
  AND version = :expected_parent_version
  AND status = 'ACTIVE'
  AND F >= :amount;

-- 必须检查 changed == 1；否则 ROLLBACK 并返回 REJECT_STATE。

INSERT INTO allocation_accounts (
  allocation_id, parent_allocation_id, root_allocation_id,
  agent_id_commit, credential_commit,
  A, C, D, L, Q, F, R, version, epoch, status, state_commit
) VALUES (
  :child, :parent, :root,
  :child_agent_commit, :credential_commit,
  :amount, 0, 0, 0, :amount, 0, 0, 1, :epoch, 'PENDING', :child_pending_commit
);

INSERT INTO allocation_edges (
  edge_id, parent_allocation_id, child_allocation_id, original_amount,
  status, version, closed_version, credential_commit, delegation_commit,
  created_epoch, closed_epoch
) VALUES (
  :edge_id, :parent, :child, :amount,
  'PENDING', 1, NULL, :credential_commit, :delegation_commit,
  :epoch, NULL
);

INSERT INTO allocation_events (...) VALUES (...);

COMMIT;
```

`AND F >= :amount` 是必须的，不可只靠版本 CAS。

### 8.3 修正后的消费 CAS

```sql
BEGIN IMMEDIATE;

UPDATE allocation_accounts
SET F = F - :amount,
    C = C + :amount,
    D = D + :amount,
    version = version + 1,
    state_commit = :new_consumer_commit
WHERE allocation_id = :consumer
  AND version = :expected_consumer_version
  AND status = 'ACTIVE'
  AND F >= :amount;

-- changed == 1，否则 ROLLBACK。

-- 对每个 ancestor_id 按 depth 从近到远执行：
UPDATE allocation_accounts
SET D = D + :amount,
    L = L - :amount,
    version = version + 1,
    state_commit = :new_ancestor_commit
WHERE allocation_id = :ancestor
  AND version = :expected_ancestor_version
  AND L >= :amount;

-- 每个 ancestor 的 changed 都必须为 1。

INSERT INTO consumption_records (...) VALUES (...);
INSERT INTO allocation_events (...) VALUES (...);

COMMIT;
```

注意：祖先账户扣的是 `L`，条件为 `AND L >= :amount`；消费账户扣的是 `F`，条件为 `AND F >= :amount`。二者不能混用。

### 8.4 冻结—回收—关闭的原子事务模板

只在第一条 UPDATE 补 `status='FROZEN'` 不够；只修账户版本也不够。账户与分配边必须在同一事务中各自 CAS，事件必须携带两者的新旧版本并由持久化 canonical payload 做幂等比较。

本节先给出 `COMBINED_FREEZE_THEN_CLOSE` 同事务组合路径；随后 §8.4.1 给出 `FREEZE_FIRST_TIME` 独立冻结路径，§8.4.2 给出 `CLOSE_AFTER_COMMITTED_FREEZE` 冻结后独立关闭路径。三条路径必须按名称分别调用，不得把组合路径中的“冻结后直接关闭”误当成独立事务中无需冻结 UPDATE 的路径。

组合路径的事件顺序固定为：

```text
source FREEZE →（仅 FROZEN 接收方）FREEZE_RECLAIM_INFLOW → CLOSE_RECLAIM
```

`source FREEZE` 是本事务内插入的冻结事件，其 `event_id` 即 `:source_freeze_event_id`，也是后续 inflow 与 close 的付款锚点。`CLOSE_RECLAIM` 必须是组合路径最后一个事件，其 `prev_event_digest` 按接收方状态确定：`ACTIVE` 分支指向 `source_freeze_event_digest`，`FROZEN` 分支指向 `inflow_event_digest`。

```sql
BEGIN IMMEDIATE;

-- 0. canonical payload 幂等预检查（见 §7.5）。
--    event_id 不存在：正常执行。
--    event_id 存在且完整 canonical payload 相同：COMMIT(no-op)，返回原结果。
--    event_id 存在但任意不可变字段不同：ROLLBACK + REJECT_IDEMPOTENCY。
--    组合路径必须对 :source_freeze_event_id、:close_event_id
--    以及 FROZEN 分支的 :inflow_event_id 分别执行预检查。
--    若 child.status='CLOSED' 或 edge.status='CLOSED_RECLAIMED'：返回原结果或 REJECT_STATE。
--    :ledger_tail_before_txn 为事务开始前最后一条事件的 event_digest。

-- 1. 账户冻结：COMBINED_FREEZE_THEN_CLOSE 路径专用，仅 ACTIVE -> FROZEN 执行一次。
--    独立冻结请使用 §8.4.1；独立关闭请使用 §8.4.2，不得在本模板中执行独立关闭分支。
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

-- changed == 1；否则 ROLLBACK。RETURNING 得到 frozen_child_version 与 frozen_q，
-- 供本组合事务后续关闭步骤直接使用；不得依赖未执行的 UPDATE 返回旧版本。

-- 1b. 边冻结：与账户冻结同事务，目标状态由 FREEZE/EXPIRE/REVOKE 决定。
UPDATE allocation_edges
SET status = :target_frozen_edge_status, -- SUSPENDED / EXPIRED / REVOKED
    version = version + 1
WHERE edge_id = :edge_id
  AND child_allocation_id = :child
  AND parent_allocation_id = :parent
  AND version = :expected_edge_version
  AND status = 'ACTIVE'
  AND :target_frozen_edge_status IN ('SUSPENDED', 'EXPIRED', 'REVOKED')
RETURNING version AS frozen_edge_version;

-- changed == 1；否则 ROLLBACK。账户已 CAS 而边 CAS 失败也必须整体回滚。

-- 2. source FREEZE 事件追加：组合路径的第一个事件。
--    canonical_payload 必须显式写入：
--      operation_fields.payer_account_id = :child
--      operation_fields.receiver_account_id = :parent
--      edge.edge_id = :edge_id
--      edge.child_allocation_id = :child
--      edge.parent_allocation_id = :parent
--      edge.new_status = :target_frozen_edge_status
--      expected_versions.accounts[child] = :expected_child_version
--      new_versions.accounts[child] = :frozen_child_version
--      expected_versions.edges[edge_id] = :expected_edge_version
--      new_versions.edges[edge_id] = :frozen_edge_version
--      prev_event_digest = :ledger_tail_before_txn
INSERT INTO allocation_events (
  event_id, schema_version, canonicalization_version, canonical_payload,
  event_type, payload_digest, affected_accounts, amount,
  expected_versions, new_versions, before_commits, after_commits,
  epoch, prev_event_digest, event_digest, ledger_signature
) VALUES (
  :source_freeze_event_id, :schema_version, :canonicalization_version, :freeze_canonical_payload_blob,
  'FREEZE', :freeze_payload_digest, :freeze_affected_accounts_json, :expected_freeze_amount,
  :freeze_expected_versions_json, :freeze_new_versions_json,
  :freeze_before_commits_json, :freeze_after_commits_json,
  :epoch, :ledger_tail_before_txn, :source_freeze_event_digest, :freeze_ledger_signature
);

-- 事件 id 唯一约束、摘要计算与 payload 规范化全部成功；否则 ROLLBACK。

-- 2b. source 锚点同事务自检。
SELECT schema_version, canonicalization_version, canonical_payload,
       payload_digest, event_digest, event_type
FROM allocation_events
WHERE event_id = :source_freeze_event_id;

-- 必须验证：event_type='FREEZE'；UTF-8 与规范化格式有效；重算 payload_digest
-- 与 event_digest 均一致；edge.child/parent/edge_id 绑定本事务的 :child/:parent/:edge_id；
-- new_versions.accounts[child] = :frozen_child_version；
-- new_versions.edges[edge_id] = :frozen_edge_version。
-- 任一步失败：ROLLBACK + REJECT_SOURCE_FREEZE_CREDENTIAL。
-- 此处得到或复核的 :source_freeze_event_digest 是后续事件链的唯一付款锚点摘要。

-- 3. 接收方状态读取与互斥分支准备。
SELECT version, status
FROM allocation_accounts
WHERE allocation_id = :parent;

-- 记当前行为 :current_parent_version 与 :parent_status。

IF :parent_status = 'ACTIVE' THEN
  -- 分支 A：ACTIVE 接收方不验证 receiver 锚点。
  -- :receiver_freeze_event_id 必须为 NULL；非 NULL 则 ROLLBACK + REJECT_RECEIVER_ANCHOR_NOT_ALLOWED。
  -- 不执行 receiver 冻结凭据查询、不执行 receiver 续接链查询、不执行 F->Q、不写 inflow。
  SET :receiver_expected_version = :current_parent_version;
  SET :effective_receiver_freeze_event_id = NULL;

ELSEIF :parent_status = 'FROZEN' THEN
  -- 分支 B：FROZEN 接收方必须验证两个不同锚点。
  -- :receiver_freeze_event_id 不得为 NULL，且不得等于 :source_freeze_event_id；
  -- 否则 ROLLBACK + REJECT_RECEIVER_FREEZE_CREDENTIAL。
  -- 按 §8.4.2 的“接收账户 receiver 冻结凭据验证”与“冻结后账户版本处理”执行：
  --   1. 事件存在且 event_type IN ('FREEZE','EXPIRE','REVOKE')；
  --   2. canonical_payload 为合法 UTF-8 且符合 canonicalization_version；
  --   3. 重算 payload_digest 与 event_digest 均与存储值一致；
  --   4. edge.child_allocation_id = :parent（receiver 锚点绑定接收账户自身）；
  --   5. edge.new_status IN ('SUSPENDED','EXPIRED','REVOKED')，
  --      edge.new_edge_version 等于当前接收账户冻结边版本，closed_version IS NULL；
  --   6. new_versions.accounts[parent] = :receiver_freeze_account_version；
  --   7. 当前接收账户版本等于该版本，或具备按 :receiver_freeze_event_id + :parent
  --      查询得到的连续 FREEZE_RECLAIM_INFLOW 版本链。
  -- 任一步失败：ROLLBACK + REJECT_RECEIVER_FREEZE_CREDENTIAL。
  SET :receiver_expected_version = :receiver_chain_expected_version;
  SET :effective_receiver_freeze_event_id = :receiver_freeze_event_id;

ELSE
  ROLLBACK; -- 非 ACTIVE/FROZEN 接收方状态不允许。
END IF;

-- 4. 接收账户入账：两个分支使用各自的 receiver_expected_version。
UPDATE allocation_accounts
SET L = L - :r,
    F = F + :r,
    version = version + 1,
    state_commit = :new_parent_credit_commit
WHERE allocation_id = :parent
  AND version = :receiver_expected_version
  AND status IN ('ACTIVE', 'FROZEN')
  AND L >= :r
RETURNING version AS parent_credit_version, status AS parent_status_after_credit;

-- changed == 1；否则 ROLLBACK。接受账户只增 F，R 不变。
-- parent_status_after_credit 必须与上一步分支一致，否则 ROLLBACK。

-- 5. FROZEN 分支：F->Q 与 FREEZE_RECLAIM_INFLOW 事件，恰好各一次。
IF :parent_status = 'FROZEN' THEN
  UPDATE allocation_accounts
  SET F = F - :r,
      Q = Q + :r,
      version = version + 1,
      state_commit = :new_parent_refrozen_commit
  WHERE allocation_id = :parent
    AND version = :parent_credit_version
    AND status = 'FROZEN'
    AND F = :r;
  -- changed == 1；否则 ROLLBACK。ACTIVE 分支绝不执行本 UPDATE。
  SET :parent_final_version = :parent_credit_version + 1;
  SET :parent_final_commit = :new_parent_refrozen_commit;

  -- FREEZE_RECLAIM_INFLOW 事件必须同时写入：
  --   source_freeze_event_id = :source_freeze_event_id
  --   receiver_freeze_event_id = :receiver_freeze_event_id
  --   operation_fields.reclaim_operation_id
  --   operation_fields.payer_account_id = :child
  --   operation_fields.receiver_account_id = :parent
  --   operation_fields.receiver_frozen_edge_id / receiver_frozen_edge_version 取自 receiver 锚点
  --   edge.edge_id = :edge_id
  --   amount = :r
  --   expected_versions.accounts[parent] = :parent_credit_version
  --   new_versions.accounts[parent] = :parent_credit_version+1
  --   before_commits/after_commits 对应两次 state_commit
  --   affected_accounts = [:child, :parent]，但不得据此推断账户角色。
  -- 本事件的 prev_event_digest 固定为 :source_freeze_event_digest。
  INSERT INTO allocation_events (
    event_id, schema_version, canonicalization_version, canonical_payload,
    event_type, payload_digest, affected_accounts, amount,
    expected_versions, new_versions, before_commits, after_commits,
    epoch, prev_event_digest, event_digest, ledger_signature
  ) VALUES (
    :inflow_event_id, :schema_version, :canonicalization_version, :inflow_canonical_payload_blob,
    'FREEZE_RECLAIM_INFLOW', :inflow_payload_digest, :inflow_affected_accounts_json, :r,
    :inflow_expected_versions_json, :inflow_new_versions_json,
    :inflow_before_commits_json, :inflow_after_commits_json,
    :epoch, :source_freeze_event_digest, :inflow_event_digest, :inflow_ledger_signature
  );
  -- changed == 1，事件唯一约束通过；否则 ROLLBACK。
  SET :close_prev_event_digest = :inflow_event_digest;

ELSE
  -- 分支 A：ACTIVE 接收方不产生 inflow 事件，版本总增量 +1。
  SET :parent_final_version = :parent_credit_version;
  SET :parent_final_commit = :new_parent_credit_commit;
  SET :inflow_event_id = NULL;
  SET :inflow_event_digest = NULL;
  SET :close_prev_event_digest = :source_freeze_event_digest;
END IF;

-- 6. 付款账户关闭：使用本事务冻结后版本。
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

-- changed == 1；否则 ROLLBACK。Q > r 的部分回收不得提前 CLOSED。

-- 7. 边关闭：使用冻结后边版本，closed_version 等于关闭后 version。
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

-- changed == 1；且 closed_edge_version == returned_closed_version；否则 ROLLBACK。

-- 8. CLOSE_RECLAIM 事件追加：组合路径最后一个事件。
--    canonical_payload 必须含：
--      source_freeze_event_id = :source_freeze_event_id
--      effective_receiver_freeze_event_id（ACTIVE 分支为 null，FROZEN 分支为 :receiver_freeze_event_id）
--      operation_fields.payer_account_id / receiver_account_id / reclaim_operation_id
--      付款账户关闭前后版本、接收账户最终版本 :parent_final_version
--      边冻结版本与关闭版本、closed_version
--      FROZEN 分支还须含 inflow_event_id 与 inflow_event_digest。
--    ACTIVE 分支 prev_event_digest = :source_freeze_event_digest。
--    FROZEN 分支 prev_event_digest = :inflow_event_digest。
INSERT INTO allocation_events (
  event_id, schema_version, canonicalization_version, canonical_payload,
  event_type, payload_digest, affected_accounts, amount,
  expected_versions, new_versions, before_commits, after_commits,
  epoch, prev_event_digest, event_digest, ledger_signature
) VALUES (
  :close_event_id, :schema_version, :canonicalization_version, :close_canonical_payload_blob,
  'CLOSE_RECLAIM', :close_payload_digest, :close_affected_accounts_json, :r,
  :close_expected_versions_json, :close_new_versions_json,
  :close_before_commits_json, :close_after_commits_json,
  :epoch, :close_prev_event_digest, :close_event_digest, :close_ledger_signature
);

-- 所有 UPDATE/INSERT 的 changed、摘要、唯一约束与 closed_version 校验成功才 COMMIT；
-- 任一步失败整体 ROLLBACK，账户、边、事件不留下部分可见状态。
COMMIT;
```

事件链与分支对应表：

| 接收方状态 | 第 1 个事件 | 第 2 个事件 | 第 3 个事件 | `CLOSE_RECLAIM.prev_event_digest` |
|---|---|---|---|---|
| `ACTIVE` | `FREEZE` | 无 | `CLOSE_RECLAIM` | `source_freeze_event_digest` |
| `FROZEN` | `FREEZE` | `FREEZE_RECLAIM_INFLOW` | `CLOSE_RECLAIM` | `inflow_event_digest` |

约束说明：

1. `ACTIVE → FROZEN` 与 `F -= f, Q += f` 在同一条账户 UPDATE 中完成，版本 `v_c→v_c+1`；边 `ACTIVE → SUSPENDED/EXPIRED/REVOKED` 在同事务 CAS，`edge_v→edge_v+1`；
2. `source FREEZE` 事件必须在本组合事务中第一个追加，且必须先于任何 `FREEZE_RECLAIM_INFLOW` 与 `CLOSE_RECLAIM`；其 `event_id` 即 `:source_freeze_event_id`；
3. `ACTIVE` 接收方：`:receiver_freeze_event_id` 必须为 `null`；不验证 receiver 锚点、不执行 receiver 续接链查询、不执行 `F→Q`、不写 `FREEZE_RECLAIM_INFLOW`；版本总增量 `+1`；
4. `FROZEN` 接收方：必须验证 `:receiver_freeze_event_id` 非空且不同于 `:source_freeze_event_id`；必须按 §8.4.2 完成 receiver 冻结凭据与 receiver 续接链验证；必须执行 `F→Q` 并写入恰好一条完整双锚点 `FREEZE_RECLAIM_INFLOW`；版本总增量 `+2`；
5. 付款账户 `FROZEN → CLOSED` 使用 `frozen_child_version`，边关闭使用 `frozen_edge_version`，二者都不能复用冻结前版本；
6. `closed_version` 必须等于关闭后的边 `version`，并由 `RETURNING` 校验；`r` 来自冻结后账户快照 `frozen_q`，且要求 `A-D-R=r`、`F=0`、`L=0`；`Q>r` 不得关闭；
7. 接收账户先 `L-=r,F+=r` 且 `R` 不变；若为 `FROZEN`，同事务 `F-=r,Q+=r,version++`，仍不修改 `R`；
8. 若接收账户原本 `FROZEN`，它向更上层回收时使用该账户自身的 `receiver_freeze_event_id` 续接链，而不是本次付款账户的 `source_freeze_event_id`；
9. 任一 UPDATE/INSERT 的 `changed != 1`、摘要或 payload 校验失败、唯一约束冲突、`closed_version` 不等、分支与状态不一致，都整体回滚；
10. 并发消费与冻结竞争同一账户版本；并发关闭竞争同一边版本；两者都只能有一个旧版本 CAS 成功。

若回收来自 `PENDING`，可直接以 `r=amount` 进入关闭路径；若来自已消费账户，`r=A_child-D_child-R_child` 且要求 `L_child=0`。从 `F` 扣减时必须写 `AND F >= :amount`；从 `Q` 回收时必须写 `AND Q = :r`。所有 UPDATE 均检查 `changed == 1`。

#### 8.4.1 FREEZE_FIRST_TIME：独立首次冻结路径

适用状态：账户 `ACTIVE`、边 `ACTIVE`。本事务只冻结，不执行 `CLOSE_RECLAIM`。

```sql
BEGIN IMMEDIATE;

-- 0. 对 :freeze_event_id 执行 §7.5 的 canonical payload 幂等预检查。

-- 1. 账户冻结 CAS。
--    原状态 ACTIVE；目标状态 FROZEN；expected version=:expected_child_version；
--    新 version=:expected_child_version+1；changed 必须为 1。
UPDATE allocation_accounts
SET F = F - :f,
    Q = Q + :f,
    version = version + 1,
    status = 'FROZEN',
    state_commit = :new_frozen_commit
WHERE allocation_id = :child
  AND version = :expected_child_version
  AND status = 'ACTIVE'
  AND F = :f
RETURNING version AS frozen_child_version, Q AS frozen_q;

-- 2. 边冻结 CAS。
--    原状态 ACTIVE；目标状态 SUSPENDED/EXPIRED/REVOKED；
--    expected version=:expected_edge_version；新 version=:expected_edge_version+1；changed 必须为 1。
UPDATE allocation_edges
SET status = :target_frozen_edge_status, -- SUSPENDED / EXPIRED / REVOKED
    version = version + 1
WHERE edge_id = :edge_id
  AND child_allocation_id = :child
  AND parent_allocation_id = :parent
  AND version = :expected_edge_version
  AND status = 'ACTIVE'
  AND :target_frozen_edge_status IN ('SUSPENDED', 'EXPIRED', 'REVOKED')
RETURNING version AS frozen_edge_version;

-- 3. 冻结事件 INSERT。canonical_payload 必须包含冻结后 account/edge 版本。
--    new_versions.accounts[child] = frozen_child_version；
--    edge.new_edge_version = frozen_edge_version；
--    edge.parent/child_allocation_id 必须与本事务绑定一致。
INSERT INTO allocation_events (
  event_id, schema_version, canonicalization_version, canonical_payload,
  event_type, payload_digest, affected_accounts, amount,
  expected_versions, new_versions, before_commits, after_commits,
  epoch, prev_event_digest, event_digest, ledger_signature
) VALUES (
  :freeze_event_id, :schema_version, :canonicalization_version, :freeze_canonical_payload_blob,
  :freeze_event_type, :freeze_payload_digest, :affected_accounts, :f,
  :expected_versions_json, :new_versions_json, :before_commits_json, :after_commits_json,
  :epoch, :prev_event_digest, :freeze_event_digest, :freeze_ledger_signature
);

-- 两条 UPDATE 与事件 INSERT 的 changed/约束全部成功才 COMMIT；任一失败 ROLLBACK。
COMMIT;
```

#### 8.4.2 CLOSE_AFTER_COMMITTED_FREEZE：冻结后独立关闭路径

适用状态：账户 `FROZEN`、边 `SUSPENDED/EXPIRED/REVOKED`。冻结已经由独立的 `FREEZE_FIRST_TIME` 事务提交；本事务绝不执行 `ACTIVE→FROZEN` 或 `ACTIVE→SUSPENDED/EXPIRED/REVOKED` UPDATE。

**双冻结锚点定义**

| 锚点 | 绑定账户 | 用途 | 允许为空 |
|---|---|---|---|
| `source_freeze_event_id` | 付款账户 `child` | 证明本次付款账户为何可以被关闭 | 否 |
| `receiver_freeze_event_id` | 接收账户 `parent` | 证明冻结接收账户的原始冻结状态，建立其冻结后版本续接链 | 仅 `ACTIVE` 接收方可为 `null` |

- 付款账户关闭只能使用 `source_freeze_event_id`；接收账户冻结续接只能使用 `receiver_freeze_event_id`。两者不得相同、不得互换，也不得通过 `affected_accounts` 数组位置推断。
- `FREEZE_RECLAIM_INFLOW` 同时写入两个锚点：`source_freeze_event_id` 表示本次回收的付款依据，`receiver_freeze_event_id` 表示该 inflow 应加入哪条冻结后版本链。
- 当接收账户后续自己成为付款账户时，它此前作为接收方的 `receiver_freeze_event_id` 续接链，成为它本次关闭的 `source_freeze_event_id` 续接链。

**付款账户 source 冻结凭据验证**

```sql
BEGIN IMMEDIATE;

SELECT schema_version, canonicalization_version, canonical_payload,
       payload_digest, event_digest, ledger_signature
FROM allocation_events
WHERE event_id = :source_freeze_event_id;
```

必须逐项验证：

1. 事件存在且 `event_type IN ('FREEZE','EXPIRE','REVOKE')`；
2. `canonical_payload` 为合法 UTF-8 且符合其 `canonicalization_version` 的规范化格式；
3. 从 `canonical_payload` 重算 `payload_digest`，与存储值一致；
4. 从 `payload_digest`、`prev_event_digest`、`event_id` 重算 `event_digest`，与存储值一致；验签密钥可用时验证 `ledger_signature`；
5. `edge.child_allocation_id = :child`、`edge.edge_id = :edge_id`、`edge.parent_allocation_id = :parent`；
6. `edge.new_status IN ('SUSPENDED','EXPIRED','REVOKED')`；
7. `edge.new_edge_version` 等于当前边 `version`，且 `closed_version IS NULL`；
8. `new_versions.accounts[child]` 等于付款账户冻结后写入的版本 `source_freeze_account_version`；
9. `:source_freeze_event_id != :receiver_freeze_event_id`（当接收方为 `FROZEN` 时）。

任一步失败：`ROLLBACK + REJECT_SOURCE_FREEZE_CREDENTIAL`。

**接收账户 receiver 冻结凭据验证（仅 FROZEN 分支）**

```sql
SELECT schema_version, canonicalization_version, canonical_payload,
       payload_digest, event_digest, ledger_signature
FROM allocation_events
WHERE event_id = :receiver_freeze_event_id;
```

必须逐项验证：

1. 事件存在且 `event_type IN ('FREEZE','EXPIRE','REVOKE')`；
2. `canonical_payload` 为合法 UTF-8 且符合其 `canonicalization_version` 的规范化格式；
3. 从 `canonical_payload` 重算 `payload_digest`，与存储值一致；
4. 从 `payload_digest`、`prev_event_digest`、`event_id` 重算 `event_digest`，与存储值一致；验签密钥可用时验证 `ledger_signature`；
5. `edge.child_allocation_id = :parent`，即该冻结事件绑定当前接收账户；
6. `edge.new_status IN ('SUSPENDED','EXPIRED','REVOKED')`，且 `edge.new_edge_version` 等于接收账户自身冻结边当前 `version`、`closed_version IS NULL`；
7. `new_versions.accounts[parent]` 给出接收账户冻结后版本 `receiver_freeze_account_version`；
8. 当前接收账户状态为 `FROZEN`，`:receiver_freeze_event_id IS NOT NULL`，且 `:receiver_freeze_event_id != :source_freeze_event_id`；
9. 当前接收账户版本 `current_parent_version` 等于 `receiver_freeze_account_version`，或具备下述连续续接链。

任一步失败：`ROLLBACK + REJECT_RECEIVER_FREEZE_CREDENTIAL`。`ACTIVE` 接收方不执行本验证，且 `receiver_freeze_event_id` 必须为 `null`。

**冻结后账户版本处理**

付款账户与接收账户分别维护自己的冻结后版本链，禁止用一条链替代另一条链：

```text
付款账户链：
  anchor = source_freeze_event_id
  account = child
  closing_payer_version 必须来自该 anchor + child 的连续 FREEZE_RECLAIM_INFLOW 链

接收账户链：
  anchor = receiver_freeze_event_id
  account = parent
  receiver_expected_version 必须来自该 anchor + parent 的连续 FREEZE_RECLAIM_INFLOW 链
  仅当接收方为 FROZEN 时存在；ACTIVE 接收方直接使用当前版本
```

冻结后状态机只允许一种合法续接：

```text
FREEZE_RECLAIM_INFLOW
  前提：账户已 FROZEN，事件的 receiver_freeze_event_id 指向该账户原始冻结事件
  效果：账户 F-=r, Q+=r, version+=1，status 保持 FROZEN，接收账户自身冻结边版本不变
  约束：每次续接必须追加 canonical payload、payload_digest、event_digest 均有效的事件
```

其他更新——`CONSUME`、`RESERVE`、`REDELEGATE`、`CANCEL_PENDING`、第二次 `FREEZE/EXPIRE/REVOKE`、无事件版本推进、直接改写 `state_commit`——均使对应冻结凭据失效，关闭必须拒绝。

账户版本选择规则：

```text
source_freeze_account_version = source_freeze_payload.new_versions.accounts[child]
current_child_version = allocation_accounts.version（付款账户当前行）

若 current_child_version == source_freeze_account_version：
    closing_payer_version = source_freeze_account_version
否则：
    必须存在从 source_freeze_account_version+1 到 current_child_version 的连续
    FREEZE_RECLAIM_INFLOW 事件链；每条事件的 receiver_freeze_event_id
    均等于 :source_freeze_event_id、receiver_account_id 均等于 :child、
    摘要有效、expected_versions.accounts[child] 与
    new_versions.accounts[child] 连起来恰好每次 +2、receiver 冻结边版本不变；
    全部成立则 closing_payer_version = current_child_version，
    否则 ROLLBACK + REJECT_STALE_SOURCE_FREEZE_CREDENTIAL。

receiver_freeze_account_version = receiver_freeze_payload.new_versions.accounts[parent]
current_parent_version = allocation_accounts.version（接收账户当前行）

若接收方 ACTIVE：
    receiver_expected_version = current_parent_version，无需 receiver anchor
若接收方 FROZEN 且 current_parent_version == receiver_freeze_account_version：
    receiver_expected_version = receiver_freeze_account_version
否则：
    必须存在从 receiver_freeze_account_version+1 到 current_parent_version 的连续
    FREEZE_RECLAIM_INFLOW 事件链；每条事件的 receiver_freeze_event_id
    均等于 :receiver_freeze_event_id、receiver_account_id 均等于 :parent、
    摘要有效、expected_versions.accounts[parent] 与
    new_versions.accounts[parent] 连起来恰好每次 +2、receiver 冻结边版本不变；
    全部成立则 receiver_expected_version = current_parent_version，
    否则 ROLLBACK + REJECT_STALE_RECEIVER_FREEZE_CREDENTIAL。
```

对应的续接链检查分两条 SQL：

```sql
-- 付款账户链：按 source anchor 与显式 child 角色筛选。
SELECT event_id, canonical_payload, payload_digest, event_digest
FROM allocation_events
WHERE event_type = 'FREEZE_RECLAIM_INFLOW'
  AND json_extract(CAST(canonical_payload AS TEXT),
                   '$.receiver_freeze_event_id') = :source_freeze_event_id
  AND json_extract(CAST(canonical_payload AS TEXT),
                   '$.operation_fields.receiver_account_id') = :child;

-- 接收账户链：按 receiver anchor 与显式 receiver 角色筛选。
SELECT event_id, canonical_payload, payload_digest, event_digest
FROM allocation_events
WHERE event_type = 'FREEZE_RECLAIM_INFLOW'
  AND json_extract(CAST(canonical_payload AS TEXT),
                   '$.receiver_freeze_event_id') = :receiver_freeze_event_id
  AND json_extract(CAST(canonical_payload AS TEXT),
                   '$.operation_fields.receiver_account_id') = :parent;
```

```text
步骤 2：两条链分别逐条验证 payload_text 为 UTF-8、已规范化、摘要有效；
每条 FREEZE_RECLAIM_INFLOW 同时贡献两个版本：
expected_versions.accounts[<account>]（入账后版本）与
new_versions.accounts[<account>]（重新冻结后版本）；
将两条链各自这两个版本都转换为整数并按升序排列，
检查是否形成从 anchor_version+1 到 current_version 的无缺口、无重复连续序列；
每条事件的 operation_fields.receiver_frozen_edge_id 与
receiver_frozen_edge_version 必须等于锚点冻结事件的 edge.edge_id 与
edge.new_edge_version，且 affected_accounts 必须等于
[operation_fields.payer_account_id, operation_fields.receiver_account_id]。
```

禁止直接对 BLOB 使用 JSON 函数、禁止用字符串字典序比较版本号，也禁止使用 `affected_accounts[0]` 隐式代表付款账户或接收账户。

**关闭事务**

```sql
-- 1. 付款账户关闭 CAS。
--    原状态 FROZEN；目标状态 CLOSED；expected version=:closing_payer_version；
--    新 version=:closing_payer_version+1；changed 必须为 1。
UPDATE allocation_accounts
SET Q = Q - :r,
    R = R + :r,
    version = version + 1,
    status = 'CLOSED',
    state_commit = :new_child_closed_commit
WHERE allocation_id = :child
  AND version = :closing_payer_version
  AND status = 'FROZEN'
  AND L = 0
  AND F = 0
  AND Q = :r
  AND A - D - R = :r;

-- 2. 接收账户入账 CAS。原状态 ACTIVE/FROZEN；目标状态保持；
--    expected version=:receiver_expected_version；新 version=+1；changed 必须为 1。
UPDATE allocation_accounts
SET L = L - :r,
    F = F + :r,
    version = version + 1,
    state_commit = :new_parent_credit_commit
WHERE allocation_id = :parent
  AND version = :receiver_expected_version
  AND status IN ('ACTIVE', 'FROZEN')
  AND L >= :r
RETURNING version AS parent_credit_version, status AS parent_status;

-- changed == 1；否则 ROLLBACK。后续必须按 parent_status 走互斥分支。

IF parent_status = 'ACTIVE' THEN
  -- 分支 A：ACTIVE 接收方不要求 receiver freeze anchor。
  -- 不执行 F->Q，不产生 FREEZE_RECLAIM_INFLOW。
  -- 接收账户最终版本 = parent_credit_version，版本总增量 +1。
  SET :parent_final_version = :parent_credit_version;
  SET :parent_final_commit = :new_parent_credit_commit;
  SET :inflow_event_id = NULL;
  SET :inflow_event_digest = NULL;
  SET :effective_receiver_freeze_event_id = NULL;

ELSEIF parent_status = 'FROZEN' THEN
  -- 分支 B：前置条件 :receiver_freeze_event_id IS NOT NULL，
  -- 已完成 receiver 冻结凭据与 receiver 续接链验证，且与 source anchor 不同。
  -- FROZEN 接收方必须执行 F->Q。
  -- 原状态 FROZEN；目标状态 FROZEN；expected version=:parent_credit_version；
  -- 新 version=:parent_credit_version+1；changed 必须为 1。
  UPDATE allocation_accounts
  SET F = F - :r,
      Q = Q + :r,
      version = version + 1,
      state_commit = :new_parent_refrozen_commit
  WHERE allocation_id = :parent
    AND version = :parent_credit_version
    AND status = 'FROZEN'
    AND F = :r;
  -- changed == 1；否则 ROLLBACK。ACTIVE 路径绝不执行本 UPDATE。
  SET :parent_final_version = :parent_credit_version + 1;
  SET :parent_final_commit = :new_parent_refrozen_commit;
  SET :effective_receiver_freeze_event_id = :receiver_freeze_event_id;

  -- 3. FREEZE_RECLAIM_INFLOW 事件 INSERT，仅 FROZEN 分支执行且恰好一条。
  --    canonical_payload 必须显式写入：
  --      source_freeze_event_id = :source_freeze_event_id
  --      receiver_freeze_event_id = :receiver_freeze_event_id
  --      operation_fields.reclaim_operation_id
  --      operation_fields.payer_account_id = :child
  --      operation_fields.receiver_account_id = :parent
  --      edge.edge_id = :edge_id
  --      amount = :r
  --      expected_versions.accounts[parent] = :parent_credit_version
  --      new_versions.accounts[parent] = :parent_credit_version+1
  --      before_commits/after_commits 对应两次 state_commit
  --      receiver_frozen_edge_id / receiver_frozen_edge_version 取自 receiver 锚点
  --      prev_event_digest = :inflow_prev_event_digest
  --    affected_accounts 必须等于 [:child, :parent]，但不得据此推断账户角色。
  INSERT INTO allocation_events (
    event_id, schema_version, canonicalization_version, canonical_payload,
    event_type, payload_digest, affected_accounts, amount,
    expected_versions, new_versions, before_commits, after_commits,
    epoch, prev_event_digest, event_digest, ledger_signature
  ) VALUES (
    :inflow_event_id, :schema_version, :canonicalization_version, :inflow_canonical_payload_blob,
    'FREEZE_RECLAIM_INFLOW', :inflow_payload_digest, :inflow_affected_accounts_json, :r,
    :inflow_expected_versions_json, :inflow_new_versions_json,
    :inflow_before_commits_json, :inflow_after_commits_json,
    :epoch, :inflow_prev_event_digest, :inflow_event_digest, :inflow_ledger_signature
  );
  -- changed == 1，事件唯一约束通过；否则 ROLLBACK。

ELSE
  ROLLBACK; -- 非 ACTIVE/FROZEN 接收方状态不允许。
END IF;

-- 4. 边关闭 CAS。原状态 SUSPENDED/EXPIRED/REVOKED；目标 CLOSED_RECLAIMED；
--    expected version=:frozen_edge_version；新 version=+1；changed 必须为 1。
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

-- 5. CLOSE_RECLAIM 事件 INSERT。
--    canonical_payload 必须含 source_freeze_event_id、
--    effective_receiver_freeze_event_id（ACTIVE 分支为 null）、
--    operation_fields.payer_account_id / receiver_account_id / reclaim_operation_id、
--    付款账户关闭前后版本、接收账户最终版本 (:parent_final_version)、
--    边冻结版本与关闭版本、closed_version；FROZEN 分支还须含
--    inflow_event_id 与 inflow_event_digest。
--    close_prev_event_digest：FROZEN 分支为 :inflow_event_digest，
--    ACTIVE 分支为事务开始前的最后事件摘要。
INSERT INTO allocation_events (
  event_id, schema_version, canonicalization_version, canonical_payload,
  event_type, payload_digest, affected_accounts, amount,
  expected_versions, new_versions, before_commits, after_commits,
  epoch, prev_event_digest, event_digest, ledger_signature
) VALUES (
  :close_event_id, :schema_version, :canonicalization_version, :close_canonical_payload_blob,
  'CLOSE_RECLAIM', :close_payload_digest, :close_affected_accounts_json, :r,
  :close_expected_versions_json, :close_new_versions_json,
  :close_before_commits_json, :close_after_commits_json,
  :epoch, :close_prev_event_digest, :close_event_digest, :close_ledger_signature
);

-- 所有 UPDATE changed == 1、SUM/摘要校验与唯一约束成功才 COMMIT；任一失败 ROLLBACK。
COMMIT;
```

分支一致性表：

| 接收方状态 | source 锚点 | receiver 锚点 | 入账 UPDATE | F→Q UPDATE | FREEZE_RECLAIM_INFLOW 事件 | 接收账户版本增量 |
|---|---|---|---|---|---|---|
| `ACTIVE` | 必须验证 | 必须为 `null` | 必须执行 | 不执行 | 不产生 | `+1` |
| `FROZEN` | 必须验证 | 必须验证且与 source 不同 | 必须执行 | 必须执行 | 必须产生且仅产生一条 | `+2` |

两条分支共享同一边关闭与 `CLOSE_RECLAIM` 事件追加流程；差异只在接收账户分支。两次账户 UPDATE 之间不提交事务，中间状态不可被其他事务观察。

`FREEZE_RECLAIM_INFLOW` 与 `CLOSE_RECLAIM` 的事件语义必须分开：前者表示冻结接收方把本次回收流入重新冻结，并明确加入接收账户自己的冻结后版本链；后者表示付款账户关闭、边关闭和父账户回收入账。幂等规则分别适用：

- 两个事件的 `event_id` 均为各自幂等键，主键唯一；
- 相同 `event_id` + 完全相同 canonical payload：返回原事件结果，不重复入账；
- 相同 `event_id` + 不同不可变字段：`REJECT_IDEMPOTENCY`；
- payload 或 digest 不一致：`STORAGE_INTEGRITY_ERROR`；
- 并发唯一约束冲突：重读原事件并完整比较，不得直接认定成功。

同一 `receiver_freeze_event_id`、同一 `receiver_account_id`、同一 `reclaim_operation_id` 只能产生一条有效 `FREEZE_RECLAIM_INFLOW`。采用唯一索引：

```sql
CREATE UNIQUE INDEX unique_reclaim_inflow_operation
ON allocation_events (
  json_extract(CAST(canonical_payload AS TEXT), '$.receiver_freeze_event_id'),
  json_extract(CAST(canonical_payload AS TEXT), '$.operation_fields.receiver_account_id'),
  json_extract(CAST(canonical_payload AS TEXT), '$.operation_fields.reclaim_operation_id')
)
WHERE event_type = 'FREEZE_RECLAIM_INFLOW';
```

其他数据库可用等价的生成列 + 唯一约束。若数据库不支持表达式索引，必须在同一事务中先插入 `reclaim_operation_claim(receiver_freeze_event_id, receiver_account_id, reclaim_operation_id)` 声明行（主键唯一），再写入续接事件；重复声明导致整体回滚。禁止再以 `affected_accounts[0]`、付款账户 ID 或 `source_freeze_event_id` 代替 receiver 唯一键。

旧冻结事件不能重放关闭另一个版本：`source_freeze_event_id` 绑定付款账户与关闭边，`receiver_freeze_event_id` 绑定接收账户自身的冻结后版本链，两个锚点分别写入事件；账户版本必须匹配或具备对应锚点的连续续接链，`edge.closed_version IS NULL` 与账户 `FROZEN` 状态共同构成防线。冻结事件缺失、摘要不匹配、对象绑定不匹配、锚点混用、版本不匹配或状态不允许时，一律拒绝关闭并整体回滚。

### 8.5 事务通用门禁

1. 同一事务覆盖账户更新、边状态与边版本、子账户创建/关闭、消费记录、事件追加；
2. 所有账户 expected version 与边 expected version 必须一次校验，任一失败整体回滚；
3. `operation_id`、`consumption_id`、`event_id`、`edge_id` 均使用唯一约束；`event_id` 冲突时必须先走 canonical payload 幂等分支；
4. 冲突重试必须重读 `state_commit` 并重新生成或失效旧 proof；
5. 事件签名不能替代 CAS；CAS 也不能替代事件链审计；
6. `CLOSE_RECLAIM` 与 `FREEZE_RECLAIM_INFLOW` 必须分别携带 `source_freeze_event_id` 与 FROZEN 分支的 `receiver_freeze_event_id`；续接链按锚点与显式账户角色查询，不得按 `affected_accounts` 数组位置推断。

---

## 9. ZKP 与状态服务的责任边界

| 责任 | ZKP 可承担 | 状态服务必须承担 |
|---|---|---|
| Scope 四维非扩张 | 是 | 否 |
| DelegationState 深度/expiry/policy/cost cap 转换 | 是 | 提供可信 epoch 与撤销状态 |
| 凭据承诺一致性 | 是 | 验签父签名与 Issuer attestation |
| 相对于某 `state_commit` 的 `Σ child_allocations <= F_parent` | 是 | 证明该 commit 为当前值并原子写入 |
| 子树消费传播 `D/L` | 可证明给定两个 commit 之间的局部更新关系 | 必须原子执行祖先传播与版本推进 |
| 并发冲突处理 | 否 | 是，CAS / 锁 / 冲突响应 |
| `F >= amount` 余额充足 | 可证明相对于承诺状态成立 | 必须在 UPDATE 中显式检查 |
| 撤销/过期后可消费性 | 可证明字段关系 | 提供可信 epoch 与状态发布 |
| 历史分配/消费/回收可重放 | 可证明事件摘要被绑定 | 维护追加事件链与签名 |
| 外部工具执行真实性 | 否 | 否，Receipt 也不是执行证明 |

不得把“证明通过”表述为“当前账本状态正确”；不得把 Allocation Ledger 原子性归因于 ZKP。

---

## 10. 审计复核：如何回答每一单位预算去了哪里

独立审计者按以下顺序重放：

1. 从 `ROOT_INIT` 找到初始 `A_root`；
2. 按 `event_id`/`prev_event_digest` 顺序重放所有 `AllocationEvent`；
3. 每个事件验证所有 expected version 与重放出的当前版本一致；
4. 每步验证受影响账户满足 `A = D + L + Q + F + R`；
5. 每个 `CONSUME` 验证 `operation_id` 唯一、`consumption_id` 存在且祖先传播完整；
6. 每个 `CLOSE_RECLAIM` 验证付款账户 `L=Q=F=0`、`r=A_payer-D_payer-R_payer`，并按 §7.4 校验付款方 `R+=r`、接收方入账且 `R` 不变；同时验证边从 `SUSPENDED/EXPIRED/REVOKED` 进入 `CLOSED_RECLAIMED`、边版本递增一次且 `closed_version` 等于关闭后版本；若接收方原本 `FROZEN`，验证同事务 `FREEZE_RECLAIM_INFLOW` 与其版本递增；
7. 全局验证：
   ```text
   A_root = D_root + Σ_v (F_v + Q_v)
   ```
   且每个 `R_v` 只对应其直接父账户的一次 `F` 增加，不累计到父账户 `R`，也不在全局式中重复计入；
8. 对任意 `allocation_id`，输出其原始 `A`、自身/后代消费 `D`、仍在外层子树的净额 `L`、冻结 `Q`、自由 `F`、自身向直接父账户的回收流出 `R`，并单独列示来自子账户的回收流入。

若以上任一步失败，账本不得被称为“层级守恒”。

---

## 11. 待 P2.5.1-B 明确

1. `state_commit`/`allocation_state_commit` 的 Poseidon 域分隔与字段顺序：`B.1_CONTRACT_FROZEN`，见 `P2_5_1_B_1_STATE_COMMITMENT_CONTRACT.md`；本项仅冻结编码契约，真实数据库列与 Groth16 gadget 实现仍待后续阶段；
2. `D`/`L` 祖先传播的电路内可证明粒度：`B.2_GRANULARITY_FROZEN`；独立审查边界由 `B.2.1_ANCHOR_AND_INTEGER_BOUNDARY_CORRECTED` 收紧，采用 `R_h^+ = 全路径私有 witness + 逐边局部关系约束 + 已认证快照锚点 + ID 两两不同 + 整数下界/范围`，见 `P2_5_1_B_2_ANCESTOR_PROPAGATION_PROOF_GRANULARITY.md` 与 `P2_5_1_B_2_1_INDEPENDENT_REVIEW_CORRECTIONS.md`；B.2.2 进一步用 `B.2.2_AUTHENTICATED_STATE_ROOT_UPDATE_BOUNDARY_CORRECTED` 冻结 key-indexed SMT 唯一键、`R_state' = BatchUpdateRoot(R_state, Updates)` 与锚点/公开输入绑定，见 `P2_5_1_B_2_2_AUTHENTICATED_STATE_ROOT_UPDATE.md`；完整路径不作为公开输入，`h_max`/padding、`PropagationAnchor` 精确字段与 Groth16 实现仍待 B.4/B.5 及后续阶段；
3. `Q` 与 `R` 是否需要独立公开承诺以平衡隐私与审计；
4. `allocation_closure` 的维护责任与深度上限；
5. `operation_id`、`consumption_id`、Receipt、Journal 事件的精确绑定字段；
6. 冻结级联在多父 Joint Action 扩展下的语义；
7. 事件链 checkpoint 与抗回滚策略；当前 E0 仍不提供抗回滚全局防重放。

---

## 12. 本阶段结论

```text
P2_5_1_A_1_BUDGET_MODEL = CORRECTED (design only)

成立范围：
- 任意深度账户树；
- 分配、COMMIT、消费、再委托、冻结、过期、撤销、回收；
- B/C 并发分配与“B 已消费 30 / A 回收剩余”并发冲突；
- 手工可复核的账本不变量与审计重放。

不声称：
- 已实现 Allocation Ledger；
- 已实现电路或状态服务事务；
- ZKP 提供当前版本、原子性、全局防重放或外部执行真实性；
- 方案三单位级 provenance 已被采用；
- 形式化 soundness/ZK/匿名性或性能结论。
```
