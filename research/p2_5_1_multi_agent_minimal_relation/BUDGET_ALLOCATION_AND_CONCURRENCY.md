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
| `RESERVE(p→c,a)` | `p.status=ACTIVE`，`F_p>=a`，`v_p=expected` | `F_p-=a,L_p+=a,v_p++` | 祖先的 `A-D-R` 不变，不更新 | 创建 `c`: `A=a,Q=a,F=0,D=L=R=0`，边 `PENDING` | `REJECT_STATE`：版本冲突或 `F_p<a` |
| `COMMIT(c)` | 边 `PENDING`，凭证/Issuer/Scope 通过 | `Q_c-=a,F_c+=a,v_c++` | 无 | 边 `PENDING→COMMITTED`，账户 `ACTIVE` | 凭据或版本不满足 |
| `CANCEL_PENDING(c)` | 边 `PENDING`，无执行记录 | `Q_c-=a,R_c+=a,v_c++`；父 `L_p-=a,F_p+=a,v_p++` | 祖先不变 | 边 `PENDING→CLOSED_RECLAIMED` | 已 COMMIT 或版本冲突 |
| `CONSUME(c,x,operation_id)` | `c.status=ACTIVE`，`F_c>=x`，`x<=single_op_cost_cap_c`，`operation_id` 未用，版本当前 | `F_c-=x,C_c+=x,D_c+=x,v_c++` | 每个祖先 `D_a+=x,L_a-=x,v_a++` 且 `L_a>=x` | 边剩余额减少；写入唯一 `ConsumptionRecord` | `REJECT_STATE` 或 `REJECT_BINDING` |
| `REDELEGATE(c→g,a)` | 等价于 `RESERVE`，父为 `c` | `F_c-=a,L_c+=a`；创建/扩展 `g` | `c` 的祖先不变，因为 `A_c-D_c-R_c` 未变 | 子节点边 `PENDING` | `F_c<a` 或版本冲突 |
| `FREEZE(c)` | 边 `COMMITTED/ACTIVE`，收到可信挂起；若已 `FROZEN` 必须有匹配 freeze event 才幂等跳过 | 同一 UPDATE 执行 `F_c-=f,Q_c+=f,status=FROZEN,v_c++`；若 `L_c>0`，账户虽为 `FROZEN` 但不能进入 `CLOSE_RECLAIM`，必须先递归处理后代 | 祖先 `D/L` 不变 | 账户 `FROZEN`，边 `SUSPENDED` | 版本冲突、重复冻结无匹配事件或部分冻结失败均回滚 |
| `EXPIRE(c)` | `epoch>expiry_c` 且可信 epoch | 同 `FREEZE`，并禁止新 `CONSUME`/`REDELEGATE` | 祖先 `D/L` 不变 | 边 `EXPIRED`，账户 `FROZEN` | epoch 不可信或版本冲突 |
| `REVOKE(c)` | 父/凭证/Issuer 撤销生效 | 同 `FREEZE` | 祖先 `D/L` 不变 | 边 `REVOKED`，账户 `FROZEN` | 撤销未生效或版本冲突 |
| `CLOSE_RECLAIM(c→p)` | 付款账户已 `FROZEN`，`L_c=0`、`F_c=0`、`Q_c=A_c-D_c-R_c=r`；接收账户为 `ACTIVE` 或 `FROZEN`；边未 `CLOSED_RECLAIMED` | 使用最新冻结后版本：`Q_c-=r,R_c+=r,status=CLOSED,v_c++` | 接收账户先 `L_p-=r,F_p+=r,v_p++`；若接收账户原本 `FROZEN`，同事务再执行 `F_p-=r,Q_p+=r,v_p++`，其 `R_p` 不变；祖先不变 | 边 `CLOSED_RECLAIMED` | `L_c>0`、`Q_c≠r`、版本冲突、重复 event_id 均回滚 |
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
  status               TEXT NOT NULL, -- PENDING/COMMITTED/ACTIVE/SUSPENDED/EXPIRED/REVOKED/CLOSED_RECLAIMED
  expected_version     INTEGER NOT NULL,
  closed_version       INTEGER,
  credential_commit    TEXT NOT NULL,
  delegation_commit    TEXT NOT NULL,
  created_epoch        INTEGER NOT NULL,
  closed_epoch         INTEGER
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
  event_id             TEXT PRIMARY KEY,
  event_type           TEXT NOT NULL, -- ROOT_INIT/RESERVE/COMMIT/CANCEL_PENDING/
                                      -- CONSUME/REDELEGATE/FREEZE/EXPIRE/REVOKE/
                                      -- CLOSE_RECLAIM/FREEZE_RECLAIM_INFLOW/REJECT_STALE
  affected_accounts    TEXT NOT NULL, -- canonical JSON array
  amount               INTEGER NOT NULL CHECK (amount >= 0),
  expected_versions    TEXT NOT NULL, -- canonical JSON map
  new_versions         TEXT NOT NULL,
  before_commits       TEXT NOT NULL,
  after_commits        TEXT NOT NULL,
  consumption_id       TEXT,
  operation_id         TEXT,
  credential_commit    TEXT,
  reason_code          TEXT,
  epoch                INTEGER NOT NULL,
  prev_event_digest    TEXT NOT NULL,
  event_digest         TEXT NOT NULL,
  ledger_signature     TEXT NOT NULL
);
```

事件链只提供可重放审计，不提供并发顺序保证；顺序由事务与版本 CAS 决定。

对 `CLOSE_RECLAIM`，现有字段已经足以无歧义重放，不增加新的数据库列。约定如下：

- `event_type = CLOSE_RECLAIM` 时，`affected_accounts` 的 canonical JSON 数组顺序固定为 `[payer_account, receiver_account]`，即付款账户在前、接收账户在后；
- `amount = reclaim_event_amount = r`，是这一次回收事件的金额，不等于任何账户的累计 `R`；
- `account_reclaimed_outflow` 是重放时付款账户 `R` 的增量，必须等于 `r`；
- `child_reclaim_inflow` 是 `CLOSE_RECLAIM` 的父账户入账动作，接收账户 `F` 在该 UPDATE 中增加 `r`，但 `R` 的增量必须为 `0`；若接收账户原本为 `FROZEN`，同事务 `FREEZE_RECLAIM_INFLOW` 立即把这笔 `F` 转入 `Q`，因此事务后快照的 `F` 增量是 `0`、`Q` 增量是 `r`；
- 历史累计事件金额只能由事件表求和得出，不得写回账户 `R` 或覆盖状态快照；
- `event_id` 是回收幂等键，加上边状态 `CLOSED_RECLAIMED` 与版本 CAS，保证同一回收事件只能成功一次；重试若发现相同 `event_id` 或边已关闭，必须返回原结果或 `REJECT_STATE`，不得再次增加父账户 `F`。

重放校验规则：

```text
payer = affected_accounts[0]
receiver = affected_accounts[1]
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
  同一事务存在 event_type='FREEZE_RECLAIM_INFLOW'、amount=r 的事件
```

这套约定明确区分了“账户自身回收流出”和“子账户回收流入”，避免把 `R_child` 聚合进 `R_parent`。

### 7.5 祖先索引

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

INSERT INTO allocation_edges (...) VALUES (...);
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

只在第一条 UPDATE 补 `status='FROZEN'` 不够。冻结后的版本必须成为回收 UPDATE 的显式输入，且冻结、回收、父账户入账、边关闭和事件追加必须同事务成功或整体回滚。

```sql
BEGIN IMMEDIATE;

-- 0. 幂等预检查（读只用于分支判断，不作为状态修改依据）。
-- 若 close_event_id 已存在且 after_commits 与提交结果一致：COMMIT(no-op) 并返回原事件结果。
-- 若 close_event_id 已存在但内容不一致：ROLLBACK + REJECT_IDEMPOTENCY。
-- 若 child.status='CLOSED' 或 edge.status='CLOSED_RECLAIMED'：返回原结果或 REJECT_STATE；禁止再次入账。

-- 1. 冻结：仅 ACTIVE 路径执行一次；FROZEN 且存在匹配 freeze event 时跳过。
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

-- changed == 1；frozen_child_version 与 frozen_q 由 RETURNING 取得。
-- 若跳过冻结（已 FROZEN 且幂等匹配），frozen_child_version = 当前 version，frozen_q = 当前 Q。
-- 若有后代，必须在同一事务内按 allocation_closure 级联冻结；任一 changed != 1 则 ROLLBACK。

-- 2. 完整回收金额以冻结后快照为准。
--    r 必须等于冻结后的 frozen_q，且 child.F=0、L=0。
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

-- changed == 1；否则 ROLLBACK。Q > r 的部分回收在此失败，不会提前 CLOSED。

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

-- changed == 1；否则 ROLLBACK。接收方只增 F，R 不变。
-- 若 parent_status='FROZEN'，同事务把这笔流入冻结，避免冻结账户留下可消费 F：
UPDATE allocation_accounts
SET F = F - :r,
    Q = Q + :r,
    version = version + 1,
    state_commit = :new_parent_refrozen_commit
WHERE allocation_id = :parent
  AND version = :parent_credit_version
  AND status = 'FROZEN'
  AND F = :r;

-- ACTIVE 接收方跳过本 UPDATE；FROZEN 接收方 changed 必须为 1。

UPDATE allocation_edges
SET status = 'CLOSED_RECLAIMED',
    closed_version = version + 1
WHERE edge_id = :edge_id
  AND child_allocation_id = :child
  AND parent_allocation_id = :parent
  AND status IN ('SUSPENDED', 'EXPIRED', 'REVOKED')
  AND closed_version IS NULL;

-- changed == 1；否则 ROLLBACK。CLOSED_RECLAIMED 边不得再次回收。

INSERT INTO allocation_events (...) VALUES (... :freeze_event_id ...);
INSERT INTO allocation_events (...) VALUES (... :close_event_id ...);
-- 若接收账户原本为 FROZEN，追加同一事务内的冻结流入事件：
INSERT INTO allocation_events (...) VALUES (... :inflow_freeze_event_id ...);

-- 所有 INSERT 的 event_id 都必须 changed == 1；冲突则 ROLLBACK。
-- ACTIVE 接收方不写 inflow_freeze_event_id；FROZEN 接收方必须写。
COMMIT;
```

约束说明：

1. `ACTIVE → FROZEN` 与 `F -= f, Q += f` 在同一条 UPDATE 中完成，版本从 `v_c` 推进到 `v_c+1`；
2. `FROZEN → CLOSED` 使用 `RETURNING` 得到的 `frozen_child_version`，不能复用冻结前的 `expected_child_version`；
3. `r` 来自冻结后快照 `frozen_q`，并要求 `A-D-R=r`、`F=0`、`L=0`；因此 `Q>r` 的部分回收不能关闭账户；
4. 接收账户先只执行 `L-=r, F+=r`，不修改 `R`；若接收账户原本 `FROZEN`，同事务追加 `FREEZE_RECLAIM_INFLOW` 把 `F` 全额转入 `Q` 并再次推进版本，仍不修改 `R`；付款账户只执行 `Q-=r, R+=r`，不修改接收账户 `F`；
5. 冻结事件与回收事件使用不同 `event_id`；重复冻结只有在存在匹配 freeze event 时才是 no-op；
6. 任一 UPDATE/INSERT 的 `changed != 1` 都整体回滚，不产生部分冻结、部分入账或部分事件；
7. 并发消费与冻结竞争同一 `expected_child_version`：消费先成功则冻结失败；冻结先成功则消费因 `status!='ACTIVE'` 或版本不符失败；
8. 若接收账户原本 `FROZEN`，它向更上层回收时必须使用 `FREEZE_RECLAIM_INFLOW` 后的版本；不得复用冻结前版本或父账户入账后的中间版本。

若回收来自 `PENDING`，可直接以 `r=amount` 进入关闭路径；若来自已消费账户，`r=A_child-D_child-R_child` 且要求 `L_child=0`。从 `F` 扣减时必须写 `AND F >= :amount`；从 `Q` 回收时必须写 `AND Q = :r` 以保证完整回收。所有 UPDATE 均检查 `changed == 1`。

### 8.5 事务通用门禁

1. 同一事务覆盖账户更新、子账户创建/关闭、边状态、消费记录、事件追加；
2. 所有 expected version 必须一次校验，任一失败整体回滚；
3. `operation_id`、`consumption_id`、`event_id`、`edge_id` 均使用唯一约束；
4. 冲突重试必须重读 `state_commit` 并重新生成或失效旧 proof；
5. 事件签名不能替代 CAS；CAS 也不能替代事件链审计。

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
6. 每个 `CLOSE_RECLAIM` 验证付款账户 `L=Q=F=0`、`r=A_payer-D_payer-R_payer`，并按 §7.4 校验付款方 `R+=r`、接收方入账且 `R` 不变；若接收方原本 `FROZEN`，同时验证同事务 `FREEZE_RECLAIM_INFLOW` 与其版本递增；
7. 全局验证：
   ```text
   A_root = D_root + Σ_v (F_v + Q_v)
   ```
   且每个 `R_v` 只对应其直接父账户的一次 `F` 增加，不累计到父账户 `R`，也不在全局式中重复计入；
8. 对任意 `allocation_id`，输出其原始 `A`、自身/后代消费 `D`、仍在外层子树的净额 `L`、冻结 `Q`、自由 `F`、自身向直接父账户的回收流出 `R`，并单独列示来自子账户的回收流入。

若以上任一步失败，账本不得被称为“层级守恒”。

---

## 11. 待 P2.5.1-B 明确

1. `state_commit`/`allocation_state_commit` 的 Poseidon 域分隔与字段顺序；
2. `D`/`L` 祖先传播的电路内可证明粒度：全路径承诺还是增量证明；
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
