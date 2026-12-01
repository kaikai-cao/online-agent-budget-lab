# P2_5_1_A_1_BUDGET_CONSERVATION_CORRECTION

| 项 | 内容 |
|---|---|
| 阶段 | P2.5.1-A.1 — Hierarchical Budget Conservation Correction |
| 基线提交 | `11f09acbc695f63a360c45425790b31b846cd0b` |
| 父级设计基线 | `f4c795a37d30abf99b4efd18171dbca77f879667` |
| 范围 | 仅修正层级预算守恒与 Allocation Ledger 记账语义 |
| 状态 | 研究设计修正，未写电路、未改实现、未跑实验 |

本报告是 P2.5.1-A.1 的主交付物。它不推翻 P2.5.1-A 已通过审查的身份认证、委托授权、Holder Binding、PoP、Scope 非扩张、Joint/Partition 区分与 O2 隔离决策；只修正预算从根 Agent 到任意深度子 Agent 的分配、消费、撤销、过期和回收记账模型。

---

## 1. 修正目标

用户给出的验收标准是：

> 无论 Agent 委托多少层、消费多少次、何时撤销，我们都能从账本中准确回答每一单位预算去了哪里。

据此，A.1 必须同时满足：

1. 子节点消费不会让父节点账本丢失消费归属；
2. 父节点回收不会把已消费额度再次收回；
3. 兄弟节点并发分配不会超额；
4. 子节点消费与父节点回收并发时不会双花；
5. 任意深度递归展开后，根节点预算能被完整 Partition；
6. 撤销/过期未消费部分只能通过版本化原子事件回到父节点；
7. 修正只发生在研究设计层，不引入新证明系统，不修改 O2。

---

## 2. 原模型根因

### 2.1 原式

P2.5.1-A 定义：

```text
A_i = U_i + L_i + F_i
```

其中 `U_i` 被定义为“本节点自身已实际消费”，`L_i` 同时包含“给子节点的分配”和“回收流程冻结额度”。

### 2.2 为什么断账

以 A→B→D 三层为例：

```text
A 给 B 100；B 消费 30；B 再给 D 40；D 消费 10。
```

原模型出现两难：

- 若 B 消费 30 后只写 `U_B=30`，A 的 `L_A` 仍是 100，A 的账本无法区分“B 未花的 70”和“B 已花的 30”；
- 若把 A 的 `L_A` 从 100 减到 70，却不增加 A 的子树消费，则 A 的方程变为 `100 = U_A 0 + L_A 70 + F_A 0`，少 30；
- 若把已消费的 30 写入 A 的 `U_A`，`U_A` 又不再是“本节点自身消费”，与原定义冲突。

因此根因不是“少写一个字段”，而是**自身消费与子树消费混用、原始分配额与净额 lien 混用、冻结与活跃锁定混用**。

### 2.3 并发层面的后果

原 CAS 只带 `version = expected_version`：

```sql
UPDATE allocation_accounts
SET F = F - :amount, L = L + :amount, version = version + 1
WHERE allocation_id = :parent AND version = :expected_version
```

版本检查只能说明没有别人改过该行，不能替代显式余额条件。若调用方基于旧余额生成请求，或消费/回收同时竞争同一余额，必须把 `F >= :amount` 写进 UPDATE，并用 `changed == 1` 确认。

---

## 3. 方案比较与选择

### 3.1 方案一：保留原始重载账户

```text
A_i = U_i + L_i + F_i
```

评价：

- 优点：字段少，一层静态分配直观；
- 限制：无法表达任意深度消费归属；`L_i` 语义 overloaded；撤销回收与并发消费会双花或丢账；
- 结论：**不采用**。

### 3.2 方案二：修正账户树 + 子树消费 + 净额 lien

```text
A_i = D_i + L_i + Q_i + F_i + R_i
L_i = Σ_{c ∈ children(i)} (A_c - D_c - R_c)
```

评价：

- 优点：保留现有“原子服务 + 版本 CAS + 追加事件链”结构；任意深度可回收；可回答每单位预算位置；
- 限制：需要祖先传播、冻结/回收状态与严格事务；
- 结论：**采用**。

### 3.3 方案三：单位级 provenance / UTXO 账本

每单位预算作为 token，带 owner 链与 `FREE/LOCKED/CONSUMED/RECLAIMED` 状态。

评价：

- 优点：审计能力最强，天然回答“每一单位在哪里”；
- 限制：状态数量随预算粒度增长；schema 与承诺成本更大；当前仓库无现成原语；
- 结论：**保留为未来强审计路线，不作为最小版**。

本阶段选择方案二，因为它只修正记账语义，不改变 P2.5.1-A 的身份、PoP、Scope 与证明系统边界。

---

## 4. 最终预算不变量

### 4.1 字段

| 字段 | 含义 |
|---|---|
| `A_i` | 父节点划入该账户的本金；根节点为初始授权预算 |
| `C_i` | 节点 i 自身从 `F_i` 消费的部分 |
| `D_i` | 子树消费，`D_i = C_i + Σ D_child` |
| `L_i` | 对子节点的净额 lien，`L_i = Σ(A_child-D_child-R_child)` |
| `Q_i` | 冻结待回收余额，包括 PENDING / EXPIRED / REVOKED / SUSPENDED |
| `F_i` | 当前可继续分配或消费的自由余额 |
| `R_i` | 账户 i 自身已返还给直接父账户的累计回收流出；接收方计入 `F_parent`，不累计到 `R_parent` |

### 4.2 单节点与递归守恒

```text
A_i = D_i + L_i + Q_i + F_i + R_i

A_i = D_i + Q_i + F_i + R_i
    + Σ_{c ∈ children(i)} (A_c - D_c - R_c)

A_root = D_root + Σ_{v ∈ V} (F_v + Q_v)
```

每个 `R_v` 只对应其直接父账户的一次 `F_parent` 增加；`R_v` 不进入最后一个全局式子，也不累计到父账户 `R`。子账户的 `R_child` 是父账户的回收流入 `F_parent`，不是父账户自身的回收流出。

### 4.3 可用余额

```text
N_i = A_i - D_i - R_i = L_i + Q_i + F_i   -- 净剩余
F_i                                         -- 当前可分配/可消费
reclaimable_i = Q_i + F_i，仅当 L_i=0 且边已 EXPIRED/REVOKED
```

---

## 5. 完整状态转移表

| 事件 | 前置 | 本节点 | 父/祖先 | 状态 |
|---|---|---|---|---|
| `ROOT_INIT` | 根预算 M | `A=M,D=L=Q=R=0,F=M` | 无 | `ACTIVE` |
| `RESERVE(p→c,a)` | `F_p>=a`，版本当前 | `F_p-=a,L_p+=a` | 祖先不变 | c=`PENDING`, `Q_c=a` |
| `COMMIT(c)` | 边 PENDING，凭据通过；账户与边版本匹配 | `Q_c-=a,F_c+=a` | 无 | 账户 `ACTIVE`，边 `PENDING→ACTIVE` |
| `CANCEL_PENDING(c)` | 边仍 PENDING | `Q_c-=a,R_c+=a`；父 `L-=a,F+=a` | 祖先不变 | `CLOSED_RECLAIMED` |
| `CONSUME(c,x)` | `F_c>=x`，版本当前，operation_id 唯一 | `F_c-=x,C_c+=x,D_c+=x` | 每个祖先 `D+=x,L-=x` | 写唯一消费记录 |
| `REDELEGATE(c→g,a)` | `F_c>=a` | `F_c-=a,L_c+=a` | 祖先不变 | g=`PENDING` |
| `FREEZE(c)` | ACTIVE，可信挂起；已 FROZEN 不得再执行 ACTIVE→FROZEN，须按 A.1.1.3 §8.4.2 验证冻结事件 | 同一 UPDATE 执行 `F_c-=f,Q_c+=f,status=FROZEN,v_c++`，后代级联冻结 | 祖先 D/L 不变 | `FROZEN/SUSPENDED` |
| `EXPIRE(c)` | `epoch>expiry` | 同 FREEZE | 祖先 D/L 不变 | `EXPIRED` |
| `REVOKE(c)` | 撤销生效 | 同 FREEZE | 祖先 D/L 不变 | `REVOKED` |
| `CLOSE_RECLAIM(c→p)` | 付款账户已 FROZEN，`L_c=0,F_c=0,Q_c=A_c-D_c-R_c=r`，接收账户 ACTIVE/FROZEN，边未关闭 | 使用冻结后版本 `Q_c-=r,R_c+=r,status=CLOSED,v_c++` | 接收方先 `L-=r,F+=r`；若原本 FROZEN，同事务 `F-=r,Q+=r`；祖先不变 | `CLOSED_RECLAIMED` |
| `REJECT_STALE` | 版本冲突 | 无状态变化 | 无 | 记录拒绝事件 |

核心区别：`CONSUME` 传播 `D/L`；`FREEZE/EXPIRE/REVOKE` 只改变可消费性；`CLOSE_RECLAIM` 把净额 lien 转回父节点 `F`。三者不能合并为一次“扣 L”。

---

## 6. 五组以上数值案例

### 6.1 案例 1：一层 80/20 分配

```text
root: A=100,D=0,L=100,Q=0,F=0,R=0
B: A=80,D=0,F=80
C: A=20,D=0,F=20
全局: 100 = D 0 + F_B 80 + F_C 20 + F_root 0
```

### 6.2 案例 2：B 消费 30

```text
B: F 80→50,D=30
root: D 0→30,L 100→70
校验: root 100 = D30 + L70 + F0
```

### 6.3 案例 3：B→D 再委托 40，D 消费 10

```text
B: F 50→10,L 0→40,D 30→40
D: A=40,F 40→30,D=10
root: D 30→40,L 70→60
校验: root 100 = D40 + L( B净剩40 + C净剩20 )=60
```

### 6.4 案例 4：C 撤销回收 20

```text
C: F20→Q20→R20, L=0, CLOSED
root: L60→40,F0→20
校验: root 100 = D40 + L40 + F20
```

### 6.5 案例 5：D 回收 30，B 回收 40

继承前面案例状态：B 自身已消费 30，D 已消费 10，C 已回收 20；因此 `B.D=40`、`root.D=40`。

```text
D: D10,R30,CLOSED
B: L30→0,F10→40→Q40→R40,CLOSED
root: L40→0,F20→60
校验: root 100 = D40 + F60
```

三层、两次消费、三次回收后：40 被消费，60 回到根账户自由余额。`D.R=30` 与 `B.R=40` 分别记录两个账户各自向直接父账户的回收流出；D 向 B 回收的 30 只增加 `B.F`，不累计进 `B.R`。

### 6.6 案例 6：100/80/80 并发反例

```text
root v=7: F=100,L=0,D=0
B RESERVE(80,expected=7) 成功 → v=8,F=20,L=80
C RESERVE(80,expected=7) 失败：版本冲突
C 刷新 v=8 后看到 F=20，80 请求被拒
```

若 C 改为 20：

```text
v=9,F=0,L=100
全局: 100 = D0 + L(B80+C20)
```

stale proof 即使证明“v=7 时 80≤100”，也不能覆盖当前 `state_commit`。

---

## 7. B 已消费 30 / A 回收剩余的并发转换

初始：

```text
A(root): A=100,D=30,L=70,F=0
B: A=100,D=30,F=70,Q=0,L=0,status=ACTIVE→FROZEN
r=70
```

| 交错 | 成功事务 | 最终状态 | 失败方 |
|---|---|---|---|
| 回收先 | `CLOSE_RECLAIM(B,70)` | `A: L=0,F=70,D=30`；`B: R=70,F=0,CLOSED` | `CONSUME(B,20)` 因 CLOSED/F=0/版本冲突拒绝 |
| 消费先 | `CONSUME(B,20,op2)` | `B: F=50,D=50`；`A: D=50,L=50` | 回收 70 因版本冲突拒绝；刷新后只能回收 50 |

消费先的最终态：

```text
A(root): A=100,D=50,L=0,F=50
B: A=100,D=50,R=50,CLOSED
全局: 100 = D50 + F50
```

不存在“消费 20 后仍回收 70”的合法路径。

---

## 8. Allocation Ledger schema 摘要

```sql
CREATE TABLE allocation_accounts (
  allocation_id TEXT PRIMARY KEY,
  parent_allocation_id TEXT,
  A INTEGER NOT NULL CHECK (A >= 0),
  C INTEGER NOT NULL DEFAULT 0 CHECK (C >= 0),
  D INTEGER NOT NULL DEFAULT 0 CHECK (D >= 0),
  L INTEGER NOT NULL DEFAULT 0 CHECK (L >= 0),
  Q INTEGER NOT NULL DEFAULT 0 CHECK (Q >= 0),
  F INTEGER NOT NULL DEFAULT 0 CHECK (F >= 0),
  R INTEGER NOT NULL DEFAULT 0 CHECK (R >= 0),
  version INTEGER NOT NULL CHECK (version >= 1),
  epoch INTEGER NOT NULL,
  status TEXT NOT NULL,
  state_commit TEXT NOT NULL,
  CHECK (A = D + L + Q + F + R)
);
```

另需：

- `allocation_edges`：`original_amount`、`status`、`credential_commit`、版本；
- `consumption_records`：`consumption_id`、`operation_id UNIQUE`、`amount`、版本；
- `allocation_events`：事件类型、expected/new versions、before/after commits、事件链摘要、签名；
- `allocation_closure`：祖先—后代索引，支持任意深度传播。

完整字段见 `BUDGET_ALLOCATION_AND_CONCURRENCY.md` §7。

---

## 9. CAS 修正摘要

### 9.1 分配

```sql
UPDATE allocation_accounts
SET F = F - :amount,
    L = L + :amount,
    version = version + 1,
    state_commit = :new_parent_commit
WHERE allocation_id = :parent
  AND version = :expected_parent_version
  AND status = 'ACTIVE'
  AND F >= :amount;
```

必须检查 `changed == 1`，并在同一事务创建子账户、边和事件。

### 9.2 消费

```sql
-- 消费账户：扣 F
UPDATE allocation_accounts
SET F = F - :amount, C = C + :amount, D = D + :amount,
    version = version + 1, state_commit = :new_consumer_commit
WHERE allocation_id = :consumer
  AND version = :expected_consumer_version
  AND status = 'ACTIVE'
  AND F >= :amount;

-- 每个祖先：扣净额 lien
UPDATE allocation_accounts
SET D = D + :amount, L = L - :amount,
    version = version + 1, state_commit = :new_ancestor_commit
WHERE allocation_id = :ancestor
  AND version = :expected_ancestor_version
  AND L >= :amount;
```

### 9.3 回收

```sql
-- 前置：child 已在同一事务由 ACTIVE 冻结到 FROZEN，版本 v_c → v_c+1；
-- frozen_child_version 必须来自冻结 UPDATE 的 RETURNING，不能复用冻结前版本。

-- 接收账户：先 F 增加、L 减少；接收方可为 ACTIVE 或 FROZEN，不能为 CLOSED。
UPDATE allocation_accounts
SET L = L - :r, F = F + :r,
    version = version + 1, state_commit = :new_parent_credit_commit
WHERE allocation_id = :parent
  AND version = :expected_parent_version
  AND status IN ('ACTIVE', 'FROZEN')
  AND L >= :r
RETURNING version AS parent_credit_version, status AS parent_status;

-- 若接收方原本 FROZEN，同事务把流入 F 再转入 Q，避免冻结账户出现可消费余额。
UPDATE allocation_accounts
SET F = F - :r, Q = Q + :r,
    version = version + 1, state_commit = :new_parent_refrozen_commit
WHERE allocation_id = :parent
  AND version = :parent_credit_version
  AND status = 'FROZEN'
  AND F = :r;

-- 子账户：仅完整回收时 Q 转为 R 并 CLOSED
UPDATE allocation_accounts
SET Q = Q - :r, R = R + :r,
    version = version + 1, status = 'CLOSED',
    state_commit = :new_child_commit
WHERE allocation_id = :child
  AND version = :frozen_child_version
  AND status = 'FROZEN'
  AND L = 0
  AND F = 0
  AND Q = :r
  AND A - D - R = :r;
```

所有从 `F` 扣减的语句必须带 `AND F >= :amount`；从 `L` 扣减带 `AND L >= :amount`；从 `Q` 回收带 `AND Q = :r` 以保证完整回收。只做版本 CAS 不够。回收事件中，付款账户 `R += r`，接收账户入账动作使 `F += r` 且 `R` 不变；若接收账户原本 `FROZEN`，同事务 `FREEZE_RECLAIM_INFLOW` 再使 `F -= r,Q += r`，接收账户 `R` 仍不变。接收账户 `R` 只在其自己向直接父账户回收时增加；它向更上层回收必须使用冻结流入后的版本。冻结、回收、父账户入账、边状态与事件必须同事务提交或整体回滚。

---

## 10. 同步修改的其他文档

| 文档 | 同步内容 |
|---|---|
| `MINIMAL_AUTHORIZATION_RELATION.md` | `DelegationState` 预算字段改为 `allocation_id + allocation_state_commit`；说明 `remaining_budget` 是 `L+Q+F`，不是可重复消费副本 |
| `TRUST_BOUNDARY_AND_HOLDER_BINDING.md` | 凭证生命周期中的“未消费预算”改为净额 `L+Q+F`；回收依赖版本化状态服务 |
| `JOINT_ACTION_AND_PARTITIONED_SUBTASK.md` | 子任务消费沿祖先传播 `D/L`；回收必须自底向上；不把 cap 当预算余额 |
| `PROOF_RELATION_AND_SYSTEM_INTEGRATION.md` | `allocation_state_commit` 覆盖修正字段；C5 与审计不变量改为 `A=D+L+Q+F+R` |
| `P2_5_1_A_DESIGN_DECISION.md` | D4/D7 更新为修正 CAS 与递归不变量；新增 A.1 决策边界 |

未改动：身份认证、父签名 + Issuer + PoP、Scope 非扩张、深度/expiry/policy/cost cap 转换、O2 冻结关系、Partition 优先、Joint 扩展接口。

---

## 11. 未解决问题

1. `state_commit` / `allocation_state_commit` 的具体 Poseidon 域分隔与字段顺序：`B.1_CONTRACT_FROZEN`，见 `P2_5_1_B_1_STATE_COMMITMENT_CONTRACT.md`；本项仅冻结编码契约，真实数据库列与 Groth16 gadget 实现仍待后续阶段；
2. 祖先 `D/L` 传播在新 Groth16 关系中的粒度：`B.2_GRANULARITY_FROZEN`；独立审查边界由 `B.2.1_ANCHOR_AND_INTEGER_BOUNDARY_CORRECTED` 收紧，采用 `R_h^+ = 全路径私有 witness + 逐边局部关系约束 + 已认证快照锚点 + ID 两两不同 + 整数下界/范围`，见 `P2_5_1_B_2_ANCESTOR_PROPAGATION_PROOF_GRANULARITY.md` 与 `P2_5_1_B_2_1_INDEPENDENT_REVIEW_CORRECTIONS.md`；B.2.2 进一步用 `B.2.2_AUTHENTICATED_STATE_ROOT_UPDATE_BOUNDARY_CORRECTED` 冻结 key-indexed SMT 唯一键、`R_state' = BatchUpdateRoot(R_state, Updates)` 与锚点/公开输入绑定，见 `P2_5_1_B_2_2_AUTHENTICATED_STATE_ROOT_UPDATE.md`；本项仅冻结设计级关系形态，不表示电路、状态树、账本事务、CAS 或最终公开输入集合已实现；
3. `Q`/`R` 是否进入公开承诺视图及相应隐私代价；
4. `allocation_closure` 的深度上限与维护责任；
5. `operation_id` / `consumption_id` / Receipt / Journal 的精确字段绑定；
6. Joint Action 多账户锁下的递归守恒扩展；
7. 事件链 checkpoint、抗回滚与跨库一致性；当前 E0 仍不提供抗回滚全局防重放；
8. 成本与性能结论，本阶段不推测。

---

## 12. 本阶段结论

```text
P2_5_1_A_1_DECISION = CORRECTED (design only)

成立范围：
- 预算账户不变量 A=D+L+Q+F+R；
- 递归守恒 A_root = D_root + Σ(F_v + Q_v)；
- 100/80/80 并发分配拒绝；
- B 已消费 30 与 A 回收剩余的原子竞争；
- 任意深度分配、消费、再委托、冻结、过期、撤销、回收的账本语义。

不声称：
- 已实现 Allocation Ledger 或消费传播；
- 已写电路、已跑证明或性能测试；
- ZKP 提供当前版本、原子性、并发一致性或全局防重放；
- 单位级 provenance 方案已被采用；
- 已改变 O2 或父签名 / Issuer / PoP / Scope 设计。

下一步仅可为独立审查；不得自行进入 P2.5.1-B。
```
