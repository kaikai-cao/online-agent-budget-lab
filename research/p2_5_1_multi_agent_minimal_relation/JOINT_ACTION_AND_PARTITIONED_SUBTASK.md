# JOINT_ACTION_AND_PARTITIONED_SUBTASK

| 项 | 内容 |
|---|---|
| 阶段 | P2.5.1-A / A.1 预算层级守恒修正 |
| 基线 | P2.5.1-A: `f4c795a37d30abf99b4efd18171dbca77f879667`；A.1: `11f09acbc695f63a360c45425790b31b846cd0b` |
| 状态 | 研究设计，未实现电路、协议或业务代码 |
| 主题 | Joint Action 与 Partitioned Subtask 的形式化定义与差异 |

本阶段必须把两种协作模式分开：**Joint Action** 是多个 Agent 对同一个动作共同授权；**Partitioned Subtask** 是父 Agent 将一个任务拆成多个子任务，由不同子 Agent 分别执行。二者不能混用，也不能把 union 默认当成合法组合。

---

## 1. Joint Action

### 1.1 定义

```text
JointAction = (
  participant_set P,
  initiator,
  approvers,
  executor,
  action a,
  task_commit,
  allocation_lock_set,
  approval_digest_set,
  request_commit
)
```

- `participant_set P`：参与联合授权的 Agent 集合，`|P| ≥ 2`；
- `initiator`：发起者，必须属于 `P`；发起不等于授权通过；
- `approvers`：批准者集合，本阶段要求 `approvers = P`；
- `executor`：实际执行 Agent，可以是 `P` 中成员，也可以是经现有 Executor 链绑定的服务；
- `action a = (op, target, resource, role)`；
- `task_commit`：绑定参与者集合、动作摘要与请求摘要；
- `allocation_lock_set`：每个参与方或指定付款方的预算预留；
- `approval_digest_set`：每个批准者对 `task_commit || action_digest || allocation_commit || nonce` 的签名摘要；
- `request_commit`：与 O2/新关系绑定的请求实例承诺。

无论 `executor` 是 Agent 还是现有 Executor 服务，PoP 都由凭证持有子 Agent 生成；Executor 服务只验证 PoP 并通过现有 `ExecutorAuthorization` 执行，不代替 Agent 持有凭证。

### 1.2 授权关系

Joint Action 的权限组合是交集：

```text
∀ i ∈ P: a ∈ Scope_i
⟺ op ∈ ⋂ op_set_i
  ∧ target ∈ ⋂ target_set_i
  ∧ resource ∈ ⋂ resource_set_i
  ∧ role ∈ ⋂ role_set_i

single_op_cost ≤ min(single_op_cost_cap_i)
```

- 不得用 union 代替交集；某个动作只在一个参与者 scope 中不足以联合授权。
- `single_op_cost ≤ min(single_op_cost_cap_i)` 只约束**单次操作成本**，不表示共享预算已被原子消费。
- 若多方分摊成本，必须在 Allocation Ledger 中形成多账户原子锁；不能把各自的 cap 相加后声明总成本合法。

### 1.3 发起、批准、执行

| 角色 | 必要条件 |
|---|---|
| 发起者 | `initiator ∈ P`；提交完整 participant set 与 task digest；不能单方改变参与方 |
| 批准者 | 每个 `i ∈ P` 提供对 `task_commit || action_digest || allocation_commit || nonce` 的签名；缺失任一批准者拒绝 |
| 执行者 | 若是 Agent，则提供该 Agent 的 PoP；若是 Executor 服务，则沿用现有 `ExecutorAuthorization` 与 `binding_digest` 校验 |
| 验证者 | 验证参与方集合、权限交集、PoP/批准摘要、预算锁和 O2 请求绑定 |

批准签名与 PoP 都在链外验证；新 Groth16 关系绑定其摘要，不直接验证 Ed25519 签名。

### 1.4 预算约束

两种可选模式：

1. **单一付款方**：`P` 中指定一个 Agent 承担全部成本；其余参与者只做权限批准。需证明付款方当前 `F` 足够、绑定 `allocation_state_commit`，且该付款方在 `P` 中。
2. **多方分摊**：每个参与者或指定子集各自锁定份额；所有锁必须在同一 Allocation Ledger 事务中成功，任一失败全部回滚。

最小实现不支持多方分摊；保留 `participant_set`、批准摘要集合和 `allocation_lock_set` 作为扩展接口。

### 1.5 证明关系

Joint Action 的新关系需要证明：

- 所有参与者凭证承诺有效且与 `P` 一致；
- `action` 属于所有参与者 Scope 交集；
- `task_commit` 覆盖完整参与者集合、动作与请求；
- 批准摘要集合签名的链外验证事实被绑定到公开/承诺视图；
- single-op cost 满足各自 cap；
- 若采用多方锁，则每个份额与对应 allocation 承诺一致。

不证明：批准者确实独立决策、签名私钥未共享、Journal/Receipt 代表外部工具真实执行。

### 1.6 串谋与扩张风险

- 参与者可交换角色或替换 task list；缓解方式是把 `participant_set`、`role_set` 与 `task_commit` 绑定。
- 小集合合法、大集合越权时，若发起者隐瞒成员，验证者必须通过 `task_commit`/批准摘要检查完整集合。
- 多方分摊可绕过单方 cap，必须禁止“cap 相加”口径。
- 所有参与者共享私钥时，PoP 不能区分真实控制者；这部分属于 R1 已声明的主动共享边界。

---

## 2. Partitioned Subtask

### 2.1 定义

```text
PartitionedTask = (
  root_task τ,
  subtask_set {sub_1, ..., sub_m},
  assignment f: sub_k → agent_i,
  decomposition_commit,
  child_credentials,
  child_allocations,
  execution_receipts
)
```

- `τ = {sub_1, ..., sub_m}`；
- `f` 把每个子任务分配给一个具备相应角色的子 Agent；
- `decomposition_commit = Commit(τ, f, participant_set, root_scope_commit)`；
- `child_credentials` 是各子 Agent 的委托凭证承诺；
- `child_allocations` 是各子任务对应的预算预留；
- `execution_receipts` 记录各子任务的执行证据。

### 2.2 授权关系

Partitioned Subtask 不使用权限交集，而使用“每个子任务由具备相应权限的角色执行”：

```text
∀ sub_k = (op_k, target_k, resource_k, role_k):
  op_k       ∈ op_set_{f(k)}
  ∧ target_k  ∈ target_set_{f(k)}
  ∧ resource_k ∈ resource_set_{f(k)}
  ∧ role_k    ∈ role_set_{f(k)}
```

并要求任务分解完整：

```text
⋃ sub_k = τ
decomposition_commit 绑定 τ 与 assignment f
```

- 不要求所有子 Agent 对整个 `τ` 都有权限；
- 允许兄弟子任务 scope 不相交或部分重叠；
- 禁止把某个子任务偷偷改派给没有对应 role 的 Agent；
- 禁止把父子委托链之外的 Agent 加入 assignment。

### 2.3 预算约束

```text
Σ allocation(sub_k) <= F_parent_at_state_commit
```

每个子任务执行时：

```text
cost(sub_k) <= single_op_cost_cap_{f(k)}
cost(sub_k) <= F_{f(k)}
```

子任务的实际消费在对应子账户扣 `F`、增 `C/D`，并沿所有祖先同步 `D += cost`、`L -= cost`；父节点净 lien 因此减少，但父节点不为并发消费提供隐式原子性。撤销/过期后的回收必须自底向上，见 `BUDGET_ALLOCATION_AND_CONCURRENCY.md`。

### 2.4 证明关系

Partitioned Subtask 的新关系需要证明：

- `decomposition_commit` 覆盖完整子任务集合与分配函数；
- 每个子任务属于被分配 Agent 的 Scope；
- 每个被分配 Agent 的凭证承诺和 DelegationState 转换有效；
- 兄弟 allocation 总和不超过父节点在 `state_version` 的可用余额；
- 各子任务执行绑定的 `operation_id`/`request_commit` 与 `decomposition_commit` 关联。

### 2.5 执行证据

- 每个子任务产生独立 `operation_id` 与 Receipt；
- Journal 可记录 `INTENT`/`RESULT` 事件，并绑定 `decomposition_commit`；
- 当前 Journal 与 ExecutionStore 属于不同库，不提供跨库原子性，见 `src/online_budget/execution_store.py:56-64`；更广的 dispatch/commit 非原子边界见 `docs/E1.8_EXECUTOR_GLOBAL_REPLAY_AND_ANTI_ROLLBACK_DESIGN.md:182-219`，但后者不是该跨库事实的直接证据；
- 因此不能把“所有子任务证据齐全”表述为全局原子完成。

### 2.6 串谋与扩张风险

- 兄弟 Agent 可同时申请超额 allocation；由版本化 Allocation Ledger 解决，不由 ZKP 单独解决。
- 兄弟 Agent 可互换角色或凭证；由 `child_commit` + PoP + assignment 绑定检测。
- 父 Agent 可拆分任务越权；每个子任务仍受父 Scope 非扩张和子 Agent Scope 覆盖双重约束。
- 撤销/过期父凭证后，已原子提交的子任务 Receipt 不自动消失；新子任务必须被拒绝。

---

## 3. 两种模式的关键差异

| 维度 | Joint Action | Partitioned Subtask |
|---|---|---|
| 权限组合 | 所有参与者 Scope 交集 | 每个子任务由具备对应权限的 Agent 执行 |
| 参与方数量 | 多个主体共同授权同一动作 | 多个主体分别执行不同动作 |
| 发起者 | 必须是参与者之一，但不等于批准者 | 父 Agent 发起拆分并发起委托 |
| 批准 | 所有参与者批准同一动作 | 父凭证 + 子凭证 + 子任务分配绑定 |
| PoP | 每个参与者/执行者都需要 | 每个实际执行子任务的 Agent 需要 |
| 成本 | 单次成本取 cap 最小值；分摊需多账户锁 | 各子任务分别受 cap 与 allocation 约束 |
| 预算 | 多账户原子锁或单一付款方 `F` | 兄弟分配总和 ≤ 父 `F`；消费沿祖先传播 `D/L`，回收自底向上 |
| 证明重点 | 交集 + 完整参与者集合 + 批准摘要 | 分解覆盖 + 角色匹配 + 子任务绑定 |
| 主要串谋风险 | 替换参与者/任务、cap 相加 | 互换角色、兄弟超额分配 |
| 当前实现契合度 | 低：需要多方批准与多账户锁 | 高：契合委托树与单 Agent 执行链 |

---

## 4. 当前最小实现选择

**优先支持 Partitioned Subtask。**

理由：

1. 它与 R1 的树形委托模型、Scope 非扩张、DelegationState 转换天然一致；
2. 每个子任务沿用现有 `operation_id`、`binding_digest`、`ExecutorAuthorization` 和 Receipt/Journal 的单次执行模式；
3. 预算守恒落到父节点的兄弟分配约束、版本化 CAS、消费时祖先 `D/L` 传播和自底向上回收；
4. 参与者 PoP 是单主体检查，不需要多方批准签名聚合或多账户锁；
5. 避免为了 Joint Action 提前引入复杂电路与跨服务事务。

这不是否认 Joint Action 的研究价值；Joint Action 是后续扩展方向。当前必须保留扩展接口：

```text
participant_set_commit
approval_digest_set_commit
intersection_scope_commit
multi_party_allocation_lock_commit
```

这些字段在最小版中只定义语义，不实现、不进入已冻结 O2 关系。

---

## 5. 不得混淆的表达

| 错误表达 | 正确表达 |
|---|---|
| “多个 Agent 的权限 union 后执行” | 除非显式定义联合授权规则，否则 union 不构成合法授权；Joint 用交集，Partition 用逐子任务覆盖 |
| “每个 Agent 合法，所以组合合法” | Joint 需交集；Partition 需完整分解与角色匹配；串通场景不能假设组合自动合法 |
| “总预算等于各 cap 之和” | `single_op_cost_cap` 是单次上限；预算守恒由 allocation ledger 与 State.used 决定 |
| “子任务都成功所以整体原子成功” | 当前 Journal/ExecutionStore 不提供跨库原子性，只能记录事件与证据 |
| “子节点消费不影响父节点账本” | 消费必须沿祖先传播 `D/L`；父节点净 lien 减少，消费归属不丢失 |
| “Joint 与 Partition 都是权限交集” | 只有 Joint 用交集；Partition 用子任务级 Scope 覆盖与 decomposition 绑定 |

---

## 6. 待 P2.5.1-B 明确

1. `decomposition_commit` 与 `participant_set_commit` 的精确编码；
2. Joint Action 多账户锁是否采用两阶段预留；
3. 子任务失败时父任务的状态语义；
4. 批准签名摘要与 PoP 结果如何进入审计视图；
5. `single_op_cost_cap` 在多方动作中的分摊规则；
6. 是否需要为 Joint Action 定义独立 relation 而不是与 Partition 共用。
