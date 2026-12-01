# P2.5.0 — MULTI-AGENT AUTHORIZATION MODEL

## 0. 核心研究问题

**当多个 Agent 通过委托、协作和并发执行共同完成任务时，如何保证每个 Agent 的权限合法、权限不会在委托链中扩张，并使授权关系与最终执行行为能够被独立验证，同时尽量减少身份和协作关系泄露？**

本文件只定义语义与可验证判据，不实现协议、电路或业务代码。

---

## 1. 与单 Agent O2 的根本区别

| 维度 | 当前 O2 单 Agent 模型 | 多 Agent 模型必须新增 |
|---|---|---|
| 授权主体 | 一个审批实例对应一组 witness | 存在原始授权主体、多个被委托 Agent 和委托路径 |
| 权限范围 | `authorized_op` / `authorized_target` 直接约束本次 `op` / `target` | 需要表达 scope、子集、交集、深度、有效期与撤销状态 |
| 执行者 | 单一 `executor_id` 与一套绑定结构 | 多个执行身份、可能多个子任务与多个凭据链 |
| 绑定对象 | approval / request / op / nullifier | delegation edge、task、role、shared state、receipt chain |
| Replay | 本地 nullifier consumption | 多主体、多存储下的重复执行与状态新鲜度 |
| 隐私 | 隐藏身份字段，但公开 5 个 O2 输入 | 还需隐藏委托路径、协作关系和非必要活动轨迹 |
| 审计 | 验证 proof + Anchor + 执行绑定 | 验证最小必要授权/执行证据，不暴露完整协作图 |

---

## 2. 基本对象定义

以下对象是 P2.5.0 的模型定义，不表示现有代码已实现。

### 2.1 主体与资源

| 符号 | 名称 | 定义 |
|---|---|---|
| `S` | 授权主体 / principal | 原始拥有权限并可发起授权的主体；可对应现有 IAM/Approval 侧主体，但不假设等价于某个 Agent |
| `A_i` | Agent | 具有执行身份和公钥的主体；可发起请求、接受委托、执行子任务 |
| `D_i` | 委托者 | 将自身权限子集委托给其他 Agent 的 Agent 或授权主体 |
| `R` | 资源 | 被操作的 IAM 资源、预算对象或共享状态对象 |
| `op` | 操作 | 对资源执行的动作；在当前 O2 中编码为 `1=AddMember`、`2=RemoveMember` |
| `t` | 目标 | 操作对象；在当前 O2 中编码为 `1/2/3` 三个 team |
| `τ` | 任务 | 一组子任务的集合，`τ = {sub_1, ..., sub_m}` |
| `e` | 委托边 | `e = (parent_commit, child_commit, delegated_scope_commit, path_depth, remaining_delegation_depth, expiry, policy_version, single_op_cost_cap, allocation, nonce, issuer_commit, signer_identity, attestation)` |

### 2.2 权限范围 Scope 与委托状态分离

P2.5.0-R1 明确把“能做什么”的权限范围与“沿委托链传播的状态”分开。

权限范围只描述允许的动作、目标、资源和角色：

```text
Scope_i = (
  op_set_i,
  target_set_i,
  resource_set_i,
  role_set_i
)
```

其中：

- `op_set_i`、`target_set_i` 当前可映射到 O2 的 `op ∈ {1,2}`、`target ∈ {1,2,3}`，但在 P2.5 中作为集合而非单值；
- `resource_set_i` 表示允许作用的资源；
- `role_set_i` 表示在协作任务中可承担的子任务角色。

委托状态单独定义：

```text
DelegationState_i = (
  path_depth_i,
  max_depth_i,
  remaining_delegation_depth_i,
  expiry_i,
  policy_version_i,
  single_op_cost_cap_i,
  allocation_i,
  remaining_budget_i,
  issuer_commitment_i,
  nonce_i
)
```

- `path_depth_i`：从根授权到该 Agent 的委托路径长度；
- `max_depth_i`：根授权固定的最大允许路径长度，沿链不增加；
- `remaining_delegation_depth_i`：该节点还可继续向下委托的次数；
- `expiry_i`：授权有效期；
- `policy_version_i`：策略版本，当前 O2 仅允许 `1`；
- `single_op_cost_cap_i`：单次操作成本上限；
- `allocation_i`：从父节点分配给该节点的预算额度；
- `remaining_budget_i`：该节点扣除子分配后仍可用于实际消费的余额；
- `issuer_commitment_i` 与 `nonce_i`：委托凭据绑定与防重放材料。

Scope 子集关系不再包含深度、有效期、预算或策略版本：

```text
Scope_child ⊆ Scope_parent
当且仅当：
op_set_child ⊆ op_set_parent
target_set_child ⊆ target_set_parent
resource_set_child ⊆ resource_set_parent
role_set_child ⊆ role_set_parent
```

深度、有效期、预算与策略版本属于 DelegationState 的转换约束，见 §3 与 §4.4。

该定义是 P2.5.0 的新模型对象；O2 只实现单值 `authorized_op` / `authorized_target` 与 `policy_version == 1`，不实现集合、委托状态或预算树。

---

## 3. 委托链语义

### 3.1 场景 A：A → B → C

委托链为：

```text
S --e1--> A --e2--> B --e3--> C
```

合法执行需满足：

1. 存在从 `S` 到执行 Agent 的委托路径，且路径上每条委托边凭据可验证；
2. 路径上每条边满足 `Scope_child ⊆ Scope_parent`；
3. 深度转换正确：根 `path_depth=0`、`remaining_delegation_depth=max_depth`；每条边 `path_depth_child = path_depth_parent + 1`、`remaining_delegation_depth_child = remaining_delegation_depth_parent - 1`，且 `path_depth_child ≤ max_depth`、`remaining_delegation_depth_child ≥ 0`；
4. 有效期与策略版本转换正确：`expiry_child ≤ expiry_parent`、`policy_version_child = policy_version_parent`；有效期检查依赖可信时钟或可信 epoch，ZKP 本身不提供时间新鲜度；
5. 预算转换正确：子 Agent 的 `allocation_child` 受父节点剩余预算与兄弟分配约束，见 §4.4；
6. 每条边未撤销；撤销状态的新鲜度同样依赖可信 epoch/状态服务，不由 proof 自动保证；
7. 本次 `op`、`target`、`resource`、`task role` 属于末端 Agent 的最终 scope；
8. 本次执行绑定到唯一 `approval_nonce` / 执行 binding，不能复用。

### 3.2 Delegation Non-Amplification

核心规则分成两层：

```text
Scope 层：
FinalScope(Agent) ⊆ Scope(root approval)
且 ∀ edge(parent → child): Scope(child) ⊆ Scope(parent)

DelegationState 层：
path_depth_child = path_depth_parent + 1
remaining_delegation_depth_child = remaining_delegation_depth_parent - 1
expiry_child ≤ expiry_parent
policy_version_child = policy_version_parent
```

任何满足以下任一条件的样本都是攻击样本：

- 子节点增加父节点没有的 `op`、`target`、`resource` 或 `role`；
- 子节点重置 `path_depth`、伪造 `remaining_delegation_depth`，或使 `path_depth > max_depth`；
- 子节点有效期晚于父节点，或策略版本不一致；
- 子节点使用未绑定父承诺、子承诺、scope 承诺、nonce 或签发者身份的委托凭据；
- 子节点扩大 `single_op_cost_cap`，或兄弟节点分配总额超过父节点剩余预算；
- 跳过父节点直接声称继承祖先权限但缺少路径证据。

其中预算相关攻击只说明委托树分配不合法；它不等于已经证明共享预算的全局消费守恒。

### 3.3 撤销传播

撤销定义为一个带 epoch 的权威声明：

```text
Revocation = (target, epoch, reason, signature)
```

传播规则：

- 若 `A_i` 在 epoch `k` 被撤销，则从 `A_i` 出发的所有后代委托对新执行无效；
- 撤销前已经原子提交并产生 Receipt / Journal RESULT 的执行，不因后续撤销自动变为“未发生”；
- 撤销与消费并发时，必须线性化：`REVOKE` 先提交则消费失败；`CONSUME` 先提交则同请求可恢复，不同请求不得复用；
- ZK proof 只能证明某个提交的撤销状态根或版本关系，**状态新鲜度仍是系统假设**，不能由 proof 单独保证。

当前 O2 不包含撤销或状态根；以上为 P2.5 的目标语义。

### 3.4 委托凭据真实性与验证路线

每条委托边必须绑定：

```text
parent_commit
child_commit
delegated_scope_commit
path_depth / remaining_delegation_depth
expiry
nonce
policy_version
issuer_commitment / signer_identity
```

伪造委托凭据不能被接受，原因是验证者必须确认该委托边由合法父节点或可信签发方签署/证明，并且上述字段与当前路径、scope 与 nonce 一致。缺少任一绑定字段、签名错误、父承诺不匹配或 nonce 重用的委托边都应拒绝。

本阶段比较两条验证路线，不强制选定最终密码学方案：

| 路线 | 机制 | 信任假设 | 隐私泄露面 | 证明成本 | 系统复杂度 |
|---|---|---|---|---|---|
| 1. 电路内验证委托签名/凭据 | 在关系内验证父/签发者对委托边摘要的签名，并约束字段转换 | 信任根公钥与签名方案；不额外信任签发服务的验证结果 | 若公开签名者或路径标识，可能泄露委托关系；需承诺化隐藏 | 签名验证与路径长度都会增加约束；固定深度更可控 | 高：需把签名方案、编码和密钥生命周期纳入电路与新 relation |
| 2. 可信签发方验证后提供 attestation | Issuer 验证委托边后签发可验证 attestation；电路只约束 attestation 摘要与字段一致性 | 额外信任 Issuer 正确验证委托边；attestation 密钥可信 | attestation 若含稳定 issuer/agent 标识，可能产生可链接性；需最小化公开视图 | 电路成本较低，主要增加 attestation 摘要绑定 | 中：需 attestation 服务、密钥管理与撤销/epoch 策略 |

两条路线都不得把“委托边存在”与“委托边真实有效”混为一谈。路线 1 把更多真实性检查移入密码学关系；路线 2 把真实性检查放在可信签发边界，再由 attestation 传递。选择属于 P2.5.1 的设计决策。

---

## 4. 协作执行语义

### 4.1 场景 B：不同子任务

任务分解：

```text
τ = {sub_1, ..., sub_m}
assign(sub_j) = A_i
```

对 partitioned subtask 模式：

- 每个 `sub_j = (op_j, target_j, resource_j, role_j)`；
- 执行 `sub_j` 的 Agent 必须满足 `op_j ∈ op_set_i`、`target_j ∈ target_set_i`、`resource_j ∈ resource_set_i`、`role_j ∈ role_set_i`；
- 任务证明需绑定所有子任务与根任务，避免替换子任务列表；
- 单个 Agent 合法不意味着整体任务合法，必须检查分解完整性和角色覆盖。

### 4.2 场景 C：权限交集

对 joint action 模式，最终动作 `a = (op, target, resource)` 必须满足：

```text
a ∈ Scope_1 ∩ Scope_2 ∩ ... ∩ Scope_n
```

即：

```text
op ∈ ⋂ op_set_i
target ∈ ⋂ target_set_i
resource ∈ ⋂ resource_set_i
single_op_cost ≤ min(single_op_cost_cap_i)
```

这里 `single_op_cost ≤ min(single_op_cost_cap_i)` 只适用于**明确的单次操作成本上限**语义，不表示共享预算已被原子消费，也不证明多个并发动作的总体预算守恒。权限交集适用于“多个 Agent 必须共同同意/共同授权同一动作”的场景，不应无条件套用到所有协作任务。任务分解模式与交集模式必须在模型中显式区分；串通场景见 `THREAT_MODEL_AND_SECURITY_GOALS.md`。

### 4.3 协作关系绑定

协作证明至少需要绑定：

- 任务标识；
- 参与 Agent 集合或其承诺；
- 每个 Agent 的角色或子任务承诺；
- 最终动作摘要；
- 每个 Agent 的授权证据或授权承诺；
- 结果 Receipt 与 Journal 记录。

具体哪些字段公开、哪些只作为承诺，是 P2.5.1 的设计问题；P2.5.0 只要求语义明确。

### 4.4 预算层级与委托树分配

P2.5.0-R1 明确区分三种预算语义：

1. **单次操作成本上限** `single_op_cost_cap_i`：约束一次动作的最大成本；属于 DelegationState，不属于 Scope。
2. **子 Agent 预算分配** `allocation_i`：父节点把剩余预算的一部分分配给子节点；这是委托树上的静态/准静态额度划分。
3. **多 Agent 共享预算的实际消费**：执行时对共享状态 `State.used` 的原子扣减；属于 §5 与 E3 状态模块。

对委托树中同一父节点的多个子节点，必须满足：

```text
sum(child_allocations) <= parent_remaining_budget
```

嵌套委托按同样规则传递剩余预算：

```text
child.remaining_budget = child.allocation - sum(grandchild_allocations)
```

并进一步要求每个子分配非负。逐边 `child_budget <= parent_budget` **不足以保证全局预算守恒**：两个兄弟节点可能各自满足逐边约束，却在总额上超过父预算；多个 Agent 也可能在同一共享预算上并发消费。委托树分配约束只能防止分配层面的超额，不替代共享状态的原子消费与 nullifier 检查。

---

## 5. 并发执行语义

### 5.1 共享状态模型

定义共享授权状态：

```text
State σ = (version, used, limit, consumed_nullifiers, epoch)
```

`State.used` 是共享预算的实际消费，与 §4.4 的 `allocation_i / remaining_budget_i` 不同；后者是委托树额度，前者是原子状态转移的结果。

一次执行尝试状态转移：

```text
σ --(op, target, cost, nullifier, binding)--> σ'
```

合法转移需满足：

1. `nullifier ∉ consumed_nullifiers`；
2. `used + cost ≤ limit`；
3. `version' = version + 1` 或等价的原子版本号推进；
4. 同一 `binding` 的重试恢复原 Receipt，不得重新生成不同结果；
5. 不同 `binding` 使用同一 `nullifier` 必须拒绝；
6. 状态更新与 nullifier 登记在同一原子边界内完成。

### 5.2 并发一致性判据

- 两个并发请求使用同一 nullifier 和不同 binding：最多一个成功；
- 两个并发请求消耗同一预算且总成本超过 limit：不得同时成功；
- 使用旧 `version` / 旧状态根的请求：必须由状态新鲜度检查拒绝；
- 跨独立数据库或回滚快照的重复执行：不能在缺少单调锚点时声称可检测。

当前仓库的 A1 共享库串行化只覆盖同库场景；E0 明确不保证 G1a/G1b、外部 exactly-once 或抗回滚全局防重放。

---

## 6. 授权撤销与未完成任务

### 6.1 撤销对象

可撤销对象包括：

- 原始审批实例；
- 委托边；
- 某个 Agent 身份；
- 某个任务角色；
- 某个预算或共享状态对象。

### 6.2 未完成任务规则

| 状态 | 撤销发生时的处理 |
|---|---|
| 仅生成授权/委托，尚未 dispatch | 拒绝执行 |
| 已写 INTENT，尚未 RESULT | fail-closed；不得基于已撤销授权继续 dispatch |
| 已原子提交 RESULT 与 Receipt | 保留历史事实；后续审计标注撤销 epoch |
| 处于崩溃恢复窗口 | 仅当恢复证据能证明 RESULT 已原子提交时允许恢复；禁止重建 Receipt |

这些规则是目标模型，不代表当前系统已实现。

---

## 7. 可验证判据总表

| 语义规则 | 形式判据 | 当前 O2 是否覆盖 |
|---|---|---|
| 策略合法 | `policy_version=1`, `op∈{1,2}`, `target∈{1,2,3}`, clearance 约束 | 是 |
| 本次操作在授权范围内 | `op=authorized_op`, `target=authorized_target` | 是，单值 |
| Scope 不扩张 | 每条边 `Scope_child ⊆ Scope_parent`，仅比较四个权限集合 | 否 |
| 委托深度 | `path_depth_child = path_depth_parent + 1`；`remaining_delegation_depth_child = remaining_delegation_depth_parent - 1`；不超过 `max_depth` | 否 |
| 预算分配 | `sum(child_allocations) <= parent_remaining_budget`；嵌套传递 `remaining_budget` | 否 |
| 委托凭据真实性 | 绑定 parent/child/scope 承诺、深度、expiry、nonce、policy version、issuer/signer，并通过路线 1 或 2 验证 | 否 |
| 权限交集 | 联合动作属于所有参与方 scope 交集；`single_op_cost` 受各自 `single_op_cost_cap` 约束 | 否 |
| 子任务分解 | 每个子任务由具备对应角色的 Agent 执行 | 否 |
| Replay | nullifier/binding 唯一消费 | 部分；本地 |
| 并发一致性 | 状态转移原子、版本新鲜 | 部分；同库 |
| 撤销传播 | 撤销后后代委托对新执行无效 | 否 |
| 审计最小披露 | 验证需要的最少公开字段 | 部分；O2 五输入 + 最小化 Anchor |

---

## 8. 非目标

P2.5.0 不要求：

- 证明某个具体 ZK 后端已实现上述模型；
- 证明形式化 soundness、ZK、匿名性或不可关联性；
- 实现递归证明或通用可组合电路；
- 解决分布式全局防重放、管理员级回滚或 TCB 失陷；
- 把现有 Receipt/Journal 升级为执行真实性证明；
- 产出性能排名。
