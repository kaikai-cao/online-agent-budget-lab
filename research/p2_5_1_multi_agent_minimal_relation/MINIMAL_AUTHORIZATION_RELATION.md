# MINIMAL_AUTHORIZATION_RELATION

| 项 | 内容 |
|---|---|
| 阶段 | P2.5.1-A / A.1 预算层级守恒修正 |
| 基线 | P2.5.1-A: `f4c795a37d30abf99b4efd18171dbca77f879667`；A.1: `11f09acbc695f63a360c45425790b31b846cd0b` |
| 状态 | 研究设计，未实现电路、协议或业务代码 |
| 关联 | 承接 `research/p2_5_multi_agent_authorization/` 的 P2.5.0-R1 模型 |

本文档定义最小多 Agent 授权关系 `Parent Agent → Child Agent → Authorized Action`。它只给出可验证语义与数据结构；具体哈希域、Poseidon 参数、Groth16 约束和数据库 schema 留待 P2.5.1-B。本文不得被解读为已经证明安全性或已经实现。

---

## 1. 必须区分的四层

| 层 | 核心问题 | 主要对象 | 主要手段 | 不能承担的责任 |
|---|---|---|---|---|
| 身份认证 | 这个 Agent 是谁、当前公钥是什么 | `AgentIdentity` | 可信 Agent Registry 注册 `agent_id ↔ public_key` | 不证明它被授权执行某操作 |
| 委托授权 | 父 Agent 是否把某个权限范围交给子 Agent | `DelegationCredential` / `DelegationState` | 父签名 + 可信签发方背书 + Scope 非扩张关系 | 不证明当前调用者持有子 Agent 私钥 |
| 持有者证明 | 当前调用者是否控制子 Agent 对应私钥 | `ProofOfPossession` | 对 `credential_commit || request_commit || exec_nonce || epoch` 的链外签名验证 | 不证明私钥从未被共享 |
| 实际执行授权 | 某个具体操作/工具调用是否被允许 | `ExecutionAuthorization` / O2 binding | O2/新关系 + Executor 既有绑定 | 不证明外部工具副作用真实发生 |

这四层不得合并为“一次签名验证通过”。凭证签名正确、PoP 正确、授权证明正确和 Receipt 自签正确分别回答不同问题。

---

## 2. 数据结构

以下用 `Commit(...)` 表示后续选定的域分隔承诺函数；当前阶段不冻结具体 Poseidon 参数或哈希域。字段名为语义名，不等于已实现的 Rust/Python 字段。

### 2.1 Agent 身份

```text
AgentIdentity = (
  agent_id,
  public_key_commit,
  key_id,
  registry_epoch,
  status,              -- ACTIVE / SUSPENDED / REVOKED
  registry_attestation -- Registry 对以上字段的签名或可验证背书
)
```

- `agent_id`：Agent 的稳定标识，不由凭证自身临时生成。
- `public_key_commit`：注册公钥的承诺；明文公钥由 Registry 在可信边界内维护。
- `key_id`：密钥版本，用于轮换与撤销扩展；当前阶段只要求存在，不实现完整轮换。
- `registry_epoch`：身份状态的新鲜度基准，来自可信 Registry/epoch 服务。
- `status`：被撤销或挂起的 Agent 不得用于新委托或新执行。
- Registry 只证明“标识—公钥—状态”的绑定，不证明委托权限或执行真实性。

当前仓库没有该结构：`ToolCallBinding`、`ExecutorAuthorization` 与 `ExecutionReceipt` 均无 `agent_id`/delegator/depth/scope/PoP 字段，见 `research/p2_5_multi_agent_authorization/SYSTEM_BASELINE_AUDIT.md:210-215`。

### 2.2 权限范围 Scope

沿用 P2.5.0-R1 定义：

```text
Scope_i = (
  op_set_i,
  target_set_i,
  resource_set_i,
  role_set_i
)
```

- `op_set_i`：允许操作集合；映射到 O2 时为 `op ∈ {1,2}` 的集合化扩展。
- `target_set_i`：允许目标集合；映射到 O2 时为 `target ∈ {1,2,3}` 的集合化扩展。
- `resource_set_i`：允许作用的资源集合。
- `role_set_i`：可承担的子任务角色集合。

Scope 只描述“能做什么”，不携带深度、有效期、预算或策略版本。

### 2.3 委托状态 DelegationState

```text
DelegationState_i = (
  path_depth_i,
  max_depth_i,
  remaining_delegation_depth_i,
  expiry_i,
  policy_version_i,
  single_op_cost_cap_i,
  allocation_id,
  allocation_state_commit,
  issuer_commitment_i,
  nonce_i
)
```

字段语义与 P2.5.0-R1 一致，见 `research/p2_5_multi_agent_authorization/MULTI_AGENT_AUTHORIZATION_MODEL.md:66-88`：

- `path_depth_i`：根授权到该 Agent 的路径长度；
- `max_depth_i`：根固定的最大允许路径长度；
- `remaining_delegation_depth_i`：该节点还能继续向下委托的次数；
- `expiry_i`：凭证有效期；
- `policy_version_i`：策略版本，当前 O2 仅允许 `1`；
- `single_op_cost_cap_i`：单次操作成本上限，不等同于共享预算实际消费；
- `allocation_id`：Allocation Ledger 中账户/分配记录标识；
- `allocation_state_commit`：当前账本账户状态承诺。净剩余为 `L_i + Q_i + F_i`，自由余额为 `F_i`；不得把净剩余当作可重复消费的余额副本，见 `BUDGET_ALLOCATION_AND_CONCURRENCY.md`；
- `issuer_commitment_i`、`nonce_i`：签发者绑定与防重放材料。

### 2.4 委托凭证

```text
DelegationCredential = (
  credential_id,
  parent_agent_id,
  parent_commit,
  child_agent_id,
  child_commit,
  delegated_scope_commit,
  delegation_state_commit,
  parent_signature,
  issuer_id,
  issuer_attestation,
  issuer_epoch,
  credential_commit
)
```

其中：

```text
parent_commit      = Commit(agent_id_parent, public_key_parent, key_id_parent)
child_commit       = Commit(agent_id_child, public_key_child, key_id_child)
delegated_scope_commit = Commit(op_set_child, target_set_child,
                                resource_set_child, role_set_child)
delegation_state_commit = Commit(path_depth, max_depth,
                                 remaining_delegation_depth, expiry,
                                 policy_version, single_op_cost_cap,
                                 allocation_id, allocation_state_commit,
                                 issuer_commitment_i, nonce_i)
credential_commit  = Commit(parent_commit, child_commit,
                            delegated_scope_commit, delegation_state_commit,
                            issuer_epoch)
```

- `parent_signature`：父 Agent 用其注册私钥对委托边摘要签名，表示父方发起委托。
- `issuer_attestation`：可信 Delegation Issuer 在验证父签名、父子身份、Scope 非扩张、DelegationState 转换和 nonce 未用后签发的背书。
- 本阶段选择“父签名 + 可信签发方背书”，不选“直接在 Groth16 内验证 Ed25519 签名”。理由见 `TRUST_BOUNDARY_AND_HOLDER_BINDING.md`。
- 电路在 P2.5.1-B 中约束的是 `credential_commit` 与相关字段的一致性，不证明 `parent_signature` 或 `issuer_attestation` 的签名有效性；签名真实性由链外可信验证边界承担并作为输入条件。

### 2.5 执行请求与 PoP

```text
ExecutionRequest = (
  operation_id,
  exec_agent_id,
  credential_commit,
  task_commit,
  allocation_id,
  allocation_state_commit,
  state_version,
  request_commit,
  exec_nonce,
  epoch,
  op,
  target,
  pop_signature
)
```

- `request_commit` 复用 O2 的请求实例承诺语义，但扩展内容必须包含多 Agent 新字段；不得改变冻结 O2 的公开输入顺序。
- `exec_agent_id` 是本请求的凭证持有 Agent，最小版要求 `exec_agent_id = child_agent_id`；若执行端是现有 Executor 服务，它只是验签与执行方，不代替子 Agent 持有凭证或生成 PoP。
- `pop_signature = Sign(sk_child, credential_commit || request_commit || exec_nonce || epoch)`，用于证明调用方控制 `child_agent_id` 对应的私钥。
- `state_version` 是调用方读取的 Allocation Ledger 版本，必须由状态服务检查新鲜度；proof 本身不能证明它仍是当前版本。
- `allocation_id` 指向 Allocation Ledger 账户；`allocation_state_commit` 必须等于该账户当前状态承诺，不能只绑定原始 `amount` 或旧 `F` 值，详见 `BUDGET_ALLOCATION_AND_CONCURRENCY.md`。

---

## 3. 约束关系

### 3.1 Scope 非扩张

沿用 R1 第四维定义：

```text
Scope_child ⊆ Scope_parent
⟺ op_set_child       ⊆ op_set_parent
  ∧ target_set_child  ⊆ target_set_parent
  ∧ resource_set_child⊆ resource_set_parent
  ∧ role_set_child    ⊆ role_set_parent
```

- 不得把 `path_depth`、`expiry`、`policy_version`、预算字段写入 Scope 子集关系。
- 子 Agent 不能获得父 Agent 原本不具备的 `op`、`target`、`resource` 或 `role`。
- 联合操作使用交集语义，分拆子任务使用角色覆盖语义，见 `JOINT_ACTION_AND_PARTITIONED_SUBTASK.md`。

### 3.2 委托状态转换

根授权：

```text
path_depth_root = 0
remaining_delegation_depth_root = max_depth
```

每条委托边 `parent → child`：

```text
path_depth_child = path_depth_parent + 1
remaining_delegation_depth_child = remaining_delegation_depth_parent - 1
path_depth_child ≤ max_depth
remaining_delegation_depth_child ≥ 0
expiry_child ≤ expiry_parent
policy_version_child = policy_version_parent
single_op_cost_cap_child ≤ single_op_cost_cap_parent
```

有效期检查依赖可信时钟或可信 epoch；ZKP 不自动提供时间新鲜度。撤销状态的新鲜度同样依赖可信 epoch/状态服务。

### 3.3 委托凭据绑定

合法凭证必须同时满足：

1. `parent_agent_id` 在 Registry 中处于 `ACTIVE`，且签名公钥与 `parent_commit` 匹配；
2. `child_agent_id` 在 Registry 中处于 `ACTIVE`，且公钥与 `child_commit` 匹配；
3. `delegated_scope_commit` 对应实际委托 Scope，且逐维满足 Scope 非扩张；
4. `delegation_state_commit` 对应实际状态，并满足 §3.2；
5. `issuer_attestation` 来自当前可信 Issuer 与 `issuer_epoch`；
6. `nonce` 未被同一父节点/签发者重复使用；
7. `credential_commit` 与证明和后续执行请求中的承诺一致。

任一字段缺失、承诺不匹配、签名/背书验证失败、nonce 重用、父/子 Agent 状态非活跃，均应拒绝。

### 3.4 持有者证明

执行时要求：

```text
exec_agent_id = child_agent_id
Verify(
  public_key_of(child_agent_id),
  pop_signature,
  credential_commit || request_commit || exec_nonce || epoch
) = ACCEPT
```

- PoP 绑定当前请求、凭证和 epoch，防止把旧签名重放到不同请求。
- PoP 在链外由 Executor 前置门禁或可信 Agent Gateway 验证；当前最小方案不把 Ed25519 验签放进 Groth16。
- PoP 证明“控制私钥”，不证明私钥未被复制，也不阻止 Agent 主动共享私钥。

### 3.5 实际执行授权

在当前 O2 基础上：

- 冻结 O2 的五个公开输入保持为 `approval_tag`、`request_commit`、`policy_version`、`op_digest`、`nullifier`，顺序与 `experiments/cross_proof_system_spec/O2_RELATION_SPEC.md:69-81` 一致；
- 新多 Agent 关系必须使用新 relation id 与新 VK，不得复用 O2 VK；
- 新关系应绑定 `credential_commit`、`task_commit`、`allocation_id/state_version`、`exec_agent_id` 的承诺与 O2 的 `request_commit`/`op_digest`/`nullifier`；
- Executor 仍按现有 `operation_id`、`binding_digest`、`arguments_digest` 执行请求层绑定；多 Agent 字段应先纳入新的 `request_commit`，不直接改写冻结 `ToolCallBinding`。

---

## 4. 三个具体示例

本节示例只用于说明语义，不产生实验结果。

### 4.1 合法委托

```text
Root Scope = (
  op_set={1,2},
  target_set={1,2,3},
  resource_set={R1,R2},
  role_set={ANALYZE,EXECUTE}
)
Root DelegationState: path_depth=0, max_depth=2,
  remaining_delegation_depth=2, expiry=100, policy_version=1,
  single_op_cost_cap=10, allocation=100

Child A Scope = (
  op_set={1},
  target_set={2},
  resource_set={R1},
  role_set={ANALYZE}
)
Child A DelegationState: path_depth=1, max_depth=2,
  remaining_delegation_depth=1, expiry=90, policy_version=1,
  single_op_cost_cap=8, allocation=50
```

判定：`Scope_A ⊆ Scope_Root` 四维全部成立；深度、remaining、expiry、policy version、成本上限均满足转换；若父签名、Issuer 背书和 nonce 检查通过，则接受为合法委托边。

### 4.2 越权委托

```text
Parent Scope = (
  op_set={1}, target_set={2}, resource_set={R1}, role_set={ANALYZE}
)
Child Scope = (
  op_set={1,2}, target_set={2}, resource_set={R1}, role_set={ANALYZE}
)
```

判定：`op_set_child ⊄ op_set_parent`，即使父签名与 Issuer 背书形式有效，也必须拒绝。若子方把 `role_set` 增加 `EXECUTE`、把 `path_depth` 重置为 `0`、把 `remaining_delegation_depth` 增大或把 `expiry` 延长到父节点之后，同样拒绝。

### 4.3 多级委托

```text
Root:  Scope={op:{1,2}, target:{1,2,3}, role:{ANALYZE,EXECUTE}}, depth=0, remaining=3
  → A: Scope={op:{1,2}, target:{1,2}, role:{ANALYZE,EXECUTE}}, depth=1, remaining=2
    → B: Scope={op:{1}, target:{2}, role:{ANALYZE}}, depth=2, remaining=1
      → C: Scope={op:{1}, target:{2}, role:{ANALYZE}}, depth=3, remaining=0
```

判定：每一维 Scope 非扩张，深度逐步递增，remaining 逐步递减，`max_depth=3` 下 C 的 remaining 为 `0`，因此 C 不能再向下委托。若 C 再签一条子委托边，则 `path_depth_child=4 > max_depth` 且 `remaining_child=-1`，必须拒绝。

---

## 5. 与当前仓库的关系

| 对象 | 当前事实 | 本设计判断 |
|---|---|---|
| O2 五公开输入 | 固定五个 Scalar；`O2_RELATION_SPEC.md:69-81` | 冻结不变；新关系另行定义 |
| O2 23 witness | 固定字段；`O2_RELATION_SPEC.md:83-95` | 不改写；新关系通过承诺/摘要绑定 |
| `ToolCallBinding` | 14 字段，无 agent/delegation 字段；`src/online_budget/tool_binding.py:76-116` | 可复用请求层绑定；需扩展新的请求摘要 |
| `ExecutorAuthorization` v2 | 绑定 executor、grant、参数摘要；`executor_authorization.py:250-275,327-345` | 可复用执行授权模式；不足证明 Agent 持有人 |
| Receipt v2 | Executor 自签，多字段绑定；`execution_receipts.py:11-18` | 可复用证据格式；不得升级为执行真实性证明 |
| Journal INTENT/RESULT | `(operation_id, phase)` 幂等；`journal_backed_executor.py:428-545` | 可记录多 Agent 子任务事件；跨库原子性另需设计 |
| D11.3 StateStore CAS | 版本 + commitment + nullifier 条件更新；`state_store.rs:610-666` | 可作为 Allocation Ledger 的并发控制参照，不是现成委托树状态 |
| Allocation Ledger | 当前仓库不存在 | 本阶段新增设计对象，P2.5.1-B 才定义 schema |

---

## 6. 可进入证明关系与必须依赖系统的部分

| 类别 | 项目 |
|---|---|
| 可进入新 Groth16 关系 | Scope 四维非扩张、DelegationState 深度/expiry/policy/cost cap 转换、credential/task/allocation 承诺一致性、joint 交集或 partition 覆盖关系、相对于某 `allocation_state_commit` 的 `sum(child_allocations) <= F_parent` |
| 必须由链下服务承担 | Agent Registry 身份状态、父签名与 Issuer 背书验证、PoP 验签、可信时钟/epoch、Allocation Ledger 的当前版本与原子写入、撤销状态发布、Journal 记录连续性 |
| 不能由本阶段声称 | 形式化 soundness/ZK/匿名性、ZKP 单独保证全局预算守恒、跨 Executor 全局防重放、外部 exactly-once、工具执行真实性、私钥不可共享 |

---

## 7. 待 P2.5.1-B 明确

1. `Commit(...)` 的具体 Poseidon 域分隔常量与字段顺序；
2. 新 relation id、公开输入集合与 witness 集合；
3. `delegated_scope_commit` 对集合的位编码/承诺方式；
4. Credential 与 Allocation Ledger 记录的精确摘要格式；
5. PoP 结果如何作为验签事实进入执行门禁与审计视图；
6. Agent Registry 与 Delegation Issuer 是否合并为同一服务；
7. 撤销/轮换/epoch 的最小可实现状态机；
8. 与 O2 proof 的组合方式：独立外层证明、递归组合还是执行层串联。
