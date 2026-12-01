# PROOF_RELATION_AND_SYSTEM_INTEGRATION

| 项 | 内容 |
|---|---|
| 阶段 | P2.5.1-A / A.1 预算层级守恒修正 |
| 基线 | P2.5.1-A: `f4c795a37d30abf99b4efd18171dbca77f879667`；A.1: `11f09acbc695f63a360c45425790b31b846cd0b` |
| 状态 | 研究设计，未实现电路、协议或业务代码 |
| 主题 | ZKP 关系、公开输入、私有 witness、链下状态与执行证据整合 |

本文档把 `MINIMAL_AUTHORIZATION_RELATION.md`、`TRUST_BOUNDARY_AND_HOLDER_BINDING.md`、`BUDGET_ALLOCATION_AND_CONCURRENCY.md` 与 `JOINT_ACTION_AND_PARTITIONED_SUBTASK.md` 整合成端到端模型。所有关系名和字段都是设计草案；P2.5.1-B 之前不得视为已冻结 relation。

---

## 1. 端到端流程

| 步骤 | 参与方 | 输入/输出 | 责任边界 |
|---|---|---|---|
| 1. Agent 身份注册 | Agent Registry | `agent_id → public_key_commit, key_id, status, epoch` | Registry 证明标识—公钥绑定；不证明授权 |
| 2. 委托凭证签发 | Parent Agent + Delegation Issuer | 父签名委托边 + Issuer attestation | 链外验证父签名、Scope/State 转换与 nonce |
| 3. 子 Agent 接收凭证 | Child Agent | `credential_commit`、`allocation` 申请 | 凭证可复制；仅凭凭证不能执行 |
| 4. Proof of Possession | Child Agent + 执行门禁 | `pop = Sign(sk_child, credential_commit || request_commit || exec_nonce || epoch)` | 链外验签；不进 Groth16；不证明私钥未共享 |
| 5. 授权与预算状态检查 | Allocation Ledger Service | `expected_version → current_version`、`state_commit`、`allocation_id` | CAS/事务保证版本与原子写入；ZKP 不保证新鲜度 |
| 6. ZKP 生成与验证 | Prover / Verifier | 新关系 proof；绑定 credential/task/allocation/O2 摘要 | 证明局部授权关系；不验签、不查当前状态 |
| 7. Executor 执行 | Executor | 现有 `operation_id`/`binding_digest`/`arguments_digest` + 新摘要 | 执行门禁；不证明外部工具真实副作用 |
| 8. Journal / Receipt 记录 | Executor + Journal | INTENT/RESULT、自签 Receipt、新字段摘要 | 证据链；Receipt 不是执行真实性证明 |
| 9. 独立验证与审计 | Verifier / Auditor | proof + attestation + ledger 事件链 + Journal + Receipt | 分别核验各层；不得把一层结论外推到另一层 |

执行门禁在步骤 6/7 之前必须独立检查步骤 2、4、5 的链外事实；proof 通过不能代替这些检查。

---

## 2. 新 Groth16 关系草案

### 2.1 Relation 标识

```text
P2_5_1_MINIMAL_MULTI_AGENT_V0   -- 设计标签，尚未冻结、尚未实现
```

- 不得复用冻结 O2 relation `p2-3-2-2-b-ac1-identity-direct-v1` 的 VK；
- O2 的五个公开输入与 23 个 witness 字段保持不变，见 `experiments/cross_proof_system_spec/O2_RELATION_SPEC.md:69-95`；
- 新关系可以引用 O2 的 `request_commit`、`op_digest`、`nullifier` 摘要，但不修改 O2 定义。

### 2.2 候选公开输入

以下是设计候选，P2.5.1-B 才能冻结具体集合和顺序：

| 名称 | 含义 | 隐私影响 |
|---|---|---|
| `credential_commit` | 委托凭证承诺 | 避免公开 parent/child 明文身份；仍可能形成可链接性 |
| `task_commit` | 任务/子任务分解承诺 | 隐藏任务明细，绑定任务集合 |
| `allocation_state_commit` | 父账户状态承诺，覆盖 `A/C/D/L/Q/F/R/version/epoch/status` | 避免公开具体余额；需配合可信 freshness 检查 |
| `allocation_id_commit` | 分配记录承诺 | 避免公开节点关系；审计时可通过 ledger 解引用 |
| `exec_agent_commit` | 执行 Agent 公钥/身份承诺 | 避免公开 `agent_id`；PoP 链外验证绑定明文公钥 |
| `op_digest` | 复用 O2 操作摘要 | 当前 O2 已公开同名字段 |
| `request_commit` | 复用 O2 请求实例承诺 | 当前 O2 已公开同名字段 |
| `nullifier` | 复用 O2 防重放标签 | 当前 O2 已公开同名字段 |
| `policy_version` | 策略版本 | 当前 O2 已公开同名字段 |
| `state_version` 或 freshness attestation commit | 状态新鲜度候选 | 公开 version 会泄露活动次数；待隐私评估决定 |

不得把完整委托路径、完整 Scope 集合、父/子 Agent 明文身份、签名私钥或 PoP 签名作为公开输入。

### 2.3 候选私有 witness

```text
parent_agent_id, parent_public_key, parent_key_id,
child_agent_id, child_public_key, child_key_id,
op_set_parent, target_set_parent, resource_set_parent, role_set_parent,
op_set_child, target_set_child, resource_set_child, role_set_child,
path_depth_parent, path_depth_child,
max_depth, remaining_delegation_depth_parent, remaining_delegation_depth_child,
expiry_parent, expiry_child, policy_version,
single_op_cost_cap_parent, single_op_cost_cap_child,
allocation_principal, subtree_consumed, net_lien, frozen, free, reclaimed,
state_version_witness,
delegation_nonce, exec_nonce, epoch_witness,
scope_blinding, state_blinding, task_blinding, credential_blinding,
issuer_id_witness, issuer_epoch_witness,
subtask_set, role_assignment, participant_set,
parent_signature_witness, issuer_attestation_witness, pop_signature_witness
```

- `reclaimed` 指当前账户自身向直接父账户的回收流出，不聚合子账户的 `R`；子账户回收流入体现在当前账户的 `free`；
- 签名 witness 只用于承诺/摘要一致性；当前最小关系**不验证**签名有效性。
- 具体哪些字段需要位分解、范围约束或集合编码，留待 P2.5.1-B。

### 2.4 约束组

| 组 | 关系 | 说明 |
|---|---|---|
| C1 Scope 非扩张 | `Scope_child ⊆ Scope_parent` 四维逐项 | 不得含深度/预算/expiry |
| C2 DelegationState 转换 | `path_depth_child=path_depth_parent+1`、`remaining_child=remaining_parent-1`、`expiry_child≤expiry_parent`、`policy_version_child=policy_version_parent`、`single_op_cost_cap_child≤single_op_cost_cap_parent` | 依赖可信 epoch 做时间新鲜度检查 |
| C3 凭证承诺一致性 | `credential_commit` 绑定 parent/child/scope/state/issuer epoch/nonce | 不验签 |
| C4 任务模式 | Partition：`∀sub_k: sub_k ∈ Scope_{f(k)}` 且分解覆盖；Joint：`action ∈ ⋂ Scope_i` | 两种模式不得混用；最小版优先 Partition |
| C5 预算局部一致性 | `A_i=D_i+L_i+Q_i+F_i+R_i`；`sum(child_allocations) ≤ F_parent`；`cost ≤ F_i` 且 `cost ≤ single_op_cost_cap_i`；消费传播 `D/L` | 不证明 state commit 是当前版本，也不证明祖先传播已原子执行 |
| C6 O2 摘要绑定 | `request_commit`、`op_digest`、`nullifier`、`policy_version` 与执行请求一致 | 不修改冻结 O2 关系 |

---

## 3. 公开、私有与链下字段分类

| 字段 | 公开输入 | 私有 witness | 链下可信服务 | 理由 |
|---|---|---|---|---|
| `agent_id` 明文 | 否 | 可 | Registry | 避免身份泄露；PoP 由执行门禁链外验签 |
| `public_key_commit` | 可作为 `exec_agent_commit` | 明文可 | Registry | 承诺可公开，明文由 Registry 维护 |
| `parent/child_agent_id` | 否 | 是 | Issuer | 委托路径敏感 |
| 四维 Scope 集合 | 否 | 是 | Issuer 可验证摘要 | 隐藏权限细节 |
| `path_depth/remaining` | 否 | 是 | Issuer 检查 | 隐藏委托结构 |
| `expiry/epoch` | 否或承诺 | 是 | 权威时钟/epoch | ZKP 不提供时间新鲜度 |
| `credential_commit` | 是 | 否 | Issuer 签发 | 证明绑定视图 |
| `issuer_attestation` | 否 | 摘要可 | Issuer/Verifier | 链外验签，不进电路 |
| `parent_signature` | 否 | 摘要可 | Issuer | 链外验签，不进电路 |
| `pop_signature` | 否 | 摘要可 | 执行门禁 | 链外验签，不进电路 |
| `allocation_id` 明文 | 否 | 是 | Ledger | 避免资源关系泄露 |
| `allocation_state_commit` | 是 | 是 | Ledger | 证明修正不变量下的局部守恒，新鲜度由服务判定 |
| `state_version` | 待定 | 可 | Ledger | 公开会泄露活动次数 |
| `task_commit` | 是 | 否 | 父 Agent | 绑定任务集合 |
| `subtask_set` 明细 | 否 | 是 | 可选审计视图 | 隐藏任务分解 |
| `operation_id` | 由现有执行链承载 | 可 | Executor/Journal | 不直接新增强公开输入 |
| `request_commit/op_digest/nullifier/policy_version` | 是 | 否 | O2/执行链 | 复用 O2 公开输入语义 |
| Receipt/Journal 摘要 | 否 | 可 | Executor/Journal | 记录证据，不作为 zk 关系输入 |

---

## 4. 链下状态服务

| 服务 | 维护内容 | 必须可信的性质 | 不承担 |
|---|---|---|---|
| Agent Registry | `agent_id`、公钥、key_id、status、epoch | 注册真实性、状态发布 | 权限授权 |
| Delegation Issuer | 委托边验证、attestation、nonce 登记 | 正确验证父签名与语义；密钥可信 | PoP、预算状态、执行真实性 |
| Allocation Ledger | 节点账户、分配事件、子树消费/净 lien、冻结/回收、版本/CAS | 原子更新、祖先传播、事件顺序、版本新鲜度 | Scope 正确性（由 proof/issuer） |
| 权威时钟 / epoch | 当前 epoch | 时间新鲜度 | ZK 时间证明 |
| Executor / Agent Gateway | PoP 验签、执行门禁、现有绑定 | 验签正确、按策略拒绝 | 外部工具真实执行 |
| Journal | INTENT/RESULT、幂等键、签名链 | 记录连续性与内容绑定 | 执行真实性、跨库原子性 |
| 本地 nullifier store | O2 nullifier 消费 | 本地唯一消费 | 跨 Executor/抗回滚全局防重放 |

---

## 5. 与当前仓库的复用判断

| 现有实现 | 事实依据 | 复用 / 扩展 / 不能直接推断 |
|---|---|---|
| O2 五公开输入与 23 witness | `O2_RELATION_SPEC.md:69-95` | 复用为内层/摘要语义；不得改名、重排或复用 VK |
| Poseidon 域与 SHA256→Fr 边界 | `O2_RELATION_SPEC.md:62-67`、`POSEIDON_PARAMETERS.md` | 复用编码方法；新字段需新域，P2.5.1-B 决定 |
| `ToolCallBinding` 14 字段 | `src/online_budget/tool_binding.py:76-116` | 复用请求/参数绑定；不含 agent/delegation，需扩展新请求摘要 |
| `ExecutorAuthorization` v2 | `src/online_budget/executor_authorization.py:250-275,327-345` | 复用 executor 与参数绑定；不能证明 Agent holder |
| `ExecutionReceipt` v2 | `src/online_budget/execution_receipts.py:11-18` | 复用多字段自签证据；不得升级为执行真实性证明 |
| Journal INTENT/RESULT | `src/online_budget/journal_backed_executor.py:428-545` | 复用子任务事件记录；与 Ledger 跨库原子性需另设计 |
| Journal 幂等键 | `src/online_budget/journal_idempotency.py:64-96` | 复用 `(operation_id, phase)` 模式；无 agent 维度 |
| ExecutionStore | `src/online_budget/execution_store.py:31-35,92-138` | 复用 `operation_id` 主键与冲突检测；与 Journal 无跨库原子性 |
| D10 Coordinator CAS | `src/online_budget/coordinator.py:410-500` | 复用事务/CAS 思路；它是消费账本，不是分配树 |
| D11.3 StateStore CAS | `experiments/d11_3_c_coordinator/src/state_store.rs:610-666` | 复用版本 + commitment + nullifier CAS 模式；不能直接当 Allocation Ledger |
| 本地 nullifier store | `experiments/agent_iam_zkp_iam_integration/src/nullifier_store.rs` | 复用本地消费边界；不得声称全局防重放 |
| E0 不支持项 | `docs/E0_TRUST_ASSUMPTIONS_FREEZE.md:287-311` | 必须继承边界：无 G1b、无 exactly-once、无执行真实性、无抗回滚全局重放 |

---

## 6. 审计视图

独立验证者应分别检查：

1. **证明层**：新 relation proof 对候选公开输入通过；O2 摘要一致。
2. **身份/凭据层**：Registry 状态、父签名、Issuer attestation、PoP 验签事实。
3. **状态层**：Allocation Ledger 事件链、版本单调、`A=D+L+Q+F+R` 与 `A_root=D_root+Σ(F_v+Q_v)` 不变量、消费祖先传播、自底向上回收、冲突拒绝记录。
4. **执行证据层**：Journal 签名链、INTENT/RESULT、Receipt v2 字段绑定。
5. **边界声明**：上述检查不推出外部工具真实执行、全局防重放、私钥唯一持有或形式化隐私。

---

## 7. 明确不能推断的结论

- proof 通过 ≠ PoP 已验证；
- PoP 通过 ≠ 私钥未被共享；
- Issuer attestation 有效 ≠ 当前预算状态新鲜；
- `state_commit` 被证明 ≠ 它是 Allocation Ledger 当前值；
- 子账户消费未沿祖先传播 `D/L` ≠ 层级预算守恒；
- Journal/Receipt 验签通过 ≠ 外部工具已执行；
- 子任务全部有 Receipt ≠ 全局原子完成；
- 本设计为研究草案 ≠ 已实现安全协议或可声称性能优势。

---

## 8. 待 P2.5.1-B 明确

1. 冻结新 relation id、公开输入顺序与 witness 顺序；
2. 确定集合编码、位分解与范围约束；
3. 确定 `state_version` 与 `state_commit` 的公开策略；
4. 确定 PoP/attestation 验签事实如何进入审计，而不进入电路验签；
5. 设计 Allocation Ledger schema 与 Journal/Receipt 的关联字段；
6. 设计正负例测试向量：Scope 扩张、深度绕过、凭据伪造、PoP 缺失、stale state、兄弟超额分配、角色错配；
7. 决定 O2 proof 与新 proof 的组合方式及是否需要递归证明；
8. 确定消费时祖先 `D/L` 传播在电路中的约束粒度，以及 `Q/R` 是否进入公开承诺视图。
