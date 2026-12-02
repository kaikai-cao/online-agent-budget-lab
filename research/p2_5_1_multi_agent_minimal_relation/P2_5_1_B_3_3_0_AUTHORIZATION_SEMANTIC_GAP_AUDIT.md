# P2.5.1-B.3.3.0 — Authorization Semantic Gap Audit

| 项 | 内容 |
|---|---|
| 阶段 | `P2.5.1-B.3.3.0 — Authorization Semantic Gap Audit` |
| 仓库 | `kaikai-cao/online-agent-budget-lab` |
| 基线分支 | `p2-5-1-b-3-2-e2e-proof-composition` |
| 基线 SHA | `30a2ec69f3bf53c29370950291249ae68f130061` |
| 新分支 | `p2-5-1-b-3-3-0-authorization-semantic-gap-audit` |
| 独立 worktree | `D:\Research\online-agent-budget-lab-p2-5-1-b-3-3-0-authorization-semantic-gap-audit` |
| 本阶段性质 | 研究设计与接口审计；不编写 Rust 电路代码；不修改冻结模块 |
| 唯一允许新增文件 | 本报告 |
| 最终状态 | `P2_5_1_B_3_3_0 = READY_FOR_INDEPENDENT_REVIEW` |
| 审计日期 | `2026-12-02` |

> 提交对象无法在自身内容中自引用。本报告的最终提交 SHA 以 Git HEAD、跟踪远端 HEAD 与 `git ls-remote` 三者核验结果为准；本报告中只固定记录基线和审计对象，不伪造最终 SHA。

---

## 0. 审计结论摘要

本阶段基于指定基线中的实际源码与既有冻结设计文档，对 O2、B.3.1.8、B.3.1.9、B.3.2 的关系语义进行源码级审计。结论如下：

1. 当前证明链已经实现并测试了：

   ```text
   O2 冻结关系
   + B.3.1.8 allocation / membership / O2 request-edge binding
   + B.3.1.9 两份 Groth16 proof 独立验证与 request_commit 对齐
   + B.3.1.10 Host Canonical Edge Normalization
   + B.3.2 端到端双证明组合
   ```

2. 当前证明链没有实现：

   ```text
   O2.op       ∈ ChildAgent.op_set
   O2.target   ∈ ChildAgent.target_set
   selected_resource ∈ ChildAgent.resource_set
   assigned_role     ∈ ChildAgent.role_set
   Scope_child ⊆ Scope_parent
   DelegationState 转换
   Credential Commitment 一致性
   Parent / Issuer 签名真实性
   Proof of Possession
   Task / Subtask 授权覆盖
   ```

3. 因此，`request_commit` 对齐只能说明两份 proof 绑定同一个请求实例，不能推出该请求中的 action 落在某个子 Agent 的授权范围内。

4. 架构上给出**条件性 Option A 推荐**：新增独立 Authorization Scope Proof 与独立 relation id / VK，由验证器分别验证 O2 proof、B.3.1.8 proof 与新授权 proof，并检查所有共享承诺字段。该推荐以 resource-edge 映射、role 编码、resource_set 编码和 scope_commit 编码先冻结为前提；在这些开放项关闭前，不得进入具体 Scope gadget 实现，也不得声称完整授权关系成立。

5. 本阶段没有发现既有证明实现被推翻的证据；发现的是一个明确的语义边界：当前系统回答的是“同一请求与同一 allocation edge 绑定关系是否成立”，尚未回答“这个 Agent 是否有权对该资源执行该动作”。

---

## 1. Git 基线、隔离与文件范围

### 1.1 只读门禁结果

开始前按任务包执行只读门禁，确认：

```text
基线提交存在：
30a2ec69f3bf53c29370950291249ae68f130061 9e9239c630de868c59c590ac0e6e0209ea2f26b5

基线分支本地 HEAD：
30a2ec69f3bf53c29370950291249ae68f130061

远端基线分支：
30a2ec69f3bf53c29370950291249ae68f130061 refs/heads/p2-5-1-b-3-2-e2e-proof-composition

新分支：本地不存在，远端不存在
目标 worktree 路径：不存在
主工作区既有未跟踪目录：未触碰、未清理、未移动
```

随后从指定 SHA 创建独立 worktree。新 worktree 起点：

```text
HEAD = 30a2ec69f3bf53c29370950291249ae68f130061
branch = p2-5-1-b-3-3-0-authorization-semantic-gap-audit
status --short = empty
```

### 1.2 文件范围

本阶段只允许新增：

```text
research/p2_5_1_multi_agent_minimal_relation/
P2_5_1_B_3_3_0_AUTHORIZATION_SEMANTIC_GAP_AUDIT.md
```

本阶段没有 Rust 代码变化，没有 Cargo.toml / Cargo.lock 变化，没有测试文件变化。

严格未修改：

```text
experiments/agent_iam_zkp_ac1/**
experiments/agent_iam_zkp_ac1_perf/**
experiments/p2_5_1_b3_groth16_spike/**
experiments/p2_5_1_b3_cross_proof_verifier/**
experiments/p2_5_1_b3_host_boundary/**
experiments/p2_5_1_b3_e2e_composition/**
experiments/cross_proof_system_spec/**
research/p2_5_1_multi_agent_minimal_relation/ 既有全部冻结文档
```

---

## 2. 直接源码审计对象

本报告的结论以指定基线中的实际源码为准，不复制历史总结作为事实依据。

### 2.1 O2 关系源码与规范

| 文件 | 审计重点 |
|---|---|
| `experiments/cross_proof_system_spec/O2_RELATION_SPEC.md` | 五公开输入顺序、23 witness、域、请求承诺、操作摘要、策略约束、明确排除项 |
| `experiments/agent_iam_zkp_ac1_perf/src/opt_identity_direct.rs` | R1CS 中 `policy_version`、`op`、`target`、`authorized_op`、`authorized_target`、`op_digest` 的实际约束 |
| `experiments/agent_iam_zkp_ac1/src/ac1_witness.rs` | native witness 中 `request_commit` 与 `op_digest` 的构造方式 |
| `experiments/agent_iam_zkp_ac1/src/ac1_public_inputs.rs` | O2 五公开输入结构 |

关键源码事实：

```text
experiments/cross_proof_system_spec/O2_RELATION_SPEC.md:71-79
public inputs = approval_tag, request_commit, policy_version, op_digest, nullifier

experiments/cross_proof_system_spec/O2_RELATION_SPEC.md:103-105
request_commit = Poseidon(DOMAIN_REQUEST, request_ref, rho_req)

experiments/cross_proof_system_spec/O2_RELATION_SPEC.md:153-156
op_digest = Poseidon(DOMAIN_OPERATION, op, target, request_commit, anchor_tag)

experiments/cross_proof_system_spec/O2_RELATION_SPEC.md:168-179
op ∈ {1,2}
target ∈ {1,2,3}
op = authorized_op
target = authorized_target
policy_version = 1

experiments/agent_iam_zkp_ac1_perf/src/opt_identity_direct.rs:117
policy_version.enforce_equal(&FpVar::one())?;

experiments/agent_iam_zkp_ac1_perf/src/opt_identity_direct.rs:201-209
(op-1)(op-2)=0
(target-1)(target-2)(target-3)=0
op = authorized_op
target = authorized_target

experiments/agent_iam_zkp_ac1_perf/src/opt_identity_direct.rs:269-280
op_digest_calc = Poseidon(DOMAIN_OPERATION, op, target, request_commit, anchor_tag)
op_digest_calc == op_digest public input
```

### 2.2 B.3.1.8 关系源码

| 文件 | 审计重点 |
|---|---|
| `experiments/p2_5_1_b3_groth16_spike/src/circuit.rs` | `O2RequestBoundMembershipCircuit`、B.3.1.8 公开输入顺序、`target.edge_id` 复用、O2 request-edge binding |
| `experiments/p2_5_1_b3_groth16_spike/tests/o2_request_bound_membership.rs` | 正向与负向测试覆盖 |
| `research/p2_5_1_multi_agent_minimal_relation/P2_5_1_B_3_1_8_O2_REQUEST_BOUND_MEMBERSHIP.md` | B.3.1.8 冻结关系报告 |

关键源码事实：

```text
experiments/p2_5_1_b3_groth16_spike/src/circuit.rs:1655-1656
DOMAIN_O2_REQUEST_EDGE_BINDING = "P2_5_1_O2_REQUEST_EDGE_BINDING_V1"
O2_REQUEST_EDGE_BINDING_SCHEMA = 1

experiments/p2_5_1_b3_groth16_spike/src/circuit.rs:1660-1672
o2_request_edge_binding_commit_native(
    request_commit, edge_id, nonce
) = Poseidon(domain, schema, request_commit, edge_id, nonce)

experiments/p2_5_1_b3_groth16_spike/src/circuit.rs:1676-1692
enforce_o2_request_edge_binding_from_vars(
    request_commit, edge_id, nonce, expected_commit
)

experiments/p2_5_1_b3_groth16_spike/src/circuit.rs:1799-1808
B.3.1.8 公开输入顺序：
0 expected_allocation_state_commit
1 expected_o2_request_commit
2 expected_o2_edge_binding_commit

experiments/p2_5_1_b3_groth16_spike/src/circuit.rs:1948-1955
nonce = new_witness(target_edge_binding_nonce)
enforce_o2_request_edge_binding_from_vars(
    expected_o2_request_commit,
    target_edge_id,
    nonce,
    expected_o2_edge_binding_commit
)
```

其中 `target_edge_id` 同时进入 membership 关系和 O2 request-edge binding，这是 B.3.1.8 的实际同一性来源；但源码中没有 `op`、`target`、`resource`、`role` 与 Scope 集合之间的约束。

### 2.3 B.3.1.9 双证明验证器源码

| 文件 | 审计重点 |
|---|---|
| `experiments/p2_5_1_b3_cross_proof_verifier/src/lib.rs` | `DualProofVerifier`、`VerificationError`、`verify_dual_proof`、`verify_dual_typed` |
| `experiments/p2_5_1_b3_cross_proof_verifier/tests/dual_proof_verifier.rs` | 双 proof 独立验证、错误 VK、输入数量与 request mismatch 负例 |
| `research/p2_5_1_multi_agent_minimal_relation/P2_5_1_B_3_1_9_DUAL_PROOF_VERIFIER.md` | B.3.1.9 关系边界 |

关键源码事实：

```text
experiments/p2_5_1_b3_cross_proof_verifier/src/lib.rs:86-92
VerificationError =
  InvalidO2PublicInputCount
  InvalidB318PublicInputCount
  InvalidO2Proof
  InvalidB318Proof
  RequestCommitMismatch

experiments/p2_5_1_b3_cross_proof_verifier/src/lib.rs:116-127
DualProofVerifier 持有两套独立 PreparedVerifyingKey

experiments/p2_5_1_b3_cross_proof_verifier/src/lib.rs:150-168
O2 proof 与 B318 proof 分别用各自 VK 验证

experiments/p2_5_1_b3_cross_proof_verifier/src/lib.rs:170-172
o2_inputs.request_commit != b318_inputs.expected_o2_request_commit
=> RequestCommitMismatch
```

验证器中的 `O2PublicInputs` 确实解析了 `op_digest`，但它只是 O2 五公开输入结构的一部分；验证器没有把 `op_digest` 与 B.3.1.8 或任何 Scope 承诺进行比较，也没有重新解释其中的 `op`、`target`。

### 2.4 B.3.2 端到端组合源码

| 文件 | 审计重点 |
|---|---|
| `experiments/p2_5_1_b3_e2e_composition/src/lib.rs` | `PreparedB318`、`normalize_and_prepare_b318` |
| `experiments/p2_5_1_b3_e2e_composition/tests/end_to_end_dual_proof.rs` | 原始边反转、规范化、真实双 proof、替代请求负例 |
| `research/p2_5_1_multi_agent_minimal_relation/P2_5_1_B_3_2_END_TO_END_PROOF_COMPOSITION.md` | B.3.2 组合边界 |

关键源码事实：

```text
experiments/p2_5_1_b3_e2e_composition/src/lib.rs:49-64
PreparedB318 持有 CanonicalEdgeSet、O2RequestBoundMembershipCircuit、B318PublicInputs

experiments/p2_5_1_b3_e2e_composition/src/lib.rs:71-106
normalize_and_prepare_b318(
    account, edges, target_index, o2_request_commit, edge_binding_nonce
)
先规范化边集合，再用 canonical_edges.edge_set() 构造电路，
并从同一电路提取 B318PublicInputs

experiments/p2_5_1_b3_e2e_composition/tests/end_to_end_dual_proof.rs:83
canonical edges = edge-a-b, edge-a-c

experiments/p2_5_1_b3_e2e_composition/tests/end_to_end_dual_proof.rs:115-120
alternate_request_commit = o2_typed.request_commit + Fr::from(1u64)

experiments/p2_5_1_b3_e2e_composition/tests/end_to_end_dual_proof.rs:238
Err(VerificationError::RequestCommitMismatch)
```

B.3.2 的关键负例证明：替代请求的 B.3.1.8 proof 可以在自身 VK / 自身公开输入下有效，但被 `DualProofVerifier` 因 request 对齐失败而拒绝。它证明的是跨证明 request 绑定，不是 Agent Scope 授权。

### 2.5 冻结设计文档

| 文件 | 审计重点 |
|---|---|
| `research/p2_5_1_multi_agent_minimal_relation/MINIMAL_AUTHORIZATION_RELATION.md` | Scope、DelegationState、DelegationCredential、PoP、Scope 非扩张、状态转换 |
| `research/p2_5_1_multi_agent_minimal_relation/JOINT_ACTION_AND_PARTITIONED_SUBTASK.md` | Partitioned Subtask 授权关系与最小模式选择 |
| `research/p2_5_1_multi_agent_minimal_relation/PROOF_RELATION_AND_SYSTEM_INTEGRATION.md` | 公开输入、私有 witness、C1–C6 约束组、链下服务 |
| `research/p2_5_1_multi_agent_minimal_relation/TRUST_BOUNDARY_AND_HOLDER_BINDING.md` | 父签名、Issuer attestation、PoP、Registry 与信任边界 |
| `research/p2_5_multi_agent_authorization/MULTI_AGENT_AUTHORIZATION_MODEL.md` | P2.5.0-R1 原始 Scope 与 DelegationState 定义 |

---

## 3. 冻结关系的实际语义矩阵

### 3.1 O2 实际关系

O2 的五个公开输入顺序固定为：

```text
0 approval_tag
1 request_commit
2 policy_version
3 op_digest
4 nullifier
```

核心关系：

```text
request_commit =
    Poseidon(DOMAIN_REQUEST, request_ref, rho_req)

op_digest =
    Poseidon(
        DOMAIN_OPERATION,
        op,
        target,
        request_commit,
        anchor_tag
    )

op ∈ {1, 2}
target ∈ {1, 2, 3}
op = authorized_op
target = authorized_target
policy_version = 1
```

O2 实际证明的是：

```text
存在一个满足冻结策略 v1 的私有 witness 集合，
使 request_commit、approval_tag、op_digest、nullifier
与冻结 Poseidon / 策略关系一致。
```

O2 没有证明或实现：

```text
多 Agent Scope 四维集合
Parent → Child 委托关系
Scope_child ⊆ Scope_parent
resource ∈ authorized_resource_set
role ∈ authorized_role_set
Registry / Issuer / PoP 签名验证
外部审批事实真实性
```

因此：

- `request_commit` 是请求实例承诺，不是完整操作授权摘要；
- `op_digest` 才绑定 `op`、`target`、`request_commit`、`anchor_tag`；
- `op_digest` 绑定的是冻结 O2 关系中的单次操作字段，不是子 Agent 授权范围；
- O2 的 `authorized_op` / `authorized_target` 是私有 witness 约束目标，不证明它们来自可信授权集合。

### 3.2 B.3.1.8 实际关系

B.3.1.8 的三个逻辑公开输入顺序固定为：

```text
0 expected_allocation_state_commit
1 expected_o2_request_commit
2 expected_o2_edge_binding_commit
```

它在 B.3.1.5–B.3.1.7 的基础上加入：

```text
C_o2_edge =
    Poseidon(
        D_o2_edge,
        schema,
        o2_request_commit,
        target.edge_id,
        rho_edge
    )
```

其中：

```text
D_o2_edge  = DOMAIN_O2_REQUEST_EDGE_BINDING
schema     = O2_REQUEST_EDGE_BINDING_SCHEMA = 1
o2_request_commit = 冻结 O2 的第二公开输入
target.edge_id    = membership 已选中的同一私有边变量
rho_edge          = 私有 nonce
C_o2_edge         = 公开 edge binding commitment
```

B.3.1.8 实际证明的是：

```text
Allocation State Commitment 重算成立
∧ EdgeSet Commitment 重算成立
∧ 目标边属于已承诺边集合
∧ 目标边字段满足 B.1 / R4 状态语义
∧ 同一 target.edge_id 与 O2 request_commit 共同打开 C_o2_edge
```

B.3.1.8 没有约束：

```text
op ∈ child.op_set
target ∈ child.target_set
resource ∈ child.resource_set
role ∈ child.role_set
Scope_child ⊆ Scope_parent
parent_commit / child_commit / credential_commit 一致性
DelegationState 深度、有效期、策略版本、单次成本上限转换
```

### 3.3 B.3.1.9 实际验证器

B.3.1.9 实际关系是：

```text
Verify_O2(VK_O2, x_O2, pi_O2) = 1
AND
Verify_B318(VK_B318, x_B318, pi_B318) = 1
AND
O2.public_inputs[1]
    ==
B318.expected_o2_request_commit
```

明确边界：

- 两份 proof 分别经过 Groth16 验证；
- 验证器持有两套独立 VK；
- 它不是递归 SNARK；
- 它不是 proof aggregation；
- 它没有在一份 proof 中验证另一份 proof；
- 它没有比较或重新解释 `op_digest`；
- 它没有 Scope、credential、resource、role 或签名验证。

### 3.4 B.3.2 实际端到端流程

B.3.2 实现的是：

```text
raw Edge
  ↓
normalize_edge_set
  ↓
CanonicalEdgeSet
  ↓
normalize_and_prepare_b318
  ↓
PreparedB318(canonical_edges, circuit, public_inputs)
  ↓
真实 B.3.1.8 Groth16 proof
  ↓
DualProofVerifier
```

关键正确案例：

```text
O2 proof valid
B318 proof valid
O2.request_commit == B318.expected_o2_request_commit
=> Ok(())
```

关键负例：

```text
O2 proof valid
alternate B318 proof valid under its own VK/public inputs
O2.request_commit != alternate_B318.expected_o2_request_commit
=> RequestCommitMismatch
```

该负例是 request 跨证明绑定的有效证据，但不能外推为 action-scope 授权证据。

---

## 4. 当前已实现与未实现性质矩阵

| 安全性质 | 当前已有实现 | 当前证明范围 | 审计结论 |
|---|---|---|---|
| O2 单次 op/target 授权 | O2 | 已实现冻结关系：`op == authorized_op`、`target == authorized_target` | 已实现；不等于外部审批真实性或 Scope 授权 |
| Allocation State Commitment | B.3.1.x | 已实现有限关系：账户状态、边集合、allocation ID 组合重算 | 已实现有限承诺关系 |
| EdgeSet Membership | B.3.1.x | 已实现 one-hot 成员关系与字段语义 | 已实现；只证明目标边属于已承诺集合 |
| O2 `request_commit` 绑定边 ID | B.3.1.8 | 已实现 `C_o2_edge` | 已实现；只绑定请求实例与目标边 ID |
| 两份 proof 的 `request_commit` 对齐 | B.3.1.9 | 已实现双 proof 独立验证后比较 | 已实现；不属于 Scope 授权 |
| Host EdgeSet 规范化 | B.3.1.10 | 已实现排序、重复 raw ID、Fr 碰撞人工测试、字段语义 fail-closed | 已实现宿主边界；电路不证明 UTF-8 排序 |
| 端到端双证明 | B.3.2 | 已实现真实 setup/prove/verify 与关键负例 | 已实现组合流程 |
| Parent → Child Scope 非扩张 | 无 | 未实现 | 缺口 |
| DelegationState 转换 | 无 | 未实现 | 缺口 |
| Credential Commitment 一致性 | 无 | 未实现 | 缺口 |
| Task / Subtask 授权覆盖 | 无 | 未实现 | 缺口 |
| `op_digest` 与 Scope 关系绑定 | 无 | 未实现 | 缺口 |
| 具体 Resource 与授权资源集合关系 | 无 | 未实现 | 缺口 |
| Role 与 Agent 子任务分配关系 | 无 | 未实现 | 缺口 |
| Parent / Issuer 签名真实性 | 链下设计 | 未形成完整多 Agent 实现；当前电路不验签 | 链下边界，不得写成电路已证明 |
| PoP | 链下设计 | 未形成完整多 Agent 实现；当前电路不验签 | 链下边界，不得写成电路已证明 |

---

## 5. Action 与 Scope 语义缺口

### 5.1 当前字段视图

当前链路中可见的字段关系为：

```text
O2:
    request_commit
    op_digest
    nullifier
    policy_version

B3.1.8:
    allocation_state_commit
    expected_o2_request_commit
    expected_o2_edge_binding_commit

B3.1.9:
    两个 proof 独立验证
    仅比较 request_commit
```

当前尚未建立：

```text
O2.op
    ∈
ChildAgent.op_set

O2.target
    ∈
ChildAgent.target_set

selected_resource
    ∈
ChildAgent.resource_set

assigned_role
    ∈
ChildAgent.role_set

Scope_child ⊆ Scope_parent
```

因此，下面的推论不成立：

```text
O2 proof 验证通过
∧ B.3.1.8 proof 验证通过
∧ request_commit 相同
⇒ Agent 有权对该资源执行该动作
```

正确表述是：

```text
O2 proof 验证通过
∧ B.3.1.8 proof 验证通过
∧ request_commit 相同
⇒ 两份 proof 绑定到同一 O2 请求实例，
   且该请求实例与 B.3.1.8 的 O2 request-edge binding 公开关联点一致。
```

### 5.2 `edge-a-b` / `edge-a-c` 语义缺口场景

固定：

```text
同一 O2 proof
同一 request_commit
同一 account
同一合法 EdgeSet = {edge-a-b, edge-a-c}
同一 B.3.1.8 电路形状 <2,2>
```

构造两个语义候选：

```text
Case A:
    B.3.1.8 选择 edge-a-b

Case B:
    B.3.1.8 选择 edge-a-c
```

在现有电路中，两种选择都可以形成各自合法的 membership witness；对应的 `expected_o2_edge_binding_commit` 可以不同，但 `expected_o2_request_commit` 保持相同。只要两个 B.3.1.8 proof 自身有效，且 request_commit 与 O2 相同，`DualProofVerifier` 就无法仅凭 `request_commit` 区分这两个选择分别对应什么授权资源、什么角色、什么 Scope。

严格边界：

```text
不能声称 edge-a-c 就是未授权资源。
当前设计尚未冻结 action resource 与 allocation child_id / edge_id 的对应语义。
“缺少 resource-edge mapping 定义”本身就是必须解决的协议设计问题。
```

这正是 Action-Scope 缺口：

```text
request_commit 绑定请求实例；
op_digest 绑定 O2 中的 op/target/request_commit/anchor_tag；
B.3.1.8 绑定 request_commit 与 target.edge_id；
但没有任何电路关系证明 target.edge_id 所代表的资源
属于执行 Agent 的授权 resource_set，
也没有证明 op/target/role 属于该 Agent 的 Scope。
```

---

## 6. 最小授权关系契约候选

以下是下一阶段可实现的契约候选，不是当前已冻结关系。

### 6.1 最小研究模型

沿用冻结设计文档中优先选择的 Partitioned Subtask：

```text
Parent Agent
    ↓ DelegationCredential
Child Agent
    ↓
One Assigned Subtask
    ↓
One Authorized Action
    ↓
One Selected Allocation Resource
```

最小版只研究：

```text
一个父 Agent
一个子 Agent
一条委托边
一个被分配子任务
一个授权 action
一个被选中 allocation resource
```

暂不实现：

```text
Joint Action 多方交集
多子任务集合覆盖
多账户原子锁
完整 Allocation Ledger
完整预算守恒证明
电路内 Ed25519 验签
```

### 6.2 C1 — Scope Non-Expansion

四维 Scope：

```text
Scope_i = (
    op_set_i,
    target_set_i,
    resource_set_i,
    role_set_i
)
```

非扩张关系：

```text
Scope_child ⊆ Scope_parent
⟺ op_set_child       ⊆ op_set_parent
  ∧ target_set_child  ⊆ target_set_parent
  ∧ resource_set_child⊆ resource_set_parent
  ∧ role_set_child    ⊆ role_set_parent
```

不得混入：

```text
path_depth
remaining_delegation_depth
expiry
policy_version
budget
single_op_cost_cap
```

对 O2 已有枚举，推荐候选编码：

```text
op_set      : 2-bit mask, 对应 O2 op ∈ {1,2}
target_set  : 3-bit mask, 对应 O2 target ∈ {1,2,3}
```

集合包含可通过逐位约束实现：

```text
∀v ∈ {1,2}:
    bit(op_set_child, v) <= bit(op_set_parent, v)

∀v ∈ {1,2,3}:
    bit(target_set_child, v) <= bit(target_set_parent, v)
```

`resource_set` 与 `role_set` 的编码尚无冻结来源，标记为 `OPEN_DECISION`。

### 6.3 C2 — DelegationState Transition

每条委托边 `parent → child` 至少要求：

```text
path_depth_child
    = path_depth_parent + 1

remaining_depth_child
    = remaining_depth_parent - 1

expiry_child <= expiry_parent

policy_version_child
    = policy_version_parent

single_op_cost_cap_child
    <= single_op_cost_cap_parent
```

还需满足：

```text
path_depth_child <= max_depth
remaining_depth_child >= 0
```

所有整数运算必须采用显式范围约束与 checked arithmetic，不得依赖域回绕。

边界：

```text
可信时钟 / 当前 epoch / 撤销状态新鲜度仍由链下服务承担。
Groth16 proof 不提供时间新鲜度。
```

### 6.4 C3 — Credential Commitment Consistency

候选字段集合：

```text
parent_commit
child_commit
delegated_scope_commit
delegation_state_commit
issuer_epoch
nonce
credential_commit
```

候选结构：

```text
parent_commit =
    Commit(parent_agent_id, parent_public_key_commit, parent_key_id)

child_commit =
    Commit(child_agent_id, child_public_key_commit, child_key_id)

delegated_scope_commit =
    Commit(op_set_child, target_set_child, resource_set_child, role_set_child)

delegation_state_commit =
    Commit(
        path_depth,
        max_depth,
        remaining_delegation_depth,
        expiry,
        policy_version,
        single_op_cost_cap,
        allocation_id,
        allocation_state_commit,
        issuer_commitment,
        nonce
    )

credential_commit =
    Commit(
        parent_commit,
        child_commit,
        delegated_scope_commit,
        delegation_state_commit,
        issuer_epoch,
        credential_nonce
    )
```

明确边界：

- `Commit(...)` 的域分隔、schema、字段顺序、blinding 方式为 `OPEN_DECISION`；
- 不把父签名、Issuer attestation、PoP 的 Ed25519 验签写成电路已经实现；
- 电路可以约束摘要一致性，但签名真实性属于链下可信验证边界。

### 6.5 C4 — Partitioned Task Authorization

最小任务关系：

```text
sub_k = (op_k, target_k, resource_k, role_k)

op_k       ∈ op_set_child
target_k   ∈ target_set_child
resource_k ∈ resource_set_child
role_k     ∈ role_set_child
```

最小版只包含一个 `sub_k`。多子任务完整覆盖：

```text
⋃ sub_k = τ
decomposition_commit 绑定 τ 与 assignment f
```

留待后续扩展。

### 6.6 C5 — O2 Action Binding

冻结 O2 的操作摘要为：

```text
op_digest =
    Poseidon(
        DOMAIN_OPERATION,
        op,
        target,
        request_commit,
        anchor_tag
    )
```

新授权关系不能仅比较 `request_commit` 后宣称完成 action-scope 授权。至少需要明确以下二选一路径：

```text
路径 1：
新关系私有 witness 中包含 op、target、anchor_tag，
在电路内重算 op_digest，并与公开 op_digest 比较。

路径 2：
新关系通过另一个绑定承诺把授权 action 摘要绑定到 O2 的公开 op_digest，
验证器显式比较该字段。
```

无论哪种路径，都必须同时处理：

```text
request_commit
op_digest
policy_version
nullifier
```

只比较 `request_commit` 不足以建立 O2 action 与新 Scope 关系之间的关联。

### 6.7 C6 — Resource / Edge Binding

当前 B.3.1.8 已经证明：

```text
target.edge_id ∈ committed EdgeSet
∧ C_o2_edge = Poseidon(D_o2_edge, schema, o2_request_commit, target.edge_id, rho_edge)
```

但授权模型中的 `resource_k` 尚未与 `target.edge_id` 建立语义映射。

候选抽象关系：

```text
resource_edge_binding_commit =
    Poseidon(
        D_RESOURCE_EDGE_BINDING,
        schema,
        resource_commit,
        target.edge_id,
        resource_edge_nonce
    )
```

并要求：

```text
resource_k 对应 resource_commit
target.edge_id 是 B.3.1.8 已选中的同一 edge_id
resource_edge_binding_commit 在新授权关系与跨证明验证中一致
```

严禁未经依据假定：

```text
child_id == resource_id
target == resource_id
edge_id == target
```

该映射是 `OPEN_DECISION`，不是已冻结事实。

---

## 7. Public Inputs / Private Witness / Host-only 分类

以下是下一阶段新关系的候选分类，尚未冻结。

| 字段 | 推荐位置 | 理由 |
|---|---|---|
| `request_commit` | 公开输入 | 复用 O2 第二公开输入，用于跨证明实例对齐 |
| `op_digest` | 公开输入 | 复用 O2 第四公开输入，绑定 op/target/request/anchor |
| `policy_version` | 公开输入 | O2 已公开且冻结为 1 |
| `nullifier` | 公开输入 | O2 已公开，用于防重放摘要关联 |
| `allocation_state_commit` | 公开输入 | B.3.1.8 已公开，绑定状态承诺视图 |
| `expected_o2_edge_binding_commit` | 公开输入 | B.3.1.8 已公开，绑定请求—边关联 |
| `credential_commit` | 公开输入候选 | 绑定委托凭证视图，避免公开明文身份 |
| `task_commit` | 公开输入候选 | 绑定任务/子任务分解视图 |
| `resource_edge_binding_commit` | 公开输入候选 | 连接授权 resource 与 B.3.1.8 selected edge 的候选公开关联点 |
| `op_set_parent/child` | 私有 witness | 权限细节不公开，推荐 bitmask 编码 |
| `target_set_parent/child` | 私有 witness | 权限细节不公开，推荐 bitmask 编码 |
| `resource_set_parent/child` | 私有 witness | 编码未冻结 |
| `role_set_parent/child` | 私有 witness | 角色枚举未冻结 |
| `parent_agent_id` / `child_agent_id` | 私有 witness 或承诺 | 明文身份不应直接公开 |
| `parent_commit` / `child_commit` | 私有 witness 或公开承诺候选 | 取决于隐私与审计需求 |
| `delegation_state` 数值字段 | 私有 witness | 深度、有效期、cap、nonce 等不应直接公开 |
| `state_version` | `OPEN_DECISION` | 公开会泄露活动次数；新鲜度可由链下服务承担 |
| `parent_signature` | Host-only / 摘要 witness | 链外验签，不进入电路验签 |
| `issuer_attestation` | Host-only / 摘要 witness | 链外验签，不进入电路验签 |
| `pop_signature` | Host-only | Executor / Gateway 链外验签 |
| Registry ACTIVE 状态 | Host-only | 可信 Registry 负责 |
| 当前 epoch / expiry 新鲜度 | Host-only | 可信时钟 / 策略服务负责 |
| Ledger 当前版本与 CAS | Host-only | Allocation Ledger 负责 |
| 外部工具副作用 | Host-only / 外部系统 | Executor / Journal / 外部系统负责 |

关键原则：

```text
证明层只证明相对于公开承诺与公开摘要的关系；
它不证明链下验签事实、当前状态新鲜度或外部副作用。
```

---

## 8. 新关系架构比较

### 8.1 Option A — 新增独立 Authorization Scope Proof

保留冻结 O2、B.3.1.8、B.3.1.9、B.3.2，不修改其实现。新增独立 relation：

```text
R_auth
VK_auth
pi_auth
```

验证器流程：

```text
Verify_O2(VK_O2, x_O2, pi_O2) = 1
AND
Verify_B318(VK_B318, x_B318, pi_B318) = 1
AND
Verify_Auth(VK_auth, x_auth, pi_auth) = 1
AND
check_shared_commitments(
    request_commit,
    op_digest,
    policy_version,
    nullifier,
    allocation_state_commit,
    edge_binding_commit,
    credential_commit,
    task_commit,
    resource_edge_binding_commit
)
```

优点：

```text
不触碰冻结模块；
新 VK 与 O2 / B.3.1.8 VK 隔离；
可以把 Scope、DelegationState、Credential、Task、O2 action、resource-edge binding
放入一个新关系；
便于单独做正负例测试与成本测量。
```

缺点或前置条件：

```text
需要新增第三份 proof；
需要冻结新的公开输入顺序；
需要明确 resource-edge mapping、role 编码、resource_set 编码；
验证器必须比较所有共享字段，不能只比较 request_commit。
```

### 8.2 Option B — 新版本 B.3.1.8 Authorization Circuit

为下一版本 B.3.1.8 直接扩展 Scope 与 action 关系。

优点：

```text
proof 数量不增加；
跨证明字段较少。
```

缺点：

```text
修改 B.3.1.8 电路形状与 VK；
迁移成本高；
会扩大已经冻结的关系边界；
仍必须先解决 resource/role 编码问题；
不利于保持 B.3.1.9 / B.3.2 已有证据链稳定。
```

### 8.3 Option C — 仅在 Verifier 增加公开字段比较

仅比较：

```text
op_digest
request_commit
allocation_state_commit
edge_binding_commit
```

分析：

```text
这可以增强公开字段一致性检查；
但不能证明隐藏 witness 满足 Scope membership；
不能证明 Scope_child ⊆ Scope_parent；
不能证明 resource ∈ resource_set；
不能证明 role ∈ role_set；
不能证明 Credential Commitment 关系；
不能证明 DelegationState 转换。
```

因此 Option C 只能作为额外 sanity check，不能被称为完整授权关系。

必须区分：

```text
验证两个公开承诺相等
≠
证明隐藏 witness 满足授权关系
```

### 8.4 架构建议

采用**条件性 Option A**：

```text
O2 proof
+
B.3.1.8 membership proof
+
new Authorization Scope proof
    ↓
Verifier verifies each proof independently
    ↓
Verifier checks all shared commitment fields
```

该建议的必要条件：

```text
1. 新关系使用独立 relation id 与独立 VK；
2. 不复用 O2 VK 或 B.3.1.8 VK；
3. 必须显式绑定 op_digest，而不仅是 request_commit；
4. 必须处理 selected resource 与 B.3.1.8 edge membership 的同一性；
5. resource-edge mapping 必须在写 gadget 前冻结；
6. role_set 与 resource_set 编码必须在写 gadget 前冻结；
7. 不得把链下签名验签事实伪装为电路已经证明。
```

在这些条件未关闭前，Option A 只是方向建议，不是实现批准。

---

## 9. 编码决策与开放项

| 字段 / 决策 | 已知依据 | 候选方案 | 状态 |
|---|---|---|---|
| `op_set` | O2 `op ∈ {1,2}` | 2-bit mask，逐位子集约束 | `RECOMMENDED_CANDIDATE` |
| `target_set` | O2 `target ∈ {1,2,3}` | 3-bit mask，逐位子集约束 | `RECOMMENDED_CANDIDATE` |
| `resource_set` | 设计文档定义为资源集合 | 需明确资源 ID 语义、编码、集合容量、成员关系 | `OPEN_DECISION` |
| `role_set` | 设计文档定义为角色集合 | 当前无冻结角色枚举或编码依据 | `OPEN_DECISION` |
| `scope_commit` | 四维 Scope | 需定义域分隔、字段顺序、blinding 与集合承诺方式 | `OPEN_DECISION` |
| `credential_commit` | Parent / Child / Scope / State / Issuer epoch / nonce | 需冻结 domain、schema、字段顺序 | `OPEN_DECISION` |
| `task_commit` | Task / Subtask | 需绑定子任务字段、assignment、action | `OPEN_DECISION` |
| `action binding` | O2 `op_digest` / `request_commit` | 重算 `op_digest` 或通过新承诺公开比较 | `OPEN_DECISION` |
| `resource-edge binding` | B.3.1.8 selected edge | 需定义 resource 与 edge_id 映射；禁止未经依据直接等同 | `OPEN_DECISION` |
| `DelegationState` 整数编码 | 设计文档列出字段 | 需定义 u64 limbs、范围约束、checked arithmetic | `OPEN_DECISION` |
| `state_version` | Ledger 新鲜度候选 | 公开或承诺化需隐私评估 | `OPEN_DECISION` |
| `parent_signature` | 链下设计 | 验签事实绑定方式需冻结；不进入电路验签 | `OPEN_DECISION` |
| `issuer_attestation` | 链下设计 | 验签事实绑定方式需冻结；不进入电路验签 | `OPEN_DECISION` |
| `PoP` | 链下设计 | challenge 编码与验签结果审计方式需冻结 | `OPEN_DECISION` |

禁止自行假定：

```text
child_id == resource_id
target == resource_id
edge_id == target
```

除非原有协议语义明确支持，并在后续报告中给出对应源码或冻结文档依据。

---

## 10. 信任边界

| 性质 | 推荐承担层 | 当前状态 |
|---|---|---|
| Scope 子集关系 | 新授权电路 | 未实现 |
| `op` / `target` membership | 新授权电路 | O2 只证明冻结枚举与授权字段相等，不证明 Scope membership |
| Resource / Role membership | 新授权电路 | 未实现，编码未冻结 |
| Credential Commitment 关系 | 新授权电路 | 未实现 |
| DelegationState 数值关系 | 新授权电路 | 未实现 |
| Parent Signature | 链下可信验签 | 设计存在，未形成完整多 Agent 实现 |
| Issuer Attestation | 链下可信验签 | 设计存在，未形成完整多 Agent 实现 |
| Proof of Possession | Executor / Agent Gateway 链下验签 | 设计存在，未形成完整多 Agent 实现 |
| Registry ACTIVE 状态 | 可信 Registry | 链下职责 |
| epoch / expiry 新鲜度 | 可信时钟及策略服务 | 链下职责 |
| 当前 Ledger 状态与原子性 | Allocation Ledger | 链下职责 |
| 工具实际副作用 | Executor / Journal / 外部系统 | 链下 / 外部系统职责 |

不得推断：

```text
proof 通过 ⇒ Parent/Issuer 签名已验证
proof 通过 ⇒ PoP 已验证
proof 通过 ⇒ Registry 状态 ACTIVE
proof 通过 ⇒ epoch / expiry 新鲜
proof 通过 ⇒ Ledger 当前版本正确
proof 通过 ⇒ 外部工具副作用真实发生
proof 通过 ⇒ 私钥未被共享
proof 通过 ⇒ 完整 Agent 授权成立
```

---

## 11. 下一阶段 B.3.3.1 的精确实现范围建议

本阶段不进入 B.3.3.1。以下仅为独立审查通过后的范围建议。

### 11.1 必须先关闭的前置决策

在写任何 Scope gadget 前，必须先冻结：

```text
1. op_set / target_set 编码；
2. resource_set 编码与资源 ID 语义；
3. role_set 编码与角色枚举；
4. scope_commit 域分隔与字段顺序；
5. credential_commit 域分隔与字段顺序；
6. task_commit 覆盖字段；
7. resource-edge binding 映射；
8. op_digest 跨证明绑定路径；
9. 新 relation id、公开输入顺序、witness 分类；
10. 新 VK 与 Verifier 配置边界。
```

### 11.2 建议的最小实现范围

若前置决策关闭，B.3.3.1 可实现：

```text
R_auth =
    Scope_child ⊆ Scope_parent
  ∧ DelegationState 转换
  ∧ Credential Commitment 一致性
  ∧ One Subtask Scope 覆盖
  ∧ O2 action binding
  ∧ Resource-Edge binding
```

建议测试至少覆盖：

```text
正向：
合法 Scope 非扩张
合法 DelegationState 转换
合法 credential_commit
合法 subtask action
合法 request_commit / op_digest 对齐
合法 resource-edge binding

负向：
op_set_child 扩张
target_set_child 扩张
resource_set_child 扩张
role_set_child 扩张
path_depth 绕过
remaining_depth 增大
expiry_child > expiry_parent
policy_version 不一致
single_op_cost_cap 扩张
credential_commit 不一致
task_commit 不一致
op_digest 与 action 不一致
只匹配 request_commit 但 op_digest 不匹配
resource-edge mapping 不一致
```

### 11.3 明确不纳入下一阶段最小实现

```text
Joint Action 多方交集
多子任务集合覆盖
多账户原子锁
完整预算守恒证明
Allocation Ledger schema
Registry / Issuer / PoP 电路内签名验证
生产级 VK 发布与轮换
递归 SNARK
proof aggregation
匿名性、不可关联性或形式化零知识声明
```

---

## 12. 报告要求覆盖索引

| 用户要求内容 | 本报告位置 |
|---|---|
| 基线 commit、分支和文件范围 | §1 |
| 直接源码审计文件路径与相关函数 | §2 |
| O2、B.3.1.8、B.3.1.9、B.3.2 实际关系矩阵 | §3 |
| 当前已经实现的安全性质 | §4 |
| 当前未实现的授权性质 | §4、§5 |
| Action-Scope 语义缺口场景 | §5 |
| 四维 Scope 最小关系 | §6.2 |
| DelegationState 转换关系 | §6.3 |
| Credential Commitment 结构 | §6.4 |
| Partitioned Subtask 授权关系 | §6.5 |
| O2 action 与新关系的绑定方式 | §6.6 |
| 新关系架构比较 | §8 |
| Public Inputs / Private Witness / Host-only 分类 | §7 |
| 资源与边记录映射的未决事项 | §6.7、§9 |
| Role 编码的未决事项 | §9 |
| 下一阶段 B.3.3.1 精确实现范围建议 | §11 |
| 明确信任边界和未证明性质 | §10 |

---

## 13. 本阶段未证明性质与停止条件

本阶段没有新增电路，没有生成 proof，没有运行 Cargo 测试。因此不声称：

```text
已经实现 Authorization Scope Proof
已经证明 Scope_child ⊆ Scope_parent
已经证明 action 属于 child Scope
已经证明 resource 属于授权 resource_set
已经证明 role 属于授权 role_set
已经证明 Credential Commitment 一致性
已经证明 DelegationState 转换
已经验证 Parent / Issuer / PoP 签名
已经证明预算守恒
已经证明 Ledger 当前状态新鲜
已经证明匿名性、不可关联性或零知识性质
已经形成完整 Agent 授权协议安全证明
```

本阶段结论仅是本阶段结论：

```text
当前证明链已经实现请求实例与 edge membership 的端到端双证明组合；
当前证明链尚未实现 action-scope 授权语义；
下一阶段电路必须以冻结后的授权关系契约为基础。
```

最终状态：

```text
P2_5_1_B_3_3_0 = READY_FOR_INDEPENDENT_REVIEW
```

完成后停止，等待独立审查。不进入 B.3.3.1，不增加任何 Scope gadget，不修改 O2、B.3.1.8、DualProofVerifier 或 B.3.2。
