# P2.5.1-B.3.3.0.1 — Authorization Relation Contract Closure

## 文档状态

```text
阶段：P2.5.1-B.3.3.0.1 — Authorization Relation Contract Closure
基线分支：p2-5-1-b-3-3-0-authorization-semantic-gap-audit
基线提交：de8359b7095d7a3a834545b79d4df7d64fecc33d
新分支：p2-5-1-b-3-3-0-1-auth-contract-closure
worktree：D:/Research/online-agent-budget-lab-p2-5-1-b-3-3-0-1-auth-contract-closure
唯一新增文件：research/p2_5_1_multi_agent_minimal_relation/P2_5_1_B_3_3_0_1_AUTHORIZATION_RELATION_CONTRACT_CLOSURE.md
最终状态：P2_5_1_B_3_3_0_1 = READY_FOR_INDEPENDENT_REVIEW
```

本阶段是**只读源码核查 + 协议契约设计 + 研究文档交付**阶段：

- 不编写 Rust 代码；
- 不实现 Scope gadget；
- 不修改 O2、B.3.1.8、DualProofVerifier、B.3.2 或任何冻结电路与测试；
- 不修改既有冻结研究文档；
- 不执行 Cargo 测试；
- 不进入 B.3.3.1。

本报告中的新公式、常量、域分隔符和字段编码，除明确标注为 `FROZEN_BY_EXISTING_SPEC` 者外，均为面向后续 `R_auth` 实现的 `RECOMMENDED_CANDIDATE` 或 `OPEN_DECISION`。写出公式不等于已经实现，也不等于已经形式化证明。

---

## 1. 阶段结论摘要

本阶段完成了五个核心问题的契约收口：

1. **Parent Scope 的可信锚点**
   现有 `parent_commit` 不包含 Parent Scope，不能单独支撑 `Scope_child ⊆ Scope_parent`。本报告引入 `ROOT_AUTHORIZATION_COMMIT` 与完整 `AgentCredential` 链：Scope 必须属于某个 Credential，Credential 必须通过 `parent_credential_commit` 逐级链接到可信根锚点。

2. **B.3.1.8 selected edge 到授权 Resource 的映射**
   不能把 `edge_id`、`child_id`、`target` 或 `resource_id` 直接等同。本报告冻结契约方向：使用独立的 `ResourceEdgeMapping`，以 `(allocation_state_commit, edge_id, resource_commit, mapping_version)` 生成叶子，并通过由可信发布者锚定的映射树进行成员证明。`R_auth` 必须重新打开 B.3.1.8 的 `C_o2_edge`，确保同一个 `selected_edge_id` 同时用于边绑定与 Resource 映射。

3. **Partitioned Subtask 到 Child Agent / Credential / PoP 的绑定**
   仍采用 `Partitioned Subtask`，不引入 Joint Action。子任务动作的四维字段必须属于 Child Scope；任务分配必须绑定 `child_credential_commit` 与 `exec_agent_commit`。PoP 仍为链下验证；若需要第三方独立复核 PoP 结果，应引入 `HolderVerificationReceipt` 并在 `R_auth` 公开输入中绑定其承诺。

4. **DelegationState 的完整转换**
   除 `path_depth + 1`、`remaining_depth - 1`、`expiry_child <= expiry_parent`、`policy_version` 相等、`single_op_cost_cap` 非扩张外，本轮补齐：
   - `max_depth_child = max_depth_parent`；
   - `path_depth_parent < max_depth_parent`；
   - `remaining_depth_parent >= 1`；
   - `path_depth_child <= max_depth_child`；
   - `remaining_depth_child >= 0`；
   - 推荐不变量 `path_depth_i + remaining_depth_i = max_depth_i` 在根处建立并由逐级转换保持。
   所有整数操作必须采用显式范围检查，拒绝溢出、下溢和域回绕。

5. **O2 `request_commit` 与结构化请求内容的绑定**
   源码确认：O2 R1CS 只把 `request_ref` 当作私有 `Fr`，并未把它展开为 Task、Resource、Agent、Credential、Allocation、arguments、cost 等结构；即使某些宿主路径用 canonical JSON 构造了 `request_ref`，SHA-256 / canonical JSON 原像也不在电路内证明。因此，`R_auth` 必须在新关系中重算：

   ```text
   request_ref =
       Poseidon(
           D_REQUEST_BODY_V1,
           schema,
           task_commit,
           child_credential_commit,
           exec_agent_commit,
           allocation_state_commit,
           op,
           target,
           resource_commit,
           selected_edge_id,
           arguments_commit,
           requested_cost,
           anchor_tag
       )

   request_commit =
       Poseidon(DOMAIN_REQUEST, request_ref, rho_req)
   ```

   并与 O2 第二公开输入比较；同时重算 `op_digest` 并与 O2 第四公开输入比较。不能只比较 `request_commit`。

最终推荐架构仍为条件性 Option A：

```text
O2 proof
+ B.3.1.8 membership proof
+ new R_auth proof
    ↓
Verifier verifies each proof independently
    ↓
Verifier checks all shared commitment fields
    ↓
Host verifies signatures / registry / freshness / CAS / PoP outside the circuit
```

三份 proof 分别验证，不是递归 SNARK，也不是 proof aggregation。公开输入相等不能替代隐藏 witness 关系；`R_auth` 必须重新打开 O2 与 B.3.1.8 的共享承诺。

---

## 2. Git 基线与隔离

基线只读门禁已通过：

```text
指定基线提交存在：de8359b7095d7a3a834545b79d4df7d64fecc33d
基线本地 HEAD：de8359b7095d7a3a834545b79d4df7d64fecc33d
基线远端 HEAD：de8359b7095d7a3a834545b79d4df7d64fecc33d
新分支创建前本地不存在：p2-5-1-b-3-3-0-1-auth-contract-closure
新分支创建前远端不存在：p2-5-1-b-3-3-0-1-auth-contract-closure
目标 worktree 路径创建前不存在
主工作区既有未跟踪目录未触碰
既有 worktree 未清理、未移动、未修改
```

创建命令：

```bash
git -C "D:/Research/online-agent-budget-lab" worktree add \
  -b p2-5-1-b-3-3-0-1-auth-contract-closure \
  "D:/Research/online-agent-budget-lab-p2-5-1-b-3-3-0-1-auth-contract-closure" \
  de8359b7095d7a3a834545b79d4df7d64fecc33d
```

创建后状态：

```text
worktree branch：p2-5-1-b-3-3-0-1-auth-contract-closure
HEAD / parent：
de8359b7095d7a3a834545b79d4df7d64fecc33d 30a2ec69f3bf53c29370950291249ae68f130061 docs(p2.5.1): audit authorization semantic gaps
status --short：empty
```

---

## 3. 文件白名单与实际变更范围

本阶段唯一允许新增：

```text
research/p2_5_1_multi_agent_minimal_relation/
P2_5_1_B_3_3_0_1_AUTHORIZATION_RELATION_CONTRACT_CLOSURE.md
```

明确未修改：

```text
experiments/agent_iam_zkp_ac1/**
experiments/agent_iam_zkp_ac1_perf/**
experiments/p2_5_1_b3_groth16_spike/**
experiments/p2_5_1_b3_cross_proof_verifier/**
experiments/p2_5_1_b3_host_boundary/**
experiments/p2_5_1_b3_e2e_composition/**
experiments/cross_proof_system_spec/**
research/p2_5_1_multi_agent_minimal_relation/ 下既有全部冻结文档
research/p2_5_multi_agent_authorization/ 下既有全部冻结文档
```

本阶段没有新增 Cargo 依赖，没有 Rust 文件变化，没有测试断言变化。

---

## 4. 直接审计对象与证据索引

以下行号均对应基线提交 `de8359b`。

### 4.1 O2 关系与公开输入

| 文件 | 关键位置 | 事实 |
|---|---|---|
| `experiments/cross_proof_system_spec/O2_RELATION_SPEC.md` | 104–107 | `request_commit = Poseidon(DOMAIN_REQUEST, request_ref, rho_req)` |
| `experiments/cross_proof_system_spec/O2_RELATION_SPEC.md` | 153–156 | `op_digest = Poseidon(DOMAIN_OPERATION, op, target, request_commit, anchor_tag)` |
| `experiments/cross_proof_system_spec/O2_RELATION_SPEC.md` | 174–178 | `op ∈ {1,2}`、`target ∈ {1,2,3}`、`policy_version = 1` |
| `experiments/cross_proof_system_spec/O2_RELATION_SPEC.md` | 67 | 电路只证明 Scalar 上的 Poseidon 关系，不证明 SHA-256 原像真实性 |
| `experiments/agent_iam_zkp_ac1/src/ac1_relation.rs` | 16–17 | `DOMAIN_REQUEST = "AC1_REQUEST_COMMIT_V1"`、`DOMAIN_OPERATION = "AC1_OP_DIGEST_V1"` |
| `experiments/agent_iam_zkp_ac1/src/ac1_public_inputs.rs` | 6–11 | O2 五公开输入顺序固定 |
| `experiments/agent_iam_zkp_ac1/src/ac1_witness.rs` | 10, 28–29 | `request_ref`、`rho_req` 属于 23 个私有 witness 字段 |
| `experiments/agent_iam_zkp_ac1/src/ac1_witness.rs` | 107–108 | native `request_commit` 构造 |
| `experiments/agent_iam_zkp_ac1/src/ac1_witness.rs` | 122–126 | native `op_digest` 构造 |
| `experiments/agent_iam_zkp_ac1_perf/src/opt_identity_direct.rs` | 175–179 | R1CS 中 `request_ref`、`rho_req` 作为 witness 分配 |
| `experiments/agent_iam_zkp_ac1_perf/src/opt_identity_direct.rs` | 229–238 | R1CS 计算并约束 `request_commit` |
| `experiments/agent_iam_zkp_ac1_perf/src/opt_identity_direct.rs` | 203–209 | op / target 枚举与授权字段相等约束 |
| `experiments/agent_iam_zkp_ac1_perf/src/opt_identity_direct.rs` | 273–280 | R1CS 计算并约束 `op_digest` |

### 4.2 `request_ref` 的宿主构造路径

| 文件 | 关键位置 | 事实 |
|---|---|---|
| `experiments/o2_agent_iam_integration/src/ac1_bridge.rs` | 192 | `request_ref = hash_to_fr(FIELD_REQUEST_REF, &ctx.request_ref)`，输入是单独字符串字段 |
| `experiments/agent_iam_zkp_iam_integration/src/attribute_credential.rs` | 18–31 | `CredentialContext` 同时包含 `request_ref` 与 `request_digest` 等字段 |
| `experiments/agent_iam_zkp_iam_integration/src/bridge.rs` | 190–207 | 另一条宿主路径用 canonical JSON 把多项 IAM 字段哈希成 `request_ref_fr` |
| `experiments/agent_iam_zkp_iam_integration/src/bridge.rs` | 231, 244–252 | 该值进入 witness，但明确记录 SHA-256 原像不在电路内证明 |

### 4.3 B.3.1.8 / B.3.1.9 / B.3.2

| 文件 | 关键位置 | 事实 |
|---|---|---|
| `experiments/p2_5_1_b3_groth16_spike/src/circuit.rs` | 1655–1656 | `DOMAIN_O2_REQUEST_EDGE_BINDING` 与 schema |
| `experiments/p2_5_1_b3_groth16_spike/src/circuit.rs` | 1698 | `O2RequestBoundMembershipCircuit<SLOTS, COUNT>` |
| `experiments/p2_5_1_b3_groth16_spike/src/circuit.rs` | 1724–1725 | `expected_o2_request_commit`、`expected_o2_edge_binding_commit` |
| `experiments/p2_5_1_b3_groth16_spike/src/circuit.rs` | 1801–1808 | 三个逻辑公开输入分配 |
| `experiments/p2_5_1_b3_groth16_spike/src/circuit.rs` | 1949–1954 | `C_o2_edge` 约束调用 |
| `experiments/p2_5_1_b3_cross_proof_verifier/src/lib.rs` | 86–91 | 五类验证错误 |
| `experiments/p2_5_1_b3_cross_proof_verifier/src/lib.rs` | 150–171 | 两份 proof 分别验证，最后比较 `request_commit` |
| `experiments/p2_5_1_b3_e2e_composition/src/lib.rs` | 49, 71, 89, 102 | `PreparedB318`、统一准备入口、规范化和公开输入提取 |

### 4.4 冻结设计依据

| 文件 | 关键位置 | 事实 |
|---|---|---|
| `research/p2_5_1_multi_agent_minimal_relation/MINIMAL_AUTHORIZATION_RELATION.md` | 58 | 四维 `Scope_i` |
| 同上 | 108–141 | `parent_commit`、delegated scope、credential commit 关系 |
| 同上 | 141 | 电路只约束 commitment 一致性，不证明 parent signature / issuer attestation |
| 同上 | 165 | PoP challenge：`credential_commit || request_commit || exec_nonce || epoch` |
| 同上 | 178 | `Scope_child ⊆ Scope_parent` |
| 同上 | 201–207 | 委托深度、remaining depth、cost cap 关系 |
| `research/p2_5_1_multi_agent_minimal_relation/JOINT_ACTION_AND_PARTITIONED_SUBTASK.md` | 104–136, 211 | Partitioned Subtask 是当前最小实现选择；子任务四维成员关系 |
| `research/p2_5_1_multi_agent_minimal_relation/PROOF_RELATION_AND_SYSTEM_INTEGRATION.md` | 91–96, 111–113 | 最小证明关系约束组；签名/PoP 为链下验签 |
| `research/p2_5_1_multi_agent_minimal_relation/TRUST_BOUNDARY_AND_HOLDER_BINDING.md` | 20, 92–105, 125–127 | PoP challenge、链下验签与信任边界 |
| `research/p2_5_multi_agent_authorization/MULTI_AGENT_AUTHORIZATION_MODEL.md` | 深度与预算部分 | `path_depth_child = path_depth_parent + 1`、`remaining_depth_child = remaining_depth_parent - 1` |

---

## 5. O2 冻结接口事实

O2 五个逻辑公开输入顺序保持冻结：

```text
0 approval_tag
1 request_commit
2 policy_version
3 op_digest
4 nullifier
```

依据：`experiments/agent_iam_zkp_ac1/src/ac1_public_inputs.rs:6–11`。

O2 关系保持冻结：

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

`DOMAIN_REQUEST` 与 `DOMAIN_OPERATION` 已在 `ac1_relation.rs:16–17` 冻结，本阶段不重新命名、不改顺序、不改值。

本结论是 `FROZEN_BY_EXISTING_SPEC`。

---

## 6. `request_ref` 源码事实

### 6.1 R1CS 内的事实

`request_ref` 在 O2 R1CS 中只是私有 witness：

```rust
let request_ref = FpVar::new_witness(cs.clone(), || {
    Ok(witness_or_zero(&self.witness, |w| w.request_ref))
})?;
let rho_req = FpVar::new_witness(cs.clone(), || {
    Ok(witness_or_zero(&self.witness, |w| w.rho_req))
})?;
```

依据：`experiments/agent_iam_zkp_ac1_perf/src/opt_identity_direct.rs:175–179`。

随后只参与：

```rust
let request_commit = poseidon_hash_var(
    cs.clone(),
    &params,
    &[
        FpVar::constant(domain_fr(DOMAIN_REQUEST)),
        request_ref,
        rho_req,
    ],
)?;
request_commit.enforce_equal(&request_commit_pub)?;
```

依据：`experiments/agent_iam_zkp_ac1_perf/src/opt_identity_direct.rs:229–238`。

R1CS 内没有出现以下字段：

```text
task_commit
credential_commit
resource_commit
allocation_state_commit
selected_edge_id
arguments_commit
requested_cost
exec_agent_commit
scope_commit
delegation_state_commit
```

也没有 Poseidon 约束把 `request_ref` 展开为这些字段的组合。

### 6.2 宿主构造路径 A

`experiments/o2_agent_iam_integration/src/ac1_bridge.rs:192`：

```rust
request_ref: hash_to_fr(FIELD_REQUEST_REF, &ctx.request_ref),
```

这里 `ctx.request_ref` 是 `CredentialContext` 的单个字符串字段；`request_digest` 是另一个独立字段，见 `attribute_credential.rs:18–31`。二者没有在 O2 R1CS 中共同进入 `request_ref` opening。

### 6.3 宿主构造路径 B

`experiments/agent_iam_zkp_iam_integration/src/bridge.rs:190–207` 存在另一条结构化宿主路径：

```text
canonical_json({
  provider_id,
  tenant_id,
  client_id,
  endpoint_scope,
  request_ref,
  member_id,
  group_id,
  operation,
  if_match,
  request_digest,
  approval_digest,
  approval_nonce
})
    ↓
hash_to_fr(DOMAIN_REQUEST, binding_payload.bytes())
    ↓
witness.request_ref
```

但该文件在 `bridge.rs:244–252` 明确写明：

```text
SHA-256 preimages are NOT proved in-circuit;
the circuit proves Poseidon relations over these Fr values
```

因此，即使宿主路径 B 把若干 IAM 字段放进 canonical JSON，O2 电路仍然只看到一个 `Fr`。这不构成多 Agent 结构化请求绑定，也不包含 Task / Resource / Child Credential / Allocation / Selected Edge / requested_cost 等本阶段需要的字段。

### 6.4 结论

`request_commit` 相同只能说明两份 proof 对同一个 `request_ref`/`rho_req` Poseidon 承诺值达成一致，**不能**推出：

```text
同一 Task
同一 Resource
同一 Child Agent
同一 Credential
同一 Allocation State
同一 selected_edge_id
同一 arguments
同一 requested_cost
```

本结论是本阶段新增契约的核心动机。

---

## 7. 为什么仅比较 `request_commit` 不足

B.3.1.9 / B.3.2 当前验证关系为：

```text
Verify_O2(VK_O2, x_O2, pi_O2) = 1
∧ Verify_B318(VK_B318, x_B318, pi_B318) = 1
∧ x_O2[1] == x_B318[1]
```

源码依据：`experiments/p2_5_1_b3_cross_proof_verifier/src/lib.rs:150–171`。

该关系没有检查：

```text
x_O2[3] op_digest
B318 的 selected_edge_id 是否对应授权 Resource
op 是否属于 Child Scope
target 是否属于 Child Scope
Resource 是否属于 Child Scope
Role 是否属于 Child Scope
Scope_child 是否属于 Scope_parent
Credential 是否来自可信 Parent
DelegationState 是否合法
```

因此必须新增 `R_auth`，并由验证器比较 `request_commit`、`op_digest`、`policy_version`、`nullifier`、`allocation_state_commit`、`edge_binding_commit` 等共享字段。

---

## 8. Parent Credential 与 `ROOT_AUTHORIZATION_COMMIT`

### 8.1 问题

已有设计中 `parent_commit = Commit(agent_id_parent, public_key_parent, key_id_parent)`，不包含 Parent Scope。依据：`MINIMAL_AUTHORIZATION_RELATION.md:108–124`。

因此：

```text
只知道 parent_commit
    ≠
知道 Parent Scope
    ≠
可以证明 Scope_child ⊆ Scope_parent
```

### 8.2 推荐的 AgentCredential 结构

状态：`RECOMMENDED_CANDIDATE`。

```text
AgentCredential_i = (
    subject_agent_commit_i,
    parent_credential_commit_i,
    scope_commit_i,
    delegation_state_commit_i,
    issuer_commitment_i,
    issuer_epoch_i,
    credential_nonce_i,
    credential_commit_i
)
```

承诺公式：

```text
credential_commit_i =
    Poseidon(
        D_AGENT_CREDENTIAL,
        schema,
        subject_agent_commit_i,
        parent_credential_commit_i,
        scope_commit_i,
        delegation_state_commit_i,
        issuer_commitment_i,
        issuer_epoch_i,
        credential_nonce_i
    )
```

建议常量：

```text
D_AGENT_CREDENTIAL = "P2_5_1_AGENT_CREDENTIAL_V1"
schema = 1
```

这些常量为本轮建议候选，需独立审查后才可冻结。

### 8.3 `ROOT_AUTHORIZATION_COMMIT`

状态：`RECOMMENDED_CANDIDATE`。

```text
ROOT_AUTHORIZATION_COMMIT =
    Poseidon(
        D_ROOT_AUTHORIZATION_COMMIT,
        schema_root,
        root_subject_agent_commit,
        root_scope_commit,
        root_delegation_state_commit,
        root_issuer_commitment,
        root_epoch,
        root_nonce
    )
```

建议常量：

```text
D_ROOT_AUTHORIZATION_COMMIT = "P2_5_1_ROOT_AUTHORIZATION_COMMIT_V1"
schema_root = 1
```

该值必须由可信配置发布：

- 由可信 Root Issuer / 系统配置签名；
- 验证器从固定配置读取，不接受 proof bundle 自行携带；
- `R_auth` 中根凭证 `credential_0.parent_credential_commit` 必须等于该公开输入。

仅把 `ROOT_AUTHORIZATION_COMMIT` 写成电路私有 witness 不构成可信锚点。

### 8.4 Credential Chain 约束

对凭证链 `credential_0 ... credential_d`：

```text
credential_0.parent_credential_commit == ROOT_AUTHORIZATION_COMMIT

∀ i ∈ [1, d]:
    credential_i.parent_credential_commit
        == credential_{i-1}.credential_commit

    delegation_parent_agent_commit_i
        == credential_{i-1}.subject_agent_commit

    delegation_child_agent_commit_i
        == credential_i.subject_agent_commit

    parent_scope_commit_i
        == credential_{i-1}.scope_commit

    child_scope_commit_i
        == credential_i.scope_commit
```

其中 `delegation_parent_agent_commit_i` 与 `delegation_child_agent_commit_i` 必须是派生变量：

- 若它们出现在外部凭证结构中，必须被纳入 `credential_commit_i` 的规范字段或被约束为上述已承诺字段的等式；
- 不允许作为独立不受约束的 witness 存在；
- 否则可构造“签名凭证说 A 委托给 B，但电路使用 C 的 Scope”的脱节实例。

---

## 9. 逐级链证明与固定深度完整链证明

### 9.1 方案 A：逐级 Credential Chain 证明

每个委托边单独证明：

```text
parent_credential_commit
    → child_credential_commit
```

验证器逐渐检查到根：

```text
credential_d.parent == credential_{d-1}.commit
credential_{d-1}.parent == credential_{d-2}.commit
...
credential_1.parent == ROOT_AUTHORIZATION_COMMIT
```

优点：

- proof 数量随深度增加；
- 适合增量委托；
- 单份 proof 的 witness 较小。

缺点：

- 验证器必须维护链上下文；
- 需要处理深度可变和链断裂；
- 每个委托边需独立 VK 或统一关系配置；
- 工程复杂度高。

### 9.2 方案 B：固定深度完整链证明

在一个 `R_auth` witness 中放入完整凭证链，深度上限为可信配置中的 `MAX_DEPTH`：

```text
credential_0, ..., credential_d, padding_credentials...
d <= MAX_DEPTH
```

所有链接在单个 R1CS 中约束到 `ROOT_AUTHORIZATION_COMMIT`。

优点：

- 验证器只需验证一个 `R_auth` proof；
- 链锚点在关系内闭合；
- 与“三 proof 独立验证 + 共享字段比较”的架构一致；
- 更适合 B.3.3.1 的最小原型。

缺点：

- 电路规模随 `MAX_DEPTH` 增长；
- `MAX_DEPTH` 改变时需要新的电路形状 / VK；
- padding 凭证必须定义规范常量并防止伪造。

### 9.3 推荐

`RECOMMENDED_CANDIDATE`：B.3.3.1 优先采用**固定深度完整链证明**。`MAX_DEPTH` 不写死为某个数字，必须由可信根配置冻结；深度可变链与增量凭证证明列为后续扩展。

---

## 10. Resource / Edge Mapping 契约

### 10.1 禁止的简化

当前没有冻结以下等式：

```text
child_id == resource_id
edge_id == target
target == resource_id
edge_id == resource_id
```

不得因为它们在某些测试向量中恰好相邻就写入电路。

B.3.3.0 已明确该映射为 `OPEN_DECISION`，见 `P2_5_1_B_3_3_0_AUTHORIZATION_SEMANTIC_GAP_AUDIT.md:1078–1093`。

### 10.2 推荐的映射记录

状态：`RECOMMENDED_CANDIDATE`。

```text
ResourceEdgeMapping = (
    allocation_state_commit,
    edge_id,
    resource_commit,
    mapping_version
)
```

叶子：

```text
resource_edge_leaf =
    Poseidon(
        D_RESOURCE_EDGE_LEAF,
        schema,
        allocation_state_commit,
        edge_id,
        resource_commit,
        mapping_version
    )
```

建议常量：

```text
D_RESOURCE_EDGE_LEAF = "P2_5_1_RESOURCE_EDGE_LEAF_V1"
schema = 1
```

`resource_commit` 的语义尚未冻结。推荐先把它定义为可信 Resource Registry 发布的域分隔承诺，而不是直接用字符串或 `edge_id` 代替。

### 10.3 映射树与成员证明

推荐把全部 `ResourceEdgeMapping` 叶子组织成 Merkle 树：

```text
resource_edge_root = MerkleRoot(resource_edge_leaf_0 ... resource_edge_leaf_n)
```

`R_auth` 私有 witness 包含：

```text
resource_commit
mapping_version
selected_edge_id
Merkle path
Merkle index bits
```

并证明：

```text
VerifyMerkleMembership(
    root = resource_edge_root,
    leaf = resource_edge_leaf(
        allocation_state_commit,
        selected_edge_id,
        resource_commit,
        mapping_version
    ),
    path = private_path
) = 1
```

Merkle path 的 index bit 必须与 `selected_edge_id` 的映射位置一致；仅证明叶子存在而不绑定位置，不能唯一确定该 Resource 对应哪条边。

### 10.4 可信根要求

Merkle root 本身不提供真实性。必须由可信发布者或 Allocation Ledger 锚定：

```text
resource_edge_root_commit =
    Poseidon(
        D_RESOURCE_EDGE_ROOT,
        schema,
        resource_edge_root,
        allocation_state_commit,
        mapping_version,
        map_epoch,
        ledger_state_version,
        publisher_commitment
    )
```

建议常量：

```text
D_RESOURCE_EDGE_ROOT = "P2_5_1_RESOURCE_EDGE_ROOT_V1"
```

验证器必须执行至少一个可信检查：

```text
HostVerifyPublisherSignature(
    signature,
    resource_edge_root_commit
) = 1

或

TrustedLedgerCASCheck(
    allocation_state_commit,
    mapping_version,
    resource_edge_root_commit
) = 1
```

否则 R_auth 只能证明“某个自选映射树中存在某个叶子”，不能证明该 Resource 映射来自可信账本。

该条件是本阶段的硬约束，不是可选优化。

---

## 11. 重新打开 B.3.1.8 Edge Binding

B.3.1.8 的公开输入顺序固定为：

```text
0 expected_allocation_state_commit
1 expected_o2_request_commit
2 expected_o2_edge_binding_commit
```

依据：`experiments/p2_5_1_b3_groth16_spike/src/circuit.rs:1801–1808`。

其绑定关系：

```text
C_o2_edge =
    Poseidon(
        DOMAIN_O2_REQUEST_EDGE_BINDING,
        O2_REQUEST_EDGE_BINDING_SCHEMA,
        o2_request_commit,
        target.edge_id,
        rho_edge
    )
```

依据：`circuit.rs:1655–1656`、`circuit.rs:1949–1954`。

`R_auth` 必须使用私有 witness `selected_edge_id` 与 `rho_edge` 重算：

```text
edge_binding_calc =
    Poseidon(
        DOMAIN_O2_REQUEST_EDGE_BINDING,
        O2_REQUEST_EDGE_BINDING_SCHEMA,
        o2_request_commit_calc,
        selected_edge_id,
        rho_edge
    )

assert edge_binding_calc == b318_edge_binding_commit
```

同时：

```text
assert o2_request_commit_calc == o2_request_commit_public
assert o2_request_commit_calc == b318_expected_o2_request_commit
```

这样才能保证：

- `ResourceEdgeMapping` 中的 `selected_edge_id`；
- B.3.1.8 成员证明的 `target.edge_id`；
- O2 请求承诺对应的请求实例；

是同一个边身份。

仅比较 `allocation_state_commit` 或仅比较 `request_commit` 都不够。

---

## 12. Partitioned Subtask 契约

状态：沿用既有设计，`Partitioned Subtask` 为 `FROZEN_BY_EXISTING_SPEC` 的最小模式；具体承诺公式为 `RECOMMENDED_CANDIDATE`。

子任务定义：

```text
sub_k = (
    op_k,
    target_k,
    resource_commit_k,
    role_k,
    arguments_commit_k
)
```

必须满足：

```text
op_k            ∈ op_set_child
target_k        ∈ target_set_child
resource_commit_k ∈ resource_set_child
role_k          ∈ role_set_child
```

推荐任务承诺：

```text
task_commit =
    Poseidon(
        D_TASK_V1,
        schema,
        root_task_commit,
        subtask_index,
        op_k,
        target_k,
        resource_commit_k,
        role_k,
        arguments_commit_k,
        task_nonce
    )
```

推荐分配承诺：

```text
assignment_commit =
    Poseidon(
        D_ASSIGNMENT_V1,
        schema,
        task_commit,
        child_credential_commit,
        exec_agent_commit,
        assignment_nonce
    )
```

附加硬约束：

```text
exec_agent_commit == child_credential.subject_agent_commit
child_credential_commit == public_input.child_credential_commit
```

`root_task_commit` 必须来自可信任务源；若只是 prover 自选 witness，则 `task_commit` 不提供任务来源真实性。该信任锚点状态为 `OPEN_DECISION`，需在 B.3.3.1 前冻结。

最小版本只研究：

```text
Root Task
    ↓
one Partitioned Subtask
    ↓
one Child Agent
    ↓
one Authorized Action
    ↓
one Selected Allocation Resource
```

多子任务集合覆盖与 Joint Action 不在本契约范围内。

---

## 13. Holder Binding / PoP 契约

既有设计中的 PoP challenge：

```text
challenge = credential_commit || request_commit || exec_nonce || epoch
```

依据：`MINIMAL_AUTHORIZATION_RELATION.md:165`、`TRUST_BOUNDARY_AND_HOLDER_BINDING.md` 相关部分。

本阶段冻结方向：

1. `R_auth` 不验证 Ed25519；
2. PoP 由 Agent Gateway / Executor 链下验证；
3. 若只把“PoP 已验证”作为外部布尔条件，第三方无法从 proof 证据中独立复核；
4. 若独立审计需要验证 PoP 结果，推荐引入 Holder Verification Receipt，并把其承诺作为 `R_auth` 公开输入。

推荐 receipt：

```text
HolderVerificationReceipt = (
    challenge,
    verifier_commitment,
    epoch,
    pop_nonce,
    verification_result
)

pop_receipt_commit =
    Poseidon(
        D_POP_RECEIPT_V1,
        schema,
        challenge,
        verifier_commitment,
        epoch,
        pop_nonce,
        verification_result
    )
```

其中：

```text
challenge_bytes =
    canonical_encode(credential_commit)
    || canonical_encode(request_commit)
    || canonical_encode(exec_nonce)
    || canonical_encode(epoch)
```

`canonical_encode` 的字节级规则仍未冻结，状态为 `OPEN_DECISION`。不能只靠字符串拼接。

验证器侧：

```text
HostVerifyPoPSignature(signature, challenge_bytes, public_key) = 1
HostVerifyReceiptSignature(receipt, verifier_public_key) = 1
receipt.verification_result == ACCEPT
receipt.commit == r_auth_public.pop_receipt_commit
```

若 B.3.3.1 不引入 receipt，则 `R_auth` 不得声称 PoP 结果已绑定到 proof。

---

## 14. Request Body 与 O2 `request_commit` 的绑定

### 14.1 新 `request_ref` 公式

状态：`RECOMMENDED_CANDIDATE`。

```text
request_ref =
    Poseidon(
        D_REQUEST_BODY_V1,
        schema,
        task_commit,
        child_credential_commit,
        exec_agent_commit,
        allocation_state_commit,
        op,
        target,
        resource_commit,
        selected_edge_id,
        arguments_commit,
        requested_cost,
        anchor_tag
    )
```

建议常量：

```text
D_REQUEST_BODY_V1 = "P2_5_1_REQUEST_BODY_V1"
schema = 1
```

### 14.2 重算 O2 摘要

`R_auth` 必须使用冻结 O2 域：

```text
request_commit_calc =
    Poseidon(DOMAIN_REQUEST, request_ref, rho_req)

assert request_commit_calc == o2_request_commit_public

op_digest_calc =
    Poseidon(
        DOMAIN_OPERATION,
        op,
        target,
        request_commit_calc,
        anchor_tag
    )

assert op_digest_calc == o2_op_digest_public
assert policy_version == 1
assert policy_version == o2_policy_version_public
```

`DOMAIN_REQUEST` 与 `DOMAIN_OPERATION` 必须直接复用 `ac1_relation.rs:16–17` 的冻结值。

### 14.3 为什么必须同时重算 `op_digest`

`request_commit` 绑定请求实例；`op_digest` 绑定具体 `op`、`target` 与 `anchor_tag`。如果只比较 `request_commit`，可以构造：

```text
合法 O2 proof
合法 B.3.1.8 proof
相同 request_commit
但 R_auth 中的 op / target 与 O2 proof 不同
```

除非 `op_digest` 也被重算并比较，否则不能宣称 Action 已绑定。

### 14.4 防循环承诺

推荐依赖图：

```text
可信资源/凭证/任务/账本锚点
        ↓
task_commit, credential_commit, allocation_state_commit,
resource_commit, selected_edge_id, op, target,
arguments_commit, requested_cost, anchor_tag
        ↓
request_ref
        ↓
request_commit
        ↓
C_o2_edge
```

同时：

```text
resource_edge_leaf =
    H(allocation_state_commit, selected_edge_id, resource_commit, mapping_version)
```

`resource_edge_leaf` 与资源映射树根不依赖 `C_o2_edge`。

禁止以下循环：

```text
request_commit
    → request_body
    → resource_edge_binding_commit
    → request_commit
```

也禁止 `request_ref` 包含 `C_o2_edge`、`edge_binding_commit` 或任何由 `request_commit` 派生的值。

---

## 15. DelegationState 完整转换

状态：字段语义来自既有设计；完整约束与整数编码为 `RECOMMENDED_CANDIDATE`，需独立审查冻结。

定义：

```text
DelegationState_i = (
    path_depth_i,
    remaining_depth_i,
    max_depth_i,
    expiry_i,
    policy_version_i,
    single_op_cost_cap_i
)
```

承诺：

```text
delegation_state_commit_i =
    Poseidon(
        D_DELEGATION_STATE_V1,
        schema,
        path_depth_i,
        remaining_depth_i,
        max_depth_i,
        expiry_i,
        policy_version_i,
        single_op_cost_cap_i
    )
```

建议常量：

```text
D_DELEGATION_STATE_V1 = "P2_5_1_DELEGATION_STATE_V1"
```

### 15.1 逐级转换约束

```text
path_depth_child =
    checked_add(path_depth_parent, 1)

remaining_depth_child =
    checked_sub(remaining_depth_parent, 1)

max_depth_child = max_depth_parent

expiry_child <= expiry_parent

policy_version_child = policy_version_parent

single_op_cost_cap_child <= single_op_cost_cap_parent
```

补齐约束：

```text
path_depth_parent < max_depth_parent

remaining_depth_parent >= 1

path_depth_child <= max_depth_child

remaining_depth_child >= 0
```

推荐不变量：

```text
path_depth_i + remaining_depth_i = max_depth_i
```

在根凭证处建立，并由逐级转换保持。

### 15.2 成本语义

必须严格区分：

```text
single_op_cost_cap_i  // 单次操作成本上限
requested_cost        // 本次请求声明成本
actual_cost           // 执行后结算成本
```

`R_auth` 约束：

```text
requested_cost <= single_op_cost_cap_child
```

`requested_cost` 必须进入 `request_ref`。

`actual_cost` 不进入本最小 R_auth；由 Executor / Ledger 结算并检查：

```text
actual_cost <= requested_cost
```

不得把 `single_op_cost_cap` 写成共享预算余额，也不得把 `requested_cost` 写成实际消费。

### 15.3 整数安全

所有深度、时间和成本字段：

- 明确位宽，推荐 u64；
- 使用 B.3.1.2 已有通用 u64 witness integer gadget 或等价约束；
- 加减法采用 checked add / checked sub；
- 每个 limb 必须有范围约束；
- 拒绝溢出 / 下溢 / 域回绕；
- `expiry_child <= expiry_parent` 必须使用无符号比较 gadget，不能依赖域序。

新鲜度（当前 epoch 是否超过 expiry、凭证是否撤销）仍由可信时钟与策略服务承担，不属于 R_auth 内部关系。

---

## 16. Scope 编码与 `scope_commit` 契约

### 16.1 Scope 定义

状态：四维 Scope 来自既有设计，`FROZEN_BY_EXISTING_SPEC`。

```text
Scope_i = (
    op_set_i,
    target_set_i,
    resource_set_i,
    role_set_i
)
```

非扩张：

```text
Scope_child ⊆ Scope_parent
```

### 16.2 op_set / target_set

状态：`RECOMMENDED_CANDIDATE`。

```text
op ∈ {1, 2}
op_set_mask 使用 2-bit mask

target ∈ {1, 2, 3}
target_set_mask 使用 3-bit mask
```

子集约束：

```text
∀ b ∈ {0, 1}:
    op_child_bit[b] * (1 - op_parent_bit[b]) = 0

∀ b ∈ {0, 1, 2}:
    target_child_bit[b] * (1 - target_parent_bit[b]) = 0
```

O2 action 与 Scope 的绑定：

```text
op bit corresponding to op == 1
target bit corresponding to target == 1
```

### 16.3 resource_set

状态：`OPEN_DECISION`，本轮给出推荐候选。

必须决定：

```text
1. Resource ID 的字节语义；
2. 是否 hash-to-Fr，以及域分隔符；
3. 集合容量；
4. 排序规则；
5. 去重规则；
6. padding 值；
7. 空集表示；
8. 成员证明方式；
9. 完整子集证明方式。
```

推荐候选：

```text
resource_commit 是 Resource Registry 发布的 Fr 承诺
resource_set 按 resource_commit 的规范 Fr 表示升序排列
重复 resource_commit 拒绝
padding = 0
count <= capacity
```

集合承诺采用固定容量折叠：

```text
acc_0 = Poseidon(D_SET_INIT, schema, capacity)
acc_{i+1} = Poseidon(D_SET_STEP, acc_i, value_i)
resource_set_commit = Poseidon(D_SET_FINAL, acc_count, count, capacity)
```

注意：仅证明本次选中的 `resource_commit` 属于 Parent Scope，不等于证明完整 `resource_set_child ⊆ resource_set_parent`。完整子集证明必须对 child set 的每一个非 padding 元素逐一证明父集合成员关系。

### 16.4 role_set

状态：`OPEN_DECISION`，本轮给出推荐候选。

推荐候选：

```text
role_set 使用固定 8-bit role mask
Role ID → bit 映射由可信 Registry 冻结
未使用 bit 必须为 0
```

子集约束：

```text
∀ b ∈ {0..7}:
    role_child_bit[b] * (1 - role_parent_bit[b]) = 0
```

若未来改为 domain-separated hash-to-Fr 集合，必须重新冻结成员与子集证明方式。

### 16.5 `scope_commit`

状态：`RECOMMENDED_CANDIDATE`。

```text
scope_commit =
    Poseidon(
        D_SCOPE_V1,
        schema,
        op_set_commit,
        target_set_commit,
        resource_set_commit,
        role_set_commit,
        scope_blinding
    )
```

建议常量：

```text
D_SCOPE_V1 = "P2_5_1_SCOPE_V1"
```

其中：

```text
op_set_commit      = Poseidon(D_OP_SET_V1, schema, op_set_mask)
target_set_commit  = Poseidon(D_TARGET_SET_V1, schema, target_set_mask)
role_set_commit    = Poseidon(D_ROLE_SET_V1, schema, role_set_mask)
```

`scope_commit` 必须同时出现在：

```text
parent_credential.scope_commit
child_credential.scope_commit
```

不允许在 `R_auth` 中另造一组未承诺 Scope witness。

---

## 17. `R_auth` 完整契约

### 17.1 关系总公式

状态：`RECOMMENDED_CANDIDATE`。

```text
R_auth =
    C1 Scope Non-Expansion
  ∧ C2 DelegationState Transition
  ∧ C3 Credential Commitment Consistency
  ∧ C4 One Subtask / Child Assignment
  ∧ C5 O2 Request Body + Action Binding
  ∧ C6 Resource-Edge Mapping
  ∧ C7 Requested Cost Bound
```

### 17.2 C1 — Scope Non-Expansion

```text
parent_scope_commit == parent_credential.scope_commit
child_scope_commit  == child_credential.scope_commit

op_set_child      ⊆ op_set_parent
target_set_child  ⊆ target_set_parent
resource_set_child ⊆ resource_set_parent
role_set_child    ⊆ role_set_parent
```

不得把 expiry、depth、budget 或 policy_version 混入 Scope 子集关系。

### 17.3 C2 — DelegationState Transition

使用 §15 的全部约束，且：

```text
delegation_state_commit_child
    == child_credential.delegation_state_commit

delegation_state_commit_parent
    == parent_credential.delegation_state_commit
```

### 17.4 C3 — Credential Commitment Consistency

```text
ROOT_AUTHORIZATION_COMMIT == public input

credential_0.parent_credential_commit == ROOT_AUTHORIZATION_COMMIT

∀ i ∈ [1, d]:
    credential_i.parent_credential_commit == credential_{i-1}.credential_commit

child_credential_commit == public input
child_credential.subject_agent_commit == exec_agent_commit
```

父签名、Issuer attestation 与链下验签结果不进入 R1CS。

### 17.5 C4 — One Subtask / Child Assignment

```text
op_k            ∈ op_set_child
target_k        ∈ target_set_child
resource_commit_k ∈ resource_set_child
role_k          ∈ role_set_child

assignment_commit =
    H(D_ASSIGNMENT_V1, task_commit, child_credential_commit,
      exec_agent_commit, assignment_nonce)

op_k == op
target_k == target
resource_commit_k == resource_commit
```

### 17.6 C5 — O2 Request Body + Action Binding

```text
request_ref = H(D_REQUEST_BODY_V1, schema,
    task_commit, child_credential_commit, exec_agent_commit,
    allocation_state_commit, op, target, resource_commit,
    selected_edge_id, arguments_commit, requested_cost, anchor_tag)

request_commit_calc = Poseidon(DOMAIN_REQUEST, request_ref, rho_req)
request_commit_calc == o2_request_commit_public

op_digest_calc = Poseidon(DOMAIN_OPERATION, op, target,
                          request_commit_calc, anchor_tag)
op_digest_calc == o2_op_digest_public
```

### 17.7 C6 — Resource-Edge Mapping

```text
edge_binding_calc =
    Poseidon(
        DOMAIN_O2_REQUEST_EDGE_BINDING,
        O2_REQUEST_EDGE_BINDING_SCHEMA,
        request_commit_calc,
        selected_edge_id,
        rho_edge
    )

edge_binding_calc == b318_edge_binding_commit_public

resource_edge_leaf =
    Poseidon(
        D_RESOURCE_EDGE_LEAF,
        schema,
        allocation_state_commit,
        selected_edge_id,
        resource_commit,
        mapping_version
    )

VerifyMerkleMembership(
    resource_edge_root,
    resource_edge_leaf,
    private_path
) = 1
```

`resource_edge_root_commit` 必须通过可信发布者签名或 Ledger CAS 绑定到 `allocation_state_commit` 与 `mapping_version`。

### 17.8 C7 — Requested Cost Bound

```text
requested_cost <= single_op_cost_cap_child
```

并且 `requested_cost` 已进入 `request_ref`。`actual_cost` 与预算实际消费不属于本关系。

---

## 18. Public Inputs / Private Witness / Host-only 分类

### 18.1 推荐 `R_auth` 公开输入顺序

状态：`RECOMMENDED_CANDIDATE`，必须在 B.3.3.1 前冻结。

```text
0  root_authorization_commit
1  resource_edge_root_commit
2  allocation_state_commit
3  o2_request_commit
4  o2_policy_version
5  o2_op_digest
6  o2_nullifier
7  b318_edge_binding_commit
8  child_credential_commit
9  pop_receipt_commit
```

若不引入 `HolderVerificationReceipt`，索引 9 必须固定为协议零值，且不得声称 PoP 已绑定到 proof。

### 18.2 Private Witness

```text
完整 Credential Chain
parent / child scope 全部字段与 mask
resource_set 全部非 padding 元素
role_set mask
delegation_state 全部字段
subtask 全部字段
task_commit
root_task_commit
assignment_nonce
task_nonce
exec_agent_commit 的底层私有材料
op / target
resource_commit
selected_edge_id
rho_edge
rho_req
anchor_tag
arguments_commit
requested_cost
resource_edge_root
Merkle path / index bits
mapping_version
scope_blinding
credential_nonce
issuer_epoch
issuer_commitment 的私有表示
```

### 18.3 Host-only / Trusted Materials

```text
ROOT_AUTHORIZATION_COMMIT 的可信配置与签名
Parent Signature 验签
Issuer Attestation 验签
Registry ACTIVE 状态查询
ResourceEdgeMap 发布者签名或 Ledger CAS
epoch / expiry 新鲜度
Ledger 当前状态与 CAS
PoP 签名验证
HolderVerificationReceipt 签名验证
actual_cost 结算
工具实际副作用
```

proof 通过不得推出以上事实成立。

---

## 19. 三证明 Verifier 伪代码

状态：`RECOMMENDED_CANDIDATE`。

```text
VerifyAuthorizedAction(
    pi_O2, pi_B318, pi_Rauth,
    x_O2, x_B318, x_Rauth,
    trusted_config
):

    # 0. 输入形状
    assert len(x_O2) == 5
    assert len(x_B318) == 3
    assert len(x_Rauth) == 10

    # 1. 可信外部材料
    assert trusted_config.root_authorization_commit == x_Rauth[0]

    assert HostVerifyPublisherSignature(
        trusted_config.resource_root_pubkey,
        x_Rauth[1],   # resource_edge_root_commit
        x_Rauth[2],   # allocation_state_commit
        mapping_version_from_receipt,
        epoch_from_receipt
    ) == ACCEPT

    if require_pop_receipt:
        assert HostVerifyReceiptSignature(
            trusted_config.pop_verifier_pubkey,
            x_Rauth[9]
        ) == ACCEPT
        assert receipt.verification_result == ACCEPT

    # 2. 三份 proof 分别验证
    assert Groth16Verify(VK_O2,    x_O2,    pi_O2)    == ACCEPT
    assert Groth16Verify(VK_B318,  x_B318,  pi_B318)  == ACCEPT
    assert Groth16Verify(VK_Rauth, x_Rauth, pi_Rauth) == ACCEPT

    # 3. 共享公开字段比较
    assert x_O2[1] == x_B318[1] == x_Rauth[3]   # request_commit
    assert x_O2[2] == x_Rauth[4]                # policy_version
    assert x_O2[3] == x_Rauth[5]                # op_digest
    assert x_O2[4] == x_Rauth[6]                # nullifier
    assert x_B318[0] == x_Rauth[2]              # allocation_state_commit
    assert x_B318[2] == x_Rauth[7]              # edge_binding_commit

    return ACCEPT
```

必须明确：

```text
1. 这是三个独立 Groth16 proof 的验证，不是 proof aggregation；
2. 不是递归 SNARK；
3. 公开字段比较不能替代 R_auth 内部对隐藏 witness 关系的证明；
4. R_auth 必须重新打开 request_commit、op_digest 与 edge_binding_commit；
5. 外部签名验证、状态查询和 CAS 不属于 Groth16 验证结果。
```

---

## 20. Open Decisions 与风险清单

### 20.1 状态表

| 项 | 状态 | 说明 |
|---|---|---|
| O2 五公开输入顺序 | `FROZEN_BY_EXISTING_SPEC` | `ac1_public_inputs.rs:6–11` |
| O2 请求与操作摘要公式 | `FROZEN_BY_EXISTING_SPEC` | `O2_RELATION_SPEC.md:104–107,153–156` |
| B.3.1.8 三公开输入顺序 | `FROZEN_BY_EXISTING_SPEC` | `circuit.rs:1801–1808` |
| `C_o2_edge` 域与 schema | `FROZEN_BY_EXISTING_SPEC` | `circuit.rs:1655–1656` |
| DualProofVerifier 只比较 `request_commit` | `FROZEN_BY_EXISTING_SPEC` | `lib.rs:150–171` |
| 四维 Scope | `FROZEN_BY_EXISTING_SPEC` | `MINIMAL_AUTHORIZATION_RELATION.md:58` |
| Partitioned Subtask 优先 | `FROZEN_BY_EXISTING_SPEC` | 既有设计文件 |
| B.3.1.2 u64 gadget 存在 | `FROZEN_BY_EXISTING_SPEC` | 已有实现与测试 |
| `AgentCredential` 承诺公式 | `RECOMMENDED_CANDIDATE` | 本轮 §8 |
| `ROOT_AUTHORIZATION_COMMIT` | `RECOMMENDED_CANDIDATE` | 本轮 §8 |
| `D_REQUEST_BODY_V1` request_ref 公式 | `RECOMMENDED_CANDIDATE` | 本轮 §14 |
| `ResourceEdgeMapping` 叶子公式 | `RECOMMENDED_CANDIDATE` | 本轮 §10 |
| `R_auth` 十公开输入顺序 | `RECOMMENDED_CANDIDATE` | 本轮 §18 |
| `MAX_DEPTH` 固定深度链 | `RECOMMENDED_CANDIDATE` | 本轮 §9 |
| op_set 2-bit / target_set 3-bit | `RECOMMENDED_CANDIDATE` | 本轮 §16 |
| resource_set 编码 | `OPEN_DECISION` | 资源 ID、容量、排序、子集证明未冻结 |
| role_set 枚举与编码 | `OPEN_DECISION` | 无冻结角色枚举 |
| Resource Registry 信任根 | `OPEN_DECISION` | 发布者密钥、CAS 格式未冻结 |
| `root_task_commit` 来源 | `OPEN_DECISION` | 需可信任务源 |
| PoP canonical challenge 编码 | `OPEN_DECISION` | 需字节级规范 |
| 是否必须 receipt | `OPEN_DECISION` | 推荐审计场景必须 |
| `actual_cost` 结算接口 | `OPEN_DECISION` | 属于 Executor / Ledger |
| epoch / expiry 新鲜度来源 | `OPEN_DECISION` | 属于可信时钟与策略服务 |
| 隐私分类最终口径 | `OPEN_DECISION` | 本轮给出候选，不声称匿名性 |

### 20.2 主要风险与缓解

| 风险 | 后果 | 缓解 |
|---|---|---|
| Parent Scope 未锚定 | 可证明自选 Scope 的“子集关系” | 强制 Credential Chain 到 `ROOT_AUTHORIZATION_COMMIT` |
| ResourceEdgeMapping 根不可信 | 可证明自选映射树 | 发布者签名或 Ledger CAS 绑定根 |
| 仅比较 `request_commit` | Action 与任务/资源脱节 | 重算 `request_ref` 与 `op_digest` |
| `edge_id == resource_id` 未审先假定 | 授权资源错位 | 独立 `ResourceEdgeMapping` |
| 只证明 selected resource 属于父集合 | 不能证明完整 Scope 子集 | 对 child set 全量成员证明 |
| 深度整数溢出/下溢 | 越权委托 | u64 limb + checked arithmetic |
| PoP 布尔未绑定 | 无法审计持有者证明 | receipt commit 作为公开输入 |
| `actual_cost` 与 `requested_cost` 混淆 | 预算结论错误 | R_auth 只约束 requested cost |
| 循环承诺 | 关系自指或无来源 | 固定依赖 DAG，禁止反向依赖 |
| 链下事实被写成电路结论 | 过度声称 | 明确信任边界表 |

---

## 21. 正负向安全性质矩阵

### 21.1 正向性质

| 性质 | 承担层 | 本契约状态 |
|---|---|---|
| O2 单次 op/target 授权 | O2 proof | 已实现并冻结 |
| Allocation State Commitment | B.3.1.5–B.3.1.8 | 已实现有限关系 |
| EdgeSet Membership | B.3.1.4–B.3.1.8 | 已实现有限关系 |
| `request_commit` 跨证明一致 | B.3.1.9 / B.3.2 | 已实现 |
| Host Edge 规范化 | B.3.1.10 | 已实现 |
| Scope 非扩张 | R_auth C1 | 契约候选，未实现 |
| DelegationState 转换 | R_auth C2 | 契约候选，未实现 |
| Credential Commitment 一致性 | R_auth C3 | 契约候选，未实现 |
| One Subtask / Child Assignment | R_auth C4 | 契约候选，未实现 |
| O2 Request Body + Action Binding | R_auth C5 | 契约候选，未实现 |
| Resource-Edge Mapping | R_auth C6 | 契约候选，未实现 |
| Requested Cost Bound | R_auth C7 | 契约候选，未实现 |
| Parent / Issuer / PoP 验签 | Host / Gateway | 链下信任边界 |
| Ledger 当前状态与 CAS | Ledger | 链下信任边界 |

### 21.2 必须可构造的负例

B.3.3.1 实现后至少应能拒绝：

```text
1. op_set_child 扩张
2. target_set_child 扩张
3. resource_set_child 扩张
4. role_set_child 扩张
5. selected resource 不在 child scope
6. child scope 不在 parent scope
7. parent credential 不链接到 ROOT_AUTHORIZATION_COMMIT
8. child_credential.parent_credential_commit 不等于父凭证
9. exec_agent_commit 不等于 child subject
10. path_depth 未递增
11. remaining_depth 未递减或递增
12. path_depth_parent >= max_depth_parent
13. max_depth_child != max_depth_parent
14. expiry_child > expiry_parent
15. policy_version 不一致
16. single_op_cost_cap_child > parent
17. requested_cost > single_op_cost_cap_child
18. credential_commit 不一致
19. task_commit / assignment_commit 不一致
20. request_ref 中缺少当前字段
21. request_commit 相同但 op_digest 不同
22. selected_edge_id 与 B.3.1.8 binding 不一致
23. ResourceEdgeMapping root 不可信
24. ResourceEdgeMapping 叶子不在树中
25. PoP receipt 缺失或验签失败
```

本阶段只定义负例目标，不实现测试。

---

## 22. 信任边界与未证明性质

### 22.1 不得由 proof 推出的结论

```text
proof 通过 ⇒ Parent 签名已验证
proof 通过 ⇒ Issuer Attestation 已验证
proof 通过 ⇒ PoP 已验证
proof 通过 ⇒ Registry 状态 ACTIVE
proof 通过 ⇒ epoch / expiry 新鲜
proof 通过 ⇒ ResourceEdgeMap root 来自可信账本
proof 通过 ⇒ Ledger 当前版本正确
proof 通过 ⇒ actual_cost 已正确结算
proof 通过 ⇒ 工具副作用真实发生
proof 通过 ⇒ 私钥从未共享
proof 通过 ⇒ 完整 Agent 授权成立
```

### 22.2 本阶段不声称

```text
已实现 Scope gadget
已实现 R_auth Groth16 电路
已实现完整多 Agent 授权协议
已实现全局预算守恒
已实现多账户并发原子性
已实现完整 Allocation Ledger
已实现 Ed25519-in-Groth16
已实现递归 SNARK
已实现 proof aggregation
已证明 soundness / ZK / 匿名性 / 不可关联性
已获得形式化安全证明
```

---

## 23. B.3.3.1 实施条件评估

本契约在结构上已经可以指导 `R_auth` 实现，但尚不能标记为“实现批准”。原因是若干字段仍为 `OPEN_DECISION`。

进入 B.3.3.1 前，独立审查至少应冻结：

```text
1. AgentCredential 域分隔与字段顺序
2. ROOT_AUTHORIZATION_COMMIT 公式与可信发布方式
3. MAX_DEPTH 与固定深度链形状
4. request_ref 的 D_REQUEST_BODY_V1 与字段顺序
5. op_set / target_set 编码
6. resource_set 编码、容量、排序、去重与子集证明
7. role_set 枚举与位映射
8. ResourceEdgeMapping 叶子与 root 可信锚定
9. task_commit / assignment_commit 覆盖字段
10. PoP receipt 是否必需及 canonical challenge 编码
11. R_auth 公开输入顺序
12. 整数位宽与 checked arithmetic 复用方案
13. 测试向量与负例矩阵
```

若上述项通过独立审查并从 `RECOMMENDED_CANDIDATE` / `OPEN_DECISION` 升级为冻结，则可进入 B.3.3.1 的最小实现：

```text
固定深度 Credential Chain
+ Scope 非扩张
+ DelegationState 转换
+ One Subtask
+ O2 Request Body / Action Binding
+ Resource-Edge Mapping
+ Requested Cost Bound
```

否则应先做窄范围契约修正，不应直接写 Scope gadget。

---

## 24. 报告要求覆盖索引

| 要求 | 本报告位置 |
|---|---|
| 基线 commit、分支和文件范围 | §1–§3 |
| 直接源码审计对象与行号 | §4 |
| O2 请求关系与冻结公开输入 | §5–§6 |
| `request_ref` 实际构造与 R1CS 事实 | §6 |
| 仅比较 `request_commit` 不足 | §7 |
| Parent Scope 可信 Credential 锚点 | §8–§9 |
| `ROOT_AUTHORIZATION_COMMIT` | §8 |
| Resource / Edge Mapping | §10–§11 |
| Merkle root 可信发布者 | §10 |
| 重新打开 B.3.1.8 edge binding | §11 |
| Partitioned Subtask | §12 |
| Holder Binding / PoP / Receipt | §13 |
| Request Body 与 O2 绑定 | §14 |
| 防循环承诺 | §14 |
| DelegationState 完整转换 | §15 |
| Scope 集合编码 | §16 |
| `R_auth` 总公式 C1–C7 | §17 |
| Public / Private / Host-only 分类 | §18 |
| 三证明 Verifier 伪代码 | §19 |
| Open Decisions 与风险 | §20 |
| 正负向性质矩阵 | §21 |
| 信任边界和未证明性质 | §22 |
| B.3.3.1 实施条件 | §23 |
| 停止条件 | §25 |

---

## 25. 最终状态与停止条件

```text
P2_5_1_B_3_3_0_1 = READY_FOR_INDEPENDENT_REVIEW
```

本阶段没有：

```text
实现 R_auth
实现 Scope gadget
修改 O2
修改 B.3.1.8
修改 DualProofVerifier
修改 B.3.2
修改任何冻结测试
进入 B.3.3.1
```

本报告的真正交付物是一套可审查的 `R_auth` 契约：

```text
1. Parent Scope 有可信 Credential 链锚点；
2. Resource 与 selected edge 有独立可验证映射和可信根；
3. Subtask 绑定到 Child Agent、Credential 与链下 PoP；
4. DelegationState 完整约束深度、有效期、策略版本与单次成本上限；
5. request_ref 展开为结构化请求字段；
6. request_commit 与 op_digest 都被重新计算并与 O2 公开输入比较；
7. 承诺依赖无环；
8. 链下验签、状态查询、CAS、PoP 与执行副作用均保留在信任边界内。
```

等待独立审查。不得自动进入 B.3.3.1。
