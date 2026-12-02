# P2.5.1-B.3.3.0.2 — Authorization Anchor & Assignment Closure

## 文档状态

```text
阶段：P2.5.1-B.3.3.0.2 — Authorization Anchor & Assignment Closure
基线分支：p2-5-1-b-3-3-0-1-auth-contract-closure
基线提交：cf188283692a3867de0ee6dfc4c0f81d43fb9d14
新分支：p2-5-1-b-3-3-0-2-auth-anchor-assignment-closure
worktree：D:/Research/online-agent-budget-lab-p2-5-1-b-3-3-0-2-auth-anchor-assignment-closure
唯一新增文件：research/p2_5_1_multi_agent_minimal_relation/P2_5_1_B_3_3_0_2_AUTH_ANCHOR_ASSIGNMENT_CLOSURE.md
最终状态：P2_5_1_B_3_3_0_2 = READY_FOR_INDEPENDENT_REVIEW
```

本文件是对 `P2_5_1_B_3_3_0_1_AUTHORIZATION_RELATION_CONTRACT_CLOSURE.md` 的**增量收口**，不替换、不修改上一轮报告。上一轮报告的独立审查结论记录为：

```text
P2_5_1_B_3_3_0_1 = CONTRACT_DRAFT_REVIEWED
P2_5_1_B_3_3_0_1 = NEEDS_FOUR_BINDING_REVISIONS
P2_5_1_B_3_3_1 = NOT_READY_FOR_IMPLEMENTATION
```

本报告只处理四个绑定缺口及配套 Host 流程：

```text
1. Root Authorization Commitment Opening 与第一条 Parent→Child Scope 非扩张；
2. ResourceEdgeMap Root Commitment Opening 与 Merkle Root 一致性；
3. Task / Subtask / Assignment Commitment 无环绑定；
4. Holder Verification Receipt 与当前 Credential / Request / Exec Agent 的绑定。
```

本阶段不编写 Rust，不实现 gadget，不修改 O2、B.3.1.8、DualProofVerifier、B.3.2 或任何冻结文档。

---

## 1. 结论摘要

独立审查指出的四个缺口都已在契约层补齐：

1. Root Anchor 不再是只有公开 commitment 的信任标签；`R_auth` 必须从私有字段重算 `ROOT_AUTHORIZATION_COMMIT`，与公开可信根相等，并把 Root Credential 的 subject / scope / state 固定到同一组 opening 字段。第一条委托边的 Parent Agent 与 Parent Scope 必须等于 Root opening 中的字段，且 `Scope_credential_1 ⊆ Scope_root`。

2. ResourceEdgeMap 不再允许“签名 Root_A，Merkle proof 在 Root_B”的脱节；`R_auth` 必须重算 `resource_edge_root_commit` 并与公开输入相等，Merkle membership 必须使用同一 opened `resource_edge_root`，同时 opened `allocation_state_commit` 必须等于 B.3.1.8 的公开 allocation commitment。

3. Task / Assignment 依赖图改为无环 DAG：

   ```text
   trusted root_task_commit
       ↓
   subtask_commit
       ↓
   assignment_commit
       ↓
   task_commit
       ↓
   request_ref
       ↓
   request_commit
       ↓
   C_o2_edge
   ```

   `assignment_commit` 不再悬空；`assignment_nonce`、`task_nonce` 都进入承诺链，并有明确消费责任。

4. PoP Receipt 不再是只验签的外部布尔事实；`R_auth` 必须从 receipt 字段重算 `pop_receipt_commit`，并绑定当前 `child_credential_commit`、`request_commit`、`exec_nonce`、`epoch`。公开输入新增 `exec_nonce` 与 `epoch`，以避免旧 receipt 被关联到当前请求。

C1–C7 七组关系继续保留，只在内部补强字段 opening 与跨证明绑定。资源和角色具体编码仍可保持 `OPEN_DECISION`，但必须保留可实现候选和容量边界，不能留成无限自由参数。

`B.3.3.1` 仍未获得实现批准；须先由独立审查确认本报告中的四个 closing constraint 和修订后的公开输入顺序。

---

## 2. Git 基线与隔离

只读门禁结果：

```text
基线提交存在：commit cf188283692a3867de0ee6dfc4c0f81d43fb9d14
基线分支本地 HEAD：cf188283692a3867de0ee6dfc4c0f81d43fb9d14
基线分支远端 HEAD：cf188283692a3867de0ee6dfc4c0f81d43fb9d14
新分支创建前本地不存在：p2-5-1-b-3-3-0-2-auth-anchor-assignment-closure
新分支创建前远端不存在：p2-5-1-b-3-3-0-2-auth-anchor-assignment-closure
目标 worktree 路径创建前不存在
主工作区既有未跟踪目录未触碰
既有 worktree 未清理、未移动、未修改
```

创建命令：

```bash
git -C "D:/Research/online-agent-budget-lab" worktree add \
  -b p2-5-1-b-3-3-0-2-auth-anchor-assignment-closure \
  "D:/Research/online-agent-budget-lab-p2-5-1-b-3-3-0-2-auth-anchor-assignment-closure" \
  cf188283692a3867de0ee6dfc4c0f81d43fb9d14
```

创建后：

```text
branch：p2-5-1-b-3-3-0-2-auth-anchor-assignment-closure
HEAD / parent：
cf188283692a3867de0ee6dfc4c0f81d43fb9d14 de8359b7095d7a3a834545b79d4df7d64fecc33d docs(p2.5.1): close authorization relation contract
status --short：empty
```

---

## 3. 文件范围与审查意见映射

唯一允许新增：

```text
research/p2_5_1_multi_agent_minimal_relation/
P2_5_1_B_3_3_0_2_AUTH_ANCHOR_ASSIGNMENT_CLOSURE.md
```

未修改：

```text
P2_5_1_B_3_3_0_AUTHORIZATION_SEMANTIC_GAP_AUDIT.md
P2_5_1_B_3_3_0_1_AUTHORIZATION_RELATION_CONTRACT_CLOSURE.md
其他冻结研究文档
所有 Rust / Cargo / 电路 / 测试 / 验证器文件
```

上一轮报告中被本次修正的位置：

| 缺口 | 上一轮位置 | 独立审查发现 | 本报告处理 |
|---|---|---|---|
| Root Anchor | B.3.3.0.1 §8.3，行 464–495；§8.4，行 497–526 | 只定义 root commitment 与 `credential_0.parent_credential_commit == root`，没有重算 opening，也没有第一条 Scope 非扩张 | §4 |
| Resource root | B.3.3.0.1 §10，行 592–725 | 公开 root commitment 与 Merkle root 未在 R1CS 内闭合 | §5 |
| Assignment | B.3.3.0.1 §12，行 788–870；§14，行 937–1047 | `assignment_commit` 定义后未进入 request 链 | §6 |
| PoP Receipt | B.3.3.0.1 §13，行 872–935；§19，行 1524–1584 | receipt 只验签，未绑定当前 credential/request/exec nonce/epoch；Host 流程不完整 | §7–§8 |

---

## 4. Task A — Root Authorization Anchor 完整 Opening

### 4.1 问题重述

上一轮把 `ROOT_AUTHORIZATION_COMMIT` 作为公开可信输入，并规定：

```text
credential_0.parent_credential_commit == ROOT_AUTHORIZATION_COMMIT
```

但没有要求 `R_auth` 打开 Root Anchor 内部字段，也没有明确：

```text
first_delegation.parent_agent_commit == root_subject_agent_commit
first_delegation.parent_scope_commit == root_scope_commit
Scope_credential_0 ⊆ Scope_root
```

因此仍可构造“验证器信任一个 Root Commitment，但证明者使用自选 Root Scope witness”的实例。

### 4.2 Root Anchor 字段与公开输入

状态：`RECOMMENDED_CANDIDATE`，独立审查通过后冻结。

```text
RootAuthorizationAnchor = (
    root_subject_agent_commit,
    root_scope_commit,
    root_delegation_state_commit,
    root_issuer_commitment,
    root_epoch,
    root_nonce
)
```

`R_auth` 公开输入：

```text
root_authorization_commit
```

该值必须来自 verifier 固定可信配置，不接受 proof bundle 自行携带。

### 4.3 R_auth 内重算 Root Commitment

```text
root_authorization_commit_calc =
    Poseidon(
        D_ROOT_AUTHORIZATION_COMMIT,
        schema,
        root_subject_agent_commit,
        root_scope_commit,
        root_delegation_state_commit,
        root_issuer_commitment,
        root_epoch,
        root_nonce
    )

assert root_authorization_commit_calc == public_root_authorization_commit
```

所有六个字段均为 `R_auth` 私有 witness。公开 commitment 与私有 opening 通过同一 Poseidon 实例绑定，Root Scope 不再是无来源 witness。

### 4.4 Root Credential 与 Root Anchor 的字段同一性

`credential_0` 必须直接由同一组 Root opening 字段构造：

```text
credential_0.subject_agent_commit
    == root_subject_agent_commit

credential_0.scope_commit
    == root_scope_commit

credential_0.delegation_state_commit
    == root_delegation_state_commit

credential_0.issuer_commitment
    == root_issuer_commitment

credential_0.issuer_epoch
    == root_epoch

credential_0.credential_nonce
    == root_nonce

credential_0.parent_credential_commit
    == root_authorization_commit_calc
```

并重算：

```text
credential_0.credential_commit =
    Poseidon(
        D_AGENT_CREDENTIAL,
        schema,
        credential_0.subject_agent_commit,
        credential_0.parent_credential_commit,
        credential_0.scope_commit,
        credential_0.delegation_state_commit,
        credential_0.issuer_commitment,
        credential_0.issuer_epoch,
        credential_0.credential_nonce
    )
```

这里必须使用同一 R1CS 变量，不满足“commit 相等但字段不同”的弱绑定。

### 4.5 Root Scope 的精确语义

Root Scope 不是另一个外部集合；它由 Root opening 的 `root_scope_commit` 及其底层四维字段定义：

```text
Scope_root = Scope(root_scope_commit)
Scope_credential_0 = Scope(credential_0.scope_commit)
```

硬约束：

```text
Scope_credential_0 == Scope_root
```

即：

```text
op_set_0      == root_op_set
target_set_0  == root_target_set
resource_set_0 == root_resource_set
role_set_0    == root_role_set
scope_commit_0 == root_scope_commit
```

不允许只比较 `scope_commit` 而让底层字段自由选择。

### 4.6 第一条委托边

要求链深度 `d >= 1`，因为最终执行者必须是 Child Agent。

第一条 Parent→Child 边：

```text
first_delegation.parent_credential_commit
    == credential_0.credential_commit

first_delegation.parent_agent_commit
    == root_subject_agent_commit

first_delegation.parent_scope_commit
    == root_scope_commit

first_delegation.child_agent_commit
    == credential_1.subject_agent_commit

first_delegation.child_scope_commit
    == credential_1.scope_commit

credential_1.parent_credential_commit
    == credential_0.credential_commit
```

Scope 非扩张：

```text
Scope_credential_1 ⊆ Scope_credential_0
Scope_credential_0 == Scope_root
```

因此：

```text
Scope_first_child ⊆ Scope_root
```

### 4.7 固定深度完整链

对 `i ∈ [1, d]`：

```text
credential_i.parent_credential_commit
    == credential_{i-1}.credential_commit

delegation_i.parent_agent_commit
    == credential_{i-1}.subject_agent_commit

delegation_i.child_agent_commit
    == credential_i.subject_agent_commit

delegation_i.parent_scope_commit
    == credential_{i-1}.scope_commit

delegation_i.child_scope_commit
    == credential_i.scope_commit

Scope_credential_i ⊆ Scope_credential_{i-1}
```

每一条 Parent→Child 边均绑定对应 Credential Commit，不检查“只有最后一条边”。

固定深度 padding 约束：

```text
d <= MAX_DEPTH
d >= 1
active_i = 1 for i <= d
active_i = 0 for i > d
```

非 active padding credential 必须使用协议零值，且不允许在 active 段之后出现 active=1。最终执行者必须是 `credential_d.subject_agent_commit`。

### 4.8 Root Anchor 信任策略

候选方案：

| 方案 | 机制 | 优点 | 限制 | 最小原型建议 |
|---|---|---|---|---|
| Verifier 固定配置 | 可信配置写入 `root_authorization_commit` | 简单，验证器接口小 | 配置分发本身需可信 | 推荐 |
| Root Issuer 签名 | 签名覆盖 root opening 字段或 root commitment | 可审计签发来源 | 需定义密钥与轮换 | 可作为配置分发方式 |
| 每次 proof 携带签名 | proof bundle 附带签名 | 灵活 | 容易引入未固定信任根 | 不推荐 |

推荐最小原型：verifier 固定可信 `root_authorization_commit`；该值可由 Root Issuer 在配置阶段签名产生。`R_auth` 内重算 commitment 并建立 Root Scope opening。

---

## 5. Task B — ResourceEdgeMap Root Commitment Opening

### 5.1 问题重述

上一轮定义了：

```text
resource_edge_root_commit = Poseidon(..., resource_edge_root, ...)
```

但 R1CS 只做：

```text
VerifyMerkleMembership(resource_edge_root, leaf, path)
```

Host 另行验证发布者签名。两个动作没有在关系内闭合，可能出现：

```text
签名认可 Root_A
R_auth Merkle proof 使用 Root_B
```

### 5.2 发布记录

状态：`RECOMMENDED_CANDIDATE`。

```text
ResourceEdgeRootRecord = (
    resource_edge_root,
    allocation_state_commit,
    mapping_version,
    map_epoch,
    ledger_state_version,
    publisher_commitment
)
```

承诺：

```text
resource_edge_root_commit_calc =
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

### 5.3 R_auth 必须增加的约束

```text
assert resource_edge_root_commit_calc
    == public_resource_edge_root_commit

assert opened_allocation_state_commit
    == public_allocation_state_commit

assert public_allocation_state_commit
    == b318_public_allocation_state_commit
```

本报告修订后的公开输入中，`allocation_state_commit` 为 `x_Rauth[2]`，并与 B.3.1.8 的 `x_B318[0]` 比较。

Merkle membership 必须使用同一 opened root：

```text
VerifyMerkleMembership(
    root = opened_resource_edge_root,
    leaf = resource_edge_leaf(
        opened_allocation_state_commit,
        selected_edge_id,
        resource_commit,
        mapping_version
    ),
    path = private_path
) = 1
```

其中：

```text
resource_edge_leaf =
    Poseidon(
        D_RESOURCE_EDGE_LEAF,
        schema,
        allocation_state_commit,
        selected_edge_id,
        resource_commit,
        mapping_version
    )
```

### 5.4 Host 验证

```text
HostVerifyPublisherSignature(
    trusted_publisher_key,
    resource_edge_root_commit_calc
) = ACCEPT

TrustedLedgerCheck(
    allocation_state_commit,
    mapping_version,
    ledger_state_version,
    map_epoch
) = ACCEPT
```

推荐签名消息覆盖完整的 `ResourceEdgeRootRecord` 字段，而不只是 commitment；这样 Host 可直接检查 epoch、版本和 publisher commitment。若签名仅覆盖 commitment，则必须保证 commitment 的 opening 在 R_auth 中唯一确定，并且发布者不对同一上下文签发两个不同 root。

### 5.5 两种信任策略

| 策略 | 信任假设 | 适用条件 | 风险 |
|---|---|---|---|
| Publisher signature | 发布者密钥可信且正确发布映射 | 映射更新频率低、发布者职责清晰 | 旧 root 重放需 map_epoch / mapping_version 防重 |
| Ledger CAS | 账本返回当前版本且原子更新正确 | 已有 Allocation Ledger 与可信版本服务 | 依赖状态服务新鲜度 |
| 两者同时 | 签名授权 + 账本新鲜度 | 更严格场景 | 接口复杂度较高 |

最小原型推荐：两者同时要求；若实现范围受限，至少要求 `mapping_version`、`map_epoch`、`ledger_state_version` 进入 commitment，并由 Host 检查新鲜度。

---

## 6. Task C — Task / Subtask / Assignment 无环承诺

### 6.1 问题重述

上一轮定义：

```text
task_commit = H(root_task_commit, subtask_index, op, target, resource_commit, role, arguments_commit, task_nonce)
assignment_commit = H(task_commit, child_credential_commit, exec_agent_commit, assignment_nonce)
request_ref = H(task_commit, child_credential_commit, exec_agent_commit, ...)
```

但 `assignment_commit` 没有进入 request 链，`assignment_nonce` 也没有被后续承诺消费。`assignment_commit` 实际悬空。

### 6.2 修订后的无环 DAG

状态：`RECOMMENDED_CANDIDATE`。

```text
trusted root_task_commit
        ↓
subtask_commit
        ↓
assignment_commit
        ↓
task_commit
        ↓
request_ref
        ↓
request_commit
        ↓
C_o2_edge
```

定义：

```text
subtask_commit =
    Poseidon(
        D_SUBTASK_V1,
        schema,
        root_task_commit,
        subtask_index,
        op,
        target,
        resource_commit,
        role_id,
        arguments_commit,
        requested_cost
    )
```

```text
assignment_commit =
    Poseidon(
        D_ASSIGNMENT_V1,
        schema,
        subtask_commit,
        child_credential_commit,
        exec_agent_commit,
        assignment_nonce
    )
```

```text
task_commit =
    Poseidon(
        D_TASK_V1,
        schema,
        root_task_commit,
        subtask_commit,
        assignment_commit,
        task_nonce
    )
```

`root_task_commit` 在 `subtask_commit` 与 `task_commit` 中都出现是有意冗余：前者绑定子任务来源，后者绑定任务级请求实例。若独立审查认为冗余不必要，可去掉 `task_commit` 中的 `root_task_commit`，但不能破坏 DAG 无环性与来源绑定。

### 6.3 修订后的 request_ref

```text
request_ref =
    Poseidon(
        D_REQUEST_BODY_V1,
        schema,
        task_commit,
        assignment_commit,
        child_credential_commit,
        exec_agent_commit,
        allocation_state_commit,
        op,
        target,
        resource_commit,
        selected_edge_id,
        arguments_commit,
        requested_cost,
        exec_nonce,
        anchor_tag
    )
```

新增：

```text
assignment_commit
exec_nonce
```

理由：

- `assignment_commit` 使任务分配进入请求承诺链；
- `exec_nonce` 使 PoP receipt 能绑定“当前执行请求”，避免旧 receipt 跨请求复用。

随后继续使用冻结 O2 关系：

```text
request_commit_calc =
    Poseidon(DOMAIN_REQUEST, request_ref, rho_req)

assert request_commit_calc == public_o2_request_commit

op_digest_calc =
    Poseidon(
        DOMAIN_OPERATION,
        op,
        target,
        request_commit_calc,
        anchor_tag
    )

assert op_digest_calc == public_o2_op_digest
```

### 6.4 一致性约束

```text
op == subtask.op
target == subtask.target
resource_commit == subtask.resource_commit
role_id == subtask.role_id

exec_agent_commit == child_credential.subject_agent_commit
child_credential_commit == public_current_child_credential_commit
```

`subtask_commit` 的四个 Scope 字段必须满足 C4：

```text
op ∈ op_set_child
target ∈ target_set_child
resource_commit ∈ resource_set_child
role_id ∈ role_set_child
```

### 6.5 Nonce 责任

| Nonce | 进入的承诺 | 消费责任 | 防重作用 |
|---|---|---|---|
| `assignment_nonce` | `assignment_commit` | Task Issuer / Parent 任务登记 | 防止同一子任务被重复分配 |
| `task_nonce` | `task_commit` | Request acceptance 服务 | 防止同一任务承诺被重复请求 |
| `exec_nonce` | `request_ref`、PoP challenge、receipt | Agent Gateway | 防止旧 PoP/receipt 跨请求复用 |
| `rho_req` | `request_commit` | O2 nullifier / verifier | 请求实例盲化 |
| `receipt_nonce` | `pop_receipt_commit` | Gateway receipt ledger | 防止 receipt 自身重放 |

不得把多个 nonce 合并成一个未命名随机值。

### 6.6 `root_task_commit` 信任来源

候选：

| 来源 | 机制 | 适合最小原型 |
|---|---|---|
| Parent Agent 签名 | Parent 对 subtask/assignment 签名 | 推荐，直接表达父 Agent 分配 |
| Trusted Task Issuer | Issuer 签发 root task | 可作为 root task 来源 |
| 可信系统配置 | 固定 root task 集合 | 适合更窄原型 |
| Prover 自选 | 无来源锚点 | 禁止 |

推荐最小原型：

```text
root_task_commit 来自 Trusted Task Issuer 或固定配置；
Parent Agent 对 subtask_commit + assignment_commit 签名；
Host 验签；
R_auth 证明承诺一致性与 Scope 覆盖。
```

若仅证明者自选 `root_task_commit`，不能声称父 Agent 分配了该子任务。

---

## 7. Task D — Holder Verification Receipt 绑定

### 7.1 Receipt 字段与承诺

状态：`RECOMMENDED_CANDIDATE`。

```text
pop_challenge =
    canonical_encode(
        child_credential_commit,
        request_commit,
        exec_nonce,
        epoch
    )
```

Receipt：

```text
HolderVerificationReceipt = (
    credential_commit,
    request_commit,
    exec_nonce,
    epoch,
    verifier_commitment,
    verification_result,
    receipt_nonce
)
```

承诺：

```text
pop_receipt_commit_calc =
    Poseidon(
        D_POP_RECEIPT_V1,
        schema,
        credential_commit,
        request_commit,
        exec_nonce,
        epoch,
        verifier_commitment,
        verification_result,
        receipt_nonce
    )
```

### 7.2 R_auth 内必须增加的绑定

```text
assert pop_receipt_commit_calc == public_pop_receipt_commit

assert receipt.credential_commit
    == child_credential_commit

assert receipt.request_commit
    == request_commit_calc

assert receipt.exec_nonce
    == public_exec_nonce

assert receipt.epoch
    == public_epoch

assert receipt.verification_result
    == ACCEPT

assert epoch <= child_delegation_state.expiry
assert epoch <= root_delegation_state.expiry
```

`receipt.exec_nonce` 与 `receipt.epoch` 绑定到公开输入，避免一份签名正确但属于另一请求或另一 epoch 的 receipt 被关联到当前证明包。

### 7.3 Host 验签顺序

```text
HostVerifyPoPSignature(
    child_public_key,
    pop_signature,
    pop_challenge
) = ACCEPT

HostVerifyReceiptSignature(
    trusted_verifier_key,
    receipt
) = ACCEPT
```

`verifier_commitment` 必须由可信验签密钥推导：

```text
verifier_commitment =
    Poseidon(
        D_VERIFIER_COMMITMENT_V1,
        schema,
        verifier_public_key_commit,
        verifier_epoch,
        verifier_nonce
    )
```

Host 必须确认：

```text
verifier_public_key_commit == trusted_gateway_key_commit
```

### 7.4 Receipt 生命周期

- Receipt 签名者是 Agent Gateway / Holder Verification Service，不是 Child Agent；
- Receipt 不是 ZKP，也不等同于 proof；
- `exec_nonce` 一次一用，由 Gateway 消费；
- `receipt_nonce` 一次一用，由 receipt ledger 记录；
- `request_commit` 的 nullifier 由 O2 verifier / nullifier store 消费；
- key rotation 或 credential revocation 后，旧 receipt 不得作为当前准入依据；
- Registry / Issuer 撤销状态必须由 Host 在当前 epoch 查询。

---

## 8. Task E — 完整 Host Verification Workflow

以下步骤是确定顺序。不得把它们合并成“proof 验证成功”。

| # | 步骤 | 动作 | 责任层 | 失败条件 |
|---|---|---|---|---|
| 1 | Root Anchor 固定 | 读取 verifier 固定配置中的 `root_authorization_commit` | Trusted config | 配置缺失或不属于 frozen config |
| 2 | Root opening 检查 | R_auth 重算 root commitment 并等于公开输入 | R1CS constraint | Poseidon opening 不一致 |
| 3 | Root Credential opening | `credential_0` 字段等于 root opening 字段 | R1CS constraint | subject/scope/state 不同一 |
| 4 | Parent Credential opening | 每条 `credential_i.credential_commit` 被重算 | R1CS constraint | credential commit 不一致 |
| 5 | Parent Signature | 验 Parent 对委托边/subtask/assignment 的签名 | Host signature verification | 验签失败或公钥不匹配 |
| 6 | Issuer Attestation | 验 Issuer attestation 覆盖 credential commit | Host signature verification | 验签失败或 issuer 不在信任集 |
| 7 | Registry ACTIVE | 查 Parent / Child Agent 状态 ACTIVE | Registry lookup | 状态非 ACTIVE |
| 8 | Credential Revocation | 查 credential 与 issuer 撤销状态 | Registry lookup | 已撤销或 epoch 不匹配 |
| 9 | epoch / expiry | 验证 `epoch <= expiry_parent/child`，且 epoch 为当前可信 epoch | Trusted clock check | 过期或 epoch 不新鲜 |
| 10 | Resource root opening | 重算 `resource_edge_root_commit` 并等于公开输入 | R1CS constraint | root commitment opening 不一致 |
| 11 | Resource root 授权 | 验 publisher signature 或 Ledger CAS | Host signature verification / Ledger CAS | root 非可信或非当前版本 |
| 12 | Holder PoP | 验 child 对 `pop_challenge` 的签名 | Host signature verification | 验签失败 |
| 13 | Receipt 绑定 | 验 receipt 签名、字段匹配、commitment 重算、nonce 未用 | Host signature verification + R1CS constraint | receipt 不属于当前请求或重放 |
| 14 | 三证明验证 | 分别验证 O2、B.3.1.8、R_auth proof | Groth16 proof verification | 任一 proof 无效 |
| 15 | 共享公开输入比较 | 比较 `request_commit`、`op_digest`、`policy_version`、`nullifier`、`allocation_state_commit`、`edge_binding_commit` 等 | Verifier public input comparison | 任一字段不等 |
| 16 | Ledger CAS 与执行准入 | 检查 allocation ledger 当前版本、CAS 成功，写最终准入状态 | Ledger CAS / Executor gate | 状态版本不匹配或 CAS 失败 |

执行后还需：

```text
actual_cost <= requested_cost
```

由 Executor / Ledger 结算，不属于 Groth16 proof。该步骤标为 `Executor settlement`。

### 8.1 共享公开输入比较修订版

修订后 `R_auth` 公开输入顺序：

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
10 exec_nonce
11 epoch
```

比较关系：

```text
x_O2[1] == x_B318[1] == x_Rauth[3]
x_O2[2] == x_Rauth[4]
x_O2[3] == x_Rauth[5]
x_O2[4] == x_Rauth[6]

x_B318[0] == x_Rauth[2]
x_B318[2] == x_Rauth[7]

x_Rauth[10] == current_exec_nonce
x_Rauth[11] == current_epoch
```

该顺序相对 B.3.3.0.1 增加 `exec_nonce` 与 `epoch`，必须由独立审查冻结后才能实现。

---

## 9. Task F — R_auth Consistency Matrix

状态列含义：

```text
CLOSED_IN_CONTRACT：本轮已给出 closing constraint，待独立审查冻结
OPEN_NON_BLOCKING：可保留开放，但必须保留候选与边界
OPEN_BLOCKING：进入 B.3.3.1 前必须冻结
```

| 字段 | 生成方 | 承诺 | R_auth opening | Host verification | 跨证明比较 | 状态 |
|---|---|---|---|---|---|---|
| Root Scope | Root Issuer | Root Anchor / root_scope_commit | 必须，字段级等于 credential_0 | Root trust / signature | R_auth[0] | CLOSED_IN_CONTRACT |
| Parent Scope | Parent Credential | credential_commit | 必须 | Credential trust | chain link | CLOSED_IN_CONTRACT |
| Child Scope | Child Credential | credential_commit | 必须 | Credential trust | chain link | CLOSED_IN_CONTRACT |
| Resource Mapping Root | Mapping Publisher / Ledger | resource_edge_root_commit | 必须，重算并等于 R_auth[1] | Publisher sig / CAS | B.3.1.8 allocation state | CLOSED_IN_CONTRACT |
| selected_edge_id | B.3.1.8 witness opening | C_o2_edge | 必须 | 不适用 | B.3.1.8 edge binding | CLOSED_IN_CONTRACT |
| Resource | Resource Registry | resource_commit | 必须，并进入 mapping leaf | Registry trust | mapping membership | OPEN_NON_BLOCKING |
| Subtask | Parent / Task Issuer | subtask_commit | 必须 | Task trust | request_ref | CLOSED_IN_CONTRACT |
| Assignment | Parent / Task Issuer | assignment_commit | 必须 | Parent signature / task trust | child credential | CLOSED_IN_CONTRACT |
| Exec Agent | Registry | exec_agent_commit | 必须 | PoP / Registry | credential subject | CLOSED_IN_CONTRACT |
| PoP | Child Agent | receipt commit | Receipt opening | Gateway signature | credential / request | CLOSED_IN_CONTRACT |
| O2 request | Prover | request_commit | 必须 | 不适用 | O2 input | CLOSED_IN_CONTRACT |
| O2 action | Prover | op_digest | 必须 | 不适用 | O2 input | CLOSED_IN_CONTRACT |

### 9.1 仍可开放但有边界的项

| 项 | 状态 | 边界要求 |
|---|---|---|
| Resource ID 编码 | `OPEN_NON_BLOCKING` | 必须有域分隔；`resource_commit` 为可信 Registry 发布的 Fr |
| resource_set 容量 | `OPEN_NON_BLOCKING` | 必须有 `MAX_RESOURCE_SET_CAPACITY` 配置，不允许无界数组 |
| Role 枚举 | `OPEN_NON_BLOCKING` | 推荐固定位掩码，位数必须冻结 |
| Merkle Tree 参数 | `OPEN_NON_BLOCKING` | 深度、hash、padding 必须在实现前冻结 |
| MAX_DEPTH | `OPEN_NON_BLOCKING` | 由可信根配置决定，电路中固定形状 |
| actual_cost 结算 | `OPEN_NON_BLOCKING` | 保持 Executor / Ledger 边界 |
| Receipt 具体字节格式 | `OPEN_NON_BLOCKING` | 关联验证逻辑已冻结；具体序列化可再比较 |

不得把 `OPEN_NON_BLOCKING` 写成已冻结事实。

---

## 10. 对 C1–C7 的增量修正

C1–C7 原结构保留：

```text
C1 Scope Non-Expansion
C2 DelegationState Transition
C3 Credential Commitment Consistency
C4 One Subtask / Child Assignment
C5 O2 Request Body + Action Binding
C6 Resource-Edge Mapping
C7 Requested Cost Bound
```

本轮增量修改如下：

```text
C1：
  Scope_credential_0 == Scope_root
  Scope_credential_1 ⊆ Scope_credential_0
  ∀ i∈[1,d]: Scope_credential_i ⊆ Scope_credential_{i-1}

C2：
  root state opening 绑定到 root anchor
  epoch 公开输入参与 expiry 检查

C3：
  root anchor commitment 在 R_auth 内重算
  credential_0 字段同一于 root opening
  first delegation 的 parentagent/parentscope 绑定到 root opening

C4：
  subtask_commit → assignment_commit → task_commit → request_ref
  assignment_nonce / task_nonce 进入承诺链

C5：
  request_ref 增加 assignment_commit 与 exec_nonce
  request_commit 与 op_digest 均重算

C6：
  resource_edge_root_commit 在 R_auth 内重算并等于公开输入
  Merkle membership 使用同一 opened root

C7：
  requested_cost 进入 subtask_commit 与 request_ref
  actual_cost 仍由 Executor / Ledger 结算
```

---

## 11. B.3.3.1 Ready / Not Ready 表

| 准入条件 | 当前状态 | 证据 | 进入 B.3.3.1 前动作 |
|---|---|---|---|
| Root Anchor opening 正确 | CLOSED_IN_CONTRACT | §4 | 独立审查冻结公开输入与域常量 |
| 第一条及后续每条 Scope 非扩张 | CLOSED_IN_CONTRACT | §4.6–§4.7 | 审查 fixed-depth 链与 padding |
| ResourceEdgeMap commitment opening 与 Merkle root 同一 | CLOSED_IN_CONTRACT | §5 | 审查 publisher/CAS 威胁模型 |
| Task / Assignment 无环且有来源锚点 | CLOSED_IN_CONTRACT | §6 | 冻结 root_task_commit 来源 |
| PoP Receipt 与当前请求匹配 | CLOSED_IN_CONTRACT | §7 | 冻结 canonical encoding 与 nonce 责任 |
| Host Verification Workflow 完整 | CLOSED_IN_CONTRACT | §8 | 审查 16 步顺序 |
| R_auth 共享公开输入比较明确 | CLOSED_IN_CONTRACT | §8.1 | 冻结 12 个公开输入顺序 |
| 资源与角色编码有候选与容量边界 | OPEN_NON_BLOCKING | §9.1 | 实现前冻结容量与 Merkle 参数 |
| 不存在未锚定 Parent / Resource / Task / Holder witness | CLOSED_IN_CONTRACT | §4–§7 | 独立审查逐项确认 |

当前整体状态：

```text
P2_5_1_B_3_3_1 = NOT_READY_FOR_IMPLEMENTATION
```

原因不是四个缺口仍未设计，而是本轮 closing constraints 尚未通过独立审查冻结。若独立审查确认 §4–§8 的契约并要求将 `RECOMMENDED_CANDIDATE` 升级为冻结项，则可重新评估 B.3.3.1 准入。

---

## 12. 开放决策与风险闭环

### 12.1 必须关闭的开放项

| 项 | 状态 | 关闭动作 |
|---|---|---|
| `D_ROOT_AUTHORIZATION_COMMIT` / schema | `RECOMMENDED_CANDIDATE` | 独立审查冻结 |
| `D_RESOURCE_EDGE_ROOT` / schema | `RECOMMENDED_CANDIDATE` | 独立审查冻结 |
| `D_SUBTASK_V1` / `D_ASSIGNMENT_V1` / `D_TASK_V1` | `RECOMMENDED_CANDIDATE` | 独立审查冻结 |
| `D_POP_RECEIPT_V1` / canonical encode | `RECOMMENDED_CANDIDATE` | 字节级编码冻结 |
| 12 个公开输入顺序 | `RECOMMENDED_CANDIDATE` | 独立审查冻结 |
| Root trust strategy | `RECOMMENDED_CANDIDATE` | 固定配置或 Issuer 签名二选一 |
| Resource root trust strategy | `RECOMMENDED_CANDIDATE` | signature / CAS / 两者 |

### 12.2 风险闭环

| 独立审查风险 | 本轮闭环 |
|---|---|
| 自选 Root Scope | Root opening 重算 + credential_0 字段同一 |
| 第一条委托边未绑定 Root | first delegation parentagent / parentscope 绑定到 root opening |
| 签名 Root_A，Merkle Root_B | 同一 opened root 同时进入 commitment 重算与 membership |
| Assignment 悬空 | assignment_commit 进入 task_commit 和 request_ref |
| 旧 receipt 跨请求复用 | receipt 绑定当前 request_commit / exec_nonce / epoch |
| Host 步骤只停留在信任表 | 16 步确定流程 |
| proof 成功被误读为全部授权成立 | 每步标明责任层 |

---

## 13. 报告要求覆盖索引

| 用户要求 | 本报告位置 |
|---|---|
| 四个绑定缺口收口 | §1, §4–§7 |
| Root Authorization Anchor opening | §4 |
| 第一条 Parent→Child Scope 非扩张 | §4.6–§4.7 |
| ResourceEdgeMap root opening | §5 |
| 防 Root_A / Root_B 脱节 | §5.3–§5.5 |
| Task / Assignment 无环 DAG | §6 |
| root_task_commit 信任来源 | §6.6 |
| Receipt 绑定当前 credential/request/exec nonce/epoch | §7 |
| Receipt 生命周期 | §7.4 |
| 完整 Host Verification Workflow | §8 |
| 共享公开输入比较 | §8.1 |
| Consistency Matrix | §9 |
| Ready / Not Ready 表 | §11 |
| 开放决策与风险闭环 | §12 |
| 停止条件 | §14 |

---

## 14. 最终状态与停止条件

```text
P2_5_1_B_3_3_0_2 = READY_FOR_INDEPENDENT_REVIEW
P2_5_1_B_3_3_1 = NOT_READY_FOR_IMPLEMENTATION
```

本阶段没有：

```text
编写 Rust
实现 Scope gadget
修改 O2 / B.3.1.8 / DualProofVerifier / B.3.2
修改 B.3.3.0 / B.3.3.0.1 报告
执行 Cargo 测试
进入 B.3.3.1
```

等待独立审查。只有四个绑定缺口及相关公开输入顺序被确认冻结后，才重新评估 B.3.3.1 实现准入。
