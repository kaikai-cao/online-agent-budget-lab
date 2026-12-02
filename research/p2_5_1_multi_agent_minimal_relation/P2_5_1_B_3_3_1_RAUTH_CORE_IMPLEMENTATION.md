# P2.5.1-B.3.3.1 — Root-Anchored Authorization Scope Chain

## 文档状态

```text
阶段：P2.5.1-B.3.3.1 — Root-Anchored Authorization Scope Chain
基线分支：p2-5-1-b-3-3-0-2-auth-anchor-assignment-closure
基线提交：5b40acc5551720182b057a6699079ffbc44c6593
新分支：p2-5-1-b-3-3-1-auth-scope-chain
worktree：D:/Research/online-agent-budget-lab-p2-5-1-b-3-3-1-auth-scope-chain
最终状态：P2_5_1_B_3_3_1 = READY_FOR_INDEPENDENT_REVIEW
```

本阶段首次进入电路实现。实现对象是 `R_auth_core_v1`，即完整 `R_auth` 的可执行核心子集，不是完整多 Agent 授权关系：

```text
已实现：Root Authorization Anchor + Credential Chain + 四维 Scope Non-Expansion + DelegationState Transition
未实现：Task/Assignment、O2 Request Body、ResourceEdgeMap、PoP/Receipt
```

本阶段不修改 O2、B.3.1.8、B.3.1.9、B.3.1.10、B.3.2 或任何已冻结报告，不进入 `B.3.3.2`。

---

## 1. 结论摘要

`R_auth_core_v1` 已在独立 worktree 中实现为真实 Arkworks R1CS 电路，并通过以下门禁：

```text
R1CS 约束数：84,445
R1CS instance variables：3（1 个常量 one + 2 个逻辑公开输入）
R1CS witness variables：82,598
测试数：30 passed / 0 failed
其中 R1CS 负例：25 个，全部以 ConstraintSystem::is_satisfied() == false 形式失败
真实 Groth16：setup / prove / verify 成功；两个公开输入分别篡改后 verify 失败
cargo fmt --check：通过
cargo clippy --all-targets -- -D warnings：通过
```

结论边界：

```text
R_auth_core_v1 的已冻结子集：PASS（仅限 R1CS 可满足性、R1CS 负例与一次真实 Groth16 可执行性）
完整 R_auth：NOT_IMPLEMENTED / NOT_CLAIMED
生产使用：NOT_APPROVED
soundness / ZK / 匿名性 / 性能优势：NOT_CLAIMED
```

本阶段证明的是“这组字段在电路中确实被约束”，不是证明完整授权协议、签名真实性、撤销状态、任务分配、资源边映射或执行证据已经闭合。

---

## 2. Git 基线与隔离

实施前只读门禁确认：

```text
基线提交存在：commit 5b40acc5551720182b057a6699079ffbc44c6593
基线本地 HEAD：5b40acc5551720182b057a6699079ffbc44c6593
基线远端 HEAD：5b40acc5551720182b057a6699079ffbc44c6593
新本地分支创建前不存在：p2-5-1-b-3-3-1-auth-scope-chain
新远端分支创建前不存在：p2-5-1-b-3-3-1-auth-scope-chain
目标 worktree 创建前不存在：D:/Research/online-agent-budget-lab-p2-5-1-b-3-3-1-auth-scope-chain
主工作区既有未跟踪目录未触碰：
  experiments/e2_3_sink_idempotency/
  experiments/r2_4_phase2_1_witness_increment/
  experiments/r2_4_phase2_2_witness_gated_dispatch/
```

worktree 创建后状态：

```text
BRANCH=p2-5-1-b-3-3-1-auth-scope-chain
HEAD_PARENT=5b40acc5551720182b057a6699079ffbc44c6593
STATUS=clean
```

本阶段新增文件：

```text
experiments/p2_5_1_b3_3_1_auth_scope_chain/.gitignore
experiments/p2_5_1_b3_3_1_auth_scope_chain/Cargo.toml
experiments/p2_5_1_b3_3_1_auth_scope_chain/Cargo.lock
experiments/p2_5_1_b3_3_1_auth_scope_chain/src/lib.rs
experiments/p2_5_1_b3_3_1_auth_scope_chain/src/native.rs
experiments/p2_5_1_b3_3_1_auth_scope_chain/src/circuit.rs
experiments/p2_5_1_b3_3_1_auth_scope_chain/tests/auth_scope_chain.rs
research/p2_5_1_multi_agent_minimal_relation/P2_5_1_B_3_3_1_RAUTH_CORE_IMPLEMENTATION.md
```

---

## 3. 已实现关系 `R_auth_core_v1`

### 3.1 公开输入

逻辑公开输入固定为两个，顺序冻结：

```text
0 expected_root_authorization_commit
1 expected_terminal_credential_commitment
```

R1CS 报告的 `instance variables = 3` 包含 Arkworks 的常量 `one`，不表示新增了第三个业务公开输入。

### 3.2 冻结参数

```text
Scalar field              = BLS12-381 Fr
R1CS / SNARK              = Arkworks 0.5 / Groth16
Poseidon                  = 复用 B.3.1 spike 原生参数与 R1CS gadget
Schema version            = 1
MAX_DEPTH                 = 4 条委托边
最大 Credential 数         = 5，包含 root credential
MAX_RESOURCE_SET_CAPACITY = 8
O2 operation universe     = 1、2
O2 target universe        = 1、2、3
Role universe             = ANALYZE、EXECUTE
ROLE_ANALYZE_BIT          = 0
ROLE_EXECUTE_BIT          = 1
Policy version            = 1
expiry / cost cap         = u64 语义，电路中以 Scalar witness + u64 range gadget 约束
```

新增 Poseidon domain 常量只在新 crate 中声明，与 B.3.1 spike 冻结 domain registry 无冲突。

### 3.3 Commitment 编码

Root anchor：

```text
ROOT_AUTHORIZATION_COMMIT =
    Poseidon(
        D_ROOT_AUTHORIZATION_COMMIT,
        schema,
        root_subject_agent_commit,
        scope_commit(root_scope),
        delegation_state_commit(root_delegation_state),
        root_issuer_commitment,
        root_epoch,
        root_nonce
    )
```

Scope 编码：

```text
op_set_commit      = Poseidon(D_OP_SET, schema, mask(op_bits))
target_set_commit  = Poseidon(D_TARGET_SET, schema, mask(target_bits))
role_set_commit    = Poseidon(D_ROLE_SET, schema, mask(role_bits))

acc_0              = Poseidon(D_SET_INIT, schema, capacity)
acc_{i+1}          = Poseidon(D_SET_STEP, acc_i, resource_active[i], resource_ids[i])
resource_set_commit= Poseidon(D_SET_FINAL, acc_8, count, capacity)

scope_commit       = Poseidon(
    D_SCOPE, schema,
    op_set_commit, target_set_commit,
    resource_set_commit, role_set_commit,
    blinding
)
```

DelegationState 与 Credential 编码：

```text
delegation_state_commit =
    Poseidon(
        D_DELEGATION_STATE, schema,
        path_depth, remaining_depth, max_depth,
        expiry, policy_version, single_op_cost_cap
    )

credential_commit =
    Poseidon(
        D_AGENT_CREDENTIAL, schema,
        subject_agent_commit, parent_credential_commit,
        scope_commit, delegation_state_commit,
        issuer_commitment, issuer_epoch, credential_nonce
    )
```

`src/native.rs` 实现上述原生编码，仅用于推导公开输入和测试 native/gadget 一致性；所有证明侧语义均由 `src/circuit.rs` 中的 R1CS gadget 重新约束，不以 native 结果代替电路约束。

### 3.4 Root opening 与 Credential Chain

电路约束以下绑定：

1. 由私有 root opening 字段重算 `ROOT_AUTHORIZATION_COMMIT`，并等于公开输入 `expected_root_authorization_commit`；
2. root credential 的 subject、issuer、epoch、nonce、scope、state 与 root opening 同一组字段相等；
3. root credential 的 `parent_credential_commit` 等于重算得到的 root commitment；
4. 第二条 credential 必须 active，其后 active 标志必须连续；
5. 每条 active 委托边绑定：
   - `parent_credential_commit = commit(parent credential)`；
   - `parent_agent_commit = parent.subject_agent_commit`；
   - `child_agent_commit = child.subject_agent_commit`；
   - `parent_scope_commit = scope_commit(parent scope)`；
   - `child_scope_commit = scope_commit(child scope)`；
6. terminal credential 是最后一条 active credential，其 credential commitment 等于公开输入 `expected_terminal_credential_commitment`；
7. inactive padding 行的主体字段必须为 0。

### 3.5 四维 Scope 非扩张

每条 active 委托边都约束：

```text
Scope_child ⊆ Scope_parent
```

展开为：

```text
op_bits_child[i] <= op_bits_parent[i]
target_bits_child[i] <= target_bits_parent[i]
role_bits_child[i] <= role_bits_parent[i]
child 的每个 active resource_id 必须出现在 parent 的 active resource 集合中
```

同时约束每个 Scope：

```text
inactive resource slot: active=false 且 resource_id=0
active resource slot:   resource_id 非零
active resource IDs 在同一 Scope 内不重复
```

`OP_UNIVERSE=2`、`TARGET_UNIVERSE=3`、`ROLE_UNIVERSE=2`，未知 universe bit 在类型层不可表示；测试 `enumeration_universes_are_closed` 固定这些容量，不存在“额外 bit 被置位但未约束”的隐藏字段。

### 3.6 DelegationState 转换

每条 active 委托边约束：

```text
path_depth_child      = path_depth_parent + 1
remaining_parent      = remaining_child + 1
max_depth_child       = max_depth_parent
path_depth_child      <= max_depth_child
expiry_child          <= expiry_parent
policy_version_parent = policy_version_child = 1
single_op_cost_cap_child <= single_op_cost_cap_parent
```

Root state 额外约束：

```text
path_depth_root = 0
policy_version_root = 1
0 < max_depth_root <= MAX_DEPTH
remaining_depth_root = max_depth_root
```

六个 state 字段和 `issuer_epoch` 都使用已冻结的 `enforce_u64_range_for_var`；加法和比较使用 `add_u64_var` / `sub_u64_var`，不使用 Fr 模运算替代整数比较。

---

## 4. 测试矩阵

测试文件：

```text
experiments/p2_5_1_b3_3_1_auth_scope_chain/tests/auth_scope_chain.rs
```

完整命令：

```bash
cargo test --offline --manifest-path experiments/p2_5_1_b3_3_1_auth_scope_chain/Cargo.toml -- --nocapture
```

结果：

```text
30 passed / 0 failed
```

### 4.1 正向与一致性测试

```text
positive_chain_is_satisfied_for_every_allowed_depth
  depth = 1、2、3、4 全部 R1CS satisfied

native_and_gadget_public_inputs_agree
  public_inputs_native 与 circuit 公开输入一致，且电路 satisfied

circuit_shape_is_fixed_across_depth
  depth=1 与 depth=4 的约束数、instance vars、witness vars 完全相同

enumeration_universes_are_closed
  固定 op=2 / target=3 / role=2 / resource capacity=8 / credentials=5
```

### 4.2 R1CS 负例

所有负例均保持原始公开输入，调用 `ConstraintSystem::is_satisfied()` 并要求返回 `false`；因此失败来自 R1CS 约束不满足，而不是 Host Validator 提前拒绝。

| 分组 | 负例 | 失败依据 |
|---|---|---|
| Root / Chain | Root opening 字段被改但公开 root commitment 不变 | root hash opening 不等 |
| Root / Chain | root credential parent commitment 不匹配 | root credential parent 不等于 root commitment |
| Root / Chain | root credential scope 与 root scope 不同 | scope opening 相等约束失败 |
| Root / Chain | 第一条委托边 parent agent 不匹配 | edge parent agent 绑定失败 |
| Root / Chain | 第一条委托边 parent scope 不匹配 | edge parent scope 绑定失败 |
| Root / Chain | 中间 parent commitment 不匹配 | edge parent credential 绑定失败 |
| Root / Chain | 绕过一条委托边 | edge parent 不指向实际 parent credential |
| Root / Chain | 中间 child agent 不匹配 | edge child agent 绑定失败 |
| Root / Chain | 最终 credential commitment 不匹配 | terminal selector 结果不等于公开输入 |
| Root / Chain | active 标志不连续 | active prefix 与 terminal selector 约束失败 |
| Root / Chain | inactive padding 字段非零 | inactive zero 约束失败 |
| Scope | child 增加未授权 op | op bit 子集约束失败 |
| Scope | child 增加未授权 target | target bit 子集约束失败 |
| Scope | child 增加未授权 resource | resource 成员约束失败 |
| Scope | child 增加未授权 role | role bit 子集约束失败 |
| Scope | active resource ID 重复 | uniqueness 约束失败 |
| State | path_depth 不递增 | checked add 与相等约束失败 |
| State | child 扩大 max_depth | parent/child max 相等约束失败 |
| State | remaining_depth 不递减 | checked add 与相等约束失败 |
| State | remaining_depth 超过 u64 | u64 range gadget 失败 |
| State | path_depth 超过 max_depth | path increment / `max - path` 约束失败 |
| State | child expiry 大于 parent expiry | checked subtraction 失败 |
| State | policy_version 被改 | 相等约束与 version=1 约束失败 |
| State | child cost cap 增加 | checked subtraction 失败 |
| State | state 字段超过 u64 | u64 range gadget 失败 |

说明：`path_depth 超过 max_depth` 这一负例会同时触发 path increment 与 `max - path` 两类约束；该测试用于证明字段确实被约束，不声称其可归因到唯一一条约束。

---

## 5. 真实 Groth16 证据

测试：

```text
groth16_setup_prove_verify_and_public_input_binding
```

执行内容：

```text
1. 使用 depth=4 有效 witness 执行 circuit-specific setup；
2. 使用同一关系执行 prove；
3. 以原始 [root, terminal] 执行 verify，必须为 true；
4. 将 root commitment 加 1 后 verify，必须为 false；
5. 将 terminal commitment 加 1 后 verify，必须为 false。
```

一次 debug build 原始观测：

```text
GROTH16_SETUP_MS=17537
GROTH16_PROVE_MS=14312
GROTH16_VERIFY_MS=48
```

这些数字是本阶段单样本可执行性证据，不是性能结论；没有做重复采样、统计汇总或横向比较，也不声称任何性能优势。

---

## 6. 门禁记录

```text
cargo fmt --manifest-path experiments/p2_5_1_b3_3_1_auth_scope_chain/Cargo.toml -- --check
  EXIT=0

cargo clippy --offline --manifest-path experiments/p2_5_1_b3_3_1_auth_scope_chain/Cargo.toml --all-targets -- -D warnings
  EXIT=0

cargo test --offline --manifest-path experiments/p2_5_1_b3_3_1_auth_scope_chain/Cargo.toml -- --nocapture
  30 passed / 0 failed / EXIT=0

git diff --check / git diff --cached --check
  通过
```

---

## 7. 明确不声称的内容

本阶段不声称：

```text
1. 完整 R_auth 已实现；
2. Task / Subtask / Assignment Commitment 已进电路；
3. O2 request body 或 request_commit 已接入本电路；
4. ResourceEdgeMap / Merkle root opening 已进电路；
5. PoP Receipt 或 Holder Verification Receipt 已进电路；
6. Ed25519 / issuer signature / registry ACTIVE / revocation 已由本电路验证；
7. trusted clock / ledger CAS / host normalization 已由本电路验证；
8. soundness、zero knowledge、匿名性或真实性能优势；
9. 可用于生产系统或可替换现有验证路径。
```

Parent Signature、Issuer Attestation、Registry ACTIVE、Revocation、Trusted Clock、Ledger CAS 与 PoP Receipt 验签仍是 Host 边界职责。

---

## 8. 状态与下一步

```text
P2_5_1_B_3_3_1 = READY_FOR_INDEPENDENT_REVIEW
P2_5_1_B_3_3_2 = NOT_STARTED
```

本阶段完成后立即停止，等待独立审查；不自行进入 `B.3.3.2`。
