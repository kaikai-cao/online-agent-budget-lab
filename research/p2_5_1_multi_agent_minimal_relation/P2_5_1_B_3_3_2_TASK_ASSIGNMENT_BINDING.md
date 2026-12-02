# P2.5.1-B.3.3.2 — Task / Subtask / Assignment Binding

## 文档状态

```text
阶段：P2.5.1-B.3.3.2 — Task / Subtask / Assignment Binding
基线提交：febe41647ae9d10105b4c06b5362ebf3d0d872d2
基线分支：p2-5-1-b-3-3-1-1-credential-parent-link-closure
新分支：p2-5-1-b-3-3-2-task-assignment-binding
worktree：D:/Research/online-agent-budget-lab-p2-5-1-b-3-3-2-task-assignment-binding
最终状态：P2_5_1_B_3_3_2 = READY_FOR_INDEPENDENT_REVIEW
```

本阶段在 `R_auth_core_v1` 上新增真实 Arkworks R1CS 约束，闭合 Root Task → Subtask → Assignment → Task 的承诺链，并把任务执行绑定到 terminal Credential、exec Agent、直接 parent Agent、terminal Scope 与 terminal 单次成本上限。Root Task 来自 Verifier 固定可信配置；Parent Signature 由 Host 边界提交给外部签名验证器，本阶段不把链外签名伪装成电路内 Ed25519 验证。

修改范围：

```text
experiments/p2_5_1_b3_3_1_auth_scope_chain/src/native.rs
experiments/p2_5_1_b3_3_1_auth_scope_chain/src/circuit.rs
experiments/p2_5_1_b3_3_1_auth_scope_chain/src/host.rs               （新增）
experiments/p2_5_1_b3_3_1_auth_scope_chain/src/lib.rs
experiments/p2_5_1_b3_3_1_auth_scope_chain/tests/auth_scope_chain.rs
research/p2_5_1_multi_agent_minimal_relation/P2_5_1_B_3_3_2_TASK_ASSIGNMENT_BINDING.md
```

未修改 O2、B.3.1.8、B.3.1.9、B.3.1.10、B.3.2、Groth16 spike、Poseidon 参数或任何既有 domain。

---

## 1. Git 前置门禁

```text
BASE_TYPE=commit
BASE_LOCAL_HEAD=febe41647ae9d10105b4c06b5362ebf3d0d872d2
BASE_REMOTE_HEAD=febe41647ae9d10105b4c06b5362ebf3d0d872d2
BASE_SHOW=febe416 fix(p2.5.1): close credential parent link
NEW_LOCAL_BRANCH=（空）
NEW_REMOTE_BRANCH=（空）
TARGET_WT_EXISTS=no
B3311_WT_STATUS=clean
B331_WT_STATUS=clean
MAIN_STATUS=三个既有未跟踪目录，未触碰
```

独立 worktree 创建后：

```text
BRANCH=p2-5-1-b-3-3-2-task-assignment-binding
HEAD_PARENT=febe41647ae9d10105b4c06b5362ebf3d0d872d2
STATUS=clean
```

未触碰主工作区既有未跟踪目录：

```text
experiments/e2_3_sink_idempotency/
experiments/r2_4_phase2_1_witness_increment/
experiments/r2_4_phase2_2_witness_gated_dispatch/
```

---

## 2. 关系范围

本阶段关系记作 `R_auth_core_v1 + TaskBinding`：

```text
Root Authorization Anchor
Credential Chain + Credential Parent-Link
四维 Scope 非扩张
DelegationState 转换
Root Task pin
Subtask / Assignment / Task 承诺链
terminal Scope membership
requested_cost <= terminal single_op_cost_cap
```

仍然不包含：

```text
O2 Request Body
ResourceEdgeMap
PoP / Receipt
issuer signature / revocation / registry ACTIVE / trusted clock
Ed25519 in-circuit verification
```

---

## 3. 新增 commitment 编码

新增三个独立 Poseidon domain，未与既有 registry 冲突：

```text
DOMAIN_SUBTASK    = "P2_5_1_SUBTASK_V1"
DOMAIN_ASSIGNMENT = "P2_5_1_ASSIGNMENT_V1"
DOMAIN_TASK       = "P2_5_1_TASK_V1"
SCHEMA            = 1
```

记：

```text
C_root_task      = root_task_commit
C_subtask        = Subtask commitment
C_assignment     = Assignment commitment
C_task           = Task commitment
C_terminal_cred  = terminal Credential commitment
A_exec           = terminal Credential subject
A_parent         = terminal Credential 的直接 parent Credential subject
C_resource       = task resource commitment
C_args           = task arguments commitment
cost_req         = requested_cost
```

承诺公式：

```text
C_subtask = H_SUBTASK(
    schema,
    C_root_task,
    subtask_index,
    op,
    target,
    C_resource,
    role_id,
    C_args,
    cost_req
)

C_assignment = H_ASSIGNMENT(
    schema,
    C_subtask,
    C_terminal_cred,
    A_exec,
    assignment_nonce
)

C_task = H_TASK(
    schema,
    C_root_task,
    C_subtask,
    C_assignment,
    task_nonce
)
```

三者在 native 与 R1CS gadget 中使用完全相同的字段顺序。native 结果只用于派生公开输入和测试一致性，不能直接替代电路约束。

---

## 4. 公开输入顺序

公开输入从 2 个扩展为 7 个逻辑输入：

```text
0 expected_root_authorization_commit
1 expected_terminal_credential_commitment
2 expected_root_task_commit
3 expected_subtask_commit
4 expected_assignment_commit
5 expected_task_commit
6 expected_parent_agent_commit
```

Arkworks 实际 instance variables 为 `8 = 1 个隐式 constant one + 7 个逻辑公开输入`。测试 `task_public_input_order_is_stable` 逐项校验 native `PublicInputs::as_vec()` 顺序与电路构造器字段一致。

---

## 5. Root Task 信任边界

R1CS 内部只证明：

```text
root_task_witness == public_input[2]
```

公开输入本身不是信任来源。Host/Verifier 必须执行：

```text
check_root_task_pin(proof_root_task_commit, trusted_root_task_commit)
```

只有两者相等才允许继续验证。测试覆盖：

```text
pin 相同          -> Ok(())
pin 不同          -> Err(TrustedRootTaskMismatch)
Groth16 中篡改 x2 -> verify = false
```

报告不声称电路自身知道可信 Root Task 配置；若 Host 未固定配置，`x2` 只是被绑定的字段，不构成信任根。

---

## 6. Terminal 选择、Agent 派生与成本上限

沿用 active prefix，terminal selector 定义为：

```text
selector_i = active_i * (1 - active_{i+1})    for i < MAX_CREDENTIALS-1
selector_4 = active_4
```

同一个 selector 同时派生：

```text
C_terminal_cred = Σ selector_i * cred_commit_i
A_exec          = Σ selector_i * subject_i
A_parent        = Σ selector_i * subject_{i-1}
cap_terminal    = Σ selector_i * single_op_cost_cap_i
scope_bits      = Σ selector_i * scope_bits_i
resource_ids    = Σ selector_i * resource_ids_i
```

新增公开输入约束：

```text
A_parent == expected_parent_agent_commit
```

因此 direct parent Agent 不可由证明者在公开输入中任选。深度大于 1 时把 `expected_parent_agent_commit` 改成 root Agent subject，R1CS 拒绝。

Assignment commitment 使用 `C_terminal_cred` 与 `A_exec`，而不是任意外部传入的 Agent 或 Credential commitment。固定 witness、只篡改 `C_assignment` 为“替换 exec Agent”或“替换成非 terminal Credential”后的重算值，R1CS 均拒绝。

成本关系：

```text
cost_req <= cap_terminal
```

使用 B.3.1 spike 的 u64 range 与 checked subtraction gadget，不依赖 Fr 模运算比较整数。`subtask_index`、`cost_req` 和所有 DelegationState 数值字段均通过 u64 range 约束。

边界说明：本阶段证明 direct parent Agent 的公开输入派生正确，但不实现链中 Agent subject 全局唯一性；不得据此声称 root Agent 永远不能作为某个中间 Credential subject。

---

## 7. terminal Scope membership

任务枚举约束：

```text
op      ∈ {1, 2}
target  ∈ {1, 2, 3}
role_id ∈ {0, 1}
```

电路中以 Boolean witness 表示枚举选择，再用代数约束闭合字段值，例如：

```text
op = 1 + op_bit
target = 1 + b0 + 2*b1,  b0*b1 = 0
role_id = role_bit
```

terminal Scope 成员关系：

```text
op=1      => selected_op_bits[0] = 1
op=2      => selected_op_bits[1] = 1
target=1  => selected_target_bits[0] = 1
target=2  => selected_target_bits[1] = 1
target=3  => selected_target_bits[2] = 1
role=0    => selected_role_bits[0] = 1
role=1    => selected_role_bits[1] = 1
C_resource ∈ selected active resource IDs
```

resource membership 复用 field equality gadget 和非零见证，确保资源 ID 必须命中同一 terminal Credential 中的 active resource，而非由证明者传入一个未经选择的 field 值。

---

## 8. Parent Signature 的 Host 消息编码

R1CS 不验证 Ed25519。Host 负责把以下 canonical message 提交给外部签名验证器：

```text
ASCII("P2_5_1_PARENT_TASK_ASSIGNMENT_V1")
|| 0x00
|| schema_u32_le(1)
|| parent_agent_commit_fr_le_32
|| subtask_commit_fr_le_32
|| assignment_commit_fr_le_32
```

编码规则：

1. domain 后使用单个 `0x00` 分隔；
2. schema 固定为 `u32 little-endian = 1`；
3. 三个域元素使用 BLS12-381 Fr canonical 32-byte little-endian；
4. Host 代码只构造 message、检查 Root Task pin，不执行签名验证；
5. 测试验证长度、domain 前缀、schema、字段顺序、确定性与字段重排敏感性。

因此本阶段不声称父 Agent 签名已经由电路或本仓库代码验证。

---

## 9. 测试矩阵

完整测试数：`62 passed / 0 failed`。

### 9.1 正向与一致性

```text
positive_chain_is_satisfied_for_every_allowed_depth
native_and_gadget_public_inputs_agree
task_public_input_order_is_stable
circuit_shape_is_fixed_across_depth
enumeration_universes_are_closed
task_positive_requested_cost_equal_to_cap
```

覆盖 depth 1..4、depth 1 与 4 的 `cost_req == cap`、native/gadget PI 一致、电路形状固定。

### 9.2 Host 边界

```text
host_root_task_pin_accepts_and_rejects
host_parent_task_assignment_message_is_canonical
```

### 9.3 B.3.3.1 / B.3.3.1.1 既有负例

```text
固定 PI commitment-binding 负例：5
Credential Parent-Link / Root active 负例：5
Credential-chain 语义负例：7
四维 Scope 语义负例：5
DelegationState 语义负例：9
```

### 9.4 B.3.3.2 新增负例

| 类别 | 测试 | PI 模式 | 目标失败约束 |
|---|---|---|---|
| 固定 PI | `neg_root_task_commit_changed_with_old_public_commit` | 原始 PI | root task witness 与 `x2` 相等 |
| 固定 PI | `neg_subtask_index_changed_with_old_public_commit` | 原始 PI | `C_subtask` / `C_task` 绑定 |
| 固定 PI | `neg_assignment_nonce_changed_with_old_public_commit` | 原始 PI | `C_assignment` / `C_task` 绑定 |
| 固定 PI | `neg_task_nonce_changed_with_old_public_commit` | 原始 PI | `C_task` 绑定 |
| PI override | `neg_assignment_commit_rejects_wrong_exec_agent` | witness 一致，篡改 `x4` | exec Agent 进入 `C_assignment` |
| PI override | `neg_assignment_commit_rejects_nonterminal_credential` | witness 一致，篡改 `x4` | terminal Credential 进入 `C_assignment` |
| PI override | `neg_parent_agent_public_input_is_tampered` | witness 一致，篡改 `x6` | direct parent Agent 派生 |
| PI override | `neg_root_agent_cannot_impersonate_direct_parent_at_depth_gt_one` | depth=4，篡改 `x6` | root Agent 不能替代 direct parent |
| 枚举 | `neg_task_op_zero_is_out_of_range` | 重算 PI | `op = 1 + op_bit` |
| 枚举 | `neg_task_op_three_is_out_of_range` | 重算 PI | `op = 1 + op_bit` |
| 枚举 | `neg_task_target_zero_is_out_of_range` | 重算 PI | target 位分解 |
| 枚举 | `neg_task_target_four_is_out_of_range` | 重算 PI | target 位分解 |
| 枚举 | `neg_task_role_two_is_out_of_range` | 重算 PI | `role_id = role_bit` |
| 整数 | `neg_task_subtask_index_exceeds_u64` | 重算 PI | u64 range |
| Scope | `neg_task_operation_not_in_terminal_scope` | 重算 PI | op terminal membership |
| Scope | `neg_task_target_not_in_terminal_scope` | 重算 PI | target terminal membership |
| Scope | `neg_task_role_not_in_terminal_scope` | 重算 PI | role terminal membership |
| Scope | `neg_task_resource_not_in_terminal_scope` | 重算 PI | resource membership |
| Scope | `neg_task_resource_commit_zero_is_rejected` | 重算 PI | active field 非零 + membership |
| Cost | `neg_task_requested_cost_exceeds_terminal_cap` | 重算 PI | `cap - cost` checked u64 subtraction |
| Cost | `neg_task_requested_cost_exceeds_u64` | 重算 PI | u64 range |
| Cost | `neg_terminal_cost_cap_exceeds_u64` | 重算 PI | StateVar u64 range / cap 单调 |

统计：

```text
R1CS 负例总数：53
Host 边界测试：2
Groth16 测试：1（含 7 个公开输入逐一篡改）
正向 / 一致性 / 形状：6
```

---

## 10. 门禁、指标与 Groth16 证据

门禁命令与结果：

```text
cargo fmt --manifest-path experiments/p2_5_1_b3_3_1_auth_scope_chain/Cargo.toml -- --check
  EXIT=0

cargo clippy --offline --manifest-path experiments/p2_5_1_b3_3_1_auth_scope_chain/Cargo.toml \
  --all-targets -- -D warnings
  EXIT=0

cargo test --offline --manifest-path experiments/p2_5_1_b3_3_1_auth_scope_chain/Cargo.toml -- --nocapture
  62 passed / 0 failed / EXIT=0

git diff --check
  EXIT=0
```

电路结构指标：

| 指标 | B.3.3.1.1 | B.3.3.2 | 增量 |
|---|---:|---:|---:|
| R1CS constraints | 84,454 | 88,331 | +3,877 |
| R1CS instance variables | 3 | 8 | +5 |
| R1CS witness variables | 82,602 | 86,402 | +3,800 |
| 测试数 | 36 | 62 | +26 |
| R1CS 负例 | 31 | 53 | +22 |

原始输出：

```text
R_AUTH_TASK_BINDING_CONSTRAINTS=88331 INSTANCE_VARS=8 WITNESS_VARS=86402
```

真实 Groth16 setup/prove/verify：

```text
valid proof verify                         = true
changed public input 0..6 verify           = all false
GROTH16_SETUP_MS=22275
GROTH16_PROVE_MS=13301
GROTH16_VERIFY_MS=49
PUBLIC_INPUTS=7
```

B.3.3.1.1 对应单次观测为 setup 18,097 ms、prove 14,341 ms、verify 49 ms。上述时间为一次 debug build 原始观测，仅说明真实 setup/prove/verify 可执行与公开输入绑定生效，不构成性能结论；未做 Release、5 次采样、同 VK/PK 跨变体或生产性能比较。

---

## 11. 不声称的内容

本阶段不声称：

```text
1. 完整 R_auth 已实现；
2. O2 Request Body、ResourceEdgeMap、PoP/Receipt 已进电路；
3. Ed25519 或任何 Parent Signature 已由电路验证；
4. Host 已接入真实签名验证器；本阶段只定义 canonical message；
5. 电路自身持有 Root Task 信任根；信任来自 Verifier 固定配置与 Host pin；
6. 链中 Agent subject 全局唯一，或 root Agent 绝对不能作为中间 Credential subject；
7. soundness、zero knowledge、匿名性或形式化安全；
8. 生产可用性、普遍性能优势或可作为生产验证器替换；
9. B.3.3.3 已开始。
```

---

## 12. 状态

```text
P2_5_1_B_3_3_2 = READY_FOR_INDEPENDENT_REVIEW
P2_5_1_B_3_3_3 = NOT_STARTED
```

完成后立即停止，等待独立审查。
