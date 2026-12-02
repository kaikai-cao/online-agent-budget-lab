# P2.5.1-B.3.3.4 — O2 Request-Edge / Allocation State Binding

## 文档状态

```text
阶段：P2.5.1-B.3.3.4 — O2 Request-Edge / Allocation State Binding
基线提交：98b340ceac9a18ec3d174c0ba9b725eeb9f60c67
基线分支：p2-5-1-b-3-3-3-o2-request-task-binding
新分支：p2-5-1-b-3-3-4-o2-edge-allocation-binding
worktree：D:/Research/online-agent-budget-lab-p2-5-1-b-3-3-4-o2-edge-allocation-binding
最终状态：P2_5_1_B_3_3_4 = READY_FOR_INDEPENDENT_REVIEW
```

本阶段把 B.3.3.3 中仍为 opaque committed fields 的 `allocation_state_commit`、`selected_edge_id` 接到 B.3.1.8（B318）的冻结 O2 Edge Binding 语义上。核心不是重复实现 EdgeSet，也不是重新做 ResourceEdgeMap，而是在 R_auth 内重算 B318 的 `C_o2_edge`，并把 R_auth 与 B318 的三个共享公开锚点以命名结构投影出来。

修改范围：

```text
experiments/p2_5_1_b3_3_1_auth_scope_chain/src/native.rs
experiments/p2_5_1_b3_3_1_auth_scope_chain/src/circuit.rs
experiments/p2_5_1_b3_3_1_auth_scope_chain/src/host.rs
experiments/p2_5_1_b3_3_1_auth_scope_chain/src/lib.rs
experiments/p2_5_1_b3_3_1_auth_scope_chain/tests/auth_scope_chain.rs
research/p2_5_1_multi_agent_minimal_relation/P2_5_1_B_3_3_4_O2_EDGE_ALLOCATION_BINDING.md
```

未修改 B318 的 `circuit.rs`、`native.rs`、`o2_request_bound_membership.rs`、B.3.1.8 报告、B.3.1.9 DualProofVerifier、B.3.2 E2E composition、B.3.3.1.1 / B.3.3.2 / B.3.3.3 已冻结报告，也未修改 Cargo 依赖配置。

---

## 1. Git 前置门禁

```text
SHA_EXISTS=yes
BASE_LOCAL_HEAD_B3333=98b340ceac9a18ec3d174c0ba9b725eeb9f60c67
BASE_REMOTE_HEAD_B3333=98b340ceac9a18ec3d174c0ba9b725eeb9f60c67
BASE_SHOW=98b340c feat(p2.5.1): bind O2 request body in R1CS
TARGET_LOCAL_BRANCH=（空）
TARGET_REMOTE_BRANCH=（空）
TARGET_WT_EXISTS=no
```

主工作区仅保留三个既有未跟踪目录，未触碰：

```text
experiments/e2_3_sink_idempotency/
experiments/r2_4_phase2_1_witness_increment/
experiments/r2_4_phase2_2_witness_gated_dispatch/
```

检查 41 个既有 `p2-5-1-*` worktree 均为 clean。独立 worktree 创建后：

```text
BRANCH=p2-5-1-b-3-3-4-o2-edge-allocation-binding
HEAD=98b340ceac9a18ec3d174c0ba9b725eeb9f60c67
PARENT=6ff3b018f8c196933cc231f4507995c7749db6b0
STATUS=clean
```

---

## 2. B318 冻结语义只读审计

审计源码：

```text
experiments/p2_5_1_b3_groth16_spike/src/circuit.rs
experiments/p2_5_1_b3_groth16_spike/src/native.rs
experiments/p2_5_1_b3_groth16_spike/tests/o2_request_bound_membership.rs
research/p2_5_1_multi_agent_minimal_relation/P2_5_1_B_3_1_8_O2_REQUEST_BOUND_MEMBERSHIP.md
```

冻结常量：

```text
DOMAIN_O2_REQUEST_EDGE_BINDING = "P2_5_1_O2_REQUEST_EDGE_BINDING_V1"
O2_REQUEST_EDGE_BINDING_SCHEMA = 1
```

冻结公式：

```text
C_o2_edge = Poseidon(
    DOMAIN_O2_REQUEST_EDGE_BINDING,
    schema,
    o2_request_commit,
    target_edge_id,
    target_edge_binding_nonce
)
```

字段顺序为 domain、schema、request_commit、edge_id、nonce。B318 的 `target_edge_id` 只分配一次，并同时用于 EdgeSet membership 和 O2 request-edge binding。B318 三个公开输入顺序冻结为：

```text
0 expected_allocation_state_commit
1 expected_o2_request_commit
2 expected_o2_edge_binding_commit
```

本阶段没有改变 domain 字符串、schema、字段顺序、Poseidon 参数或公开输入顺序；R_auth 直接依赖 `p2_5_1_b3_groth16_spike::circuit` 中已有常量和 native 函数，未重新定义 B318 domain。

---

## 3. R_auth 新增关系

### 3.1 Allocation State 公开锚点

现有 Request Body 字段 `req_allocation_state_commit` 新增 R1CS 相等约束：

```text
req_allocation_state_commit == expected_allocation_state_commit
```

这不是 Host-only 比较。`expected_allocation_state_commit` 作为 R_auth 公开输入 10。

### 3.2 O2 Edge Binding 重算

复用 B.3.3.3 已计算的 `o2_request_commit_calc` 与 Request Body 中同一个 `req_selected_edge_id`：

```text
o2_edge_binding_commit_calc = Poseidon(
    DOMAIN_O2_REQUEST_EDGE_BINDING,
    O2_REQUEST_EDGE_BINDING_SCHEMA,
    o2_request_commit_calc,
    req_selected_edge_id,
    req_target_edge_binding_nonce
)

o2_edge_binding_commit_calc == expected_o2_edge_binding_commit
```

新增私有 witness 数：

```text
1 = req_target_edge_binding_nonce
```

该 nonce 是 B318 的 Edge Binding 盲化 witness，不是 `exec_nonce`，不是 Receipt nonce，也没有加入 B.3.3.3 的 Request Body commitment。没有第二个 edge ID witness；没有第二个 request_commit witness；没有把 Host 计算的 `C_o2_edge` 作为自由 witness 输入。

### 3.3 同一变量闭合

```text
Request Body allocation_state_commit ──► R_auth PI[10]
Request Body selected_edge_id ─────────► request_ref ─► request_commit_calc ─► R_auth PI[7]
                                   └────────────────► C_o2_edge ────────────► R_auth PI[11]
```

`request_ref` 仍在 R1CS 内从结构化 Request Body 字段重算；本阶段只新增共享公开锚点，不削弱 B.3.3.3 的绑定。

---

## 4. R_auth 公开输入顺序

既有 10 个逻辑公开输入保持原顺序，末尾追加两个：

```text
0  expected_root_authorization_commit
1  expected_terminal_credential_commitment
2  expected_root_task_commit
3  expected_subtask_commit
4  expected_assignment_commit
5  expected_task_commit
6  expected_parent_agent_commit
7  expected_o2_request_commit
8  expected_o2_policy_version
9  expected_o2_op_digest
10 expected_allocation_state_commit
11 expected_o2_edge_binding_commit
```

共 12 个逻辑公开输入；Arkworks instance variables 为 `13 = 1 个隐式 constant one + 12 个逻辑公开输入`。`task_public_input_order_is_stable` 断言全部索引与 native 派生值一致。

---

## 5. 跨证明公开输入投影

Host 新增：

```rust
pub struct B318VerifierSlice {
    pub allocation_state_commit: Scalar,
    pub o2_request_commit: Scalar,
    pub o2_edge_binding_commit: Scalar,
}

pub fn b318_verifier_slice_from_public_inputs(
    pi: &PublicInputs,
) -> B318VerifierSlice
```

映射：

```text
B318.public_inputs[0] == R_auth.public_inputs[10]
B318.public_inputs[1] == R_auth.public_inputs[7]
B318.public_inputs[2] == R_auth.public_inputs[11]
```

该结构只负责命名投影，避免后续 Verifier 依赖魔法索引。它不是 DualProofVerifier，不验证 B318 proof，也不比较两个 proof。

---

## 6. 测试矩阵

完整测试结果：

```text
104 passed / 0 failed / 0 ignored / 0 measured / 0 filtered out
```

相对 B.3.3.3 的 93 tests 增加 11 tests。

### 6.1 新增正向 / 一致性 / Host 测试

```text
b318_domain_and_schema_match_frozen_contract
host_b318_projection_maps_three_shared_anchors
```

既有 `request_native_and_gadget_commitments_agree`、`task_public_input_order_is_stable`、`host_o2_policy_version_and_slice_projection` 与 Groth16 测试均已扩展，验证 native 与 gadget 的 `C_o2_edge` 一致、12 个公开输入顺序与 Host 投影一致。

### 6.2 新增固定 PI / commitment-binding 负例（6）

```text
neg_allocation_state_public_input_is_tampered
neg_o2_edge_binding_public_input_is_tampered
neg_target_edge_binding_nonce_changed_with_old_edge_binding_commit
neg_o2_request_commit_public_input_changed_with_old_edge_binding_commit
neg_edge_binding_stale_after_request_refresh
neg_edge_binding_uses_wrong_request_commit
```

另有 B.3.3.3 已存在的 `neg_request_allocation_state_commit_changed_with_old_public_commit` 与 `neg_request_selected_edge_id_changed_with_old_public_commit`，在本阶段仍覆盖固定 PI 下 Request Body 字段替换失败。

### 6.3 新增语义边界测试（3，非 R1CS 负例）

```text
semantic_selected_edge_id_change_changes_b318_slice_but_not_r_auth
semantic_allocation_state_commit_change_changes_b318_slice_but_not_r_auth
semantic_request_body_field_change_refreshes_all_and_changes_slice
```

这三项明确避免过度声称：当所有派生 commitment 与公开输入都刷新后，R_auth 仍然满足，因为这些字段在 R_auth 中只是 opaque committed fields；变化体现在 B318 verifier slice 上，因此后续跨证明验证必须比较三个共享锚点。它们不是 R1CS 负例，也不计入 R1CS 拒绝数。

### 6.4 Groth16

```text
valid proof verify                          = true
changed public input 0..11 verify           = all false
```

Groth16 测试内同时调用 Host 投影并断言三个字段不错位。

---

## 7. 门禁、指标与 Groth16 证据

最终门禁：

```text
cargo fmt --manifest-path experiments/p2_5_1_b3_3_1_auth_scope_chain/Cargo.toml -- --check
  EXIT=0

cargo clippy --offline --manifest-path experiments/p2_5_1_b3_3_1_auth_scope_chain/Cargo.toml \
  --all-targets -- -D warnings
  EXIT=0

cargo test --offline --manifest-path experiments/p2_5_1_b3_3_1_auth_scope_chain/Cargo.toml -- --nocapture
  104 passed / 0 failed / EXIT=0

git diff --check
  EXIT=0
```

电路结构：

| 指标 | B.3.3.3 | B.3.3.4 | 增量 |
|---|---:|---:|---:|
| R1CS constraints | 93,179 | 93,986 | +807 |
| R1CS instance variables | 11 | 13 | +2 |
| R1CS witness variables | 91,252 | 92,058 | +806 |
| 逻辑公开输入 | 10 | 12 | +2 |
| 新增私有 witness | — | 1 | +1 |
| 测试数 | 93 | 104 | +11 |

最终门禁原始输出：

```text
R_AUTH_TASK_BINDING_CONSTRAINTS=93986 INSTANCE_VARS=13 WITNESS_VARS=92058
```

真实 Groth16 setup/prove/verify：

```text
GROTH16_SETUP_MS=29295
GROTH16_PROVE_MS=20135
GROTH16_VERIFY_MS=54
PUBLIC_INPUTS=12
```

此前同代码路径一次观测为 setup 31,001 ms、prove 19,257 ms、verify 55 ms。上述均为 debug build 单次原始观测，只说明真实 setup/prove/verify 可执行与公开输入绑定生效，不构成性能结论；未做 Release、5 次采样、同 VK/PK 跨变体或生产性能比较。

---

## 8. 边界与不声称的内容

本阶段已闭合：

```text
R_auth 内 req_allocation_state_commit == expected_allocation_state_commit
R_auth 内从同一 request_commit_calc 与 selected_edge_id 重算 C_o2_edge
R_auth PI[10]/[7]/[11] 与 B318 PI[0]/[1]/[2] 的命名 Host 投影
```

本阶段不声称：

```text
1. 已实现 O2/R_auth DualProofVerifier 或已完成双 proof 组合验证；
2. 已验证 B318 proof 或实际比较两份 proof 的三个公开锚点；
3. 已实现 ResourceEdgeMap Merkle root opening；
4. 已证明 selected_edge_id 对应 Request 中的 resource_commit；
5. 已证明 Allocation Ledger 状态新鲜性、CAS 或 Registry 认证；
6. target_edge_binding_nonce 与 exec_nonce / Receipt nonce 相同；
7. 已修改或重新实现 B318 EdgeSet membership；
8. Ed25519 或任何签名已由电路验证；
9. soundness、zero knowledge、匿名性或形式化安全；
10. 生产可用性、普遍性能优势或可作为生产验证器替换；
11. ResourceEdgeMap 或 DualProofVerifier 阶段已开始。
```

B318 EdgeSet membership 只能证明选定 Edge 是相应 EdgeSet 的成员；它不能证明该 Edge 对应的 Resource。完整资源授权链仍留待后续 ResourceEdgeMap 阶段。

---

## 9. 状态

```text
P2_5_1_B_3_3_4 = READY_FOR_INDEPENDENT_REVIEW
RESOURCE_EDGE_MAP = NOT_STARTED
DUAL_PROOF_VERIFIER = NOT_STARTED
```

完成后立即停止，等待独立审查。
