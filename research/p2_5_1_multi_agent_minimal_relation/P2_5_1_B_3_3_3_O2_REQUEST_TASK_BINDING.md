# P2.5.1-B.3.3.3 — O2 Request Body / Task Binding

## 文档状态

```text
阶段：P2.5.1-B.3.3.3 — O2 Request Body / Task Binding
基线提交：6ff3b018f8c196933cc231f4507995c7749db6b0
基线分支：p2-5-1-b-3-3-2-task-assignment-binding
新分支：p2-5-1-b-3-3-3-o2-request-task-binding
worktree：D:/Research/online-agent-budget-lab-p2-5-1-b-3-3-3-o2-request-task-binding
最终状态：P2_5_1_B_3_3_3 = READY_FOR_INDEPENDENT_REVIEW
```

本阶段在 `R_auth_core_v1 + TaskBinding` 上新增 O2 Request Body opening。核心原则已落实：`request_ref` 不是 Host 计算后直接输入的自由 witness；R1CS 从结构化 Request Body 字段重算 `request_ref`，再按冻结 O2 公式重算 `request_commit` 与 `op_digest`，并把可共享字段逐项绑定到已经存在的 Task / Assignment / terminal Credential / terminal Agent 电路变量。

修改范围：

```text
experiments/p2_5_1_b3_3_1_auth_scope_chain/Cargo.toml              （新增 ac1 依赖）
experiments/p2_5_1_b3_3_1_auth_scope_chain/Cargo.lock              （依赖锁更新）
experiments/p2_5_1_b3_3_1_auth_scope_chain/src/native.rs
experiments/p2_5_1_b3_3_1_auth_scope_chain/src/circuit.rs
experiments/p2_5_1_b3_3_1_auth_scope_chain/src/host.rs
experiments/p2_5_1_b3_3_1_auth_scope_chain/src/lib.rs
experiments/p2_5_1_b3_3_1_auth_scope_chain/tests/auth_scope_chain.rs
research/p2_5_1_multi_agent_minimal_relation/P2_5_1_B_3_3_3_O2_REQUEST_TASK_BINDING.md
```

未修改 O2 电路、O2 witness、O2 公开输入顺序、B.3.1.8、B.3.1.9、B.3.1.10、B.3.2、Groth16 spike 的 Poseidon 参数或任何既有 domain。新增依赖只用于从冻结 AC-1 crate 直接复用 `DOMAIN_REQUEST` 与 `DOMAIN_OPERATION`，防止在本电路里重新定义字符串造成语义漂移。

---

## 1. Git 前置门禁

```text
FIXED_SHA_EXISTS=yes
BASE_LOCAL_HEAD=6ff3b018f8c196933cc231f4507995c7749db6b0
BASE_REMOTE_HEAD=6ff3b018f8c196933cc231f4507995c7749db6b0
BASE_B3312_WT_HEAD=6ff3b018f8c196933cc231f4507995c7749db6b0
BASE_B3312_WT_STATUS=clean
TARGET_LOCAL_BRANCH=absent
TARGET_REMOTE_BRANCH=absent
TARGET_WT_EXISTS=no
```

独立 worktree 创建后：

```text
BRANCH=p2-5-1-b-3-3-3-o2-request-task-binding
HEAD_PARENT=6ff3b018f8c196933cc231f4507995c7749db6b0
STATUS=clean
```

主工作区三个既有未跟踪目录未触碰：

```text
experiments/e2_3_sink_idempotency/
experiments/r2_4_phase2_1_witness_increment/
experiments/r2_4_phase2_2_witness_gated_dispatch/
```

---

## 2. 冻结 O2 关系审计

只读审计 `agent_iam_zkp_ac1` 得到冻结关系：

```text
request_commit = Poseidon(DOMAIN_REQUEST, request_ref, rho_req)
op_digest     = Poseidon(DOMAIN_OPERATION, op, target, request_commit, anchor_tag)

DOMAIN_REQUEST   = "AC1_REQUEST_COMMIT_V1"
DOMAIN_OPERATION = "AC1_OP_DIGEST_V1"
DOMAIN_NULLIFIER = "AC1_NULLIFIER_V1"
policy_version   = 1
```

审计同时确认：原 AC-1 电路中 `request_ref` 本身是自由 witness，本阶段不改写该冻结电路；本阶段只在本 R_auth 电路内部把 `request_ref` 变成结构化字段的承诺，并把重算出的 commitment 暴露给 R_auth 公开输入。

`DOMAIN_REQUEST_BODY` 是新 domain，与上述三个冻结 domain 不同：

```text
DOMAIN_REQUEST_BODY  = "P2_5_1_REQUEST_BODY_V1"
REQUEST_BODY_SCHEMA  = 1
```

测试 `frozen_o2_domains_and_request_body_domain_are_distinct` 断言四个 domain 字符串两两不同。

---

## 3. Request Body 字段编码

新增 `RequestOpeningWitness`。`expected_request_ref` 只是期望值 witness，用于和电路重算值比较；它不是 hash 输入。R1CS 中实际参与承诺计算的字段顺序固定为：

```text
0  D_REQUEST_BODY_V1 = domain_fr("P2_5_1_REQUEST_BODY_V1")
1  schema                         = 1
2  task_commit
3  assignment_commit
4  child_credential_commit
5  exec_agent_commit
6  allocation_state_commit
7  op
8  target
9  resource_commit
10 selected_edge_id
11 arguments_commit
12 requested_cost
13 exec_nonce
14 anchor_tag
```

其中：

```text
request_ref = Poseidon(D_REQUEST_BODY_V1, schema, task_commit, assignment_commit,
                       child_credential_commit, exec_agent_commit,
                       allocation_state_commit, op, target, resource_commit,
                       selected_edge_id, arguments_commit, requested_cost,
                       exec_nonce, anchor_tag)
```

native 与 R1CS gadget 使用完全相同的字段顺序。native 结果只用于 fixture 与公开输入派生，不替代电路约束。测试 `request_native_and_gadget_commitments_agree` 逐项核对 native 函数与 gadget 产生的 commitment。

---

## 4. R1CS 绑定关系

### 4.1 Task / Assignment 到 Request Body

电路中同一批字段被显式相等约束到 B.3.3.2 已计算的变量：

```text
req_task_commit              == task_commit_calc
req_assignment_commit        == assignment_commit_calc
req_child_credential_commit  == selected_terminal_credential
req_exec_agent_commit        == selected_exec_agent
req_op                       == task_op
req_target                   == task_target
req_resource_commit          == task_resource_commit
req_arguments_commit         == task_arguments_commit
req_requested_cost           == task_requested_cost
```

因此 Request Body 不能携带一套与 Task DAG 不一致的字段。`expected_request_ref` 与重算值的相等约束只比较，不把期望值当作承诺原像。

负例覆盖：

```text
request task_commit              ≠ calculated task_commit
request assignment_commit        ≠ calculated assignment_commit
request child_credential_commit  ≠ terminal credential
request exec_agent_commit        ≠ terminal exec Agent
request op                       ≠ subtask op
request target                   ≠ subtask target
request resource_commit          ≠ subtask resource_commit
request arguments_commit         ≠ subtask arguments_commit
request requested_cost           ≠ subtask requested_cost
```

### 4.2 Request Body 到冻结 O2 关系

```text
request_ref_calc       = Poseidon(D_REQUEST_BODY_V1, schema, ...structured fields...)
request_ref_calc       == req_expected_request_ref

o2_request_commit_calc = Poseidon(DOMAIN_REQUEST, request_ref_calc, rho_req)
o2_request_commit_calc == expected_o2_request_commit
expected_o2_policy_version == 1

op_digest_calc         = Poseidon(DOMAIN_OPERATION, req_op, req_target,
                                  o2_request_commit_calc, req_anchor_tag)
op_digest_calc         == expected_o2_op_digest
```

这不是“追加两个公开输入即声称绑定”。`request_commit` 和 `op_digest` 均由 R1CS 在内部从结构化字段重算，然后才与公开输入比较。任何 Request Body 字段、`rho_req` 或 `anchor_tag` 的替换都会造成重算值变化，固定旧公开输入时约束失败。

### 4.3 Opaque committed fields

以下字段本阶段仅作为 Request Body 中被承诺的字段：

```text
allocation_state_commit
selected_edge_id
exec_nonce
```

它们进入 `request_ref` 的 Poseidon 原像，但没有在本阶段进一步证明：

```text
allocation_state_commit 与 B.3.1.x / Allocation Ledger 状态一致
selected_edge_id 在 ResourceEdgeMap 中真实存在
exec_nonce 与执行器 receipt / journal 一致
```

这些关系保留给后续阶段，本报告不声称已闭合。

---

## 5. 公开输入顺序

公开输入从 7 个扩展为 10 个逻辑输入：

```text
0 expected_root_authorization_commit
1 expected_terminal_credential_commitment
2 expected_root_task_commit
3 expected_subtask_commit
4 expected_assignment_commit
5 expected_task_commit
6 expected_parent_agent_commit
7 expected_o2_request_commit
8 expected_o2_policy_version
9 expected_o2_op_digest
```

Arkworks 实际 instance variables 为 `11 = 1 个隐式 constant one + 10 个逻辑公开输入`。`task_public_input_order_is_stable` 断言：

```text
values.len() == 10
values[7] == o2_request_commit_native(&witness.request)
values[8] == Scalar::from(1u64)
values[9] == o2_op_digest_native(&witness.request)
```

`groth16_setup_prove_verify_and_public_input_binding` 对 10 个公开输入逐一篡改，所有篡改均导致 `verify = false`。

---

## 6. Host 边界

`host.rs` 新增两个辅助接口：

```rust
check_o2_policy_version(policy_version: Scalar) -> Result<(), O2PolicyVersionError>

o2_verifier_slice_from_public_inputs(pi: &PublicInputs) -> O2VerifierSlice
```

语义边界：

```text
1. 电路强制 policy_version == 1；
2. Host 也必须拒绝非 1 的固定配置；
3. O2VerifierSlice 只投影 request_commit / policy_version / op_digest；
4. 不验证 O2 proof；
5. 不比较 approval_tag / nullifier；
6. 不实现 O2/R_auth DualProofVerifier。
```

测试 `host_o2_policy_version_and_slice_projection` 覆盖：

```text
policy_version = 1        -> Ok(())
policy_version = 2        -> Err(UnsupportedPolicyVersion)
slice 三个字段与 R_auth PI 对应位置一致
```

Root Task pin 与 Parent Task Assignment canonical message 沿用 B.3.3.2，本阶段未修改。

---

## 7. 测试矩阵

完整测试结果：

```text
93 passed / 0 failed / 0 ignored / 0 measured / 0 filtered out
```

相对 B.3.3.2 的 62 tests 增加 31 tests：

### 7.1 新增正向 / 一致性 / Host 测试

```text
frozen_o2_domains_and_request_body_domain_are_distinct
request_native_and_gadget_commitments_agree
host_o2_policy_version_and_slice_projection
```

### 7.2 新增固定 PI / commitment-binding 负例（14）

```text
neg_request_task_commit_changed_with_old_public_commit
neg_request_assignment_commit_changed_with_old_public_commit
neg_request_child_credential_commit_changed_with_old_public_commit
neg_request_exec_agent_commit_changed_with_old_public_commit
neg_request_allocation_state_commit_changed_with_old_public_commit
neg_request_op_changed_with_old_public_commit
neg_request_target_changed_with_old_public_commit
neg_request_resource_commit_changed_with_old_public_commit
neg_request_selected_edge_id_changed_with_old_public_commit
neg_request_arguments_commit_changed_with_old_public_commit
neg_request_requested_cost_changed_with_old_public_commit
neg_request_exec_nonce_changed_with_old_public_commit
neg_request_anchor_tag_changed_with_old_public_commit
neg_rho_req_changed_with_old_request_commit
```

### 7.3 新增 Task / Request 语义不一致负例（9）

```text
neg_request_task_commit_differs_from_calculated_task_commit
neg_request_assignment_commit_differs_from_calculated_assignment_commit
neg_request_child_credential_differs_from_terminal_credential
neg_request_exec_agent_differs_from_terminal_agent
neg_request_op_differs_from_subtask_op
neg_request_target_differs_from_subtask_target
neg_request_resource_differs_from_subtask_resource
neg_request_arguments_differs_from_subtask_arguments
neg_request_cost_differs_from_subtask_cost
```

### 7.4 新增 O2 commitment 负例（5）

```text
neg_expected_request_ref_differs_from_recomputed_request_ref
neg_o2_request_commit_public_input_is_tampered
neg_o2_op_digest_public_input_is_tampered
neg_o2_policy_version_not_equal_one
neg_anchor_tag_changed_with_old_op_digest
```

### 7.5 既有测试扩展

```text
circuit_public_inputs()                  增加 3 个 O2 字段
refresh_chain_bindings()                 调用 refresh_request_bindings_native
instance_vars == 8                       改为 instance_vars == 11
task_public_input_order_is_stable        10 个 PI 逐项断言
Groth16 测试                             增加 Host 检查与 10 个 PI 逐一篡改
```

`task_positive_requested_cost_equal_to_cap` 中修改 cost 后会刷新 Request Body 派生字段，避免旧 commitment 造成误判。

---

## 8. 门禁、指标与 Groth16 证据

最终门禁命令与结果：

```text
cargo fmt --manifest-path experiments/p2_5_1_b3_3_1_auth_scope_chain/Cargo.toml -- --check
  EXIT=0

cargo clippy --offline --manifest-path experiments/p2_5_1_b3_3_1_auth_scope_chain/Cargo.toml \
  --all-targets -- -D warnings
  EXIT=0

cargo test --offline --manifest-path experiments/p2_5_1_b3_3_1_auth_scope_chain/Cargo.toml -- --nocapture
  93 passed / 0 failed / EXIT=0

git diff --check
  EXIT=0
```

电路结构指标：

| 指标 | B.3.3.2 | B.3.3.3 | 增量 |
|---|---:|---:|---:|
| R1CS constraints | 88,331 | 93,179 | +4,848 |
| R1CS instance variables | 8 | 11 | +3 |
| R1CS witness variables | 86,402 | 91,252 | +4,850 |
| 测试数 | 62 | 93 | +31 |
| 逻辑公开输入 | 7 | 10 | +3 |

最终门禁原始输出：

```text
R_AUTH_TASK_BINDING_CONSTRAINTS=93179 INSTANCE_VARS=11 WITNESS_VARS=91252
```

真实 Groth16 setup/prove/verify：

```text
valid proof verify                         = true
changed public input 0..9 verify           = all false
GROTH16_SETUP_MS=31426
GROTH16_PROVE_MS=17494
GROTH16_VERIFY_MS=58
PUBLIC_INPUTS=10
```

此前同代码路径的一次观测为 setup 29,399 ms、prove 17,335 ms、verify 54 ms。上述均为 debug build 单次原始观测，仅说明真实 setup/prove/verify 可执行与公开输入绑定生效，不构成性能结论；未做 Release、5 次采样、同 VK/PK 跨变体或生产性能比较。

---

## 9. 不声称的内容

本阶段不声称：

```text
1. 完整 R_auth 已实现；
2. ResourceEdgeMap、PoP / Receipt 已进电路；
3. 已证明 allocation_state_commit 与 Allocation Ledger 状态一致；
4. 已证明 selected_edge_id 在授权边集合或 ResourceEdgeMap 中真实存在；
5. 已证明 exec_nonce 与 Receipt / Journal 一致；
6. 已实现 O2/R_auth DualProofVerifier 或比较 approval_tag / nullifier；
7. Ed25519 或任何 Parent Signature 已由电路验证；
8. 电路自身持有 Root Task 或 O2 policy 信任根；
9. soundness、zero knowledge、匿名性或形式化安全；
10. 生产可用性、普遍性能优势或可作为生产验证器替换；
11. B.3.3.4 已开始。
```

---

## 10. 状态

```text
P2_5_1_B_3_3_3 = READY_FOR_INDEPENDENT_REVIEW
P2_5_1_B_3_3_4 = NOT_STARTED
```

完成后立即停止，等待独立审查。
