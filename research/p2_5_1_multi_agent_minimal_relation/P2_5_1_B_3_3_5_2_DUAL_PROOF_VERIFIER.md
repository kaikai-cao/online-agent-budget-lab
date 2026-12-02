# P2.5.1-B.3.3.5.2 — R_auth / B318 Dual Proof Verification

## 文档状态

```text
阶段：P2.5.1-B.3.3.5.2 — R_auth / B318 Dual Proof Verification
基线提交：9343cc5891f95663ba35647498814482bea8f735
基线分支：p2-5-1-b-3-3-5-1-resource-edge-map-r1cs
新分支：p2-5-1-b-3-3-5-2-r-auth-b318-dual-verifier
worktree：D:/Research/online-agent-budget-lab-p2-5-1-b-3-3-5-2-r-auth-b318-dual-verifier
最终状态：P2_5_1_B_3_3_5_2 = READY_FOR_INDEPENDENT_REVIEW
```

本阶段在现有 `p2-5-1-b3-cross-proof-verifier` crate 中新增独立的 R_auth + B318 双 Groth16 证明验证能力。两份证明分别使用各自 prepared verifying key 验证，随后检查三项共享公开输入 anchor 与 ResourceEdgeMap 权威 root commitment。

本阶段不是 proof aggregation，不是 recursive proof，不把一个证明嵌入另一个电路，也不验证 O2 AC-1 proof。R_auth 中的 O2 request commitment 绑定不等于 O2 proof verification。

旧 `DualProofVerifier` 的 O2 + B318 行为、API、公开输入顺序与测试未改。新增 `RAuthB318DualProofVerifier` 与其并存。

---

## 1. Git 前置门禁

```text
主工作区仅保留三个既有未跟踪目录：
  experiments/e2_3_sink_idempotency/
  experiments/r2_4_phase2_1_witness_increment/
  experiments/r2_4_phase2_2_witness_gated_dispatch/

BASE_EXISTS=yes
BASE_SHA=9343cc5891f95663ba35647498814482bea8f735
BASE_PARENT=ca1ffd25dd6bd538333525f8b828dc1d7702a9b5
BASE_LOCAL_BRANCH=9343cc5891f95663ba35647498814482bea8f735
BASE_REMOTE_BRANCH=9343cc5891f95663ba35647498814482bea8f735
BASE_WORKTREE=9343cc5891f95663ba35647498814482bea8f735
BASE_WORKTREE_STATUS=clean
TARGET_LOCAL_BRANCH=（空）
TARGET_REMOTE_BRANCH=（空）
TARGET_WT_EXISTS=no
```

从固定基线创建独立 worktree 后：

```text
BRANCH=p2-5-1-b-3-3-5-2-r-auth-b318-dual-verifier
HEAD=9343cc5891f95663ba35647498814482bea8f735
PARENT=ca1ffd25dd6bd538333525f8b828dc1d7702a9b5
STATUS=clean
```

---

## 2. 只读核对范围

本阶段实施前阅读并核对：

```text
experiments/p2_5_1_b3_cross_proof_verifier/Cargo.toml
experiments/p2_5_1_b3_cross_proof_verifier/Cargo.lock
experiments/p2_5_1_b3_cross_proof_verifier/src/lib.rs
experiments/p2_5_1_b3_cross_proof_verifier/tests/dual_proof_verifier.rs

experiments/p2_5_1_b3_3_1_auth_scope_chain/Cargo.toml
experiments/p2_5_1_b3_3_1_auth_scope_chain/src/host.rs
experiments/p2_5_1_b3_3_1_auth_scope_chain/src/native.rs
experiments/p2_5_1_b3_3_1_auth_scope_chain/src/circuit.rs
experiments/p2_5_1_b3_3_1_auth_scope_chain/src/lib.rs

experiments/p2_5_1_b3_groth16_spike/src/circuit.rs
experiments/p2_5_1_b3_groth16_spike/src/native.rs

research/p2_5_1_multi_agent_minimal_relation/P2_5_1_B_3_3_5_1_RESOURCE_EDGE_MAP_R1CS.md
```

确认结构事实：

```text
旧 DualProofVerifier 验证 O2 + B318，只比较 O2.public_inputs[1] 与
B318.expected_o2_request_commit；它不是本阶段需要的 R_auth + B318 验证器。

R_auth PublicInputs::as_vec() 已固定输出 13 个逻辑公开输入。
B318PublicInputs::as_vec() 已固定输出 3 个逻辑公开输入。
B318 circuit 可从 account / edge set / o2_request_commit / nonce 构造。
R_auth request.allocation_state_commit 与 request.selected_edge_id 可由测试 fixture 设置；
refresh_request_bindings_native() 保留这些字段并重算 request_ref / O2 commitments /
ResourceEdgeMap opening。
```

未发现已有 B318 语义与 R_auth 变量定义不兼容；可以继续构造真实双证明 fixture。

---

## 3. 修改范围

允许并提交的文件范围：

```text
experiments/p2_5_1_b3_cross_proof_verifier/Cargo.toml
experiments/p2_5_1_b3_cross_proof_verifier/Cargo.lock
experiments/p2_5_1_b3_cross_proof_verifier/src/lib.rs
experiments/p2_5_1_b3_cross_proof_verifier/tests/r_auth_b318_dual_proof.rs
research/p2_5_1_multi_agent_minimal_relation/P2_5_1_B_3_3_5_2_DUAL_PROOF_VERIFIER.md
```

未修改 `tests/dual_proof_verifier.rs`，未修改 R_auth 电路 / native / host，未修改 B318 电路 / native，未修改任何已冻结报告，未修改 Cargo 依赖版本，未升级 Arkworks。

`Cargo.toml` 新增 path dependency：

```toml
p2-5-1-b3-3-1-auth-scope-chain = { path = "../p2_5_1_b3_3_1_auth_scope_chain" }
```

`Cargo.lock` 仅因该 path dependency 新增相关 package 条目。

---

## 4. 新增 API

### 4.1 公开输入数量常量

```rust
pub const R_AUTH_PUBLIC_INPUT_COUNT: usize = 13;
```

既有 `O2_PUBLIC_INPUT_COUNT = 5`、`B318_PUBLIC_INPUT_COUNT = 3` 保持不变。

### 4.2 错误类型

```rust
pub enum RAuthB318VerificationError {
    InvalidRAuthProof,
    InvalidB318Proof,
    AllocationStateCommitMismatch,
    RequestCommitMismatch,
    EdgeBindingCommitMismatch,
    UntrustedResourceEdgeRootCommitment,
}
```

`Display` 信息分别指向具体失败语义，不合并为通用失败。`RAuthB318VerificationError` 与旧 `VerificationError` 独立，旧错误类型未改。

### 4.3 验证器

```rust
pub struct RAuthB318DualProofVerifier {
    r_auth_pvk: PreparedVerifyingKey<Bls12_381>,
    b318_pvk: PreparedVerifyingKey<Bls12_381>,
}
```

构造函数：

```rust
pub fn new(
    r_auth_vk: &VerifyingKey<Bls12_381>,
    b318_vk: &VerifyingKey<Bls12_381>,
) -> Self
```

验证方法：

```rust
pub fn verify_dual_proof(
    &self,
    r_auth_proof: &Proof<Bls12_381>,
    r_auth_inputs: &RAuthPublicInputs,
    b318_proof: &Proof<Bls12_381>,
    b318_inputs: &B318PublicInputs,
    trusted_resource_edge_root_commit: Fr,
) -> Result<(), RAuthB318VerificationError>
```

`RAuthPublicInputs` 直接复用 `p2_5_1_b3_3_1_auth_scope_chain::native::PublicInputs`，不复制 R_auth PI 结构。`B318PublicInputs` 直接复用现有 crate 类型。验证器不接受任意拼装的未标注 PI 数组，也不接受 proof bundle 自带 VK。

---

## 5. 验证顺序与跨证明等式

验证顺序固定为：

```text
1. r_auth_inputs.as_vec() 生成 13 个逻辑公开输入；
2. 用 R_auth 专属 prepared VK 验证 R_auth proof；
3. 用 B318 专属 prepared VK 验证 B318 proof；
4. 比较 R_auth.PI[10] == B318.PI[0]；
5. 比较 R_auth.PI[7]  == B318.PI[1]；
6. 比较 R_auth.PI[11] == B318.PI[2]；
7. 调用 Host helper 检查 R_auth.PI[12] 与 trusted root commitment；
8. 全部通过才返回 Ok(())。
```

三项共享 anchor：

```text
R_auth.PI[10] == B318.PI[0]   allocation_state_commit
R_auth.PI[7]  == B318.PI[1]   o2_request_commit
R_auth.PI[11] == B318.PI[2]   o2_edge_binding_commit
```

R_auth 公开输入顺序未改：

```text
0  root_authorization_commit
1  terminal_credential_commitment
2  root_task_commit
3  subtask_commit
4  assignment_commit
5  task_commit
6  parent_agent_commit
7  o2_request_commit
8  o2_policy_version
9  o2_op_digest
10 allocation_state_commit
11 o2_edge_binding_commit
12 resource_edge_root_commit
```

B318 公开输入顺序未改：

```text
0 expected_allocation_state_commit
1 expected_o2_request_commit
2 expected_o2_edge_binding_commit
```

trusted root 检查复用：

```rust
check_resource_edge_root_commit(
    r_auth_inputs.resource_edge_root_commit,
    trusted_resource_edge_root_commit,
)
```

失败映射为 `UntrustedResourceEdgeRootCommitment`。调用者提供的 trusted commitment 必须来自已完成外部信任检查的 RootRecord；本阶段只比较 commitment 相等。

---

## 6. 真实双证明 fixture 构造

新增测试文件：

```text
experiments/p2_5_1_b3_cross_proof_verifier/tests/r_auth_b318_dual_proof.rs
```

fixture 构造顺序：

```text
1. 取 B318 tv1_account() 与 tv1_edge_set()，目标 edge_id = "edge-a-b"；
2. 用 B318 native allocation_state_commit(account, edge_set) 计算 allocation anchor；
3. 用 hash_to_fr(DOMAIN_ID, "edge-a-b") 设置 R_auth request.selected_edge_id；
4. 用 Fr::from(20_261_202) 设置 R_auth target_edge_binding_nonce，与 B318 nonce 相同；
5. 从 valid_chain_with_depth(MAX_DEPTH) 创建 R_auth witness；
6. 调用 refresh_request_bindings_native() 重算 request_ref、O2 commitments 与 ResourceEdgeMap opening；
7. 从 R_auth witness 派生完整 13 项 PublicInputs；
8. 用 R_auth PI[7] 与同一 nonce 构造 B318 circuit；
9. 断言三个共享 anchor 完全一致；
10. 分别执行 R_auth 与 B318 的真实 Groth16 setup / prove / verify；
11. 用真实 proof 调用 RAuthB318DualProofVerifier。
```

不是手工把两组 public inputs 改成相等。三个 anchor 分别来自：

```text
allocation_state_commit:
    B318 account.commit() + edge_set.commit() 派生；
    写入 R_auth request.allocation_state_commit；
    refresh 后由 R_auth public_inputs_native() 输出。

o2_request_commit:
    先由 R_auth structured request body 重算 request_ref；
    再重算 O2 request_commit；
    该值作为 B318 expected_o2_request_commit 输入。

o2_edge_binding_commit:
    R_auth 使用 req_selected_edge_id 与 target_edge_binding_nonce 重算；
    B318 使用同一 request_commit、目标 edge_id hash 与同一 nonce 重算；
    两者相等由测试断言。
```

fixture 同时断言：

```text
R_auth request.resource_commit == R_auth task.resource_commit
R_auth selected_edge_id == hash_to_fr(DOMAIN_ID, "edge-a-b")
R_auth PI[12] 是 trusted root commitment 的基准值
```

---

## 7. 测试覆盖

新增 11 项测试：

```text
public_input_counts_and_shared_anchor_order_are_frozen
r_auth_b318_shared_anchors_and_proofs_are_accepted
invalid_r_auth_proof_is_rejected
invalid_b318_proof_is_rejected
valid_proofs_but_allocation_state_mismatch_is_rejected
valid_proofs_but_request_commit_mismatch_is_rejected
valid_proofs_but_edge_binding_mismatch_is_rejected
valid_proofs_but_untrusted_resource_root_is_rejected
swapped_verifying_keys_are_rejected
wrong_r_auth_public_input_is_rejected
wrong_b318_public_input_is_rejected
```

关键负例说明：

### 7.1 两份 proof 均有效但 allocation 不一致

使用另一个 B318 edge set（目标 `edge-a-z`）生成独立有效 B318 proof。该 proof 在自己 VK 与自己的 inputs 下验证成功，但 allocation anchor 不同，验证器返回 `AllocationStateCommitMismatch`。

### 7.2 两份 proof 均有效但 request 不一致

将 B318 `expected_o2_request_commit` 改为原值 +1，并用同一 B318 PK 生成对应有效 proof。验证器返回 `RequestCommitMismatch`。该项不是先篡改 public input 让 proof 自身失败。

### 7.3 两份 proof 均有效但 edge binding 不一致

保持 B318 allocation 与 request 不变，仅将 B318 nonce 改为原值 +1，生成独立有效 B318 proof。验证器返回 `EdgeBindingCommitMismatch`。

### 7.4 trusted root 不一致

使用正确 R_auth / B318 proof，但传入 `trusted_root + 1`，验证器返回 `UntrustedResourceEdgeRootCommitment`。

### 7.5 VK 交换

用 `RAuthB318DualProofVerifier::new(&b318_vk, &r_auth_vk)` 构造验证器，正确 R_auth proof 在 R_auth VK 槽失败，返回 `InvalidRAuthProof`。

### 7.6 旧接口回归

旧 `dual_proof_verifier.rs` 的 10 项 O2+B318 测试全部通过，未删除、弱化或跳过任何测试。

---

## 8. 门禁与测试统计

```text
cargo fmt --check EXIT=0
cargo clippy --offline --all-targets -- -D warnings EXIT=0
cargo test --offline -- --nocapture EXIT=0
git diff --check EXIT=0
```

最终测试结果：

```text
旧 O2+B318 测试：10 passed / 0 failed
新增 R_auth+B318 测试：11 passed / 0 failed
cross-proof verifier crate 合计：21 passed / 0 failed
```

`clippy -D warnings` 首次发现 `clone_on_copy`：对 `B318PublicInputs`（`Copy`）调用了 `.clone()`；已改为直接复制，未放宽 lint。

---

## 9. 真实 Groth16 观测

最终一次 `--nocapture` 观测：

```text
R_AUTH_SETUP_MS=21703
R_AUTH_PROVE_MS=21217
R_AUTH_VERIFY_MS=59

B318_SETUP_MS=1417
B318_PROVE_MS=1547
B318_VERIFY_MS=70

R_AUTH_B318_COMBINED_VERIFY_MS=164
```

公开输入数量：

```text
R_auth logical public inputs: 13
B318 logical public inputs: 3
```

共享 anchor 比较：

```text
allocation_state_commit: passed
o2_request_commit: passed
o2_edge_binding_commit: passed
```

trusted root 比较：

```text
resource_edge_root_commit: passed
```

以上耗时是单次 debug 原始观测，不是 Release benchmark，不声称性能优势，也不用于跨构造性能排名。

---

## 10. 信任边界与未完成事项

本阶段只验证：

```text
1. 两份独立 Groth16 proof 各自有效；
2. 两份 proof 的三个共享公开 anchor 相等；
3. R_auth.PI[12] 与调用者提供的 trusted root commitment 相等。
```

本阶段不实现、不声称：

```text
Publisher signature verification
Publisher key trust / Registry authenticity
map_epoch freshness CAS
ledger_state_version consistency / CAS
mapping_version rollback protection
Ledger / Registry production state machine
Executor / Journal
recursive SNARK
proof aggregation
R_auth + O2 + B318 三证明完整组合验证
O2 AC-1 proof verification
新增 R1CS 关系
ResourceEdgeMap 电路修改
soundness / zero-knowledge / anonymity 证明
生产安全或形式化安全声明
```

`trusted_resource_edge_root_commit` 参数是 Host 已完成的外部信任检查结果的输入投影；本验证器只比较 field equality，不把任意传入的 Scalar 描述成已验证权威记录。

---

## 11. 结论

本阶段新增了与旧 O2+B318 验证器并存的 `RAuthB318DualProofVerifier`，使用独立 prepared VK 验证 R_auth 与 B318 两份真实 Groth16 proof，并按固定顺序检查三个共享 anchor 与 trusted ResourceEdgeMap root commitment。

fixture 从 B318 account / edge set 与 R_auth structured request body 实际派生共享值，并通过真实 setup / prove / verify 生成两份独立有效 proof；三项 anchor mismatch 测试也使用各自有效的 B318 proof，避免“篡改 PI 导致 proof 自身失败”的伪负例。

最终状态：

```text
P2_5_1_B_3_3_5_2 = READY_FOR_INDEPENDENT_REVIEW
```

完成后停止，等待独立审查；不进入下一阶段，不扩展 O2 proof verification，不修改冻结电路。
