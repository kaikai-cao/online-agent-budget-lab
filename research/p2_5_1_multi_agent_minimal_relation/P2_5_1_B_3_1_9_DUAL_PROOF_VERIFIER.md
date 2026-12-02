# P2_5_1_B_3_1_9_DUAL_PROOF_VERIFIER

| 项 | 内容 |
|---|---|
| 阶段 | P2.5.1-B.3.1.9 — Dual Groth16 Proof Verification & Request Linkage |
| 基线分支 | `p2-5-1-b-3-1-8-o2-request-bound-membership` |
| 基线 SHA | `1c7edcb5ff3a05fbee1cbd0581f4fbe3047a298c` |
| 新分支 | `p2-5-1-b-3-1-9-dual-proof-verifier` |
| worktree | `D:\Research\online-agent-budget-lab-p2-5-1-b-3-1-9-dual-proof-verifier` |
| 新实验 crate | `experiments/p2_5_1_b3_cross_proof_verifier/` |
| 状态 | `P2_5_1_B_3_1_9 = READY_FOR_INDEPENDENT_REVIEW` |

---

## 1. 阶段目标

B.3.1.8 在 B.3.1.7 的请求绑定承诺中加入了冻结 O2 的 `request_commit`，使新电路公开字段与 O2 第二个逻辑公开输入具有同一语义。但 B.3.1.8 本身不验证 O2 proof，也不组合两份 proof。因此，在进入更高层关系之前，需要一个独立验证器把两条证明链在真实 Groth16 验证层面连接起来。

本阶段实现的关系为：

```text
VerifyDual(VK_O2, VK_B318, pi_O2, pi_B318)
  = Verify_O2(VK_O2, x_O2, pi_O2)
    ∧ Verify_B318(VK_B318, x_B318, pi_B318)
    ∧ x_O2[1] == x_B318[1]
```

其中最后一个等式对应：

```text
O2.public_inputs[1]
    ==
B3.1.8.expected_o2_request_commit
```

必须强调验证次序：

1. 先用 `VK_O2` 真实验证 `pi_O2`；
2. 再用独立的 `VK_B318` 真实验证 `pi_B318`；
3. 只有两份 proof 均验证通过后，才比较公开输入中的请求承诺字段。

本阶段不是：

```text
递归 SNARK
proof aggregation
修改 O2 电路或 O2 VK
把两个 commitment 相等冒充两份 proof 已验证
完整 Agent 授权
预算守恒证明
Scope 非扩张证明
身份匿名或不可关联证明
```

---

## 2. 只读门禁与改动范围

开始前只读门禁全部通过：

- 基线提交 `1c7edcb5ff3a05fbee1cbd0581f4fbe3047a298c` 的父提交为 `b44d6a0316da2e2a616b04ca9ff024f06fff1fe9`；
- 远端基线分支 `p2-5-1-b-3-1-8-o2-request-bound-membership` HEAD 与指定基线 SHA 一致；
- 目标分支 `p2-5-1-b-3-1-9-dual-proof-verifier` 本地与远端均不存在；
- 目标 worktree 路径不存在；
- 既有 worktree 未被清理或修改；
- 从指定 SHA 创建独立 worktree，未从 `main` 或其他浮动 HEAD 创建。

主仓库原先存在的其他任务未跟踪目录未触碰。

本阶段仅新增以下白名单文件：

```text
experiments/p2_5_1_b3_cross_proof_verifier/.gitignore
experiments/p2_5_1_b3_cross_proof_verifier/Cargo.toml
experiments/p2_5_1_b3_cross_proof_verifier/Cargo.lock
experiments/p2_5_1_b3_cross_proof_verifier/src/lib.rs
experiments/p2_5_1_b3_cross_proof_verifier/tests/dual_proof_verifier.rs
research/p2_5_1_multi_agent_minimal_relation/P2_5_1_B_3_1_9_DUAL_PROOF_VERIFIER.md
```

未修改：

```text
O2 电路、O2 witness、O2 公开输入规范
O2VerifierConfig
B.3.1.1–B.3.1.8 的冻结实现与测试
native.rs、既有 Cargo.toml
其他证明系统实验
现有研究设计基线文档
```

依赖仅通过 path dependency 引用：

```text
agent-iam-zkp-ac1
agent-iam-zkp-ac1-perf
p2-5-1-b3-groth16-spike
```

Arkworks 保持 `0.5.0`，曲线为 `Bls12_381`，域为 `Fr`。

---

## 3. 冻结公开输入接口

### 3.1 O2

O2 继续使用原有五个逻辑公开输入，顺序不变：

| 索引 | 字段 |
|---:|---|
| 0 | `approval_tag` |
| 1 | `request_commit` |
| 2 | `policy_version` |
| 3 | `op_digest` |
| 4 | `nullifier` |

### 3.2 B.3.1.8

B.3.1.8 使用三个显式逻辑公开输入，顺序不变：

| 索引 | 字段 |
|---:|---|
| 0 | `expected_allocation_state_commit` |
| 1 | `expected_o2_request_commit` |
| 2 | `expected_o2_edge_binding_commit` |

Arkworks 的隐式常量项不属于上述逻辑数组。验证器严格接收 O2 五个、B.3.1.8 三个显式公开输入，不把隐式常量项传入。

### 3.3 类型化封装

为避免 `Vec<Fr>[index]` 造成字段误用，新增：

```rust
pub struct O2PublicInputs {
    pub approval_tag: Fr,
    pub request_commit: Fr,
    pub policy_version: Fr,
    pub op_digest: Fr,
    pub nullifier: Fr,
}

pub struct B318PublicInputs {
    pub expected_allocation_state_commit: Fr,
    pub expected_o2_request_commit: Fr,
    pub expected_o2_edge_binding_commit: Fr,
}
```

两者均提供：

```text
as_vec()      // 按冻结顺序生成显式公开输入
from_slice()  // 严格校验数量后解析
```

数量常量：

```rust
pub const O2_PUBLIC_INPUT_COUNT: usize = 5;
pub const B318_PUBLIC_INPUT_COUNT: usize = 3;
```

---

## 4. 验证器实现

### 4.1 两套独立验证密钥

```rust
pub struct DualProofVerifier {
    o2_pvk: PreparedVerifyingKey<Bls12_381>,
    b318_pvk: PreparedVerifyingKey<Bls12_381>,
}
```

构造接口：

```rust
pub fn new(
    o2_vk: &VerifyingKey<Bls12_381>,
    b318_vk: &VerifyingKey<Bls12_381>,
) -> Self
```

分别调用 `prepare_verifying_key` 生成两个独立的 `PreparedVerifyingKey`。验证接口不接受 proof bundle 携带的 VK；不会用 O2 VK 验证 B.3.1.8 proof，也不会用 B.3.1.8 VK 验证 O2 proof。

本阶段使用测试期间临时生成的两套独立密钥，不建立生产密钥分发、签名或轮换机制。

### 4.2 验证入口

```rust
pub fn verify_dual_proof(
    &self,
    o2_proof: &Proof<Bls12_381>,
    o2_inputs: &[Fr],
    b318_proof: &Proof<Bls12_381>,
    b318_inputs: &[Fr],
) -> Result<(), VerificationError>
```

流程：

1. `O2PublicInputs::from_slice()` 检查 O2 公开输入数量；
2. `B318PublicInputs::from_slice()` 检查 B.3.1.8 公开输入数量；
3. 调用 `verify_dual_typed()`。

类型化入口：

```rust
pub fn verify_dual_typed(
    &self,
    o2_proof: &Proof<Bls12_381>,
    o2_inputs: &O2PublicInputs,
    b318_proof: &Proof<Bls12_381>,
    b318_inputs: &B318PublicInputs,
) -> Result<(), VerificationError>
```

内部依次执行：

```rust
Groth16::<Bls12_381>::verify_with_processed_vk(
    &self.o2_pvk,
    &o2_inputs.as_vec(),
    o2_proof,
)
```

```rust
Groth16::<Bls12_381>::verify_with_processed_vk(
    &self.b318_pvk,
    &b318_inputs.as_vec(),
    b318_proof,
)
```

两次验证均返回 `Ok(true)` 后，才检查：

```rust
o2_inputs.request_commit == b318_inputs.expected_o2_request_commit
```

验证器调用错误通过 `unwrap_or(false)` 转为 fail-closed 拒绝，不会因为 Groth16 API 的 verification error 继续进入关联检查。

### 4.3 错误类型

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerificationError {
    InvalidO2PublicInputCount,
    InvalidB318PublicInputCount,
    InvalidO2Proof,
    InvalidB318Proof,
    RequestCommitMismatch,
}
```

所有分支均 fail closed。公开输入顺序被交换时，会表现为对应 proof 验证失败，而不是被当成新的合法字段布局。

---

## 5. 真实 proof 流程

### 5.1 O2

复用冻结接口：

```text
agent_iam_zkp_ac1::ac1_witness::valid_witness()
agent_iam_zkp_ac1_perf::opt_identity_direct::setup()
agent_iam_zkp_ac1_perf::opt_identity_direct::prove()
agent_iam_zkp_ac1_perf::opt_identity_direct::verify_raw()
```

fixture 中先生成真实 O2 proof，并用 `verify_raw()` 断言其在自身 VK 下通过。验证器本体则使用独立于 proof bundle 的 prepared VK 路径执行 `verify_with_processed_vk()`。

另构造一份“approval_tag 改变但 request_commit 不变”的 O2 proof，用于制造“无效 O2 proof + 有效 B.3.1.8 proof”的拒绝场景。

### 5.2 B.3.1.8

直接实例化：

```rust
O2RequestBoundMembershipCircuit::<SLOTS, COUNT>
```

其中 fixture 使用：

```text
SLOTS = 2
COUNT = 1
```

独立执行：

```text
Groth16::setup()
Groth16::prove()
Groth16::verify()
```

不使用 R1CS 的 `is_satisfied()` 替代 Groth16 proof 验证。

### 5.3 关键“两份有效但 request_commit 不同”fixture

关键负例使用同一套 B.3.1.8 PK/VK 生成第二份真实 proof：

```text
alternate_request_commit = o2_public.request_commit + 1
```

两份 B.3.1.8 proof 分别通过：

```text
Groth16::verify(VK_B318, x_B318, pi_B318)         = true
Groth16::verify(VK_B318, x_B318_alt, pi_B318_alt) = true
```

但其公开请求字段不同：

```text
x_B318[1] != x_B318_alt[1]
```

因此该场景证明验证器确实执行了跨 proof 请求关联，而不是只验证两份彼此孤立的 proof。

固定 seed 仅用于可复现实验材料：

```text
O2 setup seed        = 0x625f_3131_5f30_3031
O2 prove seed        = 0x625f_3131_5f70_3031
B.3.1.8 setup seed   = 0x6233_3138_5f73_3031
B.3.1.8 prove seed   = 0x6233_3138_5f70_3031
```

这些固定测试材料和 proof fixture 不是生产密钥。

---

## 6. 测试矩阵

`tests/dual_proof_verifier.rs` 共 10 项测试全部通过：

| 测试 | 场景 | 预期 | 实测 |
|---|---|---|---|
| `typed_public_inputs_follow_frozen_orders` | 类型化解析与冻结顺序，双 proof 有效 | 接受 | `Ok(())` |
| `matching_request_commit_with_two_valid_proofs_is_accepted` | 两份真实 proof 有效且 request 相同 | 接受 | `Ok(())` |
| `both_proofs_valid_but_request_commit_mismatch_is_rejected` | 两份 proof 各自有效但 request 不同 | 拒绝 | `RequestCommitMismatch` |
| `valid_o2_with_invalid_b318_proof_is_rejected` | 有效 O2 + 无效 B.3.1.8 proof | 拒绝 | `InvalidB318Proof` |
| `invalid_o2_with_valid_b318_proof_is_rejected` | 无效 O2 + 有效 B.3.1.8 proof | 拒绝 | `InvalidO2Proof` |
| `swapped_verifying_keys_are_rejected` | 两套 VK 交换 | 拒绝 | `InvalidO2Proof` |
| `invalid_o2_public_input_count_is_rejected` | O2 公开输入 4/6 个 | 拒绝 | `InvalidO2PublicInputCount` |
| `invalid_b318_public_input_count_is_rejected` | B.3.1.8 公开输入 2/4 个 | 拒绝 | `InvalidB318PublicInputCount` |
| `o2_public_input_order_swap_is_rejected` | O2 索引 0/1 交换 | 拒绝 | `InvalidO2Proof` |
| `b318_public_input_order_swap_is_rejected` | B.3.1.8 索引 0/1 交换 | 拒绝 | `InvalidB318Proof` |

最关键的第二项负例已经落实：验证器不是在比较两个 native commitment，也不是只验证两份孤立 proof；它先验证两份 proof，再拒绝 request 不一致的组合。

---

## 7. 执行与交付门禁

全部门禁通过：

```text
cargo fmt --manifest-path experiments/p2_5_1_b3_cross_proof_verifier/Cargo.toml -- --check
    OK

cargo test --offline --manifest-path experiments/p2_5_1_b3_cross_proof_verifier/Cargo.toml
    10 passed / 0 failed / 0 ignored / 0 measured / 0 filtered out

cargo test --offline --manifest-path experiments/p2_5_1_b3_groth16_spike/Cargo.toml
    129 passed / 0 failed

cargo test --offline --manifest-path experiments/agent_iam_zkp_ac1_perf/Cargo.toml
    3 passed / 0 failed

cargo test --offline --manifest-path experiments/agent_iam_zkp_ac1/Cargo.toml
    5 passed / 0 failed

git diff --check
    OK
```

B.3.1.8 分项结果：

```text
account_state_commitment.rs            6 passed
allocation_membership_composition.rs  16 passed
allocation_state_composition.rs       17 passed
edge_membership.rs                    13 passed
edge_set_membership.rs                15 passed
integer_witness_gadgets.rs             9 passed
o2_request_bound_membership.rs        19 passed
poseidon_conformance.rs                7 passed
range_constraints.rs                   8 passed
request_bound_membership.rs           19 passed
```

行尾说明：Windows 环境的 `core.autocrlf=true` 会把冻结 `circuit.rs` 的 LF 工作副本检出为 CRLF，导致 B.3.1.7 的源码结构测试因字符串区间断言失败。执行测试前将该工作副本恢复为 Git blob 中的 LF 内容，测试通过后恢复 checkout 行尾；tracked 内容未发生任何变化，冻结实现未被修改。

---

## 8. 验证边界与禁止项

本阶段建立一个可执行的双证明验证原型，不建立生产级可信验证环境。明确不做：

```text
递归 SNARK
proof aggregation
修改 O2 relation、O2 五公开输入、O2 23 个 witness 或 O2 VK
建立生产 VK 发布、签名、轮换机制
把双 proof 关联验证等同于完整 Agent 授权
证明预算守恒
证明 Scope 非扩张
证明身份匿名或不可关联
声称形式化 soundness、零知识或生产安全性
```

固定 seed、固定测试向量和测试 proof 仅用于可复现实验，不是生产密钥或生产证明材料。

---

## 9. 最终状态

```text
P2_5_1_B_3_1_9 = READY_FOR_INDEPENDENT_REVIEW
```

完成后停止，等待独立审查；不进入 B.3.1.10。
