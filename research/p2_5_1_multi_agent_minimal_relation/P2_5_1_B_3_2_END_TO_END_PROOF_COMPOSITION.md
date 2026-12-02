# P2_5_1_B_3_2_END_TO_END_PROOF_COMPOSITION

| 项 | 内容 |
|---|---|
| 阶段 | P2.5.1-B.3.2 — End-to-End Dual-Proof Composition |
| 仓库 | `kaikai-cao/online-agent-budget-lab` |
| 基线分支 | `p2-5-1-b-3-1-10-host-boundary-vk-hardening` |
| 基线 SHA | `9e9239c630de868c59c590ac0e6e0209ea2f26b5` |
| 基线父提交 | `767b2dff5876e65655c2ac74c0757cdb0ae8aab9` |
| 新分支 | `p2-5-1-b-3-2-e2e-proof-composition` |
| worktree | `D:\Research\online-agent-budget-lab-p2-5-1-b-3-2-e2e-proof-composition` |
| 新 crate | `experiments/p2_5_1_b3_e2e_composition/` |
| 最终提交 SHA | 见本阶段最终交付消息与远端分支 HEAD；报告随提交一起交付，提交对象无法在自身内容中自引用 |
| 状态 | `P2_5_1_B_3_2 = READY_FOR_INDEPENDENT_REVIEW` |

---

## 1. 阶段目标与验收口径

本阶段不新增大型电路，不修改冻结的 O2、B.3.1.8 电路、B.3.1.9 双证明验证器、B.3.1.10 宿主规范化模块及其测试。目标是把已有组件组成一条真实可执行的端到端流程：

```text
B.3.1.10 Host Canonical Edge Normalization
        ↓
O2 真实 Groth16 proof
        ↓
B.3.1.8 真实 Groth16 proof
        ↓
B.3.1.9 DualProofVerifier 独立验证与跨证明关联
```

唯一核心验收：

```text
同一份经过规范化的边集合进入 B.3.1.8；
O2 的真实 request_commit 进入 B.3.1.8 的绑定关系；
两份真实 proof 分别通过 Groth16 验证；
DualProofVerifier 成功建立跨证明请求绑定。
```

关键负向证据：

```text
替代请求的 B.3.1.8 proof 自身验证成功；
但因 expected_o2_request_commit 与原 O2 proof 的 request_commit 不同，
DualProofVerifier 返回 RequestCommitMismatch。
```

该负例把“跨证明绑定失败”与“某个 proof 本身无效”明确区分开。

---

## 2. 只读 Git 门禁与隔离

开始前在主仓库 `D:\Research\online-agent-budget-lab` 执行只读检查，全部通过：

1. 指定基线提交存在：

   ```text
   9e9239c630de868c59c590ac0e6e0209ea2f26b5 767b2dff5876e65655c2ac74c0757cdb0ae8aab9
   ```

2. 本地基线分支 HEAD 与指定 SHA 一致：`9e9239c...`。
3. 远端基线分支 `p2-5-1-b-3-1-10-host-boundary-vk-hardening` HEAD 为 `9e9239c...`。
4. 新分支 `p2-5-1-b-3-2-e2e-proof-composition` 本地与远端均不存在。
5. 目标 worktree 路径不存在。
6. 基线 worktree `p2-5-1-b-3-1-10-host-boundary-vk-hardening` tracked clean，且 HEAD 为 `9e9239c...`。
7. 主工作区存在以下其他任务未跟踪目录，均未清理、未移动、未覆盖：

   ```text
   experiments/e2_3_sink_idempotency/
   experiments/r2_4_phase2_1_witness_increment/
   experiments/r2_4_phase2_2_witness_gated_dispatch/
   ```

8. `git worktree list --porcelain` 中既有 worktree 未做修改或清理。
9. 从指定 SHA 创建独立 worktree 与分支：

   ```bash
   git -C "D:/Research/online-agent-budget-lab" worktree add \
     -b p2-5-1-b-3-2-e2e-proof-composition \
     "D:/Research/online-agent-budget-lab-p2-5-1-b-3-2-e2e-proof-composition" \
     9e9239c630de868c59c590ac0e6e0209ea2f26b5
   ```

未从 main 或其他浮动 HEAD 创建分支；未改动冻结分支。

---

## 3. 文件白名单与实际差异

本阶段仅新增以下 6 个文件：

```text
experiments/p2_5_1_b3_e2e_composition/.gitignore
experiments/p2_5_1_b3_e2e_composition/Cargo.toml
experiments/p2_5_1_b3_e2e_composition/Cargo.lock
experiments/p2_5_1_b3_e2e_composition/src/lib.rs
experiments/p2_5_1_b3_e2e_composition/tests/end_to_end_dual_proof.rs

research/p2_5_1_multi_agent_minimal_relation/
P2_5_1_B_3_2_END_TO_END_PROOF_COMPOSITION.md
```

明确未修改：

```text
experiments/p2_5_1_b3_host_boundary/**
experiments/p2_5_1_b3_cross_proof_verifier/**
experiments/p2_5_1_b3_groth16_spike/src/native.rs
experiments/p2_5_1_b3_groth16_spike/src/circuit.rs
experiments/p2_5_1_b3_groth16_spike/tests/**
experiments/agent_iam_zkp_ac1/**
experiments/agent_iam_zkp_ac1_perf/**
B.1 / B.2 / B.3.0 / B.3.1 既有研究文档
```

依赖只通过 path dependency 复用现有 crate；Arkworks 保持 `0.5.0`，曲线与域为 BLS12-381 `Fr`。

---

## 4. Task A — 类型安全的 B.3.1.8 准备入口

### 4.1 新增类型

```rust
pub struct PreparedB318<const SLOTS: usize, const COUNT: usize> {
    // 私有字段
}
```

持有：

```text
CanonicalEdgeSet
O2RequestBoundMembershipCircuit<SLOTS, COUNT>
B318PublicInputs
```

只读访问接口：

```rust
pub fn canonical_edges(&self) -> &CanonicalEdgeSet;

pub fn circuit(
    &self
) -> &O2RequestBoundMembershipCircuit<SLOTS, COUNT>;

pub fn public_inputs(&self) -> B318PublicInputs;
```

字段私有，且只暴露不可变引用；调用方不能分别替换承诺用边数组、证明用边数组或公开输入元组。

### 4.2 统一准备入口

```rust
pub fn normalize_and_prepare_b318<
    const SLOTS: usize,
    const COUNT: usize,
>(
    account: &AccountState,
    edges: Vec<Edge>,
    target_index: usize,
    o2_request_commit: Fr,
    edge_binding_nonce: Fr,
) -> Result<
    PreparedB318<SLOTS, COUNT>,
    PreparationError,
>
```

执行顺序严格固定：

```text
检查 SLOTS/COUNT 电路形状
    ↓
检查 edges.len() == COUNT
    ↓
检查 target_index < COUNT
    ↓
normalize_edge_set(&account.allocation_id, edges)
    ↓
取得唯一 CanonicalEdgeSet
    ↓
以 canonical_edges.edge_set() 构造 O2RequestBoundMembershipCircuit
    ↓
从该 circuit 的三个字段读取 B318PublicInputs
    ↓
返回 PreparedB318
```

未重新实现排序、重复检查、ID→Fr 碰撞检查、边字段语义检查或 Poseidon；这些全部复用 B.3.1.10 与冻结 B.1 实现。

### 4.3 参数错误

```rust
pub enum PreparationError {
    InvalidCircuitShape,
    EdgeCountMismatch,
    TargetIndexOutOfRange,
    Normalize(NormalizeError),
}
```

以下输入在底层电路构造器之前返回明确错误，不触发 assert/panic：

```text
SLOTS == 0
COUNT == 0
COUNT > SLOTS
edges.len() != COUNT
target_index >= COUNT
```

规范化失败同样返回 `PreparationError::Normalize(...)`，不会创建 `PreparedB318`，也不会继续证明生成。

---

## 5. Task B — 端到端真实双证明流程

### 5.1 测试夹具

`tests/end_to_end_dual_proof.rs` 使用 `OnceLock` 复用一次 setup/proof fixture；固定 seed 只用于可复现实验，不代表生产密钥或生产随机数方案。

O2 侧调用：

```text
agent_iam_zkp_ac1::ac1_witness::valid_witness()
opt_identity_direct::setup(...)
opt_identity_direct::public_inputs_from_witness(...)
opt_identity_direct::prove(...)
opt_identity_direct::verify_raw(...)
O2PublicInputs::from_slice(...)
```

B.3.1.8 侧调用：

```text
normalize_and_prepare_b318::<2, 2>(...)
Groth16::<Bls12_381>::setup(...)
Groth16::<Bls12_381>::prove(...)
Groth16::<Bls12_381>::verify(...)
```

### 5.2 规范化链路

使用 `tv1_account()` 与 `tv1_edge_set_two()`，把原始两条边反转成非规范顺序：

```text
输入顺序：edge-a-c, edge-a-b
规范顺序：edge-a-b, edge-a-c
```

统一入口返回 `PreparedB318<2, 2>` 后检查：

```text
canonical edge order = ["edge-a-b", "edge-a-c"]

PreparedB318.public_inputs.expected_o2_request_commit
    == O2PublicInputs.request_commit

PreparedB318.public_inputs.expected_allocation_state_commit
    == allocation_state_commit(
        account.allocation_id,
        account.commit(),
        PreparedB318.canonical_edges().edge_set_commit()
    )
```

这确认规范化结果与 B.3.1.8 分配状态承诺来自同一份规范边集合。

### 5.3 两组真实 proof

O2 与 B.3.1.8 分别独立 setup，未共用 VK/PK：

```text
O2 proof：由 opt_identity_direct 生成，并在自身 VK 下 verify_raw 成功
B.3.1.8 proof：由 O2RequestBoundMembershipCircuit<2, 2> 生成，
              在自身 VK 与 PreparedB318 三个公开输入下 Groth16 verify 成功
```

公开输入数量按冻结逻辑字段记录：

```text
O2 logical public inputs: 5
B.3.1.8 logical public inputs: 3
```

以上数量不包括 Arkworks 隐式常量项。

### 5.4 最终双证明验证

调用冻结的 `DualProofVerifier`：

```rust
DualProofVerifier::new(&o2_vk, &b318_vk)
    .verify_dual_proof(
        &o2_proof,
        &o2_inputs,
        &b318_proof,
        &b318_inputs,
    )
```

结果：

```text
O2 proof valid
AND B.3.1.8 proof valid
AND O2.public_inputs[1] == B318.expected_o2_request_commit
=> Ok(())
```

---

## 6. Task C — 端到端负向测试

### 6.1 Host Normalization fail-closed

统一准备入口对三类非法输入直接返回错误，未进入证明生成：

| 输入 | 期望错误 |
|---|---|
| 重复 raw `edge_id` | `Normalize(DuplicateRawEdgeId)` |
| `status = 7`，closed 字段合法 | `Normalize(InvalidEdgeStatus)` |
| `status = CLOSED_RECLAIMED` 但 `closed_present = false` | `Normalize(ClosedPresentMismatch)` |

人工注入 Fr 碰撞测试已在 B.3.1.10 完成，本阶段不重复实现，也不声称发现真实 SHA 碰撞。

### 6.2 有效替代请求 proof 的跨证明拒绝

关键负例流程：

1. 用正确 O2 witness 生成 O2 proof；
2. 从正确 O2 公开输入取得 `request_commit`；
3. 将 B.3.1.8 的 `expected_o2_request_commit` 替换为 `request_commit + Fr::from(1u64)`；
4. 通过统一准备入口生成替代请求的 B.3.1.8 circuit；
5. 使用原 B.3.1.8 PK 生成替代 proof；
6. 先确认替代 proof 在自身 VK 与替代公开输入下验证成功；
7. 将原 O2 proof 与替代 B.3.1.8 proof 输入 `DualProofVerifier`。

结果：

```text
O2 proof individually valid: true
alternate B.3.1.8 proof individually valid: true
O2.request_commit != alternate B318.expected_o2_request_commit

DualProofVerifier
    => Err(VerificationError::RequestCommitMismatch)
```

该结果证明拒绝来自跨证明请求绑定不一致，而不是某一份 proof 无效。

### 6.3 准备入口参数拒绝

| 输入 | 期望错误 |
|---|---|
| `COUNT == 0` | `InvalidCircuitShape` |
| `COUNT > SLOTS` | `InvalidCircuitShape` |
| `edges.len() != COUNT` | `EdgeCountMismatch` |
| `target_index >= COUNT` | `TargetIndexOutOfRange` |

全部通过 `unwrap_err()` 验证，没有由底层 assert 或 panic 处理调用错误。

---

## 7. 测试与门禁结果

### 7.1 新 crate

```bash
cargo fmt --manifest-path experiments/p2_5_1_b3_e2e_composition/Cargo.toml -- --check
cargo test --offline --manifest-path experiments/p2_5_1_b3_e2e_composition/Cargo.toml
```

结果：

```text
fmt check EXIT=0
e2e composition: 5 passed; 0 failed
```

5 项测试：

```text
canonical_edges_drive_prepared_public_inputs
end_to_end_dual_proof_succeeds
valid_alternate_request_b318_proof_is_rejected_by_request_linkage
host_normalization_fail_closed_precedes_proof_preparation
preparation_rejects_invalid_shapes_counts_and_index_without_panicking
```

### 7.2 依赖 crate 回归

| 命令对象 | 结果 | 退出码 |
|---|---|---|
| `p2_5_1_b3_host_boundary` | 15 passed; 0 failed | 0 |
| `p2_5_1_b3_cross_proof_verifier` | 10 passed; 0 failed | 0 |
| `p2_5_1_b3_groth16_spike` | 129 passed; 0 failed | 0 |
| `agent_iam_zkp_ac1_perf` | 3 passed; 0 failed | 0 |
| `agent_iam_zkp_ac1` | 5 passed; 0 failed | 0 |
| `git diff --check` | 无输出 | 0 |

`p2_5_1_b3_groth16_spike` 的源码结构测试曾按既有 Windows `core.autocrlf` 问题失败：Git blob 为 LF、工作副本被 checkout 为 CRLF，而冻结测试断言使用 LF 字符串。处理方式为：

1. 比较 Git blob 与工作副本，确认除去 `\r` 后内容完全一致；
2. 临时把工作副本恢复为 Git blob 的 LF 内容；
3. 重跑 spike 测试，129/0 通过；
4. 按字节恢复原工作副本；
5. 确认未修改测试断言、未提交任何冻结文件行尾变化。

另一次批量门禁在执行到 AC1 perf 前被环境中断，随后将 AC1 perf 与 AC1 拆成独立命令重跑，均退出码 0；没有把中断解释为测试通过。

### 7.3 未使用 `is_satisfied()` 冒充证明验证

新 crate 的正向与负向端到端测试均执行真实 Groth16 setup/prove/verify。B.3.1.10 既有的 R1CS `is_satisfied()` 测试只作为冻结依赖回归保留，不被本阶段用来声称 proof 验证。

---

## 8. 已实现、已测试与未证明的边界

### 8.1 已实现并测试

```text
原始非规范边数组 → CanonicalEdgeSet → B.3.1.8 circuit → B318PublicInputs
O2 真实 request_commit → B.3.1.8 expected_o2_request_commit
两份真实 Groth16 proof 分别验证
DualProofVerifier 成功后建立请求关联
替代请求 B.3.1.8 proof 自身有效但双证明验证返回 RequestCommitMismatch
Host normalization fail-closed
统一准备入口参数错误 fail-closed
```

### 8.2 未证明、未实现或明确不做

```text
完整 Agent Authorization Relation
完整 Allocation Ledger
全局预算守恒
并发状态一致性或快照新鲜度证明
生产级 VK 信任根、签名、分发与轮换
递归 SNARK
Proof Aggregation
匿名性或不可关联证明
把两份 proof 的关联验证等同于完整 Agent 授权
```

`DualProofVerifier` 是分别验证两份 proof，再比较请求绑定字段；它不是 proof aggregation，也不是在一份 proof 中验证另一份 proof。

---

## 9. 结论

端到端组合链路已按冻结接口实际跑通：同一份规范化边集合进入 B.3.1.8，O2 的真实 `request_commit` 进入 B.3.1.8 绑定关系，两份真实 Groth16 proof 独立验证成功，并通过 `DualProofVerifier` 建立跨证明请求关联。关键负例保留：替代请求的 B.3.1.8 proof 自身有效，但因请求承诺不一致被双证明验证器拒绝。

本阶段只证明现有模块的组合路径与本任务范围内的关系，不构成完整授权协议安全证明。

最终状态：

```text
P2_5_1_B_3_2 = READY_FOR_INDEPENDENT_REVIEW
```
