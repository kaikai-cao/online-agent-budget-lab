# P2_5_1_B_3_1_5_ALLOCATION_STATE_COMPOSITION

| 项 | 内容 |
|---|---|
| 阶段 | P2.5.1-B.3.1.5 — Allocation-State Commitment Composition |
| 基线提交 | `0bdb5ce6951b4f66a944f00b8e82ef13603ade47` |
| 基线分支 | `p2-5-1-b-3-1-4-edge-set-membership` |
| 新分支 | `p2-5-1-b-3-1-5-allocation-state-composition` |
| worktree | `D:\Research\online-agent-budget-lab-p2-5-1-b-3-1-5-allocation-state-composition` |
| 实验 crate | `experiments/p2_5_1_b3_groth16_spike/` |
| 状态 | `P2_5_1_B_3_1_5 = READY_FOR_INDEPENDENT_REVIEW` |

## 1. 阶段目标

B.3.1.3 已实现账户状态承诺电路，B.3.1.4 已实现边集合承诺与成员证明电路。本阶段把两者按 B.1 §3.4 组合成同一个 R1CS 关系：

```text
S = H_state(account fields)
E = H_edge(allocation ID as parent, edges)
A = H_allocation(allocation ID, S, E)
```

核心身份绑定要求：

```text
ID_account = ID_edge_parent = ID_allocation
```

三个位置必须使用同一个私有 allocation ID witness。电路中不存在独立的 edge-parent ID witness 或 final-allocation ID witness；身份绑定是结构性的，不是测试夹具中人为补上的相等断言。

最终公开输入只有：

```text
expected_allocation_state_commit
```

账户字段、边字段、allocation ID、两个中间承诺全部保持私有。

---

## 2. 只读门禁与改动范围

门禁全部通过：

- 基线 worktree HEAD、本地基线分支与远端基线分支 SHA 均为 `0bdb5ce6951b4f66a944f00b8e82ef13603ade47`；
- 基线 worktree tracked clean；
- 目标分支与目标 worktree 创建前不存在；
- 既有 worktree 未清理、未修改；
- 27 个 P2.5.1 冻结分支本地与远端 SHA 全部一致。

本阶段仅修改/新增三个白名单文件：

```text
experiments/p2_5_1_b3_groth16_spike/src/circuit.rs
experiments/p2_5_1_b3_groth16_spike/tests/allocation_state_composition.rs
research/p2_5_1_multi_agent_minimal_relation/P2_5_1_B_3_1_5_ALLOCATION_STATE_COMPOSITION.md
```

未修改 `native.rs`、Cargo 文件、B.1–B.3.1.4 冻结文档与测试、O2/PLONK/Halo2 或其他实验目录。

---

## 3. 组合电路结构

新增：

```rust
pub struct AllocationStateCommitmentCircuit<const SLOTS: usize, const COUNT: usize> {
    pub allocation_id_fr: Scalar,
    pub parent_present: bool,
    pub parent_allocation_id_fr: Scalar,
    pub a: Scalar,
    pub c: Scalar,
    pub d: Scalar,
    pub l: Scalar,
    pub q: Scalar,
    pub f: Scalar,
    pub r: Scalar,
    pub version: Scalar,
    pub epoch: Scalar,
    pub status: Scalar,
    pub edges: Vec<Option<EdgeSetCircuitEdge>>,
    pub expected_commit: Scalar,
}
```

`allocation_id_fr` 只在 `generate_constraints()` 中分配一次：

```text
allocation_id = FpVar::new_witness(...)
```

随后依次用于：

1. 账户状态承诺 Poseidon 输入位置 2；
2. 边集合承诺 Poseidon 的 parent allocation ID；
3. 最终组合承诺 Poseidon 输入位置 2。

源码结构测试断言组合电路段落中 `Ok(self.allocation_id_fr)` 只出现一次，并且不存在 `edge_parent_id_fr` 或 `final_allocation_id_fr` 字段。

`from_account_and_edge_set()` 故意不断言 `edge_set.parent_id == account.allocation_id`。如果宿主提供的边集合 parent 与账户 allocation ID 不一致，native 期望承诺来自边集合自身的 parent，而电路用共享 allocation ID 重算 E，因此最终承诺不匹配，电路不可满足。这样不需要新增第二份 ID witness 来制造可配置的“不一致攻击”。

---

## 4. R1CS 约束

### 4.1 账户状态承诺

账户字段沿用 B.3.1.3 语义：

- 9 个 u64 字段 `A/C/D/L/Q/F/R/version/epoch` 全部由 `enforce_u64_range_for_var` 约束；
- `parent_present` 是 Boolean witness；
- `(1 - parent_present) * parent_allocation_id = 0`；
- account status 限定 `{1,2,3}`；
- 15 个输入严格按 B.1 §3.1 顺序进入 Poseidon。

所有范围检查与枚举约束都作用于最终进入 Poseidon 的同一组 R1CS 变量，没有为语义检查和承诺计算分配两套 witness。

### 4.2 边集合承诺

边字段沿用 B.3.1.4 语义，但不包含成员选择器：

- `0..COUNT` 为真实边行，`COUNT..SLOTS` 仅为 padding；
- 每个真实边的 `status ∈ {1..6}`；
- `version`、`closed_version` 均为 canonical u64；
- `closed_present == 1 iff status == CLOSED_RECLAIMED`；
- `CLOSED_RECLAIMED => closed_version = version`；
- padding 不参与字段语义，也不进入 Poseidon；
- `COUNT=0` 时只保留 4 个 Poseidon 输入；

Poseidon 输入严格为：

```text
DOMAIN_EDGE_SET,
1,
shared allocation_id,
COUNT,
edge_0[6],
...
edge_{COUNT-1}[6]
```

### 4.3 最终组合承诺

两个中间承诺都是 R1CS 内部通过 `poseidon_hash_var` 计算出的 `FpVar`，不是预先计算的 native 结果 witness。最终输入严格为：

```text
DOMAIN_ALLOCATION_STATE,
1,
shared allocation_id,
computed_state_commit,
computed_edge_set_commit
```

最终约束：

```text
computed_allocation_state_commit
    .enforce_equal(&expected_allocation_state_commit)
```

---

## 5. 测试覆盖

新增 `tests/allocation_state_composition.rs`，17 项测试全部通过。

正向：

- B.1 TV1 完整组合向量；
- native S/E/A 三项中间结果一致性；
- count=0/1/2/3；
- padding 存在但携带非法字段仍不进入承诺；
- 合法 CLOSED_RECLAIMED 边；
- account status 1/2/3；
- `num_instance_variables() = 2`；
- 源码结构审查：allocation ID 只分配一次，无第二份 ID witness。

负向：

- 错误最终公开承诺；
- 账户 11 个可篡改字段逐一破坏公开承诺绑定；
- 边集合 6 个字段逐一破坏公开承诺绑定；
- 边集合 parent ID 与账户 allocation ID 不一致；
- 最终承诺使用另一 allocation ID；
- account status 0/4；
- edge status 0/7；
- account/edge u64 越界；
- `parent_present=false` 但 parent ID 非零；
- CLOSED_RECLAIMED 缺 closed_present、closed_version 错配；
- 非 CLOSED_RECLAIMED 携带 closed 字段。

语义负例均使用 `native_commit_from_circuit()` 按修改后的 circuit 字段重新计算 native 期望承诺，因此失败来自语义约束，而不是 stale commitment。字段篡改类负例刻意保留原公开承诺，用于验证公开承诺绑定。

---

## 6. 实测约束数与构成

```text
cargo fmt --check                    OK
cargo test --offline -- --nocapture  75 passed / 0 failed
git diff --check                     OK
```

分项：

```text
account_state_commitment.rs      6 passed / 0 failed
allocation_state_composition.rs 17 passed / 0 failed
edge_membership.rs              13 passed / 0 failed
edge_set_membership.rs          15 passed / 0 failed
integer_witness_gadgets.rs       9 passed / 0 failed
poseidon_conformance.rs          7 passed / 0 failed
range_constraints.rs             8 passed / 0 failed
```

组合电路实测：

```text
ALLOCATION_STATE_TV1_CONSTRAINTS=5986
ALLOCATION_STATE_COUNT_0_CONSTRAINTS=4622
ALLOCATION_STATE_COUNT_1_CONSTRAINTS=5986
ALLOCATION_STATE_COUNT_2_CONSTRAINTS=7350
ALLOCATION_STATE_COUNT_3_CONSTRAINTS=8714
```

含义与构成说明：

- count=0/1/2/3 分别使用 `(SLOTS, COUNT) = (0,0), (1,1), (2,2), (3,3)`；
- TV1 使用 `(1,1)`，因此与 count=1 形状相同；
- 账户部分包含 9 个 u64 range gadget（组成上 `9 × 65`）和 account status 枚举多项式；
- 边集合部分每个真实边包含 2 个 u64 range gadget、`status` 白名单和 closed 字段双向绑定；
- 三次 Poseidon 分别是 15 输入 state、 `4+6*COUNT` 输入 edge-set、5 输入 allocation-state；
- 组合电路中存在一个共享 allocation ID witness、账户字段 witness、`SLOTS` 个边槽位 witness；
- 不存在独立的 `state_commit`、`edge_set_commit` 中间承诺 witness；
- 不能把 B.3.1.3 的 `3422`、通用 10 输入 Poseidon 的 `2021` 与 5 输入 Poseidon 的 `1211` 相加冒充实测值；witness 布局与常量/线性输入处理不同，必须以 `ConstraintSystem::num_constraints()` 为准。

Arkworks 在 `is_satisfied()` 时输出 `Constraint trace requires enabling ConstraintLayer` 提示；这是 trace 未启用的提示，不影响断言结果。

---

## 7. 宿主与电路边界

宿主仍负责：

- 原始 `edge_id` UTF-8 排序；
- 原始字符串去重；
- `hash_to_fr` 映射；
- 同一父账户边数组内 `edge_id_Fr` 碰撞拒绝；
- 提供 B.1 规范化 Fr 数组。

本电路不证明：

```text
原始 UTF-8 排序正确
原始字符串去重
SHA256-to-Fr 原像关系
edge_id_Fr pairwise-distinct
预算守恒
A = D + L + Q + F + R
完整 allocation ledger
SMT membership
BatchUpdateRoot
Set(Updates)=Set(PathAccounts)
update_commit canonical 重算
Groth16 setup/prove/verify
零知识、匿名性、抗关联性
生产性能优势
```

本阶段只证明：在宿主给出 B.1 规范化字段与边数组的前提下，R1CS 能从私有账户字段和私有边集合出发，在电路内部计算 S/E/A 三个层次承诺，且三个位置使用同一私有 allocation ID，最终只公开一个 `expected_allocation_state_commit`。

---

## 8. 最终状态

```text
P2_5_1_B_3_1_5 = READY_FOR_INDEPENDENT_REVIEW
```

完成后停止，等待独立审查；不自动进入 B.3.1.6。
