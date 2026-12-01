# P2_5_1_B_3_1_6_ALLOCATION_MEMBERSHIP_COMPOSITION

| 项 | 内容 |
|---|---|
| 阶段 | P2.5.1-B.3.1.6 — Allocation State + Edge Membership Composition |
| 基线提交 | `94426e5c8d64dbd35f63358737f204e5f087b9d8` |
| 基线分支 | `p2-5-1-b-3-1-5-allocation-state-composition` |
| 新分支 | `p2-5-1-b-3-1-6-allocation-membership-composition` |
| worktree | `D:\Research\online-agent-budget-lab-p2-5-1-b-3-1-6-allocation-membership-composition` |
| 实验 crate | `experiments/p2_5_1_b3_groth16_spike/` |
| 状态 | `P2_5_1_B_3_1_6 = READY_FOR_INDEPENDENT_REVIEW` |

## 1. 阶段目标

B.3.1.5 已证明账户状态、边集合和最终 allocation state commitment 使用同一个私有 allocation ID。但它没有把 B.3.1.4 的成员选择器接入组合电路，因此尚不能声称“目标边属于该 allocation 的已承诺边集合”。

本阶段形成统一 R1CS：

```text
S = H_state(account fields)
E = H_edge(allocation_id, edges)
A = H_allocation(allocation_id, S, E)
M = Member(target_edge, edges)

R_B.3.1.6 = (A == A_expected) ∧ M
```

必须同时满足：

1. 目标边六字段逐字段绑定到为 `E` 做承诺的同一组真实边 witness；
2. allocation ID 仍然只分配一次，并同时用于 `S`、`E`、`A`；
3. 不引入第二套身份 witness；
4. 公开输入仍然只有 `expected_allocation_state_commit`；
5. 证明的是“某条私有目标边属于这份承诺的边集合”，不是“某个外部指定 edge ID 属于该集合”。

---

## 2. 只读门禁与改动范围

开始前只读门禁全部通过：

- 基线 worktree HEAD、本地基线分支、远端基线分支 SHA 均为 `94426e5c8d64dbd35f63358737f204e5f087b9d8`；
- 基线 worktree tracked clean；
- 目标分支与目标 worktree 创建前不存在；
- 既有 worktree 未清理、未修改；
- 28 个此前冻结的 P2.5.1 分支本地与远端 SHA 全部一致；创建后的 B.3.1.6 目标分支因尚未推送，不纳入“此前冻结分支”计数。

门禁通过后，从基线提交创建独立 worktree 与分支。任何旧 worktree 均未移动或修复。

本阶段仅修改/新增三个白名单文件：

```text
experiments/p2_5_1_b3_groth16_spike/src/circuit.rs
experiments/p2_5_1_b3_groth16_spike/tests/allocation_membership_composition.rs
research/p2_5_1_multi_agent_minimal_relation/P2_5_1_B_3_1_6_ALLOCATION_MEMBERSHIP_COMPOSITION.md
```

未修改 `native.rs`、Cargo 文件、B.1–B.3.1.5 冻结报告与测试、O2/PLONK/Halo2 或其他实验目录。

---

## 3. 电路结构

### 3.1 共享承诺核心

为避免 B.3.1.5 与 B.3.1.6 各自实现一套三层承诺，`circuit.rs` 抽出共享 helper：

```rust
fn enforce_allocation_commitments_from_vars<const COUNT: usize>(...)
```

三次 Poseidon gadget 调用只存在于该 helper 中，分别计算：

```text
S = Poseidon_state(...)
E = Poseidon_edge_set(...)
A = Poseidon_allocation(...)
```

B.3.1.5 的 `AllocationStateCommitmentCircuit` 与 B.3.1.6 的 `AllocationMembershipCompositionCircuit` 都调用这个 helper。调用方负责分配 witness 并施加字段语义，helper 负责在 R1CS 内重算三层承诺并最终约束：

```text
computed_A == expected_allocation_state_commit
```

B.3.1.5 电路保持冻结语义，实测约束数与冻结报告完全一致：

```text
ALLOCATION_STATE_TV1_CONSTRAINTS=5986
ALLOCATION_STATE_COUNT_0_CONSTRAINTS=4622
ALLOCATION_STATE_COUNT_1_CONSTRAINTS=5986
ALLOCATION_STATE_COUNT_2_CONSTRAINTS=7350
ALLOCATION_STATE_COUNT_3_CONSTRAINTS=8714
```

### 3.2 B.3.1.6 新增电路

新增：

```rust
pub struct AllocationMembershipCompositionCircuit<const SLOTS: usize, const COUNT: usize> {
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
    pub target: EdgeSetCircuitEdge,
    pub index: usize,
    pub selectors: Vec<bool>,
    pub real_flags: Vec<bool>,
    pub expected_commit: Scalar,
}
```

构造函数：

```rust
from_account_and_edge_set_with_member(account, edge_set, index)
```

其中 `target` 是从 `edge_set.edges[index]` 派生的私有 witness，不是外部指定的 edge ID 公开输入。电路中没有 `target_parent_id`、没有第二套 edge parent ID witness，也没有第二套 final allocation ID witness。

源码结构测试断言：

- B.3.1.6 段落中 `Ok(self.allocation_id_fr)` 只出现一次；
- 不存在 `target_parent_id`、`edge_parent_id_fr`、`final_allocation_id_fr`；
- B.3.1.6 段落只调用一次共享 commitment core；
- B.3.1.6 段落不直接调用 `poseidon_hash_var`；
- shared helper 中恰好三次 `poseidon_hash_var`；
- target 六字段等式直接引用被送入 `E` 的 `*_vars[j]`。

---

## 4. R1CS 约束

### 4.1 三层承诺

沿用 B.3.1.5：

- 9 个账户 u64 字段全部 canonical range check；
- `parent_present` Boolean，且 `(1 - parent_present) * parent_allocation_id = 0`；
- account status 限定 `{1,2,3}`；
- 每个真实边 status 限定 `{1..6}`；
- 每个真实边 version / closed_version 为 canonical u64；
- `closed_present == 1 iff status == CLOSED_RECLAIMED`；
- `CLOSED_RECLAIMED => closed_version = version`；
- padding 不进入 Poseidon，也不参与字段语义；
- `allocation_id` 只分配一次，用于 state input、edge-set parent 与 final input。

### 4.2 one-hot membership

B.3.1.6 在共享承诺 core 之后接入：

```text
real_j = 1 iff j < COUNT                       // 由电路形状固定
sel_j ∈ {0,1}
Σ_j sel_j = 1
sel_j * (1 - real_j) = 0
Σ_j j * sel_j = index
index ∈ canonical u64
```

`index` 本身是私有 witness。它经过 64 位 range check，并由 one-hot selector 加权和绑定，不能脱离被选中的真实行。

### 4.3 目标边全字段绑定

对每一行 `j`，被选中的 selector 强制：

```text
sel_j * (target.edge_id        - edge_j.edge_id)        = 0
sel_j * (target.child_id       - edge_j.child_id)       = 0
sel_j * (target.status         - edge_j.status)         = 0
sel_j * (target.version        - edge_j.version)        = 0
sel_j * (target.closed_present - edge_j.closed_present) = 0
sel_j * (target.closed_version - edge_j.closed_version) = 0
```

这些 `edge_j.*` 变量正是送入 `E = H_edge(allocation_id, edges)` 的同一组 R1CS 变量，因此 membership 不是旁挂的独立 gadget。

目标边自身也复用 B.1 边语义检查：status 白名单、u64 range、closed 字段双向绑定与 closed_version equality。真实边即使未被选中，也因进入 `E` 而必须满足完整字段语义。

### 4.4 空集合

`COUNT=0` 没有合法成员。此时即使手工构造 selector，`sel <= real` 与 `Σ sel = 1` 也不可同时满足，测试断言电路不可满足。

---

## 5. 测试覆盖

新增 `tests/allocation_membership_composition.rs`，16 项测试全部通过。

正向：

- B.1 TV1 allocation commitment + 合法私有目标边；
- `num_instance_variables() = 2`；
- `(SLOTS, COUNT) = (2,1), (3,2), (4,3)`；
- 三边集合中选择首行与末行；
- 合法 `CLOSED_RECLAIMED` 目标边；
- padding 携带非法字段但未被选中时不影响承诺与 membership；
- 源码结构绑定检查。

负向：

- 错误最终公开承诺；
- 目标边六字段逐一篡改；
- selector 全零、多个 selector；
- selector 指向 padding；
- index 与 one-hot 位置不一致，包括超大 index；
- `COUNT=0` 的非法 membership；
- 真实边 status 0/7；
- 真实边 version / closed_version 超过 u64::MAX；
- CLOSED_RECLAIMED 缺 closed_present、closed_version 错配；
- 非 CLOSED_RECLAIMED 携带 closed 字段；
- edge-set parent 与共享 allocation ID 不一致。

语义负例均同步 target 与修改后的真实边，并按修改后的 circuit 字段重算 native 期望承诺；因此失败来自语义约束，而不是 stale commitment 或 target 不一致的偶然结果。

完整测试套件：

```text
cargo fmt --check                    OK
cargo test --offline -- --nocapture  91 passed / 0 failed
git diff --check                     OK
```

分项：

```text
account_state_commitment.rs         6 passed / 0 failed
allocation_membership_composition.rs 16 passed / 0 failed
allocation_state_composition.rs     17 passed / 0 failed
edge_membership.rs                  13 passed / 0 failed
edge_set_membership.rs              15 passed / 0 failed
integer_witness_gadgets.rs           9 passed / 0 failed
poseidon_conformance.rs              7 passed / 0 failed
range_constraints.rs                 8 passed / 0 failed
```

Arkworks 输出 `Constraint trace requires enabling ConstraintLayer` 仅为 trace 未启用提示，不影响 `is_satisfied()` 结果。

---

## 6. 实测约束数与成员关系增量

B.3.1.6 TV1 使用 `(SLOTS, COUNT) = (2,1)`，与 B.3.1.5 同形状基线比较：

```text
ALLOCATION_MEMBERSHIP_BASE_TV1_CONSTRAINTS=5986
ALLOCATION_MEMBERSHIP_TV1_CONSTRAINTS=6236
```

不同电路形状：

| `(SLOTS, COUNT)` | B.3.1.5 base | B.3.1.6 total | membership 增量 |
|---:|---:|---:|---:|
| `(2,1)` | 5986 | 6236 | 250 |
| `(3,2)` | 7350 | 7617 | 267 |
| `(4,3)` | 8714 | 8998 | 284 |

原始输出：

```text
ALLOCATION_MEMBERSHIP_BASE_COUNT_1_CONSTRAINTS=5986
ALLOCATION_MEMBERSHIP_BASE_COUNT_2_CONSTRAINTS=7350
ALLOCATION_MEMBERSHIP_BASE_COUNT_3_CONSTRAINTS=8714
ALLOCATION_MEMBERSHIP_COUNT_1_CONSTRAINTS=6236
ALLOCATION_MEMBERSHIP_COUNT_2_CONSTRAINTS=7617
ALLOCATION_MEMBERSHIP_COUNT_3_CONSTRAINTS=8998
ALLOCATION_MEMBERSHIP_DELTA_1=250
ALLOCATION_MEMBERSHIP_DELTA_2=267
ALLOCATION_MEMBERSHIP_DELTA_3=284
```

增量来源包括：selector / real flag Boolean witness、real flag 固定等式、selector one-hot、`sel <= real`、selector 加权和、index 64 位 range check、目标边字段语义，以及 `SLOTS × 6` 个 selector 条件字段等式。增量随 `SLOTS` 增长（每多一个 padding/selector 槽位增加约 17 个约束），不是把旧电路约束数与 B.3.1.4 约束数简单相加。

B.3.1.5 的 `(1,1)=5986` 与 B.3.1.6 的 `(2,1)=6236` 不可直接相减解释为 membership 增量；本报告使用的是同为 `(2,1)` 的实测 base。

---

## 7. 宿主与电路边界

宿主仍负责：

- 原始 `edge_id` UTF-8 排序；
- 原始字符串去重；
- `hash_to_fr` 映射；
- 同一父账户边数组内 `edge_id_Fr` 碰撞拒绝；
- 构造 B.1 规范化 Fr 数组与账户字段。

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

本阶段只证明：在宿主提供 B.1 规范化字段的前提下，R1CS 从私有账户字段、私有边数组和私有目标边出发，在电路内重算 S/E/A，且目标边逐字段绑定到为 E 做承诺的真实行，最终只公开一个 `expected_allocation_state_commit`。

---

## 8. 最终状态

```text
P2_5_1_B_3_1_6 = READY_FOR_INDEPENDENT_REVIEW
```

完成后停止，等待独立审查；不进入 B.3.1.7，不开始预算守恒，不修改冻结分支。
