# P2_5_1_B_3_1_4_EDGE_SET_MEMBERSHIP

| 项 | 内容 |
|---|---|
| 阶段 | P2.5.1-B.3.1.4 — Edge-Set Commitment and Membership |
| 基线提交 | `ef1d1c247d8c20695144ba8bd97532d9779e16ac` |
| 基线分支 | `p2-5-1-b-3-1-3-account-state-commitment` |
| 新分支 | `p2-5-1-b-3-1-4-edge-set-membership` |
| worktree | `D:\Research\online-agent-budget-lab-p2-5-1-b-3-1-4-edge-set-membership` |
| 实验 crate | `experiments/p2_5_1_b3_groth16_spike/` |
| 状态 | `P2_5_1_B_3_1_4 = READY_FOR_INDEPENDENT_REVIEW` |

## 1. 阶段目标

B.3.1.3 已完成单账户状态承诺电路。本阶段实现 B.1 冻结的 `edge_set_commit` 与 B.3.0 冻结的路径边成员关系的专用 R1CS 电路。核心验收原则是同一组边 witness 必须同时满足三件事：

1. 每条真实边满足 B.1 六字段语义，包括 u64 范围、status 枚举和 closed 字段双向绑定；
2. 这些真实边共同按 B.1 顺序计算出公开 `edge_set_commit`；
3. 被选中的私有目标边通过 one-hot selector 与全字段相等绑定到承诺数组中的某一真实行。

Membership 不得退化为“证明一条独立边合法”。本电路中的目标边字段不直接参与 Poseidon；它只有当与某个被承诺的真实行逐字段相等时才能通过成员选择约束。

本阶段不实现 SMT、BatchUpdateRoot、完整路径账户关系、预算守恒或 Groth16 setup/prove/verify。

---

## 2. B.1 编码契约与宿主边界

### 2.1 边集合承诺

B.1 §3.2 冻结的 Poseidon 输入顺序为：

```text
DOMAIN_EDGE_SET,
schema_version = 1,
parent_allocation_id,
count,
edge_0.edge_id, edge_0.child_allocation_id, edge_0.status,
edge_0.version, edge_0.closed_present, edge_0.closed_version,
...
edge_{count-1} 的同样六字段
```

即 Poseidon 输入数为 `4 + 6 * count`。domain、schema_version 和 count 在本电路中是固定常量；父账户 ID 与边字段是私有 witness；唯一公开输入是 `expected_commit`。

每条真实边的六字段为：

```text
edge_id, child_allocation_id, status, version, closed_present, closed_version
```

父账户 ID 是数组级字段，不在每条边中重复编码。

### 2.2 宿主负责

以下事项仍属于宿主规范化责任，未被移入本电路：

- 按原始 `edge_id` UTF-8 字节字典序排序；
- 原始字符串重复检查；
- `hash_to_fr(DOMAIN_ID, value)` 字符串到 Fr 映射；
- 同一父账户完整边数组内 `edge_id_Fr` 两两不同检查；
- 拒绝 `raw_edge_id_i != raw_edge_id_j` 但 `ID_Fr(raw_edge_id_i) == ID_Fr(raw_edge_id_j)` 的碰撞。

电路接收的是规范化后的 Fr 数组，不证明原始 SHA-256 原像、字节排序或字符串去重。重复 `edge_id` 与 Fr 碰撞在本电路中不是新增 pairwise-distinct gadget；测试明确按宿主边界记录，不声称 Groth16 已证明这些性质。

---

## 3. 固定容量与变长实现选择

Groth16 R1CS 必须在 setup 时固定电路形状。本阶段采用：

```text
EdgeSetCommitmentCircuit<SLOTS, COUNT>
```

- `SLOTS`：固定 selector / real-flag / 目标字段比较槽位数量；
- `COUNT`：实际进入 Poseidon 的真实边数量，也是 B.1 `count`；
- 约束 `COUNT <= SLOTS`；
- `0..COUNT` 为真实边行，`COUNT..SLOTS` 仅为 padding 槽位；
- padding 行不进入 Poseidon，也不参与 B.1 字段语义；
- 每个 `(SLOTS, COUNT)` 是独立电路形状，需要独立 VK/PK；
- 本阶段不冻结 `MAX_CHILD_EDGES`，不选择协议上限。

这与 B.3.1.1 的处理一致：不能把 padding 行直接送进 Poseidon，否则会改变 B.1 承诺。

---

## 4. 专用 Witness 与约束

### 4.1 新增结构

`circuit.rs` 新增：

```rust
pub struct EdgeSetCircuitEdge {
    pub edge_id: Scalar,
    pub child_id: Scalar,
    pub status: Scalar,
    pub version: Scalar,
    pub closed_present: bool,
    pub closed_version: Scalar,
}
```

数字字段使用 `Scalar` 而非 `u64`，从而允许负例注入非 canonical u64 witness；合法 witness 仍由 native `Edge` 转换而来。

```rust
pub struct EdgeSetCommitmentCircuit<const SLOTS: usize, const COUNT: usize> {
    pub parent_id: Scalar,
    pub edges: Vec<Option<EdgeSetCircuitEdge>>,
    pub target_parent_id: Scalar,
    pub target: EdgeSetCircuitEdge,
    pub expected_commit: Scalar,
    pub index: usize,
    pub selectors: Vec<bool>,
    pub real_flags: Vec<bool>,
}
```

`EdgeSetCommitmentCircuit::from_edge_set(&EdgeSet, index)` 从 B.1 数组构造正例：真实边位于前 `COUNT` 行，padding 为 `None`，目标边取自 `edges[index]`，公开承诺为 `edge_set.commit()`。

### 4.2 真实边字段语义

对每个 `j in 0..COUNT` 的真实行，以及与 `0..COUNT` 无关的私有目标边，施加：

```text
status ∈ {1,2,3,4,5,6}
version, closed_version 为 canonical u64
closed_present = 0 => closed_version = 0
status = CLOSED_RECLAIMED(6) => closed_present = 1
status != CLOSED_RECLAIMED(6) => closed_present = 0
status = CLOSED_RECLAIMED(6) => closed_version = version
```

即 `closed_present == 1 iff status == CLOSED_RECLAIMED`，继承 B.3.1.1-R4 已审语义。

padding 行不参与上述语义。测试专门放入一个携带 `status=7` 和越界 version 的未选中 padding witness，证明其不会影响合法承诺或成员关系。

### 4.3 成员选择

selector 与 real-flag 均为 Boolean witness：

```text
is_real_j = 1 iff j < COUNT
sel_j ∈ {0,1}
Σ_j sel_j = 1
sel_j * (1 - is_real_j) = 0
```

索引 `j_i` 是私有 u64 witness，受范围约束，并满足：

```text
Σ_j (j * sel_j) = j_i
```

目标边与所选真实行按全部字段绑定：

```text
sel_j * (target_parent_id - parent_id) = 0
sel_j * (target.edge_id - edges[j].edge_id) = 0
sel_j * (target.child_id - edges[j].child_id) = 0
sel_j * (target.status - edges[j].status) = 0
sel_j * (target.version - edges[j].version) = 0
sel_j * (target.closed_present - edges[j].closed_present) = 0
sel_j * (target.closed_version - edges[j].closed_version) = 0
```

这些等式使用的是后续 Poseidon 输入列表直接复用的同一 R1CS 变量，不存在“成员数组 A / 承诺数组 B”两套 witness。

### 4.4 承诺重算与公开输入

Poseidon 输入严格为：

```text
[DOMAIN_EDGE_SET,
 1,
 parent,
 COUNT,
 edges[0].六字段,
 ...,
 edges[COUNT-1].六字段]
```

最终约束：

```text
computed_commit.enforce_equal(&expected_commit)
```

公开输入只有 `expected_commit`。测试断言：

```text
ConstraintSystem::num_instance_variables() = 2
```

对应 Arkworks 隐含常量 1 加唯一公开输入。父账户 ID、目标边字段、selector、index、全部真实边字段均为私有 witness。

---

## 5. 测试覆盖

新增 `tests/edge_set_membership.rs`，15 项测试全部通过。

| 类别 | 覆盖 |
|---|---|
| B.1 TV1 | native 承诺等于冻结值；合法成员通过；唯一公开输入检查 |
| 正例 | count=1/2/3；count=3 选择首行与末行；status 1–6 全部合法边状态 |
| closed 语义 | `CLOSED_RECLAIMED` 合法字段；缺 closed_present、closed_version 错配、非关闭状态携带 closed 字段、closed_present=0 仍有 closed_version 均拒绝 |
| commitment 绑定 | 错误承诺、另一数组承诺、篡改已承诺边字段、count 不匹配均拒绝 |
| membership 绑定 | 伪造目标边、零 selector、多 selector、选择 padding 均拒绝 |
| 字段语义 | status=0/7、version 或 closed_version 超过 `u64::MAX` 均拒绝；负例使用按修改后 witness 重算的承诺，失败来自约束而非 stale commitment |
| padding 边界 | 未选中 padding witness 携带非法 status/version 不影响合法电路 |
| 空集合 | count=0 无可选真实成员，membership 电路不可满足 |
| 宿主边界 | 重复 raw edge_id 由宿主 helper 检测；当前电路不声称 pairwise-distinct |

重复 `edge_id` 测试的预期是当前电路仍可通过，因为 B.3.0 已冻结“宿主规范化阶段拒绝、电路不新增 pairwise-distinct gadget”的边界。该测试防止把宿主责任误记为 Groth16 已证明性质。

---

## 6. 实测结果

```text
cargo fmt --check                    OK
cargo test --offline -- --nocapture  58 passed / 0 failed
```

分项：

```text
account_state_commitment.rs  6 passed / 0 failed
edge_membership.rs          13 passed / 0 failed
edge_set_membership.rs      15 passed / 0 failed
integer_witness_gadgets.rs   9 passed / 0 failed
poseidon_conformance.rs      7 passed / 0 failed
range_constraints.rs         8 passed / 0 failed
```

新增专用电路的实测约束数：

```text
EDGE_SET_TV1_CONSTRAINTS=2015
EDGE_SET_COUNT_1_CONSTRAINTS=2015
EDGE_SET_COUNT_2_CONSTRAINTS=3398
EDGE_SET_COUNT_3_CONSTRAINTS=4781
```

说明：

- count=1 使用 `(SLOTS, COUNT) = (2, 1)`；
- count=2 使用 `(3, 2)`；
- count=3 使用 `(4, 3)`；
- 约束数随 `COUNT` 增长，不能共用同一 Groth16 VK/PK；
- 本数值来自 `ConstraintSystem::num_constraints()`，不是按 Poseidon 输入数线性外推；
- 与 B.3.1.1 的旧成员原型 `1855 / 3225` 不可直接比较：本阶段新增了私有目标边完整字段语义、全字段 selector 绑定和唯一公开输入结构。

Arkworks 在 `is_satisfied()` 时输出 `Constraint trace requires enabling ConstraintLayer` 提示；这是 trace 未启用的提示，不影响断言结果。

---

## 7. 明确未实现与边界

本阶段不证明：

```text
原始 UTF-8 排序正确
原始 edge_id 字符串去重
SHA256-to-Fr 原像关系
同一父账户边数组内 edge_id_Fr pairwise-distinct
预算守恒或消费余额关系
SMT membership
BatchUpdateRoot
Set(Updates)=Set(PathAccounts)
update_commit canonical 重算
allocation_state_commit 完整组合关系
Groth16 proof 已生成或验证
零知识、匿名性、抗关联性或生产性能优势
```

本阶段只验证：在宿主提供 B.1 规范化边数组的前提下，Arkworks R1CS 能用同一组边字段 witness 同时约束 B.1 字段语义、Poseidon `edge_set_commit` 重算和 one-hot 全字段成员关系。

---

## 8. 最终状态

```text
P2_5_1_B_3_1_4 = READY_FOR_INDEPENDENT_REVIEW
```

完成后停止，等待独立审查；不自动进入 B.3.1.5。
