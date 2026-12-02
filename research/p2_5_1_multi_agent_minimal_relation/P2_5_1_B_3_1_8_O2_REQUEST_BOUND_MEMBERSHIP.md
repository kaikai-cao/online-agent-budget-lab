# P2_5_1_B_3_1_8_O2_REQUEST_BOUND_MEMBERSHIP

| 项 | 内容 |
|---|---|
| 阶段 | P2.5.1-B.3.1.8 — O2 Request-Bound Allocation Membership |
| 基线提交 | `b44d6a0316da2e2a616b04ca9ff024f06fff1fe9` |
| 基线分支 | `p2-5-1-b-3-1-7-request-bound-membership` |
| 新分支 | `p2-5-1-b-3-1-8-o2-request-bound-membership` |
| worktree | `D:\Research\online-agent-budget-lab-p2-5-1-b-3-1-8-o2-request-bound-membership` |
| 实验 crate | `experiments/p2_5_1_b3_groth16_spike/` |
| 状态 | `P2_5_1_B_3_1_8 = READY_FOR_INDEPENDENT_REVIEW` |

## 1. 阶段目标

B.3.1.7 的请求绑定承诺只包含 `D_request`、`schema`、`target.edge_id`、`rho`，没有包含 O2 冻结关系的 `request_commit`。因此尚不能证明目标边绑定的是 O2 正在验证的同一个请求实例。

本阶段新增独立关系：

```text
C_o2_edge = Poseidon(
    D_o2_edge,
    schema,
    o2_request_commit,
    target.edge_id,
    rho_edge
)
```

并建立：

```text
AllocationCommitmentValid
∧ MembershipValid
∧ O2RequestEdgeBindingValid
```

`expected_o2_request_commit` 语义与冻结 O2 的 `public_inputs[1]` 完全一致。这里是 O2 冻结规范中的逻辑公开输入索引，不含 Arkworks 隐式常量项：

```text
expected_o2_request_commit == O2.public_inputs[1]
```

本阶段不验证 O2 proof，也不自动组合两个 proof。后续 Verifier 必须显式比较两个 proof 的 `request_commit` 公开字段；不一致时必须拒绝。

---

## 2. 只读门禁与改动范围

开始前只读门禁全部通过：

- 基线 worktree HEAD、本地基线分支、远端基线分支 SHA 均为 `b44d6a0316da2e2a616b04ca9ff024f06fff1fe9`；
- 基线 worktree tracked 与 untracked 均 clean；
- 目标分支本地与远端均不存在；
- 目标 worktree 路径不存在；
- 既有 P2.5.1 worktree 未被修改或清理；
- 30 个此前冻结的 P2.5.1 分支本地与远端 SHA 全部一致。

门禁通过后从指定 SHA 创建独立 worktree，未从 `main` 或其他浮动 HEAD 创建。

本阶段仅修改/新增三个白名单文件：

```text
experiments/p2_5_1_b3_groth16_spike/src/circuit.rs
experiments/p2_5_1_b3_groth16_spike/tests/o2_request_bound_membership.rs
research/p2_5_1_multi_agent_minimal_relation/P2_5_1_B_3_1_8_O2_REQUEST_BOUND_MEMBERSHIP.md
```

未修改 `native.rs`、`Cargo.toml`、B.1/B.2/B.3.0 冻结文档、B.3.1.1–B.3.1.7 既有测试、`O2_RELATION_SPEC.md`、O2 电路或其他证明系统实验目录。

`circuit.rs` 的行尾统一为 LF，以满足 B.3.1.7 既有源码结构测试对字符串区间内容的精确断言；未改动任何冻结测试文件。

---

## 3. O2 接口与公开输入顺序

冻结 O2 的五个逻辑公开输入顺序保持不变：

```text
0 approval_tag
1 request_commit
2 policy_version
3 op_digest
4 nullifier
```

本阶段只复用索引 1 的 `request_commit`，不复制 `approval_tag`、`policy_version`、`op_digest`、`nullifier` 的约束，也不修改 O2 的 23 个 witness。

B.3.1.8 新增电路的公开输入顺序固定为：

```text
0 expected_allocation_state_commit
1 expected_o2_request_commit
2 expected_o2_edge_binding_commit
```

Arkworks：

```text
num_instance_variables() == 4
```

即 3 个显式公开输入 + 1 个隐式常量项。

---

## 4. 编码与电路结构

### 4.1 新增冻结常量

```rust
pub const DOMAIN_O2_REQUEST_EDGE_BINDING: &str =
    "P2_5_1_O2_REQUEST_EDGE_BINDING_V1";
pub const O2_REQUEST_EDGE_BINDING_SCHEMA: u64 = 1;
```

该 domain 与以下 domain 均不同：

```text
DOMAIN_REQUEST_EDGE_BINDING
DOMAIN_STATE_ACCOUNT
DOMAIN_EDGE_SET
DOMAIN_ALLOCATION_STATE
DOMAIN_ID
```

新增 native 对照函数：

```rust
pub fn o2_request_edge_binding_commit_native(
    request_commit: Scalar,
    edge_id: Scalar,
    nonce: Scalar,
) -> Scalar
```

该函数只用于测试和 native/R1CS 一致性对照；电路不接受 native 承诺作为 witness。

### 4.2 新增电路

新增：

```rust
pub struct O2RequestBoundMembershipCircuit<const SLOTS: usize, const COUNT: usize>
```

字段与 B.3.1.7 同构，请求字段为：

```text
expected_o2_request_commit        // public input
expected_o2_edge_binding_commit   // public input
target_edge_binding_nonce         // private witness
```

完整电路直接调用既有 helper：

```text
enforce_allocation_commitments_from_vars::<COUNT>()
enforce_request_bound_membership_from_vars::<COUNT>()
```

没有复制第三套 S/E/A 实现，也没有复制 membership helper。

### 4.3 变量复用

- `allocation_id` 只分配一次，用于 state input、edge-set parent 和 final allocation input；
- `target.edge_id` 只分配一次；
- 同一个 `target_edge_id: FpVar<Scalar>` 同时用于：
  - membership 的逐字段绑定；
  - O2 request-edge binding Poseidon；
- `o2_request_commit` 通过 `FpVar::new_input()` 分配为公开输入；
- 本电路不重新计算 O2 `request_commit`；
- 不存在第二份 target edge ID witness。

### 4.4 源码位置说明

任务包要求 B.3.1.8 代码追加到 `circuit.rs` 文件末尾，以保护 B.3.1.7 的源码结构测试。执行时发现 B.3.1.6 的既有源码结构测试 `source_structure_binds_membership_to_shared_commitment_core` 同样把从 `AllocationMembershipCompositionCircuit` 到文件末尾作为检查区间；物理追加到 EOF 会让该冻结测试统计到新增电路的第二个 allocation ID witness，从而失败。

为同时满足：

1. 不修改 B.3.1.7 或 B.3.1.6 任何既有测试；
2. B.3.1.8 不进入 B.3.1.7 domain 至 shared commitment core 的区间；
3. B.3.1.8 不进入 B.3.1.6 struct 至 EOF 的区间；

最终将 B.3.1.8 代码放在 native TV1 helper 之后、`AllocationMembershipCompositionCircuit` 之前。该位置仍在 B.3.1.7 结构区间之外，且所有既有源码结构测试原样通过。新增测试断言 `DOMAIN_O2_REQUEST_EDGE_BINDING` 的位置晚于 B.3.1.7 domain、B.3.1.7 struct 和 shared core。

---

## 5. O2 确定性测试向量

测试用冻结 O2 `valid_witness()` 的确定性请求字段重算公开 `request_commit`，而不是任意 `Scalar::from(123)`：

```text
request_ref =
    hash_to_fr("AC1_FIELD/request_ref", "request-ac1-ref-001")

rho_req = 13

request_commit =
    Poseidon(
        domain_fr("AC1_REQUEST_COMMIT_V1"),
        request_ref,
        rho_req
    )
```

该公式来自冻结 `O2_RELATION_SPEC.md` §7.1 与 `agent_iam_zkp_ac1` 的 `valid_witness()` 夹具。本实验 crate 未新增 O2 crate 依赖、未修改 Cargo.toml。

该向量只验证公开值映射与绑定语义，不表示已经完成 O2 proof 验证。

---

## 6. 测试覆盖

新增 `tests/o2_request_bound_membership.rs`，19 项测试全部通过。

正向：

- O2 `valid_witness()` 确定性 `request_commit`；
- 正确 A + 正确 O2 request commitment + 正确 O2 edge binding；
- `num_instance_variables() == 4`；
- native/R1CS 请求绑定结果一致；
- `(SLOTS, COUNT) = (2,1), (3,2), (4,3)`；
- 首行与末行目标边；
- 合法 CLOSED_RECLAIMED 目标边；
- 新旧 domain 不同；
- 不同 request_commit / edge ID / nonce 生成不同关联承诺。

负向并区分失败来源：

- 错 `expected_allocation_state_commit`：仅 A 不匹配；
- 改变 `expected_o2_request_commit` 但保留旧 O2 edge binding：失败来自请求上下文不匹配；
- 错 `expected_o2_edge_binding_commit`：失败来自请求绑定；
- nonce 篡改：失败来自请求绑定；
- target edge ID 篡改并重算 O2 binding：binding 自洽，失败来自 membership；
- selector 选择另一条边但 request commitment 仍指向原目标：失败来自 membership；
- target 其余五字段逐一篡改；
- selector 全零、多选、padding；
- index 不匹配与 u64 越界；
- `COUNT=0`；
- 非法 edge status；
- version / closed_version 越界；
- closed_present / closed_version 语义不一致；
- Edge Set parent 与 allocation ID 不一致；
- 源码结构：代码位置、单一 allocation ID witness、单一 target edge ID witness、三个公开输入、helper 复用、一次新增 Poseidon。

完整测试套件：

```text
cargo fmt --check                    OK
cargo test --offline -- --nocapture  129 passed / 0 failed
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
o2_request_bound_membership.rs      19 passed / 0 failed
poseidon_conformance.rs              7 passed / 0 failed
range_constraints.rs                 8 passed / 0 failed
request_bound_membership.rs         19 passed / 0 failed
```

B.3.1.5、B.3.1.6、B.3.1.7 的既有测试与源码结构测试全部原样通过。

---

## 7. 实测约束数

所有数字均来自完整电路实例化后的 `ConstraintSystem::num_constraints()`，不是独立 gadget 数字相加。

| `(SLOTS, COUNT)` | B.3.1.7 | B.3.1.8 | 增量 | `num_instance_variables` |
|---:|---:|---:|---:|---:|
| `(2,1)` | 6637 | 7042 | 405 | 4 |
| `(3,2)` | 8018 | 8423 | 405 | 4 |
| `(4,3)` | 9399 | 9804 | 405 | 4 |

原始输出：

```text
O2_BOUND_B317_1_CONSTRAINTS=6637
O2_BOUND_B318_1_CONSTRAINTS=7042
O2_BOUND_DELTA_1=405
O2_BOUND_INSTANCES_1=4

O2_BOUND_B317_2_CONSTRAINTS=8018
O2_BOUND_B318_2_CONSTRAINTS=8423
O2_BOUND_DELTA_2=405
O2_BOUND_INSTANCES_2=4

O2_BOUND_B317_3_CONSTRAINTS=9399
O2_BOUND_B318_3_CONSTRAINTS=9804
O2_BOUND_DELTA_3=405
O2_BOUND_INSTANCES_3=4
```

TV1：

```text
O2_BOUND_TV1_CONSTRAINTS=7042
O2_BOUND_TV1_INSTANCES=4
```

新增增量来自一次 5 输入 O2 request-edge binding Poseidon，其中 domain 与 schema 为常量，`request_commit` 是公开输入，`target.edge_id` 与 nonce 是私有 witness；新增一个公开输入，因此实例变量数由 3 增加到 4。

---

## 8. 验证边界与禁止项

本阶段只建立两个关系可以共享的 O2 `request_commit` 公开关联点。实际双 proof 验证时，Verifier 必须显式比较：

```text
O2.public_inputs[1] == B3.1.8.expected_o2_request_commit
```

没有完成该验证器前，不得声称已经完成跨 proof 组合。

本阶段不做：

```text
修改或重定义冻结 O2 relation
修改 O2 五公开输入或 23 个 witness
O2 Groth16 proof 生成或验证
递归 SNARK / proof aggregation
预算守恒
Ledger
SMT
BatchUpdateRoot
Scope 四维非扩张
DelegationState 完整约束
PoP 或签名验证
修改 B.3.1.7 冻结实现
声称端到端 Agent 授权已经完成
声称零知识、匿名性、不可关联性或形式化安全
```

---

## 9. 最终状态

```text
P2_5_1_B_3_1_8 = READY_FOR_INDEPENDENT_REVIEW
```

完成后停止，等待独立审查；不进入 B.3.1.9 或其他新阶段。
