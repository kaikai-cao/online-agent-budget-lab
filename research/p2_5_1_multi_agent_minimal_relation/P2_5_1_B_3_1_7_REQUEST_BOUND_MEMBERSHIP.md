# P2_5_1_B_3_1_7_REQUEST_BOUND_MEMBERSHIP

| 项 | 内容 |
|---|---|
| 阶段 | P2.5.1-B.3.1.7 — Request-Bound Allocation Membership |
| 基线提交 | `9c24dc4ed62050b9ce98e7c51056885baff7bb49` |
| 基线分支 | `p2-5-1-b-3-1-6-allocation-membership-composition` |
| 新分支 | `p2-5-1-b-3-1-7-request-bound-membership` |
| worktree | `D:\Research\online-agent-budget-lab-p2-5-1-b-3-1-7-request-bound-membership` |
| 实验 crate | `experiments/p2_5_1_b3_groth16_spike/` |
| 状态 | `P2_5_1_B_3_1_7 = READY_FOR_INDEPENDENT_REVIEW` |

## 1. 阶段目标

B.3.1.6 证明“存在一条私有目标边属于已承诺 Edge Set”，但没有证明这条边就是本次外部授权请求指定的边。本阶段在 B.3.1.6 同一关系上增加公开请求绑定承诺：

```text
C_request = H_request(D_request, schema, target.edge_id, rho)
```

其中：

- `target.edge_id` 是已经在 B.3.1.6 中绑定到选中真实边的私有 witness；
- `rho` 是请求方生成的私有随机盲化 witness；
- `C_request` 是公开请求绑定承诺；
- `schema` 与 `D_request` 是冻结常量。

最终关系：

```text
R = CommitmentValid ∧ MembershipValid ∧ RequestBindingValid
```

即：

```text
A = A_expected
M(target, edges) = 1
H_request(D_request, schema, target.edge_id, rho) = C_request
```

目标边仍属于为 `E` 做承诺的同一组私有边 witness；原始 edge ID 不作为公开输入。

---

## 2. 只读门禁与改动范围

开始前只读门禁全部通过：

- 基线 worktree HEAD、本地基线分支、远端基线分支 SHA 均为 `9c24dc4ed62050b9ce98e7c51056885baff7bb49`；
- 基线 worktree tracked clean；
- 目标分支与目标 worktree 创建前不存在；
- 既有 worktree 未清理、未修改；
- 29 个此前冻结的 P2.5.1 分支本地与远端 SHA 全部一致；
- 所有 P2.5.1 worktree tracked clean。

门禁通过后从基线提交创建独立 worktree 与分支，未修复或移动任何旧 worktree。

本阶段仅修改/新增三个白名单文件：

```text
experiments/p2_5_1_b3_groth16_spike/src/circuit.rs
experiments/p2_5_1_b3_groth16_spike/tests/request_bound_membership.rs
research/p2_5_1_multi_agent_minimal_relation/P2_5_1_B_3_1_7_REQUEST_BOUND_MEMBERSHIP.md
```

未修改 `native.rs`、`Cargo.toml`、B.1/B.3.0/B.3.1.1–B.3.1.6 冻结文档及既有测试、Groth16/PLONK/Halo2 其他实验目录。

---

## 3. 请求绑定编码

由于 `native.rs` 不在白名单内，独立 domain separator 与 schema 在本阶段 `circuit.rs` 中冻结：

```rust
pub const DOMAIN_REQUEST_EDGE_BINDING: &str = "P2_5_1_REQUEST_EDGE_BINDING_V1";
pub const REQUEST_EDGE_BINDING_SCHEMA: u64 = 1;
```

该 domain 与以下冻结 domain 均不同：

```text
DOMAIN_STATE_ACCOUNT
DOMAIN_EDGE_SET
DOMAIN_ALLOCATION_STATE
DOMAIN_ID
```

请求承诺输入严格为：

```text
DOMAIN_REQUEST_EDGE_BINDING   // domain_fr(raw ASCII bytes)
REQUEST_EDGE_BINDING_SCHEMA   // constant 1
target.edge_id                // private FpVar, reused from membership
rho                           // private nonce FpVar
```

使用当前实验冻结的 Poseidon 参数与 R1CS gadget：rate 2、capacity 1、8 full rounds、57 partial rounds、alpha 17、skip_matrices 0。

`request_binding_commit_native()` 仅用于测试与报告中的 native 对照；电路不接受 native 承诺作为 witness，也不允许 host 预计算结果替代 R1CS 约束。

---

## 4. 电路结构

### 4.1 新增电路

新增：

```rust
pub struct RequestBoundMembershipCircuit<const SLOTS: usize, const COUNT: usize> {
    // B.3.1.6 同构字段：allocation ID、账户字段、边数组、target、selector、index
    pub target_edge_binding_nonce: Scalar,
    pub expected_allocation_state_commit: Scalar,
    pub expected_target_edge_binding_commit: Scalar,
}
```

公开输入为：

```text
expected_allocation_state_commit
expected_target_edge_binding_commit
```

Arkworks `num_instance_variables() == 3`（两个显式公开输入 + 隐式常量项）。

保持私有：

```text
target edge 六字段
index / selector / real_flags
nonce
allocation ID
账户状态字段
边数组
```

### 4.2 复用与冻结边界

- 三层 S/E/A Poseidon 继续由 B.3.1.6 已有的 `enforce_allocation_commitments_from_vars::<COUNT>()` 生成，未在 B.3.1.7 中重新实现。
- allocation ID 在 B.3.1.7 电路中仍只分配一次，用于 state input、edge-set parent 与 final allocation input。
- 目标边 `edge_id` 只分配一次，同时送入：
  1. 对选中真实边的 membership 字段等式；
  2. 请求绑定 Poseidon。
- 不存在 `target_parent_id`、`edge_parent_id_fr`、`final_allocation_id_fr` 或第二份 target edge ID witness。
- B.3.1.5 与 B.3.1.6 的既有测试文件未修改，源码结构测试保持通过，约束数逐项不变。

为保持 B.3.1.6 冻结源码结构测试不变，本阶段未重写 B.3.1.6 的内联 membership 代码；B.3.1.7 使用内部 helper 实现同一 membership 关系，并由完整电路调用。两层电路的 membership 语义一致，且通过 B.3.1.6 全量回归与约束数对照验证。

### 4.3 约束关系

B.3.1.7 在完整电路内依次约束：

1. 账户范围、status、parent optional 语义；
2. 真实边 status/u64/closed 语义；
3. S/E/A 三层 Poseidon，并绑定 `expected_allocation_state_commit`；
4. one-hot selector、`sel <= real`、index 64 位 range、index = weighted selector sum；
5. 目标边六字段与选中真实边逐字段相等；
6. 请求绑定 Poseidon，并绑定 `expected_target_edge_binding_commit`。

其中请求绑定的核心约束为：

```text
computed_request_binding
    = Poseidon(D_request, schema, target.edge_id, nonce)

computed_request_binding == expected_target_edge_binding_commit
```

---

## 5. 测试覆盖

新增 `tests/request_bound_membership.rs`，19 项测试全部通过。

正向：

- TV1 allocation commitment + 正确 request binding；
- `num_instance_variables() == 3`；
- native request binding 与电路公开承诺一致；
- domain/schema 与 B.1 domain 全部不同；
- `(SLOTS, COUNT) = (2,1), (3,2), (4,3)`；
- 请求目标是第一条与最后一条真实边；
- 两条不同边生成不同请求承诺；
- 同一个目标 edge ID 配合正确 nonce 合法；
- CLOSED_RECLAIMED 目标边合法；
- 三项完整电路的约束数对照。

负向并区分失败来源：

- 错 `expected_allocation_state_commit`：membership 与 request binding 仍有效，仅 A 不匹配；
- 错 `expected_target_edge_binding_commit`：membership 与 A 仍有效，仅请求绑定不匹配；
- nonce 篡改：仅破坏请求绑定；
- target edge ID 篡改后重算 binding：请求绑定自洽，失败来自 membership；
- 请求承诺指定集合外 edge ID：membership 有效，失败来自请求绑定；
- target 其余五字段逐一篡改：binding 仍有效，失败来自 membership；
- membership selector 全零、多选、选 padding；
- selector 指向另一条边但 request binding 仍指定原目标；
- index 与 selector 不一致，包括超大 index；
- `COUNT=0`；
- 真实边非法 status、u64 越界、closed 字段不一致；
- edge-set parent 与共享 allocation ID 不一致；
- 源码结构：一个 allocation ID witness、一个 target edge ID witness、两个公开输入、三次共享 S/E/A Poseidon、一次新增请求绑定 Poseidon。

完整测试套件：

```text
cargo fmt --check                    OK
cargo test --offline -- --nocapture  110 passed / 0 failed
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
request_bound_membership.rs         19 passed / 0 failed
```

---

## 6. 实测约束数与增量

所有数字均来自完整电路实例化后的 `ConstraintSystem::num_constraints()`，不是独立 gadget 数字相加。

| `(SLOTS, COUNT)` | B.3.1.5 base | B.3.1.6 | B.3.1.7 | membership 增量 | request binding 增量 |
|---:|---:|---:|---:|---:|---:|
| `(2,1)` | 5986 | 6236 | 6637 | 250 | 401 |
| `(3,2)` | 7350 | 7617 | 8018 | 267 | 401 |
| `(4,3)` | 8714 | 8998 | 9399 | 284 | 401 |

原始输出：

```text
REQUEST_BOUND_TV1_CONSTRAINTS=6637

REQUEST_BOUND_B315_1_CONSTRAINTS=5986
REQUEST_BOUND_B316_1_CONSTRAINTS=6236
REQUEST_BOUND_B317_1_CONSTRAINTS=6637
REQUEST_BOUND_MEMBERSHIP_DELTA_1=250
REQUEST_BOUND_REQUEST_DELTA_1=401

REQUEST_BOUND_B315_2_CONSTRAINTS=7350
REQUEST_BOUND_B316_2_CONSTRAINTS=7617
REQUEST_BOUND_B317_2_CONSTRAINTS=8018
REQUEST_BOUND_MEMBERSHIP_DELTA_2=267
REQUEST_BOUND_REQUEST_DELTA_2=401

REQUEST_BOUND_B315_3_CONSTRAINTS=8714
REQUEST_BOUND_B316_3_CONSTRAINTS=8998
REQUEST_BOUND_B317_3_CONSTRAINTS=9399
REQUEST_BOUND_MEMBERSHIP_DELTA_3=284
REQUEST_BOUND_REQUEST_DELTA_3=401
```

补充记录：

- 新增 Poseidon：1 次 4 输入请求绑定 Poseidon；
- 新增私有 witness：1 个 nonce；
- 新增公开输入：1 个 `expected_target_edge_binding_commit`；
- B.3.1.6 原 membership 增量：250 / 267 / 284；
- B.3.1.7 请求绑定增量：三种形状均为 401。

请求绑定增量为 401，不应与通用 4 私有输入 Poseidon 的 806 直接比较：本阶段 domain 与 schema 是常量输入，只有 `target.edge_id` 与 nonce 是 witness 输入。

---

## 7. 宿主与密码学边界

宿主仍负责：

```text
原始 edge_id UTF-8 排序
原始字符串去重
hash_to_fr 映射
edge_id_Fr 碰撞拒绝
规范化账户/边字段
生成随机 nonce 并计算对外承诺
```

本阶段不证明：

```text
原始 UTF-8 排序正确
原始字符串去重
SHA256-to-Fr 原像关系
edge_id_Fr pairwise-distinct
nonce 随机性质量
请求生命周期或重复使用策略
预算守恒
A = D + L + Q + F + R
完整 allocation ledger
SMT membership
BatchUpdateRoot
Groth16 setup/prove/verify
零知识、匿名性、不可关联性
生产性能优势
形式化安全
```

随机盲化请求承诺是一种请求绑定构造，不等于已经实现零知识、匿名性或不可关联性。这些性质仍需结合实际证明系统、请求生命周期和重复使用策略独立分析。

---

## 8. 最终状态

```text
P2_5_1_B_3_1_7 = READY_FOR_INDEPENDENT_REVIEW
```

完成后停止，等待独立审查；不进入预算守恒、Ledger、SMT、BatchUpdateRoot，不修改冻结分支。
