# P2_5_1_B_3_1_1_GROTH16_FEASIBILITY_SPIKE

| 项 | 内容 |
|---|---|
| 阶段 | P2.5.1-B.3.1.1 — Groth16 Circuit Feasibility Spike |
| 基线提交 | `1fb6a1037803cccbfc096cfccfd1e5a2dcf09964` |
| 基线分支 | `p2-5-1-b-3-0-4-edge-id-fr-collision-guard` |
| 新分支 | `p2-5-1-b-3-1-1-groth16-feasibility-spike` |
| worktree | `D:\Research\online-agent-budget-lab-p2-5-1-b-3-1-1-groth16-feasibility-spike` |
| R1 基线提交 | `1a6d8c043b5a4a1b9041f4727cff33400e08f6f4` |
| R1 分支 | `p2-5-1-b-3-1-1-review-fixes` |
| R1 worktree | `D:\Research\online-agent-budget-lab-p2-5-1-b-3-1-1-review-fixes` |
| R2 基线提交 | `8e3bacf24e8393ae48cc4149724d5a926ea6cd31` |
| R2 分支 | `p2-5-1-b-3-1-1-review-fixes-r2` |
| R2 worktree | `D:\Research\online-agent-budget-lab-p2-5-1-b-3-1-1-review-fixes-r2` |
| R3 基线提交 | `a6ea08207074f818ed6433d7bc7dad16dacb2d03` |
| R3 分支 | `p2-5-1-b-3-1-1-review-fixes-r3` |
| R3 worktree | `D:\Research\online-agent-budget-lab-p2-5-1-b-3-1-1-review-fixes-r3` |
| R4 基线提交 | `3bbb3b84c09b54ac99957ae093c74b2b7bddf12d` |
| R4 分支 | `p2-5-1-b-3-1-1-review-fixes-r4` |
| R4 worktree | `D:\Research\online-agent-budget-lab-p2-5-1-b-3-1-1-review-fixes-r4` |
| 实验 crate | `experiments/p2_5_1_b3_groth16_spike/` |
| 状态 | `P2_5_1_B_3_1_1_R4 = READY_FOR_INDEPENDENT_REVIEW` |
| 范围 | Arkworks 0.5 下 Poseidon 承诺、u64 范围、路径边成员关系、变长边数组与 SMT 成本拆解的可行性 spike |
| 不包含 | 完整 255 层 SMT 电路、完整批量更新电路、Groth16 setup/prove/verify 实测、递归 SNARK、生产替换 |

本阶段把 B.3.0 冻结接口往前推进到**可执行 R1CS 原型**：从冻结的 B.1 编码与 B.3.0 成员关系出发，验证 Arkworks 0.5 下的 Poseidon native/gadget 一致性、u64 范围与 checked subtraction、路径边成员关系，并采集真实约束数。本阶段不实现完整业务电路，不声称完整 P2.5.1 soundness、ZK 隐私或性能优势。

### R1 修正摘要（独立审查后）

本次 R1 只修复两项 R1CS 约束缺口并收紧报告表述：

1. `sub_with_borrow_gadget` 显式约束 `borrow_vars[0] = false`，并新增 `5 - 3 = 1` 伪造借位链负例；修复后 checked subtraction 约束数由 194 变为 195。
2. `EdgeMembershipCircuit` 的每个边字段只分配一次 R1CS witness；Poseidon `edge_set_commit` 重算直接复用成员选择阶段的同一组 `FpVar` / `Boolean`，删除原先从 `self.edges` 重新分配的第二组 witness，从结构上绑定 Cmt-2 与 Path-8。

同时明确：checked subtraction 是固定 u64 操作数原型，不是通用预算算术 gadget；allocation-state 的 1211 约束是外层五输入 Poseidon 一致性测试，不是完整组合承诺证明。

### R2 修正摘要（第二轮独立审查后）

R2 只补齐一项 Cmt-2 约束并明确 spike 的公开输入边界：

1. 对 `0..COUNT` 的每个真实边记录施加 status 枚举白名单约束；选中记录的 Cmt-7g 检查保留为显式冗余项。新增 count=2 负例：选择合法 edge0，未选中 edge1 设 `status=7`、`closed_present=1`、`closed_version=version`，并用修改后数组重算 `expected_commit`，断言 `is_satisfied()=false`。
2. 明确 `expected_commit`、`expected_parent_id`、`expected_child_id` 作为公开输入只是本 spike 的独立测试接口，不属于 B.3.0 正式 `x_pub`；后续组合电路中父子账户 ID 应作为私有路径 witness，并分别与账户承诺、SMT key 和路径关系绑定。

实测成员电路约束数由 R1 的 `1847 / 3209` 更新为 `1853 / 3221`（每条真实边新增 6 个枚举白名单约束）。

### R3 修正摘要（第三轮独立审查后）

R3 只分离真实边与 padding 行的字段语义约束：

1. `closed_present` / `closed_version` / `CLOSED_RECLAIMED` 可选字段语义循环由 `0..SLOTS` 改为 `0..COUNT`；padding 行只作 selector 占位，不参与 B.1 字段语义，也不进入 Poseidon 承诺。
2. 新增未选中真实边的可选字段负例：该边为 `CLOSED_RECLAIMED(6)`、`closed_present=1`，但 `closed_version != version`；`expected_commit` 按修改后数组重算，断言 `is_satisfied()=false`。
3. 本地诊断确认 Arkworks 0.5 会把常量-only 的 `enforce_equal` 优化掉（实测 `num_constraints=0`）。因此此前 count=1 正向测试虽然通过，但 padding 行上的预期语义并未真正进入 R1CS；R3 不再依赖这一优化行为。

成员电路约束数保持 `1853 / 3221`：被移除的 padding 行约束原本都是常量-only，未计入实际 R1CS 约束数。

### R4 修正摘要（第四轮独立审查后）

R4 只补齐真实边 `closed_present` 与 `CLOSED_RECLAIMED` 状态之间的双向绑定：

1. 在 `0..COUNT` 真实边循环中新增反向约束：`status != CLOSED_RECLAIMED => closed_present = 0`。与原有 `CLOSED_RECLAIMED => closed_present = 1` 合并后，电路约束的是 `closed_present == 1 iff status == CLOSED_RECLAIMED`。
2. 保留 `closed_present = 0 => closed_version = 0` 与 `CLOSED_RECLAIMED => closed_version = version`；padding 行仍不参与任何 B.1 边字段语义。
3. 新增负例覆盖 `ACTIVE(1)`、`PENDING(2)`、`SUSPENDED(3)`、`EXPIRED(4)`、`REVOKED(5)`：未选中的真实边携带 `closed_present=1`、`closed_version=version` 时，即使 `expected_commit` 按修改后数组重算，也必须被拒绝。
4. 每个非关闭状态另设正向控制：同一状态不带 closed 字段时必须通过，排除负例仅因测试配置本身不成立而失败。

实测成员电路约束数由 R3 的 `1853 / 3221` 更新为 `1855 / 3225`（每条真实边新增 2 个 R1CS 约束）。

---

## 1. 执行环境与依赖审计（任务 A）

### 1.1 工具链

```text
cargo 1.98.1 (797e8a9bc 2026-08-05)
rustc 1.98.1 (48a229cea 2026-09-01)
执行方式：cargo test --offline
```

### 1.2 实验 crate 直接依赖

由 `cargo tree --offline --depth 1` 实测：

```text
p2-5-1-b3-groth16-spike v0.1.0
├── ark-bls12-381 v0.5.0
├── ark-crypto-primitives v0.5.0
├── ark-ff v0.5.0
├── ark-groth16 v0.5.0
├── ark-r1cs-std v0.5.0
├── ark-relations v0.5.1
├── ark-serialize v0.5.0
├── ark-snark v0.5.1
├── ark-std v0.5.0
└── sha2 v0.10.9
```

仓库既有 Groth16/Arkworks 主线使用同一主版本族：`ark-bls12-381/ark-ff/ark-r1cs-std/ark-crypto-primitives/ark-groth16 = 0.5.0`；`ark-relations` 与 `ark-snark` 在该 0.5 系列解析到补丁版本 `0.5.1`。没有为通过测试升级或替换冻结依赖。

### 1.3 B.1 参考生成器与 Poseidon 参数核对

B.1 §4 锁定的参考生成器位于仓库外：

```text
D:\Research\_b1_poseidon_vec\src\main.rs
D:\Research\_b1_poseidon_vec\Cargo.toml
```

实测 SHA-256 与 B.1 报告固定值一致：

```text
Cargo.toml : ee589703247c490131587f681057fe9681df705786cd8dcff2541d06deac19b1
src/main.rs: ca57d6fd5c9b6d40ba6f2be6b08b1b05b8eeac7184dfc72abcc7ed943eedc454
```

参数与调用模式：

```text
field          = ark_bls12_381::Fr
rate           = 2
capacity       = 1
full_rounds    = 8
partial_rounds = 57
alpha          = 17
skip_matrices  = 0
ARK/MDS        = find_poseidon_ark_and_mds::<Fr>(...)
native call    = PoseidonSponge::absorb(all_inputs_in_order) -> squeeze_native_field_elements(1)[0]
gadget call    = PoseidonSpongeVar::absorb(all_values_in_order) -> squeeze_field_elements(1)[0]
```

本阶段没有修改 B.1 的 Poseidon 参数、字段顺序、DOMAIN、ID 映射或 TV1–TV9。

### 1.4 TV1 edge-set 数组父字段的只读核对

首次实现 `edge_set_commit` native helper 时，我们误把 B.1 状态账户 TV1 的 `parent_allocation_id = root/agent-A` 用作 edge-set 数组父字段，导致 native 输出与 B.1 公布的 TV1 edge-set commit 不一致。随后按 B.1 锁定的参考生成器核对，发现其 TV1 调用为：

```rust
let base_edge_inputs = edge_inputs(base.id, &base_edges);
```

即 edge-set 数组父字段是该账户自身的 `allocation_id`：

```text
root/agent-A/child-B
```

在核对生成器 SHA-256 与 B.1 固定值一致后，只修正了本 spike 的 native helper；B.1 文档和冻结契约未改动。修正后 TV1 state、edge-set、allocation-state 三项 native 输出全部匹配 B.1。

结论：当前工程依赖与 B.1 参考生成器在参数、absorb 顺序和 squeeze 次数上兼容；native/gadget 可复现 B.1 TV1。没有触发“依赖不兼容必须停止”的条件。

---

## 2. Poseidon 承诺 Gadget 验证（任务 B）

### 2.1 实现方式

实验 crate 新增：

```text
src/lib.rs
src/native.rs
src/circuit.rs
tests/poseidon_conformance.rs
tests/range_constraints.rs
tests/edge_membership.rs
```

`CommitmentCircuit` 将期望承诺作为公开输入，将 Poseidon 原像作为私有 witness，电路中重算承诺并 `enforce_equal`。测试通过 `ConstraintSystem::is_satisfied()` 真实检查 R1CS 可满足性，而不是只测试 native 哈希函数。

边界说明：`allocation_state_commitment_circuit()` 先用 native 函数计算 `account.commit()` 与 `edge_set.commit()`，再把结果作为 witness 传入外层五输入 Poseidon。因此 1211 约束只说明外层承诺 gadget 与预期值一致，不代表 R1CS 已经证明这两个中间值分别来自账户状态与边数组。完整组合约束留待后续关系集成阶段。

### 2.2 TV1 结果

| 承诺 | native 与 B.1 | gadget 正例 | 错误公开承诺 |
|---|---|---|---|
| `state_commit_i`（15 输入） | 通过 TV1 | `is_satisfied()=true` | `is_satisfied()=false` |
| `edge_set_commit_i`（10 输入，count=1） | 通过 TV1 | `is_satisfied()=true` | `is_satisfied()=false` |
| `allocation_state_commit_i`（5 输入） | 通过 TV1 | `is_satisfied()=true` | `is_satisfied()=false` |

B.1 TV1 state 十进制输入序列也被测试逐项断言，15 个输入与 B.1 报告一致。

### 2.3 实测约束数

| Poseidon 输入数 | 实测 R1CS 约束数 | 用途 |
|---:|---:|---|
| 2 | 401 | 估算上界参考；非本阶段冻结参数 |
| 4 | 806 | `H_node(domain, d, left, right)` / 空子树哈希 4 输入 |
| 7 | 1616 | `H_leaf(domain, tree_id, hash_suite, schema, key, asc, version)` |
| 10 | 2021 | B.1 TV1 `edge_set_commit_i`（count=1） |
| 15 | 3236 | B.1 `state_commit_i`；亦对应 5 个账户的 3n `update_commit` 形状 |

TV1 专项实测：

```text
TV1_STATE_COMMIT_CONSTRAINTS=3236
TV1_EDGE_SET_COMMIT_CONSTRAINTS=2021
TV1_ALLOCATION_STATE_COMMIT_CONSTRAINTS=1211
```

这些数值包含测试电路中公开期望值、私有 witness 变量及 Poseidon gadget 自身约束；生产电路若改变 witness 分配或复用方式，数值可能变化。

---

## 3. u64 范围与 checked subtraction（任务 C）

### 3.1 实现

`enforce_u64_range_for_var` 分配 64 个 Boolean limb，强制：

```text
Σ_{i=0..63} bit_i * 2^i = value
```

每个 Boolean 由 Arkworks 强制 0/1，因此 `Fr::from(u64)` 只被视为编码，不能绕过范围证明。

`sub_with_borrow_gadget` 使用 64 位逐位借位关系：

```text
a_i + 2 * borrow_{i+1} = b_i + borrow_i + diff_i
```

最终 borrow 必须为 0 才算 checked subtraction；没有依赖域上的 wraparound。R1 修正后还显式约束 `borrow_vars[0] = false`，排除伪造初始借位链使错误差值满足逐位方程的情况。

适用范围：本原型的 `a`、`b` 是 Rust `u64` 固定操作数，并通过 `Boolean::new_constant` 进入电路；它不是两个受范围约束的私有 `FpVar` 输入之间的通用减法 gadget，尚不能直接作为预算 witness 算术使用。通用变量操作数版本留待后续整数 gadget 阶段。

### 3.2 测试与约束数

| 场景 | 结果 | 约束数 |
|---|---|---:|
| 范围 `0` | 通过 | 65 |
| 范围 `1` | 通过 | 65 |
| 范围 `u64::MAX` | 通过 | 65 |
| 超出 u64 的域元素 | 拒绝 | — |
| 错误 bit decomposition | 拒绝 | — |
| checked `10 - 3` | 通过 | 195 |
| checked `0 - 0` | 通过 | 195 |
| checked `u64::MAX - u64::MAX` | 通过 | 195 |
| checked `u64::MAX - 1` | 通过 | 195 |
| checked `0 - 1` 下溢 | 拒绝 | — |
| 声称 `0 - 1 = u64::MAX` 的域回绕 | 拒绝 | — |
| 伪造 `borrow[0..3]=[1,1,1]` 声称 `5 - 3 = 1` | 拒绝 | — |

结论：本 spike 的 u64 range gadget 能区分合法 u64 编码、非法域元素与错误分解；固定操作数 checked subtraction 原型能区分非负差值、下溢、域回绕声称与伪造初始借位链。没有声称通用变量操作数减法、通用大整数算术或溢出安全证明。

---

## 4. 路径边成员关系 Gadget（任务 D）

### 4.1 实现边界

`EdgeMembershipCircuit<SLOTS, COUNT>` 依据 B.3.0.2 / B.3.0.3 实现：

- `SLOTS` 固定 one-hot selector 与真实行标记的形状；
- `COUNT` 是实际 B.1 `edge_set_commit` 输入数量；
- 每个 `(SLOTS, COUNT)` 是独立 R1CS 形状；
- 逻辑七字段中的 `parent_id` 是 B.1 数组级父账户字段，不加入每条边的六项 Poseidon 输入；
- 路径边字段不是独立 witness，而是由 `sel_{i,j} * ES[j].field` 在所选行上展开；
- 每个边字段只分配一次 R1CS witness；Poseidon `edge_set_commit` 重算直接复用成员选择阶段已有的 `FpVar` / `Boolean`，不再从 `self.edges` 重新分配第二组 witness。因此 Cmt-2 与 Path-8 在 R1CS 结构上引用同一份 ES 数组。

实现的约束覆盖：

```text
Cmt-7a  0 <= j_i < count
Cmt-7b  sel_j ∈ {0,1} 且 Σ sel_j = 1
Cmt-7b1 Σ j * sel_j = j_i
Cmt-7c  is_real_j = 1 iff j < count；sel_j <= is_real_j
Cmt-7d  ER 六字段由选择器从 ES 行展开，parent_id 使用数组级字段
Cmt-7e  array_parent_id == expected_parent_id
Cmt-7f  selected_child_id == expected_child_id
Cmt-2   对 0..COUNT 每条真实边约束 status ∈ {1..6}
Cmt-2   closed_present == 1 iff status == CLOSED_RECLAIMED，仅约束 0..COUNT 真实边；padding 行不参与
Cmt-7g  selected_status ∈ {1..6}（由完整数组检查蕴含，保留为显式冗余）
Cmt-2   用同一前 COUNT 行重算 edge_set_commit
```

另实现 B.1 可选字段规则：`closed_present=0 => closed_version=0`；`status=CLOSED_RECLAIMED(6)` 时要求 `closed_present=1` 且 `closed_version=version`；`status != CLOSED_RECLAIMED(6)` 时强制 `closed_present=0`，因此非关闭真实边不能携带 closed 字段。

### 4.2 正向与负向测试

| 测试 | 结果 |
|---|---|
| count=1 合法成员 | 通过 |
| count=2 合法成员 | 通过 |
| 越界索引 | 拒绝 |
| 多个 selector 为 1 | 拒绝 |
| 无 selector 为 1 | 拒绝 |
| 选中 padding selector 槽 | 拒绝 |
| 边 version 被替换且承诺未同步 | 拒绝 |
| 数组级 parent ID 不匹配 | 拒绝 |
| selected child ID 不匹配 | 拒绝 |
| 使用另一份边数组的承诺 | 拒绝 |
| 未选中边 `status=7`，承诺按修改后数组重算 | 拒绝 |
| 未选中真实边 `CLOSED_RECLAIMED` 且 `closed_version != version`，承诺重算 | 拒绝 |
| 未选中真实边为非关闭状态但携带 `closed_present=1`、`closed_version=version`，承诺重算（覆盖 `ACTIVE/PENDING/SUSPENDED/EXPIRED/REVOKED`） | 拒绝 |

R1 修正说明：初版实现虽然从同一个 Rust `Edge` 对象赋值，却在 R1CS 中为成员选择和 Poseidon 承诺重算各分配了一组独立 witness；正常测试无法暴露该缺口，因为两组值相同。R1 已删除第二组 witness 分配，承诺输入直接复用成员阶段的 `FpVar` / `Boolean`。这一修复是结构性约束绑定，不是仅靠测试夹具保证；该结论仅适用于本实验电路，不等价于完整 P2.5.1 电路已排除所有双数组问题。

R2 修正说明：第二轮审查发现状态枚举白名单原先只作用于 `selected_status`，未覆盖未选中但同样进入 `edge_set_commit` 的真实边。R2 已对 `0..COUNT` 每条真实边施加白名单；新增负例使用修改后数组重算承诺，因此失败只能归因于完整数组枚举约束，而不是 stale commitment。

R3 修正说明：第三轮审查指出可选字段语义循环原先用 `0..SLOTS`，会把 padding 行当作 `status=0` 的真实边解释。R3 已将该循环限制为 `0..COUNT`，padding 行仅保留为固定 selector 占位。由于原 padding 约束在 Arkworks 0.5 下是常量-only、未进入 R1CS，实测约束数不变；但显式分离后不再依赖常量约束优化行为。count=1 与 count=2 合法成员测试均通过。

R4 修正说明：第四轮审查指出 R3 只约束了 `CLOSED_RECLAIMED => closed_present=1`，缺少反向关系。R4 已在真实边循环中新增 `(1 - is_closed_reclaimed) * closed_present = 0`，从而约束 `status != CLOSED_RECLAIMED => closed_present=0`。新增负例使用修改后数组重算承诺，并为每个非关闭状态设置不带 closed 字段的正向控制；失败只能归因于 closed 字段双向绑定。

### 4.3 公开输入接口边界（spike 测试接口）

本独立 gadget 将以下三项作为公开输入：

```text
expected_commit
expected_parent_id
expected_child_id
```

这只是为了让独立成员关系电路可被单独测试的接口，**不属于 B.3.0 冻结的正式 `x_pub`**。B.3.0 中 `PathAccounts` 及其账户 ID 属于私有 witness，公开输入并不包含逐条路径账户 ID；不能把本 spike 的测试接口原样搬入最终隐私证明。

后续组合电路时必须满足：

1. 父子账户 ID 由私有路径 witness 提供，并分别与账户状态承诺、SMT key 和路径关系绑定；
2. 内部 `edge_set_commit` 通过 allocation-state commitment 关系绑定，不作为正式公开输入额外暴露；
3. 验证者应按 B.3.0 已冻结的公开输入集合检查旧/新状态根、承诺与锚点绑定，不直接接收逐条路径账户 ID；
4. 本 spike 中的三项公开输入仅用于隔离验证 R1CS 关系，不声称已满足 B.3.0 的隐私视图。

---

## 5. 变长边数组与固定电路形状（任务 E）

B.1 `edge_set_commit` 的 Poseidon 输入数量随 `count` 改变：

```text
4 + 6 * count
```

Groth16 R1CS 需要在 setup 时固定形状。本阶段比较结果：

| 方案 | 本阶段结论 |
|---|---|
| 每个实际 count 生成独立电路实例 | 已实现 count=1 / count=2；语义最简单，必须分别生成/管理 VK/PK |
| 固定最大边数并把 padding 行直接送入 Poseidon | 禁止；会改变 B.1 承诺结果 |
| 固定最大边数 + 受约束的条件吸收/选择 | 未在本 spike 实现；需要额外 gadget，尚无实测约束数 |
| 固定 selector slots + 按 count 排除 Poseidon 输入 | 本 spike 成员关系部分采用：padding 只作为 selector 槽，不进入 Poseidon；但 Poseidon 输入数仍随 count 改变，因此整体 R1CS 形状仍按 count 分实例 |

实测：

```text
MEMBERSHIP_COUNT_1_CONSTRAINTS=1855
MEMBERSHIP_COUNT_2_CONSTRAINTS=3225
```

含义：

- count=1 与 count=2 的成员+承诺电路形状不同，不能共用同一 Groth16 VK/PK；
- padding 行没有被追加到 Poseidon 输入，因此没有伪造 B.1 承诺；
- `MAX_CHILD_EDGES` 仍未冻结；本实验只验证 count=1/2，不选择协议上限；
- 未运行 Groth16 setup、prove 或 verify，因此没有 keygen/prove 时间或 key 大小数据。

---

## 6. SMT 与批量更新约束拆解（任务 F）

本节只做后续编码用的拆解和成本模型，不实现完整 SMT 或批量更新。

### 6.1 关系拆解

```text
1. 255 位 key 路径
   bits_255(key_i) 必须是 255 位布尔向量，并绑定到 leaf.key。

2. leaf hash
   old_leaf_i = Poseidon(DOMAIN_TREE_LEAF, tree_id, hash_suite_id,
                        schema_version, key_i, old_asc_i, old_version_i)
   new_leaf_i = 同一函数使用 new_asc_i / new_version_i。

3. node hash
   node_d = Poseidon(DOMAIN_TREE_NODE, d, left_child, right_child)
   d = 0 为根，内部父节点 d ∈ [0, 254]。

4. 旧根重建
   对每个路径账户从 old_leaf_i 沿 255 位路径向上逐层 H_node 到 R_state。
   sibling 为私有 witness；每层必须由父节点哈希绑定。

5. 新根重建
   对每个更新账户从 new_leaf_i 向上重建；未触及 sibling 复用旧 sibling。

6. 空 sibling
   使用 E_D = Poseidon(DOMAIN_TREE_EMPTY, tree_id, hash_suite_id, schema_version)
   且 E_d = H_node(d, E_{d+1}, E_{d+1})，d 从 254 到 0。
   不得把 E_d 写成 H_node(d+1, ...)。

7. sibling 递归重算
   若当前子树在 Updates 内，子节点使用新哈希；否则直接复用旧 sibling。
   必须按 deepest-first 顺序处理 touched prefixes，避免同一个节点被两次不同重算。

8. Set(Updates)=Set(PathAccounts)
   需约束账户 key 两两不同、Updates key 集合等于路径账户 key 集合。
   本 spike 未实现该集合相等 gadget。

9. update_commit 重算
   按 B.2.2 的 canonical 序列对所有 (key, old_leaf, new_leaf) 重算 Poseidon，
   并绑定到公开 update_commit。不能只依赖签名锚点或自然语言相等。
```

### 6.2 初步成本模型

仅使用本阶段实测 Poseidon 数值：

```text
H_node 4 输入      ≈ 806  约束/次
H_leaf 7 输入      ≈ 1616 约束/次
B.1 state 15 输入  ≈ 3236 约束/次
```

**未加共享前缀优化、单账户完整路径**：

```text
旧根 node hash：255 × 806 = 205,530
新根 node hash：255 × 806 = 205,530
old/new leaf：2 × 1616 = 3,232
小计：414,292 约束/账户
```

该小计只包括 Poseidon 类操作。尚未计入：

- 255 个 path bit Boolean 约束；
- 每层 left/right 条件选择和 sibling 复用约束；
- 255 位 index/key 绑定；
- old/new leaf 中 asc/version 与账户承诺的绑定；
- `Set(Updates)=Set(PathAccounts)` 排序/集合相等；
- `update_commit` canonical 重算；
- B.3.0 状态承诺、预算关系和路径边成员关系。

因此不能把 `414,292` 解释为完整单账户电路成本，只能解释为一个**下界式的 Poseidon 节点/叶哈希工作量估计**。

**多账户批量更新**：

令 `T_old` 为旧树中需要重算的 touched prefix 数，`T_new` 为新树中需要重算的 touched prefix 数。在共享前缀优化存在时：

```text
node hash 成本 ≈ (T_old + T_new) × 806
leaf hash 成本 ≈ 2h × 1616
```

其中 `h = |PathAccounts|`。最坏情况下若所有账户路径完全不共享，则 `T_old + T_new` 接近 `2h × 255`；若共享根附近前缀，则显著下降。当前没有实现批量更新电路，因此 `T_old`、`T_new` 只是模型变量，不是测量结果。

**update_commit**：

B.2.2 的序列为每个账户 3 个 Fr（key、old_leaf、new_leaf），因此 `h` 个账户对应 `3h` 个 Poseidon 输入。可直接套用本阶段已测点：

```text
h=1 → 3 输入（未直接测 3，只能在 2 与 4 输入结果之间插值）
h=5 → 15 输入 → 实测 3236 约束
```

对其他 h 不应线性外推；Poseidon 约束数在 rate=2 下呈现分段结构，应以实际 synthesis 测量为准。

### 6.3 成本模型的边界

上述模型不是性能声明：

- 没有运行 Groth16 keygen/prove/verify；
- 没有测量 proving key / verifying key 大小；
- 没有比较 PLONK/Halo2；
- 没有声称生产可部署、性能优势或形式化 soundness；
- 没有实现 255 层 SMT 或批量更新电路；
- 没有冻结 `MAX_CHILD_EDGES` 或路径深度上限之外的协议参数。

---

## 7. 验收结果

### 7.1 自动化结果

```text
cargo fmt --check                    OK
cargo test --offline -- --nocapture  28 passed / 0 failed
```

分项：

```text
edge_membership.rs      13 passed / 0 failed
poseidon_conformance.rs  7 passed / 0 failed
range_constraints.rs     8 passed / 0 failed
```

Arkworks 在 `is_satisfied()` 时输出 `Constraint trace requires enabling ConstraintLayer` 提示；这是 trace 未启用的提示，不影响断言结果。

### 7.2 任务 A–F 对应结果

| 任务 | 结果 |
|---|---|
| A 依赖与 Poseidon 兼容性审计 | 通过；TV1 可复现，无需改 B.1 |
| B Poseidon 承诺 Gadget | 通过；state/edge/allocation TV1 与错误公开输入均验证 |
| C u64 范围约束 | 通过；边界值、越界、错误分解、下溢、域回绕与伪造初始借位均已测试；固定操作数原型边界已注明 |
| D 路径边成员关系 | 通过；正向与全部负向测试（含未选中边非法枚举、可选字段非法、非关闭状态携带 closed 字段）均符合预期；承诺与成员数组复用同一组 R1CS witness；完整数组 status 白名单、真实边/padding 语义分离与 closed 字段双向绑定均已约束 |
| E count=1/2 变长边数组 | 已验证；padding 未进入 Poseidon；shape 仍按 count 分实例 |
| F SMT/批量更新拆解与成本模型 | 已给出；未实测完整 SMT，未伪造性能结果 |

### 7.3 明确未做

- 未实现完整 255 层 SMT；
- 未实现 BatchUpdateRoot；
- 未实现 `Set(Updates)=Set(PathAccounts)`；
- 未实现 `update_commit` canonical 重算；
- 未实现预算守恒与消费节点范围约束；
- 未运行 Groth16 setup/prove/verify；
- 未测量证明时间、验证时间、proof/key 大小；
- 未引入递归 SNARK；
- 未修改 B.1、B.2、B.2.1、B.2.2、B.2.2.1 或 B.3.0 冻结接口；
- 未修改 O2、PLONK、Halo2 冻结实现；
- 未进入 B.3.2 或后续阶段。

### 7.4 决策边界

本阶段结论是：

```text
Arkworks 0.5 Poseidon native/gadget、u64 范围、基础 checked subtraction
与小型路径边成员关系 gadget 在冻结接口下可正确实现，并获得真实约束数。
```

该结论只支持进入后续阶段的工程可行性判断，不支持以下声明：

```text
完整 P2.5.1 关系已 sound
已实现零知识/匿名性/抗关联性
完整 SMT 与批量更新电路成本已被实测
已获得生产级性能优势
Groth16 proof 已生成或验证成功
```

---

## 8. 最终状态

```text
P2_5_1_B_3_1_1_R4 = READY_FOR_INDEPENDENT_REVIEW
```

提交后停止，等待独立审查；不自动进入下一阶段。
