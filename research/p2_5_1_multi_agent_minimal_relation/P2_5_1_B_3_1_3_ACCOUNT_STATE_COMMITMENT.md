# P2_5_1_B_3_1_3_ACCOUNT_STATE_COMMITMENT

| 项 | 内容 |
|---|---|
| 阶段 | P2.5.1-B.3.1.3 — Single Account State Commitment Circuit |
| 基线提交 | `9814cc571dce1e4dac1c43baa139e61e8c3eea8a` |
| 基线分支 | `p2-5-1-b-3-1-2-u64-witness-gadgets` |
| 新分支 | `p2-5-1-b-3-1-3-account-state-commitment` |
| worktree | `D:\Research\online-agent-budget-lab-p2-5-1-b-3-1-3-account-state-commitment` |
| 实验 crate | `experiments/p2_5_1_b3_groth16_spike/` |
| 状态 | `P2_5_1_B_3_1_3 = READY_FOR_INDEPENDENT_REVIEW` |

## 1. 阶段目标

B.3.1.2 已提供通用私有 u64 算术基础。本阶段把 B.1 冻结的 15 输入账户状态承诺与字段语义组合进同一个 R1CS 电路：

```text
state_commit_i =
    Poseidon(
        DOMAIN_STATE_ACCOUNT,
        schema_version,
        allocation_id,
        parent_present,
        parent_allocation_id,
        A, C, D, L, Q, F, R,
        version, epoch, status
    )
```

本阶段电路证明的是：

1. 15 个输入严格按 B.1 顺序进入 Poseidon；
2. 9 个 u64 字段均为合法私有 u64 witness；
3. parent 可选字段满足 B.1 编码；
4. 账户 status 属于 `{ACTIVE, FROZEN, CLOSED}`；
5. Poseidon 输出等于唯一公开输入 `expected_state_commit`。

本阶段不证明预算守恒、账户关系、消费金额余额关系或任何路径/边集合关系。

## 2. 专用账户状态 Witness

新增结构：

```rust
pub struct AccountStateCommitmentCircuit {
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

    pub expected_commit: Scalar,
}
```

语义边界：

- `allocation_id_fr` 与 `parent_allocation_id_fr` 是宿主按 B.1 `hash_to_fr` 映射后的 Fr；
- `parent_present` 是 Boolean witness；
- 金额、`version`、`epoch`、`status` 都是私有 `FpVar` witness；
- `expected_commit` 是唯一公开输入。

`state_commitment_circuit(&AccountState, expected)` 保留原调用方式，但返回专用账户状态电路；现有 `poseidon_conformance.rs` 的 TV1 state 测试现在实际调用该专用电路，而不再是通用 `CommitmentCircuit`。

## 3. R1CS 构造

### 3.1 私有 witness 分配

`generate_constraints()` 中，每个字段通过 `FpVar::new_witness` 或 `Boolean::new_witness` 分配。没有调用 `AccountState::poseidon_inputs()` 生成 15 个 native Fr 后直接交给通用承诺电路。

所有被范围检查的字段变量，都是后续 Poseidon 输入列表直接复用的同一 R1CS 变量；范围检查只传入该变量的 clone，不分配第二组同值 witness。

### 3.2 9 个 u64 范围约束

以下字段复用 B.3.1.2 已审查通过的 `enforce_u64_range_for_var`：

```text
A, C, D, L, Q, F, R, version, epoch
```

每个字段满足：

```text
0 <= x < 2^64
```

范围 gadget 预期组成部分为 `9 × 65 = 585`，但这只是范围 gadget 组成，不是整个账户电路总约束数。

### 3.3 parent 可选字段

约束公式：

```text
(1 - parent_present) * parent_allocation_id = 0
```

其中 `parent_present` 是 Boolean witness。

- `parent_present = 1`：父账户 ID 正常进入 Poseidon；
- `parent_present = 0`：父账户 ID 必须为 0；
- 该规则在 R1CS 中强制，不依赖 Rust helper 把空父 ID 置零。

### 3.4 账户状态枚举

账户状态约束：

```text
status ∈ {1, 2, 3}
```

实现为多项式零化：

```text
(status - 1) * (status - 2) * (status - 3) = 0
```

这是账户状态白名单，不复用边状态的 `{1,2,3,4,5,6}` 白名单。

### 3.5 B.1 15 输入顺序

Poseidon 输入严格为：

| 位置 | 输入 | 类型 |
|---:|---|---|
| 0 | `DOMAIN_STATE_ACCOUNT` | 固定常量 |
| 1 | `schema_version = 1` | 固定常量 |
| 2 | `allocation_id` | 私有 Fr witness |
| 3 | `parent_present` | Boolean witness |
| 4 | `parent_allocation_id` | 私有 Fr witness |
| 5 | `A` | 私有 u64 witness |
| 6 | `C` | 私有 u64 witness |
| 7 | `D` | 私有 u64 witness |
| 8 | `L` | 私有 u64 witness |
| 9 | `Q` | 私有 u64 witness |
| 10 | `F` | 私有 u64 witness |
| 11 | `R` | 私有 u64 witness |
| 12 | `version` | 私有 u64 witness |
| 13 | `epoch` | 私有 u64 witness |
| 14 | `status` | 私有枚举 witness |

继续使用冻结的 `poseidon_parameters()` 与 `poseidon_hash_var(...)`；未改变域分隔、吸收顺序或 squeeze 次数。

最终约束：

```text
computed_commit.enforce_equal(&expected_state_commit)
```

## 4. 测试覆盖

新增 `tests/account_state_commitment.rs`。

### 4.1 TV1

TV1 输入：

```text
allocation_id = root/agent-A/child-B
parent_id     = root/agent-A
A=100, C=30, D=10, L=50, Q=20, F=15, R=5
version=12, epoch=1000, status=ACTIVE(1)
```

期望承诺：

```text
DEC = 18912840317538739577424479416131682824097310760032223732903286481774386327848
HEX = 0x29d049cc53ed264d81d89e42cdb92b0e859f8f13639a6f2c0a85305a2f27b128
```

验证：

- native TV1 == B.1 TV1；
- 正确 R1CS witness 满足；
- 错误公开承诺拒绝。

### 4.2 B.1 差异向量

| 向量 | 修改 | 冻结 HEX |
|---|---|---|
| TV2 | `A=30, C=100` | `0x6690916c8c1b76d829e765fad0f5aa595a390d89bd1504cdaa2162d9777b5b74` |
| TV4 | `allocation_id=root/agent-A/child-C` | `0x675ab62b42a3dea56db7e34d9533eab366ea1c4bbf2af40190626241167df595` |
| TV5 | `parent_id=root/agent-Z` | `0x2d46886706c0e985381d7ecfeb9ceaf8c34d35d3de687a7f84dda6389786624e` |
| TV6 | `Q=21, F=14` | `0x7330de5a1abd8f5468962dc80ba50ab94683a61bf7307ba34d568efdaa06fa83` |
| TV7 | `version=13` | `0x64ac8250683181ba7a59d644a61b684a4ff1e4d3d85d6971a00f6eb40f8c2c83` |
| TV8 | `status=FROZEN(2)` | `0x20c30d6b9ff681bdf635b39cb5af3df28c5f94f56135b5d242347d683039a69f` |

每个向量均验证：

1. native 输出等于 B.1 冻结值；
2. 承诺不同于 TV1；
3. 修改后 witness + 修改后承诺通过；
4. 修改后 witness + TV1 承诺失败。

TV3 未作为正常电路输入测试，因为 domain 是冻结常量，不允许证明者修改。

### 4.3 parent 语义

正例：

- `parent_present=true`，合法父账户 ID；
- `parent_present=false`，父账户 ID 为 0。

负例：

- `parent_present=false`，父账户 ID 非 0。

负例使用修改后 witness 重新计算的 Poseidon 承诺，失败来自 parent 约束，而非 stale commitment。

### 4.4 status 枚举

正例：`ACTIVE(1)`、`FROZEN(2)`、`CLOSED(3)`。

负例：`status=0`、`status=4`。

非法状态测试使用对应输入重新计算的 Poseidon 承诺。

### 4.5 u64 范围集成

对 9 个字段逐一验证：

- 正常 u64 witness 通过；
- 超过 `u64::MAX` 的 Fr witness 拒绝；
- 越界负例使用重新计算的承诺，失败来自范围约束。

### 4.6 公开输入边界

使用 `ConstraintSystem::num_instance_variables()` 检查：

```text
num_instance_variables = 2
```

对应 Arkworks 隐含常量 1 加唯一公开输入 `expected_state_commit`。账户 ID、父账户 ID、金额、版本、epoch、状态均未作为公开输入。

## 5. 实测结果

```text
cargo fmt --check                    OK
cargo test --offline -- --nocapture  43 passed / 0 failed
```

分项：

```text
account_state_commitment.rs  6 passed / 0 failed
edge_membership.rs          13 passed / 0 failed
integer_witness_gadgets.rs   9 passed / 0 failed
poseidon_conformance.rs      7 passed / 0 failed
range_constraints.rs         8 passed / 0 failed
```

专用账户状态电路实测总约束数：

```text
ACCOUNT_TV1_CONSTRAINTS=3422
```

TV2/TV4–TV8 与 9 个字段范围正例的电路形状相同，均为 3422 约束。

组成说明：

- 9 个 u64 range gadget：每个 65 约束，组成上共 585；
- parent Boolean witness 与可选字段约束；
- 账户状态枚举多项式约束；
- Poseidon 15 输入 gadget 与 typed witness 分配。

不能把旧 `poseidon_conformance.rs` 中通用 15 输入 Poseidon 测试的 `3236` 约束与本阶段 `585` 直接相加来冒充实测总数。两种电路的 witness 布局不同：旧测试为 15 个独立 Fr witness；本阶段有固定常量输入、Boolean witness 和已受范围约束的 FpVar 输入，Arkworks 在常量/线性表达上的处理会改变实际计数。本阶段以 `ConstraintSystem::num_constraints()` 的 `3422` 为准。

`poseidon_conformance.rs` 的 TV1 state 测试现在打印 `TV1_STATE_COMMIT_CONSTRAINTS=3422`，说明它已实际执行专用 typed account circuit；其中通用 15 输入 Poseidon 形状测试仍打印 `POSEIDON_INPUTS_15_CONSTRAINTS=3236`，两者用途不同。

Arkworks 在 `is_satisfied()` 时输出 `Constraint trace requires enabling ConstraintLayer` 提示；这是 trace 未启用的提示，不影响断言结果。

## 6. 宿主与信任边界

`allocation_id` 与 `parent_allocation_id` 的 SHA256-to-Fr 映射仍在宿主侧完成。电路承诺的是映射后的 Fr，不证明原始 UTF-8 字符串与哈希映射之间的关系。

本阶段证明的是：

```text
某组私有账户字段按 B.1 编码正确计算出某个状态承诺
```

本阶段不证明：

```text
这些字段满足预算守恒
账户余额关系正确
消费金额合法
edge_set_commit 正确
allocation_state_commit 完整组合正确
SMT membership 或 BatchUpdateRoot 正确
Groth16 proof 已生成或验证
零知识、匿名性、抗关联性或生产性能优势
```

## 7. 最终状态

```text
P2_5_1_B_3_1_3 = READY_FOR_INDEPENDENT_REVIEW
```

完成后停止，等待独立审查；不自动进入 B.3.1.4。
