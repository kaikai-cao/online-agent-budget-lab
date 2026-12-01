# P2_5_1_B_3_1_2_U64_WITNESS_GADGETS

| 项 | 内容 |
|---|---|
| 阶段 | P2.5.1-B.3.1.2 — Generic u64 Witness Integer Gadgets |
| 基线提交 | `65a8962d9a483ae26e8d76ddf4c1b45437ebbc17` |
| 基线分支 | `p2-5-1-b-3-1-1-review-fixes-r4` |
| 新分支 | `p2-5-1-b-3-1-2-u64-witness-gadgets` |
| worktree | `D:\Research\online-agent-budget-lab-p2-5-1-b-3-1-2-u64-witness-gadgets` |
| 实验 crate | `experiments/p2_5_1_b3_groth16_spike/` |
| 状态 | `P2_5_1_B_3_1_2 = READY_FOR_INDEPENDENT_REVIEW` |

## 1. 目标与边界

B.3.1.1 已验证固定操作数减法原型、u64 范围 gadget 与路径边成员关系，但其 checked subtraction 的 `a` / `b` 是 Rust `u64` 固定操作数，经 `Boolean::new_constant` 进入电路。它只能证明原型算术关系，不能代表证明者提供的私有余额之间的运算。

本阶段在已验证的 u64 range gadget 基础上，新增真正接受私有 `FpVar<Fr>` 操作数的整数 gadget：

1. 通用范围约束：复用 `enforce_u64_range_for_var`。
2. 通用 checked subtraction：证明 `a >= b`、`d = a - b`，无下溢、无 Fr 模回绕。
3. 通用 checked addition：证明 `s = a + b`，无 u64 上溢、无 Fr 模回绕。
4. 正值约束：证明私有 `x > 0`，而非仅依赖宿主输入检查。

本阶段只做通用整数 gadget，不实现完整预算账户状态转换，不实现 `A = D + L + Q + F + R`，不实现完整消费路径，不运行完整 Groth16 setup/prove/verify，不修改 Cargo 依赖。

## 2. 依赖与冻结边界

实验 crate 继续锁定 Arkworks 0.5 系列：

```text
ark-bls12-381          0.5.0
ark-crypto-primitives  0.5.0
ark-ff                 0.5.0
ark-groth16            0.5.0
ark-r1cs-std           0.5.0
ark-relations          0.5.1
ark-serialize          0.5.0
ark-snark              0.5.1
ark-std                0.5.0
sha2                   0.10.9
```

本阶段未修改 B.1、B.2、B.2.1、B.2.2、B.2.2.1、B.3.0、B.3.1.1 的冻结语义与报告。`circuit.rs` 中的 B.3.1.1 既有 gadget 行为保持不变；本阶段只添加通用 gadget 及模块注释。O2、PLONK、Halo2 冻结实现未改。

## 3. 实现关系

### 3.1 通用 u64 范围约束

直接复用 B.3.1.1 已验证的 `enforce_u64_range_for_var(cs, value_var, bits_override)`。

对私有 `FpVar` 输入分配 64 个 Boolean bit，并强制：

```text
Σ_{i=0..63} bit_i * 2^i = value_var
```

因此 `Fr::from(u64)` 只被视为编码；是否属于合法 u64 必须由该重组约束证明。

### 3.2 通用 checked subtraction

函数：

```rust
pub fn sub_u64_var(
    cs: ConstraintSystemRef<Scalar>,
    a: FpVar<Scalar>,
    b: FpVar<Scalar>,
    diff_override: Option<u64>,
    borrow_override: Option<[bool; 65]>,
) -> Result<FpVar<Scalar>, SynthesisError>
```

约束关系：

```text
range(a), range(b), range(d)

borrow[0]  = 0
borrow[64] = 0

for i in 0..64:
    a_i + 2*borrow[i+1] = b_i + borrow[i] + d_i
```

`d` 是电路内分配的私有 `FpVar`，不是宿主可信返回值。初始借位与最终借位均为 0，因此 `a >= b` 和下溢拒绝都在 R1CS 内闭合。

### 3.3 通用 checked addition

函数：

```rust
pub fn add_u64_var(
    cs: ConstraintSystemRef<Scalar>,
    a: FpVar<Scalar>,
    b: FpVar<Scalar>,
    sum_override: Option<u64>,
    carry_override: Option<[bool; 65]>,
) -> Result<FpVar<Scalar>, SynthesisError>
```

约束关系：

```text
range(a), range(b), range(s)

carry[0]  = 0
carry[64] = 0

for i in 0..64:
    a_i + b_i + carry[i] = s_i + 2*carry[i+1]
```

`carry[64] = 0` 排除 u64 上溢；`range(s)` 排除把 Fr 域元素误当成 u64 结果的做法。

### 3.4 正值约束

函数：

```rust
pub fn enforce_positive_u64_var(
    cs: ConstraintSystemRef<Scalar>,
    x: FpVar<Scalar>,
) -> Result<(), SynthesisError>
```

实现分两步：

```text
range(x)
x * x_inv = 1
```

`x_inv` 是电路内私有 witness。若 `x = 0`，宿主无法提供有效逆元，约束无法满足；非零性由 R1CS 强制，而不是由调用方口头保证。

### 3.5 Witness 所有权边界

本阶段测试电路中的 `a` / `b` / `x` 全部由 `FpVar::new_witness` 分配：

```rust
let a = FpVar::new_witness(cs.clone(), || Ok(Scalar::from(self.a)))?;
let b = FpVar::new_witness(cs.clone(), || Ok(Scalar::from(self.b)))?;
```

`Boolean::new_constant` 只保留在 B.3.1.1 的历史固定操作数原型中，不用于本阶段通用 gadget 的输入操作数。电路中的常量仅包括权重 `2^i`、`0`、`1`、`2` 等固定域元素。

## 4. 测试设计

新增测试文件：

```text
experiments/p2_5_1_b3_groth16_spike/tests/integer_witness_gadgets.rs
```

覆盖场景：

| 类别 | 场景 | 预期 |
|---|---|---|
| 减法正例 | `10 - 3` | 通过 |
| 减法正例 | `0 - 0` | 通过 |
| 减法正例 | `u64::MAX - u64::MAX` | 通过 |
| 减法负例 | `0 - 1` | 拒绝 |
| 减法负例 | 伪造差值 `10 - 3 = 6` | 拒绝 |
| 减法负例 | 伪造初始借位 | 拒绝 |
| 减法负例 | 伪造最终借位 | 拒绝 |
| 加法正例 | `0 + 0` | 通过 |
| 加法正例 | `10 + 3` | 通过 |
| 加法正例 | `u64::MAX + 0` | 通过 |
| 加法负例 | `u64::MAX + 1` | 拒绝 |
| 加法负例 | 伪造结果 `10 + 3 = 12` | 拒绝 |
| 加法负例 | 伪造进位链 | 拒绝 |
| 范围正例 | `0`、`1`、`u64::MAX` 私有 witness | 通过 |
| 范围负例 | 超过 u64 的域元素 | 拒绝 |
| 范围负例 | 错误 bit decomposition | 拒绝 |
| 正值正例 | `1`、`u64::MAX` 私有 witness | 通过 |
| 正值负例 | `0` | 拒绝 |

所有负例测试均由电路约束拒绝；没有把宿主预检查写成电路性质。

## 5. 实测结果

```text
cargo fmt --check                    OK
cargo test --offline -- --nocapture  37 passed / 0 failed
```

分项：

```text
edge_membership.rs          13 passed / 0 failed
integer_witness_gadgets.rs   9 passed / 0 failed
poseidon_conformance.rs      7 passed / 0 failed
range_constraints.rs         8 passed / 0 failed
```

通用 gadget 实测约束数：

```text
GENERIC_RANGE_OK_0_CONSTRAINTS=65
GENERIC_RANGE_OK_1_CONSTRAINTS=65
GENERIC_RANGE_OK_18446744073709551615_CONSTRAINTS=65

GENERIC_SUB_OK_10_3_CONSTRAINTS=326
GENERIC_SUB_OK_0_0_CONSTRAINTS=326
GENERIC_SUB_OK_18446744073709551615_18446744073709551615_CONSTRAINTS=326

GENERIC_ADD_OK_0_0_CONSTRAINTS=326
GENERIC_ADD_OK_10_3_CONSTRAINTS=326
GENERIC_ADD_OK_18446744073709551615_0_CONSTRAINTS=326

GENERIC_POSITIVE_OK_1_CONSTRAINTS=67
GENERIC_POSITIVE_OK_18446744073709551615_CONSTRAINTS=67
```

汇总：

| Gadget | R1CS 约束数 | 组成说明 |
|---|---:|---|
| u64 range（私有 witness） | 65 | 64 个 Boolean witness + 1 个重组等式 |
| 通用 checked subtraction | 326 | a/b/d 三个范围约束 + 65 个 borrow bit + 64 个逐位等式 + 初始/最终借位约束 |
| 通用 checked addition | 326 | a/b/s 三个范围约束 + 65 个 carry bit + 64 个逐位等式 + 初始/最终进位约束 |
| 正值 `x > 0` | 67 | x 范围约束 + 逆元 witness + 1 个乘积等式 |

B.3.1.1 固定操作数 checked subtraction 的历史 195 约束回归测试保持不变；本阶段通用减法的 326 约束包含两个输入操作数的私有范围证明和范围受约束的输出，因此数值不可直接与 195 对比。

Arkworks 在 `is_satisfied()` 时仍输出 `Constraint trace requires enabling ConstraintLayer` 提示；这是 trace 未启用的提示，不影响断言结果。

## 6. 明确未做

- 未实现完整预算账户状态转换；
- 未实现 `A = D + L + Q + F + R`；
- 未实现消费金额 `x` 与账户余额 `F_v` / 祖先 `L_i` 的完整关系；
- 未实现完整消费路径；
- 未运行 Groth16 setup、prove、verify；
- 未测量证明时间、验证时间、proof/key 大小；
- 未修改 Cargo 依赖；
- 未进入 B.3.1.3。

本阶段结论仅支持：私有 u64 witness 范围、加减法与正值关系可以在 Arkworks 0.5 R1CS 中以显式位约束实现并通过正负测试。它不声称完整 P2.5.1 关系已经 sound，不声称零知识、匿名性、抗关联性，也不声称生产级性能优势。

## 7. 最终状态

```text
P2_5_1_B_3_1_2 = READY_FOR_INDEPENDENT_REVIEW
```

完成后停止，等待独立审查；不自动进入下一阶段。
