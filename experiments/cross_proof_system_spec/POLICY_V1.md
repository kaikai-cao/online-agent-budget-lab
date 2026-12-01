# P2.4.1 — Policy v1 授权谓词规范

## 1. 适用范围

本文件固定 O2 / AC-1 关系中 `policy_version = 1` 时在电路内强制执行的授权谓词。P2.4.2 / P2.4.3 不得为了减少行数或约束数而把这些检查移到宿主语言、测试脚本或可信适配层后仍声称关系等价。

冻结参考实现：

- `experiments/agent_iam_zkp_ac1_perf/src/opt_identity_direct.rs`
- `experiments/o2_agent_iam_integration/src/ac1_bridge.rs`

## 2. 策略版本

```text
policy_version = 1
```

电路中通过 `policy_version.enforce_equal(&FpVar::one())` 强制。桥接层在 `ctx.policy_version != 1` 时直接拒绝。两者都必须存在：桥接层拒绝是工程早停，电路约束是关系的一部分。

## 3. 权限等级 clearance

允许的私有权限等级：

```text
clearance ∈ {3, 4, 5}
```

冻结源码使用 3 个小端布尔位：

```text
bit0, bit1, bit2 ∈ {0, 1}
reconstructed = bit0 + 2*bit1 + 4*bit2
reconstructed = clearance
```

允许的位模式：

| clearance | bit0 | bit1 | bit2 |
|---:|---:|---:|---:|
| 3 | 1 | 1 | 0 |
| 4 | 0 | 0 | 1 |
| 5 | 1 | 0 | 1 |

冻结源码中的集合约束写作：

```text
not_bit1 = 1 - bit1
not_bit2 = 1 - bit2
case_3   = not_bit2 * bit1 * bit0
case_4_5 = bit2 * not_bit1
case_3 + case_4_5 = 1
```

这与 `clearance ∈ {3,4,5}` 等价，并同时依赖重构约束。跨系统实现必须保留布尔性和重构约束，不能只用外部查表替代。

## 4. 操作码 op

```text
op ∈ {1, 2}
```

冻结源码通过：

```text
(op - 1) * (op - 2) = 0
```

实现。IAM 字符串映射：

| IAM operation | op / authorized_op |
|---|---:|
| `AddMember` | 1 |
| `RemoveMember` | 2 |

其他操作由桥接层拒绝；电路仍必须保留 `op ∈ {1,2}` 约束。

## 5. 目标码 target

```text
target ∈ {1, 2, 3}
```

冻结源码通过：

```text
(target - 1) * (target - 2) * (target - 3) = 0
```

实现。组注册表映射：

| group_id | target / authorized_target |
|---|---:|
| `team-alpha` | 1 |
| `team-beta` | 2 |
| `team-gamma` | 3 |

未知组由桥接层拒绝；电路仍必须保留范围约束。

## 6. 授权范围相等

```text
op = authorized_op
target = authorized_target
```

含义是本次具体操作必须落在审批覆盖的操作与目标范围内。两者都是私有 witness；不能把 `authorized_op` / `authorized_target` 放到公开输入，也不能只靠 Issuer 的外部声明。

## 7. 策略与承诺的关系

策略变量不仅影响策略检查，还影响承诺：

- `clearance` 进入 `attribute_commit`；
- `attribute_commit` 进入 `ad`；
- `authorized_op` / `authorized_target` 进入 `ad`；
- `policy_version` 强制为 1，并作为 `ad` 的第 14 个输入元素；
- `op` / `target` 进入 `op_digest`。

因此，修改策略相关 witness 而不重算公开输入会导致约束不满足；合法修改必须按冻结关系重新计算 `approval_tag` 与 `op_digest`。

## 8. 策略负例

跨系统实现至少必须拒绝以下策略负例：

| 编号 | 修改 | 期望失败层 |
|---|---|---|
| P-N01 | `clearance = 2` | witness / constraint satisfaction |
| P-N02 | `clearance = 6` | witness / constraint satisfaction |
| P-N03 | `bit0/bit1/bit2` 与 `clearance` 不一致 | witness / constraint satisfaction |
| P-N04 | `op = 3` | witness / constraint satisfaction |
| P-N05 | `target = 4` | witness / constraint satisfaction |
| P-N06 | `op != authorized_op` | witness / constraint satisfaction |
| P-N07 | `target != authorized_target` | witness / constraint satisfaction |
| P-N08 | `policy_version = 2` | witness / constraint satisfaction |

注意：Arkworks 0.5 的 `Groth16::prove` 对不满足的 R1CS 会内部 panic。负例必须按 `CROSS_SYSTEM_ACCEPTANCE.md` 的失败层分类记录，不能把“未生成 proof”误写成“verifier 拒绝 proof”。

## 9. 不纳入 Policy v1

- 动态策略隐藏；
- 策略版本协商或多版本共存；
- 策略签名验证；
- 撤销列表 / Merkle 成员证明；
- 基于时间的复杂策略；
- Provider 侧策略执行证明。

本文件只固定 O2 电路中的 v1 谓词。
