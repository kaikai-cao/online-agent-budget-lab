# P2.4.1 — O2 / AC-1 跨证明系统关系规范

## 1. 文档状态

| 项 | 值 |
|---|---|
| 阶段 | `P2.4.1 — AC-1/O2 Cross-Proof-System Relation Specification` |
| 父提交 | `29b5b08ee5aea6d173188dc7c101ba4e5b8aa17b` |
| 分支 | `p2-4-1-cross-proof-system-relation-spec` |
| 工作区 | `D:\Research\online-agent-budget-lab-p2-4-1-cross-proof-system-relation-spec` |
| 规范对象 | 冻结的 O2 优化关系 `p2-3-2-2-b-ac1-identity-direct-v1` |
| 本阶段目标 | 冻结跨证明系统必须实现的同一关系；不写 PLONK / Halo2 电路 |

本文件是 P2.4.2（PLONK）和 P2.4.3（Halo2）实现 O2 关系时的规范性基线。后续实现不得为了让某个证明系统更快而删减、替换或弱化本文件规定的约束。若某系统确实无法表达某个原语，必须记录为**不等价实现**，不得与 Groth16 O2 放入同一张性能比较表。

## 2. 关系标识与冻结参考实现

关系标识固定为：

```text
p2-3-2-2-b-ac1-identity-direct-v1
```

冻结参考实现来自父提交中以下文件：

| 文件 | 作用 |
|---|---|
| `experiments/agent_iam_zkp/src/relation.rs` | BLS12-381 `Fr`、Poseidon 参数、域分离与 SHA256→Fr 编码 |
| `experiments/agent_iam_zkp_ac1/src/ac1_public_inputs.rs` | 5 个 public inputs 的名称与顺序 |
| `experiments/agent_iam_zkp_ac1/src/ac1_witness.rs` | 23 个私有 witness 字段与确定性夹具 |
| `experiments/agent_iam_zkp_ac1_perf/src/opt_identity_direct.rs` | O2 关系的真实 R1CS 与 native 辅助计算 |
| `experiments/o2_agent_iam_integration/src/ac1_bridge.rs` | IAM/Credential 字段到 O2 witness 的冻结映射 |
| `experiments/o2_agent_iam_integration/src/tags.rs` | 电路外执行链标签派生 |
| `experiments/o2_agent_iam_integration/src/verifier_config.rs` | 启动固定 Verifier 信任根 |

文件级 SHA256 见 `source_manifest.sha256`，按父提交 Git blob 原始字节计算。

## 3. O2 与旧 AC-1 的关系差异

旧 AC-1 A 阶段先计算独立承诺：

```text
identity_commit = Poseidon(DOMAIN_IDENTITY, member_id, group_id, tenant_id,
                           provider_id, client_id, identity_blinding)
ad = Poseidon(DOMAIN_APPROVAL_DIGEST, approval_digest_fr, identity_commit,
              attribute_commit, holder_commit, authorized_op,
              authorized_target, approval_nonce, 1, request_commit)
```

O2 **不得恢复**这一独立 `identity_commit` 语义。O2 把五个身份字段和 `identity_blinding` 直接吸收进 `ad`：

```text
ad = Poseidon(DOMAIN_APPROVAL_DIGEST, approval_digest_fr,
              member_id, group_id, tenant_id, provider_id, client_id,
              identity_blinding, attribute_commit, holder_commit,
              authorized_op, authorized_target, approval_nonce,
              1, request_commit)
```

身份字段仍是**私有 witness**，仍通过 `ad` 影响公开 `approval_tag`。`identity_commit` 在 O2 电路中不再是约束节点。把身份字段移到公开输入、固定为 setup 常量，或用非 Poseidon 承诺替代，均视为改变关系。

## 4. 域与基本类型

- 标量域：`ark_bls12_381::Fr`，记为 `Scalar`。
- 所有 witness 与 public inputs 均为 `Scalar`。
- 字符串字段在进入 witness 前，由电路外 `SHA256(domain || 0x00 || value)` 编码为 `Scalar`；编码规则见 `POSEIDON_PARAMETERS.md`。
- 电路只证明 `Scalar` 上的 Poseidon 关系与外部编码后的字段关系；**不证明 SHA256 原像真实性**。

## 5. Public inputs

O2 的 public inputs 固定为 5 个，顺序如下，不得改名、重排或增减：

| 索引 | 名称 | 含义 |
|---:|---|---|
| 0 | `approval_tag` | 随机化后的审批实例标签 |
| 1 | `request_commit` | 请求实例承诺 |
| 2 | `policy_version` | 策略版本，v1 必须为 1 |
| 3 | `op_digest` | 具体操作摘要 |
| 4 | `nullifier` | 审批实例防重放标签 |

详细编码、来源与可见性见 `PUBLIC_PRIVATE_INPUTS.md`。

## 6. 私有 witness

O2 witness 固定为 23 个标量：

```text
member_id, group_id, tenant_id, provider_id, client_id,
identity_blinding, clearance, bit0, bit1, bit2,
attribute_blinding, authorized_op, authorized_target,
approval_digest_fr, approval_nonce, holder_secret, holder_blinding,
request_ref, rho_req, rho_tag, anchor_tag, op, target
```

字段顺序与冻结数组 `WITNESS_FIELD_NAMES` 一致。任何跨系统实现必须保持相同语义；内部变量名可以不同，但必须提供字段映射表。

## 7. O2 约束关系

以下为规范性关系。所有 `Poseidon` 均使用 `POSEIDON_PARAMETERS.md` 规定的同一 sponge 配置，按列出顺序吸收全部元素，并 squeeze 1 个域元素。

### 7.1 请求承诺

```text
request_commit = Poseidon(DOMAIN_REQUEST, request_ref, rho_req)
```

该值必须等于 public input `request_commit`。

### 7.2 属性与 holder 承诺

```text
attribute_commit = Poseidon(DOMAIN_ATTRIBUTE, clearance, attribute_blinding)
holder_commit   = Poseidon(DOMAIN_HOLDER, holder_secret, holder_blinding)
```

这两个值是 O2 内部中间承诺，不公开，不单独作为 public input。

### 7.3 审批摘要

```text
ad = Poseidon(
    DOMAIN_APPROVAL_DIGEST,
    approval_digest_fr,
    member_id,
    group_id,
    tenant_id,
    provider_id,
    client_id,
    identity_blinding,
    attribute_commit,
    holder_commit,
    authorized_op,
    authorized_target,
    approval_nonce,
    1,
    request_commit
)
```

在冻结 R1CS 中，第 14 个位置传入的是 `policy_version` 的 `FpVar`。因为电路同时强制 `policy_version == 1`，与 native 辅助函数中的常数 `1` 等价。跨系统实现必须同时实现这两个约束，不能只写常数而省略 `policy_version == 1`。

### 7.4 审批标签

```text
approval_tag = Poseidon(DOMAIN_APPROVAL, ad, rho_tag)
```

该值必须等于 public input `approval_tag`。

### 7.5 操作摘要

```text
op_digest = Poseidon(DOMAIN_OPERATION, op, target, request_commit, anchor_tag)
```

该值必须等于 public input `op_digest`。

### 7.6 防重放标签

```text
nullifier = Poseidon(DOMAIN_NULLIFIER, approval_nonce, holder_secret)
```

该值必须等于 public input `nullifier`。它不依赖 `rho_req`、`rho_tag` 或 `identity_blinding`。

### 7.7 策略约束

完整策略 v1 见 `POLICY_V1.md`。O2 电路中必须实现：

```text
bit0, bit1, bit2 ∈ {0, 1}
bit0 + 2*bit1 + 4*bit2 = clearance
clearance ∈ {3, 4, 5}
op ∈ {1, 2}
target ∈ {1, 2, 3}
op = authorized_op
target = authorized_target
policy_version = 1
```

## 8. 随机化语义

在 `approval_nonce` 与 `holder_secret` 固定时：

| 变化字段 | 必须改变 | 必须不变 |
|---|---|---|
| `identity_blinding` | `approval_tag` | `request_commit`, `op_digest`, `nullifier` |
| `rho_tag` | `approval_tag` | `request_commit`, `op_digest`, `nullifier` |
| `rho_req` | `request_commit`, `approval_tag`, `op_digest` | `nullifier` |
| `anchor_tag` | `op_digest` | `approval_tag`, `request_commit`, `nullifier` |
| `holder_secret` | `approval_tag`, `nullifier` | `request_commit`, `op_digest` |

这些是构造层的正向行为要求，不是形式化匿名性、不可关联性或零知识性质证明。

## 9. 明确不纳入本关系

- Ed25519 / IAM Approval 签名验证；
- Attribute Authority Credential 签名验证；
- 撤销、Merkle 成员路径、动态策略隐藏；
- Provider 实际执行证明；
- Journal / Receipt 执行链语义；
- SHA256 原像证明；
- 全局分布式防重放；
- 形式化 soundness、ZK、匿名性或不可关联性声明。

这些边界由 `TRUST_BOUNDARY.md` 展开。

## 10. 冻结结论

`O2_RELATION_SPEC=PASS` 的条件是：本文件与同目录六份规范文件均从父提交 `29b5b08` 的冻结源码逐项核对，不存在把旧 AC-1 `identity_commit` 语义恢复进 O2 的表述，且所有无法从源码确认的参数被显式标记为 `UNKNOWN` 或 `NOT_PINNED_IN_FROZEN_SOURCE`。

本阶段不批准任何跨系统性能结论。P2.4.2 / P2.4.3 的实现必须先通过 `CROSS_SYSTEM_ACCEPTANCE.md` 的关系一致性测试，才有资格进入 P2.4.4 的统一比较。
