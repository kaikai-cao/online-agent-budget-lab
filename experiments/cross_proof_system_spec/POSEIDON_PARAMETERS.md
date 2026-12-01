# P2.4.1 — Poseidon 参数、域分离与外部编码规范

## 1. 适用范围

本文件固定 O2 / AC-1 关系使用的哈希配置、域分离常量与外部字符串编码。P2.4.2（PLONK）和 P2.4.3（Halo2）必须先确认能实现同一代数关系；若使用的 Poseidon 参数、输入顺序、squeeze 规则或编码不同，必须标记为不等价实现。

## 2. 标量域

```text
Scalar = ark_bls12_381::Fr
```

所有 Poseidon 输入、输出、承诺、public inputs 与 witness 都是 `Scalar`。

## 3. Poseidon 配置

冻结源码 `experiments/agent_iam_zkp/src/relation.rs::poseidon_parameters()` 定义：

| 参数 | 值 |
|---|---|
| field | BLS12-381 `Fr` |
| rate | `2` |
| capacity | `1` |
| full rounds | `8` |
| partial rounds | `57` |
| alpha | `17` |
| skip_matrices | `0` |
| ARK / MDS 生成方式 | `find_poseidon_ark_and_mds::<Scalar>(Scalar::MODULUS_BIT_SIZE as u64, rate, full_rounds as u64, partial_rounds as u64, skip_matrices)` |
| 配置构造 | `PoseidonConfig::new(full_rounds, partial_rounds, alpha, mds, ark, rate, capacity)` |

### 3.1 未固化项

冻结源码没有把 ARK 数组与 MDS 矩阵写成字面量，而是通过 Arkworks 0.5 的 `find_poseidon_ark_and_mds` 确定性生成。因此：

- ARK / MDS 具体常数在冻结源码中为 `NOT_PINNED_IN_FROZEN_SOURCE`；
- 不得由人手写或猜测；
- P2.4.2 / P2.4.3 必须调用等价生成器或导出同一生成结果，并在实现报告中记录实际常数来源；
- 若不同证明系统库无法生成同一参数，必须停止关系等价性声明，不能继续统一比较。

## 4. Sponge 吸收与 squeeze 规则

### 4.1 Native

冻结实现：

```rust
let mut sponge = PoseidonSponge::<Scalar>::new(&params);
sponge.absorb(&values.to_vec());
sponge.squeeze_native_field_elements(1)[0]
```

### 4.2 电路中

冻结实现：

```rust
let mut sponge = PoseidonSpongeVar::<Scalar>::new(cs, params);
sponge.absorb(&values.to_vec())?;
let squeezed = sponge.squeeze_field_elements(1)?;
squeezed[0].clone()
```

跨系统实现必须：

1. 按给定顺序吸收全部输入元素；
2. 一次性 squeeze 1 个域元素；
3. 不把多个输入拆成多轮 absorb/squeeze；
4. 不改变 rate / capacity / rounds / alpha；
5. 不改变 domain 常量的元素位置。

## 5. 域分离常量

Poseidon 域分隔元素按以下规则转换为 `Scalar`：

```rust
Scalar::from_le_bytes_mod_order(domain.as_bytes())
```

它不是 SHA256，也不是文本哈希；每个 domain 作为**一个独立 Poseidon 输入元素**被吸收。

| 常量名 | 字符串 | 用途 |
|---|---|---|
| `DOMAIN_APPROVAL` | `AC1_APPROVAL_TAG_V1` | `approval_tag` |
| `DOMAIN_APPROVAL_DIGEST` | `AC1_APPROVAL_DIGEST_V1` | `ad` / O2 审批摘要 |
| `DOMAIN_REQUEST` | `AC1_REQUEST_COMMIT_V1` | `request_commit` |
| `DOMAIN_OPERATION` | `AC1_OP_DIGEST_V1` | `op_digest` |
| `DOMAIN_NULLIFIER` | `AC1_NULLIFIER_V1` | `nullifier` |
| `DOMAIN_IDENTITY` | `AC1_IDENTITY_COMMIT_V1` | 旧 AC-1 独立身份承诺；O2 不使用 |
| `DOMAIN_ATTRIBUTE` | `AC1_ATTRIBUTE_COMMIT_V1` | `attribute_commit` |
| `DOMAIN_HOLDER` | `AC1_HOLDER_COMMIT_V1` | `holder_commit` |

O2 关系不使用 `DOMAIN_IDENTITY`。若某实现仍计算独立 `identity_commit`，视为恢复旧语义，不满足 O2 等价性。

## 6. O2 Poseidon 调用清单

| 输出 | 输入顺序 | 输入数 |
|---|---|---:|
| `request_commit` | `DOMAIN_REQUEST, request_ref, rho_req` | 3 |
| `attribute_commit` | `DOMAIN_ATTRIBUTE, clearance, attribute_blinding` | 3 |
| `holder_commit` | `DOMAIN_HOLDER, holder_secret, holder_blinding` | 3 |
| `ad` | `DOMAIN_APPROVAL_DIGEST, approval_digest_fr, member_id, group_id, tenant_id, provider_id, client_id, identity_blinding, attribute_commit, holder_commit, authorized_op, authorized_target, approval_nonce, 1, request_commit` | 15 |
| `approval_tag` | `DOMAIN_APPROVAL, ad, rho_tag` | 3 |
| `op_digest` | `DOMAIN_OPERATION, op, target, request_commit, anchor_tag` | 5 |
| `nullifier` | `DOMAIN_NULLIFIER, approval_nonce, holder_secret` | 3 |

`ad` 中第 14 个位置在 R1CS 中是 `policy_version` 的 `FpVar`；由于电路强制 `policy_version == 1`，native 辅助计算写作常数 `1`。跨系统实现必须实现同样的 `policy_version == 1` 约束。

## 7. SHA256 → Fr 外部编码

电路外字符串编码来自 `ac1_relation.rs::hash_to_fr()`：

```text
hash_to_fr(domain, value) =
    Scalar::from_le_bytes_mod_order(SHA256(domain_bytes || 0x00 || value_utf8))
```

| 常量名 | 字符串 |
|---|---|
| `FIELD_MEMBER_ID` | `AC1_FIELD/member_id` |
| `FIELD_GROUP_ID` | `AC1_FIELD/group_id` |
| `FIELD_TENANT_ID` | `AC1_FIELD/tenant_id` |
| `FIELD_PROVIDER_ID` | `AC1_FIELD/provider_id` |
| `FIELD_CLIENT_ID` | `AC1_FIELD/client_id` |
| `FIELD_REQUEST_REF` | `AC1_FIELD/request_ref` |
| `FIELD_APPROVAL_DIGEST` | `AC1_FIELD/approval_digest` |
| `FIELD_APPROVAL_NONCE` | `AC1_FIELD/approval_nonce` |

边界说明：

- `0x00` 是显式分隔符，防止 domain 与 value 拼接歧义；
- 结果按小端字节解释并模约到 `Fr`；
- 编码发生在电路外；
- 电路只证明这些 `Scalar` 之间的 Poseidon 关系；
- 不声称证明 SHA256 原像、IAM 原文真实性或签名有效性。

## 8. 电路外执行标签哈希

执行链标签不属于 O2 电路，但属于 Verifier-facing 绑定边界。冻结实现 `experiments/o2_agent_iam_integration/src/tags.rs` 使用 SHA256 与 canonical JSON：

| 标签 | domain | 吸收字段 |
|---|---|---|
| `execution_link_tag` | `AC1_EXEC_LINK_TAG_V1` | `approval_tag`, `op_digest`, `anchor_tag` |
| `operation_id` | `AC1_OPERATION_ID_V1` | `approval_tag`, `op_digest`, `nullifier`, `anchor_tag`, `execution_link_tag` |
| `binding_digest` | `AC1_BINDING_DIGEST_V1` | `approval_tag`, `request_commit`, `op_digest`, `nullifier`, `anchor_tag`, `execution_link_tag`, `operation_id` |

输出格式为 `sha256:<hex>`。这些字段必须由可信执行适配层计算并与 O2 public inputs 对齐；它们不由 Groth16 proof 直接证明。

## 9. 等价性判定

跨系统实现只有在以下全部成立时才可标记为 `RELATION_EQUIVALENT`：

- 使用同一 `Fr` 语义或可一一映射的同阶字段；
- 使用同一 Poseidon 配置与可追溯的 ARK/MDS 生成结果；
- 输入顺序、domain 元素位置、squeeze 数量完全一致；
- O2 不计算独立 `identity_commit`；
- 字符串字段使用同样的 SHA256→Fr 编码和十进制测试向量；
- 执行标签使用同样 domain 与字段集合（若该实现声明覆盖执行链边界）。

否则必须标记为 `NON_EQUIVALENT_*`，不得进入统一性能比较。
