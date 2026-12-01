# P2.4.1 — O2 公开输入与私有 Witness 规范

## 1. 适用范围

本文件固定 O2 / AC-1 关系在跨证明系统比较中的**输入边界**。三个证明系统必须实现相同的 5 个 public inputs 和 23 个私有 witness 语义。允许实现语言使用不同变量名，但必须在本阶段验收时提供逐字段映射。

本文件不新增字段，不恢复旧 P2.1.1 的 `approval_id` / `approval_commit` 语义，不恢复旧 AC-1 的独立 `identity_commit` 公开或内部承诺语义。

## 2. 公开输入

公开输入顺序以 `experiments/agent_iam_zkp_ac1/src/ac1_public_inputs.rs` 的 `PUBLIC_INPUT_NAMES` 为准：

| 索引 | 名称 | 类型 | 外部 JSON 表示 | 冻结来源 | 允许公开级别 |
|---:|---|---|---|---|---|
| 0 | `approval_tag` | `Scalar` | 十进制大整数字符串 | `Poseidon(DOMAIN_APPROVAL, ad, rho_tag)` | Verifier 可见 |
| 1 | `request_commit` | `Scalar` | 十进制大整数字符串 | `Poseidon(DOMAIN_REQUEST, request_ref, rho_req)` | Verifier 可见 |
| 2 | `policy_version` | `Scalar` | 十进制大整数字符串，v1 为 `1` | 电路强制等于 1 | Verifier 可见 |
| 3 | `op_digest` | `Scalar` | 十进制大整数字符串 | `Poseidon(DOMAIN_OPERATION, op, target, request_commit, anchor_tag)` | Verifier 可见 |
| 4 | `nullifier` | `Scalar` | 十进制大整数字符串 | `Poseidon(DOMAIN_NULLIFIER, approval_nonce, holder_secret)` | Verifier 可见 |

十进制表示由冻结桥接层 `fr_dec()` 定义：`value.into_bigint().to_string()`。反向解析使用 `Scalar::from_str()`。跨系统实现不得改用十六进制、小端字节或 JSON number 作为公开输入契约，除非单独声明为不等价编码。

### 2.1 禁止进入 O2 public inputs 的字段

以下字段不得作为 public inputs 或在 Verifier-facing 主载荷中直接暴露：

```text
member_id, group_id, tenant_id, provider_id, client_id,
clearance, bit0, bit1, bit2, attribute_blinding,
authorized_op, authorized_target, approval_digest_fr, approval_nonce,
holder_secret, holder_blinding, request_ref, rho_req, rho_tag,
anchor_tag, credential_id, credential_digest
```

P2.3.2.3.1 已把 `credential_id` / `credential_digest` 从 Verifier-facing Anchor 中移除。P2.4 后续实现必须继承这一边界；Issuer 内部可完整验证 Credential，但普通 Verifier 不得重新接收这些稳定标识。

## 3. 私有 witness

字段顺序以 `experiments/agent_iam_zkp_ac1/src/ac1_witness.rs` 的 `WITNESS_FIELD_NAMES` 为准。

| 序号 | 字段 | 冻结来源 | 语义 | 参与的主要关系 |
|---:|---|---|---|---|
| 0 | `member_id` | `hash_to_fr(AC1_FIELD/member_id, ctx.member_id)` | 私有成员身份编码 | `ad` |
| 1 | `group_id` | `hash_to_fr(AC1_FIELD/group_id, ctx.group_id)` | 私有组身份编码 | `ad` |
| 2 | `tenant_id` | `hash_to_fr(AC1_FIELD/tenant_id, ctx.tenant_id)` | 私有租户编码 | `ad` |
| 3 | `provider_id` | `hash_to_fr(AC1_FIELD/provider_id, ctx.provider_id)` | 私有 Provider 编码 | `ad` |
| 4 | `client_id` | `hash_to_fr(AC1_FIELD/client_id, ctx.client_id)` | 私有 client 编码 | `ad` |
| 5 | `identity_blinding` | Holder 私有随机材料 | 身份字段随机盲因子 | `ad` |
| 6 | `clearance` | Attribute Authority private handle | 私有权限等级，v1 允许 `{3,4,5}` | `attribute_commit`, 策略 |
| 7 | `bit0` | 由 `clearance` 派生 | 小端位 0 | 策略重构 |
| 8 | `bit1` | 由 `clearance` 派生 | 小端位 1 | 策略重构 |
| 9 | `bit2` | 由 `clearance` 派生 | 小端位 2 | 策略重构 |
| 10 | `attribute_blinding` | Attribute Authority private handle | 属性承诺盲因子 | `attribute_commit` |
| 11 | `authorized_op` | IAM 操作映射 | 审批覆盖的操作码 | `ad`, 策略相等 |
| 12 | `authorized_target` | 组注册表映射 | 审批覆盖的目标码 | `ad`, 策略相等 |
| 13 | `approval_digest_fr` | `hash_to_fr(AC1_FIELD/approval_digest, ctx.approval_digest)` | 可信 Issuer 提供的审批摘要编码 | `ad` |
| 14 | `approval_nonce` | `hash_to_fr(AC1_FIELD/approval_nonce, ctx.approval_nonce)` | 审批 nonce 编码 | `ad`, `nullifier` |
| 15 | `holder_secret` | Holder 私有 witness | holder 秘密 | `holder_commit`, `nullifier` |
| 16 | `holder_blinding` | Holder 私有 witness | holder 承诺盲因子 | `holder_commit` |
| 17 | `request_ref` | `hash_to_fr(AC1_FIELD/request_ref, ctx.request_ref)` | 请求实例引用编码 | `request_commit` |
| 18 | `rho_req` | Holder 私有随机材料 | 请求承诺随机材料 | `request_commit` |
| 19 | `rho_tag` | Holder 私有随机材料 | 审批标签随机材料 | `approval_tag` |
| 20 | `anchor_tag` | Holder 私有随机材料 | 每次展示的锚标签 | `op_digest` |
| 21 | `op` | IAM 操作映射 | 本次具体操作码 | `op_digest`, 策略相等 |
| 22 | `target` | 组注册表映射 | 本次具体目标码 | `op_digest`, 策略相等 |

## 4. IAM 字段映射

冻结桥接层 `experiments/o2_agent_iam_integration/src/ac1_bridge.rs` 定义如下映射：

| IAM / Credential 字段 | 映射规则 |
|---|---|
| `operation = "AddMember"` | `authorized_op = 1`, `op = 1` |
| `operation = "RemoveMember"` | `authorized_op = 2`, `op = 2` |
| `group_id = "team-alpha"` | `authorized_target = 1`, `target = 1` |
| `group_id = "team-beta"` | `authorized_target = 2`, `target = 2` |
| `group_id = "team-gamma"` | `authorized_target = 3`, `target = 3` |
| `clearance = 3` | `(bit0, bit1, bit2) = (1, 1, 0)` |
| `clearance = 4` | `(bit0, bit1, bit2) = (0, 0, 1)` |
| `clearance = 5` | `(bit0, bit1, bit2) = (1, 0, 1)` |
| `policy_version != 1` | 桥接层直接拒绝，不生成 O2 witness |

`op` 与 `authorized_op`、`target` 与 `authorized_target` 在桥接层被设为相同值；电路也必须独立执行相等约束，不能只依赖桥接层。

## 5. 编码规则

字符串字段的电路外编码统一为：

```text
hash_to_fr(domain, value) =
    Scalar::from_le_bytes_mod_order(SHA256(domain_bytes || 0x00 || value_utf8))
```

具体 domain 常量见 `POSEIDON_PARAMETERS.md`。此编码不是电路关系的一部分。跨系统实现必须：

1. 在测试向量阶段使用**完全相同的十进制字段值**；
2. 不得在电路内声称证明 SHA256 原像；
3. 若改用其他哈希或字节序，必须把该实现标记为 `NON_EQUIVALENT_ENCODING`，不得进入统一性能表。

## 6. 输入边界结论

`PUBLIC_PRIVATE_INPUTS=PASS` 的判定条件是：

- public inputs 数量严格为 5，顺序严格一致；
- witness 字段严格为 23，语义逐项可追溯；
- O2 不出现独立 `identity_commit` 约束；
- Verifier-facing 载荷不出现 `credential_id` / `credential_digest`；
- 所有字符串字段的外部编码值与冻结向量一致。
