# P2.4.1 — 跨证明系统信任边界规范

## 1. 适用范围

本文件固定 O2 / AC-1 跨证明系统比较中的信任边界。它不增加新电路功能，不把执行链语义塞进证明关系，也不把任何一阶段的工程测试升级为形式化安全结论。

P2.4.2 / P2.4.3 必须分别声明本证明系统的 trusted setup / universal setup / transparent 模型，并与 Groth16 O2 的 circuit-specific setup 区分记录。

## 2. 分层模型

| 层 | 名称 | 负责什么 | 不负责什么 |
|---|---|---|---|
| L1 | O2 电路关系 | 固定字段上的 Poseidon 关系、policy v1、public input 一致性 | 输入来源真实性、签名、Provider 执行 |
| L2 | Attribute Authority / Credential | 签发并验证私有属性与 holder 绑定 | Groth16 proof 生成、Provider mutation |
| L3 | Approval Anchor Issuer | 验证原始 IAM Approval、Credential 与实例一致性，签发 Anchor | 证明 SHA256 原像，证明 Provider 已执行 |
| L4 | Verifier 配置与 Gate | 固定 relation_id / Anchor issuer / VK / digest，拒绝错误信任根 | 重新判断私有 witness 真伪 |
| L5 | Nullifier / Replay State | 本地消费审批实例标签，阻止重复消费 | 分布式全局防重放、跨系统状态共享 |
| L6 | Provider / Journal / Receipt / ExecutionLinkRecord | 记录实际 mutation、恢复与结果证据 | 被 Groth16 proof 直接证明 |

## 3. O2 电路实际证明的内容

O2 proof 只证明：存在一组私有 witness，使得冻结的 23 字段满足：

- `request_commit` 的 Poseidon 关系；
- `attribute_commit` / `holder_commit` 的 Poseidon 关系；
- 身份字段直接吸收进 `ad` 的 O2 关系；
- `approval_tag` 与 `ad`、`rho_tag` 的 Poseidon 关系；
- `op_digest` 与 `op`、`target`、`request_commit`、`anchor_tag` 的 Poseidon 关系；
- `nullifier` 与 `approval_nonce`、`holder_secret` 的 Poseidon 关系；
- policy v1 的 clearance / op / target / policy_version 约束；
- 公开输入与电路计算值逐项相等。

## 4. O2 电路不证明的内容

必须明确不声称：

1. 不证明原始 IAM Approval 的 Ed25519 签名有效；
2. 不证明 Attribute Authority Credential 的签名有效或未被撤销；
3. 不证明私有字符串字段的 SHA256 原像就是某个真实 IAM 对象；
4. 不证明 Provider 已经执行了 `AddMember` / `RemoveMember`；
5. 不证明 Journal / Receipt 与 Provider 事件天然一致；
6. 不证明全局分布式防重放；
7. 不证明形式化匿名性、不可关联性、零知识或 soundness；
8. 不证明跨证明系统性能优劣。

## 5. 可信 Issuer / Anchor 边界

冻结信任链中：

- Attribute Authority 是独立、可信的属性签发方，不是简单 `member_id → clearance` 表；
- Approval Anchor Issuer 独立验证原始 IAM Approval、Credential 签名和实例一致性；
- Anchor 绑定 O2 的 5 个 public inputs；
- Verifier 配置在启动时固定 `relation_id`、Anchor issuer/key、Groth16 VK SHA256 与 config digest；
- 请求参数不能替换 Verifier 信任根。

P2.3.2.3 的 `Ac1Anchor` 曾含稳定 `credential_id` / `credential_digest`。P2.3.2.3.1 通过 `SanitizedAnchor` 适配层移除这两个 Verifier-facing 字段：

```text
domain = zk-iam-ac1-o2-anchor-v231
schema_version = 2
```

Issuer 内部仍可完整验证 Credential；普通 Verifier 不再接收稳定 Credential 标识。P2.4.2 / P2.4.3 若实现 Anchor 层，必须沿用这一最小化边界；若只实现纯电路关系，必须声明自己不覆盖 L3–L6。

## 6. 执行链标签边界

`execution_link_tag`、`operation_id`、`binding_digest` 由电路外 canonical JSON + SHA256 派生，吸收 O2 public inputs 与 `anchor_tag`。它们用于：

- 让 Verifier-facing 标识不直接使用 `approval_digest`、`request_ref`、`member_id`、`group_id`；
- 把 proof 实例与 Journal / Receipt / ExecutionLinkRecord 关联；
- 在恢复路径上检查绑定一致性。

这些标签不由 O2 proof 直接证明。P2.3.2.3.1 的 E2E-08b / 08c 已验证：即使 LinkRecord 签名有效，若 `nullifier` 或 `op_digest` 与授权实例不一致，`Ac1CommandExecutor.recover()` 必须拒绝。跨系统实现不得把“签名字段集合正确”当成“授权实例绑定正确”。

## 7. Nullifier 边界

O2 的 `nullifier = Poseidon(DOMAIN_NULLIFIER, approval_nonce, holder_secret)`：

- 对 `rho_req` / `rho_tag` / `identity_blinding` 稳定；
- 随 `holder_secret` 改变；
- 依赖 `approval_nonce`；
- 由本地 SQLite nullifier store 消费。

不声称这是分布式、全局、跨提供者的防重放机制。P2.4 比较若只跑纯电路，不得报告“重放防护完成”；若接入消费层，必须说明存储边界。

## 8. Setup / Commitment 模型边界（独立于关系等价性）

Setup / Commitment 模型是与 Relation Equivalence **独立**的评价维度。模型不同不构成本文意义上的关系不等价，也不自动排除通过关系一致性测试后的同一关系性能比较。

Groth16 O2 的冻结事实：

- 使用 circuit-specific setup；
- R1CS 改变必须重新 setup；
- 旧 VK 不能验新 proof；
- 新 VK 不能验旧 proof；
- B / B.1 / B.1.1 三组 setup 计时口径不可混用；
- B.1.1 的正式纯 setup 计时只包括 `generate_random_parameters_with_reduction`，序列化在计时外。

P2.4.2 / P2.4.3 必须单独记录以下字段，字段名与 `CROSS_SYSTEM_ACCEPTANCE.md` 保持一致：

| 字段 | 要求 |
|---|---|
| `proof_system` | 实际证明系统名称 |
| `polynomial_commitment_scheme` | 记录实际承诺后端；Halo2 不得预设 KZG 或 IPA |
| `setup_model` | circuit-specific / universal / transparent / 其他 |
| `setup_reusability` | 是否可跨电路复用及复用范围 |
| `trusted_setup_assumption` | 是否存在可信生成方；transparent 必须明确不是 trusted setup |
| `srs_source` | SRS 生成命令、参与方或透明生成来源 |
| `srs_size_or_degree` | SRS 规模或最大 degree；未知写 `NOT_PINNED` |
| `prover_preprocessing` | 证明方预处理步骤与成本 |
| `verification_key_generation` | VK 生成方式及是否绑定电路 |
| `parameter_generation_time` | 参数生成时间，必须与模型一起报告 |
| `parameter_artifact_size` | 参数产物大小，注明压缩口径 |

未知字段统一写 `NOT_MEASURED` 或 `NOT_PINNED`，不得猜测。

补充规则：

1. Universal SRS 的生成成本、复用范围与电路专用 Setup 不得混为一谈。
2. Transparent Setup 不得被标注为 trusted setup。
3. Halo2 必须记录实际使用的多项式承诺后端，不得预设 KZG 或 IPA。
4. Setup 时间必须与 Setup 模型一起报告，不能脱离模型单独比较。
5. 若某个实现改变哈希、字段、约束或 witness 语义，必须在关系维度单独标记为不等价，不能用 Setup 差异解释。
6. 不得把 universal / transparent 系统的 setup 成本直接与 Groth16 circuit-specific setup 比较后得出“普遍更优”结论，除非同时记录模型差异。

## 9. 跨系统比较的诚信边界

P2.4.4 的 `Relation status` 必须允许以下标签，并与 `CROSS_SYSTEM_ACCEPTANCE.md` 一致：

- `RELATION_EQUIVALENT`：通过 `CROSS_SYSTEM_ACCEPTANCE.md` 全部关系一致性测试；
- `NON_EQUIVALENT_FIELD`：标量域语义不一致；
- `NON_EQUIVALENT_ENCODING`：SHA256→Fr 或十进制编码不一致；
- `NON_EQUIVALENT_HASH`：Poseidon / ARK/MDS / 输入顺序不一致；
- `NON_EQUIVALENT_CONSTRAINT`：承诺、输出或 policy 约束被删减、替换或语义改变；
- `NOT_VERIFIED`：尚未验证，或验证证据不足。

`NOT_MEASURED` 只用于性能指标或 Setup 字段缺失，不用于关系等价性状态。

Setup / Commitment 模型字段单独记录，不得写入 `Relation status`。不同 `setup_model` 或 `polynomial_commitment_scheme` 不自动导致关系不等价。

只有 `Relation status = RELATION_EQUIVALENT` 的实现可以进入同一关系的性能比较表。否则必须分表，并明确关系不等价原因；Setup 模型差异应另列，不得作为关系不等价理由。
