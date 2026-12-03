# P2.5.1-C.2-B1 — Rust Proof Runtime Adapter

## 1. 本阶段边界

本阶段只新增 Rust 运行时适配层 `experiments/p2_5_1_web_proof_adapter/`，把 Web wire 数据解析成冻结验证器需要的 typed 对象，并调用现有：

- `O2RAuthB318ThreeProofVerifier::verify_three_proof()`
- `ThreeProofRootAdapter::verify_three_proof_with_root_id()`

本阶段**不**实现 HTTP `/proofs/verify`，**不**修改 Web-1A，**不**修改三证明验证器、C.1 Trust Adapter、冻结电路或 C.0 契约。Web-1A 的 `/proofs/verify` 仍为 `501 SERVICE_NOT_READY`。

## 2. Wire Format

### 2.1 Proof

三份 Proof 字段 `o2_proof`、`r_auth_proof`、`b318_proof` 使用标准 Base64 包裹 Arkworks 0.5 `Proof<Bls12_381>` 的 **CanonicalSerialize compressed** 字节。

严格规则：

1. 标准 Base64，非法字符或错误 padding 拒绝。
2. 解码后调用 `Proof::deserialize_compressed`。
3. 反序列化后检查 reader 已到末尾；trailing bytes 拒绝。
4. 截断、篡改、错误对象类型（例如 VK 字节）fail closed。
5. 不用 JSON 调试字符串表示密码学 Proof。

### 2.2 Fr 十六进制

C.0 只写“十六进制字符串”，没有冻结端序、长度、前缀和大小写。本适配层固定为：

```text
64 个小写 hex 字符；无 0x 前缀；
表示 32 字节 canonical little-endian 编码；
数值必须小于 Fr modulus；
非规范编码拒绝。
```

该口径沿用 C.1 `CanonicalFr::from_canonical_le_bytes` 的字节输入检查和 `from_le_bytes_mod_order` 后的回读相等检查。B.1 研究文档中曾出现“大端 + 0x”写法，与本适配层不同；Web-1B2 若修改 API 文档，必须先显式冻结该差异，不得静默替换。

### 2.3 Typed public inputs

字段顺序直接沿用冻结 typed structures 与 `as_vec()`：

- O2：5 字段，`approval_tag, request_commit, policy_version, op_digest, nullifier`。
- R_auth：13 字段，顺序为 `p2_5_1_b3_3_1_auth_scope_chain::native::PublicInputs::as_vec()`。
- B318：3 字段，顺序为 `B318PublicInputs::as_vec()`。

`policy_version` 与 `o2_policy_version` 使用 JSON integer，Rust 侧按 `u64 -> Fr` 转换；浮点、科学计数法、字符串形式均拒绝。三组 PI 均使用 `#[serde(deny_unknown_fields)]`，字段缺失、数量错误或额外字段均拒绝。

### 2.4 禁止的调用方字段

请求结构不包含且 `deny_unknown_fields` 拒绝：

- `trusted_resource_edge_root_commitment`
- `vk` / `vk_bytes` / `verifying_key`
- `root_record`
- `publisher_registry`
- `actor`
- time/clock 字段

调用方只能提供三份 Proof、三组 typed PI、`vk_set_id`、`resource_edge_root_id` 与 `authorization_request_id`。

## 3. 服务端可信配置边界

`TrustedRuntime<'a>` 只接受服务端持有的引用：

- `TrustedVkRegistry`：按 `vk_set_id` 选择三套服务端 pin 的 VerifyingKey；调用方不能提交 VK 材料。
- `RootRecordDirectory`：服务端 RootRecord 内存目录。
- `RootIdentityBindingDirectory`：服务端 Publisher 签名身份绑定目录。
- `PublisherKeyRegistry`：服务端 Publisher key 注册表。
- `SqliteAnchorStore`：C.1 持久化 trust anchor 与 high-water mark。

`vk_set_id` 只做服务端集合选择；未知 id 在 Proof 或 Root 检查前 fail closed。RootId 只作为 C.1 目录查找键，可信 commitment 唯一来源是 `VerifiedRootRecord::trusted_root_commitment()`，不得来自请求、PI[12] 或调用方配置。

## 4. 结果分类

- Root trust 失败：外层 `Err(AdapterError::Trust(TrustError))`，`failure_code = RootTrust(<variant>)`。
- Proof failure：Root trust 成功后返回 `Ok(RuntimeVerificationResult { proof: Invalid(e) })`，`failure_code = ProofVerification(<variant>)`。
- Wire 错误：`Err(AdapterError::Wire(WireError))`。
- 未知 VK set：`Err(AdapterError::UnknownVkSet(id))`。

C.0 未冻结 `failure_code` 枚举，因此本适配层定义稳定字符串映射，但不声称 C.0 已有该枚举。

## 5. 已验证能力

- 三份真实 Groth16 Proof 经 compressed Base64 round-trip 后与冻结对象相等，并通过 C.1 + 三证明验证链。
- 截断、trailing bytes、非法 Base64、错误 Proof 类型被拒绝。
- 三组 typed PI 顺序与冻结 `as_vec()` 一致；非法 hex、非规范 Fr、字段缺失、浮点/科学计数法被拒绝。
- 有效三证明通过；无效 O2/R_auth/B318 proof、O2 request/op anchor mismatch、allocation-state/request/edge-binding mismatch 被拒绝。
- 正确 RootRecord + Identity Binding + Publisher Registry 通过；未知 RootId、未知 Publisher、错误签名、revoked/expired key、publisher commitment mismatch、RootRecord commitment mismatch、freshness rollback 被拒绝。
- 调用方 VK/root/registry/actor 注入字段被 `deny_unknown_fields` 拒绝。
- Root trust failure 与 proof failure 在错误类别和 failure_code 上保持分离。

## 6. 尚未具备的生产配置或能力

1. 仓库中没有生产级三套 VK 集合配置文件；只有单 VK trusted-location 示例和测试期 setup。Rust Adapter 只提供 `PinnedVkSet` / `TrustedVkRegistry` 内存接口。
2. C.1 的 RootRecord、Identity Binding、Publisher Registry 没有 JSON/TOML 文件加载器；当前只能由服务端程序化构造并插入目录。
3. Fr hex 的 C.0 wire 规范仍待正式冻结；本 crate 已按最小服务端口径固定，但不代表 C.0 已修改。
4. `failure_code` 枚举尚未在 C.0 冻结；本 crate 的字符串映射只是下一阶段的适配层约定。
5. 未实现 HTTP、ProofBundle 持久化、Dashboard 或 Web-1B2 状态机。

## 7. Web-1B2 接口建议

下一阶段可把本 crate 作为 Rust runtime 子进程或本地 FFI 边界调用。输入建议沿用 C.0 `ProofVerifyRequest`：

```text
authorization_request_id, vk_set_id, resource_edge_root_id,
o2_proof, r_auth_proof, b318_proof,
o2_public_inputs, r_auth_public_inputs, b318_public_inputs
```

输出建议除 C.0 `VerificationResult` 外，在内部记录阶段状态：

```text
proof_status: PENDING | VALID | INVALID
anchor_status: PENDING | VALID | INVALID
root_status: PENDING | MATCHED | UNTRUSTED
verified_root_commitment: 仅 root_status=MATCHED 时由 VerifiedRootRecord 提供
failure_code: 任一失败终态保留，不被后续成功覆盖
```

Web-1B2 必须继续遵守：调用方不提交 VK、trusted root commitment、Publisher key 或 RootRecord；ProofBundle 的三个阶段状态独立记录；不能把 `record_created` 或 HTTP 成功包装成密码学验证成功。

本报告不宣称 HTTP Proof API 已完成。
