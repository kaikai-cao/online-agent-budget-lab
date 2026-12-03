# Web Data Model — P2.5.1-C.0 Baseline

## 0. 通用约定

- 本文件定义 MVP 初始数据契约，不代表当前已实现数据库或 API。
- 时间字段使用 RFC 3339 UTC 字符串；字段值使用十六进制字符串表示 Fr/digest；所有 digest 字段在服务端计算或校验。
- 主键统一使用 `id`；对外可引用 id，不得对外暴露私钥、holder secret、完整 witness、签名密钥、原始敏感 arguments 或内部文件路径。
- 状态字段只允许本文列出的枚举值；未知状态必须拒绝。
- `sensitive` 表示字段必须在服务端加密存储或只存引用/hash，并不得出现在普通 API 响应。
- 可信 root commitment 只能由 C.1 Trust Adapter 在服务端产生。API 请求体不得携带 `trusted_resource_edge_root_commitment`；调用方只提交 `resource_edge_root_id` 引用；proof public input 也不得作为可信 root 来源。
- `必填=条件` 字段必须满足本文对应实体小节列出的生命周期规则，OpenAPI 中以 `nullable: true` 加条件说明表达，不得解释为永久可选。
- u64 数字字段在 API 边界统一用规范十进制字符串表达，匹配 `^(0|[1-9][0-9]*)$` 且长度不超过 20；范围为 `0..=18446744073709551615`。拒绝负数、前导零（数字 `0` 除外）、小数、科学计数法、非数字字符和溢出。服务端必须先解析为 `u64` 再进入底层 Fr/u64 规范化及签名消息构造。API 十进制字符串与底层签名字节编码是不同层次：不得把十进制字符串直接当作签名消息字节。
- B1.5 只把已经由 Rust Adapter 实测确认的两个字段对齐到上述规范：`O2PublicInputs.policy_version` 与 `RAuthPublicInputs.o2_policy_version`。`Delegation`、`Task`、`AuthorizationRequest`、`AllocationRecord`、`JournalEntry` 等既有 `integer` / `int64` 字段属于历史 API 字段语义，尚未完成统一；不得因为本次静态检查通过就宣称全 API 的 u64 编码已经一致。也不能仅凭 `integer` / `int64` 类型就把时间戳、深度等非 u64 计数语义一并替换。
- Proof Runtime Adapter 的 Fr wire 字段沿用现有实现口径 `FrHex64`：恰好 64 个小写十六进制字符，表示 32 字节；编码字节序为 little-endian；不带 `0x` 前缀；数值必须规范化且小于域模数。这里的 little-endian 指**编码字节序**，十六进制文本本身不得反转或重排。该口径来自 `experiments/p2_5_1_web_proof_adapter/src/encoding.rs`，B1.5 只补充文档与静态检查，不修改实现，也不重新定义密码学编码。

## 1. Agent

| 字段 | 类型 | 必填 | 唯一标识 | 状态 | 关联 | 敏感处理 |
| ---- | ---- | ---- | ---- | ---- | ---- | ---- |
| `id` | string(uuid) | 是 | 是 | — | 被 Delegation/Task 引用 | 否 |
| `name` | string | 是 | 否 | — | — | 否 |
| `owner_id` | string(uuid) | 是 | 否 | — | 外部身份系统 | 否 |
| `public_key_ref` | string | 是 | 否 | — | Credential/Issuer | 否；只存引用，不存私钥 |
| `agent_commitment` | string(hex) | 否 | 否 | — | 对应 `agent_commit` | 否 |
| `status` | enum | 是 | 否 | `ACTIVE`, `SUSPENDED`, `REVOKED` | — | 否 |
| `created_at` | string(date-time) | 是 | 否 | — | — | 否 |
| `updated_at` | string(date-time) | 是 | 否 | — | — | 否 |

## 2. Delegation

| 字段 | 类型 | 必填 | 唯一标识 | 状态 | 关联 | 敏感处理 |
| ---- | ---- | ---- | ---- | ---- | ---- | ---- |
| `id` | string(uuid) | 是 | 是 | — | Agent→Agent | 否 |
| `parent_agent_id` | string(uuid) | 是 | 否 | — | Agent.id | 否 |
| `child_agent_id` | string(uuid) | 是 | 否 | — | Agent.id | 否 |
| `credential_id` | string(uuid) | 是 | 否 | — | Credential.id | 否 |
| `parent_credential_commitment` | string(hex) | 是 | 否 | — | R_auth delegation edge | 否 |
| `path_depth` | integer | 是 | 否 | — | DelegationState | 否 |
| `remaining_depth` | integer | 是 | 否 | — | DelegationState | 否 |
| `max_depth` | integer | 是 | 否 | — | DelegationState | 否 |
| `expiry` | string(date-time) | 是 | 否 | — | DelegationState | 否；电路只做单调，不证明当前时间 |
| `policy_version` | integer | 是 | 否 | — | O2/R_auth PI | 否 |
| `cost_cap` | integer(int64) | 是 | 否 | — | DelegationState | 否 |
| `scope` | object | 是 | 否 | — | op/target/resource/role 位集 | 否 |
| `status` | enum | 是 | 否 | `DRAFT`, `ACTIVE`, `EXPIRED`, `REVOKED` | — | 否 |
| `created_at` | string(date-time) | 是 | 否 | — | — | 否 |

## 3. Credential

| 字段 | 类型 | 必填 | 唯一标识 | 状态 | 关联 | 敏感处理 |
| ---- | ---- | ---- | ---- | ---- | ---- | ---- |
| `id` | string(uuid) | 是 | 是 | — | Delegation/AuthRequest | 否 |
| `subject_agent_id` | string(uuid) | 是 | 否 | — | Agent.id | 否 |
| `issuer_key_id` | string | 是 | 否 | — | Issuer registry | 否 |
| `issuer_commitment` | string(hex) | 是 | 否 | — | Credential commitment | 否 |
| `parent_credential_commitment` | string(hex) | 否 | 否 | — | Delegation | 否 |
| `credential_commitment` | string(hex) | 是 | 否 | — | R_auth | 否 |
| `credential_nonce` | string(hex) | 是 | 否 | — | Credential commitment | 否 |
| `status` | enum | 是 | 否 | `ISSUED`, `ACTIVE`, `SUSPENDED`, `REVOKED`, `EXPIRED` | — | 否 |
| `revocation_ref` | string | 否 | 否 | — | 外部撤销服务 | 否 |
| `created_at` | string(date-time) | 是 | 否 | — | — | 否 |

## 4. Task

| 字段 | 类型 | 必填 | 唯一标识 | 状态 | 关联 | 敏感处理 |
| ---- | ---- | ---- | ---- | ---- | ---- | ---- |
| `id` | string(uuid) | 是 | 是 | — | Assignment/AuthorizationRequest | 否 |
| `parent_task_id` | string(uuid) | 否 | 否 | — | Task.id | 否 |
| `subtask_index` | integer | 否 | 否 | — | `subtask_commit_native` | 否 |
| `root_task_commitment` | string(hex) | 是 | 否 | — | R_auth PI | 否 |
| `subtask_commitment` | string(hex) | 否 | 否 | — | R_auth PI | 否 |
| `assignment_commitment` | string(hex) | 否 | 否 | — | R_auth PI | 否 |
| `task_commitment` | string(hex) | 是 | 否 | — | R_auth PI | 否 |
| `assigned_agent_id` | string(uuid) | 否 | 否 | — | Agent.id | 否 |
| `op` | string | 是 | 否 | — | Request Body | 否 |
| `target` | string | 是 | 否 | — | Request Body | 否 |
| `resource` | string | 是 | 否 | — | Request Body | 否 |
| `role` | string | 否 | 否 | — | Scope | 否 |
| `requested_cost` | integer(int64) | 是 | 否 | — | cost cap | 否 |
| `arguments_digest` | string(hex) | 是 | 否 | — | Executor exact argument binding | 否；只存 digest |
| `status` | enum | 是 | 否 | `DRAFT`, `ASSIGNED`, `AUTHORIZATION_PENDING`, `AUTHORIZED`, `FAILED` | — | 否 |
| `created_at` | string(date-time) | 是 | 否 | — | — | 否 |

## 5. Assignment

| 字段 | 类型 | 必填 | 唯一标识 | 状态 | 关联 | 敏感处理 |
| ---- | ---- | ---- | ---- | ---- | ---- | ---- |
| `id` | string(uuid) | 是 | 是 | — | Task/Credential | 否 |
| `task_id` | string(uuid) | 是 | 否 | — | Task.id | 否 |
| `child_credential_id` | string(uuid) | 是 | 否 | — | Credential.id | 否 |
| `execution_agent_id` | string(uuid) | 是 | 否 | — | Agent.id | 否 |
| `execution_nonce` | string(hex) | 是 | 否 | — | assignment commitment | 否 |
| `assignment_commitment` | string(hex) | 是 | 否 | — | R_auth PI | 否 |
| `status` | enum | 是 | 否 | `PENDING`, `ACTIVE`, `COMPLETED`, `CANCELLED` | — | 否 |

## 6. AuthorizationRequest

| 字段 | 类型 | 必填 | 唯一标识 | 状态 | 关联 | 敏感处理 |
| ---- | ---- | ---- | ---- | ---- | ---- | ---- |
| `id` | string(uuid) | 是 | 是 | — | ProofBundle/Execution | 否 |
| `task_id` | string(uuid) | 是 | 否 | — | Task.id | 否 |
| `assignment_id` | string(uuid) | 是 | 否 | — | Assignment.id | 否 |
| `credential_id` | string(uuid) | 是 | 否 | — | Credential.id | 否 |
| `request_commitment` | string(hex) | 是 | 否 | — | O2.PI[1]/R_auth.PI[7]/B318.PI[1] | 否 |
| `policy_version` | integer | 是 | 否 | — | O2.PI[2]/R_auth.PI[8] | 否 |
| `op_digest` | string(hex) | 是 | 否 | — | O2.PI[3]/R_auth.PI[9] | 否 |
| `allocation_state_commitment` | string(hex) | 是 | 否 | — | R_auth.PI[10]/B318.PI[0] | 否 |
| `edge_binding_commitment` | string(hex) | 是 | 否 | — | R_auth.PI[11]/B318.PI[2] | 否 |
| `selected_edge_id` | string(hex) | 是 | 否 | — | ResourceEdgeMap leaf | 否 |
| `anchor_tag` | string(hex) | 是 | 否 | — | op digest | 否 |
| `requested_cost` | integer(int64) | 是 | 否 | — | R_auth cost cap | 否 |
| `status` | enum | 是 | 否 | `DRAFT`, `NORMALIZED`, `AUTHORIZATION_PENDING`, `AUTHORIZED`, `REJECTED` | — | 否 |
| `created_at` | string(date-time) | 是 | 否 | — | — | 否 |

## 7. ProofBundle

| 字段 | 类型 | 必填 | 唯一标识 | 状态 | 关联 | 敏感处理 |
| ---- | ---- | ---- | ---- | ---- | ---- | ---- |
| `id` | string(uuid) | 是 | 是 | — | AuthorizationRequest/Execution | 否 |
| `authorization_request_id` | string(uuid) | 是 | 否 | — | AuthorizationRequest.id | 否 |
| `resource_edge_root_id` | string(uuid) | 是 | 否 | — | 调用方提交的 RootRecord 引用 → ResourceEdgeRoot.id | 否；只是引用，不是 commitment |
| `o2_proof` | string(base64) | 条件：`proof_status != PENDING` | 否 | — | O2 proof | 否；公开证明对象 |
| `r_auth_proof` | string(base64) | 条件：`proof_status != PENDING` | 否 | — | R_auth proof | 否 |
| `b318_proof` | string(base64) | 条件：`proof_status != PENDING` | 否 | — | B318 proof | 否 |
| `o2_public_inputs` | object | 条件：`proof_status != PENDING` | 否 | — | 5 字段 typed PI | 否 |
| `r_auth_public_inputs` | object | 条件：`proof_status != PENDING` | 否 | — | 13 字段 typed PI | 否 |
| `b318_public_inputs` | object | 条件：`proof_status != PENDING` | 否 | — | 3 字段 typed PI | 否 |
| `vk_set_id` | string | 是 | 否 | — | 服务端 pinned VK | 否；不接受 bundle 自带 VK |
| `trusted_resource_edge_root_commitment` | string(hex) | 条件：仅 `root_status=MATCHED` | 否 | — | C.1 Adapter 完整验证成功后的服务端输出 | 否；仅服务端写入，调用方不得提交 |
| `proof_status` | enum | 是 | 否 | `PENDING`, `VALID`, `INVALID` | Dashboard | 否 |
| `anchor_status` | enum | 是 | 否 | `PENDING`, `VALID`, `INVALID` | Dashboard | 否 |
| `root_status` | enum | 是 | 否 | `PENDING`, `MATCHED`, `UNTRUSTED` | Dashboard | 否 |
| `failure_code` | string | 条件：存在失败阶段时必填 | 否 | — | 当前 Rust Adapter `AdapterError` 分类前缀（见下文，五类） | 否 |
| `created_at` | string(date-time) | 是 | 否 | — | — | 否 |

B1.5 对 Proof/Root Trust/VK Set 边界只冻结当前 Rust Adapter 已经实现的范围：三份 proof 是 Base64 包装的 Arkworks compressed canonical Groth16 proof；`vk_set_id` 只是服务端 pinned VK 集合的引用，调用方不能提交验证密钥；`resource_edge_root_id` 只是 RootRecord 引用，可信 root 由服务端 C.1 解析；`trusted_resource_edge_root_commitment` 不得由请求方注入，也不从 proof public input 反推。引用存在不等于可信配置已经部署；本阶段不声称生产级 VK Set、Publisher Registry 或 RootRecord 配置已完成。

`failure_code` 记录当前 Rust Adapter `AdapterError::failure_code()` 的全部五类前缀，按来源分为两组：

- 请求验证期错误：`Wire(...)`（wire 解析、编码与类型错误）、`UnknownVkSet(...)`（调用方提交的 `vk_set_id` 在服务端 pinned registry 中不存在，由 `TrustedVkRegistry::get()` 返回）。
- 运行时验证与服务端配置错误：`RootTrust(...)`（C.1 根信任失败）、`ProofVerification(...)`（三证明验证失败）、`DuplicateVkSet(...)`（服务端构造 VK Registry 时的配置错误，不是请求可触发的失败）。

五类前缀都来自当前 Rust Adapter 的错误分类表现，不是已经冻结的 C.0 公共 API 错误码枚举；其中 `DuplicateVkSet(...)` 属于服务端配置期错误，不应被表述为请求验证失败。Web-1B2 仍需明确 HTTP 状态码、错误响应结构，以及内部错误到外部错误的映射。

**三层 root 工件必须区分，不得混为一谈：**

1. `resource_edge_root_id`：调用方提交的 RootRecord 引用，只标识记录，不是 commitment 值。
2. `ResourceEdgeRoot`：Trusted Root Registry 保存的 RootRecord，含签名、publisher key id 与版本字段。
3. `trusted_resource_edge_root_commitment`：C.1 Adapter 完整验证成功后由服务端写入的输出。禁止从 proof public input 反向复制 root 当可信值。

**生命周期与条件必填规则**（仅沿用现有 `proof_status` / `anchor_status` / `root_status` 三个状态字段，不增加任何额外生命周期状态名）：

1. 创建 ProofBundle 时，三个状态字段均为 `PENDING`；三份 proof 与三组 public inputs 可以尚未提交，`vk_set_id`、`resource_edge_root_id`、三个状态字段与 `created_at` 必须存在。
2. `proof_status` 离开 `PENDING`（进入 `VALID` 或 `INVALID`）时，三份 proof、三组 public inputs 与 `vk_set_id` 引用必须齐全；`VALID` 仅表示三份 proof 各自验证通过，不表示锚点或可信 root 已通过。
3. `anchor_status` 离开 `PENDING` 时，三证明所需的 anchor 输入及验证结果必须可追溯；`VALID` 仅表示对应 field equality 集合通过，不替代 proof 或 root 阶段。
4. `root_status` 离开 `PENDING` 时，必须存在 `resource_edge_root_id`、Registry 记录引用与 C.1 Adapter 验证结果。`MATCHED` 只能由完整验证成功的 Adapter 构造的 `VerifiedRootRecord` 产生；`UNTRUSTED` 必须保留失败原因，且不得存在已验证的可信 commitment。
5. 三个字段独立表达自己的验证阶段；任一个字段的 `VALID` 都不得等同于整个三证明协议成功。
6. 整体成功复用 `VerificationResult.status` 的 `OverallVerificationStatus`：`ACCEPTED` 仅在 `proof_status=VALID`、`anchor_status=VALID`、`root_status=MATCHED` 同时成立时派生；其他组合保持非成功状态，不新增整体状态枚举。
7. 失败时保留失败阶段与 `failure_code`，后续其他阶段成功不得用成功状态覆盖失败状态。

**状态组合合理性检查：**

| 组合 | 判定 | 说明 |
| ---- | ---- | ---- |
| `PENDING / PENDING / PENDING` | 未完成 | proof 与 public inputs 允许尚未提交；`trusted_resource_edge_root_commitment` 必须 absent。 |
| `INVALID / PENDING / PENDING`（或 `INVALID` 后其他阶段已有独立结果） | 失败 | proof 材料齐全且失败阶段保留；整体状态不得为 `ACCEPTED`。 |
| `VALID / INVALID / PENDING`（root 可已有独立结果） | 失败 | proof 成功不替代 anchor 结果；anchor 失败保留，整体状态不得为 `ACCEPTED`。 |
| `VALID / VALID / UNTRUSTED` | 失败 | root 失败原因保留；`trusted_resource_edge_root_commitment` 必须 absent，整体状态不得为 `ACCEPTED`。 |
| `VALID / VALID / MATCHED` | 成功 | 三个子状态全部达到成功终态；trusted commitment 必须存在且仅来自 `VerifiedRootRecord`；整体状态可为 `ACCEPTED`。 |

## 7A. ProofVerifyOutcome（同步验证结果）

`POST /proofs/verify` 的同步响应只引用独立的 `ProofVerifyOutcome`。它表示一次同步验证调用的处理结果，不代表持久化 `ProofBundle` 已创建，也不代表完整系统状态查询已经实现。

| 字段 | 类型 | 必填 | 说明 |
| ---- | ---- | ---- | ---- |
| `request_id` | string(uuid) | 是 | Gateway 关联标识；不进入密码学请求 JSON，继续通过 CLI 关联元数据传递。 |
| `authorization_request_id` | string(uuid) | 是 | 与请求中的授权请求关联。 |
| `outcome` | enum | 是 | 只允许 `VALID`、`PROOF_INVALID`、`ROOT_UNTRUSTED`。 |

冻结约束：

1. `outcome` 只有三类语义：`VALID` 表示三证明验证与 C.1 root trust 检查成功完成；`PROOF_INVALID` 表示真实执行的证明验证失败；`ROOT_UNTRUSTED` 表示真实执行的 root trust 检查失败。`ROOT_UNTRUSTED` 不得编码为 `PROOF_INVALID`。
2. `ProofVerifyOutcome` 不包含 `proof_id`、八项 checks、未执行检查的 `false` 占位值、未经验证的 trusted root commitment，也不包含 Rust 内部 `Wire(...)` / `RootTrust(...)` / `ProofVerification(...)` 等 Debug 字符串。
3. HTTP 200 只表示验证请求被正常处理，不代表验证通过；客户端必须读取 `outcome`。
4. 请求 wire 格式错误映射为 400 `MALFORMED_REQUEST`；未知 VK Set 映射为 422 `UNKNOWN_VK_SET`；子进程崩溃、非法 stdout、配置加载失败映射为 500 `PROOF_RUNTIME_FAILURE`；子进程超时映射为 504 `PROOF_RUNTIME_TIMEOUT`；认证失败映射为 401 `UNAUTHORIZED`。这些外部错误都不得伪装成验证结论。
5. RootTrust 失败时不得返回可信 root commitment，也不得从 `R_auth.PI[12]` 或调用方 public inputs 复制 commitment 作为已验证 root。
6. 原有 `ProofBundle`、`VerificationResult`、`VerificationStatus`、`OverallVerificationStatus` 及八项 checks 全部保留，供未来真正实现持久化与完整系统状态查询时使用；`GET /proofs/{id}` 不属于本阶段。

## 8. ResourceEdgeRoot

| 字段 | 类型 | 必填 | 唯一标识 | 状态 | 关联 | 敏感处理 |
| ---- | ---- | ---- | ---- | ---- | ---- | ---- |
| `id` | string(uuid) | 是 | 是 | — | ProofBundle/AllocationRecord | 否 |
| `domain` | string | 是 | 否 | — | 签名字节 domain | 否 |
| `schema` | integer | 是 | 否 | — | 签名字节 schema | 否 |
| `resource_edge_root` | string(hex) | 是 | 否 | — | Merkle root | 否 |
| `allocation_state_commitment` | string(hex) | 是 | 否 | — | RootRecord 字段 | 否 |
| `mapping_version` | string(u64-decimal) | 是 | 否 | — | RootRecord 字段 | 否 |
| `map_epoch` | string(u64-decimal) | 是 | 否 | — | freshness | 否 |
| `ledger_state_version` | string(u64-decimal) | 是 | 否 | — | CAS anchor | 否 |
| `publisher_commitment` | string(hex) | 是 | 否 | — | Publisher identity | 否 |
| `publisher_key_id` | string | 是 | 否 | — | Registry | 否 |
| `signature` | string(base64) | 是 | 否 | — | Ed25519 | 否；只展示状态，不展示原始签名给普通用户 |
| `root_commitment` | string(hex) | 是 | 否 | — | R_auth.PI[12] | 否 |
| `status` | enum | 是 | 否 | `RECEIVED`, `SIGNATURE_VALID`, `FRESHNESS_VALID`, `TRUSTED`, `REJECTED` | Dashboard | 否 |
| `published_at` | string(date-time) | 是 | 否 | — | — | 否 |

`signature` 为永久必填且不得为 null：缺少签名或签名格式错误的记录在入口即拒绝，不持久化、不进入任何可信状态。`RECEIVED` 仅表示已接收格式良好的签名记录但尚未完成验证；只有 C.1 Adapter 验签、key registry、freshness 与 rollback 检查全部成功后，状态才能推进到 `SIGNATURE_VALID`、`FRESHNESS_VALID` 或 `TRUSTED`。不得以 nullable 签名字段暗示未签名记录可以通过可信验证。`domain` 与 `schema` 必须等于冻结常量，未知值拒绝。

`mapping_version` / `map_epoch` / `ledger_state_version` 的 API 表示为规范十进制字符串，范围 `0..=18446744073709551615`，匹配 `^(0|[1-9][0-9]*)$`，长度不超过 20。只接受规范十进制形式；拒绝负数、前导零（数字 `0` 除外）、小数、科学计数法、非数字字符和溢出。服务端必须先解析为 `u64`，再进入 `scalar_to_u64`、`resource_edge_root_record_signature_message` 与 RootCommit 的规范化流程；十进制字符串本身不是签名消息字节。既有签名字节口径为 `ASCII(domain) || 0x00 || schema_u32_le(4) || fr_le_bytes(32) || fr_le_bytes(32) || u64_le(8) || u64_le(8) || u64_le(8) || fr_le_bytes(32)`，源码位于 `experiments/p2_5_1_b3_3_1_auth_scope_chain/src/host.rs`；若未来源码口径变更必须以源码为准并先报告差异。

契约级边界向量：

| 输入 | 预期 | 依据 |
| ---- | ---- | ---- |
| `0` | accept | 规范十进制，`0` 是唯一允许的前导零形式 |
| `1` | accept | 规范十进制 |
| `18446744073709551615` | accept | `u64::MAX`，20 位 |
| `18446744073709551616` | reject | 溢出 `u64`，服务端解析失败 |
| `-1` | reject | 负号，不匹配规范十进制 |
| `01` | reject | 非规范前导零 |
| `1.0` | reject | 小数 |
| `1e3` | reject | 科学计数法 |

## 9. AllocationRecord

| 字段 | 类型 | 必填 | 唯一标识 | 状态 | 关联 | 敏感处理 |
| ---- | ---- | ---- | ---- | ---- | ---- | ---- |
| `id` | string(uuid) | 是 | 是 | — | AuthorizationRequest/Execution | 否 |
| `allocation_state_commitment` | string(hex) | 是 | 否 | — | R_auth.PI[10]/B318.PI[0] | 否 |
| `parent_allocation_id` | string(uuid) | 否 | 否 | — | AllocationRecord.id | 否 |
| `owner_agent_id` | string(uuid) | 是 | 否 | — | Agent.id | 否 |
| `resource_root_id` | string(uuid) | 是 | 否 | — | ResourceEdgeRoot.id | 否 |
| `version` | integer(int64) | 是 | 否 | — | CAS | 否 |
| `reserved` | integer(int64) | 是 | 否 | — | allocation state | 否 |
| `committed` | integer(int64) | 是 | 否 | — | allocation state | 否 |
| `released` | integer(int64) | 是 | 否 | — | allocation state | 否 |
| `status` | enum | 是 | 否 | `PENDING`, `RESERVED`, `COMMITTED`, `RELEASED`, `RECLAIMED` | — | 否 |
| `cas_history_id` | string | 否 | 否 | — | CAS log | 否 |
| `updated_at` | string(date-time) | 是 | 否 | — | — | 否 |

## 10. ExecutionReceipt

| 字段 | 类型 | 必填 | 唯一标识 | 状态 | 关联 | 敏感处理 |
| ---- | ---- | ---- | ---- | ---- | ---- | ---- |
| `id` | string(uuid) | 是 | 是 | — | Execution/Journal | 否 |
| `execution_id` | string(uuid) | 是 | 否 | — | Execution | 否 |
| `operation_id` | string(uuid) | 是 | 否 | — | Coordinator/Journal | 否 |
| `executor_id` | string | 是 | 否 | — | Executor key | 否 |
| `tool_name` | string | 是 | 否 | — | ToolCallBinding | 否 |
| `tool_schema_hash` | string(hex) | 是 | 否 | — | ToolCallBinding | 否 |
| `arguments_digest` | string(hex) | 是 | 否 | — | exact arguments | 否；不存原始 arguments |
| `authorization_digest` | string(hex) | 是 | 否 | — | ExecutorAuthorization v2 | 否 |
| `binding_digest` | string(hex) | 是 | 否 | — | ToolCallBinding | 否 |
| `result_digest` | string(hex) | 是 | 否 | — | signed result | 否 |
| `receipt_status` | enum | 是 | 否 | `SUCCEEDED`, `FAILED` | — | 否 |
| `signature_status` | enum | 是 | 否 | `PENDING`, `VALID`, `INVALID` | Dashboard | 否 |
| `created_at` | string(date-time) | 是 | 否 | — | — | 否 |

## 11. JournalEntry

| 字段 | 类型 | 必填 | 唯一标识 | 状态 | 关联 | 敏感处理 |
| ---- | ---- | ---- | ---- | ---- | ---- | ---- |
| `id` | string(uuid) | 是 | 是 | — | — | 否 |
| `seq` | integer(int64) | 是 | 否 | — | Journal chain | 否 |
| `prev_digest` | string(hex) | 是 | 否 | — | Journal chain | 否 |
| `entry_digest` | string(hex) | 是 | 否 | — | Journal chain | 否 |
| `operation_id` | string(uuid) | 是 | 否 | — | ExecutionReceipt | 否 |
| `phase` | enum | 是 | 否 | `INTENT`, `RESULT` | — | 否 |
| `payload_digest` | string(hex) | 是 | 否 | — | Journal payload | 否；不返回原始 payload |
| `executor_id` | string | 是 | 否 | — | INTENT/RESULT 一致 | 否 |
| `binding_digest` | string(hex) | 是 | 否 | — | ToolCallBinding | 否 |
| `receipt_digest` | string(hex) | 否 | 否 | — | RESULT 阶段 | 否 |
| `signature_status` | enum | 是 | 否 | `PENDING`, `VALID`, `INVALID` | Dashboard | 否 |
| `integrity_status` | enum | 是 | 否 | `PENDING`, `OK`, `FAILED` | Dashboard | 否 |
| `created_at` | string(date-time) | 是 | 否 | — | — | 否 |

## 12. 状态与 API 对齐

- `Agent`、`Delegation`、`Task` 字段对应 `ARCHITECTURE.md` MVP-1 与 OpenAPI 的 `AgentCreate`、`DelegationCreate`、`TaskCreate`。
- `AuthorizationRequest`、`ProofBundle`、`ResourceEdgeRoot` 对应 `/tasks/{id}/authorize`、`/proofs/verify`、`/resources/roots`。
- `AllocationRecord`、`ExecutionReceipt`、`JournalEntry` 对应 `/allocations/{id}`、`/executions`、`/journal`。
- `POST /proofs/verify` 的 `ProofVerifyRequest` 只接受 `resource_edge_root_id` 引用，不接受 `trusted_resource_edge_root_commitment`；服务端从 Trusted Root Registry 取记录并完成 C.1 检查后才可产生可信 root commitment。
- `ProofBundle` 的 `proof_status` / `anchor_status` / `root_status` 与 OpenAPI 三个枚举逐项一致；`VerificationResult.status` 复用 `OverallVerificationStatus`，按第 7 节派生条件计算，不新增整体状态枚举。该完整结果模型保留，`POST /proofs/verify` 当前只使用第 7A 节的 `ProofVerifyOutcome`。
- `trusted_resource_edge_root_commitment` 仅在 `root_status=MATCHED` 时必填；`PENDING` 与 `UNTRUSTED` 时 absent，且永远不从 `R_auth.PI[12]` 或调用方 public inputs 反向赋值。
- OpenAPI 的 `VerificationStatus` schema 使用 `ProofBundle` 与 `ResourceEdgeRoot` 的状态字段；不得引入未在本文定义的新绿色状态。
- `ResourceEdgeRoot` 的三个 u64 字段在 OpenAPI、本文与研究报告中统一为 `string` + canonical decimal pattern + `maxLength: 20`。
- B1.5 仅对齐 `O2PublicInputs.policy_version` 与 `RAuthPublicInputs.o2_policy_version` 两个字段。其他 `integer` / `int64` 字段保持历史 API 语义，尚未完成全 API u64 统一；本阶段测试通过不代表全 API 编码一致。
- Proof typed public inputs 的 Fr 字段使用 `FrHex64`：64 位小写 hex、32 字节 little-endian 编码、无 `0x` 前缀、规范域元素。该口径对照 `encoding.rs` 静态核验，未修改 Rust 实现。
- `failure_code` 记录当前适配层 `AdapterError::failure_code()` 全部五类前缀：`Wire(...)` / `UnknownVkSet(...)` / `RootTrust(...)` / `ProofVerification(...)` / `DuplicateVkSet(...)`，其中 `DuplicateVkSet(...)` 属于服务端 Registry 初始化错误而非请求失败；这不是 C.0 冻结的公共错误码枚举。这些内部 Debug 前缀不进入 `ProofVerifyOutcome` 或外部错误响应。
- `POST /proofs/verify` 的 HTTP 与外部错误映射已在 B2-2.0 冻结，见第 7A 节；200/400/401/422/500/504 分别表达同步结论、请求错误、认证错误、VK Set 前置条件错误、进程故障与进程超时，进程故障与超时不得伪装成验证结论。

最终状态：

```text
P2_5_1_C_0_R2 = READY_FOR_INDEPENDENT_REVIEW
```
