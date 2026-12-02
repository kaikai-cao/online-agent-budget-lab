# Web Data Model — P2.5.1-C.0 Baseline

## 0. 通用约定

- 本文件定义 MVP 初始数据契约，不代表当前已实现数据库或 API。
- 时间字段使用 RFC 3339 UTC 字符串；字段值使用十六进制字符串表示 Fr/digest；所有 digest 字段在服务端计算或校验。
- 主键统一使用 `id`；对外可引用 id，不得对外暴露私钥、holder secret、完整 witness、签名密钥、原始敏感 arguments 或内部文件路径。
- 状态字段只允许本文列出的枚举值；未知状态必须拒绝。
- `sensitive` 表示字段必须在服务端加密存储或只存引用/hash，并不得出现在普通 API 响应。
- 可信 root commitment 只能由 C.1 Trust Adapter 在服务端产生。API 请求体不得携带 `trusted_resource_edge_root_commitment`；调用方只提交 `resource_edge_root_id` 引用；proof public input 也不得作为可信 root 来源。
- `必填=条件` 字段必须满足本文对应实体小节列出的生命周期规则，OpenAPI 中以 `nullable: true` 加条件说明表达，不得解释为永久可选。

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
| `o2_proof` | string(base64) | 条件 | 否 | — | O2 proof | 否；公开证明对象 |
| `r_auth_proof` | string(base64) | 条件 | 否 | — | R_auth proof | 否 |
| `b318_proof` | string(base64) | 条件 | 否 | — | B318 proof | 否 |
| `o2_public_inputs` | object | 条件 | 否 | — | 5 字段 typed PI | 否 |
| `r_auth_public_inputs` | object | 条件 | 否 | — | 13 字段 typed PI | 否 |
| `b318_public_inputs` | object | 条件 | 否 | — | 3 字段 typed PI | 否 |
| `vk_set_id` | string | 是 | 否 | — | 服务端 pinned VK | 否；不接受 bundle 自带 VK |
| `trusted_resource_edge_root_commitment` | string(hex) | 条件 | 否 | — | C.1 Adapter 校验成功后的服务端输出 | 否；仅服务端写入，调用方不得提交 |
| `proof_status` | enum | 是 | 否 | `PENDING`, `VALID`, `INVALID` | Dashboard | 否 |
| `anchor_status` | enum | 是 | 否 | `PENDING`, `VALID`, `INVALID` | Dashboard | 否 |
| `root_status` | enum | 是 | 否 | `PENDING`, `MATCHED`, `UNTRUSTED` | Dashboard | 否 |
| `failure_code` | string | 否 | 否 | — | `ThreeProofVerificationError` 映射 | 否 |
| `created_at` | string(date-time) | 是 | 否 | — | — | 否 |

**三层 root 工件必须区分，不得混为一谈：**

1. `resource_edge_root_id`：调用方提交的 RootRecord 引用，只标识记录，不是 commitment 值。
2. `ResourceEdgeRoot`：Trusted Root Registry 保存的 RootRecord，含签名、publisher key id 与版本字段。
3. `trusted_resource_edge_root_commitment`：C.1 Adapter 完整验证成功后由服务端写入的输出。禁止从 proof public input 反向复制 root 当可信值。

**生命周期与条件必填规则**（沿用现有 `proof_status` / `anchor_status` / `root_status` 三个状态字段，不引入新枚举）：

- `PENDING`（三个状态字段均为 `PENDING`）：三份 proof 与三组 public inputs 允许缺失或为空；`vk_set_id`、`resource_edge_root_id`、三个状态字段与 `created_at` 必须存在。
- `SUBMITTED / VERIFYING`（任一状态字段离开 `PENDING`）：三份 proof、三组 public inputs、`vk_set_id`、`resource_edge_root_id` 必须齐全。
- `VERIFIED / REJECTED`（出现 `VALID`/`INVALID`/`MATCHED`/`UNTRUSTED` 终值）：保存实际验证结果与对应状态；`root_status=MATCHED` 只在 C.1 七步全部成功后出现，`trusted_resource_edge_root_commitment` 此时必须存在；失败时记录 `failure_code`。

## 8. ResourceEdgeRoot

| 字段 | 类型 | 必填 | 唯一标识 | 状态 | 关联 | 敏感处理 |
| ---- | ---- | ---- | ---- | ---- | ---- | ---- |
| `id` | string(uuid) | 是 | 是 | — | ProofBundle/AllocationRecord | 否 |
| `domain` | string | 是 | 否 | — | 签名字节 domain | 否 |
| `schema` | integer | 是 | 否 | — | 签名字节 schema | 否 |
| `resource_edge_root` | string(hex) | 是 | 否 | — | Merkle root | 否 |
| `allocation_state_commitment` | string(hex) | 是 | 否 | — | RootRecord 字段 | 否 |
| `mapping_version` | integer(int64) | 是 | 否 | — | RootRecord 字段 | 否 |
| `map_epoch` | integer(int64) | 是 | 否 | — | freshness | 否 |
| `ledger_state_version` | integer(int64) | 是 | 否 | — | CAS anchor | 否 |
| `publisher_commitment` | string(hex) | 是 | 否 | — | Publisher identity | 否 |
| `publisher_key_id` | string | 是 | 否 | — | Registry | 否 |
| `signature` | string(base64) | 是 | 否 | — | Ed25519 | 否；只展示状态，不展示原始签名给普通用户 |
| `root_commitment` | string(hex) | 是 | 否 | — | R_auth.PI[12] | 否 |
| `status` | enum | 是 | 否 | `RECEIVED`, `SIGNATURE_VALID`, `FRESHNESS_VALID`, `TRUSTED`, `REJECTED` | Dashboard | 否 |
| `published_at` | string(date-time) | 是 | 否 | — | — | 否 |

`signature` 为永久必填且不得为 null：缺少签名或签名格式错误的记录在入口即拒绝，不持久化、不进入任何可信状态。`RECEIVED` 仅表示已接收格式良好的签名记录但尚未完成验证；只有 C.1 Adapter 验签、key registry、freshness 与 rollback 检查全部成功后，状态才能推进到 `SIGNATURE_VALID`、`FRESHNESS_VALID` 或 `TRUSTED`。不得以 nullable 签名字段暗示未签名记录可以通过可信验证。`domain` 与 `schema` 必须等于冻结常量，未知值拒绝；`mapping_version` / `map_epoch` / `ledger_state_version` 必须是规范化 u64（拒绝负数、溢出与非规范编码）。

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
- OpenAPI 的 `VerificationStatus` schema 使用 `ProofBundle` 与 `ResourceEdgeRoot` 的状态字段；不得引入未在本文定义的新绿色状态。

最终状态：

```text
P2_5_1_C_0_R1 = READY_FOR_INDEPENDENT_REVIEW
```
