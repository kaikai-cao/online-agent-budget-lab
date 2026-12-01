# P2.3.2.3 — 接口映射与最小适配层说明

## 1. 复用边界

本阶段只新增 `experiments/o2_agent_iam_integration/`，未修改任何冻结模块。

直接复用：

| 冻结模块 | 复用内容 | 原因 |
| --- | --- | --- |
| `agent_iam_zkp_ac1` / `agent_iam_zkp_ac1_perf` | AC-1 relation、O2 `identity_direct` circuit、setup/prove/verify | 这是 B.1.1 已冻结的 O2 密码学关系 |
| `agent_iam_zkp_iam_integration` | AA Credential、Approval 验签、AnchorIssuerConfig、T1TrustConfig、NullifierStore | 保留既有属性来源与信任根，不重写冻结实现 |
| `iam_mutation_recovery` | ApprovalAuthority、ProviderSimulator、ProviderEvent、ProviderStore、Journal、ExecutionReceipt | 保留真实 IAM mutation、恢复和证据链语义 |
| `online_budget` | canonical JSON、Journal 客户端、Receipt 签名验证 | 保持与既有实验的一致性 |

## 2. 必须新增适配层的原因

1. 旧 `ApprovalAnchor` 绑定旧 P2.1.1 的五个 public inputs（`approval_id` / `approval_commit` / …），不能直接承载 O2 的 `approval_tag` / `request_commit` / `op_digest` 语义。
2. 旧 `RemoteIamCommandExecutor` 写 Journal RESULT 与 Receipt，但不生成 `ExecutionLinkRecord`，无法证明 AC-1 标签与 ProviderEvent 的绑定。
3. 旧 `integration.authorize()` 把 `anchor`、`credential`、`context` 全部发给 Verifier，不符合最小化 Verifier-view privacy。
4. 旧 relation 的字段映射与 O2 的 witness 编码不同，不能用旧 CLI 替代 O2 证明路径。

因此本阶段新增：

- Rust `o2cli`：独立 O2 Setup、Anchor 签发、证明、Verifier Gate、Nullifier 持久化查询。
- Python `o2_integration.py`：IAM 场景装配、最小化 Verifier payload、Executor 侧 `ExecutionLinkRecord` 构造与恢复校验。
- `run_e2e.py`：E2E-01 至 E2E-12 测试矩阵与原始证据输出。

## 3. 实际端到端路径

```text
IAM Approval Authority
  -> AA Credential
  -> AC-1/O2 Anchor Issuer（验证 Approval、Credential、上下文并签名 Anchor）
  -> Holder/Prover（只读私有文件，生成 O2 proof）
  -> O2 Verifier（验 Anchor、对齐 public inputs、验 Groth16、消费 nullifier）
  -> AC-1 Executor（写 INTENT、调用 Provider）
  -> Provider signed Event
  -> Executor signed ExecutionLinkRecord
  -> Journal RESULT
  -> Receipt 签最终 RESULT
```

## 4. ExecutionLinkRecord 的无环摘要顺序

```text
provider_event_digest
  -> result_core_digest（不含 LinkRecord）
  -> ExecutionLinkRecord（签 result_core_digest + provider_event_digest + AC-1 标签）
  -> 最终 RESULT = result_core + ExecutionLinkRecord
  -> Receipt 对最终 RESULT 签名
```

LinkRecord 不引用最终 RESULT 或 Receipt，Receipt 引用包含 LinkRecord 的最终 RESULT，因此无自引用。

## 5. Verifier-facing 标签

普通 Verifier 只看到：

- O2 Anchor（ issuer/key、有效期、五个 public inputs、随机化标签、签名）；
- 五个 public inputs；
- proof；
- `operation_id`、`binding_digest`、`execution_link_tag`；
- `created_at`。

这些 operation/binding 标识由 `approval_tag`、`op_digest`、`nullifier`、`anchor_tag` 等公开/随机值派生，不复用 `approval_digest`、`request_ref`、`member_id`、`group_id`。

## 6. 诚实边界

- 电路不证明 SHA-256 原像；外部来源真实性由 Anchor Issuer 的可信验证边界承担。
- Groth16 proof 不证明 Provider 实际执行；执行事实由 ProviderEvent、`ExecutionLinkRecord`、Journal 和 Receipt 共同承担。
- 本阶段不声称形式化匿名性、不可关联性、生产级安全或分布式全局防重放。
- Nullifier 的一次性消费是本地 SQLite + `BEGIN IMMEDIATE` 的实验机制。
