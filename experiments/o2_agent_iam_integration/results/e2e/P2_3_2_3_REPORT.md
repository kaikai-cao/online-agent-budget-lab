# P2.3.2.3 — O2 Groth16 × Agent IAM 执行链集成报告

- 阶段：`P2.3.2.3 — O2 Groth16 × Agent IAM 执行链集成`
- 父提交：`66cede059bd0e9569afb6e1133c256afc321a2a8`
- 分支：`p2-3-2-3-o2-agent-iam-integration`
- worktree：`D:\Research\online-agent-budget-lab-p2-3-2-3-o2-agent-iam-integration`
- 新增目录：`experiments/o2_agent_iam_integration/`
- 门禁记录：`evidence/unrelated_main_worktree_artifacts.txt`（`UNRELATED_MAIN_WORKTREE_ARTIFACTS=ISOLATED`）

## 0. 结论

本阶段把 B.1.1 冻结的 O2 `identity_direct` Groth16 关系接入真实 IAM 授权—执行—审计链，形成可运行路径：

```text
IAM Approval → AA Credential → AC-1/O2 Anchor Issuer → O2 Groth16 Proof
→ minimized Verifier → Nullifier Consume → Provider Mutation
→ ProviderEvent → ExecutionLinkRecord → Journal RESULT → Receipt
```

12 项阶段验收标准全部满足；`E2E-01` 至 `E2E-12` 全部 PASS。结论仅覆盖实验原型、证据链闭合与工程可执行性，不宣称形式化匿名性、不可关联性、Groth16 证明 Provider 执行、生产级安全或分布式全局防重放。

## 1. 新增内容与冻结边界

新增：

- Rust `o2cli`：O2 Setup、Anchor 签发、Proof、Verifier Gate、Nullifier 查询。
- Python `o2_integration.py`：IAM 场景装配、最小化 Verifier payload、`ExecutionLinkRecord` 构造与恢复校验。
- `run_e2e.py`：E2E-01 至 E2E-12 矩阵与证据输出。
- `results/e2e/`：运行日志、测试清单、公共输入/proof、摘要链、Verifier-view、性能数据和本报告。

未修改：

- `experiments/agent_iam_zkp_ac1/`（A）；
- `experiments/agent_iam_zkp_ac1_perf/`（B）；
- `experiments/agent_iam_zkp_ac1_b1/`（B.1）；
- `experiments/agent_iam_zkp_ac1_b1_1/`（B.1.1）；
- P2.2/P2.2.1、P2.3.1、ProviderEvent、Journal、Receipt 及历史证据；
- 主 worktree 中三个 R2.4 未跟踪目录只读隔离，未清理、移动或删除。

## 2. 接口映射与适配理由

旧 `ApprovalAnchor` 绑定 P2.1.1 的五个 public inputs，不能承载 O2 的 `approval_tag` / `request_commit` / `op_digest` 语义；旧 `RemoteIamCommandExecutor` 不生成 `ExecutionLinkRecord`；旧 `authorize()` 仍向 Verifier 暴露完整 context/credential。因此本阶段通过新增独立适配层复用冻结模块，而不是重写冻结实现。详见 `INTERFACE_MAP.md`。

## 3. O2 证明与 Verifier 边界

- Relation：`p2-3-2-2-b-ac1-identity-direct-v1`。
- Public inputs：`approval_tag`、`request_commit`、`policy_version`、`op_digest`、`nullifier`。
- 真实路径：O2 setup、prove、verify 均调用 Arkworks Groth16；未用 mock 或硬编码 ACCEPT。
- Anchor Issuer 验证真实 Approval 签名、AA Credential 签名、有效期和上下文，随后签发只含随机化公开值的最小 Anchor。
- 普通 Verifier 仅接收：
  `anchor`、`submitted_public`、`proof_hex`、`operation_id`、`binding_digest`、`execution_link_tag`、`created_at`。
- Verifier payload 实测 2649 bytes；未出现完整身份、Credential、原始 Approval、属性明文或私有 witness 字段。
- 电路约束的是 SHA-256 编码后的域元素关系，不证明 SHA-256 原像；外部来源真实性仍由 Anchor Issuer 承担。

## 4. ExecutionLinkRecord 与无环摘要

摘要顺序：

1. `provider_event_digest`；
2. 不含 LinkRecord 的 `result_core_digest`；
3. Executor 签名 `ExecutionLinkRecord`，绑定 `result_core_digest`、`provider_event_digest`、AC-1 execution tag、nullifier 和 INTENT ID；
4. 最终 RESULT = `result_core + execution_link_record`；
5. Receipt 对最终 RESULT 签名。

LinkRecord 不引用最终 RESULT 或 Receipt；Receipt 引用包含 LinkRecord 的最终 RESULT，因此无自引用。恢复时重新验证 Provider 签名、LinkRecord 签名、result_core_digest、字段绑定、Journal/Receipt 一致性。

`operation_id` 与 `binding_digest` 由 `approval_tag`、`op_digest`、`nullifier`、`anchor_tag` 等公开/随机值派生；未复用 `approval_digest`、`request_ref`、`member_id`、`group_id` 作为 Verifier-facing 标识。

## 5. E2E 矩阵

| ID | 场景 | 结果 | 失败层 / 证据 |
| --- | --- | --- | --- |
| E2E-01 | 合法 O2 授权与 IAM mutation | PASS | Groth16 verify、nullifier、Provider、Journal、Receipt 全链成功；mutation=1 |
| E2E-02 | 替换证明/篡改公共输入 | PASS | Groth16 Verify：`O2_GROTH16_VERIFY_FAILED` |
| E2E-03a | 旧关系证明提交 O2 验证器 | PASS | Groth16 Verify：`O2_GROTH16_VERIFY_FAILED` |
| E2E-03b | O2 证明提交旧验证器 | PASS | Legacy field-binding（pre-Groth16）：`REJECT_FIELD_BINDING` |
| E2E-04 | 重放相同 nullifier | PASS | `RECOVERY_ALLOWED`；mutation_count 保持 1 |
| E2E-05 | 修改 operation/target | PASS | Anchor Issuer trust validation：`ApprovalContext` |
| E2E-06a | 篡改 Anchor | PASS | Anchor signature：`AC1_ANCHOR_SIGNATURE_INVALID` |
| E2E-06b | 篡改 Credential | PASS | AA Credential signature：`SignatureLength` |
| E2E-07 | 篡改 ProviderEvent | PASS | Provider signature invalid |
| E2E-08a | 篡改 LinkRecord 签名 | PASS | Executor signature invalid |
| E2E-08b | 重签但改绑定字段 | PASS | LinkRecord nullifier 与 Gate 结果不一致 |
| E2E-09 | 篡改 Journal RESULT | PASS | Journal operation binding mismatch |
| E2E-10 | Provider 执行后响应丢失 | PASS | 恢复成功；dispatch_count=1、mutation_count=1 |
| E2E-11 | 篡改 Receipt 对应 RESULT | PASS | `Receipt final RESULT mismatch` |
| E2E-12 | Verifier-view 隐私 | PASS | 字段集合精确；无禁用字段或禁用子串 |

诚实说明：E2E-03b 的旧验证器在字段绑定层先拒绝，未进入 Groth16 Verify；因此该方向只能表述为“旧验证器链拒绝 O2 证明”，不能表述为“旧 VK 在 Groth16 Verify 层拒绝”。正向 E2E-03a 明确在 O2 Groth16 Verify 层拒绝旧证明。

## 6. 性能与开销

单轮实测（非性能研究，CLI 进程启动和场景装配计入授权耗时）：

| 指标 | 数值 |
| --- | --- |
| O2 proof 大小 | 192 B |
| O2 prove（CLI 内计时） | 266 ms（E2E-01） |
| O2 verify（CLI 内计时） | 3 ms（E2E-01） |
| 端到端授权耗时 | 1534 ms |
| 端到端执行耗时 | 75 ms |
| 旧关系 prove（同一 runner，单样本） | 654 ms |
| O2 prove（同一 runner，单样本） | 250 ms |

相对旧链路新增的步骤：

1. O2 独立 setup 与版本化 PK/VK；
2. AA Credential + IAM Approval 的 O2 Anchor 重新验证与签名；
3. Holder 随机材料生成（`identity_blinding`、`rho_req`、`rho_tag`、`anchor_tag`）；
4. O2 proof 生成与独立 Groth16 verify；
5. `ExecutionLinkRecord` 签名、摘要与恢复校验；
6. `result_core_digest` 与最终 RESULT/Receipt 分层绑定。

这些数据不用于推断普遍性能优势；未与 B.1.1 的 setup 测量混用。

## 7. 验收标准

| 标准 | 结果 |
| --- | --- |
| `O2_REAL_GROTH16_INTEGRATION` | PASS |
| `ANCHOR_ISSUER_TRUST_BOUNDARY` | PASS |
| `MINIMIZED_VERIFIER_VIEW` | PASS |
| `NULLIFIER_REPLAY_PROTECTION` | PASS |
| `PROVIDER_EXECUTION_LINK` | PASS |
| `EXECUTION_LINK_RECORD_SIGNATURE` | PASS |
| `JOURNAL_RESULT_BINDING` | PASS |
| `RECEIPT_FINAL_RESULT_BINDING` | PASS |
| `RECOVERY_NO_REDISPATCH` | PASS |
| `E2E_TESTS` | PASS |
| `FROZEN_BASELINES_UNMODIFIED` | PASS（提交前最终核验见 git diff/status） |
| `EVIDENCE_HASHES` | PASS（见 `SHA256SUMS.txt`） |

`P2_3_2_3_SCOPE=PASS`。

## 8. 不做/不声称

- 不追加 Groth16 微优化；
- 不声明形式化匿名性或不可关联性；
- 不声明 Groth16 证明本身证明 Provider 实际执行；
- 不把本地 SQLite nullifier 消费描述为分布式全局防重放；
- 不实现 PLONK、Halo2、Nova 或 Folding；
- 不把本阶段判定为论文或生产 GO。
