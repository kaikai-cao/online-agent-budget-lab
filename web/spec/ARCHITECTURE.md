# Web System Architecture — P2.5.1-C.0 Baseline

## 0. 状态与边界

- 本文是 MVP 契约基线，不代表这些 HTTP API、服务或 Dashboard 已经实现。
- 当前仓库中已存在的唯一 HTTP 服务是 `src/online_budget/http_api.py::CoordinatorHTTPServer` / `CoordinatorRequestHandler`，仅 loopback，端点为 `/health`、`/v1/leases/*`、`/v1/budget/*`。新设计必须保留这些 `/v1/*` 契约，不得覆盖或替换。
- Journal Service 当前是 Windows Named Pipe 服务：`src/online_budget/journal_service_main.py`；E1 Coordinator 是 JSON Lines stdio 服务：`experiments/d11_3_c_coordinator/src/bin/e1_service.rs`。Web 层应通过受控 adapter 调用，不重写其安全逻辑。
- 本阶段不修改 Rust 电路、证明验证器、Host bridge 或 Cargo 文件。

## 1. 总体架构

```text
Browser / Verification Status Dashboard
        |
        v
Web API Gateway (authn, authz, rate limit, audit)
        |
        +--> Agent & Delegation Service
        +--> Task & Authorization Service
        +--> Proof Service (O2 / R_auth / B318 verify adapters)
        +--> ResourceEdgeMap Root Service
        +--> Allocation Ledger Adapter
        +--> Executor Gateway Adapter
        +--> Journal / Audit Adapter
        |
        v
Postgres/SQLite state + object store + existing Rust/Python CLIs/services
```

原则：

1. Web 层只编排、呈现和持久化状态；不重新实现 Groth16 验证、签名验证、CAS 或 Journal 追加逻辑。
2. 每个密码学或外部状态检查必须产生独立状态记录；前端不能从一个“总成功”推断所有子检查通过。
3. 私钥、holder secret、完整 witness、签名密钥和敏感参数不进入前端，也不进入普通 API 响应。
4. 现有 loopback Coordinator HTTP API 是受保护的 D9 服务，新 Web API Gateway 应通过 adapter 访问，而非让浏览器直连。

## 2. 模块清单

| 模块 | 职责 | 主要输入 | 主要输出 | 信任边界 | 当前源码映射 | 当前 Web 状态 |
| ---- | ---- | ---- | ---- | ---- | ---- | ---- |
| Agent Management | 维护 agent 标识、状态、公钥/凭据引用 | agent id、display name、owner、public key ref | Agent 记录 | 不持有 holder secret | `src/online_budget/agent_runtime.py`、`grants.py`；`experiments/p2_5_1_b3_3_1_auth_scope_chain/src/native.rs` 的 `Scope`/`Credential` 数据模型 | `NOT IMPLEMENTED` |
| Delegation / Credential Management | 建立 parent→child delegate、凭据签发/撤销引用 | parent/child、scope、depth、expiry、cost cap | Delegation/Credential 记录 | Issuer/Registry 真实性由外部验签保证 | `experiments/agent_iam_zkp_iam_integration/src/attribute_authority.rs`：`AttributeAuthority`；`attribute_credential.rs`；`experiments/p2_5_1_b3_3_1_auth_scope_chain/src/native.rs`：`DelegationEdge` | `NOT IMPLEMENTED` |
| Task Submission | 创建 root task、subtask、assignment 与请求字段 | task body、op、target、resource、args、cost | Task/Assignment 记录 | root task pin 必须来自可信配置 | `src/native.rs`：`task_commit_native`、`assignment_commit_native`、`subtask_commit_native`；`src/host.rs`：`check_root_task_pin`、`parent_task_assignment_message` | `NOT IMPLEMENTED` |
| Authorization Service | 规范化请求、调用 gate、记录 PI 与锚点 | AuthorizationRequest、credential、proof refs | AuthorizationDecision、PI 快照 | 不伪造 proof；不把 host 检查显示成 R1CS 证明 | `experiments/agent_iam_zkp_iam_integration/src/authorization.rs`：`run_gate`、`run_gate_with_credential`、`run_gate_with_anchor`；`experiments/agent_iam_zkp_ac1/src/ac1_public_inputs.rs` | `NOT IMPLEMENTED` |
| Proof Generation / Verification | 提交 ProofBundle，调用现有 verifier，保存状态和错误码 | O2/R_auth/B318 proof、typed PI、VK id、trusted root | VerificationResult | VK 由服务端 pin；bundle 自带 VK 不接受 | `experiments/p2_5_1_b3_cross_proof_verifier/src/lib.rs`：`O2RAuthB318ThreeProofVerifier`、`ThreeProofBundle`、`ThreeProofVerificationError`；`opt_identity_direct` 等 prove API | `NOT IMPLEMENTED` |
| ResourceEdgeMap Service | 规范化 edge set、构造 root record、验签与 epoch 检查 | canonical edges、RootRecord、publisher key id | trusted root commitment、root status | Publisher signature/Registry/freshness 是外部信任 | `experiments/p2_5_1_b3_host_boundary/src/lib.rs`：`normalize_edge_set`；`experiments/p2_5_1_b3_3_1_auth_scope_chain/src/host.rs`：`resource_edge_root_record_signature_message`、`check_resource_edge_root_commit` | `NOT IMPLEMENTED` |
| Allocation Ledger | 查询 allocation record，CAS 提交状态变更 | allocation id、expected version、状态 | AllocationRecord、CAS result | D9/D11 CAS 不等于 P2.5.1 allocation tree | `src/online_budget/coordinator.py`：`OnlineBudgetCoordinator.consume`；`experiments/d11_3_c_coordinator/src/state_store.rs`：`StateStore::cas_commit` | `NOT IMPLEMENTED` |
| Executor Gateway | 构造 capability、校验 exact arguments、调用受控 executor | ToolCallBinding、budget receipt、authorization | ExecutionReceipt | receipt 不证明工具真实执行 | `src/online_budget/executor.py`：`_DispatchCapability`、`prepare_tool_call`、`_dispatch_and_seal`；`tool_binding.py`；`execution_receipts.py` | `NOT IMPLEMENTED` |
| Journal / Audit Service | 记录 INTENT/RESULT、幂等、完整性检查与查询 | operation id、phase、payload、receipt | JournalEntry、checkpoint | Journal 是签名记录者，不是执行真实性证明者 | `src/online_budget/journal.py`：`AuthorityJournal`；`journal_service.py`；`journal_receipt_validator.py`；`journal_idempotency.py` | `NOT IMPLEMENTED` |
| Verification Status Dashboard | 展示逐步验证状态、证据链接和错误 | verification id、proof id、execution id | 状态视图 | 只显示已执行且成功的检查 | 无现成 UI；`experiments/o2_agent_iam_integration/results/e2e/verifier_view.json` 仅可作数据样例 | `NOT IMPLEMENTED` |

## 3. 服务交互与状态转换

### 3.1 Authorization → Proof → Verification

```text
DRAFT -> REQUEST_NORMALIZED -> AUTHORIZATION_PENDING -> AUTHORIZED
      -> PROOF_PENDING -> PROOF_VERIFIED
      -> ANCHORS_VERIFIED -> TRUSTED_ROOT_MATCHED
      -> FAILED(<reason>)
```

- `PROOF_VERIFIED` 仅代表三份 Groth16 proof 各自验证成功。
- `ANCHORS_VERIFIED` 仅代表六个跨证明 field equality 通过。
- `TRUSTED_ROOT_MATCHED` 只有在 root 验签、registry、epoch/version 检查完成后才能置位。
- 任一失败保留错误码和阶段，不回退为 `AUTHORIZED`。

### 3.2 Allocation → Execution → Journal

```text
ALLOCATION_PENDING -> ALLOCATION_COMMITTED -> EXECUTION_INTENT
      -> EXECUTION_AUTHORIZED -> RECEIPT_SIGNED
      -> JOURNAL_INTENT_RECORDED -> JOURNAL_RESULT_RECORDED
      -> RECOVERY_REQUIRED / FAILED(<reason>)
```

- `ALLOCATION_COMMITTED` 必须由真实 CAS 成功返回。
- `EXECUTION_AUTHORIZED` 必须由 Executor capability 检查成功返回。
- `RECEIPT_SIGNED` 不等于外部工具真实执行。
- `JOURNAL_INTENT_RECORDED` 与 `JOURNAL_RESULT_RECORDED` 是两条独立记录，不可合并显示。

## 4. Verification Status Dashboard 语义

前端必须支持以下独立状态；只有实际执行对应检查且成功时才能显示绿色：

| 状态 | 绿色条件 | 禁止的越权展示 |
| ---- | ---- | ---- |
| Proof Valid | 三份 proof 在各自 pinned VK 下验证成功 | 不得显示“整个协议安全” |
| Cross-Proof Anchors Valid | O2→R_auth 三锚点与 R_auth→B318 三锚点全部相等 | 不得把 commitment equality 说成字段原像相同 |
| Trusted Root Matched | RootRecord 验签、publisher key、epoch、version 检查完成且 root commitment 相等 | 不得仅凭 proof PI[12] 自洽置绿 |
| Ledger State Fresh | AllocationRecord version 与 trusted anchor 检查通过 | 不得把 D10/D11 CAS 冒充 P2.5.1 allocation tree |
| Allocation CAS Committed | 真实 CAS 提交返回成功且 allocation record 已持久化 | 不得声称 exactly-once 或跨库原子性 |
| Executor Authorized | capability 未消费、executor/admission digest 匹配 | 不得声称 receipt 证明外部执行 |
| Journal INTENT Recorded | 签名 INTENT 已追加且完整性验证通过 | 不得显示“工具已执行” |
| Journal RESULT Recorded | 签名 RESULT 已追加，receipt 与 INTENT 绑定校验通过 | 不得声称 Journal 是执行真实性证明 |

## 5. 与现有代码的边界

- Web API Gateway 不直接暴露 `zkcli`、`o2cli`、`e1_service` 的原始 stdin/stdout 协议；应封装为具有输入校验、超时、错误码和审计记录的 adapter。
- Proof Service 必须服务端 pin 三套 VK；不接受客户端上传 VK。
- ResourceEdgeMap Service 必须先调用 `normalize_edge_set`，再生成电路输入；不得让调用方直接提交未规范化 Fr 数组。
- Journal HTTP 查询必须从 `JournalService`/`AuthorityJournal` 读取，不得直接读取签名文件后自行拼接状态。
- Dashboard 不得展示完整 witness、holder secret、private key、signature material 或原始敏感 arguments。

## 6. Web MVP 实施路线

### MVP-1：Agent、Delegation、Task 基本管理与 API

范围：实现 `POST/GET /agents`、`POST/GET /delegations/{id}`、`POST/GET /tasks/{id}`，基础认证和审计。

验收标准：

- 能创建并按 id 查询 Agent、Delegation、Task。
- Delegation 记录包含 scope、depth、expiry、policy_version、cost cap 字段；Web 层不声称这些已由 R1CS 证明。
- 所有写操作有 actor、timestamp、request id 和幂等键。
- 未授权访问、重复 id、缺字段均返回稳定错误码。
- 不触碰任何 R1CS/proof verifier。

### MVP-2：ProofBundle 提交与三证明验证

范围：实现 `POST /proofs/verify`、`GET /proofs/{id}`，接入 `O2RAuthB318ThreeProofVerifier`。

验收标准：

- 服务端 pin 三套 VK；bundle 自带 VK 字段一律拒绝。
- 能展示 Proof Valid 与 Cross-Proof Anchors Valid 的独立状态。
- 已有负例可通过 API 复现：invalid proof、六类 anchor mismatch、untrusted root、wrong public input、VK swap。
- 验证失败时保留精确阶段和错误码，不把失败折叠成通用错误。
- 不显示 Trusted Root Matched 绿色，除非 C.1 adapter 已接入。

### MVP-3：ResourceEdgeMap 与 Allocation Ledger

范围：实现 `GET /resources/roots`、`GET /allocations/{id}`，接入 trusted root adapter 与 AllocationRecord/CAS adapter。

验收标准：

- RootRecord 验签、publisher key、epoch、version 检查均有独立结果。
- Trusted Root Matched 只能由 adapter 成功后置位。
- `GET /allocations/{id}` 显示 allocation_state_commit、version、status 和 CAS history。
- stale version 与并发同 version 提交有负例测试；只一个成功。
- 明确区分 D9/D11 已有 CAS 与 P2.5.1 Allocation Ledger 是否已实现。

### MVP-4：Executor Gateway 与 Journal

范围：实现 `POST /executions`、`GET /executions/{id}`、`GET /journal`、`GET /journal/{id}`。

验收标准：

- 能展示 Executor Authorized、Receipt Signed、Journal INTENT/RESULT 四个独立状态。
- exact arguments mismatch、authorization v1/v2 mismatch、wrong executor receipt、RESULT before INTENT 均返回稳定错误。
- receipt 验签成功后页面文案必须写“Receipt Signed”，不得写“Execution Proven”。
- Journal integrity check 失败时展示 `RECOVERY_REQUIRED` 或明确错误，不得自动覆盖。
- 不声称跨库原子性、exactly-once 或全局抗回滚。

### MVP-5：完整端到端演示、攻击测试、性能与审计可视化

范围：串联 Agent → Delegation → Task → Authorization → Proof → ResourceRoot → Allocation → Execution → Journal。

验收标准：

- 正例完整走通并逐项显示 8 个验证状态。
- 攻击用例至少覆盖：scope expansion、credential parent mismatch、request mismatch、op digest mismatch、anchor mismatch、untrusted root、stale allocation、argument mismatch、receipt wrong executor、journal reorder。
- 性能页面只展示有预注册样本协议支撑的指标；调试单次观测不得显示为性能结论。
- 审计可视化能按 operation id 关联 proof id、root id、allocation id、execution id 与 journal sequence。
- 最终报告明确剩余外部信任边界，不生成“系统已形式化安全”或“工具执行已被密码学证明”的文案。

## 7. 未完成事项

- 以上 Web API、服务、UI、持久化模型和 adapter 当前全部 `NOT IMPLEMENTED`。
- 现有 `src/online_budget/http_api.py` 仅提供 D9 loopback Coordinator API，不能替代本文的新 Web 契约。
- 本阶段没有实现 C.1 trusted root adapter，也没有修改任何电路或验证器。

最终状态：

```text
P2_5_1_C_0 = READY_FOR_INDEPENDENT_REVIEW
```
