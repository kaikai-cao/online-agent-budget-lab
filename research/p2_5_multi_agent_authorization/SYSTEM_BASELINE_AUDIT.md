# P2.5.0 — SYSTEM BASELINE AUDIT

## 0. 文档状态与证据规则

| 项 | 值 |
|---|---|
| 阶段 | P2.5.0 Multi-Agent Authorization Model and Research Problem Definition |
| 仓库基线 | `e38f037eb86adbf9dadf7c6eb4e83762de314326` |
| 审计范围 | `online-agent-budget-lab` 中现有 O2 单 Agent 授权、执行绑定、Receipt/Journal 与 P2.4.x 冻结证据 |
| 本阶段变更 | 仅新增研究文档；不修改实现、测试、冻结证据或基准报告 |
| 证据规则 | 每项结论尽量对应实际文件、函数、测试或报告；历史总结不单独作为证据 |

本文件回答 P2.5.0 任务 A：**现有系统能够验证什么、绑定什么、公开什么、隐藏什么，以及哪些能力不能直接推广到多 Agent 场景。**

---

## 1. 审计结论摘要

1. 当前 O2 是一个**单审批实例、单操作、单目标**的授权关系：它证明存在一组私有 witness 满足冻结关系 `p2-3-2-2-b-ac1-identity-direct-v1`，但不证明签名真实、Provider 已执行、撤销状态或全局防重放。
2. O2 的公开输入只有 5 个：`approval_tag`、`request_commit`、`policy_version`、`op_digest`、`nullifier`；身份与授权范围字段均作为私有 witness，通过 Poseidon 关系影响公开标签。
3. 授权证明绑定的是**审批实例、请求实例、策略版本、操作摘要与 nullifier**；执行链中的 `operation_id`、`binding_digest`、`execution_link_tag` 是电路外 canonical JSON + SHA256 派生，不由 Groth16 proof 直接证明。
4. Receipt 与 Journal 是签名/记录组件，不是执行真实性证明。Journal 是可信记录者；Receipt 由 Executor 自签；验签只证明签名来源与字段绑定。
5. 现有系统中已经存在可复用的绑定、摘要、授权、幂等与恢复结构，但没有 `agent_id`、委托者、委托深度、权限交集、协作角色或委托撤销语义。
6. 现有并发证据仅覆盖共享 SQLite 库内的串行化；不能外推为多 Agent 并发授权一致性或外部工具 at-most-once。
7. P2.4.x 冻结了关系、编码、Poseidon、信任边界、Setup 模型和可比性标签；P2.5.0 必须把这些作为约束，而不是重新解释或改写。

---

## 2. O2 当前能够验证什么

冻结关系定义见 `experiments/cross_proof_system_spec/O2_RELATION_SPEC.md`；R1CS 实现见 `experiments/agent_iam_zkp_ac1_perf/src/opt_identity_direct.rs::generate_constraints`。

| 编号 | O2 实际验证的条件 | 主要证据 |
|---|---|---|
| C1 | `policy_version == 1` | `opt_identity_direct.rs:113,117`；`experiments/cross_proof_system_spec/POLICY_V1.md:12-18` |
| C2 | `bit0, bit1, bit2 ∈ {0,1}` | `opt_identity_direct.rs:141-152`；`POLICY_V1.md:28-34` |
| C3 | `bit0 + 2*bit1 + 4*bit2 = clearance` | `opt_identity_direct.rs:192-194` |
| C4 | `clearance ∈ {3,4,5}` | `opt_identity_direct.rs:195-199`；`POLICY_V1.md:36-54` |
| C5 | `op ∈ {1,2}` 且 `target ∈ {1,2,3}` | `opt_identity_direct.rs:201-207`；`POLICY_V1.md:56-97` |
| C6 | `op = authorized_op` 且 `target = authorized_target` | `opt_identity_direct.rs:208-209`；`experiments/agent_iam_zkp_ac1_perf/tests/security_regression.rs:228-239` |
| C7 | `request_commit = Poseidon(DOMAIN_REQUEST, request_ref, rho_req)` 且等于公开输入 | `opt_identity_direct.rs:229-238` |
| C8 | `attribute_commit`、`holder_commit` 的内部 Poseidon 关系 | `opt_identity_direct.rs:211-228` |
| C9 | 五个身份字段与 `identity_blinding` 直接进入 `ad`，不恢复旧 `identity_commit` | `O2_RELATION_SPEC.md:40-60`；`opt_identity_direct.rs:240-261` |
| C10 | `approval_tag = Poseidon(DOMAIN_APPROVAL, ad, rho_tag)` 且等于公开输入 | `opt_identity_direct.rs:262-267` |
| C11 | `op_digest = Poseidon(DOMAIN_OPERATION, op, target, request_commit, anchor_tag)` 且等于公开输入 | `opt_identity_direct.rs:269-280` |
| C12 | `nullifier = Poseidon(DOMAIN_NULLIFIER, approval_nonce, holder_secret)` 且等于公开输入 | `opt_identity_direct.rs:282-291` |
| C13 | 五个公开输入按固定顺序分配并参与验证 | `ac1_public_inputs.rs:6-12`；`ac1_relation.rs:77-97` |

对应安全回归测试：`experiments/agent_iam_zkp_ac1_perf/tests/security_regression.rs::o2_identity_direct_security_regression`，覆盖身份、clearance、scope、request binding、approval tag、operation binding、nullifier 与跨密钥拒绝。

### 2.1 O2 明确不验证的内容

`experiments/cross_proof_system_spec/O2_RELATION_SPEC.md:195-206` 与 `TRUST_BOUNDARY.md:33-44` 明确排除：

- IAM Approval 的 Ed25519 签名；
- Attribute Authority Credential 签名或未被撤销；
- SHA256 原像真实性；
- Provider 是否实际执行 `AddMember` / `RemoveMember`；
- Journal / Receipt 与 Provider 事件天然一致；
- 全局分布式防重放；
- 形式化 soundness、ZK、匿名性、不可关联性。

结论：O2 只证明**冻结字段上的关系可满足**，不是“授权事实真实”或“执行已发生”的证明。

---

## 3. 授权证明绑定了什么

### 3.1 公开输入

`experiments/agent_iam_zkp_ac1/src/ac1_public_inputs.rs::PUBLIC_INPUT_NAMES` 固定顺序为：

| 索引 | 字段 | 角色 |
|---:|---|---|
| 0 | `approval_tag` | 随机化后的审批实例标签 |
| 1 | `request_commit` | 请求实例承诺 |
| 2 | `policy_version` | 策略版本，v1 必须为 1 |
| 3 | `op_digest` | 具体操作摘要 |
| 4 | `nullifier` | 审批实例防重放标签 |

公开输入的外部 JSON 编码由 `experiments/o2_agent_iam_integration/src/ac1_bridge.rs::fr_dec` 定义为 Fr big-integer 十进制字符串；不得改成 hex、小端字节或 JSON number。

### 3.2 私有 witness

`experiments/agent_iam_zkp_ac1/src/ac1_witness.rs::WITNESS_FIELD_NAMES` 固定 23 个标量：

```text
member_id, group_id, tenant_id, provider_id, client_id,
identity_blinding, clearance, bit0, bit1, bit2, attribute_blinding,
authorized_op, authorized_target, approval_digest_fr, approval_nonce,
holder_secret, holder_blinding, request_ref, rho_req, rho_tag,
anchor_tag, op, target
```

其中：

- 身份与属性：`member_id` 至 `holder_blinding`；
- 授权范围：`authorized_op`、`authorized_target`；
- 审批随机性：`approval_digest_fr`、`approval_nonce`、`rho_tag`；
- 请求随机性：`request_ref`、`rho_req`、`anchor_tag`；
- 本次执行：`op`、`target`。

### 3.3 外部编码边界

字符串到 Fr 的编码为：

```text
Scalar::from_le_bytes_mod_order(SHA256(domain_bytes || 0x00 || value_utf8))
```

证据：`experiments/agent_iam_zkp_ac1/src/ac1_relation.rs:39-49`；`experiments/cross_proof_system_spec/POSEIDON_PARAMETERS.md:108-134`。

编码在电路外完成，电路只证明 Scalar 之间的关系，**不证明 SHA256 原像**。

### 3.4 执行链标签

`experiments/o2_agent_iam_integration/src/tags.rs` 定义：

- `execution_link_tag = digest("AC1_EXEC_LINK_TAG_V1", {approval_tag, op_digest, anchor_tag})`
- `operation_id = digest("AC1_OPERATION_ID_V1", {approval_tag, op_digest, nullifier, anchor_tag, execution_link_tag})`
- `binding_digest = digest("AC1_BINDING_DIGEST_V1", {approval_tag, request_commit, op_digest, nullifier, anchor_tag, execution_link_tag, operation_id})`

这些标签不由 O2 proof 直接证明，但用于 Verifier-facing 绑定、Journal、Receipt 与恢复路径。

---

## 4. Receipt、Journal 与执行端职责

### 4.1 冻结信任分层

`experiments/cross_proof_system_spec/TRUST_BOUNDARY.md:9-19`：

| 层 | 负责 | 不负责 |
|---|---|---|
| L1 O2 电路 | Poseidon 关系、policy v1、公开输入一致性 | 输入来源真实性、签名、Provider 执行 |
| L2 AA / Credential | 签发并验证属性与 holder 绑定 | proof 生成、Provider mutation |
| L3 Anchor Issuer | 验证 IAM Approval、Credential 与实例一致性后签发 Anchor | SHA256 原像、Provider 执行 |
| L4 Verifier Gate | 固定 relation_id、issuer、VK、digest 与信任根 | 重新判断私有 witness 真伪 |
| L5 Nullifier / Replay | 本地消费审批实例标签 | 分布式全局防重放 |
| L6 Provider / Journal / Receipt | 记录 mutation、恢复与结果证据 | 被 Groth16 proof 直接证明 |

### 4.2 Receipt

`src/online_budget/execution_receipts.py:11-18,47-83` 定义 Receipt v1/v2 与验签。v2 增加 `executor_authorization_digest`。

显式边界：

- `docs/E1.9_FINAL_ACCEPTANCE.md:142`：Receipt 由 Executor 自签，验签只证明签名来源与字段绑定；
- `README.md:143`：签名 receipt 证明预算准入与请求绑定，不证明外部工具已执行；
- `docs/E0_TRUST_ASSUMPTIONS_FREEZE.md:290`：Receipt 不能表述为执行真实性证明。

### 4.3 Journal

`docs/E1_9_A_JOURNAL_FOUNDATION.md:74-105` 定义 `JournalEntry`：

```text
seq, prev_digest, operation_id, phase ∈ {INTENT, RESULT},
executor_id, envelope, payload_digest, entry_digest, entry_signature
```

`docs/E1.9_FINAL_ACCEPTANCE.md:142`：Journal 是可信记录者，不是执行证明者。

Journal 提供全局 seq、prev_digest、checkpoint 与内容敏感幂等，但不证明外部副作用已经发生。

### 4.4 执行端

`src/online_budget/agent_runtime.py:32-98`、`src/online_budget/executor.py:242-425` 给出单 Agent 执行链：

1. `snapshot_arguments` 生成确定性参数快照；
2. `build_tool_call_binding` 生成 14 字段绑定；
3. `verify_executor_authorization` 校验当前请求参数摘要；
4. `consume_for_grant` 做预算准入；
5. `_dispatch_and_seal` 在 `ExecutionStore.execute_once` 中 dispatch、生成并签名 Receipt。

关键测试：`tests/test_d10_tool_execution.py::test_end_to_end_tool_call_and_signed_receipt`。

### 4.5 Replay / 幂等

现有四层幂等：

| 层 | 键 | 证据 |
|---|---|---|
| Coordinator | `operation_id` + binding 五元组 | `src/online_budget/coordinator.py:414-430` |
| Adapter 缓存 | `operation_id` + metadata/request_digest | `src/online_budget/adapter.py:302-315` |
| ExecutionStore | `operation_id` + `binding_digest` | `src/online_budget/execution_store.py:78-138` |
| Journal | `(operation_id, phase)` + payload digest | `src/online_budget/journal_idempotency.py:68-73` |

`tests/E1_7_EXECUTOR_IDEMPOTENCY_BOUNDARY.md:34-61` 明确：独立库双实例会重复 dispatch；SQLite 回滚后重复执行不可由签名识别。

---

## 5. 可复用部分与不可直接推广部分

### 5.1 可复用组件

| 组件 | 复用价值 | 证据 |
|---|---|---|
| 确定性参数绑定 | `arguments_digest` 与 `ToolCallBinding` 可作为多 Agent 请求层基础 | `src/online_budget/tool_binding.py:76-116` |
| 精确授权凭据 | v2 `ExecutorAuthorization` 绑定当前参数摘要与 canonicalization version | `src/online_budget/executor_authorization.py:250-275,327-345` |
| `request_digest` 通道 | Coordinator 不解析语义，可承载更高层授权摘要 | `src/online_budget/coordinator.py:405-420` |
| A1 共享库串行化 | 同库并发的有限串行化基础 | `src/online_budget/execution_store.py:78-171` |
| Journal INTENT/RESULT 与恢复 | 可用于记录协作子任务与执行结果证据 | `src/online_budget/journal_backed_executor.py:428-545` |
| Receipt v2 多字段绑定 | 可区分 executor、operation、binding、authorization、result | `src/online_budget/execution_receipts.py:11-18` |
| O2 关系与 poseidon 编码 | 可继续作为单步授权证明基线 | `O2_RELATION_SPEC.md`、`POSEIDON_PARAMETERS.md` |

### 5.2 不可直接推广的性质

| 性质 | 当前边界 | 证据 |
|---|---|---|
| 委托身份 | `ToolCallBinding` 14 字段无 agent_id、delegator、parent、depth、scope | `tool_binding.py:76-92` |
| 委托语义 | `ExecutorAuthorization` 与 Receipt v2 均无委托链字段 | `executor_authorization.py:25-40`；`execution_receipts.py:11-18` |
| 委托凭据真实性 | 现有凭据不绑定 parent/child/scope 承诺、depth、expiry、nonce 与 issuer/signer；不能验证伪造委托边 | `tool_binding.py:76-92`；`executor_authorization.py:25-40` |
| 预算分配守恒 | 现有预算消费有 `operation_id` 与 request_digest 绑定，但没有委托树 `sum(child_allocations) <= parent_remaining_budget` | `coordinator.py:405-430`；`docs/D11.3_A_PRIVATE_BUDGET_STATE_PROTOCOL.md` |
| Agent 串通 | 现有威胁边界未建模多个 Agent 共享授权材料、交换角色或拆分任务清单 | 仓库未发现 multi-agent/delegation/collaboration 研究文档 |
| 多主体并发主键 | `operation_id` 主键与 `(operation_id, phase)` 幂等键无 agent 维度 | `execution_store.py:31-35`；`journal_idempotency.py:68-73` |
| 全局防重放 | 仅本地 SQLite 消费，不是跨系统全局机制 | `TRUST_BOUNDARY.md:75-84` |
| 撤销 | O2 明确排除撤销/Merkle；E0 记录密钥轮换/撤销未实现 | `O2_RELATION_SPEC.md:195-206`；`E0_TRUST_ASSUMPTIONS_FREEZE.md:226,310` |
| G1a/G1b/exactly-once | E0 明确不保证完整 G1a、G1b 或外部 exactly-once | `E0_TRUST_ASSUMPTIONS_FREEZE.md:303-309` |
| 执行真实性 | Receipt/Journal 不证明外部工具实际执行 | `docs/E1.9_FINAL_ACCEPTANCE.md:142` |
| 隐私形式化 | O2 随机化行为不是匿名性或不可关联性证明 | `O2_RELATION_SPEC.md:181-193` |
| 性能外推 | P2.4.5 禁止性能冠军、显著性或普遍优势结论 | `experiments/unified_release_benchmark_p2_4_5/BENCHMARK_REPORT.md:167-181` |

---

## 6. 证据索引

### 6.1 关系与协议

- `experiments/cross_proof_system_spec/O2_RELATION_SPEC.md`
- `experiments/cross_proof_system_spec/PUBLIC_PRIVATE_INPUTS.md`
- `experiments/cross_proof_system_spec/POLICY_V1.md`
- `experiments/cross_proof_system_spec/POSEIDON_PARAMETERS.md`
- `experiments/cross_proof_system_spec/TRUST_BOUNDARY.md`
- `experiments/cross_proof_system_spec/CROSS_SYSTEM_ACCEPTANCE.md`

### 6.2 电路与测试

- `experiments/agent_iam_zkp_ac1_perf/src/opt_identity_direct.rs`
- `experiments/agent_iam_zkp_ac1/src/ac1_public_inputs.rs`
- `experiments/agent_iam_zkp_ac1/src/ac1_witness.rs`
- `experiments/agent_iam_zkp_ac1/src/ac1_relation.rs`
- `experiments/agent_iam_zkp_ac1_perf/tests/security_regression.rs`
- `experiments/agent_iam_zkp_ac1_b1/tests/o2_randomization.rs`

### 6.3 执行绑定、Receipt 与 Journal

- `src/online_budget/tool_binding.py`
- `src/online_budget/executor_authorization.py`
- `src/online_budget/agent_runtime.py`
- `src/online_budget/executor.py`
- `src/online_budget/execution_store.py`
- `src/online_budget/execution_receipts.py`
- `src/online_budget/journal.py`
- `src/online_budget/journal_idempotency.py`
- `src/online_budget/journal_backed_executor.py`
- `tests/test_d10_tool_execution.py`
- `tests/test_e1_9_c_integration.py`

### 6.4 冻结报告

- `experiments/agent_iam_zkp_ac1/results/ac1/AC1_RELATION_REPORT.md`
- `experiments/agent_iam_zkp_ac1_perf/results/perf/P2_3_2_2_B_REPORT.md`
- `experiments/o2_agent_iam_integration/results/e2e/P2_3_2_3_REPORT.md`
- `experiments/o2_agent_iam_integration_231/results/e2e/P2_3_2_3_1_REPORT.md`
- `experiments/cross_system_comparison/COMPARISON_REPORT.md`
- `experiments/unified_release_benchmark_p2_4_5/BENCHMARK_REPORT.md`
- `docs/E0_TRUST_ASSUMPTIONS_FREEZE.md`
- `tests/E1_7_EXECUTOR_IDEMPOTENCY_BOUNDARY.md`
- `docs/E1.9_FINAL_ACCEPTANCE.md`

---

## 7. 审计限制

- 本审计不运行新实验，不把历史测试升级为形式化证明。
- 本审计不声称 O2 已具备 soundness、ZK、匿名性或生产安全。
- P2.5.0 的多 Agent 模型是新研究对象，现有仓库中没有可直接引用的 multi-agent/delegation/collaboration 研究文档或实验。
- 现有并发与撤销证据均属单节点或单主体协调边界，不能替代多 Agent 委托机制证据。

---

## 8. R1-F：基线 Git tree 引用路径核验

以基线提交 `ebd97c47c2a711cad01849d5cd2ae9aa2701a313` 的 `git ls-tree -r --name-only` 为唯一路径口径，核验本文件引用的关键证据路径。核验结果：

| 原引用 | 基线 tree 中是否存在 | R1 修正后 |
|---|---|---|
| `docs/E1_9_FINAL_ACCEPTANCE.md` | 否 | `docs/E1.9_FINAL_ACCEPTANCE.md` |
| `docs/E1_7_EXECUTOR_IDEMPOTENCY_BOUNDARY.md` | 否 | `tests/E1_7_EXECUTOR_IDEMPOTENCY_BOUNDARY.md` |
| `docs/E1_9_A_JOURNAL_FOUNDATION.md` | 是 | 保持不变 |
| `experiments/cross_proof_system_spec/O2_RELATION_SPEC.md` | 是 | 保持不变 |
| `experiments/cross_proof_system_spec/TRUST_BOUNDARY.md` | 是 | 保持不变 |
| `experiments/agent_iam_zkp_ac1_perf/src/opt_identity_direct.rs` | 是 | 保持不变 |
| `src/online_budget/execution_receipts.py` | 是 | 保持不变 |
| `src/online_budget/journal.py` | 是 | 保持不变 |
| `src/online_budget/journal_idempotency.py` | 是 | 保持不变 |

R1 修正后再次扫描六份研究文档中形如 `.md/.rs/.py/.json/.csv/.txt/.sha256` 的路径，未发现无法在基线 Git tree 中定位的关键引用。`THREAT_MODEL_AND_SECURITY_GOALS.md` 中的两处简写路径也改为完整 tree 路径：`experiments/d11_3_c_coordinator/src/state_store.rs` 与 `experiments/o2_agent_iam_integration/src/tags.rs`。
