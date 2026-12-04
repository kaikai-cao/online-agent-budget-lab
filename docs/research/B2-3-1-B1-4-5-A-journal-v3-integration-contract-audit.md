# B1-4.5-A — Journal v3 Evidence & Integration Contract Audit

## 1. BASE / HEAD / branch / parent

| 项目 | 内容 |
| --- | --- |
| Repository | `kaikai-cao/online-agent-budget-lab` |
| 本地仓库 | `D:\Research\_publish\online-agent-budget-lab` |
| BASE SHA | `8b110b027192cb5f5116b2a0c0515cf913236cfa` |
| BASE parent | `fa98e23a6682e7f499db657352f0eb97a3bb4582` |
| 审计 HEAD | `8b110b027192cb5f5116b2a0c0515cf913236cfa` |
| 分支 | `p2-5-1-c-2-b2-3-1-b1-4-5-a-journal-v3-contract-audit` |
| 本阶段提交模型 | 仅一个报告提交，parent 必须等于 BASE |
| 工作区门禁 | `git status --short` 与 `git diff --cached --name-only` 均为空 |
| 目标分支门禁 | 本地、远端均不存在 |
| `.git/AUTO_MERGE.lock` | 既有 0 字节文件，仅记录，不触碰 |
| 本阶段状态 | 只读审计完成，未修改生产代码 |

门禁通过后从 BASE 创建独立审计分支。分支创建时 Git 输出既有 `AUTO_MERGE.lock` 警告，命令退出码为 0，HEAD 与分支状态正确。未执行 reset、clean、gc、prune、rebase、amend 或 force push。

## 2. 实际读取的源码与测试文件

本报告依据 BASE 版本的实际源码与测试源码，不以文档或历史报告替代源码判断。至少读取并核对：

### Journal 验证与存储

- `src/online_budget/journal_receipt_validator.py`
- `src/online_budget/journal.py`
- `src/online_budget/journal_service.py`
- `src/online_budget/journal_service_config.py`
- `src/online_budget/journal_idempotency.py`（补充核对幂等索引）

### Client 与 IPC

- `src/online_budget/journal_client.py`
- `src/online_budget/journal_ipc.py`

### Executor 与恢复

- `src/online_budget/journal_backed_executor.py`
- `src/online_budget/executor.py`
- `src/online_budget/execution_receipts.py`
- `src/online_budget/allocation_receipts.py`
- `src/online_budget/e1_runtime.py`
- `src/online_budget/adapter.py`
- `src/online_budget/execution_store.py`（补充核对 `before_store_commit` 时序）
- `src/online_budget/client.py`（补充核对 trusted key resolver）
- `src/online_budget/canonical.py`（补充核对 `digest` / `is_sha256`）

### 测试与已有协议文档

- `tests/test_e1_journal.py`
- `tests/test_e1_9_b_service.py`
- `tests/test_e1_9_b_ipc.py`
- `tests/test_e1_9_b_receipt.py`
- `tests/test_e1_9_b_recovery.py`
- `tests/test_e1_9_c_integration.py`
- `tests/test_e1_9_c_real_gate.py`
- `tests/_e1b_helpers.py`
- `docs/E1_9_A_JOURNAL_FOUNDATION.md`
- `docs/research/B2-3-1-B1-3-journal-integration-admission-audit.md`

本报告未运行全仓测试、未构建 Rust、未运行 Halo2 E2E；所有结论均标注为源码事实、推断或 UNKNOWN。

## 3. 当前 v2 验证链路

### 3.1 RESULT envelope 是精确四字段

源码事实：

- `journal_client.py:92-106`：`append_result()` 构造 `{operation_id, binding_digest, result, execution_receipt}` 四字段 envelope，`executor_id` 只在请求 params 中，不在 envelope 内。
- `journal.py:154-161`：`_result_payload_digest()` 严格要求四字段，并用固定域 `DOMAIN_RESULT_ENVELOPE = "e1-result-envelope-v1"`（`journal.py:89`）计算 `payload_digest`。
- `journal_receipt_validator.py:103-106`：服务端 validator 同样要求精确四字段。
- `journal_service.py:184`：`_append_result()` 用 `_require_fields()` 强制四字段。
- `journal_backed_executor.py:254-255`：恢复路径也强制四字段。

### 3.2 服务端强制 Receipt v2

源码事实：

- `journal_receipt_validator.py:84-93`：`receipt_version` 必须是整数 `2`，字段集必须精确等于 `RECEIPT_FIELDS_V2`；v1、v3、缺失或非整数版本都在调用通用 verifier 前被拒绝。
- `execution_receipts.py:11-22`：v1/v2/v3 字段集已定义，v3 = v2 + `allocation_receipt_digest`。
- `journal_service.py:198-206`：公钥只由 `ServiceConfig.public_key_for(executor_id)` 从固定注册表选取，客户端不能提供公钥。
- `journal_service_config.py:40-55,124-175`：`ServiceConfig` 只有 executor 公钥映射、身份映射、Journal 签名/验签密钥、文件路径、SID 等字段；没有 Coordinator Allocation key-id 映射、allowed coordinator id、allocation snapshot 配置。

结论：当前 Journal Service 没有验证 Allocation Receipt 本体所需的信任输入，也没有接收本体的协议字段。

### 3.3 写入顺序与 Journal 完整性

源码事实：

1. `JournalClient.append_result()` 构造四字段 envelope；
2. `JournalService.handle()` (`journal_service.py:139-140`) 分发到 `_append_result()`；
3. `_append_result()` 做 OS 身份授权、envelope 字段检查、authoritative INTENT 查询；
4. `public_key_for(executor_id)` 读取固定 Executor 公钥；
5. `validate_result_receipt()` 做 v2 版本、字段、result digest、B-F1 result 绑定、executor_id、operation_id、binding_digest 与签名验证；
6. `_safe_payload_digest("RESULT", envelope)` 计算 envelope digest；
7. `_append_with_idempotency()` 在权威写事务中实现幂等；
8. `AuthorityJournal.append()` 构造 entry 并签名，生成 checkpoint。

Journal chain 事实：

- `journal.py:111-118`：`_UNSIGNED_ENTRY_FIELDS` 只含 `seq / prev_digest / operation_id / phase / executor_id / payload_digest`；
- `journal.py:168-173`：`entry_digest` 与签名消息都不直接包含 envelope 内容，envelope 只通过 `payload_digest` 间接进入；
- `journal.py:504-537`：`_verify_entry()` 重算 `payload_digest`、entry digest 与签名；
- `journal.py:539-608`：`verify_integrity()` 检查 seq 连续、`prev_digest` 链、checkpoint head 绑定与 INTENT 先于 RESULT。

结论：Journal 自身签名与哈希链不依赖 receipt 版本号，也不解析 Execution Receipt 内容。改变 envelope 字段集会改变新 RESULT 的 `payload_digest`，但不需要改变 entry 结构或签名域。

### 3.4 当前写入与恢复存在验证不对称

源码事实：

- 写入侧 `journal_receipt_validator.py:84-93` 强制 v2；
- 恢复侧 `journal_backed_executor.py:265-270` 调用 `er.verify_execution_receipt()`，底层 `execution_receipts.py:58-69` 按版本接受 v1/v2/v3；
- 恢复侧没有调用 `validate_result_receipt()`，因此没有显式 v2 强制；
- 两侧都只验证 Execution Receipt，没有任何 `verify_allocation_receipt()` 调用。

结论：如果未来直接放宽写入侧到 v3，恢复侧“底层 verifier 已接受 v3”并不等于恢复侧已验证 Allocation Receipt。必须把 v3 专用验证做成写入与恢复共用的同一条契约。

## 4. Allocation Receipt 证据数据流

### 4.1 完整流转路径

1. **Coordinator 签发**：`consume_with_allocation()` 返回 `AllocationAdmissionReceipts(budget_receipt, allocation_receipt)`；Allocation Receipt 为 11 严格字段，独立签名域 `agent-coordinator-allocation-receipt-v1`（`allocation_receipts.py:25-42,124-134`）。

2. **Adapter 缓存**：`adapter.py:275-302` 的 `_cached_allocation_receipt()` 从本地 SQLite 按 `operation_id` 读取完整凭证，使用部署配置 trusted keys 验签，并比对 `receipt_digest` 与缓存行 digest。`adapter.py:566-569` 的 `allocation_receipt_for_operation()` 返回其 `as_dict()`。

3. **E1 Runtime 验证并放入 PendingExecution**：`e1_runtime.py:285-328` 的 `_verify_allocation_receipt_for_e1()` 从 adapter 取回全文，按可信 `E1AllocationAdmission`、Budget Receipt、D_E、部署 trusted keys 与 snapshot 做完整验证；返回 `allocation_receipt.as_dict()`，写入 `PendingExecution.allocation_receipt`（`e1_runtime.py:144,705-715,773-785`）。

4. **Executor 最终边界复验**：`executor.py:467-498` 的 `_verify_allocation_receipt_for_execution()` 在 dispatch 前重新解析并验证凭证。expected 为 5 项：`coordinator_id`、`operation_id`、`request_digest = d_e`、`budget_receipt_digest`、`config_snapshot_id`。trusted keys 与 snapshot 只来自 Executor 部署配置。非 `VALID` 即 `ToolExecutionDenied`，不 Dispatch、不签 Receipt、不回退 v2。

5. **Execution Receipt v3 记录 digest**：`executor.py:361-389` 只把已验证凭证的 `receipt.receipt_digest` 写入 `allocation_receipt_digest`；`execution_receipts.py:22` 定义 v3 字段集，v3 payload 不包含 Allocation Receipt 本体。

6. **JournalBackedExecutor 取得执行结果**：`journal_backed_executor.py:520-527` 调用 `TrustedToolExecutor.execute_e1()`，并通过 `before_store_commit=lambda r: self._append_result_hook(...)` 在 Receipt 签名后、本地行插入前追加 RESULT。

7. **JournalClient 构造 envelope**：`journal_client.py:95-100` 只构造现有四字段 envelope，其中 `execution_receipt` 是 v3 Receipt 时也只有 digest，没有本体。

8. **JournalService 写入**：`journal_service.py:175-216` 当前因 validator 强制 v2 而拒绝 v3 Receipt。

9. **恢复**：`journal_backed_executor.py:237-278` 的 `recover_result_from_entry()` 重算 envelope digest 并验证 Execution Receipt；`_replay_behind()`（`:364-426`）与 `execute_with_journal()` 的恢复分支（`:482-505`）都调用它。恢复路径没有 Allocation Receipt 本体，也没有 allocation trusted config。

### 4.2 `_append_result_hook()` 能否取得 Allocation Receipt 本体？

源码事实：

- `_append_result_hook()` 的显式签名只有 `operation_id / binding_digest / receipt` 三个参数（`journal_backed_executor.py:352-362`）；
- `before_store_commit` 回调链只传刚签好的 Execution Receipt（`execution_store.py:125-135`、`executor.py:391-400`）；
- 因此**仅从回调参数看，不能取得本体**。

但另一条源码路径可用：

- `execute_with_journal()` 在调用 `execute_e1()` 时，局部变量 `pending_execution` 仍在作用域内（`:428-431,520-526`）；
- `PendingExecution.allocation_receipt` 在 Allocation 模式下确实保存了完整凭证（`e1_runtime.py:144,773-785`）；
- 因此 JournalBackedExecutor 可以在构造 lambda 前读取 `getattr(pending_execution, "allocation_receipt", None)`，作为 v3 envelope 证据传给 Client，而不需要修改 `executor.py` 或 `execution_store.py`。

重要边界：该 `pending_execution` 数据是不可信输入。可用作证据来源，但必须由 Journal Service 独立验签和交叉绑定后才能建立信任；不能因为它在本地内存出现就视为已验证。

### 4.3 Adapter 缓存不能作为 Journal 历史证据

源码事实：`adapter.py:275-302` 每次读取都验签并比对 digest，但 expected 的多数字段来自同一缓存行本身；缓存以 `operation_id` 为单行主键，未见 seq、链、checkpoint、TTL 或历史版本。它可证明“本地行由可信 Coordinator 密钥签名且自洽”，不能证明“该行未被整体替换/回滚”，也不是 Journal 恢复路径的权威来源。源码事实：`JournalBackedExecutor.__init__()`（`journal_backed_executor.py:331-346`）不持有 adapter，恢复路径也没有 adapter 查询。

## 5. 三种证据传递方案对比

### 方案 A：RESULT envelope 携带完整 Allocation Receipt

| 维度 | 源码依据与判断 |
| --- | --- |
| 现有 envelope | 四字段固定（`journal.py:154-161`、`journal_client.py:95-100`）；新增证据必须版本化，不能原地扩展。 |
| 版本与 domain | 当前只有 `e1-result-envelope-v1`。应新增 `e1-result-envelope-v2` 与精确字段集分派；旧四字段仍走 v1 domain，新证据 envelope 走 v2 domain，避免旧 entry 被新规则重算失败。 |
| 凭证真实性 | Service 用部署配置 trusted keys 验 Allocation Receipt 签名；不是只看 digest。 |
| 历史可验证性 | 完整凭证随已签名 RESULT entry 持久化；恢复时从 entry 取回并重验。无需外部 Resolver 永久可用。 |
| 隐私 | Root、Owner、Scope、Amount、coordinator_id、key-id、snapshot、D_E、budget digest 从“仅 digest”变为 journal 可读字段；需要 ACL 与日志脱敏，不提供 ZKP 隐藏。 |
| 兼容 | 必须双字段集/双 domain 分派；v1 envelope + v2 Receipt 路径保持不变；混合版本必须拒绝。 |
| 改动面 | Client、Service、Validator、Config、Journal payload digest 分派、JBE hook/恢复、测试。无需改 Executor / E1 Runtime / Receipt 协议。 |
| 关键缺口 | 仅携带 Allocation Receipt 仍不足以独立验证 D_E 与 Execution Receipt `binding_digest` 的关系；见 §7.3。 |

### 方案 B：Journal Service 通过受信任服务端 Resolver 获取 Allocation Receipt

| 维度 | 源码依据与判断 |
| --- | --- |
| 现有接口 | `journal_service.py:70-75` 仅 7 个方法；`JournalClient` 无 resolve；`journal_ipc.py:105-114` 只约束顶层 method/params，不提供 Resolver。无源码依据表明已有可信对象存储。 |
| 数据来源 | 需新增 Coordinator/ledger 查询服务或权威对象表；必须定义认证、授权、按 digest 返回原始签名凭证的规则。 |
| 真实性 | Service 仍须独立验签；Resolver 返回内容不能自带信任。客户端查询结果不得作为权威输入。 |
| 历史可用性 | 若 Resolver 只保存当前状态，历史凭证可能过期/删除；不可用时必须 fail-closed，导致 v3 RESULT 无法写入或恢复。 |
| 回滚风险 | Resolver 数据库回滚、分叉或返回不匹配 digest 必须被检测并拒绝；需要额外完整性证据。 |
| 改动面 | 新增 IPC 方法、Service handler、客户端包装、授权配置、恢复查询路径、可能的持久化；比 A 更大。 |
| 结论 | 可作为未来补充能力，但当前无源码基础，且不能单独保证历史可验证性。不作为下一阶段推荐方案。 |

### 方案 C：其他有源码依据的设计

1. **扩大 Execution Receipt 到 v4 并携带完整 Allocation Receipt**：Executor 签名覆盖本体，但 Journal 仍需验证 Coordinator 签名；会新增 Receipt 协议/签名域，改变 E1.9-B 冻结结构，不最小。
2. **由 Coordinator 向 Journal 增加独立 EVIDENCE phase**：证据由权威签发方写入，语义更干净；但需要新 phase、跨角色写权限、顺序约束与恢复规则，范围大于 A。
3. **仅验证 v3 digest，不取本体**：当前源码上最省，但只证明 Executor 签过一个 digest 字符串，不能证明 Allocation Receipt 真实性；审查问题明确指出这不可接受。

## 6. 推荐方案与信任边界

**推荐方案 A，但必须补齐 D_E 证据，且采用版本化 envelope。推荐理由不是“改动最少”，而是它在当前源码条件下唯一同时提供：原始凭证持久化、写入可验证、恢复可重验、无新增在线依赖。**

信任边界：

- Coordinator key-id → Ed25519 public-key 映射由 **Journal Service 部署配置**提供；客户端、Execution Receipt、Allocation Receipt 都不能安装或扩大信任。
- 应新增 `allowed_coordinator_ids` 配置；即使 key-id 已知但 coordinator_id 不在允许集合，也必须拒绝。
- `config_snapshot_id` 的预期值由 Journal Service 部署配置提供，必须完整 SHA-256 小写 hex 校验；不接受凭证自述。
- Journal Service 不信任 adapter 缓存、PendingExecution、客户端查询结果作为权威证据；它们只提供待验证材料。
- Executor 的最终边界复验和 Journal Service 的验证是两次独立验证，不能互相替代。
- Journal 自身 chain 完整性验证是第三类保证，不证明凭证真实性。

## 7. Journal v3 验证契约

### 7.1 四类验证必须分开

| 类别 | 当前状态 | v3 要求 |
| --- | --- | --- |
| 验证 Allocation Receipt 本体 | 完全缺失 | 验结构、签名、key-id、expected 字段、digest |
| 验证 Execution Receipt v3 | 底层 verifier 支持，但 Journal 写入侧拒绝 | 在 v3 envelope 路径允许并严格检查 v3 字段集与 digest |
| 验证两者绑定 | 缺失 | `receipt_digest` 等于 v3 `allocation_receipt_digest`，并交叉核对业务字段 |
| 验证 Journal 记录完整性 | 已有 | 保持不变，继续验证 payload_digest、entry_digest、chain、checkpoint |

### 7.2 必要信任输入

Journal Service 配置应新增：

- `trusted_allocation_keys: Mapping[str, Ed25519PublicKey]`
- `allowed_coordinator_ids: tuple[str, ...]`（或等价显式集合）
- `trusted_allocation_config_snapshot_id: str`，必须是合法 `sha256:` + 64 位小写 hex

缺失、空映射或格式错误应在配置加载阶段 fail closed，不进入服务状态。

### 7.3 D_E 交叉绑定缺口

源码事实：

- `allocation_receipt.request_digest` 是 D_E；
- `e1_runtime.py:165-190` 的 `compute_cross_layer_admission_digest()` 输入为 `binding_digest`、`executor_authorization_digest`、`metering_quote_digest`；
- Execution Receipt v3 含 `binding_digest` 与 `executor_authorization_digest`，但**不含 `metering_quote_digest` 或 D_E**；
- 因此 Journal 仅凭 v3 Receipt 和完整 Allocation Receipt，无法独立重算 D_E，也就无法证明 `request_digest` 与 Execution Receipt `binding_digest` 的派生关系。

结论：方案 A 的 v2 envelope 除 `allocation_receipt` 外，还必须携带 `cross_layer_digest`（D_E）与 `metering_quote_digest`；Service 用 `execution_receipt.payload["binding_digest"]`、`execution_receipt.payload["executor_authorization_digest"]` 与该 quote digest 重算 D_E，并与 `allocation_receipt.request_digest` 和 envelope `cross_layer_digest` 三方比对。否则该交叉绑定只能标记为 UNKNOWN，不能声称完成。

### 7.4 具体校验规则

1. **envelope 版本分派**：精确四字段集合 → v1 旧路径；精确新字段集合（含版本标识、`allocation_receipt`、`cross_layer_digest`、`metering_quote_digest`）→ v2 新路径；混合集合一律拒绝。
2. **Receipt 版本**：v1 envelope 仍只接受 v2 Receipt；v2 envelope 只接受 v3 Receipt；v1+v3、v2+v2 均为版本错配。
3. **Allocation Receipt 结构**：`AllocationReceipt.from_dict()` + `validate_allocation_receipt_payload()`；11 字段严格集。
4. **key-id 与签名**：用 Service 配置的 trusted keys 查 `coordinator_key_id`；未知 key-id 返回 `UNKNOWN`，错误签名返回 `INVALID`。
5. **receipt_digest**：调用 `AllocationReceipt.receipt_digest` 重算，必须与 v3 `allocation_receipt_digest` 严格相等。
6. **业务字段**：`coordinator_id` 在 allowed 集合；`operation_id` = envelope / Execution Receipt operation_id；`budget_receipt_digest` = Execution Receipt `budget_receipt_digest`；`config_snapshot_id` = Service 配置；`request_digest` = 重算 D_E。
7. **Execution Receipt v3**：严格字段集、digest 格式、result_digest 与签名验证保持 `execution_receipts.py` 既有规则。
8. **B-F1**：Receipt.result 与 envelope.result 必须相等，沿用现有规则。
9. **v1/v2 兼容**：旧四字段 envelope 与 v2 Receipt 继续走 `e1-result-envelope-v1` 和现有 validator；Journal Service 当前拒绝 v1 Receipt 的策略不因本阶段改变；恢复历史旧 entry 时也必须走旧规则。
10. **拒绝状态建议**：`ENVELOPE_UNSUPPORTED`、`RECEIPT_VERSION_UNSUPPORTED`、`ALLOCATION_EVIDENCE_MISSING`、`ALLOCATION_TRUST_UNKNOWN`、`ALLOCATION_SIGNATURE_INVALID`、`ALLOCATION_DIGEST_MISMATCH`、`ALLOCATION_FIELD_MISMATCH`、`CROSS_LAYER_DIGEST_MISMATCH`、`RESULT_ENVELOPE_MISMATCH`。所有拒绝均不写 entry/checkpoint。

## 8. 恢复路径验证要求

源码事实与缺口：

- `recover_result_from_entry()`（`journal_backed_executor.py:237-278`）当前只验证 Execution Receipt 和 envelope digest；
- `_replay_behind()`（`:364-426`）逐条验证 seq、prev_digest、checkpoint、INTENT-before-RESULT，然后调用 `recover_result_from_entry()`；
- `execute_with_journal()` 的 RESULT-already-in-Journal 分支（`:482-505`）在验证成功后才调用 `ExecutionStore.restore_completed()`，随后 `put_status()` 与 `set_sync()`；
- `_replay_behind()` 不调用 `restore_completed()`，只写本地同步状态；
- 所有异常都会从 `write_transaction()` 传播并回滚，故失败不会提交本地状态。

必须回答的问题：

1. **验证不对称**：如果写入验证 Allocation Receipt 而恢复只验证 Execution Receipt，会形成不对称。不可接受。恢复必须调用与写入相同的 v3 验证 helper。
2. **证据可得性**：若采用方案 A，完整证据在已签名 RESULT envelope 中，恢复时可得；若采用 B，取决于 Resolver 历史可用性，当前 UNKNOWN。
3. **历史凭证**：只有写入 Journal 的签名 envelope 才是本设计中的历史证据；adapter 缓存不是。
4. **重验内容**：恢复时必须重验 Allocation Receipt 签名、key-id、expected、receipt_digest、D_E 与全部交叉绑定，不能只比对字符串。
5. **失败阻断**：任何验证失败必须在 `restore_completed()`、`put_status()`、`set_sync()` 之前抛出并回滚；不得把未验证的 RESULT 恢复为完成状态。

实现建议：把 v3 验证逻辑抽成 `journal_receipt_validator.py` 中的共享函数，Service 写入与 JBE 恢复都调用它；JBE 构造函数注入与 Service 相同来源的 allocation 信任配置。恢复成功后仍返回原始 Receipt，不重签、不重 Dispatch。

## 9. 最小实现文件清单（下一阶段 B1-4.5）

| 文件 | 具体函数 / 位置 | 修改理由 | 协议/签名域影响 | v1/v2 影响 |
| --- | --- | --- | --- | --- |
| `src/online_budget/journal.py` | `_result_payload_digest()`、新增 envelope 版本分派与新 domain 常量、模块 docstring | 支持 v2 envelope 的 payload_digest；保留 v1 规则 | 新增 envelope digest domain；不改 entry/checkpoint 签名域 | 旧四字段仍走 v1 domain |
| `src/online_budget/journal_receipt_validator.py` | `validate_result_receipt()` 拆分为 v1/v2 分派；新增 v3 Allocation 验证 helper | 写入与恢复共用；独立验证凭证、Receipt、绑定 | 不改 Receipt 签名域；新增错误码 | v2 Receipt 路径保持 |
| `src/online_budget/journal_service.py` | `_append_result()`、`_require_fields()` 调用点 | 接收新 envelope、传入 allocation 信任配置 | 不改 method 名或 IPC 帧格式 | 旧 envelope 继续接受 |
| `src/online_budget/journal_service_config.py` | `ServiceConfig`、`from_dict()`、`redacted_dict()`、新增 trust lookup helper | 部署方配置 trusted keys / allowed coordinator / snapshot | 新配置字段，不改既有配置语义 | 旧配置缺新字段时，普通 v2 仍可运行；v3 路径不可用 |
| `src/online_budget/journal_client.py` | `append_result()` | 支持从 JBE 传入的 v3 证据构造新 envelope | envelope 结构新增版本化路径 | 旧调用形状保留兼容 |
| `src/online_budget/journal_backed_executor.py` | `_append_result_hook()`、`execute_with_journal()`、`recover_result_from_entry()`、`_replay_behind()`、`__init__()` | 从 pending 捕获证据；恢复共用验证；注入信任配置 | 不改 Journal chain；不改 Execution Receipt | 旧 v2 恢复路径保持 |
| `tests/test_e1_journal.py` | RESULT envelope / digest 相关用例 | 覆盖新 domain 与旧 domain | 测试 | 回归 |
| `tests/test_e1_9_b_receipt.py` | ReceiptCase | 新增 v3 + Allocation 验证负向 | 测试 | v2 回归 |
| `tests/test_e1_9_b_service.py` | ServiceCase | 新 envelope 写入、拒绝、幂等 | 测试 | v2 回归 |
| `tests/test_e1_9_b_recovery.py` | RecoveryCase | 重启后恢复 v3 证据 | 测试 | 旧日志回归 |
| `tests/test_e1_9_c_integration.py` | C2/C3/W 系列 | JBE 捕获证据、恢复不 dispatch、失败回滚 | 测试 | v2 回归 |
| `tests/_e1b_helpers.py` | `result_envelope()` 等 fixture | 生成 v3 证据 envelope | 测试 | 保留旧 fixture |

不需要修改：

- `src/online_budget/executor.py`
- `src/online_budget/e1_runtime.py`
- `src/online_budget/execution_receipts.py`
- `src/online_budget/allocation_receipts.py`
- `src/online_budget/adapter.py`
- `src/online_budget/execution_store.py`
- `src/online_budget/journal_ipc.py`（IPC 帧格式与方法名不变；只需增加 4 MiB 上限测试）
- Coordinator、Journal INTENT envelope、D11、Rust、Halo2、ZKP、Web/API

## 10. 正向、负向测试矩阵

### 正向

| 编号 | 场景 | 预期 |
| --- | --- | --- |
| P01 | 旧四字段 envelope + v2 Receipt 写入 | 成功，payload_digest 仍为 v1 domain |
| P02 | v2 envelope + 合法 Allocation Receipt + v3 Receipt 写入 | RESULT entry/checkpoint 生成，chain verify 通过 |
| P03 | 同 operation 同证据重试 | 幂等命中，返回原始 Receipt |
| P04 | RESULT 已写、本地 commit 未完成时重试 | 从 Journal 恢复原始 v3 Receipt，无第二次 dispatch |
| P05 | BEHIND 多 entry replay 含 v2 envelope | 旧路径恢复仍成功 |
| P06 | BEHIND 多 entry replay 含 v3 envelope | 新证据被重验，恢复成功，无 dispatch |
| P07 | 服务重启后读取历史 v3 RESULT | 证据从签名 entry 重验成功 |

### 负向

| 编号 | 场景 | 预期 |
| --- | --- | --- |
| N01 | v3 Receipt 但缺 Allocation Receipt / D_E 证据 | 拒绝，无 entry/checkpoint |
| N02 | Allocation Receipt 签名错误 | 拒绝，错误码 `ALLOCATION_SIGNATURE_INVALID` |
| N03 | 未知 `coordinator_key_id` | 拒绝，`ALLOCATION_TRUST_UNKNOWN` |
| N04 | `coordinator_id` 不在允许集合 | 拒绝，`ALLOCATION_FIELD_MISMATCH` |
| N05 | `config_snapshot_id` 不匹配 | 拒绝，`ALLOCATION_FIELD_MISMATCH` |
| N06 | `receipt_digest` 不等于 v3 `allocation_receipt_digest` | 拒绝，`ALLOCATION_DIGEST_MISMATCH` |
| N07 | `operation_id` 错配 | 拒绝 |
| N08 | `budget_receipt_digest` 错配 | 拒绝 |
| N09 | D_E 与 binding/authorization/quote 重算不符 | 拒绝，`CROSS_LAYER_DIGEST_MISMATCH` |
| N10 | v1 envelope + v3 Receipt 或 v2 envelope + v2 Receipt | 拒绝，版本错配 |
| N11 | 恢复时篡改 envelope 中 Allocation Receipt 字段 | `E1CReceiptInvalid`，不 `restore_completed`、不 `set_sync` |
| N12 | 同 operation 不同证据触发幂等冲突 | 拒绝 |
| N13 | envelope 超过 IPC 4 MiB 帧上限 | IPC 层拒绝 |
| N14 | 普通 v2 路径在新代码下 | 保持通过，不误用 v3 validator |

## 11. 隐私和兼容性影响

- 方案 A 会把 Root、Owner、Scope、Amount、coordinator_id、coordinator_key_id、config_snapshot_id、request_digest、budget_receipt_digest 以及完整签名写入 Journal entry。相比当前只写 digest，这是明确的隐私暴露增加。
- 当前 Journal 文件已有 B-F2 私有文件隔离设计，但 `journal_service_config.py:52-55,144-154` 对未配置 SID 的情况只警告，不声称 ACL 已强制；下一阶段报告必须继续如实说明。
- 不引入 ZKP、字段隐藏或加密 envelope；不声称 Journal 内容是机密的。
- v1 envelope + v2 Receipt 的旧路径必须保持，否则历史日志在 `verify_integrity()` / 恢复时会被新规则误判。
- 当前 Service 对 v1 Receipt 的拒绝策略（`journal_receipt_validator.py:84-93`）保持不变，不得借本阶段放宽。
- Journal entry/checkpoint 签名结构不变；只新增 envelope digest domain 与分派规则，历史链可通过版本分派继续验证。

## 12. UNKNOWN 与未验证事项

- **UNKNOWN**：Journal Service 的 allocation 信任配置与 Executor / E1 Runtime 现有 trusted keys / snapshot 是否来自同一个部署配置源。当前源码中三者各自持有配置，没有一致性交叉校验。
- **UNKNOWN**：未来是否允许 Journal Service 通过外部 Resolver 查询历史 Allocation Receipt。当前 HEAD 无此接口。
- **UNKNOWN**：`self._executor` 是否暴露 adapter 访问器。本审计不依赖该路径；推荐从 `pending_execution` 捕获证据。
- **UNKNOWN**：历史 Journal 中是否存在直接由 `AuthorityJournal.append()` 写入的 v3 Receipt entry。当前 Service 会拒绝 v3，不能据源码断言历史库绝对没有。
- 未运行测试、未构建 Rust、未运行 Halo2 E2E；本审计不声称性能、生产安全性或真实执行证明已验证。
- 未验证 Resolver 方案的 SLA、历史保留期、回滚防护；因此 B 不进入推荐。

## 13. 最终建议：GO / HOLD

**建议：GO（有条件），进入 B1-4.5 实现阶段。**

条件必须写入下一阶段任务包：

1. 采用方案 A：v3 RESULT envelope 携带完整 Allocation Receipt；
2. 必须同时携带 `cross_layer_digest` 与 `metering_quote_digest`，由 Service 独立重算 D_E；不能只比较字符串；
3. 必须新增 envelope 版本与 `e1-result-envelope-v2` domain，旧四字段路径保持 `e1-result-envelope-v1`；
4. trusted keys、allowed coordinator ids、config snapshot 必须来自 Journal Service 部署配置；
5. 写入与恢复共用同一 v3 验证 helper，恢复失败必须阻断 `restore_completed()` 与本地同步状态提交；
6. 不改 Executor、E1 Runtime、Receipt 协议、IPC 帧格式、D11、Rust、ZKP 或 Web/API；
7. 下一阶段必须明确隐私暴露边界，不声称 Journal 内容机密。

本阶段不授权启动 B1-4.5 实现，也不授权 B1-4.6 恢复与重放改造。完成后立即停止，等待独立审查与下一阶段任务包。
