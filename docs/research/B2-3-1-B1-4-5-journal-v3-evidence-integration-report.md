# B1-4.5 — Journal v3 Evidence Integration 报告

## 1. 基线与交付信息

| 项目 | 内容 |
| --- | --- |
| Repository | `kaikai-cao/online-agent-budget-lab` |
| 本地仓库 | `D:\Research\_publish\online-agent-budget-lab` |
| BASE SHA | `a59ea46a59c4bc1b0e0b022279445b43be2792f3` |
| BASE parent | `8b110b027192cb5f5116b2a0c0515cf913236cfa` |
| 分支 | `p2-5-1-c-2-b2-3-1-b1-4-5-journal-v3-evidence` |
| 实现提交 | `35c157b4164ebec0568179292a19a9d0ac8c3f01` |
| 实现提交 parent | `a59ea46a59c4bc1b0e0b022279445b43be2792f3` |
| 报告提交 | 自引用，无法写入自身；见最终答复 |
| 状态 | IMPLEMENTATION COMPLETE — READY FOR INDEPENDENT REVIEW（推送与三方 SHA 核验结果见最终答复） |

修改前只读门禁确认：HEAD 精确等于 BASE；工作区与暂存区 clean；目标分支本地与远端不存在；BASE commit 可读；`.git/AUTO_MERGE.lock` 为既有 0 字节文件，仅记录、未触碰。实施期间 Git 对该 lock 文件仍输出既有 warning，命令退出码为 0，HEAD 与分支状态正确。未执行 reset、clean、gc、prune、rebase、amend 或 force push。

## 2. 文件变更清单

| 文件 | 变更与理由 |
| --- | --- |
| `src/online_budget/journal.py` | 新增 RESULT envelope strict v1/v2 字段集、独立 v2 domain、版本判定与按版本选择 digest domain；保留旧 `_result_payload_digest()` 兼容入口。 |
| `src/online_budget/journal_receipt_validator.py` | 重写为写入与恢复共用的 `validate_result_receipt()`；统一验证 Execution Receipt v2/v3、envelope 匹配、D_E 重算、Allocation Receipt 与跨凭证绑定。 |
| `src/online_budget/journal_service_config.py` | 新增部署方 `allocation_trust_snapshots` 配置解析、`allocation_keys_for()` 查找 helper 与 redacted fingerprint 输出。 |
| `src/online_budget/journal_service.py` | RESULT 写入路径按严格版本检查 envelope，并调用统一验证 helper，传入 Service 部署方历史信任配置。 |
| `src/online_budget/journal_client.py` | `append_result()` 支持完整三件 Allocation 证据；证据缺失/部分存在/Receipt 版本不匹配均 fail closed。 |
| `src/online_budget/journal_backed_executor.py` | 恢复与 replay 共用统一 validator；构造函数接收历史信任配置；从 `pending_execution` 捕获 Allocation Receipt、D_E、metering digest，经受控闭包传给 RESULT hook。 |
| `tests/_e1b_helpers.py` | 新增 v3 Receipt、Allocation Receipt、历史信任配置和 envelope v2 helpers。 |
| `tests/test_e1_9_b_receipt.py` | 新增 `AllocationV3ValidationTests` 20 项。 |
| `tests/test_e1_9_b_service.py` | 新增 `AllocationV3ServiceTests` 10 项。 |
| `tests/test_e1_journal.py` | 新增 `ResultEnvelopeVersionTests`；该类继承 `_JournalCase`，实际运行 30 项。 |
| `tests/test_e1_9_c_integration.py` | 新增 `AllocationV3IntegrationTests` 7 项，并扩展 stub gate 支持 v3。 |
| `tests/test_e1_9_b_recovery.py` | 新增 `AllocationV3RecoveryTests` 3 项。 |
| 本报告 | 独立记录实现、验证链、测试、边界与交付信息。 |

未修改 `executor.py`、`e1_runtime.py`、`execution_receipts.py`、`allocation_receipts.py`、`adapter.py`、`execution_store.py`、`journal_ipc.py`、D11、Rust、Halo2、ZKP、Web/API 或任何白名单外文件。

## 3. RESULT envelope v1/v2 契约

### 3.1 v1 普通路径（Receipt v2 / envelope v1）

这里必须先区分两层版本：

- Execution Receipt 通用验证器 `verify_execution_receipt()` 支持 `receipt_version` 1/2/3；
- B1-4.5 BASE 之前的 Journal Service RESULT 写入/恢复路径只接受 `receipt_version == 2` 的 Execution Receipt，并配套精确四字段的 envelope v1；
- B1-4.5 新增 Receipt v3 ↔ envelope v2 路径，见 §3.2；没有把 Receipt v1 引入 Journal Service。

因此本小节标题中的“v1”仅指 RESULT envelope v1，不表示 Journal 原本接受 Receipt v1。普通路径继续使用精确四字段：

```text
operation_id
binding_digest
result
execution_receipt
```

domain 仍为 `e1-result-envelope-v1`；字段集合、payload digest、签名链和幂等行为保持兼容，普通 D10/E1 不要求携带 Allocation Receipt。Receipt v1 仅属于通用验证器支持范围，既不是 BASE Journal Service 接受的 RESULT 版本，也不是 B1-4.5 新增的写入/恢复版本。

### 3.2 v2 Allocation 路径

Receipt v3 必须使用精确八字段：

```text
envelope_version
operation_id
binding_digest
result
execution_receipt
allocation_receipt
cross_layer_digest
metering_quote_digest
```

其中 `envelope_version` 必须是整数 `2`（bool 与字符串均拒绝），`execution_receipt` 是 Executor 原始签名凭证，`allocation_receipt` 是 Coordinator 签发的完整原始凭证，`cross_layer_digest` 是 D_E，`metering_quote_digest` 是原始 Metering Quote Digest。新 domain 为 `e1-result-envelope-v2`。

`journal.py` 的 `result_envelope_version()` 通过精确字段集判定版本；任何多字段、缺字段或非法 `envelope_version` 均拒绝。`result_payload_digest()` 按版本选择 domain；旧 `_result_payload_digest()` 保留为兼容入口，供冻结幂等 helper 调用。

## 4. Journal 独立验证链

统一入口为 `journal_receipt_validator.validate_result_receipt()`。写入路径与恢复/replay 路径均调用该函数，不存在两套近似验证逻辑。

基础验证包括：

1. Receipt `receipt_version` 仅允许 2 或 3，字段集必须严格等于冻结字段集；
2. `result_digest` 由 Receipt result 重算，并与 envelope result 双重绑定；
3. envelope 精确字段集与 Receipt 版本匹配：v2 Receipt ↔ envelope v1，v3 Receipt ↔ envelope v2；
4. `executor_id`、`operation_id`、`binding_digest` 与 signed INTENT 或 signed Journal entry 中的可信值一致；
5. `verify_execution_receipt()` 验证 Execution Receipt 签名与字段绑定；
6. Recovery 路径先由 `jmod.result_payload_digest(env)` 重算 envelope digest，再与 entry `payload_digest` 比较。

v3 额外调用 `_validate_allocation_evidence()`：

- 要求 `allocation_receipt`、`cross_layer_digest`、`metering_quote_digest` 三项证据全部存在；部分存在即拒绝；
- `cross_layer_digest` 与 `metering_quote_digest` 必须为合法 `sha256:` digest；
- `AllocationReceipt.from_dict()` 解析原始凭证并严格检查结构；
- 调用项目已有的 `compute_cross_layer_admission_digest()` 重算 D_E，输入来自**已签名的 Execution Receipt payload**中的 `binding_digest`、`executor_authorization_digest`，以及 envelope 持久化的 `metering_quote_digest`；
- 重算值必须同时等于 envelope `cross_layer_digest` 和 Allocation Receipt payload `request_digest`，不从任一外部 digest 自我证明；
- `AllocationReceipt.receipt_digest` 必须等于 Execution Receipt v3 的 `allocation_receipt_digest`；
- Allocation Receipt 的 `operation_id`、`budget_receipt_digest` 必须等于 Execution Receipt payload 中的对应字段；
- `config_snapshot_id` → `coordinator_id` → `coordinator_key_id` 只作为部署方信任配置的查找键，不建立或扩大信任；
- 使用查得的 Ed25519 公钥调用 `verify_allocation_receipt()`，并传入全部 expected 字段；
- `VALID / INVALID / INCOMPLETE / UNKNOWN` 语义保留，除 `VALID` 外均拒绝。

## 5. 历史信任配置与密钥轮换

`ServiceConfig` 新增：

```text
allocation_trust_snapshots:
  <sha256 snapshot_id>:
    allowed_coordinators:
      <coordinator_id>:
        trusted_keys:
          <key_id>: <base64 Ed25519 public key>
```

配置解析要求：Snapshot ID 必须是合法 sha256 digest；Snapshot 只含 `allowed_coordinators`；Coordinator 只含 `trusted_keys`；key-id 与公钥非空且可解析。配置对象使用 `MappingProxyType` 冻结，防止运行时改写。

`allocation_keys_for(snapshots, snapshot_id, coordinator_id)` 只返回显式登记的 key-id → public-key 映射；未知 Snapshot、未知 Coordinator、未知 key-id 均返回 `None` 或触发明确错误，不回退当前公钥，不自动信任 Receipt 自述字段。`redacted_dict()` 只输出 Snapshot/Coordinator/key-id 与公钥 fingerprint，不输出私钥或原始公钥材料。

## 6. 写入、恢复与 replay 调用链

### 6.1 写入路径

```text
JournalBackedExecutor.execute_with_journal()
  → pending_execution.allocation_receipt / cross_layer_digest / metering_quote_digest
  → _append_result_hook()
  → JournalClient.append_result()
      → 构造 envelope v1 或 v2
      → Service._append_result()
          → result_envelope_version()
          → signed INTENT 解析 executor_id / binding_digest
          → validate_result_receipt(..., allocation_trust_snapshots)
          → _safe_payload_digest()
          → _append_with_idempotency()
```

验证失败在 RESULT append 前抛出，不提交 RESULT；由于 hook 位于本地 `before_store_commit`，失败不会推进本地完成记录。

### 6.2 恢复与 replay 路径

```text
recover_result_from_entry()
  → envelope shape/version
  → entry operation_id / binding_digest
  → result_payload_digest() 重算 envelope digest
  → validate_result_receipt(..., allocation_trust_snapshots)
  → 返回原始 result + original receipt
```

`execute_with_journal()` 的 RESULT-in-Journal 分支和 `_replay_behind()` 均调用上述恢复函数。恢复成功后才调用 `restore_completed()`、`put_status()`、`set_sync()`；恢复失败抛 `E1CReceiptInvalid`，不调用本地完成提交，不推进 sync cursor，不重新 Dispatch。replay 继续验证 seq 连续性、prev_digest、checkpoint/entry digest 与 INTENT-before-RESULT 顺序。

## 7. 新旧 Journal 兼容策略

- 旧 v1 domain 和四字段集合不变；新 v2 使用独立 domain；
- 新旧 envelope 均按精确字段集判定，不允许通过忽略未知字段实现宽松兼容；
- Journal Entry digest、Entry signature、Checkpoint digest、Checkpoint signature 与 hash-chain 语义未改；
- `journal_idempotency.payload_digest_for()` 继续走兼容入口，历史幂等记录仍可按原 domain 计算；
- 测试覆盖新旧 envelope 混合 Journal integrity、v2 envelope tamper 检测、v2 Receipt + envelope v1 拒绝、v1/v2 Receipt + envelope v2 拒绝。

## 8. 测试证据

执行环境：发布仓不含 `.venv/Scripts/python`，改用环境 Python 3.13.12（`cryptography` 50.0.2），命令前缀为 `PYTHONPATH="src;tests" python`。未修改仓库环境配置。

| 命令/范围 | 结果 |
| --- | --- |
| 生产文件 `py_compile`：`journal.py`、`journal_backed_executor.py`、`journal_client.py`、`journal_receipt_validator.py`、`journal_service.py`、`journal_service_config.py` | OK |
| 新增定向矩阵：`AllocationV3ValidationTests`、`AllocationV3ServiceTests`、`ResultEnvelopeVersionTests`、`AllocationV3IntegrationTests`、`AllocationV3RecoveryTests` | `SUMMARY 70 FAIL 0 ERROR 0 SKIP 0`，`Ran 70 tests ... OK` |
| E1/Journal 相关回归：全部 `tests/test_e1*.py`（16 个模块） | `SUMMARY 274 FAIL 0 ERROR 0 SKIP 63`，`Ran 274 tests ... OK (skipped=63)` |

定向矩阵覆盖：

- 正向：Receipt v3 + envelope v2 写入、完整原始凭证、幂等、历史 Snapshot 保留后旧凭证恢复、新旧 Journal integrity、真实 Service + JournalBackedExecutor + ExecutionStore 全链路；
- 负向：缺 Allocation Receipt、签名篡改、错误公钥、未知 key-id/Coordinator/Snapshot、Allocation digest、operation_id、binding_digest、budget_receipt_digest、D_E、metering_quote_digest 错配、有效签名但业务字段错配、版本错配、缺信任配置、envelope 多字段；
- 恢复/replay：无效 Allocation Receipt 阻断恢复与 replay，重启后历史 v3 RESULT integrity 与幂等，`recover_result_from_entry()` 再验证；
- 写入失败：证据不完整不产生本地完成记录；
- IPC：正常大小 v2 envelope 可通过，超过既有 4 MiB 帧上限的消息明确拒绝；未修改 `journal_ipc.MAX_FRAME_BYTES`。

`ResultEnvelopeVersionTests` 自定义 7 项，但因继承 `_JournalCase` 实际运行 30 项；上表 70 为 unittest 实际执行数。未运行全仓测试、未构建 Rust、未运行 Halo2 E2E、未做性能测试。

## 9. 未验证事项与边界

- 未声称真实 Halo2/ZKP E2E、Rust 路径或生产级部署验证已完成；
- 未声称跨库原子性、exactly-once、形式化安全或匿名性；Journal RESULT 与本地 ExecutionStore 仍属于既有 Saga 窗口语义；
- 未实现自动密钥轮换服务或撤销协议；本阶段只支持部署方显式登记和保留历史 Snapshot/key；
- 未扩展 D11、Rust、Halo2、ZKP、Web/API；
- 未对生产部署配置、真实 OS 身份链路和真实密钥生命周期做额外性能测试；
- 测试中的篡改凭证均明确分为“原始签名失效”和“有效私钥重签但业务绑定错误”两类，未把 fake/stub 测试描述为真实 E2E。

## 10. 设计偏差

无影响验证契约的安全语义偏差。交付层面有两项说明：

1. 实现与测试先独立提交（`35c157b4164ebec0568179292a19a9d0ac8c3f01`），本报告随后单独提交，以便报告写入真实实现提交 SHA 和 parent；
2. 报告提交 SHA 与推送后的三方 SHA 属于自引用信息，无法写入报告自身，按既有报告惯例在最终答复中给出。

## 11. 三方 SHA 核验

报告提交后核验：本地 HEAD、remote-tracking ref、`git ls-remote origin refs/heads/p2-5-1-c-2-b2-3-1-b1-4-5-journal-v3-evidence` 三方 SHA。结果见最终答复；核验通过前不声称远端交付完成。
