# B1-4.5-R1 — Pre-Dispatch Journal Evidence Consistency 报告

## 1. 基线与交付信息

| 项目 | 内容 |
| --- | --- |
| Repository | `kaikai-cao/online-agent-budget-lab` |
| 本地仓库 | `D:\Research\_publish\online-agent-budget-lab` |
| BASE SHA | `949a807bb9bfd9274025cf7756514fc6b8eba26c` |
| BASE parent | `35c157b4164ebec0568179292a19a9d0ac8c3f01` |
| 分支 | `p2-5-1-c-2-b2-3-1-b1-4-5-r1-pre-dispatch-evidence` |
| 实现提交 | `b003c9d35864856e1cf513a19831465fdd13e610` |
| 实现提交 parent | `949a807bb9bfd9274025cf7756514fc6b8eba26c` |
| 报告提交 | 自引用，无法写入自身；见最终答复 |
| 状态 | IMPLEMENTATION COMPLETE — READY FOR INDEPENDENT REVIEW |

修改前只读门禁确认：HEAD 精确等于 BASE；工作区与暂存区 clean；目标分支本地与远端不存在；BASE commit 可读；`.git/AUTO_MERGE.lock` 为既有 0 字节文件，仅记录、未触碰。实施期间 Git 仍输出该 lock 文件的既有 warning，但命令退出码为 0，HEAD 与分支状态正确。未执行 reset、clean、gc、prune、rebase、amend 或 force push。

## 2. 本阶段范围

本阶段只处理一个审查问题：**Journal 所持有的 Allocation 证据必须与 Executor 实际验证的证据完全一致，并且检查必须在工具 Dispatch 之前完成。**

未重构 Journal，未修改 Executor 核心，未修改 `journal_receipt_validator.py`、`journal_service.py`、`journal_client.py`、`executor.py`、`execution_receipts.py`、`e1_runtime.py`、`allocation_receipts.py`，未扩展到 D11 真实证明、Rust/Halo2/ZKP、Web/API 或性能优化。

## 3. 文件变更清单

| 提交 | 文件 | 变更与理由 |
| --- | --- | --- |
| 实现 `b003c9d` | `src/online_budget/journal_backed_executor.py` | 新增 Dispatch 前证据重算/交叉校验、不可变 `_JournalEvidence` 快照；Hook 只消费快照。 |
| 实现 `b003c9d` | `tests/test_e1_9_c_integration.py` | 扩展 Allocation v3 集成测试；新增 R1 负向/正向测试与真实 TrustedToolExecutor 链测试。 |
| 报告提交 | `docs/research/B2-3-1-B1-4-5-journal-v3-evidence-integration-report.md` | 勘误 §3.1，区分通用 Receipt 验证器版本、BASE Journal Service 接受版本与 B1-4.5 新增路径。 |
| 报告提交 | `docs/research/B2-3-1-B1-4-5-R1-pre-dispatch-evidence-report.md` | 本报告。 |

## 4. 证据预检实现

### 4.1 入口与顺序

预检实现在 `src/online_budget/journal_backed_executor.py`：

- `_JournalEvidence`：冻结 dataclass，字段为 `allocation_receipt`、`cross_layer_digest`、`metering_quote_digest`；
- `_authorization_digest_for_journal()`：从 Executor 将使用的同一 `executor_authorization` 对象取得 `authorization_digest`；真实 Executor 具备 issuer、grant、clock、executor_id 时，还会用 `verify_executor_authorization()` 对同一授权对象做验证；
- `_precompute_journal_evidence()`：重算 metering quote digest 与 D_E，并交叉比对 PendingExecution、Allocation Receipt `request_digest`。

在 `JournalBackedExecutor.execute_with_journal()` 中，顺序为：

1. G2/恢复检查；
2. **B1-4.5-R1 证据预检**；
3. `append_intent()`；
4. 调用真实 Executor，发生工具 Dispatch；
5. RESULT-in-Journal hook 使用预检阶段生成的不可变证据快照。

因此，任何枚举到的证据不一致都会在 INTENT、Dispatch、RESULT 写入、ExecutionStore 写入和 sync cursor 推进之前 fail closed。

### 4.2 一致性检查项

预检逐项执行：

- Allocation 三件证据是否处于“全有或全无”状态；
- `PendingExecution.metering_attestation` envelope 结构是否合法；
- 从同一 attestation 重算 `metering_quote_digest`，并与 PendingExecution 值比较；
- `cross_layer_digest` 与 `metering_quote_digest` 是否为合法 `sha256:` digest；
- 用 `binding_digest`、同一 Executor Authorization 的 `authorization_digest`、重算的 metering digest 调用 `compute_cross_layer_admission_digest()`，并与 PendingExecution `cross_layer_digest` 比较；
- `AllocationReceipt.from_dict()` 后调用 `validate_allocation_receipt_payload()`，避免结构损坏凭证在预检阶段被误判为普通 digest 错配；
- Allocation Receipt `request_digest` 必须等于重算 D_E；
- 通过 `MappingProxyType` 生成不可变快照，Hook 不再从调用方持有的 PendingExecution 重新读取证据。

### 4.3 错误码

| 场景 | fail-closed code |
| --- | --- |
| Executor Authorization 缺失 | `PRE_DISPATCH_AUTHORIZATION_MISSING` |
| Executor Authorization 结构损坏 | `PRE_DISPATCH_AUTHORIZATION_MALFORMED` |
| Executor Authorization 验证失败 | `PRE_DISPATCH_AUTHORIZATION_INVALID` |
| Allocation Receipt 缺失 | `PRE_DISPATCH_ALLOCATION_RECEIPT_MISSING` |
| Metering attestation 结构损坏 | `PRE_DISPATCH_METERING_ATTESTATION_MALFORMED` |
| Metering digest 重算失败 | `PRE_DISPATCH_METERING_COMPUTE_FAILED` |
| digest 格式非法 | `PRE_DISPATCH_EVIDENCE_FORMAT` |
| metering digest 错配 | `PRE_DISPATCH_METERING_MISMATCH` |
| D_E 重算失败 | `PRE_DISPATCH_D_E_COMPUTE_FAILED` |
| cross-layer digest 错配 | `PRE_DISPATCH_CROSS_LAYER_MISMATCH` |
| Allocation Receipt 结构损坏 | `PRE_DISPATCH_ALLOCATION_RECEIPT_MALFORMED` |
| Allocation Receipt `request_digest` 错配 | `PRE_DISPATCH_ALLOCATION_REQUEST_MISMATCH` |

## 5. 测试证据

### 5.1 R1 新增/扩展测试

`tests/test_e1_9_c_integration.py` 中：

- `AllocationV3IntegrationTests` 从 7 项扩展到 14 项；
- `test_AV3_08_predispatch_evidence_matches_recomputed_values`：正向确认 dispatch 一次、Receipt v3 的 allocation digest、Journal envelope 中重算后的 D_E 与 metering digest 均正确持久化；
- 六项 pre-dispatch fail-closed 测试：
  1. 缺 `cross_layer_digest` → `PRE_DISPATCH_EVIDENCE_FORMAT`；
  2. 错 `cross_layer_digest` → `PRE_DISPATCH_CROSS_LAYER_MISMATCH`；
  3. 错 `metering_quote_digest` → `PRE_DISPATCH_METERING_MISMATCH`；
  4. 缺 Allocation Receipt → `PRE_DISPATCH_ALLOCATION_RECEIPT_MISSING`；
  5. Allocation Receipt `request_digest` 错配 → `PRE_DISPATCH_ALLOCATION_REQUEST_MISMATCH`；
  6. Allocation Receipt 结构损坏 → `PRE_DISPATCH_ALLOCATION_RECEIPT_MALFORMED`。

六项负向测试共用 `_assert_pre_dispatch_rejected()`，逐项断言：

- 抛出预期 `E1CFailClosed` 与错误码；
- `gate.dispatch_count == 0`；
- Journal 没有 INTENT entry；
- Journal 没有 RESULT entry；
- ExecutionStore 没有 receipt；
- sync cursor 的 `last_applied_seq == 0`。

这直接覆盖审查重点：错误 digest 不是到 Journal Service 才被拒，而是在真实工具 Dispatch 之前就被拒，并且没有留下任何 Journal/Store 副作用。

### 5.2 真实组件链测试

新增 `PreDispatchRealExecutorTests` 两项：

- `test_real_chain_valid_v3_dispatches_once_and_persists_recomputed_evidence`：dispatch count = 1，Receipt v3 与 persisted envelope 均使用重算证据；
- `test_real_chain_wrong_cross_layer_digest_is_rejected_before_dispatch`：错误 D_E 在 dispatch 前被拒，dispatch count = 0，无 INTENT/RESULT/Store receipt，sync cursor 未推进。

该链使用真实 `TrustedToolExecutor`、`JournalBackedExecutor`、`JournalService`、`ExecutionStore`、`LocalToolRegistry`，真实 Ed25519 签名/验签 helper、真实 grant/authorization/metering 构造与验证。D11 receipt 是本地 Python 签名测试对象，**不是 Halo2 proof**；该链不包含 HTTP Coordinator/Adapter，也不声称真实 Halo2 E2E、跨库原子性或 exactly-once。

### 5.3 执行命令与结果

环境：发布仓无 `.venv/Scripts/python`，使用环境 Python 3.13.12（`cryptography` 50.0.2），命令前缀 `PYTHONPATH="src;tests" python`。

| 命令/范围 | 结果 |
| --- | --- |
| `python -m py_compile src/online_budget/journal_backed_executor.py` | OK |
| `python -m unittest test_e1_9_c_integration test_e1_9_b_recovery test_e1_journal` | `Ran 106 tests ... OK (skipped=1)` |
| `python -m unittest test_e1_9_b_receipt test_e1_9_b_service test_e1_9_c_integration test_e1_9_b_recovery test_e1_journal` | `Ran 159 tests ... OK (skipped=1)` |
| `AllocationV3IntegrationTests` | `Ran 14 tests ... OK` |
| `PreDispatchRealExecutorTests` | `Ran 2 tests ... OK` |

唯一 SKIP 为 `C4RealProcessTests.test_P01_standalone_journal_process_full_chain`：原因是 `set E1C_REAL_IPC=1 for real pipe test`。该测试是既有独立进程 pipe 测试，不属于 R1 新增覆盖，也未在本阶段启用。

## 6. 对原审查问题的逐项响应

1. **“Journal 证据是否与 Executor 实际验证的证据一致？”**
   现在 D_E 从 Executor 实际使用的同一 Authorization、同一 binding、同一 metering attestation 重算；metering digest 也从同一 attestation 重算。Hook 不再从可变 PendingExecution 重新读取，而是消费预检生成的不可变快照。

2. **“是否只证明 Journal Service 会拒绝错误 digest？”**
   否。六项 stub-gate 负向测试和一项真实 Executor 负向测试都显式断言 Dispatch 没有发生，并且 INTENT、RESULT、ExecutionStore、sync cursor 均无推进。

3. **“正向路径是否仍能工作？”**
   `AV3_08` 和真实链正向测试均确认 dispatch 恰好一次，Receipt v3 与 RESULT envelope 中持久化的是重算后的证据。

4. **“Receipt/Envelope 版本表述是否准确？”**
   已勘误 B1-4.5 报告 §3.1：Execution Receipt 通用验证器支持 v1/v2/v3；BASE Journal Service 只接受 Receipt v2 + envelope v1；B1-4.5 新增 Receipt v3 + envelope v2；没有声称 Journal 原本接受 Receipt v1。

## 7. 未验证事项与边界

- 未运行全仓测试、CI workflow、Cargo、Rust 编译、Halo2 E2E 或性能基准；
- 未验证真实 Halo2 D11 proof，本阶段 D11 仅为本地 Python 签名测试对象；
- 未声称 Journal 跨库原子性、exactly-once、生产级安全或形式化正确性；
- 未改 Receipt 协议版本、D11、Rust、ZKP、Web/API；
- 未启动 B1-4.5-R2、B1-4.6、Journal 重构或性能优化。

## 8. 结论

B1-4.5-R1 完成了受限范围内的 Dispatch 前证据一致性加固。错误证据现在会在 Journal INTENT 和工具 Dispatch 之前 fail closed；正向路径仍可完成一次 Dispatch 并持久化重算证据。测试与边界如上，状态为 `IMPLEMENTATION COMPLETE — READY FOR INDEPENDENT REVIEW`。

## 9. R1-R2 后续勘误（2026-12-04）

本节记录 B1-4.5-R1-R2 对 R1 的两项补充修复；§1–§8 保留为 R1 当时的历史事实，不被覆盖。R1-R2 实现提交为 `0a0cc3ebd952f098a2fcb59c24c084708b82cf4f`，独立报告为 `docs/research/B2-3-1-B1-4-5-R1-R2-deep-snapshot-fail-closed-report.md`。

- 浅层快照问题：R1 的 `MappingProxyType(dict(allocation_raw))` 只冻结最外层，嵌套 `payload` 仍与原始 PendingExecution 共享引用。R1-R2 改为 `_deep_freeze()` 递归冻结 Mapping/list/tuple；Hook 通过 `_JournalEvidence.allocation_receipt_for_envelope()` 取得全新 JSON 兼容副本，不持有原始嵌套可变引用，也不改变 Receipt 字段集、签名或 digest domain。
- 强制模式证据缺失问题：R1 在三件证据全缺时直接返回 `None`，会让 `allocation_required=True` 的 Executor 先写 INTENT 再由 Gate 拒绝。R1-R2 从 Executor 部署固化的 `_allocation_required` 读取策略，不从 PendingExecution、Receipt 或 dispatch_args 读取；全部缺失抛出 `PRE_DISPATCH_ALLOCATION_EVIDENCE_MISSING_REQUIRED`，部分缺失抛出 `PRE_DISPATCH_ALLOCATION_EVIDENCE_INCOMPLETE_REQUIRED`，均在 INTENT/Dispatch 前 fail closed。
- 新增测试：`AV3_15_R1R2_nested_mutation_does_not_change_snapshot`、`AV3_16_R1R2_all_nested_levels_are_detached`、`AV3_17_R1R2_hook_uses_detached_snapshot_and_journal_accepts_it`、`test_real_chain_R1R2_required_mode_all_evidence_missing_rejected_before_intent`、`test_real_chain_R1R2_required_mode_partial_evidence_missing_rejected_before_intent`、`test_real_chain_R1R2_optional_mode_all_evidence_missing_uses_ordinary_e1`。
- 新增断言包括：原始 `payload` 篡改不影响快照；嵌套层不可修改且不共享引用；Hook 收到独立对象且 Journal RESULT 验证通过；强制模式全部/部分缺失均为 `dispatch_count=0`、无 INTENT/RESULT、无 Store receipt、sync cursor 不推进；非强制模式全缺仍走普通 E1（Receipt v2 + envelope v1）。
- R1-R2 限定回归：定向 22/22 OK；五文件矩阵 `Ran 165 tests ... OK (skipped=1)`，唯一 SKIP 仍为 `E1C_REAL_IPC` 独立进程测试。§7 的未运行项与边界继续适用。
