# B1-4.5-R1-R2-R1 — Executor & Journal Shared Evidence Snapshot 报告

## 1. 基线与交付信息

| 项目 | 内容 |
| --- | --- |
| Repository | `kaikai-cao/online-agent-budget-lab` |
| 本地仓库 | `D://Research//_publish//online-agent-budget-lab` |
| BASE SHA | `036531b37f3fdc3f99fc30b2cf25d34705554e08` |
| 分支 | `p2-5-1-c-2-b2-3-1-b1-4-5-r1-r2-r1-shared-executor-snapshot` |
| 实现提交 | `ff47accc2b13c0ddb4453fefbb762fa6cfc35f52` |
| 实现提交 parent | `036531b37f3fdc3f99fc30b2cf25d34705554e08` |
| 报告提交 | 自引用，无法写入自身；见最终答复 |
| 报告提交 parent 要求 | 等于实现提交 `ff47accc2b13c0ddb4453fefbb762fa6cfc35f52` |

交付前只读门禁确认：分支与 remote 正确；HEAD 精确等于 BASE；工作区仅有两个白名单实现文件改动，暂存区干净；实现改动 `git diff --check` 通过。Git 仍输出既有 `.git/AUTO_MERGE.lock` warning，但命令退出码为 0；该 lock 文件只记录，未触碰。未执行 reset、clean、gc、prune、rebase、amend 或 force push。

## 2. 文件变更清单

| 提交 | 文件 | 变更 |
| --- | --- | --- |
| 实现 `ff47acc` | `src/online_budget/journal_backed_executor.py` | 新增 `_detached_pending_execution()`；Allocation 模式下从同一 `_JournalEvidence` 生成独立执行输入；RESULT Hook 使用同一预检凭证副本。 |
| 实现 `ff47acc` | `tests/test_e1_9_c_integration.py` | 新增普通 `_Pending` 副本隔离、生产 dataclass 副本隔离、`append_intent()` 时篡改原始对象的真实组件链测试。 |
| 报告提交 | `docs/research/B2-3-1-B1-4-5-R1-R2-deep-snapshot-fail-closed-report.md` | 追加 §8，保留 R1-R2 原有历史事实。 |
| 报告提交 | `docs/research/B2-3-1-B1-4-5-R1-R2-R1-shared-executor-snapshot-report.md` | 本报告。 |

未修改 `executor.py`、`e1_runtime.py`、`execution_receipts.py`、`allocation_receipts.py`、`journal.py`、`journal_service.py`、`journal_receipt_validator.py`、`journal_client.py`、`journal_ipc.py`、Coordinator、Adapter、D11、Rust、Halo2、ZKP、Web/API；未改变 Receipt v1/v2/v3 字段集或 Journal envelope v1/v2 协议。

## 3. 实现摘要

### 3.1 共享预检快照

在 `execute_with_journal()` 中，`_precompute_journal_evidence()` 成功后：

1. 从 `_JournalEvidence.allocation_receipt_for_envelope()` 获得一个 JSON 兼容的 Allocation Receipt 副本 `prechecked_allocation_receipt`；
2. 用该副本构造独立执行输入 `execution_input`；
3. 将 `execution_input` 传给真实 `TrustedToolExecutor.execute_e1()`；
4. RESULT Hook 继续使用同一个 `prechecked_allocation_receipt`。

因此 Executor 最终验证与 Journal RESULT 持久化来自同一份预检快照，而非调用方持有的原始对象。生产代码不修改原始 `PendingExecution`；测试中的篡改是模拟攻击时序，用于证明隔离。

### 3.2 两类执行副本

- 生产 `PendingExecution` 是 frozen dataclass：使用 `dataclasses.replace()` 构造新对象。所有 Mapping/list/tuple 可变字段均逐层脱离；`allocation_receipt` 以预检快照副本替换。
- 非 dataclass `_Pending` 测试替身：使用 `copy.copy()` 创建新对象，再对其可变字段逐层复制；不可变字段可共享。`allocation_receipt` 顶层与嵌套 `payload` 均不共享。
- 复制失败、实例无字段字典、缺少 `allocation_receipt` 字段或复制结果仍指向原对象时，抛出 `E1CFailClosed`，错误码包括 `PRE_DISPATCH_EXECUTION_COPY_FAILED`、`PRE_DISPATCH_PENDING_NO_FIELDS`、`PRE_DISPATCH_PENDING_NO_ALLOCATION_FIELD`；不退回原始对象，不继续执行。

普通 E1 非强制模式在证据全缺时仍返回普通路径：不构造 Allocation Receipt，不生成 Receipt v3 或 envelope v2，继续 Receipt v2 + envelope v1。

## 4. 测试证据

环境：Python `C://Users//dell//AppData//Local//Programs//Python//Python314//python.exe`，版本 `3.14.7`，`cryptography` 可用。发布仓无可用 `.venv/Scripts/python`，未安装依赖、未改环境配置。

| 命令/范围 | 结果 |
| --- | --- |
| `python -m py_compile src/online_budget/journal_backed_executor.py tests/test_e1_9_c_integration.py` | OK |
| `PYTHONPATH="src;tests" python -m unittest test_e1_9_c_integration.AllocationV3IntegrationTests test_e1_9_c_integration.PreDispatchRealExecutorTests` | `Ran 25 tests ... OK` |
| `PYTHONPATH="src;tests" python -m unittest test_e1_9_b_receipt test_e1_9_b_service test_e1_9_c_integration test_e1_9_b_recovery test_e1_journal` | `Ran 168 tests ... OK (skipped=1)` |

最后一次五文件限定回归日志：`D://Research//_scratch//B1-4-5-R1-R2-R1-final-five-file-rerun.log`。

新增定向测试覆盖：

- `test_AV3_18_R1R2R1_plain_pending_copy_is_detached`：普通 `_Pending` 顶层对象、Allocation Receipt、`payload`、`binding`、`metering_attestation` 均脱离原对象；修改原始字段不影响副本。
- `test_real_chain_R1R2R1_dataclass_pending_copy_is_detached`：生产 `PendingExecution` 副本不是原对象；`arguments`、`binding`、`metering_attestation`、`d10_budget_receipt`、`d11_transition_receipt` 与 Allocation Receipt 均不共享引用。
- `test_real_chain_R1R2R1_original_tampered_at_intent_uses_preflight_snapshot`：在真实 `append_intent()` 调用时修改原始 `PendingExecution.allocation_receipt["payload"]["operation_id"]`；原始对象确实被修改，真实 Executor 仍验证预检快照并 dispatch 一次，Receipt v3 成功签发；Journal envelope v2 保存预检凭证，`allocation_receipt_digest` 与 envelope 中凭证真实 digest 一致，Journal integrity 通过，ExecutionStore 记录与 Journal RESULT 一致。

唯一 SKIP 为既有 `C4RealProcessTests.test_P01_standalone_journal_process_full_chain`，原因是 `set E1C_REAL_IPC=1 for real pipe test`，不属于本阶段新增覆盖。

## 5. 历史失败披露

1. 首轮定向测试曾因 `_detached_pending_execution()` 仅接受 dataclass，而 `AllocationV3IntegrationTests` 使用普通 `_Pending`，导致三项 Stub 测试失败：`test_AV3_01_full_chain_writes_v2_envelope_and_original_receipt`、`test_AV3_08_predispatch_evidence_matches_recomputed_values`、`test_AV3_17_R1R2_hook_uses_detached_snapshot_and_journal_accepts_it`。随后按批准范围把非 dataclass 分支改为 `copy.copy()` 加逐字段可变复制，未改变预检逻辑、Receipt 格式或 Journal 协议。日志：`D://Research//_scratch//B1-4-5-R1-R2-R1-first-failure.log`。
2. 第二轮五文件矩阵曾出现 `C1CrashWindowTests.test_W08_a1_lock_serializes_two_executors_shared_store` 失败：`sqlite3.OperationalError: attempt to write a readonly database`。日志：`D://Research//_scratch//B1-4-5-R1-R2-R1-second-failure.log`。
3. W08 单项隔离复核通过：`Ran 1 test ... OK`，日志：`D://Research//_scratch//B1-4-5-R1-R2-R1-isolated-W08-rerun.log`。该结果只说明失败未能复现，不覆盖或删除原失败记录。
4. 只读静态审查结论为 `LIKELY TEST-ISOLATION / RESOURCE-LIFECYCLE ISSUE`：W08 使用普通 `_Pending` 且三件 Allocation 证据全缺，不经过 `_precompute_journal_evidence()` 的 Allocation 分支，也不进入 `_detached_pending_execution()`、`_JournalEvidence` 或共享执行输入路径；对“无代码路径交集”的证据强。直接触发的 SQLite 写入语句仍为 UNKNOWN；未将可能性写成已证实根因。
5. 最后一次五文件矩阵复核通过，未复现 W08 失败；日志见 §4。历史失败仍作为事实保留，不表述为从未发生。

## 6. SKIP、未运行项与边界

- 未运行全仓测试、CI workflow、Cargo、Rust 编译、Halo2 E2E 或性能基准；
- 未启用 `E1C_REAL_IPC=1` 独立进程 pipe 测试；
- 真实链使用真实 `TrustedToolExecutor`、`JournalBackedExecutor`、`JournalService`、`ExecutionStore`、计数型 `LocalToolRegistry` 及真实 grant/authorization/metering helper；D11 receipt 仍是本地 Python 签名测试对象，不是 Halo2 proof；
- 不声称 Journal 跨库原子性、exactly-once、生产级安全或形式化正确性；
- 未修改 Receipt 协议、Journal envelope 协议、Executor 核心或 D11/Rust/ZKP/Web/API；未启动 B1-4.6。

## 7. 结论

B1-4.5-R1-R2-R1 已完成受限范围内的共享预检快照实现：Allocation 模式下 Executor 最终验证与 Journal RESULT 持久化使用同一份与原始对象脱离的证据；生产 dataclass 与普通测试替身均有隔离与 Fail Closed 覆盖；原始对象在 `append_intent()` 时被篡改的真实组件链测试通过。定向 25/25、最后一次五文件矩阵 168 项通过（0 failures、0 errors、1 skipped），历史失败已完整披露。状态为 `IMPLEMENTATION AND REPORTS PUSHED — READY FOR INDEPENDENT REVIEW`。
