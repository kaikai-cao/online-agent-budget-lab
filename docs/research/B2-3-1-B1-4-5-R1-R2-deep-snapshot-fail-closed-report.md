# B1-4.5-R1-R2 — Deep Immutable Evidence Snapshot & Allocation Fail-Closed 报告

## 1. 基线与交付信息

| 项目 | 内容 |
| --- | --- |
| Repository | `kaikai-cao/online-agent-budget-lab` |
| 本地仓库 | `D://Research//_publish//online-agent-budget-lab` |
| BASE SHA | `094bf7918a4a9171f42ecb9f338f8927a68a3529` |
| BASE 身份 | B1-4.5-R1 报告提交 |
| 分支 | `p2-5-1-c-2-b2-3-1-b1-4-5-r1-r2-deep-snapshot-fail-closed` |
| 实现提交 | `0a0cc3ebd952f098a2fcb59c24c084708b82cf4f` |
| 实现提交 parent | `094bf7918a4a9171f42ecb9f338f8927a68a3529` |
| 报告提交 | 自引用，无法写入自身；见最终答复 |
| 报告提交 parent 要求 | 等于实现提交 `0a0cc3ebd952f098a2fcb59c24c084708b82cf4f` |

Phase A 只读门禁通过：repo 路径与 `origin` 正确；HEAD 精确等于 BASE；工作区与暂存区 clean；BASE 对象可读且确为 R1 报告提交；目标分支本地与远端均不存在；无未提交改动被覆盖。`.git/AUTO_MERGE.lock` 为既有 0 字节 stale 文件，只记录，未触碰。未执行 reset、clean、gc、prune、rebase、amend 或 force push。

## 2. 文件变更清单

| 提交 | 文件 | 变更 |
| --- | --- | --- |
| 实现 `0a0cc3e` | `src/online_budget/journal_backed_executor.py` | 递归冻结/解冻 Allocation Receipt；Hook 使用 JSON 兼容独立副本；从 Executor 部署策略读取 `allocation_required` 并在 INTENT/Dispatch 前拒绝缺失证据。 |
| 实现 `0a0cc3e` | `tests/test_e1_9_c_integration.py` | 新增 3 项深度隔离/Hook 测试、3 项真实组件链强制模式与普通路径测试。 |
| 报告提交 | `docs/research/B2-3-1-B1-4-5-R1-pre-dispatch-evidence-report.md` | 追加 §9，记录 R1-R2 勘误，保留 §1–§8 历史事实。 |
| 报告提交 | `docs/research/B2-3-1-B1-4-5-R1-R2-deep-snapshot-fail-closed-report.md` | 本报告。 |

未修改 `executor.py`、`e1_runtime.py`、`execution_receipts.py`、`allocation_receipts.py`、`journal.py`、`journal_service.py`、`journal_receipt_validator.py`、`journal_client.py`、`journal_ipc.py`、D11、Rust、Halo2、ZKP、Web/API；未修改 Receipt v1/v2/v3 字段集或 Journal envelope v1/v2 协议。

## 3. 修复一：Allocation 证据深度不可变

### 3.1 根因

R1 使用 `MappingProxyType(dict(allocation_raw))`，只冻结最外层 Mapping。原始 `PendingExecution.allocation_receipt["payload"]` 仍是共享的可变字典；调用方在预检后修改嵌套字段时，Hook 可能看到与预检不同的凭证内容。

### 3.2 修复

在 `journal_backed_executor.py` 中新增：

- `_deep_freeze()`：递归将 Mapping 冻结为 `MappingProxyType`，将 list/tuple 冻结为 tuple，保留 JSON shape；
- `_deep_thaw()`：从冻结快照生成全新、JSON 可序列化的 dict/list 副本；
- `_JournalEvidence.allocation_receipt_for_envelope()`：返回解冻副本，供 RESULT envelope 使用；
- `_precompute_journal_evidence()` 成功时以 `_deep_freeze(allocation_raw)` 生成快照；
- `execute_with_journal()` 传给 Hook 的 `allocation_receipt` 改为 `journal_evidence.allocation_receipt_for_envelope()`。

该路径不改变 Receipt 签名字段、digest domain、字段集或序列化协议；`journal_client.append_result()` 与既有验证器保持不变。

## 4. 修复二：强制 Allocation 模式提前拒绝

### 4.1 根因

R1 中三件证据全部缺失时直接返回 `None`，被当作普通 E1 路径。若 Executor 部署策略为 `allocation_required=True`，Journal INTENT 会先写入，随后 Executor Gate 才拒绝，失败窗口位置不符合本阶段要求。

### 4.2 修复

新增 `_executor_requires_allocation()`，只读取 Executor 构造时固化的 `_allocation_required`，并严格判断 `is True`；不从 PendingExecution、Allocation Receipt 或 dispatch_args 读取，也不新增公共参数。

在 `_precompute_journal_evidence()` 中：

- 非强制模式且三件证据全缺：保持普通 E1 路径，返回 `None`；
- 强制模式且三件证据全缺：抛出 `PRE_DISPATCH_ALLOCATION_EVIDENCE_MISSING_REQUIRED`；
- 强制模式且部分证据缺失：抛出 `PRE_DISPATCH_ALLOCATION_EVIDENCE_INCOMPLETE_REQUIRED`；
- 字段存在但格式错误或不一致：保留 R1 原有 fail-closed 行为。

两种错误码均位于 G2/恢复检查之后、`append_intent()` 与真实 `TrustedToolExecutor.execute_e1()` Dispatch 之前。

## 5. 新增测试与逐项结果

### 5.1 Stub gate + 真实 Journal Service 层

`AllocationV3IntegrationTests` 新增 3 项：

| 测试 | 结果 | 关键断言 |
| --- | --- | --- |
| `test_AV3_15_R1R2_nested_mutation_does_not_change_snapshot` | PASS | 原始 `payload` 篡改后快照不变；嵌套字段赋值抛 `TypeError`；envelope 副本仍为预检值。 |
| `test_AV3_16_R1R2_all_nested_levels_are_detached` | PASS | 递归确认所有 Mapping/list/tuple 层级均不共享引用；人工嵌套 list 经 `_deep_freeze()` 后变 tuple，源修改不影响快照。 |
| `test_AV3_17_R1R2_hook_uses_detached_snapshot_and_journal_accepts_it` | PASS | Hook 收到的对象不是原始凭证且其 `payload` 不共享引用；dispatch=1；Receipt v3、envelope v2、Journal integrity 均通过。 |

Stub gate 仍使用真实 `ExecutionStore`、`JournalService`、`JournalClient`、Receipt 验证与恢复代码；Executor gate 为本地测试对象，不冒充真实四门 Executor。

### 5.2 真实组件链

`PreDispatchRealExecutorTests` 新增 3 项：

| 测试 | 结果 | 关键断言 |
| --- | --- | --- |
| `test_real_chain_R1R2_required_mode_all_evidence_missing_rejected_before_intent` | PASS | `PRE_DISPATCH_ALLOCATION_EVIDENCE_MISSING_REQUIRED`；dispatch=0；无 INTENT/RESULT/Store receipt；sync=0。 |
| `test_real_chain_R1R2_required_mode_partial_evidence_missing_rejected_before_intent` | PASS | `PRE_DISPATCH_ALLOCATION_EVIDENCE_INCOMPLETE_REQUIRED`；dispatch=0；无 INTENT/RESULT/Store receipt；sync=0。 |
| `test_real_chain_R1R2_optional_mode_all_evidence_missing_uses_ordinary_e1` | PASS | `allocation_required=False` 时 dispatch=1；Receipt v2；无 `allocation_receipt_digest`；envelope 精确四字段。 |

真实链使用真实 `TrustedToolExecutor`、`JournalBackedExecutor`、`JournalService`、`ExecutionStore`、计数型 `LocalToolRegistry`，以及真实 grant/authorization/metering helper。D11 receipt 是本地 Python 签名测试对象，不是 Halo2 proof；该链不包含 HTTP Coordinator/Adapter。

### 5.3 限定回归矩阵

环境：环境 Python 3.13.12（`cryptography` 50.0.2），命令前缀 `PYTHONPATH="src;tests" python`。

| 命令/范围 | 结果 |
| --- | --- |
| `python -m py_compile src/online_budget/journal_backed_executor.py tests/test_e1_9_c_integration.py` | OK |
| `python -m unittest test_e1_9_c_integration.AllocationV3IntegrationTests test_e1_9_c_integration.PreDispatchRealExecutorTests` | `Ran 22 tests ... OK` |
| `python -m unittest test_e1_9_b_receipt test_e1_9_b_service test_e1_9_c_integration test_e1_9_b_recovery test_e1_journal` | `Ran 165 tests ... OK (skipped=1)` |

唯一 SKIP 为 `C4RealProcessTests.test_P01_standalone_journal_process_full_chain`：`set E1C_REAL_IPC=1 for real pipe test`。它是既有独立进程 pipe 测试，不属于 R1-R2 新增覆盖，本阶段未启用。

R1 原有六项负向测试与真实链正向测试均保留在集成文件中并通过，限制在本次五文件矩阵内。

## 6. SKIP、未运行项与环境限制

- 未运行全仓测试、CI workflow、Cargo、Rust 编译、Halo2 E2E 或性能基准；
- 未启用 `E1C_REAL_IPC=1` 独立进程 pipe 测试；
- 未验证真实 Halo2 D11 proof；D11 仍为本地 Python 签名测试对象；
- 不声称 Journal 跨库原子性、exactly-once、生产级安全或形式化正确性；
- 发布仓无 `.venv/Scripts/python`，使用环境 Python；未改仓库环境配置。

## 7. 结论

R1-R2 的两项审查问题均已修复并有定向证据：Allocation Receipt 快照递归不可变且与原始对象脱离；强制 Allocation 模式下全部或部分证据缺失均在 INTENT、Dispatch 和 RESULT hook 之前 fail closed；普通非 Allocation E1 路径保持 Receipt v2 + envelope v1 行为。按任务包停止，等待独立审查。

## 8. R1-R2-R1 后续勘误（2026-12-04）

本节记录 B1-4.5-R1-R2-R1；§1–§7 保留为 R1-R2 当时的历史事实，不被覆盖或重写。独立报告为 `docs/research/B2-3-1-B1-4-5-R1-R2-R1-shared-executor-snapshot-report.md`，实现提交为 `ff47accc2b13c0ddb4453fefbb762fa6cfc35f52`。

- 新增共享证据快照：Allocation 模式下，`JournalBackedExecutor` 从同一份已验证 `_JournalEvidence` 生成一个 JSON 兼容的 Allocation Receipt 副本，并据此构造独立执行输入；真实 `TrustedToolExecutor` 与 RESULT Hook 使用同一预检快照，原始 `PendingExecution` 不被生产代码修改。
- 复制策略：生产 frozen dataclass `PendingExecution` 通过 `dataclasses.replace()` 构造新对象，所有可变字段逐层脱离；普通 `_Pending` 测试替身通过 `copy.copy()` 创建新实例，再逐字段复制可变内容；复制失败、字段结构异常或无 `allocation_receipt` 字段均 Fail Closed，不退回原始对象。
- 测试：新增两类副本隔离测试与 `append_intent()` 时篡改原始对象的真实组件链测试。定向 25/25 通过；最后一次五文件限定回归 168 tests、0 failures、0 errors、1 skipped；`py_compile` 与 `git diff --check` 通过。Python 为 3.14.7。
- 历史失败披露：首轮因 `_detached_pending_execution()` 仅支持 dataclass，三项 Stub 测试失败后按限定范围修复；第二轮五文件矩阵曾出现 W08 SQLite `readonly database` 失败。W08 单项隔离复核通过；静态审查认为 W08 不经过本次共享快照路径，但直接 SQLite 写入语句仍为 UNKNOWN；最后一次五文件矩阵复核通过，未复现 W08 失败。历史失败日志保留在 `D://Research//_scratch//`，未被删除或覆盖。
- §6 的未运行项与边界继续适用；R1-R2-R1 不声称跨库原子性、exactly-once、生产级安全或形式化正确性。
