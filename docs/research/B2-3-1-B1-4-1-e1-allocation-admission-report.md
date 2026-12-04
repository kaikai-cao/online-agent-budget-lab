# B1-4.1 — E1 Allocation Admission Wiring 实施报告

## 1. Git 基线

| 项 | 值 |
| --- | --- |
| Repository | `kaikai-cao/online-agent-budget-lab` |
| 发布仓库 | `D:\Research\_publish\online-agent-budget-lab` |
| BASE SHA | `8b734f386a5bfab9d8ea4e5937a9b2fa6b72dfb4` |
| 分支 | `p2-5-1-c-2-b2-3-1-b1-4-e1-allocation-admission` |
| 实现提交 HEAD（本报告生成时） | `ae95290d0fe3140242166865ea99cbe0efa20efc` |
| 实现提交 Parent SHA | `8b734f386a5bfab9d8ea4e5937a9b2fa6b72dfb4` |

说明：提交哈希自引用，报告文件无法在写入时预先包含自身最终提交 SHA。本报告记录的是生成时的实现提交 HEAD；最终 HEAD、tracking ref 与远端 SHA 在最终答复中给出，并以 GitHub 远端为准。

## 2. 文件变更清单

| 文件 | 类型 | 说明 |
| --- | --- | --- |
| `src/online_budget/e1_runtime.py` | 生产代码 | 新增 `E1AllocationAdmission` 可信不可变配置；`run_tool_call_e1()` 新增可选 `allocation_admission` 参数与第 5 步 Allocation/普通 D10 互斥分支 |
| `tests/test_e1_runtime.py` | 测试 | 新增 `E1AllocationAdmissionWiringTests`（9 项），使用真实 Coordinator/HTTP/SQLite 与 protocol-only bridge fake |
| `docs/research/B2-3-1-B1-4-1-e1-allocation-admission-report.md` | 报告 | 本文件 |

未修改 Journal schema、`JournalBackedExecutor`、`executor.py`、Execution Receipt、D11 receipt、Coordinator 事务或其他生产文件。

## 3. Allocation Admission 实际调用路径

未配置 Allocation：`run_tool_call_e1() → gateway_adapter.consume_for_grant()`（兼容路径保留）。

配置 Allocation：

```text
trusted caller → E1AllocationAdmission(resource_root_id, scope_id, amount)
→ run_tool_call_e1() 第 5 步
→ gateway_adapter.consume_with_allocation(
      execution_grant,
      operation_id=operation_id,
      request_digest=d_e,
      resource_root_id=...,
      scope_id=...,
      amount=...,
  )
→ client.consume_with_allocation() → POST /v1/allocation/consume
→ Coordinator 同事务提交 Operation + Budget Receipt + Allocation Intent
→ gateway_adapter.coordinator_receipt_for_operation(operation_id)
→ 原有 D11 submit_transition_e1 → PendingExecution
```

失败路径：配置无效、Coordinator 拒绝或任何 Allocation Admission 异常均转为 `E1FailClosed`，不进入 D11，不产生 `PendingExecution`，不静默回退普通 `consume_for_grant()`。

## 4. D_E 与 Receipt 检查

- `D_E` 仍由 `compute_cross_layer_admission_digest(binding_digest, authorization_digest, quote_digest)` 计算；domain、字段与计算时机均未改变。
- 传给 Allocation Admission 的 `request_digest` 精确等于该 `D_E`；测试同时核对 Coordinator `operations.request_digest` 与 Budget Receipt `payload.request_digest`。
- 继续通过 `coordinator_receipt_for_operation(operation_id)` 取得签名已验证的 Coordinator Budget Receipt，并保留非空与 `request_digest == D_E` 检查。
- Gateway 本地 `allocation_receipt_bindings` 仅是本地绑定缓存，未被描述为 Coordinator 签名的 Allocation 专属凭证。

## 5. 定向测试

### 5.1 新增定向测试

命令：

```text
PYTHONPATH="D:/Research/_publish/online-agent-budget-lab/src;D:/Research/_publish/online-agent-budget-lab/tests" \
"D:/Research/online-agent-budget-lab/.venv/Scripts/python.exe" \
-m unittest test_e1_runtime.E1AllocationAdmissionWiringTests -v
```

结果：`Ran 9 tests ... OK`；9 passed，0 failed，0 skipped。日志：`D:\Research\_scratch\b2-3-0-analysis\B1-4-1-new-tests.log`。

覆盖：Allocation 分支选择、`request_digest == D_E`、不调用普通 consume、缺失配置兼容、无效配置 fail closed、Coordinator 拒绝不产生 PendingExecution、Receipt 可取回、D11 使用原字段、真实 Coordinator 单一 Intent 落库。

### 5.2 直接相关 E1 Runtime 回归

命令：

```text
PYTHONPATH="..." "<venv>/python.exe" -m unittest test_e1_runtime test_e1_system test_e1_execution -v
```

结果：`Ran 57 tests ... OK (skipped=48)`；9 passed，0 failed，48 skipped。跳过原因均为 `e1_service binary not built`，未执行 Cargo 编译。日志：`D:\Research\_scratch\b2-3-0-analysis\B1-4-1-e1-regression.log`。

未运行全仓 pytest、Cargo 全量测试、真实 E2E；未重复执行已通过测试；未进行并发测试循环。

## 6. 真实 Coordinator 测试与 mock 测试区分

- **真实部分**：`OnlineBudgetCoordinator`（带 `allocation_authority`）、`CoordinatorHTTPServer`、`OnlineBudgetClient`、`OnlineBudgetExecutionAdapter`、`TrustedToolExecutor`、真实 `operations` / `receipts` / `allocation_scopes` / `allocation_intents` SQLite 表。测试 `test_b141_09` 直接读取 SQLite，断言 Intent 数量为 1、`operation_id`/`amount`/`scope_id`/`resource_root_id`/`config_snapshot_id` 与配置一致、`allocated == 2` 且无重复 Intent。
- **协议 fake 部分**：`_FakeE1Bridge` 只提供结构合法的 `prove()` / `submit_transition_e1()` 响应，用于跳过 Rust Halo2 服务；不生成、不验证任何 Halo2 证明，测试不声称证明验证通过。
- **记录型 adapter**：`_RecordingAdapter` 仅记录 Runtime 选择了哪条 admission 分支，随后委托真实 adapter 完成签名、HTTP 与 Receipt 缓存流程。

## 7. Receipt 验证结果

- Coordinator Budget Receipt 签名与字段绑定由现有 `client.consume_with_allocation()` / adapter 缓存路径完成；测试未新增或绕过该验证。
- `pending.d10_budget_receipt` 与 `adapter.coordinator_receipt_for_operation(OPERATION_ID)` 完全一致，且 `payload.request_digest == D_E`。
- 未修改 `BudgetReceipt` 字段集，未修改 Execution Receipt v1/v2。

## 8. 未验证事项

- 未验证真实 Rust Halo2 prove/verify 与 D11 服务交互（二进制缺失，相关测试跳过）。
- 未验证 Allocation 参数进入 D11 Transition Receipt 签名、Execution Receipt 签名或 Journal INTENT/RESULT envelope；本阶段明确不声称该绑定。
- 未验证 Journal × Allocation 端到端闭环、跨库原子性、exactly-once 或崩溃恢复后的重复 Dispatch 边界。
- 未验证多并发 operation 竞争同一 Allocation scope 的行为。
- 未验证 Release/Reclaim/Compensation（本阶段禁止引入）。

## 9. Git 提交与推送

- `git diff --check`：通过。
- 实现提交：`ae95290d0fe3140242166865ea99cbe0efa20efc`，白名单仅 `src/online_budget/e1_runtime.py`、`tests/test_e1_runtime.py`。
- 本报告作为独立后续提交加入白名单；分支统一推送至 origin。
- `push -u` 后若本地 tracking ref 未自动生成，按既有流程精确 `fetch origin refs/heads/<branch>:refs/remotes/origin/<branch>` 补齐，不重推、不清理任何 `.lock` 文件。
- 最终 local HEAD / tracking ref / `ls-remote` 三方 SHA 以最终答复与 GitHub 远端为准。
- 阶段状态：**PASS**（实现与定向测试完成；真实 Halo2 路径 NOT RUN/跳过已如实记录）。
