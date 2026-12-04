# P2.5.1-C.2-B2-3.1-B1-3 — Allocation Admission × Journal Execution Integration Admission Audit

> 阶段类型：只读集成准入审计。不修改生产代码、不修改 Journal schema、不改 Coordinator 事务、不改 Rust E1 / ExecutionStore / 四道执行门禁、不新增 Reserve/Commit/Release/Reclaim。
> 本阶段不提交、不推送、不运行全仓测试或 Cargo 全量测试、不跑真实 E2E。完成后停止，等待独立审查与下一阶段决策。

## 0. 结论摘要

**最终结论：`ADMISSION_HOLD`。**

核心原因不是「是否共用 operation_id」，而是当前两条链在接口、凭证形态和权威字段上都不能直接对接：

1. `AgentToolRuntime` 走 D10 `TrustedToolExecutor.execute()`；`JournalBackedExecutor` 只包装 E1 `execute_e1()`。两条路径互斥，`execute()` 在 E1 模式下被显式禁用。
2. `pending_execution` 只能由 E1 前置流水线 `run_tool_call_e1()` 连同 Metering Attestation、D_E、Halo2 证明与 D11 Transition Receipt 一起产生；B1-2 Runtime 不持有这些可信产物。
3. Allocation 的 `amount / resource_root_id / scope_id / config_snapshot_id` 没有进入任何被签名并传给 Journal 的字段；Coordinator `allocation_intents.binding_digest`、Gateway 本地 `allocation_binding_digest`、Journal `binding_digest` 是三个不同对象，不能互换。
4. B1-2 默认产生 receipt_version=1 的 Execution Receipt，Journal RESULT 服务端强制要求 receipt_version=2。
5. E1 前置流水线里的预算消费是普通 `consume_for_grant()`，不是 Allocation `consume_with_allocation()`。

详细阻断点见 §9；本阶段不对这些阻断点提出越界修复方案。

---

## 1. 固定基线与 Git 核验

| 项目 | 要求 / 实测 |
|---|---|
| Repository | `kaikai-cao/online-agent-budget-lab`，本地路径 `D:\Research\_publish\online-agent-budget-lab` |
| 固定 BASE | `03f24ab7496dd4534d881de3941595953fc87cf5` |
| 审计前分支 | `p2-5-1-c-2-b2-3-1-b1-2-agent-allocation-admission`（实测一致） |
| 审计前 worktree | `git status --short --branch` 仅显示分支行，无未提交改动（clean） |
| 审计前本地 HEAD | `03f24ab7496dd4534d881de3941595953fc87cf5`（实测一致） |
| 远端核验 | `git ls-remote origin refs/heads/p2-5-1-c-2-b2-3-1-b1-2-agent-allocation-admission` 返回 `03f24ab7496dd4534d881de3941595953fc87cf5`（一致） |
| 审计分支 | `p2-5-1-c-2-b2-3-1-b1-3-journal-integration-audit`，从 BASE 创建 |
| 审计后 HEAD | `03f24ab7496dd4534d881de3941595953fc87cf5`（未产生提交） |
| 提交 / 推送 | 无 |
| 生产代码改动 | 无（仅新增本报告文件，保持未提交） |

本地检查与远端 SHA 检查分别执行，未把网络命令与本地检查拼成长命令。`git checkout -b` 时输出 `AUTO_MERGE.lock` 已存在的陈旧警告，分支切换成功、HEAD 正确；按冻结约束未删除、移动或清理任何 `.lock` 文件。

**审计后发布记录（R1 补充）：** 审计完成时，报告尚未提交、未推送；后续报告通过独立提交 `307e33750b21544f911016d522eada035d5811da` 发布。该提交只新增本报告，不修改生产代码。上表「审计后 HEAD 未产生提交」「提交 / 推送：无」等均为审计完成时的历史事实，保持不变；本条记录的是其后发生的发布动作。本次 R1 勘误同样未运行任何测试，仅为静态表述修正，不构成测试验证。

---

## 2. 审计范围与证据方法

直接检查的文件（任务指定）：

- `src/online_budget/agent_runtime.py`
- `src/online_budget/journal_backed_executor.py`（实际存在，路径无需纠正）
- `src/online_budget/journal_client.py`
- `src/online_budget/executor.py`（实际存在，路径无需纠正）
- `src/online_budget/adapter.py`
- `src/online_budget/coordinator.py`
- `src/online_budget/receipts.py`
- 与上述调用链直接相关的定向测试

仅为核实直接调用关系而读取的相邻文件（未扩大到全仓）：`e1_runtime.py`、`tool_binding.py`、`journal.py`、`journal_service.py`、`journal_receipt_validator.py`、`execution_store.py`、`client.py`、`tests/test_e1_9_c_integration.py`、`tests/test_e1_9_c_real_gate.py`、`tests/test_b1_2_agent_allocation_admission.py`。

本阶段只读源码与测试文件，**未运行任何测试**；报告中的测试引用是代码证据，不是本阶段执行结果。

---

## 3. A. 执行器接口兼容性

### A.1 `AgentToolRuntime` 实际调用

`src/online_budget/agent_runtime.py:43` 把 executor 明确声明为 `TrustedToolExecutor`；`:55-131` 为唯一入口 `run_tool_call()`：

- `:68-78` 构造 `ToolCallBinding`（14 字段，见 §4）。
- `:79` `admission_digest = binding.binding_digest`；若有 Executor Authorization，`:99` 改为 `executor_admission_digest(...)`。
- `:105-108` 调 `executor.prepare_tool_call(...)`。
- `:113-123` 预算准入：`allocation_admission is None` 走 `consume_for_grant()`；否则走 `consume_with_allocation(... resource_root_id, scope_id, amount)`，无静默回退。
- `:124-126` 从 adapter 取已验签的 Coordinator Budget Receipt。
- `:127-131` 最终调用：

```python
return self.executor.execute(
    binding=binding, arguments=safe_arguments, online_lease_grant=self.online_lease_grant,
    execution_grant=self.execution_grant, budget_receipt=budget_receipt,
    executor_authorization=self.executor_authorization,
)
```

**没有 `pending_execution`，没有 `dispatch_args`，没有 `store_con` / `before_store_commit`。**

### A.2 `JournalBackedExecutor` 实际暴露

`src/online_budget/journal_backed_executor.py:428-431`：

```python
def execute_with_journal(
    self, *, pending_execution: Any, operation_id: str, binding_digest: str,
    dispatch_args: Mapping[str, Any], enforce_integrity: bool = True,
) -> dict[str, Any]:
```

`:434` 明确说明 `dispatch_args` 被**原样转发**给 `executor.execute_e1`；`:520-527`：

```python
receipt = self._executor.execute_e1(
    pending_execution=pending_execution,
    store_con=con,
    before_store_commit=lambda r: self._append_result_hook(...),
    **dict(dispatch_args),
)
```

`JournalBackedExecutor` 内部不存在调用 `execute()` 的分支（全文件仅 `execute_e1`）。

### A.3 `execute()` 与 `execute_e1()` 的关系

二者不是可互换别名，而是互斥模式，最终汇合于同一底层 `_dispatch_and_seal()`：

- `execute()` — `src/online_budget/executor.py:384-425`：D10 路径。`prepare_tool_call` → `_verify_admission` → 内联铸造一次性 `_DispatchCapability`（`:419-421`）→ `_dispatch_and_seal`。**`:390-393`：当 `self._e1_required` 为真时直接抛错，`E1 mode: plain execute() is disabled; only execute_e1() may dispatch`。**
- `execute_e1()` — `src/online_budget/executor.py:427-585`：E1 路径。`:444-445` 要求 `e1_required=True`；`:446-447` 要求 `executor_authorization` 非 None（v2）。四道门禁：
  - Gate 1a `:451-468`：从不可信 `pending.binding` 重建并校验 `ToolCallBinding`；
  - Gate 1b `:469-480`：`prepare_tool_call` 重验 Grants / Authorization v2 / schema / 参数摘要；
  - Gate 2 `:490-528`：Metering Policy 签名 + Metering Attestation 验证；
  - Gate 3 `:530-557`：`D_E` 重算 + D10 Budget Receipt `request_digest == D_E`；
  - Gate 4 `:559-572`：D11 Transition Receipt 对可信 Coordinator 密钥表独立验证；
  - 通过后 `:578-585` 才铸造 capability 并 dispatch。

一次性 capability 在两条路径中都是**内联铸造**（`executor.py:419-421`、`:578-580`），源码没有可复用的 `issue_dispatch_capability` 方法；因此不能靠外部持有一个 capability 绕过门禁。

### A.4 `pending_execution` 如何产生，能否由当前 Runtime 的 `ToolCallBinding` 安全构造

生产构造者是 `src/online_budget/e1_runtime.py:421-645` 的 `run_tool_call_e1()`，返回类型 `PendingExecution`（`:88-108`）：

```python
operation_id, tool_name, arguments, binding,
metering_attestation, metering_quote_digest, cross_layer_digest,
d10_budget_receipt, d11_transition_receipt, ...
```

其流水线需要：`bridge`（真实 Halo2 Rust 服务）、`metering_policy`、`budget_scope`、`prover_state`、可信 `issued_at/expires_at`，以及 `:557-559` 的普通 `consume_for_grant(request_digest=d_e)` 和 `:581-590` 的 D11 `submit_transition_e1`。

`AgentToolRuntime` 只持有 `binding`（`ToolCallBinding`）、Grants、Budget Receipt 和可选 Authorization；**没有** Attestation、quote digest、D_E、D11 receipt、metering policy 或 budget scope。虽然 `derive_request_identity()`（`journal_backed_executor.py:286-307`）能从 `pending.binding` 的 14 字段 payload 重推出 `(operation_id, binding_digest, ToolCallBinding)`，但它只覆盖身份派生；缺失的 E1 可信产物会在 Gate 2–4 被拒绝。用空值/伪造值拼一个 pending 属于伪造凭证，不是安全构造。

**结论：不能从当前可信 Runtime 数据安全构造 `pending_execution`。**

### A.5 `dispatch_args` 如何产生，是否绕过门禁

真实门禁集成测试 `tests/test_e1_9_c_real_gate.py:99-105` 传入：

```python
"online_lease_grant": h.lease,
"execution_grant": h.op1.execution,
"executor_authorization": h.op1.authorization,
"metering_policy": h.policy,
"budget_scope": h.op1.scope,
```

全部来自可信 harness。`JournalBackedExecutor` 原样转发，但 `execute_e1` 的 Gate 1b–4 会独立验签与重算；若这些值由不可信 Planner 参数提供，会在门禁处失败，而不是形成有效绕过。

但就 B1-2 现状而言：Runtime 不持有 `metering_policy` / `budget_scope`；正常路径 `executor_authorization=None`（`tests/test_b1_2_agent_allocation_admission.py:139-146` 的 `make_runtime()` 未传该参数），而 E1 模式要求 v2 Authorization 非 None。**因此 `dispatch_args` 也无法从 B1-2 可信数据齐备地提供。**

### A.6 额外硬约束：Receipt 版本

必须区分两类 Receipt，不能混为一谈：

- `BudgetReceipt`：由 Coordinator 签发，`receipt_version` **固定为 1**（`coordinator.py:682-698` 写入 `receipt_version: 1`，`receipts.py:53` 要求 `p["receipt_version"] == 1`）。它不是 Journal RESULT 的校验对象。
- `ExecutionReceipt`：由 Executor 在 `_dispatch_and_seal()` 中签发；`executor.py:332` 为 `1 if authorization_digest is None else 2`，即无 Executor Authorization 时为 v1，有 Authorization 时可以为 v2。
- Journal RESULT 的 `execution_receipt` 字段由 `journal_receipt_validator.py:84-93` 强制要求 **ExecutionReceipt** 的 `receipt_version == 2` 且字段集等于冻结的 `RECEIPT_FIELDS_V2`。

就当前证据而言，`tests/test_b1_2_agent_allocation_admission.py:139-146` 的 `make_runtime()` 未传入 Executor Authorization，因此**该测试配置**下 `execute()` 产生 v1 ExecutionReceipt；当前 Runtime 的 Authorization 为可选参数，未配置时只能产生 v1。此结论不能推广为所有可能的 B1-2 Runtime 配置。Journal 要求 ExecutionReceipt v2 的阻断事实不变：在现有配置下忽略前述接口差异硬接，RESULT 追加仍会被服务端拒绝。

### A 结论

`ADMISSION_HOLD` 触发条件 1 成立：`pending_execution` 无法从可信 Runtime 数据构造；`dispatch_args` 所需的可信产物同样缺失。接口不是薄适配层可弥合的差异。

---

## 4. B. Operation 与 Journal 绑定

### B.1 字段对照

| 字段来源 | 实际内容 | 证据 |
|---|---|---|
| Coordinator `operations.operation_id` | 必须等于签名 Execution Grant 的 `operation_id` | `coordinator.py:595-596`；写入 `:715-721` |
| Coordinator `allocation_intents.operation_id` | 与上面同一字符串，同事务写入 | `coordinator.py:725-730` |
| Coordinator `allocation_intents.binding_digest` | `"sha256:" + sha256_hex({operation_id, resource_root_id, resource_owner_id, scope_id, amount, config_snapshot_id, request_digest})` | `coordinator.py:603-612` |
| Budget Receipt 签名 payload | **恰 14 字段**，含 `operation_id`、`request_digest`，**不含** Allocation 字段与 allocation binding digest | `coordinator.py:682-698`；`receipts.py:47-52` |
| Journal INTENT envelope | `{operation_id, binding_digest, executor_id}` | `journal_client.py:80-84`；`journal.py:147-151` |
| Journal RESULT envelope | `{operation_id, binding_digest, result, execution_receipt}` | `journal_client.py:95-100`；`journal.py:156-161` |
| Journal 中的 `binding_digest` | 从 pending binding payload 重推的 `ToolCallBinding.binding_digest`，**14 字段绑定摘要，不含 Allocation 参数** | `journal_backed_executor.py:286-307, 439-445`；`tool_binding.py:76-113` |
| Execution Receipt | `operation_id`、`binding_digest`、`budget_receipt_digest`、工具/参数摘要、result；**不含 Allocation 字段** | `executor.py:329-351` |
| Gateway 本地 `allocation_receipt_bindings.allocation_binding_digest` | `digest({domain:"agent-allocation-admission-v1", operation_id, request_digest, resource_root_id, scope_id, amount})`，仅存本地缓存 | `adapter.py:237-249, 290-303` |

### B.2 三者必须区分

1. **相同 `operation_id` 关联：成立。** 同一个 `operation_id` 贯穿 Coordinator `operations`、`allocation_intents`、Budget Receipt、Journal INTENT/RESULT、Execution Receipt。Journal 服务端还强制 RESULT Receipt 的 `operation_id` 等于 envelope `operation_id`（`journal_receipt_validator.py:135-139`）。但这只是一个标识符，不证明两次记录描述的是同一份资源额度。

2. **相同 `binding_digest` 关联：仅在 Journal↔Execution Receipt 范围内成立，且指 `ToolCallBinding.binding_digest`。** Journal 服务端强制 Receipt.binding_digest == RESULT envelope.binding_digest == INTENT.binding_digest（`journal_receipt_validator.py:141-149`）。**它不是** `allocation_intents.binding_digest`，也不是 Gateway 本地 `allocation_binding_digest`：三者域名、字段集合、计算入口都不同（Coordinator 版本含 `resource_owner_id`/`config_snapshot_id` 且无 domain 标签；Gateway 版本含 domain 标签但无 owner/snapshot）。禁止把「Journal 有 binding_digest」误读为「Allocation Intent 已绑定到 Journal」。

3. **Allocation 专属参数进入密码学签名证明：不成立。** `amount`、`resource_root_id`、`scope_id`、`config_snapshot_id` 既不在 Budget Receipt 的签名 payload（`receipts.py:47-52` 精确字段集），也不在 Execution Receipt，也不在任何 Journal envelope。B1-2 的 `request_digest` 是 `binding.binding_digest` 或 `executor_admission_digest`（`agent_runtime.py:79, 99, 120`），只间接承诺 Binding，不承诺 Allocation 参数。Coordinator 侧虽计算了 allocation binding digest，但它只是以明文 sha256 形式存在单行表字段中，未被任何密钥签名，也未传到 Journal。

### B 结论

相同 `operation_id` 与相同 `binding_digest` 两级关联可证；第三级「Allocation 专属凭证进入签名/Journal」不可证。若把第二项当作第三项，会形成超出证据的审计链声明。

---

## 5. C. 五个崩溃窗口矩阵

**前提声明：** 当前仓库中不存在 B1-2 与 Journal 的整合代码（`AgentToolRuntime` 未引用 `JournalBackedExecutor`，见全仓 `*.py` 检索：两者只在各自测试中独立出现）。下表是「若直接硬接两条链」的推演，依据 `journal_backed_executor.py` 的步骤顺序与 `tests/test_e1_9_c_integration.py:462-531` 的窗口测试。窗口测试使用的是桩执行器；真实四门禁窗口证据 `tests/test_e1_9_c_real_gate.py` 由 `E1C_REAL_GATE=1` 环境门控，本阶段未运行。

| # | 窗口 | 已存在记录 | 重试分支 | 重复 Dispatch | 重复占用 Allocation | 系统能证明什么 | 仍为 UNKNOWN |
|---|---|---|---|---|---|---|---|
| 1 | Admission 已提交，Journal INTENT 未写入 | Coordinator `operations` + `receipts` + `allocation_intents`，`allocated` 已增加；Gateway receipt 与本地 allocation binding 缓存；无 Journal entry；无 ExecutionStore 行 | `consume_with_allocation` 同 `operation_id` 重入 → Coordinator幂等分支 `coordinator.py:621-644`；adapter 缓存校验 `adapter.py:423-435`；之后才会写 INTENT | 否（尚未 dispatch） | 否（同 `operation_id`；CAS + 绑定冲突检查） | Coordinator 已为 op 提交预算与 Allocation Intent | Journal 是否知晓该 op；是否发生任何执行；该 Intent 是否对应一次完成工具调用 |
| 2 | Journal INTENT 已写入，Executor 未 Dispatch | 上述 + 已签名 INTENT（envelope 三字段）；无 RESULT；无 ExecutionStore 行 | 重入：`execute_with_journal` 身份重推 → 完整性/G2 → 本地幂等 miss → RESULT 查询 miss → `append_intent` 幂等返回原 INTENT（`journal_service.py:222-243`）→ `execute_e1` 门禁；门禁失败则保留 INTENT 且不 dispatch（`tests/test_e1_9_c_integration.py:462-474`） | 否（门禁失败时）；门禁通过后仅一次 | 否 | Journal 持有绑定 `(op, binding_digest, executor_id)` 的签名 INTENT | 是否真的会 Dispatch；Allocation Intent 与该 INTENT 之间除 `operation_id` 外没有更强关联 |
| 3 | Dispatch 已发生，Journal RESULT 未写入 | 上述 + 工具已被调用；A1 本地事务尚未提交，无 ExecutionStore 行；无 RESULT | RESULT 查询 miss → 再次 `append_intent`（幂等）→ 再次 `execute_e1` → **再次 Dispatch**（`journal_backed_executor.py:479-527`；`tests/test_e1_9_c_integration.py:476-488` 确认崩溃后 INTENT 在、RESULT 无、dispatch_count=1） | **可能** | 否（同 `operation_id`） | Journal 有 INTENT；Coordinator 有 Allocation Intent；本地日志可能显示一次尝试 | Journal **不能证明** Dispatch 已发生；外部副作用是否发生；重试是否会形成第二次同类调用。对确定性本地工具仅重复本地调用，不外推到有外部副作用的工具 |
| 4 | Journal RESULT 已写入，本地 ExecutionStore 未提交 | 上述 + 已签名 RESULT，内含原始 Receipt；A1 事务回滚，ExecutionStore 无行；E1CLocalState 无 status | RESULT 查询命中 → `recover_result_from_entry` 全量校验 → `restore_completed` 写回真实库 + `put_status` + `set_sync` → 返回**原始** Receipt；不 Dispatch、不重跑四门禁（`journal_backed_executor.py:479-505`；`tests:490-531`） | 否 | 否 | Journal 有 INTENT+RESULT 且 RESULT 绑定原始 Receipt；恢复返回原文 | Coordinator SQLite 与 Journal SQLite **非跨库原子**（Saga 窗口）；不能从 Receipt 推出工具真实执行；不能推出 Allocation 被释放（本模型不释放） |
| 5 | 本地 Receipt 已提交，Runtime 尚未返回 | 三层记录齐全：Coordinator、Journal（INTENT+RESULT）、ExecutionStore + E1CLocalState；仅响应丢失 | `execute_with_journal` 本地幂等命中 → 直接返回已存 Receipt（`journal_backed_executor.py:470-477`）；全新实例则走 RESULT 恢复路径。B1-2 侧另有 adapter receipt cache 与 Coordinator 幂等（`tests/test_b1_2:330-361`） | 否 | 否 | 完整本地链和原始 Receipt 可恢复 | 调用方是否观察到结果；工具外部副作用是否真实发生 |

**明确禁止的声称：** 不声称 Coordinator SQLite 与 Journal SQLite 跨库原子；不声称 exactly-once；不声称 Journal RESULT 表示资源已实际分配或已释放；不把 ExecutionStore 幂等外推到有外部副作用的工具。

---

## 6. D. Journal 恢复语义（只读确认，未修改）

- **INTENT→Dispatch→RESULT 顺序**：`journal_backed_executor.py:507-514` 先 `append_intent`；`:516-527` 才调用 `execute_e1`；RESULT 由 `before_store_commit` 回调在 Receipt 签名后、本地行插入前追加（`:352-362`，`execution_store.py:126-130`）；游标在权威 RESULT 之后推进（`:533-544`）。
- **G2 完整性门禁**：`:451-455` 先 `verify_integrity()`；`:198-229` `judge_g2_state()` 用本地 seq 处的历史 checkpoint 与权威**同 seq** checkpoint 比较，输出 `OK / LOCAL_STATE_BEHIND / LOCAL_STATE_DIVERGED / ROLLBACK_SUSPECTED`。DIVERGED 与 ROLLBACK 均 fail closed；BEHIND 触发 `_replay_behind`（`:364-426`）：逐 seq 校验连续性、prev_digest 链接、checkpoint/entry digest、INTENT 先于 RESULT、RESULT envelope 与签名，并把每个 RESULT 的原始 result+receipt 恢复到本地状态，**全程不 Dispatch**。
- **本地 ExecutionStore 幂等检查**：`:470-477` 用 `e1c_status(operation_id)`；同 op 不同 `binding_digest` 抛 `BINDING_CONFLICT`；命中直接返回 stored receipt。`execution_store.py:93-96` 对 `operation_id` 的 binding_digest / binding_json 冲突抛 `OperationBindingConflict`。
- **RESULT 恢复原始 Receipt 路径**：`:237-278` `recover_result_from_entry()` 校验 phase、operation_id、envelope 精确字段集、envelope 内 operation_id/binding_digest、重算 payload_digest、Receipt 签名与字段绑定、B-F1 result↔receipt 一致性；随后 `:479-505` 调 `execution_store.py:178-208` `restore_completed()` 把原始 Receipt 原文写入真实库并推进本地状态。**恢复不重签、不重跑门禁、不重新 Dispatch。**
- **冲突处理**：pending 派生身份与调用方 `operation_id`/`binding_digest` 必须一致（`:439-445`，测试 `B01–B04`）；`put_status` 冲突抛 `LOCAL_STATE_CONFLICT`（`:152-171`）；Journal 服务端对同 `(operation_id, phase)` 不同 payload 抛 `IDEMPOTENCY_CONFLICT` 并有权威 Journal 兜底扫描（`journal_service.py:218-265`）；RESULT 校验强制 Receipt/envelope/INTENT 的 `binding_digest`、`operation_id`、`executor_id` 三方相等（`journal_receipt_validator.py:129-149`）。
- 上述机制在本次审计中均**未修改**。

---

## 7. 停止条件逐条判定

| # | 停止条件 | 判定 | 依据 |
|---|---|---|---|
| 1 | `pending_execution` 无法从可信 Runtime 数据构造，且需要改变四道门禁 | **触发** | §A.4：`e1_runtime.py:88-108, 421-645`；`agent_runtime.py` 无 Attestation/D_E/D11 产物 |
| 2 | `dispatch_args` 必须由不可信 Planner 参数提供 | 未触发（但不是 READY） | `dispatch_args` 可来自可信配置且门禁会验签；然而 B1-2 Runtime 不持有 metering_policy/budget_scope/Authorization，见 §A.5 |
| 3 | Journal 的 Operation/Binding 语义与 B1-2 执行绑定冲突 | **部分触发** | `operation_id` 与 ToolCallBinding digest 层面相符；但 Allocation binding digest 不在 Journal，见 §B.2 |
| 4 | 要求修改 Journal schema 才能建立关联 | **触发（若目标是 Allocation 专属关联）** | INTENT/RESULT envelope 是冻结三/四字段（`journal.py:147-161`），无 Allocation 字段承载位 |
| 5 | 无法区分 Admission 成功、Journal INTENT 成功和实际 Dispatch | **触发** | 三个状态在库层面可区分，但窗口 3 中 Journal 只有 INTENT，**不能证明 Dispatch 已发生**；当前代码根本没有整合，运行时不产生 Journal 记录 |
| 6 | 现有恢复机制无法防止重复 Dispatch，且修复需要改变冻结的 ExecutionStore 语义 | **未决 / UNKNOWN** | 窗口 3 确有二次 Dispatch 路径（§5）；本阶段不评估修复，不声称现有机制能防 |
| 7 | 需要修改 Coordinator 事务才能解决跨库一致性 | 未触发（前提是不声称跨库原子） | 冻结边界明确允许 Saga 窗口；不能声称 Coordinator↔Journal 原子 |
| 8 | BASE、分支或 Git 状态不符合固定要求 | 未触发 | §1 三方一致、clean；`AUTO_MERGE.lock` 警告未影响分支创建与 HEAD |

停止条件 1、4、5 已足以判定 `ADMISSION_HOLD`；3、6 作为附加风险记录。

---

## 8. 未验证事项

- 未运行任何测试；`tests/test_e1_9_c_integration.py` 与 `tests/test_e1_9_c_real_gate.py` 只作为源码证据引用。真实四门禁 Journal 集成测试受 `E1C_REAL_GATE=1` 门控且需已构建的 `e1_service.exe`，本阶段未执行。
- 未验证真实 Rust D11 服务、Halo2 证明、真实 Journal 命名管道与 OS 身份授权。
- 未验证 B1-2 与 Journal 整合后的性能、并发调度或任何「形式化安全 / exactly-once / 匿名性」性质；本报告不作此类声称。
- 未验证把 Allocation 参数接入 E1 流水线后，D_E、D11 instance 与 Journal Receipt v2 是否仍能保持一致；这需要后续阶段在允改范围内验证。
- 未修改任何文件以「验证」接口可对接；所有结论来自静态读取。

---

## 9. 最终结论与阻断点

**`ADMISSION_HOLD`。**

阻断点（仅指出，不提出越界修复）：

- **阻断 A-1（接口）**：`AgentToolRuntime.run_tool_call()` 调 `execute()`；`JournalBackedExecutor.execute_with_journal()` 只包装 `execute_e1()`；`execute()` 在 E1 模式被禁用（`executor.py:390-393`）。两层不能通过薄适配层直接替换。
- **阻断 A-2（可信产物）**：`pending_execution` 和其 `dispatch_args` 所依赖的 Metering Attestation、quote digest、D_E、Halo2 proof、D11 Transition Receipt、metering policy、budget_scope 均不在 B1-2 Runtime 的可信输入集合内。
- **阻断 B-1（凭证形态）**：Journal RESULT 服务端强制要求 `ExecutionReceipt` 为 v2（`journal_receipt_validator.py:84-93`）；Coordinator 签发的 `BudgetReceipt` 固定为 v1（`receipts.py:53`），二者不是同一凭证。当前 B1-2 测试配置的 `make_runtime()` 未传入 Executor Authorization，因而产生 v1 `ExecutionReceipt`（`executor.py:332`）；有 Authorization 时可以产生 v2，该限定不能推广为所有 B1-2 Runtime 配置。在现有配置下，RESULT 追加仍会被服务端拒绝。
- **阻断 B-2（关联强度）**：只有 `operation_id` 一级关联和 Journal 内部 `ToolCallBinding.binding_digest` 二级关联成立；Allocation 参数未进入任何签名或 Journal envelope，不能形成 Allocation 专属可信审计链。
- **阻断 B-3（准入路径）**：E1 前置流水线 `run_tool_call_e1()` 使用普通 `consume_for_grant(request_digest=D_E)`（`e1_runtime.py:555-567`），不是 Allocation `consume_with_allocation()`；两条准入路径当前不重合。
- **阻断 C-1（窗口 3）**：当 Dispatch 已发生、Journal RESULT 尚未成功写入，且重试重新进入执行分支时，存在再次 Dispatch 的风险。Journal 此时只能证明 INTENT 存在，不能证明此前的 Dispatch 是否已经发生。该风险限于上述时序与分支，不表示所有执行器或所有工具都必然重复产生外部副作用。本阶段不评估修复，也不改变冻结的 ExecutionStore 语义。

按任务包要求，本阶段在此停止，等待独立审查与下一阶段决策；不提交、不推送、不修改生产代码。
