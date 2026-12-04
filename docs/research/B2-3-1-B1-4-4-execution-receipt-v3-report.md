# B1-4.4 — Execution Receipt v3 Allocation Cryptographic Binding 报告

## 1. 基线与交付信息

| 项目 | 内容 |
| --- | --- |
| Repository | `kaikai-cao/online-agent-budget-lab` |
| 本地仓库 | `D:\Research\_publish\online-agent-budget-lab` |
| BASE SHA | `39fc0ec85abea39443712e6f36367c303eea8294` |
| BASE parent | `35e5f0bfb151e0583b7de06182dd09fb4041d1d1` |
| 分支 | `p2-5-1-c-2-b2-3-1-b1-4-4-execution-receipt-v3` |
| 实现提交 | `d49b61b79a49ec8ef9b13846ff2ef9de7939f6b3` |
| 报告提交 | 自引用，无法写入自身；见最终答复 |
| 推送与三方 SHA 核验 | 报告提交后执行；结果见最终答复 |
| 状态 | PASS |

## 2. 只读门禁

修改前完成并记录：

1. `git rev-parse --show-toplevel` 为 `D:/Research/_publish/online-agent-budget-lab`；HEAD 等于 BASE；
2. `git status --short --branch` 与 `git diff --cached --name-only` 均为空，工作区与暂存区 clean；
3. BASE 对象类型为 `commit`，`BASE^{commit}` 等于指定 SHA，parent 可读；
4. 目标分支本地与远端均不存在：`LOCAL_BRANCH_ABSENT` / `REMOTE_TRACKING_ABSENT`，`ls-remote` 无输出；
5. R2 报告、`allocation_receipts.py`、`execution_receipts.py`、`executor.py`、`e1_runtime.py` 均在 BASE 树中可读；
6. 既有 `.git/AUTO_MERGE.lock` 为 0 字节文件，仅记录、不触碰；
7. `git fsck --connectivity-only --no-dangling` 通过。

门禁通过后从 BASE 创建独立分支。分支创建与提交时 Git 输出既有 `AUTO_MERGE.lock` 警告，命令退出码为 0，HEAD 与分支状态正确。未执行 reset、clean、gc、prune、amend、rebase 或 force push。

## 3. 文件变更清单

| 文件 | 变更与理由 |
| --- | --- |
| `src/online_budget/execution_receipts.py` | 新增 `RECEIPT_FIELDS_V3 = V2 ∪ {allocation_receipt_digest}`；按版本严格验证字段集、digest 格式、签名；v1/v2 语义不变。 |
| `src/online_budget/executor.py` | 新增部署方固定的 `allocation_required`、`trusted_allocation_keys`、`trusted_allocation_config_snapshot_id`；E1 最终边界复验 Allocation Receipt；`_dispatch_and_seal()` 按策略签 v1/v2/v3。 |
| `tests/test_d10_tool_execution.py` | 新增 `ExecutionReceiptV3Tests` 9 项：v1/v2/v3 合法与严格字段拒绝。 |
| `tests/test_executor_authorization.py` | 新增 `ExecutionReceiptV3ExecutorTests` 13 项：真实 Executor 门禁、v3 签发、幂等、拒绝与降级防护。 |
| 本报告 | 独立记录实现、测试、边界与推送核验。 |

未修改 `e1_runtime.py`、`allocation_receipts.py`、`journal.py`、`journal_receipt_validator.py`、`journal_service.py`、`journal_backed_executor.py`、Budget Receipt、D11、Rust、Web 或任何协议字段/签名域。执行仓库内没有 `tests/test_execution_receipt.py` 或 `tests/test_executor.py`，因此按任务要求扩展已有直接相关测试文件。

## 4. 目标 A：Execution Receipt v3

`execution_receipts.py` 现在定义：

```text
RECEIPT_FIELDS_V1  = 原 16 字段，不变
RECEIPT_FIELDS_V2  = V1 ∪ {executor_authorization_digest}，不变
RECEIPT_FIELDS_V3  = V2 ∪ {allocation_receipt_digest}
```

验证规则：

- `receipt_version == 3` 时字段集必须严格等于 `RECEIPT_FIELDS_V3`；
- `allocation_receipt_digest` 与既有 digest 字段一样必须是合法 `sha256:` digest；
- v3 继续要求 `executor_authorization_digest`；
- v2 携带 v3 字段、v3 缺少 v2 字段、未知版本一律拒绝；
- 签名仍由 `sign_execution_receipt()` 覆盖完整 payload；`receipt_digest` 仍覆盖 payload + signature；
- 不允许把 v2 解释为 v3，也不允许把 v3 降级为 v2。

## 5. 目标 B：Executor 部署信任配置与最终边界复验

### 5.1 策略配置

`TrustedToolExecutor.__init__()` 新增：

- `allocation_required: bool = False`
- `trusted_allocation_keys: Mapping[str, Ed25519PublicKey] | None = None`
- `trusted_allocation_config_snapshot_id: str | None = None`

当 `allocation_required=True`：

- 必须同时为 `e1_required=True` 且 `authorization_policy='authorization_required'`；
- 必须提供非空 key-id→Ed25519 公钥映射，值类型严格校验；
- 必须提供合法 `sha256:` Snapshot ID；
- 信任根只来自部署方 Executor 配置，不来自 Allocation Receipt 自述、普通 `coordinator_public_key`、PendingExecution 或任何缓存；
- 策略在单个 Executor 实例构造时固定，不提供运行时切换接口。

当 `allocation_required=False`：

- 普通 E1 保持 v2 路径，不要求 Allocation key-id 配置；
- 如果 PendingExecution 携带 Allocation Receipt，Executor 直接 `ToolExecutionDenied`，避免凭证存在造成模式混淆。

### 5.2 最终复验

新增 `_verify_allocation_receipt_for_execution()`，在四个既有 E1 Gate 全部通过之后、`_DispatchCapability` 构造与 Registry dispatch 之前执行。输入是不可信 PendingExecution 的 `allocation_receipt`，验证：

- 结构完整性：使用 `AllocationReceipt.from_dict()` 与既有严格 payload 校验；
- key-id：只查部署方 `trusted_allocation_keys`，未知返回 `UNKNOWN`；
- 字段：`coordinator_id`、`operation_id`、`request_digest == 重新计算的 D_E`、`budget_receipt_digest == 当前 Budget Receipt 真实 digest`、`config_snapshot_id == 部署方 Snapshot`；
- 签名：使用 `allocation_receipts.py` 的 `verify_allocation_receipt()`，不另造算法；
- 失败：`ToolExecutionDenied("E1 Allocation Receipt verification failed: <status>")`，不 Dispatch、不签 Receipt、不回退 v2、不回退普通 D10 consume。

## 6. 目标 C：签发规则与防降级

| 执行模式 | Receipt 版本 |
| --- | --- |
| 普通 D10，无 Executor Authorization | v1 |
| 普通 D10，有 Executor Authorization | v2 |
| E1，`allocation_required=False` | v2 |
| E1，`allocation_required=True` 且最终复验成功 | v3 |

防降级机制：

1. 模式由 Executor 部署配置 `allocation_required` 唯一决定，不由 PendingExecution 是否携带凭证决定；
2. 强制模式下缺凭证直接拒绝，不能“无凭证则签 v2”；
3. 非强制模式下携带凭证也拒绝，不能“有凭证则签 v3”；
4. v3 的 `allocation_receipt_digest` 只来自最终边界复验成功后的 `receipt.receipt_digest`，调用方无法单独传入字符串；
5. `ExecutionStore.execute_once()` 与既有幂等语义不变；重试返回原始 v3 Receipt，不重新签名、不改 digest。

## 7. 测试证据

### 7.1 Receipt 单元测试

`test_d10_tool_execution.ExecutionReceiptV3Tests`：9/9 PASS，0.006s。覆盖合法 v1/v2/v3、v3 缺 allocation digest、digest 格式错误、签名篡改、v2 带 v3 字段、v3 缺 v2 字段、未知版本。

### 7.2 Executor 最终门禁测试

`test_executor_authorization.ExecutionReceiptV3ExecutorTests`：13/13 PASS，0.490s。覆盖：

- 正确配置 + 合法凭证 → Dispatch 一次、Store 一条完成记录、签发 v3 且 digest 等于真实凭证 digest；
- 缺失凭证、未配置 key 映射、未知 key-id、Receipt 自述 key-id 建信任、错误公钥沿用已知 key-id、D_E 错配、Budget digest 错配、Snapshot 错配、签名篡改 → 全部 `ToolExecutionDenied`；
- 每个负向场景同时断言 `registry.dispatch_count == 0` 且 `ExecutionStore` 完成记录数为 0；
- 正确凭证重试返回完全相同的 v3 Receipt，Dispatch 仍为 1；
- 非 Allocation E1 且无凭证 → v2；非 Allocation E1 携带凭证 → 拒绝；
- Executor 构造时 key/snapshot/e1_required 配置不完整 → `ValueError`。

### 7.3 模块回归

| 命令（省略公共 `PYTHONPATH=...` 前缀） | 结果 | 用时 |
| --- | --- | --- |
| `python -m unittest test_d10_tool_execution` | Ran 49 tests，OK | 11.428s |
| `python -m unittest test_executor_authorization` | Ran 24 tests，OK | 0.613s |
| `python -m unittest test_e1_runtime` | Ran 36 tests，OK (skipped=12) | 8.221s |
| `python -m unittest test_allocation_receipt test_online_coordinator_allocation test_online_coordinator_allocation_http` | Ran 49 tests，OK | 8.655s |
| `python -m unittest test_e1_execution test_e1_system test_e1_executor_state_scope` | Ran 39 tests，OK (skipped=39) | 0.000s |

SKIP 原因：以上 51 项 SKIP 均为 `e1_service` 二进制未构建，与 B1-4.3/R1/R2 基线一致；本阶段未构建 Rust，未把这些测试标记为 PASS。无失败、错误或超时；未运行全仓 pytest 或 Cargo 全量构建。

## 8. Fake / Mock 与真实组件边界

真实组件/逻辑：

- `TrustedToolExecutor` 四道 E1 Gate、`_verify_allocation_receipt_for_execution()`、`_dispatch_and_seal()`；
- Ed25519 真实签名与验证、真实 `ExecutionStore` 持久化与幂等；
- 真实 `AllocationReceipt` / `BudgetReceipt` / `ExecutorAuthorization` / `MeteringAttestation` 的 Python 实现；
- `verify_e1_transition_receipt()` 是生产验证逻辑。

测试替身与边界：

- 新增 Executor 测试中的 D11 Transition Receipt 是按冻结 schema 本地签名的测试对象，不是 Rust/Halo2 服务输出；不得描述为真实 Halo2 E2E；
- `LocalToolRegistry` 是确定性本地工具，带计数包装用于断言 Dispatch 次数；
- 没有 mock `verify_allocation_receipt()`、`verify_execution_receipt()` 或任何验证状态；
- 没有使用 fake bridge 或 fake proof 来宣称真实执行证明。

## 9. 未验证与不属于本阶段范围

未验证：真实 `e1_service` / Rust / Halo2 证明、Journal RESULT Validator 对 v3 的接受、Journal INTENT/RESULT 与 Allocation Receipt 的绑定、跨库原子性、exactly-once、崩溃恢复与重放、ZKP 字段隐藏。

不属于本阶段且未修改：Journal 全部模块与 envelope、Allocation Receipt 字段/签名域、Budget Receipt v1、D11 协议、D10 执行授权协议、Release/Reclaim/Compensation、Web/API。当前 Journal RESULT Validator 仍强制 v2，本阶段不声称 Journal 已支持 v3。

## 10. 结论

Execution Receipt v3 已建立“已验证 Allocation Receipt digest → Executor 签名执行凭证”的可独立验证链条；强制模式由部署方 Executor 配置固定，并在最终执行边界重新验证凭证，任何失败都不 Dispatch、不签发。v1/v2 与普通 D10 保持兼容。实现与报告分离提交，推送与三方 SHA 核验结果见最终答复。状态：**PASS**。
