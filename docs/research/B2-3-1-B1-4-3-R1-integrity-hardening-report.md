# B1-4.3-R1 — Allocation Receipt Integrity & E1 Fail-Closed Hardening

> 本阶段只做 B1-4.3 之后的账本完整性与 E1 失败闭合补强。不重做 Allocation Receipt，不改写原始提交，不进入 Journal 集成。

## 0. 结论摘要

状态：**PASS**。

B1-4.3 的 `assert_invariants()` 虽然检查了 Allocation Receipt 数量与签名，但部分 expected 值来自 Receipt 自身 payload，存在“自我验证”缺口；同时 E1 侧没有校验 `config_snapshot_id`。本 R1 已把 expected 值改为只从 Allocation Intent、Operation、Budget Receipt 与当前 Coordinator 配置构造，补齐一对一关联、孤立记录、签名、摘要与字段交叉验证，并为 E1 Allocation 路径增加 10 项负向失败闭合测试。

所有异常路径均保持既有 fail-closed 语义：Coordinator 设置 `health='INDETERMINATE'` 并抛出 `CoordinatorIndeterminate`；E1 抛出 `E1FailClosed`，不进入 D11，不产生 `PendingExecution`，不回退普通 `consume_for_grant()`。

---

## 1. Git 基线与提交信息

| 项 | 值 |
| --- | --- |
| Repository | `kaikai-cao/online-agent-budget-lab` |
| 发布仓库 | `D:\Research\_publish\online-agent-budget-lab` |
| BASE SHA | `b1c3f1ec0a6baa5ac1687e8b74392848c9305fb3` |
| 新分支 | `p2-5-1-c-2-b2-3-1-b1-4-3-r1-integrity-hardening` |
| 实现提交 1 | `4882fe02996d8203a7d56f88ccdf03ddc1e9aa10` |
| 实现提交 2 | `56748f239ebc12ec91e807c10c8c98f613297744` |
| 报告前实现 HEAD | `56748f239ebc12ec91e807c10c8c98f613297744` |
| 报告提交 parent | `56748f239ebc12ec91e807c10c8c98f613297744` |
| 报告提交 SHA | 自引用，无法写入自身；见最终答复 |
| 远端分支 | `refs/heads/p2-5-1-c-2-b2-3-1-b1-4-3-r1-integrity-hardening` |
| 推送与三方 SHA 核验 | 报告提交后执行；结果见最终答复 |

### 1.1 只读门禁记录

修改前已完成并记录：

1. 仓库路径为 `D:/Research/_publish/online-agent-budget-lab`；
2. 当前分支为 `p2-5-1-c-2-b2-3-1-b1-4-3-allocation-receipt`，HEAD 等于 BASE；
3. `git status --short --branch` 显示工作区 clean；
4. `git cat-file -t BASE` 返回 `commit`，`git rev-parse BASE^{commit}` 等于指定 SHA；
5. `git show --no-patch` 显示 BASE parent 为 `c778cae11e14d7494c64696cd309a68c722a5e6e`；
6. `git fsck --connectivity-only --no-dangling` 通过；
7. 目标分支本地与 remote-tracking 均不存在，`git ls-remote origin <branch>` 无结果；
8. B1-4.3 提交的 11 个文件变更完整，未改写历史；
9. `.git/AUTO_MERGE.lock` 为既有 0 字节文件，仅只读记录，未删除、未移动、未清理。

门禁通过后从 BASE 创建独立 R1 分支。checkout 与后续提交出现既有 `AUTO_MERGE.lock` 警告，但操作成功完成；按纪律不触碰锁文件。

---

## 2. 修改文件与理由

| 文件 | 修改理由 |
| --- | --- |
| `src/online_budget/coordinator.py` | 用独立权威记录重构 Allocation Receipt 完整性检查；补齐一对一、孤立记录、字段、摘要、签名与 key-id 校验 |
| `src/online_budget/client.py` | 增加可选可信 `config_snapshot_id`；增加旧式 Client 的兼容密钥解析，保持显式 key-id 映射严格 |
| `src/online_budget/adapter.py` | 所有 Allocation Receipt 验证点改用 Client 的有效可信密钥解析 |
| `src/online_budget/e1_runtime.py` | E1 Allocation 验证加入可信配置快照；缺失快照直接 fail-closed；使用 Client 密钥解析 |
| `tests/test_online_coordinator_allocation.py` | 新增 12 项 Coordinator 故障注入测试 |
| `tests/test_e1_runtime.py` | 新增 10 项 E1 Allocation Receipt 负向失败闭合测试；既有 B1-4.1 测试配置可信快照 |
| 本报告 | 独立记录 R1 实现、测试、边界与推送核验 |

未修改 `allocation_receipts.py` 的凭证字段协议；未改 Budget Receipt v1、Execution Receipt v1/v2、Journal schema/validator、D11 协议、Rust/e1_service、Halo2/ZKP、Web 前端或 Release/Reclaim/Compensation 逻辑。

---

## 3. 原完整性检查缺陷与修复方式

### 3.1 原缺陷

B1-4.3 的 `assert_invariants()` 中存在三类问题：

1. `config_snapshot_id`、`resource_root_id`、`resource_owner_id`、`scope_id`、`amount` 的 expected 值通过 `allocation_receipt.payload.get(...)` 取得，形成用被验证对象自身构造 expected 的自我验证；
2. 只验证 `len(receipt_rows) == len(intent_rows)`，未按 `operation_id` 逐条确认关联唯一性；
3. 未显式要求 Receipt 的 `coordinator_key_id` 等于当前可信 key-id，且未把 Intent、Operation、Budget Receipt 与 Receipt 的全部字段做交叉绑定。

### 3.2 修复方式

新增 `OnlineBudgetCoordinator._allocation_ledger_ok(con)`，由 `assert_invariants()` 调用。该方法：

- 不自动修复、不重签、不删除异常记录；
- 任一异常返回 `False`；
- `assert_invariants()` 保持既有语义，设置 `health='INDETERMINATE'`、写入 `health_reason='allocation ledger invariant violation'`，并抛出 `CoordinatorIndeterminate`。

---

## 4. 逐字段交叉验证关系

expected 值来源如下，均不是从 Allocation Receipt payload 复制：

| Allocation Receipt payload 字段 | 权威 expected 来源 |
| --- | --- |
| `coordinator_id` | 当前 `self.coordinator_id` |
| `coordinator_key_id` | 当前 `self.coordinator_key_id` |
| `operation_id` | `allocation_intents.operation_id` / `operations.operation_id` |
| `scope_id` | `allocation_intents.scope_id` |
| `resource_root_id` | `allocation_intents.resource_root_id` |
| `resource_owner_id` | `allocation_intents.resource_owner_id` |
| `amount` | `allocation_intents.amount` |
| `config_snapshot_id` | `allocation_intents.config_snapshot_id`，并与 `allocation_scopes.config_snapshot_id`、`auth.config_snapshot_id` 交叉核对 |
| `request_digest` | `operations.request_digest` |
| `budget_receipt_digest` | `receipts.receipt_digest`，且 Budget Receipt 自身经 Operation 字段独立验证 |

同时验证：

- `AllocationReceipt.receipt_digest == allocation_receipts.receipt_digest`；
- Receipt 签名在 `trusted_keys={self.coordinator_key_id: self.coordinator_public_key}` 下为 `VALID`；
- Budget Receipt 签名、字段与存储摘要一致；
- Intent 的 root/owner 与对应 scope 配置一致；
- scope 集合、snapshot 与当前部署方可信配置一致；
- 每个 Intent 恰有一个 Receipt，每个 Receipt 恰有一个 Intent / Operation / Budget Receipt；
- 不允许孤立 Intent、孤立 Receipt、重复 `operation_id` 或错配关联。

---

## 5. 异常检测与 fail-closed 语义

已覆盖并检测：

- Allocation Receipt 缺失；
- Allocation Intent 缺失；
- 签名篡改；
- 存储 `receipt_digest` 不一致；
- Intent 的 `amount` / `scope_id` / `resource_root_id` / `resource_owner_id` / `config_snapshot_id` 错配；
- Operation 的 `request_digest` 错配；
- Budget Receipt 记录错配；
- 未知或错误 key-id；
- 多条记录之间的关联不唯一。

Coordinator 不把异常记录自动修复成一致状态，不重新签发凭证，不静默删除异常记录。异常路径均设置 health 为 `INDETERMINATE`。

---

## 6. Coordinator 故障注入测试

文件：`tests/test_online_coordinator_allocation.py`。每项使用独立临时 SQLite 数据库，先完成真实 Allocation consume 并确认 `assert_invariants()` 通过，再通过直接 SQL 注入单点异常。

| 测试 | 注入 | 期望 |
| --- | --- | --- |
| `test_18` | 无注入 | `assert_invariants()` 通过 |
| `test_19` | 改 Intent `amount` | `CoordinatorIndeterminate` + health INDETERMINATE |
| `test_20` | 改 Intent `scope_id` | 同上 |
| `test_21` | 改 Intent `resource_root_id` | 同上 |
| `test_22` | 改 Intent `resource_owner_id` | 同上 |
| `test_23` | 改 Intent `config_snapshot_id` | 同上 |
| `test_24` | 改 Operation `request_digest` | `online budget accounting invariant violation` |
| `test_25` | 改 Budget Receipt 记录 | `online budget accounting invariant violation` |
| `test_26` | 删除 Allocation Receipt | `allocation ledger invariant violation` |
| `test_27` | 删除 Allocation Intent | `allocation ledger invariant violation` |
| `test_28` | 篡改 Allocation Receipt 签名 | 同上 |
| `test_29` | 改数据库存储 `receipt_digest` | 同上 |

说明：`allocation_intents.operation_id` 有外键指向 `allocation_receipts.operation_id`，直接 `DELETE` Intent 会触发外键约束。测试仅在测试连接中临时关闭外键后构造孤立 Receipt，未修改生产数据库约束。

未 mock `verify_allocation_receipt()`；测试验证的是真实 SQLite 记录篡改后的检查失败原因与 health 状态。

---

## 7. E1 负向测试与真实组件覆盖

文件：`tests/test_e1_runtime.py`。

### 7.1 真实调用链

测试复用 B1-4.1/B1-4.3 的真实组件设施：

- 真实 `OnlineBudgetCoordinator`；
- 真实 `CoordinatorHTTPServer`；
- 真实 `OnlineBudgetClient`；
- 真实 `OnlineBudgetExecutionAdapter`；
- 真实 `run_tool_call_e1()` 编排；
- 协议级 bridge fake（明确不是 Halo2 证明验证器）。

负向测试先让真实链路完成 D10/Allocation consume 并在 Adapter 缓存形成有效凭证；随后由测试辅助工具转换 `allocation_receipt_for_operation()` 的返回值，再调用真实 E1 Runtime。这样验证的是真实 E1 验证路径，而不是 mock `verify_allocation_receipt()` 返回 `INVALID`。

### 7.2 覆盖场景

| 测试 | 场景 |
| --- | --- |
| `test_b143_r1_01` | Allocation Receipt 缺失 |
| `test_b143_r1_02` | 签名篡改 |
| `test_b143_r1_03` | 未知 key-id（用攻击者密钥重签） |
| `test_b143_r1_04` | `operation_id` 错配 |
| `test_b143_r1_05` | `request_digest` 与 D_E 不一致 |
| `test_b143_r1_06` | `budget_receipt_digest` 不一致 |
| `test_b143_r1_07` | `resource_root_id` 错配 |
| `test_b143_r1_08` | `scope_id` 错配 |
| `test_b143_r1_09` | `amount` 错配 |
| `test_b143_r1_10` | `config_snapshot_id` 错配 |

每项均断言：

- 抛出 `E1FailClosed`；
- `bridge.submit_calls == []`，未调用 D11；
- `adapter.plain_calls == []`，未回退普通 consume；
- `allocation_calls` 仅发生一次；
- 测试辅助函数在篡改前确认真实 Adapter 缓存中已有有效凭证，证明不是“无凭证导致的平凡失败”。

### 7.3 正常路径回归

原有 9 项 B1-4.1 Allocation 测试全部保留并通过：

- Allocation 模式选择正确；
- D_E 与 Budget Receipt / Operation 一致；
- Allocation 模式不调用普通 consume；
- 缺配置时普通 D10 路径兼容；
- 无效配置在 D11 前失败；
- Coordinator 拒绝无 PendingExecution；
- Receipt 可通过原查找接口取回；
- D11 原始字段不变；
- 真实 Coordinator 持久化一个匹配的 Allocation Intent。

### 7.4 兼容性修复

第三轮回归发现 5 个既有 B1-2 测试因 B1-4.3 引入了严格 `trusted_coordinator_keys` 要求而返回 `UNKNOWN`。根因不是本 R1 完整性逻辑，而是旧式 Client 只固定 Coordinator 公钥、未提供 key-id 映射。

修复方式：

- 显式提供 `trusted_coordinator_keys` 时仍严格按映射验证，未知 key-id 仍为 `UNKNOWN`；
- 未提供映射时，把 Receipt 中的 key-id 仅作为标签绑定到 Client 已固定的 Coordinator 公钥；
- 不信任任何外部传入公钥，不改变签名验证本质。

E1 Allocation 模式进一步要求调用方提供 `trusted_allocation_config_snapshot_id`；缺失时直接 `E1FailClosed`。

---

## 8. 测试命令与结果

> 所有命令均显式设置 `PYTHONPATH="src;tests"`（Windows 路径分隔符为 `;`）。未运行全仓 pytest、未运行无关 Cargo 全量构建。

### 8.1 第一轮：新增定向测试

```bash
python -m unittest -v test_online_coordinator_allocation.AllocationIntentCoordinatorTests.test_18_* ... test_29_*
```

结果：12 项故障注入测试；首次 11 通过、1 项因测试辅助脚本误读 Budget Receipt JSON 层级报错；修正测试辅助后该项重跑通过。生产逻辑未因此修改。

### 8.2 第二轮：指定模块

```bash
python -m unittest test_online_coordinator_allocation test_allocation_receipt \
  test_online_coordinator_allocation_http test_e1_runtime
```

分模块最终核验：

| 模块 | 结果 |
| --- | --- |
| `test_online_coordinator_allocation` | 32/32 PASS |
| `test_allocation_receipt` | 7/7 PASS |
| `test_online_coordinator_allocation_http` | 3/3 PASS |
| `test_e1_runtime` | 31 运行，19 PASS，12 SKIP |
| `test_b1_2_agent_allocation_admission` | 8/8 PASS |

### 8.3 第三轮：必要回归

| 模块 | 结果 |
| --- | --- |
| `test_online_coordinator` + `test_online_coordinator_adversarial` | 31/31 PASS |
| `test_d10_tool_execution` + `test_e1_execution` + `test_e1_system` | 76 运行，40 PASS，36 SKIP |

一次合并诊断运行曾在 `test_gateway_not_listed_in_signed_lease_is_rejected` 处超时，部分日志保留于 `D:\Research\_scratch\tmp-b143-r1\regression.log`。随后按模块拆分运行均通过，未反复重跑同一失败组合，未删除或弱化断言。

### 8.4 SKIP 原因

所有 SKIP 均来自同一原因：`e1_service` 二进制未构建。涉及 `test_e1_runtime` 的 12 项以及 `test_e1_execution` / `test_e1_system` 中的 36 项。该原因与 B1-4.3 基线一致，不属于本阶段新增失败。

---

## 9. 已实现 / 已通过测试 / 未验证 / 不在范围

### 9.1 已实现

- Coordinator 使用独立权威记录逐字段验证 Allocation Receipt；
- Intent、Receipt、Operation、Budget Receipt 的一对一关联与孤立记录检测；
- key-id、签名、receipt_digest、budget_receipt_digest、D_E 的 fail-closed 检查；
- E1 必须持有可信配置快照；
- E1 对 10 类 Allocation Receipt 异常 fail closed；
- 旧式 Client 公钥固定模式的兼容解析。

### 9.2 已通过测试

- 12 项 Coordinator 故障注入；
- 10 项 E1 Allocation Receipt 负向测试；
- 原有 9 项 B1-4.1 正常路径；
- B1-2 Agent Runtime 8 项回归；
- Coordinator 通用与对抗 31 项回归；
- D10/E1 相关 76 项回归（36 SKIP）。

### 9.3 未验证

- 真实 Rust `e1_service` 与 Halo2 证明路径；
- 真实 Journal × Allocation 集成；
- 崩溃恢复与跨库原子性；
- exactly-once；
- 生产部署中的 key rotation；
- 外部副作用真实完成。

### 9.4 不属于本阶段范围

- Execution Receipt v3；
- Journal envelope v2；
- ZKP 字段隐藏；
- Allocation Release / Reclaim / Compensation；
- Web 前端；
- 对 D11 协议或凭证字段协议的任何修改。

---

## 10. 最终边界声明

本阶段证明的是：已签发的 Allocation Receipt 与 Coordinator 权威账本之间具备可检测、可验证的一致性，并且 E1 侧的凭证验证失败不能进入后续执行。

本阶段不宣称：

- exactly-once；
- 跨库原子性；
- Journal Allocation 绑定；
- 真实 Halo2 E2E；
- 形式化安全或不可伪造性超出 Ed25519 签名模型之外的性质。

完成 R1 后立即停止，等待独立代码审查后再决定下一阶段。
