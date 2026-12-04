# B2-3.0-R2 — Resource & Allocation Contract Corrections

**阶段类型**：只读研究 + 报告语义修订，基于真实仓库源码与测试；不修改生产代码、测试、API、DATA_MODEL 或协议
**仓库**：`kaikai-cao/online-agent-budget-lab`
**发布仓库**：`D:\Research\_publish\online-agent-budget-lab`（GIT-ENV-01 完整性验收通过）
**BASE**：`9f33a7c560a8b8a0eb0e3c5008050ed6cae7f182`（B2-3.0-R1 报告提交）
**上游基线**：`12bfa89bb954fbc5a6ce477ec2691a6d815002a4`（B2-2.3-R1）
**目标分支**：`p2-5-1-c-2-b2-3-0-r2-contract-corrections`
**证据口径**：所有结论引用 BASE 树中的真实文件、函数与测试名；未实现项标 `NOT IMPLEMENTED` / `GAP` / `UNKNOWN`。本文不把测试通过等同于安全证明，不把设计意图当作已实现事实。

> **R2 修订说明**：本版针对 B2-3.0-R1 的四类语义歧义做定向更正，其余有效事实与结构保持不变：
> 1. 拆开 **Atomic Budget Consumption**（已实现）与 **Atomic Allocation**（未实现），并区分单 store 与跨 store 原子性（§6.1）。
> 2. 拆开 **No Over-consumption**（已实现）与 **No Over-allocation**（GAP），不再用 `used_count` 不超限代替分配层守恒（§6.2）。
> 3. 明确预算"先消费、后执行"的失败计费语义，给出三种可选语义的比较（§7）。
> 4. 明确 Proof Outcome 缺少可信认证、请求绑定与防重放，给出两种可信绑定方案与 B2-3.1/B2-3.4 职责边界（§8）。
>
> 三层边界在 §11 冻结：**预算消费 / 资源分配 / 密码学授权**，三者不得混为一个 `consume()` 函数。

---

## 1. Executive Summary

1. 当前仓库中**真实运行**的预算分配器是 **D9 Online Coordinator**（`src/online_budget/coordinator.py`），由单一权威 SQLite 进程持有全局额度 `global_quota_limit`、全局已用 `global_used_count` 与每 Lease 的 `quota_limit`/`used_count`。消费通过 `BEGIN IMMEDIATE` 事务线性化，`operation_id` 精确绑定实现幂等，单事务内写入 receipt。
2. `POST /proofs/verify`（B2-2.x 新增，`web/server.py::_verify_proof`）是一个**独立、无状态的验证端点**：它返回冻结的 outcome 三元组，**不写任何预算状态、不调用 Coordinator、不影响后续分配**。因此“Proof Verification 结果约束资源分配”在当前代码中是 **GAP**。
3. Web Gateway 中 `/resources`、`/allocations`、`/executions`、`/journal` 与整个 `/v1/*` 都返回 `ServiceNotReady`（`web/server.py:495-521`）：D9 Coordinator 是独立服务，未被 Web-1A 代理。
4. 契约文档 `web/spec/DATA_MODEL.md` §9 定义了 `AllocationRecord`（`reserved`/`committed`/`released`/`status`），但**仓库中不存在对应的 Python 类、WebStore 表或业务写入路径**。这是契约先行、实现缺位。
5. 存在**两条并行且未统一的预算模型**：D9 的“每次操作固定消费 1 个 global unit”（Coordinator）与 E1 的“按签名策略 `cost` 加权消费 `u_new = u_old + cost`，受 `Q` 约束”（`metering.py` / `e1_runtime.py:175-178`）。二者各自有完整的不变量与测试，但彼此没有桥接。
6. **（R2 更正）** 原子性与不超限必须按对象分层判定：
   - **Atomic Budget Consumption = PASS**：额度检查、CAS 计数更新、`operation_id` 幂等绑定、Budget Receipt 写入位于同一 SQLite 事务（`coordinator.py:409-500`）。
   - **Atomic Allocation = GAP**：不存在 `allocations` 表与 reserve/commit/release 状态机（`coordinator.py:103-173` 的 schema 仅 6 张表）。
   - **Atomicity within Coordinator Store = PASS**；**Cross-store Atomicity = GAP**（`execution_store.py:61-63` 显式声明）。
   - **No Over-consumption = PASS**（额度检查 + CAS + 并发测试）；**No Over-allocation = GAP**（无 Reserved 状态与分配守恒式）。
7. **（R2 新增）** 当前计费是 **Admission-based（准入尝试计费）**：预算在 `prepare_tool_call` 之后、`execute` 之前提交（`agent_runtime.py:82-94`），执行失败不自动退款，`src/online_budget` 无 refund/release/unconsume 路径。
8. **（R2 新增）** Proof Outcome 的 `VALID` 由 Rust CLI 验证器经服务端生成，但 HTTP 响应仅有 `{request_id, authorization_request_id, outcome}` 三字段且无签名（`proof_service.py:206-212`），请求层不含 `operation_id`（`proof_service.py:52-63`），Coordinator 无验证结果来源的接口。当前无门控消费者，故重放尚未构成实际风险；一旦以裸 `VALID` 做门控即成立。

---

## 2. Scope and Evidence

### 2.1 读取方式
R1 因 `git worktree add` 的 724 文件检出在本 Windows 环境持续超时而改用发布仓库主工作区读取 + index-only 发布。**R2 按任务包要求不使用 Worktree**：在已验收的独立发布仓库 `D:\Research\_publish\online-agent-budget-lab` 的普通工作副本中，从 BASE `9f33a7c` 直接建立独立分支 `p2-5-1-c-2-b2-3-0-r2-contract-corrections`。门禁检查确认：仓库路径正确、工作区 clean、报告在 BASE 树中完整（22839 字节 / 239 行）、目标分支本地与远端均不存在、无 git/cargo 进程与 index.lock。发布用普通 `git commit` + `push`，不依赖 worktree 检出结果。

### 2.2 核心文件清单（BASE 树真实存在）
| 文件 | 角色 |
|---|---|
| `src/online_budget/coordinator.py` | D9 权威预算 Coordinator、事务与不变量 |
| `src/online_budget/grants.py` | OnlineLeaseGrant v4 / Execution Grant v2 / 撤销 |
| `src/online_budget/client.py` / `adapter.py` | 远程消费客户端、Gateway 本地 receipt 缓存 |
| `src/online_budget/http_api.py` | Coordinator HTTP 分发（`/v1/budget/consume` 等） |
| `src/online_budget/agent_runtime.py` | Agent 请求主链（授权 → 预算 → 执行） |
| `src/online_budget/executor.py` / `executor_authorization.py` | 执行准入、预算 receipt 校验 |
| `src/online_budget/metering.py` | 签名成本策略、`compute_cost`、Attestation、BudgetScope |
| `src/online_budget/e1_runtime.py` | E1 双预算提交编排（D10 + D11） |
| `src/online_budget/execution_store.py` | 执行一次、A1 写锁、跨 store 边界声明 |
| `src/online_budget/journal.py` | AuthorityJournal、签名链、checkpoint |
| `web/server.py` / `web/proof_service.py` / `web/proof_cli.py` / `web/store.py` | Web Gateway、Proof 验证、CLI adapter、Web 存储 |
| `web/spec/DATA_MODEL.md` / `web/spec/openapi.yaml` | 契约层字段定义 |
| `tests/test_online_coordinator.py` / `tests/test_online_coordinator_adversarial.py` | 预算并发、幂等、崩溃恢复测试 |
| `tests/test_metering.py` / `tests/test_executor_authorization.py` | 成本策略、执行授权测试 |
| `docs/D9.1_SINGLE_NODE_COORDINATOR_IMPLEMENTATION.md` | D9.1 实现说明（参考，不作为实现证据） |

---

## 3. Existing Architecture

当前系统由三个基本独立的域组成，彼此**没有统一的资源分配层**：

- **Web 域**（`web/`）：管理 agents/delegations/tasks 的 CRUD 与幂等（`web/store.py`），并提供 `POST /proofs/verify`（`web/server.py:211-217,515-517`）。它**不持有预算**，也无分配状态。
- **D9 在线预算域**（`src/online_budget/coordinator.py` 等）：权威 Coordinator 进程 + 独立 SQLite，`/v1/leases/*`、`/v1/budget/consume`、`/v1/budget/lookup`（`http_api.py:135-159`）。这是当前唯一的**已实现**全局预算消费器。
- **E1 跨层证明域**（`metering.py` / `e1_runtime.py` / `cross_layer_bridge.py`）：用签名成本策略和 Halo2 状态转移约束加权配额，Python 侧明确“never a proof verifier”（`e1_runtime.py:16-17`），证明由 Rust 服务完成。

`web/server.py:497-498` 明确：“existing D9 Coordinator API is a separate service and is not proxied by Web-1A”。

---

## 4. Actual Call Chain

任务包给出的链条 `Agent Request → Authorization → Proof Verification → Resource/Budget Allocation → Executor → Journal/Receipt` 与真实代码**不一致**。真实链路如下：

### 4.1 真实主链（D9，已实现）
```
Agent Request (data only)
  → AgentToolRuntime.run_tool_call()            agent_runtime.py:32
  → ExecutorAuthorization verify + binding      agent_runtime.py:57-80 / executor_authorization.py:285
  → TrustedToolExecutor.prepare_tool_call()     agent_runtime.py:82 / executor.py:268
  → adapter.consume_for_grant()                 agent_runtime.py:88 / adapter.py:293
       → OnlineBudgetClient.consume()           client.py:109
       → HTTP POST /v1/budget/consume           http_api.py:149
       → OnlineBudgetCoordinator.consume()      coordinator.py:388
            [BEGIN IMMEDIATE; 幂等/配额/上限检查; +1; 写 receipt; COMMIT]
  → adapter.coordinator_receipt_for_operation() agent_runtime.py:91 / adapter.py:326
  → TrustedToolExecutor.execute()               agent_runtime.py:94 / executor.py:384
       → _verify_admission()                    executor.py:242 （校验 BudgetReceipt）
       → ExecutionStore.execute_once()          execution_store.py:140
       → AuthorityJournal.append(INTENT/RESULT) journal.py:246
```
注意：此链中 **没有 Proof Verification 节点**；`consume()` 在 `execute()` 之前已完成提交（详见 §7）。

### 4.2 独立 Proof 链（B2-2.x，已实现但不入预算）
```
POST /proofs/verify  → web/server.py:515 → _verify_proof()  server.py:211
  → validate_proof_verify_request()       proof_service.py:145
  → verify_with_runner()                  proof_service.py:195
  → ProofCliRunner.verify()               proof_cli.py → 真实 Rust CLI 子进程
  → HTTP 200 {request_id, authorization_request_id, outcome}
```
`_verify_proof` 仅 `_send_json(200, outcome)`（`web/server.py:217`），**无状态写入、无 Coordinator 调用**。真实 Rust E2E 仍 `BLOCKED_RETRY_EXHAUSTED`（Windows `.rcgu.o` os error 5），但 fake-runner 层 HTTP 映射测试已覆盖。

### 4.3 节点对照表
| 节点 | 真实入口 | 状态持有者 | 已实现 | 对应测试 |
|---|---|---|---|---|
| Agent Request | `agent_runtime.py:32` planner 输入仅数据 | 无 | YES | `tests/test_e1_runtime.py` 等 |
| Authorization | `executor_authorization.py:285 verify_*`；`agent_runtime.py:57-80` | 签名对象，无状态 | YES | `tests/test_executor_authorization.py` |
| Proof Verification | `web/server.py:211 _verify_proof` | 无状态 | YES（HTTP/映射）；真实 CLI E2E BLOCKED | `tests/test_web_proof_verify.py` |
| Resource/Budget Consumption | `coordinator.py:388 consume` | Coordinator SQLite | YES | `test_online_coordinator.py`, `test_online_coordinator_adversarial.py` |
| Executor | `executor.py:384 execute` | ExecutionStore | YES | `test_e1_execution.py`, `test_executor_authorization.py` |
| Journal/Receipt | `journal.py:246 append`；`execution_store.py:140` | Journal/Store SQLite（**两个独立库**） | YES | `test_e1_journal.py`, `test_e1_9_b_*`, `test_e1_9_c_integration.py` |
| Proof Outcome → Allocation 约束 | 无 | — | **NOT IMPLEMENTED** | — |
| `AllocationRecord` 资源预留状态 | 仅 `DATA_MODEL.md` §9 | — | **NOT IMPLEMENTED**（无类/表/写入） | — |

---

## 5. Resource and Budget State Model

| 状态 | 是否存在 | 存放位置 / 字段 | 更新者 | 持久化 |
|---|---|---|---|---|
| Total Budget | YES | `budget_meta.global_quota_limit`（`coordinator.py:111`）；E1 侧 `BudgetScope.Q`（`metering.py:433`） | Coordinator 初始化（不可变，drift 则 fail-closed，`coordinator.py:196-197`） | SQLite / 签名输入 |
| Reserved Budget | **GAP** | D9 明确无预留：`grants.py:28` “quota_limit is a per-Lease consumption cap, not a reserved share of G”；DATA_MODEL 契约有 `AllocationRecord.reserved` 但无实现 | — | — |
| Consumed Budget | YES | `budget_meta.global_used_count`、`leases.used_count`（`coordinator.py:112,134`）；E1 侧 `u_old/u_new`（`e1_runtime.py:168-176`） | `consume()` 单事务 +1；E1 按 cost 加权 | SQLite / receipt / 证明 witness |
| Available Budget | PARTIAL | 无独立字段；D9 由 `global_quota_limit - global_used_count` 隐含（`coordinator.py:455-456`），E1 由 `slack = Q - u_new` 隐含（`e1_runtime.py:176`） | 派生计算 | 否（派生） |
| Allocation | PARTIAL | D9 `operations` 表（`operation_id`、binding、sequence、counts，`coordinator.py:144-156`）是消费记录；契约 `AllocationRecord`（DATA_MODEL §9）有 `reserved/committed/released/status` 但无实现 | Coordinator | SQLite（operations） |
| Release | **GAP** | D9 无退款/回收：`docs/D9.1` §11 “No ... refunds or quota reclamation”（第 192 行）；DATA_MODEL 契约有 `released`/`RELEASED`/`RECLAIMED` 但无实现 | — | — |

补充：E1 侧有“charged-but-uncommitted”失败态与 `get_operation` 幂等恢复（`e1_runtime.py:18-28,261-285`），但这不是通用 Release，而是特定于 D11 提交的恢复语义；该态**不退款**（第 22-23 行）。

---

## 6. Contract Properties: Atomicity and Non-Overrun Semantics（R2 修订重点 1+2）

### 6.1 Atomicity：四个不同性质必须分开判定

| 性质 | 语义（R2 冻结） | 判定 | 依据 |
|---|---|---|---|
| **Atomic Budget Consumption** | 额度检查、已消费计数更新、`operation_id` 幂等检查/绑定、Budget Receipt 写入是否位于同一 SQLite 事务 | **PASS** | `consume()` 在 `BEGIN IMMEDIATE` 内完成：`_assert_ready`/`_assert_gateway_allowed`（`coordinator.py:412-413`）、幂等检查（414-430）、lease 额度检查（452-453）、全局额度检查（455-456）、CAS 更新（478-481）、写 `budget_meta`/`operations`/`receipts`（482-494）、`commit`（495）、异常 `rollback`（497-500） |
| **Atomic Allocation** | reserve / commit / release 状态转换的原子性 | **GAP** | `coordinator.py:103-173` 的 schema 仅 `budget_meta`/`gateways`/`leases`/`operations`/`receipts`/`revocations` 六表；无 `allocations` 表、无 `reserved/committed/released` 字段、无状态机。`operations` 表只是消费记录 |
| **Atomicity within Coordinator Store** | Coordinator 单一存储内部原子性 | **PASS** | 上述消费事务全部在 Coordinator 的单个 SQLite 库内；`synchronous=FULL`、`busy_timeout=30000`（`coordinator.py:87-93`） |
| **Cross-store Atomicity** | Coordinator、Journal、ExecutionStore 等跨存储原子性 | **GAP（显式声明）** | `execution_store.py:54-76` 明确 Journal 是 SEPARATE store，“there is no cross-store atomicity between it and this transaction”（第 61-63 行） |

**结论**：R1 把 `consume()` 的单事务能力描述为 “Atomic Allocation” 属于语义越界。R2 更正为：**已实现的是 Atomic Budget Consumption 与单 store 原子性；Atomic Allocation 与跨 store 原子性均不存在。**

### 6.2 No Over-consumption 与 No Over-allocation 分开判定

| 性质 | 语义（R2 冻结） | 判定 | 当前实现证据 | 未实现条件 |
|---|---|---|---|---|
| **No Over-consumption** | 实际累计消费不得超过预算上限 | **PASS** | lease 上限 `used_count >= quota_limit` 拒绝（`coordinator.py:452-453`）；全局上限 `global_used >= global_quota_limit` 拒绝（455-456）；CAS 更新 `changed != 1` 抛 `CoordinatorIndeterminate`（478-481）；不变量 `used_count <= quota_limit`（532）、`used <= global_quota_limit`（571）；E1 侧 `u_new > MAX_UINT32 or slack < 0` 拒绝（`e1_runtime.py:177-178`）；并发测试 `test_two_gateways_racing_for_final_global_unit_only_one_commits`、`test_independent_gateway_processes_share_one_authoritative_final_unit`、`test_per_lease_cap_is_enforced_without_extra_global_charge`、`test_overlapping_lease_caps_are_allowed_without_reservations` | — |
| **No Over-allocation** | 所有活动预留额度与已提交额度不得超过资源总量 | **GAP** | 无：`operations` 表记录的是**已消费**次数，不是预留；无 Reserved 状态、无 `active_reserved + committed <= total` 守恒式、无对应测试 | 需要 AllocationRecord 与 Reserved/Committed/Released 状态机；需要把预留纳入 `assert_invariants()`；需要并发预留争抢测试 |

**结论**：R1 以 `coordinator.py:452-456` 的 `used_count` 不超限作为 “No Over-allocation” 依据属于对象错配。该证据只支持 **No Over-consumption**；**No Over-allocation 为 GAP**。

### 6.3 Budget Conservation
- **目标语义**：`B_available + B_reserved + B_consumed = B_total`。
- **实现依据**：`coordinator.py:522-582 assert_invariants()` 校验 `SUM(leases.used_count) == global_used_count == COUNT(operations) == COUNT(receipts)`、`next_global_sequence == used+1`、receipt 签名一致、sequence 连续，且 `used <= global_quota_limit`（第 567-573 行）；启动时 fail-closed（第 70-85 行）。
- **状态**：**PARTIAL**（D9 语境）。`reserved` 维度在 D9 不存在（`grants.py:28`），因此完整三段守恒无法在该模型中表达；跨 D9/E1/Proof 的统一守恒为 GAP。
- **理由**：有强守恒证据但只对“已用=全局计数=操作数=收据数”这一段成立。

### 6.4 Idempotency
- **实现依据**：`consume()` 先查 `operations[operation_id]`（第 414-430 行），精确重放返回同一 receipt；绑定 tuple（gateway/lease/grant/execution/request digest）不一致则 `OperationBindingConflict`。`adapter.consume_for_grant()` 先查本地签名验证的缓存（`adapter.py:302-315`）。Web 域另有 `Idempotency-Key`（`server.py:219-223`、`web/store.py` idempotency_records）。
- **测试**：`test_exact_duplicate_http_requests_return_same_signed_receipt`、`test_operation_id_cannot_be_rebound_across_gateway_or_lease`、`test_same_operation_id_from_two_os_processes_returns_one_exact_receipt`、`test_lost_http_response_after_commit_retries_exact_stored_receipt`、`test_delayed_first_response_can_arrive_after_later_sequence`。
- **状态**：**PASS**（D9 消费路径）。

### 6.5 Failure Recovery
- **实现依据**：transport timeout/5xx 视为 unknown outcome 而非拒绝（D9.1 §7）；本地 receipt 缓存可作恢复证据但不能独立消费（`adapter.py:326-329`、D9.1 §7）；重启后精确重放（`test_coordinator_restart_preserves_operation_and_exact_receipt`）；E1 侧 indeterminate 提交走 `get_operation` 幂等查询（`e1_runtime.py:18-28`）。
- **测试**：`test_service_unavailable_is_unknown_outcome_not_a_local_fallback`、`test_coordinator_restart_preserves_operation_and_exact_receipt`、`test_lost_http_response_after_commit_retries_exact_stored_receipt`、`test_expiry_is_rechecked_at_admission_boundary_inside_transaction`、`test_startup_fails_closed_on_ledger_invariant_corruption`。
- **Release 缺失**：失败/超时不释放预算——D9 明确无 refund/reclamation（D9.1 §11 第 192 行）；E1 有 charged-but-uncommitted 显式失败态但不退款（`e1_runtime.py:22-23`）。
- **状态**：**PARTIAL**（恢复机制充分，但“失败回收/不重复释放”维度 GAP）。

### 6.6 汇总
| 性质 | 状态 | 范围 |
|---|---|---|
| Atomic Budget Consumption | PASS | D9 消费单事务（源码 + 测试） |
| Atomic Allocation | GAP | 无状态机、无 `allocations` 表 |
| Atomicity within Coordinator Store | PASS | 单 SQLite 库 |
| Cross-store Atomicity | GAP | Journal / ExecutionStore 显式声明 |
| No Over-consumption | PASS | D9 与 E1 各自范围 |
| No Over-allocation | GAP | 无 Reserved 状态与分配守恒式 |
| Budget Conservation | PARTIAL | D9 已用守恒有据；reserved 维度与跨链守恒 GAP |
| Idempotency | PASS | D9 消费与 Web 域 |
| Failure Recovery | PARTIAL | 恢复有据；Release/回收 GAP |

---

## 7. Budget Consumption and Execution Failure Semantics（R2 新增，修订重点 3）

### 7.1 源码核查结论（不根据设计意图推断）

| 问题 | 结论 | 证据 |
|---|---|---|
| 1. 当前预算何时被扣减？ | `AgentToolRuntime.run_tool_call()` 在 `prepare_tool_call()`（第 82 行）之后、调用 `consume_for_grant()`（第 88-90 行）时扣减；`adapter.py:312-315` 调用 `client.consume()` 并持久化缓存 | `agent_runtime.py:82-94`, `adapter.py:293-315` |
| 2. 扣减是否在执行开始前提交？ | **是**。源码注释 “Budget admission commits before any tool dispatch”（`agent_runtime.py:86-87`）；`consume()` 自身 `commit`（`coordinator.py:495`）后才返回 receipt，`execute()` 在第 94 行才调用 | `agent_runtime.py:86-94`, `coordinator.py:495` |
| 3. 执行失败是否自动退款？ | **否**。`src/online_budget` 全目录无 `refund`/`unconsume`/预算 `release` 路径；D9.1 §11 明示 “No ... refunds or quota reclamation” | `docs/D9.1...md:192`；源码检索 |
| 4. 超时、取消、进程崩溃时是否有释放机制？ | **无预算释放**。transport timeout/5xx → unknown outcome（`adapter.py`、`client.py` 层），不退款；进程在 `commit` 前终止 → 事务 rollback（第 497-500 行），无部分消费；`commit` 后终止 → receipt 已保留，不回滚；E1 过期 attestation → charged-but-uncommitted（`e1_runtime.py:22-23`），不退款 | `coordinator.py:497-500`, `e1_runtime.py:18-28` |
| 5. 重复 `operation_id` 是否会重复消费？ | **不会**。`consume()` 幂等检查（414-430）返回同一 receipt；Gateway 本地缓存复核绑定（302-315）。跨 OS 进程重复亦有测试 | `coordinator.py:414-430`, `adapter.py:302-315`；`test_same_operation_id_from_two_os_processes_returns_one_exact_receipt` |
| 6. 当前采用“准入尝试计费”还是“成功执行计费”？ | **Admission-based（准入尝试计费）**：获得执行准入即消费，不因执行失败退款。不是 success-based | §7.1 第 1-4 项综合 |

### 7.2 三种可选计费语义（设计比较，非当前实现）

| 语义 | 定义 | 并发 | 安全 | 实现复杂度 | 故障恢复 |
|---|---|---|---|---|---|
| **A. Admission-based（当前）** | 获得执行准入即消费，不因执行失败退款 | 低复杂度：一次 `consume` commit 即完成线性化点 | 失败也计费；攻击者可重复触发失败尝试消耗额度（有 `operation_id` 幂等与 lease cap 限界） | 低：现有事务/幂等/不变量即可 | 简单：无退款逻辑；崩溃前 rollback、崩溃后 receipt 保留 |
| **B. Reservation-based** | 先预留，成功后提交，失败后释放 | 需并发的 reserve/commit/release 三态推进；预留与提交争用同一额度 | 语义最贴合“为成功付费”；引入释放竞态与悬挂预留（需 TTL/回收） | 高：需 AllocationRecord 状态机 + 幂等状态推进 + 回收路径 | 难：需处理进程崩溃后的悬挂预留、重复释放、TTL 过期回收 |
| **C. Hybrid** | 按准入成本与实际资源成本拆分 | 两阶段记账；准入成本即时扣减，资源成本执行后按实结算 | 可覆盖失败尝试的外部成本，又避免全额计费；但守恒式与证明声明最复杂 | 最高：需双账本 + 结算规则 + 两套不变量 | 最难：两阶段补偿事务与对账 |

**本轮不做选择**。B2-3.1 前必须先冻结计费语义；R2 仅记录比较，不改计费实现。

---

## 8. Proof Outcome Trust Binding（R2 新增，修订重点 4）

### 8.1 请求/响应结构与验证链

- 请求字段（白名单 `proof_service.py:52-63`）：`authorization_request_id`、`o2_proof`、`r_auth_proof`、`b318_proof`、`o2_public_inputs`、`r_auth_public_inputs`、`b318_public_inputs`、`vk_set_id`、`resource_edge_root_id`。**不含 `operation_id`、不含 Lease/全局预算计数、不含有效期字段**。
- 验证链：`validate_proof_verify_request`（145）→ `verify_with_runner`（195）→ `ProofCliRunner.verify()`（真实 Rust CLI 子进程）→ HTTP 200 `{request_id, authorization_request_id, outcome}`（`proof_service.py:206-212`）。CLI 侧校验返回 `request_id` 匹配（第 470-471 行）与 `authorization_request_id` 匹配（第 477-482 行）。
- **响应无签名/attestation**：`verify_with_runner` 只组装三个字段，没有签名、没有 public inputs 回传、没有有效期、没有 nonce（`proof_service.py:206-212`；`ProofCliResult.public_dict()` 见 `proof_cli.py:243-249`）。
- **Coordinator 无接口**：`src/online_budget/coordinator.py` 与整个 `src/online_budget` 无 `ProofVerifyOutcome` 消费路径；`web/server.py:211-217` 不写任何状态。

### 8.2 六个关键问题的证据边界

| 问题 | 结论 | 依据 / 边界 |
|---|---|---|
| 1. 当前 `VALID` 由谁生成？ | 由服务端调用的 Rust CLI 验证器产生 semantic outcome，经 `verify_with_runner` 映射为 HTTP 200（`proof_service.py:46,195-212`） | 真实 Rust E2E 仍 BLOCKED；fake-runner 层覆盖映射，不据此声称真实链已验收 |
| 2. 调用者能否直接构造 `VALID`？ | 请求体不接受 `outcome` 字段（白名单校验，149-154 行），故不能直接令服务"验证出" VALID；**但 HTTP 响应无签名**，任何能伪造/替换该响应的中间方都能向第三方声称 VALID | 当前无下游消费者，风险为潜在；一旦有门控消费者即成立 |
| 3. Coordinator 是否能独立验证结果来源？ | **不能**。无接口、无字段、无代码路径；Coordinator 只接受 Gateway 签名请求与 Budget Receipt | `coordinator.py:388-500`；源码检索 |
| 4. proof 是否绑定具体授权请求？ | 部分：请求含 `authorization_request_id`，CLI 校验返回匹配（`proof_cli.py:477-482`）。但该绑定只存在于 CLI↔Web 单次调用；HTTP 响应无签名，且不回传 public inputs 供下游复核；不绑定到 `operation_id` | `proof_service.py:52-63,206-212` |
| 5. 是否绑定资源快照或预算状态？ | 部分：请求含 `resource_edge_root_id` 与三组 public inputs（含 `allocation_state_commit`、`resource_edge_root_commit`、`expected_allocation_state_commit`，`proof_service.py:80,87`），但**响应不回传**这些字段；与 Coordinator 预算状态（`operation_id`/Lease/`global_used_count`）**无任何绑定** | `proof_service.py:65-91,206-212` |
| 6. 同一 `VALID` 是否可能被不同 operation 重复使用？ | **契约层无法防止**：响应无 `operation_id`、无有效期、无 nonce、无签名，端点无状态（`server.py:211-217`）。当前 Coordinator 不消费 outcome，故重放尚未构成实际门控风险；若 B2-3.1 以裸 `VALID` 做 reserve 门控，重放风险即成立 | `proof_service.py:206-212`, `server.py:211-217` |

**总判定**：当前 Proof Outcome 是**无认证、弱绑定、无防重放**的验证结果通告，不具备作为资源分配授权凭据的资格。

### 8.3 两种可信绑定方案（设计比较，非当前实现）

**方案 A — Trusted verifier service**
验证服务通过受认证的内部调用（服务身份 + mTLS 或等效通道）向 Coordinator 传递验证结果；Coordinator 信任服务身份与传输通道，校验调用方为已授权 verifier。
- 优点：契约改动小，沿用现有 outcome 三元组 + 通道认证；Coordinator 侧验签成本低。
- 缺点：Coordinator 与通道同属可信计算基；服务被攻陷或通道被替换即可签发任意 VALID；跨服务失败时结果传递的原子性需单独处理。

**方案 B — Verifier-signed attestation**
验证服务签发绑定完整请求上下文的认证结果（至少含 `operation_id`、`authorization_request_id`、public inputs digest、`vk_set_id`/版本、`resource_edge_root_id`/snapshot root、有效期、nonce），Coordinator 校验签名、有效期与 nonce 后门控。
- 优点：不依赖调用通道可信；可防重放与过期；结果可审计、可缓存验证。
- 缺点：需新增签名密钥管理与轮换、VK set 版本治理、有效期/nonce 状态（防重放需去重存储）；实现与测试成本显著高于 A。

两方案都**不是当前实现**；B2-3.4 选定后才进入实现。

### 8.4 B2-3.1 与 B2-3.4 职责边界

- **B2-3.1（资源分配层）**：实现 AllocationRecord 与单存储原子状态机（§12），**可以**预留 `operation_id` 关联字段或门控钩子，但**不得**把客户端提交的 `VALID` 字段当作授权依据；本阶段不实现可信认证本身。
- **B2-3.4（密码学授权层）**：定义并实现 Proof Outcome 的可信绑定（方案 A 或 B）、请求上下文绑定、有效期与防重放；向 B2-3.1 的门控钩子提供可验证的授权凭据。

---

## 9. Concurrency and Persistence Analysis

- **Coordinator**：单权威 SQLite WAL（`coordinator.py:87-101`），`busy_timeout=30000`、`synchronous=FULL`、`foreign_keys=ON`；写操作 `BEGIN IMMEDIATE` 串行化。数据库只在 Coordinator 主机本地（D9.1 §8）。
- **ExecutionStore**：`write_transaction()` 持有 `BEGIN IMMEDIATE` 跨 dedup/Journal INTENT/dispatch/RESULT（第 54-76 行），是 A1 共享-store 序列化边界；不承诺跨 store 原子。
- **Journal**：`append()` 在单事务内完成 seq 分配、链接、entry 写入、checkpoint 写入（`journal.py:246-275`），保证 gap-free 全局 seq；同样只在 Journal 库内。
- **Adversarial 证据**：`tests/test_online_coordinator_adversarial.py` 覆盖跨 OS 进程竞争、提交点内进程终止、consume/revoke 竞态、延迟/乱序响应、启动 corruption fail-closed、配置漂移 fail-closed 等。
- **明确不做**：无复制 Coordinator、leader election、共识、HA、多区域（D9.1 §11）。

---

## 10. Candidate Designs

### 方案 A — 在 D9 Coordinator 内扩展为统一 Resource/Allocation 服务
- **状态持有人**：现有 `OnlineBudgetCoordinator` 的 SQLite，新增 `allocations` 表（`reserved`/`committed`/`released`/`status`/`operation_id` 绑定），与 `operations`/`receipts` 同事务。
- **转换**：`PENDING → RESERVED → COMMITTED → RELEASED/RECLAIMED`；reserve 在 `BEGIN IMMEDIATE` 内做额度检查并登记，commit/release 由同一 `operation_id` 绑定推进；失败超时按显式 release 记录处理（不做隐式退款）。
- **并发边界**：Coordinator 单 store 事务内，复用既有 CAS 与幂等。
- **Proof Outcome 接入**：**B2-3.4 的职责**（见 §8.4）。B2-3.1 只保留 `operation_id` 关联钩子，不接入未认证的 outcome。
- **Executor/Journal**：`consume_for_grant` 改为返回 allocation commit receipt；Journal append 仍独立，显式声明无跨 store 原子。
- **优点**：复用已验证的事务/幂等/不变量/测试；改动集中；信任边界清晰。
- **缺点**：单点 Coordinator；D9 与 E1 加权模型的统一仍需决策；引入 proof 状态持久化是新增攻击面。

### 方案 B — 新建独立 Allocation Core，D9 与 E1 作为后端适配器
- **状态持有人**：新 `AllocationCore` + 独立 SQLite；D9 Coordinator 退化为一种消费后端，E1 metering/attestation 为另一种。
- **转换**：统一 `AllocationRecord` 状态机，按后端 cost 语义（固定 1 或加权 cost）记账。
- **并发边界**：Allocation Core 自身事务；跨 D9/E1/Core 为多 store，无原子性（需补偿/对账）。
- **Proof Outcome 接入**：Core 作为 proof 与 allocation 的唯一汇合点（B2-3.4 范畴）。
- **优点**：能统一 D9 与 E1 两套模型；契约层 `AllocationRecord` 直接落地。
- **缺点**：多 store 一致性复杂；新增组件信任边界与测试成本大；短期难以复用现有不变量测试。

### 推荐：方案 A（分期），以方案 B 为长期方向
理由：B2-3.1 目标是“最小可行实现 + 尽快进入核心”。D9 已有经测试验证的原子消费、幂等、守恒校验与 fail-closed，在其内扩展 allocation 状态机的风险与改动最小。E1 与 D9 的统一属于跨层设计问题，宜在 B2-3.4/3.5 以适配器方式收敛。

**宿主约束 vs 密码学约束边界**：额度计数、预留/释放状态机、proof-outcome 门控应留在宿主（Coordinator）内，用事务与签名 receipt 保证；E1 的 `Q/u/slack` 与 R_auth/B318 证明适合承载“加权消耗未超限”的可验证声明（`e1_runtime.py:159-191`、`DATA_MODEL.md` §9 allocation_state_commitment），但不能替代宿主状态机的并发与恢复语义。

---

## 11. Three-Layer Contract Boundary（R2 冻结）

> 本轮核心结论：预算消费、资源分配、密码学授权是三个独立边界，**不得混为一个 `consume()` 函数**。

| 层次 | 名称 | 回答的问题 | 当前状态 | 负责阶段 |
|---|---|---|---|---|
| 第一层 | **预算消费**（Budget Consumption） | 额度是否被消耗？ | 已实现：D9 Coordinator 事务消费 `+1`（`coordinator.py:388-500`）；E1 加权消费（`e1_runtime.py:175-178`） | 已完成 |
| 第二层 | **资源分配**（Resource Allocation） | 资源是否已预留、提交或释放？ | GAP：无 AllocationRecord 状态机（`coordinator.py:103-173`） | B2-3.1 / 3.2 / 3.3 |
| 第三层 | **密码学授权**（Cryptographic Authorization） | 这次分配为什么被允许？ | GAP：Proof Outcome 无认证/弱绑定/无防重放（§8） | B2-3.4 |

三层之间的接口约束：
- 第一层的 `consume()` 不得被当作第二层的 reserve/commit/release；`used_count +1` 不能表达预留状态。
- 第二层的门控钩子只能接受第三层提供的**可验证授权凭据**，不能接受客户端自报的 `VALID` 字段。
- 第三层的凭据必须绑定 `operation_id` 与请求上下文，方可驱动第二层的幂等状态推进。

---

## 12. Recommended B2-3.1 Scope（R2 修订）

**优先实现**：
1. 在 `coordinator.py` 增加 `allocations` 表与 `AllocationRecord`，对齐 DATA_MODEL §9 的 `reserved`/`committed`/`released`/`status`；实现 `Reserved` / `Committed` / `Released`（及 `Reclaimed`）状态。
2. Coordinator **单存储内**原子 `reserve` / `commit` / `release`，复用 `BEGIN IMMEDIATE`、CAS、`operation_id` 幂等；**幂等状态推进**（同一 `operation_id` 重复调用不产生第二次状态跃迁）。
3. 扩展预算守恒不变量：`SUM(reserved) + global_used <= global_quota_limit`，以及 allocation 状态计数与 `operations`/`receipts` 的一致性。
4. 定向并发与故障测试：并发 reserve 争抢最后额度、重复 reserve 幂等、失败/超时 release 不重复、提交点进程终止后状态一致、启动 fail-closed。

**必须先冻结 / 明确的条件**：
- **预算计费语义必须先冻结**（§7 的 A/B/C 三选一）；未冻结前不实现 release 回收路径。
- 预留、提交、释放**不能被一个简单的 `used_count` 更新替代**；第二层状态机与第一层消费计数分账。
- Proof Outcome 的可信认证**不能通过接受客户端 `VALID` 字段解决**；B2-3.1 只留门控钩子，可信绑定归 B2-3.4。
- **暂不将 D9 Coordinator 与 E1 两套预算模型强行合并**；保持各自不变量与测试。
- **暂不进行跨服务原子事务设计**；Journal/ExecutionStore 的无跨 store 原子性继续显式声明。

**暂不做**：E1 加权 cost 接入、Rust 证明链接入、Proof Outcome 门控实现、跨服务补偿事务——分别留给 B2-3.4/3.5。

---

## 13. Risks and Unknowns

- **Proof Outcome 持久化不存在**：当前 `/proofs/verify` 无状态（`server.py:211-217`）；B2-3.4 若做可信绑定需新建存储/验签，属于新增信任边界（§8）。
- **Proof Outcome 无认证与防重放**：响应仅三字段、无签名、无 `operation_id`/有效期/nonce（`proof_service.py:206-212`）；以裸 `VALID` 门控将引入伪造与重放风险。
- **Web↔Coordinator 未连通**：`web/server.py:497-498` 明示 D9 未代理；门控需要跨服务调用或共享状态设计。
- **跨 store 原子性缺失**：Journal 与 ExecutionStore 无跨库原子（`execution_store.py:61-63`），不可声称分配—审计整体原子。
- **Release/回收未定义**：D9 无 refund/reclamation（D9.1 §11 第 192 行）；失败语义需新增且避免重复释放；计费语义未冻结前不应实现。
- **双预算模型未统一**：D9 固定 +1 与 E1 加权 cost 的关系未知；推荐分期但需尽早决策长期口径。
- **真实 Rust E2E BLOCKED**：`BLOCKED_RETRY_EXHAUSTED`（`.rcgu.o` os error 5，独立 CARGO_TARGET_DIR 重试仍失败，句柄占用 UNKNOWN）；本文不据此推断代码错误。
- **测试 ≠ 形式化安全**：以上 PASS 仅表示已有实现与回归测试证据，不构成形式化证明或生产验收。

---

## 14. Source and Test Evidence

- `src/online_budget/coordinator.py:26,70-85,87-101,103-173,388-500,414-430,452-456,478-481,497-500,522-582` — Coordinator 类、fail-closed、连接参数、schema（六表、无 allocations）、consume 事务、幂等、额度检查、CAS、rollback、不变量。
- `src/online_budget/grants.py:25-28` — `quota_limit` 非预留份额语义。
- `src/online_budget/agent_runtime.py:32-98`（尤其 82-94） — 真实主调用链，预算在 `execute` 前提交。
- `src/online_budget/adapter.py:293-339` — 缓存优先消费、receipt 链；`client.py:109` 远程消费。
- `src/online_budget/http_api.py:135-159` — Coordinator HTTP 端点。
- `src/online_budget/executor.py:242-266,268-294,384-425` — admission 校验 BudgetReceipt、preflight、dispatch。
- `src/online_budget/metering.py:404-419,425-442` — `compute_cost` 与 `BudgetScope`。
- `src/online_budget/e1_runtime.py:1-28,159-191,261-285` — 双预算编排、cost 加权 witness（175-178）、charged-but-uncommitted（22-23）、恢复语义。
- `src/online_budget/execution_store.py:54-76,140-171` — A1 写锁与跨 store 边界声明、执行一次。
- `src/online_budget/journal.py:246-275` — 单事务 append + checkpoint。
- `web/server.py:211-217,495-521` — Proof 端点无状态、D9 未代理。
- `web/proof_service.py:46,52-63,145-167,195-217` — 请求白名单（无 `operation_id`）、无签名响应。
- `web/proof_cli.py:228-249,470-482` — `ProofCliResult` 公开字段、CLI request_id/authorization_request_id 匹配。
- `web/spec/DATA_MODEL.md:226-239,282-288` — `AllocationRecord` 契约字段（无实现）。
- `docs/D9.1_SINGLE_NODE_COORDINATOR_IMPLEMENTATION.md:§11`（第 184-196 行，尤其第 192 行） — 无 refund/reclamation、设计限制。
- `tests/test_online_coordinator.py`、`tests/test_online_coordinator_adversarial.py`、`tests/test_metering.py`、`tests/test_executor_authorization.py` — 关键回归测试（§6 引用的 14 个测试名已在 BASE 树逐一对账存在）。
