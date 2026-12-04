# B2-3.0 — Resource & Allocation Contract Discovery

**阶段类型**：只读研究，基于真实仓库源码与测试
**仓库**：`kaikai-cao/online-agent-budget-lab`
**发布仓库**：`D:\Research\_publish\online-agent-budget-lab`（GIT-ENV-01 完整性验收通过）
**BASE**：`12bfa89bb954fbc5a6ce477ec2691a6d815002a4`（B2-2.3-R1 分支 HEAD）
**目标分支**：`p2-5-1-c-2-b2-3-0-resource-allocation-contract`
**证据口径**：所有结论引用 BASE 树中的真实文件、函数与测试名；未实现项标 `NOT IMPLEMENTED` / `GAP` / `UNKNOWN`。本文不把测试通过等同于安全证明。

---

## 1. Executive Summary

1. 当前仓库中**真实运行**的预算分配器是 **D9 Online Coordinator**（`src/online_budget/coordinator.py`），由单一权威 SQLite 进程持有全局额度 `global_quota_limit`、全局已用 `global_used_count` 与每 Lease 的 `quota_limit`/`used_count`。消费通过 `BEGIN IMMEDIATE` 事务线性化，`operation_id` 精确绑定实现幂等，单事务内写入 receipt。
2. `POST /proofs/verify`（B2-2.x 新增，`web/server.py::_verify_proof`）是一个**独立、无状态的验证端点**：它返回冻结的 `ProofVerifyOutcome`，**不写任何预算状态、不调用 Coordinator、不影响后续分配**。因此“Proof Verification 结果约束资源分配”在当前代码中是 **GAP**。
3. Web Gateway 中 `/resources`、`/allocations`、`/executions`、`/journal` 与整个 `/v1/*` 都返回 `ServiceNotReady`（`web/server.py:495-521`）：D9 Coordinator 是独立服务，未被 Web-1A 代理。
4. 契约文档 `web/spec/DATA_MODEL.md` §9 定义了 `AllocationRecord`（`reserved`/`committed`/`released`/`status`），但**仓库中不存在对应的 Python 类、WebStore 表或业务写入路径**。这是契约先行、实现缺位。
5. 存在**两条并行且未统一的预算模型**：D9 的“每次操作固定消费 1 个 global unit”（Coordinator）与 E1 的“按签名策略 `cost` 加权消费 `u_new = u_old + cost`，受 `Q` 约束”（`metering.py` / `e1_runtime.py`）。二者各自有完整的不变量与测试，但彼此没有桥接。
6. 五项不变量中，D9 链的 No Over-allocation、Atomic Allocation、Idempotency、Failure Recovery 有较强实现证据；Budget Conservation 在 D9 语境下可判 PARTIAL（守恒由 `assert_invariants` 校验，但 `reserved` 维度不存在）；跨链（D9+E1+Proof）的统一守恒为 GAP。

---

## 2. Scope and Evidence

### 2.1 读取方式
按任务包要求，改用独立发布仓库 + 文件系统的方式读取。由于 `git worktree add` 的 724 文件检出在本 Windows 环境持续超时（后台任务运行超过 6 分钟仍未完成），实际分析在**发布仓库主工作区**完成：`D:\Research\_publish\online-agent-budget-lab` 的 HEAD 等于 BASE、`git status --short` 干净，是同一 commit 的真实文件系统检出，源码内容与 BASE 树一致。发布仍将以 index-only plumbing 完成，不依赖 worktree 检出结果。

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
| `web/server.py` / `web/proof_service.py` / `web/store.py` | Web Gateway、Proof 验证、Web 存储 |
| `web/spec/DATA_MODEL.md` / `web/spec/openapi.yaml` | 契约层字段定义 |
| `tests/test_online_coordinator.py` / `tests/test_online_coordinator_adversarial.py` | 预算并发、幂等、崩溃恢复测试 |
| `tests/test_metering.py` / `tests/test_executor_authorization.py` | 成本策略、执行授权测试 |
| `docs/D9.1_SINGLE_NODE_COORDINATOR_IMPLEMENTATION.md` | D9.1 实现说明（参考，不作为实现证据） |

---

## 3. Existing Architecture

当前系统由三个基本独立的域组成，彼此**没有统一的资源分配层**：

- **Web 域**（`web/`）：管理 agents/delegations/tasks 的 CRUD 与幂等（`web/store.py`），并提供 `POST /proofs/verify`（`web/server.py:211-217`）。它**不持有预算**，也无分配状态。
- **D9 在线预算域**（`src/online_budget/coordinator.py` 等）：权威 Coordinator 进程 + 独立 SQLite，`/v1/leases/*`、`/v1/budget/consume`、`/v1/budget/lookup`（`http_api.py:135-159`）。这是当前唯一的**已实现**全局预算分配器。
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
注意：此链中 **没有 Proof Verification 节点**。

### 4.2 独立 Proof 链（B2-2.x，已实现但不入预算）
```
POST /proofs/verify  → web/server.py:515 → _verify_proof()  server.py:211
  → validate_proof_verify_request()       proof_service.py
  → verify_with_runner()                  proof_service.py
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
| Resource/Budget Allocation | `coordinator.py:388 consume` | Coordinator SQLite | YES | `test_online_coordinator.py`, `test_online_coordinator_adversarial.py` |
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
| Consumed Budget | YES | `budget_meta.global_used_count`、`leases.used_count`（`coordinator.py:112,134`）；E1 侧 `u_old/u_new`（`e1_runtime.py:168-175`） | `consume()` 单事务 +1；E1 按 cost 加权 | SQLite / receipt / 证明 witness |
| Available Budget | PARTIAL | 无独立字段；D9 由 `global_quota_limit - global_used_count` 隐含（`coordinator.py:455-456`），E1 由 `slack = Q - u_new`（`e1_runtime.py:176`）隐含 | 派生计算 | 否（派生） |
| Allocation | PARTIAL | D9 `operations` 表（`operation_id`、binding、sequence、counts，`coordinator.py:144-156`）是消费记录；契约 `AllocationRecord`（DATA_MODEL §9）有 `reserved/committed/released/status` 但无实现 | Coordinator | SQLite（operations） |
| Release | **GAP** | D9 无退款/回收：`docs/D9.1` §11 “No ... refunds or quota reclamation”；DATA_MODEL 契约有 `released`/`RELEASED`/`RECLAIMED` 但无实现 | — | — |

补充：E1 侧有“charged-but-uncommitted”失败态与 `get_operation` 幂等恢复（`e1_runtime.py:18-23, 261-285`），但这不是通用 Release，而是特定于 D11 提交的恢复语义。

---

## 6. Five Security Invariants

### 6.1 Budget Conservation
- **目标语义**：`B_available + B_reserved + B_consumed = B_total`。
- **实现依据**：`coordinator.py:522-582 assert_invariants()` 校验 `SUM(leases.used_count) == global_used_count == COUNT(operations) == COUNT(receipts)`、`next_global_sequence == used+1`、receipt 签名一致、sequence 连续，且 `used <= global_quota_limit`（第 567-573 行）；启动时 fail-closed（第 70-85 行）。
- **状态**：**PARTIAL**（D9 语境）。`reserved` 维度在 D9 不存在（`grants.py:28`），因此完整三段守恒无法在该模型中表达；跨 D9/E1/Proof 的统一守恒为 GAP。
- **理由**：有强守恒证据但只对“已用=全局计数=操作数=收据数”这一段成立。

### 6.2 No Over-allocation
- **实现依据**：`consume()` 在 `BEGIN IMMEDIATE` 内检查 `used_count >= quota_limit`（`coordinator.py:452`）与 `global_used >= global_quota_limit`（第 455-456），用带条件的 CAS 更新 `UPDATE leases SET used_count=? WHERE lease_id=? AND used_count=?`（第 478-480，`changed != 1` 即抛 `CoordinatorIndeterminate`）。E1 侧 `u_new > MAX_UINT32 or slack < 0` 拒绝（`e1_runtime.py:177-178`）。
- **并发行为**：事务序列化 + CAS 保证两个 Gateway 争抢最后一个 unit 只有一个成功。
- **测试**：`test_two_gateways_racing_for_final_global_unit_only_one_commits`、`test_independent_gateway_processes_share_one_authoritative_final_unit`、`test_overlapping_lease_caps_are_allowed_without_reservations`、`test_per_lease_cap_is_enforced_without_extra_global_charge`。
- **状态**：**PASS**（D9 与 E1 各自范围内）。注意：PASS 仅表示已有实现与回归测试证据，不代表形式化证明。

### 6.3 Atomic Allocation
- **实现依据**：`consume()` 整个检查—递增—写 operations—写 receipts 在一个 `BEGIN IMMEDIATE`/commit 内（第 409-500 行），commit 是线性化点；异常即 rollback（第 497-500）。崩溃在 commit 前无部分使用（D9.1 §4）。
- **失败场景**：`test_coordinator_process_termination_inside_transaction_rolls_back_then_retry_commits_once`、`test_startup_fails_closed_on_ledger_invariant_corruption`。
- **跨 store 边界**：`execution_store.py:55-76` 明确写事务只在自身库，Journal 是独立 store，“no cross-store atomicity”（第 61-63 行）——这是**已知且显式声明的限制**，不能声称跨 Journal/ExecutionStore 原子。
- **状态**：**PASS**（单 store 内）/ **GAP**（跨 store）。

### 6.4 Idempotency
- **实现依据**：`consume()` 先查 `operations[operation_id]`（第 414-430），精确重放返回同一 receipt；绑定 tuple（gateway/lease/grant/execution/request digest）不一致则 `OperationBindingConflict`。`adapter.consume_for_grant()` 先查本地签名验证的缓存（`adapter.py:302-315`）。Web 域另有 `Idempotency-Key`（`server.py:219-223`、`web/store.py` idempotency_records）。
- **测试**：`test_exact_duplicate_http_requests_return_same_signed_receipt`、`test_operation_id_cannot_be_rebound_across_gateway_or_lease`、`test_same_operation_id_from_two_os_processes_returns_one_exact_receipt`、`test_lost_http_response_after_commit_retries_exact_stored_receipt`、`test_delayed_first_response_can_arrive_after_later_sequence`。
- **状态**：**PASS**（D9 消费路径）。

### 6.5 Failure Recovery
- **实现依据**：transport timeout/5xx 视为 unknown outcome 而非拒绝（D9.1 §7）；本地 receipt 缓存可作恢复证据但不能独立消费（`adapter.py:326-329`、D9.1 §7）；重启后精确重放（`test_coordinator_restart_preserves_operation_and_exact_receipt`）；E1 侧 indeterminate 提交走 `get_operation` 幂等查询（`e1_runtime.py:18-28`）。
- **测试**：`test_service_unavailable_is_unknown_outcome_not_a_local_fallback`、`test_coordinator_restart_preserves_operation_and_exact_receipt`、`test_lost_http_response_after_commit_retries_exact_stored_receipt`、`test_expiry_is_rechecked_at_admission_boundary_inside_transaction`、`test_startup_fails_closed_on_ledger_invariant_corruption`。
- **Release 缺失**：失败/超时不释放预算——D9 明确无 refund/reclamation（D9.1 §11）；E1 有 charged-but-uncommitted 显式失败态但不退款（`e1_runtime.py:22-23`）。
- **状态**：**PARTIAL**（恢复机制充分，但“不重复释放/失败回收”维度 GAP）。

### 6.6 汇总
| 不变量 | 状态 | 范围 |
|---|---|---|
| Budget Conservation | PARTIAL | D9 已用守恒有据；reserved 维度与跨链守恒 GAP |
| No Over-allocation | PASS | D9 与 E1 各自范围 |
| Atomic Allocation | PASS / GAP | 单 store PASS；跨 Journal/ExecutionStore GAP（显式声明） |
| Idempotency | PASS | D9 消费与 Web 域 |
| Failure Recovery | PARTIAL | 恢复有据；Release/回收 GAP |

---

## 7. Concurrency and Persistence Analysis

- **Coordinator**：单权威 SQLite WAL（`coordinator.py:87-101`），`busy_timeout=30000`、`synchronous=FULL`、`foreign_keys=ON`；写操作 `BEGIN IMMEDIATE` 串行化。数据库只在 Coordinator 主机本地（D9.1 §8）。
- **ExecutionStore**：`write_transaction()` 持有 `BEGIN IMMEDIATE` 跨 dedup/Journal INTENT/dispatch/RESULT（第 55-76 行），是 A1 共享-store 序列化边界；不承诺跨 store 原子。
- **Journal**：`append()` 在单事务内完成 seq 分配、链接、entry 写入、checkpoint 写入（`journal.py:246-275`），保证 gap-free 全局 seq；同样只在 Journal 库内。
- **Adversarial 证据**：`tests/test_online_coordinator_adversarial.py` 覆盖跨 OS 进程竞争、提交点内进程终止、consume/revoke 竞态、延迟/乱序响应、启动 corruption fail-closed、配置漂移 fail-closed 等。
- **明确不做**：无复制 Coordinator、leader election、共识、HA、多区域（D9.1 §11）。

---

## 8. Candidate Designs

### 方案 A — 在 D9 Coordinator 内扩展为统一 Resource/Allocation 服务
- **状态持有人**：现有 `OnlineBudgetCoordinator` 的 SQLite，新增 `allocations` 表（`reserved`/`committed`/`released`/`status`/`operation_id` 绑定），与 `operations`/`receipts` 同事务。
- **转换**：`PENDING → RESERVED → COMMITTED → RELEASED/RECLAIMED`；reserve 在 `BEGIN IMMEDIATE` 内做额度检查并登记，commit/release 由同一 `operation_id` 绑定推进；失败超时按显式 release 记录处理（不做隐式退款）。
- **并发边界**：Coordinator 单 store 事务内，复用既有 CAS 与幂等。
- **Proof Outcome 接入**：`POST /proofs/verify` 结果需先持久化（proof outcome 记录），Coordinator 在 reserve 前校验该 `operation_id` 对应的 outcome 为 `VALID`；`PROOF_INVALID`/`ROOT_UNTRUSTED` 拒绝分配。
- **Executor/Journal**：`consume_for_grant` 改为返回 allocation commit receipt；Journal append 仍独立，显式声明无跨 store 原子。
- **优点**：复用已验证的事务/幂等/不变量/测试；改动集中；信任边界清晰。
- **缺点**：单点 Coordinator；D9 与 E1 加权模型的统一仍需决策；引入 proof 状态持久化是新增攻击面。

### 方案 B — 新建独立 Allocation Core，D9 与 E1 作为后端适配器
- **状态持有人**：新 `AllocationCore` + 独立 SQLite；D9 Coordinator 退化为一种消费后端，E1 metering/attestation 为另一种。
- **转换**：统一 `AllocationRecord` 状态机，按后端 cost 语义（固定 1 或加权 cost）记账。
- **并发边界**：Allocation Core 自身事务；跨 D9/E1/Core 为多 store，无原子性（需补偿/对账）。
- **Proof Outcome 接入**：Core 作为 proof 与 allocation 的唯一汇合点。
- **优点**：能统一 D9 与 E1 两套模型；契约层 `AllocationRecord` 直接落地。
- **缺点**：多 store 一致性复杂；新增组件信任边界与测试成本大；短期难以复用现有不变量测试。

### 推荐：方案 A（分期），以方案 B 为长期方向
理由：B2-3.1 目标是“最小可行实现 + 尽快进入核心”。D9 已有经测试验证的原子消费、幂等、守恒校验与 fail-closed，在其内扩展 allocation 状态机的风险与改动最小。E1 与 D9 的统一属于跨层设计问题，宜在 B2-3.4/3.5 以适配器方式收敛。

**宿主约束 vs 密码学约束边界**：额度计数、预留/释放状态机、proof-outcome 门控应留在宿主（Coordinator）内，用事务与签名 receipt 保证；E1 的 `Q/u/slack` 与 R_auth/B318 证明适合承载“加权消耗未超限”的可验证声明（`e1_runtime.py:159-191`、`DATA_MODEL.md` §9 allocation_state_commitment），但不能替代宿主状态机的并发与恢复语义。

---

## 9. Recommended B2-3.1 Scope

1. 在 `coordinator.py` 增加 `allocations` 表与状态机字段（对齐 DATA_MODEL §9 的 `reserved/committed/released/status`），与 `operations`/`receipts` 同事务。
2. 新增 `POST /v1/allocation/reserve` 与 `POST /v1/allocation/commit`、`/release`，复用 `operation_id` 幂等绑定与 Gateway 认证。
3. 定义 proof-outcome 门控的最小协议：持久化 `ProofVerifyOutcome` 记录并以 `operation_id` 关联；reserve 前强制 `VALID` 校验；明确 `PROOF_INVALID`/`ROOT_UNTRUSTED` 的拒绝路径。
4. 为守恒式引入 `reserved` 维度：`assert_invariants()` 扩展为 `SUM(reserved) + global_used <= global_quota_limit` 与 allocation 状态计数一致性。
5. 补定向测试：并发 reserve 争抢最后额度、重复 reserve 幂等、失败/超时 release 不重复、proof outcome 门控拒绝、跨 store 边界的显式文档化。
6. 暂不接 E1 加权 cost 与 Rust 证明链；留给 B2-3.4/3.5。

---

## 10. Risks and Unknowns

- **Proof Outcome 持久化不存在**：当前 `/proofs/verify` 无状态（`server.py:211-217`）；B2-3.1 若做门控需新建存储，属于新增信任边界。
- **Web↔Coordinator 未连通**：`web/server.py:497-498` 明示 D9 未代理；门控需要跨服务调用或共享状态设计。
- **跨 store 原子性缺失**：Journal 与 ExecutionStore 无跨库原子（`execution_store.py:61-63`），不可声称分配—审计整体原子。
- **Release/回收未定义**：D9 无 refund/reclamation（D9.1 §11）；失败语义需新增且避免重复释放。
- **双预算模型未统一**：D9 固定 +1 与 E1 加权 cost 的关系未知；推荐分期但需尽早决策长期口径。
- **真实 Rust E2E BLOCKED**：`BLOCKED_RETRY_EXHAUSTED`（`.rcgu.o` os error 5，独立 CARGO_TARGET_DIR 重试仍失败，句柄占用 UNKNOWN）；本文不据此推断代码错误。
- **测试 ≠ 形式化安全**：以上 PASS 仅表示已有实现与回归测试证据。

---

## 11. Source and Test Evidence

- `src/online_budget/coordinator.py:26,70,103,388,409-500,522-582` — Coordinator 类、fail-closed、schema、consume 事务、不变量。
- `src/online_budget/grants.py:25-28` — `quota_limit` 非预留份额语义。
- `src/online_budget/agent_runtime.py:32-98` — 真实主调用链，预算先于执行。
- `src/online_budget/adapter.py:293-339` — 缓存优先消费、receipt 链。
- `src/online_budget/http_api.py:135-159` — Coordinator HTTP 端点。
- `src/online_budget/executor.py:242-266,384` — admission 校验 BudgetReceipt。
- `src/online_budget/metering.py:404-419,425-442` — `compute_cost` 与 `BudgetScope`。
- `src/online_budget/e1_runtime.py:1-28,159-191,261-285` — 双预算编排、cost 加权 witness、恢复语义。
- `src/online_budget/execution_store.py:55-76,140-171` — A1 写锁与执行一次。
- `src/online_budget/journal.py:246-275` — 单事务 append + checkpoint。
- `web/server.py:211-217,495-521` — Proof 端点无状态、D9 未代理。
- `web/spec/DATA_MODEL.md:226-239,282-288` — `AllocationRecord` 契约字段（无实现）。
- `tests/test_online_coordinator.py`、`tests/test_online_coordinator_adversarial.py`、`tests/test_metering.py`、`tests/test_executor_authorization.py` — 关键回归测试。
- `docs/D9.1_SINGLE_NODE_COORDINATOR_IMPLEMENTATION.md:§4,§5,§7,§8,§11` — 设计说明（参考口径）。
