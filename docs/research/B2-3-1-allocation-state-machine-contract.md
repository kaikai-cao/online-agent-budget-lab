# B2-3.1-A — Allocation Semantics & State Machine Contract

**阶段类型**：契约冻结（只做设计与文档，不实现、不改生产代码）
**仓库**：`kaikai-cao/online-agent-budget-lab`
**发布仓库**：`D:\Research\_publish\online-agent-budget-lab`（GIT-ENV-01 完整性验收通过；普通工作副本 + 独立分支，未建 Worktree）
**BASE**：`8f95a6212690e4fed5fa1957583fec9e5d06388c`（B2-3.0-R2 报告提交）
**上游报告**：`docs/research/B2-3-0-resource-allocation-contract.md`（同一 BASE 树）
**目标分支**：`p2-5-1-c-2-b2-3-1-a-allocation-contract`
**证据口径**：设计以 BASE 树真实源码为依据（`coordinator.py` / `errors.py` / `http_api.py` / `client.py` / `adapter.py` / `DATA_MODEL.md`）；凡本阶段新增的机制均为**候选设计**，标 `DESIGN` / `PROPOSED`，不声称已实现。不把测试通过等同于安全证明。

> **一句话范围**：冻结"轻量 Hybrid"——**预算消费沿用 Admission-based（不改 D9/E1）**，另建**独立的 Allocation 容量状态机**；两者分账、分状态字段、分事务语义。本文只定规则，不写代码。

---

## 1. 计费语义冻结（FROZEN）

### 1.1 五场景规则表（任务包给定，本文逐条落到源码语义）

| 场景 | 预算消费（Budget Consumption，第一层） | 资源分配（Allocation，第二层） | 设计依据 |
|---|---|---|---|
| 执行准入成功 | **立即消费**（Admission-based，`consume()` 在 dispatch 前 commit） | **建立 RESERVED**（`DESIGN`：在准入链路内新增 reserve 调用，与 consume 分账） | `agent_runtime.py:86-90` 注释 “Budget admission commits before any tool dispatch”；`coordinator.py:495` commit |
| 执行成功，分配确认 | **不重复扣费**（同 `operation_id` 幂等返回既有 receipt） | **RESERVED → COMMITTED**（唯一一次状态推进，同 `operation_id` 幂等） | `coordinator.py:414-430` 幂等；`adapter.py:302-315` 缓存 |
| 执行前明确失败，未发生分配 | **不退款准入费用**（无 refund 路径） | **RESERVED → RELEASED**（明确失败 + 从未 dispatch，允许显式释放） | D9.1 §11:192 “No ... refunds or quota reclamation”；`src/online_budget` 无 refund/unconsume |
| 执行失败，但可能已分配资源 | **不退款** | **保留 RESERVED，等待核实**（不得自动释放） | §7 场景 C；`DESIGN` |
| 执行结果未知或超时 | **不退款** | **不允许直接释放**（保留占用直到可靠结果或受控恢复） | `client.py:34-35,70-84` 5xx/transport = unknown outcome；D9.1 §7 |

### 1.2 三条核心原则（FROZEN）

1. **预算消费按 Admission-based 执行**：保持 `agent_runtime.py:82-94` 现有行为——`prepare_tool_call` → `consume_for_grant`（commit）→ `execute`。不改 D9 固定 `+1` 语义（`coordinator.py:458-459`）。
2. **资源分配独立 Reserve / Commit / Release**：预留不等于消费。Allocation 容量账与 Budget 消费账是两套独立计数。
3. **不确定结果不得自动释放**：timeout / 5xx / transport 失败一律视为 unknown（`client.py:34-35`），保留 RESERVED，禁止隐式 RELEASED；否则出现"资源实际已占用、账面却恢复可用"的双花窗口。

### 1.3 三个概念不得共用一个状态字段（FROZEN）

| 概念 | 定义 | 当前实现 | 本阶段处理 |
|---|---|---|---|
| **Budget Consumption** | 已经发生的预算消费（额度被扣减） | 已实现：`leases.used_count` / `budget_meta.global_used_count`（`coordinator.py:112,134`） | 不改，保持 Admission-based |
| **Allocation Reservation** | 暂时占用的**分配容量**（尚未最终生效） | `GAP`：无 Reserved 状态（`B2-3-0-R2 §6.2`） | `DESIGN`：新增独立字段/表 |
| **Allocation Commitment** | 正式生效且**仍占用分配容量**的分配 | `GAP`：无状态机 | `DESIGN`：新增独立字段/表 |

明确：`Reserved` 与 `Committed` **都不等于** `used_count`；`RELEASED` 释放的是分配容量，不是预算退款。

### 1.4 守恒关系（FROZEN）

\\[
Total_{scope} = Available_{scope} + Reserved_{scope} + Committed_{scope}
\\]

- `Total`：该 Allocation Scope 的固定容量（初始化后不可变；类比 `budget_meta.global_quota_limit`，`coordinator.py:111`）。
- `Available`：当前可分配容量 = `Total - Reserved - Committed`。
- `Reserved`：已预留未最终提交的容量。
- `Committed`：已提交且**仍占用**容量的分配（不是已释放资源）。
- `Released` 不计入等式右端——释放即从 Reserved/Committed 移出、回到 Available。
- **不是** `B_available + B_reserved + B_consumed = B_total`（那是 R2 §6.3 预算守恒，含 `consumed`）；Allocation 守恒只针对独立容量，避免与预算账混同。

---

## 2. Allocation 状态定义与状态转换图

### 2.1 三核心状态（冻结）+ 一恢复态（论证后新增）

| 状态 | 语义 | 容量计入 | 终态? | 依据 |
|---|---|---|---|---|
| `RESERVED` | 容量已预留，等待执行结果 | 计入 Reserved | 否 | 任务包 §4；`DATA_MODEL.md:239` status 枚举含 `RESERVED` |
| `COMMITTED` | 分配已确认生效，仍占用容量 | 计入 Committed | 否 | 任务包 §1/§4；`DATA_MODEL.md:239` 含 `COMMITTED` |
| `RELEASED` | 分配已释放，容量回到 Available | 不计入 | **是** | 任务包 §4；`DATA_MODEL.md:239` 含 `RELEASED` |
| `RECLAIMED`（`DESIGN`，论证见 2.3） | 结果未知/进程崩溃后经**受控恢复**回收的容量 | 不计入 | **是** | `DATA_MODEL.md:239` 契约枚举已含 `RECLAIMED`；任务包 §4 允许额外状态但须给必要性 |

### 2.2 状态转换图

```
                    ┌──────────────────────────────────────────┐
                    │                                          │
   reserve()        │  commit()                 release()      │ release()/reclaim()
  ┌─────────┐       │  ┌───────────┐              ┌──────────┐ │
  │ (none)  │───────┼─▶│ RESERVED  │─────────────▶│COMMITTED │─┼──▶ (终态可用)
  └─────────┘       │  └─────┬─────┘              └────┬─────┘ │
                    │        │                         │       │
                    │        │ release()               │       │
                    │        │ (明确失败/未 dispatch)   │       │
                    │        ▼                         │       │
                    │  ┌───────────┐                   │       │
                    │  │ RELEASED  │◀──────────────────┘       │
                    │  │ (终态)    │   release() 允许 COMMITTED │
                    │  └───────────┘   → RELEASED（见 2.4）     │
                    │                                          │
                    │  ┌────────────┐                          │
                    │  │ RECLAIMED  │◀── 受控恢复（仅结果未知后）│
                    │  │ (终态)     │                          │
                    │  └────────────┘                          │
                    └──────────────────────────────────────────┘

  禁止：RELEASED/RECLAIMED → 任何状态（终态不可变）
  禁止：RESERVED --自动--> RELEASED（结果未知时不得自动释放）
```

### 2.3 `RECLAIMED` 必要性证明（`DESIGN`，非为复杂而加）

- **事实依据**：`DATA_MODEL.md:239` 的 `status` 枚举已包含 `RECLAIMED`，契约层先于实现存在；若三状态不含它，B2-3.1-B 落地时会与 DATA_MODEL 不一致。
- **恢复语义依据**：任务包 §4/§7 要求"结果未知不得自动释放，保留占用直到可靠结果或受控恢复"。若只有 `RELEASED`，则受控恢复回收与正常失败释放会写入同一终态，**无法区分"确定失败而释放"与"不确定后人工/受控回收"**，审计与不变量追溯丢失原因。
- **状态转换证明**：`RECLAIMED` 只能由 RESERVED（或 COMMITTED）经**带授权与原因码的显式 reclaim 操作**进入，不能由自动路径进入；进入后不可再变。它释放容量（计入 Available），但保留审计差异。
- **结论**：`RECLAIMED` 是区分"确定失败释放"与"不确定受控回收"的**最小必要**第四态，不引入更多状态。

### 2.4 转换前置条件表（FROZEN）

| 转换 | 前置条件 | 容量影响 | 幂等/冲突 |
|---|---|---|---|
| `(none) → RESERVED` | ① 合法 Gateway envelope（`auth.py:33-59`）；② Scope 存在且 `Available >= amount`；③ `operation_id` 未绑定其他 allocation；④ 参数绑定一致 | `Reserved += amount`，`Available -= amount` | 同 `operation_id`+相同参数 → 返回既有记录；不同参数 → `OPERATION_BINDING_CONFLICT`（409，类比 `errors.py:44-46`） |
| `RESERVED → COMMITTED` | ① 状态仍为 RESERVED；② 执行结果**确定成功**（非 unknown）；③ 调用者 `operation_id` 与 reserve 时一致 | `Reserved -= amount`，`Committed += amount`（总量不变） | 重复 commit → 返回既有 COMMITTED 记录，不二次推进 |
| `RESERVED → RELEASED` | ① 状态仍为 RESERVED；② **明确**失败且未 dispatch；③ 显式 release 调用（非自动） | `Reserved -= amount`，`Available += amount` | 重复 release → 返回既有 RELEASED 记录，不二次释放 |
| `COMMITTED → RELEASED` | ① 状态仍为 COMMITTED；② 显式 release 且有撤销/回滚依据；③ 授权主体为控制面（非普通 Gateway） | `Committed -= amount`，`Available += amount` | 重复 release → 幂等返回 |
| `RESERVED/COMMITTED → RECLAIMED` | ① 结果 unknown 或 Coordinator 进程崩溃后；② 经**受控恢复流程**（带授权+原因码）；③ 不得自动触发 | 同 release（释放容量） | 重复 reclaim → 幂等返回 |
| 任何 → 非法转换 | 状态不匹配 / 参数绑定冲突 | 无 | 抛 `INVALID_STATE_TRANSITION`（`DESIGN`，409）或 `OPERATION_BINDING_CONFLICT`（409） |

明确回答任务包 §4 的六问：
- **谁能创建 RESERVED**：经认证的 Gateway，在准入链路内（第一层 consume 成功后）；`DESIGN` 不限定必须用同一 HTTP 请求，但必须同一 `operation_id`。
- **RESERVED → COMMITTED 条件**：收到确定成功结果且 `operation_id` 一致。
- **RESERVED → RELEASED 条件**：明确失败且未 dispatch，**显式**调用；结果未知时禁止。
- **COMMITTED → RELEASED**：允许，但需控制面授权与撤销依据（§2.4）。
- **RELEASED 是否终态**：是；`RECLAIMED` 同为终态。
- **重复/非法处理**：重复幂等返回；非法转换 409 拒绝，状态不变。

---

## 3. 守恒公式覆盖全部合法转换（FROZEN）

基于 `Total = Available + Reserved + Committed`，逐转换列守恒影响：

| 转换 | Available | Reserved | Committed | 守恒校验 |
|---|---|---|---|---|
| reserve（amount=a） | `-a` | `+a` | 0 | 总和不变 = Total |
| RESERVED→COMMITTED | 0 | `-a` | `+a` | 总和不变 |
| RESERVED→RELEASED | `+a` | `-a` | 0 | 总和不变 |
| COMMITTED→RELEASED | `+a` | 0 | `-a` | 总和不变 |
| →RECLAIMED | `+a` | `-a` 或 0 | 0 或 `-a` | 总和不变 |
| 容量不足 reserve | 0 | 0 | 0 | 拒绝，不变（`Available < a` → 409） |
| 非法状态转换 | 0 | 0 | 0 | 拒绝，不变 |
| 进程崩溃（事务内） | 0 | 0 | 0 | rollback，不变 |
| 重复 reserve/commit/release | 0 | 0 | 0 | 幂等返回，不变 |

不变量（`DESIGN`，类比 `coordinator.py:522-582 assert_invariants()`）：
- `I1`：`Available = Total - SUM(active RESERVED.amount) - SUM(active COMMITTED.amount)`，恒 >= 0。
- `I2`：`COUNT(active allocations by operation_id) <= 1`（同一 operation 只一条活动记录）。
- `I3`：终态（RELEASED/RECLAIMED）记录不再参与守恒，但保留审计与 `operation_id` 绑定。
- `I4`：启动 fail-closed——若 `I1`/`I2` 破坏，标记 scope `INDETERMINATE`（类比 `coordinator.py:423-426,574-579`），拒绝新 reserve。
- **禁止**：用 `used_count`（`coordinator.py:134`）代替上述任何一项；两套账互不相抵。

---

## 4. 并发 reserve 方案（基于现有 Coordinator SQLite 事务）

### 4.1 复用已验证的事务边界

`consume()` 已证明的模式（`coordinator.py:409-500`）：
- `BEGIN IMMEDIATE`（410）串行化写事务；
- 检查在事务内（ready/gateway/额度 412-456）；
- CAS 更新 `UPDATE ... WHERE used_count=?`，`changed != 1` → `CoordinatorIndeterminate`（478-481）；
- 同事务写 operations + receipts（484-494），`commit`（495），异常 `rollback`（497-500）。

### 4.2 reserve 的 `DESIGN` 事务边界

```
BEGIN IMMEDIATE
  1. _assert_ready / _assert_gateway_allowed           # 复用 412-413
  2. 查 allocations[operation_id]（幂等入口）           # 复用 414-430
       ├─ 存在且绑定一致 → commit + 返回既有记录（幂等）
       └─ 存在但绑定冲突 → rollback + OPERATION_BINDING_CONFLICT(409)
  3. 读 scope capacity 行（Total/Reserved/Committed）
  4. 容量检查：Available = Total - Reserved - Committed >= amount
       不足 → rollback + ALLOCATION_CAPACITY_EXHAUSTED(409, DESIGN)
  5. CAS 更新容量：
       UPDATE allocation_scopes
          SET reserved = reserved + a
        WHERE scope_id = ? AND (total - reserved - committed) >= a
       changed != 1 → rollback + CoordinatorIndeterminate(503)
  6. 写 allocations 记录（RESERVED，version=1，绑定 tuple）
  7. commit
```

### 4.3 争抢最后一个容量单位

- 两个 Gateway 同时 reserve 最后 1 单位：`BEGIN IMMEDIATE` 串行化 → 第一个 commit 后第二个进入，其步骤 4/5 的 `Available >= amount` 与 CAS 条件同时失败 → 409 拒绝。
- 与既有 `test_two_gateways_racing_for_final_global_unit_only_one_commits` 的语义一致（该测试针对预算，本设计为 Allocation 同类机制）。
- **保证范围**：单 Coordinator SQLite store 内可保证；跨服务（Coordinator ↔ Web Gateway ↔ Executor）无分布式事务，不在本阶段（§9）。

### 4.4 operation_id 唯一性与作用域（`DESIGN`）

- 作用域：`(scope_id, operation_id)` 复合唯一（不同于预算的全局 `operation_id` PRIMARY KEY，`coordinator.py:145`）。
- 绑定 tuple（类比 `coordinator.py:415`）：`(gateway_id, scope_id, operation_id, amount, resource_snapshot_digest, request_digest)`；重复请求须完全一致，否则 `OPERATION_BINDING_CONFLICT`。
- 幂等键：REST 层可复用 `Idempotency-Key`（`web/server.py:219-223`），但**权威幂等以 `(scope_id, operation_id)` 为准**，Header 只作传输层别名。

---

## 5. 幂等语义（FROZEN）

| 操作 | 相同 `operation_id`+相同参数 | 相同 `operation_id`+不同参数 | 不同 `operation_id` |
|---|---|---|---|
| reserve | 返回既有记录（不二次占用容量） | `OPERATION_BINDING_CONFLICT` 409 | 正常新建（受容量约束） |
| commit | 返回既有 COMMITTED 记录（不二次推进） | `OPERATION_BINDING_CONFLICT` 409 | 404（无对应 RESERVED） |
| release | 返回既有终态记录（不二次释放） | `OPERATION_BINDING_CONFLICT` 409 | 404 |
| get | 返回记录 | 不适用 | 404 |

- 幂等返回的是**同一份持久化记录**（含 `status` 与 `version`），不是重新计算（参照 `coordinator.py:427-430` 返回原 receipt）。
- 终态幂等：`RELEASED`/`RECLAIMED` 上重复 commit/release 幂等返回，不改状态（终态不可变）。
- 冲突分类沿用 `errors.py`：`OperationBindingConflict` = 409（44-46）；`CoordinatorIndeterminate` = 503（49-51）。

---

## 6. 失败恢复矩阵（FROZEN）

按任务包 §7 的 A–E 分类：

| 场景 | 状态 | 保留容量? | 允许释放? | 允许重试? | 恢复策略 |
|---|---|---|---|---|---|
| **A. Reserve 前失败**（签名无效/容量不足/绑定冲突） | 无记录（未创建） | 否 | 不适用 | 是（修正后同 `operation_id`） | rollback 无副作用；错误码按 §8 |
| **B. Reserve 后、dispatch 前失败**（明确失败，未 dispatch） | `RESERVED` | 是（直到 release） | **是，显式 release** | 可重试执行（同 `operation_id` 幂等） | 调用 release → `RELEASED`，容量归还；预算准入费不退款 |
| **C. Dispatch 后明确执行失败**（可能已分配资源） | `RESERVED`（保留） | **是** | **否（不得自动）** | 可核实后走受控流程 | 保留占用；人工/受控确认无资源占用后才可 `RELEASED`/`RECLAIMED` |
| **D. Dispatch 后结果未知/超时** | `RESERVED`（保留） | **是** | **否** | 是（同 `operation_id` 查询/重试） | 按 unknown outcome 处理（`client.py:34-35,70-84`）；`get allocation` 查权威状态；不得因 timeout 判定失败 |
| **E. Commit/release 重复或进程崩溃** | 视 commit 是否跨越 commit 点 | 视情况 | 视情况 | 是（同 `operation_id` 幂等查询） | 事务内崩溃 → rollback 仍 RESERVED；commit 后崩溃 → 记录已持久化，重试幂等返回；用 `get allocation` 判定，不猜测 |

- **timeout ≠ 确定失败**（FROZEN）：任何 timeout/5xx/transport 失败都不得触发自动 release（§1.2 原则 3）。
- 崩溃边界：与 `coordinator.py:497-500`（rollback）和 `test_coordinator_process_termination_inside_transaction_rolls_back_then_retry_commits_once` 同类语义。
- 恢复过程不退款预算（D9.1 §11:192）。

---

## 7. SQLite 事务设计（`DESIGN`，仅候选）

### 7.1 候选 schema（对齐 `DATA_MODEL.md:226-239`；本阶段不建表）

```
allocation_scopes(
  scope_id TEXT PRIMARY KEY,
  total INTEGER NOT NULL CHECK(total > 0),
  reserved INTEGER NOT NULL DEFAULT 0 CHECK(reserved >= 0),
  committed INTEGER NOT NULL DEFAULT 0 CHECK(committed >= 0),
  CHECK(reserved + committed <= total)
)
allocations(
  allocation_id TEXT PRIMARY KEY,              -- 对应 DATA_MODEL.id
  operation_id TEXT NOT NULL,
  scope_id TEXT NOT NULL,
  gateway_id TEXT NOT NULL,
  amount INTEGER NOT NULL CHECK(amount > 0),
  state TEXT NOT NULL CHECK(state IN ('RESERVED','COMMITTED','RELEASED','RECLAIMED')),
  version INTEGER NOT NULL DEFAULT 1,          -- DATA_MODEL.version / CAS
  reserved INTEGER NOT NULL DEFAULT 0,         -- DATA_MODEL 三计数
  committed INTEGER NOT NULL DEFAULT 0,
  released INTEGER NOT NULL DEFAULT 0,
  allocation_state_commitment TEXT,            -- DATA_MODEL 字段；不接入 proof
  request_digest TEXT NOT NULL,
  resource_snapshot_digest TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  UNIQUE(scope_id, operation_id),
  FOREIGN KEY(scope_id) REFERENCES allocation_scopes(scope_id)
)
```
- 与现有 `coordinator.py:103-173` 的 6 张表**并列新增**，不改动既有表。
- `DATA_MODEL.md` 的 `allocation_state_commitment` / `version` / 三计数直接对齐，避免 B2-3.1-B 与契约漂移。
- CAS 由 `version` + `state` 条件实现（`UPDATE ... WHERE allocation_id=? AND version=? AND state=?`），`changed != 1` → 冲突/不确定。

### 7.2 事务边界（与 §4.2 一致）

- reserve / commit / release / reclaim **各自单事务**，`BEGIN IMMEDIATE`；容量检查与状态写入同事务；异常 rollback（类比 `coordinator.py:497-500`）。
- 同步参数：`synchronous=FULL`、`busy_timeout=30000`、`foreign_keys=ON`（复用 `coordinator.py:87-93`）。
- 不承诺与 Journal / ExecutionStore 跨库原子（`execution_store.py:61-63` 显式声明限制）。

### 7.3 不变量校验（候选 `assert_allocation_invariants()`）

- 复用 `assert_invariants()` 的 fail-closed 风格（`coordinator.py:522-582`）：校验每个 scope 的 `Available = Total - Reserved - Committed >= 0`、活动记录数 <= 2、`state` 与三计数一致、终态记录不再计入容量；破坏则 scope `INDETERMINATE`，拒绝新 reserve。

---

## 8. API 与数据模型（候选，不实现）

### 8.1 接口候选（Coordinator HTTP 风格，参照 `http_api.py`）

| 接口 | 方法/路径候选 | 输入要点 | 成功响应 | 错误分类 |
|---|---|---|---|---|
| reserve | `POST /v1/allocation/reserve` | `scope_id`、`operation_id`、`amount`、`resource_snapshot_digest`、`request_digest` | `AllocationRecord` 快照（RESERVED、version） | 400 BAD_REQUEST / 401 GATEWAY_UNAUTHENTICATED / 403 GRANT_INVALID / 409 ALLOCATION_CAPACITY_EXHAUSTED / 409 OPERATION_BINDING_CONFLICT / 503 COORDINATOR_INDETERMINATE |
| commit | `POST /v1/allocation/commit` | `allocation_id`/`operation_id`、`version`（CAS）、结果确定成功标志 | `AllocationRecord`（COMMITTED） | 409 INVALID_STATE_TRANSITION / 409 OPERATION_BINDING_CONFLICT / 404 NOT_FOUND |
| release | `POST /v1/allocation/release` | 同上 + 原因码（明确失败/撤销） | `AllocationRecord`（RELEASED） | 409 INVALID_STATE_TRANSITION / 403（COMMITTED→RELEASED 需控制面授权） |
| reclaim | `POST /v1/allocation/reclaim`（`DESIGN`） | 同上 + 授权凭据 + 原因码 | `AllocationRecord`（RECLAIMED） | 403 未授权 / 409 非法转换 |
| get | `POST /v1/allocation/lookup`（仿 `/v1/budget/lookup`，`http_api.py:156-158`） | `allocation_id` 或 `operation_id` | `{found, record}` | 404 NOT_FOUND |

### 8.2 认证与错误映射

- 所有写接口强制 Gateway envelope 签名（`auth.py:11-59`），签名绑定 `method/path/payload`；`method`/`path` 不匹配即 401（`auth.py:46-47`）。
- 错误码沿用 `errors.py`（401/403/404/409/503）+ 新增 `DESIGN` 码：`ALLOCATION_CAPACITY_EXHAUSTED`(409)、`INVALID_STATE_TRANSITION`(409)。HTTP 映射仿 `http_api.py:126-133`。
- 未知/5xx 响应客户端按 `CoordinatorUnavailable`（`client.py:34-35,70-84`）= unknown outcome 处理，不自动 release。
- **不提前接入 Proof Outcome**：`allocation_state_commitment` 只是 DATA_MODEL 对齐字段，reserve/commit 不校验、不消费 proof 结果（B2-3.4 范畴）。

### 8.3 数据模型字段（候选，对齐 DATA_MODEL §9）

`id`/`operation_id`/`scope_id`/`amount`/`state`/`version`/三计数/`created_at`/`updated_at`/`allocation_state_commitment`/幂等键/资源快照 digest——与 §7.1 表一一对应；本阶段只定字段语义，不改 `web/spec/DATA_MODEL.md`。

---

## 9. 安全不变量（FROZEN，验收用）

1. **守恒**：`Total = Available + Reserved + Committed` 在所有合法转换后成立；`Available >= 0` 恒成立；释放只回到 Available。
2. **并发无超额**：并发 reserve 争抢最后容量单位，只有一个成功（复用 `BEGIN IMMEDIATE` + CAS）。
3. **幂等**：同一 `(scope_id, operation_id)` 重复请求不二次改变状态/容量；不同参数冲突 409。
4. **未知不释放**：timeout/5xx/transport/unknown 不自动触发 `RELEASED`/`RECLAIMED`。
5. **终态不可变**：`RELEASED`/`RECLAIMED` 不可再转换。
6. **账目分离**：Allocation 容量账与 Budget 消费账互不替代、互不抵销；不改 D9 `+1`（`coordinator.py:458-459`），不合并 E1 加权（`e1_runtime.py:175-178`）。
7. **认证**：所有写操作经 Gateway envelope 签名（`auth.py`），控制面操作（COMMITTED→RELEASED、reclaim）需额外授权。
8. **fail-closed**：不变量破坏 → scope `INDETERMINATE`，拒绝新 reserve（类比 `coordinator.py:70-85,574-579`）。
9. **Proof 隔离**：本阶段不接入 Proof Outcome；不把客户端 `VALID` 字段当授权（B2-3.0-R2 §8、B2-3.4 范畴）。

---

## 10. B2-3.1-B 编码阶段文件白名单建议（`DESIGN`，仅建议不新增）

> 本阶段不创建这些文件；以下为下一阶段实现时的最小范围建议，供评审。

| 文件 | 建议动作 | 理由 |
|---|---|---|
| `src/online_budget/allocation.py`（或并入 `coordinator.py`） | 新增 `AllocationCoordinator` 与状态机/事务 | 复用 `coordinator.py` 事务与幂等模式；优先同 store 扩展 |
| `src/online_budget/errors.py` | 新增 2 个错误类 | `ALLOCATION_CAPACITY_EXHAUSTED` / `INVALID_STATE_TRANSITION`（409） |
| `src/online_budget/http_api.py` | 新增 reserve/commit/release/reclaim/lookup 分发 | 仿 `http_api.py:135-159`；保留 envelope 校验 |
| `src/online_budget/client.py` | 新增对应客户端方法 | 仿 `client.py:109-147`，unknown outcome 语义不变 |
| `web/spec/DATA_MODEL.md` | 仅校验字段一致，不改 | §9 字段已齐全，避免漂移 |
| `tests/test_allocation_state_machine.py` | 新增 | 承接 §11 测试矩阵 |
| `tests/test_allocation_concurrency.py` | 新增 | 并发 reserve / 崩溃恢复 |

明确不改：`agent_runtime.py`（保持 consume 在 dispatch 前）、`executor.py`、`metering.py`、`e1_runtime.py`、`proof_service.py`、现有 `coordinator.py` 的 consume 路径与 schema。

---

## 11. 测试矩阵（`DESIGN`，B2-3.1-C 执行）

| 编号 | 场景 | 预期 | 对应不变量 |
|---|---|---|---|
| T1 | 单次 reserve 成功 | RESERVED，容量守恒 | §9.1 |
| T2 | 容量不足 reserve | 409，状态不变 | §9.2 |
| T3 | 并发 reserve 争抢最后单位 | 只有一个成功 | §9.2 |
| T4 | 重复 reserve（同参数） | 幂等返回，不二次占用 | §9.3 |
| T5 | 重复 reserve（不同参数） | 409 OPERATION_BINDING_CONFLICT | §9.3 |
| T6 | RESERVED→COMMITTED 成功 | 容量从 Reserved 转 Committed | §9.1 |
| T7 | 重复 commit | 幂等返回 | §9.3 |
| T8 | RESERVED→RELEASED（明确失败） | 容量归还 | §9.1 |
| T9 | 结果未知/timeout 后尝试 release | 拒绝，保留 RESERVED | §9.4 |
| T10 | 崩溃在 commit 前 | rollback，仍 RESERVED，可重试 | §9.8 |
| T11 | 崩溃在 commit 后 | 记录持久化，重试幂等 | §9.3 |
| T12 | COMMITTED→RELEASED（控制面授权） | 容量归还 | §9.1, §9.7 |
| T13 | 非法转换（如 RELEASED→COMMITTED） | 409，状态不变 | §9.5 |
| T14 | 未签名/错 path 的写请求 | 401 GATEWAY_UNAUTHENTICATED | §9.7 |
| T15 | 启动不变量破坏 | fail-closed，INDETERMINATE | §9.8 |
| T16 | 终态重复 commit/release | 幂等返回，状态不变 | §9.5 |

---

## 12. 未解决问题与明确限制（UNKNOWN / OUT OF SCOPE）

- **Scope 的权威来源未定**（`DESIGN` 未决）：Allocation Scope 应绑定 `global_budget_id`、per-Lease `quota_limit`（`coordinator.py:133`）还是独立 capacity 注册表？本阶段只定义 `scope_id` 抽象，不选定。
- **amount 单位未定**：与 D9 固定 `+1` 还是 E1 `cost`（`e1_runtime.py:175`）的关系未定；本阶段 `amount` 为抽象整数，不换算。
- **"确定成功结果"的判定来源未定**：由 Executor 结果、Journal RESULT 还是调用方声明？B2-3.1-A 只要求"确定"，不指定来源（B2-3.5 集成范畴）。
- **受控 reclaim 的授权模型未定**：谁可执行 reclaim、需何种凭据，留待 B2-3.3。
- **跨服务原子性不在范围**：Coordinator ↔ Web ↔ Executor ↔ Journal 无分布式事务（`execution_store.py:61-63`）；allocation 与 execution 的一致性靠状态查询与幂等，不宣称原子。
- **Proof Outcome 不接入**：信任绑定属 B2-3.4（B2-3.0-R2 §8）；本阶段不接 `POST /proofs/verify`，不消费 `VALID`。
- **不合并 D9/E1**：两套预算机制保持独立；E1 加权 cost 不进入 Allocation 容量账。
- **真实 Rust E2E 仍 BLOCKED**：`BLOCKED_RETRY_EXHAUSTED`（`.rcgu.o` os error 5），本文不据此推断代码错误。
- **测试 ≠ 形式化安全**：以上不变量与测试矩阵是设计目标，非已实现证明；B2-3.1-B/C 落地后需重新核验。

---

## 13. 验收对照（任务包 §11）

| 验收项 | 本文落点 | 状态 |
|---|---|---|
| 每个状态转换有明确前置条件 | §2.4 转换前置条件表 | 满足 |
| 每种失败场景有确定策略 | §6 A–E 失败恢复矩阵 | 满足 |
| 守恒公式覆盖全部合法转换 | §3 守恒表（含并发/崩溃/重复） | 满足 |
| 并发 reserve 不超额 | §4.2/§4.3 CAS + `BEGIN IMMEDIATE` | 设计满足（待实现） |
| 重复请求不重复改变状态 | §5 幂等语义 | 设计满足（待实现） |
| 结果未知不错误释放 | §1.2 原则 3、§6 D、§9.4 | 满足 |
| 与 D9 Budget Consumption 兼容 | §1.1/§1.2/§9.6 不改 consume | 满足 |
| Proof Outcome 不提前引入 | §8.2/§9.9/§12 | 满足 |
| 只修改指定文档 | 本提交仅新增本文 | 满足（见发布记录） |

**最终状态**：`READY_FOR_IMPLEMENTATION_REVIEW`。本阶段停止，不进入 B2-3.1-B。
