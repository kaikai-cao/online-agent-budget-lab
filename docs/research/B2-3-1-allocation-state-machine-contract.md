# B2-3.1-A — Allocation Semantics & State Machine Contract

**阶段类型**：契约冻结 + R1/R2/R3/R4/R5/R6/R7 边界修订（只做设计与文档，不实现、不改生产代码）
**仓库**：`kaikai-cao/online-agent-budget-lab`
**发布仓库**：`D:\Research\_publish\online-agent-budget-lab`（GIT-ENV-01 完整性验收通过；普通工作副本 + 独立分支，未建 Worktree）
**A 版 BASE**：`8f95a6212690e4fed5fa1957583fec9e5d06388c`（B2-3.0-R2 报告提交）
**R1 BASE**：`eceb450ceff4e43aedfd5da8f631cceca5311c28`（B2-3.1-A 契约提交）
**R2 BASE**：`9427ddf25c9a772658b4a37979871179dd1ec5f3`（B2-3.1-A-R1 契约修订提交）
**R3 BASE**：`7439b52938523822345b06cfc88ef6e9feba2a18`（B2-3.1-A-R2 fencing/recovery 契约提交）
**R4 BASE**：`eb435e7765e9259101444c13c433d0b7835d3630`（B2-3.1-A-R3 epoch/recovery 契约提交）
**R5 BASE**：`742fede0d5502461f25af822aa41f739d4b09d6a`（B2-3.1-A-R4 reconciliation 一致性契约提交）
**R6 BASE**：`b10f270923899f6f615c824a5423dc8553538e92`（B2-3.1-A-R5 扫描完整性与 INDETERMINATE 归属契约提交）
**R7 BASE**：`bd88dcb29802868b9c6a9ce7ec4305a841d055bb`（B2-3.1-A-R6 补偿扫描状态实体契约提交）
**上游报告**：`docs/research/B2-3-0-resource-allocation-contract.md`
**目标分支**：`p2-5-1-c-2-b2-3-1-a-r7-checkpoint-completeness`
**R1 修订范围**：仅修订三处——(R1) RECLAIMED 安全条件与 NOT IMPLEMENTABLE 判定；(R2) AllocationRecord 与 DATA_MODEL.md §9 字段映射；(R3) Budget Consume → Allocation Reserve → Dispatch 跨事务崩溃恢复。其余 A 版冻结语义不变。
**R2 修订范围**：仅修订四处——(R1) fencing/reconciliation 安全边界；(R2) `allocation_epoch` 正式数据模型定义；(R3) 外部执行幂等性；(R3/C1) 恢复发现机制与 `reconciliation_pending` 持久化生命周期。
**R3 修订范围**：仅修订三处——(目标一) 冻结 `allocation_epoch` 作用域语义（Scope 级 fencing generation vs Allocation 级独立撤销，严格区分单笔撤销与整 scope 失效）；(目标二) 补全 C1 恢复发现的权威关联关系（方案 A/B/C 比较，`scope_id` 权威来源，正常 Consume 不被误判）；(目标三) 补全 `reconciliation_tasks` 唯一性/claim/CAS/游标/重试/人工处理的可发生命周期。其余冻结语义不变。
**R4 修订范围**：仅修订五处——(R1) CLAIMED 过期接管 SQL 与状态机一致（含旧 worker fencing 与五种并发场景）；(R2) 独立持久化扫描游标实体与防漏扫语义；(R3) Intent 写入时机全文统一为 CANDIDATE/DESIGN_HOLD 并统一 H 编号清单；(R4) 活动 Allocation 计数口径全文唯一；(R5) Allocation token 撤销与资源实际释放证据边界区分。本轮严格限定文档契约修正，不冻结 Intent 事务方案，不改任何生产代码/测试/DATA_MODEL/Coordinator schema。
**R5 修订范围**：仅修订两处——(R5-1) Intent 写入时机对扫描完整性的影响（情况 A/B/C、增量游标与历史 Operation 回扫/补偿发现职责分离、崩溃与并发语义、H1 继续 DESIGN_HOLD）；(R5-2) `INDETERMINATE` 归属统一为 Scope 健康状态（非 AllocationRecord 生命周期状态），守恒公式、活动统计与候选 schema 全文一致。保留 R4 已通过的全部设计，H1–H8 全部保持 DESIGN_HOLD。
**R6 修订范围**：仅修订一处——(R6-1) 为历史 Operation 补偿发现补全独立的持久化进度实体 `reconciliation_compensation_state`（与增量游标 `reconciliation_scan_state` 职责分离），明确其 CAS/租约/checkpoint/恢复边界与任务创建进度提交的事务语义；同步 §6.2.6.3/§6.2.7/§7.1/§7.2/§9/§11/§12/§13。不选定具体补偿机制（时间窗口重扫 / Intent 事件索引 / 定期 backfill 仍全部候选），不假定 H1/H5/H7 已解决，不改 INDETERMINATE 设计，不改 R4/R5 已通过的 claim/fencing、token/release 设计，H1–H8 全部保持 DESIGN_HOLD。
**R7 修订范围**：仅修订一处——(R7-1) 明确区分 `checkpoint progress` 与 `discovery completeness`，把延迟 Intent 并发反例、checkpoint 推进完整性条件、候选完整性证据/状态字段与恢复矩阵写入契约；同步 §6.2.6.3/§6.2.7.2.1/§6.2.7.3/§6.2.7.4/§7.1/§7.2/§7.3/§9.13/§9.15/§11 T49–T55/§12/§13。不重做补偿扫描设计，不选定具体补偿算法，不提前冻结 Intent 写入时机，不改变 R4/R5/R6 已通过的设计，H1–H8 全部保持 DESIGN_HOLD。
**证据口径**：设计以 R4 BASE 树真实源码为依据（R4 重新逐行核对：coordinator.py / client.py / http_api.py / adapter.py / execution_store.py / journal.py / receipts.py / grants.py / DATA_MODEL.md / test_web_contract_alignment.py）；凡本阶段新增机制均为候选设计，标 DESIGN / PROPOSED / DESIGN_ONLY / DESIGN_HOLD / NOT IMPLEMENTED / CANDIDATE，不声称已实现。不把测试通过等同于安全证明。C1 权威关联无法从现有源码证明的部分明确标记 `DESIGN_HOLD`，不强行选择；本轮不冻结 Intent 事务方案。

> **一句话范围**：冻结轻量 Hybrid——预算消费沿用 Admission-based（不改 D9/E1），另建独立的 Allocation 容量状态机；两者分账、分状态字段、分事务语义。本文只定规则，不写代码。R1：分账不等于消除跨事务部分成功，未知结果不等于资源已释放。R2：资源当前查询结果不等于旧执行者已失效的证明；fencing/reconciliation 必须给出可验证的旧 epoch 关闭效果；外部资源执行幂等尚未实现。R3：**一笔 Allocation 的独立撤销 ≠ 关闭整个 scope 的 fencing generation**，且**不能把每个 Budget Consume 都当作应产生 Allocation**——C1 权威关联若无可靠持久化证据则 DESIGN_HOLD，不伪造。R4：claim SQL 与状态机必须一致（过期 CLAIMED 有明确 CAS 接管路径、旧 worker 不可覆盖新 worker）；扫描游标是独立持久化实体，不是任务行的附属字段；Intent 事务时机全文保持 DESIGN_HOLD；token 撤销 ≠ 资源实际释放，二者证据边界不得混淆。R5：增量游标防漏扫仅在 Intent 前置或同事务时成立，延迟 Intent 须靠独立历史 Operation 回扫；`INDETERMINATE` 是 Scope 健康状态，不改变 AllocationRecord 的容量占用。R6：历史 Operation 补偿发现必须有自己的独立持久化进度实体（`reconciliation_compensation_state`），不得复用增量游标，也不得用 task 表重扫充当补偿进度；在机制仍为候选时先把持久化接口边界说清楚，不选定算法、不声称已实现。R7：`checkpoint progress` 只说明扫描器处理到何处，`discovery completeness` 说明某范围内延迟 Intent 是否已被发现或不可能再出现；没有完整性证据，就不能把 checkpoint 当成完整发现的证明，也不能用 task 创建成功代替范围完整性。

---

## 1. 计费语义冻结（FROZEN）

### 1.1 五场景规则表（任务包给定，本文逐条落到源码语义）

| 场景 | 预算消费（Budget Consumption，第一层） | 资源分配（Allocation，第二层） | 设计依据 |
|---|---|---|---|
| 执行准入成功 | **立即消费**（Admission-based，`consume()` 在 dispatch 前 commit） | **建立 RESERVED**（`DESIGN`：在准入链路内新增 reserve 调用，与 consume 分账） | `agent_runtime.py:86-90` 注释 “Budget admission commits before any tool dispatch”；`coordinator.py:495` commit |
| 执行成功，分配确认 | **不重复扣费**（同 `operation_id` 幂等返回既有 receipt） | **RESERVED → COMMITTED**（唯一一次状态推进，同 `operation_id` 幂等） | `coordinator.py:414-430` 幂等；`adapter.py:302-315` 缓存 |
| 执行前明确失败，未发生分配 | **不退款准入费用**（无 refund 路径） | RESERVED → RELEASED（明确失败 + **可证未 dispatch**，允许显式释放；未 dispatch 须由控制面记录证明，不能由调用方自述） | D9.1 §11:192 No refunds or quota reclamation；src/online_budget 无 refund/unconsume |
| 执行失败，但可能已分配资源 | **不退款** | **保留 RESERVED，等待核实**（不得自动释放，也不得 reclaim） | §7 场景 C；§2.5 R1；DESIGN |
| 执行结果未知或超时 | **不退款** | **保留占用，不释放、不 reclaim**（授权与原因码不构成资源状态证明） | client.py:34-35,70-84 5xx/transport = unknown outcome；§2.5 R1 |

### 1.2 三条核心原则（FROZEN）

1. **预算消费按 Admission-based 执行**：保持 `agent_runtime.py:82-94` 现有行为——`prepare_tool_call` → `consume_for_grant`（commit）→ `execute`。不改 D9 固定 `+1` 语义（`coordinator.py:458-459`）。
2. **资源分配独立 Reserve / Commit / Release**：预留不等于消费。Allocation 容量账与 Budget 消费账是两套独立计数。
3. **不确定结果不得自动释放**：timeout / 5xx / transport 失败一律视为 unknown（client.py:34-35），保留 RESERVED，禁止隐式 RELEASED，也禁止以授权+原因码直接 RECLAIMED；否则出现资源实际已占用、账面却恢复可用的双花窗口（§2.5 R1 给出严格条件）。R2 补充：旧 allocation epoch 的失效必须有可验证证据，资源当前查询结果不等于旧执行者已失效（§2.5/§2.7）。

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
- **INDETERMINATE 不进入守恒公式（R5 冻结）**：它是 Scope 健康状态（§4.5），不是第四项容量分量。Scope 为 INDETERMINATE 时，其下 RESERVED/COMMITTED 仍按原状态计入右端，容量不自动归还也不自动新增；公式恒为 `Total = Available + Reserved + Committed`。

---

## 2. Allocation 状态定义与状态转换图

### 2.1 三核心状态（冻结）+ 一恢复态（论证后新增）

| 状态 | 语义 | 容量计入 | 终态? | 依据 |
|---|---|---|---|---|
| `RESERVED` | 容量已预留，等待执行结果 | 计入 Reserved | 否 | 任务包 §4；`DATA_MODEL.md:239` status 枚举含 `RESERVED` |
| `COMMITTED` | 分配已确认生效，仍占用容量 | 计入 Committed | 否 | 任务包 §1/§4；`DATA_MODEL.md:239` 含 `COMMITTED` |
| `RELEASED` | 分配已释放，容量回到 Available | 不计入 | **是** | 任务包 §4；`DATA_MODEL.md:239` 含 `RELEASED` |
| RECLAIMED（DESIGN；**当前 NOT IMPLEMENTABLE**，见 §2.5） | 仅在取得**权威资源状态证据**并经 fencing 后回收的容量 | 不计入 | **是** | DATA_MODEL.md:239 枚举含 RECLAIMED；但当前源码无资源状态/fencing 机制，缺充分安全条件，故 R1 判定不可实现 |

**Scope 健康状态 vs AllocationRecord 生命周期状态（R5 冻结，二者严格分离）**：本节表格是 **AllocationRecord 生命周期状态**，**不含** `INDETERMINATE`。`INDETERMINATE` 属于 **Allocation Scope 健康状态**（§4.5），含义为该 scope 的容量账/对账健康度不可确定；它不是一笔 allocation 的生命周期状态，也不改变任何 RESERVED/COMMITTED 记录的容量占用。Scope 进入 INDETERMINATE 时 fail-closed：禁止新 reserve，禁止依赖不确定证据的 release/reclaim；已有 RESERVED/COMMITTED 继续占用容量。AllocationRecord 保持其最后一个可确认状态（RESERVED/COMMITTED/权威证明的终态），不因 Scope 健康状态变化而改写。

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
                    │  │ RECLAIMED  │◀── 权威资源状态证据+fencing │
                    │  │ (终态)     │  当前 NOT IMPLEMENTABLE   │
                    │  └────────────┘                          │
                    └──────────────────────────────────────────┘

  禁止：RELEASED/RECLAIMED → 任何状态（终态不可变）
  禁止：RESERVED --自动--> RELEASED/RECLAIMED（未知结果不得自动释放）
  禁止：崩溃/timeout/5xx/transport/授权+原因码作为 reclaim 充分条件（§2.5）
```

### 2.3 `RECLAIMED` 必要性证明与 R1 安全条件（`DESIGN`）

- **必要性（保留状态定义）**：`DATA_MODEL.md:239` 的 `status` 枚举已包含 `RECLAIMED`；契约层先于实现存在。若只有 `RELEASED`，确定失败释放与不确定后受控回收会写入同一终态，审计无法追溯原因。
- **R1 关键修正——A 版表述不安全，现予推翻**：A 版允许带授权与原因码的显式 reclaim 从 RESERVED/COMMITTED 回收容量，并把结果 unknown 或 Coordinator 崩溃列为触发背景。这是不安全的：Coordinator 崩溃不证明资源分配未发生。
- **双花反例**：① Executor 已成功分配资源；② Coordinator 在写 COMMITTED 前崩溃；③ 重启后记录仍为 RESERVED；④ 控制面以崩溃+授权+原因码执行 reclaim，容量回到 Available；⑤ 新请求再次分配同一容量 → 真实资源被两方占用，账面却显示已释放。
- **结论**：Coordinator 崩溃、timeout、5xx、transport failure、授权与原因码，均不是回收的充分条件。

### 2.4 转换前置条件表（FROZEN）

| 转换 | 前置条件 | 容量影响 | 幂等/冲突 |
|---|---|---|---|
| `(none) → RESERVED` | ① 合法 Gateway envelope（`auth.py:33-59`）；② Scope 存在且 `Available >= amount`；③ `operation_id` 未绑定其他 allocation；④ 参数绑定一致 | `Reserved += amount`，`Available -= amount` | 同 `operation_id`+相同参数 → 返回既有记录；不同参数 → `OPERATION_BINDING_CONFLICT`（409，类比 `errors.py:44-46`） |
| `RESERVED → COMMITTED` | ① 状态仍为 RESERVED；② 执行结果**确定成功**（非 unknown）；③ 调用者 `operation_id` 与 reserve 时一致 | `Reserved -= amount`，`Committed += amount`（总量不变） | 重复 commit → 返回既有 COMMITTED 记录，不二次推进 |
| RESERVED → RELEASED | ① 状态仍为 RESERVED；② **明确**失败且**可证未 dispatch**（控制面记录，非调用方自述）；③ 显式 release 调用（非自动） | Reserved -= amount，Available += amount | 重复 release → 返回既有 RELEASED 记录，不二次释放 |
| COMMITTED → RELEASED | ① 状态仍为 COMMITTED；② **权威资源撤销/释放证据**（§2.5 条件 1/3），授权+原因码不充分；③ 授权主体为控制面。当前 NOT IMPLEMENTABLE（无证据来源） | Committed -= amount，Available += amount | 重复 release → 幂等返回 |
| RESERVED/COMMITTED → RECLAIMED | ① §2.5 五项条件**全部**满足（含权威资源状态证据 + fencing 等价的旧 epoch 关闭效果，§2.7）；② 崩溃/timeout/5xx/transport/**资源当前查询**/授权+原因码**均不充分**；③ 仅控制面显式，非自动。当前 NOT IMPLEMENTABLE | 同 release（释放容量） | 重复 reclaim → 幂等返回；证据缺失 → fail-closed 拒绝 |
| 任何 → 非法转换 | 状态不匹配 / 参数绑定冲突 | 无 | 抛 `INVALID_STATE_TRANSITION`（`DESIGN`，409）或 `OPERATION_BINDING_CONFLICT`（409） |

明确回答任务包 §4 的六问：
- **谁能创建 RESERVED**：经认证的 Gateway，在准入链路内（第一层 consume 成功后）；`DESIGN` 不限定必须用同一 HTTP 请求，但必须同一 `operation_id`。
- **RESERVED → COMMITTED 条件**：收到确定成功结果且 `operation_id` 一致。
- **RESERVED → RELEASED 条件**：明确失败且未 dispatch，**显式**调用；结果未知时禁止。
- **COMMITTED → RELEASED**：条件性允许——需权威资源撤销/释放证据，授权+原因码不充分；当前无证据来源，NOT IMPLEMENTABLE（§2.5）。
- **RELEASED 是否终态**：是；RECLAIMED 同为终态。
- **RECLAIMED 是否允许**：语义定义保留，但当前 NOT IMPLEMENTABLE；不得用崩溃/timeout 触发。
- **重复/非法处理**：重复幂等返回；非法转换 409 拒绝，状态不变；reclaim 证据缺失时 fail-closed 拒绝（§2.5）。

### 2.5 `RECLAIMED` 严格安全条件、Fencing 与 Reconciliation 边界（R1 新增，R2 收紧，FROZEN）

本节是 §2.1/§2.3/§2.4 中 RECLAIMED 与 COMMITTED→RELEASED 约束的权威出处。

**核心安全不变量（R2 收紧）**：只有当能够证明**旧 allocation epoch 不可能再产生有效资源占用**时，才能归还容量。单纯查询到"当前资源未被占用""当前没有活动任务""Journal 没有 RESULT""Coordinator 已崩溃""请求已超时"，**均不能单独作为释放/回收依据**——这些只是某一时刻的观察，不能排除旧执行者仍在运行、稍后写入或重新分配的可能。资源查询结果 ≠ 旧执行者失效证明。

**结果未知不是释放证据**：结果未知（Coordinator 崩溃 / timeout / 5xx / transport failure）**不是**资源已释放的证据；授权与原因码**不能**替代资源状态证明。无法确认资源已释放时，**继续保留 RESERVED/COMMITTED 占用**，宁可损失可用性也不牺牲容量安全（避免双花）。

**权威资源状态证据要求（E1–E4，全部满足才允许回收）**：
- **E1 证据来源**：必须由**资源所有者**（Resource Owner / Executor 侧的权威资源管理器）签发或维护，绑定 `(operation_id, resource_root_id, allocation_epoch)`，明确表明该 epoch 的占用已不存在或已撤销。调用方自述、Gateway 声明、Coordinator 自身记录均不构成资源证据。
- **E2 排除 Journal 冒充**：Journal 的 RESULT 信封只记录 `{operation_id, binding_digest, result, execution_receipt}`（`journal.py:154-161`），是执行结果证据，**不是资源释放证据**；不得用 RESULT 存在或缺失直接推断资源已释放。
- **E3 信任域要求**：证据必须来自足够新鲜且独立的信任域。`journal.py:35-44` 明确"独立文件+独立密钥"仅提供组件隔离与原地篡改检测，**不证明抗回滚**；抗回滚需远程权威服务 / 独立 OS principal / WORM / 单调 anchor。本单主机原型不具备，故当前无法满足 E3。
- **E4 fencing / reconciliation 安全前提（R2 收紧）**：回收前必须使旧 `allocation_epoch` 失效——要么对该 epoch 执行 fencing，要么调用资源所有者提供的、具备**等价安全保证**的关闭/协调操作。二者不是无条件二选一：**Reconciliation 可以负责发现与协调，但最终必须具备 fencing 的安全效果**（关闭旧 epoch 后，其所有后续写入、提交、分配都被拒绝）。必须取得**可验证的关闭确认**，且**不能仅依赖 Coordinator 自身数据库**证明关闭成功。无此安全效果的纯"查表 + 授权"不可回收。

**Reconciliation 的严格定义（R2）**：
- Reconciliation **不是**"读取资源当前状态"；只读查询无法关闭旧 epoch，不构成回收依据。
- 它必须调用资源所有者的关闭/协调操作，产生与 fencing 等价的效果：关闭后旧 epoch 的一切写入/提交/分配被拒绝，并返回可验证确认。
- 若资源所有者不支持 epoch 关闭或等价操作，AllocationRecord 必须保持 `RESERVED`/`COMMITTED`（其最后可确认的生命周期状态），所属 Scope 的健康状态转 `INDETERMINATE`（§4.5/§6.1），**不得释放容量**。
- Reconciliation 的结论与证据引用必须持久化，供审计；不得由调用方自述"已协调"。

**双花反例（R1）**：① Executor 已成功分配资源；② Coordinator 在写 COMMITTED 前崩溃；③ 重启后记录仍为 RESERVED；④ 控制面以"崩溃+授权+原因码"或对资源的只读查询执行 reclaim，容量回到 Available；⑤ 新请求再次分配同一容量 → 真实资源被两方占用，账面却显示已释放。R2 补充：即便第 ④ 步查到"当前无活动任务"，也不能排除旧执行者稍后写入，故仍不安全。

**五项充分必要条件（缺任一即禁止回收）**：
1. 记录仍为 RESERVED 或 COMMITTED，且 `operation_id` / 绑定参数一致（幂等与冲突语义见 §5）。
2. 持有满足 E1–E4 的权威资源状态证据，且 reconciliation 已产生可验证的 fencing 等价关闭效果（§2.7 `allocation_epoch` 定义）。
3. 由控制面主体显式发起，携带授权、原因码与证据引用；**任何自动路径禁止**（timeout/崩溃/5xx/查询结果不得触发）。
4. 证据在回收时刻仍新鲜有效（含有效期/epoch 校验），且证据引用的 epoch 与记录绑定 epoch 一致。
5. 事务内在同一 `BEGIN IMMEDIATE` 中完成状态推进与容量归还，CAS 失败则 rollback。

**当前判定（NOT IMPLEMENTABLE）**：`RECLAIMED` 状态定义保留（对齐 `DATA_MODEL.md:239`），但**当前源码与单主机部署下 NOT IMPLEMENTABLE**——全仓无资源状态查询接口、无 `allocation_epoch`、无 fencing/epoch 关闭机制（`execution_store.py:61-63` 明确无跨库原子；`journal.py:35-44` 明确无独立信任域）。B2-3.1-B **不得实现 reclaim 写路径**；接口可预留但必须 fail-closed 拒绝（§8.1）。`COMMITTED → RELEASED` 同样受 E1/E4 约束；唯一例外是可证从未 dispatch 的 RESERVED（无资源可分配），允许显式 RELEASED。**不得为了通过测试而伪造资源释放证明或 epoch 关闭确认。**

**R4 交叉引用**：token 撤销（撤销确认仅证明旧授权失效）与资源实际释放（须资源所有者提供可验证释放证据）是两类不同证据，详见 §2.8；`token revoked` 不得推出 `resource released`。

### 2.6 AllocationRecord 与 DATA_MODEL §9 字段映射（R1 新增，FROZEN）

A 版候选 schema 声称对齐 `DATA_MODEL.md:226-239`，但实际有 7 处不一致。本冻结映射表为权威口径；**不修改 DATA_MODEL 文件**，仅声明兼容/暂缓/后续变更需求。

| DATA_MODEL §9 字段 | 类型/必填 | A 版候选 | R1 映射决定 | 兼容性 |
|---|---|---|---|---|
| `id` | string(uuid) / 是 / 唯一 | `allocation_id` | 数据库主键命名 `allocation_id`，**API 对外字段为 `id`**；二者一一对应，不可出现两个不同 id | 重命名对齐，需 B2-3.1-B 明确映射 |
| `allocation_state_commitment` | string(hex) / **是** | `TEXT` 且**允许 NULL** | **必须为 NOT NULL**；由分配状态确定性派生（`version`/`state`/`amount`/绑定 digest 的 canonical digest 候选），不接入 proof | 修正必填性；后续需 DATA_MODEL 生成规则说明 |
| `parent_allocation_id` | string(uuid) / 否 | 缺失 | 候选新增 nullable 字段，指向父 AllocationRecord.id；B2-3.1-B 可留空，不参与守恒 | 新增字段，不改 DATA_MODEL |
| `owner_agent_id` | string(uuid) / 是 | 缺失 | **必须新增且必填**，来自 Trusted Runtime Config（非 planner 数据）；与 §4.4 绑定 tuple 关联 | 新增字段 |
| `resource_root_id` | string(uuid) / 是 | 缺失（仅 `resource_snapshot_digest`） | **必须新增且必填**，绑定 ResourceEdgeRoot.id；`resource_snapshot_digest` 为其内容摘要，二者并存 | 新增字段 |
| `version` | integer(int64) / 是 / CAS | `version` DEFAULT 1 | 对齐；CAS 条件 `WHERE allocation_id=? AND version=? AND state=?` | 已对齐 |
| `reserved` | integer(int64) / 是 / allocation state | `reserved` DEFAULT 0 | **当前占用快照**，非状态标志、非历史累计；见下方计数字段语义 | 语义冻结 |
| `committed` | integer(int64) / 是 / allocation state | `committed` DEFAULT 0 | 同上；当前占用快照 | 语义冻结 |
| `released` | integer(int64) / 是 / allocation state | `released` DEFAULT 0 | 同上；当前占用快照（记录自身释放量，非全局累计） | 语义冻结 |
| `status` | enum / 是 | `state` CHECK IN (RESERVED/COMMITTED/RELEASED/RECLAIMED) | 外键名 `state`，**API 对外为 `status`**；**必须补 `PENDING` 枚举值** | 重命名 + 补枚举 |
| `cas_history_id` | string / 否 | 缺失 | 候选新增 nullable，指向 CAS log；B2-3.1-B 可留空 | 新增字段 |
| `updated_at` | string(date-time) / 是 | `updated_at INTEGER` | 存储为 epoch int，API 序列化为 date-time string；必填 | 类型映射，语义对齐 |

**计数字段语义冻结（消除歧义）**：`reserved` / `committed` / `released` 是**该 AllocationRecord 的当前分项占用快照**（非负整数，单位与 `amount` 一致），**不是**当前容量合计、**不是**状态标志、**不是**历史累计量。约束：三者至多一个非零，且 `reserved + committed + released = amount`；状态与计数字段须一致（RESERVED→reserved=amount；COMMITTED→committed=amount；RELEASED/RECLAIMED→released=amount）。**Scope 层**的 `allocation_scopes.reserved/committed` 才是当前全局占用聚合（SUM over active records），与记录层同名字段语义不同，不得混用。历史累计量由 CAS log / Journal 追溯，不在这三字段中表达。

**`PENDING` 状态**：DATA_MODEL §9 已定义，A 版状态机未纳入。R1 决定：保留为 DATA_MODEL 合法枚举，B2-3.1-B 的原子 reserve 事务要么原子进入 RESERVED、要么无记录，**不产生 PENDING 记录**；若读取到 PENDING 记录，所属 Scope 健康状态视为 `INDETERMINATE` 并 fail-closed（该记录本身不改写为 INDETERMINATE）。是否移除/保留 PENDING 的 DATA_MODEL 修订留待 B2-3.3 评审，本阶段不改 DATA_MODEL 文件。

**必要的后续 DATA_MODEL 变更（仅登记，不执行）**：`allocation_state_commitment` 的派生规则、`owner_agent_id`/`resource_root_id` 的来源约束、`PENDING` 的最终处置，需在 B2-3.3/B2-3.5 由 DATA_MODEL owner 统一修订；本阶段以本表为兼容口径。

### 2.7 `allocation_epoch` 作用域与失效语义（R2 定义，R3 冻结作用域，DESIGN_ONLY / NOT IMPLEMENTED）

§2.5 的 fencing/reconciliation 依赖 `allocation_epoch`。R2 给出基础定义但未解决"scope 级 fencing 与单笔 Allocation 撤销"的关系。本节冻结作用域语义。**当前架构不存在该机制，全部 DESIGN_ONLY / NOT IMPLEMENTED**。

#### 2.7.1 两种作用域设计比较（R3，必须严格区分）

| 维度 | 方案 A：Scope 级 fencing generation | 方案 B：Allocation 级独立撤销 token |
|---|---|---|
| 语义 | 一个 scope 一个 generation；关闭 G=10 使该 scope 下**所有** generation≤10 的 Allocation 同时失效 | 每个 Allocation 一个独立 token；撤销 B 只使 token B 失效，A/C 不受影响 |
| 失效范围 | **整 scope 广播失效**（误伤同 scope 其他有效 Allocation） | **单笔精确失效** |
| 实现复杂度 | 相对简单（单一计数器 + 比较） | 高（资源所有者须维护操作级授权状态 table） |
| 资源所有者要求 | 只需比较 `epoch <= G` | 须支持按 token 独立撤销/拒绝，且撤销状态持久化 |
| 单笔撤销可行性 | **不可直接表达**：关 generation 会误伤；要单笔撤销须重绑定其余 Allocation | 原生支持 |
| 崩溃/并发安全 | 需防止旧 generation 在关闭后"复活"（重启回滚 generation 值） | 需防止旧 token 在撤销后被再次接受 |
| 适用 | scope 整体退役/紧急冻结（粗粒度） | 单笔 COMMITTED→RELEASED / RECLAIMED（细粒度，§2.4 需要） |

**关键区分声明（不可混淆）**：关闭 scope 的 fencing generation **不是**单笔 Allocation 撤销。把方案 A 描述成"撤销一笔 Allocation"会导致同 scope 其他有效分配被错误失效，破坏 §3 守恒（被误伤的 COMMITTED 容量仍在占用却被视为失效）。二者在本契约中是**不同操作、不同前置条件、不同证据**，不得互相替代。

#### 2.7.2 冻结选择

- **目标语义选定方案 B（Allocation 级独立撤销 token）** 作为单笔 Allocation 撤销/回收的语义基础（`DESIGN_ONLY / NOT IMPLEMENTED`）：§2.4 的 `COMMITTED → RELEASED` 与 `→ RECLAIMED` 需要精确失效单笔分配，方案 A 无法安全表达。
- **方案 A 降级为粗粒度补充能力**（`DESIGN_ONLY / NOT IMPLEMENTED`）：仅用于"整 scope 紧急冻结/退役"，**不得**作为单笔撤销手段。若未来实现 A，必须额外定义：① 关闭 generation 对其他有效 Allocation 的影响=全部失效，属预期行为且需显式审计；② 其他 Allocation 重新绑定新 generation 的原子流程；③ 重绑定期间阻止旧持有者继续执行的机制（回到 §2.5 fencing，当前无此能力）；④ 崩溃与并发关闭时防止旧 generation 复活的单调持久计数器（当前无此能力）。
- **当前状态不变**：两种方案均 NOT IMPLEMENTED；无资源所有者 epoch/fencing/token 接口。B2-3.1-B **不得实现** epoch 生成/关闭/撤销，只在 `AllocationRecord` 预留可空绑定字段且 fail-closed。

#### 2.7.3 方案 B 的冻结定义（DESIGN_ONLY）

| 属性 | 冻结定义 |
|---|---|
| token 生成方 | **资源所有者**（Resource Owner），不由 Coordinator 本地生成。 |
| 唯一性 | token 在 `(scope_id, operation_id, resource_root_id)` 作用域内唯一；一笔 Allocation 一个 token。 |
| 不可重复性 | token 不可重用：撤销后同一 token 永不重新生效；重新分配生成新 token。 |
| 持久化 | token 与撤销状态持久化于**资源所有者的权威存储**（可证不可回滚）；Coordinator 只缓存绑定，不作权威副本。 |
| 绑定关系 | token 与 `(operation_id, scope_id, resource_root_id, request_digest)` 绑定，写入 `AllocationRecord` 绑定 tuple；撤销证据须引用同一 token。 |
| 拒绝规则 | 资源所有者对携带已撤销 token 的任何写入/提交/分配请求**拒绝**，返回可验证拒绝确认。 |
| 撤销确认 | 资源所有者签发的 token 撤销确认（含 token 值、绑定 tuple、时间戳、签发凭据）；Coordinator 自身 DB 记录不构成确认。 |
| 多恢复者竞争 | 多个恢复者同时撤销同一 token：资源所有者以 `token` 为幂等键，首次撤销成功、后续返回同一撤销确认（幂等）；Coordinator 侧用 `reconciliation_tasks` 的 claim/CAS 保证只有一个 worker 发起撤销（§6.2）。撤销是**单调不可逆**操作，不存在"后写覆盖先写"。 |
| 恢复 | Coordinator 崩溃重启后从资源所有者**重新读取 token 撤销状态**并与记录绑定值比对：已撤销且无确定结果 → 按 §2.5 取证，不自动改容量；状态未知 → 所属 Scope 健康状态 `INDETERMINATE`，AllocationRecord 保持最后可确认状态。 |

#### 2.7.4 明确禁止的借用（沿用 R2）

1. **不得**直接把 `map_epoch` 或 `ledger_state_version` 当作 allocation epoch/token——二者是 `ResourceEdgeRoot` 的 u64 字段（`tests/test_web_contract_alignment.py:276`），描述资源映射/账本状态版本，语义不同（当前无等价证明）。
2. **不得**把现有 budget epoch 身份固定（`(coordinator_id, global_budget_id)` 配置锁定，`client.py:48`、`adapter.py:62-64`、`coordinator.py:197`）当作 allocation epoch/token——那是信任配置固定，不是可撤销/可比较的 fencing 原语。
3. **不得**让 Coordinator 本地可回滚 SQLite（`coordinator.py` 单主机 WAL）单独承担 epoch/token 权威性。

**当前状态**：`allocation_epoch` / allocation token 均为 **DESIGN_ONLY / NOT IMPLEMENTED**；方案 B 为目标语义、方案 A 为粗粒度补充，两者都无生产接口；不得伪造已有 fencing/撤销能力。

### 2.8 Allocation token 撤销与资源实际释放的证据边界（R4 新增，FROZEN）

本节冻结两类证据的严格区分，消除把「撤销成功」当作「容量可归还」的推理错误。§2.5/§2.7 的 RECLAIMED 与 COMMITTED→RELEASED 安全条件以本节为准。

#### 2.8.1 A 类：Allocation token 撤销（授权失效证据）

定义「token 被撤销」需同时满足：
1. **资源所有者记录撤销状态**：撤销状态持久化于资源所有者权威存储（§2.7.3），Coordinator 本地缓存不构成权威记录。
2. **旧 token 后续操作被拒绝**：资源所有者对携带已撤销 token 的任何写入/提交/分配请求返回**可验证拒绝确认**（§2.7.3 拒绝规则）。
3. **撤销操作幂等**：以 token 为幂等键，首次撤销成功、后续重复撤销返回同一撤销确认（§2.7.3 多恢复者竞争）。
4. **撤销结果绑定 Allocation identity**：撤销确认含 `(operation_id, scope_id, resource_root_id, request_digest)` 绑定 tuple 与 token 值，可唯一对应到某笔 Allocation（§2.7.3 绑定关系）。

A 类证据只能证明：**旧授权不再有效**。它不能证明资源已释放、容量已归还、或旧持有者已停止占用。

#### 2.8.2 B 类：外部资源实际释放（容量归还证据）

定义「资源实际释放」需同时满足：
1. **权威释放证明**：由资源所有者（Resource Owner）签发，明确表明该资源/该笔分配占用的对象已不存在或已交还。
2. **绑定唯一身份**：证据绑定 Allocation identity、`resource_root`、以及 `operation_id` 或等价唯一身份，能唯一对应到被释放的那笔分配。
3. **排除旧持有者重建/续占**：证据或其配套 fencing 效果必须排除旧持有者在撤销后重新创建或继续占用同一资源（回到 §2.5 E4；单纯撤销 token 不足）。
4. **可验证新鲜度或单调版本**：证据含有效期/时间戳/单调版本或 epoch 校验，且在容量归还时刻仍有效（§2.5 条件 4）。

#### 2.8.3 禁止混淆（FROZEN）

- 以下推理**不成立**：`Allocation token revoked ⇒ resource released`。
- token 撤销确认只能证明旧授权失效；**只有 B 类证据齐备**才允许考虑 `COMMITTED → RELEASED` 或 `RESERVED → RECLAIMED`（且 RECLAIMED 当前仍 NOT IMPLEMENTABLE，§2.5）。
- 缺乏 B 类证据时，AllocationRecord 必须保持 `RESERVED`/`COMMITTED` 占用；所属 Scope 健康状态可置 `INDETERMINATE`、对应 task 可置 `MANUAL_REVIEW`，但**不得自动归还容量**，也不得把 AllocationRecord 改写为 INDETERMINATE。
- Coordinator SQLite 不是外部资源权威状态源；timeout、5xx、transport failure、查询结果、授权+原因码均不构成 B 类证据（§2.5、§9.4）。
- 与 R3 冻结语义一致：**Allocation 级 token = 单笔撤销**（A 类作用于单笔）；**Scope 级 generation = 整 scope 紧急冻结**（方案 A），关闭 generation **不能**被描述为单笔 Allocation 撤销（§2.7.1-2.7.2）。
---

## 3. 守恒公式覆盖全部合法转换（FROZEN）

基于 `Total = Available + Reserved + Committed`，逐转换列守恒影响：

| 转换 | Available | Reserved | Committed | 守恒校验 |
|---|---|---|---|---|
| reserve（amount=a） | `-a` | `+a` | 0 | 总和不变 = Total |
| RESERVED→COMMITTED | 0 | `-a` | `+a` | 总和不变 |
| RESERVED→RELEASED | `+a` | `-a` | 0 | 总和不变 |
| COMMITTED→RELEASED | `+a` | 0 | `-a` | 总和不变 |
| →RECLAIMED（NOT IMPLEMENTABLE，需 §2.5 五条件） | `+a` | `-a` 或 0 | 0 或 `-a` | 总和不变；当前禁止写路径 |
| 容量不足 reserve | 0 | 0 | 0 | 拒绝，不变（`Available < a` → 409） |
| 非法状态转换 | 0 | 0 | 0 | 拒绝，不变 |
| 进程崩溃（事务内） | 0 | 0 | 0 | rollback，不变 |
| 重复 reserve/commit/release | 0 | 0 | 0 | 幂等返回，不变 |

不变量（`DESIGN`，类比 `coordinator.py:522-582 assert_invariants()`）：
- `I1`：`Available = Total - SUM(active RESERVED.amount) - SUM(active COMMITTED.amount)`，恒 >= 0。
- `I2`：`COUNT(active allocations by (scope_id, operation_id)) <= 1`（同一 operation 至多一条活动 Allocation；活动状态集合与统计口径见 §3.1，全文唯一）。
- `I3`：终态（RELEASED/RECLAIMED）记录不再参与守恒，但保留审计与 `operation_id` 绑定。
- `I4`：启动 fail-closed——若 `I1`/`I2` 破坏，标记 **Scope 健康状态** `INDETERMINATE`（§4.5；类比 `coordinator.py:423-426,574-579`），拒绝新 reserve；AllocationRecord 状态保持不变。
- **禁止**：用 `used_count`（`coordinator.py:134`）代替上述任何一项；两套账互不相抵。

### 3.1 活动 Allocation 统计口径（R4 冻结，全文唯一）

消除 §3 与 §7.3 历史表述冲突（曾有「每 scope 活动记录数 <= 2」的无依据约束，现删除）。以下口径为全文唯一定义，§6.2/§7.1/§7.3/§9/§11 均引用本节：

1. **活动状态集合**：`RESERVED`、`COMMITTED` 为活动状态；`RELEASED`、`RECLAIMED` 为终态不活动。**`INDETERMINATE` 不是 AllocationRecord 状态**（R5，§4.5），不计入活动记录数；它是 Scope 健康状态，Scope 为 INDETERMINATE 时其下 RESERVED/COMMITTED 记录仍按原状态计入容量，容量不自动归还且 fail-closed 禁止新 reserve。
2. **分组维度**：按 `(scope_id, operation_id)` 计数；不按纯 `scope_id` 设置记录条数硬上限。
3. **PENDING Intent 不计入**：`allocation_intents` 是独立意图记录（DESIGN_HOLD），不是 AllocationRecord，不参与活动计数与守恒。
4. **MANUAL_REVIEW 不计入**：它是 `reconciliation_tasks` 的任务状态，不是 AllocationRecord 状态；但其对应的 Allocation 若仍为 RESERVED/COMMITTED 则按活动状态计入容量。
5. **RELEASED/RECLAIMED 不计入**：终态不占用容量，不参与守恒右端。
6. **并发唯一约束**：`UNIQUE(scope_id, operation_id)`（§4.4/§7.1）+ `BEGIN IMMEDIATE` 容量 CAS（§4.2）保证同一 operation 至多一条活动 Allocation（I2：`COUNT(active by (scope_id, operation_id)) <= 1`）。
7. **与容量守恒的关系**：容量安全由 `Total = Available + Reserved + Committed` 与 `Available >= 0` 保证，而非记录条数上限；删除无协议依据的「每 scope <= 2 条活动记录」。同一 scope 可有多条活动 Allocation，只要总占用不超过 Total。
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

### 4.5 Scope 健康状态与状态转换（R5 冻结，DESIGN / NOT IMPLEMENTED）

R4 把 `INDETERMINATE` 同时用于 AllocationRecord 与 Scope，归属冲突。R5 冻结：**`INDETERMINATE` 只属于 Allocation Scope 健康状态**，AllocationRecord 生命周期状态（§2.1）不含该值。

| Scope 健康状态 | 语义 | 对 Allocation 生命周期状态的影响 | 新 reserve |
|---|---|---|---|
| `HEALTHY` | 容量账与对账健康，正常准入 | 无 | 允许（受容量 CAS 约束） |
| `INDETERMINATE` | 容量账/对账不可确定（I1/I2 破坏、外部幂等不可用、三态长期不一致、权威证据缺失等） | **不改变**其下任何 RESERVED/COMMITTED 记录的状态与容量占用 | **禁止**（fail-closed，§9.8） |

- 候选字段：`allocation_scopes.health_state TEXT NOT NULL CHECK(health_state IN ('HEALTHY','INDETERMINATE')) DEFAULT 'HEALTHY'`（§7.1）；AllocationRecord 的 `state` CHECK **不含** `INDETERMINATE`。
- 转换：`HEALTHY → INDETERMINATE` 由不变量破坏/对账不确定触发（同一 `BEGIN IMMEDIATE` 事务）；`INDETERMINATE → HEALTHY` 仅在取得符合 §2.5/§2.8 的权威证据、且三态一致后由控制面显式执行，禁止自动恢复。
- Scope 为 INDETERMINATE 时：已有 RESERVED/COMMITTED 继续占用容量；禁止依赖不确定证据的 release/reclaim；只有权威资源释放证据（§2.8 B 类）才允许推进 AllocationRecord 到终态；`RECLAIMED` 写路径仍 NOT IMPLEMENTABLE。
- 未知/冲突一律 fail-closed；不得通过把 AllocationRecord 改写为 INDETERMINATE 来表达 Scope 不确定。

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
- **三类幂等不可混用（R2）**：上表仅覆盖 Budget Consume 幂等（已实现）与 Allocation 操作幂等（待实现，§4.4/§5）；**外部资源执行幂等当前未实现**，`ExecutionStore.execute_once`（`execution_store.py:17-23,140-158`）仅限确定性本地函数、禁用于网络/API 工具，不得作为外部资源幂等依据（§6.1）。资源所有者不支持持久化 `operation_id` 时，重试外部 dispatch 不被允许，所属 Scope 健康状态转 `INDETERMINATE`（AllocationRecord 保持 RESERVED）。

---

## 6. 失败恢复矩阵（FROZEN）

按任务包 §7 的 A–E 分类：

| 场景 | 状态 | 保留容量? | 允许释放? | 允许重试? | 恢复策略 |
|---|---|---|---|---|---|
| **A. Reserve 前失败**（签名无效/容量不足/绑定冲突） | 无记录（未创建） | 否 | 不适用 | 是（修正后同 `operation_id`） | rollback 无副作用；错误码按 §8 |
| **B. Reserve 后、dispatch 前失败**（明确失败，未 dispatch） | `RESERVED` | 是（直到 release） | **是，显式 release** | 可重试执行（同 `operation_id` 幂等） | 调用 release → `RELEASED`，容量归还；预算准入费不退款 |
| **C. Dispatch 后明确执行失败**（可能已分配资源） | RESERVED（保留） | 是 | 否（不得自动，也不得 reclaim） | 可核实后走受控流程 | 保留占用；须取得 §2.5 权威资源状态证据才能释放/回收 |
| **D. Dispatch 后结果未知/超时** | RESERVED（保留） | 是 | 否 | 是（同 operation_id 查询/重试） | 按 unknown outcome 处理（client.py:34-35,70-84）；get allocation 查权威状态；**不得因 timeout 判定失败或资源释放** |
| **E. Commit/release 重复或进程崩溃** | 视 commit 是否跨越 commit 点 | 视情况 | 视情况 | 是（同 operation_id 幂等查询） | 事务内崩溃 → rollback 仍 RESERVED；commit 后崩溃 → 记录已持久化，重试幂等返回；用 get allocation 判定，不猜测 |

**R3 补充——Budget Consume 与 Allocation Reserve 的跨事务崩溃窗口见 §6.1（R1 新增）。上述矩阵只描述 Allocation 单存储内事务边界，不声称跨事务原子。**

- **timeout ≠ 确定失败**（FROZEN）：任何 timeout/5xx/transport 失败都不得触发自动 release（§1.2 原则 3）。
- 崩溃边界：与 `coordinator.py:497-500`（rollback）和 `test_coordinator_process_termination_inside_transaction_rolls_back_then_retry_commits_once` 同类语义。
- 恢复过程不退款预算（D9.1 §11:192）。

### 6.1 Budget Consume → Allocation Reserve → Dispatch 跨事务崩溃恢复（R1 新增，R2 收紧，FROZEN）

**问题界定**：任务包冻结的链路为 `consume()` → `reserve()` → `dispatch`。`consume()` 在 Coordinator SQLite 单事务内提交（`coordinator.py:409-500`），`reserve()` 是**另一独立事务**（§4.2），两者不在同一事务；`agent_runtime.py:82-98` 显示现有链路为 `prepare_tool_call` → `consume_for_grant`（commit）→ `executor.execute`，中间**尚无 reserve**。因此存在部分成功窗口。**本阶段不要求跨库分布式事务，也不声称跨事务原子性**；以下给出逐崩溃点的可执行恢复/对账策略。

**现有幂等基础（源码事实，非设计假设）**：
- Coordinator 侧：`consume()` 对同 `operation_id` + 相同绑定幂等返回既有 signed receipt；若 operations 存在但 receipt 缺失 → 所属 Scope 健康状态标记 `INDETERMINATE` 并抛 `CoordinatorIndeterminate`（`coordinator.py:414-430,502-510`）。
- Adapter 侧：`consume_for_grant` 命中本地缓存 receipt 时不重发 consume，仅校验绑定一致性（`adapter.py:293-315,326-329`）；`coordinator_receipt_for_operation` 返回签名验证后的缓存 receipt（`adapter.py:326-329`）。
- 客户端侧：`CoordinatorUnavailable` = transport failure with unknown outcome，调用方必须以同 `operation_id` 重试（`client.py:34-35,70-84`）。
- **三类幂等必须严格区分（R2）**：

| 幂等类别 | 当前状态 | 依据/边界 |
|---|---|---|
| **Budget Consume 幂等** | **已实现** | Coordinator + Adapter 双层，同 `operation_id` 返回既有 receipt，不重复扣费（`coordinator.py:414-430` + `adapter.py:293-315`）。 |
| **Allocation 操作幂等** | **待实现**（B2-3.1-B） | 数据库 `UNIQUE(scope_id, operation_id)` + `version` CAS + 状态机幂等返回（§4.4/§5），本阶段只有设计。 |
| **外部资源执行幂等** | **未实现**（NOT IMPLEMENTED） | 当前**无**外部资源幂等机制；`ExecutionStore.execute_once` **不是**其实现——见下方"外部执行幂等边界"。 |

**外部执行幂等边界（R3 关键更正）**：
- `ExecutionStore.execute_once`（`execution_store.py:140-158`）及其类注释（`execution_store.py:17-23`）**明确限定**：callback 必须是"deterministic local function without external side effects"，且明令 "Do not use this transaction pattern for network/API tools"。它把本地 callback 与结果记录在**同一 SQLite 事务**内，只对确定性本地函数安全。
- **禁止**把 `execute_once` 描述为外部资源执行幂等的实现依据或先例。外部工具/网络/API 有真实副作用，无法回滚，"事务内执行 + 事务内落账"对它们不成立。
- **未来资源所有者协议至少需支持**（DESIGN，未来接口要求，当前均不存在）：① 接收稳定 `operation_id`；② 同 `operation_id` + 相同绑定返回原操作结果；③ 同 `operation_id` + 不同绑定拒绝请求；④ 资源状态变更与幂等记录之间提供**原子性**；⑤ 支持查询操作最终状态；⑥ 支持旧 epoch fencing（§2.7）。
- **若资源所有者不支持上述能力**：不得声称重试不会重复分配；不得直接重新 dispatch；不得自动释放 RESERVED；所属 Scope 健康状态必须转 `INDETERMINATE`，AllocationRecord 保持 RESERVED 并等待权威对账（§2.5、§4.5、§6.1 C3）。

**逐崩溃点恢复矩阵**：

| 崩溃点 | 已提交状态 | 是否重复扣费 | 是否重复占容量 | 是否重复外部执行 | 恢复/对账策略 |
|---|---|---|---|---|---|
| C1. Consume COMMIT 后、Reserve 前崩溃 | Budget 已消费；Allocation 无记录 | 否（Coordinator+Adapter 幂等） | 否（未 reserve） | 否（未 dispatch） | 由恢复发现机制（§6.2）检出：同 `operation_id` 幂等 consume 返回既有 receipt，补建 Reservation（同绑定、同 amount）。此窗口是 Admission-based 固有部分成功，允许存在但须有持久化恢复标记（§6.2）。 |
| C2. Reserve COMMIT 后、Dispatch 前崩溃 | Budget 已消费；Allocation=RESERVED | 否 | 否（reserve 幂等） | 否（未 dispatch） | 重试同 `operation_id`：reserve 幂等返回既有 RESERVED（§4.2 步骤 2）；从 RESERVED 继续 dispatch，**不重新 reserve**。 |
| C3. Dispatch 后结果未知（timeout/5xx/transport） | Budget 已消费；Allocation=RESERVED | 否 | 否 | **未知——不得假设幂等** | 按 unknown outcome：保留 RESERVED，禁止 release/reclaim，禁止盲目重新 dispatch（外部执行幂等未实现）；用 `get allocation` + 资源所有者状态查询（当前不可用，故所属 Scope 健康状态转 `INDETERMINATE`）等待权威结果。不得因 timeout 判定失败或资源释放。 |
| C4. 相同 operation_id 重试 | 视首尝试进度 | 否（consume 幂等） | 否（reserve 幂等） | **仅当资源所有者持久化 operation_id 才安全** | 单一权威键 `(scope_id, operation_id)` + `version` CAS；consume 用既有 receipt；reserve/commit/release 幂等返回；**外部 dispatch 由资源所有者幂等保证，不由本地 `execute_once` 保证**；绑定不一致 → 409。资源所有者不支持幂等时禁止重试外部执行，所属 Scope 健康状态转 `INDETERMINATE`。 |
| C5. 容量不足但 Budget 已消费 | Budget 已消费；Allocation 无记录（reserve 被 409 拒绝） | 否 | 否 | 否 | reserve 前置**只读**容量预检；若并发下仍失败，写 `reconciliation_pending` 持久化标记（§6.2），保留 receipt 供对账；不得重复扣费或占用未获容量。 |
| C6. 重复请求 | 不变 | 否 | 否 | **外部执行不自动去重** | 全链路：consume（Coordinator+Adapter）、reserve/commit/release（§5）幂等；外部执行幂等仅当资源所有者支持（否则所属 Scope 健康状态转 `INDETERMINATE`）；只有不同参数才 409。 |

**对账策略（可执行，不依赖跨库原子）**：
- 以 `operation_id` 为对账主键，周期性比对三类状态：Coordinator receipt（预算已消费）、AllocationRecord（RESERVED/COMMITTED/终态）、ExecutionStore/Journal RESULT（执行结果）。
- 三态不一致时**不自动修改容量**，标记 Scope 健康状态 `INDETERMINATE`（§4.5）/ `reconciliation_pending`（§6.2），走受控流程；AllocationRecord 状态不变。与 `coordinator.py:423-426,574-579` 的 health fail-closed 风格一致。
- C1/C5 的补建 Reservation 必须是同 `operation_id`、同绑定、同 amount 的幂等操作；若原 reserve 因容量不足从未成功，补建仍受容量约束，不得绕过。
- 不得用"预算已消费"推断"资源已分配"，也不得用"资源已释放"推断"预算应退款"——两账独立（§1.3、§9.6）。
- 所有 unknown outcome 一律 fail-closed：保留容量、不自动释放、不自动 reclaim、不盲目重试外部执行（§2.5、§8.2）。

### 6.2 恢复发现：权威关联与任务生命周期（R2 建立，R3 补全，DESIGN_HOLD）

§6.1 C1 原仅规定"调用方重试后补建 Reservation"；R2 方案 B 假设能从 `operations LEFT JOIN receipts LEFT JOIN allocations` 直接筛出 C1 遗留。**R3 发现该假设不成立**，本节重新分析并给出结论。

#### 6.2.1 源码事实约束（R3 核查）

1. **当前 `operations` 表没有 `scope_id`**：字段为 `operation_id`(PK)、`gateway_id`、`lease_id`、`global_lease_grant_digest`、`execution_grant_digest`、`request_digest`、`global_sequence`(UNIQUE)、`lease_used_count`、`global_used_count`、`committed_at`（`coordinator.py:144-156`）。全文件 `scope_id` 出现次数为 **0**。
2. **Allocation 唯一键是 `(scope_id, operation_id)`**（§4.4/§7.1），仅靠 `operation_id` 无法恢复出 `scope_id` / `amount` / `resource_root_id`。
3. **已签名 receipt 不含 Allocation 字段**：receipt 必签字段为 `receipt_version/coordinator_id/coordinator_key_id/global_budget_id/global_sequence/gateway_id/lease_id/global_lease_grant_digest/execution_grant_digest/operation_id/request_digest/lease_used_count/global_used_count/committed_at`（`receipts.py:47-58`），无 `scope_id`/`amount`/`resource_root_id`。grant 的 `quota_limit` 是 per-Lease 消费上限而非预留份额（`grants.py:28`）。
4. **无 Allocation 专用分页接口**：`lookup_operation` 是单点查询（`coordinator.py:502`、`client.py:134`、`http_api.py:156`）；生产代码无 `unresolved`/`cursor_seq`/`reconciliation_tasks`/`allocation_epoch` 实现。
5. **不是所有 Budget Consume 都产生 Allocation**：现有 D9 准入链路只 consume（`agent_runtime.py:82-94`），尚未接入 reserve；把全部 consume 当作待补建 Allocation 会把所有历史预算操作误判为遗留。

**结论**：R2 的 `operations LEFT JOIN allocations` 在 `scope_id` 缺失的前提下，既无法构造 Allocation 唯一键，也无法区分哪些 consume 属于 Allocation 管理范围。**该关联关系当前无法从权威源码证明 → 本节判定 `DESIGN_HOLD`，不强行选择落地方案。**

#### 6.2.2 C1 权威关联三方案比较（R3）

| 方案 | 机制 | 与 D9 Consume 兼容 | 崩溃窗口 | 重复请求 | 并发恢复安全 | 需改 Consume 路径 |
|---|---|---|---|---|---|---|
| A. 扩展 `operations` | 给预算操作记录增加 Allocation 管理范围标识 + `scope_id`/`amount`/`resource_root_id` | 差：把一个纯预算层表塞入 Allocation 语义，污染已验证 schema | 小（与 consume 同事务写入），但字段须在 consume 请求中可用——当前 consume 请求无这些字段，需上游新增 | 由 `operation_id` PK 幂等 | 依赖 `UNIQUE(scope_id, operation_id)` | **是**（改 consume 写路径与请求结构） |
| **B. 独立 Allocation Intent / Admission Record**（推荐方向，DESIGN_HOLD） | consume **前**先持久化"该 operation 需要 Allocation"的记录，绑定 `operation_id`/`scope_id`/`amount`/`resource_root_id`/`request_digest` | 中：不改 consume 内部语义，仅前置新增写；但引入 Intent↔Consume 窗口 | **Intent persisted → Consume → Reserve 三段各有崩溃点**，须逐段定义（见 6.2.3）；不能声称 Intent 与 Consume 跨事务原子 | 以 `operation_id` 为幂等键，重复请求返回既有 Intent | 以 `UNIQUE(scope_id, operation_id)` + claim/CAS 竞争 | 前置链路新增写（最小改动见 6.2.5），**不改 consume 内部事务** |
| C. 独立 operation→allocation-intent 映射表 | 仅记录哪些 operation 受 Allocation 管理，不承载绑定详情 | 中：与 B 类似但更薄 | 映射与 Allocation 之间仍有窗口；绑定详情仍需另存 | 映射表唯一键幂等 | 同 B | 前置/旁路新增写 |

**比较结论**：方案 B 是唯一能同时回答"哪些 operation 应创建 Allocation""`scope_id`/`amount`/`resource_root_id` 权威来源"的方案——因为这三个字段**不存在于任何现有预算签名数据**（6.2.1），必须由 Allocation 层在准入时显式声明并持久化。方案 A 需改已验证的 consume schema 且上游请求无这些字段；方案 C 只是 B 的薄化变体，绑定详情仍要解决。

#### 6.2.3 方案 B 的 Intent 生命周期（CANDIDATE 事务结构 / DESIGN_HOLD，逐崩溃点）

**状态声明（R4 统一）**：下列 `[1]→[2]→[3]` 顺序仅为**候选（CANDIDATE）事务结构**，用于说明各崩溃点，**不是已冻结的写入时机契约**。Intent 究竟写在 consume 前独立事务、与 consume 同事务、还是其他结构，仍为 `DESIGN_HOLD`（H1）；不得把本节的推演写成"已确定"或"已实现"。

```
[1] Intent persisted (CANDIDATE: operation_id, scope_id, amount, resource_root_id, request_digest)
       ↓   （CANDIDATE 窗口：事务边界未定）
[2] Budget Consume (Coordinator 单事务, coordinator.py:409-500)
       ↓
[3] Allocation Reserve (独立事务, §4.2)
       ↓ dispatch
```

| 崩溃点（候选结构下） | 已持久化 | 恢复语义（CANDIDATE） | 禁止 |
|---|---|---|---|
| [1] 后、[2] 前 | 仅 Intent，无 receipt | 扫描发现无 receipt 的 Intent → 属"准入未完成"，**不补建 Allocation、不 consume**（避免替调用方做准入决策）；标记 `MANUAL_REVIEW` 或等调用方显式重试 | 不得自动 consume（会把已被拒绝的操作扣费） |
| [2] 后、[3] 前（C1） | Intent + receipt，无 Allocation | 扫描发现"有 Intent + 有 receipt + 无 Allocation" → 判定为真 C1 遗留；按 Intent 绑定幂等补建 Reservation | 不得绕过容量约束；不得重复扣费；不得无 Intent 就补建 |
| [3] 后、dispatch 前 | Intent + receipt + RESERVED | reserve 幂等返回，从 RESERVED 继续 | 不得重新 reserve |
| dispatch 后未知 | 同上 | 按 C3（§6.1）unknown fail-closed | 不得自动 release/reclaim/重试外部执行 |

- **Intent 与 Consume 不跨事务原子**：在候选结构下 [1] 与 [2] 是两个事务，中间崩溃留下"无 receipt 的 Intent"，由上表处理；**不得声称原子**。若 H1 最终选择"与 consume 同事务"，本节崩溃点须整体重定义。
- **客户端重试不是系统级恢复保证**：调用方重试只是幂等安全网（§6.1），系统级发现必须靠 Intent 扫描（本节 `DESIGN_HOLD` 设计），不得因客户端会重试就声称系统具备自动恢复能力。
- **schema 字段是候选模型**：`allocation_intents` 的列（§7.1）是候选模型，不是现有 `DATA_MODEL.md` 或 Coordinator schema 的字段；不得在示例或接口中暗示已有生产实现。
- **R5 关键补充——Intent 时机决定扫描可见性**：上述 `[1]→[2]` 顺序是否成立直接影响 §6.2.6 增量游标能否发现 C1 遗留。若 Intent 在 consume 前/同事务提交（情况 A），扫描到该 operation 时 Intent 已可见；若允许 consume 后延迟提交（情况 B），operation 可能在 Intent 出现前被扫描、按§6.2.4 底线 1 跳过并推进游标，之后增量扫描不再重访该行。因此 **H1 未决时不得无条件声称单游标防漏扫**；三种情况的适用条件与补偿发现要求见 §6.2.7。

#### 6.2.4 冻结安全底线与唯一待决项清单（DESIGN_HOLD）

**冻结安全底线（可确定，全文 MUST）**：
1. **无权威 Intent 不得推断**：没有权威、经认证的 Allocation Intent，不得推断某个普通 Budget Consume 应产生 Allocation；无 Intent 一律视为普通预算消费（对应 6.2.1.5）。
2. **Intent 绑定字段**：Intent 必须绑定 `operation_id`、`scope_id`、`amount`、`resource_root_id` 与规范化 `request_digest`，缺一即 fail-closed。
3. **Receipt 不能单独证明**：现有签名 Budget Receipt（`receipts.py:47-58`）不含 `scope_id`/`amount`/`resource_root_id`，不能单独证明 Allocation 字段；`operations` 表亦无 `scope_id`（`coordinator.py:144-156`）。
4. **关联不完整即 fail-closed**：Intent、Receipt、Allocation 之间关联不完整或冲突时，拒绝补建/释放，标记 fail-closed；不一致以 `OPERATION_BINDING_CONFLICT`（409）拒绝，或将所属 Scope 健康状态置 `INDETERMINATE`（§4.5）并 fail-closed。
5. **重试不等于自动恢复**：不得因为客户端重试就声称系统具备自动恢复能力；系统级发现依赖持久化 Intent 扫描。
6. **不声称跨库原子**：不得声称跨独立 SQLite 数据库事务（Coordinator ↔ Allocation ↔ ExecutionStore/Journal）原子性（`execution_store.py:61-63`）。
7. **C1 真遗留判据**：`Intent 存在 ∧ receipt 存在 ∧ 对应 (scope_id, operation_id) 的 AllocationRecord 不存在`；三者缺一即非 C1。
8. **关键字段权威来源**：`scope_id`/`amount`/`resource_root_id`/`request_digest` 只来自经认证的 Intent；`operation_id` 与 receipt 的绑定一致性用 `request_digest`/`execution_grant_digest`/`global_lease_grant_digest`（`receipts.py:47-58`、`coordinator.py:415-418`）交叉校验。
9. **扫描完整性依赖 Intent 时机（R5）**：增量游标防漏扫仅在 Intent 前置/同事务（情况 A）下成立；延迟 Intent（情况 B）必须有独立历史 Operation 回扫/补偿发现（§6.2.7）；H1 未决（情况 C）时当前扫描方案为**有条件成立**，未证明发现完整性的路径一律 fail-closed 或 DESIGN_HOLD；不得把缺失 Intent 的普通 Consume 自动推断为 Allocation。

**唯一待决项清单（H1–H8，全文引用；§6.2/§12/§13 编号一致）**：

| 编号 | 待决项 | 状态 |
|---|---|---|
| **H1** | Intent 精确**写入时机与事务边界**：情况 A（consume 前独立事务或与 consume 同事务）/ 情况 B（consume 后延迟提交）/ 情况 C（未决定）——前者留 [1]↔[2] 窗口，后者需改 D9 consume 事务，且**直接决定 §6.2.6 增量游标是否漏扫**（§6.2.7）；取舍未定 | DESIGN_HOLD |
| **H2** | Intent **身份认证与权威性**：是否复用 Gateway envelope 签名（`auth.py:11-59`）、签名主体、字段 digest 口径、是否进 `DATA_MODEL.md` | DESIGN_HOLD |
| **H3** | Intent 与 **Receipt 的稳定关联**：交叉校验字段口径、关联持久化位置、冲突分类，未定 | DESIGN_HOLD |
| **H4** | **悬空 Intent 与过期处理**：无 receipt 的 Intent、TTL、清理策略与 `MANUAL_REVIEW` 触发，未定 | DESIGN_HOLD |
| **H5** | **多 worker 恢复与重复请求语义**：claim 接管后的 lost-claim、重复请求返回语义、扫描租约（`scan_owner`/`scan_expiry`）、`global_sequence` 跨 store/快照恢复的单调性前提，未定 | DESIGN_HOLD |
| **H6** | **重试退避上限及人工处理条件**：`backoff(attempts)` 函数、上限、`MANUAL_REVIEW` 触发阈值，未定 | DESIGN_HOLD |
| **H7** | **稳定窗口阈值与时钟源**：区分"进行中"与"真遗留"（R2 §6.2 遗留项），未定 | DESIGN_HOLD |
| **H8** | **方案取舍**：方案 B 是否最终被独立审查接受，或改用 A/C；本轮只冻结"B 为推荐方向 + 无 Intent 不补建"的安全底线 | DESIGN_HOLD |

**最小代码改动清单（如采纳方案 B，仅登记，本轮不实施）**：① 新增 `allocation_intents` 表与写入（**CANDIDATE**：准入链路 consume 前写入，事务边界见 H1）；② 恢复扫描器（独立 `reconciliation_scan_state` 游标按 `global_sequence` 分页 + Intent/receipt/allocation 三态比对）；③ `reconciliation_tasks` 表（§6.2.5）；④ 不改现有 `coordinator.py` consume 事务、`receipts.py` 签名字段、`DATA_MODEL.md`。

#### 6.2.5 `reconciliation_tasks` 可发生命周期（R3 补全，R4 一致性修订，DESIGN / NOT IMPLEMENTED）

R2 提出任务表但未定义唯一性/领取/竞争/游标/重试；R3 冻结了基本语义。**R4 修正两处不一致**：(a) 旧文字承诺过期 `CLAIMED` 可接管，但 claim SQL 仅允许 `state IN ('PENDING','RETRYING')`，二者矛盾，本节以双路径 SQL 消除；(b) `cursor_seq` 挂在每条任务行上无法表达权威扫描进度，独立扫描游标改由 §6.2.6 的 `reconciliation_scan_state` 持久化。本节冻结任务状态与领取/fencing 语义，全部 DESIGN / NOT IMPLEMENTED。

**字段（最小集，对齐任务包）**：`task_id`(PK)、`operation_id`、`scope_id`、`kind`、`state`、`version`(CAS)、`attempts`、`claim_owner`、`claim_token`、`claim_expiry`、`next_attempt_at`、`evidence_ref`、`created_at`、`updated_at`、`last_attempt_at`。`cursor_seq` 已从任务行移除，改由 §6.2.6 独立实体持久化。

##### 6.2.5.1 任务状态语义（冻结）

注意：此处 `PENDING` 是**任务状态**，与 AllocationRecord 的 `PENDING`（§2.6）语义不同，不得混用。

| 状态 | 进入条件 | 允许的下一状态 | 终止性 |
|---|---|---|---|
| `PENDING` | 扫描器首次创建任务（`INSERT ... ON CONFLICT DO NOTHING`）；或 `CLAIMED` 租约过期后由扫描器重置 | `CLAIMED`（领取） | 否 |
| `CLAIMED` | `PENDING`/`RETRYING` 经路径 A 领取成功；或过期 `CLAIMED` 经路径 B 接管成功 | `RETRYING`（执行失败）、`RESOLVED`（成功）、`MANUAL_REVIEW`（超限/证据缺失）、`PENDING`（租约过期） | 否 |
| `RETRYING` | `CLAIMED` 任务执行失败并写入 `next_attempt_at = now + backoff(attempts)` | `CLAIMED`（到时重新领取）、`MANUAL_REVIEW`（退避超限，H6） | 否 |
| `RESOLVED` | 持 §2.5 权威证据且任务目标达成，状态推进与容量变更在同一事务内 CAS 成功 | 无 | **是（不可变）** |
| `MANUAL_REVIEW` | `attempts` 达上限、epoch/fencing 证据长期不可得、三态长期不一致、或涉及 NOT IMPLEMENTABLE 的释放/回收路径 | 无（仅人工介入，不得自动释放容量） | **是（不可变）** |

##### 6.2.5.2 claim 伪 SQL（两条领取路径，冻结）

**路径 A——首次领取或正常重试**：状态为 `PENDING` 或 `RETRYING`，满足 `next_attempt_at` 条件，通过 version CAS。

```sql
UPDATE reconciliation_tasks
   SET state = 'CLAIMED', claim_owner = :worker, claim_token = :token,
       claim_expiry = :now + :lease, version = version + 1, updated_at = :now
 WHERE task_id = :task_id
   AND state IN ('PENDING', 'RETRYING')
   AND (next_attempt_at IS NULL OR next_attempt_at <= :now)
   AND version = :expected_version;
-- changed = 1 → 领取成功；changed != 1 → 领取失败（版本已被推进或时间窗未到），禁止继续
```

**路径 B——过期任务接管**：状态必须为 `CLAIMED`、`claim_expiry < now`，通过 version CAS，**原子替换** `claim_owner`/`claim_token`/`claim_expiry`，version **严格递增**。

```sql
UPDATE reconciliation_tasks
   SET state = 'CLAIMED', claim_owner = :worker, claim_token = :new_token,
       claim_expiry = :now + :lease, version = version + 1, updated_at = :now
 WHERE task_id = :task_id
   AND state = 'CLAIMED'
   AND claim_expiry < :now
   AND version = :expected_version;   -- 接管者按读到的旧 version 提交
-- changed = 1 → 接管成功；旧 (claim_owner, claim_token, version) 立即失效
-- changed != 1 → 接管失败（租约未过期或已被他人接管）
```

两条路径可在事务内先读状态再择一执行；**不得**用只含 `state IN ('PENDING','RETRYING')` 的单条语句声称支持过期接管（R4 修正点）。`BEGIN IMMEDIATE` 串行化，同一任务只有一个有效 claim。

##### 6.2.5.3 旧 worker fencing（冻结）

- worker 领取时取得的 fencing token = `(task_id, claim_owner, claim_token, 领取后 version)`；claim 成功后旧 worker 的 token 立即失效。
- 每次接管（路径 B）原子替换 `claim_owner`/`claim_token` 并递增 version，**旧 version/token 立即失效**。
- worker 写结果（含容量推进）必须**同时**验证 task identity、claim owner、claim token 与 version：

```sql
UPDATE reconciliation_tasks
   SET state = :next_state, evidence_ref = :ref, version = version + 1, updated_at = :now
 WHERE task_id = :task_id
   AND claim_owner = :worker
   AND claim_token = :token
   AND version = :claimed_version     -- 领取成功时读到的 version+1
   AND state = 'CLAIMED';
-- changed != 1 → lost-claim：回滚本事务（含任何容量推进），返回明确失败，禁止静默成功
```

- 旧 worker 即使恢复运行，因 `claim_owner`/`claim_token`/`version` 已变，其写入 `changed=0`，**不能覆盖新 worker 的状态或证据**。
- 不能仅依赖 worker 自觉停止；结果写入、容量推进与任务状态推进在**同一事务**内完成，CAS 失败整体 rollback。

##### 6.2.5.4 并发与崩溃语义（五种场景，冻结）

| 场景 | 唯一成功者 | CAS 失败行为 / 结果 |
|---|---|---|
| 1. 两 worker 同时领取同一 `PENDING` task | 路径 A `changed=1` 的 worker（同一 version） | 另一者 `changed=0`，领取失败，放弃或改领取其他任务 |
| 2. 两 worker 同时接管同一过期 `CLAIMED` task | 路径 B `changed=1` 的 worker | 另一者 version 已变 → `changed=0`，接管失败，不得覆盖 |
| 3. 旧 worker 在租约过期后恢复 | 接管成功的新 worker | 旧 worker 写结果因 `claim_owner`/`version` 失配 `changed=0` → lost-claim，回滚、返回明确失败 |
| 4. 新 worker claim 后崩溃 | 无结果写入，任务仍为 `CLAIMED` | 租约 `claim_expiry` 到期后由其他 worker 经路径 B 接管；未推进容量，无双花 |
| 5. worker 写结果与租约接管并发 | 先提交且 CAS 成功者 | 若接管先提交，写结果的 CAS 因 version/token 失配失败 → lost-claim 回滚；若写结果先提交，接管读取到的 version 已是新值，按旧 version 提交则 `changed=0`，不会误伤已完成结果 |

所有状态更新带 `version` 条件，`changed != 1` → 放弃或重领，禁止无条件更新（H5：多 worker 恢复与重复请求语义仍 DESIGN_HOLD）。

##### 6.2.5.5 事务边界与当前状态

任务创建/领取/状态推进各自独立事务（非 consume 事务）；补建 Reservation 成功与任务状态推进在**同一 reserve 事务**内完成（避免"已补建但任务未标记"二次窗口）；claim/CAS 更新在独立短事务内完成。

**当前状态**：`reconciliation_tasks` 为 **DESIGN / NOT IMPLEMENTED**；生产代码无此表、无 claim/CAS 实现。B2-3.1-B 不得实现为"已具备"能力；退避上限/人工条件见 H6，多 worker 语义见 H5，Intent 认证见 H2。

#### 6.2.6 独立持久化扫描游标与防漏扫（R4 新增，R5 补充完整性条件，DESIGN / NOT IMPLEMENTED）

R3 把 `cursor_seq` 放在每条 `reconciliation_tasks` 行上，无法表达"权威扫描进度"，且可能导致多任务各持一个游标而互相覆盖。R4 新增**独立**扫描状态实体，与任务表职责分离。**R5 重要限定**：本节的"防漏扫"仅在 §6.2.7 情况 A（Intent 前置/同事务）下无条件成立；延迟提交（情况 B）或 H1 未决（情况 C）时必须叠加历史 Operation 回扫/补偿发现，单靠本游标不能声称无漏项窗口。

##### 6.2.6.1 独立实体 `reconciliation_scan_state`（候选 schema，见 §7.1）

| 字段 | 类型 | 语义 |
|---|---|---|
| `scan_id` | TEXT PK | 固定值 `GLOBAL`（见下方范围冻结） |
| `cursor_seq` | INTEGER | 已完成扫描的权威边界，取 `operations.global_sequence`（`coordinator.py:151`） |
| `version` | INTEGER | CAS 版本号，游标推进必须带 version 条件 |
| `scan_owner` / `scan_expiry` | TEXT / INTEGER | 可选扫描租约，防止多扫描器并发推进（H5，DESIGN_HOLD） |
| `updated_at` | INTEGER | 最近推进时间 |

**扫描范围冻结：全局单游标**（`scan_id='GLOBAL'`），**不按 scope 分片**。理由：`global_sequence` 是全局单调序列（`coordinator.py:151,113`），单游标可无歧义表示"扫到何处"；按 scope 分片需要 per-scope 单调序列，当前源码无此能力。不得同时混用全局游标与 scope 游标。

##### 6.2.6.2 游标推进规则（十问，冻结语义）

1. **扫描页如何读取**：`SELECT ... FROM operations WHERE global_sequence > :cursor ORDER BY global_sequence LIMIT :page_size`，在 `BEGIN IMMEDIATE`（或只读一致性快照）事务内按稳定单调序列读取。
2. **哪些记录需创建 task**：按 §6.2.4 C1 真遗留判据（`Intent 存在 ∧ receipt 存在 ∧ 无 Allocation`）或 C5 容量标记筛出；无 Intent 的普通 consume 跳过（§6.2.4）。**该判据仅在 §6.2.7 情况 A 下可直接判定**；情况 B/C 下「扫描时无 Intent」不等于「永远无 Intent」，须由补偿发现重新检查（§6.2.7）。
3. **task 创建与游标推进如何关联**：在**同一 `BEGIN IMMEDIATE` 事务**内先按 `UNIQUE(kind,operation_id,scope_id)` 幂等创建 task（`ON CONFLICT DO NOTHING`），再推进 `cursor_seq`（带 `version` CAS）；整页成功才 commit。
4. **页面中部分记录处理失败是否推进**：**不推进**游标（整页回滚），下一轮重扫；因 task 幂等唯一约束，重扫不会重复创建逻辑任务。
5. **task 创建后、游标推进前崩溃**：二者在同一事务 → 全部 rollback，任务未创建、游标未推进；下一轮从旧游标重扫，无窗口。
6. **游标推进后、task 创建前崩溃**：不存在此窗口——契约规定顺序为"先建 task、后推进 cursor"且同事务；若实现采用相反顺序即违反本契约。
7. **新 operation 插入如何避免漏扫**：新 operation 的 `global_sequence` 单调更大，游标只前进到已处理页的最大 sequence，**新增 operation 行本身**必在后续页被扫到；但这**不保证其 Intent 在扫描时已可见**（§6.2.7 情况 B）——无 Intent 被跳过的行不会由增量扫描重访，须靠历史 Operation 回扫/补偿发现（§6.2.7）。
8. **多扫描器并发如何用 version CAS**：游标推进带 `version` 条件，`changed != 1` → 本轮放弃、下轮重试；可选 `scan_owner`/`scan_expiry` 租约保证同一时刻只有一个扫描器推进（H5，DESIGN_HOLD）。
9. **系统重启后如何恢复扫描**：从 `reconciliation_scan_state.cursor_seq` 续扫；扫描状态与任务表各自独立持久化、各自恢复。
10. **历史未完成任务如何周期性重扫**：独立于 sequence 游标，按 `state IN ('PENDING','RETRYING') AND next_attempt_at <= now` 查询 `reconciliation_tasks` 重扫；不依赖游标位置。**这是已发现任务的重试，不是历史 Operation 回扫**——它无法发现「曾因无 Intent 被跳过、后来 Intent 才提交」的 operation；该类补偿发现见 §6.2.7。

**序列单调性的设计限制（不得直接假定）**：`operations.global_sequence` 由 `next_global_sequence` 分配（`coordinator.py:113,457,482`），在**单一 Coordinator store、正常写入路径**下 UNIQUE 且单调；源码无更新/回退该列的代码路径，可视为稳定、单调、不可变。但**跨 store 回滚、数据库快照恢复、外部导入**场景下的单调性无源码证明 → 标记 DESIGN_HOLD（并入 H5），不得直接假定成立。

##### 6.2.6.3 三个独立职责（R5 冻结，不得混同）

1. **增量扫描游标**：仅负责发现进入扫描可见范围的新 Operation 行（`global_sequence > cursor_seq`），推进到当前边界；**不负责发现延迟提交的 Intent**。
2. **历史 Operation 回扫 / 补偿发现**：负责发现游标已越过、但之后才出现 Intent 的记录（§6.2.7 情况 B/C）；按时间窗口/状态重扫历史 Operation，或由 Intent 写入事件/索引驱动，独立于增量游标。**其进度由独立的 `reconciliation_compensation_state` 实体持久化（§6.2.7.2.1，R6 新增），不得复用增量游标 `reconciliation_scan_state`，也不得把 task 表重扫当作补偿进度。**
3. **`reconciliation_tasks`**：负责追踪**已发现**任务的重试、claim/fencing 与证据（§6.2.5）；按 `state IN ('PENDING','RETRYING')` 的任务表重扫属于本职责。

**禁止混同**：`reconciliation_tasks` 的任务表重扫 ≠ 历史 Operation 回扫；它无法发现从未建过 task 的延迟 Intent 记录。`done=true` **仅表示本轮扫描到达当前最大 `global_sequence` 边界**，不表示永远没有新任务/延迟 Intent，也不表示所有任务已 `RESOLVED`。

**R7 术语边界（§6.2.7.0）**：`checkpoint progress`、任务完成（`task completion`）、对账完成（`reconciliation completion`）与资源再对账（`resource reconciliation`）都不是 `discovery completeness`。补偿扫描推进 checkpoint 只说明处理进度；即使 task 创建成功，也不能推出该历史范围的延迟 Intent 已被完整发现。所有完整性判断必须回到 §6.2.7.0 的候选条件与 §6.2.7.2.1 的候选完整性字段，不得由进度字段自行推出。


#### 6.2.7 Intent 时机与扫描完整性（R5 新增，DESIGN_HOLD）

H1 未冻结，§6.2.6 的增量游标方案不能无条件宣称防漏扫。本节冻结"不同 Intent 时机下扫描器适用条件"的契约边界，**不选择 H1 的具体方案**，全部 DESIGN_HOLD。R7 进一步澄清：补偿扫描的进度推进与发现完整性是两种不同性质的状态，详见 §6.2.7.0。

##### 6.2.7.0 术语、反例与 checkpoint 推进完整性条件（R7 新增，DESIGN_HOLD）

**定义（冻结语义，R7）**：

- `checkpoint progress`：补偿扫描器已经处理到的 Operation 位置或机制位点（例如时间窗口上界、事件索引位点、backfill 批次边界）。它只表示扫描进度，不表示该位置之前的延迟 Intent 已被完整发现。
- `discovery completeness`：某个历史范围内的相关延迟 Intent 已被发现，或者依据所选机制可证明该范围不会再出现新的相关 Intent；也可由持续补偿发现机制保证即使迟到仍会被再次发现。它是对发现覆盖范围的完整性判断，不是扫描进度。
- 两者是**不同性质的状态，不得相互推导**。`checkpoint progress` 可以由已处理位置直接表达；`discovery completeness` 必须依赖所选补偿机制自身的完整性证据或候选安全性质（见下文），不能由 checkpoint 数值自动生成。
- **checkpoint 越过某条 Operation，不等于该 Operation 的 Intent 已经完整发现。**
- **task 创建成功也不等于该历史范围的发现工作已经完整。** task 只证明已发现项被登记，不证明未发现项不存在。

**明确禁止的推论（R7 冻结）**：

```
checkpoint >= operation.global_sequence
    => Intent discovery complete
```

该推论不得出现在任何实现、测试断言、接口响应语义或恢复逻辑中。也不得以 `done=true`、task 已创建、增量游标已推进或补偿 checkpoint 已提交作为 `discovery completeness` 的等价证据。

**延迟 Intent 并发反例（R7 冻结；时序标签 T1–T7 仅为反例步骤编号，不是 §11 测试矩阵编号）**：

| 步骤 | 事件 | 完整性含义 |
|---|---|---|
| T1 | Operation O committed | O 进入历史 Operation 集合 |
| T2 | Compensation scanner reads O | 扫描器读取 O 并准备按 C1 判据检查 |
| T3 | Intent(O) does not exist yet | 判据读取时权威 Intent 尚不存在，不能据此判定 O 无需 Allocation |
| T4 | Scanner skips O | 扫描器按「无 Intent 即普通消费」跳过 O，未建 task |
| T5 | Intent(O) commits | 权威 Intent 在判据读取之后才提交 |
| T6 | Scanner advances checkpoint beyond O | checkpoint 越过 O，但只表示处理进度，不表示发现完整 |
| T7 | Ordinary resume starts after checkpoint | 普通恢复从新 checkpoint 继续，O 不再被本轮重访 |

**结论（冻结）**：

- 如果没有独立的完整性保障，普通 checkpoint resume 可能**永久漏掉** `Intent(O)`。
- 同库 `BEGIN IMMEDIATE` 只能保证**同一事务内 task 创建与 checkpoint 进度提交**的原子性，不能自动保证 Intent 不会在判据读取之后提交；事务原子性不得被扩展为 Intent 到达完整性。
- 跨库场景不得声称原子性或无漏项；跨库只能保证每库内原子，进度与 task 分离窗口必须由幂等与重扫边界处理。
- 该时序必须纳入 §6.2.7.3 与 §6.2.7.4 的并发与崩溃分析；缺少完整性证据时，checkpoint 之后的范围保持 `UNKNOWN`/`INCOMPLETE`，不得自动解释为无遗漏。

**checkpoint 推进的安全条件（候选性质，DESIGN_HOLD，未选定）**：

checkpoint 只有在满足所选补偿机制自身的完整性条件时，才能推进其对应的完整扫描边界。以下三项是未来机制必须证明的属性，不代表本轮已假定成立，也不代表已选定具体算法：

1. **封闭边界（Closed Boundary）**：能够证明边界之前不会再出现迟到 Intent。此时完整边界可由该证明支撑；证明范围之外仍不得外推。
2. **持续补偿（Continuous Compensation）**：即使 Intent 在 checkpoint 推进后到达，仍存在独立机制再次发现它。此时 checkpoint 之后仍需保持补偿发现责任，不能因进度推进而停止。
3. **安全重扫（Safe Rescan）**：保留足够的重扫范围，使延迟 Intent 不会因 checkpoint 推进而永久失去发现机会。此时必须持久化重扫边界或等价责任，且恢复时从该边界而非仅从 checkpoint 继续。

**无法证明任一适用条件时（fail-closed，冻结）**：

- 不得宣称该范围 `discovery complete`。
- 不得仅凭 checkpoint 推进宣称扫描成功。
- 必须保留未完成状态、延迟推进完整边界，或进入 `DESIGN_HOLD`；候选字段可表达为 `completeness_state=UNKNOWN` 或 `INCOMPLETE`，保留 `rescan_boundary`/`discovery_responsibility`。
- 不得把不确定状态解释为无遗漏，也不得用 CAS 成功把 `UNKNOWN` 范围标记为 `COMPLETE`（见 T55）。
- 具体补偿算法（时间窗口重扫 / Intent 事件索引 / 定期 backfill）仍全部候选；本轮只冻结「无完整性证据则不得把 checkpoint 当作完整发现证明」的停止条件。

##### 6.2.7.1 三种候选情况

| 情况 | Intent 时机 | 增量扫描适用性 | 前提与限制 |
|---|---|---|---|
| **A. Intent 前置/同事务** | Intent 在 consume 前已提交，或与 consume 在同一原子事务内提交 | Operation 被扫描时 Intent 已可见；§6.2.6 增量扫描可依 Intent+Receipt+无 Allocation 判定建 task；C1 真遗留判据（§6.2.4 底线 7）成立 | 须明确同一数据库、事务隔离与持久化前提；若跨库则不声称原子（§6.2.4 底线 6）；不得把不同 store 的可见性当作已证明 |
| **B. Intent 延迟提交** | consume 先提交，Intent 之后才提交 | Operation 可能在 Intent 出现前被扫描并按 §6.2.4 底线 1 跳过、游标已越过；**单靠 `global_sequence > cursor_seq` 无法发现延迟出现的 Intent** | 必须有独立补偿发现机制（§6.2.7.2）；不得把普通 task 重试查询或 task 表重扫当作历史 Operation 回扫 |
| **C. 时机未决定（当前）** | H1 = DESIGN_HOLD | 当前扫描方案为**有条件成立**，不得声称全局单游标已无条件解决防漏扫 | 任何不能证明发现完整性的路径必须 fail-closed 或标 DESIGN_HOLD；不得将缺失 Intent 的普通 Consume 自动推断为 Allocation |

##### 6.2.7.2 补偿发现机制（候选，DESIGN_HOLD，不选定）

- 候选 1：按时间窗口/状态周期性重扫历史 Operation（例如扫描 `committed_at` 落在窗口内且"有 receipt、无 Intent、无 Allocation"的行）；窗口与时钟源并入 H7（DESIGN_HOLD）。
- 候选 2：Intent 写入事件/索引驱动——Intent 提交时插入一条补偿发现项，由 §6.2.5 任务机制处理；事件与索引的持久化位置未定（H2/H3）。
- 候选 3：定期执行 reconciliation backfill，可证明覆盖延迟 Intent 窗口（覆盖边界依赖 H7）。
- 三者均为候选，**不得在 H1/H7 冻结前声称任一已选定或已实现**；补偿发现本身也须满足 task 唯一约束与 fencing（§6.2.7.3/§6.2.7.4）。

##### 6.2.7.2.1 独立补偿扫描状态实体 `reconciliation_compensation_state`（候选 schema，见 §7.1；R6 新增，DESIGN / CANDIDATE / NOT IMPLEMENTED）

R5 §6.2.7.3/§6.2.7.4 已要求补偿扫描具备 version CAS、可选租约、幂等建 task 与进度提交，但当时 §7.1 只定义了增量游标 `reconciliation_scan_state`（`scan_id='GLOBAL'`），没有为补偿扫描定义自己的持久化进度实体——存在契约缺口：文档要求补偿进度可 CAS、可恢复、可与 task 创建协调，却未说明该进度存于何处、由谁推进。R6 补全这一**抽象接口边界**，不选定具体补偿算法。**R7 进一步澄清：R6 的 `checkpoint` 只表达 `checkpoint progress`，不表达 `discovery completeness`；未来实现至少需要同时表达进度、完整性证据/状态与重扫责任，但本轮不创建生产 schema。**

| 字段 | 类型 | 语义 |
|---|---|---|
| `compensation_scan_id` | TEXT PK | 补偿扫描身份；至少标识被采纳机制的实例（如 `WINDOW:<window_id>` / `EVENT:<index_id>` / `BACKFILL:<batch_id>`），具体取值随机制候选（§6.2.7.2，DESIGN_HOLD） |
| `checkpoint` | TEXT / INTEGER | 已完成的补偿**进度边界**（watermark/checkpoint），仅表示 `checkpoint progress`；语义依机制而定（时间窗口上界、事件索引位点或 backfill 批次边界），**不是** `operations.global_sequence` 增量游标，也不是完整性证明 |
| `version` | INTEGER | CAS 版本号；补偿进度推进必须带 version 条件；CAS 成功不得自动把 `completeness_state` 改为 COMPLETE |
| `comp_owner` / `comp_expiry` | TEXT / INTEGER | 可选租约：owner 为当前补偿扫描器身份，expiry 为过期时间；接管条件为 `comp_expiry < :now` 且 version CAS 成功（H5，DESIGN_HOLD） |
| `last_processed_position` | TEXT / INTEGER | 最近一次成功处理位置（R7 CANDIDATE）；可与 `checkpoint` 相同或由其派生，但语义必须保持为「最近处理位置」，不得承载完整性含义 |
| `completeness_evidence` | TEXT | 完整性证据引用或等价证明（R7 CANDIDATE）；例如封闭边界证明、持续补偿注册证据或安全重扫边界证据；具体格式未定，不冻结 |
| `completeness_state` | TEXT | 候选完整性状态（R7 CANDIDATE），至少需能表达 `INCOMPLETE` / `COMPLETE` / `UNKNOWN`；**仅为候选设计，不冻结具体枚举**，COMPLETE 必须可追溯到 `completeness_evidence` |
| `complete_boundary` | TEXT | 已确认完整的范围边界（R7 CANDIDATE）；只能由 `completeness_evidence` 支撑，不得由 `checkpoint >= operation.global_sequence` 推出 |
| `rescan_boundary` | TEXT / INTEGER | 必须保留的重扫边界或等价起点（R7 CANDIDATE）；`completeness_state` 为 UNKNOWN/INCOMPLETE 时不得丢弃，恢复时须与该边界一起续扫 |
| `discovery_responsibility` | TEXT | 补偿发现责任归属（R7 CANDIDATE）；用于持续补偿或安全重扫尚未闭合时记录谁负责再次发现迟到 Intent |
| `updated_at` | INTEGER | 最近推进时间 |

**接口边界冻结（不选定具体机制）**：
- 本实体与 `reconciliation_scan_state` 是**两个不同职责的实体**：增量游标负责新 Operation 发现（§6.2.6），本实体负责历史 Operation 回扫的已完成边界（§6.2.7）。**增量扫描游标不得被复用为补偿扫描 checkpoint**，二者的 `version`、租约与恢复位置互不共享。
- **不得把 `reconciliation_tasks` 表重扫当作补偿扫描进度**：任务表重扫是已发现任务的重试（§6.2.6.3 职责 3），不是历史 Operation 回扫的 checkpoint。
- 补偿扫描的 CAS、租约接管与进度推进均以本实体的 `version` / `comp_owner` / `comp_expiry` 为持久化对象（§6.2.7.3）；完整性状态若实现，也必须以本实体为对象并带独立证据条件，**不得借用增量游标 version，也不得用 CAS 成功替代完整性证据**。
- `checkpoint` 仅表示进度；`complete_boundary` / `completeness_state` / `completeness_evidence` 表示发现完整性。二者**不得合并成同一个含义不明的字段**，也不得从进度字段自动生成完整性状态。
- 恢复时**必须从本实体已持久化的 `checkpoint` 恢复，或安全地重做扫描**（幂等 + task 唯一约束，§6.2.7.4）；当 `completeness_state` 为 UNKNOWN/INCOMPLETE 时，还必须恢复 `rescan_boundary`/`discovery_responsibility`，**不得仅从新 checkpoint 继续而丢弃未完成重扫范围**。
- R7 新增字段全部为 **DESIGN / CANDIDATE / NOT IMPLEMENTED**，不代表当前数据库已有该字段，不创建生产 schema；`checkpoint` 编码、机制实例 ID、窗口/位点来源与完整性证据格式均并入 H5/H7，保持 DESIGN_HOLD。不得声称补偿扫描已实现或某机制已选定。

##### 6.2.7.3 崩溃与并发语义（冻结契约，适用于任何被采纳的补偿机制）

**进度持久化对象**：补偿扫描的进度统一持久化于 `reconciliation_compensation_state`（§6.2.7.2.1），不得存放在增量游标 `reconciliation_scan_state` 或 `reconciliation_tasks` 中。下表各场景的「进度提交/回滚/恢复」均指该实体；完整性状态与重扫边界同样以该实体为候选持久化对象。R7 要求该矩阵必须覆盖延迟 Intent 时序（§6.2.7.0 T1–T7），不得只分析 task 与 checkpoint 的事务原子性。

| 场景 | 结果 / 唯一成功者 |
|---|---|
| 判据读取时 Intent 尚不存在 | 不能证明完整；按普通消费跳过只说明当时无 Intent，不代表以后无 Intent。该行发现责任转历史补偿，checkpoint 越过不构成完整性证据 |
| Intent 在读取后、checkpoint 提交前到达 | 必须有补偿发现路径或安全重扫边界；同库 `BEGIN IMMEDIATE` 仅保证 task 创建与 checkpoint 进度提交原子，不保证 Intent 不会在判据读取后提交；无独立路径时保持 UNKNOWN/INCOMPLETE |
| Intent 在 checkpoint 提交后到达 | 必须由持续补偿或安全重扫发现；普通 checkpoint resume 不得自动覆盖该迟到 Intent；否则 §6.2.7.0 T1–T7 反例成立，可能永久漏项 |
| task 创建前崩溃 | 可重做发现；同库下进度与 task 均未提交，从旧 checkpoint 与重扫边界重做；跨库下按每库已提交状态做幂等重做 |
| task 创建后、checkpoint 提交前崩溃 | 依赖幂等 task 创建与事务边界；同库整体 rollback 后重做；跨库则进度未推进，重扫命中 `UNIQUE(kind,operation_id,scope_id)` 不产生第二条逻辑 task，补提进度后仍不得自动标记 COMPLETE |
| checkpoint 提交后崩溃 | 不能把 checkpoint 当作 completeness 证据；恢复必须结合 `completeness_state`/`complete_boundary`/`rescan_boundary`，UNKNOWN/INCOMPLETE 时继续重扫或保持补偿责任 |
| 两个补偿扫描器并发处理同一 Operation | 以本实体 `version` CAS + 可选 `comp_owner`/`comp_expiry` 租约保证单一成功者；**不得借用增量游标 `reconciliation_scan_state.version`**；CAS 成功不得把 UNKNOWN 范围错误标记 COMPLETE（T55） |
| 同一 Operation 被增量扫描与历史补偿扫描同时发现 | 两路都按 `UNIQUE(kind,operation_id,scope_id)` 幂等建 task，只有一条逻辑 task；增量进度写 `reconciliation_scan_state.cursor_seq`、补偿进度写 `reconciliation_compensation_state.checkpoint`，两个实体各自独立按 version CAS 推进，不得互相覆盖、回退或复用 |
| 补偿扫描重复执行 | `checkpoint` 边界 + task 唯一约束保证不重复产生有效 task，也不回退已提交进度；重复执行本身不是完整性证据，不得因此把范围标记为 COMPLETE |
| 完整性证据无法验证 | `completeness_state=UNKNOWN`（或 INCOMPLETE）并保留 `rescan_boundary`/`discovery_responsibility`，不得推进 `complete_boundary`；标 DESIGN_HOLD（并入 H5/H7），不得自动解释为无遗漏 |
| Operation 已提交、Intent 未提交，增量扫描先推进 cursor | 增量扫描按 §6.2.4 底线 1 跳过该普通 consume（不建 task、不补建）；游标推进合法，但该行的发现责任转交历史 Operation 回扫（§6.2.7.2）；不得据此声称该 operation 已被永久判定 |
| Intent 与 Receipt 关联不完整或冲突 | **fail-closed**：不建 task、不补建 Allocation；按 §6.2.4 底线 4 以 `OPERATION_BINDING_CONFLICT`（409）拒绝或置 Scope 健康状态 `INDETERMINATE`（§4.5）；不得「先建后补」 |

**同库边界**：若 task 表与 `reconciliation_compensation_state` 位于同一数据库，`BEGIN IMMEDIATE` 只能保证同一事务内 task 创建与 checkpoint 进度提交的原子性；它**不能自动保证 Intent 不会在判据读取之后提交**，也不能把 checkpoint 提交转化为 `discovery completeness`。完整性边界推进必须由 §6.2.7.0 的候选性质与 `completeness_evidence` 驱动。

**跨库边界**：若 task 库与补偿进度库分属不同数据库，只能保证每库内原子，**不得声称跨 store 原子性或跨库无漏项窗口**（§6.2.4 底线 6、`execution_store.py:61-63`）。「task 已建、进度未提交」或「进度已提交、task 未建」均可能发生；依赖唯一约束 + 幂等重扫 + `rescan_boundary` 收敛，不得用 `execute_once` 冒充跨库幂等保证（§9.12）。

##### 6.2.7.4 补偿发现顺序、进度事务边界与恢复（R6 补全，R7 澄清完整性边界）

补偿发现（任何被采纳的机制）必须按以下 R6 固定顺序执行，「进度」指 `reconciliation_compensation_state.checkpoint`（§6.2.7.2.1）：

1. **读取待补偿的历史 Operation**：按候选机制选定的范围读取（时间窗口 / 事件索引 / backfill 批次），不依赖增量游标 `cursor_seq`。
2. **依据权威 Intent、Receipt、Allocation 判据检查**：按 §6.2.4 底线 1–4/9 的 C1 真遗留判据判定；关联不完整或冲突 → fail-closed（§6.2.7.3），不得补建。判据读取时无 Intent，只能说明当时无 Intent（§6.2.7.0 T3）。
3. **幂等创建 reconciliation task**：按 `UNIQUE(kind,operation_id,scope_id)` + `ON CONFLICT DO NOTHING` 创建；task 创建成功不等于该历史范围发现完整。
4. **持久化补偿扫描进度**：提交 `reconciliation_compensation_state.checkpoint`（带 `version` CAS），标记本轮已处理边界。**该写入只表示 `checkpoint progress`，不是 `discovery completeness`。**

**R7 完整性约束（不改变 R6 四步顺序）**：`complete_boundary` / `completeness_state` / `completeness_evidence` 的推进不是第 4 步的自动副产物。只有当所选补偿机制满足 §6.2.7.0 的候选性质之一并提供 `completeness_evidence` 时，才允许把相应范围标记为 COMPLETE 并推进 `complete_boundary`。证据不可验证时保持 `UNKNOWN`/`INCOMPLETE`、保留 `rescan_boundary`/`discovery_responsibility`，延迟推进完整边界或进入 DESIGN_HOLD；不得自动把不确定状态解释为无遗漏。

**同库原子**：若 task 表与 `reconciliation_compensation_state` 位于**同一数据库**，步骤 3、4 须置于**同一 `BEGIN IMMEDIATE` 事务**：先建 task（幂等）后提交进度，整事务成功才 commit；任一步失败或崩溃 → 整体 rollback，恢复后从旧 checkpoint 与重扫边界重做，无「task 已建但进度未提交」的中间态。**该原子性仅覆盖 task 创建与 checkpoint 进度提交，不覆盖 Intent 到达完整性，也不把 checkpoint 提交转化为 completeness。**

**跨库不保证原子**：若 task 库与补偿进度库**分属不同数据库**，只能保证「每库内原子」，**不得声称跨 store 原子性或跨库无漏项窗口**（§6.2.4 底线 6、`execution_store.py:61-63`）。此时「task 已建、进度未提交」或「进度已提交、task 未建」均可能发生：依赖 task 唯一约束 + 幂等重扫 + `rescan_boundary` 收敛，且必须从持久化 checkpoint 与重扫边界恢复或安全重做；不得用 `execute_once` 冒充跨库幂等保证（§9.12），不得仅凭 checkpoint 宣称发现完整。

**崩溃与并发场景（进度对象 = `reconciliation_compensation_state`）**：

| 场景 | 恢复语义 |
|---|---|
| 判据读取时 Intent 尚不存在 | 不能证明完整；按普通消费跳过仅表示当时状态，继续保留历史补偿责任，不得推进 complete_boundary |
| Intent 在读取后、checkpoint 提交前到达 | 同库事务仍只覆盖 task 与进度；必须有补偿发现路径或安全重扫边界重新检查该 Operation，否则保持 UNKNOWN/INCOMPLETE |
| Intent 在 checkpoint 提交后到达 | 必须由持续补偿或安全重扫发现；普通 checkpoint resume 不得假定已覆盖该迟到 Intent |
| task 创建前崩溃 | 可重做发现；同库进度与 task 均未提交，从旧 checkpoint 与重扫边界重做，无残留 |
| task 创建后、checkpoint 提交前崩溃 | 同库整体 rollback 后重做；跨库则进度未推进，重扫命中唯一约束不重复建 task，补提进度后仍不得自动标记 COMPLETE |
| checkpoint 提交后崩溃 | checkpoint 已持久化但只代表 progress；恢复必须结合 `completeness_state`/`complete_boundary`/`rescan_boundary`，不得把 checkpoint 当作 completeness 证据 |
| 两个补偿扫描器并发 | 本实体 `version` CAS + 可选 `comp_owner`/`comp_expiry` 租约保证单一成功者；失败者放弃本轮、下轮重试；不得借用增量游标 version，也不得用 CAS 把 UNKNOWN 标为 COMPLETE |
| 增量扫描与补偿扫描同时发现同一 Operation | 两路幂等建同一逻辑 task；增量进度写 `cursor_seq`、补偿进度写 `checkpoint`，两实体各自 CAS 推进、互不覆盖 |
| 补偿扫描重复执行 | `checkpoint` 边界 + task 唯一约束保证不重复产生有效 task，也不回退已提交进度；重复执行不是完整性证据 |
| 完整性证据无法验证 | 保持 UNKNOWN/INCOMPLETE，不推进 complete_boundary，保留 rescan_boundary/discovery_responsibility；标 DESIGN_HOLD（H5/H7），不得解释为无遗漏 |
| 补偿扫描创建 task 后、进度提交前崩溃（R6 保留） | task 已持久化；恢复后重扫命中 `UNIQUE(kind,operation_id,scope_id)` 不重复建逻辑 task；未推进的补偿进度按同库/跨库边界回滚或重做 |
| Intent 与 Receipt 关联不完整或冲突（R6 保留） | fail-closed：不建 task、不补建 Allocation；409 拒绝或 Scope 健康状态 INDETERMINATE（§4.5） |

**未决与限制**：checkpoint 编码、机制实例 ID、窗口/位点来源与完整性证据格式并入 H5/H7，保持 DESIGN_HOLD；候选机制（时间窗口重扫 / Intent 事件索引 / 定期 backfill）均未选定，不假定 H1/H5/H7 已解决。R7 新增候选字段全部为 DESIGN / CANDIDATE / NOT IMPLEMENTED，不代表当前数据库已有该字段。本节全部机制为 DESIGN / CANDIDATE / NOT IMPLEMENTED；生产代码无补偿发现、无 `reconciliation_compensation_state`、无 `reconciliation_scan_state`、无 `reconciliation_tasks`（§6.2.5.5/§6.2.6.1），不得把本节语义当作现有能力。

## 7. SQLite 事务设计（`DESIGN`，仅候选）

### 7.1 候选 schema（对齐 `DATA_MODEL.md:226-239`；本阶段不建表）

```
allocation_scopes(
  scope_id TEXT PRIMARY KEY,
  total INTEGER NOT NULL CHECK(total > 0),
  reserved INTEGER NOT NULL DEFAULT 0 CHECK(reserved >= 0),
  committed INTEGER NOT NULL DEFAULT 0 CHECK(committed >= 0),
  health_state TEXT NOT NULL DEFAULT 'HEALTHY' CHECK(health_state IN ('HEALTHY','INDETERMINATE')),  -- §4.5 R5：Scope 健康状态，与 AllocationRecord.state 分离
  CHECK(reserved + committed <= total)
)
allocations(
  allocation_id TEXT PRIMARY KEY,              -- 对应 DATA_MODEL.id
  operation_id TEXT NOT NULL,
  scope_id TEXT NOT NULL,
  gateway_id TEXT NOT NULL,
  amount INTEGER NOT NULL CHECK(amount > 0),
  version INTEGER NOT NULL DEFAULT 1,          -- DATA_MODEL.version / CAS
  reserved INTEGER NOT NULL DEFAULT 0,         -- DATA_MODEL 三计数
  committed INTEGER NOT NULL DEFAULT 0,
  released INTEGER NOT NULL DEFAULT 0,
  allocation_state_commitment TEXT NOT NULL,    -- DATA_MODEL 必填；由状态确定性派生，不接入 proof；不变量见 §2.6
  parent_allocation_id TEXT,                     -- DATA_MODEL 可选；父分配
  owner_agent_id TEXT NOT NULL,                  -- DATA_MODEL 必填；来自 Trusted Runtime Config
  resource_root_id TEXT NOT NULL,                -- DATA_MODEL 必填；绑定 ResourceEdgeRoot.id
  cas_history_id TEXT,                           -- DATA_MODEL 可选；CAS log 引用
  allocation_epoch TEXT,                         -- §2.7 DESIGN_ONLY；资源所有者 epoch 绑定缓存；当前恒 NULL 且 fail-closed，不参与守恒
  state TEXT NOT NULL CHECK(state IN ('PENDING','RESERVED','COMMITTED','RELEASED','RECLAIMED')),  -- R5：不含 INDETERMINATE（那是 Scope 健康状态，§4.5）
  request_digest TEXT NOT NULL,
  resource_snapshot_digest TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  UNIQUE(scope_id, operation_id),
  FOREIGN KEY(scope_id) REFERENCES allocation_scopes(scope_id)
)
allocation_intents(                            -- §6.2 CANDIDATE 事务结构 / DESIGN_HOLD；写入时机见 H1（consume 前仅为候选，不是冻结契约）
  operation_id TEXT NOT NULL,                    -- 与 receipt 的 operation_id 绑定
  scope_id TEXT NOT NULL,                        -- 权威 scope 来源；当前 operations 表无此字段（coordinator.py:144-156）
  amount INTEGER NOT NULL CHECK(amount > 0),
  resource_root_id TEXT NOT NULL,
  request_digest TEXT NOT NULL,                  -- 与 receipt 交叉校验（receipts.py:47-58）
  state TEXT NOT NULL CHECK(state IN ('PENDING','CONSUMED','RESERVED','ABANDONED')),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  UNIQUE(operation_id),
  FOREIGN KEY(scope_id) REFERENCES allocation_scopes(scope_id)
)
reconciliation_tasks(                          -- §6.2；独立持久化恢复任务记录，不并入 AllocationRecord 布尔字段
  task_id TEXT PRIMARY KEY,
  operation_id TEXT NOT NULL,
  scope_id TEXT NOT NULL,
  kind TEXT NOT NULL CHECK(kind IN ('CONSUME_WITHOUT_RESERVE','CAPACITY_EXHAUSTED','THREE_STATE_MISMATCH','MANUAL_REVIEW')),
  state TEXT NOT NULL CHECK(state IN ('PENDING','CLAIMED','RETRYING','RESOLVED','MANUAL_REVIEW')),
  version INTEGER NOT NULL DEFAULT 1,            -- CAS 状态更新（§6.2.5）
  attempts INTEGER NOT NULL DEFAULT 0,           -- 持久化重试次数
  claim_owner TEXT,                              -- 当前领取者（§6.2.5.3）
  claim_token TEXT,                              -- fencing token，接管时原子替换（§6.2.5.3）
  claim_expiry INTEGER,                          -- 领取租约过期时间
  next_attempt_at INTEGER,                       -- 下次允许重试时间（退避，H6）
  last_error TEXT,
  evidence_ref TEXT,                             -- §2.5 权威证据/epoch 关闭确认引用
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  last_attempt_at INTEGER,
  UNIQUE(kind, operation_id, scope_id)           -- §6.2.5.1 任务唯一性
)
reconciliation_scan_state(                     -- §6.2.6；独立持久化增量扫描游标，与任务表职责分离
  scan_id TEXT PRIMARY KEY,                      -- 冻结为单值 'GLOBAL'，全局单游标
  cursor_seq INTEGER NOT NULL,                   -- 已完成扫描边界，取 operations.global_sequence（coordinator.py:151）
  version INTEGER NOT NULL DEFAULT 1,            -- CAS 版本号
  scan_owner TEXT,                               -- 可选扫描租约（H5，DESIGN_HOLD）
  scan_expiry INTEGER,                           -- 可选扫描租约过期时间（H5）
  updated_at INTEGER NOT NULL
)
reconciliation_compensation_state(             -- §6.2.7.2.1（R6 新增，R7 补候选完整性字段）；独立实体
  compensation_scan_id TEXT PRIMARY KEY,         -- 补偿扫描身份/机制实例（WINDOW/EVENT/BACKFILL，H5/H7 HOLD）
  checkpoint TEXT,                               -- 仅 checkpoint progress（窗口上界/事件位点/批次）；非 global_sequence，非完整性证据
  version INTEGER NOT NULL DEFAULT 1,            -- 补偿 progress CAS 版本号；CAS 成功不自动推导 COMPLETE
  comp_owner TEXT,                               -- 可选补偿租约 owner（H5，DESIGN_HOLD）
  comp_expiry INTEGER,                           -- 可选补偿租约过期时间（H5）
  last_processed_position TEXT,                  -- R7 CANDIDATE：最近一次成功处理位置
  completeness_evidence TEXT,                    -- R7 CANDIDATE：完整性证据/等价证明引用，格式未定
  completeness_state TEXT,                       -- R7 CANDIDATE：INCOMPLETE/COMPLETE/UNKNOWN 候选，不冻结枚举
  complete_boundary TEXT,                        -- R7 CANDIDATE：已确认完整范围边界，只能由证据支撑
  rescan_boundary TEXT,                          -- R7 CANDIDATE：必须保留的重扫边界/起点
  discovery_responsibility TEXT,                 -- R7 CANDIDATE：持续补偿/安全重扫的责任归属
  updated_at INTEGER NOT NULL
)
```
- 与现有 `coordinator.py:103-173` 的 6 张表**并列新增**，不改动既有表。
- **三计数语义（§2.6 冻结）**：记录层 `reserved`/`committed`/`released` 是当前分项占用快照（至多一个非零、和=`amount`），不是状态标志也不是历史累计；scope 层同名列是当前全局聚合，二者不得混用。
- `DATA_MODEL.md` 的字段对齐以 §2.6 映射表为准；`allocation_state_commitment` 必填、`PENDING` 枚举补齐、`owner_agent_id`/`resource_root_id` 必填新增。
- CAS 由 `version` + `state` 条件实现（`UPDATE ... WHERE allocation_id=? AND version=? AND state=?`），`changed != 1` → 冲突/不确定。
- `allocation_epoch` 列为**可空缓存绑定**（§2.7 DESIGN_ONLY / NOT IMPLEMENTED）：当前恒 NULL，任何 reclaim/epoch 关闭路径在 NULL 时必须 fail-closed 拒绝；不得由 Coordinator 本地生成该值。
- `reconciliation_tasks` 生命周期见 §6.2.5：`UNIQUE(kind,operation_id,scope_id)` 保证任务唯一；claim 用 `version` CAS + `claim_token`/`claim_expiry` 租约，过期 `CLAIMED` 经路径 B 接管、旧 worker CAS 失败返回 lost-claim 且不得覆盖；`done=true` 非永久完成，历史未完成任务按 state 重扫。创建/领取/推进各自独立事务（非 consume 事务），补建 Reservation 与任务推进在同一 reserve 事务内。
- `reconciliation_scan_state` 见 §6.2.6：独立持久化扫描游标（`scan_id='GLOBAL'` 全局单游标），`cursor_seq` 从任务行移出；页内失败不推进、先建 task 后推进 cursor 同事务；多扫描器用 `version` CAS（扫描租约见 H5）。**R5 限定（§6.2.7）**：本游标仅负责增量发现；延迟 Intent 的历史 Operation 回扫/补偿发现为独立职责（候选机制 DESIGN_HOLD，不选定、不声称已实现）；`done=true` 非永久完成，防漏扫在 H1 未决时为有条件成立。
- `reconciliation_compensation_state` 见 §6.2.7.2.1（R6 新增，R7 澄清）：**独立**持久化补偿扫描进度实体（`compensation_scan_id` 为机制实例、`checkpoint` 为补偿**进度**边界、`version` CAS、可选 `comp_owner`/`comp_expiry` 租约），与增量游标 `reconciliation_scan_state` 职责分离；增量游标不得复用为补偿 checkpoint，task 表重扫不得充当补偿进度。`checkpoint` 只表示 `checkpoint progress`；R7 新增 `last_processed_position`/`completeness_evidence`/`completeness_state`/`complete_boundary`/`rescan_boundary`/`discovery_responsibility` 均为 **DESIGN / CANDIDATE / NOT IMPLEMENTED**，代表当前数据库不存在这些字段、也不创建生产 schema。`completeness_state=COMPLETE` 必须有 `completeness_evidence` 且 `complete_boundary` 与证据范围一致；UNKNOWN/INCOMPLETE 时必须保留重扫边界/发现责任。恢复必须从持久化 checkpoint 与重扫边界续扫或幂等重做，不得仅凭 checkpoint 宣称发现完整；同库时 task 创建与进度提交同一事务，跨库不保证原子（§6.2.7.4）。全部 DESIGN / CANDIDATE / NOT IMPLEMENTED，不创建生产 schema。
- `allocation_scopes.health_state` 为 R5 候选字段（§4.5）：`HEALTHY`/`INDETERMINATE` 是 **Scope 健康状态**，与 `allocations.state` 生命周期态严格分离；`INDETERMINATE` 不得加入 `allocations.state` 枚举，不改 RESERVED/COMMITTED 容量占用，且 fail-closed 禁止新 reserve。
- `allocation_intents` 为 **CANDIDATE 事务结构 / DESIGN_HOLD / NOT IMPLEMENTED**（§6.2.3/§6.2.4，H1–H4）：`scope_id`/`amount`/`resource_root_id` 当前不在任何预算签名数据中（`receipts.py:47-58`、`coordinator.py:144-156`），只能由 Allocation 层显式持久化；**写入时机（是否 consume 前）为候选、未冻结**；无 Intent 的 consume 一律视为普通预算消费，不得补建 Allocation。

### 7.2 事务边界（与 §4.2 一致）

- reserve / commit / release / reclaim **各自单事务**，`BEGIN IMMEDIATE`；容量检查与状态写入同事务；异常 rollback（类比 `coordinator.py:497-500`）。
- 同步参数：`synchronous=FULL`、`busy_timeout=30000`、`foreign_keys=ON`（复用 `coordinator.py:87-93`）。
- 不承诺与 Journal / ExecutionStore 跨库原子（`execution_store.py:61-63` 显式声明限制）。
- Intent / Reconciliation 事务边界（§6.2.3/§6.2.4/§6.2.5，**CANDIDATE / DESIGN_HOLD**）：Intent 的写入时机与事务边界未冻结（H1）——候选结构为 consume 前独立事务（与 consume **不跨事务原子**），也可能与 consume 同事务；任务创建/领取/推进各自独立短事务；补建 Reservation 与任务状态推进在同一 reserve 事务内。**schema 列仅为候选模型，不是现有 DATA_MODEL/Coordinator schema。**
- **R5 扫描完整性事务边界（§6.2.7）**：task 创建与对应扫描/补偿进度优先置于同一数据库事务（先建 task、后推进进度）；增量扫描库与补偿进度库不同时不得声称跨 store 原子性，只能依赖 task 唯一约束 + 幂等重扫收敛，跨库无漏项窗口不可证明、标 DESIGN_HOLD（H5/H7）。
- **R6 补偿进度事务边界（§6.2.7.4）**：补偿发现四步顺序为读取历史 Operation → Intent/Receipt/Allocation 判据检查 → 幂等建 task → 提交 `reconciliation_compensation_state.checkpoint`。进度持久化对象是该独立实体，**不是**增量游标或 task 表。task 与进度同库时置于同一 `BEGIN IMMEDIATE`（先建 task 后提进度，整事务提交）；分库时不保证跨 store 原子，靠唯一约束 + 幂等重扫 + 从 checkpoint 恢复收敛，不声称跨库无漏项窗口，标 DESIGN_HOLD（H5/H7）。
- **R7 checkpoint 完整性事务边界（§6.2.7.0/§6.2.7.4）**：同一 `BEGIN IMMEDIATE` 仅覆盖 task 创建与 `checkpoint progress` 进度提交，**不覆盖 Intent 到达完整性**；`complete_boundary`/`completeness_state` 推进必须依赖 `completeness_evidence` 与 §6.2.7.0 候选性质。跨库仍不保证原子或跨库无漏项；证据不可验证时保持 UNKNOWN/INCOMPLETE、保留 `rescan_boundary`/`discovery_responsibility`，标 DESIGN_HOLD（H5/H7），不得把不确定状态解释为无遗漏。

### 7.3 不变量校验（候选 `assert_allocation_invariants()`）

- 复用 `assert_invariants()` 的 fail-closed 风格（`coordinator.py:522-582`）：校验每个 scope 的 `Available = Total - Reserved - Committed >= 0`、`state` 与三计数一致（§2.6）、终态记录不再计入容量；不变量破坏则 **Scope 健康状态**置 `INDETERMINATE`（§4.5），拒绝新 reserve，AllocationRecord 状态不变。**活动 Allocation 计数口径全文唯一，见 §3.1**：活动状态集合仅 `RESERVED`/`COMMITTED`（**`INDETERMINATE` 是 Scope 健康状态、不是 AllocationRecord 状态、不计入活动记录数**，§4.5），按 `(scope_id, operation_id)` 分组，PENDING Intent/MANUAL_REVIEW 任务状态不计入，RELEASED/RECLAIMED 不计入，无每 scope 记录条数硬上限，唯一约束 `UNIQUE(scope_id, operation_id)`。另校验：无 RECLAIMED 记录由自动路径产生（§2.5）、无同一 operation 的多条活动记录（I2）、**`allocations.state` 不含 `INDETERMINATE`**。
- **R5 补充校验（§6.2.7）**：H1 未决时不得把增量游标当作无条件防漏扫；若无法证明发现完整性，须存在历史 Operation 回扫/补偿发现路径或标 DESIGN_HOLD + fail-closed；task 唯一约束 `UNIQUE(kind,operation_id,scope_id)` 保证增量扫描与补偿发现不产生重复逻辑 task；`done=true` 不得解释为永久完成。
- **R6 补偿进度状态分离校验（§6.2.7.2.1/§6.2.7.4）**：`reconciliation_compensation_state`（补偿进度）与 `reconciliation_scan_state`（增量游标）为两个独立实体，不得互相复用 checkpoint/version/租约；补偿 CAS 必须以 `compensation_scan_id`/`version` 为对象，task 表重扫不得充当补偿进度；同库时 task 创建与进度提交同事务，跨库时不得声称原子或无漏项窗口；机制与 H1/H5/H7 未决时保持 DESIGN_HOLD。
- **R7 checkpoint/completeness 分离校验（§6.2.7.0/§6.2.7.2.1/§6.2.7.4）**：校验不得存在 `checkpoint >= operation.global_sequence => Intent discovery complete` 的正向断言；`completeness_state=COMPLETE` 必须有 `completeness_evidence`，且 `complete_boundary` 不得超出证据覆盖范围；UNKNOWN/INCOMPLETE 时不得推进 `complete_boundary` 且必须保留 `rescan_boundary`/`discovery_responsibility`。`task completion`、`reconciliation completion`、`resource reconciliation` 均不得替代 `discovery completeness`；同库事务原子性不得被扩展为 Intent 到达完整性，跨库不得声称无漏项窗口。
- R3/R4 补充校验：每条 AllocationRecord 须有对应 Intent 绑定（§6.2.4，H1–H4 未决但安全底线冻结）；无重复 task（同 kind/operation_id/scope_id）；无 claim 未过期却被接管的 CLAIMED 任务（§6.2.5.2）；`reconciliation_scan_state` 游标与任务表独立、推进带 version CAS（§6.2.6）；epoch/token 为 NULL 时无 RECLAIMED/撤销写路径（§2.7，fail-closed）。

---

## 8. API 与数据模型（候选，不实现）

### 8.1 接口候选（Coordinator HTTP 风格，参照 `http_api.py`）

| 接口 | 方法/路径候选 | 输入要点 | 成功响应 | 错误分类 |
|---|---|---|---|---|
| reserve | `POST /v1/allocation/reserve` | `scope_id`、`operation_id`、`amount`、`resource_snapshot_digest`、`request_digest` | `AllocationRecord` 快照（RESERVED、version） | 400 BAD_REQUEST / 401 GATEWAY_UNAUTHENTICATED / 403 GRANT_INVALID / 409 ALLOCATION_CAPACITY_EXHAUSTED / 409 OPERATION_BINDING_CONFLICT / 503 COORDINATOR_INDETERMINATE |
| commit | `POST /v1/allocation/commit` | `allocation_id`/`operation_id`、`version`（CAS）、结果确定成功标志 | `AllocationRecord`（COMMITTED） | 409 INVALID_STATE_TRANSITION / 409 OPERATION_BINDING_CONFLICT / 404 NOT_FOUND |
| release | `POST /v1/allocation/release` | 同上 + 原因码；COMMITTED→RELEASED 另需权威资源撤销证据（§2.5，当前 NOT IMPLEMENTABLE） | `AllocationRecord`（RELEASED） | 409 INVALID_STATE_TRANSITION / 403（控制面授权） |
| reclaim | `POST /v1/allocation/reclaim`（`DESIGN`；**当前 fail-closed 拒绝**，NOT IMPLEMENTABLE） | 同上 + 授权凭据 + 原因码 + §2.5 权威资源状态证据引用 + epoch/fencing 结论 | `AllocationRecord`（RECLAIMED） | 403 未授权 / 409 非法转换 / **证据缺失 409/422 拒绝** |
| get | `POST /v1/allocation/lookup`（仿 `/v1/budget/lookup`，`http_api.py:156-158`） | `allocation_id` 或 `operation_id` | `{found, record}` | 404 NOT_FOUND |
| create-intent | `POST /v1/allocation/intent`（§6.2.3/§6.2.4，**CANDIDATE / DESIGN_HOLD**） | `operation_id`/`scope_id`/`amount`/`resource_root_id`/`request_digest`；**写入时机候选：consume 前（H1 未冻结）** | `{found, intent}`（幂等） | 400 / 401 / 409 OPERATION_BINDING_CONFLICT；重复同参幂等返回 |
| list-unresolved | `POST /v1/allocation/unresolved`（§6.2.6，`DESIGN_HOLD`） | `cursor_seq`（独立 `reconciliation_scan_state`，取 `operations.global_sequence`）、`page_size`、稳定窗口阈值（H7） | `{items:[{operation_id, scope_id, request_digest, committed_at, receipt_ref, intent_ref}], next_cursor, done}`；`done=true` 仅本轮扫到最大 sequence，非永久无任务 | 400 BAD_REQUEST / 401 / 503；仅控制面/恢复主体可调用 |
| task claim | `POST /v1/allocation/task/claim`（§6.2.5，`DESIGN`） | `task_id`、`owner`、`version`、`lease_seconds`；路径 A（PENDING/RETRYING）或路径 B（过期 CLAIMED） | `{claimed, task, claim_token}`；CAS 失败返回 `claimed=false`（含 lost-claim） | 409 CAS 冲突 / 401；过期 claim 按路径 B 接管 |

### 8.2 认证与错误映射

- 所有写接口强制 Gateway envelope 签名（`auth.py:11-59`），签名绑定 `method/path/payload`；`method`/`path` 不匹配即 401（`auth.py:46-47`）。
- 错误码沿用 `errors.py`（401/403/404/409/503）+ 新增 `DESIGN` 码：`ALLOCATION_CAPACITY_EXHAUSTED`(409)、`INVALID_STATE_TRANSITION`(409)。HTTP 映射仿 `http_api.py:126-133`。
- 未知/5xx/transport 响应客户端按 `CoordinatorUnavailable`（`client.py:34-35,70-84`）= unknown outcome 处理，不自动 release，也不自动 reclaim（§2.5）。
- 恢复发现接口（`/v1/allocation/unresolved`）、任务领取（`/v1/allocation/task/claim`）与 reclaim 接口均为控制面专用：调用方不得借恢复接口绕过 fencing，也不得据查询结果触发释放；接口本身不改变容量，只返回对账清单或领取任务。
- **无 Intent 的消费不补建 Allocation**（§6.2.4 安全底线 1）：`create-intent` 的写入时机为 **CANDIDATE**（H1，候选为 consume 前独立写，与 consume 不跨事务原子，**未冻结**）；恢复扫描发现「有 receipt 无 Intent」→ 普通消费，不误判为遗留；发现「有 Intent + 有 receipt + 无 Allocation」→ 真 C1，才允许补建。
- **不提前接入 Proof Outcome**：`allocation_state_commitment` 只是 DATA_MODEL 对齐字段，reserve/commit 不校验、不消费 proof 结果（B2-3.4 范畴）。

### 8.3 数据模型字段（候选，对齐 DATA_MODEL §9）

字段清单以 §2.6 映射表为准：`id`/`operation_id`/`scope_id`/`amount`/`status`/`version`/三计数/`created_at`/`updated_at`/`allocation_state_commitment`(必填)/`parent_allocation_id`/`owner_agent_id`/`resource_root_id`/`cas_history_id`/幂等键/资源快照 digest；另有 §2.7 `allocation_epoch`/allocation token（DESIGN_ONLY / NOT IMPLEMENTED，可空缓存绑定；方案 B 单笔撤销、方案 A 仅粗粒度 scope 冻结）、§6.2 `allocation_intents`（**CANDIDATE / DESIGN_HOLD**，写入时机未冻结（H1），提供 `scope_id`/`amount`/`resource_root_id` 权威来源）、`reconciliation_tasks`（独立表，非记录字段，含 claim/CAS/fencing/version CAS 重试）与 §6.2.6 `reconciliation_scan_state`（**独立**扫描游标实体，非任务行字段）。以上均为候选模型，**不是现有 DATA_MODEL/Coordinator schema**。`state` 为数据库列名，`status` 为 API 对外名；三计数语义见 §2.6。本阶段只定字段语义，不改 `web/spec/DATA_MODEL.md`。

---

## 9. 安全不变量（FROZEN，验收用）

1. **守恒**：`Total = Available + Reserved + Committed` 在所有合法转换后成立；`Available >= 0` 恒成立；释放只回到 Available。
2. **并发无超额**：并发 reserve 争抢最后容量单位，只有一个成功（复用 `BEGIN IMMEDIATE` + CAS）。
3. **幂等**：同一 `(scope_id, operation_id)` 重复请求不二次改变状态/容量；不同参数冲突 409。
4. **未知不释放/不回收**：timeout/5xx/transport/unknown 不自动触发 `RELEASED`/`RECLAIMED`；崩溃与结果未知不是资源释放证据（§2.5）。
5. **终态不可变**：`RELEASED`/`RECLAIMED` 不可再转换；`RECLAIMED` 仅可由 §2.5 五条件满足时产生，当前 NOT IMPLEMENTABLE。
6. **账目分离**：Allocation 容量账与 Budget 消费账互不替代、互不抵销；不改 D9 `+1`（`coordinator.py:458-459`），不合并 E1 加权（`e1_runtime.py:175-178`）。
7. **认证与证据**：所有写操作经 Gateway envelope 签名（`auth.py`）；控制面操作需额外授权；COMMITTED→RELEASED 与 reclaim 另需权威资源状态证据（§2.5），授权不能替代证据。
8. **fail-closed（R5）**：不变量破坏 → **Scope 健康状态** `INDETERMINATE`（§4.5），拒绝新 reserve（类比 `coordinator.py:70-85,574-579`）；AllocationRecord 保持最后可确认状态，容量不自动归还；`INDETERMINATE` 不属于 AllocationRecord 生命周期状态。
9. **Proof 隔离**：本阶段不接入 Proof Outcome；不把客户端 `VALID` 字段当授权（B2-3.0-R2 §8、B2-3.4 范畴）。
10. **跨事务边界诚实**：consume 与 reserve 是独立事务，存在部分成功窗口（§6.1）；本契约不声称跨事务原子性，只给出幂等与对账策略。
11. **查询不等于失效证明（R2）**：资源当前查询、无活动任务、Journal 无 RESULT 均不构成旧 allocation epoch 已失效的证明；回收须 §2.5 E1–E4 且 reconciliation 产生可验证的 fencing 等价关闭效果。
12. **外部幂等诚实（R2，R5 归属澄清）**：外部资源执行幂等未实现；不得用 `ExecutionStore.execute_once`（`execution_store.py:17-23,140-158`）充当外部幂等依据；资源所有者不支持持久化 `operation_id` 时禁止重试外部 dispatch，所属 Scope 健康状态转 `INDETERMINATE`（§4.5）、AllocationRecord 保持 RESERVED。
13. **恢复可发现与权威关联（R2/R3/R4/R5/R7）**：C1/C5 遗留须经持久化 Intent 证明应创建 Allocation（§6.2.4 安全底线 1–4 与 9；写入时机 H1–H4 仍 DESIGN_HOLD），经可分页 `unresolved` 接口发现；**无 Intent 的 Budget Consume 不得误判为遗留 Allocation**；`scope_id`/`amount`/`resource_root_id` 只来自权威 Intent，不从 receipt 推导（receipt 不含这些字段，`receipts.py:47-58`）。**扫描完整性为有条件命题（§6.2.7）**：仅情况 A（Intent 前置/同事务）下增量游标可判定；情况 B（延迟提交）须独立历史 Operation 回扫/补偿发现；H1 未决（情况 C）不得声称全局单游标无条件防漏扫，也不得把 task 表重扫当作 Operation 回扫；**R6 补偿进度必须有独立持久化实体 `reconciliation_compensation_state`（§6.2.7.2.1），不得复用增量游标，也不得用 task 表重扫充当补偿进度；机制未决时保持 DESIGN_HOLD**。 **R7 澄清（§6.2.7.0/§6.2.7.2.1）**：`checkpoint progress` 与 `discovery completeness` 严格分离；禁止 `checkpoint >= operation.global_sequence => Intent discovery complete`；task 创建成功不等于历史范围发现完整；无完整性证据时保持 UNKNOWN/INCOMPLETE 并保留重扫边界，不得把 checkpoint 当作完整发现证明。
14. **单笔撤销与 scope fencing 分离（R3）**：关闭 scope generation（方案 A）**不是**单笔 Allocation 撤销；单笔撤销用 Allocation token（方案 B，`DESIGN_ONLY / NOT IMPLEMENTED`）；旧 token/旧 generation 不得经恢复或并发竞争重新获得有效权限（§2.7）。
15. **任务竞争与游标诚实（R3/R4/R5/R7）**：`reconciliation_tasks` 用 `UNIQUE(kind,operation_id,scope_id)` + claim 双路径 SQL（A：PENDING/RETRYING；B：CLAIMED 且 `claim_expiry<now`）+ version CAS + `claim_token` fencing 保证单任务单有效 worker，旧 worker 写结果 CAS 失败返回 lost-claim、不得覆盖（§6.2.5.2/§6.2.5.3）；扫描游标独立持久化于 `reconciliation_scan_state`（§6.2.6），页内失败不推进、先建 task 后推进 cursor 同事务；`done=true` 非永久完成，历史未完成任务按 state 重扫；**R5 三职责不得混同**：增量游标 / 历史 Operation 回扫（§6.2.7）/ task 重试各自独立；未知状态一律 fail-closed，不自动 RELEASED/RECLAIMED；**R6 补偿扫描 CAS 必须以 `reconciliation_compensation_state.version` + 可选 `comp_owner`/`comp_expiry` 为对象（§6.2.7.2.1），与增量游标 version 严格分离；恢复从持久化 checkpoint 续扫或幂等重做，同库原子、跨库不声称无漏项窗口（§6.2.7.4）**。 **R7 澄清（§6.2.7.0/§6.2.7.3/§6.2.7.4）**：补偿 CAS 只推进 progress/租约，不得把 UNKNOWN 范围标为 COMPLETE；(checkpoint 提交后崩溃、判据读取后迟到 Intent、完整性证据无法验证) 均按 UNKNOWN/INCOMPLETE + 重扫责任处理，不得由 checkpoint resume 自动推出无遗漏；三类术语（task completion / reconciliation completion / resource reconciliation）不等同于 discovery completeness。
16. **token 撤销 ≠ 资源释放（R4）**：`Allocation token revoked` 只证明旧授权失效；`COMMITTED → RELEASED`／`RESERVED → RECLAIMED` 须 §2.8 B 类权威释放证据齐备（绑定身份、排除旧持有者重建/续占、可验证新鲜度）。缺证据时 AllocationRecord 保持占用（Scope 健康状态可置 `INDETERMINATE`、task 可置 `MANUAL_REVIEW`，§4.5），不得自动归还容量；关闭 scope generation（方案 A）不是单笔撤销（§2.7）。
17. **INDETERMINATE 归属唯一（R5）**：`INDETERMINATE` 是 Scope 健康状态（§4.5），不是 AllocationRecord 生命周期状态；不进入守恒公式（§3）、不计入活动 Allocation 统计（§3.1）、不加入 `allocations.state` 枚举（§7.1）；Scope 为 INDETERMINATE 时 fail-closed 禁止新 reserve、不自动释放/回收，RESERVED/COMMITTED 仍占用容量；`allocations.state` 保持最后可确认状态。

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
| `src/online_budget/http_api.py`（同文件扩展） | 新增 `unresolved` 分页接口 | §6.2 方案 B 恢复发现；仅控制面调用 |
| `tests/test_allocation_recovery.py` | 新增 | C1/C5 恢复发现、Intent 权威关联、`reconciliation_tasks` claim 双路径/旧 worker fencing、`reconciliation_scan_state` 独立游标/防漏扫、token 撤销 vs 资源释放证据边界、外部幂等边界（T22–T33） |
| `src/online_budget/allocation.py`（同文件扩展） | 新增 Intent 写入与扫描（CANDIDATE / DESIGN_HOLD） | 持久化权威意图；写入时机（是否 consume 前）见 H1、未冻结；不改 consume 内部事务 |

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
| T17 | 崩溃/timeout 后尝试 reclaim（证据缺失） | 拒绝，保留容量，NOT IMPLEMENTABLE | §9.4, §9.5 |
| T18 | COMMITTED→RELEASED 无权威资源撤销证据 | 拒绝，保留容量 | §9.7 |
| T19 | 权威证据+fencing 齐备的受控回收 | 仅当未来实现 reclaim 时验证；当前跳过 | §2.5 |
| T20 | DATA_MODEL 字段映射（id/status/必填 commitment/owner_agent_id/resource_root_id/PENDING） | 映射一致，三计数快照约束成立 | §2.6 |
| T21 | C1/C5 跨事务恢复：consume 成功后 reserve 前崩溃 / 容量不足 | 同 operation_id 幂等补建，不重复扣费/占容量 | §6.1 |
| T22 | 资源当前查询显示未占用，但无 epoch 关闭证据，尝试 reclaim | 拒绝，保留容量；查询不等于失效证明 | §9.11, §2.5 |
| T23 | reconciliation 只读查询资源、无 fencing 等价关闭效果 | 拒绝回收，NOT IMPLEMENTABLE | §2.5 E4 |
| T24 | 引用 `map_epoch`/`ledger_state_version` 或 budget epoch 充当 `allocation_epoch` | 拒绝；epoch 必须资源所有者生成且可关闭 | §2.7 |
| T25 | 外部工具 timeout 后按 `execute_once` 先例重试 dispatch | 禁止重试外部执行，转 INDETERMINATE；不得用 execute_once 作依据 | §9.12, §6.1 C3/C4 |
| T26 | 恢复发现分页：C1 遗留 operation 无调用方重试 | `unresolved` 按 `global_sequence` 游标分页，只证明所覆盖的 Operation 集合已被处理，不能证明扫描时尚不存在的延迟 Intent 已被发现；Intent 发现完整性仍受 §6.2.7.0 的 Closed Boundary / Continuous Compensation / Safe Rescan 候选条件约束，条件不可证明时保持 UNKNOWN/INCOMPLETE 并保留重扫责任；`reconciliation_tasks` 崩溃后可重扫、不重复扣费 | §9.13, §6.2, §6.2.7.0 |
| T27 | 无 Intent 的普通 Budget Consume | 不误判为遗留 Allocation，不补建 | §9.13, §6.2.4 |
| T28 | 有 Intent + receipt + 无 Allocation，但 `scope_id`/`request_digest` 与 receipt 不一致 | 拒绝补建，OPERATION_BINDING_CONFLICT / fail-closed | §6.2.4, §9.13 |
| T29 | 两个 worker 同时 claim 同一 PENDING task / 同时接管过期 CLAIMED / 旧 worker 租约过期后恢复 | 每场景唯一成功者；旧 worker CAS 失败返回 lost-claim 不覆盖；路径 B 仅在 `claim_expiry<now` 且 version CAS 成功时接管 | §9.15, §6.2.5.2/§6.2.5.3/§6.2.5.4 |
| T30 | 扫描页内失败 / 扫描器在 task 创建后游标推进前崩溃 / 多扫描器并发 / 历史未完成任务 | 页内失败游标不推进；先建 task 后推进 cursor 同事务，崩溃整体 rollback 无窗口；多扫描器 version CAS 唯一推进；done=true 后历史任务仍按 state 重扫 | §9.15, §6.2.6.2/§6.2.6.3 |
| T31 | 关闭 scope generation 后同 scope 其他 Allocation | 全部失效（方案 A 粗粒度，预期行为）；不得把它当作单笔撤销；单笔撤销用 token（方案 B） | §9.14, §2.7 |
| T32 | Allocation token 已撤销，但无资源所有者权威释放证据，尝试 COMMITTED→RELEASED / RESERVED→RECLAIMED | 拒绝，保持占用（或 INDETERMINATE/MANUAL_REVIEW）；`token revoked` 不推出 `resource released`（§2.8 A/B） | §9.16, §2.8 |
| T33 | token 撤销确认绑定身份、资源释放证据绑定 allocation identity + resource_root + operation_id 且新鲜 | 仅当 §2.8 B 类证据齐备才允许释放/回收；证据绑定冲突或过期 → fail-closed | §9.16, §2.8 |
| T34 | Consume 已提交、Intent 延迟提交，增量扫描先越过 cursor | 增量扫描按 §6.2.4 底线 1 跳过普通 consume；游标推进合法但不代表永久判定；发现责任转历史 Operation 回扫（§6.2.7.3） | §9.13, §6.2.7.1 情况 B |
| T35 | Intent 延迟提交后，历史补偿扫描仍可发现对应 Operation | 补偿发现按 C1 真遗留判据建 task，不重复创建逻辑 task；候选机制 DESIGN_HOLD，不声称已实现 | §9.13, §6.2.7.2/§6.2.7.3 |
| T36 | 增量扫描与补偿扫描并发发现同一 Operation | `UNIQUE(kind,operation_id,scope_id)` + version CAS/租约保证仅一条逻辑 task，单一成功者，失败者放弃本轮 | §9.15, §6.2.7.3/§6.2.7.4 |
| T37 | 补偿扫描中途崩溃后的恢复与发现完整性 | 恢复 checkpoint progress 不代表发现完整；必须同时恢复未完成的 `rescan_boundary` 与 `discovery_responsibility`；只有适用的完整性条件已得到证明，才允许对相应范围声称最终完整发现；否则保持 UNKNOWN/INCOMPLETE 与 DESIGN_HOLD，不承诺无永久漏项；不得把「进度未提交」当作「task 未创建」；跨库时标 DESIGN_HOLD | §9.15, §6.2.7.0, §6.2.7.3/§6.2.7.4 |
| T38 | Intent/Receipt 关联不完整或冲突 | fail-closed：不建 task、不补建 Allocation；409 拒绝或 Scope 健康状态 INDETERMINATE（§4.5） | §6.2.4 底线 4, §6.2.7.3 |
| T39 | Scope 进入 INDETERMINATE 后拒绝新 reserve | fail-closed 拒绝（即使容量账满足），AllocationRecord 状态不变；Scope 健康状态与生命周期态分离（§4.5） | §9.8, §9.17 |
| T40 | Scope INDETERMINATE 不会自动释放现有 RESERVED | RESERVED 保持占用，容量不自动归还；不因 Scope 健康态变化改写记录状态 | §9.17, §3, §4.5 |
| T41 | Scope INDETERMINATE 不会自动释放现有 COMMITTED | COMMITTED 保持占用，容量不自动归还；COMMITTED→RELEASED 仍需 §2.8 B 类证据 | §9.17, §2.8, §4.5 |
| T42 | Scope 恢复前，缺少权威资源证据时不得自动 release/reclaim | 拒绝，保持占用或转 MANUAL_REVIEW（任务态）；INDETERMINATE→HEALTHY 须显式且有权威证据（§4.5） | §9.17, §4.5, §2.5 |
| T43 | Scope 健康状态与 AllocationRecord 生命周期状态分别校验，不产生非法状态组合 | `allocations.state` 不含 INDETERMINATE；`allocation_scopes.health_state` 独立校验；活动统计不含 INDETERMINATE | §9.17, §7.1, §7.3, §3.1 |
| T44 | 补偿扫描进度与增量游标为独立持久化实体 | `reconciliation_compensation_state.checkpoint`/`version`/`comp_owner` 与 `reconciliation_scan_state.cursor_seq`/`version`/`scan_owner` 分属两实体；补偿 CAS 不复用增量游标 version；task 表重扫不充当补偿进度 | §6.2.7.2.1, §7.1, §9.13, §9.15 |
| T45 | 补偿发现四步顺序与崩溃恢复（task 创建前 / 创建后进度提交前 / 进度提交后） | 顺序为读取历史 Operation → 判据检查 → 幂等建 task → 提交 checkpoint；同库整体 rollback/重做无中间态；恢复必须同时恢复持久化 checkpoint progress、未完成的 `rescan_boundary` 与 `discovery_responsibility`；UNKNOWN/INCOMPLETE 范围不得仅从新 checkpoint 继续并宣称完整；幂等重做只保证重复操作安全，不替代 discovery completeness 证据 | §6.2.7.4, §6.2.7.0, §9.15 |
| T46 | 两个补偿扫描器并发处理同一 Operation | `reconciliation_compensation_state.version` CAS + 可选 `comp_owner`/`comp_expiry` 租约保证单一成功者；CAS 失败者放弃本轮、下轮重试；不复用增量游标 version | §6.2.7.3, §6.2.7.4, §9.15 |
| T47 | 增量扫描与补偿扫描同时发现同一 Operation；补偿扫描重复执行 | 两路幂等建同一逻辑 task（`UNIQUE(kind,operation_id,scope_id)`）；增量进度写 `cursor_seq`、补偿进度写 `checkpoint`，两实体各自 CAS 不互相覆盖；重复扫描不产生第二条逻辑 task | §6.2.7.3, §6.2.7.4 |
| T48 | task 库与补偿进度库分属不同数据库 | 不保证跨库原子、不声称跨库无漏项窗口；靠唯一约束 + 幂等重扫 + 从 checkpoint 恢复收敛；标 DESIGN_HOLD（H5/H7）；不得用 `execute_once` 冒充跨库幂等 | §6.2.7.4, §7.2, §9.12 |
| T49 | checkpoint 越过 Operation 不等于 discovery complete | 禁止 `checkpoint >= operation.global_sequence => Intent discovery complete`；checkpoint 只表示进度，task 创建成功也不代表范围发现完整 | §6.2.7.0, §9.13 |
| T50 | Intent 在判据读取后、checkpoint 提交前到达 | 同库 `BEGIN IMMEDIATE` 只保证 task 创建与 checkpoint 进度原子；必须有补偿发现路径或安全重扫边界，否则保持 UNKNOWN/INCOMPLETE | §6.2.7.0, §6.2.7.3, §6.2.7.4 |
| T51 | Intent 在 checkpoint 提交后到达 | 必须由持续补偿或安全重扫发现；普通 checkpoint resume 不得假定已覆盖该迟到 Intent，否则 T1–T7 反例成立 | §6.2.7.0, §6.2.7.3, §6.2.7.4 |
| T52 | 缺少完整性证据时尝试标记 COMPLETE | 拒绝推进 `complete_boundary`；保持 UNKNOWN/INCOMPLETE 并保留 `rescan_boundary`/`discovery_responsibility`；不得仅凭 checkpoint 或 task 创建标记 COMPLETE | §6.2.7.0, §6.2.7.2.1, §7.3 |
| T53 | 持续补偿或安全重扫重新发现延迟 Intent | 仅当候选机制满足对应完整性性质且提供 `completeness_evidence` 时才允许再次发现并建立同一逻辑 task；不声称某机制已选定或已实现 | §6.2.7.0, §6.2.7.2, §6.2.7.3 |
| T54 | checkpoint 恢复时丢失未完成重扫范围 | 禁止；恢复必须带 `rescan_boundary`/`discovery_responsibility`，同库与跨库均不得仅从新 checkpoint 继续 | §6.2.7.2.1, §6.2.7.4, §7.2 |
| T55 | 并发扫描器通过 CAS 将 UNKNOWN 范围错误标记 COMPLETE | 拒绝；本实体 `version` CAS 只推进 progress/租约，不替代 `completeness_evidence`；完整性状态推进需独立证据条件，且不得借用增量游标 version | §6.2.7.0, §6.2.7.3, §9.15 |

> T49–T55 是未来测试要求，本轮未实现、未执行；T1–T7 在 §6.2.7.0 中是延迟 Intent 反例时序标签，不是本节测试编号。

---

## 12. 未解决问题与明确限制（UNKNOWN / OUT OF SCOPE）

- **Scope 的权威来源未定**（`DESIGN` 未决）：Allocation Scope 应绑定 `global_budget_id`、per-Lease `quota_limit`（`coordinator.py:133`）还是独立 capacity 注册表？本阶段只定义 `scope_id` 抽象，不选定。
- **amount 单位未定**：与 D9 固定 `+1` 还是 E1 `cost`（`e1_runtime.py:175`）的关系未定；本阶段 `amount` 为抽象整数，不换算。
- **"确定成功结果"的判定来源未定**：由 Executor 结果、Journal RESULT 还是调用方声明？B2-3.1-A 只要求"确定"，不指定来源（B2-3.5 集成范畴）。
- **reclaim 当前 NOT IMPLEMENTABLE**：缺权威资源状态证据与 fencing/独立信任域（§2.5）；授权模型、证据格式、fencing 协议留待 B2-3.3/B2-3.4/B2-3.5，B2-3.1-B 只预留 fail-closed 接口。
- **`allocation_epoch` 未实现（DESIGN_ONLY）**：无资源所有者 epoch 生成/关闭接口，不得借用 `map_epoch`/`ledger_state_version` 或 budget epoch（§2.7）；`AllocationRecord.allocation_epoch` 当前恒 NULL。
- **外部资源执行幂等未实现**：`ExecutionStore.execute_once` 仅限确定性本地函数、禁用于网络/API 工具（`execution_store.py:17-23,140-158`）；资源所有者协议（持久化 operation_id、原子状态变更、最终状态查询、旧 epoch fencing）为未来前置能力（§6.1）。
- **恢复发现接口未实现**：`/v1/allocation/unresolved` 分页查询、`allocation_intents`、`reconciliation_tasks`、§6.2.6 `reconciliation_scan_state`（独立游标）、§6.2.7 历史 Operation 回扫/补偿发现、§6.2.7.2.1 `reconciliation_compensation_state`（R6 独立补偿进度实体）均尚未存在；稳定窗口阈值（H7）、退避上限（H6）、时钟源需在 B2-3.1-B 前冻结；Intent 写入时机/事务边界（H1）、认证（H2）、与 Receipt 关联（H3）、悬空处理（H4）、多 worker 语义（H5）仍 DESIGN_HOLD（§6.2.4）。
- **C1 权威关联 DESIGN_HOLD（R3/R4）**：现有 `operations` 无 `scope_id`（全文件 0 次）、receipt 不含 `scope_id`/`amount`/`resource_root_id`（`receipts.py:47-58`），无法证明哪些 consume 应产生 Allocation；方案 B 的 Intent 为推荐方向但未落地，**唯一待决清单 H1–H8**（写入时机/事务边界 H1、认证权威 H2、与 Receipt 稳定关联 H3、悬空 Intent 处理 H4、多 worker/重复请求/扫描单调性 H5、退避上限与人工 H6、稳定窗口与时钟 H7、方案取舍 H8）待独立审查后冻结（§6.2.4）。
- **epoch 作用域 DESIGN_ONLY（R3）**：方案 B 单笔撤销 token 为目标语义、方案 A scope generation 仅粗粒度冻结，均 NOT IMPLEMENTED；无资源所有者 token/fencing 接口（§2.7）。
- **任务与扫描生命周期 DESIGN（R3/R4/R5）**：`reconciliation_tasks` 的 claim 双路径 SQL/version CAS/`claim_token` fencing/过期接管/重试语义已冻结为契约，但生产无实现；`reconciliation_scan_state` 独立游标语义见 §6.2.6；R5 三个独立职责（增量游标 / 历史 Operation 回扫 / task 重试）不得混同（§6.2.6.3/§6.2.7）；R6 补偿进度独立持久化于 `reconciliation_compensation_state`、与增量游标分离（§6.2.7.2.1）；`MANUAL_REVIEW` 不能替代权威资源释放证明（§2.5/§2.8）；token 撤销与资源释放证据边界见 §2.8。
- **R5 扫描完整性 DESIGN_HOLD**：H1 未冻结，增量游标防漏扫为有条件命题（§6.2.7.1）；情况 B 的补偿发现机制（时间窗口重扫 / Intent 事件索引 / 定期 backfill）均为候选、未选定、未实现；跨库无漏项窗口不可证明（H5/H7）；不得将 task 表重扫当作 Operation 回扫，也不得将缺失 Intent 的普通 Consume 自动推断为 Allocation。
- **R6 补偿扫描进度实体 DESIGN / CANDIDATE / NOT IMPLEMENTED**：`reconciliation_compensation_state` 已补全为独立持久化进度实体的抽象接口边界（§6.2.7.2.1），但生产无实现；`checkpoint` 编码、机制实例 ID、窗口/位点来源并入 H5/H7 保持 DESIGN_HOLD；三种补偿机制（时间窗口重扫 / Intent 事件索引 / 定期 backfill）仍全部候选、不选定；不假定 H1/H5/H7 已解决；跨库不保证原子、不声称无漏项窗口；不得复用增量游标或把 task 表重扫当作补偿进度。
- **R7 checkpoint 完整性 DESIGN / CANDIDATE / NOT IMPLEMENTED**：`checkpoint progress` 与 `discovery completeness` 严格分离；禁止 `checkpoint >= operation.global_sequence => Intent discovery complete`；§6.2.7.0 的 T1–T7 延迟 Intent 反例已纳入并发与崩溃分析；封闭边界、持续补偿、安全重扫只是未来机制必须证明的候选性质，未选定、未实现。`last_processed_position`/`completeness_evidence`/`completeness_state`/`complete_boundary`/`rescan_boundary`/`discovery_responsibility` 均为候选字段，不代表当前数据库已有该字段，不创建生产 schema；证据不可验证时保持 UNKNOWN/INCOMPLETE 并标 DESIGN_HOLD（H5/H7），不推进完整边界。H1–H8 全部保持 DESIGN_HOLD。
- **R5 INDETERMINATE 归属 DESIGN / NOT IMPLEMENTED**：`INDETERMINATE` 归 Scope 健康状态（§4.5），`allocation_scopes.health_state` 为候选字段；`allocations.state` 不含该值；`HEALTHY`/`INDETERMINATE` 的状态转换与权威恢复条件为契约设计，生产无实现；不自动归还容量。
- **consume↔reserve 跨事务部分成功**：§6.1 给出幂等+对账策略，不实现跨库原子；C5 容量预检/对账标记在 B2-3.1-B 前冻结。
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
| 结果未知不错误释放/不回收 | §1.2 原则 3、§2.5、§6 D、§9.4 | 满足 |
| 与 D9 Budget Consumption 兼容 | §1.1/§1.2/§9.6 不改 consume | 满足 |
| Proof Outcome 不提前引入 | §8.2/§9.9/§12 | 满足 |
| 三问题修订（回收条件/数据映射/跨事务恢复） | §2.5/§2.6/§6.1 | 满足 |
| R2.1 查询不等于旧 epoch 失效证明；reconciliation 须 fencing 等价效果 | §1.2/§2.4/§2.5/§9.11 | 满足 |
| R2.2 `allocation_epoch` 生成/绑定/持久化/fencing/证据/恢复定义 | §2.7（DESIGN_ONLY / NOT IMPLEMENTED） | 满足 |
| R2.3 外部执行幂等边界：`execute_once` 不得冒充 | §5/§6.1/§9.12、T25 | 满足 |
| R2.4 C1 可分页发现 + `reconciliation_pending` 生命周期 | §6.2/§7.1/§8.1、T26 | 满足（R3 修订见下） |
| R3.1 epoch 作用域：单笔撤销不等于 scope fencing；方案 A/B 比较与选择 | §2.7.1-2.7.3、T31、§9.14 | 满足 |
| R3.2 C1 权威关联：三方案比较 + `scope_id` 来源 + 无 Intent 不误判 | §6.2.1-6.2.4、T27/T28、§9.13 | 满足（部分 DESIGN_HOLD） |
| R3.3 `reconciliation_tasks` 唯一性/claim/CAS/游标/重试/人工 | §6.2.5、§7.1、T29/T30、§9.15 | 满足（R4 修订见下） |
| R4.1 claim SQL 与状态机一致；过期 CLAIMED 明确 CAS 接管；旧 worker 无法覆盖 | §6.2.5.1-§6.2.5.4、T29、§9.15 | 满足 |
| R4.2 独立持久化扫描游标；无漏扫窗口；防漏扫三职责 | §6.2.6、§7.1、T30、§9.15 | 满足 |
| R4.3 Intent 写入时机全文 DESIGN_HOLD；H1–H8 全文一致 | §6.2.3/§6.2.4、§12、§8、§9、§13 | 满足（HOLD 保留） |
| R4.4 活动 Allocation 统计口径全文唯一 | §3.1、I2、§7.3、§11（测试矩阵） | 满足 |
| R4.5 token 撤销与资源释放证据区分 | §2.8、§9.16、T32/T33 | 满足 |
| R5.1 Intent 时机与扫描完整性：情况 A/B/C 明确；H1 继续 DESIGN_HOLD；延迟 Intent 有独立补偿发现；task 重扫 ≠ Operation 回扫 | §6.2.3、§6.2.4 H1/底线 9、§6.2.7、§9.13、T34–T38 | 满足（HOLD 保留，机制 DESIGN_HOLD） |
| R5.2 增量扫描 / 历史回扫 / task 重试三职责分离；并发与崩溃仅在完整性边界、持续补偿或安全重扫机制得到证明时，才对相应范围作出无遗漏保证；Intent 可能迟到且无有效补偿发现路径时不能证明无永久漏项，保持 DESIGN_HOLD；task 唯一约束、幂等重扫或 checkpoint CAS 单独不作为完整性证明；跨 store 不声称原子 | §6.2.6.3、§6.2.7.0/§6.2.7.3/§6.2.7.4、§7.2、T36/T37/T49–T55 | 满足（DESIGN_HOLD） |
| R5.3 INDETERMINATE 归属 Scope 健康状态；守恒公式与活动统计口径一致；scope 不确定 fail-closed | §2.1、§4.5、§3、§3.1、§7.1、§7.3、§9.8/§9.17、T39–T43 | 满足（DESIGN / NOT IMPLEMENTED） |
| R6.1 独立补偿进度实体 `reconciliation_compensation_state`；与增量游标分离；补偿 CAS 有持久化对象；四步顺序与同库/跨库事务边界；崩溃并发无未经证明的无漏项承诺；H1–H8 全 HOLD | §6.2.7.2.1、§6.2.7.3/§6.2.7.4、§7.1/§7.2、§9.13/§9.15、T44–T48 | 满足（DESIGN_HOLD，机制未选定） |
| R7.1 checkpoint progress 与 discovery completeness 分离；禁止 `checkpoint >= operation.global_sequence => Intent discovery complete`；延迟 Intent T1–T7 反例完整 | §6.2.7.0、§9.13、T49–T51 | 满足 |
| R7.2 checkpoint 推进完整性条件与候选完整性字段；恢复矩阵覆盖十个场景；同库/跨库事务边界未被扩展为完整性证明 | §6.2.7.0/§6.2.7.2.1/§6.2.7.3/§6.2.7.4、§7.1/§7.2/§7.3、T52–T55 | 满足（DESIGN_HOLD） |
| R7.3 H1–H8 全 HOLD；R4/R5/R6 保留项完整；三种补偿机制仍全部候选 | §6.2.7.2、§12、§13 | 满足（HOLD 保留） |
| 只修改指定文档 | docs/research/B2-3-1-allocation-state-machine-contract.md（R7 唯一变更） | git diff --name-only 核验 |

**最终状态**：`READY_FOR_INDEPENDENT_REVIEW`（R7 修订完成）。R4 已通过的全部设计（claim 双路径 SQL 与旧 worker fencing、五种并发场景、独立扫描游标、H1–H8、单笔撤销 vs scope generation、token 撤销 ≠ 资源释放、RECLAIMED 写路径 NOT IMPLEMENTABLE）完整保留；R5 新增的 Intent 时机条件化契约（情况 A/B/C、三职责分离、补偿发现与并发崩溃语义）与 INDETERMINATE 归属 Scope 健康状态（守恒、活动统计、候选 schema 全文一致）完整保留；R6 补全的唯一缺口（独立持久化进度实体 `reconciliation_compensation_state`、与增量游标职责分离、补偿 CAS 有持久化对象、四步顺序与同库/跨库事务边界）完整保留。R7 补全唯一剩余缺口：明确 `checkpoint progress` 只表示扫描处理进度，`discovery completeness` 表示某范围延迟 Intent 已被发现或不可能再出现/有持续发现保障；禁止 `checkpoint >= operation.global_sequence => Intent discovery complete`，禁止把 task 创建成功当作范围完整；写入 T1–T7 延迟 Intent 并发反例，并纳入 §6.2.7.3/§6.2.7.4 恢复矩阵；定义封闭边界、持续补偿、安全重扫三项候选完整性性质，未选定算法、未假定已满足；为 `reconciliation_compensation_state` 增加候选完整性证据/状态/完整边界/重扫边界/发现责任字段（DESIGN / CANDIDATE / NOT IMPLEMENTED，不创建生产 schema）；新增 T49–T55 未来测试要求；同步 §6.2.6.3/§6.2.7.2.1/§6.2.7.3/§6.2.7.4/§7.1/§7.2/§7.3/§9.13/§9.15/§11/§12/§13。epoch 作用域、C1 权威关联、fencing/token、Intent 权威关联、外部资源幂等、任务/扫描器/补偿发现实现均为未完成的前置能力，不得在 B2-3.1-B 假设其存在；时间窗口重扫 / Intent 事件索引 / 定期 backfill 仍全部候选、不选定，不声称无条件无漏项窗口，同库事务原子性不被扩展为 Intent 到达完整性，跨库不保证原子或跨库无漏项；无完整性证据时保持 UNKNOWN/DESIGN_HOLD、不推进完整边界。H1–H8 全部 DESIGN_HOLD，待独立审查后冻结。本阶段停止，不进入 B2-3.1-B。
