# B1-4.6-C2-B — Recovery Reconciliation Minimal Design Freeze

> 本阶段为**只读设计冻结**：以当前 BASE 源码为准，冻结 P-03 / P-10 / P-06 的最小实现方案、双视图 reconciliation 规则、恢复责任身份边界、SQLite 事务与游标规则，并给出 C2-C 实现阶段的文件白名单与停止条件。
> 本阶段**不修改**生产代码、测试、协议、schema、配置；**不运行**任何测试；**不进入** C2-C 实现。

## 0. 元信息

| 项 | 值 |
| --- | --- |
| BASE SHA | `00f077253c64dd5e6a1372a93572a484299c72a1` |
| HEAD SHA | `00f077253c64dd5e6a1372a93572a484299c72a1`（报告提交前，提交后由交付答复确认） |
| BASE branch | `p2-5-1-c-2-b2-3-1-b1-4-6-c2-a-r1-r2-r1-r1-l3-key-binding-errata` |
| 工作分支 | `p2-5-1-c-2-b2-3-1-b1-4-6-c2-b-reconciliation-design-freeze` |
| commit parent | 精确等于 BASE SHA（交付核验） |
| 唯一新增文件 | `docs/research/B2-3-1-B1-4-6-C2-B-reconciliation-design-freeze.md` |
| 只读门禁 | HEAD=BASE、分支正确、worktree/index clean、远端 BASE SHA 一致、新分支本地远端均不存在——五项全过 |
| `AUTO_MERGE.lock` | 切换分支时出现告警，按约束仅记录、未触碰 |

### 0.0 R1 勘误元信息（历史修订）

| 项 | 值 |
| --- | --- |
| 勘误编号 | `B1-4.6-C2-B-R1 — Path-B Recovery Identity Boundary Erratum` |
| 勘误 BASE SHA | `35b223cf618d03c1637f915c27983b42f399dfa7` |
| 勘误 HEAD SHA（提交前） | `35b223cf618d03c1637f915c27983b42f399dfa7`（提交后由交付答复确认） |
| 勘误父提交 | 精确等于勘误 BASE SHA |
| 勘误分支 | `p2-5-1-c-2-b2-3-1-b1-4-6-c2-b-r1-path-b-identity-errata` |
| 唯一修改文件 | `docs/research/B2-3-1-B1-4-6-C2-B-reconciliation-design-freeze.md` |
| 勘误性质 | 报告级一致性修订；不修改生产代码、测试、schema、协议、配置；不运行测试 |
| 上表原始元信息 | 保留为 C2-B 首次冻结时的历史记录，不作删除 |

R1 勘误范围：修正路径 B（local is None、Journal RESULT 存在）在 Store 行缺失时同样会把 Journal RESULT 写成本地完成记录，却未纳入 §6 恢复责任身份 HOLD 的设计不一致；不推翻 C2-B 其余冻结结论。

### 0.0-R2 R2 勘误元信息（历史修订）

| 项 | 值 |
| --- | --- |
| 勘误编号 | `B1-4.6-C2-B-R2 — Existing Store Row Full-Field Reconciliation Erratum` |
| 勘误 BASE SHA | `0c4b2b512b8c019c73f8e9ba5941dab102986927`（R1 HEAD） |
| 勘误 HEAD SHA（提交前） | `0c4b2b512b8c019c73f8e9ba5941dab102986927`（提交后由交付答复确认） |
| 勘误父提交 | 精确等于勘误 BASE SHA |
| 勘误 BASE 分支 | `p2-5-1-c-2-b2-3-1-b1-4-6-c2-b-r1-path-b-identity-errata` |
| 勘误工作分支 | `p2-5-1-c-2-b2-3-1-b1-4-6-c2-b-r2-existing-store-full-field-errata` |
| 唯一修改文件 | `docs/research/B2-3-1-B1-4-6-C2-B-reconciliation-design-freeze.md` |
| 勘误性质 | 报告级一致性修订；不改生产代码/测试/schema/协议/配置；不运行测试；不进入 C2-C |
| 起始门禁 | HEAD=BASE、分支=BASE 分支、worktree/index clean、远端 BASE SHA 一致、新分支本地远端均不存在——五项全过 |

R2 勘误范围：把"Store 已有行"与"四字段完整一致"之间的条件关系写严谨——**ExecutionStore 已有记录不代表已满足恢复条件；只有四字段完整核对通过，才允许基于该记录恢复 E1CLocalState**。保留 R1 的 H1′、P-10 幂等短路、P-06 游标规则、四字段定义与 C2-A 场景。

### 0.0-R3 R3 勘误元信息（历史修订）

| 项 | 值 |
| --- | --- |
| 勘误编号 | `B1-4.6-C2-B-R3 — T2-S Transaction-Failure Model Erratum` |
| 勘误 BASE SHA | `5255e13d9351a66a35b6d3c7d0a9d0f9b0525463`（R2 HEAD） |
| 勘误 HEAD SHA（提交前） | `5255e13d9351a66a35b6d3c7d0a9d0f9b0525463`（提交后由交付答复确认） |
| 勘误父提交 | 精确等于勘误 BASE SHA（交付核验） |
| 勘误 BASE 分支 | `p2-5-1-c-2-b2-3-1-b1-4-6-c2-b-r2-existing-store-full-field-errata` |
| 勘误工作分支 | `p2-5-1-c-2-b2-3-1-b1-4-6-c2-b-r3-t2-s-transaction-model-errata` |
| 唯一修改文件 | `docs/research/B2-3-1-B1-4-6-C2-B-reconciliation-design-freeze.md` |
| 勘误性质 | 报告级故障模型/事务边界修订；不改生产代码/测试/schema/协议/配置；不运行测试；不进入 C2-C |
| 起始门禁 | HEAD=BASE、分支=BASE 分支、worktree/index clean、远端 BASE SHA 一致、新分支本地远端均不存在——五项全过 |
| `AUTO_MERGE.lock` | 切换分支时出现告警，按约束仅记录、未触碰 |

R3 勘误范围：**只修正 T2-S 的故障前提与事务边界**。原 T2-S 把"同一 `write_transaction` 中 Store INSERT 后、`put_status` 前回滚，Store 行仍存在但 state 缺失"当作有效故障场景；因两表同库且共用同一事务，整体回滚不会留下 Store INSERT。改为区分：**同事务整体回滚（Store 无行，落入 R2 判定 Case D，受 H1′）** 与 **Store 行此前已提交、后续 state 缺失或落后（落入 R2 判定 Case A/B/C，受四字段核对）** 两类独立场景，并同步 §5/§7/§8/§9/§10/§11 引用。R1 的 H1′ 与 R2 的四字段比较规则均保留，未重新设计身份机制，未扩大到 C3/C4。

**R3 源码复核行号（只读，以 BASE 源码为准）：**

- `journal_backed_executor.py:607-613`：构造时强制 `E1CLocalState.path == ExecutionStore.path`，否则 `A1_DB_MISMATCH` fail closed；同库由源码保证。
- `journal_backed_executor.py:735`：`with self._store.write_transaction() as con:` 单一 A1 事务覆盖整个决策/恢复/正常路径。
- `execution_store.py:54-76`：`write_transaction()` 以 `BEGIN IMMEDIATE`（67）开单一 SQLite 事务，异常 `con.rollback()`（70-72），成功 `con.commit()`（74），`finally con.close()`（76）。
- `execution_store.py:131-135`：正常 dispatch 的 Store INSERT 在 `execute_e1(..., store_con=con)`（`journal_backed_executor.py:835-845`）所给同一 `con` 上执行。
- `journal_backed_executor.py:777-791`（路径 B）：`store.restore_completed(con, ...)` → `state.put_status(con, ...)` → `state.set_sync(con, ...)` 全部使用同一 `con`。
- `journal_backed_executor.py:857-862`（正常路径）：`put_status` / `set_sync` 同样使用该 `con`。
- `execution_store.py:178-208`：`restore_completed` 只在调用方事务内 `SELECT *`（191）后 INSERT（203-208），无独立连接；异常随外层事务一起回滚。
- `journal_backed_executor.py:585-596` 与 `execution_store.py:58-64`：Journal 为独立存储，**不声称跨存储原子提交**；RESULT append 与本地 commit 之间是 Saga 窗口。

**R3 未验证事项**：未动态复现任何故障场景；未编写/运行测试；未验证跨事务"Store 已提交、state 后续缺失"在生产中的实际可达路径（作为独立故障模型冻结，非声称已观测）。若实际实现与本节事务描述不一致，按任务约束停止，不自行重写事务架构。

### 0.0-R4 R4 勘误元信息（本次修订，最终报告级勘误）

| 项 | 值 |
| --- | --- |
| 勘误编号 | `B1-4.6-C2-B-R4 — Final T2 Fault-Injection Wording Correction` |
| 勘误 BASE SHA | `6e567413532e20101bf21aa7100aebad4e88d093`（R3 HEAD） |
| 勘误 HEAD SHA（提交前） | `6e567413532e20101bf21aa7100aebad4e88d093`（提交后由交付答复确认） |
| 勘误父提交 | 精确等于勘误 BASE SHA（交付核验） |
| 勘误 BASE 分支 | `p2-5-1-c-2-b2-3-1-b1-4-6-c2-b-r3-t2-s-transaction-model-errata` |
| 勘误工作分支 | `p2-5-1-c-2-b2-3-1-b1-4-6-c2-b-r4-final-t2-fault-injection-errata` |
| 唯一修改文件 | `docs/research/B2-3-1-B1-4-6-C2-B-reconciliation-design-freeze.md` |
| 勘误性质 | 报告级故障注入位置措辞校正；不重新审计、不重新设计、不扩测试矩阵；不改生产代码/测试/schema/协议/配置；不运行测试；不进入 C2-C |
| 起始门禁 | HEAD=BASE、分支=BASE 分支、worktree/index clean、远端 BASE SHA 一致、新分支本地远端均不存在——五项全过 |
| `AUTO_MERGE.lock` | 切换分支时出现告警，按约束仅记录、未触碰 |

R4 勘误范围：**只修正 T2 故障注入位置与 SQLite 实际执行顺序不完全一致的问题**。R3 把 T2 笼统写成"`before_store_commit` 追加 RESULT 后、同一事务提交前注入异常"，但源码实际顺序是"回调追加 RESULT → 回调返回后 Store INSERT → `execute_e1` 返回后写 state/cursor → `write_transaction` 统一 commit/rollback"。本轮据此把 T2 拆为 **T2-A（RESULT 后、Store INSERT 前）** 与 **T2-B（Store INSERT 后、state 写入前）** 两个可区分注入位置，二者均整事务回滚、无 Store 行残留。R1 H1′、R2 四字段核对、R3 情形 A 整体回滚结论、T2-S"此前独立事务已提交"前提、P-10 落点、P-06 游标规则全部保留；不新增身份/架构方案，不扩大测试矩阵。

**R4 源码复核行号（只读，以 BASE 源码为准，与任务给定事实一致）：**

- `execution_store.py:125-129`：`receipt = make_receipt(...)` 后 `before_commit(receipt)` 回调追加 Journal RESULT（注释 126-127 明言 BEFORE local row insert/commit）。
- `execution_store.py:130-135`：回调返回后才编码 `receipt_json` 并执行 `INSERT INTO executions`。
- `journal_backed_executor.py:835-845`：`execute_e1(store_con=con, before_store_commit=...)` 调用点；`:846-856` 返回后 receipt/head 校验；`:857-862`：`put_status` / `set_sync` 写 state 与 cursor。
- `execution_store.py:54-76`（`write_transaction`）：`BEGIN IMMEDIATE`（67）；传 `con` 时 `execute_once` 以 `commit=False` 执行（`execution_store.py:159-164`），由外层 `write_transaction` 统一 commit（74）/异常 rollback（70-72）。
- 结论：回调执行时 Store INSERT **尚未发生**；T2-A 与 T2-B 的注入点均在当前 SQLite 事务提交前，整事务 rollback 后 Store INSERT 与 state 均不保留；Journal 为独立存储，**两种情况都不声称跨存储原子性**。

### 0.1 证据等级标记

| 标记 | 含义 |
| --- | --- |
| `SOURCE_CONFIRMED` | 当前 BASE 源码可直接确认的事实（文件+函数+行号） |
| `CONTROL_FLOW_INFERRED` | 由源码控制流推导，未动态复现 |
| `FROZEN` | 有源码依据、可进入 C2-C 实现设计的最小决策 |
| `DESIGN_HOLD` | 缺少可信前提，暂停依赖该机制的实现，不得假设或用无条件补写绕过 |
| `UNKNOWN` | 源码/证据不足，不猜测 |

---

## 1. 本阶段审计文件清单

以当前 BASE 源码为准，逐文件核对（行号均为 BASE 实测）：

| 文件 | 关键符号与行号 | 用途 |
| --- | --- | --- |
| `src/online_budget/journal_backed_executor.py` | `E1CLocalState.__init__`(108-118)、`get_status`(151-162)、`put_status`(164-183)、`get_sync`(186-190)、`set_sync`(192-202)、`judge_g2_state`(210-241)、`recover_result_from_entry`(249-302)、`_replay_behind`(676-712)、`execute_with_journal`(714-863)、构造 `__init__`(598-615) | 主链控制流、本地状态、recovery |
| `src/online_budget/execution_store.py` | schema(31-35)、`write_transaction`(54-76)、`_execute_once_body`(78-138)、`get_receipt`(173-176)、`restore_completed`(178-208)、`save_receipt`(210-221) | 完成记录、事务边界、完整字段 |
| `src/online_budget/journal_receipt_validator.py` | `validate_result_receipt`(142-229)：字段一致性(199-206)、验签(208-221) | L3 Receipt 验证能力边界 |
| `src/online_budget/journal_client.py` | `__init__`(37-41)、`for_pipe`(43-48)、`verify_integrity`(66-71)、`get_entry`(144)、`get_checkpoint`(159)、`get_head`(174)、`get_entries_from`(181) | 客户端身份 claim 与读取请求 |
| `src/online_budget/journal_service.py` | `_append_result`(175-212)、读取授权 `authorize_read` 调用点(273/285/297/313/327) | 服务端写入授权与读取授权 |
| `src/online_budget/journal_identity.py` | `authorize`(302-323)、`authorize_read`(325-333) | 身份授权语义 |
| `src/online_budget/journal_service_config.py` | `os_identity_to_executor_ids`(51)、`executor_public_keys`(52)、`public_key_for`(224-229) | OS 映射与 per-executor 公钥注册表 |
| `tests/test_e1_9_c_integration.py` | W05 replay 语义(580-592) | replay 不伪造他人 op store 行的既有测试语义 |
| `docs/research/B2-3-1-B1-4-6-C2-A-recovery-reconciliation-audit.md` | §7（已勘误）、§8 状态迁移、§9 T1–T10、§13.5 恢复责任、§13.6 INV-1~8、§13.7 T11–T16、§16 三层边界 | 上游冻结结论，逐项承接不丢弃 |

未扩展审核：P-01/P-08 Dispatch 不确定性、P-04/P-05 证据与信任装配、P-07/P-09、D11/Halo2/Rust/ZKP/Web——均不在本阶段范围。

---

## 2. 当前实现控制流简图

`execute_with_journal()`（714-863）在单一 `write_transaction`（735，`BEGIN IMMEDIATE`）内：

```
入口 (714)
  │
  ├─ derive_request_identity(pending) → op / bd / binding (725-731)
  │    不一致 → REQUEST_/PENDING_/REQUEST_BINDING_MISMATCH fail closed
  │
  ├─ (0) verify_integrity() (737-741)
  │
  ├─ (1) judge_g2_state(local_seq, local_digest) (743-754)
  │    DIVERGED / ROLLBACK_SUSPECTED → fail closed
  │    BEHIND → _replay_behind() (752-754)
  │              └─ RESULT: recover_result_from_entry (692-696)
  │                       → state.put_status (697-702)   ★只写 E1CLocalState
  │                       → (从不调用 store.restore_completed)
  │                       → state.set_sync (709-712)      ★游标先推进
  │
  ├─ (2) 本地幂等 get_status(op) (757)
  │    ├─ 命中且 binding 一致 → 【763 return dict(local["receipt"])】 ★P-10 短路点
  │    └─ 未命中（local is None）↓
  │
  ├─ (3) RESULT-already-in-Journal（路径 B，765-792）
  │    get_entry(RESULT) (768) → recover_result_from_entry (770-774, _pubkey)
  │      → store.restore_completed (777-781)  ★store 无行时 INSERT 新完成记录
  │      → state.put_status (782-787) → state.set_sync (788-791) → return (792)
  │
  └─ (4-6) 正常 dispatch 路径 (794-863)
       INTENT append (813-820) → execute_e1 + before_store_commit(RESULT) (835-845)
       → put_status/set_sync (857-862) → return
```

**两条恢复路径必须分开（承接 §16.5）：**
- **路径 A（P-10 所在）**：replay 写 `E1CLocalState` → 幂等命中 → `:763` 直接 return，跳过 `:768` RESULT 查询与 `:777 restore_completed` → `ExecutionStore` 缺行。
- **路径 B（local is None）**：`:768-792` 从 Journal RESULT 恢复到两个视图，用 `_pubkey` 验签但不比较当前客户端身份；`restore_completed`（`execution_store.py:178-208`）在 Store 行不存在时于 `:203-208` 执行 `INSERT INTO executions`，即**把 Journal RESULT 写成本地完成记录**（`CONTROL_FLOW_INFERRED` + `SOURCE_CONFIRMED`，未动态复现）。

P-10 **不是**路径 B 的问题；它是路径 A 的幂等短路 + replay 不写 store 的组合。但路径 B 的 Store 插入与 P-10 补齐属于**同一类补齐型写入**（均为新建本地完成记录），同样受 §6 恢复责任身份 HOLD 约束（R1 勘误）。证据等级 `CONTROL_FLOW_INFERRED`，本阶段未动态复现、未修复。

---

## 3. P-03 / P-10 / P-06 根因与依赖关系

### 3.1 P-03 — 双视图恢复完整性（`SOURCE_CONFIRMED`）

- `E1CLocalState` 与 `ExecutionStore` 使用同一 SQLite 数据库：构造时 `E1CLocalState(store_path)`（613）与 `ExecutionStore(database_path)`（executor.py:180）指向同一路径；原 A1_DB_MISMATCH 校验保证同库（`SOURCE_CONFIRMED`，承接 C2-A §3）。
- `e1c_status`（113-117）字段：`operation_id PK, binding_digest, result_json, receipt_json, last_applied_seq, last_checkpoint_digest`——**无 executor_id 列**。
- `executions`（31-35）字段：`operation_id PK, binding_digest, binding_json, state, result_json, error_text, receipt_json, created_at, completed_at`——**无 executor_id 列**。
- `e1c_status` 与 `executions` 的写入在同一 `write_transaction` 连接（735）内完成，具备同库原子性；Journal 为独立存储，**无跨存储原子事务**（54-64 注释明确）。
- 已存在的检查缺口：`put_status`（170-176）只比 `binding_digest` 与 `receipt`，**不比 result**（169 算了 `result_json` 却未用于比较，错误消息却写 "different result/receipt"）；`restore_completed`（192-200）只比 `binding_digest`/`binding_json`/`receipt_json`，**不比 result_json/state**，且 `receipt_json IS NULL` 时直接 return。
- `get_receipt`（173-176）只 `SELECT receipt_json` 且用独立 `_db()` 连接——**不足以做四字段核对**，且存在读写间 TOCTOU。

### 3.2 P-10 — Replay 后幂等短路（`CONTROL_FLOW_INFERRED`）

- 根因链：非空游标 → G2 BEHIND → `_replay_behind` 只对 RESULT 调 `state.put_status`（697-702）写 `E1CLocalState`，**从不写 `ExecutionStore`** → 回到主流程 `get_status` 命中（757-758）→ binding 比较（759-762）→ `:763` 直接 return → 跳过 `:777 restore_completed`。
- 后果：`E1CLocalState` 有完成记录，`ExecutionStore` 无 → 双视图落库不一致。
- W05 测试（580-592）明确固化："BEHIND replay restores ORIGINAL receipts into E1CLocalState ... It does NOT fabricate ExecutionStore rows for ops executed by another Executor."——**禁止在 replay 内部为所有历史 RESULT 无条件补 store 行**。

### 3.3 P-06 — 游标与 checkpoint 协调（`SOURCE_CONFIRMED`）

| 字段 | 维护者 | 源码 |
| --- | --- | --- |
| `local_seq` / `last_applied_seq` | `E1CLocalState.set_sync` / `put_status` | e1c_meta(192-202)、e1c_status(113-117) |
| `last_checkpoint_digest` | `E1CLocalState.set_sync` | 192-202 |
| Journal head / seq | `Journal.head()` | journal.py:452 |
| checkpoint_digest | `Journal.checkpoint_at(seq)` | journal.py:474、442-445 |
| prev_digest（日志 hash 链） | Journal 内部 append | journal.py:315/334、528/615 |

- G2 三态（`judge_g2_state` 210-241）：以**同 seq 的历史 checkpoint**与本地 digest 比较（非最新 head）。`local_seq=0`→OK；`local_seq>head_seq`、checkpoint 缺失/digest 非法→`ROLLBACK_SUSPECTED`（证据不足，非已确认数据冲突）；digest 不同→`DIVERGED`；`local_seq<head_seq`→`BEHIND`。
- `set_sync`（192-202）**无单调递增断言**，直接 `ON CONFLICT DO UPDATE` 覆盖；保护责任当前在调用方 G2 与 replay/恢复流程。
- replay 中 `set_sync`（709-712）先于幂等命中推进；这是 P-10 的**使能条件**，但 P-06 与 P-10 不是同一根因：P-06 是游标单调性/一致性缺口，P-10 是幂等短路跳过 store 恢复，二者独立但耦合。

### 3.4 依赖关系

```
P-06（游标先推进，无单调断言）
        │ 使能
        ▼
P-10（replay 只写 state → 幂等命中 :763 短路 → 跳过 store 恢复）
        │ 后果
        ▼
P-03（state 有 / store 无 = 双视图不一致）
```

三者不是同一根因：修 P-06（单调断言）不会消除 P-10 短路；修 P-10（幂等边界 reconciliation）不会自动补 P-06 的单调性；两者共同作用于 P-03 的双视图一致性。

---

## 4. 最小修复方案及精确代码落点

### 4.1 落点原则（`FROZEN`）

- **F1**：reconciliation 落在**幂等命中边界**（`execute_with_journal` 757-763，return 之前），**不进** `_replay_behind` 内部；不在 replay 结束后批量补写所有缺失行。依据：W05 语义禁止为他人 op 伪造 store 行；replay 缺完整 binding payload（envelope 只有 `binding_digest`），无法构造 `restore_completed` 所需 `binding_json`。
- **F2**：补齐所需 `binding` 来自当前调用入口 `derive_request_identity`（725）已派生的完整 `ToolCallBinding`，而非从 RESULT envelope 虚构。`restore_completed`（178-208）所需 `binding.as_dict()` 在路径 B（779）已用同源 binding——落点 A 复用同一来源。
- **F3**：不新增独立事务；reconciliation 复用 `write_transaction` 的 con（735），与 `put_status`/`set_sync` 同库原子。
- **F4**：不修改 Journal 六方法 API、RESULT envelope schema（v1/v2）、Receipt v1/v2/v3 协议、签名域、`ExecutionStore.restore_completed` 签名、C1 S0–S9 状态模型。
- **F5**：不得修改 `_replay_behind` 对历史 RESULT 的行为（只写 state、不写 store），不改 validator、不改 e1_runtime（链 B）、不改 cross_layer_bridge、不改 executor.py 四门与 dispatch。

### 4.2 两个精确落点

| 落点 | 文件/函数 | 动作 | 状态 |
| --- | --- | --- | --- |
| **A** | `journal_backed_executor.py::execute_with_journal` 幂等命中处（757-763，`:763 return` 前） | 在 return 前插入 reconciliation：先做四字段核对（§5），核对通过才 return；发现 store 缺失时的处理见 §6 `DESIGN_HOLD` | 核对逻辑 `FROZEN`；补齐动作 `DESIGN_HOLD` |
| **B** | `journal_backed_executor.py::E1CLocalState.set_sync`（192-202） | 加入单调递增断言：`new_seq >= 当前 seq` 且同 seq 不得改 digest；违反 → fail closed | `FROZEN` |

### 4.3 明确禁止的失败方案（承接任务包 4.2）

- 禁止在 `_replay_behind` 中为所有历史 RESULT 无条件创建 `ExecutionStore` 行。
- 禁止 replay 结束后批量补写所有缺失行。
- 禁止只比 `operation_id` + `binding_digest` 就宣称四字段一致。
- 禁止捕获异常后重新执行工具来恢复。
- 禁止把"本地状态存在"直接等同于"当前 Executor 拥有该操作"（详见 §6）。

---

## 5. 双视图四字段 reconciliation 规则

### 5.1 四字段定义（`FROZEN`）

| 字段 | E1CLocalState 侧 | ExecutionStore 侧 | 比较方式 |
| --- | --- | --- | --- |
| `operation_id` | `e1c_status.operation_id`（PK） | `executions.operation_id`（PK） | 主键定位，字符串相等 |
| `binding_digest` | `e1c_status.binding_digest` | `executions.binding_digest` | 字符串相等（sha256 小写 hex） |
| `result` | `e1c_status.result_json`（json.loads） | `executions.result_json`（json.loads） | canonical JSON bytes 相等（复用 `canonical_json_bytes`） |
| `receipt` | `e1c_status.receipt_json`（json.loads） | `executions.receipt_json`（json.loads） | canonical JSON bytes 相等 |

补充：`executions.binding_json`（完整 binding）不属四字段跨视图比对项（state 侧不存 binding_json），但 `restore_completed` 内部已比 `binding_json`（193），且落点 A 的 binding 来自 `derive_request_identity`，应与 `binding_digest` 一致（函数入口已校验 `binding_digest == derived_bd`，730-731）。`state` 字段（`SUCCEEDED`/`FAILED`）仅 store 侧有，由 Journal RESULT 的 `result.status` 派生（776），不跨视图比对。

#### 5.1.1 现行 `restore_completed()` 不是四字段核对（`SOURCE_CONFIRMED`，R2 复核）

`restore_completed`（`execution_store.py:178-208`）对已有行的实际行为：

- 已有行时比较 `binding_digest` 与 `binding_json`（193-194）——**不是**四字段；
- `receipt_json` 非空时比较 Receipt（195-199）——**不是**四字段，`receipt_json IS NULL` 时**不比较 Receipt 即 return**（195-200），等于跳过 Receipt 一致性；
- **完全不比较 `result_json`**（既有行分支 192-200 未读取 `result_json`）；
- 因此"已有行"与"四字段一致"不等价：现有实现返回成功只说明 binding 一致且（Receipt 非空时）Receipt 一致，**不能证明 result/receipt 四字段完整一致**，不得作为已有行恢复的安全判定。

#### 5.1.2 canonical JSON 与缺失/NULL 语义（`SOURCE_CONFIRMED`，R2 复核）

- `canonical_json_bytes`（`canonical.py:13-23`）：`sort_keys=True`、`separators=(",", ":")`、`ensure_ascii=False`、`allow_nan=False`；不可序列化抛 `ValueError`。
- 四字段比较采用规范化后 bytes 相等；**字段缺失、NULL、无法 `json.loads`、无法规范化一律视为无法满足核对条件**，不得当作匹配或退化为部分字段比较。
- `executions` schema（31-35）：`result_json TEXT NOT NULL`、`receipt_json TEXT`（可 NULL）、`state TEXT NOT NULL CHECK(...)`。`state` 是四字段之外的**附加一致性条件**：恢复时须与 Journal RESULT 派生的 `state`（776）无冲突，但 state 本身不参与跨视图四字段比对。
- 完整记录必须在同一 `write_transaction` 的 `con` 上 `SELECT *`（`restore_completed:191`、`_execute_once_body:93` 现成模式）取得；不得用独立 `_db()` 连接的 `get_receipt()`（173-176）作核对依据。

### 5.2 完整记录读取路径（`FROZEN`）

- **不得**调用 `get_receipt()`（173-176）：它用独立 `_db()` 连接、只取 `receipt_json`，既缺字段又与当前事务存在 TOCTOU。
- **应**在 `write_transaction` 的同一 `con` 上读取完整记录：`SELECT * FROM executions WHERE operation_id=?`（同 `restore_completed:191` 与 `_execute_once_body:93` 的现成模式），与 `self._state.get_status(con, operation_id)`（151-162）结果逐字段比对。
- 该最小内部读取（可封装为 `ExecutionStore` 的私有 helper，如 `load_full_record(con, operation_id)`）只新增读方法、**不改 schema**、不改现有 API。

### 5.3 已有 Store 行的恢复判定（Case A–D，`FROZEN` / `DESIGN_HOLD`）

**R2 核心判定**：**ExecutionStore 已有记录，不代表该记录已满足恢复条件。只有四字段完整核对通过，才允许基于该记录恢复 E1CLocalState。** 现行 `restore_completed` 的弱比较（§5.1.1）不得作为该判定的依据。

**R3 事务前提（必须先于 Case A–D 判定）**：同库同事务（§7.1）意味着**同一 `write_transaction` 整体回滚不会留下 Store INSERT**——Store INSERT 与 `put_status`/`set_sync` 共用同一 `con`（§0.0-R3 复核行号），异常时一并回滚。因此 **Case A/B/C 仅适用于 Store 行由此前已成功提交的事务产生、后续 E1CLocalState 缺失/落后/恢复不完整的场景**；**同一事务整体回滚导致 Store 不存在属于 Case D（H1′）**，不得描述为"回滚后 Store 行仍存在"。

| Case | 条件 | 判定与动作 | 状态 |
| --- | --- | --- | --- |
| **A** | Store 已有行（**此前已提交**，非同事务回滚残留），且四字段完整一致：`operation_id` 一致、`binding_digest` 一致、`result` 按 canonical JSON 规则一致、`receipt` 按 canonical JSON 规则一致，所需字段均存在且可解析，且不存在状态或归属冲突 | 仅在同一 SQLite `write_transaction` 内恢复/补齐 E1CLocalState；不新建 Store 行、不 Dispatch、不产生新 Journal RESULT、不产生新 Receipt 签名 | `FROZEN`（仅冻结判定规则，不代表当前代码已实现） |
| **B** | Store 已有行，但任一字段冲突：operation_id / binding_digest / result / receipt 不匹配，或存在无法解释的冲突 | fail closed：不覆盖 Store、不覆盖 E1CLocalState、不推进 cursor/checkpoint、保留现场供审计 | `FROZEN` |
| **C** | Store 已有行，但无法完成四字段核对：`receipt_json IS NULL`、`result_json` 缺失或无法解析、必需字段为 NULL、canonical JSON 无法规范化、或当前读取接口无法在同一事务内取得完整记录 | **不得**视为"字段匹配"、不得退化为只比较部分字段；fail closed，不补 state、不推进 cursor/checkpoint、保留现场；恢复动作不允许执行 | `FROZEN`（失败关闭规则）；恢复动作本身不允许执行 |
| **D** | Store 不存在（含 R3 情形 A：同一 `write_transaction` 整体回滚后 Store INSERT 不保留；也含两视图均无、Journal RESULT 存在的路径 B 输入） | 仍受 R1 H1′ 身份 HOLD：无可信恢复责任身份时不得 INSERT Store、不得把 Journal RESULT 直接写成当前 Executor 的完成记录；不得以 operation_id、binding_digest、单一 `_pubkey` 或 Receipt/INTENT 字段一致性替代身份归属证明 | `DESIGN_HOLD`（§6 H1′） |

**术语约定（避免 R2 判定与 R3 故障模型混淆）：** 本报告的 **Case A/B/C/D** 恒指 §5.3 的**恢复判定**（A=四字段一致、B=字段冲突、C=无法核对、D=Store 不存在）；R3 任务书中描述的故障分类另称 **R3 情形 A/B/C**（A=同事务整体回滚、B=此前已提交 Store 行而 state 后续缺失/落后、C=Journal/SQLite 跨存储故障）。两者是不同维度，不得互相替代。

**R3 事务边界注记（恢复判定 Case A）：** 判定 Case A 的"Store 已有行"是**故障模型的前提输入**，不是由"同一事务 INSERT 后回滚"产生。合法构造须保证 Store 行在**此前独立事务中已提交**（例如此前成功完成的执行，或经源码确认的其他合法写入路径），然后才出现 E1CLocalState 缺失/落后；测试构造须遵守 §8 T2-S 的两阶段提交边界约束。

### 5.4 视图状态与恢复写入边界（承接 R1，按 R2 收紧）

| # | 视图状态 | Journal RESULT | 涉及新建 store 行？ | 处理 | 状态 |
| --- | --- | --- | --- | --- | --- |
| 1a | 两视图都不存在 | 不存在 | 否 | 幂等未命中 → 正常 dispatch（794-863），既有四门与 INTENT/RESULT 授权链不变 | `FROZEN`（沿用现有控制流） |
| 1b | 两视图都不存在 | 存在 | **是**（路径 B `:777` → `restore_completed:203-208` INSERT） | 把 Journal RESULT 写成本地完成记录，须可信恢复责任身份；无身份依据则 fail closed | **`DESIGN_HOLD`**（§6 H1′，Case D） |
| 2 | state 存在、store 存在、四字段完整一致（Case A） | 任意 | 否 | reconciliation 通过，`:763` return 原 receipt | `FROZEN` |
| 3 | state 存在、store 存在、四字段任一冲突（Case B） | 任意 | 否 | fail closed（`LOCAL_STATE_CONFLICT` / `OperationBindingConflict` 语义），不覆盖、不 return | `FROZEN` |
| 3c | state 存在、store 存在、但无法完成四字段核对（Case C） | 任意 | 否 | fail closed，不 return，不推进游标 | `FROZEN`（失败关闭） |
| 4 | store 存在（**R3：此前事务已提交**，非同事务回滚残留）、state 不存在或落后 | 存在 | 否 | 幂等未命中（local is None）→ 路径 B；**必须先按 Case A/B/C 判定**：A 才允许补 state；B/C fail closed；不新建 store 行。现行 `restore_completed` 的 binding/receipt 弱比较**不足以**构成 Case A | `FROZEN`（判定规则）；现行代码不满足，不得据此宣称已可恢复 |
| 5 | state 存在、store 不存在（P-10 固化态） | 存在 | **是**（落点 A 补齐） | 需新建 `ExecutionStore` 完成记录 = 把 Journal RESULT 写成本地完成记录 → 需要恢复责任证明 | **`DESIGN_HOLD`**（§6 H1′，Case D） |

**R3 对 §5.4 的补充约束**：状态 #5（state 有、store 无）的成因是 replay 只写 state + 幂等短路（P-10），**不是**同事务整体回滚——后者连 state 也不会留下；状态 #1b（两视图均无、RESULT 存在）与 #5 一经发现 store 缺失，均落入 Case D 的 H1′，不得 INSERT。只有状态 #4（Store 行此前已提交）适用 §5.3 Case A/B/C 的恢复判定。

**冲突 fail closed 的硬约束**：binding、result、receipt 任一冲突均不得覆盖已有有效记录；`receipt_json IS NULL` 的历史行（101-111 注释提及 D10.1 遗留）属 **Case C（无法核对）**，不得被当作匹配、不得被静默重签覆盖——恢复路径须排除 `_execute_once_body:101-111` 的重签补齐路径（承接 C2-A INV-7）。

---

## 6. 恢复责任与身份锚定方案（本阶段关键门槛）

### 6.1 五层验证能力必须分开（`SOURCE_CONFIRMED`）

| 层 | 验证对象 | 当前能力 | 不能证明 |
| --- | --- | --- | --- |
| L1 Journal Entry 完整性 | entry 签名域（含 `executor_id`，journal.py:99-119）、全前缀链、checkpoint | `Journal._verify_key` 验签（journal.py:567）、`verify_integrity` 全前缀 | Receipt 签名者；当前恢复进程身份 |
| L2 服务端写入授权 | claim + RESULT envelope | `authorize(caller, claim)`（identity:302-323）→ INTENT 继承 executor_id（service:193-197）→ `public_key_for(executor_id)`（201）→ 验签（202-212） | 当前恢复进程身份；读取/恢复路径不复用 |
| L3 客户端 Receipt 验签 | RESULT envelope 内 receipt | 单一 `_pubkey`（614）→ `validate_result_receipt`（validator:142-229）：字段一致性(199-206)+验签(208-221) | 该公钥属于该 executor（无客户端注册表）；当前进程身份 |
| L4 当前恢复进程身份 | — | `JournalClient.executor_id` 是构造 claim（client:37-41，仅校验非空）；`authorize_read`（identity:325-333）只确认 OS 身份在映射表有键、返回 None，不绑定 executor | 唯一 executor 身份 claim（OS 映射为 `frozenset[str]` 多值，service_config:51） |
| L5 本地 Store 归属 | — | `executions`/`e1c_status` schema 均无 executor_id 列（§3.1）；无构造绑定 | Store 归属哪个 executor |

### 6.2 为什么补齐型 reconciliation 需要身份锚定

状态 #5（state 有、store 无，落点 A）与状态 #1b（两视图都无、Journal RESULT 存在，路径 B）的"补齐"动作，本质相同：**把一条 Journal RESULT 及其 Receipt 写成当前本地 `ExecutionStore` 的完成记录**。二者都属于补齐型写入，必须满足同一可信恢复责任前提；不能只对 P-10 落点 A 设置身份 HOLD 而放过路径 B。

路径 B 的身份锚定现状（`SOURCE_CONFIRMED`，R1 核对）：`recover_result_from_entry` 以 `self._pubkey`（单一公钥，`:772`）验 Receipt，`intent_executor_id` 取自 entry 自身 `entry.get("executor_id")`（`:288`），validator 只做字段一致性比对（validator:199-206）；路径 B 未调用 `authorize`/`authorize_read`，未比较当前恢复进程身份，`executions`/`e1c_status` schema 亦无 executor_id 归属列。因此**不能从当前 BASE 源码证明路径 B 具备可信恢复责任身份锚定**。

禁止把以下任一项当作"可信恢复责任"：
- 字段一致性（L3 的 `validator:199-206`）——只是 Receipt/INTENT 字段比对；
- 单一 `_pubkey` 验签（L3）——不证明公钥属于该 executor（承接 R1-R2-R1-R1 勘误）；
- `client.executor_id` 字符串相等（L4）——是调用方 claim，多值 OS 映射下不唯一；
- 本地状态存在——不等于当前 Executor 拥有该操作（W05 语义）。

若按上述任一项无条件补齐，则 Replay 窗口中其他 Executor 的历史 RESULT 可能被写成当前 Executor 的完成记录——这正是任务包与 W05 明确禁止的。该禁令同时适用于路径 B 的 `restore_completed` 插入与落点 A 的补齐。

### 6.3 最小恢复责任锚定方案候选（提出，不选定）

以下为**候选设计**，均标记 `DESIGN_REQUIRED` / `DESIGN_HOLD`，本阶段不选定、不实现：

| 候选 | 可信来源 | 验证位置 | 失败行为 | 部署前提 |
| --- | --- | --- | --- | --- |
| **R-A2** 可信恢复进程身份 | OS 身份（Win32 Named Pipe token，identity 头部 5-7/40-50）经可信映射到**唯一** executor_id | 落点 A 补齐前 / 路径 B `:777` 前，比较恢复进程身份与 RESULT entry 的 executor_id | 不一致 → fail closed，不补齐 | 需 OS 映射单值化或额外可信绑定（当前 `frozenset[str]` 多值） |
| **R-B** 本地 Store 归属绑定 | 新增可信部署配置或 schema 字段绑定 Store→executor_id | 落点 A 补齐前 / 路径 B `:777` 前，比较 Store 归属与 RESULT executor_id | 不一致/缺失 → fail closed | 需新增持久化字段或可信部署绑定（当前 schema 无） |
| **R-C 客户端化** executor_id→公钥注册表 | 复用服务端 `executor_public_keys`（service_config:52,224-229）或独立部署配置 | 按 RESULT executor_id 选公钥验 Receipt | 未知 executor_id → fail closed | 需客户端可信注册表（当前单一 `_pubkey`） |

**最低组合倾向 R-A2 + R-B 同时具备**：R-A2 证明"当前 op 是我的"，R-B 证明"这个 Store 是我的"；R-C 客户端化解决验签公钥选取，但不替代 R-A2/R-B。此判断承接 C2-A §14.6，仍为 `DESIGN_REQUIRED`——是否强制取决于部署形态（B5 `UNKNOWN`）。

### 6.4 本阶段判定：`DESIGN_HOLD`

- **H1′（R1 修订，覆盖原 H1）**：**所有新建本地 `ExecutionStore` 完成记录的恢复写入**——`DESIGN_HOLD`。包括：
  - 落点 A：状态 #5（state 有、store 无）在幂等命中处补齐（P-10）；
  - 路径 B：状态 #1b（local is None、Journal RESULT 存在、store 行缺失）在 `:777` 调用 `restore_completed` 时 INSERT 新行。
  缺少可信恢复责任身份来源；在 H1′ 解除前，两处发现 store 缺失时**不得无条件补齐**，应 fail closed 并保留现场。
- **H2**：恢复责任的最低身份组合（R-A2 + R-B？R-C 客户端化？）——`DESIGN_HOLD`，不提前冻结唯一方案。
- **H3**：直到 H1′/H2 解除，P-10 的"完整修复"（幂等命中后安全补齐 store）**不成立**；不得声称 P-10 已修复，也不得声称路径 B 的 Store 插入已被证明安全。
- 这不扩大实现范围：R-A/R-C 完整身份机制属 C3/C4 设计，本阶段只界定缺口与 HOLD，不实现。

---

## 7. SQLite 事务与游标规则

### 7.1 原子更新边界（`FROZEN`）

- `E1CLocalState` 与 `ExecutionStore` 同库（构造期 `607-613` 强制同一路径，否则 `A1_DB_MISMATCH` fail closed）；`e1c_status` 与 `executions` 的写入必须在**同一个** `write_transaction` 连接（735）内完成。
- **R3 事务语义（`SOURCE_CONFIRMED`）**：`write_transaction()`（`execution_store.py:54-76`）以 `BEGIN IMMEDIATE`（67）开单一 SQLite 事务；正常路径的 Store INSERT（`execution_store.py:131-135`，由 `execute_e1(store_con=con)` 在 `:835-845` 传入同一 `con`）与 `put_status`/`set_sync`（`:857-862`）、路径 B 的 `restore_completed`→`put_status`→`set_sync`（`:777-791`）**全部共用该 `con`**。因此**同一 `write_transaction` 在提交前整体回滚时，Store INSERT 与 E1CLocalState 写入均不保留**；"Store 行仍存在但 state 缺失"不可能是该事务回滚的结果（§0.0-R3）。
- 落点 A 的 reconciliation（在同一 con 上读完整 store 行 + 四字段完整核对）+ `put_status` + `set_sync` 复用同一 con，保持同库原子；"必要时补齐"属 H1′ 范围，解除前不得实现，本条原子性仅适用于只读核对与 Case A 下的 state 恢复。Case B/C 一律 fail closed、不推进游标。
- **Journal 与本地 SQLite 之间不存在跨存储原子事务**（`54-64`、`585-596` 明确）：RESULT append 发生在本地 commit 之前（`before_store_commit`），二者之间是 Saga 窗口；Journal RESULT 已提交而本地事务整体回滚的情形客观存在，不得描述为已获原子性保证，也不得由该情形推出"Store 行残留"。

### 7.2 RESULT 已持久化后的两类独立故障场景（`FROZEN` / `DESIGN_HOLD`）

**R3 情形 A — 同一 SQLite 事务整体回滚（Store 无行）：**

- 前提：Store INSERT 与 E1CLocalState 写入位于同一 `write_transaction`，提交前异常 → 两者一并回滚。按 R4 注入顺序，两个可区分注入位置为 T2-A（RESULT 后、Store INSERT 前，`execution_store.py:128-129` 与 `:130-135` 之间）与 T2-B（Store INSERT 后、state 写入前，`journal_backed_executor.py:857` 前）；回调执行时 Store INSERT 尚未发生。
- 预期：**Store 行不存在、state 也不存在**；不得描述成"Store 行仍存在但 state 缺失"，不得执行无身份约束的 Store 补写。
- 恢复判定：Store 不存在 → 落入 §5.3 **Case D**，受 §6 H1′ 身份 HOLD；无可信恢复责任身份时 fail closed 保留现场、不 INSERT。
- 与之区分：本次重试若 `local is None` 且 Journal RESULT 存在而进入路径 B，路径 B 的 `restore_completed`（`:777`）在 Store 无行时会 INSERT（`execution_store.py:203-208`），该插入同样受 H1′ 约束，未解除前不得启用。

**R3 情形 B — Store 行此前已提交，E1CLocalState 后续缺失或落后：**

- 前提：Store 行由**此前已成功提交的事务**产生（不是同一事务 INSERT 后回滚的结果）；后续 E1CLocalState 缺失、落后或恢复不完整。
- 下次重试：`local is None` → 路径 B，从 Journal RESULT 恢复（复用原始 receipt，不重签）。**恢复前必须先在同一 `write_transaction` 连接上读取完整 Store 行并执行四字段完整核对**（§5.3 Case A/B/C）：
  - **Case A（四字段全部存在、可解析且一致，无状态/归属冲突）**：才允许在该事务内恢复/补齐 E1CLocalState；不新建 Store 行、不 Dispatch、不产生新 Journal RESULT、不重签 Receipt。
  - **Case B（任一字段冲突）** 与 **Case C（无法完成核对，含 `receipt_json IS NULL`、`result_json` 缺失/无法解析、必需字段 NULL、规范化失败、同事务读取不到完整记录）**：一律 fail closed、不覆盖 Store、不补 state、不推进 cursor/checkpoint、保留现场。
  - **不得沿用 `restore_completed()` 的 binding/receipt 弱比较作为安全判定**（§5.1.1）。
- 或 replay 后幂等命中 → 落点 A 核对（已有行同样受 Case A/B/C 约束；新建行受 H1′ 约束）。

**R3 情形 C — Journal 与 SQLite 跨存储故障（非原子边界）：**

- 三类必须分开，不得合并成模糊的"Store INSERT 后回滚"：① Journal RESULT 已提交、本地 SQLite 事务尚未提交或整体回滚（→ R3 情形 A / Case D / H1′）；② 本地 Store 已提交、E1CLocalState 后续缺失或落后（→ R3 情形 B / Case A–C）；③ 两边状态无法确认或互相冲突（→ fail closed、UNKNOWN、保留现场）。
- 具体恢复动作仍由 **Store 是否存在 + H1′ + R2 四字段核对 + P-06 游标单调/失败不推进**共同约束；不得引入新的身份假设或跨存储事务保证。
- `RESULT_*` 客户端异常只表示客户端未确认，不断言服务端未持久化（承接 C1-R1-R1-R1）；处理为"不伪造完成、保留现场、UNKNOWN"，不得自动重派。

### 7.3 游标单调（`FROZEN`，落点 B）

- `set_sync` 加单调断言：`new_seq >= 当前 last_applied_seq`；`new_seq == 当前 seq` 时 `last_checkpoint_digest` 必须相同。违反 → fail closed。
- reconciliation 失败/异常 → 事务回滚 → 游标不推进（游标推进不得掩盖 store 恢复缺失，承接 INV-8）。
- replay 中 `set_sync`（709-712）到 head 仍允许，但须满足单调断言。

### 7.4 checkpoint / seq / digest 验证顺序（`FROZEN`）

1. `verify_integrity()`（737-741）全前缀校验优先；
2. `judge_g2_state` 用**同 seq 历史 checkpoint**比对（210-241），`ROLLBACK_SUSPECTED` 是证据不足而非已确认冲突；
3. BEHIND 才 replay，replay 校验 INTENT 先于 RESULT（684-687）且必须到达 head（707-708）；
4. 恢复/正常路径推进游标前完成双视图核对。

### 7.5 重复恢复幂等（`FROZEN`）

- `restore_completed`（192-200）与 `put_status`（170-177）对已有匹配行均直接 return，不覆盖；冲突则 fail closed。**但"直接 return"不等于四字段核对通过**：Case B/C 下仍须 fail closed，不得因既有实现静默 return 就宣称恢复成功（§5.1.1、§5.3）。
- 重复恢复不产生新 Dispatch、新签名、新 RESULT；游标不重复推进（单调断言）。

---

## 8. 故障场景与 T1–T10 验收矩阵

承接 C2-A §9 T1–T10 与 §13.7 T11–T16，逐项核对；**全部为测试设计，未编写、未运行**。列含义：前置 / 触发 / Dispatch / RESULT 写入 / store 行 / state 行 / cursor-checkpoint。

**R3 故障模型修订说明**：同一 `write_transaction` 整体回滚时 Store INSERT 与 state 一并回滚，**不会**出现"Store 行残留、state 缺失"。因此 T2 定义为 R3 情形 A（同事务整体回滚 → Store 无行 → Case D / H1′）；T2-S 定义为 R3 情形 B（Store 行**此前已提交**、state 后续缺失或落后 → Case A/B/C 四字段核对）。T2-S 不再使用"同一事务 INSERT 后 `put_status` 前回滚"作为前置。

**R4 注入顺序校正说明**：源码实际顺序为 ① `before_store_commit` 回调追加 Journal RESULT（回调执行时 Store INSERT **尚未发生**）→ ② 回调返回后 `execution_store.py:131-135` 执行 Store INSERT → ③ `execute_e1` 返回后 `journal_backed_executor.py:857-862` 写 state 与 cursor → ④ `write_transaction` 统一 commit/rollback。据此 T2 拆为两个可区分注入位置：**T2-A**（RESULT 后、Store INSERT 前）与 **T2-B**（Store INSERT 后、state 写入前）。二者均在当前 SQLite 事务提交前回滚，Store 无新增行、state 无新增状态、cursor 不推进；**都不声称跨存储原子性**。T2-B 的未提交 Store INSERT **不是** T2-S 的"此前已提交 Store 行"。

| # | 场景 | 前置 | 触发入口 | Dispatch | RESULT 写入 | store 行 | state 行 | cursor/checkpoint | 设计状态 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| T1 | 非空游标 P-10 原始 | 游标>0、op 已 dispatch、RESULT 已写、store 未提交 | 同 op 重试→幂等命中(:763) | 0（本次重试） | 0 | 缺失→见 §6 H1′ | 已有 | 不回退 | 核对 `FROZEN`；补齐 `DESIGN_HOLD` |
| T2-A | R3 情形 A：RESULT 后、Store INSERT 前异常；整事务回滚，Store/state 均无新增行（Case D） | `before_store_commit` 回调追加 Journal RESULT 后、回调返回且 `execution_store.py:131-135` 的 Store INSERT 执行前注入异常（`execution_store.py:128-129` 与 `:130-135` 之间）；SQLite 事务回滚 | 重试（local is None→路径 B `:777`） | 0 | 0（RESULT 已追加，复用不重签） | **Store INSERT 尚未执行 → 回滚后无新增行**（不得断言残留）；重试时新建完成记录 → 须 H1′ 身份前提，未解除前 fail closed 保留现场、无 INSERT | state 尚未写入 → 回滚后无新增状态 | 不推进（fail closed） | **`DESIGN_HOLD`**（H1′）；不声称跨存储原子性；Store 此前已提交的情形另见 T2-S |
| T2-B | R3 情形 A：Store INSERT 后、state 写入前异常；整事务回滚，未提交 Store INSERT 不保留（Case D） | `execute_e1` 返回后、`journal_backed_executor.py:857 put_status` 前注入异常（`execution_store.py:131-135` 的 Store INSERT 已在当前事务执行但 `write_transaction` 尚未 commit）；SQLite 事务整体回滚 | 重试（local is None→路径 B `:777`） | 0 | 0（RESULT 已追加，复用不重签） | Store INSERT **已执行但未提交** → 回滚后不保留、无残留行；重试时新建完成记录 → 须 H1′ 身份前提，未解除前 fail closed 保留现场、无 INSERT | state 尚未写入（`:857-862` 未执行）→ 回滚后无新增状态 | 不推进（fail closed） | **`DESIGN_HOLD`**（H1′）；不声称跨存储原子性；**T2-B 未提交 INSERT 不得当作 T2-S 的已有 Store 行** |
| T2-S | R3 情形 B：Store 行**此前已提交**，E1CLocalState 后续缺失或落后；恢复入口执行四字段完整核对 | Journal RESULT 存在；Store 行由此前独立事务成功提交（两阶段构造，见下方约束），随后 state 缺失/落后 | 重试（local is None→路径 B）→ **恢复前四字段完整核对（§5.3 Case A/B/C）** | 0 | 0（复用，不重签） | Case A：已有行保留不 INSERT；Case B/C：不覆盖、保留现场 | Case A：四字段核对通过后补 state；Case B/C：不补 state、fail closed | Case A：推进到 head、单调；Case B/C：不推进 | `FROZEN`（**仅冻结判定规则**；当前 `restore_completed` 弱比较不满足四字段要求，不得据此宣称已具备该能力）。断言：不新建 Store 行、不 Dispatch、不产生新 Journal RESULT、不重签 Receipt |
| T2-S-C | 此前已提交的 Store 行无法完成四字段核对（Case C） | Store 行此前已提交；`receipt_json IS NULL` / `result_json` 缺失或不可解析 / 必需字段 NULL / 规范化失败 / 同事务取不到完整行 | 路径 B 恢复前核对 | 0 | 0 | 不覆盖、不重签（排除 `_execute_once_body:101-111`） | 不补 state、fail closed | 不推进 | `FROZEN`（失败关闭规则）；恢复动作不允许执行 |
| T3 | Replay 后 store 缺失 | 先 replay 推进游标，再重试本 op | 幂等命中→落点 A | 0 | 0 | 缺失→见 §6 H1′ | 已有 | 不回退 | 核对 `FROZEN`；补齐 `DESIGN_HOLD` |
| T4 | 恢复后再次重试 | T1/T3 完成 | 重复调用 | 0 | 0 | 幂等保持 | 幂等保持 | 不推进 | `FROZEN` |
| T5 | 多次重复恢复 | 连续 N 次恢复同 op | 循环调用 | 0 | 0 | 幂等保持 | 幂等保持 | 不推进 | `FROZEN` |
| T6 | 游标/checkpoint 不一致 | 篡改 e1c_meta digest / 写更小 seq | G2 / set_sync | 0 | 0 | 不变 | fail closed | 单调断言拒绝回退 | `FROZEN`（落点 B） |
| T7 | Journal RESULT 不存在 | RESULT 查询 None、两视图无记录 | 路径 B 未命中 → 正常 dispatch | 由 C3 S2 规则定（本阶段不新增断言） | 0（本次恢复） | 无 | 无变更 | 不推进 | `FROZEN`（沿用 C2-A）；补充断言：不因请求携带 operation_id/binding_digest 而推定 executor 身份；若后续出现 RESULT 则回到 §5.4 #1b / Case D / H1′ 审查 |
| T8 | RESULT 存在但 Receipt 无效 | 篡改 receipt/信封 digest | 路径 B recover | 0 | 0 | 无 | `E1CReceiptInvalid` | 不推进 | `FROZEN` |
| T9 | binding 不匹配 | 同 op 不同 binding_digest | 入口校验 / 幂等 / store | 0 | 0 | 冲突 fail closed | `BINDING_CONFLICT` | 不推进 | `FROZEN` |
| T10 | 恢复过程中异常 | 注入读取/restore 异常（含四字段核对读取失败） | 落点 A / 路径 B | 0 | 0 | 事务回滚无半行 | 回滚到恢复前 | 不推进（回滚） | `FROZEN`（Case C 读取失败同规） |
| T11 | store.result_json 与 Journal 不一致 | store 有行、result 冲突（Case B） | 落点 A 四字段核对 | 0 | 0 | 不变（不覆盖） | fail closed | 不推进 | `FROZEN`（§5.4 #3；当前 `restore_completed` 不比 result，属待实现断言） |
| T12 | store.receipt_json 不一致 | store 有行、receipt 冲突 | 落点 A 四字段核对 | 0 | 0 | 不变 | fail closed | 不推进 | `FROZEN` |
| T13 | state.result/receipt 不一致 | state 有行、字段冲突 | `put_status` 已有记录比较 | 0 | 0 | 不变 | fail closed | 不推进 | 部分 `FROZEN`（result 比较当前缺失，需落点 B 同批补 §3.1） |
| T14 | 同 op binding 不一致 | op 相同、binding 不同 | 入口(730)/幂等(759)/store(193) | 0 | 0 | 冲突 fail closed | `BINDING_CONFLICT` | 不推进 | `FROZEN` |
| T15 | 同 seq 不同 checkpoint digest | 篡改 checkpoint | `set_sync` 单调断言 / G2 | 0 | 0 | 不变 | fail closed | 拒绝 | `FROZEN`（落点 B） |
| T16-A | 当前客户端身份与 op 身份不一致 | 需先定义可信身份来源 | 落点 A 补齐前 / 路径 B `:777` 前 | 0 | 0 | 不补齐 | fail closed | 不推进 | `DESIGN_HOLD`（H1′/H2） |
| T16-B | 身份未配置/未知 | claim 空（构造拒绝）/ entry 身份未知 / 注册表缺失 | 构造期 / 落点 A / 路径 B | 0 | 0 | 不补齐 | fail closed | 不推进 | `DESIGN_HOLD`（H1′/H2） |
| T16-C | Store 归属冲突 | schema 无归属字段 | 未来设计 | 0 | 0 | — | — | — | `FUTURE_DESIGN_TEST`（不可当前执行） |
| T16-D | INTENT/RESULT 身份关联 | 服务端写入检查已实现 | 服务端 `_append_result` vs 客户端恢复 | 0 | 0 | — | — | — | 服务端既有；客户端 `DESIGN_HOLD` |

**R3 T2-S 测试构造约束（必须遵守）**：T2-S / T2-S-C 测试的是"**此前已提交的 Store 行存在、但 E1CLocalState 缺失或落后时，恢复入口是否执行四字段完整核对**"。前置必须由两个有明确提交边界的阶段构造：① 阶段一在独立 `write_transaction` 中成功提交 Store 行（可复用已成功完成的执行）；② 阶段二构造 E1CLocalState 缺失/落后，且不得改动已提交的 Store 行。**禁止**错误构造：在同一事务中 INSERT Store → 同一事务内触发异常 → 回滚整个事务 → 仍断言 Store 行存在。若需其他故障注入方式，须先经源码确认其合法性（§0.0-R3 复核行号），不得凭报告推断。Store 不存在的场景（T2-A / T2-B）单独受 H1′ 身份 HOLD，不得混入 T2-S 的已有行恢复测试。

**T2-S 结果覆盖（设计断言，未执行）**：① 四字段完整一致 → 仅补 state；② 任一字段冲突 → fail closed；③ 字段缺失/NULL/无法规范化 → fail closed；④ 失败时 cursor/checkpoint 不推进；⑤ 全程不触发新的 Dispatch、签名或 Journal RESULT。

补充断言（贯穿 T1/T2-A/T2-B/T3/T2-S）：原始 Receipt 来自 Journal 恢复而非重签（比对签名字节与 envelope digest）；无新 Allocation/预算扣减；`execute_e1` dispatch_count 不变；无重复 RESULT 写入。**均为设计断言，未执行。**其中 T2-A / T2-B 主体为 `DESIGN_HOLD`，上述断言在 H1′ 解除前不构成可执行验收项；T2-S 为 `FROZEN` 判定规则，但当前 `restore_completed()` 未实现四字段完整核对，故 T2-S 亦不得作为"当前代码已具备恢复能力"的验收依据。T11/T12 的"冲突 fail closed"现由 §5.1.1 明确：当前实现不比 `result_json`，T11 为待实现的设计断言，不得当作现状。

---

## 9. 设计决策表：FROZEN / DESIGN_HOLD / UNKNOWN

### 9.1 FROZEN（有源码依据，可进入 C2-C 实现设计）

| # | 决策 | 依据 |
| --- | --- | --- |
| F1 | 核对型 reconciliation 落点=幂等命中边界，不进 replay、不批量补齐；补齐型写入一律 DESIGN_HOLD（含路径 B） | W05(580-592)、envelope 无 binding payload、§6 H1′ |
| F2 | binding 来自 `derive_request_identity`(725)，不虚构 | 725-731、779 同源 |
| F3 | 四字段=operation_id/binding_digest/result/receipt，canonical 比对 | §5.1、`canonical_json_bytes` |
| F3-R2 | Store 已有行恢复必须四字段完整核对通过（Case A）；任一冲突（Case B）或无法核对（Case C）fail closed；不得沿用 `restore_completed` 的 binding/receipt 弱比较 | §5.1.1、§5.3、`restore_completed:192-200` |
| F3-NULL | 字段缺失、`receipt_json IS NULL`、`result_json` 不可解析、规范化失败均视为"无法完成核对"，不得视为匹配或降级为部分比较 | §5.1.2、`canonical.py:13-23`、schema 31-35 |
| F4 | 完整记录用同 con `SELECT *`，不用 `get_receipt` | 191/93 现成模式、173-176 缺陷 |
| F5 | 冲突 fail closed、不覆盖；排除 `_execute_once_body:101-111` 重签路径 | 170-177/192-200、INV-7 |
| F6 | `set_sync` 单调递增断言，同 seq 不改 digest | 192-202 无断言、INV-8 |
| F7 | 同库原子（落点 A 复用 write_transaction con），无跨存储原子性声明 | 54-76、607-613、585-596 |
| F8 | 不重派/不重签/不重复 RESULT，复用原始 Receipt | 249-302、INV-4 |
| F9 | G2 顺序与 rollbacksuspected 证据边界不变 | 210-241、§16.5 |
| F10 | 失败事务回滚、游标不推进 | 70-74、735 |
| F11（R3） | 同一 `write_transaction` 整体回滚不留 Store INSERT、不留 state 写入；"Store 行残留、state 缺失"不得由该事务回滚产生 | 67/70-74、131-135、777-791、857-862 |
| F12（R3） | 已有 Store 行恢复仅适用"此前已提交"场景（T2-S 两阶段构造）；T2-S 必须执行四字段完整核对并覆盖一致/冲突/无法核对三类 | §5.3、§8 T2-S/T2-S-C |

### 9.1.1 R3 故障情形 → 恢复判定映射（`FROZEN` / `DESIGN_HOLD`）

| R3 故障情形 | 本地视图状态 | 适用恢复判定 | 状态 |
| --- | --- | --- | --- |
| 情形 A：同事务整体回滚（T2-A / T2-B） | Store 无行、state 无行（回调时 Store INSERT 尚未发生；已执行但未提交的 INSERT 随回滚清除） | Case D（H1′） | `DESIGN_HOLD` |
| 情形 B：Store 此前已提交、state 后续缺失/落后 | Store 有行、state 无/落后 | Case A/B/C（四字段核对） | `FROZEN`（判定规则） |
| 情形 C：Journal/SQLite 跨存储故障 | 依 ①/②/③ 分别落入上行或 fail closed | Store 是否存在 + H1′ + 四字段核对 + P-06 共同约束 | `FROZEN` / `DESIGN_HOLD`（按落点） |

### 9.2 DESIGN_HOLD（缺可信前提，暂停依赖该机制的实现）

| # | 决策 | 缺口 |
| --- | --- | --- |
| H1′ | 所有新建 store 完成记录的恢复写入：状态 #5（落点 A）+ 状态 #1b（路径 B `:777`）；含 R3 情形 A（同事务整体回滚后重试） | 无可信恢复责任身份；两处均不得无条件补齐，fail closed；同事务回滚本身不留 Store 行，重试时也不得无身份 INSERT |
| H2 | 最低身份组合（R-A2/R-B/R-C 客户端化） | OS 映射多值、Store 无归属、客户端单一 `_pubkey`，均 `DESIGN_REQUIRED` |
| H3 | P-10 完整修复（幂等命中后安全补齐） | 依赖 H1′/H2；解除前不得声称已修复，也不得声称路径 B 的 Store 插入已获安全证明 |
| H4 | 身份不确定/冲突的 fail-closed 具体比较字段 | 需先定义可信身份来源与落点 |

### 9.3 UNKNOWN（源码/证据不足，不猜测）

| # | 事项 |
| --- | --- |
| U1 | `JournalBackedExecutor` 生产构造与 `_pubkey`/`client.executor_id` 注入路径（`src/` 无构造点） |
| U2 | 多执行器是否共享同一 Store（schema 无归属列，无法从代码判定） |
| U3 | 单一 `_pubkey` 在多执行器部署下的验签语义 |
| U4 | `receipt_json IS NULL` 历史行的生产存量（D10.1 遗留） |
| U5 | `ROLLBACK_SUSPECTED` 三种情形实际可达性（需真实 Journal 状态） |
| U6 | `RESULT_*` 异常时服务端是否持久化、外部工具是否执行 |

---

## 10. C2-C 实现阶段白名单、测试范围、停止条件

### 10.1 文件白名单（仅 FROZEN 部分）

| 文件 | 允许改动 | 禁止改动 |
| --- | --- | --- |
| `journal_backed_executor.py` | `execute_with_journal` 幂等命中处（757-763）插入**核对型** reconciliation：在同一 `write_transaction` con 上执行四字段完整核对，Case A 才恢复 E1CLocalState，Case B/C fail closed；`E1CLocalState.set_sync`(192-202) 单调断言；必要时 `put_status`(170-176) 补 result 比较 | `_replay_behind` 行为、正常 dispatch 路径(794-863)、G2 判断(210-241)、**路径 B（765-792）的 `restore_completed` 插入行为（受 H1′，H1′ 解除前不得改动/启用）** |
| `execution_store.py` | 新增只读 helper `load_full_record(con, operation_id)`（复用 191/93 模式），在同一 con 上取得完整行供四字段核对 | schema、`get_receipt`、`restore_completed` 签名与 `:203-208` INSERT 行为、`_execute_once_body` 重签路径；**不得沿用 `restore_completed` 弱比较作为安全判定** |
| `tests/test_e1_9_c_integration.py` | 新增 T1–T16、T2-S、T2-S-C 中标记 `FROZEN` 的场景 | 已有测试语义（含 W05）、生产 gate |

### 10.2 测试范围

- 只实现 §8 标记 `FROZEN` 的场景；`DESIGN_HOLD`（T16-A/B、T1/T3 补齐部分、**T2-A / T2-B 主体**）与 `FUTURE_DESIGN_TEST`（T16-C）不得作为"已通过"验收项；T2 拆为 T2-A（RESULT 后、Store INSERT 前）与 T2-B（Store INSERT 后、state 写入前）两个注入位置，均整事务回滚、受 H1′；仅 "Store 此前已提交" 子情形 T2-S 为 `FROZEN`，且 T2-S 的 `FROZEN` 仅表示 Case A/B/C 判定规则已冻结，**不表示当前 `restore_completed()` 已满足四字段完整核对**，也不得把 T2-B 的未提交 INSERT 当作 T2-S 的已有 Store 行。
- T2-S/T2-S-C 必须覆盖：Case A 四字段一致才补 state；Case B 任一字段冲突 fail closed；Case C（`receipt_json IS NULL` / `result_json` 缺失或不可解析 / 必需字段 NULL / 规范化失败 / 同事务取不到完整行）fail closed；失败时 cursor/checkpoint 不推进；不触发新 Dispatch、签名或 Journal RESULT。
- **T2-S/T2-S-C 前置必须是"Store 行此前已独立事务提交、state 后续缺失或落后"的两阶段构造**（§8 R3 约束）；禁止"同事务 INSERT → 同事务异常 → 整体回滚 → 仍断言 Store 行存在"的构造。Store 不存在的场景（T2-A / T2-B / R3 情形 A）单独受 H1′，不得混入 T2-S 的已有行恢复测试。
- 每个场景按 §8 八项断言核对；重复恢复断言不重签/不重派/不重复 RESULT/游标不推进；失败断言不推进 cursor/checkpoint、不新建 Store 行、不产生新 Journal RESULT。

### 10.3 停止条件

1. H1′/H2 未解除前，**落点 A（状态 #5）与路径 B（状态 #1b，Case D）**发现 store 缺失都必须 fail closed 保留现场，**不得**实现无条件补齐、不得把 Journal RESULT 直接写成当前 Executor 的完成记录；不得以 operation_id、binding_digest、单一 `_pubkey` 或 Receipt/INTENT 字段一致性替代身份归属证明；C2-C 不得声称 P-10 已修复，也不得声称路径 B 的 Store 插入已获安全证明。
2. **Store 已有行时，未完成四字段完整核对不得恢复 E1CLocalState。** 若发现任一字段冲突（Case B）或无法完成核对（Case C，含缺失/NULL/解析失败/规范化失败/同事务读取不到完整行），停止并 fail closed，不降级为部分字段比较、不推进 cursor/checkpoint、保留现场。
3. 若实现中触及身份比较且无可信来源，停止并回报，不自行假设 `client.executor_id` 或 `_pubkey` 可信。
4. 若需新增 schema 字段（R-B）或客户端注册表（R-C），停止——超出 C2-C 白名单，转 C3/C4 设计。
5. 不得沿用 `restore_completed()` 弱比较作为安全判定；不得用 `get_receipt()` 独立连接完成核对；不得把设计冻结描述成代码已实现或测试已通过。
6. **不得把"同一事务 INSERT Store 后回滚、Store 行仍存在"作为故障前提或测试构造**；同事务整体回滚不留 Store 行（F11），此类场景按 Case D / H1′ 处理。T2-S 的前置必须是 Store 行此前已提交（F12）。
7. 任何跨存储原子性假设、动态复现声明、测试通过声明均禁止。

---

## 11. 未实现、未动态验证事项

- 本阶段**未修改**任何生产代码、测试、协议、schema、配置；**未运行** pytest、Cargo、Rust、Halo2、冷编译或全仓检查。
- P-10 全链（G2→replay→幂等短路→store 缺失）为 `CONTROL_FLOW_INFERRED`，**未动态复现**；T1–T16 均为**设计，未编写、未执行**。
- FROZEN 决策是"可进入 C2-C 实现设计"的最小方案，**不代表已实现**；DESIGN_HOLD 决策在身份前提解除前**不得实现**。
- W05 既有语义（replay 不伪造他人 op store 行）本阶段只读引用，未改动。
- 上游 C2-A §7 原文已被其 §13/§15/§16 勘误，本阶段以勘误后结论为准，未修改 C2-A 报告。
- R1 勘误（本报告）：修正路径 B 与 §6 身份 HOLD 的不一致；BASE `35b223cf`、唯一修改本报告；未改生产代码/测试/C2-A 报告，未选择或实现 R-A2/R-B/R-C；未把现有路径 B 行为的存在等同于其安全性已获证明。
- R2 勘误（本报告）：把"Store 已有行"与"四字段完整一致"的条件关系写严谨；BASE `0c4b2b5`、唯一修改本报告；复核确认 `restore_completed` 已有行分支不比 `result_json`、`receipt_json IS NULL` 时跳过 Receipt 比较，**不得**当作四字段核对；冻结 Case A/B/C/D 判定并收紧 T2-S/T2-S-C、§7.2、§9.1、§10；未改生产代码/测试/schema/协议/配置，未运行测试，未进入 C2-C。
- R3 勘误（本报告）：修正 T2-S 故障前提与事务边界；BASE `5255e13d`、唯一修改本报告；只读复核确认同库同事务（§0.0-R3 行号）——整体回滚不留 Store INSERT，**不得**把"同事务回滚后 Store 行残留、state 缺失"当作有效场景；改为区分"同事务整体回滚（Case D / H1′）"与"Store 行此前已提交、state 后续缺失/落后（Case A/B/C 四字段核对）"，并冻结 Journal/SQLite 跨存储故障的三类分支；同步 §5.3/§5.4/§7.1/§7.2/§8 T2/T2-S/T2-S-C/§9.1-F11/F12/§9.2-H1′/§10；未改生产代码/测试/schema/协议/配置，未运行测试，未进入 C2-C，未重新设计身份机制。
- R4 勘误（本报告，最终报告级勘误）：只修正 T2 故障注入位置与 SQLite 实际执行顺序的措辞；BASE `6e56741`、唯一修改本报告；只读复核确认顺序为 before_store_commit 回调追加 RESULT（`execution_store.py:125-129`，此时 Store INSERT 尚未发生）→ 回调返回后 Store INSERT（`:130-135`）→ `execute_e1` 返回后写 state/cursor（`journal_backed_executor.py:857-862`）→ `write_transaction:54-76` 统一 commit/rollback；据此把 T2 拆为 T2-A（RESULT 后、Store INSERT 前）与 T2-B（Store INSERT 后、state 写入前），二者均整事务回滚、无 Store 残留、不声称跨存储原子性；同步 §0.0-R4、§7 情形 A、§8 T2/T2-S/T2-S-C 与注入顺序说明、§9.1.1 情形 A、§10.2；R1 H1′、R2 四字段、R3 情形 A 结论、T2-S 两阶段构造、P-10 落点、P-06 游标规则全部保留；未重新审计、未扩测试矩阵、未改生产代码/测试/schema/协议/配置，未运行测试，未进入 C2-C。

---

**本阶段停止声明：B1-4.6-C2-B-R4 FINAL ERRATUM PUSHED — READY FOR INDEPENDENT REVIEW**

（推送并 local/tracking ref/ls-remote 三方 SHA 核验、parent=BASE `6e56741`、唯一文件差异、worktree/index clean 后由交付答复确认；本阶段为 C2-B 最后一次报告级勘误，到此停止，不自行进入 C2-C，不追加 R5 或其他报告修订。C2-B 正式关闭与 C2-C 可实施范围由独立复核判定，本报告不自行宣告。）
