# B1-4.6-C2-A — Recovery Reconciliation Implementation Audit

> 只读实现定位与最小方案冻结。把 P-03、P-10、P-06 放入同一条恢复链，核实真实调用路径、状态权威与事务边界；不修改生产代码、测试、协议、schema 或配置；不进入 C2 实现。

## 0. 交付元信息

| 项 | 值 |
| --- | --- |
| 阶段 | B1-4.6-C2-A — Recovery Reconciliation Implementation Audit |
| BASE SHA（实现前） | `24d6cf95b227b42a3b618d4a20fccfcf38827198` |
| BASE branch | `p2-5-1-c-2-b2-3-1-b1-4-6-c1-r1-r1-r1-result-outcome-precision` |
| 工作分支 | `p2-5-1-c-2-b2-3-1-b1-4-6-c2-a-recovery-reconciliation-audit` |
| 本报告提交父提交 | `24d6cf95b227b42a3b618d4a20fccfcf38827198`（即 BASE） |
| 最终 HEAD | 见本轮交付答复（本地/远端/ls-remote 三方核验） |
| 本轮唯一新增文件 | `docs/research/B2-3-1-B1-4-6-C2-A-recovery-reconciliation-audit.md` |

> **R1 修订提示（B1-4.6-C2-A-R1）**：本报告在 R1 阶段新增独立修订章节 §13，修正原 §7.2 两处表述（四字段检查误用 `get_receipt`、恢复责任仅凭 operation_id+binding 认定）。原 §1–§12 的历史判断按原样保留，凡被 §13 修正处均在对应段落加勘误标记；阅读方案时以 §13 为准。R1 BASE=`f0e4c01e844d6bdab834daf5d43d4b5973162814`，分支 `p2-5-1-c-2-b2-3-1-b1-4-6-c2-a-r1-report-correction`。

### 0.1 只读门禁（开始前执行，全部通过）

1. HEAD 精确等于 BASE：`24d6cf95…` ✓
2. 当前分支等于 BASE branch ✓
3. worktree 与 index clean（`status --porcelain` 空、`diff --cached --quiet` 退出 0）✓
4. `ls-remote origin` 上 BASE 分支 SHA = `24d6cf95…` ✓
5. 新分支本地与远端均不存在 ✓

创建分支时 Git 报告 `AUTO_MERGE.lock` 已存在警告；按现场保护约束未触碰该 lock 文件。分支创建与切换本身成功（HEAD 仍为 BASE、分支名正确），不影响只读审计。

### 0.2 证据等级（全文统一）

| 等级 | 含义 |
| --- | --- |
| `SOURCE_CONFIRMED` | 源码直接事实，注明文件/函数/行号，未运行代码即可确认 |
| `CONTROL_FLOW_INFERRED` | 基于源码调用顺序的控制流推导，**未动态故障注入复现** |
| `TEST_CONFIRMED` | 已有测试的真实断言覆盖（本轮只读测试源码，未运行测试） |
| `UNVERIFIED` / `UNKNOWN` | 尚未动态验证，或源码/证据不足，不猜测 |

---

## 1. 本轮审计范围与文件清单

### 1.1 范围

仅针对 B1-4.6-B-R1 归并报告簇 A（P-03、P-10）与簇 D 支撑项（P-06），在 C1 已冻结的 S0–S9 状态模型与 I-1/I-2/I-3 接口约束之上做**实现定位**。不重做 C1 状态模型，不重审 P-01～P-10 全部问题。

### 1.2 实际读取的生产源码（路径以仓库为准）

| 文件 | 关键符号与行号 | 作用 |
| --- | --- | --- |
| `src/online_budget/journal_backed_executor.py` | `E1CLocalState`(99)、`put_status`(164)、`get_status`(151)、`get_sync`(186)、`set_sync`(192)、`judge_g2_state`(210)、`recover_result_from_entry`(249)、`_replay_behind`(649)、`execute_with_journal`(714) | 链 A 恢复控制流、本地状态视图 |
| `src/online_budget/execution_store.py` | `__init__`(25)、`write_transaction`(54)、`_execute_once_body`(78)、`execute_once`(140)、`get_receipt`(173)、`restore_completed`(178) | 链 A 本地完成视图、A1 事务 |
| `src/online_budget/journal_client.py` | `append_result`(92)、`get_entry`(144)、`get_checkpoint`(159)、`get_head`(174)、`get_entries_from`(181) | 客户端侧 Journal API |
| `src/online_budget/journal_service.py` | `_append_result`(175)、`_append_with_idempotency`(222)、`_get_entry`(272)、`_get_checkpoint`(284)、`_get_head`(296)、`_get_entries_from`(303)、`_verify_integrity`(326) | 服务端权威写入与读取 |
| `src/online_budget/journal.py` | `append`(279)、`_make_checkpoint`(438)、`head`(452)、`checkpoint_at`(474)、`entries_from`(497)、`_verify_checkpoint`(526)、`_verify_entry`(537) | 签名日志、checkpoint/head/prev_digest 维护 |
| `src/online_budget/e1_runtime.py` | `_restore_from_idempotent_lookup`(345)、`_pending_from_stored_receipt`(383)、`_recover_submit`(410) | 链 B（Operation 恢复链） |
| `src/online_budget/cross_layer_bridge.py` | `must_recover`(139)、`restart`(228)、`_request`(305)、`submit_transition_e1`(446)、`get_operation`(457) | 链 B 恢复门控 |

### 1.3 实际读取的测试源码（只读，未运行）

- `tests/test_e1_9_c_integration.py`：R01(300)、R02(320)、R03(342)、R04(361)、W03(523)、W04(546)、W05(566)、W06(595)、W07(633)、AV3_04(1050)。

### 1.4 读取的既有报告

- `B2-3-1-B1-4-6-B-recovery-issue-consolidation.md`（B-R1 归并，P-03/P-06/P-10 定义与依赖）。
- `B2-3-1-B1-4-6-C1-unified-recovery-state-model.md`（C1 冻结 S0–S9、I-1/I-2/I-3、§8.3 四字段口径、R-10 场景）。

---

## 2. 两条恢复链的区分（不得混为一谈）

### 链 A — JournalBackedExecutor 恢复链（本轮 P-03/P-10/P-06 所在）

入口 `execute_with_journal()`（`journal_backed_executor.py:714`）；本地状态 `E1CLocalState`（同文件 99）与 `ExecutionStore`（`execution_store.py:17`）**同一 SQLite 数据库**；Journal 为独立 IPC 服务。控制流：

```
write_transaction()  [A1 事务，同库 e1c_* 与 executions 均在其内]
  ├─ (0) verify_integrity()                    [737-741]
  ├─ (1) G2 judge_g2_state()                   [744-749]  DIVERGED/ROLLBACK → fail closed
  │       若 BEHIND → _replay_behind()          [750-754]  仅 put_status + set_sync，不 dispatch
  ├─ (2) 本地幂等 get_status() 命中 → return     [756-763]  ★ P-10 短路返回点
  ├─ (3) get_entry(RESULT) 命中 → recover → restore_completed + put_status + set_sync [765-792]
  ├─ (3.5) 预计算 Allocation 证据                [794-799]
  ├─ (4) append_intent()                        [813-820]
  └─ (5) execute_e1(before_store_commit=RESULT hook) + (6) put_status/set_sync [822-863]
```

### 链 B — e1_runtime / cross_layer_bridge Operation 恢复链（本轮仅作边界澄清）

入口 `_recover_submit()`（`e1_runtime.py:410`）、`_restore_from_idempotent_lookup()`（345）；权威来源为 Rust 侧 `get_operation` 返回的 D11 transition receipt；门控为 `CrossLayerBridge._must_recover`（`cross_layer_bridge.py:122/139`），在 restart 或不确定 submit 后置位（228-240、325-330），`submit_transition_e1` 在门控下拒绝（446-455），`get_operation` 成功后清除（457-474）。该链通过 `bridge.get_operation()` 幂等查询恢复**已提交 receipt**，明确"不重签、不重扣 D10、不 dispatch"（345-380、410-421）。

**边界结论（`SOURCE_CONFIRMED`）**：链 A 的权威是 Journal 签名 entry + 同库 `e1c_*`/`executions`；链 B 的权威是 Rust Operation 存储 + 桥接进程门控。两者状态权威、恢复保证、事务边界均不同。P-03/P-10/P-06 只发生在链 A；不得用链 B 的 `get_operation` 语义去论证链 A 的 `ExecutionStore` 恢复。

---

## 3. P-03 — 双视图恢复完整性（源码事实）

### 3.1 同库构造与字段权威

- `ExecutionStore.__init__`（`execution_store.py:25-35`）在 `self.path` 建 `executions(operation_id PK, binding_digest, binding_json, state, result_json, error_text, receipt_json, created_at, completed_at)`。
- `E1CLocalState.__init__`（`journal_backed_executor.py:108-118`）在同一 DB 建 `e1c_status(operation_id PK, binding_digest, result_json, receipt_json, last_applied_seq, last_checkpoint_digest)` 与 `e1c_meta(k,v)`。
- `JournalBackedExecutor.__init__`（598-615）：若显式传入 `state` 且 `Path(state.path).resolve() != Path(store.path).resolve()`，抛 `A1_DB_MISMATCH`（606-612）；未传 `state` 时默认 `E1CLocalState(store_path)`（613）。**默认与强制均为同库**（`SOURCE_CONFIRMED`）。
- 生产构造点核查：`src/` 中 `JournalBackedExecutor(` 与 `E1CLocalState(` 除类定义外**无生产调用点**（仅 `journal_backed_executor.py:613` 内部默认构造）；现有构造均为测试构造（`test_e1_9_c_integration.py`）。与 C1 §11/§3.2 结论一致。不得把测试构造路径当生产装配路径（`SOURCE_CONFIRMED`）。

各字段权威性：

| 语义 | 权威视图 | 依据 |
| --- | --- | --- |
| RESULT 是否存在、envelope、签名 | Journal（`journal_entries` + `journal_checkpoints`） | `_append_result` 服务端验签后写入，`journal_service.py:175-220` |
| 本地"该 op 已处理、可幂等返回" | `e1c_status` | `get_status`/`put_status`，`journal_backed_executor.py:151-183` |
| 本地"完成记录/原始 receipt" | `executions` | `get_receipt`/`restore_completed`，`execution_store.py:173-208` |
| 同步游标、checkpoint | `e1c_meta` | `get_sync`/`set_sync`，`journal_backed_executor.py:186-202` |

**共同字段仅四项**（`operation_id`、`binding_digest`、`result`、`receipt`），沿用 C1 §8.3 冻结口径（`SOURCE_CONFIRMED`）。`state`、游标/checkpoint 为各自视图独有，不算共同字段。

### 3.2 事务边界

- 同库内：`write_transaction()`（`execution_store.py:54-76`）`BEGIN IMMEDIATE` 覆盖整次决策+dispatch+RESULT+本地提交。`execute_with_journal` 在该连接上完成 `put_status`(782)/`set_sync`(788)/`restore_completed`(777)/`INSERT executions`（经 `execute_e1→execute_once(con=con)`，`executor.py:398-399`、`execution_store.py:159-164`）。因此 `e1c_*` 与 `executions` 的更新在**同一 SQLite 事务**内（`SOURCE_CONFIRMED`）。
- 独立边界：RESULT 由 `before_store_commit` 回调（`journal_backed_executor.py:621-647`）在 receipt 签名后、本地 INSERT 前经 IPC 写入 Journal（`execution_store.py:128-129`）。Journal 事务（`journal.py:305-306` 的 `BEGIN IMMEDIATE`）与本地事务是**两个存储**，无跨存储原子提交。源码注释明确不声称跨存储原子性（`execution_store.py:60-63`、`journal_backed_executor.py:29-32`）。
- **回滚能保证**：本地事务内 `executions` 行、`e1c_status` 行、`e1c_meta` 游标**一起撤销**，不会出现"游标推进但本地 e1c_status 未写"的半状态（`SOURCE_CONFIRMED`）。
- **回滚不能保证**：已写入 Journal 的 RESULT 不可撤回（独立存储）；因此存在"RESULT 已在 Journal、本地两视图均无"的 Saga window（`SOURCE_CONFIRMED` 为结构事实；C1 §9 已列为已知窗口）。

### 3.3 一方已恢复、另一方缺失的可达状态

- 路径 ①（RESULT 直接恢复，步骤 3）：`restore_completed`(777) + `put_status`(782) + `set_sync`(788) 在同一事务，成功后四字段一致（`SOURCE_CONFIRMED`）。
- 路径 ②（BEHIND replay，`_replay_behind`）：对窗口内每个 RESULT 仅 `put_status`(697-702)，最后 `set_sync(head)`(709-712)，**全程不调用 `restore_completed`**。故 replay 之后可达"`e1c_status` 有、`executions` 无"（`SOURCE_CONFIRMED` 为源码事实）。
- W05 测试注释（566、585-587）明确："BEHIND replay restores ORIGINAL receipts into the local sync state … It does NOT fabricate ExecutionStore rows for ops executed by another Executor." 即 replay 后 `store.get_receipt()` 对 replay 中的 op 返回 None 是**当前被测试固化的行为**（`TEST_CONFIRMED`）。

### 3.4 恢复幂等性

- `put_status`（164-183）：同 `operation_id` 已存在时，若 `binding_digest` 或 `receipt` 不同抛 `LOCAL_STATE_CONFLICT`，相同则直接 `return`（170-177）——**幂等且冲突 fail closed**（`SOURCE_CONFIRMED`）。
- `restore_completed`（178-208）：已存在行时校验 `binding_digest`/`binding_json`，且若有 `receipt_json` 则逐字节比对，不同抛 `OperationBindingConflict`，相同则 `return`（191-200）——**幂等且冲突 fail closed**（`SOURCE_CONFIRMED`）。
- 结论：重复恢复不会覆盖已有有效状态，会安全 `return`；但前提是恢复方持有与既有行一致的 `binding_json` 与 receipt。见 §4.3 的 replay 缺 binding payload 问题。

### 3.5 P-03 小结

|P-03 问题|结论|等级|
| --- | --- | --- |
| 同库？构造路径？ | 是，A1 默认/强制同库，`__init__` 598-615 | `SOURCE_CONFIRMED` |
| 哪些同事务？ | `e1c_*` 与 `executions` 同事务；Journal 独立 | `SOURCE_CONFIRMED` |
| 一方恢复另一方缺失可达？ | 是，replay 路径写 state 不写 store | `SOURCE_CONFIRMED`（结构）/ `TEST_CONFIRMED`（W05） |
| 恢复幂等？会否覆盖？ | 两视图均幂等 + 冲突 fail closed，不覆盖有效状态 | `SOURCE_CONFIRMED` |
| 回滚保证什么/不保证什么 | 保证同库撤销；不保证 Journal RESULT 撤回 | `SOURCE_CONFIRMED` |

---

## 4. P-10 — 非空游标下 Replay 绕过 ExecutionStore 恢复

### 4.1 控制流独立核实

用户假设路径逐段核实：

1. **本地游标非零**：`get_sync().last_applied_seq > 0`（`e1c_meta`，186-190）。可达。
2. **某 op 已 Dispatch**：正常路径步骤 5 调用 `execute_e1`（835-845）；dispatch 发生在 `_execute_once_body` 的 `execute()`（`execution_store.py:117`）。可达。
3. **Journal RESULT 已持久化**：`before_store_commit` hook（838-843）在 receipt 签名后、INSERT 前写 RESULT（`execution_store.py:128-129`）。可达。
4. **ExecutionStore 本地完成记录未提交**：本地事务在 INSERT(`execution_store.py:131-135`) 后、commit(`write_transaction` 74) 前因异常/崩溃回滚，或 hook 后异常（W03/W04 故障点，523-564）。可达。
5. **重试进入 G2/Replay**：`local_seq>0`，`head_seq` 已前进；`judge_g2_state`（210-241）在同 seq checkpoint 一致且 `local_seq<head_seq` 时返回 `LOCAL_STATE_BEHIND`（239-240）→ 调用 `_replay_behind`（750-754）。可达。
6. **Replay 应用 RESULT 到 E1CLocalState 并推进游标**：`_replay_behind` 对窗口内 RESULT 调 `put_status`(697-702)，末尾 `set_sync(head)`(709-712)；**不调用 `restore_completed`**。可达（`SOURCE_CONFIRMED`）。
7. **本地幂等命中直接返回，跳过 restore_completed**：步骤 2（756-763）——replay 刚写入的 `e1c_status` 使 `get_status` 命中，binding 一致则 `return dict(local["receipt"])`（763）。步骤 3（765-792，含 `restore_completed` 777）**永不执行**。可达（`CONTROL_FLOW_INFERRED`）。

### 4.2 结论逐条

1. **路径是否可达**：链路上每一步均为源码可达；从 G2→replay→幂等命中的**完整组合未被动态故障注入复现**，等级 `CONTROL_FLOW_INFERRED`，不是已动态复现。既有测试 R01/W03/W04 是游标 0（ virgin，G2 直接 OK，走步骤 3），W05 是 replay 他人 op 且执行的是新 op（不触发同 op 幂等命中）——**组合场景无测试覆盖**（`TEST_CONFIRMED` 为"无覆盖"这一事实）。
2. **短返回点**：`execute_with_journal` 步骤 2，`journal_backed_executor.py:756-763`，具体是 763 行 `return dict(local["receipt"])`。
3. **Replay 是否有能力恢复 ExecutionStore 所需完整记录**：**当前没有**。`_replay_behind` 从 RESULT entry 恢复出的只有 `{result, receipt}`（`recover_result_from_entry` 302 行返回，调用点 692-696）；RESULT envelope（`journal_client.py:119-129` 的 v2 字段）只含 `operation_id`/`binding_digest`/`result`/`execution_receipt`/`allocation_receipt`/`cross_layer_digest`/`metering_quote_digest`，**不含完整 ToolCallBinding payload**。而 `restore_completed` 必需 `binding` 以生成 `binding_json`（`execution_store.py:190`），并据此做幂等/冲突判定（191-194）。`e1c_status` 也只存 `binding_digest`（`journal_backed_executor.py:113-116`），无 binding payload。因此 replay 无法自行构造与既有/应然行一致的 `binding_json`（`SOURCE_CONFIRMED`）。这是"不能简单在 `_replay_behind` 内补一次 `restore_completed`"的**结构性根因**。
4. **能否靠现有 restore_completed 修复 / 是否需要调整顺序**：既有 `restore_completed` 本身幂等且正确（§3.4），但调用它的步骤 3 被步骤 2 短路。必须在**幂等短路边界**引入 reconciliation（见 §6），而不是信任 replay 内部补写。单纯"在 replay 里补 restore_completed"还会给"其他执行器的 op"伪造本 ExecutionStore 行，与 W05 固化的语义冲突。
5. **修复是否引入重复 Dispatch/签名/RESULT/游标回退**：若修复仅发生在"幂等命中后补齐本地完成视图"，不进入步骤 4-5，则不产生新 dispatch/签名/RESULT；游标只在单调递增方向推进则需配合 §6.3 的 I-3。风险点是若把恢复错误地落到"重走步骤 3 之前的判断"而误入步骤 4-5——必须在设计中显式禁止。
6. **最小修复边界**：`execute_with_journal` 的步骤 2 幂等命中处（756-763），以及一个可重入的"四字段 reconciliation"判定（`SOURCE_CONFIRMED` 的落点分析；具体方案见 §6）。

### 4.3 与 P-03 的关系

P-03 是"replay 恢复只写 state、不写 store"的路径差异（**落库语义**）；P-10 是该差异在重试控制流中被幂等短路**固化**的结果（**顺序与短路**）。二者共享根因但不可合并为"补一次写入"：即使 replay 补写 store，若幂等仍先于必要持久化返回，其他组合（游标已推进但完成记录缺失、replay 未覆盖该 op）仍会漏（与 B-R1 §簇 A 结论一致）。

---

## 5. P-06 — 游标与 checkpoint 协调

### 5.1 各字段维护者（`SOURCE_CONFIRMED`）

| 字段 | 维护者 | 依据 |
| --- | --- | --- |
| `local_seq`（`last_applied_seq`） | 本地 `E1CLocalState.set_sync`/`get_sync`（192-202 / 186-190） | 写 `e1c_meta` |
| `last_checkpoint_digest`（本地） | 同上 | 写 `e1c_meta` |
| Journal head / `checkpoint_digest` | Journal 服务 `journal.py:append` 每次 append 建 checkpoint(360-363)；`head()`(452-472) 取签名 seq 最大者 | 服务端权威 |
| `checkpoint_at(seq)` | `journal.py:474-495`，按签名 seq 定位并验签 | 服务端权威 |
| `prev_digest` | `journal.py:append` 取签名 tail 的 `entry_digest`（313-315），genesis 用 `GENESIS_PREV_DIGEST` | 服务端权威 |
| `entry_digest` | `_entry_digest(unsigned)`（201-203），签名覆盖 | 服务端权威 |

### 5.2 G2 三态触发条件（`judge_g2_state`，210-241）

- `local_seq==0` → `OK`（216-217）。注意： virgin + 非空 Journal 不做 replay（P-09 设计取舍，本轮不改）。
- `get_head` 抛 `EMPTY_JOURNAL` 且 `local_seq>0` → `ROLLBACK_SUSPECTED`（218-225）。
- `local_seq>head_seq`（本地游标超前权威）→ `ROLLBACK_SUSPECTED`（227-229）。
- `get_checkpoint(local_seq)` 为 None 或非字符串 digest → `ROLLBACK_SUSPECTED`（230-236）。
- 权威同 seq checkpoint digest ≠ 本地 digest → `LOCAL_STATE_DIVERGED`（237-238）。
- 上述都通过且 `local_seq<head_seq` → `LOCAL_STATE_BEHIND`（239-240）；相等 → `OK`（241）。

**诚实边界**：`ROLLBACK_SUSPECTED` 的三种情形都是"证据不足、无法比对"（注释 221-224、228-229、232-236），**不是已确认的数据冲突**；与 `DIVERGED`（两方 checkpoint digest 明确不等）性质不同。报告不把前者写成后者。

### 5.3 游标推进与 Replay 状态写入是否同事务

`_replay_behind` 的 `put_status`(697-702) 与 `set_sync`(709-712) 使用同一 `con`（来自 `write_transaction()` 735），因此**同事务**（`SOURCE_CONFIRMED`）：要么都提交，要么都回滚。但注意该事务**不覆盖 `executions` 行**（replay 根本不写 store）——这正是 P-10 的落库缺口。

### 5.4 `set_sync` 单调性

`set_sync`（192-202）对 `e1c_meta` 用 `INSERT … ON CONFLICT DO UPDATE SET v=excluded.v`，**无新旧值比较、无单调断言**（`SOURCE_CONFIRMED`）。当前单调性由调用方的 G2 判定间接保护：DIVERGED/ROLLBACK 在 746-749 fail closed，正常路径只在 `head_seq>intent_seq`（855-856）后推进。但 `set_sync` 自身不拒绝回退——若调用方直接写入更小 seq（如测试或未来重构误用），会被接受。属 C1 接口 I-3 要求的 C2 实现项（`DESIGN_REQUIRED`）。保护责任目前**在调用方**，不在 `set_sync` 本身。

### 5.5 游标已推进但 Receipt/ExecutionStore 未恢复的状态

可达：replay 路径 `set_sync(head)`(709-712) 提交后，`e1c_meta` 游标已到 head，而窗口内 op 的 `executions` 行不存在（`SOURCE_CONFIRMED` 为源码事实；W05 测试固化"不 fabricate store 行"）。若该 op 恰为当前重试 op，则步骤 2 幂等命中直接返回（P-10），游标与完成视图永久分叉。

### 5.6 P-06 与 P-10 的因果

- **同一根因部分**：P-10 的"游标已推进"由 replay 的 `set_sync(head)` 造成，而 replay 推进与 state 写入同事务、与 store 无关；P-06 的"游标单调依赖调用方"是这一推进正确性的支撑。二者都属于"游标推进正确但完成视图落库不完整"的链。
- **独立问题部分**：`set_sync` 本身无单调断言（P-06）是一个独立缺陷——即便 P-10 修复完成，任意调用方写入更小 seq 仍可被接受；它不因 P-10 修复而自动解决。反之，只加单调断言也不能修复 P-10 的落库缺口。
- 因此 C2 需同时覆盖：I-1/I-2（reconciliation）与 I-3（单调断言），但二者是**同一阶段内的两个独立改动**，不是互为修复。

---

## 6. 恢复不变量（逐条论证）

沿用任务包 5.1 五条，逐条判定适用性：

| # | 不变量 | 是否适用 | 论证/反例 |
| --- | --- | --- | --- |
| INV-1 | Journal 中已存在且验证通过的 RESULT，不应因本地状态缺失而触发再次 Dispatch | **适用** | 步骤 3（765-792）已在实现该语义；缺口在步骤 2 幂等短路前的 S1/S2 重试仍会重发 INTENT→dispatch（C1 §5.1 第 3 行，属 C3/P-01 范畴）。本阶段保持"有 RESULT 不重派"，不越界改 Dispatch。 |
| INV-2 | Replay 推进同步游标前，必须明确对应 op 的本地恢复责任是否完成 | **适用** | 当前 `_replay_behind` 先 `put_status` 再 `set_sync`（697-712），未区分"该 op 是否本执行器负有 store 落库责任"。W05 语义：他人 op 不应在本 store 建行；本执行器崩溃重试的 op 应有行。需在推进前/幂等命中时明确责任。 |
| INV-3 | 需要恢复到 ExecutionStore 的 RESULT，不能仅以 E1CLocalState 存在作为恢复完成的充分条件 | **适用** | P-10 正是把 `e1c_status` 存在当成充分条件而短路（756-763）。四字段一致性（C1 §8.3）要求 `executions` 侧也有对应行。 |
| INV-4 | 恢复应复用原始 Receipt，不重新签名、不重新扣费、不重新执行工具 | **适用** | 已实现：`recover_result_from_entry` 返回原始 receipt（302），`restore_completed` verbatim 写入（201-208），链 B 同样"不重签/不重扣/不 dispatch"（345-380、410-421）。恢复方案不得破坏此约束。 |
| INV-5 | 不确定状态必须停止并保留现场，不通过自动重派"修复" | **适用** | G2 的 ROLLBACK_SUSPECTED/DIVERGED（746-749）、验签失败（293-294）、`LOCAL_STATE_CONFLICT`（170-176）、`OperationBindingConflict`（191-199）均为 fail closed。C2 reconciliation 遇不一致应 fail closed，不得自动重派。 |

无一条需要反例否决；但 INV-2 需附加边界：**"恢复责任"按 operation_id + 当前重试请求判定，不对 replay 窗口内所有 op 一律补 store 行**（否则违背 W05 语义、给他人 op 伪造本地完成记录）。

---

## 7. 最小实现方案与修改边界（冻结目标，本轮不实施）

### 7.1 最小修改边界

| 类别 | 内容 |
| --- | --- |
| 需修改的生产文件/函数 | `journal_backed_executor.py` 的 `execute_with_journal` 步骤 2（756-763）：把"命中即 return"改为"命中后先做四字段 reconciliation"；新增一个可重入的私有 helper（如 `_reconcile_local_completion`），在返回前校验/补齐 `executions` 侧。 |
| 需修改的第二处 | `journal_backed_executor.py` 的 `E1CLocalState.set_sync`（192-202）：加入单调递增断言（I-3）。 |
| 状态字段 | **不新增持久化字段**。复用 `e1c_status`(result/receipt) 与调用方 `pending_execution` 派生的 binding（`derive_request_identity` 725-731 已在函数入口得到 `binding`），即可构造 `restore_completed` 所需 `binding.as_dict()`。replay 缺 binding payload 的问题由此绕过——在**幂等命中处**用当前请求的 binding 补齐，而非在 replay 内部补齐。**（R1 勘误：本行"即可构造…补齐"隐含"当前请求有权恢复"假设，源码未证明；恢复责任判定见 §13.5。是否新增字段由 §13.5 的 DESIGN_REQUIRED 决定。）** |
| 需保持不变的接口/协议 | Journal 六方法 API + `get_entries_from`；RESULT envelope schema（v1/v2）；Receipt v1/v2/v3 协议；签名域；`ExecutionStore.restore_completed` 签名；C1 S0–S9 状态模型。 |
| 需新增的事务边界 | 不新增独立事务。reconciliation 的 `restore_completed` 与既有 `put_status`/`set_sync` 复用同一 `write_transaction` 连接（735），保持同库原子。 |
| 不应修改的模块 | `journal.py`、`journal_service.py`、`journal_client.py`、`journal_receipt_validator.py`、`e1_runtime.py`（链 B）、`cross_layer_bridge.py`、`executor.py` 四门与 dispatch 逻辑、任何配置/信任表（属 C3/C4）。 |

### 7.2 关键判定规则（reconciliation）

> **R1 勘误（2026-12-04）**：本节原文的两处表述经独立审查判定不成立，已被 §13.3 与 §13.5 修正——(a) 原第 2 步"查 `get_receipt()` 并做四字段一致性"不成立：`get_receipt()`（`execution_store.py:173-176`）实际只 `SELECT receipt_json`，无法返回 `operation_id`/`binding_digest`/`result_json`/`state`，不足以做四字段检查；(b) 原第 2 步"**不存在**→用当前请求 binding 补齐"及本节末句"仅对当前正在重试的 operation_id 补齐"把"调用方正在重试"等同于"当前执行器拥有恢复责任"，源码不支持该等同（本地 Store 无 executor_id 列、Replay 不按 executor_id 过滤）。**下列原文保留作历史记录，C2 实现以 §13 为准；本节不得直接实施。**

在步骤 2 幂等命中（756-763）时：

1. binding 不一致 → 保持 `BINDING_CONFLICT` fail closed（759-762）。
2. binding 一致 → 查 `self._store.get_receipt(operation_id)`（`execution_store.py:173-176`）。
   - 存在且与 `local["receipt"]` 四字段一致 → 直接 return（已一致，无需动作）。
   - 存在但四字段不一致 → fail closed（`LOCAL_STATE_CONFLICT`），保留现场，不覆盖。
   - **不存在** → 用当前请求派生的 `binding.as_dict()` + `local["result"]`/`local["receipt"]` 调 `restore_completed`（178-208）在同一事务补齐，再 return。此路径不发 dispatch、不签名、不写 RESULT、不回退游标。
3. `get_receipt` 查询/写入异常 → fail closed，事务回滚（含游标），保留现场。

该规则同时满足 INV-2/INV-3，且不改 replay 内部、不伪造他人 op 的 store 行（仅对"当前正在重试的 operation_id"补齐）。

### 7.3 与 C1 接口约束对应

- I-1（Replay vs 幂等顺序）：§7.2 使幂等命中不再跳过 S5 补齐 → 满足。
- I-2（落库目标一致）：补齐后四字段一致 → 满足。
- I-3（游标单调）：§7.1 第二处 → 满足。
- I-4（S2 禁止重派）、I-5（入口装配）、I-6（证据输入）、I-7/I-8 属 C3/C4/C5，本阶段不碰。

---

## 8. 状态迁移与失败处理表

沿用 C1 S0–S9；"C2 目标行为"为本报告冻结、待 C2 实现。

| # | 状态 | 是否允许恢复 | 是否允许推进游标 | 是否允许 Dispatch | 失败后保留证据 |
| --- | --- | --- | --- | --- | --- |
| 1 | RESULT 已写入 Journal，ExecutionStore 未提交 | 允许（步骤 3 或 reconciliation 补齐 store） | 允许（同事务、单调） | 禁止 | Journal RESULT 保留；本地事务回滚；原 receipt 可复用 |
| 2 | Replay 已写 E1CLocalState，ExecutionStore 缺失 | 允许（§7.2 幂等命中时补齐；仅当前 op） | 已由 replay 推进；补齐不回退 | 禁止 | `e1c_status` 存在；补齐前 `executions` 缺失；冲突则 fail closed |
| 3 | ExecutionStore 已恢复，游标尚未推进 | 允许（继续推进到正确 head） | 允许（单调到 head） | 禁止 | `executions` 行存在；游标旧值；原子提交 |
| 4 | 游标已推进，ExecutionStore 缺失（P-10 固化态） | 允许（§7.2 补齐，游标不回退） | 不再推进（已到 head） | 禁止 | 游标 head、`e1c_status` 有、补齐后 store 有；冲突保留现场 |
| 5 | Journal 查询失败 / RESULT 持久化状态未知 | 不允许（无法确认 RESULT 时不得伪造完成） | 禁止（回滚） | 禁止 | `JournalClientError` 结构化码；事务回滚；状态 UNKNOWN |
| 6 | RESULT 验证失败 | 不允许 | 禁止 | 禁止 | `E1CReceiptInvalid`；不写任何本地视图；现场保留 |
| 7 | 重复恢复同一 operation | 允许（幂等 return） | 不重复推进（单调） | 禁止 | 两视图已有行保持 verbatim；`LOCAL_STATE_CONFLICT`/`OperationBindingConflict` 保护 |
| 8 | 同一 operation binding 不一致 | 不允许 | 禁止 | 禁止 | `BINDING_CONFLICT`（步骤 2）或 `OperationBindingConflict`（store）/ `IDEMPOTENCY_CONFLICT`（Journal 服务端）；fail closed |

注：情形 5 的"RESULT 持久化状态未知"沿用 C1-R1-R1-R1 精度——`RESULT_*` 客户端异常只说明客户端未确认，不断言服务端未持久化（见 A/C1 报告边界）。因此处理为"不伪造完成、保留现场、UNKNOWN"，而非"断言没有 RESULT 并重派"。

---

## 9. C2 实现验收矩阵（测试设计，未执行）

> 以下为**待 C2 实现的测试设计**，本轮未编写、未运行。断言沿用 C1 §12.3 R-10 七项与 §8.3 四字段口径。

| # | 场景 | 初始/故障注入 | Dispatch 次数 | 复用原始 Receipt | ExecutionStore 完成记录 | E1CLocalState 一致 | 游标/checkpoint | 重复 RESULT | 重复签名/扣费 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| T1 | 非空游标 P-10 原始场景 | 游标>0、op 已 dispatch、RESULT 已写、本地提交前失败、同 op 重试 | 1（首次） | 是 | 补齐后存在 | 四字段一致 | 单调到 head，不回退 | 否 | 否 |
| T2 | RESULT 已持久化、本地事务回滚 | hook 后 INSERT 前抛异常 | 1 | 是 | 恢复后存在 | 一致 | 回滚后重试推进 | 否 | 否 |
| T3 | Replay 后 ExecutionStore 缺失 | 先 replay 他人 op 推进游标，再重试本 op | 0（本 op） | 是 | 补齐后存在 | 一致 | 不回退 | 否 | 否 |
| T4 | 恢复后再次重试 | T1/T3 完成后重复调用 | 不增加 | 是 | 幂等保持 | 一致 | 不推进 | 否 | 否 |
| T5 | 多次重复恢复 | 连续 N 次恢复同一 op | 不增加 | 是 | 幂等保持 | 一致 | 不推进 | 否 | 否 |
| T6 | 游标与 checkpoint 不一致 | 篡改 `e1c_meta` digest / 写更小 seq | 0 | 拒绝 | 不变 | fail closed | 单调断言拒绝回退 | 否 | 否 |
| T7 | Journal RESULT 不存在 | RESULT 查询 NOT_FOUND | 由 C3 S2 规则决定（本阶段不新增 dispatch 断言） | 无 | 无 | 无变更 | 不推进 | 否 | 否 |
| T8 | RESULT 存在但 Receipt 无效 | 篡改 receipt/信封 digest | 0 | 拒绝 | 无 | `E1CReceiptInvalid`, fail closed | 不推进 | 否 | 否 |
| T9 | binding 不匹配 | 同 op 不同 binding_digest | 0 | 拒绝 | 冲突 fail closed | `BINDING_CONFLICT`/`OperationBindingConflict` | 不推进 | 否 | 否 |
| T10 | 恢复过程中异常 | 注入 `get_receipt`/`restore_completed` 异常 | 0 | 无 | 事务回滚，无半行 | 回滚到恢复前 | 不推进（回滚） | 否 | 否 |

补充断言（贯穿 T1/T3）：原始 Receipt 来自 Journal 恢复而非重签（比对签名字节与 envelope digest）；未重复扣费（无新 Allocation/预算扣减）；未调用 `execute_e1` 的 dispatch（gate dispatch_count 不变）。**这些均为设计断言，不代表已执行。**

---

## 10. 依赖关系小结

```
P-06（set_sync 单调，I-3）      独立改动，支撑游标正确性
        │
        ├── 与 P-10 共享"游标推进正确性"根因，但非互为修复
        │
P-03（replay 落库语义，I-2）──▶ P-10（幂等短路固化，I-1）
        │                          │
        └── 结构性根因：replay 无 binding payload，修复落在幂等边界
                               │
                               ▼
                    C2 reconciliation（§7 冻结方案）
```

- P-03 → P-10：P-10 是 P-03 在重试控制流中的具体化与放大。
- P-06 ↔ P-10：共享游标正确性，但 set_sync 单调性是独立缺陷，需分别修。
- 三者与链 B（P-01/P-08 Dispatch 不确定性、C3）相邻但不同：本阶段不处理 S1/S2 自动重派。

---

## 11. 未验证事项与 UNKNOWN

1. **P-10 完整组合未动态复现**：G2→replay→幂等命中→跳过 store 的全链路为 `CONTROL_FLOW_INFERRED`；每步源码可达，但后果未故障注入（`UNVERIFIED`）。C2 T1 为验收手段。
2. **生产构造/装配路径**：`src/` 中 `JournalBackedExecutor`/`E1CLocalState` 无生产构造点；实际部署如何注入 `state`/`allocation_trust_snapshots` 为 `UNKNOWN`（属 C3/C4 I-5）。
3. **链 B 门控与本链交互**：`must_recover`/`get_operation` 语义属链 B，本轮只读定位，其与链 A reconciliation 的运行时交互为 `UNKNOWN`（不同权威源，本阶段不合并）。
4. **"RESULT 持久化状态未知"的外部副作用**：`RESULT_*` 异常只表示客户端未确认；服务端是否持久化、外部工具是否执行过，本阶段无独立证据，记 `UNKNOWN`，不写成保证。
5. **测试均为只读源码审查**：本轮未运行任何测试、未做 Cargo/Halo2/冷编译、未重复历史测试。
6. **ROLLBACK_SUSPECTED**：证据不足的三种情形是否在实际部署中可达（如 head 回退），需真实 Journal 状态数据，`UNKNOWN`。

---

## 12. 声明

- 本阶段**未修改任何生产代码、测试文件、协议、Receipt schema、Journal envelope schema 或配置**。
- **未运行**任何测试、Cargo、Rust、Halo2、冷编译或性能实验；未启动本地 Journal 服务。
- **未进入 C2 实现阶段**，未重做 C1 状态模型，未重审 P-01～P-10 全部问题。
- 未声称 SQLite 与独立 Journal 之间具有跨存储原子性；未把测试构造路径当生产装配路径；未把控制流推导写成动态复现；未把未验证的外部副作用语义写成已保证。
- 本报告唯一交付物为本文档；精确 `git add` 该文件并推送到独立分支，父提交为 BASE `24d6cf95…`。

---

**完成标记：B1-4.6-C2-A RECOVERY RECONCILIATION AUDIT PUSHED — READY FOR INDEPENDENT REVIEW**

（推送并三方 SHA 核验通过后由交付答复确认；本阶段到此停止，等待独立核查，不自行开始 C2 实现。）

---

# 13. R1 修订 — Recovery Reconciliation Audit Correction

> 本节为 B1-4.6-C2-A-R1 新增的独立修订章节。针对独立审查提出的两点——四字段一致性检查的**真实读取方式**与**当前执行器恢复责任边界**——做只读源码核实与最小勘误。§1–§12 保留作历史记录；凡与本节冲突，以本节为准。本轮**只修订报告**，未修改生产代码、测试、协议、schema 或配置，未运行任何测试。

## 13.1 R1 修订范围与审计基线

| 项 | 值 |
| --- | --- |
| 阶段 | B1-4.6-C2-A-R1 — Recovery Reconciliation Audit Correction |
| BASE SHA | `f0e4c01e844d6bdab834daf5d43d4b5973162814`（C2-A 报告提交） |
| BASE branch | `p2-5-1-c-2-b2-3-1-b1-4-6-c2-a-recovery-reconciliation-audit` |
| 新分支 | `p2-5-1-c-2-b2-3-1-b1-4-6-c2-a-r1-report-correction` |
| 本报告提交父提交 | `f0e4c01e844d6bdab834daf5d43d4b5973162814`（即 BASE） |
| 最终 HEAD | 见本轮交付答复（local/remote/ls-remote/tracking 四方核验） |
| 唯一变更文件 | `docs/research/B2-3-1-B1-4-6-C2-A-recovery-reconciliation-audit.md`（在原报告追加本节并对 §0/§7.1/§7.2 加勘误标记） |

只读门禁（开始前，全部通过）：HEAD=BASE `f0e4c01e…` ✓；当前分支=BASE branch ✓；worktree 与 index clean ✓；`ls-remote` 上 BASE 分支=`f0e4c01e…` ✓；新分支本地与远端均不存在 ✓。创建分支时 `AUTO_MERGE.lock` 警告按约束未触碰；分支创建成功、HEAD 保持 BASE。

修订读取的生产源码：`execution_store.py`、`journal_backed_executor.py`（`E1CLocalState` + orchestrator + replay + recovery）、`journal_client.py`、`journal_service.py`、`journal.py`、`journal_receipt_validator.py`、`journal_identity.py`。测试源码只读：`test_e1_9_c_integration.py`。证据等级沿用 §0.2。

## 13.2 ExecutionStore 完整记录字段与真实读取路径

### 13.2.1 方法归属勘误（`SOURCE_CONFIRMED`）

任务包 §3.A 列举 `execution_store.py` 的 `get_status()`/`put_status()`——**源码核实：这两个方法不在 `execution_store.py`，而在 `journal_backed_executor.py` 的 `E1CLocalState`**（`get_status` 151-162、`put_status` 164-183）。`execution_store.py` 全文（1-221）无 `get_status`/`put_status` 定义。R1 按真实归属核查，不从函数名推断。

### 13.2.2 `get_receipt()` 实际返回字段（`SOURCE_CONFIRMED`）

`get_receipt`（`execution_store.py:173-176`）：
```python
row = con.execute("SELECT receipt_json FROM executions WHERE operation_id=?", ...)
return None if row is None or row[0] is None else json.loads(row[0])
```
- **只返回 `receipt_json` 反序列化的 receipt 对象**，不返回 `operation_id`、`binding_digest`、`binding_json`、`state`、`result_json`、`error_text`、`created_at`、`completed_at`。
- 它用自己的 `_db()` 新连接（174），**不接收外部 `con`**，因此**不能在 `write_transaction()` 的事务连接上使用**；在事务中调用它读的是另一个连接（可能看不到本事务未提交写入），并与后续写之间形成 TOCTOU。
- 结论：**`get_receipt()` 不足以完成四字段一致性检查**。原 §7.2 第 2 步"查 `get_receipt()` 并做四字段一致"不成立，已勘误。

### 13.2.3 完整记录的真实读取方式（`SOURCE_CONFIRMED`）

`executions` 表 9 列（`execution_store.py:31-35`）：`operation_id`(PK)、`binding_digest`、`binding_json`、`state`、`result_json`、`error_text`、`receipt_json`、`created_at`、`completed_at`。

现有代码已在**事务连接 `con`** 上读取完整记录的现成模式：`_execute_once_body` 的 `row = con.execute("SELECT * FROM executions WHERE operation_id=?", ...)`（`execution_store.py:93`），`restore_completed` 同样用 `SELECT *`（191）。两者拿到 `sqlite3.Row`，可访问全部列。

因此四字段检查应：
- Store 侧：在 `write_transaction()` 的同一 `con` 上执行 `SELECT * FROM executions WHERE operation_id=?`，取 `operation_id`/`binding_digest`/`result_json`/`receipt_json`（以及 `state`、`binding_json` 作额外检查）。
- State 侧：`E1CLocalState.get_status(con, operation_id)`（151-162）在同一 `con` 上返回 `operation_id`/`binding_digest`/`result`/`receipt`/游标字段。
- 两侧共用同一 `con` → **无读写间 TOCTOU**，且都在 A1 `BEGIN IMMEDIATE` 事务内（54-76）。

### 13.2.4 现有比较逻辑的精确边界（`SOURCE_CONFIRMED`）

| 逻辑 | 已比较字段 | **未比较**字段 | 风险 |
| --- | --- | --- | --- |
| `restore_completed`（192-200） | `binding_digest`、`binding_json`（193）；`receipt_json`（196-199，仅当 existing 非 None） | `result_json`、`state`、`error_text`、时间戳 | 已有行 receipt_json 相同但 result_json/state 不同 → 直接 `return` 视为成功；`receipt_json IS NULL` 时（200）不比较任何字段直接 return |
| `put_status`（167-177） | `binding_digest`、`receipt`（171-172） | **`result`**、`last_applied_seq`、`last_checkpoint_digest` | 错误消息写 "different result/receipt"（175），但代码**不比较 result**；result 不一致仍幂等 return |
| `_execute_once_body` 命中分支（94-114） | `binding_digest`、`binding_json`（95） | `result_json`、`receipt_json`、`state` | 命中即返回本地值，不与任何期望值比对；`receipt_json IS NULL` 时用 `make_receipt` **重签**并 UPDATE（101-111）——恢复路径不得走此分支 |

**是否存在"已有记录与拟恢复记录不一致但当前逻辑仍返回成功"：是（`SOURCE_CONFIRMED`）**——`restore_completed` 在 receipt_json 相同但 result_json/state 不同时返回成功；`put_status` 在 result 不同时返回成功。这是 C2 必须新增检查的直接依据。

### 13.2.5 最小安全检查边界（`DESIGN_REQUIRED`）

放在 `write_transaction()` 的同一 `con` 上、`execute_with_journal` 步骤 2 幂等命中之后、任何 `return` 之前：用 `SELECT *` 读完整 Store 行，与 `local`（`get_status`）+ 恢复期望值逐字段比对。**可复用现有连接与事务**（无需新增 API 或事务），避免 TOCTOU。需要新增的是"内部读取完整行 + 逐字段比较"逻辑，属 `DESIGN_REQUIRED`，当前未实现。

## 13.3 四字段一致性检查的可执行设计（`DESIGN_REQUIRED`）

冻结口径沿用 C1 §8.3：共同字段四项 `operation_id`/`binding_digest`/`result`/`receipt`。可执行检查：

1. **同 con 读取**：`store_row = con.execute("SELECT * FROM executions WHERE operation_id=?", (op,)).fetchone()`；`local = self._state.get_status(con, op)`。两者共用 `write_transaction` 的 `con`。
2. **字段映射**：Store 的 `result_json`→`json.loads` 得 result；`receipt_json`→`json.loads` 得 receipt；`binding_digest` 直接取。`local["result"]`/`local["receipt"]`/`local["binding_digest"]` 来自 `get_status`。权威期望值来自 `recover_result_from_entry`（249-302）返回的 `{"result", "receipt"}`，其已通过 `validate_result_receipt` 验签。
3. **逐项比较**：`operation_id`（两者与请求一致）、`binding_digest`（Store/State/签名 envelope 三者一致）、`result`（canonical 语义相等）、`receipt`（canonical 语义相等）。任一不等 → fail closed，不覆盖。
4. **额外检查项**（非四字段但必要）：Store `state` 是否与 result 的 SUCCEEDED/FAILED 相符；`binding_json` 是否与调用方派生的 binding 一致；原始 Receipt 是否来自 Journal 恢复（比对签名字节）；游标/checkpoint 是否单调一致。
5. **覆盖禁止**：已有有效记录**不得覆盖**；冲突一律 fail closed 并保留现场。

## 13.4 已有记录冲突时的处理原则（`DESIGN_REQUIRED`）

- binding 冲突（`BINDING_CONFLICT`/`OperationBindingConflict`/`IDEMPOTENCY_CONFLICT`）→ 拒绝、不覆盖、不推进游标、不 dispatch。
- result 冲突（Store `result_json` 或 State `result` ≠ Journal 恢复值）→ **当前 `restore_completed`/`put_status` 均不捕获**，须由 §13.3 新增检查捕获并 fail closed；不覆盖。
- receipt 冲突（Store `receipt_json` 或 State `receipt` ≠ 恢复 Receipt，或签名字节不等）→ fail closed；不重签。
- `receipt_json IS NULL` 的历史行（`restore_completed:200`、`_execute_once_body:101-111`）→ 恢复路径**不得**用 `make_receipt` 重签；应按 §13.3 从 Journal 恢复原始 Receipt 并显式比较；若无法取得权威原始 Receipt，fail closed。
- checkpoint 冲突（同 seq 不同 digest）→ G2 `LOCAL_STATE_DIVERGED`（237-238）已 fail closed；§13.9 T12 覆盖；不覆盖、不推进。

## 13.5 当前执行器恢复责任判定

### 13.5.1 签名与身份的源码事实

- **签名 INTENT 含 executor_id 且受签名保护**（`SOURCE_CONFIRMED`）：`journal.py:46-49` INTENT payload_digest = `canonical_digest("e1-journal-intent-v1", {operation_id, binding_digest, executor_id})`；`_UNSIGNED_ENTRY_FIELDS`（journal.py:108-114）含 `executor_id`，进入 `entry_digest`（340）与 `entry_signature`（345）。服务端 `_append_intent`（`journal_service.py:154-173`）要求 `envelope.executor_id` 等于授权后的 executor_id（165-166）。
- **当前执行器身份来源**（`SOURCE_CONFIRMED`）：`JournalClient.executor_id` 是构造参数（`journal_client.py:37-41`），生产由 `for_pipe` 注入（43-48）；服务端 `IdentityAuthorizer.authorize()`（`journal_identity.py:302-320`）用 OS 身份 + 固定映射校验 claimed executor_id 与公钥。即身份来自**部署配置**，非调用方每次请求输入。
- **本地 Store 不绑定 executor_id**（`SOURCE_CONFIRMED`）：`executions` schema（execution_store.py:31-35）与 `e1c_status`/`e1c_meta` schema（`journal_backed_executor.py:113-118`）**均无 executor_id 列**；`JournalBackedExecutor.__init__`（598-615）只校验 state/store 同库，未校验 executor_id 归属。
- **Replay 不按 executor_id 过滤**（`SOURCE_CONFIRMED`）：`_replay_behind`（649-712）按 seq 窗口全量回放每个 RESULT，用 `self._pubkey` 单一公钥验证（694），`recover_result_from_entry` 的 `intent_executor_id` 取自 RESULT entry 自身（`journal_backed_executor.py:288`）。
- **验签不能证明"当前执行器"**（`SOURCE_CONFIRMED`）：`validate_result_receipt`（`journal_receipt_validator.py:142-221`）用传入的单一 `executor_public_key` 验证（208-221），只校验 Receipt.executor_id == INTENT.executor_id（199-200），**不校验该 executor_id 是否等于当前 `self._client.executor_id`**。
- **W05 固化语义**（`TEST_CONFIRMED`）：`test_e1_9_c_integration.py:585-587` 注释明确 replay 不替"其他 Executor 执行的 op"伪造 ExecutionStore 行。

### 13.5.2 结论：仅凭 operation_id+binding 不足以认定恢复责任

**成立（`SOURCE_CONFIRMED`）**：签名 INTENT 的 executor_id 证明"该 op 属于某 executor_id"，但：
1. 本地 Store/State 不记录 executor_id，无法从本地视图证明"本 Store 归属该 executor_id"；
2. Replay 全量回放且单一公钥验签，无法区分当前执行器与他人 op；
3. `JournalBackedExecutor` 持有 `self._client.executor_id` 却在恢复路径（768-792）从未与 entry 的 executor_id 比较。

因此原 §7.2"当前正在重试的 op 即可补齐"是**未证假设**——`CONTROL_FLOW_INFERRED` 不能升级为"有恢复权"。若当前执行器对某 op 无恢复责任却补齐本地行，可能为他人 op 伪造完成记录（违背 W05 语义）。

### 13.5.3 缺少的可信绑定（`DESIGN_REQUIRED`）

要使"当前执行器可恢复自己负责的 op、不为他人伪造、身份不明 fail-closed"，至少需要以下之一（本轮不选定、不实现，列为 C2/C4 设计缺口）：
- **方案 R-A（身份断言比对）**：恢复前取 `self._client.executor_id`（部署配置），与从签名 INTENT/RESULT entry 取得的 executor_id 比对；不等或未配置 → fail closed。需确认该 `executor_id` 在恢复语境下可信（构造参数 + 服务端 OS 映射已提供部分依据）。
- **方案 R-B（Store 归属绑定）**：为本地 Store/State 增加 executor_id 归属字段并强制校验——**这可能需要新增持久化字段**，与 §7.1"不新增字段"冲突，属设计取舍，须在 C2 决策。
- **方案 R-C（密钥→身份表）**：恢复验签按 executor_id 取对应公钥（而非单一 `_pubkey`），多执行器场景需信任表（与 C4 I-5/I-6 相邻）。

三者均 `DESIGN_REQUIRED`，本轮不声称已实现。

### 13.5.4 最小设计目标（冻结原则，未实现）

- 当前执行器恢复自己负责的 op：**须先证明责任**（R-A/B/C 之一），再按 §13.3 补齐；无证明则 fail closed。
- Replay 不为他人 op 建本地 Store 行：Replay 维持现状（只写 `e1c_status`），补齐仅发生在**当前 op 的责任已被证明**时；不在 `_replay_behind` 内部补 store。
- 未知身份/身份冲突 → fail closed，保留现场，不 dispatch、不签名、不写 RESULT。
- 恢复复用原始 Receipt（`recover_result_from_entry` 302；`restore_completed` verbatim 写入 201-208），不重签、不重扣、不重复 dispatch、不重复写 RESULT。

## 13.6 必须冻结的安全不变量（R1 重述）

下列 8 条为**目标设计要求**；除非注明 `SOURCE_CONFIRMED`，均 `DESIGN_REQUIRED`，**不描述为当前已实现**：

| # | 不变量 | 当前状态 |
| --- | --- | --- |
| INV-1 | Journal RESULT 存在且验证通过时，恢复优先于再次执行 | 部分 `SOURCE_CONFIRMED`（步骤 3 已实现；S1/S2 重派属 C3） |
| INV-2 | Replay 不得仅凭历史 RESULT 为其他执行器创建本地 ExecutionStore 完成记录 | 部分 `SOURCE_CONFIRMED`（W05 语义存在）；责任判定 `DESIGN_REQUIRED` |
| INV-3 | 当前操作恢复必须证明当前执行器具有可信恢复责任 | `DESIGN_REQUIRED`（§13.5.3，当前无证明） |
| INV-4 | Store 已有记录必须比较完整恢复字段，不能只比较 Receipt | `DESIGN_REQUIRED`（当前 `restore_completed`/`put_status` 不比 result/state） |
| INV-5 | binding、result、receipt 任一冲突均 fail-closed，不覆盖已有有效记录 | 部分 `SOURCE_CONFIRMED`（binding/receipt 有比较）；result 冲突 `DESIGN_REQUIRED` |
| INV-6 | 不确定身份、Journal 状态或 checkpoint 冲突时停止并保留证据 | 部分 `SOURCE_CONFIRMED`（G2/验签 fail closed）；身份不确定 `DESIGN_REQUIRED` |
| INV-7 | 恢复复用原始 Receipt，不重新签名、不重复扣费、不重新 Dispatch、不重复写 RESULT | `SOURCE_CONFIRMED`（恢复路径）；但 `_execute_once_body:101-111` 历史行重签路径须在 C2 排除 |
| INV-8 | 游标推进不得掩盖 ExecutionStore 恢复缺失 | `DESIGN_REQUIRED`（P-10 未修；§13.3 补齐后满足） |

## 13.7 补充后的 C2 测试验收矩阵（测试设计，未执行）

> 原 §9 的 T1–T10 保留。以下 T11–T16 为 R1 新增；全部为**设计，未编写、未运行**。列：前置/触发/预期/是否允许返回已有 Receipt/Dispatch 次数/RESULT 写入次数/游标推进/是否允许覆盖。

| # | 场景 | 前置状态 | 触发动作 | 预期状态 | 返回已有 Receipt | Dispatch | RESULT 写入 | 游标推进 | 覆盖已有记录 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| T11 | 已有 Store 记录 result_json 与 Journal RESULT 不一致 | op 有 executions 行、binding/receipt 相同、result_json 为伪造值；Journal 有权威 RESULT | 重试该 op 触发幂等命中+一致性检查 | result 冲突 fail closed，保留现场 | 否 | 0 | 0（不新增） | 否 | 否 |
| T12 | 已有 Store 记录 receipt_json 不一致 | executions 行 receipt_json ≠ Journal 原始 Receipt | 同上 | receipt 冲突 fail closed，不重签 | 否 | 0 | 0 | 否 | 否 |
| T13 | 已有 E1CLocalState 记录 result 或 receipt 不一致 | e1c_status 有行、result/receipt 与 Journal 不符；binding 相同 | 同上 | `LOCAL_STATE_CONFLICT` fail closed（result 冲突需 §13.3 新检查捕获） | 否 | 0 | 0 | 否 | 否 |
| T14 | 同 operation_id 但 binding 不一致 | 请求 binding ≠ Store/State/INTENT binding | 重试 | `BINDING_CONFLICT`/`OperationBindingConflict` fail closed | 否 | 0 | 0 | 否 | 否 |
| T15 | 同一 sync sequence 对应不同 checkpoint digest | 篡改 e1c_meta digest 或 replay checkpoint 失配 | 进入 G2/Replay | `LOCAL_STATE_DIVERGED` fail closed；不推进、不覆盖 | 否 | 0 | 0 | 否（拒绝） | 否 |
| T16 | executor_id 缺失/未知/与本地 Store 归属不一致 | 构造 client.executor_id 与 INTENT executor_id 不同或未配置 | 重试恢复 | 责任判定 fail closed（§13.5.4），无补齐 | 否 | 0 | 0 | 否 | 否 |

补充断言（T11–T16 贯穿）：原始 Receipt 来自 Journal 恢复、签名字节比对一致；无重复扣费/重签；`gate.dispatch_count` 不变；Store/State 既有有效记录逐字节不变（未覆盖）；游标/checkpoint 无回退。均为设计断言，**未执行**。

## 13.8 对原 C2 最小修复方案的保留 / 修改 / 撤回意见

| 原方案条款（§7） | R1 意见 | 说明 |
| --- | --- | --- |
| §7.1 修改边界：`execute_with_journal` 步骤 2 + `set_sync` 单调 | **保留** | 落点仍是幂等命中边界与单调断言；不进 replay 内部，不改 Journal 协议 |
| §7.1"不新增持久化字段" | **修改为待定** | 若选 §13.5.3 R-B（Store 归属绑定）则需新增字段；C2 须先决策责任方案 |
| §7.2 用 `get_receipt()` 做四字段检查 | **撤回** | `get_receipt()` 只返回 receipt_json 且用独立连接，无法完成四字段检查；改为 §13.3 的同 con `SELECT *` |
| §7.2"当前请求 binding 即可补齐 store" | **撤回** | 未证明恢复责任；改为 §13.5"先证明责任再补齐" |
| §7.2"仅对当前正在重试的 op 补齐" | **修改为有条件保留** | 仅当"当前 op + 恢复责任已证明"时补齐；否则 fail closed |
| §4.3/§7 replay 内部不补 store | **保留** | 与 W05 语义一致；replay 只写 e1c_status |
| §6 INV-4 复用原始 Receipt | **保留** | 恢复路径已实现；C2 须排除 `_execute_once_body:101-111` 历史重签路径 |
| §9 T1–T10 验收矩阵 | **保留并扩充** | 新增 §13.7 T11–T16 |

结论：原方案的**落点（幂等边界）与不进 replay 内部**正确，予以保留；**四字段检查的读取方式**与**恢复责任的认定**两处核心判断被修正，相关表述已撤回或改为有条件；C2 实现方案在 §13.3/§13.5 冻结后再启动。

## 13.9 UNKNOWN 与 DESIGN_REQUIRED 清单

**UNKNOWN（源码/证据不足，不猜测）**
1. 生产环境 `JournalBackedExecutor`/`E1CLocalState` 的实际构造与 executor_id 注入路径（`src/` 无生产构造点；沿用原 §11.2）——`UNKNOWN`。
2. 多执行器共享同一本地 Store 的部署形态是否存在（schema 无 executor_id，无法从代码判定）——`UNKNOWN`。
3. Replay 窗口中其他 executor_id 的 RESULT 是否会被当前单一 `_pubkey` 验签通过（取决于部署是否多公钥）——`UNKNOWN`。
4. `receipt_json IS NULL` 历史行的生产存量与是否为 D10.1 遗留（`execution_store.py:101-111` 注释提及）——`UNKNOWN`。

**DESIGN_REQUIRED（设计要求，当前未实现）**
1. 同 con `SELECT *` 的四字段一致性检查与逐字段比对（§13.2.5/§13.3）。
2. result 冲突检测（`restore_completed`/`put_status` 当前均不比较 result）——§13.2.4/§13.4。
3. 恢复责任判定 R-A/R-B/R-C 的选择与实现（§13.5.3）。
4. 身份不确定/冲突时的 fail-closed 处理（§13.5.4/INV-3/INV-6）。
5. 排除 `_execute_once_body:101-111` 的历史重签路径于恢复之外（INV-7）。
6. `set_sync` 单调递增断言（原 §7.1 第二处，I-3，仍未实现）。
7. S1/S2 无 Dispatch 事实时禁止自动重派（C3 I-4，本轮不碰）。

## 13.10 本轮声明

- 本轮**未修改任何生产代码、测试、协议、schema、配置或 API**；仅修订本报告。
- **未运行**任何测试、Cargo、Rust、Halo2、冷编译或全仓检查。
- **未进入 C2 实现**，未重做 C1，未重审全部 P-01～P-10，未修改其他报告。
- 未触碰 `AUTO_MERGE.lock`；未执行 reset/clean/gc/prune/rebase；未修改 Git 配置；未用 `git add -A`。
- 所有测试场景均为**设计**，未描述为已执行或通过；源码事实、控制流推导、设计建议、UNKNOWN 已分别标注。

**R1 完成标记：B1-4.6-C2-A-R1 REPORT CORRECTION PUSHED — READY FOR INDEPENDENT REVIEW**

（推送并 local/remote/ls-remote/tracking 四方 SHA 核验、parent=BASE、唯一文件差异、worktree clean 后由交付答复确认；本阶段到此停止，等待独立核查，不自行进入 C2 实现。）
