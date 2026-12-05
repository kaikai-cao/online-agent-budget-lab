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

> **R1-R1 勘误标记（见 §14）**：原文将 R-A/R-B/R-C 表述为"至少需要以下之一"，隐含三者等价可任选；R1-R1 核查确认三者是**三个不同的安全属性**（操作身份归属 / 本地 Store 归属 / Receipt 签名者身份），不可互相替代，也不存在"任选其一即完整"的结论。原文 R-A/B/C 的定义保留为历史记录，正确性修正见 §14.5–§14.6。本勘误不改写上述历史文本。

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

> **R1-R1 勘误标记（见 §14.7）**：原 T16 把"当前可验证的身份不一致"与"未来 Store 归属绑定的归属冲突"混为一行，且"未配置"与 `JournalClient.__init__:38-39` 拒绝空 executor_id 冲突（无法构造，属构造阶段而非恢复阶段）。R1-R1 撤回此单行 T16，拆为 T16-A/B/C/D 四个场景并逐项标注场景性质（当前可测 / 未来设计测试）与可执行性。原行保留为历史记录。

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

---

## 14. R1-R1 修订 — Recovery Responsibility Model & T16 Correction

### 14.1 R1-R1 基线、分支与范围

| 项 | 值 |
| --- | --- |
| 仓库 | `kaikai-cao/online-agent-budget-lab`（发布仓 `D:\Research\_publish\online-agent-budget-lab`） |
| BASE SHA | `a029f068595bd4d1b0e071035cc2eb25ea969ab4` |
| BASE branch | `p2-5-1-c-2-b2-3-1-b1-4-6-c2-a-r1-report-correction` |
| 新分支 | `p2-5-1-c-2-b2-3-1-b1-4-6-c2-a-r1-r1-responsibility-model-correction` |
| 提交前 HEAD | `a029f068`（= BASE，创建分支后保持） |
| 提交 parent | `a029f068`（= BASE，精确） |
| 唯一变更文件 | `docs/research/B2-3-1-B1-4-6-C2-A-recovery-reconciliation-audit.md` |

只读门禁（开始前执行，五项全过）：HEAD=BASE、当前分支=BASE branch、worktree/index clean、远端 BASE branch=`a029f068`、新分支本地/远端均不存在。切分支时 `.git/AUTO_MERGE.lock` 已存在的警告按既有约束**未触碰**该 lock 文件。

本轮范围：仅修正"恢复责任模型分类"与"T16 测试矩阵"，**保留 §13.2–§13.4 已通过核查的四字段分析**，不重复审计，不重审 C1 或 P-01～P-10。核查文件：`journal_backed_executor.py`、`journal_client.py`、`journal.py`、`journal_service.py`、`journal_receipt_validator.py`、`journal_identity.py`、`journal_service_config.py`、`execution_store.py`、测试 `test_e1_9_c_integration.py`。**未运行任何测试**；证据均来自源码直接事实（`SOURCE_CONFIRMED`）或明确标注的控制流推导/设计建议。

### 14.2 操作身份归属核查（A）

| # | 核查点 | 源码事实 | 等级 |
| --- | --- | --- | --- |
| A1 | 签名 INTENT 的 executor_id 如何进入签名域 | `journal.py:47-48,146-150`：`_intent_payload_digest()` 强制 envelope 精确等于 `{operation_id, binding_digest, executor_id}`，`canonical_digest("e1-journal-intent-v1", …)` 把 executor_id 纳入 payload_digest；`journal.py:317-323` INTENT 分支 `executor_id = envelope["executor_id"]`（来自已签名 envelope）。即 executor_id **受 INTENT 签名保护** | `SOURCE_CONFIRMED` |
| A2 | RESULT entry 的 executor_id 如何与 INTENT 对应 | `journal.py:325-328`：RESULT 分支 `executor_id = self._executor_id_from_signed_intent(con, operation_id)`；`journal.py:401-436`：从**已验证签名**的 INTENT `entry_json` 读取 executor_id，逐条 `_verify_entry` 并交叉核验 helper seq，未找到有效签名 INTENT 则 fail closed。RESULT 的 executor_id 是**继承**自签名 INTENT，不取 RESULT envelope 自述、不取 unsigned helper 列 | `SOURCE_CONFIRMED` |
| A3 | `_append_result()` 是否比较服务端授权身份与签名 INTENT 身份 | `journal_service.py:175-212`：`claimed_exec` 经 `authorize(caller, claimed_exec)`（183）得授权 `executor_id`；`_signed_intent_for(op)`（193）取签名 INTENT；`intent_executor_id = intent["executor_id"]`（196）；`intent_executor_id != executor_id` → `EXECUTOR_ID_MISMATCH`（198-199）。**服务端写入阶段已有该比较** | `SOURCE_CONFIRMED` |
| A4 | `recover_result_from_entry()` 从哪个 entry 读 executor_id | `journal_backed_executor.py:249-302`，第 288 行 `intent_executor_id=entry.get("executor_id")`——取的是**传入的 RESULT entry 自身**的 executor_id（该字段按 A2 继承自签名 INTENT），不取客户端身份、不取 INTENT entry 对象单独查表 | `SOURCE_CONFIRMED` |
| A5 | 当前 `JournalBackedExecutor` 是否把恢复身份与 `self._client.executor_id` 比较 | 构造器 `journal_backed_executor.py:598-615`：`self._client = client`（602）、`self._pubkey = executor_public_key`（614）；`_replay_behind` 恢复调用（692-695）、`execute_with_journal` 恢复调用（770-773）均**只传 `self._pubkey` 与 entry 派生值**，全文件无 `self._client.executor_id` 参与恢复比较。**当前无此比较** | `SOURCE_CONFIRMED`（缺失事实） |
| A6 | 身份不一致时，服务端写入约束 vs 客户端恢复约束状态 | 服务端写入：`EXECUTOR_ID_MISMATCH` fail closed（A3，写入阶段已实现）。客户端历史恢复：**无等价身份比较**（A5），仅靠验签（§14.4）间接约束，`self._client.executor_id` 与 entry.executor_id 即使不同也不会在恢复路径被显式拒绝 → `DESIGN_REQUIRED` | 混合：`SOURCE_CONFIRMED`（服务端）+ `DESIGN_REQUIRED`（客户端） |

**三者必须分开，不得互相代替**：① 服务端写入时身份验证（`journal_service.py:183,198-199`，已实现）；② 客户端历史恢复时身份验证（`journal_backed_executor.py:692/770` 恢复路径，**缺失**）；③ 本地 Store 恢复责任判定（§14.3，**缺失**）。A3 的服务端检查不能证明 A5 的客户端恢复检查存在——前者保护"写入权威 Journal"，后者保护"从 Journal 恢复到本地"，是两个边界。

### 14.3 本地 Store 归属核查（B）

| # | 核查点 | 源码事实 | 等级 |
| --- | --- | --- | --- |
| B1 | `executions` schema | `execution_store.py:31-35`：`operation_id, binding_digest, binding_json, state, result_json, error_text, receipt_json, created_at, completed_at`——**无 executor_id 列** | `SOURCE_CONFIRMED` |
| B2 | `e1c_status` / `e1c_meta` schema | `journal_backed_executor.py:113-118`：`e1c_status(operation_id, binding_digest, result_json, receipt_json, last_applied_seq, last_checkpoint_digest)`、`e1c_meta(k, v)`——**均无 executor_id 列** | `SOURCE_CONFIRMED` |
| B3 | 构造器是否绑定 Store 与当前 Executor 身份 | `JournalBackedExecutor.__init__:598-615` 只做 `state.path == store.path` 同库校验（`A1_DB_MISMATCH`），**无 executor_id 绑定**；`ExecutionStore.__init__:25-35` 仅接受 `database_path`；`E1CLocalState.__init__:108-118` 仅接受 `database_path` | `SOURCE_CONFIRMED` |
| B4 | 是否存在可信的部署级 Store 归属机制 | `src/` 内 `JournalBackedExecutor` 无生产构造点；`JournalClient.for_pipe(..., executor_id=...)`（`journal_client.py:43-48`）与服务端 `IdentityAuthorizer`（`journal_identity.py:295-323`）绑定的是**Journal 客户端/写入身份**，不是本地 Store 归属。`src/` 无 Store→executor_id 的可信绑定代码 | `SOURCE_CONFIRMED`（源码内不存在）+ 部署形态 `UNKNOWN` |
| B5 | 是否存在多执行器共享同一 Store 的生产装配证据 | `src/` 唯一 Store 构造点 `executor.py:180 ExecutionStore(database_path)`；无 Second executor / 共享 Store 装配证据。**无法从代码判定生产是否多执行器共享 Store** | `UNKNOWN` |

结论：本地 Store/State **没有 executor_id 归属字段、没有构造器绑定、没有可信部署归属机制**。若需证明"此 Store 属于当前执行器"，必须新增持久化字段或可信部署绑定——属 `DESIGN_REQUIRED`（对应 §13.5.3 R-B），不得假设已实现。

### 14.4 Receipt 签名者身份验证核查（C）

> **R1-R2 勘误标记（见 §15）**：本节 R-C 的验签能力边界用 §15.7 的三层模型重新界定（Journal entry 完整性 / 服务端 per-executor 公钥查表 / 客户端恢复验签），并明确"单一 `_pubkey` 不能证明当前执行器身份"。原文保留为历史记录。

| # | 核查点 | 源码事实 | 等级 |
| --- | --- | --- | --- |
| C1 | `executor_public_key` / `_pubkey` 来源 | **服务端写入**：`journal_service.py:201 public_key = self._config.public_key_for(executor_id)`，`journal_service_config.py:52,224-229` 从 `executor_public_keys: Mapping[str, Ed25519PublicKey]` 按 executor_id 查表，缺失 fail closed。**客户端恢复**：`journal_backed_executor.py:599` 构造参数 `executor_public_key` → `:614 self._pubkey = executor_public_key` 单一公钥，恢复调用 692/770 均传此单一值 | `SOURCE_CONFIRMED` |
| C2 | 验证器是否使用单一公钥 | `journal_receipt_validator.py:142-150` `validate_result_receipt` 接受**单个** `executor_public_key: Ed25519PublicKey` 参数；`:208-217 verify_execution_receipt(receipt, executor_public_key, expected=…)`。验签器本身不查注册表——按 executor_id 选公钥是**调用方**责任：服务端调用方（C1 服务端）按表选，客户端调用方（C1 客户端）传单一 `_pubkey` | `SOURCE_CONFIRMED` |
| C3 | Receipt.executor_id 与 INTENT.executor_id 如何比较 | `journal_receipt_validator.py:199-200`：`payload["executor_id"] != intent_executor_id` → `EXECUTOR_ID_MISMATCH`；`:212-216` `expected={"executor_id": intent_executor_id, ...}` 参与验签。客户端恢复时 `intent_executor_id` 来自 RESULT entry（A4，继承自签名 INTENT）；服务端写入时来自 `_signed_intent_for`（A3） | `SOURCE_CONFIRMED` |
| C4 | 是否存在 executor_id → 公钥的可信注册表 | **服务端有**：`journal_service_config.py:52,224-229` `executor_public_keys` + `public_key_for()`；`journal_identity.py:318-322` authorize 阶段强制查该表，缺失 fail closed。**客户端恢复路径无注册表**：只有单一 `_pubkey` 构造参数 | 混合：`SOURCE_CONFIRMED` |
| C5 | 当前验签能证明什么、不能证明什么 | 能证明：Receipt 由与 `intent_executor_id` 匹配的私钥签名，且 Receipt 的 executor_id/operation_id/binding_digest 与签名 INTENT/RESULT envelope 一致（C3、validator:190-221）。**不能证明**：该 executor_id 就是当前执行器（无 A5 比较）；单公钥 `_pubkey` 在多执行器部署下能验过他人 receipt（`UNKNOWN`，取决于 `_pubkey` 是否为对应 executor 的公钥）；本地 Store 归属（§14.3 无字段） | `SOURCE_CONFIRMED`（能力边界）+ `UNKNOWN`（多公钥部署） |

**R-C 边界（任务包特别强调）**：服务端 `public_key_for` 注册表（C1/C4）解决的是**签名者身份验证**——"这条 Receipt 是否由所声明的 executor 私钥签署"。它**不能**单独证明"当前执行器拥有该 op 的本地恢复责任"（那是 R-A），也**不能**证明"本地 Store 属于当前执行器"（那是 R-B）。即便公钥选对，仍缺少 A5 的客户端身份比较与 B3 的 Store 归属绑定。

### 14.5 R-A / R-B / R-C 三个安全属性关系表

| 安全属性 | R-A（操作身份归属） | R-B（本地 Store 归属） | R-C（密钥→身份映射） |
| --- | --- | --- | --- |
| 当前执行器与操作身份一致 | **主要解决** | 不能单独解决 | 不能单独解决 |
| 本地 Store 归属 | 不能单独解决 | **主要解决** | 不能单独解决 |
| Receipt 签名者身份 | 不能单独解决 | 不能单独解决 | **主要解决** |
| 当前源码状态 | 服务端写入已实现（A3）；客户端恢复**缺失**（A5） | **完全缺失**（B1-B4），部署形态 `UNKNOWN`（B5） | 服务端写入已实现（C1/C4）；客户端恢复**缺失单一公钥**（C1/C2） |
| 属性类别 | 授权/责任判定 | 存储归属 | 密码学身份验证 |

三者是**正交的安全属性**，不是同一目标的三个等价实现。§13.5.3 原文"至少需要以下之一"的"或"关系**不成立**——修正为"按属性组合满足"，见 §14.6。

### 14.6 最低安全属性组合分析

逐项回答任务包的四个问题（结论为 `DESIGN_REQUIRED`，当前证据不足以冻结最终方案，不提前选定架构）：

1. **最低需要哪些属性组合**：要满足"当前执行器恢复自己负责的 op、不为他人伪造、身份不明 fail-closed"，需同时覆盖三类属性——① 签名者身份可信（R-C 或等价的单公钥部署假设）；② 当前执行器与该 op 身份一致（R-A）；③ 本地 Store 归属当前执行器（R-B）。三者缺一，都有可达的缺口：缺 R-A → 无法拒绝他人的 entry 被本地恢复；缺 R-B → Store 归属不明，无法证明写入的记录属于谁；缺 R-C（多执行器场景）→ 可能用错公钥验签。
2. **是否必须同时具备 R-A 与 R-B**：在"恢复必须落本地 Store 且不为他人伪造"这一 C2 目标下，**倾向于两者都需要**——R-A 证明"当前 op 是我的"，R-B 证明"这个 Store 是我的"，二者缺一都无法完整证明"我有责任把这条 op 落到这个 Store"。但**是否强制两者同时实现取决于部署形态**（B5 `UNKNOWN`：若生产严格单执行器独占单 Store，R-B 可由部署不变量承担而不必新增字段）。因此标记为 `DESIGN_REQUIRED`，不在本轮冻结。
3. **R-C 在单公钥/多公钥部署下的作用**：单公钥部署（当前客户端形态，`self._pubkey`）下，R-C 退化为"部署方保证该单一公钥对应唯一执行器"，验签能证明签名者身份但**无法区分多执行器**；多公钥部署下，R-C 必须由 executor_id→公钥注册表（形如服务端 `journal_service_config.py:52,224-229`）按 executor_id 选公钥，否则跨执行器验签语义不明（`UNKNOWN`）。两种情况下 R-C 都**不替代** R-A/R-B。
4. **当前证据是否足以冻结最终方案**：**不足以**。B5（多执行器是否共享 Store）、C5（单公钥在多执行器下的验签语义）均为 `UNKNOWN`，A5/B3 的缺口是 `DESIGN_REQUIRED`。本轮只界定属性边界与证据状态，**不选定** R-A/B/C 的具体组合实现，留待 C2/C4 决策并补证。

### 14.7 T16-A / B / C / D 修订矩阵

> **R1-R2 勘误标记（见 §15）**：本节 T16-A 的"触发入口/当前行为"与 T16-B2 的验证边界由 §15.9、§15.8 重新界定——T16-A 在幂等命中（`:757-763`）时**根本到不了**身份比较逻辑（`:763` 直接 return），原表述未区分这一入口语义；T16-B2 需拆为 Journal entry 完整性 / 服务端写入授权 / 客户端可信注册表三层，原 T16-B-2 混为一层。原文保留为历史记录，正确性见 §15。

撤回 §13.7 原单行 T16（已加勘误标记）。以下四项均为**测试设计，未编写、未执行**；"当前实现行为"列来自源码直接事实，非动态复现。

**T16-A：当前客户端身份与操作身份不一致**

| 字段 | 内容 |
| --- | --- |
| 场景性质 | **当前可测**（构造器层面可构造：`JournalClient.__init__:37-41` 仅要求非空 executor_id，允许构造与签名 INTENT 不同的 client.executor_id） |
| 前置条件 | 签名 INTENT/RESULT 的 executor_id = EXEC_A（由服务端写入时 authorize 确定）；当前 `JournalClient(..., executor_id=EXEC_B)`，`EXEC_B != EXEC_A`；`_pubkey` 设为 EXEC_A 公钥使验签可通过，以隔离"身份比较"这一变量 |
| 触发入口 | `execute_with_journal()` 幂等命中恢复分支 `journal_backed_executor.py:768-773` → `recover_result_from_entry()`（:249） |
| 当前实现行为 | `SOURCE_CONFIRMED`：恢复路径不读 `self._client.executor_id`（A5），仅用 `entry.get("executor_id")`=EXEC_A 作 `intent_executor_id`（A4），验签用 `_pubkey`。若 `_pubkey` 为 EXEC_A 公钥则**通过恢复**——即 EXEC_B 客户端可恢复 EXEC_A 的 op |
| 预期行为 | 恢复责任验证**必须拒绝**：EXEC_B ≠ entry EXEC_A → fail closed，不补齐 Store、不 Dispatch、不写新 RESULT、不推进游标（R-A） |
| Receipt 返回 / Dispatch / RESULT 写入 / 游标推进 / 覆盖 | 否 / 0 / 0 / 否 / 否 |
| 测试状态 | **当前负向测试预期失败**：当前实现无 A5 比较，未满足预期，须先实现 R-A 才能通过。不得描述为已通过 |

**T16-B：身份未配置或未知**（三个子场景，入口与可执行性不同）

| 子场景 | 字段 | 内容 |
| --- | --- | --- |
| B-1 客户端 executor_id 未配置 | 场景性质 | **构造阶段拒绝，非恢复阶段测试**：`JournalClient.__init__:38-39` `if not executor_id: raise ValueError` |
| | 前置 / 触发入口 / 当前行为 / 预期 | `executor_id=""` / `JournalClient(...)` 构造 / `SOURCE_CONFIRMED` 直接抛 ValueError / 构造期拒绝，无法进入恢复；此场景**不得**描述为恢复阶段 fail-closed 测试 |
| B-2 Journal entry executor_id 未知 | 场景性质 | **当前可测（写入边界）**：通过篡改/伪造 entry 触发 |
| | 前置 / 触发入口 / 当前行为 / 预期 | RESULT entry 的 executor_id 与任何签名 INTENT 都不匹配 / `journal.py:_executor_id_from_signed_intent:401-436`（写入继承）与 `recover_result_from_entry:288`（恢复读取）/ `SOURCE_CONFIRMED` 写入侧无有效签名 INTENT 则 `JournalError` fail closed（:436）；恢复侧 entry.executor_id 直接传 `intent_executor_id`，由验签 C3 拦截 / fail closed，不补齐、不 Dispatch |
| B-3 可信身份注册表中不存在对应身份 | 场景性质 | **当前可测（服务端写入边界）**；客户端恢复路径无注册表（C4） |
| | 前置 / 触发入口 / 当前行为 / 预期 | executor_id 未在 `executor_public_keys` 注册 / `journal_identity.py:318-322 authorize()` + `journal_service_config.py:224-229 public_key_for()` / `SOURCE_CONFIRMED` `ServiceConfigError`→`CallerIdentityError` fail closed / 写入被拒；**新测试应验证哪个边界**：服务端写入已覆盖，客户端恢复侧"注册表缺失"当前无等价检查 → `DESIGN_REQUIRED`（R-C 客户端化） |

**T16-C：Store 归属冲突**

| 字段 | 内容 |
| --- | --- |
| 场景性质 | **FUTURE_DESIGN_TEST**：当前 schema 无 Store executor_id 字段（B1/B2），**不得声称当前可直接运行** |
| 前置条件 | 本地 Store/State 归属 EXEC_A，待恢复 op 身份 EXEC_B（或反之）——需先有可信 Store 归属字段或部署绑定才能构造 |
| 触发入口 | 未来在幂等命中恢复处（§13.7.2 边界）新增归属校验后触发 |
| 当前实现行为 | `SOURCE_CONFIRMED`：无归属字段（B1/B2）、无构造器绑定（B3），当前**无法表达**该冲突，更无法 fail closed |
| 预期行为 | 未来方案须有可信 Store 归属字段/部署绑定（R-B），归属冲突 → fail closed，不覆盖已有记录 |
| Receipt 返回 / Dispatch / RESULT 写入 / 游标推进 / 覆盖 | 否 / 0 / 0 / 否 / 否 |
| 未来所需机制 | 明确的 executor_id 归属字段（持久化）或可信部署级绑定；属 `DESIGN_REQUIRED`（R-B） |
| 测试状态 | **未编写、未执行，且当前不可执行**（FUTURE_DESIGN_TEST） |

**T16-D：INTENT/RESULT 身份关联**

| 字段 | 内容 |
| --- | --- |
| 场景性质 | **当前可测**（服务端写入边界已有检查）；需区分两个边界 |
| 前置条件 | 构造 claimed/authorized executor_id 与签名 INTENT executor_id 不一致的 RESULT 追加请求 |
| 触发入口 | 服务端 `_append_result` `journal_service.py:183-212`；客户端历史恢复 `recover_result_from_entry:249-302` |
| 当前实现行为 | **服务端写入阶段已有**：`authorize(caller, claimed_exec)`（183）+ `intent_executor_id = intent["executor_id"]`（196）+ 不等则 `EXECUTOR_ID_MISMATCH`（198-199）；`_append_intent` 亦有 `envelope.executor_id == authorized`（`journal_service.py:165-166`）。**客户端恢复阶段无等价显式比较**（A5），仅 C3 验签间接约束 |
| 预期行为 | 服务端写入：保持现有 `EXECUTOR_ID_MISMATCH` fail closed（**不得**重复描述为"完全缺失"）；客户端恢复：新增与 `self._client.executor_id` 的显式比较（R-A），缺失则 fail closed |
| 新测试应验证哪个边界 | 应验证**客户端恢复边界**的 R-A 缺口（A5），而非重复验证服务端已实现的检查 |
| Receipt 返回 / Dispatch / RESULT 写入 / 游标推进 / 覆盖 | 否 / 0 / 0 / 否 / 否 |
| 测试状态 | 服务端检查为 `SOURCE_CONFIRMED`（已有，非本轮运行）；客户端恢复负向测试**未编写、未执行** |

通用断言（T16-A/B/C/D）：原始 Receipt 来自 Journal、复用不重签；无重复扣费；`dispatch_count=0`；无新 RESULT；游标/checkpoint 不推进、不回退；已有有效记录逐字节不变。均为**设计断言，未执行**。

### 14.8 对 §13.5.3 与 §13.7 的修正说明

| 原文位置 | 修正类型 | 说明 |
| --- | --- | --- |
| §13.5.3 方案 R-A/B/C 段 | **修正（加勘误标记，不改写）** | 原文"至少需要以下之一"隐含三者等价可选；R1-R1 确认为三个正交安全属性（§14.5），"或"关系不成立（§14.6）。原定义保留为历史记录，正确性见 §14.5–§14.6 |
| §13.5.4 "R-A/B/C 之一" | **修正（引用 §14.6）** | "须先证明责任（R-A/B/C 之一）"不等于"任选一即可完整"；最低组合为 `DESIGN_REQUIRED`（§14.6） |
| §13.7 原单行 T16 | **撤回并拆分（加勘误标记，不删除）** | 原 T16 混合"当前可测身份不一致"与"未来 Store 归属冲突"，且"未配置"与构造器拒绝空 executor_id 冲突。拆为 T16-A/B/C/D（§14.7） |
| §13.2–§13.4 四字段分析 | **保留** | 已通过核查，`get_receipt()` 只返回 receipt_json、完整记录须同 con `SELECT *`、现有比较漏洞等结论不变，本轮未重复审计 |
| §13.6 INV-2/INV-3 | **细化（不改结论）** | INV-2 的"不为他人伪造"现分解为 R-A（身份）+ R-B（Store 归属）；INV-3 的"可信恢复责任"现按 §14.6 组合分析，仍是 `DESIGN_REQUIRED` |

### 14.9 当前实现 / DESIGN_REQUIRED / UNKNOWN 清单

**当前实现（`SOURCE_CONFIRMED`）**
1. 服务端写入阶段身份比较：INTENT envelope executor_id == 授权（journal_service.py:165-166）；RESULT 签名 INTENT executor_id == 授权（:198-199）。
2. 服务端 per-executor 公钥注册表与查找（`journal_service_config.py:52,224-229`），authorize 强制查表（`journal_identity.py:318-322`）。
3. RESULT executor_id 继承自已验证签名 INTENT（`journal.py:325-328,401-436`）。
4. 验签中 Receipt.executor_id == intent_executor_id（`journal_receipt_validator.py:199-200,212-216`）。
5. 客户端构造器拒绝空 executor_id（`journal_client.py:38-39`）；state/store 同库校验（`journal_backed_executor.py:607-612`）。

**DESIGN_REQUIRED（当前未实现）**
1. R-A：客户端恢复阶段 `self._client.executor_id` 与 entry.executor_id 的显式比较（A5/T16-A/D）。
2. R-B：本地 Store/State 的 executor_id 归属字段或可信部署绑定（B1-B4/T16-C）。
3. R-C 客户端化：恢复验签按 executor_id 选公钥（替代单一 `_pubkey`），多公钥部署下必需（C1/C2/C4/T16-B-3）。
4. 最低安全属性组合的最终选择与冻结（§14.6，依赖 B5 补证）。
5. §13.9 已列的四字段检查、result 冲突检测、set_sync 单调断言等（本轮未改动，继续有效）。

**UNKNOWN（源码/证据不足，不猜测）**
1. 生产环境 `JournalBackedExecutor` 的构造与 executor_id/_pubkey 注入路径（`src/` 无生产构造点；B4）。
2. 多执行器是否共享同一本地 Store 的部署形态（schema 无归属字段，无法从代码判定；B5）。
3. 单公钥 `_pubkey` 在多执行器部署下能否验过其他执行器 receipt（取决于部署是否多公钥；C5）。
4. 服务端 per-executor 公钥注册表是否被客户端恢复路径复用（当前客户端为独立单一构造参数，无共享证据；C4）。

### 14.10 本轮停止声明

- 本轮**未修改任何生产代码、测试、协议、schema、配置或 API**，仅修订本报告并新增 §14。
- **未运行**任何测试、Cargo、Rust、Halo2、冷编译或全仓检查；所有 T16 场景均为**设计，未编写、未执行**。
- **未进入 C2 实现**，未重审 C1 或全部 P-01～P-10，未修改其他报告，未重复审计已通过的 §13.2–§13.4 四字段分析。
- 未触碰 `AUTO_MERGE.lock`；未执行 reset/clean/gc/prune/rebase；未修改 Git 配置；未用 `git add -A`。
- 未提前选定 R-A/B/C 架构；证据不足处均标 `DESIGN_REQUIRED` / `UNKNOWN`，保留为 C2/C4 决策。

**R1-R1 完成标记：B1-4.6-C2-A-R1-R1 REPORT CORRECTION PUSHED — READY FOR INDEPENDENT REVIEW**

（推送并 local/remote/ls-remote/tracking 四方 SHA 核验、parent=BASE、唯一文件差异、worktree/index clean 后由交付答复确认；本阶段到此停止，等待通过 GitHub 独立核查，不自行进入 C2 实现。）

---

## 15. R1-R2 修订 — Trusted Recovery Identity Anchor & T16-B2 Correction

### 15.1 R1-R2 基线、分支与核查范围

| 项 | 值 |
| --- | --- |
| 仓库 | `kaikai-cao/online-agent-budget-lab`（发布仓 `D:\Research\_publish\online-agent-budget-lab`） |
| BASE SHA | `ce10e4329ca5901bf8c979827deb89434e299d92` |
| BASE branch | `p2-5-1-c-2-b2-3-1-b1-4-6-c2-a-r1-r1-responsibility-model-correction` |
| 新分支 | `p2-5-1-c-2-b2-3-1-b1-4-6-c2-a-r1-r2-trusted-recovery-identity` |
| 提交前 HEAD | `ce10e43`（= BASE，创建分支后保持） |
| 提交 parent | `ce10e43`（= BASE，精确） |
| 唯一变更文件 | `docs/research/B2-3-1-B1-4-6-C2-A-recovery-reconciliation-audit.md` |

只读门禁（开始前五项全过）：HEAD=BASE、当前分支=BASE branch、worktree/index clean、远端 BASE branch=`ce10e43`、新分支本地/远端均不存在。切分支时 `AUTO_MERGE.lock` 警告按约束**记录但不触碰**。

核查范围（`SOURCE_CONFIRMED`，只读）：`journal_backed_executor.py`、`journal_client.py`、`journal_identity.py`、`journal_service.py`、`journal_service_config.py`、`journal.py`、`journal_receipt_validator.py`、`execution_store.py`、`tests/test_e1_9_c_integration.py`。**未运行任何测试**。本轮只修正"恢复身份可信来源""T16-B2 验证边界""T16-A 入口语义"三点；保留 §1–§14 历史，不重审 C1/P-01～P-10，不重复四字段分析。

**本轮核心原则**："客户端声明了哪个 executor_id"≠"当前恢复进程已被可信认证为哪个 executor_id"。两者在源码中是不同对象（claim vs OS-backed identity），不得混用。

### 15.2 当前恢复身份来源的源码证据

必须区分四类身份对象，源码中它们并不相同：

| 身份对象 | 源码来源 | 可信程度 | 等级 |
| --- | --- | --- | --- |
| ① 调用方声明的 executor_id（claim） | `JournalClient.__init__(..., executor_id)`（`journal_client.py:37-41`，仅校验非空字符串）；写入时随请求发送（`append_intent:85-89`、`append_result:137-141`） | **仅为 claim**。文件头 `journal_identity.py:5-7` 明确 "request-supplied executor_id is only a *claim*"；客户端可任意构造非空字符串 | `SOURCE_CONFIRMED` |
| ② 服务端认证得到的 OS 身份 | `CallerIdentity(sid, account, via, is_os_backed)`（`journal_identity.py:40-50`）；生产由 Win32 `ImpersonateNamedPipeClient`/`GetNamedPipeClientProcessId`+`GetTokenInformation(TokenUser)` 取得（`journal_identity.py:5-6,151-167,175-225`），`is_os_backed=True` | OS token 认证，**不由请求体决定**；`require_os_backed=True` 时拒绝模拟身份（`journal_identity.py:304-305,327-328`） | `SOURCE_CONFIRMED` |
| ③ OS 身份映射允许的 executor_id 集合 | `ServiceConfig.os_identity_to_executor_ids: Mapping[str, frozenset[str]]`（`journal_service_config.py:51`）；`authorize()` 按 account→sid 查 `allowed`，要求 claim ∈ allowed（`journal_identity.py:309-317`） | 部署方固定配置；**值是 frozenset**，即一个 OS 身份可允许多个 executor_id | `SOURCE_CONFIRMED` |
| ④ 当前恢复进程实际所属的 executor_id | 客户端 `self._client.executor_id` 是构造参数（①）；`JournalBackedExecutor` 持有 client（`journal_backed_executor.py:602`）但恢复路径从不读取该字段（`:692/770`）；服务端读取请求不带 claim（§15.2 续） | **源码无认证绑定**。恢复进程"是"哪个 executor 未被 OS 身份锚定 | `SOURCE_CONFIRMED`（缺失事实）+ 部署形态 `UNKNOWN` |

补充关键证据——**读取请求不携带身份声明**：`verify_integrity`（`journal_client.py:66-71`）、`get_entry`（144-157）、`get_checkpoint`（159-172）、`get_head`（174-179）、`get_entries_from`（181-193）的 `_call` 参数均只有 `operation_id`/`phase`/`seq` 或空，**无 executor_id claim**；服务端所有读取方法（`journal_service.py:272-332`）只调 `authorize_read(caller)`。因此 Replay/恢复读取阶段，服务端无法从请求知道客户端声称是哪个 executor，只能用 OS 身份判断"是否已知"。

### 15.3 `authorize()` 与 `authorize_read()` 的差异

> **R1-R2-R1 勘误标记（见 §16.2）**：下方"返回值"表格将 `authorize()` 的返回描述为"认证后的 executor_id"，易被误读为"已证明当前进程唯一属于该 executor"。R1-R2-R1 修正：`authorize()` 返回的只是**通过 OS 映射成员资格授权与公钥查表的调用方 claim 本身**（`journal_identity.py:323` 直接 `return claimed_executor_id`），并非从 OS 身份唯一推导的身份。表格原文保留为历史记录，精确表述见 §16.2。

| 维度 | `authorize(caller, claimed_executor_id)`（`journal_identity.py:302-323`） | `authorize_read(caller)`（`journal_identity.py:325-333`） |
| --- | --- | --- |
| 使用边界 | 写入（INTENT/RESULT append，`journal_service.py:162/183`） | 所有读取（get_entry/checkpoint/head/entries_from/verify_integrity，`journal_service.py:273/285/297/313/327`） |
| OS-backed 校验 | 有（`require_os_backed` 时，304-305） | 有（327-328） |
| 是否接收 executor_id claim | **接收**（claimed_executor_id 参数） | **不接收**（签名只有 caller） |
| OS 身份映射检查 | 要求 claim ∈ OS 身份的 allowed 集合（309-317），无映射/不在集合 → fail closed | 只要求 OS 身份在映射表中有键（account 或 sid，329-333），**不检查具体 executor_id** |
| 公钥注册表检查 | 强制 `public_key_for(claim)` 存在（318-322），缺失 fail closed | 无 |
| 返回值 | 返回**认证后的** executor_id（323，= claim，但已通过 OS 映射绑定） | 返回 `None`（无身份绑定） |
| 能否确定唯一执行器 | 若 allowed 集合为单元素 → 可；为多元素 → claim 只是从集合中选一个（见 §15.4） | **不能**，只确认"已知 OS 身份" |

结论：`authorize()` 建立了"OS 身份 ↔ claim 执行器"的绑定（写入时），`authorize_read()` 仅建立"OS 身份已知"（读取时）。**恢复读取路径没有任何机制把 OS 身份绑定到唯一 executor_id**——这是 R-A2 缺口（`DESIGN_REQUIRED`）。两者不可互相替代：写入授权已实现不能推出读取/恢复身份已锚定。

### 15.4 OS 身份与 executor_id 映射关系及多身份情形

- `os_identity_to_executor_ids` 的值是 `frozenset[str]`（`journal_service_config.py:51`），**源码层面允许一个 OS 身份映射多个 executor_id**。
- 在 `authorize()` 中，客户端 claim 只需 ∈ allowed 集合（`:314`）。若 allowed 含两个 executor_id（A、B），则持有该 OS 身份的进程**可分别 claim 为 A 或 B**，两者都会通过写入授权；`authorize()` 返回的只是 claim 本身（`:323`），不是从 OS 身份唯一推导的结果。
- 在 `authorize_read()` 中，多身份情形更松：只要 OS 身份在映射表有键即放行（`:329-333`），**无法判断当前读取者应以 A 还是 B 的身份被恢复**。
- 因此："OS 身份已认证"**不等于**"恢复进程身份唯一确定为某个 executor_id"。多身份映射下，若要有唯一恢复身份，必须另有可信绑定（见 §15.6）。
- 是否存在"一个 OS 身份映射多个 executor_id"的实际部署 = `UNKNOWN`（配置形态不在源码中；源码只证明 schema 允许 frozenset）。

### 15.5 R-A1 / R-A2 区分与属性表

R1-R1 的 R-A（"客户端声明身份与签名 INTENT 身份比较"）实际混淆了两个不同属性，拆为：

- **R-A1 Claimed Identity Consistency（声明身份一致性）**：客户端 `self._client.executor_id`（构造 claim）与签名 INTENT/RESULT entry 的 executor_id 字符串相等。这是**纯字符串/声明层**比较——由于 claim 可由调用方任意构造非空字符串（`journal_client.py:37-41`），此比较即使通过也**不证明**进程真属于该 executor。
- **R-A2 Authenticated Recovery Identity（认证恢复身份）**：当前恢复进程的身份由**可信认证来源**（如 OS token 且映射到唯一 executor_id，或可信部署配置绑定）确定，再与签名 INTENT 身份比较。这才触及"当前进程是否有权恢复该 op"。

两者不是同一属性：R-A1 通过而 R-A2 不成立时，任意进程只要构造匹配的 claim 字符串即可通过 R-A1。

| 情况 | 是否足以证明恢复责任 | 依据 |
| --- | --- | --- |
| 只有 executor_id 字符串相等（R-A1） | **不足** | claim 可任意构造（`journal_client.py:37-41`），无认证 |
| 有 OS 身份认证，但未绑定唯一 executor_id | **不足** | `authorize_read` 只认"OS 身份已知"（`:329-333`）；allowed 可为 frozenset（多身份） |
| OS 身份可信映射到唯一 executor_id，且与 INTENT 身份相等 | **在映射可信、部署边界成立时可满足 R-A2** | `authorize():309-323` claim ∈ 单元素 allowed + 公钥查表；需 allowed 确为单元素（部署事实，`UNKNOWN`） |
| OS 身份映射允许多个 executor_id | **还需要额外可信绑定** | frozenset 多身份下 claim 只是从集合选一（`:314`），非唯一推导 |
| 可信部署配置明确绑定当前进程与 executor_id | **视配置完整性及部署威胁模型判断** | 源码无此绑定（§15.2④）；存在则属部署层保证，非当前实现 |

**不提前冻结唯一方案**：上表是属性分析，不是选型。满足 R-A2 的具体机制（单元素 OS 映射 / 进程级绑定 / 会话票据）依赖部署事实，当前 `UNKNOWN`。

### 15.6 最低可信身份条件分析

要证明"当前恢复进程有权恢复该 op 到本地"，最低需要同时满足：
1. **R-A2 成立的身份锚点**：存在一个可信来源把当前进程绑定到唯一 executor_id（单元素 OS 映射、或可信部署配置；不能是客户端 claim 字符串本身）。
2. **身份锚点 == 签名 INTENT 身份**：该可信身份与从已验证签名 INTENT 继承的 executor_id 相等。
3. **R-B 与 R-C 的配套（来自 §14）**：本地 Store 归属（R-B）与验签公钥按 executor_id 选取（R-C，多公钥场景）——R-A2 不替代二者。

当前实现距最低条件的差距：条件 1 **缺失**（§15.2④/`UNKNOWN`）；条件 2 的"比较动作"当前不存在（`journal_backed_executor.py:692/770` 不读 client.executor_id，`DESIGN_REQUIRED`）；条件 3 见 §14.3/§14.4（`DESIGN_REQUIRED`）。

因此：**当前证据不足以冻结 R-A 的具体实现方案**。可确定的只是"R-A1 字符串比较不足，必须是 R-A2 认证身份"这一安全要求；具体实现依赖部署层身份绑定（§15.4 `UNKNOWN`）。

### 15.7 Journal entry 完整性 / 服务端 Receipt 验签 / 客户端恢复验签三层边界

> **R1-R2-R1 勘误标记（见 §16.3/§16.4）**：本轮交叉核验确认 `_pubkey`（`journal_backed_executor.py:614`）是 **Execution Receipt 验签公钥**（经 `recover_result_from_entry:290` 传给 `validate_result_receipt` → `verify_execution_receipt:211`），**不是 Journal entry 签名验证公钥**；Journal entry 验签用 Journal 自身 `self._verify_key`（`journal.py:567`）。下方表格 L3 表述保留为历史记录，三层职责边界的精确划分见 §16.3/§16.4。

| 层 | 验证对象与源码 | 使用密钥 | 能证明 | 不能证明 |
| --- | --- | --- | --- | --- |
| **L1 Journal entry 完整性** | `_verify_entry`（`journal.py:537-570`）校验字段集 `_ENTRY_FIELDS`（含 executor_id/envelope/payload_digest，99-119）、operation_id 绑定、payload_digest 重算、entry_digest 重算、entry_signature 验签；`verify_integrity()`（572-）验证全前缀 + 连续性 + checkpoint 绑定。签名域为 Journal 密钥 | Journal 签名公钥（`journal.py:566-570`） | entry 未被篡改、链式完整、envelope 与 digest 一致、executor_id 字段在签名域内（`_UNSIGNED_ENTRY_FIELDS:112-119`） | 不验证 Receipt 签名者身份；不验证当前恢复进程身份 |
| **L2 服务端写入授权 + per-executor 公钥** | `_append_result`（`journal_service.py:175-212`）：`authorize(caller, claim)`（183）、`_signed_intent_for(op)` 取签名 INTENT 的 executor_id（193-197）、`intent_executor_id == executor_id`（198-199）、`public_key_for(executor_id)`（201）、`validate_result_receipt(... executor_public_key=public_key)`（202-212） | 注册表按 executor_id 取公钥（`journal_service_config.py:224-229`） | 写入时：claim 经 OS 映射授权、Receipt 由该 executor 私钥签署、Receipt/INTENT 身份一致 | 不涉及客户端恢复进程身份；读取路径不复用此授权 |
| **L3 客户端历史恢复验签** | `recover_result_from_entry`（`journal_backed_executor.py:249-302`）：`intent_executor_id=entry.get("executor_id")`（288，L1 已验签的 entry 字段）、`executor_public_key=self._pubkey`（290，**单一构造参数**，614）；`validate_result_receipt` 比较 Receipt.executor_id == intent_executor_id（`journal_receipt_validator.py:199-200`）并验签（208-221） | 单一 `_pubkey`（`journal_backed_executor.py:614`） | Receipt 由与 entry.executor_id 匹配的私钥签署、Receipt 字段与签名 INTENT 一致 | **无独立 executor_id→公钥注册表**（`DESIGN_REQUIRED`）；单一 `_pubkey` **不能证明当前执行器身份**；不比较 `self._client.executor_id` |

三层拒绝点（对应 §15.8 场景）：
- **未知/篡改 executor_id**：L1 拒绝——entry 篡改后 entry_signature/payload_digest 失配（`journal.py:560-570`），字段集或 operation_id 绑定失配（538-553）。
- **Receipt 身份错配**：L2/L3 均拒绝——`validate_result_receipt:199-200` `EXECUTOR_ID_MISMATCH`。
- **未注册公钥**：L2 拒绝——`public_key_for` fail closed（`journal_service_config.py:226-228`）；L3 当前**无等价检查**（单一 `_pubkey`，无注册表）→ `DESIGN_REQUIRED`。
- **当前恢复进程身份 ≠ INTENT 身份**：三层**都不拒绝**（L3 无 R-A2 比较）→ `DESIGN_REQUIRED`。

**不得**把 L2 的 `validate_result_receipt` 字段一致性检查（Receipt.executor_id == intent_executor_id）误称为"可信身份注册表查询"——它只是字段比对，注册表查表是 L2 的 `public_key_for` 调用（201），且 L3 完全没有注册表。

### 15.8 T16-B2 场景重新分类

按 §15.7 三层边界拆分 T16-B2（均**测试设计，未编写、未执行**；"当前可执行性"需源码确认）：

| 场景 | 主要验证层 | 当前可执行性 | 当前实现行为（源码） | 预期安全行为 | 测试是否已存在 | 是否可直接构造 / 未来设计测试 |
| --- | --- | --- | --- | --- | --- | --- |
| entry executor_id 被篡改但签名未更新 | L1 Journal integrity | **可测** | `SOURCE_CONFIRMED`：`_verify_entry` 重算 entry_digest + 验签（`journal.py:563-570`），篡改导致 `JournalIntegrityError` | L1 拒绝，不返回 entry、不恢复、不推进游标 | 已有完整性测试类（verify_integrity 相关）；**本轮未运行** | 可直接构造（篡改 entry_json 的 executor_id） |
| entry executor_id 与 Receipt.executor_id 不一致 | L3 Receipt/INTENT consistency（及 L2 写入） | **可测** | `SOURCE_CONFIRMED`：`validator:199-200` `EXECUTOR_ID_MISMATCH`（entry.executor_id 作 intent_executor_id，288） | 拒绝恢复，不补齐 Store/State、不写 RESULT、不推进游标 | 存在 Receipt 身份错配测试路径（wrong_key 类，`test_e1_9_c_integration.py:405-411` 为签名侧；身份字段错配专项未见） | 可直接构造（entry.executor_id 与 receipt.payload.executor_id 设不同值） |
| executor_id 未在服务端公钥注册表 | L2 服务端写入授权 | **可测或引用已有测试，需核查** | `SOURCE_CONFIRMED`：`public_key_for` fail closed（`journal_service_config.py:226-228`）、`authorize` 强制查表（`journal_identity.py:318-322`） | 写入被拒（`ServiceConfigError`→`CallerIdentityError`/`ServiceError`） | 需核查具体用例（本轮只读定位，未逐条确认是否已有专门断言） | 可直接构造（配置中省略该 executor_id 公钥） |
| 客户端恢复遇到未知 executor_id | L3 客户端可信身份注册 | **当前缺少等价检查** | `SOURCE_CONFIRMED`：客户端恢复只读单一 `_pubkey`（`:614/290`），**无 executor_id→公钥注册表**；无"未知 executor_id"判定 | 应有客户端注册表：未知 executor_id → fail closed | 未见 | `DESIGN_REQUIRED`（R-C 客户端化）；当前**不可**声称已有拒绝行为 |
| 当前恢复身份与签名 INTENT 身份不一致 | R-A2 | **需先定义可信身份来源** | `SOURCE_CONFIRMED`：恢复路径不读 `self._client.executor_id`（`:692/770`）；无认证身份锚点 | R-A2 认证身份与 INTENT 身份不等 → fail closed | 未见 | `DESIGN_REQUIRED`（先定 §15.6 身份锚点）；当前**不可**直接构造出"可信身份"语义 |
| OS 身份允许多个 executor_id | R-A2 / 部署模型 | **依赖部署模型，可能为设计测试** | `SOURCE_CONFIRMED`：schema 用 `frozenset[str]`（`journal_service_config.py:51`）允许多身份；`authorize_read` 无法区分（`:329-333`） | 多身份下须有额外可信绑定才能确定唯一恢复身份 | 未见 | `FUTURE_DESIGN_TEST`（依赖部署事实，`UNKNOWN`） |

**明确**：表中后三行的"拒绝"行为当前**均未实现**，不得描述为已通过；前三行的检查当前存在，但本轮**未运行**测试。

### 15.9 T16-A 实际入口、当前行为与修复后预期

> **R1-R2-R1 勘误标记（见 §16.5）**：本轮按真实控制流进一步区分两条恢复路径——路径 A（Replay 后幂等命中 `:757-763` 直接 return）与路径 B（`local is None` 进入 `:768-792` RESULT 恢复）。**P-10 专指路径 A 的幂等短路导致 `ExecutionStore.restore_completed()` 被绕过**，不是路径 B 的恢复问题；路径 B 的身份比较缺口是另一项问题。下方原文保留为历史记录，精确区分见 §16.5。

读取 `execute_with_journal()`（`journal_backed_executor.py:714-830`）完整控制流：

1. 入口前置（723-731）：`derive_request_identity` 重算 operation_id/binding_digest 并交叉校验——这是**请求绑定一致性**，与 executor 身份无关。
2. 事务内（735）：G2 判定与 BEHIND replay（743-754）。
3. **本地幂等命中（757-763）**：`local = self._state.get_status(con, operation_id)`；若非 None，仅比较 binding_digest（759-762），随后 **763 行 `return dict(local["receipt"])` 直接返回**。
4. **RESULT 恢复分支（768-792）**：仅当 `local is None`（幂等未命中）才执行；`get_entry(... RESULT)` → `recover_result_from_entry(..., executor_public_key=self._pubkey)`（770-774）→ `restore_completed`（777）→ `put_status`/`set_sync`（782-791）→ 返回 receipt（792）。

**T16-A 入口语义修正（关键点）**：
- R1-R1 的 T16-A 假设"身份不一致时进入恢复责任比较"。源码确认：若本地态已存在（幂等命中），执行在 `:763` 直接返回，**根本到不了** `:770-774` 的身份/验签逻辑——即无论 claim 身份是否与 INTENT 身份一致，幂等命中都直接返回本地 receipt，无任何身份比较。
- 仅当本地态缺失（P-10 场景：Replay 只写 state 之外的情形，或 store/state 均未恢复）进入 RESULT 恢复分支，才会调用 `recover_result_from_entry`；但该调用只用 `_pubkey` 验签 + entry.executor_id，**仍不比较 `self._client.executor_id`**。

**当前实现行为（身份不一致时，SOURCE_CONFIRMED）**：
- 幂等命中路径：直接返回本地 receipt（`:763`），不校验身份、不补齐 Store、不推进游标（游标已在 replay/G2 阶段处理）。
- RESULT 恢复路径：只要 `_pubkey` 能验过 entry 签名，即恢复 Store/State、推进游标、返回 receipt（`:777-792`）——**不会因 claim 身份不一致而拒绝**。
- 结论：当前两路径均不会因"客户端身份 ≠ INTENT 身份"fail closed。

**修复后预期（DESIGN_REQUIRED）**：
- 幂等命中路径也应做 R-A2 责任校验（否则身份不一致可通过幂等命中直接拿到 receipt，绕过所有恢复责任检查）；身份锚点缺失/不等 → fail closed，不返回 receipt。
- RESULT 恢复路径须按 R-A2 比较认证身份与 INTENT 身份，不等 → 不补齐 Store/State、不 Dispatch、不写 RESULT、不推进游标。
- 两路径都不得因修复引入重签、重派、重复 RESULT 或游标回退。

**测试状态**：T16-A 场景**未编写、未执行**。当前实现下该负向测试**预期失败**（两路径均无身份比较）；须先实现 R-A2 与可信身份锚点（§15.6）才能通过。

### 15.10 R-C 当前实现能力与 DESIGN_REQUIRED

**当前实现能力（`SOURCE_CONFIRMED`）**：
- 服务端写入：per-executor 公钥注册表 `executor_public_keys` + `public_key_for`（`journal_service_config.py:52,224-229`），`authorize` 强制查表（缺失 fail closed，`journal_identity.py:318-322`），`_append_result` 按 executor_id 选公钥验签（`journal_service.py:201-212`）。
- 客户端恢复：单一 `_pubkey` 构造参数（`journal_backed_executor.py:599/614`），`recover_result_from_entry` 用它验签（290），验证器比较 Receipt.executor_id == entry.executor_id（`journal_receipt_validator.py:199-200,208-221`）。

**DESIGN_REQUIRED**：
1. R-C 客户端化：恢复验签按 executor_id 从**可信注册表**选公钥，替代单一 `_pubkey`（多公钥部署下必需）。
2. 客户端"未知 executor_id"判定与 fail closed（当前无注册表，§15.8 第 4 行）。
3. 明确 `_pubkey` 的部署语义：单执行器独占时可退化为部署假设，但该假设必须由可信部署配置支撑，不能由客户端 claim 自证（`UNKNOWN`）。
4. R-A2 与 R-C 的接口衔接：认证身份确定后，用同一 executor_id 选公钥并比较 INTENT 身份，避免"选公钥用一个身份、责任判定用另一个身份"。

**边界**：R-C（无论服务端已实现部分还是客户端待实现部分）只解决"签名者身份验证"，**不证明**当前恢复进程身份（R-A2）或本地 Store 归属（R-B）。

### 15.11 UNKNOWN 清单

1. 生产环境 `JournalBackedExecutor` 的实际构造与 `_pubkey`/`client.executor_id` 注入路径（`src/` 无生产构造点）——`UNKNOWN`。
2. 是否存在可信部署配置/认证会话把当前恢复进程绑定到唯一 executor_id——`UNKNOWN`（源码无此绑定）。
3. `os_identity_to_executor_ids` 的实际形态：单 OS 身份是单元素还是多元素映射——`UNKNOWN`（schema 允许 frozenset，配置形态不在源码）。
4. 多执行器是否共享同一本地 Store / 单一 `_pubkey` 在多执行器下的验签语义——`UNKNOWN`（沿用 §14.9）。
5. 服务端公钥注册表"未注册 executor_id"是否已有专门测试用例——`UNKNOWN`（本轮只读定位，未逐条核查测试断言）。
6. T16-B2"客户端恢复遇未知 executor_id"的拒绝行为对应哪层实现——`DESIGN_REQUIRED`（当前 L3 无此检查）。

### 15.12 当前不能冻结的设计决策

以下均**不在本轮冻结**，保留为 C2/C4 决策：
1. R-A2 可信身份锚点的具体机制（单元素 OS 映射 / 进程级部署绑定 / 认证会话）——依赖 §15.11 的 `UNKNOWN`。
2. R-A1 是否作为独立检查保留（若 R-A2 已锚定，R-A1 字符串比较是否冗余）——设计取舍。
3. 幂等命中路径是否强制 R-A2 校验（§15.9 修复后预期要求，但会改变现有幂等语义）——须评估兼容性。
4. R-C 客户端注册表的来源（复用服务端配置 / 独立部署配置）与多公钥部署形态。
5. R-A2 / R-B / R-C 的最终组合与实现顺序。
6. T16-A/B2 测试用例的具体构造（依赖上述身份锚点先定义）。

### 15.13 本轮停止声明

- 本轮**未修改任何生产代码、测试、协议、schema、配置或 API**，仅修订本报告并新增 §15。
- **未运行**任何测试、pytest、Cargo、Rust、Halo2、冷编译或全仓检查；所有 T16 场景均为**设计，未编写、未执行**。
- **未进入 C2 实现**，未实现 R-A/B/C，未重审 C1 或 P-01～P-10，未修改其他报告，未重复四字段分析。
- 对 §14.4/§14.7 仅加简短勘误标记，未静默改写历史结论（§1–§14 全部保留）。
- 未触碰 `AUTO_MERGE.lock`（仅记录警告）；未执行 reset/clean/gc/prune/rebase；未修改 Git 配置；未用 `git add -A`。
- 证据不足处均标 `DESIGN_REQUIRED` / `UNKNOWN`，未提前冻结唯一方案。

**R1-R2 完成标记：B1-4.6-C2-A-R1-R2 REPORT CORRECTION PUSHED — READY FOR INDEPENDENT REVIEW**

（推送并 local/remote/ls-remote/tracking 四方 SHA 核验、parent=BASE、唯一文件差异、worktree/index clean 后由交付答复确认；本阶段到此停止，等待独立核查，不自行进入 C2 实现。）

---

## 16. R1-R2-R1 勘误 — Verification Boundaries and Replay Control Flow

### 16.1 修订基线与本轮范围

| 项 | 值 |
| --- | --- |
| 仓库 | `kaikai-cao/online-agent-budget-lab`（发布仓 `D:\Research\_publish\online-agent-budget-lab`） |
| BASE SHA | `071ee797e2f6ef3b234e4fecc94b6f56e9e8dd62` |
| BASE branch | `p2-5-1-c-2-b2-3-1-b1-4-6-c2-a-r1-r2-trusted-recovery-identity` |
| 新工作分支 | `p2-5-1-c-2-b2-3-1-b1-4-6-c2-a-r1-r2-r1-report-errata` |
| 提交前 HEAD | `071ee79`（= BASE，创建分支后保持） |
| 提交 parent | `071ee79`（= BASE，精确） |
| 唯一变更文件 | `docs/research/B2-3-1-B1-4-6-C2-A-recovery-reconciliation-audit.md` |

只读门禁（开始前五项全过）：HEAD=BASE、当前分支=BASE branch、worktree/index clean、远端 BASE branch=`071ee79`、新分支本地/远端均不存在。切分支时 `AUTO_MERGE.lock` 警告按约束**记录但不触碰**。

本轮范围：仅修正三处技术表述——① `authorize()` 的身份语义（§16.2）；② Journal Entry 验签 vs Execution Receipt 验签的对象/公钥边界（§16.3/§16.4）；③ P-10 幂等短路 vs `local is None` 恢复路径（§16.5）。核查基于当前 BASE 真实源码（`SOURCE_CONFIRMED`），**未运行任何测试**。保留 §1–§15 历史；对 §15.3/§15.7/§15.9 加简短勘误标记（原表格与原文保留，不静默改写）。

本轮要彻底分清的三个概念：
1. **身份授权 ≠ 唯一身份认证**：`authorize()` 做的是 OS 映射成员资格授权，不是唯一执行器身份确定。
2. **Receipt 验签 ≠ Journal Entry 验签**：对象、公钥、职责均不同。
3. **P-10 Replay 幂等短路 ≠ `local is None` 的 RESULT 恢复路径**：两条独立控制流。

### 16.2 `authorize()` / `authorize_read()` 身份语义修正

三类身份对象（源码明确区分）：
- **OS 认证身份**：`CallerIdentity(sid, account, via, is_os_backed)`（`journal_identity.py:40-50`）。生产由 Win32 Named Pipe token 取得（`journal_identity.py:4-7,151-225`，`ImpersonateNamedPipeClient`/`GetNamedPipeClientProcessId`+`GetTokenInformation(TokenUser)`），**来自传输层、非请求字段**；`require_os_backed=True` 时模拟身份被拒（304-305）。
- **请求声明的 executor_id（claim）**：客户端构造参数 `JournalClient(..., executor_id)`（`journal_client.py:37-41`，仅校验非空）；写入时随请求发送（`append_intent:83-89`、`append_result:137-141`）。文件头 `journal_identity.py:6-7` 明确"request-supplied executor_id is only a *claim*"。
- **OS 身份映射允许集合**：`os_identity_to_executor_ids: Mapping[str, frozenset[str]]`（`journal_service_config.py:51,120-128`）——**一个 OS 身份可映射多个 executor_id**。

`authorize()` 的真实逻辑（`journal_identity.py:302-323`）：
1. OS-backed 校验（304-305）；
2. claim 非空校验（306-307）；
3. 按 account→sid 查 `allowed` 集合，无映射则 fail closed（309-313）；
4. **成员资格检查** `claimed_executor_id in allowed`（314-317）——检查 claim 是否属于当前 OS 身份的映射集合；
5. 强制 `public_key_for(claim)` 查表，缺失 fail closed（318-322）；
6. `return claimed_executor_id`（323）——**返回的就是调用方传入的 claim 本身**。

**修正表述**：`authorize()` 在 OS 身份认证基础上，对调用方声明的 executor_id 做**映射成员资格授权**与公钥查表。它**不是**"从 OS 身份唯一推导出当前执行器身份"——返回值是 claim 本身（323）。因此：
- 若 allowed 为多值 frozenset，单凭 OS 身份**无法唯一解析**执行器；claim 只是从集合中选一个，成员资格通过不等于"当前进程唯一属于该 executor"。
- 唯一映射、映射可信性、部署绑定假设需分别说明，当前源码不提供"OS 身份→唯一 executor"的保证（`UNKNOWN`）。

**不反向夸大**：源码确实实现了 OS 身份认证（非请求字段）、claim 成员资格检查、公钥强制查表三项能力，这些是 `SOURCE_CONFIRMED`，应如实承认；缺口只在"唯一身份绑定"这一层。

`authorize_read()`（`journal_identity.py:325-333`）：只检查 OS-backed（327-328）与 OS 身份在映射表中有键（329-333），**不接收 executor_id claim、返回 `None`、不携带任何具体 executor 身份**。读取路径（`journal_service.py:272-332` 五个方法）全部只调 `authorize_read`，无法把当前请求绑定到某 executor。

**与 §15 的关系**：保留 §15.5 的 R-A1/R-A2 区分与 §15.6 的最低条件分析；本修正只精确化 `authorize()` 返回值语义（§15.3 表格"认证后的身份"表述由本节取代），不改变 R-A2 仍为 `DESIGN_REQUIRED` 的结论。

### 16.3 Journal Entry 验签 vs Execution Receipt 验签的对象与公钥

**关键修正：`_pubkey` 不是 Journal Entry 的签名验证公钥。**

| 项 | Journal Entry 签名 | Execution Receipt 签名 |
| --- | --- | --- |
| 验证对象 | `journal_entries` 的 `entry_json`（整条 entry） | RESULT envelope 内的 `execution_receipt` |
| 签名/验证密钥 | Journal 自身 `signing_key`/`verify_key`（`journal.py:230-244`）；验签用 `self._verify_key`（`journal.py:567`） | 执行器 Ed25519 密钥；客户端恢复用 `self._pubkey`（`journal_backed_executor.py:614`），服务端用 `config.public_key_for(executor_id)`（`journal_service.py:201`） |
| 验证函数 | `journal._verify_entry()`（`journal.py:537-570`）、`verify_integrity()`（572-） | `validate_result_receipt()` → `er.verify_execution_receipt(receipt, executor_public_key, expected=…)`（`journal_receipt_validator.py:208-221`） |
| 签名域内容 | `_ENTRY_FIELDS`（`journal.py:99-111`）含 seq/prev_digest/operation_id/phase/**executor_id**/envelope/payload_digest/entry_digest/entry_signature；executor_id 在签名域内（`_UNSIGNED_ENTRY_FIELDS:112-119`） | Receipt payload 的 executor_id/operation_id/binding_digest/result 等（`validator:199-217`） |
| 客户端 `_pubkey` 是否参与 | **否**——entry 验签用 Journal 的 `self._verify_key`，与 `_pubkey` 无关 | **是**——`_pubkey` 经 `recover_result_from_entry:290` 传给 `validate_result_receipt`（`journal_backed_executor.py:694/772`），再到 `verify_execution_receipt:211` |

调用链证据：`self._pubkey = executor_public_key`（`journal_backed_executor.py:614`）→ `_replay_behind:694` 与 `execute_with_journal:772` 作为 `executor_public_key=` 传入 `recover_result_from_entry`（`:249-302`）→ `:290` 传入 `validate_result_receipt` → `validator:211 verify_execution_receipt`。**全程未触及 Journal entry 验签**；Journal entry 验签由 `journal.py:566-570` 用 `self._verify_key` 独立完成。

因此：
- 不能把客户端 `_pubkey` 描述为 Journal Entry 签名验证公钥——它只验 Execution Receipt。
- Journal Entry 签名有效，只证明 entry 未被篡改、来自持有 Journal 签名密钥的权威 Journal，**不证明 Receipt 签名者身份，更不证明当前恢复进程身份**。

### 16.4 L1 / L2 / L3 职责边界精确划分

| 层 | 输入对象 | 验证依据 | 实际能保证 | 不能保证 | 当前实现 |
| --- | --- | --- | --- | --- | --- |
| **L1 Journal Entry 完整性** | `entry_json` 整条 entry | Journal 自身 `self._verify_key`（`journal.py:567`）；`_verify_entry`（537-570）+ `verify_integrity`（572-）验字段集、operation_id 绑定、payload_digest/entry_digest 重算、签名、全前缀连续性、checkpoint 绑定 | entry 未被篡改、链式完整、executor_id 字段在 Journal 签名域内 | Receipt 签名者身份；当前恢复进程身份 | **已实现**（`SOURCE_CONFIRMED`） |
| **L2 服务端写入授权 + per-executor 公钥查表** | 写入请求（claim + RESULT envelope） | `authorize(caller, claim)`（`journal_service.py:183`）、从已验证签名 INTENT 继承 executor_id（`journal.py:401-436`，`journal_service.py:193-197`）、`intent_executor_id == executor_id`（198-199）、`public_key_for(executor_id)`（201）、`validate_result_receipt(... public_key)`（202-212） | 写入时 claim 经 OS 映射授权、Receipt 由对应 executor 私钥签署、Receipt/INTENT 身份一致 | 当前恢复进程身份；读取/恢复路径不复用此授权 | **已实现**（写入路径，`SOURCE_CONFIRMED`） |
| **L3 客户端恢复时 Execution Receipt 验证** | RESULT entry + 其 envelope 内 receipt | `recover_result_from_entry`（`journal_backed_executor.py:249-302`）：`intent_executor_id=entry.get("executor_id")`（288）、`_pubkey`（290/614）验 Receipt；`validator:199-200` 比较 Receipt.executor_id == intent_executor_id、`:208-221` 验签 | Receipt 签名可由当前配置的 `_pubkey` 验证，且 Receipt 字段中的 executor_id 与签名 INTENT 的 executor_id 一致；但当前**没有可信的 executor_id→公钥注册表**，不能据此证明该 `_pubkey` 确实属于该 executor | **无客户端 executor_id→公钥注册表**（`_pubkey` 单一）；**无当前恢复进程身份与 INTENT executor_id 的可信比较** | 部分实现（验签已实现；注册表/身份比较缺失，`DESIGN_REQUIRED`） |

**明确边界**：
- "Receipt.executor_id 与 INTENT executor_id 一致"是**字段一致性检查**（`validator:199-200`），**不是**"已执行客户端公钥注册表查询"——L3 根本没有注册表。
- "Journal Entry 签名有效"是 **L1** 的结论，**不是**"当前恢复进程身份可信"。
- L2 的 `public_key_for` 是服务端写入路径的注册表查表，**不等于** L3 客户端有等价注册表。
- 服务端已实现的三项能力（OS 认证、claim 成员资格、公钥查表）限于写入路径；客户端恢复路径的工具集只有单一 `_pubkey` 与字段比对。

### 16.5 P-10 与两条恢复路径的区分

完整重读 `execute_with_journal()`（`journal_backed_executor.py:714-830`）与 `_replay_behind`（`:676-712`），确认两条独立路径：

**路径 A —— Replay 后本地状态存在，幂等命中短路（P-10 所在路径）**
- G2 `LOCAL_STATE_BEHIND` → `_replay_behind`（`:752-754`）；replay 对 RESULT 只调 `self._state.put_status`（`:697-702`）写 `E1CLocalState`，**从不调用 `self._store.restore_completed`**。
- 回到主流程：`local = self._state.get_status(con, operation_id)`（`:757`）命中（replay 已写）→ binding 比较（`:759-762`）→ **`:763 return dict(local["receipt"])` 直接返回**。
- 后果：跳过 `:768 get_entry(RESULT)` 与 `:777 restore_completed()`，`ExecutionStore` 完成记录缺失而 `E1CLocalState` 已恢复 → 双视图不一致。
- **P-10 的准确语义**：非空同步游标下 Replay 将历史 RESULT 恢复到 `E1CLocalState` 后，后续 `execute_with_journal()` 命中本地幂等并提前返回（`:763`），从而绕过 `ExecutionStore.restore_completed()`。这是**双视图落库不一致风险**，属于路径 A。

**路径 B —— 本地状态不存在，进入 Journal RESULT 恢复分支**
- 入口条件：`local is None`（`:758` 未命中，即不走 `:763` return）。
- `get_entry(operation_id, phase="RESULT")`（`:768`）→ 非 None 时 `recover_result_from_entry(... executor_public_key=self._pubkey)`（`:770-774`）→ `self._store.restore_completed(...)`（`:777-781`）→ `self._state.put_status`（`:782-787`）→ `self._state.set_sync`（`:788-791`）→ `:792 return`。
- 身份比较缺口：该分支只用 `_pubkey` 验 Receipt、用 entry.executor_id 作 intent_executor_id，**不比较当前客户端 `executor_id`**（沿用 §15.9）。这是**另一项问题**（R-A2 缺口），**不是 P-10**。

**三者必须分开**：
1. P-10 = 路径 A 的幂等短路 + replay 不写 store → 双视图落库不一致。
2. 路径 B 的身份比较缺口 = `local is None` 恢复分支缺 R-A2 比较。
3. 不能把 P-10 描述成"进入 `local is None` 分支后发生恢复问题"——恰好相反，P-10 是**没进入**该分支（在 `:763` 就返回了）。

**证据等级与限定**：以上均为 `SOURCE_CONFIRMED` 的**源码控制流推导**，**未动态复现**。P-10 在历史报告（B-R1/A 报告）中为 `CONTROL_FLOW_INFERRED`，本轮不升级为"已动态复现"，不扩大为"所有恢复场景必然失败"；本轮**未运行测试、未修复 P-10**。

### 16.6 对 R-A / R-C / T16-A / T16-B2 结论的影响

| 结论 | 本轮影响 |
| --- | --- |
| R-A1 / R-A2 区分（§15.5） | **保留**：声明字符串一致（R-A1）与认证恢复身份（R-A2）仍是不同属性；本轮进一步说明 `authorize()` 的 claim 授权不等于 R-A2 |
| 仅比较声明字符串不足 | **保留并加强**：`authorize():323` 返回 claim 本身，成员资格通过不等于唯一身份，字符串比较更不足以证明进程身份 |
| OS 认证 + 多值映射不足 | **保留并加强**：`frozenset[str]`（`journal_service_config.py:51`）允许多身份，单凭 OS 身份无法唯一解析 executor |
| R-A2 仍为 `DESIGN_REQUIRED` | **不变** |
| 当前恢复进程可信身份来源 `UNKNOWN` | **不变** |
| 客户端身份与 INTENT executor_id 比较未成闭环 | **不变**：L3 无此比较（§16.4） |
| T16-A 须考虑幂等命中路径 | **保留并精确化**：T16-A 对应路径 A（幂等短路），身份检查在 `:763` 前根本不发生；R1-R2 已有此结论，本轮明确 P-10 即该路径 |
| T16-B2 场景区分已有检查 vs 未实现拒绝 | **保留**：§15.8 六场景分层继续有效；本轮 §16.4 进一步明确 L1/L2/L3 各自能力 |
| 不冻结唯一身份锚定方案 | **不变** |
| `_pubkey` 语义 | **修正**：明确为 Execution Receipt 验签公钥，非 Journal Entry 公钥（§16.3） |

**L3 公钥身份绑定边界（本轮明确）**：L3 当前已实现的是用当前配置的单一 `_pubkey` 验证 Execution Receipt 签名、并比较 Receipt.executor_id 与签名 INTENT executor_id 的字段一致性（`validator:199-200,208-217`）；客户端 `executor_id→公钥` 可信注册表及公钥身份绑定仍未实现，属 `DESIGN_REQUIRED`，不得把字段一致性或配置公钥验签表述为公钥与 executor 身份已可信绑定。

### 16.7 未改变的 UNKNOWN 与 DESIGN_REQUIRED

**UNKNOWN（继续保留，本轮未消除）**
1. 生产环境 `JournalBackedExecutor` 的构造与 `_pubkey`/`client.executor_id` 注入路径（`src/` 无生产构造点）。
2. 是否存在可信部署配置/认证会话把当前恢复进程绑定到唯一 executor_id。
3. `os_identity_to_executor_ids` 实际形态：单 OS 身份是单元素还是多元素映射（schema 允许 frozenset，配置形态不在源码）。
4. 多执行器是否共享同一本地 Store / 单一 `_pubkey` 在多执行器下的验签语义。
5. P-10 全链动态复现（本轮仍为控制流推导，未运行测试）。

**DESIGN_REQUIRED（继续保留，本轮未实现）**
1. R-A2 认证恢复身份锚点与客户端身份比较（§16.2/§16.4）。
2. R-C 客户端 executor_id→公钥注册表（L3 当前只有单一 `_pubkey`，§16.4）。
3. 客户端"未知 executor_id" fail closed（L3 无等价检查）。
4. P-10 修复（Replay 与幂等短路的状态协调，§16.5）——本轮不修复。
5. 四字段一致性检查、result 冲突检测、set_sync 单调断言（§13/§14 既有，继续有效）。

**本轮明确不把以下内容写成已实现**：OS 身份→唯一 executor 绑定、客户端公钥注册表、当前进程身份与 INTENT 的可信比较、P-10 修复、任何测试通过。

### 16.8 未运行测试声明

- 本轮**未运行**任何 pytest、Cargo、Rust、Halo2、冷编译、全仓测试或全仓检查。
- 所有源码结论均来自当前 BASE 的**只读**核查（`SOURCE_CONFIRMED`）与控制流推导；P-10 保持 `CONTROL_FLOW_INFERRED`，**未动态复现**。
- T16-A / T16-B2 场景仍为设计，**未编写、未执行**。
- **未修改**任何生产代码、测试、协议、schema、配置或 API；唯一变更为本报告。

### 16.9 本轮不进入 C2 的停止声明

- 本轮是**报告勘误**，不实现 R-A2 身份锚定、不实现客户端公钥注册表、不修复 P-10、不修改 ExecutionStore/Replay 行为。
- **未进入 C2 实现**，未重审 C1，未扩大 P-01～P-10 历史审计，未修改其他报告。
- 对 §15.3/§15.7/§15.9 仅加简短勘误标记，§1–§15 历史内容全部保留，未静默改写历史结论。
- 未触碰 `AUTO_MERGE.lock`（仅记录警告）；未执行 reset/clean/gc/prune/rebase；未修改 Git 配置；未用 `git add -A`。

**R1-R2-R1 完成标记：B1-4.6-C2-A-R1-R2-R1 REPORT ERRATA PUSHED — READY FOR INDEPENDENT REVIEW**

（推送并 local/remote/ls-remote/tracking 四方 SHA 核验、parent=BASE、唯一文件差异、worktree/index clean 后由交付答复确认；本阶段到此停止，等待通过 GitHub 独立核查，不自行进入 C2 实现。）
