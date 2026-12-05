# IAM-R-A2-UNIFIED-EXECUTOR-CONFIG-TRUST-SPEC-R3.2.5

**统一 Executor 配置信任协议规范（R3.2.5 六项定向设计修订版）**

- **目标状态**：`READY_FOR_R3_2_5_INDEPENDENT_REVIEW`
- **固定项目定位**：Privacy-Preserving and Verifiable Authorization for Multi-Agent IAM Systems。
- **性质**：纯协议设计修订；只新增本文档一份；不修改源码、测试、既有规范或审查报告；本轮不运行任何代码测试。
- **上游对象**：`docs/research/IAM-R-A2-UNIFIED-EXECUTOR-CONFIG-TRUST-SPEC-R3.2.4.md`（BASE `335cfc31d0b9f127d7d474f910e642215da07f6e` 中 Blob `178e156903b7eb4b78f0c6ddfc8a7b7c27f0ca93`，983 行）。R3.2.4 的整体结构保留；本轮只修六项独立审查问题。
- **仓库与分支**：`kaikai-cao/online-agent-budget-lab` / `p2-5-1-c-2-b2-3-1-b1-4-6-c2-c1-r1-r2-virgin-digest-binding`。
- **BASE**：`335cfc31d0b9f127d7d474f910e642215da07f6e`；本文件 commit parent 必须等于该值。
- **历史源码审计基线**：`305a7d6624f73003fdfb3aac2a8ed037ad9a3a6a`（下称 `305a7d6`）。本文件所有 `SRC` 事实均由 `git show 305a7d6:<path>` 本轮实际读取；**未用当前 HEAD 替代**。
- **证据等级**：`SRC`（固定基线源码事实）/ `ARCH`（协议设计与逻辑推论）/ `TEST`（测试源码断言存在）/ `TEST-RUN`（实际运行结果，**本轮无**）/ `UNKNOWN`（缺证据）/ `TODO`（未实现）/ `DEPLOY-UNKNOWN`（生产或外部系统未验证）。

> **边界声明**：本文件是设计协议修订，不是实现、不是形式化证明、不是审查通过、不是生产部署就绪。**不**解除 H1′/H2 `DESIGN_HOLD`；**不**改变 `P6-B2 = NOT_ESTABLISHED`、`P6-C = NOT_ESTABLISHED`、`P3 = NOT_ESTABLISHED`、`P3′ = DESIGN_CANDIDATE`；**不**提供 exactly-once；**不**进入 R3.2.6 或源码实现。

---

## 1. 文档状态与范围

### 1.1 本轮唯一修订对象

| # | 独立审查问题 | 本轮修复位置 |
|---|---|---|
| H1 | RESULT 中断矩阵必须严格对应固定历史源码的真实调用顺序 | §3（真实时序）+ §4（矩阵） |
| H2 | 区分配置 Commit Journal 的 IAM2 物理帧故障与业务 Journal 的 SQLite 事务故障 | §1.3 术语表 + §5 |
| H3 | 闭合 Writer 外层签名与 Witness 内层签名的双签名模型 | §6 |
| H4 | 修正 `joint_decision_digest` 被直接要求验签的类型错误，定义完整签名决定对象 | §7 |
| H5 | 统一状态枚举、状态图和状态转换表（任务包称“七状态”，实际为 8 个候选状态，不得漏掉 `CURRENT_REVOKED`） | §8 |
| H6 | 修正域分离常量字节长度 | §10 |

### 1.2 保持不变的上游结论

- R3.2.4 的单向摘要链、帧头布局、`record_length = 193 + payload_length`、`MAX_RECORD_LEN = 1048576`、类型分派恢复、SERVING_ADMITTED 完整绑定、Commit Point 与首副作用门控分离、P6-B2 重估、H1′ fail closed、side_effect_evidence 信任模型、C7-A/C9/P3/P3′ 结论全部保留；本轮只在必要处补精确定义与交叉引用。
- R3.2.4 的 `P6-B2 = NOT_ESTABLISHED` 与 `P6-C = NOT_ESTABLISHED` 是固定前提，**不得**在矩阵中重新暗示自动 redispatch 安全。

### 1.3 存储术语表（全文强制，禁止无限定 “Journal”）

| 术语 | 缩写 | 物理形态 | 内容 | 事务边界 |
|---|---|---|---|---|
| **Configuration Commit Journal** | `CCJ` | 本规范定义的 IAM2 append-only 物理帧文件（§5.1） | COMMIT / WITNESS_ACK / SERVING_ADMITTED 帧 | 单 Writer 临界区；帧级 `record_digest`/`commit_marker`；`TAIL_PARTIAL` 只属于此处 |
| **Business Execution Journal** | `BEJ` | 固定基线 `AuthorityJournal` 的 SQLite 数据库 | `journal_entries` + `journal_checkpoints` | 同库同事务 `BEGIN IMMEDIATE`；append 时 entry 与 checkpoint 一起 COMMIT（`SRC` S25） |
| **Idempotency Store** | `IS` | 独立 SQLite 数据库（`IdempotencyStore`） | `(operation_id, phase) → payload_digest/seq/entry_digest` 快索引 | `authoritative_write()` 的 `BEGIN IMMEDIATE`；与 BEJ **无**跨库原子（`SRC` S26） |
| **ExecutionStore** | `ES` | SQLite 数据库（`ExecutionStore`） | `executions` 完成行 | `write_transaction()` 的 `BEGIN IMMEDIATE` 覆盖决策→dispatch→RESULT→本地 COMMIT（`SRC` S22） |
| **E1CLocalState** | `ECLS` | 与 ES **同一 SQLite 文件**中的 `e1c_status` / `e1c_meta` 表 | 每 operation 结果/回执与全局同步游标 | 初始化强制 `state.path == store.path`，否则 `A1_DB_MISMATCH` fail closed（`SRC` S21）；读写使用调用方传入的 ES 连接，故与 ES 同事务 |

**写作纪律**：本文件中 “Journal RESULT” 一律指 `BEJ RESULT`；“Journal 幂等索引” 一律指 `IS`；“尾部残缺 / commit_marker / record_length” 只指 `CCJ`。四种存储不得互换、不得合并成单一“Journal”。

---

## 2. R3.2.4 六项问题的独立复核

| 问题 | 复核结论 | 依据 |
|---|---|---|
| H1 RESULT 顺序 | **成立**：R3.2.4 §9.1 把 dedup `SELECT` 放在步骤 2（INTENT 检查之前）；固定源码中它实际位于 `execute_once` 内、INTENT append 与 E1 门控之后、dispatch 之前 | `305a7d6:execution_store.py:93,116-129`；`journal_backed_executor.py:1124-1159`；`executor.py:391-400` |
| H2 双 Journal | **成立**：R3.2.4 §2.2 只说“双存储 + 外部系统”，未区分 `CCJ` 物理帧与 `BEJ`/`IS` SQLite；§15.1 的 `TAIL_PARTIAL` 概念若被套到 BEJ 会产生错误裁决 | `journal.py:279-370`；`journal_idempotency.py:1-22,75-122` |
| H3 双签名 | **成立**：R3.2.4 §5.2 写“WITNESS_ACK 帧外层由 Writer 封装”，但未定义 Writer 帧签名的覆盖、算法、验签顺序与信任来源；内层 Witness 签名与被签字段未闭合 | R3.2.4 §4.1.2/§5.2；本文件 §6 |
| H4 digest 验签 | **成立**：R3.2.4 §4.3.1 步 7 写“`joint_decision_digest` 用决定者公钥验签通过”，把摘要当验签对象；且未定义 JointDecision 对象本身 | R3.2.4 §4.1.1/§4.3.1；`canonical.py:80-84` 实为 `verify(key, sig, canonical_json_bytes(payload))`，不是对 digest 验签 |
| H5 状态数 | **成立**：R3.2.4 §6.3 称“7 状态”，图中却未按枚举列出 `CURRENT_REVOKED`，且 `CONFIG_COMMITTED` 与 `SERVING_NOT_ADMITTED` 的关系需显式化 | R3.2.4 §6.3/§6.4；本文件 §8 |
| H6 字节长度 | **成立**：R3.2.4 §5.3 中 `DOMAIN_RECORD` 的十六进制实为 15 字节却写 16；`DOMAIN_SIGNATURE` 实为 12 字节却写 13 | 本文件 §10 用脚本逐字节复算 |

---

## 3. 固定源码证据与真实调用时序

### 3.1 本轮实读 `SRC` 事实（全部来自 `305a7d6`）

| # | 位置 | 事实 | 等级 |
|---|---|---|---|
| S21 | `journal_backed_executor.py:664-699` | `JournalBackedExecutor.__init__` 要求 `E1CLocalState.path == ExecutionStore.path`（否则 `A1_DB_MISMATCH`）；默认用 `E1CLocalState(store_path)`。**ECLS 与 ES 同库同事务**；类注释 `:100` 的 “separate DB” 已被初始化强制覆盖 | `SRC` |
| S22 | `execution_store.py:54-76` | `write_transaction()`：`BEGIN IMMEDIATE` 在 dedup / BEJ 查询 / INTENT append / dispatch / RESULT / ECLS 写入之前获取，`commit()`/`rollback()` 后才释放；docstring 明确“no cross-store atomicity”且“never G1b” | `SRC` |
| S23 | `journal_backed_executor.py:1021-1052` | `execute_with_journal` 顶层：先 `derive_request_identity` 三项核对；再进入 `write_transaction`；`(0)` `verify_integrity`；`(1)` `get_sync` + `judge_g2_state`（DIVERGED/ROLLBACK 拒绝；BEHIND 则 `_replay_behind`） | `SRC` |
| S24 | `journal_backed_executor.py:1054-1103` | `(2)` **ECLS `get_status` 先于** `(3)` `BEJ get_entry(RESULT)`；若 ECLS 命中则核对 INTENT executor_id + 四字段对账后返回原 receipt；BEJ RESULT 命中则 `_reconcile_recovered_with_store` 缺行 **fail closed，不调用 `restore_completed`** | `SRC` |
| S25 | `journal.py:279-370` | `AuthorityJournal.append`：`BEGIN IMMEDIATE` → 由 signed tail 决定 seq/prev → `INSERT journal_entries` → `_make_checkpoint` + `INSERT journal_checkpoints` → `con.commit()`；同库同事务，无跨库声明 | `SRC` |
| S26 | `journal_idempotency.py:13-21,75-122` | `IdempotencyStore` 是**自己的 SQLite 文件**；`authoritative_write()` 持 `BEGIN IMMEDIATE` 覆盖 check→signed fallback→append→index put；signed `BEJ` Entry 是权威，索引丢失只可回退找回**已存在且签名有效**的 Entry | `SRC` |
| S27 | `journal_service.py:222-269` | `_append_with_idempotency`：先查 IS；命中则 `_resolve_idempotent`（须与 signed entry 的 seq/entry_digest 一致，否则 `IDEMPOTENCY_STATE`）；未命中则 `find_signed_entry` 回退；仍无才 `journal.append`；最后 `idem.put` | `SRC` |
| S28 | `execution_store.py:78-138` | `_execute_once_body` 真实顺序：`SELECT * FROM executions WHERE operation_id=?`（dedup）→ `execute()`（唯一外部 dispatch 回调）→ `make_receipt` → `before_commit(receipt)` → `INSERT INTO executions` → `commit()`（外部 con 时 `commit=False`） | `SRC` |
| S29 | `journal_backed_executor.py:1124-1179` | `(4) append_intent` 在 `(5) execute_e1` **之前**；`(5)` 内通过 `before_store_commit` 在 Receipt 签名后、ES 行 INSERT 前追加 BEJ RESULT；`(6)` 之后写 ECLS 状态/同步游标；退出 `write_transaction` 才 ES COMMIT | `SRC` |
| S30 | `executor.py:327-400,500-673` | `_dispatch_and_seal` 是 `registry.dispatch` 唯一调用点；由 one-shot `_DispatchCapability` 门控（绑定 binding_digest + budget_receipt_digest，consume 前置）；`execute_e1` 依次过 Gate 1a/1b、2、3、4、（Allocation 模式）5 后才内联构造 capability；E1 模式禁用普通 `execute` | `SRC` |
| S31 | `execution_store.py:193-223` | `restore_completed` 能力**存在**（幂等写回原 result/receipt，不重签），但 `execute_with_journal` 的两条恢复路径都明令不得调用它（S24）；能力存在 ≠ 恢复路径允许调用 | `SRC` |
| S32 | `journal.py:572-625` | `verify_integrity` 全量校验 BEJ：helper 列与 signed entry 一致、seq 连续、prev_digest 链、entry 摘要/签名、INTENT-before-RESULT、checkpoint 数量/摘要/签名头绑定 | `SRC` |
| S33 | `journal_backed_executor.py:898-1010` | `_replay_behind` 全程只读身份预检后逐条验 seq/prev/checkpoint/RESULT envelope，对每个 RESULT 调 `_reconcile_recovered_with_store`（缺行整批 fail closed），成功才推进游标；`NO dispatch` | `SRC` |
| S34 | `journal_backed_executor.py:744-868` | `_reconcile_existing_record` 与 `_reconcile_recovered_with_store` 均在同一 con 上读完整 ES 行，四字段 `operation_id/binding_digest/result/receipt` 逐项相等，缺行/缺字段/不可解析/冲突一律 fail closed | `SRC` |
| S35 | `canonical.py:13-31,80-84` | `canonical_json_bytes = json.dumps(sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode("utf-8")`；`verify_signature(key, signature_b64, payload)` 对 **payload 的 canonical bytes** 验签，**不是**对 digest 验签 | `SRC` |

> 上游 R3.2.4 §2.3 的 S1–S20 作为引用保留；本文件不把它们重复计为本轮实读证据。凡本文件出现 `SRC`，均指上表 S21–S35。

### 3.2 真实顶层调用时序（H1 核心）

**入口**：`execute_with_journal(..., operation_id, binding_digest, dispatch_args)`，基线 `305a7d6`。下表严格区分**顶层顺序**与**嵌套函数内部顺序**；`W` 为可崩溃窗口编号，供 §4 矩阵引用。

| 序 | 函数 / 文件 | 具体动作 | 所属事务 / 存储 | 崩溃窗口 | 可观测持久状态（崩溃后） |
|---|---|---|---|---|---|
| T1 | `execute_with_journal` / `journal_backed_executor.py:1021-1029` | `derive_request_identity` 重推 operation_id/binding_digest/binding，三项 `!=` 即 fail closed | 进程内；无任何存储事务 | — | 无新持久状态 |
| T2 | `write_transaction` / `execution_store.py:54-76` | 进入 `with`，`BEGIN IMMEDIATE` | ES/ECLS 同一 SQLite 写锁 | W1 | 无行变化；锁随进程崩溃释放 |
| T3 | `client.verify_integrity` → `journal.py:572` | 全量验 BEJ | BEJ 只读；BEJ SQLite 连接 | W2 | 只读，无写；失败抛 `E1CIntegrityFailure` |
| T4 | `_state.get_sync` / `journal_backed_executor.py:1042` | 读本地同步游标 | ECLS（在 ES con 上） | W3 | 只读 |
| T5 | `judge_g2_state` / `journal_backed_executor.py:276-307` | 用 `local_seq` 查 BEJ head 与同 seq checkpoint，四态判定 | BEJ 只读；ECLS 只读 | W4 | 只读；DIVERGED/ROLLBACK 拒绝，BEHIND 触发 T5a |
| T5a | `_replay_behind` / `journal_backed_executor.py:898-1010` | 只读身份预检 → 逐条验 seq/prev/checkpoint/RESULT → 对账 → 写 ECLS 状态/游标 | BEJ 只读 + ES/ECLS 同事务写 | W5 | 仅 ECLS 写；失败整体回滚；`NO dispatch` |
| T6 | `_state.get_status` / `journal_backed_executor.py:1055` | **ECLS 查询**（先于 BEJ RESULT 查询） | ECLS（ES con） | W6 | 只读 |
| T7 | `client.get_entry(phase="RESULT")` / `journal_backed_executor.py:1078` | **BEJ RESULT 查询** | BEJ 只读 | W7 | 只读 |
| T7a | `_intent_executor_id` + `recover_result_from_entry` + `_reconcile_recovered_with_store` + `put_status`/`set_sync` / `journal_backed_executor.py:1082-1103` | T7 命中时：查 signed INTENT、核对本地 OS 身份、恢复原 receipt、与 ES 行四字段对账（缺行 fail closed）、写 ECLS、返回 | BEJ 只读 + ES/ECLS 同事务写 | W8 | ECLS 可能已写；未 COMMIT 前随 T13 回滚；**不 INSERT ES 行、不重签、不 dispatch** |
| T8 | `_precompute_journal_evidence` / `journal_backed_executor.py:1105-1122` | 预计算 Allocation 证据快照并做 detached pending | 进程内 | — | 无持久写 |
| T9 | `client.append_intent` → `_append_intent` → `_append_with_idempotency` / `journal_backed_executor.py:1124-1131` | 追加 INTENT（内部见 §3.3 N1–N6） | **IS 事务** + **BEJ 事务**（两个独立 SQLite） | W9–W12 | BEJ 可能有 signed INTENT；IS 索引可能缺失（由 signed fallback 找回） |
| T10 | `_require_local_identity` / `journal_backed_executor.py:1134-1136` | 用新 INTENT 的 signed executor_id 核对本地 OS 身份 | 进程内 + BEJ 只读 | — | 无新写 |
| T11 | `executor.execute_e1` / `executor.py:500-673` | Gate 1a/1b → 2 → 3 → 4 →（Allocation）5；全部通过后**内联**构造 one-shot capability | 进程内；无存储写 | W13 | 无新持久写（BEJ INTENT 已在 T9） |
| T12 | `_dispatch_and_seal` → `store.execute_once` / `executor.py:327-400`，`execution_store.py:78-138` | 内部顺序见 §3.3 N7–N12；外部 dispatch 发生在这里，**不在 T9 之前** | ES con（同 T2 事务）；BEJ RESULT 写（独立事务）；外部业务系统 | W14–W19 | BEJ RESULT 可能完整；ES 行可能未 INSERT/未 COMMIT；外部副作用可能已发生 |
| T13 | `get_head` + `put_status` + `set_sync` / `journal_backed_executor.py:1167-1178` | 读 BEJ head，写 ECLS 状态与同步游标 | BEJ 只读 + ES/ECLS（同 T2 事务） | W20 | ECLS 写未 COMMIT，随 T2 回滚 |
| T14 | 退出 `write_transaction` / `execution_store.py:73-74` | `con.commit()` 提交 ES/ECLS 同一 SQLite 事务，随后 `con.close()` | ES/ECLS | W21 | 完成行 + ECLS 状态 + 游标同时可见 |
| T15 | 返回 receipt_dict / `journal_backed_executor.py:1179` | 响应返回调用方 | 进程内 | W22 | 全部持久状态已 COMMIT，仅响应丢失 |

**顺序铁律（纠正 R3.2.4 §9.1）**：ES dedup `SELECT` 不在 T3/T4 之前，而在 **T12/N7**（INTENT append T9 与 E1 门控 T11 之后、外部 dispatch T12/N8 之前）。任何把 dedup 提到 INTENT 之前的矩阵均不成立。

### 3.3 嵌套函数内部顺序

**N1–N6：`append_intent` / `append_result` 共用路径（`journal_service.py:222-269` + `journal.py:279-370`）**

> 下表窗口号以 **INTENT 路径**（T9）标注：N1→W9、N3→W10、N4→W11、N5/N6→W12。同一内部顺序用于 **RESULT 路径**（T12/N10）时，分别对应 **N1–N3→W17、N4（BEJ COMMIT）→W18a、N5–N6（IS COMMIT）→W18b**；两个路径的跨库边界完全相同。

| 序 | 动作 | 存储 | 窗口 | 说明 |
|---|---|---|---|---|
| N1 | `idem.authoritative_write()` → `BEGIN IMMEDIATE` | IS | W9 | 只锁 IS 文件 |
| N2 | `idem.get(op, phase)` | IS | — | 命中且一致 → `_resolve_idempotent` 返回 signed Entry |
| N3 | `find_signed_entry(op, phase)`（N2 未命中时） | BEJ 只读，逐条 `_verify_entry` | W10 | 只能找回**已存在且签名有效**的 Entry；不能创造 RESULT |
| N4 | `journal.append(...)` → `BEGIN IMMEDIATE` → signed tail → `INSERT journal_entries` → `INSERT journal_checkpoints` → `con.commit()` | BEJ 独立事务 | W11 | entry 与 checkpoint 同库同事务；与 IS 无跨库原子 |
| N5 | `idem.put(...)` | IS（N1 事务内） | W12 | `INSERT OR REPLACE`；IS COMMIT 在 N6 |
| N6 | 退出 `authoritative_write()` → IS `commit()` | IS | W12 | 若 W12 崩溃：BEJ 已提交、IS 索引丢失 → 下次由 N3 找回 |

**N7–N12：`execute_once` 内部（`execution_store.py:78-138`）**

| 序 | 动作 | 存储 | 窗口 |
|---|---|---|---|
| N7 | `SELECT * FROM executions WHERE operation_id=?`（dedup） | ES（T2 con） | W14 |
| N8 | `result = execute()` → `registry.dispatch(...)`（外部副作用） | 外部业务系统 | W15 |
| N9 | `make_receipt(...)` 生成签名 Receipt | 进程内 | W16 |
| N10 | `before_commit(receipt)` → `_append_result_hook` → N1–N6（`phase="RESULT"`） | IS + BEJ | W17–W18b |
| N11 | `INSERT INTO executions(...)` | ES（T2 con，未 COMMIT） | W19 |
| N12 | 返回到 `_dispatch_and_seal`；因 `con` 外部提供，`execute_once` **不**提交；提交在 T14 | ES（T2 con） | W20–W21 |

### 3.4 不可从源码确定的细节（明确 `UNKNOWN`）

- 外部业务系统是否产生副作用、是否幂等、是否可查询：`UNKNOWN` / `DEPLOY-UNKNOWN`（`S16` 上游事实；本轮未实读其实现）。
- SQLite 在 OS 崩溃/断电后的物理文件字节与 WAL 残留：`UNKNOWN`；本文件只使用“正常事务回滚语义”，不推断掉电物理结果。
- `CCJ` 的 Writer Windows 锁/fencing/flush 实现：`TODO` / `DEPLOY-UNKNOWN`。
- 生产装配点（信任根、Writer、Witness、JointDecision 决定者密钥的安装）：`SRC` 上游 `PRODUCTION_WIRING_ABSENT`；本轮未新增装配点。

---

## 4. RESULT 中断矩阵（H1）

### 4.1 四类持久视图与三条铁律

| 视图 | 含义 | 可信边界 |
|---|---|---|
| C 外部业务系统 | 是否已有外部效果、可否查询、有无外部回执 | 全部 `DEPLOY-UNKNOWN`；本机不可证 |
| A `BEJ` | INTENT/RESULT signed Entry、seq/prev/checkpoint 完整性 | signed 记录器，不是执行真相（上游 S9） |
| I `IS` | `(operation_id, phase)` 快索引 | 快索引；与 BEJ 无跨库原子（S26/S27） |
| B `ES` + `ECLS` | `executions` 行、`e1c_status`/`e1c_meta`、四字段对账 | 同库同连接同事务（S21/S22）；无 IN_PROGRESS 行 |
| D 进程内 | capability `consumed`、pending context、Receipt 内存对象 | 崩溃即丢失，**不是持久证据** |

**铁律**：① `BEJ RESULT` 已提交 **不代表** `ES` 已提交（N10 在 N11/T14 之前）；② `ES` 无行 **不代表**外部 dispatch 未发生（N8 在 N11 之前）；③ `IS` 索引缺失 **不代表** BEJ 无 Entry，fallback 只能找回已存在且有效的 Entry；④ `Receipt` 已生成 **不代表** BEJ RESULT 已提交；⑤ `P6-B2 = NOT_ESTABLISHED` 固定，矩阵中任何“继续 dispatch”均为**当前源码行为**而非允许动作。

### 4.2 15 场景矩阵

每行列：外部业务（C）/ `BEJ`（A）/ `IS` / `ES`+`ECLS`（B）/ 进程（D）/ 恢复允许 / 恢复禁止 / 证据等级。窗口号对应 §3.2–§3.3。

| # | 场景（窗口） | C 外部业务 | A `BEJ` | `IS` | B `ES`+`ECLS` | D 进程 | 恢复允许 | 恢复禁止 | 证据等级 |
|---|---|---|---|---|---|---|---|---|---|
| 1 | INTENT 查询前崩溃（W2–W7） | 未发生（本机不可证） | 无新 Entry；完整性只读 | 无新索引 | 无新行/无新游标 | 消失 | 重新走 T1–T7，按 §8 状态重建 | 假定已 dispatch | `SRC`+`ARCH` |
| 2 | INTENT 追加前崩溃（W9） | 未发生 | 无 INTENT | IS 事务未提交；正常回滚后无索引 | 无行 | 消失 | 重新 append INTENT（重新 N1–N6） | 假定 INTENT 已存在；跳过身份核对 | `SRC`+`ARCH`；掉电物理 `UNKNOWN` |
| 3 | INTENT SQLite 事务提交前崩溃（W11/W12） | 未发生 | `journal.append` 已 COMMIT 时有 signed INTENT；W11 前崩溃则无 | W12 崩溃时索引丢失；W11 前两者皆无 | 无行 | 消失 | N3 signed fallback 找回 INTENT 并补索引（当 BEJ 已有） | 创造不存在的 Entry；跳过 `_resolve_idempotent` 一致性检查 | `SRC`+`ARCH`；BEJ/IS 跨库顺序 `SRC`，掉电 `UNKNOWN` |
| 4 | INTENT 已提交、dispatch 前崩溃（W13） | 未发生（本机不可证） | signed INTENT，无 RESULT | 索引可能已在或由 N3 找回 | 无行，无 ECLS 状态 | 消失 | 进入 §8 `EXECUTION_OUTCOME_UNKNOWN`；外部证据可用时受控恢复 | **自动 redispatch**（S19/S29 显示当前源码会继续 T11→T12；`P6-B2 NOT_ESTABLISHED`）；生成新 operation_id | `SRC`（行为）+`ARCH`（裁决） |
| 5 | dispatch 已产生外部效果、Receipt 生成前崩溃（W15） | 已发生或未知（外部能力 `DEPLOY-UNKNOWN`） | signed INTENT，无 RESULT | 同 #4 | 无行 | capability 已 `consumed` 但进程消失 | 保留 INTENT；外部查询/人工核查；状态 `OUTCOME_UNKNOWN` | 自动生成 Receipt；重签；redispatch | `SRC`+`DEPLOY-UNKNOWN` |
| 6 | Receipt 已生成、RESULT 追加前崩溃（W16） | 已发生（可能） | signed INTENT，无 RESULT | 同 #4 | 无行 | 消失 | 同 #5 | 把内存 Receipt 当已提交 RESULT；redispatch | `SRC`+`ARCH` |
| 7 | RESULT SQLite 事务提交前崩溃（W17–W18a/W18b） | 已发生（可能） | W18a 前：无 RESULT；W18a 后：BEJ 子事务已 COMMIT 则完整 RESULT，IS 索引可能丢失（W18b） | 可能缺失，由 N3 找回已存在 Entry | 无行 | 消失 | 若 BEJ RESULT 完整：恢复原 Receipt 但 **H1′ fail closed，不自动 INSERT ES 行**（S24/S34）；否则按 #5 | 把半截索引当有效 RESULT；redispatch；自动 INSERT；re-sign | `SRC`+`ARCH`；BEJ/IS 崩溃点 `SRC`，掉电物理 `UNKNOWN` |
| 8 | RESULT 已提交、ES INSERT 前崩溃（W19 前） | 已发生（Saga window） | INTENT + signed RESULT（完整） | 索引可能在或由 N3 找回 | 无 `executions` 行；ECLS 无状态 | 消失 | 返回原 Receipt 前必须 `_reconcile_recovered_with_store`；缺行 → fail closed ∈ `RECOVERY_REQUIRED`/`OUTCOME_UNKNOWN` | 调用 `restore_completed` 自动补行（S31 能力存在但恢复路径禁用）；dispatch；re-sign；推进 cursor | `SRC`+`ARCH` |
| 9 | ES INSERT 后、COMMIT 前崩溃（W19–W20） | 已发生 | INTENT + signed RESULT | 索引完整或可回退找回 | 逻辑上无行（正常事务回滚）；ECLS 写同回滚；WAL 物理残留 `UNKNOWN` | 消失 | 同 #8；以回滚后的**逻辑状态**裁决 | 假定未 COMMIT=未执行；假定有行已提交；redispatch | `SRC`（事务边界）+`ARCH`（裁决）+`UNKNOWN`（物理） |
| 10 | ES COMMIT 后、响应返回前崩溃（W21–W22） | 已发生 | INTENT + signed RESULT | 索引完整 | 完成行 + ECLS 状态/游标都已提交 | 消失，响应丢失 | T6 ECLS 命中 → `_reconcile_existing_record` 四字段一致 → 返回**原** Receipt | re-sign；re-dispatch；生成新 operation_id | `SRC`+`ARCH` |
| 11 | `BEJ RESULT` 完整但 `ES` 无行 | 已发生 | INTENT + signed RESULT | 索引可能缺失 | 无行（H1′ 场景） | 消失 | 恢复原 Receipt 作为证据；保持 `OUTCOME_UNKNOWN`/`RECOVERY_REQUIRED`，等外部证据或人工受控 | 自动 INSERT（含 `restore_completed`）；自动推进 cursor；假定外部未执行 | `SRC`+`ARCH` |
| 12 | `ES` 有行但 `BEJ RESULT` 缺失 | 已发生（可能；Upstream D10.1 双事务历史见 `execution_store.py:101-110`） | 仅 INTENT 或无 Entry | 索引可能仅 INTENT | 完成行存在；ECLS 状态**可能不存在** | 消失 | 若 ECLS 命中且四字段一致 → 返回原 Receipt；若 ECLS 缺失 → 视作不可区分，`OUTCOME_UNKNOWN` | 假定本地有行=RESULT 存在；以新 operation_id 绕过；redispatch | `SRC`+`ARCH` |
| 13 | 同 operation_id 重试 | 取决于首次是否已 dispatch | signed INTENT/RESULT（若已写） | N2 命中并须与 signed seq/entry_digest 一致；否则 N3 回退 | ECLS/ES 命中路径见 T6/T7a | 新进程 | 幂等返回原 Entry / 原 Receipt；冲突则 `IDEMPOTENCY_CONFLICT`/`IDEMPOTENCY_STATE` fail closed | 以不同 payload 覆盖；跳过身份核对；自动择一 | `SRC`+`ARCH` |
| 14 | IS 索引与 signed `BEJ` 不一致 | 未知 | signed Entry 权威 | 索引 seq/entry_digest 与 signed 不符 | 依四字段对账结果 | 消失 | `IDEMPOTENCY_STATE` → `RECOVERY_REQUIRED`，人工核查 | 信任索引；删除/重写索引；假定未执行 | `SRC`+`ARCH` |
| 15 | SQLite 数据库损坏/不可用（BEJ / IS / ES 分别） | 未知 | BEJ 查询失败/校验失败 | IS 不可用 → N1/N2 失败 | ES 不可用 → T2 失败 | 消失 | 按存储分别 fail closed：BEJ → `E1CIntegrityFailure`→`RECOVERY_REQUIRED`；IS → `INTENT_*`/`RESULT_*` fail closed；ES → 事务无法建立，禁止 dispatch | 假定查询失败=无 RESULT/无行=未执行；redispatch；跳过 `verify_integrity` | `SRC`（失败路径）+`ARCH`（裁决）；损坏后物理状态 `UNKNOWN` |

### 4.3 特别裁决说明

- **场景 7/8/9 的共同边界**：`BEJ RESULT` 完整是“记录器已写”的证据，不是“ES 已完成”的证据；S24/S34 明确缺 ES 行时 fail closed。本轮不把 `restore_completed`（S31）写成恢复路径可用能力。
- **场景 3/4 的自动 redispatch 事实**：S23/S29 显示 `g2=="OK"`（或 BEHIND replay 追平）、ECLS 无状态、BEJ RESULT 为 None 时，流程继续 `append_intent`（N2/N3 幂等返回原 INTENT）→ T11 → T12/N8 dispatch。此行为是**当前源码事实**，不是本规范允许动作；`P6-B2 = NOT_ESTABLISHED` 不变。
- **事务未提交 ≠ 必然无持久影响**：本矩阵只对“正常 SQLite 事务回滚语义”作逻辑裁决；OS 崩溃/断电/WAL 物理残留/数据库损坏一律标 `UNKNOWN`，不据此推导执行真实性。
- **不声称外部 exactly-once**：所有“外部已发生”均为可能性判断，不是可证明事实。

---

## 5. 双 Journal 存储故障模型（H2）

### 5.1 `CCJ`（Configuration Commit Journal）故障模型

- 物理帧：`magic/version/type/header_length/record_length/sequence/previous_record_digest/payload_length` + payload + `payload_digest` + `commit_marker` + `record_digest` + 帧签名；`record_length = 193 + payload_length`，`MAX_RECORD_LEN = 1048576`（R3.2.4 §5.5 保留）。
- 故障原语：`record_length` 截断、`commit_marker` 不完整、尾部残缺 `TAIL_PARTIAL`、帧签名无效、`record_digest`/`previous_record_digest` 断链、同 sequence 分叉、同版本不同内容。
- 恢复：`parse_frames_v2` 严格切帧 → 中间损坏 fail closed → 尾部残缺一律 `RECOVERY_REQUIRED`（R3.2.4 §4.5 保留）→ 按类型分派验证 → 派生 `serving_state`。
- **不得**把 `commit_marker` 解释为原子提交或掉电持久证明（D-P1/D-P2 未证）；`TAIL_PARTIAL` 只属于 `CCJ`。

### 5.2 `BEJ`（Business Execution Journal）故障模型

- 固定源码事实：`AuthorityJournal.append` 在**同一个 SQLite 数据库**里写 `journal_entries` 与 `journal_checkpoints`，`BEGIN IMMEDIATE` 包住 seq 分配、tail 验证、两表 INSERT、`COMMIT`（S25）；`verify_integrity` 全量校验 seq/prev/signature/checkpoint/INTENT-before-RESULT（S32）。
- 故障原语：事务未提交（正常回滚→逻辑无 entry）、WAL/页损坏（`UNKNOWN`）、helper 列与 signed entry 不一致（fail closed）、checkpoint 缺失/重复（fail closed）、RESULT 先于 INTENT（fail closed）。
- **不存在** `record_length`、二进制 `commit_marker`、`TAIL_PARTIAL` 帧概念；不得用 §5.1 的裁决直接套用。

### 5.3 `IS`（Idempotency Store）故障模型

- 独立 SQLite 文件；`authoritative_write()` 的 `BEGIN IMMEDIATE` 覆盖 check → signed fallback → BEJ append → `idem.put` → IS COMMIT（S26/S27）。
- **跨库无原子**：BEJ 已 COMMIT 而 IS 索引丢失（W12）时，N3 只能找回**已存在且签名有效**的 signed Entry；BEJ 未 COMMIT 而 IS 已写不会发生（N4 在 N5 之前且共享异常回滚），但若外部破坏导致索引存在而 BEJ 无 Entry，`_resolve_idempotent` 报 `IDEMPOTENCY_STATE` fail closed（S27）。
- 单独损坏/不可用时：只影响幂等快索引与 append 路径，不改变 BEJ 中已签 Entry 的权威地位；不得把“索引无记录”解释为“业务未执行”。

### 5.4 `ES` + `ECLS` 故障模型

- `ECLS` 必须与 `ES` 同库（S21）；`write_transaction` 的 `BEGIN IMMEDIATE` 覆盖决策、dispatch、RESULT、本地行 INSERT、ECLS 写入，至一次 `COMMIT`（S22/S29）。
- `executions.state` 只有 `SUCCEEDED`/`FAILED`，无 `IN_PROGRESS` 行；行在 dispatch 完成后 INSERT（S28）。因此“无行”不能推出“未 dispatch”。
- 正常回滚语义下未提交行不可见；掉电/损坏后的物理状态 `UNKNOWN`，不作执行真实性推断。

### 5.5 四存储一致性边界汇总

| 边界 | 是否原子 | 证据 |
|---|---|---|
| `BEJ` entry ↔ `BEJ` checkpoint | 是（同库同事务） | `SRC` S25 |
| `IS` 索引 ↔ `BEJ` entry | **否**（跨库） | `SRC` S26/S27；signed fallback 只补索引 |
| `ES` 完成行 ↔ `ECLS` 状态/游标 | 是（同库同 con 同事务） | `SRC` S21/S22 |
| `ES`/`ECLS` ↔ `BEJ` RESULT | **否**（跨库，Saga window） | `SRC` S22/S29；H1′ fail closed |
| `CCJ` ↔ 任何 SQLite 存储 | **否**（不同协议对象） | `ARCH`；无源码装配点（`DEPLOY-UNKNOWN`） |

---

## 6. Writer / Witness 双签名协议（H3）

### 6.1 角色与物理写入权

| 角色 | 权限 | 禁止 |
|---|---|---|
| 单一物理 Writer | 独占 `CCJ` 物理 append 权与全局帧 `sequence` 分配权；在临界区内 `seq = tail.sequence + 1` 并 append+flush+读回校验；把 Witness Receipt 包装进 `WITNESS_ACK` 帧并对整帧签名 | 伪造/改写 Witness Receipt 字段；在锁外分配 sequence |
| Witness | 只生成独立签名的 Witness Receipt（§6.2），交给 Writer | 直接 append `CCJ` 帧；分配帧 sequence |
| Decider / 激活主体 | 生成 JointDecision 与激活确认（§7） | 以未认证字段声明签名主体身份 |

**等级**：Writer 独占与 sequence 原子分配为 `ARCH` 设计；Windows 互斥/fencing/flush 实现为 `UNKNOWN`/`TODO`；生产部署为 `DEPLOY-UNKNOWN`。**不得**把“架构上只有一个 Writer”写成已实现的 OS 级互斥保证。

### 6.2 Witness Receipt 内层签名

**对象字段（WitnessReceipt，10 个）**：

| 字段 | 类别 | 编码 | 约束 |
|---|---|---|---|
| `witness_receipt_version` | unsigned | uint8 | `1` |
| `witness_id` | unsigned | opaque UTF-8，长度前缀 uint16 BE | 1–128 字节，等于 `trust_root.witness_identity` |
| `witness_key_id` | unsigned | opaque UTF-8，长度前缀 uint16 BE | 1–128 字节，必须在信任根 Witness 密钥表且未撤销 |
| `activation_id` | unsigned | opaque UTF-8，长度前缀 uint16 BE | 1–128 字节，非空；仅 `==` 比较 |
| `activation_sequence` | unsigned | uint64 BE | 8 字节；与 COMMIT 相等 |
| `config_version` | unsigned | uint64 BE | 8 字节；与 COMMIT 相等 |
| `commit_record_digest` | unsigned | raw 32 字节 | 唯一命中某已验证 COMMIT 的 `record_digest` |
| `joint_decision_digest` | unsigned | raw 32 字节 | 等于被确认 COMMIT 的派生摘要（§7） |
| `witness_decision` | unsigned | uint8 enum | `1=WITNESS_CONFIRMED`、`2=WITNESS_DISPUTED`；其它值 fail closed |
| `witness_signature` | 签名 | Ed25519 64 字节 raw | 不进入 unsigned canonical bytes |

**canonical 编码规则（精确）**：

1. 前 9 个 unsigned 字段按**上表顺序**逐一编码为 `tag(uint8, 1..9) || length(uint32 BE, 4 字节) || value`，不得跳过、不得重排；
2. `witness_id`/`witness_key_id`/`activation_id` 的 `value` 为 UTF-8 字节，**禁止 NUL 字节**，长度 1–128；其余字段 `length` 固定：`uint8=1`、`uint64=8`、digest=32；
3. 空值规则：所有 9 个字段**必填且非空**；禁止 ABSENT/空字符串/零长度；违反 → `WITNESS_RECEIPT_FIELD_INVALID`；
4. `witness_signature = Ed25519(witness_sk, DOMAIN_WITNESS_RECEIPT || canonical_unsigned_bytes)`；
5. 验签主体只能由 `witness_key_id` 在信任根中查到的公钥确定，**不得**从 Receipt 内未认证声明推断；
6. Witness Receipt 同时绑定唯一 COMMIT（`commit_record_digest`）与具体激活决定（`joint_decision_digest` + activation 三元组），不能只签 `activation_id`。

### 6.3 Writer 外层帧签名

- `WITNESS_ACK` 物理帧由 Writer 编码；payload 含 Witness Receipt 的**原文字节**（长度前缀 + 上述 10 字段的规范化对象），以及 `external_witness_id`、`witness_counter`、`confirmed_record_digest` 等 R3.2.4 §4.1.2 已定义字段（其中配置字段仍禁止）。
- `frame_signature = Ed25519(writer_sk, DOMAIN_SIGNATURE || frame_body_without_signature)`；`frame_body_without_signature` 按帧头/payload 的固定字节序拼接，签名本身是帧尾定长字段。
- Writer 签名**不替代** Witness 内层签名；二者缺一不可。
- 恢复验证顺序（`ARCH`）：

  1. 公共帧结构/长度/摘要链验证（R3.2.4 §4.2 阶段 1–3）；
  2. 用 `trust_root.writer_key_id` 的公钥验 `frame_signature`；失败 → `WRITER_FRAME_SIGNATURE_INVALID`；
  3. 解析内嵌 Witness Receipt 原文，按 §6.2 重建 unsigned canonical bytes；用 `witness_key_id` 对应的信任根 Witness 公钥验 `witness_signature`；失败 → `WITNESS_SIGNATURE_INVALID`；
  4. 校验 `commit_record_digest` / `joint_decision_digest` / activation 三元组与被引用 COMMIT 相等；
  5. 校验 `witness_counter` 单调、无冲突；
  6. 全部通过才把该帧加入 `witnesses` 并用于 D-P3 检测能力。

- **防伪造论证**：Writer 若重写任何 Witness Receipt 字段，步骤 3 的内层签名立即失败；Writer 只能整帧接受或拒绝，不能构造“看起来像 Witness 的决定”。两套公钥信任来源（`writer_key_id` 与 `witness_key_id`）分离，任一失陷不自动授予另一方权限。

### 6.4 Writer 生命周期与 fail closed

| 要素 | 裁决 | 等级 |
|---|---|---|
| 互斥持有者 | 单 Writer 进程持有互斥锁/进程租约；锁覆盖选 tail、分配 sequence、append、flush、读回校验 | `ARCH`；OS 实现 `UNKNOWN` |
| sequence ↔ append 原子 | 同一临界区内分配与 append；锁外不得分配；恢复按全局 sequence 连续+prev 链 fail closed | `ARCH`；`CCJ` 未实现，无 `SRC` 实现证据 |
| 多 Writer 冲突 | 取锁失败即 `WRITER_CONFLICT` → `RECOVERY_REQUIRED`，不 append、不重试抢占 | `ARCH` |
| Writer 崩溃后接管 | 只有外部 fencing token（单调 epoch/租约）能证明旧 Writer 已失去写权限时，才允许新 Writer 接管 | `ARCH`；实现与部署 `DEPLOY-UNKNOWN` |
| 无 fencing token | 旧 Writer 可能仍可写 → 双写/分叉无法排除 → 相关性质（P1/P4 在 `CCJ` 上）标 `NOT_ESTABLISHED` 或 `DEPLOY-UNKNOWN` | `ARCH`/`DEPLOY-UNKNOWN` |

**禁止**：不得把“架构上只有一个 Writer”表述为已实现的 OS 级互斥；不得在缺少 fencing 证据时自动接管。

---

## 7. JointDecision 签名决定对象（H4）

### 7.1 类型错误修正

`joint_decision_digest` 是 **SHA-256 摘要**，不是签名，不是可验签对象。R3.2.4 §4.3.1 步 7“`joint_decision_digest` 用决定者公钥验签通过”在本轮作废。正确做法：定义完整 `JointDecision` 对象，对该对象的 unsigned canonical bytes 验签；摘要只用于绑定与比较。`canonical.py:80-84`（S35）也证明固定源码的 `verify_signature` 接受 payload 而非 digest。

### 7.2 JointDecision 对象字段（14 个）

| # | 字段 | 类别 | 编码 | 约束 |
|---|---|---|---|---|
| 1 | `decision_version` | unsigned | uint8 | `1` |
| 2 | `decision_id` | unsigned | opaque UTF-8，长度前缀 uint16 BE | 1–128 字节，全局唯一 |
| 3 | `activation_id` | unsigned | opaque UTF-8，长度前缀 uint16 BE | 1–128 字节；仅 `==` 比较 |
| 4 | `activation_sequence` | unsigned | uint64 BE | 与 COMMIT 相等 |
| 5 | `config_version` | unsigned | uint64 BE | 与 COMMIT 相等 |
| 6 | `service_config_digest` | unsigned | raw 32 字节 | 与 COMMIT 配置摘要元组相等 |
| 7 | `executor_config_digest` | unsigned | raw 32 字节 | 同上 |
| 8 | `manifest_digest` | unsigned | raw 32 字节 | 同上 |
| 9 | `decision_policy_id` | unsigned | opaque UTF-8，长度前缀 uint16 BE | 1–128 字节 |
| 10 | `decider_id` | unsigned | opaque UTF-8，长度前缀 uint16 BE | 1–128 字节，须属于信任根决定者集合 |
| 11 | `decider_key_id` | unsigned | opaque UTF-8，长度前缀 uint16 BE | 1–128 字节，须属于信任根决定者密钥表且未撤销 |
| 12 | `decision` | unsigned | uint8 enum | `1=ACTIVATE`、`2=REJECT`；`REJECT` 不产生 COMMIT |
| 13 | `activation_confirmation_signature` | 签名 | Ed25519 64 字节 raw | 激活主体对**完整 JointDecision（含 14）**的转签；见 §7.4 |
| 14 | `decision_signature` | 签名 | Ed25519 64 字节 raw | 决定者对 unsigned 字段 1–12 的签名 |

> 计数说明：unsigned 字段为 1–12（12 个），签名字段为 13–14（2 个），共 14 个实例。`activation_confirmation_signature` 不进入 unsigned 摘要输入，但对含 `decision_signature` 的完整对象签名，从而把决定者签名与激活主体确认绑定。

### 7.3 摘要与签名的精确定义

```
jd_unsigned_bytes = concat(
    tag(u8,i) || len(u32be) || value(field_i)   for i = 1..12
)
joint_decision_digest = SHA-256(DOMAIN_JOINT_DECISION || jd_unsigned_bytes)
decision_signature    = Ed25519(decider_sk, DOMAIN_JOINT_DECISION || jd_unsigned_bytes)
jd_full_bytes         = jd_unsigned_bytes || tag(13)||len(64)||activation_confirmation_signature
                                         || tag(14)||len(64)||decision_signature
activation_confirmation_signature = Ed25519(actor_sk, DOMAIN_SIGNATURE || jd_unsigned_bytes
                                            || tag(14)||len(64)||decision_signature)
```

**编码纪律**：字段顺序固定 1→14；长度前缀 uint32 BE；opaque 值 UTF-8 无 NUL、1–128 字节；digest 32 字节、uint8 1 字节、uint64 8 字节、Ed25519 签名 64 字节；所有 12 个 unsigned 字段**必填且非空**，禁止 ABSENT/零长度；未知字段出现即 `UNKNOWN_JOINT_DECISION_FIELD` fail closed。

### 7.4 验证算法与信任边界

1. 解析 JointDecision 全部 14 字段；字段缺失/超长/空值/未知字段 → `JOINT_DECISION_FIELD_INVALID`。
2. 由 `decider_key_id` 在信任根查决定者公钥（未撤销），验证 `decision_signature` 对 `DOMAIN_JOINT_DECISION || jd_unsigned_bytes`；失败 → `DECISION_SIGNATURE_INVALID`。**签名主体身份来自验签成功的信任根映射，不是 `decider_id` 声明**（S35 纪律）。
3. 由该 COMMIT 的激活主体 `actor_key` 验证 `activation_confirmation_signature` 对 §7.3 定义消息；失败 → `ACTIVATION_CONFIRMATION_INVALID`。
4. 重算 `joint_decision_digest` 并与 COMMIT payload 中的派生值逐字节比较；不等 → `DECISION_DIGEST_MISMATCH`。**不得**把 digest 交给任何验签函数。
5. 一致性检查：`decision == ACTIVATE`；`activation_sequence`/`config_version` 与 COMMIT 相等；`(service_config_digest, executor_config_digest, manifest_digest)` 与 COMMIT 的 `config_content_identity` 逐项相等；否则 `DECISION_CONFIG_DIGEST_MISMATCH` → `RECOVERY_REQUIRED`。
6. `activation_sequence`/`config_version` 单调性与重放检查沿用 R3.2.4 §4.2 阶段 6；整机快照回滚仍为 `UNKNOWN`（D-P3）。

### 7.5 COMMIT / Witness / SERVING_ADMITTED 的绑定

- **COMMIT 必须携带完整 JointDecision 对象**（含两签名）作为 payload 字段 `joint_decision`，`joint_decision_digest` 为其不可变派生值（§11）；不得仅携带一个无法解析的 digest。
- Witness Receipt 的 `joint_decision_digest` 必须等于被确认 COMMIT 的派生摘要（§6.2/§6.3）。
- SERVING_ADMITTED 的 `joint_decision_digest` 必须等于被引用 COMMIT 的派生摘要（R3.2.4 §4.1.3/§7.2 保留）。
- 三者任一不等 → `JOINT_DECISION_MISMATCH` → `RECOVERY_REQUIRED`；不得自动择一或忽略。

---

## 8. 统一状态机（H5）

### 8.1 唯一状态枚举（8 个）

| # | 状态 | 定义 | 类别 |
|---|---|---|---|
| S1 | `CONFIG_NOT_COMMITTED` | 无有效 COMMIT，或尚未进入当前激活生命周期 | non-terminal |
| S2 | `CONFIG_COMMITTED` | 存在经完整扫描验证的 COMMIT；**不等于**可服务 | non-terminal |
| S3 | `SERVING_NOT_ADMITTED` | COMMIT 有效但无有效 `SERVING_ADMITTED` 事件 | non-terminal |
| S4 | `SERVING_ADMITTED` | 事件绑定/顺序/签名全部通过；**不等于** `EXECUTION_READY` | non-terminal |
| S5 | `EXECUTION_READY` | 首副作用门控 §6.2（R3.2.4）的 8 条件全过，且 operation 级校验通过 | non-terminal |
| S6 | `EXECUTION_OUTCOME_UNKNOWN` | 某 operation 有 INTENT 但无可信 RESULT/外部证据；禁止自动 redispatch | non-terminal |
| S7 | `RECOVERY_REQUIRED` | 扫描/完整性/绑定/快照任一异常；普通请求路径不可绕过 | non-terminal（受控） |
| S8 | `CURRENT_REVOKED` | 当前 activation 被撤销或被新 activation 替代 | 当前生命周期内 terminal |

**优先级（高→低）**：`CURRENT_REVOKED` > `RECOVERY_REQUIRED` > `EXECUTION_OUTCOME_UNKNOWN` > `EXECUTION_READY` > `SERVING_ADMITTED` > `SERVING_NOT_ADMITTED` > `CONFIG_COMMITTED` > `CONFIG_NOT_COMMITTED`。撤销优先于不确定执行状态：撤销一旦成立，不得因重启、旧快照或 `OUTCOME_UNKNOWN` 恢复为可执行。

### 8.2 状态转换图

```
 [S1 CONFIG_NOT_COMMITTED] --COMMIT_VALIDATED--> [S2 CONFIG_COMMITTED]
        ^                                            |  \
        | NEW_ACTIVATION_LIFECYCLE                    |   \ NO_SERVING_EVENT
        |                                            v    v
 [S8 CURRENT_REVOKED] <--REVOCATION-- (S1..S7)   [S4 SERVING_ADMITTED] <--ADMISSION_VALIDATED-- [S3 SERVING_NOT_ADMITTED]
        |                                            |
        |                                            | ADMISSION_GATE_PASSED
        |                                            v
        |                                     [S5 EXECUTION_READY] <--EXTERNAL_EVIDENCE_RESOLVED-- [S6 EXECUTION_OUTCOME_UNKNOWN]
        |                                            |  \                         /
        |                                            |   \ OUTCOME_INDISTINGUISHABLE
        |                                            v    v
        +------------------------------- (S1..S7) --> [S7 RECOVERY_REQUIRED] --FULL_SCAN_OK--> [S2]
```

`CONFIG_COMMITTED` **不自动**等于 `SERVING_ADMITTED`；`SERVING_ADMITTED` **不自动**等于 `EXECUTION_READY`；`EXECUTION_OUTCOME_UNKNOWN` **不自动**重新执行；`RECOVERY_REQUIRED` **不能**被普通请求绕过。

### 8.3 完整转换表（22 行；每行一个具体 source）

| # | source | event | guard | durable evidence | target | allowed actions | forbidden actions |
|---|---|---|---|---|---|---|---|
| 1 | S1 | `COMMIT_VALIDATED` | R3.2.4 §4.2 阶段 1–7 全过；无撤销；JointDecision §7 验证通过 | `CCJ` signed COMMIT + JointDecision | S2 | 派生 serving 判定 | dispatch；假定执行成功 |
| 2 | S1 | `SCAN_INTEGRITY_FAILURE` | 帧损坏/分叉/签名失败/尾部残缺 | 失败码 | S7 | 受控恢复 | 继续服务 |
| 3 | S1 | `REVOCATION` | 信任根撤销或新 activation 已生效 | 撤销证据（决定者签名） | S8 | 拒绝 | 自动激活旧配置 |
| 4 | S2 | `NO_SERVING_EVENT` | 无有效 type 3 事件 | 仅 COMMIT | S3 | 等待准入 | 首副作用；事后追认 |
| 5 | S2 | `ADMISSION_VALIDATED` | R3.2.4 §4.3.3/§7.2 全部绑定、顺序、签名通过 | `CCJ` type 3 帧 | S4 | 进入门控 | 直接 dispatch |
| 6 | S2 | `ADMISSION_CONFLICT` | 同 COMMIT 多事件/绑定不一致/事件先于 COMMIT | 冲突帧 | S7 | 人工核查 | 自动择一 |
| 7 | S2 | `REVOCATION` | 当前 activation 撤销 | 撤销证据 | S8 | 拒绝 | 恢复可执行 |
| 8 | S3 | `ADMISSION_VALIDATED` | 同 #5 | type 3 帧 | S4 | 进入门控 | 首副作用直到门控通过 |
| 9 | S3 | `SNAPSHOT_CONSISTENCY_UNKNOWN` | 无法证明 end_offset 未被写入/回滚 | 快照判定失败 | S7 | 受控恢复 | 服务 |
| 10 | S3 | `REVOCATION` | 同 #7 | 撤销证据 | S8 | 拒绝 | 恢复可执行 |
| 11 | S4 | `ADMISSION_GATE_PASSED` | R3.2.4 §6.2 条件 1–8 全过 + operation 校验 | `CCJ` COMMIT+事件 + 门控输入一致 | S5 | 该 operation 首副作用（一次） | 重签；绕过门控 |
| 12 | S4 | `ADMISSION_BINDING_MISMATCH` | 恢复中发现 digest 与 COMMIT 不等 | 冲突帧 | S7 | 人工核查 | 服务 |
| 13 | S4 | `REVOCATION` | 同 #7 | 撤销证据 | S8 | 拒绝 | 恢复可执行 |
| 14 | S5 | `OPERATION_COMPLETED_VERIFIED` | `BEJ RESULT` 与 `ES` 行四字段一致（S34） | signed RESULT + ES 行 | S5 | 返回原 Receipt | re-sign；re-dispatch |
| 15 | S5 | `OUTCOME_INDISTINGUISHABLE` | INTENT 存在但无可信 RESULT/外部证据；或 ES 无行 | signed INTENT；RESULT 缺失 | S6 | 外部查询/人工受控；保留原 operation_id | 自动 redispatch；新 operation_id |
| 16 | S5 | `LOCAL_STATE_DIVERGED` | G2 DIVERGED/ROLLBACK_SUSPECTED；完整性失败（S23/S32） | checkpoint/完整性失败证据 | S7 | 受控恢复 | dispatch |
| 17 | S5 | `REVOCATION` | 同 #7 | 撤销证据 | S8 | 拒绝 | 继续执行 |
| 18 | S6 | `EXTERNAL_EVIDENCE_RESOLVED` | 可信未执行证据或人工双签 + 外部确认（`DEPLOY-UNKNOWN`/`TODO`） | 外部签名回执/审计记录 | S5 | 原 operation 受控执行 | 自动生成新 operation_id |
| 19 | S6 | `RESOLUTION_INCONCLUSIVE` | 证据不足 | 保留原证据 | S6 | 继续保持 | 放行；re-sign |
| 20 | S6 | `REVOCATION` | 同 #7；撤销优先于 OUTCOME_UNKNOWN | 撤销证据 | S8 | 拒绝并保留证据 | 恢复可执行 |
| 21 | S7 | `FULL_SCAN_OK` | R3.2.4 §4.2 完整重扫通过且未撤销 | valid prefix + 重派生 serving | S2 | 重新派生 serving_state | 直接跳到 S5 |
| 22 | S8 | `NEW_ACTIVATION_LIFECYCLE` | 管理员显式新决定，新 `activation_id`，旧撤销完成 | 新 signed COMMIT（新生命周期） | S1 | 进入新配置流程 | 复用旧 activation 授权 |

### 8.4 初始、终态与重启重建

- **初始状态**：`CONFIG_NOT_COMMITTED`（无有效 COMMIT）。
- **终态**：在当前 `activation_id` 生命周期内，`CURRENT_REVOKED` 为 terminal；只能经 `NEW_ACTIVATION_LIFECYCLE` 进入新生命周期。其余状态均为 non-terminal。
- **重启恢复重建规则**（`ARCH`）：

  1. 完整扫描 `CCJ`（R3.2.4 §4.2）；任一异常 → S7；
  2. 检查最新有效 COMMIT 是否撤销 → S8；无 COMMIT → S1；
  3. 有 COMMIT 无有效 type 3 → S3；有且绑定全过 → S4；
  4. 对 `BEJ`/`ES`/`ECLS` 执行 §4 一致性判定：任一 operation 不可区分 → S6；完整性失败 → S7；
  5. 门控全过 → S5；不能可靠重建任何一步 → **fail closed 到 S7**。

- **撤销优先**：重启时若检测到撤销，直接 S8，不受 S6/S7 的既有状态影响；旧快照不得把 S8 自动恢复为可执行。

---

## 9. P1–P6 / D-P0–D-P4 性质状态表

### 9.1 安全性质（P1–P6）

| 性质 | 定义 | 证据 | 最终状态 |
|---|---|---|---|
| P1 | 已提交版本不可回退 | `ARCH`/`SRC`（R3.2.4 §14.2）；`CCJ` Writer fencing `DEPLOY-UNKNOWN` | D-P0 内 `ESTABLISHED`；D-P1+ `NOT_ESTABLISHED`；`CCJ` 写者接管 `NOT_ESTABLISHED`（无 fencing） |
| P2 | 实际配置绑定共同决定 | `ARCH`（§7 JointDecision + 摘要元组） | `ESTABLISHED_UNDER_ASSUMPTIONS` |
| P3 | 原始强实时双端 ACTIVE | `ARCH` | `NOT_ESTABLISHED` |
| P3′ | 租约内有界陈旧性 | `ARCH` | `DESIGN_CANDIDATE` |
| P4 | 激活决定不可重放 | `ARCH`（§7 decision_id/sequence + 签名） | 协议层 `ESTABLISHED`；整机回滚 `UNKNOWN` |
| P5 | 未知密钥或版本 fail closed | `ARCH`/`SRC`（R3.2.4 §14.2） | 协议层 `ESTABLISHED`；实现 `TODO` |
| P6-A | 本地 `(operation_id, phase)` 幂等 | `SRC` S26/S27 | `ESTABLISHED_UNDER_ASSUMPTIONS` |
| P6-B1 | `BEJ` replay 不 dispatch | `SRC` S33 | `ESTABLISHED_UNDER_ASSUMPTIONS` |
| P6-B2 | `OUTCOME_UNKNOWN` 不自动 redispatch | `SRC` S23/S29 反证：当前会继续 T11→T12 | **`NOT_ESTABLISHED`（固定前提）** |
| P6-B3 | 有可信未执行证据后受控执行 | `DEPLOY-UNKNOWN`/`TODO` | `NOT_ESTABLISHED` |
| P6-C | 外部副作用 exactly-once | `DEPLOY-UNKNOWN`；上游 S9 否认本机证明 | **`NOT_ESTABLISHED`（`EXACTLY_ONCE_NOT_ESTABLISHED`）** |
| P6-D | Receipt 与本地 `BEJ` 记录一致 | `SRC` S34（限本地） | `ESTABLISHED_UNDER_ASSUMPTIONS`；外部真实结果未证 |

### 9.2 持久性故障模型（D-P0–D-P4）

| 编号 | 故障模型 | 保证 | 不保证 | 状态 |
|---|---|---|---|---|
| D-P0 | 进程崩溃 | 正常事务回滚语义；`CCJ` 已 flush 完整帧可读（设计假设） | 内存未落盘态；半帧；OS 级 flush 契约 | `ESTABLISHED`（`ARCH` 设计模型内） |
| D-P1 | OS 崩溃 | 预期已 flush 内容保留（未实测） | 目录项持久化、WAL 物理结果 | `UNKNOWN` |
| D-P2 | 突然断电 | 无实测保证 | 一般本地写入掉电持久 | `NOT_ESTABLISHED` |
| D-P3 | 快照/管理员回滚 | 本机无保证；Witness 可检测（若部署） | 曾服务痕迹不可回退 | `NOT_ESTABLISHED`；Witness `DEPLOY-UNKNOWN` |
| D-P4 | 见证失效/冲突 | 见证可信时可检出 D-P3 | 见证失陷/分区 | `DEPLOY-UNKNOWN`/`NOT_ESTABLISHED` |

### 9.3 不得推导清单

- P6-A ⇏ P6-C；P6-B1 ⇏ P6-B2；P6-B2 的策略定义 ⇏ 源码已实现全局门控；P6-B2 ⇏ P6-B3；
- `BEJ RESULT` 签名有效 ⇏ 外部执行真实；`BEJ` 完整 ⇏ `ES` 已提交；`ES` 行存在 ⇏ `BEJ RESULT` 存在；`IS` 索引缺失 ⇏ 无 signed Entry；
- `CCJ` Commit Point ⇏ 服务准入 ⇏ 首副作用成立；`WITNESS_ACK` 存在 ⇏ D-P3 已防御（依赖 Witness 部署）；
- `ARCH` 设计 ⇏ `SRC` 实现；`TEST` 断言存在 ⇏ `TEST-RUN`；D-P0 设计推论 ⇏ 系统已具备持久化能力。

---

## 10. 域分离常量表（H6）

### 10.1 精确字节（由脚本逐字节复算，禁止手工猜测）

| 常量 | ASCII 可见表示（含末尾 NUL） | 十六进制（空格分隔） | 实际字节数 | R3.2.4 声称 | 使用位置 | 版本规则 |
|---|---|---|---|---|---|---|
| `DOMAIN_PAYLOAD` | `IAM2-PAYLOAD-v1\0` | `49 41 4D 32 2D 50 41 59 4C 4F 41 44 2D 76 31 00` | **16** | 16（正确） | `payload_digest = SHA256(DOMAIN_PAYLOAD || payload_bytes)` | v1 固定；升级需新常量并双版本并存 |
| `DOMAIN_RECORD` | `IAM2-RECORD-v1\0` | `49 41 4D 32 2D 52 45 43 4F 52 44 2D 76 31 00` | **15** | 16（**错误，本轮修正**） | `record_digest = SHA256(DOMAIN_RECORD || record_core)` | v1 固定；同上 |
| `DOMAIN_SIGNATURE` | `IAM2-SIG-v1\0` | `49 41 4D 32 2D 53 49 47 2D 76 31 00` | **12** | 13（**错误，本轮修正**） | `frame_signature`/`signature = Ed25519(key, DOMAIN_SIGNATURE || message)`；激活确认同前缀 | v1 固定；同上 |
| `DOMAIN_WITNESS_RECEIPT` | `IAM2-WITNESS-RECEIPT-v1\0` | `49 41 4D 32 2D 57 49 54 4E 45 53 53 2D 52 45 43 45 49 50 54 2D 76 31 00` | **24** | 未定义（新增） | Witness Receipt 内层签名（§6.2） | v1 固定；同上 |
| `DOMAIN_JOINT_DECISION` | `IAM2-JOINT-DECISION-v1\0` | `49 41 4D 32 2D 4A 4F 49 4E 54 2D 44 45 43 49 53 49 4F 4E 2D 76 31 00` | **23** | 未定义（新增） | `joint_decision_digest` 与 `decision_signature`（§7.3） | v1 固定；同上 |

### 10.2 拼接与终止规则

1. 每个常量由**纯 ASCII 可见字符 + 单个 `0x00`** 组成；禁止 UTF-8 可变长编码、禁止用字符串常量隐式编码、禁止省略或重复 NUL；
2. 常量作为对应哈希/签名输入的**第一段固定字节**，直接前置拼接，不加额外长度前缀；
3. 五个常量两两不同且无前缀包含关系（逐一比对：长度 16/15/12/24/23，字符串主体互异）；
4. 版本升级必须定义新字节值（v2 常量），旧常量继续用于验证旧对象；不得“原地改字节”；
5. 任何验签输入不得把摘要本身当 payload（§7.1/S35）；签名验证一律重建原始 canonical bytes。

---

## 11. Schema 与字段计数

### 11.1 本轮 Schema 变化

| 层级 | 变化 | 说明 |
|---|---|---|
| E3 | `joint_decision_digest` → `joint_decision`（完整对象） | digest 变为派生值（不可变，不作为独立输入字段）；COMMIT 必须携带对象（§7.5） |
| E3 | `witness_receipt` 由 bytes 改为结构化 WitnessReceipt 对象 | 帧头公式 `record_length = 193 + payload_length` 不变，payload 变长仍受 `MAX_RECORD_LEN` 约束 |
| 新增对象 | `JointDecision` 14 字段；`WitnessReceipt` 10 字段 | 内嵌于帧 payload 的独立签名对象 |
| 派生 | `serving_state`、`joint_decision_digest` | 不计入持久化输入字段 |

### 11.2 字段计数（可逐项复算）

| 类别 | 字段 | 数量 |
|---|---|---|
| E1 Trust Root 顶层 | schema, deployment_id, root_key_digest/root_cert_digest, min_base, witness_identity, algorithm_suite | 6 |
| E2 Activation State 顶层 | activation_id, activation_sequence, config_version, epoch, sequence, service_config_digest, executor_config_digest, manifest_digest, decided_by, key_id, not_before, expiry, revocation_epoch | 13 |
| E3 Commit/Witness 顶层 | commit_record_digest, commit_state, external_witness_id, witness_counter, witness_receipt, confirmed_record_digest, joint_decision, durability_level | 8 |
| **帧层持久化槽位合计** | 6 + 13 + 8 | **27** |
| E4* 事件 payload | activation_id, activation_sequence, config_version, commit_record_digest, joint_decision_digest, event_reason | 6 |
| **帧层字段实例合计** | 27 + 6 | **33** |
| 内嵌签名对象字段 | JointDecision 14（unsigned 12 + 签名 2）+ WitnessReceipt 10（unsigned 9 + 签名 1） | 24 |
| **全部持久化字段实例（槽位 + 内嵌展开）** | 33 + 24 | **57** |
| 派生（不计入） | serving_state, joint_decision_digest（两处引用实例仍按槽位计） | 0 |

> 33 为**帧层槽位实例数**，与 R3.2.4 的 33 对齐（E3 的 `joint_decision_digest` 槽位改为 `joint_decision` 对象槽位，数量不变）；57 为“槽位 + 对象展开字段”的实例总数。同一语义值（如 digest）在不同存储位置分别计实例，不重复计为不同实体。

### 11.3 与状态转换守卫的对应

- §8 转换 #1/#5/#11/#14/#21 的 guard 读取：`joint_decision`（§7 全验证）、`commit_record_digest`、`activation_id`/`activation_sequence`/`config_version`、`SERVING_ADMITTED` 六字段、`BEJ RESULT` 四字段、`ES` 行四字段；
- 任一字段缺失/类型错误/摘要不等 → 对应 `RR`/fail closed，不得降级为“近似通过”。

---

## 12. 威胁模型与信任根

- **对手能力**：OS/Administrators/SYSTEM 失陷、整机快照/管理员回滚（D-P3）、外部 Witness 失陷/分区（D-P4）、外部业务系统不可查询/不可幂等（`DEPLOY-UNKNOWN`）。
- **信任根内容**：决定者集合与密钥表、Writer 公钥 `writer_key_id`、Witness 身份与公钥表 `witness_key_id`、`min_base`、算法套件、`deployment_id`。
- **签名主体判定**：一律通过“信任根 key_id → 公钥 → 验签成功”确定；禁止从 payload 未认证声明推断（§6.2/§7.4/S35）。
- **域分离**：五个常量见 §10；跨用途重放由不同域常量阻断。
- **配置层与业务层隔离**：`CCJ` 恢复不读取 `BEJ`/`IS`/`ES` 证据；业务层恢复读取配置结果作为授权前置，但不反向写入 `CCJ`（R3.2.4 §10 保留）。
- **本地软件边界**：不抵抗任意进程内代码执行；one-shot dispatch capability 是正常 API 路径约束（S30），不是内存攻击防御。

---

## 13. 未决问题与部署未知

| # | 问题 | 等级 | 影响 |
|---|---|---|---|
| Q1 | `CCJ` 帧编码、Writer 锁、fencing token、flush/FUA、读回校验实现 | `TODO`/`UNKNOWN` | P1/P4、D-P0–D-P3 |
| Q2 | Witness 服务部署、可信性、单调 counter 与密钥安装 | `DEPLOY-UNKNOWN` | D-P3/D-P4、H3 |
| Q3 | JointDecision 决定者/激活主体密钥装配与生产入口 | `DEPLOY-UNKNOWN`（上游 `PRODUCTION_WIRING_ABSENT`） | P2/P4、H4 |
| Q4 | P6-B2 全局恢复门控实现（当前 S23/S29 会 dispatch） | `TODO` | P6-B2 固定 `NOT_ESTABLISHED` |
| Q5 | 外部业务系统幂等/查询/共享事务能力 | `DEPLOY-UNKNOWN` | P6-B3/P6-C |
| Q6 | 人工受控恢复（授权、证据、审计格式、防重复） | `TODO` | S6 状态消解 |
| Q7 | Windows 文件 API / SQLite 掉电语义 / WAL 物理残留 | `UNKNOWN` | D-P1/D-P2、§4 物理层 |
| Q8 | 并发快照 `end_offset` 与 generation 可验证实现 | `SNAPSHOT_CONSISTENCY_NOT_ESTABLISHED` | S3→S7 转换 |
| Q9 | `DaclView` 顺序扩展与真实 Windows 多账户测试 | `UNKNOWN`/`TODO` | C9 |
| Q10 | 强实时 P3 与 P3′ 十项要素 | `NOT_ESTABLISHED`/`DESIGN_CANDIDATE` | P3/P3′ |

---

## 14. R3.2.4 → R3.2.5 差异表

| 维度 | R3.2.4 | R3.2.5 | 性质 |
|---|---|---|---|
| RESULT 顺序 | dedup `SELECT` 写在 INTENT 之前 | 按 S28/S29 移到 INTENT append + E1 门控之后、dispatch 之前（§3） | **H1** |
| RESULT 矩阵 | 5 要素、未列 IS 与跨库边界 | 15 场景 × 8 维度，四存储分离（§4） | **H1** |
| Journal 术语 | 笼统 “Journal” | `CCJ`/`BEJ`/`IS`/`ES` 强制限定（§1.3/§5） | **H2** |
| 双 Journal 故障 | 未区分物理帧与 SQLite 事务 | `CCJ` 帧故障、`BEJ` 事务故障、`IS` 跨库回退、`ES` Saga window 分列（§5） | **H2** |
| Witness 签名 | 只说 Writer 封装外帧 | 内层 Witness Receipt 10 字段 + 外层 Writer 帧签名 + 验签顺序 + 信任分离（§6） | **H3** |
| Writer 生命周期 | 单一 Writer 但未定义 fencing | 锁/sequence/fail closed/fencing 缺失 → `NOT_ESTABLISHED`（§6.4） | **H3** |
| `joint_decision_digest` | 被写为“用决定者公钥验签” | 明确为 SHA-256 派生值；定义 14 字段 JointDecision 与双签（§7） | **H4** |
| COMMIT 携带 | 仅 digest | 必须携带完整 JointDecision 对象（§7.5） | **H4** |
| 状态机 | 称 7 状态，未列 `CURRENT_REVOKED` | 8 状态、22 行转换表、优先级、重启重建（§8） | **H5** |
| 域常量字节 | RECORD=16（错）、SIG=13（错） | RECORD=15、SIG=12、新增 WITNESS=24、JOINT=23（§10） | **H6** |
| Schema 计数 | 顶层 27 / 帧层 33 | 帧层 27/33 不变，新增内嵌对象展开字段 24，总计 57（§11） | 关联 |
| P6-B2 / P6-C | `NOT_ESTABLISHED` | 不变（固定前提） | 保持 |
| 最终状态 | `READY_FOR_R3_2_4_INDEPENDENT_REVIEW` | `READY_FOR_R3_2_5_INDEPENDENT_REVIEW` | 状态 |

> 本表只描述差异，不表示 R3.2.4 已通过独立审查，也不重置其审查结论。

### 14.1 跨章节一致性核查（任务包 §9）

| # | 核查项 | 结论 | 依据 |
|---|---|---|---|
| 1 | §4 RESULT 矩阵与 §5 双 Journal 故障模型一致 | 一致：矩阵只使用 `BEJ`/`IS`/`ES`/`ECLS` 与 `CCJ` 之外的视图；`TAIL_PARTIAL`/`commit_marker` 未进入 §4；`CCJ` 故障只在 §5.1/§8 处理 | §4.1/§4.2、§5.1–§5.5 |
| 2 | §6 Witness Receipt 与 §7 JointDecision 字段绑定一致 | 一致：Receipt 的 `joint_decision_digest` 按 §7.3 派生；activation 三元组与 `commit_record_digest` 双重绑定；WITNESS_ACK 验签步骤 4 复核 | §6.2/§6.3、§7.3/§7.5 |
| 3 | §7 COMMIT Schema 与 §8 状态转换守卫一致 | 一致：COMMIT 携带 `joint_decision` 对象；§8 转换 #1/#5/#11/#21 的 guard 均显式引用该对象与三元组一致性 | §7.5、§11.2/§11.3、§8.3 |
| 4 | §8 状态机与 §9 P6 性质表一致 | 一致：S6 禁止自动 redispatch 对应 `P6-B2 NOT_ESTABLISHED`；S7/受控恢复对应 `P6-B3 NOT_ESTABLISHED`；P6-C 未因状态机升级 | §8.1–§8.4、§9.1 |
| 5 | §10 域分离常量与全部签名算法一致 | 一致：Witness（§6.2）、Writer 帧/激活确认（§6.3/§7.3）、JointDecision 摘要与决定者签名（§7.3）均使用 §10 精确字节；无抽象名代替字节值 | §10.1/§10.2 |
| 6 | `commit_record_digest` 始终为不可变派生值 | 成立：对某一已写帧由 `record_core` 单向派生；被 WITNESS_ACK/SERVING_ADMITTED 引用时不重算、不改写 | §5.1、§6.2、§11.2 |
| 7 | P6-B2 与 P6-C 始终 `NOT_ESTABLISHED` | 成立：§4.3、§9.1、§14、§16.2 全部一致；矩阵中“继续 dispatch”仅标为当前源码行为 | §4.3、§9.1、§16.2 |
| 8 | 不把 `ARCH` 写成 `SRC`，不把 `TEST` 写成 `TEST-RUN` | 成立：`SRC` 仅限 §3.1 S21–S35；本轮 `TEST-RUN` 为空；`CCJ`/Writer/Witness/JointDecision 设计全部标 `ARCH`/`TODO`/`DEPLOY-UNKNOWN` | §3.1、§16.1 |
| 9 | 历史源码基线仍为 `305a7d6` | 成立：所有 `SRC` 均经 `git show 305a7d6:<path>` 实读，未用当前 HEAD 替代 | 文档头、§3.1 |

---

## 15. 独立审查清单

建议优先攻击：

1. **§3 时序**：T1–T15 与 N1–N12 是否与 `305a7d6` 逐行一致？dedup `SELECT` 是否确实在 INTENT append 之后、dispatch 之前？T12 是否把 BEJ RESULT 写在 Receipt 之后、ES INSERT 之前？
2. **§4 矩阵**：15 场景的 C/A/I/B/D 五视图是否互相矛盾？场景 7/8/9 是否错误暗示 `restore_completed` 可用？场景 3/4 是否把当前源码的自动 redispatch 误写成允许动作？掉电物理状态是否误标 `SRC`？
3. **§5 双 Journal**：`CCJ` 的 `TAIL_PARTIAL`/`commit_marker` 是否误套到 `BEJ`/`IS`？`IS` 回退是否准确表述为“只找回已存在且签名有效的 Entry”？
4. **§6 双签名**：Writer 是否能通过重写 Receipt 字段伪造 Witness 决定？验签顺序与两套公钥信任来源是否闭合？fencing 缺失时是否正确标 `NOT_ESTABLISHED`？
5. **§7 JointDecision**：是否还存在对 digest 直接验签？签名主体是否仅由信任根 key_id 确定？COMMIT 携带完整对象后，摘要与三元组一致性守卫是否完备？
6. **§8 状态机**：8 状态与 22 行转换是否覆盖全部组合？`CURRENT_REVOKED` 优先级是否压过 `OUTCOME_UNKNOWN`/`RECOVERY_REQUIRED`？重启重建是否 fail closed？
7. **§10 域常量**：五个 hex 的字节数是否可逐字节复算？R3.2.4 两处错误是否确实修正？NUL 终止与版本规则是否无歧义？
8. **证据纪律**：是否把 `ARCH` 写成 `SRC`、`TEST` 写成 `TEST-RUN`、把设计门控写成已实现？历史源码基线是否仍为 `305a7d6`？P6-B2/P6-C 是否始终 `NOT_ESTABLISHED`？

---

## 16. 最终状态与证据分类

### 16.1 证据分类汇总

| 分类 | 本文件覆盖 |
|---|---|
| `SRC` | §3.1 的 S21–S35（本轮 `git show 305a7d6` 实读）；§3.2–§3.3 的真实调用时序 |
| `ARCH` | §5–§8、§10–§12 的协议设计、状态机、签名模型、故障裁决 |
| `TEST` | 本轮未新增测试断言；仅引用上游既有断言的存在性 |
| `TEST-RUN` | **无**；本轮未运行任何代码测试 |
| `UNKNOWN` | SQLite 掉电/WAL 物理残留、Windows 文件语义、外部系统能力、快照可检测性 |
| `TODO` | `CCJ` 编码/Writer+P6-B2 门控/人工恢复/状态事件实现 |
| `DEPLOY-UNKNOWN` | Witness/决定者/Writer 密钥安装、生产装配、外部业务系统能力 |

### 16.2 最终边界声明

- 本轮**仅新增本文件**；未修改源码、测试、R3.2.4 或任何既有文件；未运行测试；未切分支、未 reset/clean/rebase/gc/prune、未 force push、未 fetch/update-ref、未改 Git 配置或 `AUTO_MERGE.lock`。
- H1′/H2 `DESIGN_HOLD` 未解除；`P6-B2 = NOT_ESTABLISHED`、`P6-C = NOT_ESTABLISHED`、`P3 = NOT_ESTABLISHED`、`P3′ = DESIGN_CANDIDATE` 不变。
- 本文件不是实现、不是形式化证明、不是审查通过、不是生产部署就绪，不提供 exactly-once。
- **最终状态：`READY_FOR_R3_2_5_INDEPENDENT_REVIEW`**。停止，等待独立审查；不进入 R3.2.6 或源码实现。
