# IAM-R-A2-UNIFIED-EXECUTOR-CONFIG-TRUST-SPEC-R3.2.6

**统一 Executor 配置信任协议规范（R3.2.6 四项定向设计修订版）**

- **目标状态**：`R5_1_8_5_READY_FOR_INDEPENDENT_REVIEW`
- **固定项目定位**：Privacy-Preserving and Verifiable Authorization for Multi-Agent IAM Systems。
- **性质**：纯协议设计修订；只新增本文档一份；不修改源码、测试、既有规范或审查报告；本轮不运行任何代码测试。
- **上游对象**：`docs/research/IAM-R-A2-UNIFIED-EXECUTOR-CONFIG-TRUST-SPEC-R3.2.5.md`（BASE `d5703012bd64b7d6c7c6890d862ed274047b29aa` 中 Blob `3e7e552d07b6a1affe3849a1ffcce015dca7b2c9`，633 行）。R3.2.5 的整体结构保留；独立审查已通过项（H1 调用顺序、H2 双存储、H6 字节长度）原样继承，**不重开、不降低**。
- **仓库与分支**：`kaikai-cao/online-agent-budget-lab` / `p2-5-1-c-2-b2-3-1-b1-4-6-c2-c1-r1-r2-virgin-digest-binding`。
- **BASE**：`d5703012bd64b7d6c7c6890d862ed274047b29aa`；本文件 commit parent 必须等于该值。
- **历史源码审计基线**：`305a7d6624f73003fdfb3aac2a8ed037ad9a3a6a`（下称 `305a7d6`）。本文件所有 `SRC` 事实均由 `git show 305a7d6:<path>` 本轮实际读取；**未用当前 HEAD 替代**，也**未**把 R3.2.5 的设计描述当作源码实现事实。
- **证据等级**：`SRC`（固定基线源码事实）/ `ARCH`（协议设计与逻辑推论）/ `TEST`（测试源码断言存在）/ `TEST-RUN`（实际运行结果，**本轮无**）/ `UNKNOWN`（缺证据）/ `TODO`（未实现）/ `DEPLOY-UNKNOWN`（生产或外部系统未验证）。

> **边界声明**：本文件是设计协议修订，不是实现、不是形式化证明、不是审查通过、不是生产部署就绪。**不**解除 H1′/H2 `DESIGN_HOLD`；**不**改变 `P6-B2 = NOT_ESTABLISHED`、`P6-C = NOT_ESTABLISHED`、`P3 = NOT_ESTABLISHED`、`P3′ = DESIGN_CANDIDATE`；**不**提供 exactly-once；**不**进入 R3.2.7 或源码实现。`READY_FOR_R3_2_6_INDEPENDENT_REVIEW` **不等于** H3/H4/H5/D-P0 已修复通过，只表示修订稿已提交供独立审查。

---

## 1. 文档状态与范围

### 1.1 本轮唯一修订对象

| # | R3.2.5 独立审查问题 | 本轮修复位置 | 审查原结论 |
|---|---|---|---|
| H3 | `witness_counter` 不在 Witness 内层签名保护范围；Writer 可改外层计数，单调性论证被削弱 | §6.2（Witness Receipt 字段重定义）+ §6.3（单调性/重放裁决）+ §6.4（三标识绑定）+ §6.6（验签顺序）+ §11 | 不通过 |
| H4 | 激活主体公钥选择规则歧义：`actor_key` 由哪个字段标识、如何查 Trust Root、与 COMMIT `key_id` 是否一致、撤销如何检查均未定义 | §7.2（新增 `actor_id`/`actor_key_id`）+ §7.4（确定性解析算法）+ §7.5（Trust Root 表）+ §7.6（绑定闭合） | 未闭合 |
| H5 | `RECOVERY_REQUIRED` 离开守卫不足；`EXECUTION_READY` 与“首副作用一次”混写 | §8.2（状态定义收紧）+ §8.4（25 行转换表）+ §8.5（分层恢复守卫）+ §8.6（重启/撤销优先） | 不通过 |
| D-P0 | 抽象故障模型推论与当前系统已具备能力混写；CCJ 未实现、flush 契约未验证却标 `ESTABLISHED` | §9.2（D-P0 分层）+ §9.3（术语一致性）+ §9.4（不得推导） | 需收紧 |

### 1.2 保持不变的上游结论（审查已通过项，本轮不重开）

- **H1（真实调用顺序）**：R3.2.5 §3 的 T1–T15 / N1–N12 时序与 15 场景矩阵经独立审查“基本通过”，本轮原样继承：dedup `SELECT` 在 INTENT append 与 E1 门控**之后**、dispatch **之前**；ECLS 查询先于 BEJ RESULT 查询；BEJ RESULT 在 Receipt 之后、ES INSERT 之前。
- **H2（双存储模型）**：`CCJ`/`BEJ`/`IS`/`ES`/`ECLS` 强制术语原样继承（§1.3）；`TAIL_PARTIAL`/`commit_marker`/二进制 `record_length` 只属于 `CCJ`。
- **H6（域分离字节）**：五个常量的逐字节复算结果原样继承（§10），本轮不新增、不改字节。
- R3.2.4 的单向摘要链、帧头布局、`record_length = 193 + payload_length`、`MAX_RECORD_LEN = 1048576`、类型分派恢复、SERVING_ADMITTED 完整绑定、Commit Point 与首副作用门控分离、H1′ fail closed、side_effect_evidence 信任模型、C7-A/C9/P3/P3′ 结论全部保留。

### 1.3 存储术语表（全文强制，禁止无限定 “Journal”）

| 术语 | 缩写 | 物理形态 | 内容 | 事务边界 |
|---|---|---|---|---|
| **Configuration Commit Journal** | `CCJ` | 本规范定义的 IAM2 append-only 物理帧文件（§5.1） | COMMIT / WITNESS_ACK / SERVING_ADMITTED 帧 | 单 Writer 临界区；帧级 `record_digest`/`commit_marker`；`TAIL_PARTIAL` 只属于此处 |
| **Business Execution Journal** | `BEJ` | 固定基线 `AuthorityJournal` 的 SQLite 数据库 | `journal_entries` + `journal_checkpoints` | 同库同事务 `BEGIN IMMEDIATE`；entry 与 checkpoint 一起 COMMIT（`SRC` S25） |
| **Idempotency Store** | `IS` | 独立 SQLite 数据库（`IdempotencyStore`） | `(operation_id, phase) → payload_digest/seq/entry_digest` 快索引 | `authoritative_write()` 的 `BEGIN IMMEDIATE`；与 BEJ **无**跨库原子（`SRC` S26） |
| **ExecutionStore** | `ES` | SQLite 数据库（`ExecutionStore`） | `executions` 完成行 | `write_transaction()` 的 `BEGIN IMMEDIATE` 覆盖决策→dispatch→RESULT→本地 COMMIT（`SRC` S22）；`PRAGMA synchronous=FULL`、`journal_mode=WAL`（`SRC` S36） |
| **E1CLocalState** | `ECLS` | 与 ES **同一 SQLite 文件**中的 `e1c_status` / `e1c_meta` 表 | 每 operation 结果/回执与全局同步游标 | 初始化强制 `state.path == store.path`，否则 `A1_DB_MISMATCH` fail closed（`SRC` S21）；与 ES 同事务 |

**写作纪律**：本文件中 “Journal RESULT” 一律指 `BEJ RESULT`；“Journal 幂等索引” 一律指 `IS`；“尾部残缺 / commit_marker / record_length” 只指 `CCJ`。四种存储不得互换、不得合并成单一“Journal”。

---

## 2. R3.2.5 独立审查四项问题的复核

| 问题 | 复核结论 | 依据（本轮） |
|---|---|---|
| H3 Witness 计数 | **成立**：R3.2.5 §6.2 的 9 个 unsigned 字段确无 `witness_counter`；§6.3 步 5 对该外层值做单调检查，等于验证 Writer 声明而非 Witness 承诺。Writer 持有自己的签名密钥，可改外层计数后重签整帧 | R3.2.5 §6.2/§6.3；本文件 §6.2–§6.6 |
| H4 激活主体公钥 | **成立**：R3.2.5 §7.4 步 3 仅写“由该 COMMIT 的激活主体 `actor_key` 验证”，未定义该字段位于何处、Trust Root 表结构、与 COMMIT `key_id` 关系、撤销/有效期检查 | R3.2.5 §7.2/§7.4；本文件 §7.2–§7.6 |
| H5 状态守卫 | **成立**：R3.2.5 §8.3 第 21 行只写“R3.2.4 §4.2 完整重扫通过”，而 S7 定义还含 BEJ/IS/ES/ECLS 不一致与快照异常；§8.4 重启规则要求查业务存储却未落到守卫；第 11 行把 `EXECUTION_READY` 与“首副作用（一次）”并列 | R3.2.5 §8.3/§8.4；本文件 §8.4–§8.6 |
| D-P0 证据边界 | **成立**：R3.2.5 §9.2 把 D-P0 标 `ESTABLISHED`（ARCH 设计模型内），同时 §13 Q1 承认 CCJ/ flush 未实现，存在被误读为系统能力的风险 | R3.2.5 §9.2/§9.3/§13；本文件 §9.2–§9.4 |

> 本表只描述 R3.2.5 的未闭合项，不表示 R3.2.5 整体无效；H1/H2/H6 已通过项不在此重开。

---

## 3. 固定源码证据与真实调用时序（H1 继承）

### 3.1 本轮实读 `SRC` 事实（全部来自 `305a7d6`）

| # | 位置 | 事实 | 等级 |
|---|---|---|---|
| S21 | `journal_backed_executor.py:664-699` | `JournalBackedExecutor.__init__` 要求 `E1CLocalState.path == ExecutionStore.path`（否则 `A1_DB_MISMATCH`）；ECLS 与 ES 同库同事务 | `SRC` |
| S22 | `execution_store.py:54-76` | `write_transaction()`：`BEGIN IMMEDIATE` 在 dedup / BEJ 查询 / INTENT append / dispatch / RESULT / ECLS 写入之前获取，`commit()`/`rollback()` 后释放；docstring 明确“no cross-store atomicity”且“never G1b” | `SRC` |
| S23 | `journal_backed_executor.py:1021-1052` | `execute_with_journal` 顶层：先 `derive_request_identity` 三项核对；再进入 `write_transaction`；`(0)` `verify_integrity`；`(1)` `get_sync` + `judge_g2_state`（DIVERGED/ROLLBACK 拒绝；BEHIND 触发 `_replay_behind`） | `SRC` |
| S24 | `journal_backed_executor.py:1054-1103` | `(2)` ECLS `get_status` 先于 `(3)` BEJ `get_entry(RESULT)`；命中 RESULT 时 `_reconcile_recovered_with_store` 缺行 fail closed，**不调用 `restore_completed`** | `SRC` |
| S25 | `journal.py:279-370` | `AuthorityJournal.append`：`BEGIN IMMEDIATE` → signed tail 决定 seq/prev → `INSERT journal_entries` → checkpoint → `con.commit()`；同库同事务 | `SRC` |
| S26 | `journal_idempotency.py:13-21,75-122` | `IdempotencyStore` 独立 SQLite；signed `BEJ` Entry 权威，索引丢失只可回退找回**已存在且签名有效**的 Entry | `SRC` |
| S27 | `journal_service.py:222-269` | `_append_with_idempotency`：查 IS → 命中须与 signed seq/entry_digest 一致 → 未命中 `find_signed_entry` 回退 → 仍无才 `journal.append` → `idem.put` | `SRC` |
| S28 | `execution_store.py:78-138` | `_execute_once_body` 真实顺序：dedup `SELECT`（:93）→ `execute()` 外部 dispatch（:117）→ `make_receipt`（:125）→ `before_commit`（:128-129）→ `INSERT`（:131-135）→ 可选 `commit`（:136-137） | `SRC` |
| S29 | `journal_backed_executor.py:1124-1179` | `(4) append_intent` 在 `(5) execute_e1` **之前**；RESULT 通过 `before_store_commit` 在 Receipt 签名后、ES INSERT 前追加；`(6)` 写 ECLS；退出 `write_transaction` 才 ES COMMIT | `SRC` |
| S30 | `executor.py:327-400,500-673` | `_dispatch_and_seal` 是 `registry.dispatch` 唯一调用点；one-shot capability 绑定 binding_digest + budget_receipt_digest，consume 前置；`execute_e1` 依次过 Gate 1a/1b、2、3、4、（Allocation）5 | `SRC` |
| S31 | `execution_store.py:193-223` | `restore_completed` 能力存在（幂等写回原 result/receipt，不重签），但 `execute_with_journal` 的恢复路径禁用它 | `SRC` |
| S32 | `journal.py:572-630` | `verify_integrity` 全量校验 BEJ：helper 列与 signed entry 一致、seq 连续、prev 链、entry 摘要/签名、INTENT-before-RESULT、checkpoint 数量/摘要/签名头绑定 | `SRC` |
| S33 | `journal_backed_executor.py:898-1010` | `_replay_behind` 只读预检后逐条验 seq/prev/checkpoint/RESULT envelope，对每个 RESULT 对账（缺行整批 fail closed），成功才推进游标；`NO dispatch` | `SRC` |
| S34 | `journal_backed_executor.py:744-868` | `_reconcile_existing_record` 与 `_reconcile_recovered_with_store` 在同一 con 上读完整 ES 行，四字段逐项相等；缺行/缺字段/不可解析/冲突一律 fail closed；后者还重建 `binding_json` 自洽性 | `SRC` |
| S35 | `canonical.py:13-31,80-84` | `canonical_json_bytes = json.dumps(sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode("utf-8")`；`verify_signature(key, signature_b64, payload)` 对 **payload 的 canonical bytes** 验签，**不是**对 digest 验签 | `SRC` |
| S36 | `execution_store.py:29,37-42` | ES 连接设置 `PRAGMA journal_mode=WAL` 与 `PRAGMA synchronous=FULL`；这是 **SQLite 自身**配置，证明源码意图追求同库事务持久语义，**不证明** OS 崩溃/掉电物理持久，也**不适用**于尚未实现的 `CCJ` 帧 | `SRC` |

> R3.2.4 §2.3 的 S1–S20 与 R3.2.5 §3.1 的 S21–S35 作为引用保留；本文件出现 `SRC` 均指上表。本轮新增 S36（D-P0 收紧所需）。

### 3.2 真实顶层调用时序（H1 核心，继承）

**入口**：`execute_with_journal(..., operation_id, binding_digest, dispatch_args)`，基线 `305a7d6`。`W` 为可崩溃窗口编号。

| 序 | 函数 / 文件 | 具体动作 | 所属事务 / 存储 | 崩溃窗口 | 可观测持久状态 |
|---|---|---|---|---|---|
| T1 | `execute_with_journal` / `journal_backed_executor.py:1021-1029` | `derive_request_identity` 三项核对 | 进程内；无存储事务 | — | 无新持久状态 |
| T2 | `write_transaction` / `execution_store.py:54-76` | `BEGIN IMMEDIATE` | ES/ECLS 同一 SQLite 写锁 | W1 | 无行变化；锁随进程崩溃释放 |
| T3 | `verify_integrity` / `journal.py:572` | 全量验 BEJ | BEJ 只读 | W2 | 失败抛 `E1CIntegrityFailure` |
| T4 | `get_sync` / `journal_backed_executor.py:1042` | 读本地同步游标 | ECLS（ES con） | W3 | 只读 |
| T5 | `judge_g2_state` / `journal_backed_executor.py:276-307` | 四态判定 | BEJ/ECLS 只读 | W4 | DIVERGED/ROLLBACK 拒绝，BEHIND 触发 T5a |
| T5a | `_replay_behind` / `journal_backed_executor.py:898-1010` | 只读预检→验签→对账→写 ECLS 游标 | BEJ 只读 + ES/ECLS 写 | W5 | 仅 ECLS 写；`NO dispatch` |
| T6 | `get_status` / `journal_backed_executor.py:1055` | ECLS 查询（先于 BEJ RESULT） | ECLS（ES con） | W6 | 只读 |
| T7 | `get_entry(RESULT)` / `journal_backed_executor.py:1078` | BEJ RESULT 查询 | BEJ 只读 | W7 | 只读 |
| T7a | `recover_result_from_entry` + `_reconcile_recovered_with_store` + `put_status`/`set_sync` | T7 命中：恢复原 receipt、与 ES 行对账（缺行 fail closed）、写 ECLS | BEJ 只读 + ES/ECLS 写 | W8 | 不 INSERT ES 行、不重签、不 dispatch |
| T8 | `_precompute_journal_evidence` / `journal_backed_executor.py:1105-1122` | 预计算 Allocation 证据快照 | 进程内 | — | 无持久写 |
| T9 | `append_intent` → `_append_with_idempotency` / `journal_backed_executor.py:1124-1131` | 追加 INTENT（内部见 §3.3） | IS 事务 + BEJ 事务 | W9–W12 | BEJ 可能有 signed INTENT；IS 索引可能缺失 |
| T10 | `_require_local_identity` / `journal_backed_executor.py:1134-1136` | 用新 INTENT signed executor_id 核对本地 OS 身份 | 进程内 + BEJ 只读 | — | 无新写 |
| T11 | `execute_e1` / `executor.py:500-673` | Gate 1a/1b→2→3→4→（Allocation）5→内联 capability | 进程内 | W13 | 无新持久写 |
| T12 | `_dispatch_and_seal` → `execute_once` / `execution_store.py:78-138` | 内部见 §3.3 N7–N12；外部 dispatch 在此发生 | ES con + BEJ RESULT 独立事务 + 外部业务 | W14–W19 | BEJ RESULT 可能完整；ES 行可能未 INSERT/未 COMMIT |
| T13 | `get_head` + `put_status` + `set_sync` / `journal_backed_executor.py:1167-1178` | 写 ECLS 状态与游标 | BEJ 只读 + ES/ECLS | W20 | 未 COMMIT，随 T2 回滚 |
| T14 | 退出 `write_transaction` / `execution_store.py:73-74` | `con.commit()` 提交 ES/ECLS，随后 `con.close()` | ES/ECLS | W21 | 完成行 + ECLS + 游标同时可见 |
| T15 | 返回 receipt_dict / `journal_backed_executor.py:1179` | 响应返回 | 进程内 | W22 | 全部已 COMMIT，仅响应丢失 |

**顺序铁律**：ES dedup `SELECT` 在 **T12/N7**（INTENT append T9 与 E1 门控 T11 之后、dispatch T12/N8 之前），不在 T3/T4 之前。

### 3.3 嵌套函数内部顺序（继承）

**N1–N6：`append_intent` / `append_result` 共用路径**（INTENT 路径窗口 N1→W9、N3→W10、N4→W11、N5/N6→W12；RESULT 路径 N1–N3→W17、N4→W18a、N5–N6→W18b）：

| 序 | 动作 | 存储 | 窗口 |
|---|---|---|---|
| N1 | `idem.authoritative_write()` → `BEGIN IMMEDIATE` | IS | W9 |
| N2 | `idem.get(op, phase)`；命中且一致 → `_resolve_idempotent` | IS | — |
| N3 | `find_signed_entry(op, phase)`（未命中时） | BEJ 只读 | W10 |
| N4 | `journal.append(...)` → BEJ `BEGIN IMMEDIATE` → 写 entry+checkpoint → `commit()` | BEJ | W11 |
| N5 | `idem.put(...)` | IS（N1 事务内） | W12 |
| N6 | 退出 `authoritative_write()` → IS `commit()` | IS | W12 |

**N7–N12：`execute_once` 内部**：

| 序 | 动作 | 存储 | 窗口 |
|---|---|---|---|
| N7 | dedup `SELECT`（:93） | ES（T2 con） | W14 |
| N8 | `execute()` → `registry.dispatch(...)`（外部副作用，:117） | 外部业务 | W15 |
| N9 | `make_receipt(...)`（:125） | 进程内 | W16 |
| N10 | `before_commit(receipt)` → RESULT 写（:128-129） | IS + BEJ | W17–W18b |
| N11 | `INSERT INTO executions`（:131-135） | ES（未 COMMIT） | W19 |
| N12 | 因 `con` 外部提供，`execute_once` 不提交；提交在 T14 | ES（T2 con） | W20–W21 |

### 3.4 不可从源码确定的细节（明确 `UNKNOWN`）

- 外部业务系统是否产生副作用、是否幂等、是否可查询：`UNKNOWN`/`DEPLOY-UNKNOWN`。
- SQLite 在 OS 崩溃/断电后的物理字节与 WAL 残留：`UNKNOWN`；只使用“正常事务回滚语义”，不推断掉电物理结果（D-P0 收紧见 §9.2）。
- `CCJ` 的 Writer 锁/fencing/flush 实现：`TODO`/`DEPLOY-UNKNOWN`。
- 生产装配点（信任根、Writer、Witness、JointDecision 决定者/激活主体密钥安装）：`SRC` 上游 `PRODUCTION_WIRING_ABSENT`。

---

## 4. RESULT 中断矩阵（H1 继承）

### 4.1 四类持久视图与五条铁律

| 视图 | 含义 | 可信边界 |
|---|---|---|
| C 外部业务系统 | 是否已有外部效果、可否查询、有无外部回执 | 全部 `DEPLOY-UNKNOWN`；本机不可证 |
| A `BEJ` | INTENT/RESULT signed Entry、seq/prev/checkpoint 完整性 | signed 记录器，不是执行真相（上游 S9） |
| I `IS` | `(operation_id, phase)` 快索引 | 与 BEJ 无跨库原子（S26/S27） |
| B `ES` + `ECLS` | `executions` 行、`e1c_status`/`e1c_meta`、四字段对账 | 同库同连接同事务（S21/S22）；无 IN_PROGRESS 行 |
| D 进程内 | capability `consumed`、pending context、Receipt 内存对象 | 崩溃即丢失，**不是持久证据** |

**铁律**：① `BEJ RESULT` 已提交不代表 `ES` 已提交（N10 在 N11/T14 之前）；② `ES` 无行不代表外部 dispatch 未发生（N8 在 N11 之前）；③ `IS` 索引缺失不代表 BEJ 无 Entry；④ `Receipt` 已生成不代表 BEJ RESULT 已提交；⑤ `P6-B2 = NOT_ESTABLISHED` 固定，矩阵中“继续 dispatch”仅为**当前源码行为**而非允许动作。

### 4.2 15 场景矩阵（继承，窗口与 §3.2–§3.3 对齐）

| # | 场景（窗口） | C 外部业务 | A `BEJ` | `IS` | B `ES`+`ECLS` | D 进程 | 恢复允许 | 恢复禁止 | 证据等级 |
|---|---|---|---|---|---|---|---|---|---|
| 1 | INTENT 查询前崩溃（W2–W7） | 未发生（本机不可证） | 无新 Entry | 无新索引 | 无新行/游标 | 消失 | 重走 T1–T7，按 §8 重建 | 假定已 dispatch | `SRC`+`ARCH` |
| 2 | INTENT 追加前崩溃（W9） | 未发生 | 无 INTENT | 事务未提交；正常回滚后无索引 | 无行 | 消失 | 重新 append INTENT | 假定已存在；跳过身份核对 | `SRC`+`ARCH`；掉电物理 `UNKNOWN` |
| 3 | INTENT 事务提交前崩溃（W11/W12） | 未发生 | W11 前无；W11 后有 signed INTENT | W12 崩溃索引丢失 | 无行 | 消失 | N3 signed fallback 找回并补索引 | 创造不存在 Entry；跳过一致性检查 | `SRC`+`ARCH`；掉电 `UNKNOWN` |
| 4 | INTENT 已提交、dispatch 前崩溃（W13） | 未发生（本机不可证） | signed INTENT，无 RESULT | 索引可能在或由 N3 找回 | 无行/无 ECLS | 消失 | 进入 `EXECUTION_OUTCOME_UNKNOWN`；外部证据可用时受控恢复 | **自动 redispatch**（S19/S29）；生成新 operation_id | `SRC`（行为）+`ARCH`（裁决） |
| 5 | dispatch 已产生外部效果、Receipt 前崩溃（W15） | 已发生或未知 | signed INTENT，无 RESULT | 同 #4 | 无行 | capability 已 consumed 但进程消失 | 保留 INTENT；外部查询/人工核查；`OUTCOME_UNKNOWN` | 自动生成 Receipt；重签；redispatch | `SRC`+`DEPLOY-UNKNOWN` |
| 6 | Receipt 已生成、RESULT 前崩溃（W16） | 已发生（可能） | signed INTENT，无 RESULT | 同 #4 | 无行 | 消失 | 同 #5 | 把内存 Receipt 当已提交 RESULT | `SRC`+`ARCH` |
| 7 | RESULT 事务提交前崩溃（W17–W18b） | 已发生（可能） | W18a 前无 RESULT；W18a 后 BEJ 已提交则完整 | 可能缺失，N3 找回已存在 Entry | 无行 | 消失 | 若 RESULT 完整：恢复原 Receipt 但 H1′ fail closed，不 INSERT ES 行（S24/S34） | 半截索引当有效 RESULT；redispatch；自动 INSERT；re-sign | `SRC`+`ARCH`；掉电 `UNKNOWN` |
| 8 | RESULT 已提交、ES INSERT 前崩溃（W19 前） | 已发生（Saga window） | INTENT + signed RESULT | 索引可能在或由 N3 找回 | 无行；ECLS 无状态 | 消失 | 返回前必须 `_reconcile_recovered_with_store`；缺行 fail closed ∈ S6/S7 | 调用 `restore_completed` 自动补行；dispatch；re-sign；推进 cursor | `SRC`+`ARCH` |
| 9 | ES INSERT 后、COMMIT 前崩溃（W19–W20） | 已发生 | INTENT + signed RESULT | 索引完整或可回退找回 | 逻辑上无行（正常回滚）；WAL 物理残留 `UNKNOWN` | 消失 | 同 #8；以回滚后**逻辑状态**裁决 | 假定未 COMMIT=未执行；redispatch | `SRC`+`ARCH`+`UNKNOWN`（物理） |
| 10 | ES COMMIT 后、响应前崩溃（W21–W22） | 已发生 | INTENT + signed RESULT | 索引完整 | 完成行 + ECLS + 游标已提交 | 消失，响应丢失 | T6 ECLS 命中 → 四字段一致 → 返回**原** Receipt | re-sign；re-dispatch；新 operation_id | `SRC`+`ARCH` |
| 11 | `BEJ RESULT` 完整但 `ES` 无行 | 已发生 | INTENT + signed RESULT | 索引可能缺失 | 无行（H1′） | 消失 | 恢复原 Receipt 作证据；保持 S6/S7 等外部证据或人工 | 自动 INSERT（含 `restore_completed`）；自动推进 cursor | `SRC`+`ARCH` |
| 12 | `ES` 有行但 `BEJ RESULT` 缺失 | 已发生（可能） | 仅 INTENT 或无 Entry | 索引可能仅 INTENT | 完成行存在；ECLS 状态可能不存在 | 消失 | ECLS 命中且四字段一致 → 返回原 Receipt；ECLS 缺失 → 不可区分，`OUTCOME_UNKNOWN` | 本地有行=RESULT 存在；新 operation_id 绕过；redispatch | `SRC`+`ARCH` |
| 13 | 同 operation_id 重试 | 取决于首次是否 dispatch | signed INTENT/RESULT（若已写） | N2 命中并与 signed 一致；否则 N3 回退 | ECLS/ES 命中见 T6/T7a | 新进程 | 幂等返回原 Entry/Receipt；冲突 `IDEMPOTENCY_STATE` fail closed | 不同 payload 覆盖；跳过身份核对；自动择一 | `SRC`+`ARCH` |
| 14 | IS 索引与 signed `BEJ` 不一致 | 未知 | signed Entry 权威 | 索引 seq/entry_digest 与 signed 不符 | 依四字段对账 | 消失 | `IDEMPOTENCY_STATE` → S7，人工核查 | 信任索引；删改索引；假定未执行 | `SRC`+`ARCH` |
| 15 | SQLite 损坏/不可用（BEJ / IS / ES 分别） | 未知 | 查询/校验失败 | N1/N2 失败 | T2 失败 | 消失 | 分别 fail closed：BEJ→S7；IS→INTENT_*/RESULT_* fail closed；ES→禁止 dispatch | 查询失败=无 RESULT/无行=未执行；redispatch；跳过 `verify_integrity` | `SRC`（失败路径）+`ARCH`；损坏后物理 `UNKNOWN` |

### 4.3 特别裁决说明（继承）

- 场景 7/8/9：`BEJ RESULT` 完整是“记录器已写”而非“ES 已完成”；S24/S34 缺 ES 行 fail closed；`restore_completed`（S31）不是恢复路径可用能力。
- 场景 3/4：当前源码会继续 append_intent→T11→T12 dispatch，这是**源码事实**，不是本规范允许动作；`P6-B2 = NOT_ESTABLISHED` 不变。
- 事务未提交 ≠ 必然无持久影响：只对“正常 SQLite 事务回滚语义”作逻辑裁决；OS 崩溃/断电/WAL 残留一律 `UNKNOWN`。
- 不声称外部 exactly-once。

---

## 5. 双 Journal 存储故障模型（H2 继承）

### 5.1 `CCJ` 故障模型

- 物理帧：`magic/version/type/header_length/record_length/sequence/previous_record_digest/payload_length` + payload + `payload_digest` + `commit_marker` + `record_digest` + 帧签名；`record_length = 193 + payload_length`，`MAX_RECORD_LEN = 1048576`。
- 故障原语：`record_length` 截断、`commit_marker` 不完整、`TAIL_PARTIAL`、帧签名无效、`record_digest`/`previous_record_digest` 断链、同 sequence 分叉、同版本不同内容。
- 恢复：`parse_frames_v2` 严格切帧 → 中间损坏 fail closed → 尾部残缺一律 S7 → 按类型分派验证 → 派生 `serving_state`。
- **不得**把 `commit_marker` 解释为原子提交或掉电持久证明（D-P1/D-P2 未证）。

### 5.2 `BEJ` 故障模型

- 同库写 `journal_entries` 与 `journal_checkpoints`，`BEGIN IMMEDIATE` 包住 seq 分配、tail 验证、两表 INSERT、`COMMIT`（S25）；`verify_integrity` 全量校验（S32）。
- 故障原语：事务未提交（正常回滚→逻辑无 entry）、WAL/页损坏（`UNKNOWN`）、helper 列与 signed entry 不一致、checkpoint 缺失/重复、RESULT 先于 INTENT（均 fail closed）。
- **不存在** `record_length`、二进制 `commit_marker`、`TAIL_PARTIAL` 概念。

### 5.3 `IS` 故障模型

- 独立 SQLite；`BEGIN IMMEDIATE` 覆盖 check→signed fallback→BEJ append→`idem.put`→COMMIT（S26/S27）。
- 跨库无原子：BEJ 已 COMMIT 而 IS 索引丢失时，N3 只找回**已存在且签名有效**的 Entry；索引存在而 BEJ 无 Entry 时 `IDEMPOTENCY_STATE` fail closed。
- 单独损坏只影响快索引与 append 路径，不改变 signed Entry 权威地位。

### 5.4 `ES` + `ECLS` 故障模型

- 同库（S21）；`BEGIN IMMEDIATE` 覆盖决策、dispatch、RESULT、行 INSERT、ECLS 写入至一次 COMMIT（S22/S29）；连接配置 `synchronous=FULL`/WAL（S36，仅 SQLite 层）。
- `executions.state` 仅 `SUCCEEDED`/`FAILED`，无 IN_PROGRESS；行在 dispatch 后 INSERT（S28），故“无行”不能推出“未 dispatch”。
- 正常回滚语义下未提交行不可见；掉电/损坏物理状态 `UNKNOWN`。

### 5.5 四存储一致性边界汇总

| 边界 | 是否原子 | 证据 |
|---|---|---|
| `BEJ` entry ↔ `BEJ` checkpoint | 是（同库同事务） | `SRC` S25 |
| `IS` 索引 ↔ `BEJ` entry | **否**（跨库） | `SRC` S26/S27 |
| `ES` 完成行 ↔ `ECLS` 状态/游标 | 是（同库同 con 同事务） | `SRC` S21/S22 |
| `ES`/`ECLS` ↔ `BEJ` RESULT | **否**（跨库 Saga window） | `SRC` S22/S29；H1′ fail closed |
| `CCJ` ↔ 任何 SQLite 存储 | **否**（不同协议对象） | `ARCH`；无源码装配点（`DEPLOY-UNKNOWN`） |

---

## 6. Writer / Witness 双签名协议（H3 修订）

### 6.1 角色与物理写入权（继承）

| 角色 | 权限 | 禁止 |
|---|---|---|
| 单一物理 Writer | 独占 `CCJ` 物理 append 权与全局 sequence 分配权；临界区内 `seq = tail.sequence + 1` 并 append+flush+读回校验；把 Witness Receipt 包装进 `WITNESS_ACK` 帧并对整帧签名 | 伪造/改写 Witness Receipt 任何字段；锁外分配 sequence |
| Witness | 只生成独立签名的 Witness Receipt（§6.2），交给 Writer；自行维护单调 `witness_counter` | 直接 append `CCJ` 帧；分配帧 sequence |
| Decider / 激活主体 | 生成 JointDecision 与激活确认（§7） | 以未认证字段声明签名主体身份 |

**等级**：Writer 独占与 sequence 原子分配为 `ARCH`；Windows 互斥/fencing/flush 实现为 `UNKNOWN`/`TODO`；生产部署为 `DEPLOY-UNKNOWN`。不得把“架构上只有一个 Writer”写成已实现的 OS 级互斥保证。

### 6.2 Witness Receipt v2 内层签名（`witness_counter` 进入受签字段）

**对象字段（WitnessReceipt，12 个：11 unsigned + 1 签名）**：

| # | 字段 | 类别 | 编码 | 约束 |
|---|---|---|---|---|
| 1 | `witness_receipt_version` | unsigned | uint8 | **`2`**；版本 ≠ 2 时拒绝，不降级、不尝试 v1 |
| 2 | `witness_id` | unsigned | opaque UTF-8，长度前缀 uint32 BE | 1–128 字节，等于 `trust_root.witness_identity` |
| 3 | `external_witness_id` | unsigned | opaque UTF-8，长度前缀 uint32 BE | 1–128 字节；须经信任根 `external_witness_id → witness_id` 单射映射命中字段 2（§6.4） |
| 4 | `witness_key_id` | unsigned | opaque UTF-8，长度前缀 uint32 BE | 1–128 字节；须属于字段 2 对应 Witness 的密钥表、未撤销、在有效期内 |
| 5 | `activation_id` | unsigned | opaque UTF-8，长度前缀 uint32 BE | 1–128 字节，非空；仅 `==` 比较 |
| 6 | `activation_sequence` | unsigned | uint64 BE | 8 字节；与 COMMIT 相等 |
| 7 | `config_version` | unsigned | uint64 BE | 8 字节；与 COMMIT 相等 |
| 8 | `witness_counter` | unsigned | uint64 BE | **新增，受 Witness 签名保护**；per `witness_id` 全局严格单调（跨 activation），由 Witness 持久化发放（持久化实现 `TODO`/`DEPLOY-UNKNOWN`） |
| 9 | `commit_record_digest` | unsigned | raw 32 字节 | 唯一命中某已验证 COMMIT 的 `record_digest` |
| 10 | `joint_decision_digest` | unsigned | raw 32 字节 | 等于被确认 COMMIT 的派生摘要（§7.3） |
| 11 | `witness_decision` | unsigned | uint8 enum | `1=WITNESS_CONFIRMED`、`2=WITNESS_DISPUTED`；其它 fail closed |
| 12 | `witness_signature` | 签名 | Ed25519 64 字节 raw | 不进入 unsigned canonical bytes |

**canonical 编码规则（精确）**：

1. 前 **11** 个 unsigned 字段按上表顺序逐一编码为 `tag(uint8, 1..11) || length(uint32 BE, 4 字节) || value`，不得跳过、不得重排；
2. `witness_id`/`external_witness_id`/`witness_key_id`/`activation_id` 的 `value` 为 UTF-8 字节，**禁止 NUL 字节**，长度 1–128；其余字段 `length` 固定：`uint8=1`、`uint64=8`、digest=32；
3. 空值规则：11 个字段**必填且非空**；禁止 ABSENT/空字符串/零长度；违反 → `WITNESS_RECEIPT_FIELD_INVALID`；
4. `witness_signature = Ed25519(witness_sk, DOMAIN_WITNESS_RECEIPT_V2 || witness_unsigned_bytes)`，其中 `witness_unsigned_bytes = concat(tag(u8,i)||len(u32be)||value(field_i) for i=1..11)`；
5. 验签主体只能由 `witness_key_id` 在信任根中查到的公钥确定，**不得**从 Receipt 内未认证声明推断（S35 纪律）；
6. Receipt 同时绑定唯一 COMMIT（`commit_record_digest`）、具体激活决定（`joint_decision_digest` + activation 三元组）与 Witness 计数承诺（`witness_counter`），不能只签 `activation_id`。
7. `witness_signature` 只使用 v2 Domain；v1 Domain 仅作历史定义保留。验签失败后不得尝试其他 Domain 或 Receipt 版本，不得通过试验不同 Domain 选择一个能验签的版本。

> **H3 关键修正**：`witness_counter` 现位于字段 8，进入 `witness_unsigned_bytes` 并被 `witness_signature` 覆盖。Writer 无法在不使内层验签失败的情况下改动计数。外层 `WITNESS_ACK` payload 中的 `witness_counter` 降级为**派生镜像**（§6.3/§6.6）：必须与内层字段 8 相等，且不作为单调性判断依据。

### 6.3 Counter 状态模型：发行端与验证端分离（`ARCH`）

必须区分两个**不同存储对象**，不得混写：

#### A. Witness 发行端 counter

- 由 Witness 服务按 `witness_id` **全局单调**维护，跨 activation 不重置。
- 发行端必须持久化 counter 分配/预留状态，避免崩溃后重复发放旧值。
- 只有 counter 分配持久化成功后，才能签发包含该 counter 的 Receipt。
- 允许因崩溃或签名失败产生计数空洞；禁止回退或重复发放。
- 发行端持久化与崩溃恢复仍为 `TODO/DEPLOY-UNKNOWN`，除非有真实实现证据；不得把验证端成功缓存描述为发行端持久化已完成。

#### B. 验证端接收状态 `M(witness_id)`

设恢复扫描 CCJ 前缀时，对某 `witness_id` 已验证接收的 Receipt 计数最大值为 `M(witness_id)`（初始 0）。新 Receipt 内层已验签计数为 `C`：

| 情形 | 判定 | 处置 |
|---|---|---|
| `C > M(witness_id)` | `WITNESS_COUNTER_ADVANCE` | 接受；事务内更新 `M(witness_id) = C`；该 Witness 加入 `witnesses` |
| Receipt 字节逐字节相同且 `C == M(witness_id)` 且绑定同一 `commit_record_digest` | `EXACT_DUPLICATE` | 幂等：不推进、不重复计数、不新增 witness |
| `C == M(witness_id)` 但 Receipt 内容/绑定不同 | `CONFLICT` | fail closed → S7；不得择一 |
| `C < M(witness_id)`（旧 Receipt 重放 / 跨 activation 重放） | `REPLAY / REGRESSION` | fail closed → S7；不得作为新见证 |
| `witness_key_id` 不属于 `witness_id` 密钥表 / 用途不符 / 撤销 / 过期 / 状态未知 | `WITNESS_KEY_UNAUTHORIZED` | fail closed → S7 |
| `external_witness_id` 映射不唯一或映射不到字段 2 的 `witness_id` | `WITNESS_IDENTITY_MISMATCH` / `WITNESS_TRUST_ROOT_AMBIGUOUS` | fail closed → S7 |

- `M` 是验证端状态，可由完整验证通过的 CCJ 前缀重建；它不是 Witness 发行端计数器。
- 恢复时若在 SQLite 等材料中维护 materialized acceptance index，`M(witness_id)` 与接受记录必须在**同一事务**内更新；不得出现 counter 已推进但对应帧未接受，或帧已接受但 counter 未推进。
- 使用 SQLite 时可采用 `BEGIN IMMEDIATE` 或等价串行化方案；事务内必须重新读取状态与重复索引后再裁决。
- 持久化失败不得静默接受；提交失败必须 fail closed。
- 跨 activation 重放：按 `witness_id` 全局比较 `C < M`；同时 activation 三元组与 `commit_record_digest` 必须与前序 `ValidatedCommitAnchor` 相等（§6.6 步 6），双重阻断。
- Writer 外层镜像：外层 `witness_counter` 与内层字段 8 不等 → `WITNESS_COUNTER_MISMATCH` → S7；单调性**只**用内层已验签值。

### 6.4 三标识绑定关系（`external_witness_id` / `witness_id` / `witness_key_id`）

信任根维护三项结构（均为 `ARCH`设计，实现 `TODO`）：

1. `witness_identity`：唯一逻辑身份 `witness_id`；
2. `external_witness_map`：`external_witness_id → witness_id`，**单射**（两个不同 external id 不得映射到同一/交叉身份），安装时校验；
3. `witness_keys[witness_id]`：该 Witness 的授权密钥集合 `{witness_key_id → {public_key, key_purpose="witness_receipt", not_before, expiry, revoked, revocation_epoch}}`。

绑定规则（全部进入内层签名或信任根校验）：

- 字段 3 `external_witness_id` 经 `external_witness_map` 必须解析为字段 2 `witness_id`；
- 字段 4 `witness_key_id` 必须属于 `witness_keys[字段2]`，用途匹配、未撤销、在有效期内；
- `witness_signature` 由字段 4 对应公钥验证（S35 纪律）；
- 三者任一不一致 → 对应 `WITNESS_*` fail closed（§6.3 表）；
- Writer 不得单独解释或替换三者：三者均在 `witness_unsigned_bytes` 内，改动即破坏内层签名。
- `external_witness_id → witness_id` 映射必须唯一；查询不唯一、未命中或状态未知均 fail closed。
- key ID 必须在对应 Witness 的密钥表中精确命中，`key_purpose` 必须为 `witness_receipt`；未撤销且在有效期内。用途不符、过期、撤销、状态未知均 fail closed。
- Writer 签名只覆盖外层 payload；Writer 不得改写已签名 Receipt 的任何字段。Witness 内层签名与 Writer 外层签名不可互相替代。

### 6.5 Writer 外层帧签名（继承并收紧）

- `WITNESS_ACK` 物理帧由 Writer 编码；payload 含 Witness Receipt 的**原文字节**（12 字段的规范化对象）以及外层镜像 `external_witness_id`、`witness_counter`、`confirmed_record_digest`（R3.2.4 §4.1.2 已定义字段；配置字段仍禁止）。
- `frame_signature = Ed25519(writer_sk, DOMAIN_SIGNATURE || frame_body_without_signature)`；签名本身是帧尾定长字段。
- Writer 签名**不替代** Witness 内层签名；二者缺一不可。
- Writer 只能**原样嵌入** Witness 已签名的 Receipt 字节，不得修改任何受 Witness 签名保护字段（1–11）；外层镜像字段必须与内层对应值逐字节相等，否则 fail closed（§6.3）。
- 外层镜像字段含 `external_witness_id`、`witness_counter`、`confirmed_record_digest`；其中 `confirmed_record_digest` 不进入 Witness Receipt 的签名消息，但受 Writer 外层帧签名覆盖。

### 6.6 恢复验签顺序（`ARCH`，更新）

**锚点预选与九步顺序的边界**：在下列九步之前，Stage E 可调用 `select_validated_commit_anchor(prefix_aware_index, dependency_sequence=fr.sequence)` 预选候选锚点；该函数只输入前缀索引与依赖记录 sequence，不读取 Receipt 字段 9/10、未验签 activation 三元组或 witness identity，也不按未验签字段挑选“最匹配”的 COMMIT。预选不是字段绑定、不是接受判定；其结果只在第 6 步参与比较，且最终 `COMMIT_PRECHECK` 未通过时不得提升为最终有效 COMMIT。

1. CCJ 帧结构、长度、摘要链、prev 链、sequence 连续性。
2. 用 `trust_root.writer_key_id` 公钥验 Writer 外层 `frame_signature`；失败 → `WRITER_FRAME_SIGNATURE_INVALID`。
3. 严格解析 Witness Receipt v2：提取 12 字段、Witness 身份、`witness_key_id`、counter、签名原文与字段 9；本步只解析与提取，**不宣称内层签名验证成功**。
4. 校验三标识绑定与 Trust Root：`external_witness_id → witness_id` 唯一命中、`witness_key_id ∈ witness_keys[witness_id]`、`key_purpose=witness_receipt`、未撤销且在有效期内；状态未知/查询不唯一均 fail closed；本步确定唯一可信验签公钥。
5. 使用第 4 步确定的唯一可信公钥验证 `witness_signature`（仅 `DOMAIN_WITNESS_RECEIPT_V2`）；失败 → `WITNESS_SIGNATURE_INVALID`。
6. 将内层字段 9 与上一段预选得到的、该 WITNESS_ACK 前序已验证前缀中的 `ValidatedCommitAnchor.record_digest` 比较；同时保留字段 10 `joint_decision_digest` 和 activation 三元组与该 COMMIT 的绑定检查。只接受 Prefix-Aware Index 中按 R3.2.4 §18.2/§18.3 规则唯一确定的 COMMIT 锚点；不得使用 candidate，不得由字段 9 反向挑选锚点。多个正常前序 COMMIT 不构成歧义；D 之后的 activation revocation 不用于改写该历史锚点判断。
7. 外层 `confirmed_record_digest` 与内层字段 9 raw32 精确比较。
8. 外层 `external_witness_id` 与内层字段 3 精确比较。
9. 外层 `witness_counter` 与内层字段 8 精确比较。

第 1–9 步全部成功前不得进入 counter 状态裁决，不得更新 `M(witness_id)`、不得写 SQLite 或任何持久化状态。最终全局 `COMMIT_PRECHECK` 仍由 R3.2.10-R1 在阶段一所有适用检查完成后输出；逐帧 `ValidatedCommitAnchor` 不等同于该最终枚举。

**认证状态边界（I1.0 D-2 同步）**：`Structurally Parsed Header`（第 1 步前，可确定性分派）→ `Unauthenticated Header`（第 1 步后、第 2 步前）→ `Writer-Authenticated Record`（第 2 步成功）→ `VerifiedWitnessAckCandidate`（第 1–9 步全成功）。`Writer signature success != Witness signature success != COMMIT semantic binding success != complete WITNESS_ACK validation success`。第 3 步解析成功、第 4 步 Trust Root 查询成功或公钥解析成功均**不等于**第 5 步签名验证成功；第 5 步成功也**不等于**第 6 步 anchor 绑定成功。counter 裁决只在 `VerifiedWitnessAckCandidate` 之后。

**防伪造论证**：Writer 若重写任何 Witness Receipt 字段，步骤 3 内层签名立即失败；Writer 只改外层镜像，步骤 6 立即失败；Writer 无 Witness 私钥，无法生成含期望 `witness_counter` 的有效 Receipt。两套公钥信任来源（`writer_key_id` 与 `witness_key_id`）分离，任一失陷不自动授予另一方权限。

### 6.7 Writer 生命周期与 fail closed（继承）

| 要素 | 裁决 | 等级 |
|---|---|---|
| 互斥持有者 | 单 Writer 进程持有互斥锁/进程租约；锁覆盖选 tail、分配 sequence、append、flush、读回校验 | `ARCH`；OS 实现 `UNKNOWN` |
| sequence ↔ append 原子 | 同一临界区内分配与 append；锁外不得分配；恢复按全局 sequence 连续+prev 链 fail closed | `ARCH`；`CCJ` 未实现，无 `SRC` |
| 多 Writer 冲突 | 取锁失败 `WRITER_CONFLICT` → S7，不 append、不重试抢占 | `ARCH` |
| Writer 崩溃后接管 | 只有外部 fencing token（单调 epoch/租约）能证明旧 Writer 已失去写权限才允许接管 | `ARCH`；实现/部署 `DEPLOY-UNKNOWN` |
| 无 fencing token | 旧 Writer 可能仍可写 → 双写/分叉无法排除 → P1/P4 在 `CCJ` 上标 `NOT_ESTABLISHED`/`DEPLOY-UNKNOWN` | `ARCH`/`DEPLOY-UNKNOWN` |

---

## 7. JointDecision 签名决定对象（H4 修订）

### 7.1 类型错误修正（继承）

`joint_decision_digest` 是 **SHA-256 摘要**，不是签名，不是可验签对象。`canonical.py:80-84`（S35）证明固定源码 `verify_signature` 接受 payload 而非 digest。摘要只用于绑定与比较。

### 7.2 JointDecision 对象字段（16 个：14 unsigned + 2 签名）

| # | 字段 | 类别 | 编码 | 约束 |
|---|---|---|---|---|
| 1 | `decision_version` | unsigned | uint8 | `1` |
| 2 | `decision_id` | unsigned | opaque UTF-8，长度前缀 uint32 BE | 1–128 字节，全局唯一 |
| 3 | `activation_id` | unsigned | opaque UTF-8，长度前缀 uint32 BE | 1–128 字节；仅 `==` 比较 |
| 4 | `activation_sequence` | unsigned | uint64 BE | 与 COMMIT 相等 |
| 5 | `config_version` | unsigned | uint64 BE | 与 COMMIT 相等 |
| 6 | `service_config_digest` | unsigned | raw 32 字节 | 与 COMMIT 配置摘要元组相等 |
| 7 | `executor_config_digest` | unsigned | raw 32 字节 | 同上 |
| 8 | `manifest_digest` | unsigned | raw 32 字节 | 同上 |
| 9 | `decision_policy_id` | unsigned | opaque UTF-8，长度前缀 uint32 BE | 1–128 字节 |
| 10 | `actor_id` | unsigned | opaque UTF-8，长度前缀 uint32 BE | **新增**；1–128 字节；激活主体逻辑身份，须与 Trust Root `actor_keys[actor_key_id].actor_id` 相等 |
| 11 | `actor_key_id` | unsigned | opaque UTF-8，长度前缀 uint32 BE | **新增**；1–128 字节；激活主体签名密钥标识，用于定位 Trust Root 公钥（§7.4） |
| 12 | `decider_id` | unsigned | opaque UTF-8，长度前缀 uint32 BE | 1–128 字节，须属于信任根决定者集合 |
| 13 | `decider_key_id` | unsigned | opaque UTF-8，长度前缀 uint32 BE | 1–128 字节，须属于信任根决定者密钥表且未撤销 |
| 14 | `decision` | unsigned | uint8 enum | `1=ACTIVATE`、`2=REJECT`；`REJECT` 不产生 COMMIT |
| 15 | `activation_confirmation_signature` | 签名 | Ed25519 64 字节 raw | 激活主体对 §7.3 消息的转签；**不进 unsigned 摘要输入** |
| 16 | `decision_signature` | 签名 | Ed25519 64 字节 raw | 决定者对 unsigned 字段 1–14 的签名 |

> 计数：unsigned 1–14（14 个），签名 15–16（2 个），共 **16** 个实例。`activation_confirmation_signature` 不进入 unsigned 摘要输入，但覆盖 `decision_signature`，从而绑定决定者签名；不签名自身。

### 7.3 摘要与签名的精确定义

```
jd_unsigned_bytes = concat(
    tag(u8,i) || len(u32be) || value(field_i)   for i = 1..14
)
joint_decision_digest = SHA-256(DOMAIN_JOINT_DECISION || jd_unsigned_bytes)
decision_signature    = Ed25519(decider_sk,  DOMAIN_JOINT_DECISION || jd_unsigned_bytes)
actor_confirm_msg    = jd_unsigned_bytes || tag(u8,16) || len(u32be,64) || decision_signature
activation_confirmation_signature = Ed25519(actor_sk, DOMAIN_SIGNATURE || actor_confirm_msg)
jd_full_bytes         = jd_unsigned_bytes
                      || tag(u8,15) || len(u32be,64) || activation_confirmation_signature
                      || tag(u8,16) || len(u32be,64) || decision_signature
```

- **覆盖关系**：`joint_decision_digest` 与 `decision_signature` 覆盖全部 14 个 unsigned 字段（含 `actor_id`/`actor_key_id`）；`activation_confirmation_signature` 覆盖 `jd_unsigned_bytes` **加** `decision_signature`，因此同时绑定决定者签名与激活主体身份，**不签名自身**（不含字段 15）。
- **编码纪律**：字段顺序固定 1→16；长度前缀 uint32 BE；opaque 值 UTF-8 无 NUL、1–128 字节；digest 32 字节、uint8 1 字节、uint64 8 字节、Ed25519 签名 64 字节；14 个 unsigned 字段必填且非空；未知字段 → `UNKNOWN_JOINT_DECISION_FIELD` fail closed。
- **禁止自引用**：任何签名的输入不得包含该签名自身的字节；`jd_full_bytes` 仅用于序列化/携带，不作为任何签名的输入。

### 7.4 激活主体公钥解析（确定性算法，H4 核心）

> `activation_confirmation_signature` 的验签主体**唯一**由 `actor_key_id` 经信任根解析确定。R3.2.5 §7.4 步 3 的模糊“`actor_key`”在此作废。

1. 取 JointDecision 字段 11 `actor_key_id`；
2. 在 Trust Root `actor_keys` 表中**精确查找**该 `actor_key_id`（不得按 `actor_id` 模糊匹配、不得自动择一、不得回退到 `decider_key_id`/COMMIT `key_id`）；
3. 检查 `key_purpose == "activation_confirmation"`、`revoked == false`、`not_before ≤ 验证时刻 ≤ expiry`；任一失败 → `ACTOR_KEY_UNAUTHORIZED` → S7；
4. 检查字段 10 `actor_id == actor_keys[actor_key_id].actor_id`；不等 → `ACTOR_IDENTITY_MISMATCH` → S7；
5. 用该表项的公钥按 §7.3 的 `actor_confirm_msg` 验 `activation_confirmation_signature`；失败 → `ACTIVATION_CONFIRMATION_INVALID`；
6. **与 COMMIT `key_id` 的关系**（唯一、无歧义）：E2 Activation State 的 `key_id` **必须**等于 JointDecision 字段 11 `actor_key_id`，`decided_by` **必须**等于字段 12 `decider_id`；不等 → `DECISION_ACTOR_BINDING_MISMATCH` → S7。两者是**同一标识**，不是两个可互换的密钥；验签始终以 `actor_key_id` 查表为准，COMMIT `key_id` 仅作一致性守卫，不独立指向另一把公钥。
7. 当前撤销优先（Stage F 语义）：若 Trust Root 还记录该 `activation_id` 或该 `actor_id` 已撤销 → `CURRENT_REVOKED`（S8），优先于任何 `OUTCOME_UNKNOWN`/恢复状态（§8.6）。该判断用于当前最终恢复判定，不用于 Stage B 单帧验签，也不追溯改写更早日志前缀中已成立的历史锚点或 Witness 绑定事实（R3.2.4 §18.2）。

### 7.5 Trust Root 激活主体密钥表结构（全部 `ARCH`，实现 `TODO`/`DEPLOY-UNKNOWN`）

```
actor_keys: map<actor_key_id, {
    actor_id:              opaque UTF-8,       # 与 JointDecision 字段 10 相等
    public_key:            Ed25519 raw 32,     # 验 activation_confirmation_signature
    key_purpose:           "activation_confirmation",  # 固定用途，禁止与 decider/writer/witness 复用
    not_before, expiry:    time,               # 有效期检查（§7.4 步 3）
    revoked:               bool,
    revocation_epoch:      uint64,
}>
```

- **密钥用途隔离**：`actor_key_id` 只用于激活确认；不得与 `decider_key_id`、`writer_key_id`、`witness_key_id` 同值或交叉复用；安装时校验；
- **撤销状态**：`revoked` 为真或当前 epoch ≥ `revocation_epoch` 即拒绝；
- **有效期**：`not_before`/`expiry` 必须包含验证时刻，越界拒绝；
- **表与决定者表分离**：`actor_keys` 与 `decider_keys` 是两个独立表，不得互相回退；决定者签名按 `decider_key_id` 查 `decider_keys`（R3.2.5 §7.4 步 2 保留）。

### 7.6 验证算法与绑定闭合（更新）

1. 解析 JointDecision 全部 16 字段；缺失/超长/空值/未知字段 → `JOINT_DECISION_FIELD_INVALID`；
2. 由 `decider_key_id` 查 `decider_keys`（未撤销/有效）验 `decision_signature` 对 `DOMAIN_JOINT_DECISION || jd_unsigned_bytes`；失败 → `DECISION_SIGNATURE_INVALID`。主体身份来自验签成功的信任根映射，**不是** `decider_id` 声明（S35）；
3. 按 §7.4 解析 `actor_key_id` 并验 `activation_confirmation_signature`；同时执行 COMMIT `key_id`/`decided_by` 一致性守卫；
4. 重算 `joint_decision_digest` 并与本 COMMIT payload 派生值逐字节比较；与 Witness Receipt 字段 10、SERVING_ADMITTED 引用的比较**不在 COMMIT 单体验证内执行**，统一由 Stage E 依赖记录验证通过 `ValidatedCommitAnchor` 完成；不等 → `DECISION_DIGEST_MISMATCH`；**不得**把 digest 交给任何验签函数；
5. 一致性：`decision == ACTIVATE`；`activation_sequence`/`config_version` 与 COMMIT 相等；`(service_config_digest, executor_config_digest, manifest_digest)` 与 COMMIT `config_content_identity` 逐项相等；否则 `DECISION_CONFIG_DIGEST_MISMATCH` → S7；
6. 单调性与重放检查沿用 R3.2.4 §4.2 阶段 6；整机快照回滚仍 `UNKNOWN`（D-P3）；
7. **绑定闭合证明**：`joint_decision_digest`、`decision_signature`、`activation_confirmation_signature` 均由同一 `jd_unsigned_bytes` 派生（后者另含 `decision_signature`）；COMMIT 携带完整 `jd_full_bytes`；Witness Receipt 字段 10 与 SERVING_ADMITTED 引用同一派生值。任一对象被替换都会导致摘要或两签名之一失配 → fail closed，自动择一被禁止。

### 7.7 COMMIT / Witness / SERVING_ADMITTED 绑定（继承）

- COMMIT 必须携带完整 JointDecision 对象（含两签名）作为 payload 字段 `joint_decision`，`joint_decision_digest` 为其不可变派生值（§11）；不得仅携带无法解析的 digest。
- Witness Receipt 字段 10 必须等于被确认 COMMIT 的派生摘要（§6.2/§6.6）。
- SERVING_ADMITTED 的 `joint_decision_digest` 必须等于被引用 COMMIT 的派生摘要。
- 三者任一不等 → `JOINT_DECISION_MISMATCH` → S7；不得自动择一或忽略。

---

## 8. 统一状态机（H5 修订）

### 8.1 唯一状态枚举（8 个，继承）

| # | 状态 | 定义 | 类别 |
|---|---|---|---|
| S1 | `CONFIG_NOT_COMMITTED` | 无有效 COMMIT，或尚未进入当前激活生命周期 | non-terminal |
| S2 | `CONFIG_COMMITTED` | 存在经完整扫描验证的 COMMIT；**不等于**可服务 | non-terminal |
| S3 | `SERVING_NOT_ADMITTED` | COMMIT 有效但无有效 `SERVING_ADMITTED` 事件 | non-terminal |
| S4 | `SERVING_ADMITTED` | 事件绑定/顺序/签名全部通过；**不等于** `EXECUTION_READY` | non-terminal |
| S5 | `EXECUTION_READY` | 首副作用门控 8 条件与 operation 校验全过的**准入状态**；**不代表副作用已发生，不证明 exactly-once** | non-terminal |
| S6 | `EXECUTION_OUTCOME_UNKNOWN` | 某 operation 有 INTENT 但无可信 RESULT/外部证据；禁止自动 redispatch | non-terminal |
| S7 | `RECOVERY_REQUIRED` | 扫描/完整性/绑定/快照/业务存储任一异常；普通请求路径不可绕过 | non-terminal（受控） |
| S8 | `CURRENT_REVOKED` | 当前 activation 被撤销或被新 activation 替代 | 当前生命周期内 terminal |

**优先级（高→低）**：`S8 CURRENT_REVOKED` > `S7 RECOVERY_REQUIRED` > `S6 EXECUTION_OUTCOME_UNKNOWN` > `S5 EXECUTION_READY` > `S4 SERVING_ADMITTED` > `S3 SERVING_NOT_ADMITTED` > `S2 CONFIG_COMMITTED` > `S1 CONFIG_NOT_COMMITTED`。撤销优先于不确定执行状态与恢复状态：撤销一旦成立，不得因重启、旧快照或 `OUTCOME_UNKNOWN`/恢复成功恢复为可执行。该优先级是**当前最终判定**规则；按 R3.2.4 §18.2 的最小候选定义（待确认），当前撤销不追溯改写更早日志前缀内的签名有效性、历史锚点选择或 Witness 绑定事实。

### 8.2 状态定义收紧（H5 核心之一）

- `CONFIG_COMMITTED` **不自动**等于 `SERVING_ADMITTED`；`SERVING_ADMITTED` **不自动**等于 `EXECUTION_READY`。
- `EXECUTION_READY`（S5）只表示“该 operation 的准入条件满足”，即 R3.2.4 §6.2 条件 1–8 + operation 级校验全过。**它不表示**：副作用已发生、只发生一次、外部已成功；状态机**不保证**“首副作用一次”（该性质依赖 §6.2 门控与 `execute_once` 单路径的实际实现，当前 `P6-C = NOT_ESTABLISHED`）。
- `EXECUTION_OUTCOME_UNKNOWN`（S6）禁止自动 redispatch；`RECOVERY_REQUIRED`（S7）不能被普通请求绕过。
- 任一状态无法可靠重建 → fail closed 到 S7；发现可信撤销 → S8（优先）。

### 8.3 状态转换图（更新：补 S7→S6、S7→S8、S7 自环）

```
 [S1 CONFIG_NOT_COMMITTED] --COMMIT_VALIDATED--> [S2 CONFIG_COMMITTED]
        ^                                            |  \
        | NEW_ACTIVATION_LIFECYCLE                    |   \ NO_SERVING_EVENT
        |                                            v    v
 [S8 CURRENT_REVOKED] <--REVOCATION-- (S1..S7)   [S4 SERVING_ADMITTED] <--ADMISSION_VALIDATED-- [S3 SERVING_NOT_ADMITTED]
        ^                                            |
        | REVOCATION_EVIDENCE                        | ADMISSION_GATE_PASSED
        |                                            v
 [S7 RECOVERY_REQUIRED] <--(S1..S6 异常)-- [S5 EXECUTION_READY] <--EXTERNAL_EVIDENCE_RESOLVED-- [S6 EXECUTION_OUTCOME_UNKNOWN]
        |  \                                          |
        |   \ RECOVERY_INCOMPLETE (self)              | OUTCOME_INDISTINGUISHABLE
        |    \                                        v
        |     \ CONFIG_OK_BUSINESS_UNRESOLVED --> [S6]
        |
        +-- FULL_RECOVERY_OK --> [S2]   (仅经 S3→S4→S5 再准入，不直接跳 S5)
```

### 8.4 完整转换表（25 行；每行一个具体 source/event）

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
| 11 | S4 | `ADMISSION_GATE_PASSED` | R3.2.4 §6.2 条件 1–8 全过 + operation 校验 | `CCJ` COMMIT+事件 + 门控输入一致 | S5 | **仅进入准入态**；实际副作用由门控与 `execute_once` 单路径执行，状态机不保证“一次” | 把 READY 当作副作用已发生；声称 exactly-once；re-sign；绕过门控 |
| 12 | S4 | `ADMISSION_BINDING_MISMATCH` | 恢复中发现 digest 与 COMMIT 不等 | 冲突帧 | S7 | 人工核查 | 服务 |
| 13 | S4 | `REVOCATION` | 同 #7 | 撤销证据 | S8 | 拒绝 | 恢复可执行 |
| 14 | S5 | `OPERATION_COMPLETED_VERIFIED` | `BEJ RESULT` 与 `ES` 行四字段一致（S34） | signed RESULT + ES 行 | S5 | 返回原 Receipt | re-sign；re-dispatch |
| 15 | S5 | `OUTCOME_INDISTINGUISHABLE` | INTENT 存在但无可信 RESULT/外部证据；或 ES 无行 | signed INTENT；RESULT 缺失 | S6 | 外部查询/人工受控；保留原 operation_id | 自动 redispatch；新 operation_id |
| 16 | S5 | `LOCAL_STATE_DIVERGED` | G2 DIVERGED/ROLLBACK_SUSPECTED；完整性失败（S23/S32） | checkpoint/完整性失败证据 | S7 | 受控恢复 | dispatch |
| 17 | S5 | `REVOCATION` | 同 #7 | 撤销证据 | S8 | 拒绝 | 继续执行 |
| 18 | S6 | `EXTERNAL_EVIDENCE_RESOLVED` | 可信未执行证据或人工双签 + 外部确认（`DEPLOY-UNKNOWN`/`TODO`） | 外部签名回执/审计记录 | S5 | 原 operation 受控执行 | 自动生成新 operation_id |
| 19 | S6 | `RESOLUTION_INCONCLUSIVE` | 证据不足 | 保留原证据 | S6 | 继续保持 | 放行；re-sign |
| 20 | S6 | `REVOCATION` | 同 #7；撤销优先于 OUTCOME_UNKNOWN | 撤销证据 | S8 | 拒绝并保留证据 | 恢复可执行 |
| 21 | S7 | `FULL_RECOVERY_OK` | `CONFIG_LAYER_OK ∧ BUSINESS_LAYER_OK ∧ EXECUTION_RESOLVED ∧ ¬REVOKED`（§8.5 全部子项） | CCJ 有效前缀 + 重派生 serving + BEJ `verify_integrity` 计数 + IS/signed 一致报告 + ES 四字段对账报告 | S2 | 重新派生 `serving_state`；**仅从 S2 经 S3→S4→S5 再准入** | 直接跳 S5；dispatch；re-sign；自动 INSERT |
| 22 | S7 | `CONFIG_OK_BUSINESS_UNRESOLVED` | `CONFIG_LAYER_OK ∧ (¬BUSINESS_LAYER_OK ∨ ¬EXECUTION_RESOLVED) ∧ ¬REVOKED` | CCJ 有效前缀 + 业务层失败/不可区分证据 | S6 | 外部查询/人工受控；保留原 operation_id | 自动 redispatch；新 operation_id；自动 INSERT |
| 23 | S7 | `REVOCATION_EVIDENCE` | 扫描中发现决定者签名的撤销证据（或新 activation 生效） | 撤销证据 | S8 | 拒绝并保留证据 | 恢复为可执行；复用旧授权 |
| 24 | S7 | `RECOVERY_INCOMPLETE` | §8.5 任一必需检查失败或 `UNKNOWN` | 失败/未知判定记录 | S7 | 继续受控恢复 | 服务；dispatch；跳过检查 |
| 25 | S8 | `NEW_ACTIVATION_LIFECYCLE` | 管理员显式新决定，新 `activation_id`，旧撤销完成 | 新 signed COMMIT（新生命周期） | S1 | 进入新配置流程 | 复用旧 activation 授权 |

> 状态数 **8**，转换数 **25**。每条转换均给出 source/event/guard/durable evidence/target/allowed/forbidden 七列；无缺省守卫。

### 8.5 分层恢复守卫（H5 核心之二：S7 离开条件）

S7 → 任何非 S7 状态，必须**分别**判定三层，不得用 CCJ 扫描通过替代业务层判定：

**（a）`CONFIG_LAYER_OK`** — 配置层：

1. `CCJ` 全量严格切帧：中间损坏 fail closed、尾部残缺 `TAIL_PARTIAL` → 不通过；
2. 帧级摘要链/`record_digest`/`previous_record_digest` 连续、无同 sequence 分叉、无同版本不同内容；
3. 每帧签名验证通过（COMMIT / WITNESS_ACK / SERVING_ADMITTED 按类型分派，§6.6）；
4. WITNESS_ACK 内层验签 + `witness_counter` 单调裁决通过（§6.3）；
5. JointDecision 决定者签名 + 激活主体转签 + 摘要绑定全部通过（§7.6）；
6. SERVING_ADMITTED 绑定/顺序/签名通过；
7. 未发现撤销证据；`serving_state` 可重派生。

**（b）`BUSINESS_LAYER_OK`** — 业务存储层：

1. `BEJ` `verify_integrity()` 全量通过：helper 列与 signed entry 一致、seq 连续、prev 链、entry 摘要/签名、INTENT-before-RESULT、checkpoint 数量/摘要/签名头绑定（S32）；
2. `IS` 索引与 signed `BEJ` Entry 一致：无 `IDEMPOTENCY_STATE` 冲突；缺失索引仅允许由 N3 signed fallback 找回**已存在且签名有效**的 Entry，不得创造 Entry（S26/S27）；
3. `ES`/`ECLS` 对每个有 RESULT 的 operation 完成四字段对账（`operation_id`/`binding_digest`/`result`/`receipt`，S34）：无缺行、无缺字段、无不可解析、无冲突；缺行按 H1′ fail closed，**不得**用 `restore_completed` 自动补行（S31）。

**（c）`EXECUTION_RESOLVED`** — 执行结果层：

1. 不存在“有 INTENT 但无可信 RESULT/外部证据”的 operation；
2. `ES` 有行但 `BEJ RESULT` 缺失时，Either ECLS 命中且四字段一致，或判定不可区分 → 归入未解决；
3. 外部证据缺失/不可查询（`DEPLOY-UNKNOWN`）→ 未解决。

**离开裁决**：

| 条件组合 | 转换 | target |
|---|---|---|
| a ∧ b ∧ c ∧ ¬撤销 | `FULL_RECOVERY_OK`（#21） | S2（再从 S2 逐级准入） |
| a ∧ (¬b ∨ ¬c) ∧ ¬撤销 | `CONFIG_OK_BUSINESS_UNRESOLVED`（#22） | S6 |
| 发现撤销证据（任意层） | `REVOCATION_EVIDENCE`（#23） | S8（**最高优先**，压过 #21/#22） |
| 任一必需检查失败或 `UNKNOWN` | `RECOVERY_INCOMPLETE`（#24） | S7（自环） |

- **配置层恢复成功 ≠ 业务执行恢复成功**：a 成立只说明 `CCJ` 可用；只有 b、c 同时成立才允许 #21；这是 R3.2.5 第 21 行缺失的守卫。
- S7 → S2 **不得**直接跳到 S5：仍须经 S2→S3→S4→S5 逐级门控（#4/#5/#8/#11）。
- 快照/回滚、`UNKNOWN` 物理状态一律使对应层检查不通过 → #24 自环或 #23 撤销，不得 #21。

### 8.6 初始、终态与重启重建（更新）

- **初始状态**：`CONFIG_NOT_COMMITTED`（S1）。
- **终态**：当前 `activation_id` 生命周期内 S8 为 terminal；只能经 `NEW_ACTIVATION_LIFECYCLE`（#25）进入新生命周期。
- **重启恢复重建规则**（`ARCH`）：

  1. 执行 §8.5(a) 配置层判定；任一异常 → S7；
  2. 检查最新有效 COMMIT 是否撤销（含 §7.4 步 7 的 actor/activation 撤销）→ S8；无 COMMIT → S1；
  3. 有 COMMIT 无有效 type 3 → S3；有且绑定全过 → S4；
  4. 执行 §8.5(b)(c) 业务层与结果层判定：有 operation 不可区分 → S6；完整性失败 → S7；
  5. 门控全过 → S5；**不能可靠重建任何一步 → fail closed 到 S7**；
  6. 撤销优先级最高：重启时若检测到撤销直接 S8，不受 S6/S7 既有状态影响；旧快照不得把 S8 自动恢复为可执行。

---

## 9. P1–P6 / D-P0–D-P4 性质状态表

### 9.1 安全性质（P1–P6，P6-B2/P6-C 固定）

| 性质 | 定义 | 证据 | 最终状态 |
|---|---|---|---|
| P1 | 已提交版本不可回退 | `ARCH`/`SRC`；`CCJ` Writer fencing `DEPLOY-UNKNOWN` | D-P0-L 内 `ESTABLISHED_UNDER_ASSUMPTIONS`；D-P1+ `NOT_ESTABLISHED`；`CCJ` 写者接管 `NOT_ESTABLISHED`（无 fencing） |
| P2 | 实际配置绑定共同决定 | `ARCH`（§7 JointDecision + 摘要元组） | `ESTABLISHED_UNDER_ASSUMPTIONS` |
| P3 | 原始强实时双端 ACTIVE | `ARCH` | `NOT_ESTABLISHED` |
| P3′ | 租约内有界陈旧性 | `ARCH` | `DESIGN_CANDIDATE` |
| P4 | 激活决定不可重放 | `ARCH`（§7 decision_id/sequence + 双签 + §6.3 witness 计数） | 协议层 `ESTABLISHED_UNDER_ASSUMPTIONS`；整机回滚 `UNKNOWN`；Witness 计数持久化 `TODO` |
| P5 | 未知密钥或版本 fail closed | `ARCH`/`SRC` | 协议层 `ESTABLISHED_UNDER_ASSUMPTIONS`；实现 `TODO` |
| P6-A | 本地 `(operation_id, phase)` 幂等 | `SRC` S26/S27 | `ESTABLISHED_UNDER_ASSUMPTIONS` |
| P6-B1 | `BEJ` replay 不 dispatch | `SRC` S33 | `ESTABLISHED_UNDER_ASSUMPTIONS` |
| P6-B2 | `OUTCOME_UNKNOWN` 不自动 redispatch | `SRC` S23/S29 反证：当前会继续 T11→T12 | **`NOT_ESTABLISHED`（固定前提）** |
| P6-B3 | 有可信未执行证据后受控执行 | `DEPLOY-UNKNOWN`/`TODO` | `NOT_ESTABLISHED` |
| P6-C | 外部副作用 exactly-once | `DEPLOY-UNKNOWN`；上游 S9 否认本机证明 | **`NOT_ESTABLISHED`（`EXACTLY_ONCE_NOT_ESTABLISHED`）** |
| P6-D | Receipt 与本地 `BEJ` 记录一致 | `SRC` S34（限本地） | `ESTABLISHED_UNDER_ASSUMPTIONS`；外部真实结果未证 |

### 9.2 D-P0 分层收紧（H4 之外的第四项修复）

> R3.2.5 把 D-P0 整体标 `ESTABLISHED`（ARCH 设计模型内），与“CCJ 未实现、flush 契约未验证”并列，容易被误读为系统已具备能力。本轮拆为**逻辑层**与**物理层**，分别标注证据等级与前提。

| 层 | 编号 | 故障场景 | 保证（推论/事实） | 前提 | 等级 |
|---|---|---|---|---|---|
| 逻辑层 | D-P0-L | 进程崩溃（OS 与 SQLite 正常） | 未提交 SQLite 事务按正常回滚语义不可见；已 COMMIT 的 SQLite 事务逻辑可见；内存态丢失 | 进程崩溃但 OS 持续运行、SQLite 事务管理器执行恢复、DB 文件健康；仅对 `BEJ`/`IS`/`ES`/`ECLS` 成立 | `ESTABLISHED_UNDER_ASSUMPTIONS`（`ARCH` 模型内推论 + `SRC` S22/S25/S36 事务代码；**不是系统能力声明**） |
| 逻辑层 | D-P0-L-ECLS | 进程崩溃 + 同库事务 | `ES` 完成行与 `ECLS` 状态/游标同提交或同回滚（S21/S22） | 同 con 同事务 | `ESTABLISHED_UNDER_ASSUMPTIONS`（`SRC`） |
| 物理层 | D-P0-P | 进程崩溃后 `CCJ` 已 flush 完整帧可读 | 仅在 `append+flush+读回校验` 已实现且存储履行 flush 契约时成立 | `CCJ` 尚未实现；flush/FUA 契约未验证 | `NOT_ESTABLISHED` / `TODO`（**不得**标 `ESTABLISHED`） |
| 物理层 | D-P0-P-SQLITE | 进程崩溃后 SQLite 已提交数据安全 | `PRAGMA synchronous=FULL`/WAL（S36）表明源码意图，但物理持久依赖 OS/文件系统 | 未经掉电/崩溃实测 | `UNKNOWN`（不声称 OS 崩溃或掉电持久） |

**其余故障模型（不变，等级对齐）**：

| 编号 | 故障模型 | 保证 | 不保证 | 状态 |
|---|---|---|---|---|
| D-P1 | OS 崩溃 | 预期已 flush 内容保留（未实测） | 目录项持久化、WAL 物理结果 | `UNKNOWN` |
| D-P2 | 突然断电 | 无实测保证 | 一般本地写入掉电持久 | `NOT_ESTABLISHED` |
| D-P3 | 快照/管理员回滚 | 本机无保证；Witness 可检测（若部署，且计数单调 §6.3 成立） | 曾服务痕迹不可回退；Witness 持久化未实现 | `NOT_ESTABLISHED`；Witness `DEPLOY-UNKNOWN`/`TODO` |
| D-P4 | 见证失效/冲突 | 见证可信且计数单调时可检出 D-P3 | 见证失陷/分区/计数回退 | `DEPLOY-UNKNOWN`/`NOT_ESTABLISHED` |

### 9.3 证据等级术语一致性（全文统一）

| 等级 | 允许用法 | 本文件对应 |
|---|---|---|
| `ESTABLISHED` | 仅用于固定源码可证的**代码事实** | S21–S36（`SRC`） |
| `ESTABLISHED_UNDER_ASSUMPTIONS` | 明确假设下的 `ARCH` 逻辑推论；**不等于系统能力** | D-P0-L（进程崩溃逻辑层）、P1/P2/P4/P5/P6-A/B1/D 的协议层 |
| `DESIGN_CANDIDATE` | 设计候选，尚未建立 | P3′ |
| `NOT_ESTABLISHED` | 未建立 / 被源码反证 / 未实现 | P3、P6-B2、P6-B3、P6-C、D-P0-P、D-P1+（部分）、Writer fencing、Witness 计数持久化 |
| `UNKNOWN` | 缺证据，不得推断 | SQLite 掉电/WAL 物理、OS 崩溃、外部系统能力、快照可检测性 |
| `TODO` | 未实现 | `CCJ` 编码/flush、Writer+P6-B2 门控、人工恢复、Witness 计数持久化、Trust Root 表实现 |
| `DEPLOY-UNKNOWN` | 生产/外部未验证 | Witness/决定者/激活主体/Writer 密钥安装、生产装配、外部业务系统 |

> 禁止把 `ESTABLISHED_UNDER_ASSUMPTIONS` 简写为 `ESTABLISHED`；禁止把 `ARCH` 推论写成 `SRC`；禁止把 `TEST` 断言写成 `TEST-RUN`。

### 9.4 不得推导清单（更新）

- P6-A ⇏ P6-C；P6-B1 ⇏ P6-B2；P6-B2 的策略定义 ⇏ 源码已实现全局门控；P6-B2 ⇏ P6-B3；
- `BEJ RESULT` 签名有效 ⇏ 外部执行真实；`BEJ` 完整 ⇏ `ES` 已提交；`ES` 行存在 ⇏ `BEJ RESULT` 存在；`IS` 索引缺失 ⇏ 无 signed Entry；
- `CCJ` Commit Point ⇏ 服务准入 ⇏ 首副作用成立；`WITNESS_ACK` 存在 ⇏ D-P3 已防御（依赖 Witness 部署与计数单调）；
- `ARCH` 设计 ⇏ `SRC` 实现；`TEST` 断言存在 ⇏ `TEST-RUN`；**D-P0-L 逻辑推论 ⇏ 系统已具备持久化能力**；D-P0-L（进程崩溃逻辑）⇏ D-P0-P（物理帧可读）⇏ D-P1/D-P2（OS/掉电）。

---

## 10. 域分离常量表（H6 继承，本轮不改字节）

### 10.1 精确字节（v2 Domain 显式化）

| 常量 | ASCII 可见表示（含末尾 NUL） | 十六进制（空格分隔） | 实际字节数 | 使用位置 | 版本规则 |
|---|---|---|---|---|---|
| `DOMAIN_PAYLOAD` | `IAM2-PAYLOAD-v1\0` | `49 41 4D 32 2D 50 41 59 4C 4F 41 44 2D 76 31 00` | **16** | `payload_digest = SHA256(DOMAIN_PAYLOAD || payload_bytes)` | v1 固定；升级需新常量并双版本并存 |
| `DOMAIN_RECORD` | `IAM2-RECORD-v1\0` | `49 41 4D 32 2D 52 45 43 4F 52 44 2D 76 31 00` | **15** | `record_digest = SHA256(DOMAIN_RECORD || record_core)` | v1 固定；同上 |
| `DOMAIN_SIGNATURE` | `IAM2-SIG-v1\0` | `49 41 4D 32 2D 53 49 47 2D 76 31 00` | **12** | `frame_signature`、激活确认签名（§7.3）、所有帧签名 | v1 固定；同上 |
| `DOMAIN_WITNESS_RECEIPT_V1` | `IAM2-WITNESS-RECEIPT-v1\0` | `49 41 4D 32 2D 57 49 54 4E 45 53 53 2D 52 45 43 45 49 50 54 2D 76 31 00` | **24** | 历史 v1 Receipt 定义（保留，不作当前验签） | v1 历史；不得 fallback |
| `DOMAIN_WITNESS_RECEIPT_V2` | `IAM2-WITNESS-RECEIPT-v2\0` | `49 41 4D 32 2D 57 49 54 4E 45 53 53 2D 52 45 43 45 49 50 54 2D 76 32 00` | **24** | 当前 Witness Receipt v2 内层签名（§6.2） | v2 固定；唯一使用 |
| `DOMAIN_JOINT_DECISION` | `IAM2-JOINT-DECISION-v1\0` | `49 41 4D 32 2D 4A 4F 49 4E 54 2D 44 45 43 49 53 49 4F 4E 2D 76 31 00` | **23** | `joint_decision_digest` 与 `decision_signature`（§7.3） | v1 固定；同上 |

### 10.2 拼接与终止规则

1. 每个常量由**纯 ASCII 可见字符 + 单个 `0x00`** 组成；禁止 UTF-8 可变长编码、禁止隐式编码、禁止省略或重复 NUL；
2. 常量作为对应哈希/签名输入的**第一段固定字节**，直接前置拼接，不加额外长度前缀；
3. 六个常量两两不同且无前缀包含关系（长度 16/15/12/24/24/23，主体互异）；
4. 版本升级必须定义新字节值（v2 常量），旧常量继续用于验证旧对象；不得“原地改字节”；
5. 任何验签输入不得把摘要本身当 payload（§7.1/S35）；签名验证一律重建原始 canonical bytes；
6. `activation_confirmation_signature` 用 `DOMAIN_SIGNATURE`；当前 Witness Receipt v2 的 `witness_signature` **只**用 `DOMAIN_WITNESS_RECEIPT_V2`。`DOMAIN_WITNESS_RECEIPT_V1` 仅作历史定义保留，v2 验签失败后不得自动尝试 v1 或其他 Domain。
7. **WITNESS_ACK 帧级摘要域（D-2 同步）**：type 2 的候选独立域常量为 `IAM2-WITNESS-ACK-PAYLOAD-v1\0`（28B），其正式授权为 `BLOCKED_PENDING_PROTOCOL_AUTHORIZATION`；域分派键与状态见 R3.2.4 §5.3.1 / §5.3.2。本表 1–6 项常量不受影响。

---

## 11. Schema 与字段计数（更新）

### 11.1 本轮 Schema 变化

| 层级 | 变化 | 说明 |
|---|---|---|
| E3 | `joint_decision` 对象 14 → **16 字段**（新增 `actor_id`、`actor_key_id`） | §7.2；digest 仍为派生值 |
| E3 | `witness_receipt` 对象为 **v2 / 12 字段**（11 unsigned + 1 签名；字段 1 版本固定 2） | §6.2；R5.1.8 与当前实现对齐 |
| E3 | 外层 `witness_counter` 降级为**派生镜像** | 必须与内层字段 8 相等，不独立赋予语义（§6.3） |
| 派生 | `serving_state`、`joint_decision_digest` | 不计入持久化输入字段 |

### 11.2 字段计数（可逐项复算）

| 类别 | 字段 | 数量 |
|---|---|---|
| E1 Trust Root 顶层 | schema, deployment_id, root_key_digest/root_cert_digest, min_base, witness_identity, algorithm_suite | 6 |
| E2 Activation State 顶层 | activation_id, activation_sequence, config_version, epoch, sequence, service_config_digest, executor_config_digest, manifest_digest, decided_by, key_id, not_before, expiry, revocation_epoch | 13 |
| E3 Commit/Witness 顶层 | commit_record_digest, commit_state, external_witness_id, witness_counter(镜像), witness_receipt, confirmed_record_digest, joint_decision, durability_level | 8 |
| **帧层持久化槽位合计** | 6 + 13 + 8 | **27** |
| E4* 事件 payload | activation_id, activation_sequence, config_version, commit_record_digest, joint_decision_digest, event_reason | 6 |
| **帧层字段实例合计** | 27 + 6 | **33** |
| 内嵌签名对象字段 | JointDecision **16**（unsigned 14 + 签名 2）+ WitnessReceipt **12**（unsigned 11 + 签名 1） | **28** |
| **全部持久化字段实例（槽位 + 内嵌展开）** | 33 + 28 | **61** |
| 派生（不计入） | serving_state, joint_decision_digest（两处引用实例仍按槽位计） | 0 |

> 33 为**帧层槽位实例数**，与 R3.2.4/R3.2.5 的 33 对齐（E3 顶层槽位数量不变，仅内部对象字段增加）；28 为两个内嵌对象的展开字段（R3.2.5 为 24，本轮 +4 = `witness_counter` + `external_witness_id` 进入 WitnessReceipt、`actor_id` + `actor_key_id` 进入 JointDecision）；61 为实例总数。
R5.1.8 同步：WitnessReceipt 固定为 v2（12 字段，11 unsigned + 1 signature）；JointDecision 固定为 16 字段（14 unsigned + 2 signature）。27/33/61 口径不变；E3 的 `joint_decision` 槽位承载完整对象，`joint_decision_digest` 仍是派生比较值，不作为独立持久化输入字段。

### 11.3 与状态转换守卫的对应

- §8 转换 #1/#5/#11/#21/#22 的 guard 读取：`joint_decision`（§7 全验证）、`joint_decision_digest`、`commit_record_digest`、`activation_id`/`activation_sequence`/`config_version`、Witness Receipt 字段 8/9/10/11、SERVING_ADMITTED 六字段、BEJ RESULT 四字段、ES 行四字段；
- 任一字段缺失/类型错误/摘要不等/计数冲突 → 对应 fail closed（S7），不得降级为“近似通过”。

---

## 12. 威胁模型与信任根

- **对手能力**：OS/Administrators/SYSTEM 失陷、整机快照/管理员回滚（D-P3）、外部 Witness 失陷/分区/计数回退（D-P4）、Writer 改写外层镜像与重放旧帧、外部业务系统不可查询/不可幂等（`DEPLOY-UNKNOWN`）。
- **信任根内容**：决定者集合与 `decider_keys`、**激活主体 `actor_keys`（§7.5）**、Writer 公钥 `writer_key_id`、Witness 身份/单射映射/公钥表（§6.4）、`min_base`、算法套件、`deployment_id`（均为 `ARCH`，实现 `TODO`/`DEPLOY-UNKNOWN`）。
- **签名主体判定**：一律通过“信任根 key_id → 公钥 → 验签成功”确定；禁止从 payload 未认证声明推断（§6.2/§6.4/§7.4/§7.6/S35）。
- **域分离**：五个常量见 §10；跨用途重放由不同域常量阻断；激活确认复用 `DOMAIN_SIGNATURE` 但消息含 `decision_signature`，不与帧签名互换。
- **配置层与业务层隔离**：`CCJ` 恢复不读取 `BEJ`/`IS`/`ES` 证据；业务层恢复读取配置结果作为授权前置，但不反向写入 `CCJ`（R3.2.4 §10 保留）。S7 离开判定显式分三层（§8.5），不混用。
- **本地软件边界**：不抵抗任意进程内代码执行；one-shot dispatch capability 是正常 API 路径约束（S30），不是内存攻击防御。

---

## 13. 未决问题与部署未知

| # | 问题 | 等级 | 影响 |
|---|---|---|---|
| Q1 | `CCJ` 帧编码、Writer 锁、fencing token、flush/FUA、读回校验实现 | `TODO`/`UNKNOWN` | P1/P4、D-P0-P、D-P1–D-P3 |
| Q2 | Witness 服务部署、可信性、**单调 `witness_counter` 的持久化与崩溃恢复**、密钥安装 | `DEPLOY-UNKNOWN`/`TODO` | D-P3/D-P4、H3、P4 |
| Q3 | JointDecision 决定者/**激活主体 `actor_keys`** 表与生产入口装配 | `DEPLOY-UNKNOWN`（上游 `PRODUCTION_WIRING_ABSENT`） | P2/P4、H4 |
| Q4 | P6-B2 全局恢复门控实现（当前 S23/S29 会 dispatch） | `TODO` | P6-B2 固定 `NOT_ESTABLISHED` |
| Q5 | 外部业务系统幂等/查询/共享事务能力 | `DEPLOY-UNKNOWN` | P6-B3/P6-C、`EXECUTION_RESOLVED` |
| Q6 | 人工受控恢复（授权、证据、审计格式、防重复） | `TODO` | S6 状态消解、#18/#22 |
| Q7 | Windows 文件 API / SQLite 掉电语义 / WAL 物理残留 | `UNKNOWN` | D-P0-P-SQLITE、D-P1/D-P2、§4 物理层 |
| Q8 | 并发快照 `end_offset` 与 generation 可验证实现 | `SNAPSHOT_CONSISTENCY_NOT_ESTABLISHED` | S3→S7（#9）、§8.5(a) |
| Q9 | `DaclView` 顺序扩展与真实 Windows 多账户测试 | `UNKNOWN`/`TODO` | C9 |
| Q10 | 强实时 P3 与 P3′ 十项要素 | `NOT_ESTABLISHED`/`DESIGN_CANDIDATE` | P3/P3′ |
| Q11 | §7.5 `actor_keys` 与 E2 `key_id` 的**实际生产装配一致性** | `TODO`/`DEPLOY-UNKNOWN` | §7.4 步 6 守卫 |

---

## 14. R3.2.5 → R3.2.6 差异表与一致性核查

### 14.1 差异表

| 维度 | R3.2.5 | R3.2.6 | 性质 |
|---|---|---|---|
| Witness 计数 | 外层 payload `witness_counter`，仅 Writer 外层签 | 内层 Receipt 字段 8，Witness 签名保护；外层降为镜像且须相等（§6.2/§6.3/§6.6） | **H3** |
| 三标识绑定 | 未定义 | `external_witness_id → witness_id` 单射 + `witness_key_id ∈ witness_keys[witness_id]`（§6.4） | **H3** |
| 计数裁决 | 只写“单调、无冲突” | 5 类明确裁决（advance/duplicate/conflict/replay/identity），单调以内层已验签值为准（§6.3） | **H3** |
| 激活主体密钥 | “COMMIT 的 actor_key”未定义 | 新增 `actor_id`/`actor_key_id`；`actor_key_id → actor_keys → 公钥 → 验签` 确定性路径（§7.2/§7.4/§7.5） | **H4** |
| 决定对象字段 | JointDecision 14 字段 | JointDecision 16 字段；转签覆盖 `jd_unsigned_bytes + decision_signature`、不自签（§7.2/§7.3） | **H4** |
| S7 离开守卫 | 仅 CCJ 扫描通过 | 三层守卫 `CONFIG_LAYER_OK ∧ BUSINESS_LAYER_OK ∧ EXECUTION_RESOLVED`（§8.5） | **H5** |
| S7 转换 | 仅 `FULL_SCAN_OK→S2` | 4 条出边：#21→S2、#22→S6、#23→S8、#24 自环；撤销最高优先（§8.4） | **H5** |
| EXECUTION_READY | “首副作用（一次）”写入动作 | 明确为“准入态，不代表副作用已发生/一次”（§8.1/§8.2/#11） | **H5** |
| D-P0 | 整体 `ESTABLISHED`（ARCH 模型内） | 拆 D-P0-L（`ESTABLISHED_UNDER_ASSUMPTIONS`，逻辑推论）与 D-P0-P（`NOT_ESTABLISHED`/`TODO`，物理层）（§9.2） | **D-P0** |
| 状态数 / 转换数 | 8 / 22 | 8 / **25** | **H5** |
| 字段实例 | 帧层 33 / 全部 57 | 帧层 33 / 全部 **61**（内嵌对象 24→28） | 关联 |
| 域常量 | 5 个，16/15/12/24/23 | 不变（审查通过项） | 保持 |
| P6-B2 / P6-C | `NOT_ESTABLISHED` | 不变（固定前提） | 保持 |
| 最终状态 | `READY_FOR_R3_2_5_INDEPENDENT_REVIEW` | `READY_FOR_R3_2_6_INDEPENDENT_REVIEW` | 状态 |

> 本表只描述差异，不表示 R3.2.5 已通过独立审查；H1/H2/H6 的通过结论不因本表重置。

### 14.2 跨章节一致性核查

| # | 核查项 | 结论 | 依据 |
|---|---|---|---|
| 1 | Witness Receipt 字段、canonical bytes、签名输入、Schema 计数一致 | 一致：12 字段（11 unsigned + 1 sig）；`witness_unsigned_bytes = tag1..11`；`witness_signature` 不含自身；Schema 内嵌对象 12 字段、总 61 | §6.2/§11.1/§11.2 |
| 2 | Writer 外层签名与 Witness 内层签名不相互替代；计数单调只以内层为准 | 一致：验签顺序先 Writer 后 Witness；外层镜像须等于内层字段 3/8；单调裁决用内层已验签值 | §6.3/§6.5/§6.6 |
| 3 | JointDecision 决定者/激活主体密钥来源明确 | 一致：`decider_key_id → decider_keys`、`actor_key_id → actor_keys`，两表分离、不回退；COMMIT `key_id == actor_key_id`、`decided_by == decider_id` 守卫 | §7.4/§7.5/§7.6 |
| 4 | COMMIT / WITNESS_ACK / SERVING_ADMITTED 对同一 activation 绑定一致 | 一致：三者 `joint_decision_digest` 同一派生值；Witness 字段 9/10/5/6/7 与 COMMIT 相等 | §6.6 步 5/§7.6/§7.7 |
| 5 | S7 恢复守卫与重启流程一致 | 一致：§8.6 重启规则逐步引用 §8.5(a)(b)(c)；§8.4 #21/#22/#23/#24 守卫逐项对应三层判定 | §8.4/§8.5/§8.6 |
| 6 | 状态机不暗示自动 redispatch / exactly-once | 一致：S5 定义为准入态；#11 禁止“一次/已发生/exactly-once”；S6 禁止 redispatch；P6-B2/P6-C 未上调 | §8.1/§8.2/§8.4/§9.1 |
| 7 | D-P0 与 D-P1–D-P4 的证据等级一致 | 一致：D-P0-L `ESTABLISHED_UNDER_ASSUMPTIONS`、D-P0-P `NOT_ESTABLISHED`/`TODO`；D-P1 `UNKNOWN`、D-P2 `NOT_ESTABLISHED`；无 `ESTABLISHED` 误标 | §9.2/§9.3/§9.4 |
| 8 | 域常量与全部签名算法一致 | 一致：当前 Witness v2=`DOMAIN_WITNESS_RECEIPT_V2`（V1 仅历史、不 fallback）；激活确认=`DOMAIN_SIGNATURE`；决定者签名/摘要=`DOMAIN_JOINT_DECISION`；帧签名=`DOMAIN_SIGNATURE`；无抽象名代替字节 | §10/§6.2/§6.5/§7.3 |
| 9 | `commit_record_digest` 始终为不可变派生值 | 一致：由 `record_core` 单向派生；被 WITNESS_ACK/SERVING_ADMITTED 引用时不重算、不改写 | §5.1/§6.2/§11.2 |
| 10 | 不把 `ARCH` 写成 `SRC`、`TEST` 写成 `TEST-RUN` | 一致：`SRC` 仅限 §3.1 S21–S36；`TEST-RUN` 为空；CCJ/Writer/Witness/Trust Root 设计均标 `ARCH`/`TODO`/`DEPLOY-UNKNOWN` | §3.1/§16.1 |
| 11 | 历史源码基线仍为 `305a7d6` | 一致：所有 `SRC` 经 `git show 305a7d6:<path>` 实读；S36 为新增实读；未用当前 HEAD | 文档头/§3.1 |
| 12 | H1/H2/H6 已通过项未被降低或重开 | 一致：§3–§5、§10 原样继承；差异表标“保持/继承” | §1.2/§3–§5/§10/§14.1 |

---

## 15. 独立审查清单

建议优先攻击：

1. **§6.2–§6.6（H3）**：`witness_counter` 是否真正进入 `witness_unsigned_bytes` 并被内层签名覆盖？Writer 改外层镜像/旧 Receipt 重放/同计数不同内容是否被 §6.3 表逐类 fail closed？三标识单射映射是否可被绕过？
2. **§7.2–§7.6（H4）**：`actor_key_id → actor_keys → 公钥 → 验签` 是否唯一确定、无回退到 `decider_key_id`/COMMIT `key_id`？转签是否覆盖 `jd_unsigned_bytes + decision_signature` 且不自签？COMMIT `key_id == actor_key_id` 守卫是否落地？撤销/有效期是否检查？
3. **§8.4–§8.6（H5）**：S7 四条出边守卫是否等价于 §8.5 三层判定？`CONFIG_LAYER_OK` 单独成立是否仍被禁止直接 #21？`EXECUTION_READY` 是否不再暗示副作用已发生/一次？撤销是否压过 #21/#22？
4. **§9.2–§9.4（D-P0）**：D-P0-L 是否始终标 `ESTABLISHED_UNDER_ASSUMPTIONS` 而非 `ESTABLISHED`？D-P0-P 是否 `NOT_ESTABLISHED`/`TODO`？OS 崩溃/掉电/WAL 残留是否仍 `UNKNOWN`？全文是否有等级简写污染？
5. **§11（计数）**：WitnessReceipt 12、JointDecision 16、内嵌 28、总 61 是否可逐项复算？帧层 33 是否真的未变？
6. **证据纪律**：是否把 `ARCH` 写成 `SRC`、`TEST` 写成 `TEST-RUN`、把设计门控写成已实现？历史源码基线是否仍 `305a7d6`（含新增 S36）？P6-B2/P6-C 是否始终 `NOT_ESTABLISHED`？
7. **已通过项回归**：H1 时序（dedup 在 INTENT/门控之后）、H2 四存储边界、H6 五个字节长度是否被本轮意外改动？

---

## 16. 最终状态与证据分类

### 16.1 证据分类汇总

| 分类 | 本文件覆盖 |
|---|---|
| `SRC` | §3.1 的 S21–S36（本轮 `git show 305a7d6` 实读，含新增 S36）；§3.2–§3.3 真实调用时序 |
| `ARCH` | §5–§8、§10–§12 的协议设计、状态机、签名模型、三层次恢复守卫、故障裁决 |
| `TEST` | 本轮未新增测试断言；仅引用上游既有断言的存在性 |
| `TEST-RUN` | **无**；本轮未运行任何代码测试 |
| `UNKNOWN` | SQLite 掉电/WAL 物理残留、OS 崩溃、Windows 文件语义、外部系统能力、快照可检测性 |
| `TODO` | `CCJ` 编码/flush、Writer+P6-B2 门控、人工恢复、Witness 计数持久化、Trust Root 表实现 |
| `DEPLOY-UNKNOWN` | Witness/决定者/激活主体/Writer 密钥安装、生产装配、外部业务系统能力 |

### 16.2 最终边界声明

- 本轮按 R5.1.8 正式修订本文件与另外四份允许文件；未修改源码、测试、R3.2.5、DEC01–04 或其他文件；未运行源码测试（Receipt v2 只读回归另见交付报告）；未切分支、未 reset/clean/rebase/gc/prune、未 force push、未 fetch/update-ref、未改 Git 配置或 `AUTO_MERGE.lock`。
- H1′/H2 `DESIGN_HOLD` 未解除；`P6-B2 = NOT_ESTABLISHED`、`P6-C = NOT_ESTABLISHED`、`P3 = NOT_ESTABLISHED`、`P3′ = DESIGN_CANDIDATE` 不变。
- 本文件不是实现、不是形式化证明、不是审查通过、不是生产部署就绪，不提供 exactly-once。`READY_FOR_R3_2_6_INDEPENDENT_REVIEW` 仅表示修订稿已提交供独立审查，不表示 H3/H4/H5/D-P0 已通过。
- **最终状态：`R5_1_8_5_READY_FOR_INDEPENDENT_REVIEW`**。停止，等待独立审查；不进入 R3.2.7、源码实现、B6-C 或 WITNESS_ACK decoder；不表示 APPROVED。


## 17. R5.1.8 正式规范修订记录（本轮覆盖层）

> 若本文件早期章节与本节或 §6.2–§6.6、§7.2、§10.1/§10.2、§11.1/§11.2、§14.2 冲突，以本节及这些章节为准；旧表述仅作历史修订记录。

| 项目 | R5.1.8 裁决 |
|---|---|
| Witness Receipt | 固定 v2；`witness_receipt_version = 2`；12 字段（11 unsigned + 1 signature）；tag 1–11 TLV，字段 12 raw 64B Ed25519 suffix 不进入 unsigned bytes |
| 字符串 | 四个 opaque UTF-8 字符串禁 NUL、1–128B；长度前缀 u32 BE；严格 UTF-8；所有必需字段存在且非空 |
| Domain | 当前验签只用 `DOMAIN_WITNESS_RECEIPT_V2`（`IAM2-WITNESS-RECEIPT-v2\0`，24B）；V1 仅历史，不自动尝试、不作为 fallback |
| 发行端 counter | 按 `witness_id` 全局单调，跨 activation 不重置；分配/预留持久化成功后才签发；允许空洞，禁止回退/重复；持久化实现 `TODO/DEPLOY-UNKNOWN` |
| 验证端 `M(witness_id)` | 当前已验证接受前缀中内层已验签 Receipt 最大 counter；与发行端不是同一存储；可从完整前缀重建；事务内与接受记录同提交 |
| 事务 | `BEGIN IMMEDIATE` 或等价串行化；事务内重读状态与重复索引；`EXACT_DUPLICATE` 幂等；`CONFLICT`/`REPLAY/REGRESSION` fail closed；持久化失败不静默接受 |
| 九步顺序 | 帧结构 → Writer 验签 → Receipt 解析（不可信） → Trust Root/key 状态并确定唯一公钥 → Witness 内层验签 → 前序 `ValidatedCommitAnchor` 绑定 → 三个外层镜像；全部成功前不写 counter 状态 |
| JD 长度前缀 | §7.2 表格与 §7.3 canonical 统一为 uint32 BE；字段顺序、数量、签名覆盖与 digest 公式不变 |
| 计数口径 | 27/33/61 不变；61 另含内嵌 JD 与 WitnessReceipt 展开字段 |
| COMMIT 单体边界 | `validate_commit_frame` 只做单帧可独立完成验证，返回 `CommitValidationOutcome`（`VALID` 持有 `CommitValidationFact`；失败持有确定错误码与源 sequence，不抛全局异常）；不读取/比较 Witness Receipt 字段 10、SERVING_ADMITTED 或外层镜像 |
| 索引时机 | Stage B outcome → Stage C COMMIT 全局检查 → Stage D `ValidatedCommitIndex` → Stage E 依赖记录；索引不得早于 Stage C |
| 单帧失败隔离 | 后续 COMMIT 的 `INVALID`/`UNKNOWN` 不提前终止恢复、不污染更早历史前缀；完整日志最终检查仍必须拒绝含适用 INVALID COMMIT 的日志 |
| 锚点错误分类 | selector 先检查索引内部不变量；破坏时 `INTERNAL_INDEX_INVARIANT_VIOLATION`；`PREFIX_INVALID` → `COMMIT_PREFIX_INVALID`、`PREFIX_UNKNOWN` → `unknown_code`；`COMMIT_ANCHOR_AMBIGUOUS` 仅限索引合法、前缀 `PREFIX_VALID` 且规则穷尽 |
| 状态 | `R5_1_8_5_READY_FOR_INDEPENDENT_REVIEW`；待独立审查，不表示 APPROVED，不启动 B6-C 或 WITNESS_ACK decoder。

### 17.1 R5.1.8.1 审查修正记录

| 修正项 | 结论 |
|---|---|
| 修正 A | COMMIT 单体验证与跨帧验证解耦；跨帧绑定全部在 Stage E 用 `ValidatedCommitAnchor` 执行 |
| 修正 B | `ValidatedCommitIndex` 仅在 Stage C COMMIT 全局检查完成后建立；最终 `COMMIT_PRECHECK` 仍在阶段一全部适用检查之后 |

### 17.2 R5.1.8.2 撤销时间语义与锚点边界

> 本节与 R3.2.4 §18.2、R3.2.10 §4.6、R3.2.10-R1 §4.1 共同定义时间语义；冲突时以这些新覆盖层为准。既有 Receipt v2、Domain、九步顺序、counter 裁决与事务约束均不变。

| 判断 | 对应步骤 | 时间边界 | 错误优先级 |
|---|---|---|---|
| COMMIT 单帧密码学与身份有效性 | Stage B；R3.2.4 §4.3.1 | 使用本次验证上下文固定的适用验证时刻；不读取 activation revocation、其他 COMMIT、WITNESS_ACK 或 SERVING_ADMITTED | 结构 / 字段编码错误优先于签名错误；签名错误优先于语义绑定错误；均不得输出最终 `VALID_COMMIT_PRESENT` |
| COMMIT 前缀全局结构约束 | Stage C；R3.2.4 §4.3.4 / §18.3 | 按 COMMIT 顺序逐位置计算已通过 Stage B 的事实；不裁决当前撤销 | 确定性结构冲突优先于未知状态；冲突只影响发生位置及之后的前缀；不得用单一全日志布尔值覆盖历史 |
| 历史锚点选择与依赖绑定 | 九步顺序第 6 步；Stage E | 只读 D 之前的前序合格 Prefix-Aware Index；selector 不读取 Receipt 未验签字段；D 之后的撤销或新 activation 不参与历史判断 | `COMMIT_ANCHOR_MISSING` / `COMMIT_ANCHOR_FUTURE` / 对应 Stage C 冲突码优先；`AMBIGUOUS` 仅用于应用全部规则后仍无法唯一确定 |
| 当前最终恢复判定 | Stage F / `COMMIT_PRECHECK` | 阶段一全部适用检查完成后，纳入当前 activation revocation、当前 Trust Root 与当前有效期 | 确定性 `INVALID` > `UNKNOWN` > `VALID`；可信当前撤销进入 S8，但不改写历史事实 |

**历史查询 vs 当前查询**：

- 历史查询输入为 D 的 `sequence`、D 的已验签引用字段和 `sequence < D.sequence` 的合格 `ValidatedCommitIndex`；输出唯一 `ValidatedCommitAnchor` 或 fail-closed 原因。
- 当前查询输入为完整已验证前缀、当前 Trust Root、当前 activation revocation 与当前有效期；输出最终 `COMMIT_PRECHECK`。历史 Witness 绑定可以仍然成立，而当前生命周期同时进入 `S8 CURRENT_REVOKED`。
- `HIST-KEY-TIME`（任意历史前缀的密钥状态重建）仍是规范缺口；本轮不把它伪装成已定义，也不改变 Receipt 验签时按键用途、有效期、撤销状态 fail closed 的要求。
- 多个正常前序 COMMIT 不构成歧义；只有按 R3.2.4 §18.2 规则仍无法唯一确定时才使用 `COMMIT_ANCHOR_AMBIGUOUS` / `AMBIGUOUS`。
| 未改变 | Receipt v2 12 字段 / v2 Domain / DEC03 九步顺序 / JD u32 长度前缀 / 27/33/61 计数 |

### 17.3 R5.1.8.3 前缀隔离与 selector 数据依赖

| 同步项 | 结论 |
|---|---|
| 历史前缀 vs 完整日志 | `P(D) = { frame \| frame.sequence < D.sequence }` 的历史前缀判断不读取未来事件；完整日志最终检查仍在 Stage F，历史 ACCEPT 不等于完整日志 ACCEPT |
| Stage C / D | Stage C 按 COMMIT 顺序输出 `CommitPrefixFact` 与逐位置前缀状态；Stage D 建立 `Prefix-Aware ValidatedCommitIndex`，不保留单一 `current_valid` 布尔值 |
| Stage E 查询 | 只用 D 之前的前缀状态选择锚点；冲突发生之前已成立的历史事实不被后续冲突改写 |
| selector 输入 | 只接受 `prefix_aware_index` 与 `dependency_sequence`；不读取 Receipt 字段 9/10、未验签 activation 三元组或 witness identity |
| 九步顺序 | 锚点预选在九步之前完成，只作为第 6 步比较输入；第 3 步仍只解析、第 4 步确定唯一可信公钥、第 5 步才验签，顺序不变 |
| 预选边界 | 预选不是字段绑定、不是接受判定；最终 `COMMIT_PRECHECK` 未通过时不得提升为最终有效 COMMIT |
| C-V34 | 重分类为 `INTERNAL_INDEX_INVARIANT_VIOLATION`，测试索引损坏或内部不变量破坏，不再描述为正常合法日志下的普通 `AMBIGUOUS` |
| 新增向量 | C-V38–C-V45 与 R3.2.10、R3.2.10-R1 同编号、同预期；覆盖前缀隔离、selector 边界、未验签字段误用与索引不变量 |
| 未改变 | Receipt v2 12 字段与 v2 Domain、DEC03 九步、counter 状态裁决、R5.1.8.2 撤销时间语义与 `HIST-KEY-TIME` 缺口、WITNESS_ACK 外层 `BLOCKED` |

### 17.4 R5.1.8.4 单帧失败隔离与索引不变量闭合

| 同步项 | 结论 |
|---|---|
| 单帧失败隔离 | Stage B 逐帧产出 `CommitValidationOutcome`；后续 COMMIT 的 `INVALID`/`UNKNOWN` 不抛全局异常、不丢弃早期事实；INVALID COMMIT 不作为锚点候选 |
| Stage C 传播 | 前缀状态 `PREFIX_VALID` / `PREFIX_INVALID` / `PREFIX_UNKNOWN` 单调不改善；错误来源保留源 COMMIT sequence 与原始错误类别；后续 VALID 不清除既有错误 |
| Stage D 索引 | entry 保存 outcome、sequence、前缀状态、错误来源与候选资格；只有 outcome=VALID 且前缀=PREFIX_VALID 且满足选择规则才可进入合格候选集合 |
| Stage E / F | 历史前缀查询只读 D 之前状态；Stage F 独立检查完整日志，只要存在适用 INVALID COMMIT 即 REJECT；历史 ACCEPT 不等于完整日志 ACCEPT |
| selector 错误分类 | 先检查索引内部不变量；`INVALID`/`PREFIX_INVALID` 条目误标为候选、entry 与 `CommitPrefixFact` 不一致、两个同等最新且均标合格等一律 `INTERNAL_INDEX_INVARIANT_VIOLATION`；`COMMIT_ANCHOR_AMBIGUOUS` 仅限索引合法且规则穷尽；C-V34 与 C-V45 分类一致 |
| 九步顺序 | 锚点预选仍在九步之前，只作为第 6 步比较输入；第 3 步仅解析、第 4 步确定唯一可信公钥、第 5 步才验签、第 6 步前序锚点绑定、第 7–9 步外层镜像，顺序不变 |
| 未改变 | Receipt v2 12 字段与 v2 Domain、DEC03 九步、counter 状态裁决、撤销非追溯候选定义与 `HIST-KEY-TIME` 缺口、WITNESS_ACK 外层 `BLOCKED`；未进入 B6-C，未运行 runtime tests |

### 17.5 R5.1.8.5 `PREFIX_INVALID` selector → Stage E 传播闭合

| 同步项 | 结论 |
|---|---|
| 传播链 | `CommitValidationOutcome` → `CommitPrefixFact` → `Prefix-Aware ValidatedCommitIndex` → `AnchorSelection` → Stage E fail-closed 决策；每一环都不得丢失前缀失效事实 |
| AnchorSelection | 返回 `invariant_violation`、`prefix_status`（`PREFIX_VALID` / `PREFIX_INVALID` / `PREFIX_UNKNOWN`）、`prefix_error_sources`（原始错误码 / 类别 / 源 COMMIT sequence）、`unknown` / `unknown_code`、`status`（`SELECTED` / `MISSING` / `FUTURE` / `AMBIGUOUS`）、`anchor`；`prefix_status` 来自历史前缀事实，不由候选集合反推 |
| selector 冻结优先级 | ①索引内部不变量 → `INTERNAL_INDEX_INVARIANT_VIOLATION`；②确定性 `INVALID` → `PREFIX_INVALID`；③`UNKNOWN`；④无前序锚点 → `MISSING`；⑤未来引用 → `FUTURE`；⑥合法歧义 → `AMBIGUOUS`；⑦唯一 `SELECTED`；INVALID 与 UNKNOWN 并存时 `确定性 INVALID > UNKNOWN > VALID` |
| 新错误码 | `COMMIT_PREFIX_INVALID`：`prefix_status = PREFIX_INVALID` 时 Stage E fail closed，携带 `prefix_error_sources`；不得混为 `MISSING` / `AMBIGUOUS` / 普通签名错误；`PREFIX_UNKNOWN` 仍用 `unknown_code` 既有 UNKNOWN fail-closed 错误 |
| 不回退 | `PREFIX_INVALID must never fall back to an earlier VALID COMMIT`；前缀合法性被破坏后不得从候选集合挑选更早锚点 |
| 两条路径一致 | WITNESS_ACK（§4.3.2）与 SERVING_ADMITTED（§4.3.3）共用同一 selector 与错误优先级：`same prefix facts => same selector result => same prefix failure classification`；禁止一条拒绝、另一条回退或分类不一致 |
| Stage E fail-closed 分支 | 伪代码显式包含 `invariant_violation` → `PREFIX_INVALID` → `PREFIX_UNKNOWN` → `MISSING` → `FUTURE` → `AMBIGUOUS` → 唯一 anchor 的顺序；只有全部通过后才使用锚点 |
| 三场景 | `C1->W1->C2(invalid)`：W1 ACCEPT、完整日志 REJECT；`C1->C2(invalid)->W1`：W1 因 `PREFIX_INVALID` 拒绝、不回退 C1；`C1->C2(unknown)->W1`：W1 因 `PREFIX_UNKNOWN` fail closed、不误报确定 INVALID、不回退 C1 |
| 九步顺序 | 不变；锚点预选仍只在九步第 6 步作比较输入，不是字段绑定或接受判定；Receipt 签名与字段绑定顺序不变 |
| 向量 | C-V47 细化为显式断言 selector `PREFIX_INVALID` + Stage E `COMMIT_PREFIX_INVALID` + 原始错误来源 + 不回退 C1 + 完整日志 REJECT；C-V46 / C-V48–C-V52 语义不变；C-V1–C-V46 语义不变 |
| 未改变 | COMMIT 13 TLV、JD 双签、`joint_decision_digest` 重算、Receipt v2 12 字段 / 11 TLV + 64B signature、Receipt Domain、DEC03 三方 digest raw32 精确比较、Writer/Witness 签名分离、counter 事务语义、activation revocation 缺口、`HIST-KEY-TIME`、WITNESS_ACK 外层 `BLOCKED`；未进入 B6-C，未运行 runtime tests |