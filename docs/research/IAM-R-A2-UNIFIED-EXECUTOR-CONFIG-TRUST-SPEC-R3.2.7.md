# IAM-R-A2-UNIFIED-EXECUTOR-CONFIG-TRUST-SPEC-R3.2.7

**统一 Executor 配置信任协议规范（R3.2.7 三项定向设计修订版）**

- **目标状态**：`READY_FOR_R3_2_7_INDEPENDENT_REVIEW`
- **固定项目定位**：Privacy-Preserving and Verifiable Authorization for Multi-Agent IAM Systems。
- **性质**：纯协议设计修订；只新增本文档一份；不修改源码、测试、既有规范或审查报告；本轮不运行任何代码测试。
- **上游对象**：`docs/research/IAM-R-A2-UNIFIED-EXECUTOR-CONFIG-TRUST-SPEC-R3.2.6.md`（BASE `90c404b01aefc97cc51162446cef6cb58ac36ca8` 中 Blob `8d0f644fa6c0ed5ec900e50cafed99adcbb11d93`，786 行）。R3.2.6 的整体结构保留；独立审查已通过/基本通过项（H1 调用顺序、H2 双存储、H4 双签名与密钥解析、D-P0 分层、H6 字节长度）原样继承，**不重开、不降低**。
- **仓库与分支**：`kaikai-cao/online-agent-budget-lab` / `p2-5-1-c-2-b2-3-1-b1-4-6-c2-c1-r1-r2-virgin-digest-binding`。
- **BASE**：`90c404b01aefc97cc51162446cef6cb58ac36ca8`；本文件 commit parent 必须等于该值。
- **历史源码审计基线**：`305a7d6624f73003fdfb3aac2a8ed037ad9a3a6a`（下称 `305a7d6`）。本文件所有 `SRC` 事实均由 `git show 305a7d6:<path>` 本轮实际读取；**未用当前 HEAD 替代**，也**未**把 R3.2.6 的设计描述当作源码实现事实。
- **证据等级**：`SRC`（固定基线源码事实）/ `ARCH`（协议设计与逻辑推论）/ `TEST`（测试源码断言存在）/ `TEST-RUN`（实际运行结果，**本轮无**）/ `UNKNOWN`（缺证据）/ `TODO`（未实现）/ `DEPLOY-UNKNOWN`（生产或外部系统未验证）。

> **边界声明**：本文件是设计协议修订，不是实现、不是形式化证明、不是审查通过、不是生产部署就绪。**不**解除 H1′/H2 `DESIGN_HOLD`；**不**改变 `P6-B2 = NOT_ESTABLISHED`、`P6-C = NOT_ESTABLISHED`、`P3 = NOT_ESTABLISHED`、`P3′ = DESIGN_CANDIDATE`；**明确维持** `D-P3 = NOT_ESTABLISHED`；**不**提供 exactly-once；**不**进入 R3.2.8 或源码实现。`READY_FOR_R3_2_7_INDEPENDENT_REVIEW` **不等于** H3/H5/Trust Root 已修复通过，只表示修订稿已提交供独立审查。

---

## 1. 文档状态与范围

### 1.1 本轮唯一修订对象

| # | R3.2.6 独立审查问题 | 本轮修复位置 | 审查原结论 |
|---|---|---|---|
| H3 | `witness_counter` 内层签名已修复，但“当前 CCJ 前缀内计数单调”被误用作整机快照回滚检测；签名真实性 ≠ 日志新鲜性 | §6.8（计数真实性 vs 日志新鲜性 + 反例）+ §6.9（方案 A/B/C 比较与裁决）+ §9.2（D-P3 收紧）+ §12/§13/§14 | 部分通过 / 不通过 |
| H5 | S7→S6 把“业务存储完整性故障”与“具体 operation 结果不确定”混为一类；#22 与 #24 对同一输入竞争 | §8.3（转换图）+ §8.4（26 行转换表）+ §8.5（三类结果 A/B/C + 分层守卫）+ §8.6（重启规则） | 不通过 |
| TR | Trust Root 顶层只统计 6 字段，遗漏 `actor_keys`/`decider_keys`/`writer_keys`/`witness_keys`/`external_witness_map` 等；61 字段实例统计不完整 | §11.1（完整 Trust Root Schema）+ §11.2（重算计数）+ §12（信任根同步）+ §14（差异表） | 计数不闭合 |

> 本表只描述 R3.2.6 的未闭合项，不表示 R3.2.6 整体无效；H1/H2/H4/D-P0/H6 已通过项不在此重开。

### 1.2 保持不变的上游结论（审查已通过/基本通过项，本轮不重开）

- **H1（真实调用顺序）**：R3.2.5 §3 的 T1–T15 / N1–N12 时序与 15 场景矩阵原样继承；dedup `SELECT` 在 INTENT append 与 E1 门控**之后**、dispatch **之前**；ECLS 查询先于 BEJ RESULT 查询。
- **H2（双存储模型）**：`CCJ`/`BEJ`/`IS`/`ES`/`ECLS` 强制术语原样继承（§1.3）。
- **H4（JointDecision）**：16 字段双签名、`actor_key_id → actor_keys → 公钥 → 验签` 确定性路径、决定者/激活主体两表分离、COMMIT `key_id == actor_key_id` 守卫原样继承（§7）；本轮只把 Trust Root 引用同步到 §11 的完整 Schema。
- **D-P0（分层）**：D-P0-L（`ESTABLISHED_UNDER_ASSUMPTIONS`，逻辑推论）与 D-P0-P（`NOT_ESTABLISHED`/`TODO`，物理层）原样继承，证据等级**不上调**（§9.2）。
- **H6（域分离字节）**：五个常量（16/15/12/24/23）逐字节复算结果原样继承（§10），本轮不新增、不改字节；方案 A/B 若启用所需的新域常量仅标 `DESIGN_CANDIDATE`（当前未定义、未激活）。
- R3.2.4/R3.2.5/R3.2.6 的单向摘要链、帧头布局、类型分派恢复、H1′ fail closed、side_effect_evidence 信任模型、C7-A/C9/P3/P3′ 结论全部保留。

### 1.3 存储术语表（全文强制，禁止无限定 “Journal”）

| 术语 | 缩写 | 物理形态 | 内容 | 事务边界 |
|---|---|---|---|---|
| **Configuration Commit Journal** | `CCJ` | 本规范定义的 IAM2 append-only 物理帧文件（§5.1） | COMMIT / WITNESS_ACK / SERVING_ADMITTED 帧 | 单 Writer 临界区；帧级 `record_digest`/`commit_marker`；`TAIL_PARTIAL` 只属于此处 |
| **Business Execution Journal** | `BEJ` | 固定基线 `AuthorityJournal` 的 SQLite 数据库 | `journal_entries` + `journal_checkpoints` | 同库同事务 `BEGIN IMMEDIATE`；entry 与 checkpoint 一起 COMMIT（`SRC` S25） |
| **Idempotency Store** | `IS` | 独立 SQLite 数据库（`IdempotencyStore`） | `(operation_id, phase) → payload_digest/seq/entry_digest` 快索引 | `authoritative_write()` 的 `BEGIN IMMEDIATE`；与 BEJ **无**跨库原子（`SRC` S26） |
| **ExecutionStore** | `ES` | SQLite 数据库（`ExecutionStore`） | `executions` 完成行 | `write_transaction()` 的 `BEGIN IMMEDIATE`（`SRC` S22）；`PRAGMA synchronous=FULL`/WAL（`SRC` S36，仅 SQLite 层） |
| **E1CLocalState** | `ECLS` | 与 ES **同一 SQLite 文件**中的 `e1c_status`/`e1c_meta` 表 | 每 operation 结果/回执与全局同步游标 | 初始化强制 `state.path == store.path`（`SRC` S21）；与 ES 同事务 |

**写作纪律**：本文件中 “Journal RESULT” 一律指 `BEJ RESULT`；“Journal 幂等索引” 一律指 `IS`；“尾部残缺 / commit_marker / record_length” 只指 `CCJ`。四种存储不得互换、不得合并成单一“Journal”。

---

## 2. R3.2.6 独立审查三项问题的复核

| 问题 | 复核结论 | 依据（本轮） |
|---|---|---|
| H3 回滚检测 | **成立**：R3.2.6 §6.3 的 `M(witness_id)` 只来自“当前扫描到的 CCJ 前缀”，`C > M` 则接受；若整机回滚到旧快照，M 随之降低，真实的 71 会被 `71 > 40` 误判为 `WITNESS_COUNTER_ADVANCE`。内层签名只证明“Witness 曾签发该计数”，不证明“当前 CCJ 含 Witness 最新状态” | R3.2.6 §6.3/§9.1/§9.2；本文件 §6.8–§6.9 |
| H5 S7→S6 | **成立**：R3.2.6 §8.4 第 22 行守卫 `CONFIG_LAYER_OK ∧ (¬BUSINESS_LAYER_OK ∨ ¬EXECUTION_RESOLVED)` 中 `¬BUSINESS_LAYER_OK` 包含 BEJ 完整性失败/IS 冲突/ES-ECLS 损坏，这些应留 S7；而 §8.5 又规定任一必需检查失败走 #24，二者对同一输入竞争 | R3.2.6 §8.4 #22/#24、§8.5；本文件 §8.4–§8.6 |
| Trust Root 计数 | **成立**：R3.2.6 §11.2 的 E1 顶层仅列 6 字段，§7.5/§12 已引用的 `actor_keys`/`decider_keys`/`writer_keys`/`witness_keys`/`external_witness_map` 未入表；61 不可作为完整 Schema 计数 | R3.2.6 §11.2/§7.5/§12；本文件 §11.1–§11.2 |

> 本表只描述 R3.2.6 的未闭合项，不表示 R3.2.6 整体无效。

---

## 3. 固定源码证据与真实调用时序（H1 继承）

### 3.1 本轮实读 `SRC` 事实（全部来自 `305a7d6`）

| # | 位置 | 事实 | 等级 |
|---|---|---|---|
| S21 | `journal_backed_executor.py:664-699` | `JournalBackedExecutor.__init__` 要求 `E1CLocalState.path == ExecutionStore.path`（否则 `A1_DB_MISMATCH`）；ECLS 与 ES 同库同事务 | `SRC` |
| S22 | `execution_store.py:54-76` | `write_transaction()`：`BEGIN IMMEDIATE` 在 dedup / BEJ 查询 / INTENT append / dispatch / RESULT / ECLS 写入之前获取；docstring 明确“no cross-store atomicity” | `SRC` |
| S23 | `journal_backed_executor.py:1021-1052` | `execute_with_journal` 顶层：先 `derive_request_identity` 三项核对；再 `write_transaction`；`(0)` `verify_integrity`；`(1)` `get_sync` + `judge_g2_state`（DIVERGED/ROLLBACK 拒绝，BEHIND 触发 `_replay_behind`） | `SRC` |
| S24 | `journal_backed_executor.py:1054-1103` | `(2)` ECLS `get_status` 先于 `(3)` BEJ `get_entry(RESULT)`；命中 RESULT 时 `_reconcile_recovered_with_store` 缺行 fail closed，**不调用 `restore_completed`** | `SRC` |
| S25 | `journal.py:279-370` | `AuthorityJournal.append`：`BEGIN IMMEDIATE` → signed tail 决定 seq/prev → `INSERT journal_entries` → checkpoint → `con.commit()`；同库同事务 | `SRC` |
| S26 | `journal_idempotency.py:13-21,75-122` | `IdempotencyStore` 独立 SQLite；`authoritative_write()` 持 `BEGIN IMMEDIATE` 覆盖 check→signed fallback→append→`idem.put`；signed `BEJ` Entry 权威，索引丢失只可回退找回**已存在且签名有效**的 Entry | `SRC` |
| S27 | `journal_service.py:222-269` | `_append_with_idempotency`：查 IS → 命中须与 signed seq/entry_digest 一致 → 未命中 `find_signed_entry` 回退 → 仍无才 `journal.append` → `idem.put` | `SRC` |
| S28 | `execution_store.py:78-138` | `_execute_once_body` 顺序：dedup `SELECT`（:93）→ `execute()` 外部 dispatch（:117）→ `make_receipt`（:125）→ `before_commit`（:128-129）→ `INSERT`（:131-135）→ 可选 `commit` | `SRC` |
| S29 | `journal_backed_executor.py:1124-1179` | `(4) append_intent` 在 `(5) execute_e1` **之前**；RESULT 在 Receipt 签名后、ES INSERT 前追加；`(6)` 写 ECLS；退出 `write_transaction` 才 ES COMMIT | `SRC` |
| S30 | `executor.py:327-400,500-673` | `_dispatch_and_seal` 是 `registry.dispatch` 唯一调用点；one-shot capability 绑定 binding_digest + budget_receipt_digest，consume 前置 | `SRC` |
| S31 | `execution_store.py:193-223` | `restore_completed` 能力存在（幂等写回原 result/receipt，不重签），但 `execute_with_journal` 的恢复路径禁用它 | `SRC` |
| S32 | `journal.py:572-632` | `verify_integrity` 全量校验 BEJ：unsigned helper 列与 signed entry 一致、seq 连续、prev 链、entry 摘要/签名、INTENT-before-RESULT、checkpoint 数量/摘要/签名头绑定；任一失败 `JournalIntegrityError` | `SRC` |
| S33 | `journal_backed_executor.py:898-1010` | `_replay_behind` 只读预检后逐条验 seq/prev/checkpoint/RESULT envelope，对每个 RESULT 对账（缺行整批 fail closed），成功才推进游标；`NO dispatch` | `SRC` |
| S34 | `journal_backed_executor.py:744-868` | `_reconcile_existing_record` 与 `_reconcile_recovered_with_store` 在同一 con 上读完整 ES 行，四字段逐项相等；缺行/缺字段/不可解析/冲突一律 fail closed；后者还重建 `binding_json` 自洽性 | `SRC` |
| S35 | `canonical.py:13-31,80-84` | `canonical_json_bytes = json.dumps(sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode("utf-8")`；`verify_signature(key, signature_b64, payload)` 对 **payload 的 canonical bytes** 验签，**不是**对 digest 验签 | `SRC` |
| S36 | `execution_store.py:29,37-42` | ES 连接设置 `PRAGMA journal_mode=WAL` 与 `PRAGMA synchronous=FULL`；这是 **SQLite 自身**配置，不证明 OS 崩溃/掉电物理持久，也不适用于 `CCJ` | `SRC` |
| S37 | `journal.py:35-44` | 源码注释明确：“separate file + separate key” 只给组件隔离与检测 in-place 篡改；**不证明**抗回滚（同文件系统/同 OS 主体/同备份域）；真正 B2 抗回滚需要独立信任域（remote authoritative service / separate OS principal / WORM storage / monotonic anchor），且这是“**a deployment requirement, not a property this file can assert**” | `SRC` |
| S38 | `305a7d6` 全 `src` 树搜索（本轮） | 无 IAM `Witness` 服务、`TrustRoot`、`CCJ`、`JointDecision`、`witness_counter`、`anchor` 实现；`e1_runtime.py`/`cross_layer_bridge.py` 中的 `witness` 是 **ZK prover private witness**，与本协议 Witness 同名不同物，不得混用 | `SRC` + `ARCH`（判定） |

> R3.2.4 §2.3 的 S1–S20、R3.2.5 §3.1 的 S21–S35、R3.2.6 的 S36 作为引用保留；本轮新增 S37（抗回滚部署要求）与 S38（无实现证据）。S37/S38 是 H3 裁决的关键源码依据。

### 3.2 真实顶层调用时序（H1 核心，继承）

**入口**：`execute_with_journal(..., operation_id, binding_digest, dispatch_args)`，基线 `305a7d6`。`W` 为可崩溃窗口编号。

| 序 | 函数 / 文件 | 具体动作 | 所属事务 / 存储 | 崩溃窗口 | 可观测持久状态 |
|---|---|---|---|---|---|
| T1 | `execute_with_journal` / `journal_backed_executor.py:1021-1029` | `derive_request_identity` 三项核对 | 进程内；无存储事务 | — | 无新持久状态 |
| T2 | `write_transaction` / `execution_store.py:54-76` | `BEGIN IMMEDIATE` | ES/ECLS 同一 SQLite 写锁 | W1 | 无行变化；锁随进程崩溃释放 |
| T3 | `verify_integrity` / `journal.py:572` | 全量验 BEJ（S32） | BEJ 只读 | W2 | 失败抛 `E1CIntegrityFailure` |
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
- SQLite 在 OS 崩溃/断电后的物理字节与 WAL 残留：`UNKNOWN`（D-P0 见 §9.2）。
- `CCJ` 的 Writer 锁/fencing/flush 实现、Witness 服务、Trust Root 装配：`TODO`/`DEPLOY-UNKNOWN`（S37/S38）。
- 生产装配点：`SRC` 上游 `PRODUCTION_WIRING_ABSENT`。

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

**铁律**：① `BEJ RESULT` 已提交不代表 `ES` 已提交；② `ES` 无行不代表外部 dispatch 未发生；③ `IS` 索引缺失不代表 BEJ 无 Entry；④ `Receipt` 已生成不代表 BEJ RESULT 已提交；⑤ `P6-B2 = NOT_ESTABLISHED` 固定，矩阵中“继续 dispatch”仅为**当前源码行为**而非允许动作。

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
| `CCJ` ↔ 任何 SQLite 存储 | **否**（不同协议对象） | `ARCH`；无源码装配点（`DEPLOY-UNKNOWN`，S38） |

---

## 6. Writer / Witness 双签名协议（H3 修订：新增日志新鲜性边界）

### 6.1 角色与物理写入权（继承）

| 角色 | 权限 | 禁止 |
|---|---|---|
| 单一物理 Writer | 独占 `CCJ` 物理 append 权与全局 sequence 分配权；临界区内 `seq = tail.sequence + 1` 并 append+flush+读回校验；把 Witness Receipt 包装进 `WITNESS_ACK` 帧并对整帧签名 | 伪造/改写 Witness Receipt 任何字段；锁外分配 sequence |
| Witness | 只生成独立签名的 Witness Receipt（§6.2），交给 Writer；自行维护单调 `witness_counter` | 直接 append `CCJ` 帧；分配帧 sequence |
| Decider / 激活主体 | 生成 JointDecision 与激活确认（§7） | 以未认证字段声明签名主体身份 |

**等级**：Writer 独占与 sequence 原子分配为 `ARCH`；Windows 互斥/fencing/flush 实现为 `UNKNOWN`/`TODO`（S38）；生产部署为 `DEPLOY-UNKNOWN`。不得把“架构上只有一个 Writer”写成已实现的 OS 级互斥保证。

### 6.2 Witness Receipt 内层签名（R3.2.6 成果，保留）

**对象字段（WitnessReceipt，12 个：11 unsigned + 1 签名）**：

| # | 字段 | 类别 | 编码 | 约束 |
|---|---|---|---|---|
| 1 | `witness_receipt_version` | unsigned | uint8 | `1` |
| 2 | `witness_id` | unsigned | opaque UTF-8，长度前缀 uint16 BE | 1–128 字节，须命中 Trust Root `witness_identity` 表的键（§11.1） |
| 3 | `external_witness_id` | unsigned | opaque UTF-8，长度前缀 uint16 BE | 1–128 字节；须经 `external_witness_id → witness_id` 单射映射命中字段 2（§6.4） |
| 4 | `witness_key_id` | unsigned | opaque UTF-8，长度前缀 uint16 BE | 1–128 字节；须属于 `witness_keys[字段2]`、未撤销、在有效期内 |
| 5 | `activation_id` | unsigned | opaque UTF-8，长度前缀 uint16 BE | 1–128 字节，非空；仅 `==` 比较 |
| 6 | `activation_sequence` | unsigned | uint64 BE | 8 字节；与 COMMIT 相等 |
| 7 | `config_version` | unsigned | uint64 BE | 8 字节；与 COMMIT 相等 |
| 8 | `witness_counter` | unsigned | uint64 BE | **受 Witness 签名保护**；per `witness_id` 全局严格单调（跨 activation），由 Witness 持久化发放（实现 `TODO`/`DEPLOY-UNKNOWN`，S38） |
| 9 | `commit_record_digest` | unsigned | raw 32 字节 | 唯一命中某已验证 COMMIT 的 `record_digest` |
| 10 | `joint_decision_digest` | unsigned | raw 32 字节 | 等于被确认 COMMIT 的派生摘要（§7.3） |
| 11 | `witness_decision` | unsigned | uint8 enum | `1=WITNESS_CONFIRMED`、`2=WITNESS_DISPUTED`；其它 fail closed |
| 12 | `witness_signature` | 签名 | Ed25519 64 字节 raw | 不进入 unsigned canonical bytes |

**canonical 编码规则（精确）**：

1. 前 **11** 个 unsigned 字段按上表顺序逐一编码为 `tag(uint8, 1..11) || length(uint32 BE, 4 字节) || value`，不得跳过、不得重排；
2. `witness_id`/`external_witness_id`/`witness_key_id`/`activation_id` 的 `value` 为 UTF-8 字节，**禁止 NUL 字节**，长度 1–128；其余字段 `length` 固定：`uint8=1`、`uint64=8`、digest=32；
3. 空值规则：11 个字段**必填且非空**；禁止 ABSENT/空字符串/零长度；违反 → `WITNESS_RECEIPT_FIELD_INVALID`；
4. `witness_signature = Ed25519(witness_sk, DOMAIN_WITNESS_RECEIPT || witness_unsigned_bytes)`，其中 `witness_unsigned_bytes = concat(tag(u8,i)||len(u32be)||value(field_i) for i=1..11)`；
5. 验签主体只能由 `witness_key_id` 在信任根中查到的公钥确定，不得从 Receipt 内未认证声明推断（S35 纪律）；
6. Receipt 同时绑定唯一 COMMIT、具体激活决定与 Witness 计数承诺，不能只签 `activation_id`。

> **保留成果**：`witness_counter` 位于字段 8，进入 `witness_unsigned_bytes` 并被内层签名覆盖；Writer 无法在不使内层验签失败的情况下改动计数。外层 `WITNESS_ACK` payload 中的 `witness_counter` 仍是派生镜像（§6.3/§6.6）。**本轮不推翻此成果，但收紧其能力边界（§6.8）。**

### 6.3 `witness_counter` 前缀内单调性与重放裁决（能力边界见 §6.8）

设恢复扫描 CCJ 前缀时，对某 `witness_id` 已验证接收的 Receipt 计数最大值为 `M_prefix(witness_id)`（初始 0，**仅来自当前扫描到的前缀**）。新 Receipt 计数为 `C`：

| 情形 | 判定 | 处置 |
|---|---|---|
| `C > M_prefix(witness_id)` | `WITNESS_COUNTER_ADVANCE` | 接受；更新 `M_prefix(witness_id) = C`；该 Witness 加入 `witnesses` |
| Receipt 字节逐字节相同且 `C == M_prefix` 且同一 `commit_record_digest` | `DUPLICATE_WITNESS_RECEIPT` | 幂等忽略：不新增 witness、不改变状态、不重复计数 |
| `C == M_prefix` 但内容/绑定不同 | `WITNESS_COUNTER_CONFLICT` | fail closed → S7；不得择一 |
| `C < M_prefix`（旧 Receipt/跨 activation 重放） | `WITNESS_COUNTER_REPLAY` | fail closed → S7 |
| `witness_key_id` 不属 `witness_keys[witness_id]`/撤销/过期 | `WITNESS_KEY_UNAUTHORIZED` | fail closed → S7 |
| `external_witness_id` 映射不到字段 2 | `WITNESS_IDENTITY_MISMATCH` | fail closed → S7 |

- **跨 activation 重放**：计数器按 `witness_id` **全局**单调（不按 activation 重置），旧 activation 低计数 Receipt 被 `C < M_prefix` 拒绝；activation 三元组与 `commit_record_digest` 也须与当前引用 COMMIT 相等（§6.6 步 5），双重阻断。
- **计数持久化**：由 Witness 侧维护；实现为 `TODO`/`DEPLOY-UNKNOWN`（S38）。若 Witness 无法证明单调发放，**基于计数的整机防回滚论证标 `NOT_ESTABLISHED`**（§6.8/§9.2）。
- **Writer 外层镜像**：外层 `witness_counter` 与内层字段 8 不等 → `WITNESS_COUNTER_MISMATCH` → S7；单调性**只**用内层已验签值。

> **能力边界声明**（H3 核心）：本表裁决只在**当前 CCJ 前缀内**成立。`M_prefix` 来自被扫描的前缀，若整个前缀被回滚到较早有效快照，`M_prefix` 随之降低，本表**无法**发现该回滚。本表**不得**被引用为 P4/D-P3 的整机回滚检测证据（§6.8/§9）。

### 6.4 三标识绑定关系（R3.2.6 成果，保留）

信任根维护三项结构（均为 `ARCH` 设计，实现 `TODO`/`DEPLOY-UNKNOWN`；完整 Schema 见 §11.1）：

1. `witness_identity`：`map<witness_id, WitnessIdentityRecord>`，唯一逻辑身份集合；
2. `external_witness_map`：`external_witness_id → witness_id`，**单射**（两个不同 external id 不得映射到同一/交叉身份），安装时校验；
3. `witness_keys[witness_id]`：`map<witness_key_id, WitnessKeyRecord>`，该 Witness 的授权密钥集合。

绑定规则（全部进入内层签名或信任根校验）：

- 字段 3 `external_witness_id` 经 `external_witness_map` 必须解析为字段 2 `witness_id`；
- 字段 4 `witness_key_id` 必须属于 `witness_keys[字段2]`，用途匹配、未撤销、在有效期内；
- `witness_signature` 由字段 4 对应公钥验证（S35 纪律）；
- 三者任一不一致 → 对应 `WITNESS_*` fail closed（§6.3 表）；
- Writer 不得单独解释或替换三者：三者均在 `witness_unsigned_bytes` 内，改动即破坏内层签名。

> **澄清**：R3.2.6 §6.2 曾写“`witness_id` 等于 `trust_root.witness_identity`”。本轮明确为“`witness_id` 必须命中 `trust_root.witness_identity` 表的键”，以支持多 Witness 表结构（与 §11.1 一致）；该澄清不降低约束。

### 6.5 Writer 外层帧签名（继承并收紧）

- `WITNESS_ACK` 物理帧由 Writer 编码；payload 含 Witness Receipt 的**原文字节**（12 字段规范化对象）以及外层镜像 `external_witness_id`、`witness_counter`、`confirmed_record_digest`。
- `frame_signature = Ed25519(writer_sk, DOMAIN_SIGNATURE || frame_body_without_signature)`；签名本身是帧尾定长字段。
- Writer 签名**不替代** Witness 内层签名；二者缺一不可。
- Writer 只能**原样嵌入** Witness 已签名的 Receipt 字节，不得修改任何受 Witness 签名保护字段（1–11）；外层镜像字段必须与内层对应值逐字节相等，否则 fail closed。

### 6.6 恢复验签顺序（`ARCH`，继承）

1. 公共帧结构/长度/摘要链验证（R3.2.4 §4.2 阶段 1–3）；
2. 用 `trust_root.writer_key_id` 公钥验 `frame_signature`；失败 → `WRITER_FRAME_SIGNATURE_INVALID`；
3. 解析内嵌 Witness Receipt 原文，按 §6.2 重建 11 字段 `witness_unsigned_bytes`；用 `witness_key_id` 对应信任根 Witness 公钥验 `witness_signature`；失败 → `WITNESS_SIGNATURE_INVALID`；
4. 校验三标识绑定（§6.4）；
5. 校验 `commit_record_digest`/`joint_decision_digest`/activation 三元组与被引用 COMMIT 相等；
6. 校验外层镜像 `external_witness_id`、`witness_counter` 等于内层字段 3、8；
7. 按 §6.3 表对**内层已验签** `witness_counter` 做**前缀内**单调/重复/冲突/重放裁决；
8. 全部通过才把该帧加入 `witnesses`；**此处“通过”仅表示前缀内一致，不表示已检出整机回滚**（§6.8）。

**防伪造论证**：Writer 若重写任何 Witness Receipt 字段，步骤 3 内层签名立即失败；Writer 只改外层镜像，步骤 6 立即失败；Writer 无 Witness 私钥，无法生成含期望计数的有效 Receipt。两套公钥信任来源分离，任一失陷不自动授予另一方权限。**但该论证不覆盖“Writer 与管理员合谋把整个 CCJ 换为旧快照”——此场景见 §6.8。**

### 6.7 Writer 生命周期与 fail closed（继承）

| 要素 | 裁决 | 等级 |
|---|---|---|
| 互斥持有者 | 单 Writer 进程持有互斥锁/进程租约；锁覆盖选 tail、分配 sequence、append、flush、读回校验 | `ARCH`；OS 实现 `UNKNOWN` |
| sequence ↔ append 原子 | 同一临界区内分配与 append；锁外不得分配；恢复按全局 sequence 连续+prev 链 fail closed | `ARCH`；`CCJ` 未实现，无 `SRC`（S38） |
| 多 Writer 冲突 | 取锁失败 `WRITER_CONFLICT` → S7，不 append、不重试抢占 | `ARCH` |
| Writer 崩溃后接管 | 只有外部 fencing token（单调 epoch/租约）能证明旧 Writer 已失去写权限才允许接管 | `ARCH`；实现/部署 `DEPLOY-UNKNOWN` |
| 无 fencing token | 旧 Writer 可能仍可写 → 双写/分叉无法排除 → P1/P4 在 `CCJ` 上标 `NOT_ESTABLISHED`/`DEPLOY-UNKNOWN` | `ARCH`/`DEPLOY-UNKNOWN` |

### 6.8 计数真实性与日志新鲜性（H3 核心修订）

**必须正面承认的反例**（`ARCH`，依据 S37/S38）：

1. Witness 已签发到计数 **70**；
2. 管理员把 `CCJ` 恢复为旧快照，日志中最大计数只有 **40**；
3. 恢复程序扫描旧快照，得到 `M_prefix = 40`；
4. Witness 签发一个真实有效的计数 **71** Receipt；
5. 按 §6.3 规则，`71 > 40` → `WITNESS_COUNTER_ADVANCE` → **被接受**。

**结论**：内层签名只能证明“Witness 曾签署计数 C 且 C 与某 COMMIT/JointDecision 绑定”；它**不能**证明“当前 `CCJ` 包含 Witness 曾经签署的最新状态”。**签名真实性 ≠ 日志新鲜性。** 因此 R3.2.6 §6.3 的计数单调性**不能**作为整机快照回滚（D-P3）检测证据。

**分层能力陈述**：

| 层次 | 能证明/检测 | 不能证明/检测 | 证据等级 |
|---|---|---|---|
| 内层签名真实性 | 某持有 `witness_key_id` 的主体签发了计数 C，并绑定具体 COMMIT/JointDecision；Writer 无法伪造或改写 | Witness 私钥失陷后的签名；计数持久化未被 Witness 自己回滚 | `ARCH` + `DEPLOY-UNKNOWN`（密钥管理未验证） |
| 前缀内单调（§6.3） | 当前扫描前缀内的计数冲突、重复、旧 Receipt 重放、跨 activation 重放、跳号记录 | 整个 `CCJ` 被回滚到较早有效前缀（`M_prefix` 随之降低） | `ARCH` |
| 整机新鲜性 | — | 当前 CCJ 是否包含 Witness 最新状态；D-P3 快照回滚 | `NOT_ESTABLISHED` |

**源码依据**：S37 明确“真正的 B2 抗回滚需要独立信任域（remote authoritative service / separate OS principal / WORM storage / monotonic anchor），这是部署要求，不是该文件能断言的性质”；S38 确认固定基线中不存在 Witness 服务、Trust Root、锚点或任何独立单调来源。故**在没有外部可信单调来源的前提下，不能声称 D-P3 已防御**。

### 6.9 回滚检测三方案比较与设计裁决（H3 核心修订）

#### 6.9.1 方案 A：独立 Witness 高水位查询（`DESIGN_CANDIDATE`，未实现）

- **机制**：恢复时通过**认证通道**查询 Witness 当前持久化高水位 `H_w(witness_id)`，并比较 `M_prefix(witness_id)` 与 `H_w`；若 `M_prefix < H_w`，判定 `CCJ_ROLLBACK_SUSPECTED` → S7，不得按 §6.3 接受新 Receipt。
- **查询响应签名（若启用）**：`HIGH_WATER_RESPONSE = Ed25519(witness_hw_sk, DOMAIN_WITNESS_HIGH_WATER || deployment_id || witness_id || counter || nonce || timestamp)`；`deployment_id`/`witness_id` 来自 Trust Root（§11.1），`nonce` 由恢复方一次性生成。
- **防旧响应重放**：`nonce` 一次性且绑定本次恢复会话；响应中 `counter` 必须大于本地已记录的 `H_w` 上次值，否则 `HIGH_WATER_REPLAY` fail closed；`timestamp` 需在有效期内。
- **不可用/分区处理**：Witness 不可达、查询超时、响应验签失败 → `WITNESS_HIGH_WATER_UNAVAILABLE` → **留在 S7**（fail closed），不得默认 `M_prefix` 足够。
- **身份变化**：`external_witness_id → witness_id` 单射必须仍命中；Witness 密钥轮换/撤销须经 Trust Root 校验，否则 `WITNESS_IDENTITY_MISMATCH`/`WITNESS_KEY_UNAUTHORIZED`。
- **新增域常量**：`DOMAIN_WITNESS_HIGH_WATER` 需定义并冻结字节；当前**未定义、未激活**（`TODO`），不得复用 `DOMAIN_WITNESS_RECEIPT`。
- **状态**：`DESIGN_CANDIDATE` / `TODO` / `DEPLOY-UNKNOWN`（依赖在线 Witness 服务与其自身高水位持久化不可回滚）。

#### 6.9.2 方案 B：外部不可回滚锚点（`DESIGN_CANDIDATE`，未实现）

- **机制**：由**独立外部主体**保存 Witness 高水位或最新 `CCJ` 摘要；恢复时读取锚点并与本地前缀核对。
- **写入/读取/签名/单调**：写入需附 Writer/Witness 签名与单调 epoch；读取需认证通道；锚点值只增不减（高水位）或严格绑定最新摘要。
- **共谋/失陷分析**：若锚点主体与 Writer/Witness/管理员共谋，可同时回滚锚点与 `CCJ`，检测失效；若锚点失陷但无写权限，可伪造高水位造成拒绝服务（DoS），不得被当作可用性保证。
- **禁止**：**不得**把普通 SQLite 数据库、`CCJ` 同机文件、同一 OS 主体/备份域下的存储称为“不可回滚锚点”（与 S37 一致）。
- **新增域常量**：`DOMAIN_ANCHOR_*` 需定义；当前未定义、未激活（`TODO`）。
- **状态**：`DESIGN_CANDIDATE` / `TODO` / `DEPLOY-UNKNOWN`（依赖独立信任域，S37）。

#### 6.9.3 方案 C：降级安全性质（**本轮选定主方案**）

- **机制**：仅保留 §6.3 的**当前 `CCJ` 前缀内**计数单调、冲突、重放检测；**明确不能**检测整个 `CCJ` 被回滚到较早有效前缀。
- **性质边界**：`D-P3` 保持 `NOT_ESTABLISHED`；`P4` 的整机回滚部分保持 `UNKNOWN`；不得把该能力描述为“整机快照回滚检测”。
- **不得误读**：方案 C **不是**降低安全目标来规避问题；安全目标（P1/P4 不回退、D-P3 可检测回滚）保持不变，只是**如实标注其尚未建立**，与 R3.2.4–R3.2.6 一直坚持的 `P6-B2 NOT_ESTABLISHED` 处理一致。

#### 6.9.4 比较矩阵

| 维度 | 方案 A（在线 Witness 高水位） | 方案 B（外部不可回滚锚点） | 方案 C（降级，选定） |
|---|---|---|---|
| 安全假设 | Witness 高水位持久化不可回滚 + 认证通道 + 响应不可重放 | 外部主体独立信任域且存储不可回滚 | 仅当前前缀可验证 |
| 新增信任主体 | Witness（在线高水位权威） | 外部锚点服务 | 无 |
| 在线依赖 | 恢复时必须在线查 Witness | 写入与读取均需锚点 | 无 |
| 隐私泄露 | 暴露 `witness_id`/`deployment_id`/激活状态给 Witness | 锚点看到 CCJ 摘要/高水位 | 无新增 |
| 可用性 | Witness 不可用 → 留 S7（fail closed） | 锚点不可用 → 阻断提交/恢复 | 不因外部依赖降低 |
| 回滚检测能力 | 可检出 CCJ 落后于 `H_w` | 强（摘要锚定 + 高水位） | **仅前缀内，不检出整机回滚** |
| 故障恢复复杂度 | 高（nonce/响应签名/轮换/重放） | 最高（跨信任域协议） | 低 |
| 实现与部署成本 | 高（新服务 + 新域常量） | 最高（独立信任域） | 低（沿用 §6.2 内层签名） |

#### 6.9.5 裁决

- **主方案 = C**：固定基线无外部可信单调来源（S37/S38），方案 A/B 均为 `DESIGN_CANDIDATE`/`TODO`/`DEPLOY-UNKNOWN`；在缺少外部可信单调来源时，不得宣称 D-P3 已建立。
- **A/B 保留为未实现候选**，其定义（查询响应签名、nonce 防重放、锚点单调、共谋分析、新增域常量）供后续独立评估；本轮不激活、不声称可用。
- **不模糊边界**：本轮所有 `D-P3`/`P4` 表述均按方案 C 的降级边界书写；A/B 的“可检出回滚”仅作为候选能力描述，不得在本规范中当作既有能力引用。

### 6.10 Witness 计数能证明与不能证明的性质（汇总）

| 能证明 | 不能证明 |
|---|---|
| 某持有 `witness_key_id` 的主体签发过计数 C，且 C 与具体 COMMIT/JointDecision 绑定 | 当前 `CCJ` 含 Witness 最新状态 |
| 当前前缀内无重复/冲突/旧 Receipt 重放/跨 activation 重放 | 整个 `CCJ` 未被回滚到较早有效前缀 |
| Writer 未改写受 Witness 签名保护的字段 | Witness 自己的计数持久化未被回滚（实现 `TODO`） |
| 内层签名与外层帧签名主体分离 | P4/D-P3 的整机防回滚（需外部可信单调来源，S37） |

---

## 7. JointDecision 签名决定对象（H4 继承，仅同步 Trust Root 引用）

### 7.1 类型错误修正（继承）

`joint_decision_digest` 是 **SHA-256 摘要**，不是签名，不是可验签对象。`canonical.py:80-84`（S35）证明固定源码 `verify_signature` 接受 payload 而非 digest。摘要只用于绑定与比较。

### 7.2 JointDecision 对象字段（16 个：14 unsigned + 2 签名，继承）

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
| 10 | `actor_id` | unsigned | opaque UTF-8，长度前缀 uint16 BE | 须与 `actor_keys[actor_key_id].actor_id` 相等 |
| 11 | `actor_key_id` | unsigned | opaque UTF-8，长度前缀 uint16 BE | 用于定位 Trust Root 公钥（§7.4） |
| 12 | `decider_id` | unsigned | opaque UTF-8，长度前缀 uint16 BE | 须属于信任根决定者集合 |
| 13 | `decider_key_id` | unsigned | opaque UTF-8，长度前缀 uint16 BE | 须属于 `decider_keys` 且未撤销 |
| 14 | `decision` | unsigned | uint8 enum | `1=ACTIVATE`、`2=REJECT`；`REJECT` 不产生 COMMIT |
| 15 | `activation_confirmation_signature` | 签名 | Ed25519 64 字节 raw | 对 §7.3 消息转签；不进 unsigned 摘要输入 |
| 16 | `decision_signature` | 签名 | Ed25519 64 字节 raw | 决定者对字段 1–14 的签名 |

### 7.3 摘要与签名的精确定义（继承）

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

- **覆盖关系**：`joint_decision_digest` 与 `decision_signature` 覆盖 14 个 unsigned 字段；`activation_confirmation_signature` 覆盖 `jd_unsigned_bytes` **加** `decision_signature`，不签名自身（不含字段 15）。
- **编码纪律**：字段顺序固定 1→16；长度前缀 uint32 BE；opaque 值 UTF-8 无 NUL、1–128 字节；digest 32、uint8 1、uint64 8、Ed25519 签名 64；14 个 unsigned 字段必填且非空；未知字段 → fail closed。
- **禁止自引用**：任何签名输入不得包含该签名自身字节；`jd_full_bytes` 仅用于序列化/携带。

### 7.4 激活主体公钥解析（确定性算法，继承）

1. 取字段 11 `actor_key_id`；
2. 在 Trust Root `actor_keys` 表中**精确查找**（不按 `actor_id` 模糊匹配、不自动择一、不回退到 `decider_key_id`/COMMIT `key_id`）；
3. 检查 `key_purpose == "activation_confirmation"`、`revoked == false`、`not_before ≤ 验证时刻 ≤ expiry`；任一失败 → `ACTOR_KEY_UNAUTHORIZED` → S7；
4. 检查字段 10 `actor_id == actor_keys[actor_key_id].actor_id`；不等 → `ACTOR_IDENTITY_MISMATCH` → S7；
5. 用该公钥按 §7.3 `actor_confirm_msg` 验签；失败 → `ACTIVATION_CONFIRMATION_INVALID`；
6. **与 COMMIT `key_id` 的关系**：E2 `key_id` **必须**等于字段 11 `actor_key_id`，`decided_by` **必须**等于字段 12 `decider_id`；不等 → `DECISION_ACTOR_BINDING_MISMATCH` → S7；验签始终以 `actor_key_id` 查表为准。
7. 撤销优先：若 `activation_id`/`actor_id` 已撤销 → `CURRENT_REVOKED`（S8），优先于 `OUTCOME_UNKNOWN`/恢复状态（§8.6）。

### 7.5 Trust Root 激活主体密钥表结构（继承；完整 Schema 见 §11.1）

```
actor_keys: map<actor_key_id, {
    actor_id:              opaque UTF-8,       # 与 JointDecision 字段 10 相等
    public_key:            Ed25519 raw 32,     # 验 activation_confirmation_signature
    key_purpose:           "activation_confirmation",  # 固定用途，禁止跨用途复用
    not_before, expiry:    time,
    revoked:               bool,
    revocation_epoch:      uint64,
}>
```

- **密钥用途隔离**：`actor_key_id` 只用于激活确认；不得与 `decider_key_id`/`writer_key_id`/`witness_key_id` 同值或交叉复用；安装时校验；
- **表与决定者表分离**：`actor_keys` 与 `decider_keys` 是两个独立表，不得互相回退。

### 7.6 验证算法与绑定闭合（继承）

1. 解析全部 16 字段；缺失/超长/空值/未知字段 → fail closed；
2. 由 `decider_key_id` 查 `decider_keys`（未撤销/有效）验 `decision_signature`；主体身份来自验签成功的信任根映射，不是 `decider_id` 声明（S35）；
3. 按 §7.4 解析 `actor_key_id` 并验 `activation_confirmation_signature`；执行 COMMIT `key_id`/`decided_by` 守卫；
4. 重算 `joint_decision_digest` 并与 COMMIT payload、Witness Receipt 字段 10、SERVING_ADMITTED 引用逐字节比较；**不得**把 digest 交给验签函数；
5. 一致性：`decision == ACTIVATE`；activation 三元组与 COMMIT 相等；三个配置摘要与 `config_content_identity` 逐项相等；否则 fail closed；
6. 单调性与**前缀内**重放检查沿用 §6.3；**整机快照回滚仍 `NOT_ESTABLISHED`**（§6.8/§6.9，D-P3）；
7. **绑定闭合**：三个密码学对象（摘要、决定者签名、激活转签）均由同一 `jd_unsigned_bytes` 派生；COMMIT 携带完整 `jd_full_bytes`；Witness Receipt 字段 10 与 SERVING_ADMITTED 引用同一派生值。

### 7.7 COMMIT / Witness / SERVING_ADMITTED 绑定（继承）

- COMMIT 必须携带完整 JointDecision 对象（含两签名），`joint_decision_digest` 为其不可变派生值；不得仅携带无法解析的 digest。
- Witness Receipt 字段 10 必须等于被确认 COMMIT 的派生摘要（§6.2/§6.6）。
- SERVING_ADMITTED 的 `joint_decision_digest` 必须等于被引用 COMMIT 的派生摘要。
- 三者任一不等 → `JOINT_DECISION_MISMATCH` → S7；不得自动择一或忽略。

---

## 8. 统一状态机（H5 修订：拆分 S7 出边）

### 8.1 唯一状态枚举（8 个，继承）

| # | 状态 | 定义 | 类别 |
|---|---|---|---|
| S1 | `CONFIG_NOT_COMMITTED` | 无有效 COMMIT，或尚未进入当前激活生命周期 | non-terminal |
| S2 | `CONFIG_COMMITTED` | 存在经完整扫描验证的 COMMIT；**不等于**可服务 | non-terminal |
| S3 | `SERVING_NOT_ADMITTED` | COMMIT 有效但无有效 `SERVING_ADMITTED` 事件 | non-terminal |
| S4 | `SERVING_ADMITTED` | 事件绑定/顺序/签名全部通过；**不等于** `EXECUTION_READY` | non-terminal |
| S5 | `EXECUTION_READY` | 首副作用门控 8 条件与 operation 校验全过的**准入状态**；**不代表副作用已发生，不证明 exactly-once** | non-terminal |
| S6 | `EXECUTION_OUTCOME_UNKNOWN` | **仅限**：业务存储完整性已通过，但某 operation 有 INTENT 无可信 RESULT/外部证据，无法判断副作用是否已发生；禁止自动 redispatch | non-terminal |
| S7 | `RECOVERY_REQUIRED` | 扫描/完整性/绑定/快照/业务存储任一异常；普通请求路径不可绕过 | non-terminal（受控） |
| S8 | `CURRENT_REVOKED` | 当前 activation 被撤销或被新 activation 替代 | 当前生命周期内 terminal |

**优先级（高→低）**：`S8` > `S7` > `S6` > `S5` > `S4` > `S3` > `S2` > `S1`。撤销优先于不确定执行状态与恢复状态；撤销一旦成立，不得因重启、旧快照或 `OUTCOME_UNKNOWN`/恢复成功恢复为可执行。

### 8.2 状态定义收紧（继承）

- `CONFIG_COMMITTED` **不自动**等于 `SERVING_ADMITTED`；`SERVING_ADMITTED` **不自动**等于 `EXECUTION_READY`。
- `EXECUTION_READY`（S5）只表示准入条件满足。**它不表示**：副作用已发生、只发生一次、外部已成功；状态机**不保证**“首副作用一次”（`P6-C = NOT_ESTABLISHED`）。
- `EXECUTION_OUTCOME_UNKNOWN`（S6）**定义限定为 operation 级结果不确定**，不含业务存储完整性故障（H5 核心）；禁止自动 redispatch。
- `RECOVERY_REQUIRED`（S7）不能被普通请求绕过；任一状态无法可靠重建 → fail closed 到 S7；发现可信撤销 → S8（优先）。

### 8.3 状态转换图（H5 修订：S7 五条出边，S6 仅 operation 级入口）

```
 [S1 CONFIG_NOT_COMMITTED] --COMMIT_VALIDATED--> [S2 CONFIG_COMMITTED]
        ^                                          |  \
        | NEW_ACTIVATION_LIFECYCLE                 |   \ NO_SERVING_EVENT
        |                                          v    v
 [S8 CURRENT_REVOKED] <--REVOCATION--(S1..S6,S7) [S4 SERVING_ADMITTED] <--ADMISSION_VALIDATED-- [S3 SERVING_NOT_ADMITTED]
        ^                                          |
        |                                          | ADMISSION_GATE_PASSED
        |                                          v
        |                                    [S5 EXECUTION_READY]
        |                                          | OUTCOME_INDISTINGUISHABLE (operation 级)
        |                                          v
        |                              [S6 EXECUTION_OUTCOME_UNKNOWN] --EXTERNAL_EVIDENCE_RESOLVED--> S5
        |
 [S7 RECOVERY_REQUIRED] --(S1..S6 异常)--> 自环或受控离开
        |
        +-- FULL_RECOVERY_OK --------------> S2   (三层全过；仅从 S2 逐级再准入)
        +-- OPERATION_OUTCOME_UNKNOWN -----> S6   (仅 operation 级结果不确定；业务完整性必须已通过)
        +-- BUSINESS_INTEGRITY_FAILURE ---> S7    (自环：BEJ/IS/ES/ECLS 完整性失败)
        +-- REVOCATION_EVIDENCE -----------> S8    (最高优先)
        +-- RECOVERY_INCOMPLETE -----------> S7    (自环：配置层失败/UNKNOWN/其余必需检查失败)
```

> 与 R3.2.6 的差别：删除“`CONFIG_OK_BUSINESS_UNRESOLVED → S6`”这一笼统出边，替换为 `OPERATION_OUTCOME_UNKNOWN`（仅 operation 级，守卫含 `BUSINESS_INTEGRITY_OK`）与 `BUSINESS_INTEGRITY_FAILURE`（自环）两条互斥出边。

### 8.4 完整转换表（26 行；每行一个具体 source/event，七列齐全）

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
| 15 | S5 | `OUTCOME_INDISTINGUISHABLE` | **业务存储完整性已通过**（S32 `verify_integrity` OK、IS 一致、ES/ECLS 结构可验证）且某 operation 有 INTENT 无可信 RESULT/外部证据 | signed INTENT；RESULT 缺失；完整性通过报告 | S6 | 外部查询/人工受控；保留原 operation_id | 自动 redispatch；新 operation_id；把完整性失败当 S6 |
| 16 | S5 | `LOCAL_STATE_DIVERGED` | G2 DIVERGED/ROLLBACK_SUSPECTED；BEJ 完整性失败（S23/S32） | checkpoint/完整性失败证据 | S7 | 受控恢复 | dispatch；转 S6 |
| 17 | S5 | `REVOCATION` | 同 #7 | 撤销证据 | S8 | 拒绝 | 继续执行 |
| 18 | S6 | `EXTERNAL_EVIDENCE_RESOLVED` | 可信未执行证据或人工双签 + 外部确认（`DEPLOY-UNKNOWN`/`TODO`） | 外部签名回执/审计记录 | S5 | 原 operation 受控执行 | 自动生成新 operation_id |
| 19 | S6 | `RESOLUTION_INCONCLUSIVE` | 证据不足 | 保留原证据 | S6 | 继续保持 | 放行；re-sign |
| 20 | S6 | `REVOCATION` | 同 #7；撤销优先于 OUTCOME_UNKNOWN | 撤销证据 | S8 | 拒绝并保留证据 | 恢复可执行 |
| 21 | S7 | `FULL_RECOVERY_OK` | `CONFIG_LAYER_OK ∧ BUSINESS_INTEGRITY_OK ∧ EXECUTION_RESOLVED ∧ ¬REVOKED`（§8.5 全部子项） | CCJ 有效前缀 + 重派生 serving + BEJ `verify_integrity` 通过计数 + IS/signed 一致报告 + ES 四字段对账报告 | S2 | 重派生 `serving_state`；**仅从 S2 经 S3→S4→S5 再准入** | 直接跳 S5；dispatch；re-sign；自动 INSERT |
| 22 | S7 | `OPERATION_OUTCOME_UNKNOWN` | `CONFIG_LAYER_OK ∧ BUSINESS_INTEGRITY_OK ∧ ¬EXECUTION_RESOLVED ∧ ¬REVOKED`；**且存在具体 operation 级不可区分证据**（INTENT 无 RESULT/外部证据） | CCJ 有效前缀 + 业务完整性通过报告 + operation 级不可区分清单 | S6 | 外部查询/人工受控；保留原 operation_id | 自动 redispatch；新 operation_id；把存储完整性失败当 S6 |
| 23 | S7 | `BUSINESS_INTEGRITY_FAILURE` | `CONFIG_LAYER_OK ∧ (¬BUSINESS_INTEGRITY_OK ∨ BUSINESS_INTEGRITY_OK == UNKNOWN) ∧ ¬REVOKED` | BEJ 完整性失败 / IS-signed 冲突 / ES-ECLS 对账冲突/缺字段/损坏证据 | S7 | 继续受控恢复（隔离） | 转 S6；服务；dispatch；跳过检查 |
| 24 | S7 | `REVOCATION_EVIDENCE` | 扫描中发现决定者签名的撤销证据（或新 activation 生效） | 撤销证据 | S8 | 拒绝并保留证据 | 恢复为可执行；复用旧授权 |
| 25 | S7 | `RECOVERY_INCOMPLETE` | `¬CONFIG_LAYER_OK ∨ CONFIG_LAYER_OK == UNKNOWN ∨ EXECUTION_RESOLVED == UNKNOWN`；或任一必需检查失败/UNKNOWN 且不属 #21–#24 | 失败/未知判定记录 | S7 | 继续受控恢复 | 服务；dispatch；跳过检查 |
| 26 | S8 | `NEW_ACTIVATION_LIFECYCLE` | 管理员显式新决定，新 `activation_id`，旧撤销完成 | 新 signed COMMIT（新生命周期） | S1 | 进入新配置流程 | 复用旧 activation 授权 |

> 状态数 **8**，转换数 **26**（R3.2.6 为 25；S7 出边 4→5）。每条转换均有 source/event/guard/durable evidence/target/allowed/forbidden 七列；无缺省守卫。

### 8.5 三类结果与分层恢复守卫（H5 核心）

#### 8.5.1 三类结果定义（互斥）

| 类别 | 含义 | 包含情形 | 处置 |
|---|---|---|---|
| **A 业务存储完整性失败** | `BEJ`/`IS`/`ES`/`ECLS` 的结构、签名、摘要链或对账不可信，或数据库不可用 | BEJ `verify_integrity()` 失败（S32）；BEJ 签名/摘要链/checkpoint 不一致；`IS` 与 signed BEJ Entry 冲突（`IDEMPOTENCY_STATE`）；ES/ECLS 对账缺行/缺字段/不可解析/冲突（S34）；DB 不可用、状态无法可靠重建 | **留 S7**（自环 #23），**不得进入 S6** |
| **B 存储完整性通过但 operation 结果不确定** | 各存储完整性均通过，但某具体 operation 无法判断副作用是否已发生 | BEJ 完整性通过；IS 与 signed BEJ 一致；ES/ECLS 数据结构可验证；但某 operation 有 INTENT、无可信 RESULT、无可信外部执行证据；或其他明确 operation 级不可区分证据 | **进入 S6**（#22 或 #15） |
| **C 全部恢复条件满足** | 配置、业务、执行三层全过，无撤销 | 配置层完整性通过；业务存储完整性通过；所有 operation 均已解决；无撤销；快照与信任根检查通过 | **S7→S2**（#21），之后经 S3→S4→S5 逐级准入 |

**关键互斥**：`BUSINESS_INTEGRITY_OK = false/UNKNOWN` 时**禁止**满足 #22 守卫；#22 守卫必须显式含 `BUSINESS_INTEGRITY_OK = true`。类别 A 与类别 B 不再对同一输入竞争——#23（A）与 #22（B）的 guard 互斥。

#### 8.5.2 分层判定（S7 离开前必须分别求值）

**（a）`CONFIG_LAYER_OK`** — 配置层：

1. `CCJ` 全量严格切帧：中间损坏 fail closed、尾部残缺 `TAIL_PARTIAL` → 不通过；
2. 帧级摘要链/`record_digest`/`previous_record_digest` 连续、无同 sequence 分叉、无同版本不同内容；
3. 每帧签名按类型分派验证（COMMIT / WITNESS_ACK / SERVING_ADMITTED，§6.6）；
4. WITNESS_ACK 内层验签 + `witness_counter` **前缀内**单调裁决通过（§6.3）；**不**把前缀内单调当作整机回滚已检测（§6.8）；
5. JointDecision 决定者签名 + 激活主体转签 + 摘要绑定通过（§7.6）；
6. SERVING_ADMITTED 绑定/顺序/签名通过；
7. 未发现撤销证据；`serving_state` 可重派生。

**（b）`BUSINESS_INTEGRITY_OK`** — 业务存储完整性层（对应类别 A）：

1. `BEJ` `verify_integrity()` 全量通过：helper 列与 signed entry 一致、seq 连续、prev 链、entry 摘要/签名、INTENT-before-RESULT、checkpoint 数量/摘要/签名头绑定（S32）；
2. `IS` 索引与 signed `BEJ` Entry 一致：无 `IDEMPOTENCY_STATE` 冲突；缺失索引仅允许由 N3 signed fallback 找回**已存在且签名有效**的 Entry，不得创造 Entry（S26/S27）；
3. `ES`/`ECLS` 对每个有 RESULT 的 operation 完成四字段对账：无缺行、无缺字段、无不可解析、无冲突；缺行按 H1′ fail closed，**不得**用 `restore_completed` 自动补行（S31/S34）。

**（c）`EXECUTION_RESOLVED`** — 执行结果层（对应类别 B 的反面）：

1. 不存在“有 INTENT 但无可信 RESULT/外部证据”的 operation；
2. `ES` 有行但 `BEJ RESULT` 缺失时，ECLS 命中且四字段一致才算已解决，否则归入未解决；
3. 外部证据缺失/不可查询（`DEPLOY-UNKNOWN`）→ 未解决。

> 术语：`BUSINESS_LAYER_OK = BUSINESS_INTEGRITY_OK ∧ EXECUTION_RESOLVED`（派生，保留向下兼容）；本轮所有守卫均使用拆分后的三个独立量，避免 R3.2.6 的混用。

#### 8.5.3 离开裁决（与 §8.4 逐行对应）

| 条件组合 | 转换 | target |
|---|---|---|
| a ∧ biz_integrity ∧ exec_resolved ∧ ¬撤销 | `FULL_RECOVERY_OK`（#21） | S2（再从 S2 逐级准入） |
| a ∧ biz_integrity ∧ ¬exec_resolved ∧ 存在 operation 级不可区分证据 ∧ ¬撤销 | `OPERATION_OUTCOME_UNKNOWN`（#22） | S6 |
| a ∧ (¬biz_integrity ∨ biz_integrity==UNKNOWN) ∧ ¬撤销 | `BUSINESS_INTEGRITY_FAILURE`（#23） | S7（自环） |
| 任意层发现撤销证据 | `REVOCATION_EVIDENCE`（#24） | S8（最高优先，压过 #21/#22/#23） |
| ¬a ∨ a==UNKNOWN ∨ exec_resolved==UNKNOWN ∨ 其他必需检查失败/UNKNOWN | `RECOVERY_INCOMPLETE`（#25） | S7（自环） |

- **配置层恢复成功 ≠ 业务执行恢复成功**：a 成立只说明 `CCJ` 可用；只有 b、c 同时成立才允许 #21。
- **业务存储完整性失败 ≠ operation 结果不确定**：`¬BUSINESS_INTEGRITY_OK` 走 #23 留 S7，不走 #22；这是 R3.2.6 第 22 行的修正。
- S7 → S2 **不得**直接跳到 S5：仍须经 S2→S3→S4→S5 逐级门控（#4/#5/#8/#11）。
- 快照/回滚、`UNKNOWN` 物理状态使对应层检查不通过 → #23/#25 自环或 #24 撤销，不得 #21/#22。

### 8.6 初始、终态与重启重建（H5 修订：与转换表一致）

- **初始状态**：`CONFIG_NOT_COMMITTED`（S1）。
- **终态**：当前 `activation_id` 生命周期内 S8 为 terminal；只能经 `NEW_ACTIVATION_LIFECYCLE`（#26）进入新生命周期。
- **重启恢复重建规则**（`ARCH`，顺序与 §8.4/#21–#25 完全一致）：

  1. 执行 §8.5.2(a) 配置层判定；`¬CONFIG_LAYER_OK` 或 `UNKNOWN` → S7（对应 #25）；
  2. 检查最新有效 COMMIT 是否撤销（含 §7.4 步 7）→ S8（对应 #24，**最高优先**）；无 COMMIT → S1；
  3. 有 COMMIT 无有效 type 3 → S3；有且绑定全过 → S4；
  4. 执行 §8.5.2(b) 业务存储完整性判定：`¬BUSINESS_INTEGRITY_OK` 或 `UNKNOWN`（BEJ 完整性失败、IS 冲突、ES/ECLS 损坏）→ **留 S7**（对应 #23），**明确不得转 S6**；
  5. 若 (b) 通过，执行 §8.5.2(c) 结果层判定：存在具体 operation 级不可区分 → **S6**（对应 #22）；全部 resolved → 继续；
  6. (a)∧(b)∧(c)∧¬撤销 → S2（对应 #21），再从 S2 经 S3→S4→S5 逐级准入；门控全过 → S5；
  7. 撤销优先：重启时若检测到撤销直接 S8，不受 S6/S7 既有状态影响；旧快照不得把 S8 自动恢复为可执行；
  8. **不能可靠重建任何一步 → fail closed 到 S7**（#25）。

- **禁止项汇总**：S6 不允许自动 redispatch；S7 不允许普通请求绕过；S8 撤销优先级最高；`EXECUTION_READY` 仅表示准入条件满足，不代表副作用已发生或只发生一次；`P6-B2`/`P6-C` 保持 `NOT_ESTABLISHED`。

---

## 9. P1–P6 / D-P0–D-P4 性质状态表（H3 边界同步）

### 9.1 安全性质（P1–P6，P6-B2/P6-C 固定）

| 性质 | 定义 | 证据 | 最终状态 |
|---|---|---|---|
| P1 | 已提交版本不可回退 | `ARCH`/`SRC`；`CCJ` Writer fencing `DEPLOY-UNKNOWN` | D-P0-L 内 `ESTABLISHED_UNDER_ASSUMPTIONS`；D-P1+ `NOT_ESTABLISHED`；`CCJ` 写者接管 `NOT_ESTABLISHED`（无 fencing） |
| P2 | 实际配置绑定共同决定 | `ARCH`（§7 JointDecision + 摘要元组） | `ESTABLISHED_UNDER_ASSUMPTIONS` |
| P3 | 原始强实时双端 ACTIVE | `ARCH` | `NOT_ESTABLISHED` |
| P3′ | 租约内有界陈旧性 | `ARCH` | `DESIGN_CANDIDATE` |
| P4 | 激活决定不可重放 | `ARCH`；前缀内前缀单调（§6.3）+ 双签（§7） | 前缀内 `ESTABLISHED_UNDER_ASSUMPTIONS`；**整机回滚 `NOT_ESTABLISHED`**（§6.8/§6.9，方案 C）；Witness 计数持久化 `TODO` |
| P5 | 未知密钥或版本 fail closed | `ARCH`/`SRC` | 协议层 `ESTABLISHED_UNDER_ASSUMPTIONS`；实现 `TODO` |
| P6-A | 本地 `(operation_id, phase)` 幂等 | `SRC` S26/S27 | `ESTABLISHED_UNDER_ASSUMPTIONS` |
| P6-B1 | `BEJ` replay 不 dispatch | `SRC` S33 | `ESTABLISHED_UNDER_ASSUMPTIONS` |
| P6-B2 | `OUTCOME_UNKNOWN` 不自动 redispatch | `SRC` S23/S29 反证：当前会继续 T11→T12 | **`NOT_ESTABLISHED`（固定前提）** |
| P6-B3 | 有可信未执行证据后受控执行 | `DEPLOY-UNKNOWN`/`TODO` | `NOT_ESTABLISHED` |
| P6-C | 外部副作用 exactly-once | `DEPLOY-UNKNOWN`；上游 S9 否认本机证明 | **`NOT_ESTABLISHED`（`EXACTLY_ONCE_NOT_ESTABLISHED`）** |
| P6-D | Receipt 与本地 `BEJ` 记录一致 | `SRC` S34（限本地） | `ESTABLISHED_UNDER_ASSUMPTIONS`；外部真实结果未证 |

### 9.2 D-P0 / D-P3 分层收紧（H3 边界同步）

| 层 | 编号 | 故障场景 | 保证（推论/事实） | 前提 | 等级 |
|---|---|---|---|---|---|
| 逻辑层 | D-P0-L | 进程崩溃（OS 与 SQLite 正常） | 未提交 SQLite 事务按正常回滚语义不可见；已 COMMIT 的逻辑可见；内存态丢失 | OS 持续运行、SQLite 执行恢复、DB 健康；仅 BEJ/IS/ES/ECLS | `ESTABLISHED_UNDER_ASSUMPTIONS`（逻辑推论，**不是系统能力声明**；不上调） |
| 逻辑层 | D-P0-L-ECLS | 进程崩溃 + 同库事务 | ES 完成行与 ECLS 状态/游标同提交或同回滚（S21/S22） | 同 con 同事务 | `ESTABLISHED_UNDER_ASSUMPTIONS`（`SRC`，不上调） |
| 物理层 | D-P0-P | 进程崩溃后 `CCJ` 已 flush 完整帧可读 | 仅在 append+flush+读回校验已实现且存储履行 flush 契约时成立 | `CCJ` 未实现；flush/FUA 未验证 | `NOT_ESTABLISHED`/`TODO`（不得标 `ESTABLISHED`） |
| 物理层 | D-P0-P-SQLITE | 进程崩溃后 SQLite 已提交数据安全 | `synchronous=FULL`/WAL（S36）表明源码意图，物理持久依赖 OS/文件系统 | 未实测 | `UNKNOWN` |
| 回滚 | **D-P3** | 快照/管理员回滚 | 本机无保证；**前缀内计数**只检当前前缀冲突/重放，**不能**检出整机回滚（§6.8 反例）；独立高水位/锚点为未实现候选（方案 A/B） | 缺外部可信单调来源（S37/S38） | **`NOT_ESTABLISHED`（固定）**；Witness `DEPLOY-UNKNOWN`/`TODO` |
| 见证 | D-P4 | 见证失效/冲突/回滚 | 见证可信且前缀内计数单调时可检出前缀内冲突 | 见证失陷/分区/计数回退；整机回滚无外部来源 | `DEPLOY-UNKNOWN`/`NOT_ESTABLISHED` |
| 物理层 | D-P1 | OS 崩溃 | 预期已 flush 内容保留（未实测） | 目录项持久化、WAL 物理结果 | `UNKNOWN` |
| 物理层 | D-P2 | 突然断电 | 无实测保证 | 一般本地写入掉电持久 | `NOT_ESTABLISHED` |

> D-P0-L/D-P0-P 证据等级**不上调**；D-P3 依 §6.8/§6.9 明确保持 `NOT_ESTABLISHED`。

### 9.3 证据等级术语一致性（继承）

| 等级 | 允许用法 | 本文件对应 |
|---|---|---|
| `ESTABLISHED` | 仅用于固定源码可证的代码事实 | S21–S38（`SRC`） |
| `ESTABLISHED_UNDER_ASSUMPTIONS` | 明确假设下的 `ARCH` 逻辑推论；不等于系统能力 | D-P0-L、P1/P2/P4（前缀内）/P5/P6-A/B1/D |
| `DESIGN_CANDIDATE` | 设计候选，尚未建立 | P3′；回滚方案 A/B |
| `NOT_ESTABLISHED` | 未建立/被源码反证/未实现 | P3、P6-B2/B3/C、D-P0-P、D-P2、**D-P3**、Writer fencing、Witness 计数持久化 |
| `UNKNOWN` | 缺证据，不得推断 | SQLite 掉电/WAL 物理、OS 崩溃、外部系统、整机回滚可检测性、P4 整机部分 |
| `TODO` | 未实现 | CCJ 编码/flush、Writer+P6-B2 门控、人工恢复、Witness 计数持久化、Trust Root 表实现、方案 A/B 域常量 |
| `DEPLOY-UNKNOWN` | 生产/外部未验证 | Witness/决定者/激活主体/Writer 密钥安装、生产装配、外部业务系统 |

> 禁止把 `ESTABLISHED_UNDER_ASSUMPTIONS` 简写为 `ESTABLISHED`；禁止把 `ARCH` 写成 `SRC`；禁止把 `TEST` 写成 `TEST-RUN`。

### 9.4 不得推导清单（更新）

- P6-A ⇏ P6-C；P6-B1 ⇏ P6-B2；P6-B2 策略定义 ⇏ 源码已实现；P6-B2 ⇏ P6-B3；
- `BEJ RESULT` 签名有效 ⇏ 外部执行真实；`BEJ` 完整 ⇏ `ES` 已提交；`ES` 行存在 ⇏ `BEJ RESULT` 存在；`IS` 索引缺失 ⇏ 无 signed Entry；
- `CCJ` Commit Point ⇏ 服务准入 ⇏ 首副作用成立；
- **Witness 计数签名有效 ⇏ Witness 计数是当前最新（签名真实性 ≠ 日志新鲜性）**；**前缀内单调 ⇏ 整机未回滚**；**WITNESS_ACK 存在 ⇏ D-P3 已防御**（§6.8/§6.9）；
- **业务存储完整性失败 ⇏ operation 结果不确定**（类别 A 不转 S6，§8.5）；
- `ARCH` 设计 ⇏ `SRC` 实现；`TEST` 断言存在 ⇏ `TEST-RUN`；**D-P0-L 逻辑推论 ⇏ 系统已具备持久化能力**；D-P0-L ⇏ D-P0-P ⇏ D-P1/D-P2。

---

## 10. 域分离常量表（H6 继承，本轮不改字节）

### 10.1 精确字节（脚本逐字节复算）

| 常量 | ASCII 可见表示（含末尾 NUL） | 十六进制（空格分隔） | 实际字节数 | 使用位置 | 版本规则 |
|---|---|---|---|---|---|
| `DOMAIN_PAYLOAD` | `IAM2-PAYLOAD-v1\0` | `49 41 4D 32 2D 50 41 59 4C 4F 41 44 2D 76 31 00` | **16** | `payload_digest = SHA256(DOMAIN_PAYLOAD || payload_bytes)` | v1 固定；升级需新常量并双版本并存 |
| `DOMAIN_RECORD` | `IAM2-RECORD-v1\0` | `49 41 4D 32 2D 52 45 43 4F 52 44 2D 76 31 00` | **15** | `record_digest = SHA256(DOMAIN_RECORD || record_core)` | v1 固定；同上 |
| `DOMAIN_SIGNATURE` | `IAM2-SIG-v1\0` | `49 41 4D 32 2D 53 49 47 2D 76 31 00` | **12** | `frame_signature`、激活确认签名（§7.3）、所有帧签名 | v1 固定；同上 |
| `DOMAIN_WITNESS_RECEIPT` | `IAM2-WITNESS-RECEIPT-v1\0` | `49 41 4D 32 2D 57 49 54 4E 45 53 53 2D 52 45 43 45 49 50 54 2D 76 31 00` | **24** | Witness Receipt 内层签名（§6.2） | v1 固定；同上 |
| `DOMAIN_JOINT_DECISION` | `IAM2-JOINT-DECISION-v1\0` | `49 41 4D 32 2D 4A 4F 49 4E 54 2D 44 45 43 49 53 49 4F 4E 2D 76 31 00` | **23** | `joint_decision_digest` 与 `decision_signature`（§7.3） | v1 固定；同上 |

### 10.2 拼接与终止规则（继承）

1. 每个常量由纯 ASCII 可见字符 + 单个 `0x00` 组成；禁止 UTF-8 可变长编码、禁止隐式编码、禁止省略或重复 NUL；
2. 常量作为对应哈希/签名输入的第一段固定字节，直接前置拼接，不加额外长度前缀；
3. 五个常量两两不同且无前缀包含关系（16/15/12/24/23）；
4. 版本升级必须定义新字节值（v2 常量），旧常量继续用于验证旧对象；不得“原地改字节”；
5. 任何验签输入不得把摘要本身当 payload（§7.1/S35）；签名验证一律重建原始 canonical bytes；
6. 方案 A/B 若启用需新增 `DOMAIN_WITNESS_HIGH_WATER`/`DOMAIN_ANCHOR_*`，当前**未定义、未激活**（`TODO`，§6.9），不得复用既有常量。

---

## 11. Schema 与字段计数（Trust Root 完整化 + 重算）

### 11.1 完整 Trust Root 顶层 Schema（本轮核心）

> R3.2.6 §11.2 只列 6 个顶层字段，遗漏了 §7.5/§12 已引用的密钥表与映射。本轮给出完整 Schema，并明确区分**顶层字段**、**嵌套记录字段**与**映射条目字段**。

**顶层（E1 Trust Root，13 个字段）**：

| # | 字段 | 类别 | 必须/可选 | 说明 |
|---|---|---|---|---|
| 1 | `schema` | 标量 | MUST | 格式版本枚举 |
| 2 | `deployment_id` | opaque | MUST | 部署唯一 ID；方案 A 高水位响应绑定（§6.9.1） |
| 3 | `root_key_digest` | raw32 | 二选一 MUST | 根公钥摘要；与 #4 至少其一非空 |
| 4 | `root_cert_digest` | raw32 | OPTIONAL | 根证书摘要；与 #3 二选一 |
| 5 | `min_base` | 标量 | MUST | 最小基线版本 |
| 6 | `algorithm_suite` | 标量 | MUST | 算法套件枚举 |
| 7 | `witness_identity` | map | MUST | `witness_id → WitnessIdentityRecord`；字段 2 须命中其键（§6.2/§6.4） |
| 8 | `decider_keys` | map | MUST | `decider_key_id → DeciderKeyRecord`；验决定者签名 |
| 9 | `actor_keys` | map | MUST | `actor_key_id → ActorKeyRecord`；验激活转签（§7.5） |
| 10 | `writer_key_id` | opaque | MUST | 当前活动 Writer 密钥 ID；须命中 `writer_keys` 的键 |
| 11 | `writer_keys` | map | MUST | `writer_key_id → WriterKeyRecord`；验帧签名 |
| 12 | `witness_keys` | map(map) | MUST | `witness_id → (witness_key_id → WitnessKeyRecord)`；验 Witness 内层签名 |
| 13 | `external_witness_map` | map | MUST | `external_witness_id → witness_id`；**单射**（§6.4） |

**嵌套记录类型（6 种，每种字段数固定）**：

| 记录类型 | 字段 | 字段数 | 用途 / key_purpose |
|---|---|---|---|
| `DeciderKeyRecord`（`decider_keys` 值） | `decider_id`, `public_key`, `key_purpose`, `not_before`, `expiry`, `revoked`, `revocation_epoch` | 7 | `"decision"`；验 `decision_signature` |
| `ActorKeyRecord`（`actor_keys` 值） | `actor_id`, `public_key`, `key_purpose`, `not_before`, `expiry`, `revoked`, `revocation_epoch` | 7 | `"activation_confirmation"`；验 `activation_confirmation_signature` |
| `WriterKeyRecord`（`writer_keys` 值） | `writer_id`, `public_key`, `key_purpose`, `not_before`, `expiry`, `revoked`, `revocation_epoch` | 7 | `"writer_frame"`；验 `frame_signature` |
| `WitnessKeyRecord`（`witness_keys[wid]` 值） | `public_key`, `key_purpose`, `not_before`, `expiry`, `revoked`, `revocation_epoch` | 6 | `"witness_receipt"`；验 `witness_signature` |
| `WitnessIdentityRecord`（`witness_identity` 值） | `witness_id`, `display_name`, `not_before`, `expiry`, `revoked`, `revocation_epoch` | 6 | 逻辑身份元数据 |
| `ExternalWitnessMapEntry`（`external_witness_map` 值） | `witness_id` | 1 | 映射条目值（键 `external_witness_id` 为 map key，不重复计） |

**密钥记录通用约束**：

- `key_purpose` 固定且跨表不复用：决定者 `"decision"`、激活主体 `"activation_confirmation"`、Writer `"writer_frame"`、Witness `"witness_receipt"`；安装时校验 `actor_key_id`/`decider_key_id`/`writer_key_id`/`witness_key_id` 不得交叉同值（§7.5）；
- `revoked == true` 或当前 epoch ≥ `revocation_epoch` → 拒绝该密钥；
- `not_before ≤ 验证时刻 ≤ expiry`，越界拒绝；
- 四类密钥解析路径互相独立、不回退（§6.4/§7.4/§7.6/§6.6）。

**映射表唯一性与一致性约束**：

1. `external_witness_map`：`external_witness_id → witness_id` 为**单射**——不同 `external_witness_id` 不得映射到同一或交叉 `witness_id`；每个值必须命中 `witness_identity` 的键；安装时校验，冲突拒绝装载；
2. `witness_keys`：每个 `witness_key_id` 全局唯一；`witness_keys[wid]` 的键 `wid` 必须命中 `witness_identity`；`WitnessKeyRecord` 不含 `witness_id` 字段（由外层键给出），故 §6.2 字段 2 与密钥归属的一致性由 map 层级保证；
3. `writer_key_id` 必须命中 `writer_keys` 的键，且 `WriterKeyRecord.key_purpose == "writer_frame"`、未撤销、有效期内；
4. `decider_keys`/`actor_keys` 的 `decider_id`/`actor_id` 必须与 JointDecision 字段 12/10 相等（§7.4/§7.6），不相等即 fail closed；
5. `root_key_digest`/`root_cert_digest` 至少其一非空；若两者并存，需定义优先级（本规范：优先 `root_key_digest`，`root_cert_digest` 仅作备份引用）；
6. 全部表为 `ARCH` 设计，实现 `TODO`/`DEPLOY-UNKNOWN`（S38）；生产装配点缺失（上游 `PRODUCTION_WIRING_ABSENT`）。

### 11.2 字段计数（可逐项复算）

**计数约定**：所有计数为 **schema 定义层字段数**；每个定义对象/记录类型计一次，**不乘**部署实例数（Witness 个数、operation 个数、密钥个数）。嵌套记录字段单列于 L3，不与顶层实例数混算。

| 层 | 对象 | 字段数 | 明细 |
|---|---|---|---|
| **L1 顶层** | E1 Trust Root | **13** | §11.1 顶层 #1–#13 |
| L1 | E2 Activation State | 13 | activation_id, activation_sequence, config_version, epoch, sequence, service_config_digest, executor_config_digest, manifest_digest, decided_by, key_id, not_before, expiry, revocation_epoch |
| L1 | E3 Commit/Witness | 8 | commit_record_digest, commit_state, external_witness_id, witness_counter(镜像), witness_receipt, confirmed_record_digest, joint_decision, durability_level |
| L1 | E4* 事件 payload | 6 | activation_id, activation_sequence, config_version, commit_record_digest, joint_decision_digest, event_reason |
| **L1 小计** | | **40** | 13+13+8+6 |
| **L2 内嵌对象** | JointDecision | 16 | unsigned 14 + 签名 2（§7.2） |
| L2 | WitnessReceipt | 12 | unsigned 11 + 签名 1（§6.2） |
| **L2 小计** | | **28** | 16+12 |
| **L3 嵌套记录** | DeciderKeyRecord | 7 | §11.1 |
| L3 | ActorKeyRecord | 7 | §11.1 |
| L3 | WriterKeyRecord | 7 | §11.1 |
| L3 | WitnessKeyRecord | 6 | §11.1 |
| L3 | WitnessIdentityRecord | 6 | §11.1 |
| L3 | ExternalWitnessMapEntry | 1 | §11.1 |
| **L3 小计** | | **34** | 7+7+7+6+6+1 |
| **总计（L1+L2+L3）** | | **102** | 40+28+34 |

**与 R3.2.6 的 61 对比（说明差异，不为维持旧数字省略字段）**：

- R3.2.6 的 61 = 33 帧层（E1 仅 6 + E2 13 + E3 8 + E4* 6）+ 28 内嵌对象；**完全遗漏 L3 嵌套记录（34 字段）**，且 E1 顶层只算 6（漏 7 个）。
- 本轮 E1 6 → 13（+7），帧层 33 → 40；新增 L3 34；总计 40+28+34 = **102**。
- 两种计数口径不同（本轮显式计入嵌套记录），61 不能再作为完整 Schema 计数使用。

### 11.3 与状态转换守卫的对应（继承）

- §8 转换 #1/#5/#11/#21/#22/#23 的 guard 读取：`joint_decision`（§7 全验证）、`joint_decision_digest`、`commit_record_digest`、activation 三元组、Witness Receipt 字段 8/9/10/11、SERVING_ADMITTED 六字段、BEJ RESULT 四字段、ES 行四字段、Trust Root 四类密钥表与两个映射；
- 任一字段缺失/类型错误/摘要不等/计数冲突/完整性失败 → 对应 fail closed（S7，或类别 A 留 S7、撤销转 S8），不得降级为“近似通过”。

---

## 12. 威胁模型与信任根（同步完整 Trust Root）

- **对手能力**：OS/Administrators/SYSTEM 失陷、整机快照/管理员回滚（D-P3）、外部 Witness 失陷/分区/计数回退（D-P4）、Writer 改写外层镜像与重放旧帧、**把整个 `CCJ` 换为旧有效快照（§6.8 反例）**、外部业务系统不可查询/不可幂等（`DEPLOY-UNKNOWN`）。
- **信任根内容（完整，见 §11.1）**：`schema`/`deployment_id`/`root_key_digest`(+`root_cert_digest`)/`min_base`/`algorithm_suite`、`decider_keys`、`actor_keys`、`writer_key_id`+`writer_keys`、`witness_identity`、`witness_keys`、`external_witness_map`（全部 `ARCH`，实现 `TODO`/`DEPLOY-UNKNOWN`，S38）。
- **签名主体判定**：一律通过“信任根 key_id → 公钥 → 验签成功”确定；禁止从 payload 未认证声明推断（§6.2/§6.4/§7.4/§7.6/S35）。四类密钥表分离、不回退。
- **域分离**：五个常量见 §10；方案 A/B 所需新常量未定义、未激活（§6.9）。
- **回滚检测边界**：前缀内计数单调不代表整机新鲜性（§6.8）；缺外部可信单调来源（S37/S38）时 D-P3 `NOT_ESTABLISHED`；方案 A/B 为未实现候选（§6.9）。
- **配置层与业务层隔离**：`CCJ` 恢复不读取 `BEJ`/`IS`/`ES` 证据；业务恢复读取配置结果作授权前置但不反向写 `CCJ`；S7 离开判定显式分三层（§8.5），类别 A 不转 S6。
- **本地软件边界**：不抵抗任意进程内代码执行；one-shot dispatch capability 是正常 API 路径约束（S30），不是内存攻击防御。

---

## 13. 未决问题与部署未知（更新回滚相关）

| # | 问题 | 等级 | 影响 |
|---|---|---|---|
| Q1 | `CCJ` 帧编码、Writer 锁、fencing token、flush/FUA、读回校验实现 | `TODO`/`UNKNOWN` | P1/P4、D-P0-P、D-P1–D-P3 |
| Q2 | Witness 服务部署、可信性、**单调 `witness_counter` 的持久化与崩溃恢复**、密钥安装 | `DEPLOY-UNKNOWN`/`TODO` | D-P3/D-P4、H3、P4 |
| Q3 | JointDecision 决定者/**激活主体 `actor_keys`** 表与生产入口装配 | `DEPLOY-UNKNOWN`（`PRODUCTION_WIRING_ABSENT`） | P2/P4、H4 |
| Q4 | P6-B2 全局恢复门控实现（当前 S23/S29 会 dispatch） | `TODO` | P6-B2 固定 `NOT_ESTABLISHED` |
| Q5 | 外部业务系统幂等/查询/共享事务能力 | `DEPLOY-UNKNOWN` | P6-B3/P6-C、`EXECUTION_RESOLVED` |
| Q6 | 人工受控恢复（授权、证据、审计格式、防重复） | `TODO` | S6 消解、#18/#22 |
| Q7 | Windows 文件 API / SQLite 掉电语义 / WAL 物理残留 | `UNKNOWN` | D-P0-P-SQLITE、D-P1/D-P2 |
| Q8 | 并发快照 `end_offset` 与 generation 可验证实现 | `SNAPSHOT_CONSISTENCY_NOT_ESTABLISHED` | S3→S7（#9）、§8.5.2(a) |
| Q9 | `DaclView` 顺序扩展与真实 Windows 多账户测试 | `UNKNOWN`/`TODO` | C9 |
| Q10 | 强实时 P3 与 P3′ 十项要素 | `NOT_ESTABLISHED`/`DESIGN_CANDIDATE` | P3/P3′ |
| Q11 | §7.5 `actor_keys` 与 E2 `key_id` 的**实际生产装配一致性** | `TODO`/`DEPLOY-UNKNOWN` | §7.4 步 6 守卫 |
| **Q12** | **整机快照回滚检测：独立 Witness 高水位（方案 A）或外部不可回滚锚点（方案 B）的信任域选型、部署与域常量冻结** | `DESIGN_CANDIDATE`/`TODO`/`DEPLOY-UNKNOWN` | **D-P3 固定 `NOT_ESTABLISHED`**；P4 整机部分 |
| **Q13** | **Trust Root 完整 Schema（§11.1 的 13 顶层字段 + 6 嵌套记录 + 2 映射/约束）的实际数据结构、安装校验与生产装配** | `TODO`/`DEPLOY-UNKNOWN` | §11 计数、§6/§7 密钥解析 |

---

## 14. R3.2.6 → R3.2.7 差异表与一致性核查

### 14.1 差异表

| 维度 | R3.2.6 | R3.2.7 | 性质 |
|---|---|---|---|
| 回滚检测 | 隐含 `witness_counter` 单调可支撑 D-P3 | 明确拆分计数真实性 vs 日志新鲜性（§6.8）；三方案比较（§6.9）；主方案 C，D-P3 固定 `NOT_ESTABLISHED` | **H3** |
| 计数裁决命名 | `M(witness_id)` | `M_prefix(witness_id)`（强调仅来自当前前缀，§6.3） | **H3** |
| 源码依据 | S36 | 新增 S37（`journal.py:35-44` 抗回滚部署要求）、S38（无 Witness/TrustRoot/锚点实现） | **H3** |
| S7→S6 | `CONFIG_OK_BUSINESS_UNRESOLVED → S6`（混同完整性失败） | 拆为 `OPERATION_OUTCOME_UNKNOWN → S6`（仅 operation 级）与 `BUSINESS_INTEGRITY_FAILURE → S7 自环`（§8.4 #22/#23） | **H5** |
| 三类结果 | 无显式分类 | 类别 A/B/C 互斥定义（§8.5.1）；#22 守卫显式含 `BUSINESS_INTEGRITY_OK=true` | **H5** |
| 状态数 / 转换数 | 8 / 25 | 8 / **26**（S7 出边 4→5） | **H5** |
| Trust Root 顶层 | 6 字段 | **13 字段**（§11.1）+ 6 嵌套记录 + 2 映射约束 | **TR** |
| 字段实例 | 帧层 33 / 全部 61（不完整） | L1 40 + L2 28 + L3 34 = **102**（口径含嵌套记录，§11.2） | **TR** |
| P4 整机回滚 | `UNKNOWN` | `NOT_ESTABLISHED`（方案 C 明确降级，§9.1） | H3 |
| D-P3 | `NOT_ESTABLISHED`；Witness 可检测（若部署） | **`NOT_ESTABLISHED`（固定）**；删除“可检测”暗示，方案 A/B 为未实现候选 | **H3** |
| 域常量 | 5 个 16/15/12/24/23 | 不变；方案 A/B 新常量标未定义未激活 | 保持 |
| P6-B2 / P6-C | `NOT_ESTABLISHED` | 不变（固定前提） | 保持 |
| D-P0-L/P | `ESTABLISHED_UNDER_ASSUMPTIONS` / `NOT_ESTABLISHED` | 不变，不上调 | 保持 |
| 最终状态 | `READY_FOR_R3_2_6_INDEPENDENT_REVIEW` | `READY_FOR_R3_2_7_INDEPENDENT_REVIEW` | 状态 |

> 本表只描述差异，不表示 R3.2.6 已通过独立审查；H1/H2/H4/D-P0/H6 的通过结论不因本表重置。

### 14.2 跨章节一致性核查

| # | 核查项 | 结论 | 依据 |
|---|---|---|---|
| 1 | Witness 内层计数签名与外部高水位/锚点设计一致 | 一致：内层计数签名保留（§6.2）；方案 A/B 为未实现候选，不与之冲突（§6.9） | §6.2/§6.9 |
| 2 | D-P3 不因新增计数器而上调 | 一致：§6.8 反例 + §9.2 D-P3 固定 `NOT_ESTABLISHED`；§6.3 表不得作整机回滚证据 | §6.3/§6.8/§9.2 |
| 3 | H3 能力边界与 P4/D-P3/D-P4 一致 | 一致：P4 前缀内 `ESTABLISHED_UNDER_ASSUMPTIONS`、整机 `NOT_ESTABLISHED`；D-P4 保持 `DEPLOY-UNKNOWN`/`NOT_ESTABLISHED` | §9.1/§9.2 |
| 4 | S7→S6 只接受 operation 级不确定；完整性失败留 S7 | 一致：#22 guard 含 `BUSINESS_INTEGRITY_OK=true` + operation 级证据；#23 自环；§8.5.1 互斥 | §8.4/§8.5 |
| 5 | 业务存储完整性失败留 S7；S7→S2 需三层守卫 | 一致：§8.6 重启规则第 4 步明确不转 S6；#21 需 a∧b∧c | §8.4/§8.6 |
| 6 | S8 撤销最高优先；S6 不自动 redispatch；S7 不可绕过 | 一致：优先级 §8.1；#24 压过 #21/#22/#23；#15/#22 禁止 redispatch | §8.1/§8.4/§8.6 |
| 7 | Trust Root 完整 Schema 与所有密钥解析路径一致 | 一致：§11.1 的 `decider_keys`/`actor_keys`/`writer_keys`/`witness_keys`/`external_witness_map`/`witness_identity` 分别对应 §7.6/§7.4/§6.6/§6.4 解析 | §11.1/§6.4/§6.6/§7.4/§7.6 |
| 8 | 字段计数可逐项复算 | 一致：L1 40（13+13+8+6）+ L2 28（16+12）+ L3 34（7+7+7+6+6+1）= 102（§11.2） | §11.2 |
| 9 | P6-B2/P6-C 固定 `NOT_ESTABLISHED` | 一致：§9.1 与 §14.1 保持；状态机不暗示 redispatch/exactly-once | §9.1/§8.2/§14.1 |
| 10 | D-P0-L/D-P0-P 证据等级不上调 | 一致：§9.2 与 R3.2.6 相同；未把 D-P0-L 简写为 `ESTABLISHED` | §9.2/§9.3 |
| 11 | 历史源码基线仍为 `305a7d6` | 一致：所有 `SRC` 经 `git show 305a7d6:<path>` 实读；S37/S38 为本轮新增实读；未用当前 HEAD | 文档头/§3.1 |
| 12 | H1/H2/H4/D-P0/H6 已通过项未被降低或重开 | 一致：§3–§5、§7、§9.2/D-P0、§10 原样继承；差异表标“保持/继承” | §1.2/§3–§5/§7/§10/§14.1 |
| 13 | 不把 `ARCH` 写成 `SRC`、`TEST` 写成 `TEST-RUN` | 一致：`SRC` 仅限 §3.1 S21–S38；`TEST-RUN` 为空；CCJ/Writer/Witness/Trust Root 标 `ARCH`/`TODO`/`DEPLOY-UNKNOWN` | §3.1/§16.1 |
| 14 | `commit_record_digest` 始终为不可变派生值 | 一致：由 `record_core` 单向派生；被引用时不重算、不改写 | §5.1/§6.2/§11.2 |

---

## 15. 独立审查清单

建议优先攻击：

1. **§6.8–§6.9（H3）**：§6.8 的 70→40→71 反例是否真的无法被 §6.3 检出？方案 A 的查询响应签名/nonce/防重放/deployment_id 绑定是否闭合？方案 B 是否严格遵守“普通 DB/同机文件不得称锚点”？主方案 C 是否把 D-P3/ P4 整机部分如实标 `NOT_ESTABLISHED`，而不是变相降低目标？
2. **§6.3/§6.6（H3 保留项）**：`M_prefix` 只用内层已验签值是否仍成立？外层镜像不等是否仍 fail closed？验签顺序（先 Writer 后 Witness）是否未被破坏？
3. **§8.4–§8.6（H5）**：#22 守卫是否显式含 `BUSINESS_INTEGRITY_OK=true`，从而与 #23 互斥？类别 A（完整性失败）是否在任何路径都不能转 S6？#21/#22/#23/#24/#25 的 guard 是否完备且无重叠？重启规则第 4 步是否明确不转 S6？
4. **§11.1–§11.2（TR）**：Trust Root 13 顶层字段 + 6 嵌套记录 + 2 映射/约束是否覆盖了 §6/§7/§12 的所有引用？`writer_key_id`/`writer_keys` 关系、四类 `key_purpose` 隔离、`external_witness_map` 单射是否明确？102 的计数口径（含嵌套记录、不乘实例数）是否可逐项复算？是否为了维持 61 而省略字段？
5. **§7（H4 保留项）**：双签名对象、`actor_key_id → actor_keys → 公钥 → 验签` 唯一路径、COMMIT `key_id == actor_key_id` 守卫是否未被本轮改动？
6. **证据纪律**：是否把 `ARCH` 写成 `SRC`、`TEST` 写成 `TEST-RUN`、把设计门控写成已实现？S37 是否被准确表述为“部署要求”而非源码保证？S38 是否混淆 ZK prover witness 与 IAM Witness？历史源码基线是否仍 `305a7d6`？
7. **已通过项回归**：H1 时序、H2 四存储边界、H6 五字节长度、D-P0 分层是否被本轮意外改动？P6-B2/P6-C 是否始终 `NOT_ESTABLISHED`？

---

## 16. 最终状态与证据分类

### 16.1 证据分类汇总

| 分类 | 本文件覆盖 |
|---|---|
| `SRC` | §3.1 的 S21–S38（本轮 `git show 305a7d6` 实读，含新增 S37 抗回滚部署要求、S38 无实现证据）；§3.2–§3.3 真实调用时序 |
| `ARCH` | §5–§9、§10–§12 的协议设计、状态机、签名模型、三方案比较、分层恢复守卫、故障裁决 |
| `TEST` | 本轮未新增测试断言；仅引用上游既有断言的存在性 |
| `TEST-RUN` | **无**；本轮未运行任何代码测试 |
| `UNKNOWN` | SQLite 掉电/WAL 物理残留、OS 崩溃、Windows 文件语义、外部系统能力、整机回滚可检测性、P4 整机部分 |
| `TODO` | `CCJ` 编码/flush、Writer+P6-B2 门控、人工恢复、Witness 计数持久化、Trust Root 实现、回滚方案 A/B 及新域常量 |
| `DEPLOY-UNKNOWN` | Witness/决定者/激活主体/Writer 密钥安装、生产装配、外部业务系统能力、独立信任域 |

### 16.2 最终边界声明

- 本轮**仅新增本文件**；未修改源码、测试、R3.2.6 或任何既有文件；未运行测试；未切分支、未 reset/clean/rebase/gc/prune、未 force push、未 fetch/update-ref、未改 Git 配置或 `AUTO_MERGE.lock`。
- H1′/H2 `DESIGN_HOLD` 未解除；`P6-B2 = NOT_ESTABLISHED`、`P6-C = NOT_ESTABLISHED`、`P3 = NOT_ESTABLISHED`、`P3′ = DESIGN_CANDIDATE`、`D-P3 = NOT_ESTABLISHED` 不变。
- 主方案为方案 C（降级安全性质），方案 A/B 为未实现候选（`DESIGN_CANDIDATE`/`TODO`/`DEPLOY-UNKNOWN`）；不宣称整机回滚检测已建立。
- 本文件不是实现、不是形式化证明、不是审查通过、不是生产部署就绪，不提供 exactly-once。`READY_FOR_R3_2_7_INDEPENDENT_REVIEW` 仅表示修订稿已提交供独立审查，不表示 H3/H5/Trust Root 已通过。
- **最终状态：`READY_FOR_R3_2_7_INDEPENDENT_REVIEW`**。停止，等待独立审查；不进入 R3.2.8 或源码实现。
