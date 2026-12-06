# IAM-R-A2-UNIFIED-EXECUTOR-CONFIG-TRUST-SPEC-R3.2.8

**统一 Executor 配置信任协议规范（R3.2.8 四项定向设计修订版）**

- **目标状态**：`READY_FOR_R3_2_8_INDEPENDENT_REVIEW`
- **固定项目定位**：Privacy-Preserving and Verifiable Authorization for Multi-Agent IAM Systems。
- **性质**：纯协议设计修订；以 R3.2.7 全文为基础复制后定向修改；只新增本文档一份；不修改源码、测试、既有规范或审查报告；本轮不运行任何代码测试。
- **上游对象**：`docs/research/IAM-R-A2-UNIFIED-EXECUTOR-CONFIG-TRUST-SPEC-R3.2.7.md`（BASE `b17c047f4f051a8e963ba33e2619afbdb735251a` 中 Blob `435f1c313f5c931354735d4ee6e9e6ebc665aa1c`，947 行）。R3.2.7 的整体结构保留；独立审查已通过/基本通过项（H1 调用顺序、H2 双存储、H3 核心内层签名、H4 双签名与密钥解析、H6 字节长度、D-P0 分层）原样继承，**不重开、不降低**。
- **仓库与分支**：`kaikai-cao/online-agent-budget-lab` / `p2-5-1-c-2-b2-3-1-b1-4-6-c2-c1-r1-r2-virgin-digest-binding`。
- **BASE**：`b17c047f4f051a8e963ba33e2619afbdb735251a`；本文件 commit parent 必须等于该值。
- **历史源码审计基线**：`305a7d6624f73003fdfb3aac2a8ed037ad9a3a6a`（下称 `305a7d6`）。本文件所有 `SRC` 事实均由 `git show 305a7d6:<path>` 本轮实际读取；**未用当前 HEAD 替代**，也**未**把 R3.2.7 的设计描述当作源码实现事实。
- **证据等级**：`SRC`（固定基线源码事实）/ `ARCH`（协议设计与逻辑推论）/ `TEST`（测试源码断言存在）/ `TEST-RUN`（实际运行结果，**本轮无**）/ `UNKNOWN`（缺证据）/ `TODO`（未实现）/ `DEPLOY-UNKNOWN`（生产或外部系统未验证）。

> **边界声明**：本文件是设计协议修订，不是实现、不是形式化证明、不是审查通过、不是生产部署就绪。**不**解除 H1′/H2 `DESIGN_HOLD`；**不**改变 `P6-B2 = NOT_ESTABLISHED`、`P6-C = NOT_ESTABLISHED`、`P3 = NOT_ESTABLISHED`、`P3′ = DESIGN_CANDIDATE`；**明确维持** `D-P3 = NOT_ESTABLISHED` 与 H3 主方案 C（只保证当前 `CCJ` 前缀内的计数检查，不宣称整机回滚检测）；**不**提供 exactly-once；**不**进入 R3.2.9 或源码实现。`READY_FOR_R3_2_8_INDEPENDENT_REVIEW` **不等于** H5/Trust Root/H3 补充已修复通过，只表示修订稿已提交供独立审查。

---

## 1. 文档状态与范围

### 1.1 本轮唯一修订对象

| # | R3.2.7 独立审查问题 | 本轮修复位置 | 审查原结论 |
|---|---|---|---|
| H5-A | S7 的 #23（业务完整性失败自环）与 #25（结果 UNKNOWN/其他自环）在 `BUSINESS_INTEGRITY_OK=false ∧ EXECUTION_RESOLVED=UNKNOWN` 时同时满足；guard 未形式化互斥，缺补集定义 | §8.4（#21–#25 重写为 `RECOVERY_CLASS` 单值守卫）+ §8.5（六值互斥完备判定）+ §8.8（8 向量真值表） | 不通过 |
| H5-B | §8.6 第 1 步“配置层失败先入 S7”、第 2 步“检查撤销”、第 7 步“撤销最高优先”顺序冲突；撤销证据是否须完整 CCJ、CCJ 损坏时能否验证撤销未定义 | §8.6（重启顺序重排）+ §8.7（撤销方案 A/B 比较、主方案、6 问回答、统一语义） | 不通过 |
| TR-A | `root_key_digest`/`root_cert_digest` 若只在 Trust Root 自身内，不能独立证明 Trust Root 可信；缺 Bootstrap、认证、更新、轮换、防回滚与字段计数 | §11.4（Bootstrap 三方案+主方案+9 步流程）+ §11.5（更新/轮换 11 项）+ §11.6（防回滚 5 层）+ §11.1/§11.2（Schema 增字段+重算） | 不闭合 |
| H3 补充 | §6.9.1 方案 A 只描述 `M_prefix < H_w`，缺 `M_prefix == H_w` 与 `M_prefix > H_w` 的冲突裁决 | §6.9.1（三分裁决表 + H_w 认证/nonce/绑定/旧响应/分区/失陷边界） | 需补边界 |

> 本表只描述 R3.2.7 的未闭合项，不表示 R3.2.7 整体无效；H1/H2/H3 核心/H4/D-P0/H6 已通过项不在此重开。

### 1.2 保持不变的上游结论（审查已通过/基本通过项，本轮不重开）

- **H1（真实调用顺序）**：R3.2.5 §3 的 T1–T15 / N1–N12 时序与 15 场景矩阵原样继承；dedup `SELECT` 在 INTENT append 与 E1 门控**之后**、dispatch **之前**；ECLS 查询先于 BEJ RESULT 查询（§3）。
- **H2（双存储模型）**：`CCJ`/`BEJ`/`IS`/`ES`/`ECLS` 强制术语原样继承（§1.3/§5）。
- **H3 核心**：`witness_counter` 作为 Witness Receipt 字段 8 进入 `witness_unsigned_bytes` 内层签名；`external_witness_id → witness_id → witness_key_id` 三标识绑定；Writer 外层帧签名与 Witness 内层签名相互独立；Writer fencing 缺失标 `NOT_ESTABLISHED`/`DEPLOY-UNKNOWN`（§6.2–§6.7）。本轮**只补**方案 A 的三分裁决（§6.9.1），主方案 C 与 `M_prefix` 命名不变。
- **H4（JointDecision）**：16 字段双签名、`actor_key_id → actor_keys → 公钥 → 验签` 确定性路径、决定者/激活主体两表分离、COMMIT `key_id == actor_key_id` 守卫原样继承（§7）；本轮只把 Trust Root 引用同步到 §11 的完整 Schema 与 Bootstrap。
- **D-P0（分层）**：D-P0-L（`ESTABLISHED_UNDER_ASSUMPTIONS`，逻辑推论）与 D-P0-P（`NOT_ESTABLISHED`/`TODO`，物理层）原样继承，证据等级**不上调**（§9.2）。
- **H6（域分离字节）**：五个常量（16/15/12/24/23）逐字节复算结果原样继承（§10），本轮只**新增** `DOMAIN_TRUST_ROOT`（19 字节，见 §10.1）用于 Trust Root 签名/摘要，不改既有五个字节。
- R3.2.4–R3.2.7 的单向摘要链、帧头布局、类型分派恢复、H1′ fail closed、`side_effect_evidence` 信任模型、C7-A/C9/P3/P3′ 结论全部保留。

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

## 2. R3.2.7 独立审查四项问题的复核

| 问题 | 复核结论 | 依据（本轮） |
|---|---|---|
| H5-A guard 互斥 | **成立**：R3.2.7 §8.4 #23 守卫 `CONFIG_LAYER_OK ∧ (¬BUSINESS_INTEGRITY_OK ∨ ==UNKNOWN) ∧ ¬REVOKED` 与 #25 守卫 `¬CONFIG_LAYER_OK ∨ ==UNKNOWN ∨ EXECUTION_RESOLVED==UNKNOWN ∨ 其他` 在“业务完整性 false/UNKNOWN + 执行 UNKNOWN”上重叠；文字声称互斥不足以形式化保证 | R3.2.7 §8.4 #23/#25、§8.5.3；本文件 §8.4/§8.5/§8.8 |
| H5-B 撤销优先级 | **成立**：R3.2.7 §8.6 第 1 步配置失败入 S7、第 2 步检查撤销、第 7 步撤销最高，存在顺序冲突；未定义 CCJ 损坏时撤销能否独立验证 | R3.2.7 §8.6 步 1/2/7；本文件 §8.6/§8.7 |
| TR-A Trust Root 自证 | **成立**：R3.2.7 §11.1 的 `root_key_digest`/`root_cert_digest` 在 Trust Root 对象内部；若不使用外部信任锚，构成“自身声明摘要证明自身”的循环 | R3.2.7 §11.1 #3/#4、§12；本文件 §11.4 |
| H3 高水位三分 | **成立**：R3.2.7 §6.9.1 仅定义 `M_prefix < H_w`，缺相等与大于时的裁决，方案 A 不构成完整判定函数 | R3.2.7 §6.9.1；本文件 §6.9.1 |

> 本表只描述 R3.2.7 的未闭合项，不表示 R3.2.7 整体无效。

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
| S37 | `journal.py:35-44` | 源码注释明确：“separate file + separate key” 只给组件隔离与检测 in-place 篡改；**不证明**抗回滚（同文件系统/同 OS 主体/同备份域）；真正 B2 抗回滚需要独立信任域（remote authoritative service / separate OS principal / WORM storage / monotonic anchor），且这是“a deployment requirement, not a property this file can assert” | `SRC` |
| S38 | `305a7d6` 全 `src` 树搜索 | 无 IAM `Witness` 服务、`TrustRoot`、`CCJ`、`JointDecision`、`witness_counter`、`anchor` 实现；`e1_runtime.py`/`cross_layer_bridge.py` 中的 `witness` 是 **ZK prover private witness**，与本协议 Witness 同名不同物，不得混用 | `SRC` + `ARCH`（判定） |
| **S39** | `305a7d6` 全 `src` 树搜索（本轮新增） | `bootstrap` / `root_key` / `trust_root` / `trustroot` / `root_cert` / `not_before` / `deployment_id` / `algorithm_suite` 全部 **0 命中**；固定基线**不存在** Trust Root Bootstrap、根密钥摘要存储、外部锚或部署单调源的源码实现。TR-A 全部为 `ARCH`/`TODO`/`DEPLOY-UNKNOWN` | `SRC` + `ARCH`（判定） |
| **S40** | `coordinator.py:408-442`；`adapter.py:449-452`（本轮新增） | 固定基线 `revocation` 命中全部是 **budget lease 撤销**：`revoke_lease()` 验 `verify_revocation` 后写 `revocations` 表并把 `leases.state='REVOKED'`；`adapter.py:449-452` 注释明确“Intentionally do not reject REVOKED/EXPIRED here. A cached committed receipt can be replayed”。这是 **budget epoch 层的 lease 撤销**，与本协议 `activation_id`/`CURRENT_REVOKED`（S8）是**不同对象、不同信任域**，不得用前者源码证明后者已实现 | `SRC` |
| **S41** | 逐字节复算（本轮新增） | `IAM2-TRUST-ROOT-v1\0` = 18 个 ASCII 字节 + `0x00` = **19 字节**（§10.1） | `ARCH`（本规范新定义） |

> R3.2.4 §2.3 的 S1–S20、R3.2.5 §3.1 的 S21–S35、R3.2.6 的 S36、R3.2.7 的 S37/S38 作为引用保留；本轮新增 S39（无 Trust Root Bootstrap 实现）、S40（lease 撤销 ≠ activation 撤销）、S41（域常量字节）。S37/S38/S39/S40 是 H3 裁决与 TR-A 分工的关键源码依据。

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
- `CCJ` 的 Writer 锁/fencing/flush 实现、Witness 服务、Trust Root 装配与 Bootstrap：`TODO`/`DEPLOY-UNKNOWN`（S37/S38/S39）。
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

## 6. Writer / Witness 双签名协议（H3 核心保留 + 方案 A 三分裁决补充）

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

> **保留成果**：`witness_counter` 位于字段 8，进入 `witness_unsigned_bytes` 并被内层签名覆盖；Writer 无法在不使内层验签失败的情况下改动计数。外层 `WITNESS_ACK` payload 中的 `witness_counter` 仍是派生镜像（§6.3/§6.6）。**本轮不推翻此成果。**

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

> **澄清**：`witness_id` 必须命中 `trust_root.witness_identity` 表的键，以支持多 Witness 表结构（与 §11.1 一致）；该澄清不降低约束。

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

### 6.8 计数真实性与日志新鲜性（H3 核心修订，保留）

**必须正面承认的反例**（`ARCH`，依据 S37/S38）：

1. Witness 已签发到计数 **70**；
2. 管理员把 `CCJ` 恢复为旧快照，日志中最大计数只有 **40**；
3. 恢复程序扫描旧快照，得到 `M_prefix = 40`；
4. Witness 签发一个真实有效的计数 **71** Receipt；
5. 按 §6.3 规则，`71 > 40` → `WITNESS_COUNTER_ADVANCE` → **被接受**。

**结论**：内层签名只能证明“Witness 曾签署计数 C 且 C 与某 COMMIT/JointDecision 绑定”；它**不能**证明“当前 `CCJ` 包含 Witness 曾经签署的最新状态”。**签名真实性 ≠ 日志新鲜性。** 因此 §6.3 的计数单调性**不能**作为整机快照回滚（D-P3）检测证据。

**分层能力陈述**：

| 层次 | 能证明/检测 | 不能证明/检测 | 证据等级 |
|---|---|---|---|
| 内层签名真实性 | 某持有 `witness_key_id` 的主体签发了计数 C，并绑定具体 COMMIT/JointDecision；Writer 无法伪造或改写 | Witness 私钥失陷后的签名；计数持久化未被 Witness 自己回滚 | `ARCH` + `DEPLOY-UNKNOWN`（密钥管理未验证） |
| 前缀内单调（§6.3） | 当前扫描前缀内的计数冲突、重复、旧 Receipt 重放、跨 activation 重放、跳号记录 | 整个 `CCJ` 被回滚到较早有效前缀（`M_prefix` 随之降低） | `ARCH` |
| 整机新鲜性 | — | 当前 CCJ 是否包含 Witness 最新状态；D-P3 快照回滚 | `NOT_ESTABLISHED` |

**源码依据**：S37 明确“真正的 B2 抗回滚需要独立信任域，这是部署要求，不是该文件能断言的性质”；S38 确认固定基线中不存在 Witness 服务、Trust Root、锚点或任何独立单调来源。故**在没有外部可信单调来源的前提下，不能声称 D-P3 已防御**。

### 6.9 回滚检测三方案比较与设计裁决（H3 核心修订）

#### 6.9.1 方案 A：独立 Witness 高水位查询（`DESIGN_CANDIDATE`，未实现）

- **机制**：恢复时通过**认证通道**查询 Witness 当前持久化高水位 `H_w(witness_id)`，并比较 `M_prefix(witness_id)` 与 `H_w`；查询结果按下方**三分裁决表**处理。
- **查询响应签名（若启用）**：`HIGH_WATER_RESPONSE = Ed25519(witness_hw_sk, DOMAIN_WITNESS_HIGH_WATER || deployment_id || witness_id || counter || nonce || timestamp)`；`deployment_id`/`witness_id` 来自 Trust Root（§11.1），`nonce` 由恢复方一次性生成。
- **防旧响应重放**：`nonce` 一次性且绑定本次恢复会话；响应中 `counter` 必须大于本地已记录的 `H_w` 上次值，否则 `HIGH_WATER_REPLAY` fail closed；`timestamp` 需在有效期内。
- **不可用/分区处理**：Witness 不可达、查询超时、响应验签失败 → `WITNESS_HIGH_WATER_UNAVAILABLE` → **留在 S7**（fail closed），不得默认 `M_prefix` 足够。
- **身份变化**：`external_witness_id → witness_id` 单射必须仍命中；Witness 密钥轮换/撤销须经 Trust Root 校验，否则 `WITNESS_IDENTITY_MISMATCH`/`WITNESS_KEY_UNAUTHORIZED`。
- **新增域常量**：`DOMAIN_WITNESS_HIGH_WATER` 需定义并冻结字节；当前**未定义、未激活**（`TODO`），不得复用 `DOMAIN_WITNESS_RECEIPT`。
- **状态**：`DESIGN_CANDIDATE` / `TODO` / `DEPLOY-UNKNOWN`（依赖在线 Witness 服务与其自身高水位持久化不可回滚）。

**三分裁决表（本轮补充；`M_prefix` 仅来自当前扫描前缀，`H_w` 为已认证的 Witness 高水位）**：

| 比较结果 | 判定 | 恢复裁决 | 理由 |
|---|---|---|---|
| `M_prefix < H_w` | `CCJ_ROLLBACK_SUSPECTED` | **拒绝恢复 → S7**；不得按 §6.3 接受新 Receipt | 本地前缀落后于独立可信高水位，说明 `CCJ` 可能已被回滚到较早状态 |
| `M_prefix == H_w` | `WITNESS_HIGH_WATER_CONSISTENT` | 高水位一致；**继续**其他完整性检查（§8.5.3），不单独构成“恢复成功” | 仅解决计数新鲜性一维，配置/业务/执行三层仍须分别通过 |
| `M_prefix > H_w` | `WITNESS_HIGH_WATER_CONFLICT` | **fail closed → S7**；不得自动信任本地前缀，也**不得**自动“校正/下调” `H_w` | 本地前缀计数超过认证高水位，可能是 Witness 自身高水位回滚、Witness 密钥泄露、或高水位响应被旧值重放；三种情形均不能推出“本地状态可信” |

**`H_w` 认证与边界细节（本轮补充）**：

- **`H_w` 如何认证**：只接受 `HIGH_WATER_RESPONSE` 验签成功且由 `witness_key_id`（须命中 Trust Root `witness_keys[witness_id]`、用途为高水位查询、未撤销、有效期内）对应公钥验证的响应；验签主体由受信任 key_id 查表确定，不从响应内未认证字段推断（S35 纪律）。
- **nonce 绑定**：恢复方生成一次性随机 `nonce`（≥128 bit），写入查询；响应必须逐字节回显同一 `nonce`；不匹配 → `HIGH_WATER_NONCE_MISMATCH` fail closed。
- **`deployment_id` / `witness_identity` 绑定**：响应中两者必须与已加载 Trust Root 的 `deployment_id` 和 `witness_identity` 表逐字节相等；不等 → `HIGH_WATER_BINDING_MISMATCH` fail closed。
- **旧响应重放**：除 nonce 外，响应 `counter` 必须严格大于本地已记录的 `H_w` 上次值；`timestamp` 在有效期内；否则 `HIGH_WATER_REPLAY` fail closed。
- **Witness 分区/不可用**：不可达/超时/验签失败/域常量未激活 → `WITNESS_HIGH_WATER_UNAVAILABLE` → 留 S7（fail closed），**不**退化为方案 C 的默认接受。
- **Witness 自身回滚**：若 Witness 高水位持久化被回滚，`M_prefix > H_w` → 冲突 → S7（fail closed，不会误判为安全）；该情形下方案 A 提供 DoS 式安全失败，但不提供可用性保证。
- **Witness 密钥泄露**：攻击者签低值 → `M_prefix > H_w` → S7；签高值 → `M_prefix < H_w` → S7；两者均 fail closed，不导致错误恢复，但可造成拒绝服务（`DEPLOY-UNKNOWN`），本规范不声称抵抗此类 DoS。

**主方案不变声明**：方案 A 的三分裁决只是把候选协议补全为完整判定函数；**本轮主方案仍为方案 C**（§6.9.3/§6.9.5），方案 A/B 仍为 `DESIGN_CANDIDATE`/`TODO`/`DEPLOY-UNKNOWN`，`D-P3` 继续 `NOT_ESTABLISHED`，不因补全 A 而上调。

#### 6.9.2 方案 B：外部不可回滚锚点（`DESIGN_CANDIDATE`，未实现）

- **机制**：由**独立外部主体**保存 Witness 高水位或最新 `CCJ` 摘要；恢复时读取锚点并与本地前缀核对。
- **写入/读取/签名/单调**：写入需附 Writer/Witness 签名与单调 epoch；读取需认证通道；锚点值只增不减（高水位）或严格绑定最新摘要。
- **共谋/失陷分析**：若锚点主体与 Writer/Witness/管理员共谋，可同时回滚锚点与 `CCJ`，检测失效；若锚点失陷但无写权限，可伪造高水位造成拒绝服务（DoS），不得被当作可用性保证。
- **禁止**：**不得**把普通 SQLite 数据库、`CCJ` 同机文件、同一 OS 主体/备份域下的存储称为“不可回滚锚点”（与 S37 一致）。
- **新增域常量**：`DOMAIN_ANCHOR_*` 需定义；当前未定义、未激活（`TODO`）。
- **状态**：`DESIGN_CANDIDATE` / `TODO` / `DEPLOY-UNKNOWN`（依赖独立信任域，S37）。

#### 6.9.3 方案 C：降级安全性质（**本轮选定主方案**）

- **机制**：仅保留 §6.3 的**当前 `CCJ` 前缀内**计数单调、冲突、重放检测；**明确不能**检测整个 `CCJ` 被回滚到较早有效前缀。
- **性质边界**：`D-P3` 保持 `NOT_ESTABLISHED`；`P4` 的整机回滚部分保持 `NOT_ESTABLISHED`；不得把该能力描述为“整机快照回滚检测”。
- **不得误读**：方案 C **不是**降低安全目标来规避问题；安全目标（P1/P4 不回退、D-P3 可检测回滚）保持不变，只是**如实标注其尚未建立**。

#### 6.9.4 比较矩阵

| 维度 | 方案 A（在线 Witness 高水位） | 方案 B（外部不可回滚锚点） | 方案 C（降级，选定） |
|---|---|---|---|
| 安全假设 | Witness 高水位持久化不可回滚 + 认证通道 + 响应不可重放 | 外部主体独立信任域且存储不可回滚 | 仅当前前缀可验证 |
| 新增信任主体 | Witness（在线高水位权威） | 外部锚点服务 | 无 |
| 在线依赖 | 恢复时必须在线查 Witness | 写入与读取均需锚点 | 无 |
| 隐私泄露 | 暴露 `witness_id`/`deployment_id`/激活状态给 Witness | 锚点看到 CCJ 摘要/高水位 | 无新增 |
| 可用性 | Witness 不可用 → 留 S7（fail closed） | 锚点不可用 → 阻断提交/恢复 | 不因外部依赖降低 |
| 回滚检测能力 | 可检出 CCJ 落后于 `H_w` | 强（摘要锚定 + 高水位） | **仅前缀内，不检出整机回滚** |
| 故障恢复复杂度 | 高（nonce/响应签名/轮换/重放/三分裁决） | 最高（跨信任域协议） | 低 |
| 实现与部署成本 | 高（新服务 + 新域常量） | 最高（独立信任域） | 低（沿用 §6.2 内层签名） |

#### 6.9.5 裁决

- **主方案 = C**：固定基线无外部可信单调来源（S37/S38/S39），方案 A/B 均为 `DESIGN_CANDIDATE`/`TODO`/`DEPLOY-UNKNOWN`；在缺少外部可信单调来源时，不得宣称 D-P3 已建立。
- **A/B 保留为未实现候选**，其定义供后续独立评估；本轮不激活、不声称可用。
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
7. 撤销优先：若 `activation_id`/`actor_id` 已撤销 → `CURRENT_REVOKED`（S8），优先于 `OUTCOME_UNKNOWN`/恢复状态（§8.6/§8.7）。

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

## 8. 统一状态机（H5-A guard 互斥 + H5-B 撤销优先级修订）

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

**优先级（高→低）**：`S8` > `S7` > `S6` > `S5` > `S4` > `S3` > `S2` > `S1`。撤销优先于不确定执行状态与恢复状态；撤销一旦成立，不得因重启、旧快照或 `OUTCOME_UNKNOWN`/恢复成功恢复为可执行。**该优先级的成立条件见 §8.7：只有“可独立验证的有效撤销证据”才触发 S8；疑似/不可验证撤销不得触发 S8。**

### 8.2 状态定义收紧（继承）

- `CONFIG_COMMITTED` **不自动**等于 `SERVING_ADMITTED`；`SERVING_ADMITTED` **不自动**等于 `EXECUTION_READY`。
- `EXECUTION_READY`（S5）只表示准入条件满足。**它不表示**：副作用已发生、只发生一次、外部已成功；状态机**不保证**“首副作用一次”（`P6-C = NOT_ESTABLISHED`）。
- `EXECUTION_OUTCOME_UNKNOWN`（S6）**定义限定为 operation 级结果不确定**，不含业务存储完整性故障（H5 核心）；禁止自动 redispatch。
- `RECOVERY_REQUIRED`（S7）不能被普通请求绕过；任一状态无法可靠重建 → fail closed 到 S7；发现**可独立验证的**撤销 → S8（优先，§8.7）。

### 8.3 状态转换图（继承；S7 五条出边，S6 仅 operation 级入口）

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
        +-- FULL_RECOVERY_OK --------------> S2   (三层全过 + 无撤销；仅从 S2 逐级再准入)
        +-- OPERATION_OUTCOME_UNKNOWN -----> S6   (仅 operation 级结果不确定；业务完整性必须已通过)
        +-- BUSINESS_INTEGRITY_FAILURE ---> S7    (自环：BEJ/IS/ES/ECLS 完整性失败)
        +-- REVOCATION_EVIDENCE -----------> S8    (仅可独立验证的撤销证据；最高优先)
        +-- RECOVERY_INCOMPLETE -----------> S7    (自环：配置层失败/UNKNOWN/其余必需检查失败)
```

> 与 R3.2.6 的差别：删除“`CONFIG_OK_BUSINESS_UNRESOLVED → S6`”这一笼统出边，替换为 `OPERATION_OUTCOME_UNKNOWN`（仅 operation 级）与 `BUSINESS_INTEGRITY_FAILURE`（自环）两条互斥出边。本轮把 #21–#25 的守卫改为单值 `RECOVERY_CLASS`（§8.4），并把 `REVOCATION_EVIDENCE` 限定为“可独立验证”（§8.7）。

### 8.4 完整转换表（26 行；每行一个具体 source/event，七列齐全）

> **H5-A 修订**：#21–#25 的 guard 全部改为派生量 `RECOVERY_CLASS` 的单值/互斥集合判定。`RECOVERY_CLASS` 的定义与唯一求值顺序见 §8.5；因其为单值，#21–#25 **天然互斥且完备**，#25 显式排除 #21–#24。

| # | source | event | guard | durable evidence | target | allowed actions | forbidden actions |
|---|---|---|---|---|---|---|---|
| 1 | S1 | `COMMIT_VALIDATED` | R3.2.4 §4.2 阶段 1–7 全过；无撤销；JointDecision §7 验证通过 | `CCJ` signed COMMIT + JointDecision | S2 | 派生 serving 判定 | dispatch；假定执行成功 |
| 2 | S1 | `SCAN_INTEGRITY_FAILURE` | 帧损坏/分叉/签名失败/尾部残缺 | 失败码 | S7 | 受控恢复 | 继续服务 |
| 3 | S1 | `REVOCATION` | 信任根撤销或新 activation 已生效（可独立验证，§8.7） | 撤销证据（决定者签名） | S8 | 拒绝 | 自动激活旧配置 |
| 4 | S2 | `NO_SERVING_EVENT` | 无有效 type 3 事件 | 仅 COMMIT | S3 | 等待准入 | 首副作用；事后追认 |
| 5 | S2 | `ADMISSION_VALIDATED` | R3.2.4 §4.3.3/§7.2 全部绑定、顺序、签名通过 | `CCJ` type 3 帧 | S4 | 进入门控 | 直接 dispatch |
| 6 | S2 | `ADMISSION_CONFLICT` | 同 COMMIT 多事件/绑定不一致/事件先于 COMMIT | 冲突帧 | S7 | 人工核查 | 自动择一 |
| 7 | S2 | `REVOCATION` | 当前 activation 撤销（可独立验证，§8.7） | 撤销证据 | S8 | 拒绝 | 恢复可执行 |
| 8 | S3 | `ADMISSION_VALIDATED` | 同 #5 | type 3 帧 | S4 | 进入门控 | 首副作用直到门控通过 |
| 9 | S3 | `SNAPSHOT_CONSISTENCY_UNKNOWN` | 无法证明 end_offset 未被写入/回滚 | 快照判定失败 | S7 | 受控恢复 | 服务 |
| 10 | S3 | `REVOCATION` | 同 #7 | 撤销证据 | S8 | 拒绝 | 恢复可执行 |
| 11 | S4 | `ADMISSION_GATE_PASSED` | R3.2.4 §6.2 条件 1–8 全过 + operation 校验 | `CCJ` COMMIT+事件 + 门控输入一致 | S5 | **仅进入准入态**；实际副作用由门控与 `execute_once` 单路径执行，状态机不保证“一次” | 把 READY 当作副作用已发生；声称 exactly-once；re-sign；绕过门控 |
| 12 | S4 | `ADMISSION_BINDING_MISMATCH` | 恢复中发现 digest 与 COMMIT 不等 | 冲突帧 | S7 | 人工核查 | 服务 |
| 13 | S4 | `REVOCATION` | 同 #7 | 撤销证据 | S8 | 拒绝 | 继续执行 |
| 14 | S5 | `OPERATION_COMPLETED_VERIFIED` | `BEJ RESULT` 与 `ES` 行四字段一致（S34） | signed RESULT + ES 行 | S5 | 返回原 Receipt | re-sign；re-dispatch |
| 15 | S5 | `OUTCOME_INDISTINGUISHABLE` | **业务存储完整性已通过**（S32 `verify_integrity` OK、IS 一致、ES/ECLS 结构可验证）且某 operation 有 INTENT 无可信 RESULT/外部证据 | signed INTENT；RESULT 缺失；完整性通过报告 | S6 | 外部查询/人工受控；保留原 operation_id | 自动 redispatch；新 operation_id；把完整性失败当 S6 |
| 16 | S5 | `LOCAL_STATE_DIVERGED` | G2 DIVERGED/ROLLBACK_SUSPECTED；BEJ 完整性失败（S23/S32） | checkpoint/完整性失败证据 | S7 | 受控恢复 | dispatch；转 S6 |
| 17 | S5 | `REVOCATION` | 同 #7 | 撤销证据 | S8 | 拒绝 | 继续执行 |
| 18 | S6 | `EXTERNAL_EVIDENCE_RESOLVED` | 可信未执行证据或人工双签 + 外部确认（`DEPLOY-UNKNOWN`/`TODO`） | 外部签名回执/审计记录 | S5 | 原 operation 受控执行 | 自动生成新 operation_id |
| 19 | S6 | `RESOLUTION_INCONCLUSIVE` | 证据不足 | 保留原证据 | S6 | 继续保持 | 放行；re-sign |
| 20 | S6 | `REVOCATION` | 同 #7；撤销优先于 OUTCOME_UNKNOWN | 撤销证据 | S8 | 拒绝并保留证据 | 恢复可执行 |
| **21** | S7 | `FULL_RECOVERY_OK` | **`RECOVERY_CLASS == FULLY_RESOLVED`**（求值第 5 步命中：配置层 OK ∧ 业务完整性 OK ∧ 结果层 RESOLVED ∧ 未命中撤销） | CCJ 有效前缀 + 重派生 serving + BEJ `verify_integrity` 通过计数 + IS/signed 一致报告 + ES 四字段对账报告 | S2 | 重派生 `serving_state`；**仅从 S2 经 S3→S4→S5 再准入** | 直接跳 S5；dispatch；re-sign；自动 INSERT |
| **22** | S7 | `OPERATION_OUTCOME_UNKNOWN` | **`RECOVERY_CLASS == OPERATION_UNKNOWN`**（第 4 步命中：配置层 OK ∧ 业务完整性 OK ∧ 存在具体 operation 级不可区分证据 ∧ 未命中撤销） | CCJ 有效前缀 + 业务完整性通过报告 + operation 级不可区分清单 | S6 | 外部查询/人工受控；保留原 operation_id | 自动 redispatch；新 operation_id；把存储完整性失败当 S6 |
| **23** | S7 | `BUSINESS_INTEGRITY_FAILURE` | **`RECOVERY_CLASS == BUSINESS_INVALID`**（第 3 步命中：配置层 OK ∧ `BUSINESS_INTEGRITY_OK ∈ {false, UNKNOWN}` ∧ 未命中撤销） | BEJ 完整性失败 / IS-signed 冲突 / ES-ECLS 对账冲突/缺字段/损坏证据 | S7 | 继续受控恢复（隔离） | 转 S6；服务；dispatch；跳过检查 |
| **24** | S7 | `REVOCATION_EVIDENCE` | **`RECOVERY_CLASS == REVOKED`**（第 1 步命中：存在可独立验证的有效撤销证据，§8.7） | 可独立验证的撤销证据 | S8 | 拒绝并保留证据 | 恢复为可执行；复用旧授权 |
| **25** | S7 | `RECOVERY_INCOMPLETE` | **`RECOVERY_CLASS ∈ {CONFIG_INVALID, UNCLASSIFIED}`**（第 2 或第 6 步命中；**显式排除** #21–#24 对应的 `FULLY_RESOLVED`/`OPERATION_UNKNOWN`/`BUSINESS_INVALID`/`REVOKED`） | 失败/未知判定记录 | S7 | 继续受控恢复 | 服务；dispatch；跳过检查 |
| 26 | S8 | `NEW_ACTIVATION_LIFECYCLE` | 管理员显式新决定，新 `activation_id`，旧撤销完成 | 新 signed COMMIT（新生命周期） | S1 | 进入新配置流程 | 复用旧 activation 授权 |

> 状态数 **8**，转换数 **26**（编号 1–26 连续）。每条转换均有 source/event/guard/durable evidence/target/allowed/forbidden 七列；无缺省守卫。#21–#25 的 `RECOVERY_CLASS` 守卫互斥性由 §8.5 的唯一求值顺序保证。

### 8.5 派生分类变量 `RECOVERY_CLASS` 与分层恢复守卫（H5-A 核心）

#### 8.5.1 三类结果与六值分类（互斥完备）

| 类别 | 含义 | 包含情形 | 处置 |
|---|---|---|---|
| **A 业务存储完整性失败** | `BEJ`/`IS`/`ES`/`ECLS` 的结构、签名、摘要链或对账不可信，或数据库不可用 | BEJ `verify_integrity()` 失败（S32）；BEJ 签名/摘要链/checkpoint 不一致；`IS` 与 signed BEJ Entry 冲突（`IDEMPOTENCY_STATE`）；ES/ECLS 对账缺行/缺字段/不可解析/冲突（S34）；DB 不可用、状态无法可靠重建 | **留 S7**（自环 #23），**不得进入 S6** |
| **B 存储完整性通过但 operation 结果不确定** | 各存储完整性均通过，但某具体 operation 无法判断副作用是否已发生 | BEJ 完整性通过；IS 与 signed BEJ 一致；ES/ECLS 数据结构可验证；但某 operation 有 INTENT、无可信 RESULT、无可信外部执行证据；或其他明确 operation 级不可区分证据 | **进入 S6**（#22 或 #15） |
| **C 全部恢复条件满足** | 配置、业务、执行三层全过，无撤销 | 配置层完整性通过；业务存储完整性通过；所有 operation 均已解决；无撤销；快照与信任根检查通过 | **S7→S2**（#21），之后经 S3→S4→S5 逐级准入 |

**派生分类变量**：

```
RECOVERY_CLASS ∈ { REVOKED, CONFIG_INVALID, BUSINESS_INVALID,
                   OPERATION_UNKNOWN, FULLY_RESOLVED, UNCLASSIFIED }
```

#### 8.5.2 唯一求值顺序（短路；先命中先定，保证单值与互斥）

| 步 | 条件（按顺序求值，命中即停） | 产出 `RECOVERY_CLASS` | 映射转换 | target |
|---|---|---|---|---|
| 1 | 存在**可独立验证的有效撤销证据**（§8.7） | `REVOKED` | #24 | S8 |
| 2 | `CONFIG_LAYER_OK ∈ {false, UNKNOWN}`（配置层完整性失败或未定） | `CONFIG_INVALID` | #25 | S7 |
| 3 | `BUSINESS_INTEGRITY_OK ∈ {false, UNKNOWN}`（业务存储完整性失败或未定） | `BUSINESS_INVALID` | #23 | S7 |
| 4 | `EXECUTION_RESOLVED == false` 且存在具体 operation 级不可区分证据（INTENT 无 RESULT/外部证据） | `OPERATION_UNKNOWN` | #22 | S6 |
| 5 | `CONFIG_LAYER_OK == true ∧ BUSINESS_INTEGRITY_OK == true ∧ EXECUTION_RESOLVED == true` | `FULLY_RESOLVED` | #21 | S2 |
| 6 | 其余（含 `EXECUTION_RESOLVED == UNKNOWN`、其他必需检查未完成、无法可靠分类） | `UNCLASSIFIED` | #25 | S7 |

**互斥与完备证明**：求值顺序为短路，任一输入在**唯一**一步命中；六值两两不同且覆盖全部输入组合（撤销/配置/业务/结果/其他），故 #21–#25 的 `RECOVERY_CLASS` 守卫互斥且完备。`BUSINESS_INTEGRITY_OK=false` 在第 3 步命中 `BUSINESS_INVALID`，**不可能**到达第 4 步的 `OPERATION_UNKNOWN`——这是 R3.2.6 #22/#24 竞争与 R3.2.7 #23/#25 重叠的根除。#25 的 `∈ {CONFIG_INVALID, UNCLASSIFIED}` 显式排除 #21–#24 的四个值。

**UNKNOWN 处理规则**：三值量（`CONFIG_LAYER_OK`/`BUSINESS_INTEGRITY_OK`/`EXECUTION_RESOLVED`）的 `UNKNOWN` 一律按该步的未定分支处理（第 2/3/6 步），不得当作 `true`；`EXECUTION_RESOLVED == UNKNOWN` 落入第 6 步 `UNCLASSIFIED`，**不**落入第 4 步（第 4 步仅接受 `== false` 且有具体 operation 级证据）。

#### 8.5.3 分层判定输入（S7 离开前必须分别求值，继承）

**（a）`CONFIG_LAYER_OK`** — 配置层：

1. `CCJ` 全量严格切帧：中间损坏 fail closed、尾部残缺 `TAIL_PARTIAL` → 不通过；
2. 帧级摘要链/`record_digest`/`previous_record_digest` 连续、无同 sequence 分叉、无同版本不同内容；
3. 每帧签名按类型分派验证（COMMIT / WITNESS_ACK / SERVING_ADMITTED，§6.6）；
4. WITNESS_ACK 内层验签 + `witness_counter` **前缀内**单调裁决通过（§6.3）；**不**把前缀内单调当作整机回滚已检测（§6.8）；
5. JointDecision 决定者签名 + 激活主体转签 + 摘要绑定通过（§7.6）；
6. SERVING_ADMITTED 绑定/顺序/签名通过；
7. `serving_state` 可重派生；撤销判定单列于 §8.7，**不**由本量得出。

**（b）`BUSINESS_INTEGRITY_OK`** — 业务存储完整性层（对应类别 A）：

1. `BEJ` `verify_integrity()` 全量通过：helper 列与 signed entry 一致、seq 连续、prev 链、entry 摘要/签名、INTENT-before-RESULT、checkpoint 数量/摘要/签名头绑定（S32）；
2. `IS` 索引与 signed `BEJ` Entry 一致：无 `IDEMPOTENCY_STATE` 冲突；缺失索引仅允许由 N3 signed fallback 找回**已存在且签名有效**的 Entry，不得创造 Entry（S26/S27）；
3. `ES`/`ECLS` 对每个有 RESULT 的 operation 完成四字段对账：无缺行、无缺字段、无不可解析、无冲突；缺行按 H1′ fail closed，**不得**用 `restore_completed` 自动补行（S31/S34）。

**（c）`EXECUTION_RESOLVED`** — 执行结果层（对应类别 B 的反面）：

1. 不存在“有 INTENT 但无可信 RESULT/外部证据”的 operation；
2. `ES` 有行但 `BEJ RESULT` 缺失时，ECLS 命中且四字段一致才算已解决，否则归入未解决；
3. 外部证据缺失/不可查询（`DEPLOY-UNKNOWN`）→ 未解决。

> 术语：`BUSINESS_LAYER_OK = BUSINESS_INTEGRITY_OK ∧ EXECUTION_RESOLVED`（派生，保留向下兼容）；本轮所有守卫均使用拆分后的三个独立量，避免 R3.2.6 的混用。

### 8.6 初始、终态与重启重建（H5-B 修订：撤销与配置层顺序闭合）

- **初始状态**：`CONFIG_NOT_COMMITTED`（S1）。
- **终态**：当前 `activation_id` 生命周期内 S8 为 terminal；只能经 `NEW_ACTIVATION_LIFECYCLE`（#26）进入新生命周期。

**重启恢复重建顺序**（`ARCH`；顺序与 §8.5.2 求值顺序**完全一致**，逐步短路）：

1. **先做配置层全量扫描**（§8.5.3(a)）：严格切帧、摘要链、帧签名、JointDecision、SERVING_ADMITTED、前缀内 Witness 计数裁决；若失败或 `UNKNOWN` → `CONFIG_LAYER_OK ∈ {false, UNKNOWN}` → `RECOVERY_CLASS = CONFIG_INVALID` → **S7**（#25）。**此时撤销证据不具备“可独立验证”前提（§8.7），不得因“疑似撤销”转入 S8，也不得宣称撤销未发生。**
2. **配置层全量扫描通过后**，检查是否存在**可独立验证的有效撤销证据**（§8.7）：有 → `RECOVERY_CLASS = REVOKED` → **S8**（#24，**最高优先**，压过后续所有分类）；无 COMMIT → S1；有 COMMIT 无撤销 → 继续。
3. 有 COMMIT 无有效 type 3 → S3；有且绑定全过 → S4（仅为恢复展示，最终目标仍由下面四类裁决）。
4. 执行业务存储完整性判定（§8.5.3(b)）：`BUSINESS_INTEGRITY_OK ∈ {false, UNKNOWN}`（BEJ 完整性失败、IS 冲突、ES/ECLS 损坏）→ `BUSINESS_INVALID` → **留 S7**（#23），**明确不得转 S6**。
5. 若 (b) 通过，执行结果层判定（§8.5.3(c)）：存在具体 operation 级不可区分（`EXECUTION_RESOLVED == false`）→ `OPERATION_UNKNOWN` → **S6**（#22）；`EXECUTION_RESOLVED == UNKNOWN` → `UNCLASSIFIED` → S7（#25）；全部 `true` → 继续。
6. (a)∧(b)∧(c) 全 true ∧ 无撤销 → `FULLY_RESOLVED` → **S2**（#21），再从 S2 经 S3→S4→S5 逐级准入；门控全过 → S5。
7. **撤销优先的正确含义**（§8.7）：仅表示“**已验证**的撤销证据优先于 `CONFIG_INVALID`/`BUSINESS_INVALID`/`OPERATION_UNKNOWN`/`FULLY_RESOLVED` 分类”，**不是**“任何疑似撤销无条件进入 S8”。撤销检查置于配置层全量扫描之后（第 1 步 → 第 2 步），消除了 R3.2.7 的“第 1 步先入 S7 / 第 7 步撤销最高”顺序冲突。S8 一旦成立，旧快照不得自动恢复为可执行（但整机回滚检测仍 `NOT_ESTABLISHED`，见 §8.7/§9.2）。
8. **不能可靠重建任何一步 → fail closed 到 S7**（#25，对应 `CONFIG_INVALID`/`UNCLASSIFIED`）。

- **禁止项汇总**：S6 不允许自动 redispatch；S7 不允许普通请求绕过；S8 撤销优先级最高（限于可验证撤销）；`EXECUTION_READY` 仅表示准入条件满足，不代表副作用已发生或只发生一次；`P6-B2`/`P6-C` 保持 `NOT_ESTABLISHED`。

### 8.7 撤销证据优先级与验证语义（H5-B 核心）

#### 8.7.1 两类撤销证据方案比较

| 维度 | 方案 A：撤销证据须位于完整、有效 CCJ 前缀内（**主方案**） | 方案 B：独立认证撤销通道 / 外部撤销锚点（候选，未实现） |
|---|---|---|
| 信任根 | Trust Root（决定者/激活主体密钥表），撤销记录在 `CCJ` 内 | 独立撤销主体或外部锚点（新增信任域） |
| 证据认证 | 决定者签名 + CCJ 帧签名 + 摘要链 + 前缀内 sequence 连续 + 绑定 `activation_id`/`config_version` + `revocation_epoch` 单调 | 独立通道签名 + 部署绑定 + 单调 epoch；须防旧响应重放 |
| 回滚风险 | 整机回滚到撤销前快照 → 撤销记录从当前前缀消失 → `REVOKED=false`（本机无法检测，D-P3 `NOT_ESTABLISHED`） | 若锚点独立且不可回滚可检出；若与 CCJ 同信任域则无效（S37） |
| CCJ 损坏时可用性 | CCJ 不完整 → 无法验证撤销 → 留 S7（fail closed），**不**声称撤销已生效，也**不**声称未撤销 | 可在 CCJ 损坏时独立给出撤销证据 → S8（候选能力，当前未实现） |
| 部署依赖 | 仅 CCJ + Trust Root（均为 `ARCH`/`TODO`） | 新增在线撤销服务/外部锚点（`DEPLOY-UNKNOWN`/`TODO`） |
| 隐私影响 | 无新增（撤销证据在本机 CCJ） | 暴露 `activation_id`/撤销状态给外部主体 |
| 复杂度 | 低（复用 §6/§7 签名与 §8.5.3(a) 扫描） | 高（跨信任域协议、单调、重放、可用性） |

**裁决**：**主方案 = A**。依据 S38/S39：固定基线无独立撤销通道、无外部锚点、无 Trust Root 实现；方案 B 为 `DESIGN_CANDIDATE`/`TODO`/`DEPLOY-UNKNOWN`，不激活。该裁决与 H3 主方案 C（§6.9.5）一致：不引入未实现的外部信任域来“证明”已建立的安全性质。**不得**用固定基线 `coordinator.py` 的 budget **lease 撤销**（S40）充当本协议的 activation 撤销实现——两者是不同对象、不同信任域。

#### 8.7.2 六个必答问题

1. **配置层完整性失败时，能否独立验证撤销证据？** 主方案 A 下**不能**：撤销证据必须位于完整、连续、通过全量扫描的 CCJ 前缀内；配置层失败意味着该前提不成立，`REVOKED=false`，按 `CONFIG_INVALID` 留 S7（#25）。
2. **撤销证据是否必须来自完整、连续、通过全量扫描的 CCJ？** 主方案 A 下**是**：这是“可独立验证”的定义性前提。方案 B（候选）允许独立通道，但当前未实现。
3. **CCJ 主体损坏但存在“可独立验证撤销记录”是否允许进入 S8？** 主方案 A 下该前提自相矛盾：可独立验证的撤销记录必在完整前缀内，与“CCJ 主体损坏”不可同时成立；故**不允许**，留 S7。若未来启用方案 B 且独立通道给出可验证撤销证据，才允许 S8——当前无此能力。
4. **如何防止伪造、截断、重放、从旧快照恢复撤销证据？** 撤销记录须满足：决定者签名（§7）+ CCJ 帧签名（§6.5）+ 摘要链与前序 `record_digest` 连续（§5.1）+ 绑定 `activation_id`/`config_version`/`activation_sequence`（§7.7）+ `revocation_epoch` 单调；不满足任一 → 不可独立验证 → `REVOKED=false`。**注意边界**：整机回滚到撤销前快照会使撤销记录从当前前缀消失，本机据此得 `REVOKED=false`，可能重新接受旧授权——这正是 `D-P3 = NOT_ESTABLISHED` 的组成部分，本规范**不**声称已解决。
5. **撤销证据不可独立验证时是否必须留 S7？** **是**。不得宣称撤销已生效（不进 S8），也不得把“未检出撤销”当作“未撤销”而放行；统一 fail closed 到 S7。
6. **撤销优先是否只表示“已验证的撤销证据优先于其他恢复分类”？** **是**。撤销优先的准确含义是 §8.5.2 求值顺序第 1 步短路（已验证撤销压过其他五类），**不是**“任何疑似撤销无条件进 S8”。

#### 8.7.3 撤销语义统一点

- §8.3 状态图 `REVOCATION_EVIDENCE` 出边、§8.4 转换 #3/#7/#10/#13/#17/#20/#24 的撤销事件、§8.5.2 第 1 步、§8.6 重启第 2 步、§9.1 S8 性质、§11.1 Trust Root 密钥撤销字段、§12 威胁模型——全部使用同一语义：**仅“可独立验证的有效撤销证据”触发 S8；疑似/不可验证撤销留 S7；S8 最高优先但限于已验证撤销**。
- 固定基线 `S40`（budget lease REVOKED）与本协议 S8 严格区分，不得混用。

### 8.8 真值表（H5-A 验收；8 个测试向量，仅设计层，不运行代码）

设输入变量：`R` = 存在可独立验证撤销证据（bool，§8.7）；`C` = `CONFIG_LAYER_OK`；`B` = `BUSINESS_INTEGRITY_OK`；`E` = `EXECUTION_RESOLVED`（三值：`true`/`false`/`UNKNOWN`）。按 §8.5.2 唯一顺序求值。

| 向量 | R | C | B | E | 命中步 | `RECOVERY_CLASS` | 转换 | 唯一 target | 说明 |
|---|---|---|---|---|---|---|---|---|---|
| 1 | false | true | false | UNKNOWN | 第 3 步 | `BUSINESS_INVALID` | #23 | **S7** | 业务完整性 false + 执行 UNKNOWN：第 3 步先命中，不落 #25（证明 R3.2.7 #23/#25 重叠已消除） |
| 2 | false | true | UNKNOWN | UNKNOWN | 第 3 步 | `BUSINESS_INVALID` | #23 | **S7** | 业务完整性 UNKNOWN：仍第 3 步，不得转 S6 |
| 3 | false | true | true | false | 第 4 步 | `OPERATION_UNKNOWN` | #22 | **S6** | 有 INTENT 无可信 RESULT，且业务完整性通过：唯一 operation 级入口 |
| 4 | false | true | true | true | 第 5 步 | `FULLY_RESOLVED` | #21 | **S2** | 三层全过、无撤销：回 S2 后逐级再准入 |
| 5 | false | UNKNOWN | （不求值） | false | 第 2 步 | `CONFIG_INVALID` | #25 | **S7** | 配置层 UNKNOWN 短路；即便存在 operation 级未知也不看第 4 步 |
| 6 | true | true | false | （不求值） | 第 1 步 | `REVOKED` | #24 | **S8** | 存在撤销证据 + 业务完整性失败 + 配置层完整（撤销可独立验证）：撤销优先，压过 #23 |
| 7 | false | false | （不求值） | （不求值） | 第 2 步 | `CONFIG_INVALID` | #25 | **S7** | “存在疑似撤销 + 配置层损坏”：主方案 A 下配置层损坏 ⇒ 撤销证据不可独立验证 ⇒ `R=false` ⇒ 第 2 步短路，留 S7；不得因疑似撤销进 S8（§8.7.2 问 3） |
| 8 | false | UNKNOWN | UNKNOWN | UNKNOWN | 第 2 步 | `CONFIG_INVALID` | #25 | **S7** | 所有检查 UNKNOWN：配置层先短路，fail closed |

> **每向量唯一 target**：以上 8 个向量在给定输入下各命中唯一一步、产生唯一 `RECOVERY_CLASS`、落到唯一 target，互斥性成立。
>
> **向量 7 的关键裁决（H5-B）**：任务要求覆盖“存在撤销证据，同时配置层损坏”。主方案 A 下“可独立验证撤销”以“完整、连续、通过全量扫描的 CCJ 前缀”为前提（§8.7.1/§8.7.2 问 1–3）；配置层损坏时该前提不成立，故 `R` 的实际取值只能是 `false`（无**可独立验证**撤销），落到第 2 步 → S7。这防止把“疑似撤销”包装成已验证撤销而误入 S8。
>
> **候选方案 B 的对照（未实现，`DESIGN_CANDIDATE`）**：若未来启用独立认证撤销通道，配置层损坏时仍可能得到 `R=true`（外部可验证撤销），此时同一输入向量将命中第 1 步 → `REVOKED` → S8。这是方案 B 与方案 A 在该向量上的**唯一差异**，也是“撤销优先”的形式语义来源；当前主方案 A 不激活该能力，故本表按 `R=false → S7` 裁决，不产生双 target。

---

## 9. P1–P6 / D-P0–D-P4 性质状态表（H3/H5/TR 边界同步）

### 9.1 安全性质（P1–P6，P6-B2/P6-C 固定）

| 性质 | 定义 | 证据 | 最终状态 |
|---|---|---|---|
| P1 | 已提交版本不可回退 | `ARCH`/`SRC`；`CCJ` Writer fencing `DEPLOY-UNKNOWN` | D-P0-L 内 `ESTABLISHED_UNDER_ASSUMPTIONS`；D-P1+ `NOT_ESTABLISHED`；`CCJ` 写者接管 `NOT_ESTABLISHED`（无 fencing） |
| P2 | 实际配置绑定共同决定 | `ARCH`（§7 JointDecision + 摘要元组） | `ESTABLISHED_UNDER_ASSUMPTIONS` |
| P3 | 原始强实时双端 ACTIVE | `ARCH` | `NOT_ESTABLISHED` |
| P3′ | 租约内有界陈旧性 | `ARCH` | `DESIGN_CANDIDATE` |
| P4 | 激活决定不可重放 | `ARCH`；前缀内计数单调（§6.3）+ 双签（§7） | 前缀内 `ESTABLISHED_UNDER_ASSUMPTIONS`；**整机回滚 `NOT_ESTABLISHED`**（§6.8/§6.9，方案 C）；Witness 计数持久化 `TODO` |
| P5 | 未知密钥或版本 fail closed | `ARCH`/`SRC`；Boot 阶段未知 `algorithm_suite`/旧 `trust_root_version` 拒绝（§11.4） | 协议层 `ESTABLISHED_UNDER_ASSUMPTIONS`；实现 `TODO` |
| P6-A | 本地 `(operation_id, phase)` 幂等 | `SRC` S26/S27 | `ESTABLISHED_UNDER_ASSUMPTIONS` |
| P6-B1 | `BEJ` replay 不 dispatch | `SRC` S33 | `ESTABLISHED_UNDER_ASSUMPTIONS` |
| P6-B2 | `OUTCOME_UNKNOWN` 不自动 redispatch | `SRC` S23/S29 反证：当前会继续 T11→T12 | **`NOT_ESTABLISHED`（固定前提）** |
| P6-B3 | 有可信未执行证据后受控执行 | `DEPLOY-UNKNOWN`/`TODO` | `NOT_ESTABLISHED` |
| P6-C | 外部副作用 exactly-once | `DEPLOY-UNKNOWN`；上游 S9 否认本机证明 | **`NOT_ESTABLISHED`（`EXACTLY_ONCE_NOT_ESTABLISHED`）** |
| P6-D | Receipt 与本地 `BEJ` 记录一致 | `SRC` S34（限本地） | `ESTABLISHED_UNDER_ASSUMPTIONS`；外部真实结果未证 |

### 9.2 D-P0 / D-P3 / Trust Root 防回滚分层收紧

| 层 | 编号 | 故障场景 | 保证（推论/事实） | 前提 | 等级 |
|---|---|---|---|---|---|
| 逻辑层 | D-P0-L | 进程崩溃（OS 与 SQLite 正常） | 未提交 SQLite 事务按正常回滚语义不可见；已 COMMIT 的逻辑可见；内存态丢失 | OS 持续运行、SQLite 执行恢复、DB 健康；仅 BEJ/IS/ES/ECLS | `ESTABLISHED_UNDER_ASSUMPTIONS`（逻辑推论，**不是系统能力声明**；不上调） |
| 逻辑层 | D-P0-L-ECLS | 进程崩溃 + 同库事务 | ES 完成行与 ECLS 状态/游标同提交或同回滚（S21/S22） | 同 con 同事务 | `ESTABLISHED_UNDER_ASSUMPTIONS`（`SRC`，不上调） |
| 物理层 | D-P0-P | 进程崩溃后 `CCJ` 已 flush 完整帧可读 | 仅在 append+flush+读回校验已实现且存储履行 flush 契约时成立 | `CCJ` 未实现；flush/FUA 未验证 | `NOT_ESTABLISHED`/`TODO`（不得标 `ESTABLISHED`） |
| 物理层 | D-P0-P-SQLITE | 进程崩溃后 SQLite 已提交数据安全 | `synchronous=FULL`/WAL（S36）表明源码意图，物理持久依赖 OS/文件系统 | 未实测 | `UNKNOWN` |
| 回滚 | **D-P3** | 快照/管理员回滚 | 本机无保证；前缀内计数只检当前前缀冲突/重放，不能检出整机回滚（§6.8 反例）；独立高水位/锚点为未实现候选（方案 A/B） | 缺外部可信单调来源（S37/S38/S39） | **`NOT_ESTABLISHED`（固定）**；Witness `DEPLOY-UNKNOWN`/`TODO` |
| 见证 | D-P4 | 见证失效/冲突/回滚 | 见证可信且前缀内计数单调时可检出前缀内冲突 | 见证失陷/分区/计数回退；整机回滚无外部来源 | `DEPLOY-UNKNOWN`/`NOT_ESTABLISHED` |
| 物理层 | D-P1 | OS 崩溃 | 预期已 flush 内容保留（未实测） | 目录项持久化、WAL 物理结果 | `UNKNOWN` |
| 物理层 | D-P2 | 突然断电 | 无实测保证 | 一般本地写入掉电持久 | `NOT_ESTABLISHED` |
| 信任根 | **TR-ROLL** | Trust Root 版本快照/管理员回滚 | 进程内版本单调可维护；重启后依赖持久化（未实测）；整机回滚无外部单调源（与 D-P3 同源） | 无独立外部信任域（S39） | 进程内 `ESTABLISHED_UNDER_ASSUMPTIONS`；重启后 `UNKNOWN`；整机回滚 **`NOT_ESTABLISHED`**；方案 B/C `DESIGN_CANDIDATE` |

> D-P0-L/D-P0-P 证据等级**不上调**；D-P3 依 §6.8/§6.9 明确保持 `NOT_ESTABLISHED`；TR-ROLL 不因 Bootstrap 定义而上调，且与 D-P3 共用“无外部单调来源”结论（§11.6）。

### 9.3 证据等级术语一致性（继承）

| 等级 | 允许用法 | 本文件对应 |
|---|---|---|
| `ESTABLISHED` | 仅用于固定源码可证的代码事实 | S21–S40（`SRC`） |
| `ESTABLISHED_UNDER_ASSUMPTIONS` | 明确假设下的 `ARCH` 逻辑推论；不等于系统能力 | D-P0-L、P1/P2/P4（前缀内）/P5/P6-A/B1/D；TR-ROLL 进程内 |
| `DESIGN_CANDIDATE` | 设计候选，尚未建立 | P3′；回滚方案 A/B；Trust Root Bootstrap 方案 B/C；撤销方案 B |
| `NOT_ESTABLISHED` | 未建立/被源码反证/未实现 | P3、P6-B2/B3/C、D-P0-P、D-P2、**D-P3**、Writer fencing、Witness 计数持久化、TR-ROLL 整机回滚 |
| `UNKNOWN` | 缺证据，不得推断 | SQLite 掉电/WAL 物理、OS 崩溃、外部系统、整机回滚可检测性、P4 整机部分、TR-ROLL 重启后单调 |
| `TODO` | 未实现 | `CCJ` 编码/flush、Writer+P6-B2 门控、人工恢复、Witness 计数持久化、Trust Root 与 Bootstrap 实现、方案 A/B 域常量、撤销方案 B |
| `DEPLOY-UNKNOWN` | 生产/外部未验证 | Witness/决定者/激活主体/Writer/根密钥安装、生产装配、外部业务系统、独立信任域 |

> 禁止把 `ESTABLISHED_UNDER_ASSUMPTIONS` 简写为 `ESTABLISHED`；禁止把 `ARCH` 写成 `SRC`；禁止把 `TEST` 写成 `TEST-RUN`。

### 9.4 不得推导清单（更新）

- P6-A ⇏ P6-C；P6-B1 ⇏ P6-B2；P6-B2 策略定义 ⇏ 源码已实现；P6-B2 ⇏ P6-B3；
- `BEJ RESULT` 签名有效 ⇏ 外部执行真实；`BEJ` 完整 ⇏ `ES` 已提交；`ES` 行存在 ⇏ `BEJ RESULT` 存在；`IS` 索引缺失 ⇏ 无 signed Entry；
- `CCJ` Commit Point ⇏ 服务准入 ⇏ 首副作用成立；
- **Witness 计数签名有效 ⇏ Witness 计数是当前最新（签名真实性 ≠ 日志新鲜性）**；**前缀内单调 ⇏ 整机未回滚**；**WITNESS_ACK 存在 ⇏ D-P3 已防御**（§6.8/§6.9）；
- **业务存储完整性失败 ⇏ operation 结果不确定**（类别 A 不转 S6，§8.5）；
- **疑似/不可验证撤销 ⇏ S8**（只有可独立验证撤销才触发 S8，§8.7）；**budget lease REVOKED（S40）⇏ activation 撤销（S8）**；**S7 撤销证据不可验证 ⇏ 撤销未发生**（留 S7，不宣称任一结论）；
- **Trust Root 声明的 `root_key_digest` ⇏ Trust Root 自身可信**（须外部 Bootstrap 锚，§11.4）；**本地版本单调 ⇏ 整机回滚可检测**（§11.6）；**Bootstrap 定义 ⇏ 已实现**（S39）；
- `ARCH` 设计 ⇏ `SRC` 实现；`TEST` 断言存在 ⇏ `TEST-RUN`；**D-P0-L 逻辑推论 ⇏ 系统已具备持久化能力**；D-P0-L ⇏ D-P0-P ⇏ D-P1/D-P2。

---

## 10. 域分离常量表（H6 继承 + 新增 `DOMAIN_TRUST_ROOT`）

### 10.1 精确字节（脚本逐字节复算）

| 常量 | ASCII 可见表示（含末尾 NUL） | 十六进制（空格分隔） | 实际字节数 | 使用位置 | 版本规则 |
|---|---|---|---|---|---|
| `DOMAIN_PAYLOAD` | `IAM2-PAYLOAD-v1\0` | `49 41 4D 32 2D 50 41 59 4C 4F 41 44 2D 76 31 00` | **16** | `payload_digest = SHA256(DOMAIN_PAYLOAD \|\| payload_bytes)` | v1 固定；升级需新常量并双版本并存 |
| `DOMAIN_RECORD` | `IAM2-RECORD-v1\0` | `49 41 4D 32 2D 52 45 43 4F 52 44 2D 76 31 00` | **15** | `record_digest = SHA256(DOMAIN_RECORD \|\| record_core)` | v1 固定；同上 |
| `DOMAIN_SIGNATURE` | `IAM2-SIG-v1\0` | `49 41 4D 32 2D 53 49 47 2D 76 31 00` | **12** | `frame_signature`、激活确认签名（§7.3）、所有帧签名 | v1 固定；同上 |
| `DOMAIN_WITNESS_RECEIPT` | `IAM2-WITNESS-RECEIPT-v1\0` | `49 41 4D 32 2D 57 49 54 4E 45 53 53 2D 52 45 43 45 49 50 54 2D 76 31 00` | **24** | Witness Receipt 内层签名（§6.2） | v1 固定；同上 |
| `DOMAIN_JOINT_DECISION` | `IAM2-JOINT-DECISION-v1\0` | `49 41 4D 32 2D 4A 4F 49 4E 54 2D 44 45 43 49 53 49 4F 4E 2D 76 31 00` | **23** | `joint_decision_digest` 与 `decision_signature`（§7.3） | v1 固定；同上 |
| **`DOMAIN_TRUST_ROOT`**（本轮新增，`ARCH`/`TODO`） | `IAM2-TRUST-ROOT-v1\0` | `49 41 4D 32 2D 54 52 55 53 54 2D 52 4F 4F 54 2D 76 31 00` | **19** | `trust_root_digest = SHA256(DOMAIN_TRUST_ROOT \|\| trust_root_bytes)` 与 `trust_root_signature`（§11.4） | v1 固定；升级需新常量并双版本并存 |

### 10.2 拼接与终止规则（继承）

1. 每个常量由纯 ASCII 可见字符 + 单个 `0x00` 组成；禁止 UTF-8 可变长编码、禁止隐式编码、禁止省略或重复 NUL；
2. 常量作为对应哈希/签名输入的第一段固定字节，直接前置拼接，不加额外长度前缀；
3. 六个常量两两不同且无前缀包含关系（16/15/12/24/23/19；注：`IAM2-TRUST-ROOT-v1` 与 `IAM2-RECORD-v1` 在 `IAM2-` 后即分叉，无包含）；
4. 版本升级必须定义新字节值（v2 常量），旧常量继续用于验证旧对象；不得“原地改字节”；
5. 任何验签输入不得把摘要本身当 payload（§7.1/S35）；签名验证一律重建原始 canonical bytes；
6. 方案 A/B 若启用需新增 `DOMAIN_WITNESS_HIGH_WATER`/`DOMAIN_ANCHOR_*`，当前**未定义、未激活**（`TODO`，§6.9），不得复用既有常量；`DOMAIN_TRUST_ROOT` 虽本轮定义字节，但 Trust Root/Bootstrap 实现为 `TODO`/`DEPLOY-UNKNOWN`（S39），不声称已部署。

---

## 11. Schema 与字段计数（Trust Root 完整化 + Bootstrap 生命周期）

### 11.1 完整 Trust Root 顶层 Schema（R3.2.7 成果 + Trust Root 自身签名）

> R3.2.6 §11.2 只列 6 个顶层字段，R3.2.7 §11.1 补齐到 13 个。本轮为闭合“Trust Root 自证”问题，在 Trust Root 顶层新增 2 个字段：`trust_root_version`（版本单调，§11.6）与 `trust_root_signature`（根签名，§11.4）。明确区分**顶层字段**、**嵌套记录字段**、**映射条目字段**与**外部 Bootstrap 配置**（后者不属于 Trust Root 对象，单列 §11.4）。

**顶层（E1 Trust Root，15 个字段）**：

| # | 字段 | 类别 | 必须/可选 | 可变 | 说明 |
|---|---|---|---|---|---|
| 1 | `schema` | 标量 | MUST | 否 | 格式版本枚举 |
| 2 | `deployment_id` | opaque | MUST | 否 | 部署唯一 ID；方案 A 高水位响应绑定（§6.9.1）；Boot 时与锚比对（§11.4） |
| 3 | `root_key_digest` | raw32 | 二选一 MUST | 是（轮换时） | 根公钥摘要；与 #4 至少其一非空；**仅作版本内一致性检查，不作初始信任锚**（§11.4） |
| 4 | `root_cert_digest` | raw32 | OPTIONAL | 是（轮换时） | 根证书摘要；与 #3 二选一 |
| 5 | `min_base` | 标量 | MUST | 否 | 最小基线版本 |
| 6 | `algorithm_suite` | 标量 | MUST | 否 | 算法套件枚举；未知值 Boot 拒绝（P5） |
| 7 | `witness_identity` | map | MUST | 是 | `witness_id → WitnessIdentityRecord`；字段 2 须命中其键（§6.2/§6.4） |
| 8 | `decider_keys` | map | MUST | 是 | `decider_key_id → DeciderKeyRecord`；验决定者签名 |
| 9 | `actor_keys` | map | MUST | 是 | `actor_key_id → ActorKeyRecord`；验激活转签（§7.5） |
| 10 | `writer_key_id` | opaque | MUST | 是 | 当前活动 Writer 密钥 ID；须命中 `writer_keys` 的键 |
| 11 | `writer_keys` | map | MUST | 是 | `writer_key_id → WriterKeyRecord`；验帧签名 |
| 12 | `witness_keys` | map(map) | MUST | 是 | `witness_id → (witness_key_id → WitnessKeyRecord)`；验 Witness 内层签名 |
| 13 | `external_witness_map` | map | MUST | 是 | `external_witness_id → witness_id`；**单射**（§6.4） |
| **14** | `trust_root_version` | uint64 | MUST | 是（严格递增） | 版本单调；Boot 时须 ≥ 锚中 `min_trust_root_version`（§11.4/§11.6） |
| **15** | `trust_root_signature` | raw64 | MUST | 是（每次更新重签） | 根密钥对 `DOMAIN_TRUST_ROOT \|\| trust_root_bytes` 的 Ed25519 签名；**不进入** `trust_root_bytes`（避免自引用，类比 §7.3） |

> `trust_root_bytes = canonical_json_bytes(Trust Root 顶层字段 1–14)`（S35 canonical 规则）；`trust_root_signature` 是字段 15，覆盖 1–14 的规范化字节，不覆盖自身。

**嵌套记录类型（6 种，每种字段数固定；继承 R3.2.7）**：

| 记录类型 | 字段 | 字段数 | 用途 / key_purpose |
|---|---|---|---|
| `DeciderKeyRecord`（`decider_keys` 值） | `decider_id`, `public_key`, `key_purpose`, `not_before`, `expiry`, `revoked`, `revocation_epoch` | 7 | `"decision"`；验 `decision_signature` |
| `ActorKeyRecord`（`actor_keys` 值） | `actor_id`, `public_key`, `key_purpose`, `not_before`, `expiry`, `revoked`, `revocation_epoch` | 7 | `"activation_confirmation"`；验 `activation_confirmation_signature` |
| `WriterKeyRecord`（`writer_keys` 值） | `writer_id`, `public_key`, `key_purpose`, `not_before`, `expiry`, `revoked`, `revocation_epoch` | 7 | `"writer_frame"`；验 `frame_signature` |
| `WitnessKeyRecord`（`witness_keys[wid]` 值） | `public_key`, `key_purpose`, `not_before`, `expiry`, `revoked`, `revocation_epoch` | 6 | `"witness_receipt"`；验 `witness_signature` |
| `WitnessIdentityRecord`（`witness_identity` 值） | `witness_id`, `display_name`, `not_before`, `expiry`, `revoked`, `revocation_epoch` | 6 | 逻辑身份元数据 |
| `ExternalWitnessMapEntry`（`external_witness_map` 值） | `witness_id` | 1 | 映射条目值（键 `external_witness_id` 为 map key，不重复计） |

**密钥记录通用约束（继承）**：

- `key_purpose` 固定且跨表不复用：决定者 `"decision"`、激活主体 `"activation_confirmation"`、Writer `"writer_frame"`、Witness `"witness_receipt"`；安装时校验 `actor_key_id`/`decider_key_id`/`writer_key_id`/`witness_key_id` 不得交叉同值（§7.5）；
- `revoked == true` 或当前 epoch ≥ `revocation_epoch` → 拒绝该密钥；
- `not_before ≤ 验证时刻 ≤ expiry`，越界拒绝；
- 四类密钥解析路径互相独立、不回退（§6.4/§7.4/§7.6/§6.6）。

**映射表唯一性与一致性约束（继承）**：

1. `external_witness_map`：`external_witness_id → witness_id` 为**单射**；每个值必须命中 `witness_identity` 的键；安装时校验，冲突拒绝装载；
2. `witness_keys`：每个 `witness_key_id` 全局唯一；`witness_keys[wid]` 的键 `wid` 必须命中 `witness_identity`；
3. `writer_key_id` 必须命中 `writer_keys` 的键，且 `WriterKeyRecord.key_purpose == "writer_frame"`、未撤销、有效期内；
4. `decider_keys`/`actor_keys` 的 `decider_id`/`actor_id` 必须与 JointDecision 字段 12/10 相等（§7.4/§7.6），不相等即 fail closed；
5. `root_key_digest`/`root_cert_digest` 至少其一非空；两者并存时优先 `root_key_digest`（§11.4）；
6. 全部表为 `ARCH` 设计，实现 `TODO`/`DEPLOY-UNKNOWN`（S38/S39）；生产装配点缺失（上游 `PRODUCTION_WIRING_ABSENT`）。

### 11.2 字段计数（可逐项复算；本轮更新）

**计数约定**：所有计数为 **schema 定义层字段数**；每个定义对象/记录类型计一次，**不乘**部署实例数（Witness 个数、operation 个数、密钥个数）。嵌套记录字段单列于 L3，不与顶层实例数混算。外部 Bootstrap 配置（§11.4）为**独立对象**，单列 L0，不计入 Trust Root 对象自身。

| 层 | 对象 | 字段数 | 明细 |
|---|---|---|---|
| L1 顶层 | E1 Trust Root | **15** | §11.1 顶层 #1–#15（R3.2.7 为 13，本轮 +`trust_root_version` +`trust_root_signature`） |
| L1 | E2 Activation State | 13 | activation_id, activation_sequence, config_version, epoch, sequence, service_config_digest, executor_config_digest, manifest_digest, decided_by, key_id, not_before, expiry, revocation_epoch |
| L1 | E3 Commit/Witness | 8 | commit_record_digest, commit_state, external_witness_id, witness_counter(镜像), witness_receipt, confirmed_record_digest, joint_decision, durability_level |
| L1 | E4* 事件 payload | 6 | activation_id, activation_sequence, config_version, commit_record_digest, joint_decision_digest, event_reason |
| **L1 小计** | | **42** | 15+13+8+6 |
| L2 内嵌对象 | JointDecision | 16 | unsigned 14 + 签名 2（§7.2） |
| L2 | WitnessReceipt | 12 | unsigned 11 + 签名 1（§6.2） |
| **L2 小计** | | **28** | 16+12 |
| L3 嵌套记录 | DeciderKeyRecord | 7 | §11.1 |
| L3 | ActorKeyRecord | 7 | §11.1 |
| L3 | WriterKeyRecord | 7 | §11.1 |
| L3 | WitnessKeyRecord | 6 | §11.1 |
| L3 | WitnessIdentityRecord | 6 | §11.1 |
| L3 | ExternalWitnessMapEntry | 1 | §11.1 |
| **L3 小计** | | **34** | 7+7+7+6+6+1 |
| **Trust Root 对象相关总计（L1+L2+L3）** | | **104** | 42+28+34 |
| **L0 外部 Bootstrap 配置**（§11.4，不属于 Trust Root 对象） | `BOOTSTRAP_ANCHOR` | **7** | `bootstrap_version`, `root_key_digest_expected`, `root_public_key`(可选), `expected_trust_root_digest`, `deployment_id_expected`, `algorithm_suite_expected`, `min_trust_root_version` |
| **全 Schema 字段总数（含 L0）** | | **111** | 104+7 |

**与 R3.2.7 的 102 对比（说明差异，不为维持旧数字省略字段）**：

- R3.2.7：L1 40（E1 13 + E2 13 + E3 8 + E4* 6）+ L2 28 + L3 34 = 102。
- 本轮：E1 13 → **15**（+`trust_root_version` +`trust_root_signature`，均为闭合 Trust Root 自证/单调的必要字段），L1 40 → **42**；Trust Root 对象相关 102 → **104**；新增 L0 外部 `BOOTSTRAP_ANCHOR` **7** 字段（不属于 Trust Root 对象，是信任起点，§11.4）；全 Schema **111**。
- 新增字段必要性：`trust_root_version` 用于版本单调与旧版本重放拒绝（§11.6）；`trust_root_signature` 用于外部锚验签 Trust Root 完整性（§11.4）；`BOOTSTRAP_ANCHOR` 7 字段用于提供不依赖 Trust Root 自身的初始信任锚（§11.4）——三者共同打断“自身声明摘要证明自身”的循环。

### 11.3 与状态转换守卫的对应（继承）

- §8 转换 #1/#5/#11/#21/#22/#23 的 guard 读取：`joint_decision`（§7 全验证）、`joint_decision_digest`、`commit_record_digest`、activation 三元组、Witness Receipt 字段 8/9/10/11、SERVING_ADMITTED 六字段、BEJ RESULT 四字段、ES 行四字段、Trust Root 四类密钥表与两个映射；
- 任一字段缺失/类型错误/摘要不等/计数冲突/完整性失败 → 对应 fail closed（S7，或类别 A 留 S7、可验证撤销转 S8），不得降级为“近似通过”。

### 11.4 Trust Root Bootstrap 与自身认证（TR-A 核心）

**问题**：若 `root_key_digest`/`root_cert_digest` 只存在于 Trust Root 对象内部，用它们证明该对象可信是循环论证。必须有一个**位于 Trust Root 之外**的初始信任锚。

#### 11.4.1 Bootstrap 三方案比较

| 维度 | A. 部署时预置根公钥摘要/公钥（**主方案**） | B. OS/硬件保护信任存储 | C. 独立根证书链 / 外部可信配置服务 |
|---|---|---|---|
| 初始信任来源 | 带外（out-of-band）预置摘要/公钥（签名安装包、带外核对指纹、管理员控制台） | OS/TPM/Secure Boot/DPAPI 等平台保护 | 外部 PKI 根证书链或远程配置服务 |
| Bootstrap 认证 | 用预置公钥验 `trust_root_signature`，并重算 `trust_root_digest` 与预置期望摘要比对 | 依赖平台安全启动与密钥保护链 | 依赖证书链或远程服务认证 |
| Trust Root 完整性验证 | `SHA256(DOMAIN_TRUST_ROOT \|\| trust_root_bytes)` == 锚中期望摘要 ∧ 签名验签成功 | 平台保证（具体实现依赖 `DEPLOY-UNKNOWN`） | 证书链/服务返回摘要比对 |
| Trust Root 更新 | 新版由当前根密钥签名递增版本，经锚验签 | 平台更新流程 | 服务下发新版本 |
| 根密钥轮换 | 旧根签过渡版并更新锚（见 §11.5） | 平台密钥轮换 | CA 轮换 / 服务更新 |
| 根密钥撤销 | 带外撤销旧锚、预置新锚 | 平台撤销 | CA CRL / 服务端撤销 |
| 版本单调 | 锚中 `min_trust_root_version` + 对象 `trust_root_version` | 平台单调（依赖实现） | 服务端单调（依赖实现） |
| 快照回滚 | 无外部单调源则整机回滚不可检测（与 D-P3 同源） | 平台防回滚（`DEPLOY-UNKNOWN`） | 服务端防回滚（`DEPLOY-UNKNOWN`） |
| 单机失陷 | 若攻击者可改锚文件则可绕过（锚文件 ACL 保护为 `DEPLOY-UNKNOWN`） | 平台保护可缓解 | 外部服务不在单机 |
| 管理员权限失陷 | 管理员若可改锚则可伪造 Trust Root（未解决，`DEPLOY-UNKNOWN`） | 平台保护可能阻止 | 外部服务可能阻止 |
| 多主体共谋 | 安装者 + 管理员共谋可绕过（未解决） | 平台 + 管理员共谋 | CA + 服务 + 管理员共谋 |
| 部署依赖 | 仅带外分发 + 受保护锚文件 | 需平台安全能力 | 需外部服务/CA 在线或可达 |
| 可用性与恢复 | 高（本地验证，无在线依赖） | 中（依赖平台状态） | 低（外部不可达则无法 Boot） |

**裁决**：**主方案 = A**。依据 S39：固定基线无 OS/硬件信任存储装配、无外部配置服务、无根密钥存储实现；方案 A 最轻量、可审计、与“部署要求”定位一致。方案 B/C 为 `DESIGN_CANDIDATE`/`TODO`/`DEPLOY-UNKNOWN`，不激活。**所有方案均不解决“管理员/多主体共谋 + 整机快照回滚”**（与 D-P3/TR-ROLL 一致），不得夸大。

#### 11.4.2 Bootstrap 流程（9 步，`ARCH`；实现 `TODO`/`DEPLOY-UNKNOWN`）

1. **可信根材料入系统**：首次部署时，根公钥（或 `root_key_digest_expected`）通过带外渠道进入系统——签名安装包内嵌、带外核对的公钥指纹、或管理员控制台录入；该渠道本身为 `DEPLOY-UNKNOWN`（其可信性不由本协议证明）。
2. **信任锚存放**：Bootstrap 信任锚 `BOOTSTRAP_ANCHOR`（§11.2 的 7 字段）存放于与 Trust Root 对象**物理/逻辑分离**的受保护部署配置中（建议由安装程序写入受 ACL 保护位置；具体 OS 机制为 `DEPLOY-UNKNOWN`）。**锚不在 Trust Root 对象内**，这是打断循环的关键。
3. **规范化编码**：`trust_root_bytes = canonical_json_bytes(Trust Root 顶层字段 1–14)`（S35 规则；不含字段 15 签名）。
4. **计算摘要**：`trust_root_digest = SHA-256(DOMAIN_TRUST_ROOT || trust_root_bytes)`（§10.1，19 字节常量）。
5. **谁签署**：根密钥持有者以 `root_sk` 计算 `trust_root_signature = Ed25519(root_sk, DOMAIN_TRUST_ROOT || trust_root_bytes)`（字段 15）。
6. **系统验签与摘要**：用锚中 `root_key_digest_expected` 比对 Trust Root 字段 3（或 `root_public_key` 直接验签）；用对应公钥验 `trust_root_signature`；并重算 `trust_root_digest` 与锚中 `expected_trust_root_digest` 逐字节相等；任一失败 → `TRUST_ROOT_BOOTSTRAP_INVALID` → fail closed（不加载、不留可执行态）。
7. **deployment_id / algorithm_suite 校验**：Trust Root 字段 2/6 必须与锚中 `deployment_id_expected`/`algorithm_suite_expected` 逐字节相等；未知 `algorithm_suite` → `TRUST_ROOT_ALGORITHM_UNKNOWN` fail closed（P5）。
8. **拒绝未知密钥/算法/旧版本**：Trust Root 字段 14 `trust_root_version` 必须 ≥ 锚中 `min_trust_root_version`；未知 `key_id`、未知用途、旧版本 → `TRUST_ROOT_VERSION_OR_KEY_INVALID` fail closed。
9. **证明加载一致**：验签+摘要+绑定+版本全部通过后，重算 `trust_root_digest` == 锚期望摘要成立，记录可审计的“加载对象 = 初始可信锚”证据链；**不得**用 Trust Root 自身的 `root_key_digest` 作为唯一认证（那会循环）——认证锚永远是外部 `BOOTSTRAP_ANCHOR`。

### 11.5 Trust Root 更新与密钥轮换协议（TR-A；`ARCH`/`TODO`）

| 场景 | 协议处理 | 授权关系 | 等级 |
|---|---|---|---|
| 普通 Trust Root 更新 | 新版 `trust_root_version` 严格 +1；由当前 `root_sk` 重签 `trust_root_signature`；经锚验签（根未轮换时） | 当前根授权 | `ARCH`/`TODO` |
| Decider key 增加/删除/撤销 | 更新 `decider_keys` 表，version+1 重签；撤销设 `revoked=true` + `revocation_epoch` | 当前根授权 | `ARCH`/`TODO` |
| Actor key 更新 | 同理更新 `actor_keys` 表，version+1 重签 | 当前根授权 | `ARCH`/`TODO` |
| Writer key 轮换 | 更新 `writer_key_id` + `writer_keys`，version+1 重签；Writer fencing 仍 `NOT_ESTABLISHED` | 当前根授权 | `ARCH`/`TODO` |
| Witness key 轮换 | 更新 `witness_keys` + `witness_identity`，version+1 重签；与 H3 方案 A 高水位身份变化联动（§6.9.1） | 当前根授权 | `ARCH`/`TODO` |
| 根密钥轮换（正常） | 旧根签一版过渡 Trust Root（含新根摘要）并**更新外部锚** `BOOTSTRAP_ANCHOR`；过渡期新旧根可各签一版，版本连续 | 旧根授权过渡 + 带外更新锚 | `ARCH`/`TODO`/`DEPLOY-UNKNOWN` |
| 根密钥丢失 | 旧根不可用 → 必须**带外重新预置锚**（人工/物理流程）；旧版本不得自动恢复 | 带外流程 | `DEPLOY-UNKNOWN`；不声称已实现 |
| 根密钥泄露 | 旧根签名不再是安全授权（攻击者可签任意 Trust Root）→ 必须带外撤销旧锚、预置新锚；**“旧根签新根”不是万能解**：若旧根已泄露，攻击者同样能用旧根签名 | 带外撤销 + 新锚，旧根签名不可信 | `ARCH`/`DEPLOY-UNKNOWN`；不声称已解决 |
| 多个更新决定冲突 | 只接受单一有效签名链；同 version 不同内容 → `TRUST_ROOT_UPDATE_CONFLICT` fail closed，保留当前已验证版本并 S7；不自动择一 | 版本链唯一性 | `ARCH`/`TODO` |
| 旧版本 Trust Root 重放 | `trust_root_version` ≥ 锚 `min_trust_root_version` 且严格递增；进程内可检，整机回滚无外部单调源则 `NOT_ESTABLISHED`（§11.6） | 版本单调 | `ESTABLISHED_UNDER_ASSUMPTIONS`（进程内）/ `NOT_ESTABLISHED`（整机） |
| 更新中崩溃 | 原子替换（写临时文件 + flush + rename，具体持久性 `UNKNOWN`/`D-P0-P`）；崩溃后按 version 与 digest 选完整版本；两者都完整但同 version 不同 → 冲突 fail closed | 原子写（未实测） | `UNKNOWN`/`TODO` |
| 更新后恢复 | 重新执行 §11.4.2 步骤 3–9；验签+摘要+绑定+版本全过才加载 | 锚授权 | `ARCH`/`TODO` |

### 11.6 Trust Root 防回滚边界（TR-ROLL）

| 层 | 单调性 | 等级 | 说明 |
|---|---|---|---|
| 本地 Trust Root 版本单调 | 进程内维护已加载 `trust_root_version`，拒绝回退 | `ESTABLISHED_UNDER_ASSUMPTIONS` | 仅进程生命周期内的逻辑推论 |
| 同一进程生命周期 | 同上 | `ESTABLISHED_UNDER_ASSUMPTIONS` | 不跨重启 |
| OS 重启后 | 需持久化 version 到受保护位置（未实现/未实测） | `UNKNOWN` | 无源码实现（S39） |
| 快照/管理员回滚后 | 无独立外部单调源 → 不可检测 | **`NOT_ESTABLISHED`** | 与 D-P3 同源（S37/S38/S39） |
| 独立外部信任域提供（方案 B/C） | 候选设计，未实现 | `DESIGN_CANDIDATE`/`TODO`/`DEPLOY-UNKNOWN` | 不激活 |

**一致性声明**：Trust Root 防回滚与 H3 Witness 防回滚（§6.8/§6.9）使用**同一**结论——没有外部可信单调来源时不能声称整机回滚检测；不得把同一个未实现的外部锚（方案 B.锚点 / Bootstrap 方案 C.外部服务）重复描述成两个已成立的安全保证。TR-ROLL 与 D-P3 均保持 `NOT_ESTABLISHED`。

---

## 12. 威胁模型与信任根（同步 Bootstrap 与撤销语义）

- **对手能力**：OS/Administrators/SYSTEM 失陷、整机快照/管理员回滚（D-P3）、外部 Witness 失陷/分区/计数回退（D-P4）、Writer 改写外层镜像与重放旧帧、**把整个 `CCJ` 换为旧有效快照（§6.8 反例）**、外部业务系统不可查询/不可幂等（`DEPLOY-UNKNOWN`）、**篡改/回滚 Trust Root 对象与 Bootstrap 锚（TR-ROLL）**、**伪造/重放疑似撤销证据（§8.7）**。
- **信任根内容（完整，见 §11.1）**：`schema`/`deployment_id`/`root_key_digest`(+`root_cert_digest`)/`min_base`/`algorithm_suite`/`trust_root_version`/`trust_root_signature`、`decider_keys`、`actor_keys`、`writer_key_id`+`writer_keys`、`witness_identity`、`witness_keys`、`external_witness_map`（全部 `ARCH`，实现 `TODO`/`DEPLOY-UNKNOWN`，S38/S39）。
- **初始信任锚（外部，见 §11.4）**：`BOOTSTRAP_ANCHOR` 7 字段，存放于与 Trust Root 分离的受保护部署配置；Trust Root 自身摘要不能自证。
- **签名主体判定**：一律通过“信任根 key_id → 公钥 → 验签成功”确定；禁止从 payload 未认证声明推断（§6.2/§6.4/§7.4/§7.6/S35）。四类密钥表分离、不回退。
- **域分离**：五个继承常量见 §10；新增 `DOMAIN_TRUST_ROOT`（19 字节，§10.1）用于 Trust Root 摘要/签名；方案 A/B 所需新常量未定义、未激活（§6.9）。
- **回滚检测边界**：前缀内计数单调不代表整机新鲜性（§6.8）；缺外部可信单调来源（S37/S38/S39）时 D-P3 与 TR-ROLL `NOT_ESTABLISHED`；方案 A/B 为未实现候选（§6.9/§11.6）。
- **撤销语义**：仅“可独立验证的有效撤销证据”触发 S8；疑似/不可验证撤销留 S7；budget lease 撤销（S40）与 activation 撤销（S8）严格区分（§8.7）。
- **配置层与业务层隔离**：`CCJ` 恢复不读取 `BEJ`/`IS`/`ES` 证据；业务恢复读取配置结果作授权前置但不反向写 `CCJ`；S7 离开判定显式分三层（§8.5/§8.6），类别 A 不转 S6。
- **本地软件边界**：不抵抗任意进程内代码执行；one-shot dispatch capability 是正常 API 路径约束（S30），不是内存攻击防御。

---

## 13. 未决问题与部署未知（更新）

| # | 问题 | 等级 | 影响 |
|---|---|---|---|
| Q1 | `CCJ` 帧编码、Writer 锁、fencing token、flush/FUA、读回校验实现 | `TODO`/`UNKNOWN` | P1/P4、D-P0-P、D-P1–D-P3 |
| Q2 | Witness 服务部署、可信性、**单调 `witness_counter` 的持久化与崩溃恢复**、密钥安装 | `DEPLOY-UNKNOWN`/`TODO` | D-P3/D-P4、H3、P4 |
| Q3 | JointDecision 决定者/**激活主体 `actor_keys`** 表与生产入口装配 | `DEPLOY-UNKNOWN`（`PRODUCTION_WIRING_ABSENT`） | P2/P4、H4 |
| Q4 | P6-B2 全局恢复门控实现（当前 S23/S29 会 dispatch） | `TODO` | P6-B2 固定 `NOT_ESTABLISHED` |
| Q5 | 外部业务系统幂等/查询/共享事务能力 | `DEPLOY-UNKNOWN` | P6-B3/P6-C、`EXECUTION_RESOLVED` |
| Q6 | 人工受控恢复（授权、证据、审计格式、防重复） | `TODO` | S6 消解、#18/#22 |
| Q7 | Windows 文件 API / SQLite 掉电语义 / WAL 物理残留 | `UNKNOWN` | D-P0-P-SQLITE、D-P1/D-P2 |
| Q8 | 并发快照 `end_offset` 与 generation 可验证实现 | `SNAPSHOT_CONSISTENCY_NOT_ESTABLISHED` | S3→S7（#9）、§8.5.3(a) |
| Q9 | `DaclView` 顺序扩展与真实 Windows 多账户测试 | `UNKNOWN`/`TODO` | C9 |
| Q10 | 强实时 P3 与 P3′ 十项要素 | `NOT_ESTABLISHED`/`DESIGN_CANDIDATE` | P3/P3′ |
| Q11 | §7.5 `actor_keys` 与 E2 `key_id` 的**实际生产装配一致性** | `TODO`/`DEPLOY-UNKNOWN` | §7.4 步 6 守卫 |
| Q12 | 整机快照回滚检测：独立 Witness 高水位（方案 A）或外部不可回滚锚点（方案 B）的信任域选型、部署与域常量冻结 | `DESIGN_CANDIDATE`/`TODO`/`DEPLOY-UNKNOWN` | D-P3 固定 `NOT_ESTABLISHED`；P4 整机部分 |
| Q13 | Trust Root 完整 Schema（§11.1 的 15 顶层字段 + 6 嵌套记录 + 2 映射/约束）的实际数据结构、安装校验与生产装配 | `TODO`/`DEPLOY-UNKNOWN` | §11 计数、§6/§7 密钥解析 |
| **Q14** | Trust Root Bootstrap 带外信任分发渠道、`BOOTSTRAP_ANCHOR` 受保护存放、`trust_root_signature` 验签链的可信实现 | `DEPLOY-UNKNOWN`/`TODO` | §11.4 自身认证；P5；TR-ROLL |
| **Q15** | Trust Root 更新/轮换流程（含根密钥丢失/泄露、多更新冲突、更新中崩溃、旧版本重放）的实际实现与原子写 | `TODO`/`UNKNOWN`/`DEPLOY-UNKNOWN` | §11.5；TR-ROLL |
| **Q16** | Trust Root 重启后版本单调的持久化、外部单调源（方案 B/C）选型；与 D-P3 共用结论不得重复计入 | `UNKNOWN`/`DESIGN_CANDIDATE`/`NOT_ESTABLISHED` | §11.6；TR-ROLL |
| **Q17** | 独立认证撤销通道/外部撤销锚点（撤销方案 B）的信任域选型与实现；当前主方案 A 下 CCJ 损坏时撤销不可验证 | `DESIGN_CANDIDATE`/`TODO`/`DEPLOY-UNKNOWN` | §8.7；S7/S8 边界；D-P3 |

---

## 14. R3.2.7 → R3.2.8 差异表与一致性核查

### 14.1 差异表

| 维度 | R3.2.7 | R3.2.8 | 性质 |
|---|---|---|---|
| S7 guard 互斥 | #23/#25 在“业务 false/UNKNOWN + 执行 UNKNOWN”上重叠，靠文字声明互斥 | 引入 `RECOVERY_CLASS` 六值分类 + 唯一短路顺序；#21–#25 改为单值/互斥集合守卫（§8.4/§8.5） | **H5-A** |
| 补集定义 | 无 | `UNCLASSIFIED` 显式覆盖“其他/UNKNOWN/无法分类”；#25 = `{CONFIG_INVALID, UNCLASSIFIED}` 显式排除 #21–#24（§8.5.2） | **H5-A** |
| 真值表 | 无 | 8 向量真值表，逐项证明唯一 target（§8.8） | **H5-A** |
| 撤销优先级 | §8.6 第 1 步配置失败入 S7、第 2 步查撤销、第 7 步撤销最高（顺序冲突） | 重启顺序重排为“配置全扫描 → 撤销检查 → 业务 → 结果 → 回 S2”，与 §8.5.2 求值顺序一致（§8.6） | **H5-B** |
| 撤销证据语义 | 未定义 CCJ 损坏时能否独立验证撤销 | 方案 A（完整 CCJ 前缀内）为主，B（独立通道）为候选；仅可独立验证撤销触发 S8，疑似留 S7；6 问回答（§8.7） | **H5-B** |
| lease 撤销区分 | 未涉及 | 新增 S40：`coordinator.py` budget lease 撤销 ≠ activation S8 撤销（§3.1/§8.7） | **H5-B** |
| Trust Root 自证 | `root_key_digest` 在对象内部，未定义外部信任锚 | 新增外部 `BOOTSTRAP_ANCHOR`（7 字段）+ 三方案比较 + 9 步 Boot + `trust_root_signature`（§11.1/§11.4） | **TR-A** |
| Trust Root 更新/轮换 | 无 | 11 项更新/轮换协议（含根密钥丢失/泄露、冲突、崩溃、旧版本重放）（§11.5） | **TR-A** |
| Trust Root 防回滚 | 无 | TR-ROLL 五层边界，整机回滚 `NOT_ESTABLISHED`，与 D-P3 同源（§11.6/§9.2） | **TR-A** |
| 域常量 | 5 个 16/15/12/24/23 | 新增 `DOMAIN_TRUST_ROOT` 19 字节（`ARCH`/`TODO`，不改既有五个）（§10.1） | **TR-A** |
| 字段计数 | L1 40 + L2 28 + L3 34 = 102 | L1 42 + L2 28 + L3 34 = 104（Trust Root 对象）+ L0 外部 7 = 111（§11.2） | **TR-A** |
| 方案 A 三分 | 只定义 `M_prefix < H_w` | 补齐 `==`（继续其他检查）与 `>`（`WITNESS_HIGH_WATER_CONFLICT` → S7）及 H_w 认证/nonce/绑定/旧响应/分区/失陷边界（§6.9.1） | **H3 补充** |
| H3 主方案 | 方案 C | 不变（方案 C；D-P3 `NOT_ESTABLISHED`） | 保持 |
| P6-B2 / P6-C | `NOT_ESTABLISHED` | 不变（固定前提） | 保持 |
| D-P0-L/P | `ESTABLISHED_UNDER_ASSUMPTIONS` / `NOT_ESTABLISHED` | 不变，不上调 | 保持 |
| 最终状态 | `READY_FOR_R3_2_7_INDEPENDENT_REVIEW` | `READY_FOR_R3_2_8_INDEPENDENT_REVIEW` | 状态 |

> 本表只描述差异，不表示 R3.2.7 已通过独立审查；H1/H2/H3 核心/H4/D-P0/H6 的通过结论不因本表重置。

### 14.2 跨章节一致性核查

| # | 核查项 | 结论 | 依据 |
|---|---|---|---|
| 1 | H3 方案 C 主方案裁决不变 | 一致：§6.9.3/§6.9.5 仍为方案 C；§6.9.1 三分裁决仅补全候选 A | §6.9 |
| 2 | D-P3 整机回滚 `NOT_ESTABLISHED` | 一致：§6.8 反例 + §9.2 D-P3 固定；方案 A 补全过程不上调 | §6.8/§6.9.1/§9.2 |
| 3 | P4 前缀内与整机回滚分开 | 一致：前缀内 `ESTABLISHED_UNDER_ASSUMPTIONS`，整机 `NOT_ESTABLISHED`（§9.1） | §9.1/§6.10 |
| 4 | H5 #21–#25 guard 互斥 | 一致：`RECOVERY_CLASS` 单值 + 唯一短路顺序（§8.5.2），#25 显式排除 #21–#24 | §8.4/§8.5.2 |
| 5 | S7→S8 撤销验证语义唯一 | 一致：§8.3/§8.4/§8.5.2/§8.6/§8.7/§9.1/§11.1/§12 统一“仅可独立验证撤销触发 S8” | §8.7.3 |
| 6 | 重启恢复顺序与状态转换表一致 | 一致：§8.6 顺序与 §8.5.2 六步、§8.4 #21–#25 一一对应 | §8.4/§8.5.2/§8.6 |
| 7 | S6 仍只用于业务完整性通过后的 operation 级不确定 | 一致：第 4 步要求 `BUSINESS_INTEGRITY_OK=true` 且有具体 operation 证据（§8.5.2） | §8.5.2/§8.4 #22 |
| 8 | S7 仍禁止普通请求绕过 | 一致：§8.2/§8.6 禁止项汇总 | §8.2/§8.6 |
| 9 | S8 撤销后不得通过旧快照恢复旧授权 | 一致：§8.1/§8.6 声明；**整机回滚下本机无法检测（D-P3），已如实标注** | §8.1/§8.6/§9.2 |
| 10 | Trust Root Bootstrap 与自身 digest 认证不循环 | 一致：外部 `BOOTSTRAP_ANCHOR`（§11.4.2 步 2/9）为唯一初始锚；自身 `root_key_digest` 仅版本内一致性检查（§11.1 #3） | §11.1/§11.4 |
| 11 | Trust Root 更新/轮换/撤销与防回滚语义一致 | 一致：§11.5 授权关系 + §11.6 TR-ROLL 五层；与 §6.8/§6.9 D-P3 同源 | §11.5/§11.6/§6.8 |
| 12 | Trust Root 字段计数可逐项复算 | 一致：L1 42（15+13+8+6）+ L2 28（16+12）+ L3 34（7+7+7+6+6+1）= 104；+ L0 7 = 111（§11.2） | §11.2 |
| 13 | P6-B2/P6-C 固定 `NOT_ESTABLISHED` | 一致：§9.1 与 §14.1 保持；状态机不暗示 redispatch/exactly-once | §9.1/§8.2 |
| 14 | D-P0-L/D-P0-P 等级不上调 | 一致：§9.2 与 R3.2.7 相同；未把 D-P0-L 简写为 `ESTABLISHED` | §9.2/§9.3 |
| 15 | H1/H2/H3 核心/H4/H6 继承，不无理由重开 | 一致：§1.2/§3–§5/§6.2–§6.7/§7/§10 原样继承 | §1.2/§3–§7/§10 |
| 16 | 历史源码基线仍为 `305a7d6` | 一致：所有 `SRC` 经 `git show 305a7d6:<path>` 实读；S39/S40 为本轮新增实读；未用当前 HEAD | 文档头/§3.1 |
| 17 | 三分裁决与 D-P3/方案 C 不冲突 | 一致：§6.9.1 明确主方案 C 不变、A/B 候选不上调 | §6.9.1/§6.9.5 |

---

## 15. 独立审查清单

建议优先攻击：

1. **§8.4–§8.8（H5-A）**：`RECOVERY_CLASS` 求值顺序是否真正单值互斥？#21–#25 守卫是否无重叠、无遗漏？8 向量真值表（尤其向量 1/2 的 #23 vs #25、向量 7 的双视角）是否都只有一个 target？`UNKNOWN` 处理是否一致？
2. **§8.6–§8.7（H5-B）**：重启顺序是否消除了“第 1 步先入 S7 / 撤销最高”冲突？撤销方案 A 下“CCJ 损坏 → 撤销不可独立验证 → S7”是否自洽？6 问回答是否闭合？budget lease 撤销（S40）是否与 S8 严格区分？
3. **§11.4–§11.6（TR-A）**：Bootstrap 是否真正不循环（外部锚 vs 自身摘要）？三方案比较与主方案 A 是否合理？9 步流程、11 项更新/轮换（尤其根密钥泄露时“旧根签新根不是万能解”）是否闭合？TR-ROLL 与 D-P3 是否同源、未重复计入？
4. **§11.1–§11.2（计数）**：15 顶层 + 6 嵌套 + 2 映射/约束 + L0 外部 7 是否覆盖 §6/§7/§11/§12 所有引用？104/111 是否可逐项复算？新增字段是否都“真正必要”而非为凑数？
5. **§6.9.1（H3 补充）**：三分裁决是否构成完整判定函数？`M_prefix > H_w` 是否 fail closed？`H_w` 认证/nonce/绑定/旧响应/分区/失陷边界是否闭合？主方案 C 与 D-P3 是否未被上调？
6. **§7（H4 保留项）**：双签名对象、`actor_key_id → actor_keys → 公钥 → 验签` 唯一路径、COMMIT `key_id == actor_key_id` 守卫是否未被本轮改动？
7. **证据纪律**：是否把 `ARCH` 写成 `SRC`、`TEST` 写成 `TEST-RUN`、把设计门控写成已实现？S39/S40 是否准确（无 Trust Root 实现、lease 撤销 ≠ activation 撤销）？`DOMAIN_TRUST_ROOT` 19 字节是否逐字节正确？历史源码基线是否仍 `305a7d6`？
8. **已通过项回归**：H1 时序、H2 四存储边界、H3 核心内层签名、H4 双签、H6 五字节长度、D-P0 分层是否被本轮意外改动？P6-B2/P6-C/D-P3 是否始终 `NOT_ESTABLISHED`？

---

## 16. 最终状态与证据分类

### 16.1 证据分类汇总

| 分类 | 本文件覆盖 |
|---|---|
| `SRC` | §3.1 的 S21–S40（本轮 `git show 305a7d6` 实读，含新增 S39 无 Trust Root Bootstrap 实现、S40 lease 撤销 ≠ activation 撤销）；§3.2–§3.3 真实调用时序 |
| `ARCH` | §5–§9、§10–§12 的协议设计、状态机、签名模型、三方案比较、分层恢复守卫、Bootstrap/更新/轮换、故障裁决；S41 域常量字节定义 |
| `TEST` | 本轮未新增测试断言；仅引用上游既有断言的存在性 |
| `TEST-RUN` | **无**；本轮未运行任何代码测试 |
| `UNKNOWN` | SQLite 掉电/WAL 物理残留、OS 崩溃、Windows 文件语义、外部系统能力、整机回滚可检测性、P4 整机部分、TR-ROLL 重启后单调、更新中崩溃物理持久 |
| `TODO` | `CCJ` 编码/flush、Writer+P6-B2 门控、人工恢复、Witness 计数持久化、Trust Root 与 Bootstrap 实现、回滚方案 A/B 及新域常量、撤销方案 B、Trust Root 更新/轮换实现 |
| `DEPLOY-UNKNOWN` | Witness/决定者/激活主体/Writer/根密钥安装、带外信任分发、生产装配、外部业务系统能力、独立信任域 |

### 16.2 最终边界声明

- 本轮**仅新增本文件**；未修改源码、测试、R3.2.7 或任何既有文件；未运行测试；未切分支、未 reset/clean/rebase/gc/prune、未 force push、未 fetch/update-ref、未改 Git 配置或 `AUTO_MERGE.lock`。
- H1′/H2 `DESIGN_HOLD` 未解除；`P6-B2 = NOT_ESTABLISHED`、`P6-C = NOT_ESTABLISHED`、`P3 = NOT_ESTABLISHED`、`P3′ = DESIGN_CANDIDATE`、`D-P3 = NOT_ESTABLISHED` 不变。
- 主方案仍为 H3 方案 C（降级安全性质）与 Trust Root Bootstrap 方案 A、撤销方案 A；方案 B/C（H3 回滚、Bootstrap、独立撤销通道）为未实现候选（`DESIGN_CANDIDATE`/`TODO`/`DEPLOY-UNKNOWN`）；不宣称整机回滚检测、Trust Root 自身认证、独立撤销通道已建立。
- 本文件不是实现、不是形式化证明、不是审查通过、不是生产部署就绪，不提供 exactly-once。`READY_FOR_R3_2_8_INDEPENDENT_REVIEW` 仅表示修订稿已提交供独立审查，不表示 H5/Trust Root/H3 补充已通过。
- **最终状态：`READY_FOR_R3_2_8_INDEPENDENT_REVIEW`**。停止，等待独立审查；不进入 R3.2.9 或源码实现。
