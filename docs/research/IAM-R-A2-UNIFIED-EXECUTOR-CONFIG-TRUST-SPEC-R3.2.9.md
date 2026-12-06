# IAM-R-A2-UNIFIED-EXECUTOR-CONFIG-TRUST-SPEC-R3.2.9

**统一 Executor 配置信任协议规范（R3.2.9 三项定向设计修订版：Activation Revocation Evidence & Trust Root Update Chain Closure）**

- **目标状态**：`READY_FOR_R3_2_9_INDEPENDENT_REVIEW`
- **固定项目定位**：Privacy-Preserving and Verifiable Authorization for Multi-Agent IAM Systems。
- **性质**：纯协议设计修订；以 R3.2.8 全文为基础定向修改；只新增本文档一份；不修改源码、测试、既有规范或审查报告；本轮不运行任何代码测试。
- **上游对象**：`docs/research/IAM-R-A2-UNIFIED-EXECUTOR-CONFIG-TRUST-SPEC-R3.2.8.md`（BASE `e234154b928757d75683ce635a21b1b5ed5f2195` 中 Blob `d17cc1afe804476bf177b57f4d53fb1cf6a8e4c6`，1119 行）。R3.2.8 的整体结构保留；独立审查已通过/基本通过项（H1 调用顺序、H2 双存储、H3 核心内层签名、H4 双签名与密钥解析、H5-A guard 互斥、H6 字节长度、D-P0 分层）原样继承，**不重开、不降低**。
- **仓库与分支**：`kaikai-cao/online-agent-budget-lab` / `p2-5-1-c-2-b2-3-1-b1-4-6-c2-c1-r1-r2-virgin-digest-binding`。
- **BASE**：`e234154b928757d75683ce635a21b1b5ed5f2195`；本文件 commit parent 必须等于该值。
- **历史源码审计基线**：`305a7d6624f73003fdfb3aac2a8ed037ad9a3a6a`（下称 `305a7d6`）。本文件所有 `SRC` 事实均由 `git show 305a7d6:<path>` 本轮实际读取；**未用当前 HEAD 替代**，也**未**把 R3.2.8 的设计描述当作源码实现事实。
- **证据等级**：`SRC`（固定基线源码事实）/ `ARCH`（协议设计与逻辑推论）/ `TEST`（测试源码断言存在）/ `TEST-RUN`（实际运行结果，**本轮无**）/ `UNKNOWN`（缺证据）/ `TODO`（未实现）/ `DEPLOY-UNKNOWN`（生产或外部系统未验证）。

> **边界声明**：本文件是设计协议修订，不是实现、不是形式化证明、不是审查通过、不是生产部署就绪。**不**解除 H1′/H2 `DESIGN_HOLD`；**不**改变 `P6-B2 = NOT_ESTABLISHED`、`P6-C = NOT_ESTABLISHED`、`P3 = NOT_ESTABLISHED`、`P3′ = DESIGN_CANDIDATE`；**明确维持** `D-P3 = NOT_ESTABLISHED`、H3 主方案 C、Trust Root Bootstrap 主方案 A、撤销证据主方案 A；**不**提供 exactly-once；**不**进入 R3.3.0 或源码实现。`READY_FOR_R3_2_9_INDEPENDENT_REVIEW` **不等于**三项修订已通过审查，只表示修订稿已提交供独立审查。

---

## 1. 文档状态与范围

### 1.1 本轮唯一修订对象

| # | R3.2.8 独立审查问题 | 本轮修复位置 | 审查原结论 |
|---|---|---|---|
| H5-C | §8.5.2/§8.6 把“撤销检查”与“配置层证据验证”混在同一顺序；存在绕过撤销证据验证前置条件直接进 S8 的语义空间；缺两阶段分离与 10 向量 | §8.5（两阶段：Evidence Qualification → Recovery Classification）+ §8.6（重启顺序）+ §8.8（10 向量真值表）+ §8.9（撤销物理证据） | 不通过 |
| H5-B2 | 撤销仅作为枚举/状态语义，缺独立物理证据协议：帧类型、字段 Schema、三类签名、epoch 冲突、append/recovery | §8.9（ACTIVATION_REVOCATION 独立帧 + 18 字段对象 + 三类签名 + epoch 裁决 + append/recovery） | 不通过 |
| TR-B | §11.4 Bootstrap Anchor 中 `root_public_key` 为“可选”，只有 digest 无法验签；`expected_trust_root_digest` 混用初始/当前摘要；缺 TrustRootUpdate 完整对象与更新链闭合 | §11.4（真实公钥 MUST + 摘要分离）+ §11.5（TrustRootUpdate 对象 + 12 步普通更新 + 四方案根轮换）+ §11.2（字段重算） | 不闭合 |

> 本表只描述 R3.2.8 的未闭合项，不表示 R3.2.8 整体无效；H1/H2/H3 核心/H4/H5-A/H6/D-P0 已通过项不在此重开。

### 1.2 保持不变的上游结论（审查已通过/基本通过项，本轮不重开）

- **H1（真实调用顺序）**：R3.2.5 §3 的 T1–T15 / N1–N12 时序与 15 场景矩阵原样继承（§3–§4）。
- **H2（双存储模型）**：`CCJ`/`BEJ`/`IS`/`ES`/`ECLS` 强制术语原样继承（§1.3/§5）。
- **H3 核心**：`witness_counter` 内层签名、三标识绑定、Writer 外层帧签名独立、前缀内单调裁决、方案 C 主裁决、`D-P3 = NOT_ESTABLISHED` 原样继承（§6）。
- **H4（JointDecision）**：16 字段双签名、`actor_key_id → actor_keys → 公钥 → 验签` 唯一路径、决定者/激活主体两表分离、COMMIT `key_id == actor_key_id` 守卫原样继承（§7）。
- **H5-A（guard 互斥）**：`RECOVERY_CLASS` 六值分类与唯一短路求值、#21–#25 互斥完备原样继承；本轮在其**前面**增加“证据资格”阶段，不改变六值分类本身（§8.5）。
- **D-P0 / H6**：D-P0-L/D-P0-P 分层与五个域常量字节（16/15/12/24/23）原样继承；本轮只**新增**两个域常量（§10）。

### 1.3 存储与对象术语表（全文强制）

| 术语 | 缩写 | 物理形态 | 内容 | 事务边界 |
|---|---|---|---|---|
| **Configuration Commit Journal** | `CCJ` | 本规范定义的 IAM2 append-only 物理帧文件（§5.1） | COMMIT / WITNESS_ACK / SERVING_ADMITTED / **ACTIVATION_REVOCATION** 帧 | 单 Writer 临界区；帧级 `record_digest`/`commit_marker`；`TAIL_PARTIAL` 只属于此处 |
| **Business Execution Journal** | `BEJ` | 固定基线 `AuthorityJournal` 的 SQLite 数据库 | `journal_entries` + `journal_checkpoints` | 同库同事务 `BEGIN IMMEDIATE`；entry 与 checkpoint 一起 COMMIT（`SRC` S25） |
| **Idempotency Store** | `IS` | 独立 SQLite 数据库（`IdempotencyStore`） | `(operation_id, phase) → payload_digest/seq/entry_digest` 快索引 | `authoritative_write()` 的 `BEGIN IMMEDIATE`；与 BEJ **无**跨库原子（`SRC` S26） |
| **ExecutionStore** | `ES` | SQLite 数据库（`ExecutionStore`） | `executions` 完成行 | `write_transaction()` 的 `BEGIN IMMEDIATE`（`SRC` S22） |
| **E1CLocalState** | `ECLS` | 与 ES **同一 SQLite 文件**中的状态表 | 每 operation 结果/回执与全局同步游标 | 与 ES 同事务（`SRC` S21） |
| **ActivationRevocation** | `AR` | `CCJ` 中的独立物理帧 payload 对象（§8.9） | activation 撤销决定 + 决定者签名 | 随 `CCJ` 帧 append；引用已验证 COMMIT |
| **Trust Root** | `TR` | 部署配置对象 | 根摘要 + 四类密钥表 + 身份映射 + 版本/签名（§11.1） | 外部 `BOOTSTRAP_ANCHOR` 认证（§11.4） |
| **TrustRootUpdate** | `TRU` | 独立更新记录对象（§11.5.1） | previous/new 版本与摘要 + 更新签名 | 线性更新链，从锚可独立验证 |

**写作纪律**：全文 “Journal RESULT” 一律指 `BEJ RESULT`；“Journal 幂等索引” 一律指 `IS`；“尾部残缺 / commit_marker / record_length” 只指 `CCJ`。四种存储、撤销对象、信任根对象不得互换或合并。

---

## 2. R3.2.8 独立审查三项问题的复核

| 问题 | 复核结论 | 依据（本轮） |
|---|---|---|
| H5-C 两阶段顺序 | **成立**：R3.2.8 §8.5.2 把“存在可独立验证撤销”（第 1 步）与配置层验证（第 2 步 `CONFIG_LAYER_OK`）放在同一分类顺序，而撤销证据的“可验证性”本身依赖配置层验证；缺独立的 Evidence Qualification 阶段 | R3.2.8 §8.5.2 步 1/2、§8.6 步 1/2；本文件 §8.5/§8.6/§8.8 |
| H5-B2 撤销物理协议 | **成立**：R3.2.8 §8.7 只定义撤销“语义”（须可独立验证、主方案 A），未定义物理帧类型、字段 Schema、签名主体、epoch 与 append/recovery；无法映射到唯一可验签可恢复的物理证据 | R3.2.8 §8.7；本文件 §8.9 |
| TR-B Bootstrap/更新链 | **成立**：R3.2.8 §11.2 的 `BOOTSTRAP_ANCHOR` 中 `root_public_key` 为“可选”，只有 digest 时无法验签；§11.4 步 6 依赖“用锚中摘要比对 + 或公钥验签”，未强制公钥取得路径；`expected_trust_root_digest` 未区分初始/当前摘要；缺 `TrustRootUpdate` 对象 | R3.2.8 §11.2/§11.4/§11.5；本文件 §11.2/§11.4/§11.5 |

> 本表只描述 R3.2.8 的未闭合项，不表示 R3.2.8 整体无效。

---

## 3. 固定源码证据与真实调用时序（H1 继承）

### 3.1 本轮实读 `SRC` 事实（全部来自 `305a7d6`）

| # | 位置 | 事实 | 等级 |
|---|---|---|---|
| S21 | `journal_backed_executor.py:664-699` | `E1CLocalState.path == ExecutionStore.path` 强约束；ECLS 与 ES 同库同事务 | `SRC` |
| S22 | `execution_store.py:54-76` | `write_transaction()`：`BEGIN IMMEDIATE` 在 dedup / BEJ 查询 / INTENT append / dispatch / RESULT / ECLS 写入之前获取；docstring 明确“no cross-store atomicity” | `SRC` |
| S23 | `journal_backed_executor.py:1021-1052` | `execute_with_journal` 顶层：身份核对 → `write_transaction` → `(0) verify_integrity` → `(1) get_sync`+`judge_g2_state`（DIVERGED/ROLLBACK 拒绝，BEHIND 触发 `_replay_behind`） | `SRC` |
| S24 | `journal_backed_executor.py:1054-1103` | `(2)` ECLS `get_status` 先于 `(3)` BEJ `get_entry(RESULT)`；命中 RESULT 时缺 ES 行 fail closed，**不调用 `restore_completed`** | `SRC` |
| S25 | `journal.py:279-370` | `AuthorityJournal.append`：`BEGIN IMMEDIATE` → signed tail 决定 seq/prev → `INSERT journal_entries` → checkpoint → `commit()`；同库同事务 | `SRC` |
| S26 | `journal_idempotency.py:13-21,75-122` | `IdempotencyStore` 独立 SQLite；`authoritative_write()` 覆盖 check→signed fallback→append→`idem.put`；signed Entry 权威，索引丢失只可找回**已存在且签名有效**的 Entry | `SRC` |
| S27 | `journal_service.py:222-269` | `_append_with_idempotency`：查 IS → 命中须一致 → 未命中 `find_signed_entry` 回退 → 仍无才 `journal.append` | `SRC` |
| S28 | `execution_store.py:78-138` | `_execute_once_body`：dedup `SELECT` → `execute()` 外部 dispatch → `make_receipt` → `before_commit` → `INSERT` → 可选 `commit` | `SRC` |
| S29 | `journal_backed_executor.py:1124-1179` | `append_intent` 在 `execute_e1` **之前**；RESULT 在 Receipt 签名后、ES INSERT 前追加；退出 `write_transaction` 才 ES COMMIT | `SRC` |
| S30 | `executor.py:327-400,500-673` | `_dispatch_and_seal` 是 `registry.dispatch` 唯一调用点 | `SRC` |
| S31 | `execution_store.py:193-223` | `restore_completed` 能力存在但恢复路径禁用它 | `SRC` |
| S32 | `journal.py:572-632` | `verify_integrity` 全量校验 BEJ；任一失败 `JournalIntegrityError` | `SRC` |
| S33 | `journal_backed_executor.py:898-1010` | `_replay_behind` 只读预检后逐条验；`NO dispatch` | `SRC` |
| S34 | `journal_backed_executor.py:744-868` | 两个 reconcile 在同一 con 读完整 ES 行，四字段逐项相等；缺行/缺字段/冲突 fail closed | `SRC` |
| S35 | `canonical.py:13-31,80-84` | `canonical_json_bytes` 规范化；`verify_signature` 对 **payload 的 canonical bytes** 验签，**不是**对 digest 验签 | `SRC` |
| S36 | `execution_store.py:29,37-42` | `PRAGMA journal_mode=WAL` / `synchronous=FULL` 仅属 SQLite 层，不证明 OS 崩溃/掉电物理持久 | `SRC` |
| S37 | `journal.py:35-44` | 源码注释明示“separate file + separate key”只给组件隔离与 in-place 篡改检测；真正 B2 抗回滚需独立信任域，是“deployment requirement, not a property this file can assert” | `SRC` |
| S38 | `305a7d6` 全 `src` 树搜索 | 无 IAM `Witness`/`TrustRoot`/`CCJ`/`JointDecision`/anchor 实现；`witness` 命中均为 ZK prover private witness | `SRC` + `ARCH`（判定） |
| S39 | `305a7d6` 全 `src` 树搜索（R3.2.8） | `bootstrap`/`root_key`/`trust_root`/`root_cert`/`deployment_id`/`algorithm_suite` 全部 0 命中 | `SRC` + `ARCH` |
| S40 | `coordinator.py:408-442`；`adapter.py:449-452` | `revoke_lease()` 验 `verify_revocation` 后写 `revocations` 表、置 `leases.state='REVOKED'`；adapter 注释“Intentionally do not reject REVOKED/EXPIRED here. A cached committed receipt can be replayed”。这是 **budget lease epoch 层**撤销，与本协议 activation S8 **不同对象、不同信任域** | `SRC` |
| S41 | 逐字节复算（R3.2.8） | `IAM2-TRUST-ROOT-v1\0` = **19 字节** | `ARCH`（本规范新定义） |
| **S42** | `305a7d6` 全 `src` 树搜索（本轮新增） | `activation_revocation`/`activation subject`/`revocation_epoch`/`commit_record_digest`/`joint_decision`/`trust_root`/`bootstrap`/`root_public_key`/`update_chain`/`trust_root_update`/`ACTIVATION_DECIDER`/`ACTIVATION_SUBJECT`/`CCJ_WRITER`/`key_purpose`/`not_before`/`deployment_id`/`algorithm_suite`/`witness_counter`/`witness_identity` **全部 0 命中**；`revocation_id` 仅 11 命中且全在 `coordinator.py:180,420,423,435-436`（budget lease）。固定基线**不存在** activation 撤销物理帧、Trust Root 更新链、三类 key purpose 的任何实现 | `SRC` + `ARCH`（判定） |
| **S43** | `journal_backed_executor.py:1033-1052`（本轮新增） | 恢复/执行顶层顺序为 `(0) verify_integrity`（证据完整性验证）**先于** `(1) get_sync + judge_g2_state`（状态判定）；这在抽象层面支持“先证据资格、后恢复分类”的两阶段顺序，但**仅限 BEJ/ES 层**，不含 `CCJ`/Trust Root 层 | `SRC` |
| **S44** | 逐字节复算（本轮新增） | `IAM2-ACTIVATION-REVOCATION-v1\0` = 29 ASCII + NUL = **30 字节**；`IAM2-TRUST-ROOT-UPDATE-v1\0` = 25 ASCII + NUL = **26 字节**（§10.1） | `ARCH`（本规范新定义） |

> R3.2.4–R3.2.8 的 S1–S41 作为引用保留；本轮新增 S42（三项设计均无源码实现）、S43（证据验证先于状态判定的源码支持）、S44（两个新域常量字节）。

### 3.2 真实顶层调用时序（H1 核心，继承）

**入口**：`execute_with_journal(...)`，基线 `305a7d6`。`W` 为可崩溃窗口编号。

| 序 | 函数 / 文件 | 具体动作 | 所属事务 / 存储 | 崩溃窗口 | 可观测持久状态 |
|---|---|---|---|---|---|
| T1 | `execute_with_journal` / `journal_backed_executor.py:1021-1029` | `derive_request_identity` 三项核对 | 进程内 | — | 无新持久状态 |
| T2 | `write_transaction` / `execution_store.py:54-76` | `BEGIN IMMEDIATE` | ES/ECLS 同一 SQLite 写锁 | W1 | 无行变化；锁随进程崩溃释放 |
| T3 | `verify_integrity` / `journal.py:572` | 全量验 BEJ（S32） | BEJ 只读 | W2 | 失败抛 `E1CIntegrityFailure` |
| T4 | `get_sync` / `journal_backed_executor.py:1042` | 读本地同步游标 | ECLS（ES con） | W3 | 只读 |
| T5 | `judge_g2_state` / `journal_backed_executor.py:276-307` | 四态判定 | BEJ/ECLS 只读 | W4 | DIVERGED/ROLLBACK 拒绝，BEHIND 触发 T5a |
| T5a | `_replay_behind` / `journal_backed_executor.py:898-1010` | 只读预检→验签→对账→写 ECLS 游标 | BEJ 只读 + ES/ECLS 写 | W5 | 仅 ECLS 写；`NO dispatch` |
| T6 | `get_status` / `journal_backed_executor.py:1055` | ECLS 查询（先于 BEJ RESULT） | ECLS（ES con） | W6 | 只读 |
| T7 | `get_entry(RESULT)` / `journal_backed_executor.py:1078` | BEJ RESULT 查询 | BEJ 只读 | W7 | 只读 |
| T7a | `recover_result_from_entry` + reconcile + `put_status`/`set_sync` | RESULT 命中恢复/对账/写 ECLS | BEJ 只读 + ES/ECLS 写 | W8 | 不 INSERT ES 行、不重签、不 dispatch |
| T8 | `_precompute_journal_evidence` | 预计算 Allocation 证据快照 | 进程内 | — | 无持久写 |
| T9 | `append_intent` → `_append_with_idempotency` | 追加 INTENT | IS 事务 + BEJ 事务 | W9–W12 | BEJ 可能有 signed INTENT；IS 索引可能缺失 |
| T10 | `_require_local_identity` | 用新 INTENT signed executor_id 核对本地 OS 身份 | 进程内 + BEJ 只读 | — | 无新写 |
| T11 | `execute_e1` / `executor.py:500-673` | 五道门控 + 内联 capability | 进程内 | W13 | 无新持久写 |
| T12 | `_dispatch_and_seal` → `execute_once` | 外部 dispatch 在此发生 | ES con + BEJ RESULT + 外部业务 | W14–W19 | BEJ RESULT 可能完整；ES 行可能未 INSERT/未 COMMIT |
| T13 | `get_head` + `put_status` + `set_sync` | 写 ECLS 状态与游标 | BEJ 只读 + ES/ECLS | W20 | 未 COMMIT，随 T2 回滚 |
| T14 | 退出 `write_transaction` | `con.commit()` + `con.close()` | ES/ECLS | W21 | 完成行 + ECLS + 游标同时可见 |
| T15 | 返回 receipt_dict | 响应返回 | 进程内 | W22 | 全部已 COMMIT，仅响应丢失 |

**顺序铁律**：ES dedup `SELECT` 在 **T12/N7**（INTENT append T9 与 E1 门控 T11 之后、dispatch 之前）。

### 3.3 嵌套函数内部顺序（继承）

**N1–N6（append_intent / append_result 共用）**：N1 `BEGIN IMMEDIATE`(IS) → N2 `idem.get` → N3 `find_signed_entry` → N4 `journal.append`(BEJ BEGIN+两表 INSERT+COMMIT) → N5 `idem.put` → N6 IS `commit()`。

**N7–N12（execute_once）**：N7 dedup `SELECT` → N8 `execute()` 外部 dispatch → N9 `make_receipt` → N10 `before_commit` RESULT 写 → N11 `INSERT INTO executions` → N12 不提交（提交在 T14）。

### 3.4 不可从源码确定的细节（明确 `UNKNOWN`）

- 外部业务副作用/幂等/可查询：`UNKNOWN`/`DEPLOY-UNKNOWN`。
- SQLite OS 崩溃/断电物理字节、WAL 残留：`UNKNOWN`（D-P0 见 §10.2）。
- `CCJ` Writer 锁/fencing/flush、Witness 服务、Trust Root/Bootstrap/更新链、activation 撤销帧：**全部 `TODO`/`DEPLOY-UNKNOWN`/`ARCH`**（S38/S39/S42）。
- 生产装配点：`SRC` 上游 `PRODUCTION_WIRING_ABSENT`。

---

## 4. RESULT 中断矩阵（H1 继承）

### 4.1 四类持久视图与五条铁律

| 视图 | 含义 | 可信边界 |
|---|---|---|
| C 外部业务系统 | 是否已有外部效果、可否查询、有无外部回执 | 全部 `DEPLOY-UNKNOWN` |
| A `BEJ` | INTENT/RESULT signed Entry、完整性 | signed 记录器，不是执行真相（上游 S9） |
| I `IS` | `(operation_id, phase)` 快索引 | 与 BEJ 无跨库原子（S26/S27） |
| B `ES` + `ECLS` | `executions` 行与状态/游标 | 同库同连接同事务（S21/S22） |
| D 进程内 | capability `consumed`、pending context、Receipt 内存对象 | 崩溃即丢失，不是持久证据 |

**铁律**：① `BEJ RESULT` 已提交 ≠ `ES` 已提交；② `ES` 无行 ≠ 外部 dispatch 未发生；③ `IS` 索引缺失 ≠ BEJ 无 Entry；④ `Receipt` 已生成 ≠ BEJ RESULT 已提交；⑤ `P6-B2 = NOT_ESTABLISHED` 固定。

### 4.2 15 场景矩阵（继承，窗口与 §3.2–§3.3 对齐）

| # | 场景（窗口） | C 外部业务 | A `BEJ` | `IS` | B `ES`+`ECLS` | D 进程 | 恢复允许 | 恢复禁止 | 证据等级 |
|---|---|---|---|---|---|---|---|---|---|
| 1 | INTENT 查询前崩溃（W2–W7） | 未发生（本机不可证） | 无新 Entry | 无新索引 | 无新行/游标 | 消失 | 重走 T1–T7，按 §8 重建 | 假定已 dispatch | `SRC`+`ARCH` |
| 2 | INTENT 追加前崩溃（W9） | 未发生 | 无 INTENT | 正常回滚后无索引 | 无行 | 消失 | 重新 append INTENT | 假定已存在；跳过身份核对 | `SRC`+`ARCH`；掉电 `UNKNOWN` |
| 3 | INTENT 事务提交前崩溃（W11/W12） | 未发生 | W11 后可能有 signed INTENT | W12 崩溃索引丢失 | 无行 | 消失 | N3 signed fallback 找回并补索引 | 创造不存在 Entry | `SRC`+`ARCH`；掉电 `UNKNOWN` |
| 4 | INTENT 已提交、dispatch 前崩溃（W13） | 未发生（本机不可证） | signed INTENT，无 RESULT | 可能在或由 N3 找回 | 无行/无 ECLS | 消失 | 进入 `S6`；外部证据可用时受控恢复 | **自动 redispatch**（S19/S29） | `SRC`+`ARCH` |
| 5 | dispatch 已产生外部效果、Receipt 前崩溃（W15） | 已发生或未知 | signed INTENT，无 RESULT | 同 #4 | 无行 | capability 已 consumed 但消失 | 保留 INTENT；外部查询/人工核查；`OUTCOME_UNKNOWN` | 自动生成 Receipt；redispatch | `SRC`+`DEPLOY-UNKNOWN` |
| 6 | Receipt 已生成、RESULT 前崩溃（W16） | 已发生（可能） | signed INTENT，无 RESULT | 同 #4 | 无行 | 消失 | 同 #5 | 把内存 Receipt 当已提交 RESULT | `SRC`+`ARCH` |
| 7 | RESULT 事务提交前崩溃（W17–W18b） | 已发生（可能） | W18a 后 BEJ 已提交则完整 | 可能缺失，N3 找回 | 无行 | 消失 | RESULT 完整则恢复原 Receipt 但 H1′ fail closed，不 INSERT ES 行 | 半截索引当有效 RESULT；redispatch；自动 INSERT | `SRC`+`ARCH`；掉电 `UNKNOWN` |
| 8 | RESULT 已提交、ES INSERT 前崩溃（W19 前） | 已发生（Saga window） | INTENT + signed RESULT | 可能在或由 N3 找回 | 无行；ECLS 无状态 | 消失 | 返回前 `_reconcile_recovered_with_store`；缺行 fail closed ∈ S6/S7 | 调 `restore_completed` 自动补行；redispatch | `SRC`+`ARCH` |
| 9 | ES INSERT 后、COMMIT 前崩溃（W19–W20） | 已发生 | INTENT + signed RESULT | 完整或可回退找回 | 逻辑上无行；WAL 物理残留 `UNKNOWN` | 消失 | 同 #8；以回滚后逻辑状态裁决 | 假定未 COMMIT=未执行；redispatch | `SRC`+`ARCH`+`UNKNOWN` |
| 10 | ES COMMIT 后、响应前崩溃（W21–W22） | 已发生 | INTENT + signed RESULT | 完整 | 完成行 + ECLS + 游标已提交 | 消失，响应丢失 | T6 ECLS 命中 → 四字段一致 → 返回原 Receipt | re-sign；re-dispatch | `SRC`+`ARCH` |
| 11 | `BEJ RESULT` 完整但 `ES` 无行 | 已发生 | INTENT + signed RESULT | 可能缺失 | 无行（H1′） | 消失 | 恢复原 Receipt 作证据；保持 S6/S7 | 自动 INSERT；自动推进 cursor | `SRC`+`ARCH` |
| 12 | `ES` 有行但 `BEJ RESULT` 缺失 | 已发生（可能） | 仅 INTENT 或无 Entry | 可能仅 INTENT | 完成行存在；ECLS 可能无状态 | 消失 | ECLS 命中且四字段一致 → 返回原 Receipt；否则 `OUTCOME_UNKNOWN` | 本地有行=RESULT 存在；redispatch | `SRC`+`ARCH` |
| 13 | 同 operation_id 重试 | 取决于首次是否 dispatch | signed INTENT/RESULT（若已写） | N2 命中一致；否则 N3 回退 | ECLS/ES 命中见 T6/T7a | 新进程 | 幂等返回原 Entry/Receipt；冲突 `IDEMPOTENCY_STATE` fail closed | 不同 payload 覆盖；自动择一 | `SRC`+`ARCH` |
| 14 | IS 索引与 signed `BEJ` 不一致 | 未知 | signed Entry 权威 | 索引 seq/entry_digest 与 signed 不符 | 依四字段对账 | 消失 | `IDEMPOTENCY_STATE` → S7，人工核查 | 信任索引；删改索引 | `SRC`+`ARCH` |
| 15 | SQLite 损坏/不可用 | 未知 | 查询/校验失败 | N1/N2 失败 | T2 失败 | 消失 | 分别 fail closed：BEJ→S7；IS→fail closed；ES→禁止 dispatch | 查询失败=无 RESULT/无行=未执行；redispatch | `SRC`+`ARCH`；物理 `UNKNOWN` |

### 4.3 特别裁决说明（继承）

- 场景 7/8/9：`BEJ RESULT` 完整是“记录器已写”而非“ES 已完成”；缺 ES 行 fail closed；`restore_completed`（S31）不是恢复路径可用能力。
- 场景 3/4：当前源码会继续 dispatch，这是**源码事实**而非允许动作；`P6-B2 = NOT_ESTABLISHED` 不变。
- 事务未提交 ≠ 必然无持久影响：只对“正常 SQLite 事务回滚语义”作逻辑裁决；OS 崩溃/断电/WAL 残留一律 `UNKNOWN`。
- 不声称外部 exactly-once。

---

## 5. 双 Journal 存储故障模型（H2 继承）

### 5.1 `CCJ` 故障模型
- 物理帧：`magic/version/type/header_length/record_length/sequence/previous_record_digest/payload_length` + payload + `payload_digest` + `commit_marker` + `record_digest` + 帧签名；`record_length = 193 + payload_length`，`MAX_RECORD_LEN = 1048576`。
- 故障原语：`record_length` 截断、`commit_marker` 不完整、`TAIL_PARTIAL`、帧签名无效、摘要链断链、同 sequence 分叉、同版本不同内容。
- 恢复：`parse_frames_v2` 严格切帧 → 中间损坏 fail closed → 尾部残缺一律 S7 → 按类型分派验证（COMMIT / WITNESS_ACK / SERVING_ADMITTED / **ACTIVATION_REVOCATION**）。
- **不得**把 `commit_marker` 解释为原子提交或掉电持久证明（D-P1/D-P2 未证）。

### 5.2 `BEJ` 故障模型
- 同库写 `journal_entries` 与 `journal_checkpoints`，`BEGIN IMMEDIATE` 包住 seq 分配、tail 验证、两表 INSERT、`COMMIT`（S25）；`verify_integrity` 全量校验（S32）。
- **不存在** `record_length`、二进制 `commit_marker`、`TAIL_PARTIAL` 概念。

### 5.3 `IS` 故障模型
- 独立 SQLite；跨库无原子：BEJ 已 COMMIT 而 IS 索引丢失时，N3 只找回**已存在且签名有效**的 Entry；索引存在而 BEJ 无 Entry 时 `IDEMPOTENCY_STATE` fail closed。

### 5.4 `ES` + `ECLS` 故障模型
- 同库（S21）；`BEGIN IMMEDIATE` 覆盖至一次 COMMIT（S22/S29）；`synchronous=FULL`/WAL（S36，仅 SQLite 层）。
- `executions.state` 仅 `SUCCEEDED`/`FAILED`，无 IN_PROGRESS；行在 dispatch 后 INSERT（S28），故“无行”不能推出“未 dispatch”。

### 5.5 四存储一致性边界汇总

| 边界 | 是否原子 | 证据 |
|---|---|---|
| `BEJ` entry ↔ `BEJ` checkpoint | 是（同库同事务） | `SRC` S25 |
| `IS` 索引 ↔ `BEJ` entry | **否**（跨库） | `SRC` S26/S27 |
| `ES` 完成行 ↔ `ECLS` 状态/游标 | 是（同库同 con 同事务） | `SRC` S21/S22 |
| `ES`/`ECLS` ↔ `BEJ` RESULT | **否**（跨库 Saga window） | `SRC` S22/S29；H1′ fail closed |
| `CCJ` ↔ 任何 SQLite 存储 | **否**（不同协议对象） | `ARCH`；无源码装配点（`DEPLOY-UNKNOWN`，S38） |

---

## 6. Writer / Witness 双签名协议（H3 核心继承）

### 6.1 角色与物理写入权
| 角色 | 权限 | 禁止 |
|---|---|---|
| 单一物理 Writer | 独占 `CCJ` 物理 append 权与全局 sequence 分配权；临界区内分配 seq、append、flush、读回校验；包装 Witness Receipt 进 `WITNESS_ACK` 并签整帧；**新增：append `ACTIVATION_REVOCATION` 帧（§8.9.5）** | 伪造/改写 Witness Receipt 或撤销决定任何受签名保护字段；锁外分配 sequence |
| Witness | 只生成独立签名 Witness Receipt；自行维护单调 `witness_counter` | 直接 append `CCJ`；分配帧 sequence |
| Decider / 激活主体 | 生成 JointDecision、激活确认；**新增：生成撤销决定签名（§8.9.3）** | 以未认证字段声明签名主体身份 |

**等级**：Writer 独占与 sequence 原子分配为 `ARCH`；Windows 互斥/fencing/flush 实现为 `UNKNOWN`/`TODO`（S38）；生产部署为 `DEPLOY-UNKNOWN`。

### 6.2 Witness Receipt 内层签名（R3.2.6 成果，保留）
对象 12 字段（11 unsigned + 1 签名）：`witness_receipt_version`(uint8=1)、`witness_id`、`external_witness_id`、`witness_key_id`、`activation_id`、`activation_sequence`(uint64)、`config_version`(uint64)、`witness_counter`(uint64，**受内层签名保护**)、`commit_record_digest`(raw32)、`joint_decision_digest`(raw32)、`witness_decision`(uint8 enum)、`witness_signature`(Ed25519 64)。

canonical：`witness_unsigned_bytes = concat(tag(u8,i)||len(u32be)||value(field_i) for i=1..11)`；`witness_signature = Ed25519(witness_sk, DOMAIN_WITNESS_RECEIPT || witness_unsigned_bytes)`；验签主体由 `witness_key_id` 查信任根确定（S35 纪律）。

### 6.3 `witness_counter` 前缀内单调性（能力边界见 §6.8）
设 `M_prefix(witness_id)` 为当前扫描前缀内已验证 Receipt 的最大计数（仅来自当前前缀）。裁决：`C > M_prefix` → 接受并更新；逐字节相同且同 digest 且 `C == M_prefix` → 幂等忽略；`C == M_prefix` 内容不同 → `WITNESS_COUNTER_CONFLICT` → S7；`C < M_prefix` → `WITNESS_COUNTER_REPLAY` → S7；key/身份未授权 → fail closed。外层镜像与内层字段 8 不等 → `WITNESS_COUNTER_MISMATCH` → S7。**仅当前前缀内成立，不得作为整机回滚检测**（§6.8）。

### 6.4 三标识绑定关系（保留）
`witness_identity`（map）、`external_witness_map`（单射 `external_witness_id → witness_id`）、`witness_keys[witness_id]`（map）；字段 3 经单射解析为字段 2，字段 4 属 `witness_keys[字段2]` 且用途匹配、未撤销、有效期内；签名由字段 4 公钥验证。

### 6.5 Writer 外层帧签名
`frame_signature = Ed25519(writer_sk, DOMAIN_SIGNATURE || frame_body_without_signature)`；Writer 只**原样嵌入** Witness Receipt / 撤销对象已签名部分，外层镜像须与内层逐字节相等，否则 fail closed。Writer 签名**不替代**内层签名。

### 6.6 恢复验签顺序（`ARCH`）
1. 公共帧结构/长度/摘要链；2. 验 `frame_signature`；3. 按类型验内层签名（Witness Receipt / 撤销决定）；4. 校验身份/key 绑定；5. 校验 digest/activation 绑定；6. 校验外层镜像；7. 前缀内单调裁决；8. 全过才加入对应集合（仅表示前缀内一致，不表示整机回滚已检测）。

### 6.7 Writer 生命周期与 fail closed（保留）
互斥持有者/sequence↔append 原子/多 Writer 冲突取锁失败 → S7；无 fencing token → 双写分叉无法排除 → `NOT_ESTABLISHED`/`DEPLOY-UNKNOWN`。

### 6.8 计数真实性与日志新鲜性（H3 核心，保留）
反例：Witness 签到 70 → 快照回滚到 40 → `M_prefix=40` → 真实计数 71 被 `71>40` 误判为 advance 接受。**内层签名只证明“曾签发计数 C”，不证明“当前 CCJ 含最新状态”；签名真实性 ≠ 日志新鲜性。** 故前缀内单调**不能**作为 D-P3 检测证据。

### 6.9 回滚检测三方案比较与设计裁决（保留）
> 本节 R3.2.8 §6.9.1–§6.9.5 完整继承，本轮未改动；以下为要点摘录，权威原文见 R3.2.8。

#### 6.9.1 方案 A：独立 Witness 高水位查询（`DESIGN_CANDIDATE`，未实现）
三分裁决 `M_prefix < H_w` → `CCJ_ROLLBACK_SUSPECTED` → S7；`==` → 继续其他检查；`>` → `WITNESS_HIGH_WATER_CONFLICT` → fail closed S7。`H_w` 由 `witness_key_id` 查表验签、nonce 回显、`deployment_id`/`witness_identity` 绑定、counter 严格递增防重放；Witness 分区/密钥泄露/自身回滚均 fail closed S7（可致 DoS，`DEPLOY-UNKNOWN`）。新增 `DOMAIN_WITNESS_HIGH_WATER` 未定义、未激活（`TODO`）。

#### 6.9.2 方案 B：外部不可回滚锚点（`DESIGN_CANDIDATE`，未实现）
禁止把普通 DB/同机文件称锚点；共谋/失陷使检测失效或 DoS。

#### 6.9.3 方案 C：降级安全性质（主方案）
仅当前前缀内计数检查；`D-P3 = NOT_ESTABLISHED`；P4 整机回滚部分 `NOT_ESTABLISHED`。

#### 6.9.4 比较矩阵（继承）
| 维度 | 方案 A | 方案 B | 方案 C（选定） |
|---|---|---|---|
| 在线依赖 | 恢复时在线查 Witness | 写入/读取均需锚点 | 无 |
| 回滚检测能力 | 检出 CCJ 落后于 `H_w` | 强（摘要锚定 + 高水位） | **仅前缀内，不检出整机回滚** |
| 可用性 | Witness 不可用 → 留 S7 | 锚点不可用 → 阻断提交/恢复 | 不因外部依赖降低 |
| 实现成本 | 高（新服务 + 新域常量） | 最高（独立信任域） | 低（沿用内层签名） |

#### 6.9.5 裁决（继承）
主方案 = C；固定基线无外部可信单调来源（S37/S38/S39/S42），方案 A/B 均为 `DESIGN_CANDIDATE`/`TODO`/`DEPLOY-UNKNOWN`，不激活；本轮所有 `D-P3`/`P4` 表述按方案 C 降级边界书写。

### 6.10 Witness 计数能证明与不能证明的性质（保留）
能证明：签名主体签发计数 C 并绑定 COMMIT/JD；前缀内无重复/冲突/重放；Writer 未改受保护字段。不能证明：CCJ 含最新状态；整机未回滚；Witness 自身计数持久化未回滚；P4/D-P3 整机防回滚。

---

## 7. JointDecision 签名决定对象（H4 继承）

### 7.1 类型错误修正
`joint_decision_digest` 是 SHA-256 摘要，不是签名，不是可验签对象（S35）。

### 7.2 JointDecision 对象字段（16 个：14 unsigned + 2 签名，保留）
字段 1–14 unsigned：`decision_version`、`decision_id`、`activation_id`、`activation_sequence`、`config_version`、`service_config_digest`、`executor_config_digest`、`manifest_digest`、`decision_policy_id`、`actor_id`、`actor_key_id`、`decider_id`、`decider_key_id`、`decision`(enum `1=ACTIVATE`/`2=REJECT`)；字段 15 `activation_confirmation_signature`、字段 16 `decision_signature`（Ed25519 64）。

### 7.3 摘要与签名定义（保留）
```
jd_unsigned_bytes   = concat(tag(u8,i)||len(u32be)||value(field_i) for i=1..14)
joint_decision_digest = SHA-256(DOMAIN_JOINT_DECISION || jd_unsigned_bytes)
decision_signature    = Ed25519(decider_sk, DOMAIN_JOINT_DECISION || jd_unsigned_bytes)
actor_confirm_msg     = jd_unsigned_bytes || tag(u8,16)||len(u32be,64)||decision_signature
activation_confirmation_signature = Ed25519(actor_sk, DOMAIN_SIGNATURE || actor_confirm_msg)
```
激活转签覆盖 `jd_unsigned_bytes + decision_signature`，不签名自身；摘要/签名覆盖同一 `jd_unsigned_bytes`。

### 7.4 激活主体公钥解析（保留）
`actor_key_id → actor_keys 精确查表 → key_purpose=="activation_confirmation" ∧ 未撤销 ∧ 有效期内 → actor_id 相等 → 验签`；不回退到 `decider_key_id`/COMMIT `key_id`；E2 `key_id == actor_key_id`、`decided_by == decider_id` 为一性守卫。

### 7.5 Trust Root 激活主体密钥表（保留）
`actor_keys: map<actor_key_id, {actor_id, public_key(32), key_purpose, not_before, expiry, revoked, revocation_epoch}>`；`actor_keys` 与 `decider_keys` 分离，用途跨表不复用。

### 7.6 验证算法与绑定闭合（保留）
解析 16 字段 → 验决定者签名 → 验激活转签 → 重算 `joint_decision_digest` 与 COMMIT/Witness/SERVING_ADMITTED 逐字节比较（不得把 digest 交验签函数）→ activation 三元组与配置摘要元组一致 → 前缀内重放检查 → 三对象由同一 `jd_unsigned_bytes` 派生。

### 7.7 COMMIT / Witness / SERVING_ADMITTED 绑定（保留）
三者引用同一派生摘要；不等 → `JOINT_DECISION_MISMATCH` → S7。

---

## 8. 统一状态机（H5-C 两阶段 + H5-B2 撤销物理证据）

### 8.1 唯一状态枚举（8 个，继承）
| # | 状态 | 定义 | 类别 |
|---|---|---|---|
| S1 | `CONFIG_NOT_COMMITTED` | 无有效 COMMIT / 尚未进入当前激活生命周期 | non-terminal |
| S2 | `CONFIG_COMMITTED` | 存在经完整扫描验证的 COMMIT；**不等于**可服务 | non-terminal |
| S3 | `SERVING_NOT_ADMITTED` | COMMIT 有效但无有效 `SERVING_ADMITTED` | non-terminal |
| S4 | `SERVING_ADMITTED` | 事件绑定/顺序/签名全过；**不等于** `EXECUTION_READY` | non-terminal |
| S5 | `EXECUTION_READY` | 首副作用门控全过的**准入态**；**不代表副作用已发生、不证明 exactly-once** | non-terminal |
| S6 | `EXECUTION_OUTCOME_UNKNOWN` | **仅限**业务存储完整性通过但某 operation 结果不可区分；禁止自动 redispatch | non-terminal |
| S7 | `RECOVERY_REQUIRED` | 扫描/完整性/绑定/快照/业务存储任一异常；普通请求不可绕过 | non-terminal（受控） |
| S8 | `CURRENT_REVOKED` | 当前 activation 被**已验证**撤销或被新 activation 替代 | 当前生命周期内 terminal |

**优先级**：`S8 > S7 > S6 > S5 > S4 > S3 > S2 > S1`。S8 的**唯一进入条件**（本轮收紧）：阶段一 `CONFIG_LAYER_VALID` **且** 阶段二存在 `§8.9` 定义的可验证撤销证据。疑似/不可验证撤销不得进入 S8（§8.5/§8.8）。

### 8.2 状态定义收紧（继承）
`CONFIG_COMMITTED` ⇏ `SERVING_ADMITTED` ⇏ `EXECUTION_READY`；`EXECUTION_READY` 仅准入态；`S6` 仅 operation 级结果不确定；`S7` 不可被普通请求绕过；无法可靠重建 → fail closed S7。

### 8.3 状态转换图（继承；S7 五条出边）
```
 [S1] --COMMIT_VALIDATED--> [S2] --NO_SERVING_EVENT--> [S3]
                             |  \                        |
                             |   \ ADMISSION_VALIDATED    | ADMISSION_VALIDATED
                             v    v                       v
 [S8] <--REVOCATION--(S1..S7) [S4] --ADMISSION_GATE_PASSED--> [S5]
  ^                            |                              | OUTCOME_INDISTINGUISHABLE(operation 级)
  |                            |                              v
  |                            |                        [S6] --EXTERNAL_EVIDENCE_RESOLVED--> S5
  |
 [S7] --(S1..S6 异常)--> 自环或受控离开
     +-- FULL_RECOVERY_OK ------------> S2   (三层全过 + 无撤销)
     +-- OPERATION_OUTCOME_UNKNOWN ---> S6   (仅 operation 级；业务完整性必须已通过)
     +-- BUSINESS_INTEGRITY_FAILURE -> S7   (自环)
     +-- REVOCATION_EVIDENCE ---------> S8   (仅可独立验证撤销证据；最高优先)
     +-- RECOVERY_INCOMPLETE ---------> S7   (自环)
```

### 8.4 完整转换表（26 行；七列齐全，继承 H5-A）
> #21–#25 守卫为派生量 `RECOVERY_CLASS` 单值/互斥集合判定；其定义见 §8.5.2（本轮在其**之前**增加阶段一 Evidence Qualification）。

| # | source | event | guard | durable evidence | target | allowed actions | forbidden actions |
|---|---|---|---|---|---|---|---|
| 1 | S1 | `COMMIT_VALIDATED` | R3.2.4 §4.2 阶段 1–7 全过；无撤销；JointDecision §7 通过 | signed COMMIT + JD | S2 | 派生 serving 判定 | dispatch；假定执行成功 |
| 2 | S1 | `SCAN_INTEGRITY_FAILURE` | 帧损坏/分叉/签名失败/尾部残缺 | 失败码 | S7 | 受控恢复 | 继续服务 |
| 3 | S1 | `REVOCATION` | 阶段一 VALID ∧ 已验证撤销（§8.9） | `AR` 帧 + 决定者签名 | S8 | 拒绝 | 自动激活旧配置 |
| 4 | S2 | `NO_SERVING_EVENT` | 无有效 type 3 事件 | 仅 COMMIT | S3 | 等待准入 | 首副作用 |
| 5 | S2 | `ADMISSION_VALIDATED` | §4.3.3/§7.2 绑定/顺序/签名全过 | type 3 帧 | S4 | 进入门控 | 直接 dispatch |
| 6 | S2 | `ADMISSION_CONFLICT` | 同 COMMIT 多事件/绑定不一致/事件先于 COMMIT | 冲突帧 | S7 | 人工核查 | 自动择一 |
| 7 | S2 | `REVOCATION` | 同 #3 | `AR` 证据 | S8 | 拒绝 | 恢复可执行 |
| 8 | S3 | `ADMISSION_VALIDATED` | 同 #5 | type 3 帧 | S4 | 进入门控 | 首副作用直到门控通过 |
| 9 | S3 | `SNAPSHOT_CONSISTENCY_UNKNOWN` | 无法证明 end_offset 未回滚 | 快照判定失败 | S7 | 受控恢复 | 服务 |
| 10 | S3 | `REVOCATION` | 同 #3 | `AR` 证据 | S8 | 拒绝 | 恢复可执行 |
| 11 | S4 | `ADMISSION_GATE_PASSED` | §6.2 条件 1–8 全过 + operation 校验 | COMMIT+事件+门控一致 | S5 | **仅进入准入态**；不保证“一次” | 把 READY 当副作用已发生；exactly-once |
| 12 | S4 | `ADMISSION_BINDING_MISMATCH` | digest 与 COMMIT 不等 | 冲突帧 | S7 | 人工核查 | 服务 |
| 13 | S4 | `REVOCATION` | 同 #3 | `AR` 证据 | S8 | 拒绝 | 继续执行 |
| 14 | S5 | `OPERATION_COMPLETED_VERIFIED` | BEJ RESULT 与 ES 行四字段一致（S34） | signed RESULT + ES 行 | S5 | 返回原 Receipt | re-sign；re-dispatch |
| 15 | S5 | `OUTCOME_INDISTINGUISHABLE` | 业务完整性已通过且某 operation 有 INTENT 无可信 RESULT/外部证据 | signed INTENT；完整性通过报告 | S6 | 外部查询/人工受控 | 自动 redispatch；把完整性失败当 S6 |
| 16 | S5 | `LOCAL_STATE_DIVERGED` | G2 DIVERGED/ROLLBACK；BEJ 完整性失败 | 完整性失败证据 | S7 | 受控恢复 | dispatch；转 S6 |
| 17 | S5 | `REVOCATION` | 同 #3 | `AR` 证据 | S8 | 拒绝 | 继续执行 |
| 18 | S6 | `EXTERNAL_EVIDENCE_RESOLVED` | 可信未执行证据或人工双签 + 外部确认（`DEPLOY-UNKNOWN`/`TODO`） | 外部签名回执 | S5 | 原 operation 受控执行 | 自动生成新 operation_id |
| 19 | S6 | `RESOLUTION_INCONCLUSIVE` | 证据不足 | 保留原证据 | S6 | 继续保持 | 放行；re-sign |
| 20 | S6 | `REVOCATION` | 同 #3；撤销优先于 OUTCOME_UNKNOWN | `AR` 证据 | S8 | 拒绝并保留证据 | 恢复可执行 |
| **21** | S7 | `FULL_RECOVERY_OK` | `RECOVERY_CLASS == FULLY_RESOLVED` | CCJ 有效前缀 + BEJ 通过 + IS 一致 + ES 对账报告 | S2 | 重派生 serving；仅经 S3→S4→S5 再准入 | 跳 S5；dispatch；re-sign；自动 INSERT |
| **22** | S7 | `OPERATION_OUTCOME_UNKNOWN` | `RECOVERY_CLASS == OPERATION_UNKNOWN` | CCJ 有效前缀 + 业务完整性通过 + operation 不可区分清单 | S6 | 外部查询/人工受控 | 自动 redispatch；把存储完整性失败当 S6 |
| **23** | S7 | `BUSINESS_INTEGRITY_FAILURE` | `RECOVERY_CLASS == BUSINESS_INVALID` | BEJ 完整性失败 / IS-signed 冲突 / ES-ECLS 冲突证据 | S7 | 继续受控恢复（隔离） | 转 S6；服务；dispatch |
| **24** | S7 | `REVOCATION_EVIDENCE` | `RECOVERY_CLASS == REVOKED`（阶段一 VALID ∧ §8.9 已验证撤销） | `AR` 帧 + 决定者签名 + 引用验证 | S8 | 拒绝并保留证据 | 恢复为可执行；复用旧授权 |
| **25** | S7 | `RECOVERY_INCOMPLETE` | `RECOVERY_CLASS ∈ {CONFIG_INVALID, UNCLASSIFIED}`（显式排除 #21–#24） | 失败/未知判定记录 | S7 | 继续受控恢复 | 服务；dispatch；跳过检查 |
| 26 | S8 | `NEW_ACTIVATION_LIFECYCLE` | 管理员显式新决定，**新 `activation_id`**，旧撤销完成 | 新 signed COMMIT（新生命周期） | S1 | 进入新配置流程 | 复用旧 activation 授权 |

> 状态数 **8**，转换数 **26**（编号 1–26 连续）。每条转换七列齐全。#21–#25 互斥性由 §8.5.2 保证。

### 8.5 两阶段恢复判定（H5-C 核心）

#### 8.5.1 阶段一：Evidence Qualification（证据资格）

**目的**：在任何恢复分类之前，先确定“配置层证据”是否具备被信任的资格。撤销证据的“可验证性”本身依赖本阶段——因此本阶段**先于**任何 S8 判定。

**验证步骤（全部通过才输出 `CONFIG_LAYER_VALID`）**：

1. `CCJ` 物理帧结构、`record_length`、域分离常量、类型编号（§5.1/§8.9.1）合法；
2. 每帧 `frame_signature` 验签成功（§6.5）；
3. `payload_digest`/`record_digest` 摘要链与全局 `sequence` 连续、无分叉；
4. 按帧类型执行专属 Schema 验证（COMMIT / WITNESS_ACK / SERVING_ADMITTED / ACTIVATION_REVOCATION，§8.9.2）；
5. COMMIT、SERVING_ADMITTED、ACTIVATION_REVOCATION 记录之间的引用与顺序合法（撤销帧引用的 COMMIT 须在本前缀内存在且已验证，§8.9.5）；
6. 涉及的每类密钥（decider/actor/writer/witness/revocation）在 Trust Root 中：授权存在、`key_purpose` 匹配、未撤销、有效期内；
7. Bootstrap/Trust Root 版本与 `deployment_id` 一致性（§11.4/§11.5）。

**输出（三值）**：`CONFIG_LAYER_VALID` / `CONFIG_LAYER_INVALID` / `CONFIG_LAYER_UNKNOWN`。

> **关键规则（本轮核心）**：若某类证据的验签依赖 Trust Root，而 Trust Root 无法通过 §11.4 Bootstrap 或 §11.5 更新链验证，则**不得**把相关记录（含撤销帧）视为有效证据——相应字段按 `UNKNOWN` 处理，本阶段输出 `CONFIG_LAYER_UNKNOWN`。这从流程上消除了“撤销优先”绕过撤销证据验证前置条件的空间。

#### 8.5.2 阶段二：Recovery Classification（恢复分类）

**前提**：阶段一已产出 `CONFIG_LAYER_*`。仅在阶段一 `CONFIG_LAYER_VALID` 时，才可能产出 `REVOKED`（因为撤销证据的可验证性以阶段一为前提）。

**派生分类变量**：
```
RECOVERY_CLASS ∈ { REVOKED, CONFIG_INVALID, BUSINESS_INVALID,
                   OPERATION_UNKNOWN, FULLY_RESOLVED, UNCLASSIFIED }
```

**唯一短路求值顺序（先命中先定，保证单值与互斥）**：

| 步 | 条件（按顺序求值，命中即停） | 产出 `RECOVERY_CLASS` | 转换 | target |
|---|---|---|---|---|
| 0 | `CONFIG_LAYER_OK ∈ {false, UNKNOWN}`（阶段一非 VALID） | `CONFIG_INVALID` | #25 | S7 |
| 1 | 阶段一 VALID ∧ 存在 `§8.9` 可验证撤销证据 | `REVOKED` | #24 | S8 |
| 2 | 阶段一 VALID ∧ `BUSINESS_INTEGRITY_OK ∈ {false, UNKNOWN}` | `BUSINESS_INVALID` | #23 | S7 |
| 3 | 阶段一 VALID ∧ 业务完整性 OK ∧ 存在 operation 级不可区分证据 | `OPERATION_UNKNOWN` | #22 | S6 |
| 4 | 阶段一 VALID ∧ 业务完整性 OK ∧ 结果层全 RESOLVED ∧ 无撤销 | `FULLY_RESOLVED` | #21 | S2 |
| 5 | 其余（含无法可靠分类、必要检查未完成） | `UNCLASSIFIED` | #25 | S7 |

**互斥与完备证明**：求值顺序为短路，任一输入在**唯一**一步命中；六值两两不同且覆盖全部输入组合；#25 的 `∈{CONFIG_INVALID, UNCLASSIFIED}` 显式排除 #21–#24。`BUSINESS_INTEGRITY_OK=false` 在第 2 步命中 `BUSINESS_INVALID`，**不可能**到达第 3 步 `OPERATION_UNKNOWN`——业务存储完整性失败（含 BEJ 失败、IS 冲突、ES/ECLS 损坏）**绝不**转成 S6。

**UNKNOWN 处理**：阶段一非 VALID（`false`/`UNKNOWN`）一律第 0 步短路为 `CONFIG_INVALID`，**不**进入第 1 步（即“疑似撤销 + 配置层 UNKNOWN”不会进 S8）；三值业务/结果量的 `UNKNOWN` 按对应未定分支处理，不得当作 `true`。

#### 8.5.3 分层判定输入

- **`CONFIG_LAYER_OK`**：阶段一 §8.5.1 七步；Witness 计数仅前缀内单调（§6.3），不视为整机回滚已检测；撤销判定交由 §8.9，**不**由本量单独得出 S8。
- **`BUSINESS_INTEGRITY_OK`**：BEJ `verify_integrity()` 全过（S32）；IS 与 signed BEJ 一致（S26/S27）；ES/ECLS 对账无缺行/缺字段/冲突（S31/S34），缺行 H1′ fail closed。
- **`EXECUTION_RESOLVED`**：不存在“有 INTENT 但无可信 RESULT/外部证据”的 operation；外部证据缺失 → 未解决。

### 8.6 初始、终态与重启重建（H5-C 顺序闭合）

- **初始状态**：S1；**终态**：当前 activation 生命周期内 S8 为 terminal，只能经 #26 进入新生命周期。

**重启恢复重建顺序**（与 §8.5 两阶段完全一致）：

1. **阶段一**：Trust Root Bootstrap/更新链验证（§11.4/§11.5）→ 成功后 `CCJ` 全量扫描与 §8.5.1 七步验证；任一失败/UNKNOWN → `CONFIG_LAYER_OK ∈{false,UNKNOWN}` → 第 0 步 `CONFIG_INVALID` → **S7**（#25）。**此时不得因“疑似撤销”转入 S8，也不得宣称撤销未发生。**
2. **阶段二第 1 步**：阶段一 VALID 后，检查是否存在 §8.9 可验证撤销证据（决定者签名 + 引用已验证 COMMIT + epoch 无冲突 + Writer 帧签名）；有 → `REVOKED` → **S8**（#24，最高优先）；无 COMMIT → S1；有 COMMIT 无撤销 → 继续。
3. 有 COMMIT 无有效 type 3 → S3；有且绑定全过 → S4（仅为恢复展示）。
4. 业务存储完整性判定（§8.5.3）：失败/UNKNOWN → `BUSINESS_INVALID` → **留 S7**（#23），**不得转 S6**。
5. 结果层判定：operation 级不可区分 → `OPERATION_UNKNOWN` → **S6**（#22）；`UNKNOWN` → `UNCLASSIFIED` → S7；全 true → 继续。
6. 三层全过 ∧ 无撤销 → `FULLY_RESOLVED` → **S2**（#21），再经 S3→S4→S5 逐级准入。
7. **撤销优先的正确含义**：仅表示“阶段一 VALID 前提下，**已验证**撤销证据优先于其他分类”，**不是**“任何疑似撤销无条件进 S8”。阶段一（第 1 步）→ 撤销检查（第 2 步）的顺序保证了撤销证据的验证前置条件不可绕过。
8. 任一步无法可靠重建 → fail closed S7（#25）。

- **禁止项**：S6 不自动 redispatch；S7 不被普通请求绕过；S8 仅限已验证撤销；`EXECUTION_READY` 仅准入态；`P6-B2`/`P6-C` 保持 `NOT_ESTABLISHED`。

### 8.7 撤销证据优先级与验证语义（R3.2.8 继承，物理实现见 §8.9）
> 本节 R3.2.8 §8.7.1–§8.7.3 完整继承；撤销的**物理帧/Schema/签名/epoch**（H5-B2）由 §8.9 新增。本轮只在 §8.5/§8.6 把撤销验证显式纳入“阶段一证据资格”前置。

#### 8.7.1 两类撤销证据方案比较
| 维度 | 方案 A：撤销证据须位于完整有效 CCJ 前缀内（**主方案**） | 方案 B：独立认证撤销通道/外部锚点（候选，未实现） |
|---|---|---|
| 信任根 | Trust Root（决定者/激活主体密钥表），撤销记录在 CCJ 内 | 独立撤销主体/外部锚点（新增信任域） |
| 证据认证 | 决定者签名 + CCJ 帧签名 + 摘要链 + 前缀内 sequence 连续 + 绑定 activation 三元组 + epoch 单调（§8.9） | 独立通道签名 + 部署绑定 + 单调 epoch；须防旧响应重放 |
| 回滚风险 | 整机回滚到撤销前快照 → 撤销记录从当前前缀消失 → `REVOKED=false`（本机无法检测，D-P3 `NOT_ESTABLISHED`） | 锚点独立且不可回滚可检出；与 CCJ 同信任域则无效（S37） |
| CCJ 损坏时可用性 | CCJ 不完整 → 无法验证撤销 → 留 S7，**不**声称撤销生效/未生效 | 可在 CCJ 损坏时独立给出撤销 → S8（候选，未实现） |
| 部署依赖 | 仅 CCJ + Trust Root（均 `ARCH`/`TODO`） | 新增在线撤销服务/外部锚（`DEPLOY-UNKNOWN`/`TODO`） |
| 复杂度 | 低（复用 §6/§7 签名与 §8.5.1 扫描） | 高（跨信任域、单调、重放、可用性） |

**裁决**：主方案 = A（依据 S38/S39/S42，无独立撤销通道/外部锚/Trust Root 实现）；方案 B 为 `DESIGN_CANDIDATE`/`TODO`/`DEPLOY-UNKNOWN`，不激活。不得用 `coordinator.py` budget lease 撤销（S40）充当 activation 撤销实现。

#### 8.7.2 六个必答问题（继承）
1. **配置层失败时能否独立验证撤销？** 主方案 A 下不能：撤销须在完整、连续、通过全量扫描的 CCJ 前缀内；阶段一非 VALID → `REVOKED=false` → 留 S7（#25）。
2. **撤销是否必须来自完整 CCJ？** 主方案 A 下是，这是“可独立验证”的定义性前提；方案 B 未实现。
3. **CCJ 损坏但存在“可验证撤销”是否进 S8？** 主方案 A 下该前提自相矛盾，故不允许，留 S7；未来启用方案 B 才可能 S8。
4. **如何防伪造/截断/重放/旧快照恢复撤销？** 撤销须满足决定者签名（§8.9.3）+ CCJ 帧签名（§6.5）+ 摘要链与前序 `record_digest` 连续（§5.1）+ 绑定 `activation_id`/`config_version`/`activation_sequence`（§8.9.2）+ `revocation_epoch` 单调（§8.9.4）；不满足 → 不可验证 → `REVOKED=false`。**整机回滚使撤销记录从当前前缀消失，本机得 `REVOKED=false`，可能重新接受旧授权——这是 D-P3 的组成部分，本规范不声称已解决。**
5. **撤销不可验证时是否留 S7？** 是；既不宣称撤销生效（不进 S8），也不把“未检出撤销”当“未撤销”放行；统一 fail closed S7。
6. **撤销优先的含义？** 仅表示阶段一 VALID 前提下，已验证撤销优先于其他分类（§8.5.2 步 1 短路），**不是**任何疑似撤销无条件进 S8。

#### 8.7.3 撤销语义统一点
- §8.3/§8.4/§8.5/§8.6/§8.8/§10/§11/§12/§13 全部使用同一语义：**仅阶段一 VALID ∧ §8.9 可验证撤销触发 S8；疑似/不可验证撤销留 S7；S8 最高优先但限于已验证撤销**。
- 固定基线 `S40`（budget lease REVOKED）与本协议 S8 严格区分，不得混用。

### 8.8 十向量真值表（H5-C 验收；仅设计层，不运行代码）

输入：`P` = 阶段一 `CONFIG_LAYER_*`（`VALID`/`INVALID`/`UNKNOWN`）；`R` = 存在 §8.9 可验证撤销证据；`B` = `BUSINESS_INTEGRITY_OK`；`E` = `EXECUTION_RESOLVED`。按 §8.5.2 顺序求值。

| 向量 | 输入证据 | 可验证性 | `CONFIG_LAYER_*` | `RECOVERY_CLASS` | 最终状态 | 允许副作用 |
|---|---|---|---|---|---|---|
| 1 | CCJ 完整，有效撤销记录，业务层损坏 | 阶段一全过；撤销决定签名 + 引用 COMMIT 验签通过；业务 BEJ 完整性失败 | `VALID` | `REVOKED`（步 1） | **S8** | 否（拒绝） |
| 2 | CCJ 完整，无撤销，业务层损坏 | 无撤销帧；BEJ 完整性失败 | `VALID` | `BUSINESS_INVALID`（步 2） | **S7** | 否 |
| 3 | CCJ 损坏，疑似存在撤销记录 | 配置层损坏 ⇒ 撤销帧签名/摘要链不可验证 | `INVALID` | `CONFIG_INVALID`（步 0） | **S7** | 否 |
| 4 | Trust Root 无法验证，CCJ 存在撤销帧 | Trust Root 验签失败 ⇒ 依赖其的撤销帧视为 UNKNOWN | `UNKNOWN` | `CONFIG_INVALID`（步 0） | **S7** | 否 |
| 5 | Trust Root 有效，撤销签名无效 | Trust Root 有效；撤销帧 `decision_signature` 验签失败 ⇒ 该帧损坏 ⇒ 配置层不通过 | `INVALID` | `CONFIG_INVALID`（步 0） | **S7** | 否 |
| 6 | 配置层有效，业务层有效，INTENT 无可信 RESULT | 三层验证通过；operation 级结果不可区分 | `VALID` | `OPERATION_UNKNOWN`（步 3） | **S6** | 否（禁 redispatch） |
| 7 | 配置层、业务层、operation 全部通过 | 全过，无撤销 | `VALID` | `FULLY_RESOLVED`（步 4） | **S2** | 仅经门控后准入 |
| 8 | 配置层 UNKNOWN，operation 也 UNKNOWN | 配置层先短路；不看结果层 | `UNKNOWN` | `CONFIG_INVALID`（步 0） | **S7** | 否 |
| 9 | 撤销记录引用不存在的 COMMIT | 阶段一引用验证失败 ⇒ 撤销证据不可验证 | `INVALID` | `CONFIG_INVALID`（步 0） | **S7** | 否 |
| 10 | 同一 activation 冲突的多个撤销决定 | epoch 相同内容不同 / 分叉 ⇒ 配置层冲突 | `INVALID` | `CONFIG_INVALID`（步 0） | **S7** | 否（不择一） |

> **每向量唯一分类、唯一 target**：10 个向量各命中唯一步、产生唯一 `RECOVERY_CLASS`、落到唯一状态。向量 3/4/5/9/10 均因阶段一非 VALID 落在步 0，**不得**因“疑似撤销”进 S8——这是 H5-C 的核心修复。向量 1 是唯一“撤销 + 业务损坏 → S8”路径，因为只有它满足阶段一 VALID 且撤销已验证。

### 8.9 Activation Revocation Evidence 物理证据协议（H5-B2 核心，`ARCH`/`TODO`/`DEPLOY-UNKNOWN`）

> **源码边界**：`305a7d6` 中无 activation 撤销物理实现（S42）；`coordinator.py` 的 `revoke_lease`（S40）是 budget lease 撤销，不同对象。本节全部为 `ARCH` 设计，实现 `TODO`，生产 `DEPLOY-UNKNOWN`。

#### 8.9.1 独立物理帧类型
- **新增 `ACTIVATION_REVOCATION` 独立帧类型**（建议 type 4；既有 COMMIT/WITNESS_ACK/SERVING_ADMITTED 的 type 编号沿用 R3.2.4 §4.2 定义，本轮不改）。**不**在 COMMIT 的 decision enum 中塞入 REVOKE——撤销是独立生命周期事件，需独立签名主体、epoch 与恢复规则，混用会破坏 §7 的 `decision ∈ {ACTIVATE, REJECT}` 语义。
- 帧头沿用 CCJ 通用布局：`magic/version/type/header_length/record_length/sequence/previous_record_digest/payload_length` + payload(`ActivationRevocation` 对象) + `payload_digest` + `commit_marker` + `record_digest` + `frame_signature`；`record_length = 193 + payload_length`（§5.1）。
- 版本：帧 `version` 与 `ActivationRevocation.revocation_version` 分离；本规范定义 `revocation_version = 1`。

#### 8.9.2 `ActivationRevocation` 对象 Schema（18 字段）

| # | 字段 | 类别 | 编码 | 是否进 `rv_unsigned_bytes` | 约束 / 签名覆盖 |
|---|---|---|---|---|---|
| 1 | `revocation_version` | unsigned | uint8 | 是 | 固定 `1` |
| 2 | `revocation_id` | unsigned | opaque UTF-8，长度前缀 uint16 BE | 是 | 1–128 字节，全局唯一 |
| 3 | `deployment_id` | unsigned | opaque UTF-8，长度前缀 uint16 BE | 是 | 1–128 字节，绑定部署，防跨 deployment |
| 4 | `activation_id` | unsigned | opaque UTF-8，长度前缀 uint16 BE | 是 | 1–128 字节，指向被撤销的 activation |
| 5 | `activation_sequence` | unsigned | uint64 BE | 是 | 与原始 COMMIT 相等 |
| 6 | `config_version` | unsigned | uint64 BE | 是 | 与原始 COMMIT 相等 |
| 7 | `commit_record_digest` | unsigned | raw32 | 是 | 唯一命中已验证 COMMIT 的 `record_digest` |
| 8 | `joint_decision_digest` | unsigned | raw32 | 是 | 等于被撤销 COMMIT 的派生摘要（§7.3） |
| 9 | `revocation_epoch` | unsigned | uint64 BE | 是 | **per activation** 单调；防重放/冲突 |
| 10 | `revocation_reason_code` | unsigned | uint8 enum | 是 | 1=KEY_COMPROMISE / 2=SUPERSEDED / 3=POLICY / 4=OPERATOR；其他 fail closed |
| 11 | `revocation_scope` | unsigned | uint8 enum | 是 | 1=PER_ACTIVATION / 2=ALL_FUTURE（该 actor）；其他 fail closed |
| 12 | `issuance_seq` | unsigned | uint64 BE | 是 | 单调序号，**替代不可信时钟**的 `issued_at` |
| 13 | `decider_id` | unsigned | opaque UTF-8，长度前缀 uint16 BE | 是 | 1–128 字节，须与信任根记录一致 |
| 14 | `decider_key_id` | unsigned | opaque UTF-8，长度前缀 uint16 BE | 是 | 查 `decider_keys`，用途 `activation_revocation` |
| 15 | `decision_signature` | 签名 | Ed25519 64 raw | 否 | §8.9.3 决定者签名 |
| 16 | `activation_subject_id` | unsigned（可选） | opaque UTF-8，长度前缀 uint16 BE | 是（若存在） | **OPTIONAL，本轮不启用**（理由见 §8.9.3） |
| 17 | `activation_subject_key_id` | unsigned（可选） | opaque UTF-8，长度前缀 uint16 BE | 是（若存在） | OPTIONAL，本轮不启用 |
| 18 | `activation_subject_signature` | 签名（可选） | Ed25519 64 raw | 否 | OPTIONAL，本轮不启用 |

- **字段取舍说明**：`issued_at` 用 `issuance_seq`（字段 12）替代——wall-clock 在本威胁模型下不可信（管理员可调时），单调序号提供确定性排序；若部署需要时间戳，可作为**非签名元数据**另存，不进 `rv_unsigned_bytes`。`activation_subject_*`（16–18）评估后设为 OPTIONAL 且本轮不启用（§8.9.3）。
- **编码纪律**：字段 1–14 必填且非空；opaque 值 UTF-8 无 NUL、1–128 字节；uint8=1、uint64=8、digest=32、签名=64；未知字段/超长/空值 → `REVOCATION_FIELD_INVALID` fail closed。
- **canonical 定义**：
```
rv_unsigned_bytes = concat(tag(u8,i)||len(u32be)||value(field_i) for i in 1..14)
                    [|| tag(u8,16)||len(u32be)||value(field_16) || tag(u8,17)||len(u32be)||value(field_17)  # 仅 OPTIONAL 启用时]
```

#### 8.9.3 三类签名模型

1. **Decider 撤销授权签名（必需）**：
```
decision_signature = Ed25519(decider_sk, DOMAIN_ACTIVATION_REVOCATION || rv_unsigned_bytes)
```
验签路径：`decider_key_id → decider_keys 精确查表 → key_purpose ∈ {"activation_revocation"} ∧ 未撤销 ∧ 有效期内 → decider_id 相等 → 验签`；主体身份来自验签成功的信任根映射，不从 `decider_id` 未认证声明推断（S35）。

2. **Activation Subject 确认签名（OPTIONAL，本轮不启用）**：
```
subject_confirm_msg = rv_unsigned_bytes || tag(u8,15)||len(u32be,64)||decision_signature
activation_subject_signature = Ed25519(subject_sk, DOMAIN_SIGNATURE || subject_confirm_msg)
```
**单方撤销理由**：撤销是安全响应，若需被撤销方（可能已失陷）同意，则失陷主体可阻断撤销，违反安全目标。**权限边界**：仅 `decider_keys` 中用途为 `activation_revocation` 的密钥可签；**滥用风险**：Decider 密钥失陷可单方恶意撤销（DoS），缓解手段为 Trust Root 密钥管理、审计留痕、`revocation_epoch` 单调、双人授权（TODO）。OPTIONAL 字段保留以便未来启用双向确认，本轮不启用时其缺失不构成验证失败。

3. **Writer 外层帧签名（必需）**：`frame_signature = Ed25519(writer_sk, DOMAIN_SIGNATURE || frame_body_without_signature)`，与 §6.5 一致；Writer 只原样嵌入对象已签名部分，外层镜像须与内层逐字节相等。**Writer 签名不替代 Decider 签名**。

**验签顺序**：公共帧结构/摘要链 → Writer 帧签名 → Decider 撤销签名 → 引用检查（§8.9.5）→ epoch 裁决（§8.9.4）→（OPTIONAL）主体确认 → 全部通过才认定为“可验证撤销证据”。

#### 8.9.4 `revocation_epoch` 与冲突裁决
- **作用域**：**per activation**（绑定 `activation_id` + `deployment_id`），非全局；由 Decider 分配，单调递增。
- **并发防分叉**：CCJ 单 Writer 全局 sequence 串行化 append；同 epoch 相同内容（`revocation_id`/`commit_record_digest`/字段 1–14 全等）→ `DUPLICATE_REVOCATION` 幂等忽略；同 epoch 不同内容 → `REVOCATION_EPOCH_CONFLICT` → fail closed S7，**不择一**。
- **更高 epoch**：同一 activation 允许更高 epoch 的新撤销（如扩大 `revocation_scope`）；低 epoch 记录仍保留（append-only），恢复取**最高有效 epoch**。
- **旧帧重放**：`sequence` 单调 + `previous_record_digest` 链 + `commit_record_digest` 绑定 + epoch 单调联合检测；epoch 低于当前最高有效 epoch 的帧按历史记录处理，不得重新触发 S8。
- **重新激活**：撤销后允许，但必须新 `activation_id` + 新 `activation_sequence` + 新 JointDecision/COMMIT（#26 `NEW_ACTIVATION_LIFECYCLE`），**不得**复用旧授权或旧 epoch。
- **防回滚边界**：epoch 单调仅在**当前 CCJ 前缀内**成立；整机快照回滚到撤销前前缀会使撤销帧消失 → `REVOKED=false`，本机无法检测 → `D-P3 = NOT_ESTABLISHED`，**不得**仅凭 epoch 字段声称防回滚。

#### 8.9.5 CCJ 写入与恢复
- **append 权**：单一物理 Writer；全局 `sequence = tail.sequence + 1` 在临界区内分配。
- **多决定排队**：Writer 按接收顺序串行 append；epoch 由 Decider 分配，Writer 检查同 activation 单调；冲突帧 fail closed，不 append。
- **Writer 崩溃窗口**：append 前（无帧）→ 重走；写入中（`TAIL_PARTIAL`）→ S7，不做部分解释；flush 后读回校验前（可能完整帧但未确认）→ 恢复扫描验证前不作为证据；读回校验后（完整帧）→ 正常参与恢复。
- **尾部残缺 vs 中间损坏**：严格切帧；中间损坏 fail closed S7；尾部残缺 `TAIL_PARTIAL` → S7（§5.1）。
- **引用验证**：`commit_record_digest` 必须命中当前前缀内**已验证** COMMIT；`deployment_id` 与 Trust Root 相等（防跨 deployment）；`activation_id`/`activation_sequence`/`config_version`/`joint_decision_digest` 与被引用 COMMIT 相等（防跨 activation）；COMMIT 不存在/签名无效/引用分叉 → fail closed。
- **进入 S8 条件**：撤销帧**完整写入并通过 §8.5.1 阶段一验证 + §8.9.3 验签 + §8.9.5 引用验证**后，才允许 `REVOKED` → S8。
- **约束**：`commit_marker` **不**具原子持久化保证（D-P0-P = `NOT_ESTABLISHED`）。

#### 8.9.6 与 Trust Root 的关系（key purpose 独立定义）
| key purpose | 用途 | 表 | 注册/撤销/更新 |
|---|---|---|---|
| `ACTIVATION_DECIDER` → `"activation_revocation"` | 验撤销决定签名（§8.9.3） | `decider_keys`（用途枚举含 `activation_revocation`，与 JointDecision 的 `"decision"` 区分） | 由 Trust Root 更新链（§11.5）管理 |
| `ACTIVATION_SUBJECT` → `"activation_confirmation"` | 撤销/激活主体确认（本轮撤销不启用） | `actor_keys` | 同上 |
| `CCJ_WRITER` → `"writer_frame"` | 验帧签名 | `writer_keys` | 同上 |
- **key_id 唯一**：每类 key_id 在对应表内全局唯一；`key_purpose` 跨角色不复用（安装校验）。
- **同公钥兼任多角色**：域分离常量不同（`DOMAIN_JOINT_DECISION` / `DOMAIN_ACTIVATION_REVOCATION` / `DOMAIN_SIGNATURE`），跨协议签名重放被阻断，故兼任在密码学上不导致伪造；但**建议分密钥**以便审计与最小权限，兼任须在 Trust Root 中显式列出多用途并标注风险。

#### 8.9.7 与现有源码的关系
- `305a7d6` 全树 0 命中（S42）：activation 撤销帧、Trust Root 更新链、三类 key purpose 均无实现 → 全部 `ARCH`/`TODO`/`DEPLOY-UNKNOWN`。
- `coordinator.py` 的 `revoke_lease`（S40）与 `adapter.py:449-452` 的缓存 receipt 处理**不是** activation 撤销：前者是 budget lease epoch 层，后者有意不拒绝 REVOKED 缓存 receipt。两者不得作为 §8.9 的源码实现证据。

---

## 9. P1–P6 / D-P0–D-P4 性质状态表（H5-C/H5-B2/TR-B 边界同步）

### 9.1 安全性质（P1–P6，固定项不变）
| 性质 | 定义 | 证据 | 最终状态 |
|---|---|---|---|
| P1 | 已提交版本不可回退 | `ARCH`/`SRC`；Writer fencing `DEPLOY-UNKNOWN` | D-P0-L 内 `ESTABLISHED_UNDER_ASSUMPTIONS`；D-P1+ `NOT_ESTABLISHED` |
| P2 | 实际配置绑定共同决定 | `ARCH`（§7） | `ESTABLISHED_UNDER_ASSUMPTIONS` |
| P3 | 原始强实时双端 ACTIVE | `ARCH` | `NOT_ESTABLISHED` |
| P3′ | 租约内有界陈旧性 | `ARCH` | `DESIGN_CANDIDATE` |
| P4 | 激活决定不可重放 | `ARCH`；前缀内计数（§6.3）+ 双签（§7）+ 撤销 epoch（§8.9.4，仅前缀内） | 前缀内 `ESTABLISHED_UNDER_ASSUMPTIONS`；**整机回滚 `NOT_ESTABLISHED`** |
| P5 | 未知密钥/版本 fail closed | `ARCH`/`SRC`；Bootstrap 未知 `algorithm_suite`/旧 version 拒绝（§11.4） | 协议层 `ESTABLISHED_UNDER_ASSUMPTIONS`；实现 `TODO` |
| P6-A | 本地 `(operation_id, phase)` 幂等 | `SRC` S26/S27 | `ESTABLISHED_UNDER_ASSUMPTIONS` |
| P6-B1 | `BEJ` replay 不 dispatch | `SRC` S33 | `ESTABLISHED_UNDER_ASSUMPTIONS` |
| P6-B2 | `OUTCOME_UNKNOWN` 不自动 redispatch | `SRC` S23/S29 反证 | **`NOT_ESTABLISHED`（固定前提）** |
| P6-B3 | 有可信未执行证据后受控执行 | `DEPLOY-UNKNOWN`/`TODO` | `NOT_ESTABLISHED` |
| P6-C | 外部副作用 exactly-once | `DEPLOY-UNKNOWN` | **`NOT_ESTABLISHED`** |
| P6-D | Receipt 与本地 `BEJ` 记录一致 | `SRC` S34（限本地） | `ESTABLISHED_UNDER_ASSUMPTIONS` |

### 9.2 D-P0 / D-P3 / Trust Root 防回滚分层（收紧，不上调）
| 层 | 编号 | 场景 | 保证 | 前提 | 等级 |
|---|---|---|---|---|---|
| 逻辑 | D-P0-L | 进程崩溃（OS/SQLite 正常） | 未提交事务按正常回滚不可见；已 COMMIT 可见；内存态丢失 | OS 运行、SQLite 恢复、DB 健康 | `ESTABLISHED_UNDER_ASSUMPTIONS`（逻辑推论，**非系统能力**） |
| 逻辑 | D-P0-L-ECLS | 进程崩溃 + 同库事务 | ES 行与 ECLS 状态/游标同提交或同回滚（S21/S22） | 同 con 同事务 | `ESTABLISHED_UNDER_ASSUMPTIONS` |
| 物理 | D-P0-P | CCJ 已 flush 完整帧可读（含撤销帧） | 仅当 append+flush+读回已实现且存储履行 flush 契约 | CCJ 未实现；flush/FUA 未验证 | `NOT_ESTABLISHED`/`TODO` |
| 物理 | D-P0-P-SQLITE | 已提交 SQLite 数据安全 | `synchronous=FULL`/WAL（S36）表明意图，物理依赖 OS/FS | 未实测 | `UNKNOWN` |
| 回滚 | **D-P3** | 快照/管理员回滚 | 本机无保证；前缀内计数/epoch 只检当前前缀冲突；独立高水位/锚未实现 | 缺外部可信单调源（S37/S38/S39/S42） | **`NOT_ESTABLISHED`（固定）** |
| 见证 | D-P4 | 见证失效/冲突/回滚 | 见证可信且前缀内单调时可检前缀内冲突 | 见证失陷/分区/整机回滚 | `DEPLOY-UNKNOWN`/`NOT_ESTABLISHED` |
| 物理 | D-P1 | OS 崩溃 | 预期已 flush 内容保留（未实测） | 目录项/WAL 物理 | `UNKNOWN` |
| 物理 | D-P2 | 突然断电 | 无实测保证 | 掉电持久 | `NOT_ESTABLISHED` |
| 信任根 | **TR-ROLL** | Trust Root/锚版本回滚 | 进程内版本单调可维护；重启后依赖持久化（未实测）；整机回滚无外部单调源 | 无独立外部信任域（S39） | 进程内 `ESTABLISHED_UNDER_ASSUMPTIONS`；重启后 `UNKNOWN`；整机回滚 **`NOT_ESTABLISHED`** |

### 9.3 证据等级术语一致性（继承）
`ESTABLISHED` 仅固定源码；`ESTABLISHED_UNDER_ASSUMPTIONS` 为明确假设下逻辑推论（非系统能力）；`DESIGN_CANDIDATE` 未建立；`NOT_ESTABLISHED` 未建立/反证/未实现；`UNKNOWN` 缺证据；`TODO` 未实现；`DEPLOY-UNKNOWN` 生产/外部未验证。禁止把 `ESTABLISHED_UNDER_ASSUMPTIONS` 简写为 `ESTABLISHED`，禁止把 `ARCH` 写成 `SRC`，禁止把 `TEST` 写成 `TEST-RUN`。

### 9.4 不得推导清单（更新）
- `BEJ RESULT` 签名有效 ⇏ 外部执行真实；`CCJ` Commit Point ⇏ 服务准入 ⇏ 首副作用成立；
- 计数签名有效 ⇏ 日志新鲜性；前缀内单调 ⇏ 整机未回滚；WITNESS_ACK 存在 ⇏ D-P3 已防御；
- 业务存储完整性失败 ⇏ operation 结果不确定；疑似/不可验证撤销 ⇏ S8；budget lease REVOKED（S40）⇏ activation 撤销（S8）；**阶段一非 VALID + 疑似撤销 ⇏ S8（H5-C）**；
- **撤销 epoch 单调 ⇏ 整机防回滚（§8.9.4）**；**撤销决定签名有效 ⇏ 撤销帧在当前前缀内完整（须阶段一验证）**；
- Trust Root 声明的 `root_key_digest` ⇏ Trust Root 自身可信（须外部 Bootstrap 锚，§11.4）；**只有锚摘要 ⇏ 可验签（须真实公钥，§11.4）**；**`current_trust_root_digest` 变化 ⇏ 初始锚变化（二者分离，§11.4.2）**；**旧根签新根 ⇏ 旧根泄露时安全恢复（§11.5.3）**；本地版本单调 ⇏ 整机回滚可检测；Bootstrap 定义 ⇏ 已实现（S42）；
- `ARCH` 设计 ⇏ `SRC` 实现；`TEST` 断言存在 ⇏ `TEST-RUN`；D-P0-L 逻辑推论 ⇏ 系统已具备持久化能力。

---

## 10. 域分离常量表（H6 继承 + 本轮新增两个）

### 10.1 精确字节（脚本逐字节复算）
| 常量 | ASCII 可见表示（含末尾 NUL） | 十六进制（空格分隔） | 字节数 | 使用位置 | 版本规则 |
|---|---|---|---|---|---|
| `DOMAIN_PAYLOAD` | `IAM2-PAYLOAD-v1\0` | `49 41 4D 32 2D 50 41 59 4C 4F 41 44 2D 76 31 00` | 16 | `payload_digest` | v1 固定 |
| `DOMAIN_RECORD` | `IAM2-RECORD-v1\0` | `49 41 4D 32 2D 52 45 43 4F 52 44 2D 76 31 00` | 15 | `record_digest` | v1 固定 |
| `DOMAIN_SIGNATURE` | `IAM2-SIG-v1\0` | `49 41 4D 32 2D 53 49 47 2D 76 31 00` | 12 | 帧签名、激活确认、主体确认 | v1 固定 |
| `DOMAIN_WITNESS_RECEIPT` | `IAM2-WITNESS-RECEIPT-v1\0` | `49 41 4D 32 2D 57 49 54 4E 45 53 53 2D 52 45 43 45 49 50 54 2D 76 31 00` | 24 | Witness Receipt 内层签名 | v1 固定 |
| `DOMAIN_JOINT_DECISION` | `IAM2-JOINT-DECISION-v1\0` | `49 41 4D 32 2D 4A 4F 49 4E 54 2D 44 45 43 49 53 49 4F 4E 2D 76 31 00` | 23 | JD 摘要与决定者签名 | v1 固定 |
| `DOMAIN_TRUST_ROOT` | `IAM2-TRUST-ROOT-v1\0` | `49 41 4D 32 2D 54 52 55 53 54 2D 52 4F 4F 54 2D 76 31 00` | 19 | TR 摘要/签名、锚中公钥摘要（§11.4） | v1 固定 |
| **`DOMAIN_ACTIVATION_REVOCATION`**（本轮新增，`ARCH`/`TODO`） | `IAM2-ACTIVATION-REVOCATION-v1\0` | `49 41 4D 32 2D 41 43 54 49 56 41 54 49 4F 4E 2D 52 45 56 4F 43 41 54 49 4F 4E 2D 76 31 00` | **30** | `decision_signature`（§8.9.3） | v1 固定；升级需新常量 |
| **`DOMAIN_TRUST_ROOT_UPDATE`**（本轮新增，`ARCH`/`TODO`） | `IAM2-TRUST-ROOT-UPDATE-v1\0` | `49 41 4D 32 2D 54 52 55 53 54 2D 52 4F 4F 54 2D 55 50 44 41 54 45 2D 76 31 00` | **26** | `update_signature`（§11.5.2） | v1 固定；升级需新常量 |

### 10.2 拼接与终止规则（继承）
1. 每常量为纯 ASCII 可见字符 + 单个 `0x00`；禁止 UTF-8 可变长、隐式编码、省略/重复 NUL；
2. 常量作为对应哈希/签名输入第一段直接前置拼接，不加额外长度前缀；
3. 八个常量两两不同且无前缀包含关系（16/15/12/24/23/19/30/26）；
4. 版本升级定义新字节（v2），旧常量继续验旧对象，不“原地改字节”；
5. 验签输入不得把摘要当 payload（S35）；签名验证一律重建原始 canonical bytes；
6. 方案 A/B 若启用需新增 `DOMAIN_WITNESS_HIGH_WATER`/`DOMAIN_ANCHOR_*`，当前未定义未激活（`TODO`）；本轮两个新常量虽定义字节，但撤销/更新链实现为 `TODO`/`DEPLOY-UNKNOWN`（S42），不声称已部署。

---

## 11. Schema 与字段计数（Trust Root Bootstrap & Update Chain 闭合）

### 11.1 完整 Trust Root 顶层 Schema（R3.2.8 成果，继承）
顶层 15 字段：`schema`、`deployment_id`、`root_key_digest`、`root_cert_digest`、`min_base`、`algorithm_suite`、`witness_identity`、`decider_keys`、`actor_keys`、`writer_key_id`、`writer_keys`、`witness_keys`、`external_witness_map`、`trust_root_version`、`trust_root_signature`。
- `trust_root_bytes = canonical_json_bytes(顶层字段 1–14)`（S35）；`trust_root_signature`（字段 15）覆盖 1–14，**不进入** `trust_root_bytes`（避免自引用）。
- 6 种嵌套记录：`DeciderKeyRecord`(7)、`ActorKeyRecord`(7)、`WriterKeyRecord`(7)、`WitnessKeyRecord`(6)、`WitnessIdentityRecord`(6)、`ExternalWitnessMapEntry`(1)。
- 密钥记录通用约束：`key_purpose` 固定且跨表不复用（决定者 `"decision"`/`"activation_revocation"`、激活主体 `"activation_confirmation"`、Writer `"writer_frame"`、Witness `"witness_receipt"`）；`revoked==true` 或 epoch ≥ `revocation_epoch` → 拒绝；`not_before ≤ t ≤ expiry`；四类解析路径独立不回退。
- 映射约束：`external_witness_map` 单射且值命中 `witness_identity`；`witness_keys` 全局唯一；`writer_key_id` 命中 `writer_keys` 且用途正确；`root_key_digest`/`root_cert_digest` 至少其一非空（两者并存优先前者）。
- 全部表 `ARCH`，实现 `TODO`/`DEPLOY-UNKNOWN`（S38/S39/S42）。

### 11.2 字段计数（可逐项复算；本轮更新）
**计数约定**：schema 定义层字段数，每个定义对象/记录类型计一次，不乘部署实例数；嵌套记录单列 L3；外部 Bootstrap 配置单列 L0。

| 层 | 对象 | 字段数 | 明细 |
|---|---|---|---|
| L1 | E1 Trust Root | 15 | §11.1 顶层 #1–#15 |
| L1 | E2 Activation State | 13 | activation_id, activation_sequence, config_version, epoch, sequence, 三摘要, decided_by, key_id, not_before, expiry, revocation_epoch |
| L1 | E3 Commit/Witness | 8 | commit_record_digest, commit_state, external_witness_id, witness_counter(镜像), witness_receipt, confirmed_record_digest, joint_decision, durability_level |
| L1 | E4* 事件 payload | 6 | activation_id, activation_sequence, config_version, commit_record_digest, joint_decision_digest, event_reason |
| **L1 小计** | | **42** | 15+13+8+6 |
| L2 | JointDecision | 16 | unsigned 14 + 签名 2（§7.2） |
| L2 | WitnessReceipt | 12 | unsigned 11 + 签名 1（§6.2） |
| L2 | **ActivationRevocation**（本轮新增） | **18** | unsigned 14（#1–14）+ 签名 1（#15）+ OPTIONAL 3（#16–18）（§8.9.2） |
| L2 | **TrustRootUpdate**（本轮新增） | **13** | §11.5.1 |
| **L2 小计** | | **59** | 16+12+18+13 |
| L3 | DeciderKeyRecord | 7 | §11.1 |
| L3 | ActorKeyRecord | 7 | §11.1 |
| L3 | WriterKeyRecord | 7 | §11.1 |
| L3 | WitnessKeyRecord | 6 | §11.1 |
| L3 | WitnessIdentityRecord | 6 | §11.1 |
| L3 | ExternalWitnessMapEntry | 1 | §11.1 |
| **L3 小计** | | **34** | 7+7+7+6+6+1 |
| **协议对象总计（L1+L2+L3）** | | **135** | 42+59+34 |
| **L0 外部 Bootstrap 配置** | `BOOTSTRAP_ANCHOR` | **8** | §11.4.1（本轮 7→8：`root_public_key` 改 MUST + 新增 `bootstrap_epoch`） |
| **全 Schema 字段总数（含 L0）** | | **143** | 135+8 |

**与 R3.2.8 的 111 对比（说明差异，不为维持旧数字省略字段）**：
- R3.2.8：L1 42 + L2 28 + L3 34 = 104（Trust Root 对象相关）+ L0 7 = 111。
- 本轮：新增 `ActivationRevocation` 18（`L2`）+ `TrustRootUpdate` 13（`L2`）+ `BOOTSTRAP_ANCHOR` 从 7→8（新增 `bootstrap_epoch` 用于锚版本单调）= +32；协议对象总计 104→**135**，全 Schema 111→**143**。
- 必要性：`ActivationRevocation` 为 H5-B2 要求的唯一可验签撤销物理证据；`TrustRootUpdate` 为 TR-B 要求的可从锚独立验证的更新链对象；`bootstrap_epoch` 提供锚自身进程内版本单调（整机回滚仍 `NOT_ESTABLISHED`）。

### 11.3 与状态转换守卫的对应（继承）
§8 转换 #1/#5/#11/#21–#24 的 guard 读取 `joint_decision`/摘要元组/activation 三元组/Witness 字段 8–11/撤销对象字段 1–14/Trust Root 密钥表。任一字段缺失/类型错误/摘要不等/签名无效/epoch 冲突 → fail closed（S7，或已验证撤销转 S8），不降级为“近似通过”。

### 11.4 Trust Root Bootstrap 与自身认证（TR-B 核心）

**问题**：若 `root_key_digest` 只在 Trust Root 内部，用其证明自身可信是循环论证；若锚只有摘要、无公钥，则无法验签。必须有一个**位于 Trust Root 之外、且足以验签**的初始信任锚。

#### 11.4.1 `BOOTSTRAP_ANCHOR` 结构（外部，8 字段；本轮修复）
| # | 字段 | 类别 | 必须 | 说明 |
|---|---|---|---|---|
| 1 | `bootstrap_version` | uint64 | MUST | 锚格式版本 |
| 2 | `deployment_id_expected` | opaque | MUST | 与 Trust Root `deployment_id` 比对 |
| 3 | **`root_public_key`** | Ed25519 raw32 | **MUST（本轮由可选改必需）** | 足以验首个 `trust_root_signature`；只有 digest 时**不得**通过 Bootstrap |
| 4 | `root_key_digest_expected` | raw32 | MUST | `= SHA256(DOMAIN_TRUST_ROOT \|\| canonical(root_public_key))`；带外核对公钥指纹 |
| 5 | `bootstrap_root_digest` | raw32 | MUST | **首次锚定后不变**的初始 Trust Root 摘要（见 §11.4.2） |
| 6 | `current_trust_root_digest` | raw32 | MUST | **随合法更新变化**的当前摘要（见 §11.4.2） |
| 7 | `algorithm_suite_expected` | 标量 | MUST | 未知值 Boot 拒绝（P5） |
| 8 | `bootstrap_epoch` | uint64 | MUST（本轮新增） | 锚自身版本单调；进程内可检，整机回滚 `NOT_ESTABLISHED` |

- **Ed25519 公钥规范字节长度**：32 字节 raw（RFC 8032）；禁止 PEM/可变长表示进入 canonical。
- **锚本地存储/ACL**：受保护部署配置（建议安装程序写入受 ACL 保护位置）；具体 OS 机制 `DEPLOY-UNKNOWN`。首次安装真实性由带外渠道（签名安装包内嵌 / 指纹核对 / 管理员控制台）保证，渠道本身 `DEPLOY-UNKNOWN`。

**反例（必须唯一处理）**：只有 `root_key_digest_expected`、无可取得的 `root_public_key` → 无法验证 `trust_root_signature` → `TRUST_ROOT_BOOTSTRAP_INVALID` → fail closed，**不得**把“摘要相等”当作验签通过。

#### 11.4.2 初始摘要与当前摘要分离（本轮核心修复）
- **`bootstrap_root_digest`**：首次 Bootstrap 成功后锁定的初始 Trust Root 摘要，**不再变化**，证明“信任起点”。
- **`current_trust_root_digest`**：随每次合法更新链（§11.5）推进到当前版本摘要，是“当前加载版本”的期望值。
- **验证关系分工**：Bootstrap 阶段用 `bootstrap_root_digest` 验证初始锚定；普通更新后用 `current_trust_root_digest` + 更新链验证当前版本；`expected_trust_root_digest` 这一旧混淆概念**废止**，不得同时指二者。
- **反例（必须唯一处理）**：新 Trust Root 已合法更新，但仍要求摘要等于初始 `bootstrap_root_digest` → 错误拒绝合法更新；正确处理是更新 `current_trust_root_digest` 并通过 §11.5 更新链验证，`bootstrap_root_digest` 保持不变。

#### 11.4.3 Bootstrap 流程（9 步，`ARCH`；实现 `TODO`/`DEPLOY-UNKNOWN`）
1. 可信根材料（含 `root_public_key`）经带外渠道进入系统（渠道 `DEPLOY-UNKNOWN`）；
2. 锚 `BOOTSTRAP_ANCHOR` 存放于与 Trust Root **物理/逻辑分离**的受保护配置；锚不在 Trust Root 对象内（打断循环）；
3. `trust_root_bytes = canonical_json_bytes(Trust Root 顶层 1–14)`（S35）；
4. `trust_root_digest = SHA-256(DOMAIN_TRUST_ROOT || trust_root_bytes)`（19 字节常量）；
5. 根密钥持有者签 `trust_root_signature = Ed25519(root_sk, DOMAIN_TRUST_ROOT || trust_root_bytes)`（字段 15）；
6. 系统用锚 `root_public_key` 验 `trust_root_signature`（**不是**只比摘要），并重算 `trust_root_digest` 与 `bootstrap_root_digest`（首次）或 `current_trust_root_digest`（更新后）比对；任一失败 → `TRUST_ROOT_BOOTSTRAP_INVALID` fail closed；
7. `deployment_id`/`algorithm_suite` 与锚逐字节相等；未知算法 → `TRUST_ROOT_ALGORITHM_UNKNOWN` fail closed（P5）；
8. `trust_root_version ≥ min_trust_root_version`；未知 key_id/用途/旧版本 → fail closed；
9. 全过后记录“加载对象 = 锚授权对象”的可审计证据链；**不得**用 Trust Root 自身 `root_key_digest` 作唯一认证。

### 11.5 Trust Root 更新链闭合（TR-B 核心）

#### 11.5.1 `TrustRootUpdate` 对象 Schema（13 字段）
| # | 字段 | 类别 | 说明 |
|---|---|---|---|
| 1 | `update_version` | uint64 | 更新记录版本，严格递增 |
| 2 | `deployment_id` | opaque | 与锚 `deployment_id_expected` 相等 |
| 3 | `previous_trust_root_version` | uint64 | 必须等于当前已验证版本 |
| 4 | `new_trust_root_version` | uint64 | 必须 = previous + 1（严格递增，线性链） |
| 5 | `previous_trust_root_digest` | raw32 | 必须等于当前 `current_trust_root_digest` |
| 6 | `new_trust_root_digest` | raw32 | 新 Trust Root 的 `SHA-256(DOMAIN_TRUST_ROOT \|\| bytes)` |
| 7 | `new_root_public_key` | Ed25519 raw32（可选） | **仅根密钥轮换时需要** |
| 8 | `new_trust_root_signature` | Ed25519 64 | 新 Trust Root 对象自身的根签名（TR 字段 15） |
| 9 | `signing_key_id` | opaque | 授权本次更新的 key_id（当前有效根的密钥） |
| 10 | `algorithm_suite` | 标量 | 与锚一致 |
| 11 | `update_sequence` | uint64 | 更新单调序号 |
| 12 | `update_nonce` | opaque | 一次性，防更新消息重放 |
| 13 | **`update_signature`** | Ed25519 64 | **当前根对更新消息的签名**（任务未列，为闭合授权链所必需，见下） |

- **`update_signature` 必要性**：`new_trust_root_signature` 是“新对象自签”，只能证明新对象完整，不能证明“当前根授权了这次更新”；`update_signature` 由当前根对更新消息签名，提供**授权关系**，二者缺一不可。签名输入：
```
tru_unsigned_bytes = concat(tag(u8,i)||len(u32be)||value(field_i) for i in 1..12)
update_signature  = Ed25519(current_root_sk, DOMAIN_TRUST_ROOT_UPDATE || tru_unsigned_bytes)
```

#### 11.5.2 普通 Trust Root 更新签名规则（12 步）
1. 取当前已验证 Trust Root（含 `current_trust_root_digest`）；
2. 构造新版 Trust Root canonical bytes；
3. 计算 `new_trust_root_digest`；
4. 当前有效根密钥（`signing_key_id`）签 `tru_unsigned_bytes` 得 `update_signature`；
5. 用当前根的 `root_public_key` 验 `update_signature`（S35 纪律：由受信任 key_id 查表确定主体）；
6. 检查 `previous_trust_root_version == current_version` 且 `previous_trust_root_digest == current_digest`；
7. 检查 `new_trust_root_version == previous + 1`（严格递增）；
8. 检查 `deployment_id` 与 `algorithm_suite` 一致；
9. 检查所有 key 的 `key_purpose`/`not_before`/`expiry`/`revoked`；
10. 用（新根或当前根，视是否轮换）公钥验 `new_trust_root_signature` 确认新对象完整；
11. 原子切换当前有效版本（写临时文件 + flush + rename；物理持久 `UNKNOWN`/`D-P0-P`），并更新 `current_trust_root_digest`（**不**改 `bootstrap_root_digest`）；
12. 恢复时从 `BOOTSTRAP_ANCHOR` 沿更新链逐步重验到当前版本。

**异常处理（唯一结果）**：
- 重复更新（同 previous + 同 new digest）→ 幂等忽略；
- 更新分叉（同 previous 不同 new digest）或同 version 不同摘要 → `TRUST_ROOT_UPDATE_CONFLICT` fail closed，保留当前已验证版本并 S7，不择一；
- 旧版本重放（`new_version ≤ current_version`）→ 拒绝；
- 缺失中间版本（version 非 +1 或 previous_digest 不匹配）→ 拒绝（线性链，不允许跳版本）；
- 更新签名无效 → `TRUST_ROOT_UPDATE_SIGNATURE_INVALID` fail closed；
- 更新中崩溃 → 按 version 与 digest 选完整版本；两者都完整但同 version 不同 → 冲突 fail closed（物理持久 `UNKNOWN`）。

#### 11.5.3 根密钥轮换（与普通更新分离；四方案比较）
| 方案 | 机制 | 旧根正常 | 旧根疑似泄露 | 旧根确认泄露 | 旧根不可用 | 设备离线 | 整机回滚 |
|---|---|---|---|---|---|---|---|
| A. 旧根授权新根 | 当前根签含新根摘要的更新 | 可 | 不可靠（旧根签名不可信） | **不安全** | 不可用 | 可离线 | `NOT_ESTABLISHED` |
| B. 旧根+新根双签 | 两把根共同签过渡版 | 可 | 不可靠 | **不安全** | 不可用 | 可离线 | `NOT_ESTABLISHED` |
| C. 带外新锚（**泄露/丢失场景主方案**） | 带外撤销旧锚、预置新锚 | 可 | 可 | **可（唯一安全路径）** | 可 | 需带外物理流程 | `NOT_ESTABLISHED` |
| D. 独立恢复密钥/外部可信服务 | 第三方恢复授权（`DESIGN_CANDIDATE`） | 可 | 可 | 可（依赖第三方） | 可 | 需服务可达 | `NOT_ESTABLISHED` |

- **明确裁决**：**旧根确认泄露时，方案 A/B 都不安全**——攻击者同样能用已泄露旧根签任意“新根”，故“旧根签新根不是万能解”；此时**必须方案 C**（带外撤销旧锚 + 预置新锚）。
- **无法获得新锚时**：fail closed——拒绝加载任何声称的新 Trust Root，进入 S7/拒绝 Boot，**不得**自动回退旧版本或“信任旧根签的新根”。
- **新根丢失**：按方案 C 重新带外预置锚；**轮换中途崩溃**：按 §11.5.2 步 11/异常处理选完整版本，冲突 fail closed。
- 方案 D 为 `DESIGN_CANDIDATE`/`DEPLOY-UNKNOWN`，不激活。

#### 11.5.4 更新/轮换项汇总（继承 R3.2.8 §11.5，本轮细化）
普通更新、Decider key 增减/撤销、Actor key 更新、Writer key 轮换（Writer fencing 仍 `NOT_ESTABLISHED`）、Witness key 轮换（与 H3 方案 A 身份变化联动）、根密钥轮换（正常/泄露/丢失）、多更新冲突、旧版本重放、更新中崩溃、更新后恢复——均由当前根授权（除泄露/丢失场景走带外锚），全部 `ARCH`/`TODO`，生产 `DEPLOY-UNKNOWN`。

### 11.6 Trust Root 防回滚边界（TR-ROLL，继承，不上调）
| 层 | 单调性 | 等级 |
|---|---|---|
| 进程内版本单调 | 维护已加载 version，拒绝回退 | `ESTABLISHED_UNDER_ASSUMPTIONS` |
| OS 重启后 | 需持久化 version/锚（未实现/未实测） | `UNKNOWN` |
| 快照/管理员回滚 | 无独立外部单调源 → 不可检测 | **`NOT_ESTABLISHED`** |
| 独立外部信任域（方案 B/C/D） | 候选，未实现 | `DESIGN_CANDIDATE`/`TODO`/`DEPLOY-UNKNOWN` |

**一致性声明**：Trust Root 防回滚与 H3 Witness 防回滚（§6.8/§6.9）、撤销 epoch（§8.9.4）使用**同一**结论——无外部可信单调来源时不能声称整机回滚检测；不得把同一个未实现的外部锚重复描述成多个已成立的安全保证。TR-ROLL 与 D-P3 均保持 `NOT_ESTABLISHED`。

---

## 12. 威胁模型与信任根（同步 Bootstrap/撤销/update）
- **对手能力**：OS/Administrators/SYSTEM 失陷；整机快照/管理员回滚（D-P3）；Witness 失陷/分区/计数回退（D-P4）；Writer 改写外层镜像/重放旧帧/整 CCJ 换旧快照（§6.8）；外部业务不可查询/不幂等；篡改/回滚 Trust Root 与 Bootstrap 锚（TR-ROLL）；伪造/重放疑似撤销证据（§8.7/§8.9）；**旧根泄露后签恶意新根（§11.5.3）**；**只有摘要无公钥导致无法验签（§11.4.1）**。
- **信任根内容**：§11.1 顶层 15 字段 + 6 嵌套记录 + 2 映射约束（全 `ARCH`，实现 `TODO`/`DEPLOY-UNKNOWN`，S42）。
- **初始信任锚**：外部 `BOOTSTRAP_ANCHOR` 8 字段（含 **MUST** `root_public_key`），与 Trust Root 分离；`bootstrap_root_digest`（不变）与 `current_trust_root_digest`（随更新变）分离（§11.4.2）。
- **签名主体判定**：一律“信任根 key_id → 公钥 → 验签成功”确定；禁止从未认证字段推断（S35）。四类 key purpose 分离不回退。
- **域分离**：六个继承常量 + 本轮两个新常量（§10）；方案 A/B 所需新常量未定义未激活。
- **回滚检测边界**：前缀内计数/epoch 单调不代表整机新鲜性；D-P3 与 TR-ROLL `NOT_ESTABLISHED`。
- **撤销语义**：仅阶段一 VALID ∧ §8.9 可验证撤销触发 S8；疑似留 S7；budget lease 撤销（S40）严格区分。
- **配置层与业务层隔离**：CCJ 恢复不读取 BEJ/IS/ES；业务恢复读配置结果作授权前置但不反向写 CCJ；S7 离开分三层（§8.5）。
- **本地软件边界**：不抵抗任意进程内代码执行；one-shot capability 是正常 API 约束（S30），不是内存攻击防御。

---

## 13. 未决问题与部署未知（更新）
| # | 问题 | 等级 | 影响 |
|---|---|---|---|
| Q1 | `CCJ` 帧编码/Writer 锁/fencing/flush/FUA/读回校验实现 | `TODO`/`UNKNOWN` | P1/P4、D-P0-P、D-P1–D-P3 |
| Q2 | Witness 服务部署/可信性/单调计数持久化/密钥安装 | `DEPLOY-UNKNOWN`/`TODO` | D-P3/D-P4、H3、P4 |
| Q3 | JointDecision 决定者/激活主体 `actor_keys` 表与生产装配 | `DEPLOY-UNKNOWN` | P2/P4、H4 |
| Q4 | P6-B2 全局恢复门控实现 | `TODO` | P6-B2 固定 `NOT_ESTABLISHED` |
| Q5 | 外部业务系统幂等/查询/共享事务能力 | `DEPLOY-UNKNOWN` | P6-B3/P6-C、`EXECUTION_RESOLVED` |
| Q6 | 人工受控恢复（授权/证据/审计格式/防重复） | `TODO` | S6 消解、#18/#22 |
| Q7 | Windows 文件 API/SQLite 掉电语义/WAL 残留 | `UNKNOWN` | D-P0-P-SQLITE、D-P1/D-P2 |
| Q8 | 并发快照 `end_offset` 可验证实现 | `SNAPSHOT_CONSISTENCY_NOT_ESTABLISHED` | S3→S7（#9） |
| Q9 | `DaclView` 顺序扩展与真实 Windows 多账户测试 | `UNKNOWN`/`TODO` | C9 |
| Q10 | 强实时 P3 与 P3′ 十项要素 | `NOT_ESTABLISHED`/`DESIGN_CANDIDATE` | P3/P3′ |
| Q11 | `actor_keys` 与 E2 `key_id` 实际生产装配一致性 | `TODO`/`DEPLOY-UNKNOWN` | §7.4 步 6 守卫 |
| Q12 | 整机回滚检测：独立 Witness 高水位/外部锚的信任域选型与域常量冻结 | `DESIGN_CANDIDATE`/`TODO`/`DEPLOY-UNKNOWN` | D-P3 固定 |
| Q13 | Trust Root 完整 Schema 的数据结构/安装校验/生产装配 | `TODO`/`DEPLOY-UNKNOWN` | §11 计数 |
| Q14 | Bootstrap 带外分发、`BOOTSTRAP_ANCHOR` 保护存放、`root_public_key` 可信取得 | `DEPLOY-UNKNOWN`/`TODO` | §11.4；P5；TR-ROLL |
| Q15 | Trust Root 更新/轮换实现与原子写 | `TODO`/`UNKNOWN`/`DEPLOY-UNKNOWN` | §11.5；TR-ROLL |
| Q16 | 重启后版本单调持久化、外部单调源选型 | `UNKNOWN`/`DESIGN_CANDIDATE`/`NOT_ESTABLISHED` | §11.6；TR-ROLL |
| Q17 | 独立认证撤销通道/外部撤销锚（撤销方案 B）选型与实现 | `DESIGN_CANDIDATE`/`TODO`/`DEPLOY-UNKNOWN` | §8.7；D-P3 |
| **Q18** | `ACTIVATION_REVOCATION` 帧编码/决定者密钥部署/`decider_keys` 用途 `activation_revocation` 安装/epoch 分配主体 | `TODO`/`DEPLOY-UNKNOWN` | §8.9；S8 唯一进入条件 |
| **Q19** | `TrustRootUpdate` 对象存储/更新链持久化/根密钥轮换带外流程（方案 C） | `TODO`/`UNKNOWN`/`DEPLOY-UNKNOWN` | §11.5；TR-ROLL |
| **Q20** | 阶段一 Evidence Qualification 与阶段二分类的实际代码装配（当前仅 BEJ/ES 层有 `verify_integrity` 前置，S43） | `TODO`/`DEPLOY-UNKNOWN` | §8.5；H5-C |

---

## 14. R3.2.8 → R3.2.9 差异表与一致性核查

### 14.1 差异表
| 维度 | R3.2.8 | R3.2.9 | 性质 |
|---|---|---|---|
| 恢复判定顺序 | 撤销检查与配置层验证混在同一分类顺序；无独立证据资格阶段 | §8.5.1 阶段一 Evidence Qualification（7 步，输出 `CONFIG_LAYER_*`）→ §8.5.2 阶段二分类；撤销证据可验证性以阶段一为前提 | **H5-C** |
| 恢复向量 | 8 向量 | 10 向量（含 Trust Root 不可验、撤销签名无效、引用不存在 COMMIT、冲突撤销）（§8.8） | **H5-C** |
| 撤销物理协议 | 仅语义（须可独立验证） | §8.9 独立帧 type 4 + 18 字段对象 + 三类签名 + epoch 裁决 + append/recovery + key purpose | **H5-B2** |
| S8 进入条件 | 可独立验证撤销 | 阶段一 VALID ∧ §8.9 完整可验证撤销证据（唯一条件） | **H5-C/H5-B2** |
| Bootstrap 公钥 | `root_public_key` 可选 | **MUST**；只有摘要 → `TRUST_ROOT_BOOTSTRAP_INVALID` fail closed（§11.4.1） | **TR-B** |
| 摘要语义 | `expected_trust_root_digest` 单概念 | 拆为 `bootstrap_root_digest`（不变）+ `current_trust_root_digest`（随更新变）（§11.4.2） | **TR-B** |
| 更新链对象 | 无 | §11.5.1 `TrustRootUpdate` 13 字段 + `update_signature` 授权链 + 12 步更新 + 四方案轮换（§11.5） | **TR-B** |
| 域常量 | 6 个（+19 TR） | 新增 `DOMAIN_ACTIVATION_REVOCATION` 30、`DOMAIN_TRUST_ROOT_UPDATE` 26（§10.1） | **H5-B2/TR-B** |
| 字段计数 | L1 42+L2 28+L3 34=104 +L0 7=111 | L1 42+L2 59+L3 34=135 +L0 8=**143** | **H5-B2/TR-B** |
| 新增 SRC | — | S42（三项设计 0 命中）、S43（证据验证先于状态判定）、S44（两域常量字节） | 证据 |
| P6-B2/P6-C | `NOT_ESTABLISHED` | 不变（固定前提） | 保持 |
| D-P0-L/P | 分层 | 不变，不上调 | 保持 |
| 最终状态 | `READY_FOR_R3_2_8_INDEPENDENT_REVIEW` | `READY_FOR_R3_2_9_INDEPENDENT_REVIEW` | 状态 |

> 本表只描述差异，不表示 R3.2.8 已通过独立审查；已通过项不因本表重置。

### 14.2 跨章节一致性核查
| # | 核查项 | 结论 | 依据 |
|---|---|---|---|
| 1 | 新增帧类型进入所有枚举 | 一致：§1.3/§5.1/§8.4/§8.9.1 均含 `ACTIVATION_REVOCATION` | §8.9.1 |
| 2 | 长度/header 常量一致 | 一致：`record_length = 193 + payload_length` 通用帧头（§5.1/§8.9.1） | §5.1/§8.9.1 |
| 3 | 新增签名域逐字节复算 | 一致：30/26 字节（S44/§10.1） | §10.1 |
| 4 | Trust Root key purpose 一致 | 一致：`activation_revocation`/`activation_confirmation`/`writer_frame`/`witness_receipt`/`decision`（§8.9.6/§11.1） | §8.9.6/§11.1 |
| 5 | 撤销状态影响密钥有效性 | 一致：`revoked`/`revocation_epoch` 四类密钥检查（§8.5.1 步 6、§11.1） | §8.5.1/§11.1 |
| 6 | 重新激活与 activation_sequence 一致 | 一致：#26 新 activation_id/sequence，不复用旧 epoch（§8.9.4） | §8.4/§8.9.4 |
| 7 | S8 唯一进入条件 | 一致：§8.1/§8.4 #24/§8.5.2 步 1/§8.6 步 2/§8.8 向量 1 均为“阶段一 VALID ∧ §8.9 可验证撤销” | §8 |
| 8 | #21–#25 互斥完备 | 一致：`RECOVERY_CLASS` 单值 + 唯一短路（§8.5.2），#25 排除 #21–#24 | §8.5.2 |
| 9 | H3 主方案 C 与 D-P3 不变 | 一致：§6.9 方案 C、D-P3 `NOT_ESTABLISHED` | §6.9/§9.2 |
| 10 | P6-B2/P6-C/P3 不升格 | 一致：§9.1 固定 | §9.1 |
| 11 | D-P0 不上调 | 一致：§9.2 与 R3.2.8 同 | §9.2 |
| 12 | Bootstrap 不循环 | 一致：外部锚（含真实公钥）为唯一初始锚；自身 `root_key_digest` 仅版本内检查（§11.4） | §11.4 |
| 13 | 更新链从锚到当前可独立验证 | 一致：`bootstrap_root_digest`→`current_trust_root_digest` + §11.5.2 逐步重验 | §11.4.2/§11.5.2 |
| 14 | 普通更新与根轮换分支 | 一致：§11.5.2（当前根授权）/§11.5.3（泄露走带外锚）分离 | §11.5 |
| 15 | 字段计数可逐项复算 | 一致：42+59+34=135，+L0 8=143（§11.2） | §11.2 |
| 16 | 历史源码基线仍为 `305a7d6` | 一致：所有 `SRC` 经 `git show 305a7d6` 实读；S42/S43/S44 本轮新增 | 文档头/§3.1 |
| 17 | 反例唯一处理 | 一致：§11.4.1/§11.4.2/§11.5.2/§11.5.3/§8.8 各反例均有唯一 fail closed 结果 | §8.8/§11 |

---

## 15. 独立审查清单
建议优先攻击：
1. **§8.5–§8.6（H5-C）**：两阶段顺序是否真正把撤销证据验证置于分类之前？“阶段一非 VALID ⇒ 步 0 CONFIG_INVALID ⇒ 不进 S8”是否无绕过路径？10 向量是否各唯一分类？
2. **§8.9（H5-B2）**：18 字段 Schema 是否覆盖唯一可验签可恢复证据？三类签名的 key purpose/信任根映射是否闭合？epoch 冲突/重放/重新激活规则是否自洽？Writer 崩溃四窗口是否完整？
3. **§11.4（TR-B Bootstrap）**：锚是否真正不循环且**足以验签**（MUST `root_public_key`）？初始/当前摘要分离是否消除了“初始摘要锁死更新”与“摘要=验签”两类错误？
4. **§11.5（TR-B 更新链）**：`TrustRootUpdate` 13 字段与 `update_signature` 是否闭合授权关系？12 步更新、四方案轮换（尤其旧根泄露必须带外新锚）、异常唯一结果是否完整？
5. **§11.2（计数）**：135/143 是否可逐项复算？新增 18+13+1 是否“真正必要”？
6. **§10/§8.8（反例）**：两域常量 30/26 字节是否正确？10 反例（含只有摘要无公钥、初始摘要锁死更新、新根自签授权、旧根泄露签新根、缺中间版本、同版本异摘要、撤销引用不存在 COMMIT、撤销有效 Writer 签名无效、CCJ 损坏疑似撤销、撤销+业务损坏）是否各有唯一结果？
7. **证据纪律**：是否把 `ARCH` 写成 `SRC`、`TEST` 写成 `TEST-RUN`？S42（三项设计 0 命中）、S40（lease ≠ activation 撤销）是否准确？历史基线是否仍 `305a7d6`？
8. **已通过项回归**：H1 时序、H2 四存储、H3 核心、H4 双签、H5-A guard、H6 五字节、D-P0 分层是否被意外改动？P6-B2/P6-C/D-P3 是否始终 `NOT_ESTABLISHED`？

---

## 16. 最终状态与证据分类

### 16.1 证据分类汇总
| 分类 | 本文件覆盖 |
|---|---|
| `SRC` | §3.1 的 S21–S44（本轮 `git show 305a7d6` 实读，含新增 S42 三项设计 0 命中、S43 证据验证先于状态判定、S44 两域常量字节）；§3.2–§3.3 真实调用时序 |
| `ARCH` | §5–§9、§10–§12 协议设计、状态机、两阶段判定、撤销物理协议、签名模型、Bootstrap/更新链、故障裁决；S41/S44 域常量字节定义 |
| `TEST` | 本轮未新增测试断言；仅引用上游既有断言存在性 |
| `TEST-RUN` | **无**；本轮未运行任何代码测试 |
| `UNKNOWN` | SQLite 掉电/WAL 物理、OS 崩溃、Windows 文件语义、外部系统、整机回滚可检测性、P4 整机部分、TR-ROLL 重启后单调、更新中崩溃物理持久 |
| `TODO` | `CCJ` 编码/flush、Writer+P6-B2 门控、人工恢复、Witness 计数持久化、Trust Root/Bootstrap/更新链实现、回滚方案 A/B 及新域常量、撤销物理帧实现、阶段一/二代码装配 |
| `DEPLOY-UNKNOWN` | Witness/决定者/激活主体/Writer/根密钥安装、带外信任分发、生产装配、外部业务、独立信任域、`ACTIVATION_REVOCATION` 决定者密钥部署 |

### 16.2 最终边界声明
- 本轮**仅新增本文件**；未修改源码、测试、R3.2.8 或任何既有文件；未运行测试；未切分支、未 reset/clean/rebase/gc/prune、未 force push、未 fetch/update-ref、未改 Git 配置或 `AUTO_MERGE.lock`。
- H1′/H2 `DESIGN_HOLD` 未解除；`P6-B2 = NOT_ESTABLISHED`、`P6-C = NOT_ESTABLISHED`、`P3 = NOT_ESTABLISHED`、`P3′ = DESIGN_CANDIDATE`、`D-P3 = NOT_ESTABLISHED` 不变。
- 主方案仍为 H3 方案 C、Trust Root Bootstrap 方案 A、撤销证据主方案 A；方案 B/C/D（H3 回滚、Bootstrap、独立撤销通道、根轮换外部服务）为未实现候选；不宣称整机回滚检测、Trust Root 自身认证、独立撤销通道、旧根泄露后的带外恢复已建立。
- 本文件不是实现、不是形式化证明、不是审查通过、不是生产部署就绪，不提供 exactly-once。`READY_FOR_R3_2_9_INDEPENDENT_REVIEW` 仅表示修订稿已提交供独立审查，不表示三项修订已通过。
- **最终状态：`READY_FOR_R3_2_9_INDEPENDENT_REVIEW`**。停止，等待独立审查；不进入 R3.3.0 或源码实现。
