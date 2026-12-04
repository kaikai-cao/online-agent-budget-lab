# B1-4.6-A — Journal Recovery & Replay 只读审计报告

## 1. 基线与交付信息

| 项目 | 内容 |
| --- | --- |
| Repository | `kaikai-cao/online-agent-budget-lab` |
| 本地仓库 | `D:\Research\_publish\online-agent-budget-lab` |
| BASE SHA | `66efe239734fed00c7b86e5d6b498676d1c2c6db` |
| BASE parent | `ff47accc2b13c0ddb4453fefbb762fa6cfc35f52` |
| HEAD（报告提交前） | `66efe239734fed00c7b86e5d6b498676d1c2c6db`（与 BASE 相同） |
| 审计分支 | `p2-5-1-c-2-b2-3-1-b1-4-6-a-recovery-replay-audit` |
| 报告提交 | 自引用，无法写入自身；最终 SHA 见交付答复 |
| 状态 | `B1-4.6-A AUDIT PUSHED — READY FOR INDEPENDENT REVIEW`（推送与三方 SHA 核验见交付答复） |

修改前只读门禁确认：HEAD 精确等于 BASE；工作区与暂存区 clean；审计分支从 BASE 新建；BASE commit 可读。`.git/AUTO_MERGE.lock` 为既有 0 字节文件，仅记录、未触碰；Git 仍输出该 lock 文件的 warning，但相关命令退出码为 0，HEAD 与分支状态正确。未执行 reset、clean、gc、prune、rebase、amend 或 force push。

本阶段**没有修改任何生产代码、测试或已关闭报告**；唯一新增文件为本报告。未运行全仓测试、Cargo、Rust、Halo2 或任何性能实验；所有结论均来自实际源码与测试定义的静态阅读，不进行任何测试执行。

## 2. 范围、方法与诚实边界

审计方法：先以实际源码定位文件（不按文件名推断行为），再沿真实调用链逐层阅读，最后只读核对测试断言。实际检查的文件与函数：

| 文件 | 实际检查的函数 / 区域 |
| --- | --- |
| `src/online_budget/journal_backed_executor.py` | `execute_with_journal()`、`_replay_behind()`、`recover_result_from_entry()`、`judge_g2_state()`、`_append_result_hook()`、`_precompute_journal_evidence()`、`_detached_pending_execution()`、`E1CLocalState.get_status/put_status/get_sync/set_sync/write_lock` |
| `src/online_budget/journal_receipt_validator.py` | `validate_result_receipt()`、`_validate_allocation_evidence()`、`_receipt_payload()` |
| `src/online_budget/journal.py` | `AuthorityJournal.append/entries_from/head/checkpoint_at/_verify_entry/_verify_checkpoint/verify_integrity`、`result_envelope_version()`、`result_payload_digest()` |
| `src/online_budget/journal_service.py` | `_append_result()`、`_append_intent()`、`_append_with_idempotency()`、`_resolve_idempotent()`、`_get_entry()`、`_get_checkpoint()`、`_get_head()`、`_get_entries_from()`、`_signed_intent_for()` |
| `src/online_budget/journal_client.py` | `get_entry()`、`get_checkpoint()`、`get_head()`、`get_entries_from()`、`append_result()`、`append_intent()` |
| `src/online_budget/journal_idempotency.py` | `IdempotencyStore`、`find_signed_entry()`、`payload_digest_for()` |
| `src/online_budget/execution_store.py` | `write_transaction()`、`execute_once()`、`_execute_once_body()`、`restore_completed()`、`get_receipt()`、`save_receipt()` |
| `src/online_budget/journal_service_config.py` | `ServiceConfig.allocation_trust_snapshots`、`allocation_keys_for()`、`from_dict()` |
| `src/online_budget/execution_receipts.py` | `RECEIPT_FIELDS_V1/V2/V3`、`verify_execution_receipt()` |
| `src/online_budget/allocation_receipts.py` | `verify_allocation_receipt()`、`AllocationReceiptVerification` |
| `src/online_budget/e1_runtime.py` | `compute_cross_layer_admission_digest()`、`_recover_submit()`、`_restore_from_idempotent_lookup()` |
| `src/online_budget/cross_layer_bridge.py` | `must_recover` 门、`get_operation()`、`submit_transition_e1()` |
| 测试（只读） | `tests/test_e1_9_c_integration.py`、`tests/test_e1_9_b_recovery.py`、`tests/test_e1_9_b_service.py`、`tests/test_e1_9_b_idempotency.py`、`tests/test_e1_journal.py`、`tests/test_e1_9_c_real_gate.py` |

边界声明：本报告区分「代码已实现」「测试已验证」「仅由设计文档/注释规定」「尚未验证」四类。历史上测试通过**不等于**形式化证明；本阶段未重跑任何测试，测试覆盖描述仅反映源码中断言的存在与内容。Journal 是可信记录器，不是执行真理预言机（E0 §7-8）；跨库原子性、G1b、exactly-once、反回滚、外部副作用一致性均**未被声称**。

## 3. Recovery / Replay 真实调用链

### 3.1 写入主链（`execute_with_journal()`，按源码顺序）

1. **C4 请求身份**：`derive_request_identity(pending_execution)` 从 binding payload 重推 `(operation_id, binding_digest, binding)`，与调用参数双向比对；不符 fail closed。
2. **A1 写事务**：`with self._store.write_transaction() as con`，`BEGIN IMMEDIATE` 加在**真实 ExecutionStore DB** 上，覆盖决策、Journal 查询、INTENT、dispatch、RESULT、本地提交。
3. **G0 完整性门**：`verify_integrity()`（默认 `enforce_integrity=True`）全前缀校验；失败 `E1CIntegrityFailure`。
4. **G2 三态判定**：`judge_g2_state(client, local_seq, local_digest)` → `LOCAL_STATE_DIVERGED` / `ROLLBACK_SUSPECTED` / `LOCAL_STATE_BEHIND` / `OK`。`BEHIND` 先执行 `_replay_behind()`，追赶前不 dispatch。
5. **本地幂等**：`get_status(con, operation_id)` 命中且 binding_digest 一致 → 直接返回原 receipt，不 dispatch。
6. **RESULT-in-Journal 恢复（窗口 3）**：`get_entry(phase=RESULT)` 存在 → `recover_result_from_entry()` → `restore_completed()` + `put_status()` + `set_sync()` → 返回原 receipt，不 dispatch、不重签。
7. **Dispatch 前证据预检（B1-4.5-R1 链）**：`_precompute_journal_evidence()` 重算 metering / D_E 并交叉校验；`_detached_pending_execution()` 生成不可变快照。
8. **INTENT**：`append_intent()`（服务端内容敏感幂等）。
9. **execute_e1**：`before_store_commit` 回调 `_append_result_hook()` 在 Receipt 签名后、本地行插入前调用，即 **RESULT 先于本地提交落 Journal**；本地提交失败留下可恢复 RESULT。
10. **游标推进**：`head_seq > intent_seq` 校验后 `put_status()` + `set_sync()`。

### 3.2 恢复链（`recover_result_from_entry()`）

校验顺序：phase / operation_id → envelope 存在 → `result_envelope_version()` 严格字段集判版本 → envelope operation_id / binding_digest → `result_payload_digest()` 重算 envelope digest 与 entry.payload_digest 比对 → `validate_result_receipt()`（Receipt 版本、字段集、result_digest、envelope 版本对应、签名、D_E 重算、Allocation Receipt + 历史 Snapshot）→ Receipt payload.result == envelope.result（B-F1）→ `expect_result`（可选）→ 原样返回 `(result, receipt)`，**不重建、不重签**。

### 3.3 Replay 链（`_replay_behind()`）

仅由 G2 `LOCAL_STATE_BEHIND` 触发。取 `local_seq+1 .. head_seq`，逐条校验：seq 与 `expected_seq` 连续、`prev_digest` 链接、`checkpoint_at(seq)` 与 entry_digest 绑定、phase 白名单；RESULT 额外用 `get_entry(operation_id, phase=INTENT)` 从**权威 Journal** 确认为已存在的更早 INTENT、重算 envelope、调用 `recover_result_from_entry()`，然后 `put_status()` 写入 `E1CLocalState`。循环末尾 `set_sync(head)`。**replay 全程不 dispatch；replay 不写 ExecutionStore**（W05 明确断言）。

### 3.4 恢复入口现状

源码全局检索结果：`execute_with_journal()` 在 `src/` 中**只有定义、没有调用点**；`JournalBackedExecutor(...)` 在 `src/` 中**只有类定义、没有构造点**；`recover_result_from_entry()` 仅被同文件两处调用（replay 与 RESULT-in-Journal 恢复）。唯一生产入口 `journal_service_main.py` 只启动 Journal Service，不触发 Executor 恢复。Recovery/Replay 是**库能力**，尚未接入任何生产 Runtime、CLI 或 HTTP 入口；恢复只在调用方**重新以相同 pending + binding 调用 `execute_with_journal()`** 时被动触发。

## 4. 五个必答问题的直接回答

### 问题 1 — INTENT 无 RESULT：如何判断是否执行过？是否可能重复 Dispatch？

- **代码事实**：恢复判断只检查两类证据——本地 `get_status()`（步骤 5）与 Journal `get_entry(phase=RESULT)`（步骤 6）。**INTENT 的存在本身不阻止 dispatch**；它既不表示"未执行"，也不表示"已执行"。
- **窗口 W01**（gate 拒绝）：INTENT 已写、RESULT 无、dispatch=0。测试只验证崩溃态，未验证重试。
- **窗口 W02**（dispatch 已执行、RESULT 未写）：崩溃态为 INTENT 有、RESULT 无、dispatch=1。按源码顺序，重试将再次走到步骤 7–9：幂等 INTENT 返回原 entry，但 **execute_e1 会再次 dispatch**。代码没有"dispatch 已发生"的可判定标记。**W02 测试没有断言重试后的 dispatch 计数**，因此重复 dispatch 的代码路径可确认，重试后的实际行为在测试中未验证。
- **外部副作用**：`execution_store.py` docstring 与测试文件头部明确"仅适用于无外部副作用的确定性本地函数，不得用于 network/API 工具"。这是**文档/设计约束**，不是代码强制；`JournalBackedExecutor` 未拒绝任何工具类型。对确定性本地工具，重复 dispatch 结果相同；对有外部副作用的工具，重复 dispatch 不安全。
- 证据等级：代码路径 `CONFIRMED`；重试后行为与生产影响 `UNKNOWN`（无测试断言、无生产调用点）。

### 问题 2 — RESULT 已持久化、ExecutionStore 未提交：能否从 Journal 恢复原始 Receipt？

- **能，主路径已验证**：步骤 6 `recover_result_from_entry()` 对 envelope + Receipt + Allocation 证据完整重验后，`restore_completed()` 把**原始 receipt 逐字写入真实 ExecutionStore**，`put_status()` + `set_sync()` 同步游标，返回原 receipt。W03/W04、R01、AV3_02 断言 dispatch=0 且 store receipt 与 Journal 原 receipt 相等。
- **不一致的子路径**：若本地游标同时落后（G2=BEHIND），先走 `_replay_behind()`，它只把 receipt 恢复到 `E1CLocalState`，**不写 ExecutionStore**（W05 明确承认）。随后步骤 5 本地幂等命中即返回，ExecutionStore 可能仍无该 op 的行。对"由本执行器执行但 RESULT 后本地提交失败且游标落后"的组合，store 行缺失与否取决于先命中 replay 还是步骤 6。
- 证据等级：`CONFIRMED`（两条路径行为差异来自源码与 W05 断言）。

### 问题 3 — Replay：重复读取、重复提交、乱序、缺失、状态回退

- **重复读取 / 重复恢复**：服务端幂等索引键 `(operation_id, phase)` + 内容敏感 `payload_digest`；同 payload 返回原 entry，不同 payload `IDEMPOTENCY_CONFLICT`（`journal_idempotency.py`、`journal_service.py`）。本地侧 `put_status()` 对同 binding + 同 receipt 幂等返回，冲突 `LOCAL_STATE_CONFLICT`；`restore_completed()` 对相同行幂等、冲突 `OperationBindingConflict`。
- **乱序 / 缺失**：`journal.entries_from()` 按签名 seq 过滤排序并逐条验签；`verify_integrity()` 检查 seq 从 1 连续、`prev_digest` 链、每 seq 一 checkpoint、checkpoint→head 绑定。replay 再查 `expected_seq` 连续、`prev_digest`、`checkpoint_at` 绑定。W06（篡改 prev_digest）、W07（截断 replay）均 fail closed 且 dispatch=0；R03/R04 验证 DIVERGED / ROLLBACK_SUSPECTED 阻止 dispatch。
- **状态回退**：`set_sync()` 本身是无单调断言的 upsert；回退保护位于调用方——G2 中 `local_seq > head_seq` → `ROLLBACK_SUSPECTED`，`BEHIND` 才 replay 到 head 后 `set_sync(head)`。源码层面不能排除"直接调用 `set_sync()` 写入更小 seq"造成回退，但正常调用链受 G2 保护。
- 证据等级：`CONFIRMED`（幂等与乱序/缺失校验）；`PARTIALLY CONFIRMED`（回退保护在调用方而非 `set_sync` 本身）。

### 问题 4 — 证据验证：写入与恢复是否统一？v2 envelope、Receipt v3、历史 Snapshot 是否完整生效？

- **统一 validator**：写入侧 `journal_service._append_result()` 与恢复侧 `recover_result_from_entry()` 都调用同一个 `validate_result_receipt()`，该模块文档明确"service write + recovery read"共用。B1-4.5 已覆盖这部分。
- **版本**：`result_envelope_version()` 以精确字段集区分 v1（四字段）/v2（八字段）；Receipt v2 要求 envelope v1，Receipt v3 要求 envelope v2（否则 `ENVELOPE_VERSION_MISMATCH`）。
- **D_E**：`_validate_allocation_evidence()` 从**已签名 Receipt payload** 的 `binding_digest`、`executor_authorization_digest` 加 envelope 的 `metering_quote_digest` 重算 `compute_cross_layer_admission_digest()`，再与 envelope `cross_layer_digest` 和 Allocation Receipt `request_digest` 交叉比对；不采信 envelope 自述。
- **历史 Snapshot / 密钥**：`config_snapshot_id` / `coordinator_id` / `coordinator_key_id` 只作为部署方 `allocation_trust_snapshots` 的查找键；未知 snapshot / coordinator / key-id 分别 `ALLOCATION_SNAPSHOT_UNKNOWN` / `ALLOCATION_COORDINATOR_UNKNOWN` / `ALLOCATION_KEY_ID_UNKNOWN` fail closed。AV3_03/AV3_04/RV3_03 验证恢复时重验。
- **不对称缺口**：写入侧 `_append_result()` 从**权威签名 INTENT** 取 `intent_binding_digest`（源码 193–197 行）交叉验证 RESULT；恢复侧 `recover_result_from_entry()` 的 `intent_binding_digest` 由调用方传入——步骤 6 传 pending binding digest（有外部锚点），但 `_replay_behind()` 传入的是 **envelope 自身的 binding_digest**（`bd = env.get("binding_digest")`），validator 中 `envelope.binding_digest == intent_binding_digest` 因此自证。`journal._verify_entry()` 只绑定 operation_id，不校验 RESULT binding_digest 与签名 INTENT binding_digest 一致。故 **replay 路径缺少写入路径那样的 INTENT binding_digest 独立锚定**。
- **装配缺口**：恢复侧 `allocation_trust_snapshots` 由 `JournalBackedExecutor.__init__()` 注入；生产源码中无该类的构造点，因此"恢复使用哪一份历史 Snapshot 注册表、是否与 ServiceConfig 写入侧同源"在生产中**未接线/未验证**。测试中由 helper 显式注入同一份配置。
- 证据等级：`CONFIRMED`（统一 validator 与版本/D_E/密钥规则）；`CONFIRMED`（replay 自证缺口、生产装配缺失）。

### 问题 5 — 状态推进与故障处理：是否验证前先改状态？

- **顺序**：G0 完整性门与 G2 判定都在 INTENT / dispatch 之前；步骤 6 恢复中 `recover_result_from_entry()` 在 `restore_completed()` / `put_status()` / `set_sync()` 之前；`_replay_behind()` 中每条 Result 的验证在 `put_status()` 之前，`set_sync(head)` 在全部条目通过之后。
- **部分成功状态**：所有本地写都在同一 `write_transaction()`（`BEGIN IMMEDIATE`）内，异常触发 rollback（AV3_03 断言失败时 store 无记录、status 无、sync=0；AV3_04 断言失败时 sync 保持旧值）。Journal 是独立 store，RESULT append 不受本地事务 rollback——这是既有 Saga window，本审计不声称跨库原子性。
- **游标异常**：`get_checkpoint()` / `get_head()` 返回 `NOT_FOUND` / `EMPTY_JOURNAL` 时，G2 映射为 `ROLLBACK_SUSPECTED` 或 replay 中 `E1CStateDiverged`，在状态更新前阻断。
- **异常分类**：`E1CFailClosed` 携带字符串 code（`RECOVERED_RECEIPT_INVALID`、`LOCAL_STATE_DIVERGED`、`ROLLBACK_SUSPECTED`、`JOURNAL_INTEGRITY_FAILURE`）；`ReceiptValidationError.code` 在恢复中被拼入 `E1CReceiptInvalid` 的 message，没有结构化的 INVALID / INCOMPLETE / UNKNOWN 恢复状态枚举（AllocationReceipt 层有该枚举，但恢复层未向上暴露）。
- 证据等级：`CONFIRMED`（验证先于状态写、事务 rollback）；`PARTIALLY CONFIRMED`（恢复异常的结构化分类不足）。

## 5. 崩溃窗口分析

| 窗口 | 崩溃点 | Journal 状态 | 本地状态 | 恢复行为 | 证据 |
| --- | --- | --- | --- | --- | --- |
| W01 | gate 拒绝（INTENT 后、dispatch 前） | INTENT 有、RESULT 无 | 无行 | 无独立恢复入口；以相同 pending 重试→幂等 INTENT→再次 dispatch（本次未执行过，语义可接受） | test W01/E03，重试行为未断言 |
| W02 | dispatch 后、RESULT 前 | INTENT 有、RESULT 无 | 无行 | 以相同 pending 重试→幂等 INTENT→**再次 dispatch**（工具可能已执行过） | test W02 只断言崩溃态 |
| W03/W04 | RESULT 后、本地提交前 | INTENT 有、RESULT 有 | 无行 | `recover_result_from_entry()` 验证→`restore_completed()` 写原 receipt→同步游标，不 dispatch | test W03/W04/R01/AV3_02 |
| cursor 落后 | 本 op 已完成但本地游标旧 | INTENT/RESULT 有 | 游标旧 | `_replay_behind()` 恢复到 `E1CLocalState`，不写 ExecutionStore | test W05 |

结论：唯一无法安全判定的窗口是 **INTENT 有、RESULT 无且 dispatch 可能已发生**（W02）。Journal 的有 INTENT 不能推出"工具未执行"。当前代码依赖"工具无外部副作用且确定性"这一设计约束，缺少代码级强制与重试后断言。

## 6. 已有测试覆盖（只读核对）

| 覆盖主题 | 测试 | 断言要点 |
| --- | --- | --- |
| 完整链 / 单次 dispatch / 重试幂等 | E01、E02、X01 | dispatch=1；重复调用返回原 receipt |
| gate 拒绝后状态 / binding 冲突 | E03、E04、B01–B04 | INTENT 有、RESULT 无、无 store 行；身份错配 fail closed |
| RESULT 恢复 / 篡改 / G2 | R01–R07 | 原 receipt 恢复、dispatch=0；篡改 Receipt、DIVERGED、ROLLBACK、完整性失败均 fail closed |
| 崩溃窗口 W01–W08 | W01–W08 | W02 崩溃态；W03/W04 恢复；W05 replay 只写 state；W06/W07 replay 校验；W08 A1 锁串行化；X01 双线程单次 dispatch |
| 幂等与重启 | `test_e1_9_b_idempotency.py` R01–R07；`test_e1_9_b_recovery.py` R01–R07 | 同 key 同 payload 幂等、冲突、索引丢失后从签名 Journal 回退、重启恢复历史、篡改启动拒绝 |
| v3 / envelope v2 恢复与重放 | AV3_01–AV3_09、RV3_01–RV3_03、AV3_15–AV3_18 | v2 envelope 落盘；恢复/重放重验 Allocation；预检错误 fail closed；不可变快照与真实链 |
| 真实链 / 真实 IPC | `test_e1_9_c_real_gate.py`、`C4RealProcessTests`、`P01`、`P07/P08` | 真实四门与独立进程；受环境变量门控，本阶段未运行 |

测试缺口（源码断言层面）：W02 重试后的 dispatch 计数未断言；"无独立恢复入口"无测试；replay 自证 binding_digest 缺口无负向测试；恢复侧信任配置生产装配无测试。W08 在历史回归中曾出现 transient SQLite readonly 失败（既有记录，根因 UNKNOWN），本阶段按禁令不重跑、不重新归因。

## 7. 问题清单

> 字段固定为：编号 / 涉及源码和函数 / 当前实际行为 / 已有测试证据 / 安全影响 / B1-4.5 是否覆盖 / 是否需 B1-4.6 修改 / 证据等级。

**P-01 — INTENT-only 窗口重复 Dispatch**
- 源码：`journal_backed_executor.py::execute_with_journal()`（步骤 5–9）；`journal_idempotency.py`
- 行为：INTENT 存在但 RESULT 不存在时，INTENT 幂等不阻止再次 `execute_e1`；代码无"dispatch 已发生"判据。
- 测试证据：W01/W02/E03 仅断言崩溃态；W02 未断言重试后 dispatch 计数。
- 安全影响：对有外部副作用的工具可重复执行；与"不能把有 INTENT 等同于未执行"的期望冲突。
- B1-4.5 覆盖：否（仅证据一致性）。
- 需 B1-4.6 修改：是（最高优先级）。
- 证据等级：`CONFIRMED`（代码路径），重试后行为 `UNKNOWN`。

**P-02 — 无独立恢复/重放入口，生产无装配**
- 源码：`journal_backed_executor.py::execute_with_journal()` / `JournalBackedExecutor`；`journal_service_main.py`
- 行为：`src/` 中无构造点、无调用点；恢复只能由调用方重新提交相同 pending 触发，无 replay-only 恢复 API。
- 测试证据：所有构造与调用均在 tests；生产入口仅启动 Journal Service。
- 安全影响：崩溃后若原调用方不再提交相同 pending，已完成操作无法被主动收敛；恢复能力不可运维触发。
- B1-4.5 覆盖：否。
- 需 B1-4.6 修改：是（先冻结入口语义）。
- 证据等级：`CONFIRMED`。

**P-03 — replay 恢复不写 ExecutionStore**
- 源码：`journal_backed_executor.py::_replay_behind()`（仅 `put_status`）；`execution_store.py::restore_completed()`
- 行为：BEHIND replay 只写 `E1CLocalState`；RESULT-in-Journal 恢复写真实 store；两者对同一 op 的落库结果不同。
- 测试证据：W05 明确断言 replay 不 fabricate ExecutionStore 行。
- 安全影响：回放恢复的 op 在 `store.get_receipt()` 中缺失，本地与权威证据视图不一致。
- B1-4.5 覆盖：否。
- 需 B1-4.6 修改：是（统一恢复语义）。
- 证据等级：`CONFIRMED`。

**P-04 — replay 路径 binding_digest 自证，缺 INTENT 独立锚定**
- 源码：`journal_backed_executor.py::_replay_behind()`（bd 取自 envelope）、`recover_result_from_entry()`；对比 `journal_service.py::_append_result()` 193–197 行；`journal.py::_verify_entry()`
- 行为：写入侧从签名 INTENT 取 binding_digest 交叉验证；replay 用 envelope 自身 binding_digest 作为 `intent_binding_digest`，validator 中该比较恒等成立。
- 测试证据：AV3/RV3 有恢复重验测试，但无"RESULT binding_digest ≠ 签名 INTENT binding_digest"负向测试。
- 安全影响：签名 Journal 内若出现 binding_digest 与 INTENT 不一致的 RESULT，replay 不会像写入侧那样拒绝。
- B1-4.5 覆盖：部分（统一 validator 已覆盖写入侧锚定，未覆盖 replay 侧传参）。
- 需 B1-4.6 修改：是。
- 证据等级：`CONFIRMED`。

**P-05 — 恢复侧历史 Snapshot 信任配置无生产装配**
- 源码：`journal_backed_executor.py::JournalBackedExecutor.__init__()` / 恢复两处调用；`journal_service_config.py::ServiceConfig.allocation_trust_snapshots`
- 行为：写入侧信任来自 ServiceConfig；恢复侧信任由构造器注入，生产无构造点、无同源保证。
- 测试证据：测试 helper 显式注入同一份配置；无生产装配测试。
- 安全影响：生产若未注入或注入不同历史 Snapshot，v3 RESULT 恢复会 fail closed（未知 snapshot）或使用错误信任集。
- B1-4.5 覆盖：否（B1-4.5 引入注入点，但未接线生产）。
- 需 B1-4.6 修改：是。
- 证据等级：`CONFIRMED`（无生产构造点）；生产实际配置 `UNKNOWN`。

**P-06 — `set_sync()` 无单调性断言**
- 源码：`journal_backed_executor.py::E1CLocalState.set_sync()`
- 行为：无 `new_seq >= old_seq` 检查；回退防护完全依赖 G2 与 replay 调用顺序。
- 测试证据：R04/R07 验证 G2 层阻断；无直接针对 `set_sync()` 回退的测试。
- 安全影响：若恢复逻辑或调用方顺序错误，游标可被写回更小值，导致重复回放或状态回退。
- B1-4.5 覆盖：否。
- 需 B1-4.6 修改：视实现方案而定（建议加单调断言）。
- 证据等级：`PARTIALLY CONFIRMED`。

**P-07 — 恢复异常无结构化 INVALID/INCOMPLETE/UNKNOWN 分类**
- 源码：`journal_backed_executor.py::E1CFailClosed` 及子类；`journal_receipt_validator.py::ReceiptValidationError`
- 行为：恢复层把子错误码拼入 message，没有向上暴露结构化恢复状态枚举。
- 测试证据：AV3_03 断言 message 含 `ALLOCATION_INVALID`，非结构化字段。
- 安全影响：上层无法可靠区分"凭证无效 / 证据不全 / 信任未知"，难以做差异化恢复策略。
- B1-4.5 覆盖：否。
- 需 B1-4.6 修改：建议（若要求可分类恢复）。
- 证据等级：`PARTIALLY CONFIRMED`。

**P-08 — 外部副作用工具边界仅文档约束**
- 源码：`execution_store.py` docstring；测试文件头部；`JournalBackedExecutor` 无工具类型检查
- 行为：仅声明"deterministic local functions only, no network/API"，代码不强制拒绝。
- 测试证据：stub gate 与真实 LocalToolRegistry 均为确定性本地工具；无外部副作用工具负向测试。
- 安全影响：W02 重复 dispatch 对外部副作用工具不安全；该风险由部署约定而非代码保证。
- B1-4.5 覆盖：否。
- 需 B1-4.6 修改：是（决策：代码强制 or 明确记录为部署约束）。
- 证据等级：`CONFIRMED`（仅文档约束）。

**P-09 — G2 `local_seq==0` 直接 OK，不做全量历史 replay**
- 源码：`journal_backed_executor.py::judge_g2_state()`（216–217 行）
- 行为：本地 virgin 状态直接返回 OK，仅检查当前 op 自己的 RESULT；Journal 已有历史但本地为空时不回放历史前缀。
- 测试证据：R07 验证 BEHIND 判定，无"virgin + 非空 Journal"专门测试。
- 安全影响：取决于是否期望新执行器回放全部历史；当前设计是"只收敛当前 op"。
- B1-4.5 覆盖：否。
- 需 B1-4.6 修改：需决策（记录为既有设计取舍）。
- 证据等级：`CONFIRMED`（代码行为），是否缺陷 `UNKNOWN`。

## 8. B1-4.6 推荐实现顺序

1. **冻结恢复入口语义（P-02）**：先决定是否存在独立恢复/重放入口、由谁触发、是否允许 replay-only 恢复；这是其余修改的前提。
2. **处理 INTENT-only 重复 Dispatch（P-01、P-08）**：明确"dispatch 已发生"的可判定条件（本地副作用记录 / 工具确定性证明 / 禁止外部副作用的代码级门），并为 W02 重试补充断言。
3. **统一写入与恢复的 INTENT 锚定（P-04）**：replay 恢复时从权威签名 INTENT 独立取 binding_digest，补齐负向测试。
4. **统一 ExecutionStore 恢复语义（P-03）**：明确 replay 恢复是否必须落真实 store，并补测试。
5. **恢复侧信任配置生产装配与同源校验（P-05）**：把历史 Snapshot 注册表接入生产构造路径，加入未知 Snapshot 的恢复 fail-closed 测试。
6. **游标单调性与恢复异常分类（P-06、P-07）**：按需加入 `set_sync` 单调断言与结构化恢复状态。
7. **G2 virgin 行为决策（P-09）**：明确是否回放历史前缀，写入设计文档与测试。

上述为**设计顺序建议**，本阶段不启动任何实现。

## 9. 未验证事项

- 本阶段**未运行任何测试**（遵循任务禁令）；所有"测试已验证"仅指源码中断言存在，非本次实际执行结果。
- 未做形式化证明；不声称任何安全性质被证明。
- `E1C_REAL_IPC=1` 真实命名管道/独立进程恢复路径本阶段未运行。
- 真实 `TrustedToolExecutor` 在恢复路径中的行为仅有环境门控测试定义，本阶段未执行；Stub gate 与真实四门链的边界需独立审查。
- W08 历史 transient SQLite readonly 失败的最终根因仍为 UNKNOWN（既有记录）；本阶段不重跑、不重新归因。
- `journal.py` 模块 docstring 自述：单文件系统/单 OS 主体下不构成真实反回滚；反回滚需独立信任域（远程权威服务、独立主体、WORM 或单调锚点），属部署要求，本代码不主张。
- Journal 与 ExecutionStore 的跨库原子性不成立；RESULT 后本地提交失败是 Saga window，本阶段不声称已解决。
- 生产环境中恢复侧 `allocation_trust_snapshots` 的实际来源、历史 Snapshot 的轮换/撤销机制、密钥未知时的运维流程均 `UNKNOWN`。
- 重复投递同一 `operation_id` 且外部副作用工具的场景未构建、未验证。

## 10. 停止条件与状态

本报告已完成、已精确暂存并提交、已推送并核验三方 SHA 后，立即停止；**不启动 B1-4.6 实现阶段**。

状态标记：`B1-4.6-A AUDIT PUSHED — READY FOR INDEPENDENT REVIEW`
