# B1-4.6-C1 — Unified Recovery State Model & Entry Semantics Freeze

> 只读设计审计。冻结统一恢复状态模型与入口语义，作为 C2～C5 的共同上游契约。
> 本阶段不实现状态机、不改协议、不新增测试、不运行测试。

---

## 1. 任务范围与基线

### 1.1 目标

把两类性质不同的问题分开，并冻结共同状态模型：

- **执行事实不确定性（Execution-Fact Uncertainty）**：Journal 有 INTENT、无 RESULT，**不能证明 Dispatch 尚未发生**。这是知识缺口，不是可凭 INTENT 推断的安全结论。
- **恢复完整性问题（Recovery-Completeness）**：Journal RESULT 已存在，但本地 `E1CLocalState` / `ExecutionStore` / 同步游标未恢复到一致状态（P-03 / P-10 / P-06）。

C1 只定义状态、权威来源、转换、Dispatch 许可与恢复入口语义；具体 reconciliation 留给 C2。

### 1.2 基线（只读门禁全部通过后建分支）

| 项 | 值 |
| --- | --- |
| Repository | `kaikai-cao/online-agent-budget-lab` |
| 本地仓库 | `D:\Research\_publish\online-agent-budget-lab` |
| BASE SHA | `27ce879b6b1f928c924f058227359ff0920d1041` |
| BASE 分支 | `p2-5-1-c-2-b2-3-1-b1-4-6-b-r1-report-correction` |
| 工作分支 | `p2-5-1-c-2-b2-3-1-b1-4-6-c1-recovery-state-model` |
| 父提交 | `27ce879`（= BASE，单提交独立报告） |
| HEAD | 即承载本报告的唯一提交，完整 SHA 见 §14 Git 交付记录与最终汇报 |
| 唯一文件变更 | `docs/research/B2-3-1-B1-4-6-C1-unified-recovery-state-model.md`（新增） |

门禁六项：HEAD 精确等于 BASE ✓；当前分支正确 ✓；worktree/index clean ✓；远端 BASE SHA 一致 ✓；新分支本地/远端均不存在 ✓；`.git/AUTO_MERGE.lock` 既有 warning 仅记录未触碰 ✓。

**R1 勘误基线（C1-R1 Evidence-Level Correction）**：本报告在 C1 基础上做证据等级与状态转换语义勘误。R1 BASE = `31956c073592cb3c4fed028635af044e9f185869`（C1 提交）；R1 工作分支 = `p2-5-1-c-2-b2-3-1-b1-4-6-c1-r1-evidence-correction`；R1 父提交 = `31956c0`。R1 只读生产源码、仅修改本报告，未改生产代码/测试/协议/schema，未运行任何测试，未进入 C2。完整修订记录见 §15。

### 1.3 证据等级（全文统一）

| 等级 | 含义 |
| --- | --- |
| `IMPLEMENTED_AND_CONFIRMED` | BASE 源码可直接读到该行为 |
| `TESTED` | 已有测试明确断言该行为 |
| `CONTROL_FLOW_INFERRED` | 由源码控制流推导，未动态故障注入复现 |
| `DESIGN_REQUIRED` | 本 C1 冻结的设计要求，当前代码未实现 |
| `UNKNOWN` | 证据不足，无法确认 |

约束：源码推导不写成动态复现；设计要求不写成已实现；单元测试/集成测试不等于形式化证明。

---

## 2. 代码与测试检查清单

以 BASE 源码为准，先定位再审计；关键结论给出文件/函数/行号。

### 2.1 生产源码（实际读取）

| 文件 | 函数 / 区域（行号） | 用途 |
| --- | --- | --- |
| `journal_backed_executor.py` | `E1CLocalState.__init__` 108、`put_status` 164、`get_status` 151、`get_sync` 186、`set_sync` 192、`write_lock` 137 | 本地状态视图 + 同步游标 |
| 同上 | `judge_g2_state` 210–241 | G2 三态/四态判定 |
| 同上 | `recover_result_from_entry` 249–302 | RESULT entry → 原始 receipt |
| 同上 | `JournalBackedExecutor.__init__` 598–615 | A1 同库约束 `A1_DB_MISMATCH` |
| 同上 | `_append_result_hook` 621–647 | before_store_commit 写 JOURNAL RESULT |
| 同上 | `_replay_behind` 649–712 | BEHIND replay（只写 state，不写 store） |
| 同上 | `execute_with_journal` 714–863 | 执行/恢复主链 |
| `execution_store.py` | `write_transaction` 54–76 | 本地 A1 事务边界（BEGIN IMMEDIATE） |
| 同上 | `_execute_once_body` 78–138 | 一次性执行 + before_commit + 本地落库 |
| 同上 | `restore_completed` 178–208 | 恢复原始 receipt 到 executions 表 |
| 同上 | `get_receipt` 173、`save_receipt` 210 | receipt 读取/补写 |
| `journal_client.py` | `get_entry` 144、`get_checkpoint` 159、`get_head` 174、`get_entries_from` 181、`verify_integrity` 66 | Journal 读/完整性 API |
| `journal_service.py` | `_append_with_idempotency` 222–258、`_resolve_idempotent` 260–269 | 服务端 `(operation_id,phase)`+payload_digest 幂等 |
| `journal_receipt_validator.py` | `validate_result_receipt` 142–231、`_validate_allocation_evidence` 59–136 | 统一证据验证入口 |
| `journal.py` | `result_envelope_version` 172、`result_payload_digest` 186 | envelope v1/v2 版本域 |
| `e1_runtime.py` | `compute_cross_layer_admission_digest` 165 | D_E 重算 |
| 同上 | `_restore_from_idempotent_lookup` 345–380、`_recover_submit` 410–500 | D11 submit 恢复链 |
| `cross_layer_bridge.py` | `submit_transition_e1` 446–455、`get_operation` 457–474、`must_recover` 139 | Bridge 恢复门禁 |

### 2.2 测试（只读，未运行）

- `tests/test_e1_9_c_integration.py`：`test_W02` 509、`test_W03` 523、`test_W04` 546、`test_W05` 566、`test_W06` 595。
- 本报告引用测试仅作"断言存在性"证据，未执行任何测试。

### 2.3 未执行（及原因）

- 全仓测试 / Cargo / Rust / Halo2 / 性能实验：任务禁止，且本阶段为只读设计审计。
- 非空游标 + 本执行器自身崩溃的组合故障注入：尚不存在，属 C2 验收项（Scenario R-10）。

---

## 3. 当前恢复架构与入口图

### 3.1 两条独立恢复链（源码确认）

```
链 A — JournalBackedExecutor（Journal 侧，工具类恢复）
  execute_with_journal(714)
   ├─ verify_integrity (739)                     [完整性门]
   ├─ judge_g2_state (745)                       [G2 判定]
   │    ├─ DIVERGED / ROLLBACK → fail closed (746-749)
   │    └─ BEHIND → _replay_behind (752)          [只写 E1CLocalState]
   ├─ local idempotency (757)                    [命中即 return，不写 store]
   ├─ RESULT in Journal (768) → recover_result_from_entry
   │    └─ store.restore_completed (777) + state.put_status (782) + set_sync (788)
   ├─ precompute evidence (796) → INTENT append (815)
   └─ execute_e1 + before_store_commit(RESULT) (835) → put_status (857) + set_sync (862)

链 B — cross_layer_bridge / e1_runtime（D11 submit 侧，权威存储恢复）
  must_recover (bridge 139/449)
   ├─ get_operation (457) → 权威 Operation 查询，关闭恢复门禁 (473)
   └─ e1_runtime:
        _restore_from_idempotent_lookup (345)   [STATE_CONFLICT/STORE_ERROR]
        _recover_submit (410)                   [BridgeUnavailable: restart+查询]
             重签？否  重扣 D10？否  dispatch？否
```

### 3.2 入口可达性（源码确认）

| 检查 | 结果 | 等级 |
| --- | --- | --- |
| `src/` 中 `JournalBackedExecutor(...)` 构造点 | **无**（仅测试构造） | `IMPLEMENTED_AND_CONFIRMED`（P-02） |
| `execute_with_journal` 在 `src/` 中的调用点 | 仅定义（714），无调用 | `IMPLEMENTED_AND_CONFIRMED` |
| `_recover_submit` / `_restore_from_idempotent_lookup` 调用 | 在 `e1_runtime.py` 主路径内部（736/756/476） | `IMPLEMENTED_AND_CONFIRMED` |
| Journal 侧恢复的统一生产入口 | **不存在** | `IMPLEMENTED_AND_CONFIRMED` |

结论：链 B 有运行时调用上下文；链 A 目前只在测试中被构造/调用，**生产未接入**。不得把测试构造描述为生产部署能力。

---

## 4. 状态定义及权威来源

以下为**待审计的逻辑状态**（设计抽象），不代表现有代码已逐一实现对应枚举。同一 operation 在某一时刻可同时处于多个视图的不同状态——这正是恢复不完整性的来源。

### 4.1 十个逻辑状态

| # | 状态 | 含义 | 权威来源 | 当前可判定性 |
| --- | --- | --- | --- | --- |
| S0 | 请求已接受、无 INTENT | 仅有调用方请求，Journal 无证据 | 无（仅内存请求） | 可判定（无 entry） |
| S1 | INTENT 已持久化 | Journal 有签名 INTENT | Journal（签名 entry） | `IMPLEMENTED_AND_CONFIRMED` |
| S2 | Dispatch 是否发生不确定 | INTENT 有、RESULT 无 | **无独立 Dispatch 事实证据** | `UNKNOWN`（知识缺口） |
| S3 | Dispatch 已完成、RESULT 未写 | S2 的可证子集 | 需独立 Dispatch 证据 | `UNKNOWN`（当前无此证据源） |
| S4 | Journal RESULT 已持久化 | 有签名 RESULT entry | Journal（签名 entry + envelope） | `IMPLEMENTED_AND_CONFIRMED` |
| S5 | ExecutionStore 已保存完成记录 | `executions` 表有行 | 本地 SQLite `executions` | `IMPLEMENTED_AND_CONFIRMED` |
| S6 | E1CLocalState 已恢复相应状态 | `e1c_status` 有行 | 本地 SQLite `e1c_status` | `IMPLEMENTED_AND_CONFIRMED` |
| S7 | 同步游标已推进 | `e1c_meta` 游标前进 | 本地 SQLite `e1c_meta` | `IMPLEMENTED_AND_CONFIRMED` |
| S8 | 恢复完成、重试安全返回原结果 | 多视图一致且可幂等返回 | 组合判定（S4+S5+S6+S7 一致） | `DESIGN_REQUIRED`（缺统一判定） |
| S9 | 冲突/证据缺失/无法判断 | 绑定冲突、验签失败、游标异常 | 各视图交叉 + 信任配置 | `IMPLEMENTED_AND_CONFIRMED`（fail-closed 点存在） |

### 4.2 三个持久化视图 + 一个独立边界

| 视图 | 存储 | 权威范围 | 与其他视图关系 |
| --- | --- | --- | --- |
| Journal | 独立 store（IPC 服务） | INTENT/RESULT/checkpoint/head，Ed25519 签名 | 与本地 SQLite **无跨存储原子性** |
| `executions` | 本地 SQLite | 完成记录、原始 receipt_json | 与 `e1c_*` **同库** |
| `e1c_status` | 本地 SQLite | 本地完成视图、receipt、per-op seq | 与 `executions` **同库双视图** |
| `e1c_meta` | 本地 SQLite | 全局同步游标 `last_applied_seq` | 同上 |

**关键事实**：`JournalBackedExecutor.__init__`（604–613）强制 `E1CLocalState` 与 `ExecutionStore` 使用同一 SQLite 数据库，路径不符抛 `A1_DB_MISMATCH`。因此 P-03 **不是**两个 SQLite 库之间的跨库事务问题，而是同库内 `e1c_*` 与 `executions` 两套视图的恢复完整性问题。Journal × 本地 SQLite 才是独立持久化边界（`write_transaction` 注释 60–63 明确不声称跨存储原子性）。

---

## 5. 状态转换表

> 字段完整列出；`Dispatch 许可` 取 允许 / 禁止 / 有条件允许。`Receipt 处理` 取 复用 / 恢复 / 拒绝 / 不可判断。
> **重要（R1-03）**：下表区分「当前实现」（BASE 源码实际行为）与「冻结目标」（C1 定义、待 C2～C5 实现）。凡标注"冻结目标"的转换**当前代码尚未实现**，不得读作现状。

### 5.1 当前实现（BASE 源码实际控制流）

| 当前状态 | 触发事件 | 前置条件（证据/验证） | 持久化动作 | Dispatch 许可 | Receipt 处理 | 后继状态 | 失败处理 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| S0 | 首次请求 | 绑定派生一致（725–731） | 无 | 允许（首次） | 无 | S1（先 append INTENT） | 派生不匹配 → fail closed |
| S1 | Dispatch | 请求身份已核对（725–731） | `append_intent`(815) 已落 | 允许（有新 INTENT） | 无 | S3→S4（RESULT hook） | INTENT 失败 → fail closed |
| **S1 / S2（当前实现）** | 重试、无 RESULT | 本地 `get_status` 未命中（757）、`get_entry(RESULT)` 为 None（768） | 重发 INTENT（幂等返回原 entry，815） | **允许——会再次 dispatch**（控制流 757→768→815→835） | 不可判断（不返回 receipt，继续 dispatch） | 进入 dispatch，尝试生成新 RESULT | 无 S2 拦截；无独立 Dispatch 事实验证 |
| S4 | RESULT 恢复（游标=0/不 BEHIND） | `validate_result_receipt` 通过（285）；见 §8.4 输入来源说明 | `restore_completed`(777)+`put_status`(782)+`set_sync`(788) | 禁止 | **恢复原始**（不重签） | S5+S6+S7（S8 判定未实现） | 验签失败 → `E1CReceiptInvalid` |
| S4→S7 | BEHIND replay | seq 连续/prev_digest/checkpoint/INTENT 顺序全过（668–706） | 仅 `put_status`(697) + `set_sync`(709) | 禁止 | 恢复原始到 **state only** | S6+S7（**S5 可能缺失**） | 任一失配 → `E1CStateDiverged` |
| S6+S7（幂等命中） | 再次重试 | `get_status` 命中（757） | 无 | 禁止 | 复用 local receipt | 直接 return（**跳过 S5**） | 绑定冲突 → `BINDING_CONFLICT` |
| S4 | 证据冲突/缺失 | 验签失败、D_E 失配、未知 Snapshot | 无 | 禁止 | 拒绝 | S9 | fail closed（`E1CReceiptInvalid`） |
| S5/S6 | 游标不一致 | G2=DIVERGED/ROLLBACK（746–749） | 无 | 禁止 | 拒绝 | S9 | fail closed，不 dispatch |

### 5.2 冻结目标（C1 定义，待 C2～C5 实现）

| 当前状态 | 触发事件 | 冻结目标行为 | Dispatch 许可（目标） | Receipt 处理（目标） | 后继状态（目标） | 失败处理（目标） | 归属 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| S1 / S2 | 重试、RESULT 缺失 | **停在 S2**，等待可信 Dispatch 事实；无事实则不得进入 Dispatch | **禁止自动重派** | 不可判断，不返回新 receipt | 保持 S2（INDETERMINATE） | UNKNOWN/INDETERMINATE，fail closed | C3（I-4） |
| S2 | 重试 + 有独立 Dispatch 事实证据 | 需可信事实证据才可判定可安全重试 | 有条件允许 | 视证据 | S4 或保持 S2 | 无证据 → 不重派 | C3 |
| S4+S5+S6+S7 | 一致性恢复完成 | 四视图交叉一致后判定恢复完成 | 禁止 | 复用原始 | S8 | 不一致 → reconciliation | C2（I-2） |

说明：
- **S1/S2 行是当前实现与冻结目标分歧最大的一行**：当前代码会重发 INTENT 后再次 dispatch（`CONTROL_FLOW_INFERRED`，W02 未测重试计数）；冻结目标要求无 Dispatch 事实时停在 S2 不重派（`DESIGN_REQUIRED`）。二者不可混读。
- "S6+S7 幂等命中 → 直接 return" 是 P-10 的控制流：replay 先写 `put_status`（697）并推进游标（709），随后幂等检查（757）命中即返回（763），**永不执行** `restore_completed`（777）。等级 `CONTROL_FLOW_INFERRED`，未动态故障注入复现。
- "S4 恢复"路径与"S4→S7 replay 路径"落库目标不同，是 C2 必须消解的分叉。
- §5.1 中"S5+S6+S7"未写 S8，因为 S8 统一判定本身尚未实现（`DESIGN_REQUIRED`，见 §11.2）。

---

## 6. Dispatch 决策表

| 问题 | 规则 | 证据 | 等级 |
| --- | --- | --- | --- |
| 什么证据足以证明 Dispatch 尚未发生？ | 当前**没有**独立、可信的 Dispatch 事实记录；Journal 无 RESULT 不足以证明 | 源码无 dispatch 事实持久化字段 | `IMPLEMENTED_AND_CONFIRMED`（缺失） |
| 什么证据只能证明 INTENT 已存在？ | `get_entry(phase="INTENT")` 命中（签名 entry） | `append_intent` 815、`get_entry` 144 | `IMPLEMENTED_AND_CONFIRMED` |
| 哪些情况必须进入不确定状态？ | INTENT 有、RESULT 无、无独立 Dispatch 事实（S2）；G2=DIVERGED/ROLLBACK（S9） | W02 断言 dispatched=1 而 result 无（509–521） | `CONTROL_FLOW_INFERRED` |
| 不确定状态能否自动重新 Dispatch？ | 当前实现：**会**——无 RESULT 时重发 INTENT（幂等）后再次 dispatch；冻结目标：**禁止**，无 Dispatch 事实不得重派 | 当前控制流 757→768→815→835（`CONTROL_FLOW_INFERRED`，W02 未测重试计数）；目标为 `DESIGN_REQUIRED`（I-4） | `CONTROL_FLOW_INFERRED`（现状）+ `DESIGN_REQUIRED`（目标） |
| 什么情况下允许返回已有 Receipt？ | 本地幂等命中（757）、RESULT 恢复成功（768–792）、链 B get_operation 命中 | 757/768/423，`TESTED`（W03/W04） | `IMPLEMENTED_AND_CONFIRMED` |
| 有外部副作用的工具，恢复保证是否成立？ | **不成立**。工具回调在 SQLite 事务内执行仅对确定性本地函数安全 | `execution_store.py` 类注释 18–23 | `IMPLEMENTED_AND_CONFIRMED` |

### 6.1 工具类别边界

| 类别 | 现有适用边界 | 能否外推 |
| --- | --- | --- |
| 确定性本地工具（MVP） | 事务内执行 + 结果同事务落库，重试幂等成立 | 仅此类 |
| 可能有外部副作用的工具（网络/API） | 当前假设**不适用**：副作用不可随事务回滚 | 禁止外推 |
| 仅 INTENT、无 RESULT 的崩溃窗口 | 属执行事实不确定（S2），不可推断可安全重派 | 禁止推断 |

**设计结论 C1-D1**：S2（INTENT 有、RESULT 无）默认禁止自动重新 Dispatch；除非引入独立可信的 Dispatch 事实证据（当前不存在）。该规则为 `DESIGN_REQUIRED`，C3（P-01/P-08）实现。

---

## 7. 两条恢复路径对比

| 维度 | 链 A：JournalBackedExecutor | 链 B：cross_layer_bridge / e1_runtime |
| --- | --- | --- |
| 权威状态 | Journal 签名 entry + 本地 SQLite | D11 权威 Operation store（get_operation） |
| 共享同一权威状态？ | 否（不同持久化域） | — |
| 恢复保证 | 恢复原始 receipt；但 replay 只写 state（P-10） | 查权威 receipt，命中一致则原样返回 |
| 是否触发 Dispatch？ | 主路径会 dispatch；恢复路径禁止（设计） | **从不 dispatch** |
| 是否重新签名？ | 否（恢复原始 receipt） | 否（明确 359/419） |
| 是否重新扣费？ | 不涉及 D10 | 否（明确 359/420） |
| 统一生产入口 | **无**（仅测试构造） | e1_runtime 主路径内有调用（736/756） |
| 生产构造/调用点 | `src/` 无构造点、无调用点 | `src/` 内有调用 |
| 证据验证 | `validate_result_receipt`（285，含 v2/v3+Allocation） | `_check_transition_receipt`（429/499） |
| 状态/证据等级 | `IMPLEMENTED_AND_CONFIRMED` + `CONTROL_FLOW_INFERRED` | `IMPLEMENTED_AND_CONFIRMED` |

**设计结论 C1-D2**：两条路径**不共享**同一权威状态、**不具备**相同恢复保证。**不得**因都叫"恢复"就认定已实现统一状态机。统一模型必须显式保留两条路径差异：链 A 需要 reconciliation 消解 state/store 分叉（C2），链 B 已具备"查权威、不重签、不重扣、不 dispatch"语义，可作为链 A 恢复设计的行为参照。

---

## 8. Receipt 与持久化边界

| 证据类别 | 由谁生成 | 保存在哪里 | 谁验证 | 恢复时是否复用原始 | 缺失/冲突/验签失败 |
| --- | --- | --- | --- | --- | --- |
| Budget Receipt（D10） | Coordinator | 本地/权威 | e1_runtime | 是（artifacts 携带） | fail closed，不重扣 |
| Execution Receipt（v2/v3） | Executor（Ed25519） | Journal RESULT envelope + `executions.receipt_json` | `validate_result_receipt`（285） | **是，原样**（302 返回 dict(receipt)） | `E1CReceiptInvalid`（293–294） |
| Allocation Receipt | Coordinator（独立签名域） | RESULT envelope v2（v3 receipt 场景） | `_validate_allocation_evidence`（59–136） | 是（随 envelope 恢复） | `ALLOCATION_*` fail closed (68–136) |
| Journal INTENT | Journal Service（Ed25519） | Journal | `verify_integrity`（739） | 幂等返回原 entry（269） | `IDEMPOTENCY_CONFLICT`/`INTEGRITY` |
| Journal RESULT envelope | Journal Service（Ed25519） | Journal | 写入：`_append_result`(175–220)；恢复：`recover_result_from_entry`（249–302） | 是（原始 receipt） | envelope 版本/摘要/签名失配 → 拒绝；输入来源差异见 §8.4 |
| Replay checkpoint/cursor | 本地 `E1CLocalState` | `e1c_meta` + checkpoint | `judge_g2_state`（210）、`_replay_behind`（649） | 游标重算推进 | DIVERGED/ROLLBACK → fail closed |

### 8.1 envelope 版本与字段绑定（源码确认）

- Receipt v2 ⇔ RESULT envelope v1；Receipt v3 ⇔ envelope v2（validator 180–185）；v1 四字段域、v2 八字段独立域（journal.py 172）。
- v3 强制 Allocation evidence；v1/v2 拒绝携带（`_append_result_hook` 633–637）。
- D_E 由 `compute_cross_layer_admission_digest` 从**已签名字段**重算，不自我证明（validator `_validate_allocation_evidence` 90–104）。
- 历史 Snapshot / Coordinator / key-id 由部署方信任表查定，未知即 fail closed（110–136）。

### 8.2 持久化边界（冻结）

1. `E1CLocalState` 与 `ExecutionStore` 在 A1 约束下**同一 SQLite 数据库**（604–613，路径不符 `A1_DB_MISMATCH`）。
2. 二者是同库内不同状态视图：`e1c_status`/`e1c_meta` vs `executions`。
3. `ExecutionStore.write_transaction()`（54–76）是**本地事务边界**（BEGIN IMMEDIATE）。
4. Journal 是**独立持久化边界**。
5. Journal 与本地 SQLite **不具备跨存储原子提交保证**（60–63）；RESULT 写与本地提交之间是 Saga window，靠 retry 恢复（594–595）。

### 8.3 R-10 四项共同字段（冻结口径）

`E1CLocalState` 与 `ExecutionStore` 的**共同字段仅四项**，逐项一致：

1. `operation_id`
2. `binding_digest`
3. `result`
4. `receipt`

单独检查项（**不计入**共同字段）：ExecutionStore 的 `state`（是否符合该结果的完成状态）、原始 Receipt 是否恢复而非重签、游标/checkpoint 是否正确、重试是否幂等、是否无重复 Dispatch、是否无重复 RESULT。`state`、游标/checkpoint 属各自视图独有，不得并入四项。

### 8.4 验证器 `intent_*` 输入来源：写入 vs 恢复（R1-01，源码核实）

`validate_result_receipt()` 的 `intent_executor_id` / `intent_binding_digest` 必须来自签名 INTENT 而非客户端（validator 注释 153–155）。两条路径取值来源**不同**：

| 路径 | 调用点 | `intent_executor_id` 来源 | `intent_binding_digest` 来源 | 等级 |
| --- | --- | --- | --- | --- |
| **写入路径** | `journal_service._append_result`(175–220) | `_signed_intent_for(op)` → `find_signed_entry`(335–336)，取签名 INTENT 的 `executor_id`(196) | 同一签名 INTENT 的 `envelope.binding_digest`(197) | `IMPLEMENTED_AND_CONFIRMED` |
| **恢复路径（主）** | `recover_result_from_entry`(249–302) | `entry.get("executor_id")`(288)——RESULT entry 自身字段（该字段由 Journal append 时从签名 INTENT 继承，journal.py 317–337/401–436） | `binding_digest` 入参(289)——主路径由调用方 derive_request_identity 派生 | 独立 INTENT 锚定：`DESIGN_REQUIRED` |
| **恢复路径（replay）** | `_replay_behind` → `recover_result_from_entry`(692–696) | 同上（RESULT entry 字段） | `bd = env.get("binding_digest")`(689)——取自 **RESULT envelope 自身** | 独立 INTENT 锚定：`DESIGN_REQUIRED` |

**结论**：写入阶段从服务端签名 INTENT 独立取得 `intent_*` 并验证，已实现（`IMPLEMENTED_AND_CONFIRMED`）。恢复路径的 `intent_*` 取自 RESULT entry 自带字段与调用方/envelope 参数，**未在恢复验证入口处独立从签名 INTENT 取得并交叉校验**；不能把写入阶段的绑定验证等同于恢复阶段的独立锚定验证。恢复侧独立 INTENT 锚定为 C4 设计要求（`DESIGN_REQUIRED`，I-6），当前未实现。注：RESULT entry 的 executor_id 虽在 append 时继承自签名 INTENT，但恢复入口未独立重取 INTENT 做交叉校验，故不记为已实现锚定。

---

## 9. 崩溃窗口矩阵

| 窗口 | 场景 | 崩溃点 | Journal 状态 | 本地状态 | 当前重试行为 | 等级 |
| --- | --- | --- | --- | --- | --- | --- |
| W01 | Dispatch 未发生 | INTENT 前/后 | INTENT 有或无 | store 无、state 无 | 视 G2；无 RESULT 时重发 INTENT | `CONTROL_FLOW_INFERRED` |
| W02 | Dispatch 已执行、RESULT 未写 | dispatch 后、RESULT 前 | INTENT 有、RESULT 无 | store 无、state 无 | 幂等未命中→重发 INTENT→**再次 dispatch** | `TESTED`（断言崩溃态）+ `CONTROL_FLOW_INFERRED`（重试） |
| W03 | RESULT 已写、本地提交前 | RESULT hook 后、本地提交前 | INTENT+RESULT 有 | store 无 | 直接 RESULT 恢复，restore_completed 落库 | `TESTED`（W03 523–544） |
| W04 | 本地提交失败重试 | 同 W03 | RESULT 有 | store 无 | 两次重试同 receipt、dispatch=1 | `TESTED`（W04 546–564，未直接断言 store） |
| W05 | BEHIND 多条目 replay | 游标落后 | 多条 RESULT | state 恢复、store 不 Fabricate | 只写 `E1CLocalState`，不写其他 op 的 store 行 | `TESTED`（W05 566–593） |
| W06 | replay 坏 digest | get_entries_from 篡改 | prev_digest 破坏 | — | `E1CStateDiverged` fail closed | `TESTED`（W06 595） |
| R-10 | 非空游标 + RESULT 已提交 + Store 回滚 | 同 W03 但游标>0 且由本执行器自身崩溃 | RESULT 有 | state 先被 replay 写、store 缺行 | **幂等命中直接 return，跳过 restore_completed** | `CONTROL_FLOW_INFERRED`（P-10，未动态复现） |

矩阵显示：W03/W04（直接 RESULT 恢复）与 W05（replay 只写 state）分别验证，但 R-10（两路径组合）未验证。测试未覆盖 ≠ 代码必然失败；R-10 为 C2 的必测场景。

---

## 10. P-01～P-10 与状态模型的映射

| 问题 | 根因类别 | 在状态模型中的位置 | 归属阶段 | 与统一模型关系 |
| --- | --- | --- | --- | --- |
| P-01 | 执行事实不确定 | S2（INTENT 有、RESULT 无） | C3 | 模型需显式表达"不可判定"，禁止据此重派 |
| P-02 | 入口装配缺失 | 链 A 生产入口（§3.2） | C3（上游前置） | 统一模型无生产入口则无法落地 |
| P-03 | 恢复完整性（同库双视图） | S4→S5/S6/S7 分叉 | C2 | reconciliation 消解 state/store 落库目标差异 |
| P-04 | 证据验证（绑定锚定） | S4 验签、binding_digest 独立锚定 | C4 | 恢复必须由签名 INTENT 提供 intent_* 输入 |
| P-05 | 信任配置装配 | S4 Allocation 证据（历史 Snapshot） | C4 | 恢复侧信任表生产装配缺失 |
| P-06 | 游标单调性 | S7（set_sync 无单调断言） | C2 | 游标推进必须单调，纳入 reconciliation |
| P-07 | 异常语义 | S9 恢复异常分类 | C5 | 结构化 INVALID/INCOMPLETE/UNKNOWN |
| P-08 | Dispatch 外部副作用 | S2/S3 工具类别边界（§6.1） | C3 | 本地工具假设不可外推 |
| P-09 | virgin cursor 行为 | S0/S1 游标=0 且 Journal 非空 | C5 | 状态模型需定义 virgin 下是否回放历史 |
| P-10 | 恢复完整性 + 幂等短路 | S6+S7 幂等命中跳过 S5（§5） | C2 | P-03 在非空游标 + 本执行器崩溃重试下的具体化 |

原始问题定义与证据等级保持不变（C1 不改 P 编号语义）。

---

## 11. 已实现 / 待实现 / UNKNOWN 清单

### 11.1 当前代码已实现且确认

- G2 四态判定与 fail-closed（746–749）；`IMPLEMENTED_AND_CONFIRMED`。
- RESULT 恢复复用原始 receipt（249–302）并落 store+state+sync（777–792）；`IMPLEMENTED_AND_CONFIRMED`，`TESTED`（W03）。
- 统一验证器 `validate_result_receipt`（v2/v3 + envelope v1/v2 + D_E + 历史 Snapshot）；`IMPLEMENTED_AND_CONFIRMED`。**限写入路径**：`_append_result`(193–210) 从签名 INTENT 独立取 `intent_*`；恢复路径的独立 INTENT 锚定未实现（§8.4，`DESIGN_REQUIRED`）。
- 服务端 `(operation_id,phase)`+payload_digest 幂等；`IMPLEMENTED_AND_CONFIRMED`。
- 链 B 查权威、不重签、不重扣、不 dispatch；`IMPLEMENTED_AND_CONFIRMED`。
- A1 同库约束 `A1_DB_MISMATCH`；`IMPLEMENTED_AND_CONFIRMED`。

### 11.2 设计要求（当前未实现）

- S8 统一"恢复完成"判定（多视图一致性）；`DESIGN_REQUIRED`。
- S2 禁止自动重新 Dispatch 的规则（当前代码会重派）；`DESIGN_REQUIRED`。
- 恢复路径独立 INTENT 锚定（写入路径已实现，恢复路径未实现；§8.4 / I-6）；`DESIGN_REQUIRED`。
- Replay 与幂等短路的先后顺序约束（§12 接口 I-1）；`DESIGN_REQUIRED`。
- 链 A 生产入口与信任装配；`DESIGN_REQUIRED`。

### 11.3 UNKNOWN

- S2 是否有独立 Dispatch 事实证据源：**无**（当前无字段）；`UNKNOWN`/`IMPLEMENTED_AND_CONFIRMED`（缺失）。
- W02 重试后是否实际重复 dispatch：**未动态验证**；`CONTROL_FLOW_INFERRED`。
- R-10 组合场景实际故障结果：**未动态验证**；`CONTROL_FLOW_INFERRED`。
- 生产实际信任配置 / 恢复入口部署：`UNKNOWN`（src 无构造点）。
- P-09 virgin 行为是否缺陷：`UNKNOWN`（设计取舍）。

---

## 12. C2～C5 依赖与接口约束

### 12.1 统一模型对下游的接口约束

| 接口 | 约束 | 消费阶段 |
| --- | --- | --- |
| I-1 Replay vs 幂等顺序 | replay 写 state + 推进游标后，**不得**因幂等命中而跳过 S5 的 `restore_completed`；恢复入口须可重入 reconciliation | C2 |
| I-2 落库目标一致 | 同一 op 的 RESULT 恢复与 replay 恢复须达到相同四字段视图（§8.3） | C2 |
| I-3 游标单调 | `set_sync` 推进须单调，回退须拒绝 | C2 |
| I-4 S2 禁止重派 | INTENT 有、RESULT 无、无 Dispatch 事实时禁止自动重派 | C3 |
| I-5 入口装配 | 链 A 须有生产构造点/调用点，恢复侧信任表同源 | C3/C4 |
| I-6 证据输入 | 恢复验签的 intent_* 必须来自签名 INTENT，非客户端 | C4 |
| I-7 异常分类 | S9 恢复异常可分类 INVALID/INCOMPLETE/UNKNOWN | C5 |
| I-8 virgin 决策 | S0/S1 游标=0 且 Journal 非空的行为写入文档 | C5 |

### 12.2 阶段依赖

```
C1（本阶段：冻结状态模型与入口语义）
 ├─ C3（P-02 入口 + P-01/P-08 Dispatch 边界）  ← 上游前置，先于 C2 落入口
 ├─ C2（P-03/P-10/P-06 reconciliation，R-10 故障注入验收）← 依赖 I-1/I-2/I-3
 ├─ C4（P-04/P-05 证据锚定与信任装配）← 可与 C2 并行，依赖 I-5/I-6
 └─ C5（P-07/P-09 异常语义与 virgin 决策）← 依赖 I-7/I-8

注：阶段"先入口后 reconciliation"的顺序建议来自 B-R1 统一口径；
    C1 只冻结模型，不执行任何阶段。
```

### 12.3 R-10 验收场景（C2 用，C1 不实现）

初始：本地已有≥1 完成记录、同步游标>0、新 op 无 ExecutionStore 完成记录。故障注入：新 op Dispatch 成功、Journal RESULT 成功写入、本地事务提交前失败。恢复后必须验证：① 返回原始 Receipt；② 不重新 Dispatch；③ ExecutionStore 完成记录存在；④ 四项共同字段（§8.3）逐项一致；⑤ 游标推进到正确 Journal 序号；⑥ 重试幂等；⑦ 无重复 RESULT / 新签名 Receipt。

---

## 13. 最终设计决策与未决问题

### 13.1 冻结的设计结论

| # | 结论 | 等级 |
| --- | --- | --- |
| D1 | 统一状态模型可覆盖两链的概念状态，但必须保留两链权威来源/恢复保证差异；链 A 需 reconciliation，链 B 作行为参照 | `DESIGN_REQUIRED` |
| D2 | S2（INTENT 有、RESULT 无）默认禁止自动重新 Dispatch，除非有独立 Dispatch 事实证据（当前无） | `DESIGN_REQUIRED` |
| D3 | RESULT 已存在但本地不完整时，恢复须满足：验签通过 + 四项共同字段一致 + S5 落库 + 游标单调，且复用原始 receipt 不重签 | `DESIGN_REQUIRED`（部分已实现 `IMPLEMENTED_AND_CONFIRMED`） |
| D4 | Replay 与幂等短路顺序须受 I-1 约束：幂等命中不得跳过必要的 S5 持久化修复 | `DESIGN_REQUIRED` |
| D5a | **写入阶段** INTENT 绑定锚定：`_append_result` 从服务端签名 INTENT 独立取 `intent_executor_id`/`intent_binding_digest` 传入验证器 | `IMPLEMENTED_AND_CONFIRMED`（journal_service 193–210） |
| D5b | **恢复阶段**独立 INTENT 锚定：恢复验证入口未独立从签名 INTENT 取 `intent_*`（取自 RESULT entry 字段与调用方/envelope 参数），须在 C4 补齐 | `DESIGN_REQUIRED`（§8.4，I-6） |
| D5c | 原始 Receipt 原样恢复落 store+state、禁止重签（RESULT 直接恢复路径） | `IMPLEMENTED_AND_CONFIRMED`（777–792，`TESTED` W03） |
| D6a-1 | **Dispatch 前拒绝**（此阶段 Dispatch 尚未发生）：G2 `LOCAL_STATE_DIVERGED`(746–747)、`ROLLBACK_SUSPECTED`(748–749)、本地 `BINDING_CONFLICT`(759–762)、Journal 完整性 `E1CIntegrityFailure`(737–741)、派生不匹配(725–731) | `IMPLEMENTED_AND_CONFIRMED` |
| D6a-2 | **恢复验证阶段拒绝**（仅阻止无效 RESULT 被恢复，不涉及新 Dispatch）：验签/版本/envelope/D_E/Snapshot 失败 `E1CReceiptInvalid`(261–301) | `IMPLEMENTED_AND_CONFIRMED` |
| D6a-3a | **Dispatch 后、本地拒绝发起 append**：`_append_result_hook`(621–647，经 `before_store_commit` 回调) 中的 `ALLOCATION_EVIDENCE_INCOMPLETE/MISSING/NOT_ALLOWED`(632–637) 在调用 `self._client.append_result(...)`(639) **之前**抛出——**未发起** RESULT append，服务端必然未收到该请求。`before_commit` 在 `execute()` **已产生签名 Receipt 之后**、本地行 INSERT/commit 之前执行（`execution_store._execute_once_body` 85–90、116–137），故此失败**不等于 Dispatch 未发生**，也**不撤销**已发生的外部副作用 | `IMPLEMENTED_AND_CONFIRMED` |
| D6a-3b | **Dispatch 后、RESULT append 结果不可确认**：`_append_result_hook` 的 `RESULT_*`(646–647) 来自 `JournalClientError`。其中服务端明确错误码（`_call` 54–58 的 `ok=false`）表示服务端**拒绝**该 append；但 `BAD_RESPONSE`（`_call` 52–53/60–61 响应 malformed/缺 result；`_entry_result` 198–206 返回无 entry / phase 不符 / idempotent 非 bool）是在 **append 调用已发出之后**的响应/返回校验失败，客户端**无法确认服务端是否已持久化 RESULT**。此情形标记 `RESULT_PERSISTENCE_UNKNOWN`（持久化结果待查询），**不得仅凭客户端异常断言 RESULT 不存在**；恢复策略须以重新查询权威 Journal 的 RESULT（`get_entry(operation_id, "RESULT")` 144–157）为准。同样**不等于 Dispatch=0、不撤销外部副作用** | `IMPLEMENTED_AND_CONFIRMED`（本地拒写状态）；结果归属 `RESULT_PERSISTENCE_UNKNOWN` 为 `DESIGN_REQUIRED` |
| D6b | S2 未知状态阻断自动重派：当前**无**独立 Dispatch 事实证据，代码在 RESULT 缺失时重发 INTENT 后再次 dispatch，**未实现拦截**；须在 C3 实现 | `DESIGN_REQUIRED`（§5.1/§5.2，I-4） |
| D7 | 当前代码已实现：G2/验签/RESULT 直接恢复/服务端幂等/链 B；设计要求（未实现）：S8 统一判定、S2 禁重派、I-1 顺序、链 A 生产入口 | 混合（逐项标注） |

D6a 阶段语义注记（R1-R1 勘误）：

- `ROLLBACK_SUSPECTED` 的含义是**无法取得充分可信证据、因此拒绝继续**（`judge_g2_state` 220–236：Journal 无 head、本地游标超前于权威、同 seq checkpoint 缺失、checkpoint digest 非字符串），**不是**"凭证无效"或"已确认的数据冲突"；只有 237–238 行同 seq checkpoint digest 不相等才判 `LOCAL_STATE_DIVERGED`（已确认冲突）。
- D6a-1 与 D6a-2 的拒绝发生在 Dispatch 前或纯恢复验证路径，可表述为"未进入新 Dispatch"；D6a-3a/3b 的拒绝发生在 Dispatch 已产生签名 Receipt 之后，**不得表述为 Dispatch=0**。全文任何 fail-closed 均不宣称撤销已发生的外部副作用。
- D6a-3a 与 D6a-3b 的区分：`ALLOCATION_EVIDENCE_*` 在 `append_result` 客户端调用前触发，可确定服务端未收到 append；`RESULT_*` 中 `BAD_RESPONSE` 类在 append 调用已发出后由响应/返回校验失败触发，客户端无法确认服务端是否持久化，标记 `RESULT_PERSISTENCE_UNKNOWN`，须重查权威 Journal 判断实际状态。服务端 `_append_with_idempotency`(222–258) 的权威 fallback(231–247) 会在 fast-index 丢失时扫描签名 Journal 复用已写 entry，进一步说明"客户端异常 ≠ 服务端未写入"。

### 13.2 未决问题（C1 不解决）

1. 独立 Dispatch 事实证据是否需要、如何持久化（C3 决策）。
2. 链 A 生产入口与恢复侧信任表的具体装配（C3/C4）。
3. S8"恢复完成"判定的具体字段与比较规则（C2）。
4. virgin cursor（S0/S1 + 非空 Journal）是否回放历史前缀（C5 决策）。
5. 恢复异常结构化分类是否实现（C5 决策）。

### 13.3 诚实边界

- 本报告为只读设计审计，未运行任何测试、Cargo、Rust、Halo2 或性能实验。
- P-10 / W02 重试重复 dispatch 为 `CONTROL_FLOW_INFERRED`，未动态故障注入。
- "TESTED" 仅指源码中测试断言存在，非形式化证明。
- 链 A 生产未接入为源码确认事实；不把测试构造描述为生产部署能力。
- 不声称跨存储原子性、exactly-once、形式化安全或通用 Agent 工具恢复保证。

---

## 14. Git 交付记录

| 项 | 值 |
| --- | --- |
| C1 BASE SHA | `27ce879b6b1f928c924f058227359ff0920d1041` |
| C1 工作分支 | `p2-5-1-c-2-b2-3-1-b1-4-6-c1-recovery-state-model` |
| C1 父提交 | `27ce879`（BASE） |
| R1 BASE SHA | `31956c073592cb3c4fed028635af044e9f185869`（C1 提交） |
| R1 工作分支 | `p2-5-1-c-2-b2-3-1-b1-4-6-c1-r1-evidence-correction` |
| R1 父提交 | `31956c0`（R1 BASE） |
| R1-R1 BASE SHA | `5780798f7f49bdf5df594fd803210ec81a8170a7`（C1-R1 提交） |
| R1-R1 工作分支 | `p2-5-1-c-2-b2-3-1-b1-4-6-c1-r1-r1-failclosed-stage-correction` |
| R1-R1 父提交 | `5780798`（R1-R1 BASE） |
| HEAD | 承载本报告的唯一提交（提交后见最终汇报；完整 SHA 见 §1.2 说明） |
| 唯一文件变更 | `docs/research/B2-3-1-B1-4-6-C1-unified-recovery-state-model.md` |
| `git diff --check` | 提交前执行，结果见最终汇报 |
| 三方 SHA | 本地 HEAD / `refs/remotes/origin/` / `ls-remote` 核验见最终汇报 |
| worktree | clean |

状态标记：`B1-4.6-C1 RECOVERY STATE MODEL FROZEN — READY FOR INDEPENDENT REVIEW`

---

## 15. R1 修订记录 — Evidence-Level & Transition-Semantics Correction

### 15.1 R1-01：拆分 D5 写入验证与恢复验证

- **源码依据**：`journal_service._append_result`(175–220) 从 `_signed_intent_for`(335–336) 取得签名 INTENT，取 `intent_executor_id`(196)/`intent_binding`(197) 传入 `validate_result_receipt`(203–210)；恢复路径 `recover_result_from_entry`(285–292) 的 `intent_executor_id=entry.get("executor_id")`(288)、`intent_binding_digest=binding_digest`(289)，replay 时 `bd=env.get("binding_digest")`(689)。
- **当前实现 vs 设计目标**：写入阶段 INTENT 绑定锚定 = `IMPLEMENTED_AND_CONFIRMED`；恢复阶段独立 INTENT 锚定 = `DESIGN_REQUIRED`（恢复入口未独立重取签名 INTENT 交叉校验）。
- **修订落点**：新增 §8.4 三路径对照表；§8 表格 RESULT envelope 验证行补写入/恢复双调用点；§11.1 验证器条目限定"写入路径已实现"；§11.2 补恢复侧 INTENT 锚定；§13 D5 拆为 D5a/D5b/D5c。

### 15.2 R1-02：修正 D6 对 S2 的证据等级

- **源码依据**：`execute_with_journal` 控制流——本地 `get_status`(757) → `get_entry(RESULT)`(768) → `append_intent`(815) → `execute_e1` dispatch(835)。S2（INTENT 有、RESULT 无）无独立 Dispatch 事实字段；RESULT 缺失时代码重发 INTENT 后再次 dispatch。
- **当前实现 vs 设计目标**：fail-closed 按阶段分三类（详见 §13.1 D6a-1/2/3）——Dispatch 前拒绝（`BINDING_CONFLICT`/G2 `DIVERGED`+`ROLLBACK_SUSPECTED`/完整性/派生失败）、恢复验证拒绝（`E1CReceiptInvalid`）均为 `IMPLEMENTED_AND_CONFIRMED` 且未进入新 Dispatch；**Dispatch 后 RESULT 持久化拒绝**（`_append_result_hook`，经 `before_commit` 在签名 Receipt 之后触发）同为 `IMPLEMENTED_AND_CONFIRMED`，但**不等于 Dispatch=0**。其中 `ALLOCATION_EVIDENCE_*` 在 `append_result` 调用前触发、未发起 append（D6a-3a）；`RESULT_*` 是 append 调用/响应校验失败，服务端可能已写入，客户端无法确认时标记 `RESULT_PERSISTENCE_UNKNOWN`、须重查权威 Journal（D6a-3b）。S2 阻断自动重派 = `DESIGN_REQUIRED`（当前未实现拦截）。
- **修订落点**：§13 D6 拆为 D6a/D6b（R1-R1 进一步将 D6a 按阶段拆为 D6a-1/2/3）；§6 Dispatch 决策表"不确定状态能否自动重派"行区分现状/目标；§5.2 冻结目标表明确 S2 拦截为待实现。

### 15.3 R1-03：状态转换表区分当前实现与冻结目标

- **修订落点**：§5 拆为 §5.1 当前实现（BASE 实际控制流）与 §5.2 冻结目标（C1 定义、C2～C5 实现）。S1/S2 行原把"禁止自动重派/停在 S2/fail closed"写成当前实现，现明确标注为冻结目标；当前实现行如实记录"允许——会再次 dispatch"。
- **依据**：源码控制流 757→768→815→835（`CONTROL_FLOW_INFERRED`，未动态故障注入）；W02 断言崩溃态 dispatched=1，未测重试计数。

### 15.4 全文一致性检查结果

对 §1～§14 做有限范围检查，未发现需追加修正的同类错误；本次已修正项均限于上述三处及其关联交叉引用：

| 检查项 | 结果 |
| --- | --- |
| `DESIGN_REQUIRED` 写成 `IMPLEMENTED_AND_CONFIRMED` | D5/D6 已修正；其余未发现 |
| 写入时验证描述成恢复时验证 | §8.4 已明确区分；其余未发现 |
| 测试构造路径描述成生产装配 | §3.2/§7 原文已正确标注"生产未接入"，未改动 |
| `CONTROL_FLOW_INFERRED` 误写成动态复现 | §5/§6/§9/§13.3 均标注"未动态故障注入"，未改动 |
| 状态目标描述成当前控制流 | §5 已拆分；D2 保留为 `DESIGN_REQUIRED` 未写成已实现 |
| fail-closed 范围不当扩大 / 阶段语义混同 | D6a 已按阶段拆为 D6a-1（Dispatch 前）、D6a-2（恢复验证）、D6a-3（Dispatch 后 RESULT 持久化）；`before_commit` 在签名 Receipt 之后，不宣称 Dispatch=0 或撤销外部副作用；D6a-3a `ALLOCATION_*` 为 append 调用前本地拒绝、未发起 append；D6a-3b `RESULT_*` 为 append 调用/响应校验失败，不断言服务端未写入，`RESULT_PERSISTENCE_UNKNOWN` 须重查权威 Journal；`ROLLBACK_SUSPECTED` 为证据不足而非凭证无效；D6b 归入设计要求 |

### 15.5 未验证事项与边界声明

- 本次**没有修改生产代码和测试**，**没有运行测试**，**没有进入 C2**。
- `CONTROL_FLOW_INFERRED` 仍然**不是**动态故障注入复现；S2 重试重复 dispatch、R-10 组合场景均未动态验证。
- 恢复路径独立 INTENT 锚定的准确实现等级为 `DESIGN_REQUIRED`（基于源码核实：恢复入口未独立查签名 INTENT）；RESULT entry 的 executor_id 在 append 时继承自签名 INTENT，但恢复入口未独立交叉校验，故不记为已实现锚定。
- "TESTED" 仅指测试断言存在，非形式化证明。

---

## 16. R1-R1 修订记录 — Fail-Closed Stage Semantics Correction

### 16.1 修订背景与范围

独立核查指出 C1-R1 的 D6a 把不同阶段的 fail-closed 混在同一项下，尤其把 `_append_result_hook` 的 `ALLOCATION_*` 与 Dispatch 前拒绝并列，可能误导为"Hook 失败时 Dispatch=0"。本轮为单点语义勘误：仅修订报告，不重做审计、不改生产代码/测试、不进 C2。

### 16.2 三处修订与源码依据

| 修订 | 落点 | 源码依据 | 修订内容 |
| --- | --- | --- | --- |
| R1-R1-01 D6a 分类措辞 | §13.1 | `execution_store._execute_once_body`(85–90、116–137)：`execute()`(117) → 签名 Receipt(125) → `before_commit`(128–129) → INSERT/commit(131–137)；`journal_backed_executor._append_result_hook`(621–647)、`execute_with_journal`(737–749、759–762) | D6a 拆为 D6a-1（Dispatch 前拒绝）/ D6a-2（恢复验证拒绝）/ D6a-3（Dispatch 后 RESULT 持久化拒绝）；`before_commit` 在签名 Receipt 之后执行，**不等于 Dispatch=0、不撤销外部副作用** |
| R1-R1-02 `ROLLBACK_SUSPECTED` 语义 | §13.1 D6a 注记 | `judge_g2_state`(220–238)：EMPTY_JOURNAL / 本地游标超前 / checkpoint 缺失 / digest 非字符串 → ROLLBACK_SUSPECTED；仅 digest 不等(237–238) → LOCAL_STATE_DIVERGED | 描述为"证据不足、拒绝继续"，不归类为凭证无效或已确认冲突 |
| R1-R1-03 交叉引用一致 | §15.2、§15.4 | 同上 | 同步阶段三分法；全文不再暗示所有 fail-closed 都在 Dispatch 前 |
| R1-R1-R1-01 RESULT append 结果精确化（本轮） | §13.1 D6a-3a/3b、§15.2、§15.4、§16 | `journal_backed_executor._append_result_hook`(621–647，本地拒绝 632–637 在 `append_result`(639) 前；`RESULT_*` 646–647 来自客户端异常)；`journal_client._call`(50–62，ok=false 54–58 / BAD_RESPONSE 52–53/60–61)、`append_result`(137–142)、`_entry_result`(198–206)；`journal_service._append_with_idempotency`(222–258，权威 fallback 231–247) | D6a-3 拆 3a/3b：`ALLOCATION_*` 为 append 调用前本地拒绝、未发起 append；`RESULT_*` 为 append 调用/响应校验失败，客户端无法确认服务端是否持久化 → `RESULT_PERSISTENCE_UNKNOWN`，须重查权威 Journal；不再一概断言"拒绝写 RESULT" |

### 16.3 当前实现与设计目标的区分

- 三类 fail-closed 均为**当前代码已实现**（`IMPLEMENTED_AND_CONFIRMED`），但**发生阶段不同**：D6a-1/D6a-2 未进入新 Dispatch；D6a-3a/3b 在 Dispatch 产生签名 Receipt 之后。
- D6a-3a 的 `ALLOCATION_*` 本地拒绝可确定 append 未发起、服务端未收到；D6a-3b 的 `RESULT_*` 中 `BAD_RESPONSE` 类无法确认服务端是否写入，标记 `RESULT_PERSISTENCE_UNKNOWN`（`DESIGN_REQUIRED`，恢复须重查权威 Journal）——这是**待查询语义**，不是"服务端未写入"的事实断言。
- S2 阻断自动重派仍为 `DESIGN_REQUIRED`（当前未实现，C3），本轮未改动。
- 未把任何 fail-closed 表述为"Dispatch 未发生"或"撤销已发生的外部副作用"。

### 16.4 交付信息与未验证事项

| 项 | 值 |
| --- | --- |
| BASE SHA | `19e43511009d95d7b44995c05adb5f39b8c36735`（C1-R1-R1 提交） |
| 工作分支 | `p2-5-1-c-2-b2-3-1-b1-4-6-c1-r1-r1-r1-result-outcome-precision` |
| 父提交 | `19e4351`（= BASE） |
| HEAD SHA | 承载本报告的唯一提交（提交后见最终汇报） |
| 唯一文件变更 | `docs/research/B2-3-1-B1-4-6-C1-unified-recovery-state-model.md` |
| 测试状态 | 未新增测试、未运行任何测试；无 Cargo/Rust/Halo2/性能实验 |
| `git diff --check` | 提交前执行，结果见最终汇报 |

未验证事项：本阶段为源码静态核对，未做 Dispatch 后 Hook 故障注入动态复现；`before_commit` 失败导致本地事务回滚而 Dispatch 已发生这一后果，依据源码控制流与 docstring（`execution_store` 85–90）确认，非运行时观测。"客户端 `RESULT_*` 异常时服务端是否已持久化"未做故障注入复现，`RESULT_PERSISTENCE_UNKNOWN` 与重查权威 Journal 的恢复策略为 `DESIGN_REQUIRED`（源码依据：`_call`/`_entry_result` 的 BAD_RESPONSE 在 append 调用后触发；服务端权威 fallback 231–247）。rest 结论（D5 写入/恢复锚定、D6b、§5 分栏、P-10 控制流推导 vs 动态复现）本轮未改动，保持 C1-R1 既有等级。

状态标记：`B1-4.6-C1-R1-R1-R1 RESULT OUTCOME PRECISION PUSHED — READY FOR INDEPENDENT REVIEW`
