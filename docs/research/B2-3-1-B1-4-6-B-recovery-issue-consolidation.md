# B1-4.6-B — Recovery Issue Consolidation & Implementation Dependency Audit

## 1. 执行摘要

本报告基于已完成的 B1-4.6-A 只读审计及其 R1 修订，对 P-01～P-10 做整体归并、依赖分析与后续阶段划分。**本阶段是只读分析与文档编写**：未修改任何生产代码、测试、Journal 协议、Receipt 格式、数据库 schema 或运行时配置；未运行全仓测试、Cargo、Rust、Halo2 或性能实验；未启动本地 Journal 服务；未实施任何 P-01～P-10 修复；不宣布恢复问题已解决。

核心结论（先于正文给出，便于决策）：

1. **P-01～P-10 不是十个独立 bug，而是四个根因域的交叠**：恢复完整性/落库一致性（P-03、P-10）、Dispatch 不确定性（P-01、P-02、P-08）、证据验证与信任装配（P-04、P-05）、游标与异常语义（P-06、P-07、P-09）。强行压成"幂等性问题"或"恢复问题"会掩盖依赖顺序。
2. **P-10 不是 P-03 的重复，也不是"补一次 `restore_completed()`"能独立解决**：它是 P-03 在"非空游标 + 本执行器自身崩溃重试"下被**幂等短路固化**的具体化。修复必须放在统一恢复入口/可重入 reconciliation 的语境中，否则只补单一路径会漏掉 Replay→游标推进→幂等命中这条链。
3. **P-01 的重复 Dispatch 与 P-02 的"无独立恢复入口"表面相似但根因不同**：P-01 是"INTENT 存在不能证明 Dispatch 未发生"的**状态不可判定**；P-02 是"生产无恢复调用点"的**入口缺失**。二者共享"缺少可判定的恢复状态机"这一上游依赖，但不是同一问题，不能合并实现。
4. **四类幂等必须分开**：Journal 服务端按 `(operation_id, phase)` + 内容 `payload_digest` 幂等；客户端重试无独立幂等层（靠服务端）；ExecutionStore 按 `operation_id` + binding 幂等且 FAILED 不重跑；Replay 靠"先写 `E1CLocalState` + 幂等命中"实现消费幂等。四者语义不同，混为一谈会导致错误合并。
5. **证据验证链已被 B1-4.5 覆盖写入侧与恢复侧的 `validate_result_receipt()` 共用**，但缺口在"装配"（P-05，恢复侧信任表无生产构造点）与"锚定"（P-04，replay 的 binding_digest 自证），不在签名算法本身。**签名有效 ≠ 跨层绑定有效**。
6. **建议顺序**：B-C1 冻结恢复状态模型与入口语义（无具体 P 归属，作为共同上游）；B-C2 统一落库与一致性 reconciliation（含 P-03、P-10、P-06）；B-C3 Dispatch 不确定性与外部副作用边界（含 P-01、P-08）；B-C4 证据锚定与信任配置装配（含 P-04、P-05）；B-C5 异常语义与 virgin cursor 行为决策（含 P-07、P-09）。这是**建议**，本阶段不执行。

## 2. 基线与审计方法

| 项目 | 内容 |
| --- | --- |
| Repository | `kaikai-cao/online-agent-budget-lab` |
| 本地仓库 | `D:\Research\_publish\online-agent-budget-lab` |
| BASE SHA | `43252b47a6f53c5ecb8d546894cefece51721c0e` |
| BASE 分支 | `p2-5-1-c-2-b2-3-1-b1-4-6-a-r1-report-correction` |
| 工作分支 | `p2-5-1-c-2-b2-3-1-b1-4-6-b-issue-consolidation` |
| 父提交（R1 报告提交） | `670226609f8f34bbaa31a2aa2ab6a89d7dfca924` |
| HEAD（报告提交前） | `43252b47a6f53c5ecb8d546894cefece51721c0e`（= BASE） |
| 唯一文件变更 | `docs/research/B2-3-1-B1-4-6-B-recovery-issue-consolidation.md`（新增） |

只读门禁（开始前逐项确认）：仓库路径与 `origin` 正确；当前分支恰为 BASE 分支；HEAD 精确等于 BASE；worktree 与 index clean（`git status --porcelain` 为空）；父提交为 `6702266`；BASE 远端分支 SHA 与本地一致；新工作分支本地与远端均不存在。全部通过后才创建分支。`.git/AUTO_MERGE.lock` 为既有 warning，仅记录、未触碰。未执行 reset、clean、gc、prune、rebase、amend 或 force push，未修改 Git remote/fetch 配置。

> **B1-4.6-B-R1 勘误（仅报告文字修正）**：本文件在 B-R1 阶段做三处精度修正，**不改变 P-01～P-10 的问题定义、证据等级、根因归并结论与实现建议**。（1）统一阶段归属：P-06 归 B-C2，P-09 归 B-C5，全文摘要/依赖图/阶段表/最终建议消除冲突；（2）R-10 字段口径：E1CLocalState 与 ExecutionStore 的**共同字段为四项**（`operation_id`、`binding_digest`、`result`、`receipt`）逐项一致，`state`/游标/checkpoint 等列为单独检查项；（3）P-03 数据库边界：明确 E1CLocalState 与 ExecutionStore 在**同一 SQLite 数据库**（默认路径来自 ExecutionStore，`A1_DB_MISMATCH` 强制同库），P-03 是同库双视图一致性问题，Journal×本地才是独立持久化边界且无跨存储原子事务。B-R1 BASE = `b80f025252e6c79fa341dcf3d50045ccd10778c3`（本报告原提交），新分支 `p2-5-1-c-2-b2-3-1-b1-4-6-b-r1-report-correction`，父提交须为该 BASE；HEAD 与最终 SHA 见交付答复。上述表格为 B 阶段原始基线，保留作为历史记录。

审计方法：以 B1-4.6-A/R1 报告和 B1-4.5 系列报告为**问题定义输入**，以**当前 BASE 实际源码与测试**为行为裁定依据。对每个问题区分四类证据：审计报告记录的现象、BASE 源码可确认的行为（SOURCE_CONFIRMED）、已有测试实际覆盖的行为（TEST_CONFIRMED）、尚未验证的推导或假设（CONTROL_FLOW_INFERRED / UNKNOWN）。报告描述若与源码不一致，以源码为准并记录差异（见 §10）。

实际核查的源码（BASE）：

| 文件 | 核查要点 |
| --- | --- |
| `src/online_budget/journal_backed_executor.py` | `E1CLocalState`（99）、`get_status`(151)/`put_status`(164)/`get_sync`(186)/`set_sync`(192)、`judge_g2_state`(210)、`recover_result_from_entry`(249)、`_replay_behind`(649)、`execute_with_journal`(714)；`src/` 中该类无构造点、`execute_with_journal` 无调用点 |
| `src/online_budget/execution_store.py` | `_execute_once_body`(78)、`execute_once`(140)、`restore_completed`(178)、`get_receipt`(173)、`save_receipt`(210)；命中即返回、冲突 `OperationBindingConflict`、FAILED 不重跑 |
| `src/online_budget/journal_service.py` | `_append_result`(175)、`_append_with_idempotency`(222)、`_resolve_idempotent`(260)、`_signed_intent_for`(335)；写入侧从签名 INTENT 取 executor_id/binding_digest |
| `src/online_budget/journal_idempotency.py` | `IdempotencyStore`、`payload_digest_for`(124)、`find_signed_entry`(133)；`(operation_id, phase)` 键 + 内容 digest |
| `src/online_budget/journal_receipt_validator.py` | `validate_result_receipt`(142)、`_validate_allocation_evidence`(59)、未知 snapshot/coordinator/key-id fail closed |
| `src/online_budget/e1_runtime.py` | `compute_cross_layer_admission_digest`(165)、`_restore_from_idempotent_lookup`(345)、`_recover_submit`(410)；D11 submit 侧独立恢复链 |
| `src/online_budget/cross_layer_bridge.py` | `must_recover`(139) 与恢复触发点；独立于 Journal 恢复链 |
| `src/online_budget/journal_service_config.py` | `allocation_trust_snapshots` 字段(59)、`from_dict`(151)；写入侧信任来源 |
| 测试（只读，未运行） | `tests/test_e1_9_c_integration.py`：W01–W08、AV3_01–AV3_09；`tests/test_e1_9_b_recovery.py`：R01–R07、RV3_01–RV3_03 |

未执行的测试及原因：遵循任务禁令，未运行任何测试、未启动本地 Journal 服务、未构建 Rust、未运行 Halo2 E2E 或性能实验。所有"测试覆盖"描述仅指源码中断言的存在与内容，非本次实际执行结果。

## 3. P-01～P-10 问题矩阵

证据等级定义：`SOURCE_CONFIRMED` = 当前 BASE 源码可直接确认；`TEST_CONFIRMED` = 已有测试断言明确覆盖（本次仅读源码，未执行）；`CONTROL_FLOW_INFERRED` = 源码控制流推导、未动态复现；`UNKNOWN` = 无源码/测试证据或需生产信息。

| ID | 简要描述 | 根因类别 | 影响对象 | 触发条件（必要） | 证据等级 | 现有测试 | 缺失测试（最小） | 实现依赖 | 建议归属 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **P-01** | INTENT-only 窗口重试可再次 Dispatch | 状态机（不可判定） | Dispatch、Receipt | INTENT 存在、RESULT 不存在、以相同 pending 重试；工具可能已执行过 | SOURCE_CONFIRMED（再次 dispatch 路径）；重试后副作用 UNKNOWN | W01/W02/E03 仅断言崩溃态 | W02 重试后 dispatch 计数与副作用断言 | P-02（入口语义）、P-08（副作用边界） | 统一恢复状态机 |
| **P-02** | 生产无独立恢复/重放入口与装配 | 配置装配 | 整个恢复链 | `src/` 无 `JournalBackedExecutor` 构造点、无 `execute_with_journal` 调用点 | SOURCE_CONFIRMED | 无（构造/调用均在 tests） | 独立恢复入口的存在性与调用测试 | 无（上游前置） | 独立机制（先冻结入口语义） |
| **P-03** | Replay 恢复只写 E1CLocalState、不写 ExecutionStore | 同一 SQLite 库内两套状态视图的一致性/落库语义 | E1CLocalState、ExecutionStore（同一数据库的两套视图） | G2=BEHIND，RESULT 由 replay 恢复到 state | SOURCE_CONFIRMED；TEST_CONFIRMED（W05 断言不 fabricate store 行） | W05；AV3_04（replay 验证据） | replay 后 `store.get_receipt()` 存在的断言（若要求一致） | P-02（入口语义）、P-10（组合场景） | 统一恢复状态机（reconciliation） |
| **P-04** | Replay 的 binding_digest 取自 envelope 自身，缺 INTENT 独立锚定 | 证据验证 | Receipt、Journal envelope | `_replay_behind()` 用 `bd = env["binding_digest"]` 作 `intent_binding_digest` | SOURCE_CONFIRMED；负向测试缺失 | AV3/RV3 有恢复重验，无该错配负向 | RESULT binding_digest ≠ 签名 INTENT binding_digest 的 replay 负向 | P-05（同属信任装配域，可同阶段） | 独立机制（验证器传参） |
| **P-05** | 恢复侧历史 Snapshot 信任配置无生产装配 | 配置装配 | Receipt 验证、D_E | 恢复侧信任表由构造器注入，`src/` 无构造点 | SOURCE_CONFIRMED；生产实际配置 UNKNOWN | 测试 helper 显式注入同一份配置 | 生产装配与同源校验、未知 Snapshot 恢复 fail-closed | P-02（装配入口） | 独立机制（装配） |
| **P-06** | `set_sync()` 无单调性断言 | 状态机 | E1CLocalState 游标 | 任何直接调用 `set_sync()` 写入更小 seq | SOURCE_CONFIRMED；回退防护仅 PARTIALLY CONFIRMED | R04/R07 验证 G2 层阻断，无 `set_sync` 直接回退测试 | 直接写更小 seq 的负向测试 | P-02（状态模型） | 统一恢复状态机 |
| **P-07** | 恢复异常无结构化 INVALID/INCOMPLETE/UNKNOWN 分类 | 状态机（错误语义） | 上层恢复策略 | 恢复失败时错误码被拼入 message | SOURCE_CONFIRMED | AV3_03 断言 message 含 `ALLOCATION_INVALID` | 上层按结构化状态分支的测试 | P-02（状态模型） | 统一恢复状态机（可选） |
| **P-08** | 外部副作用工具边界仅文档约束 | 策略/强制 | Dispatch、工具 | 使用 network/API 等有副作用工具 | SOURCE_CONFIRMED（无代码门） | Stub/真实 gate 均为确定性本地工具 | 有副作用工具被拒绝的负向测试（若选代码强制） | P-01（Dispatch 语义） | 独立机制（决策：强制 or 部署约束） |
| **P-09** | G2 `local_seq==0` 直接 OK，不做全量历史 replay | 状态机（设计取舍） | Replay 覆盖 | 本地 virgin（游标 0）且 Journal 有历史 | SOURCE_CONFIRMED；是否缺陷 UNKNOWN | R07 验证 BEHIND；无 virgin+非空 Journal 专门测试 | virgin + 非空 Journal 的行为定义测试 | P-02（状态模型） | 暂缓（决策为设计取舍） |
| **P-10** | 非空游标下 Replay 先写 state、幂等命中绕过 `restore_completed()` | 同一库双视图一致性 + 幂等短路 | E1CLocalState、ExecutionStore、Dispatch | `local_seq>0` 且 G2=BEHIND、本 op RESULT 在 replay 窗口内、相同 op_id/binding 重试、本地提交前崩溃 | CONTROL_FLOW_INFERRED（源码链确认，未动态复现） | W03/W04（游标 0）与 W05（replay 他人 op）分别覆盖，**组合场景无测试** | Scenario R-10 故障注入（非空游标+本执行器 W03/W04 崩溃重试） | P-02、P-03、P-06 | 统一恢复状态机（与 P-03 同一 reconciliation） |

矩阵说明：

- P-10 的证据等级为 `CONTROL_FLOW_INFERRED`，**不是** `TEST_CONFIRMED`，更不是已动态复现故障。其控制流链（步骤 1.5 replay 先于步骤 2 幂等、步骤 3 含 `restore_completed()`）在 BASE 源码逐行确认，但后果未运行故障注入验证。
- P-02、P-05 的"src 无构造点"为 SOURCE_CONFIRMED；"生产实际使用哪份配置"为 UNKNOWN（需生产部署信息，本阶段无此信息）。
- P-01 的"再次 dispatch 路径"为 SOURCE_CONFIRMED（INTENT 幂等后仍调用 `execute_e1`），"重试后是否真的产生外部副作用"为 UNKNOWN（依赖工具性质与运行时状态）。

## 4. 根因归并

按共同根因将 P-01～P-10 归为四个问题簇。归并**不删问题**，只标依赖与共因。

### 簇 A — 恢复完整性与落库一致性（P-03、P-10）

- 共同根因：在**同一本地持久化边界内**，E1CLocalState 与 ExecutionStore 两套状态视图在恢复时缺少统一的 reconcile 语义；不同恢复路径（RESULT 直接恢复 vs Replay 恢复）落库目标不同。Journal 是**另一个独立持久化边界**，与本地库之间不存在跨存储原子事务。

**本地数据库边界澄清（B1-4.6-B-R1）**：

- 当前 `JournalBackedExecutor.__init__()`（`journal_backed_executor.py` 598–615 行）**要求 `E1CLocalState` 与 `ExecutionStore` 使用同一个 SQLite 数据库**：若显式传入的 `state.path` 与 `store.path` 不同，抛 `A1_DB_MISMATCH` fail closed；未传 `state` 时默认 `E1CLocalState(store_path)`，**默认状态存储路径来自 ExecutionStore**。这是 A1 事务边界要求——同步游标必须与 ExecutionStore 同库，`write_transaction()` 才能覆盖二者。
- 因此 **P-03 不是两个 SQLite 数据库之间的跨库事务问题**：它描述的是**同一数据库内** `e1c_status`/`e1c_meta`（E1CLocalState 视图）与 `executions`（ExecutionStore 视图）两套状态在恢复时的完整性与一致性。这里的"跨"是**同一库内不同表/状态视图之间**，不是跨数据库。
- **Journal 与本地数据库才是独立持久化边界**：Journal RESULT 由独立服务写入，本地事务 rollback 不影响已写入的 RESULT；RESULT append 与本地提交失败之间是既有 Saga window，**不存在跨存储原子事务**，本分析不声称 Journal×本地具备原子性。原 Saga/reconciliation 分析保持不变。
- 由此，P-03/P-10 的"恢复完整性"是**本地同库双视图一致性**问题，而 Saga window 是**Journal×本地**的跨存储问题；两者相邻但不同，不应混为"跨库原子性"。

- **P-03 与 P-10 是否共享恢复完整性根因：是，但有层次差别。** P-03 描述"replay 只恢复 state、不写 store"的路径差异；P-10 描述该差异在**重试控制流**中如何被幂等短路固化：Replay 先写 `E1CLocalState` 并推进游标 → 步骤 2 幂等命中直接 `return` → 步骤 3 的 `restore_completed()` 被跳过。二者共享"恢复完整性"根因，P-10 是 P-03 的具体化与放大，不是重复问题。
- 不能合并为单一"补一次写入"：P-03 可通过"replay 也写 store"缓解，但 P-10 的关键是**顺序与短路**——即使 replay 写了 store，若幂等仍先于必要的持久化修复返回，其他组合场景（如 replay 未覆盖该 op、游标已推进但完成记录缺失）仍会漏。需可重入 reconciliation，而非单点写入。
- 表面相似但不可合并：P-03/P-10（恢复完整性）与 P-01（Dispatch 不确定性）都涉及"重试"，但前者重试时不重新 dispatch（幂等短路），后者重试时会再次 dispatch；机制相反。

### 簇 B — Dispatch 不确定性与入口语义（P-01、P-02、P-08）

- 共同根因：缺少一个可判定的"操作是否已执行/已恢复"状态，以及承载该判定的生产恢复入口。
- **P-01、P-02 与 INTENT 无 RESULT 的 Dispatch 不确定性是否同一类：不是同一类，但共享上游依赖。** P-01 是**状态不可判定**（INTENT 存在不构成"Dispatch 未发生"的证据，W02 重试再次 dispatch）；P-02 是**入口缺失**（生产无恢复调用点，恢复只能靠原调用方重提相同 pending）；P-08 是**策略边界**（有副作用工具无代码级拒绝）。三者都依赖"先定义恢复状态模型"（P-02 的入口语义是上游），但 P-01 的状态判定、P-02 的入口装配、P-08 的工具策略是三项独立工作，不能合并实现一个就宣布其余解决。
- 特别约束：INTENT 存在 ≠ Dispatch 未发生；RESULT 不存在也不能单独证明工具无外部副作用（W02：dispatch 已发生但 RESULT 未写）。对有外部副作用工具，确定性本地工具的"重复 dispatch 结果相同"假设**不适用**。

### 簇 C — 证据验证与信任装配（P-04、P-05）

- 共同根因：`validate_result_receipt()` 的正确性依赖两个外部输入——正确的 `intent_binding_digest` 锚点与正确的 `allocation_trust_snapshots`。B1-4.5 已让写入侧与恢复侧共用该验证器，但这两个输入的来源仍有缺口。
- P-04：replay 用 envelope 自身 binding_digest 作锚点，validator 中恒等成立，缺写入侧那种从签名 INTENT 独立取值。
- P-05：恢复侧信任表由构造器注入，`src/` 无构造点、无同源保证。
- 二者可同阶段处理（都涉及恢复侧验证输入），但不是同一机制：P-04 改验证器传参/锚定来源，P-05 改生产装配。
- **签名有效 ≠ 所有跨层绑定有效**：Envelope 签名、Receipt 签名有效只证明对象未被篡改；binding_digest、D_E、cross_layer_digest、metering_quote_digest 与历史 Snapshot 的绑定需独立验证（详见 §7）。

### 簇 D — 游标与异常语义（P-06、P-07、P-09）

- 共同根因：本地状态机对游标单调性、恢复异常分类、virgin 行为缺少显式语义，当前依赖 G2 与调用顺序隐式保证。
- P-06（`set_sync` 无单调断言）是恢复完整性簇的**支撑项**——P-10 的游标推进正确性依赖它；P-07（异常无结构化分类）影响上层恢复策略；P-09（virgin 直接 OK）是设计取舍，需决策而非必改。
- 三者不构成"必须同时修"的强依赖：P-06 应在簇 A 的 reconciliation 中一并处理；P-07、P-09 可后置。

### 四类幂等的明确区分（不得笼统称为"幂等性"）

| 层级 | 键与判定 | 行为 | 源码依据 | 相关 P |
| --- | --- | --- | --- | --- |
| Journal 服务端幂等 | `(operation_id, phase)` + 内容敏感 `payload_digest` | 同 payload 返回原始签名 entry；不同 payload `IDEMPOTENCY_CONFLICT`；索引丢失时回退扫描签名 Journal | `journal_service.py::_append_with_idempotency/_resolve_idempotent`、`journal_idempotency.py` | P-01（INTENT 幂等不阻止 dispatch） |
| 客户端重试幂等 | **无独立层**；靠服务端幂等 + 本地幂等 | 客户端 `append_intent/append_result` 直接调用，无本地去重状态 | `journal_client.py` | P-01、P-02 |
| ExecutionStore 幂等 | `operation_id` + binding_digest/binding_json | 命中返回原记录（FAILED 不重跑）；冲突 fail closed | `execution_store.py::_execute_once_body/restore_completed` | P-03、P-10 |
| Replay 幂等 | 逐条验证 seq/prev_digest/checkpoint + `put_status` 对同 binding/receipt 幂等 | 先写 `E1CLocalState`、幂等命中即返回；不 dispatch | `journal_backed_executor.py::_replay_behind`、`E1CLocalState.put_status` | P-03、P-10、P-04 |

关键：**Journal 服务端幂等保证"不重复写 Journal entry"，但不保证"不重复 dispatch"**（这就是 P-01）；**ExecutionStore 幂等保证"不重复落本地行"，但不保证"Replay 后 store 行存在"**（这就是 P-10）。四类幂等各自解决不同问题，不能相互替代。

## 5. 恢复状态模型分析（只分析，不实现状态机）

对九种状态逐一说明当前处理、Dispatch 许可、Receipt 恢复可行性、fail-closed 需求与跨组件性。

| 状态 | 当前实现处理（BASE） | 允许再次 Dispatch？ | 可直接恢复原 Receipt？ | fail-closed / recovery-required | 跨多个本地组件？ |
| --- | --- | --- | --- | --- | --- |
| ① INTENT 不存在 | 正常写入路径：`append_intent` 后 dispatch | 是（首次执行） | 否（无 receipt） | 否（正常） | 否 |
| ② INTENT 有、RESULT 无 | 步骤 3 查 RESULT 未命中 → 重新 dispatch（幂等 INTENT 后） | **是（P-01）** | 否（无 receipt） | **应 recovery-required**：无法判定 dispatch 是否已发生 | 否（但影响外部工具） |
| ③ RESULT 有、Store 无记录 | 步骤 3 走 RESULT 恢复：`recover_result_from_entry` → `restore_completed` | 否 | 是（原始 receipt） | 验证失败则 fail-closed | 是：Store + state + 游标 |
| ④ RESULT 有、Store 有记录 | 步骤 2/3 幂等命中，返回原 receipt | 否 | 是（幂等返回） | binding 冲突 fail-closed | 否（已一致） |
| ⑤ E1CLocalState 完成、Store 缺记录 | 步骤 2 幂等命中直接返回，**跳过 `restore_completed()`**（P-10） | 否 | 是（state 中 receipt） | **应 recovery-required**：本地两视图不一致 | 是：state 有、store 无 |
| ⑥ Replay 已推进游标、本地恢复未完成 | `_replay_behind()` 先写 state 再 `set_sync(head)`；同事务内完成 | 否（replay 不 dispatch） | 是（state 中 receipt） | 异常时事务 rollback | 是：state + 游标（store 未写） |
| ⑦ Journal 与本地 checkpoint 不一致 | G2 → `LOCAL_STATE_DIVERGED` / `ROLLBACK_SUSPECTED` | 否 | 否 | **fail-closed**（源码已实现） | 是：本地 vs 权威 |
| ⑧ Receipt / Allocation 证据无法验证 | `validate_result_receipt` 抛错 → `E1CReceiptInvalid`，不写本地、不 dispatch | 否 | 否 | **fail-closed**（源码已实现） | 涉及 Snapshot 配置 |
| ⑨ 本地状态疑似回滚 | G2 → `ROLLBACK_SUSPECTED`（如 local_seq>head、EMPTY_JOURNAL、checkpoint 缺失） | 否 | 否 | **fail-closed**（源码已实现） | 是：本地 vs 权威 |

状态模型要点：

- **② 是唯一"既不能证明已执行、也不能证明未执行"的状态**：INTENT 存在不等于 Dispatch 未发生；RESULT 不存在也不能证明工具无外部副作用。当前实现选择"再次 dispatch"，对确定性本地工具可接受，对有副作用工具不安全（P-01/P-08）。这是整个恢复模型中最需要显式状态定义的状态。
- **⑤ 是 P-10 的状态本质**：`E1CLocalState` 已完成而 Store 缺记录，且因幂等短路无法自愈。它是**同一个 SQLite 数据库内两套状态视图**（`e1c_status`/`e1c_meta` 与 `executions`）之间的不一致，而非两个本地数据库之间的不一致；是"统一 reconciliation"必须覆盖的状态（数据库边界见 §4 簇 A 澄清）。
- **③ 与 ⑤ 的差别**：③ 走步骤 3 会补 store 行；⑤ 因 replay 先写 state 而在步骤 2 短路。二者在源码上是同一函数 `execute_with_journal()` 中由步骤顺序决定的不同分支，不是两条独立入口。
- **⑦⑧⑨ 已有 fail-closed**：源码在这些状态上先验证后写状态，行为相对稳固；缺口主要在异常分类（P-07）而非是否阻断。
- 两条恢复链并存：Journal 侧（`recover_result_from_entry`，状态③⑤⑥）与 D11 submit 侧（`_recover_submit`/`_restore_from_idempotent_lookup`，经 `get_operation` 查权威存储）。二者独立，模型需明确各自适用范围，避免误认为一条链覆盖全部。

## 6. Dispatch 不确定性分析

按四个阶段区分（不得对有副作用工具套用确定性本地工具假设）：

| 阶段 | 可观测证据 | 当前重试行为 | 是否安全再次 dispatch | 关联 P |
| --- | --- | --- | --- | --- |
| Dispatch 前失败 | INTENT 可能有、无 RESULT、无工具调用 | W01：gate 拒绝后重试 → 再次 dispatch（本次未执行过，语义可接受） | 确定性工具安全；副作用工具需确认未执行 | P-01、P-08 |
| Dispatch 已发生、RESULT 未写 | INTENT 有、RESULT 无、工具可能已产生副作用 | W02：重试 → 幂等 INTENT 后**再次 dispatch** | **不安全**：无法证明工具未执行过 | P-01、P-02、P-08 |
| RESULT 已写、Store 未提交 | RESULT 有、Store 无行 | 步骤 3 恢复，不 dispatch（游标 0）；非空游标走 P-10 分支也不 dispatch | 不需要 dispatch；应恢复原 receipt | P-03、P-10 |
| Store 已提交、响应返回前失败 | Store 有行、调用方未收到成功 | 步骤 2/3 幂等命中返回原 receipt | 不需要 dispatch | P-01（幂等覆盖） |

结论：只有"Dispatch 已发生、RESULT 未写"（W02）是真正不可判定的窗口。当前代码依赖"工具无外部副作用且确定性"这一**文档/设计约束**（`execution_store.py` docstring 与测试文件头部声明"仅适用于无外部副作用的确定性本地函数，不得用于 network/API 工具"），**无代码级强制**（P-08）。因此：

- 对确定性本地工具：重复 dispatch 结果相同，风险可接受。
- 对有副作用工具：必须选择——(a) 代码级拒绝这类工具进入该链，或 (b) 明确记录为部署约束并由上层保证不重提。这是决策点，不是可由恢复代码单方解决的问题。
- 无论哪种工具，结论都不应写成"重复 dispatch 一定安全"或"一定造成重复副作用"——取决于工具性质与运行时状态，本阶段为 UNKNOWN。

## 7. 证据完整性分析

分别分析五个层面，强调"签名有效 ≠ 跨层绑定有效"：

1. **Execution Receipt 验证**：`validate_result_receipt()` 校验 Receipt 签名、字段集、payload 与 envelope result 绑定（B-F1）。已由 B1-4.5 覆盖写入侧与恢复侧共用。
2. **Allocation Receipt 验证**：`verify_allocation_receipt()` 与 `AllocationReceiptVerification` 枚举（VALID/INVALID/INCOMPLETE/UNKNOWN），v3 Receipt 要求携带。恢复侧重验已由 AV3/RV3 覆盖。
3. **D_E 重算**：`compute_cross_layer_admission_digest()` 从**已签名 Receipt payload** 的 binding_digest、executor_authorization_digest 加 envelope 的 metering_quote_digest 重算，与 envelope cross_layer_digest 和 Allocation Receipt request_digest 交叉比对，不采信 envelope 自述。已覆盖。
4. **历史 Snapshot / Coordinator / key-id 信任配置**：`config_snapshot_id`/`coordinator_id`/`coordinator_key_id` 仅作部署方 `allocation_trust_snapshots` 查找键；未知项分别 `ALLOCATION_SNAPSHOT_UNKNOWN`/`ALLOCATION_COORDINATOR_UNKNOWN`/`ALLOCATION_KEY_ID_UNKNOWN` fail closed。**缺口 P-05**：写入侧来自 `ServiceConfig`，恢复侧由 `JournalBackedExecutor` 构造器注入，`src/` 无构造点、无同源保证，生产实际配置 UNKNOWN。
5. **Journal envelope 与 INTENT/RESULT 绑定**：写入侧 `_append_result()` 从权威签名 INTENT 取 executor_id 与 binding_digest 交叉验证（源码 193–197 行）。**缺口 P-04**：replay 路径 `_replay_behind()` 的 `intent_binding_digest` 取自 envelope 自身（`bd = env.get("binding_digest")`），validator 中恒等成立，缺写入侧那种独立锚定。`journal._verify_entry()` 只绑定 operation_id，不校验 RESULT binding_digest 与签名 INTENT 一致。

**签名有效 ≠ 所有跨层绑定有效**：即使 Receipt 与 envelope 签名均有效，若 binding_digest 错配 INTENT（P-04）、D_E 依赖的信任表未装配（P-05）、或 metering_quote_digest 与 D_E 不一致，跨层授权仍可能不成立。这三层必须独立验证，不能由签名有效性推断。

## 8. 实现依赖图与顺序建议

依赖图（箭头 = "必须先于"；同簇可同阶段）：

```text
[P-02 入口/状态模型冻结]  ← 上游前置，无依赖
        │
        ├──▶ [P-09 virgin 行为决策]      （B-C5 决策；依赖状态模型，写入文档）
        ├──▶ [P-06 set_sync 单调性]      （B-C2 实现；簇 A reconciliation 的支撑项）
        ├──▶ [P-07 异常结构化分类]       （B-C5 决策；状态模型可选输出，可后置）
        │
        ▼
[P-03 恢复落库语义统一] ──▶ [P-10 非空游标 reconciliation]  ← 簇 A 核心
        │                          │
        │                          └──▶ 依赖 P-06（游标正确推进）
        ▼
[P-01 Dispatch 确定性] ──▶ [P-08 副作用工具边界]            ← 簇 B
        （P-01 依赖 P-02 的状态判定；P-08 是 P-01 的策略收口）

[P-04 验证锚定] ── 与 ──▶ [P-05 生产装配]                   ← 簇 C，可同阶段
        （二者依赖 P-02 的装配入口语义，但不依赖簇 A 的落库实现）
```

顺序结论：

- **必须先修**：P-02（冻结恢复入口语义与状态模型）——P-01/P-03/P-05/P-06/P-07/P-09 都以其为上游。
- **可同一阶段**：P-03 + P-10 + P-06（B-C2 统一 reconciliation）；P-04 + P-05（B-C4 证据输入侧）；P-09 与 P-07 在 B-C5 收口（P-09 虽依赖 B-C1 状态模型，但阶段归属为 B-C5，不在 B-C1 实现）。
- **需先冻结协议/数据结构**：P-07（结构化恢复状态枚举）若要做，需先定义状态模型/枚举，属于协议层决策；P-09 需先写入设计文档。
- **需故障注入验收**：P-10（Scenario R-10）、P-01（W02 重试后 dispatch 计数与副作用）、P-04（binding_digest 错配负向）、P-05（未知 Snapshot 恢复 fail-closed）。
- **P-10 的位置**：位于簇 A 核心，依赖 P-02（入口）、P-03（落库语义）、P-06（游标单调），是"统一恢复状态机/reconciliation"的关键验收场景，**不得孤立修补**。若只补 `restore_completed()` 调用而不处理"replay 先写 state → 幂等短路 → 游标已推进"的顺序，其他组合场景仍漏。

本依赖图为**分析结论**，不是具体函数改动方案；不提出未经源码核查的既定补丁。

## 9. B1-4.6 后续阶段建议（bounded phases，本阶段仅建议不执行）

### 阶段 B-C1 — 冻结恢复状态模型与入口语义

- 目标：定义操作状态枚举与恢复入口语义，作为所有后续修改的上游（冻结 P-02 入口语义，并为 P-01/P-06/P-07/P-09 提供判定基础；本阶段不实现这些 P 编号的修复）。
- 修改范围：设计文档为主；若实现入口，限定在 `journal_backed_executor.py` 恢复入口与生产装配点。
- 前置依赖：无。
- 必须新增测试：入口存在性与调用测试。（virgin+非空 Journal 行为测试属于 P-09，安排在 B-C5，不在本阶段。）
- 验收条件：状态枚举与九种状态（§5）逐一对应；生产可调用恢复入口；P-02 的 src 无构造点问题消除。
- 明确不做：不改 Receipt/envelope 协议；不改 Dispatch 逻辑；不宣布恢复完成；不在本阶段修 P-06/P-09（分别归 B-C2/B-C5）。

### 阶段 B-C2 — 统一恢复落库与一致性 reconciliation（含 P-03、P-10、P-06）

- 目标：让 Replay 恢复与 RESULT 恢复对同一 op 达到一致的本地落库视图；覆盖非空游标短路场景；在本阶段内一并实现 P-06 的 `set_sync` 单调性。
- 修改范围：恢复/replay 落库路径、`E1CLocalState.set_sync` 单调性；不改 Journal 协议。
- 前置依赖：B-C1（入口语义）。（P-06 是本阶段内含项，不是前置依赖。）
- 必须新增测试：Scenario R-10 故障注入（非空游标 + RESULT 已提交 + Store 回滚，7 项断言）；replay 后 `store.get_receipt()` 一致性断言（若方案要求 store 落库）。
- 验收条件：R-10 全部断言通过。字段口径精确如下：
  - **两者共同字段为四项，逐项一致**：`operation_id`、`binding_digest`、`result`、`receipt`。这是 `E1CLocalState` 与 `ExecutionStore` 可直接比对的共同投影。
  - **单独检查项（不计入共同字段）**：① ExecutionStore 的 `state` 是否为与该 `result` 相符的完成状态（`SUCCEEDED`/`FAILED`，为 Store 独有字段）；② 原始 Receipt 是从 Journal 恢复而非重新签名；③ 同步游标与 checkpoint 是否正确推进到对应 Journal 序号（Replay 侧字段，非两者共同字段）；④ 重试保持幂等；⑤ Dispatch 未重复发生；⑥ 未重复写入 RESULT。
  - 不得把 ExecutionStore 独有的 `state` 或 Replay 的游标/checkpoint 算作两者共同字段。
- 明确不做：不把 P-10 当单点 `restore_completed()` 补丁；不改证据验证逻辑；不改 Dispatch。

### 阶段 B-C3 — Dispatch 确定性与副作用边界（含 P-01、P-08）

- 目标：明确 INTENT-only 窗口的可判定条件与工具边界。
- 修改范围：恢复状态判定；工具准入策略（代码门或部署约束文档）。
- 前置依赖：B-C1（状态判定）。
- 必须新增测试：W02 重试后 dispatch 计数与副作用断言；有副作用工具拒绝测试（若选代码强制）。
- 验收条件：可判定状态明确；副作用工具策略有文档或代码门；不声称对任意工具安全。
- 明确不做：不声称"重复 dispatch 一定安全"；不改确定性本地工具链。

### 阶段 B-C4 — 证据锚定与生产装配（含 P-04、P-05）

- 目标：补齐恢复侧 binding_digest 的 INTENT 独立锚定与历史 Snapshot 信任表生产装配。
- 修改范围：`_replay_behind()` 的验证传参来源；生产 `JournalBackedExecutor` 构造与信任表同源校验。
- 前置依赖：B-C1（装配入口语义）。不依赖 B-C2 落库实现。
- 必须新增测试：RESULT binding_digest ≠ 签名 INTENT binding_digest 的 replay 负向；生产装配同源校验与未知 Snapshot fail-closed。
- 验收条件：replay 不再用 envelope 自证 binding；生产注入信任表与写入侧同源；签名有效但绑定错配被拒。
- 明确不做：不改 Receipt v1/v2/v3 协议；不改 envelope v1/v2 domain；不重签历史 receipt。

### 阶段 B-C5 — 异常语义与 virgin cursor 行为决策（含 P-07、P-09）

- 目标：结构化恢复异常分类（P-07，可选）与 virgin cursor 行为决策复核（P-09）。
- 修改范围：异常分类枚举（若做）、设计文档。
- 前置依赖：B-C1 状态模型。
- 必须新增测试：上层按结构化状态分支测试（若做 P-07）；virgin（`local_seq==0`）+ 非空 Journal 行为测试（P-09 决策落地）。
- 验收条件：异常可分类为 INVALID/INCOMPLETE/UNKNOWN（若选择实现）；P-09 virgin 取舍已写入文档。
- 明确不做：不为分类而改验证器行为；不重启已关闭的 B1-4.5 报告。

阶段边界：上述为**最少且足够**的划分；B-C1 是共同上游，B-C2 与 B-C4 可并行（不同修改面），B-C3 依赖 B-C1、与 B-C2/C4 无强依赖。本阶段不执行任何阶段。

## 10. 未验证事项与限制

- 本阶段未运行任何测试（遵循任务禁令）；所有"测试已覆盖"仅指源码中断言存在，非本次执行结果。
- P-10 为 `CONTROL_FLOW_INFERRED`：源码控制流确认，未做非空游标故障注入测试，实际故障结果未动态验证。
- P-01 重试后是否产生重复副作用为 UNKNOWN（依赖工具性质与运行时状态）；无重试后 dispatch 计数断言。
- P-02/P-05 的"src 无构造点"为 SOURCE_CONFIRMED；生产实际恢复入口与信任配置来源为 UNKNOWN（无生产部署信息）。
- P-09 是否构成缺陷为 UNKNOWN（设计取舍，需决策）。
- 未构建 Rust、未运行 Halo2 E2E、未做性能测试；不声称形式化安全、跨库原子性或 exactly-once。
- 报告与源码一致性核对：B1-4.6-A/R1 报告对 P-01～P-10 的描述与当前 BASE 源码**未发现实质冲突**；P-02 的"无独立恢复入口"经源码确认（src 无 `JournalBackedExecutor` 构造点、`execute_with_journal` 无调用点）；P-10 的控制流经源码逐行确认。A 报告中"步骤 5 本地幂等"在 R1 后源码中实为步骤 2（G2→replay→幂等→RESULT 恢复），编号表述差异不影响结论，本报告以源码实际顺序为准（§5、§8）。
- 存在两条独立恢复链（Journal 侧与 D11 submit 侧）；本报告聚焦 Journal 侧 P-01～P-10，D11 侧恢复（`_recover_submit`/`_restore_from_idempotent_lookup`）虽已确认存在且"不重签、不重 charge、不 dispatch"，但未纳入 P 编号体系，需后续确认是否属于 B1-4.6 范围。
- `.git/AUTO_MERGE.lock` 为既有 warning，仅记录、未触碰；未修改 Git remote/fetch 配置。

## 11. 最终建议和决策点

最终建议：

1. 以 **P-02（恢复状态模型与入口语义）**为唯一上游前置，先冻结再实现；避免十个问题各自补丁化。
2. 将 **P-03 + P-10 + P-06** 作为同一 reconciliation 阶段（B-C2），以 Scenario R-10 为验收；**明确 P-10 不是单点补写**。
3. 将 **P-04 + P-05** 作为证据输入侧阶段（B-C4），可与落库阶段并行；坚持"签名有效 ≠ 跨层绑定有效"。
4. 将 **P-01 + P-08** 作为 Dispatch 语义阶段（B-C3），对副作用工具做显式决策。
5. 将 **P-07、P-09** 作为语义收口/决策项（B-C5），可后置。

需独立审查方决策的关键点：

- **决策点 1（对应 P-01/P-08）**：有外部副作用工具是"代码级拒绝进入该链"还是"明确记录为部署约束"？这决定 B-C3 的实现范围。
- **决策点 2（对应 P-03/P-10）**：replay 恢复是否**必须**在**同一本地数据库内**同时写 `E1CLocalState` 视图与 `ExecutionStore` 视图？若"是"，需定义统一 reconciliation（含非空游标短路）；若"否"，需明确上层不得依赖 `store.get_receipt()` 查询回放的 op。这是 P-10 归属的前提。注意这是同库双视图一致性决策，不是 Journal×本地的跨存储原子性决策（后者不成立，见 §4 澄清）。
- **决策点 3（对应 P-02）**：是否存在独立恢复/重放入口、由谁触发、是否允许 replay-only 恢复？这是所有阶段的上游。
- **决策点 4（对应 P-07/P-09）**：是否需要结构化恢复异常枚举；virgin 状态是否回放全量历史。
- **决策点 5（范围）**：D11 submit 侧恢复链是否纳入 B1-4.6 范围（当前 P 编号仅覆盖 Journal 侧）。

本阶段结论为**分析与建议**，不实施任何修复、不宣布恢复问题已解决、不自动启动 B1-4.6-C。

状态标记：`B1-4.6-B ISSUE CONSOLIDATION PUSHED — READY FOR INDEPENDENT REVIEW`
