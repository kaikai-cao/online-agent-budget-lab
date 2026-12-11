# P4 Closeout — Security Coverage & Residual Risk Assessment

**P4_SECURITY_ASSESSMENT = COMPLETE**
**P4_STATUS = CLOSED**

本报告只整合 P4-A 至 P4-B4 已关闭阶段的证据，不新增攻击实验、不修改生产代码、不重复运行测试。所有本地执行数据沿用各阶段报告，按 `REPORTED` 标注。

## 1. P4 实验总览

| 阶段 | 核心验证内容 | 关键提交 | 报告 / 测试 | 证据等级 |
| --- | --- | --- | --- | --- |
| P4-A | 安全覆盖审计、边界识别、PI8 类型勘误、证据等级修正 | `0a4c0a31`、`39665e0a`、`3b5f7119` | `reports/P4_A_P252_SECURITY_COVERAGE_AUDIT.md` | 源码/差异 VERIFIED；测试结果 REPORTED |
| P4-B1 | 真实 Groth16 多 operation 累计预算耗尽（quota 250 / cost 100） | `8affa72f`、`defedd07` | `reports/P4_B1_E2E_MULTI_OPERATION_BUDGET.md`；`tests/test_p252_budget_e2e.py`；`src/bin/p4_b1_proof_batch.rs` | 源码/差异 VERIFIED；构建与测试 REPORTED |
| P4-B2 | 多进程预算竞争、同授权并发重放、Reserve 后进程终止 | `104e10b2`、`0e778653` | `reports/P4_B2_MULTIPROCESS_CRASH_BOUNDARY.md`；`tests/test_p252_multiprocess_crash.py` | 源码/差异/同步机制 VERIFIED；运行结果 REPORTED |
| P4-B3 | 同数据库预算状态篡改、执行记录删除导致重放 | `a9b0489d` | `reports/P4_B3_SAME_DB_TAMPERING.md`；`tests/test_p252_same_db_tampering.py` | 源码/差异 VERIFIED；篡改实验 REPORTED |
| P4-B4 | 凭证撤销 TOCTOU 时序边界（含报告时序精确化） | `ef75152a`、`af3adc1e` | `reports/P4_B4_REVOCATION_TOCTOU.md`；`tests/test_p252_revocation_toctou.py` | 源码/差异/时序逻辑 VERIFIED；运行结果 REPORTED |

各阶段均已通过独立审查。测试结果来自本地交付记录，未由审查方在同一 Worktree 复跑。

## 2. G1–G7 安全覆盖矩阵

| 编号 | 风险 | 已有证据 | 最终状态 | 结论 |
| --- | --- | --- | --- | --- |
| G1 | 预算状态被直接篡改 | P4-B3 实验 A | **CONFIRMED RISK** | 将 `consumed` 下调后，Runtime 仍按篡改值放行后续 operation（实执行 200、记账 100）。同 DB 写权限在当前信任边界之外，**未修复**。 |
| G2 | 执行记录被删除 | P4-B3 实验 B | **CONFIRMED RISK** | 删除 `p252_executions` 行后，同一 proof / operation_id / Nullifier 可再次执行，预算再次扣除。防重放依赖该表，**未修复**。 |
| G3 | Parent 多 Child 配额守恒 | P4-A 审计 | **NOT IMPLEMENTED** | 当前仅保证单个 delegation 的累计 `consumed ≤ quota`；没有 parent 级跨 Child 总额约束。 |
| G4 | 凭证撤销 TOCTOU | P4-B4 | **CONFIRMED BOUNDARY** | 撤销检查只在 Groth16 验证之前执行；验证成功后、Admission 返回前写入的撤销不阻止本次请求执行一次。窗口关闭后的后续请求会被拒绝。 |
| G5 | Result Receipt / 工具结果凭证 | P4-A 审计 | **NOT IMPLEMENTED** | 只持久化执行状态，不持久化工具结果或可验证回执；不能声称具备可验证执行回执。 |
| G6 | Reserve 后崩溃留下 `IN_PROGRESS` | P4-B2 实验 C | **ACCEPTED BOUNDARY** | 崩溃后保留 `IN_PROGRESS` 与已消耗预算，Nullifier 不释放，重试返回 `REPLAY_DETECTED`；**自动恢复/租约未实现**，额度可能长期占用。 |
| G7 | SQLite 金额 i64 与电路 u64 语义差异 | P4-A 审计 | **OPEN ITEM** | 已识别上界语义不一致（超过 i64 的合法 u64 值可能在 Runtime 被拒绝）；尚未做边界实验，属于需明确文档化或后续修正的项。 |

G1 / G2 / G4 是**已被实验确认的风险或边界**，不是“风险已修复”。实验的成功只说明该边界可复现、可描述。

## 3. 安全声明与威胁模型

### 3.1 当前可以主张的

1. **证明验证职责清晰**：Groth16 证明绑定 9 个公开输入与四项复合承诺（`parent_scope_commit`、`delegation_commit`、`attribute_credential_commit`、`invocation_commit`）；Runtime 独立重算这四项并与 proof 比对，`parent_commit` / `child_commit` / `attribute_commit` / `holder_commit` 只作签名锚点或一致性检查。
2. **授权门禁在本地生效**：未通过完整 Admission 的请求不会触发 Handler；工具分发要求精确的 `(tool_id, schema_id)` 与不可变参数。
3. **单 delegation 预算约束在单 SQLite 边界内生效**：真实 proof 驱动的多 operation 累计消费与超额拒绝已被 P4-B1 验证；`BEGIN IMMEDIATE` 下的多进程互斥与重放拒绝已被 P4-B2 验证。
4. **崩溃语义 fail closed**：Reserve 后进程终止不会自动退款、不会释放 Nullifier，相同授权重试被拒绝。
5. **撤销在检查时刻生效**：Admission 开始时的撤销状态决定本次请求是否被拒绝；撤销写入后的新请求会被阻止。

### 3.2 当前不能主张的

1. **不能主张数据库防篡改**：对 `executions.db` 有写权限者可下调 `consumed`、删除执行记录或改写状态，从而绕过预算与重放保护（G1/G2）。
2. **不能主张执行时刻强一致的撤销语义**：检查之后、执行之前发生的撤销不会阻止本次请求（G4）。
3. **不能主张 exactly-once 外部副作用**：Handler 副作用与 SQLite 状态不是跨系统原子操作；崩溃时 marker/外部效果可能已发生。
4. **不能主张全局防重放**：Nullifier / operation_id 的唯一性只作用于单个数据库文件；删除数据库或换库即失效，跨节点/跨库无协调。
5. **不能主张多 Agent 层级额度守恒**：没有 Parent 多 Child 的总额约束（G3）。
6. **不能主张可验证执行回执**：没有结果凭证（G5）。
7. **不能主张自动恢复**：`IN_PROGRESS` 无租约、无超时回收、无补偿（G6）。

### 3.3 威胁模型摘要

- **在威胁模型内**：只通过 Runtime 调用路径、不能修改数据库的调用方；伪造/篡改 proof、替换信封、重放、并发竞争、超额预算、崩溃。
- **在威胁模型外**：对同一 SQLite 文件有写权限的一方、数据库管理员、可替换数据库文件或备份回滚的一方、跨节点攻击者。
- **密码学与 Runtime 的边界**：Groth16 保证“证明与公开输入一致且授权关系成立”；预算累计、防重放、撤销时序、状态持久化属于 Runtime/存储保证，二者不能互相替代。

## 4. 证据等级

- **VERIFIED**：远端分支指针、提交 SHA、文件差异、测试与报告源码、控制流（撤销检查位置、`BEGIN IMMEDIATE` 事务边界、事件序列构造）、独立审查结论。
- **REPORTED**：本地 pytest 结果（P4-B1 2 passed；P4-B2 3 passed；P4-B3 3 passed；P4-B4 3 passed；P252 回归 157 passed / 113 subtests；P4-B1+B2+B3 回归 8 passed）、Rust 构建、proof 生成、崩溃进程退出码。未由审查方在同一 Worktree 复跑。
- **NOT IMPLEMENTED**：外部信任锚/数据库防篡改、结果凭证、Parent 多 Child 配额守恒、撤销执行时刻强一致、`IN_PROGRESS` 租约与自动恢复、跨节点协调、exactly-once 外部副作用。

## 5. 残余风险处置

| 编号 | 当前版本接受的边界 | 是否影响现有安全声明 | 后续是否修复 | 优先级与方向 |
| --- | --- | --- | --- | --- |
| G1 | 数据库写权限视为可信前提；文档明确“预算完整性不在 Runtime 保证内” | 是，必须弱化“预算安全”表述 | 是 | P0：外部锚点/只追加账本/远程见证；至少在论文中显式限定 |
| G2 | 同上；防重放作用域限定为未被修改的本地库 | 是 | 是 | P0：与 G1 同源，需一起解决（摘要 + 外部锚点） |
| G3 | 只保证单 delegation 额度 | 是，不能称“多 Agent 预算守恒” | 是 | P0：Parent Allocation Ledger 设计（后续阶段） |
| G4 | 撤销语义 = 检查时刻生效 | 是，需在论文中明确非执行时刻强一致 | 视需求 | P1：Reserve 事务内二次撤销检查或撤销版本号绑定 |
| G5 | 只保证状态可查，不保证结果可证 | 是，不能称 receipt | 是 | P1：Receipt v4 / 结果摘要 + 签名 |
| G6 | fail closed，接受额度滞留 | 否（前提是运维可介入） | 是 | P2：租约、超时回收、人工对账流程 |
| G7 | 文档化金额上界；必要时统一域 | 潜在不一致 | 是 | P2：确认边界并补测试，统一 i64/u64 语义 |

处置原则：不以“实验通过”替代“风险修复”；G1/G2/G4 在报告与论文中必须持续标注为边界或风险。

## 6. P4 正式关闭声明

所有 P4 发现的风险均已有明确分类（CONFIRMED RISK / CONFIRMED BOUNDARY / ACCEPTED BOUNDARY / NOT IMPLEMENTED / OPEN ITEM）与处置结论；未解决项已给出接受边界、影响判断与优先级。

```
P4_SECURITY_ASSESSMENT = COMPLETE
P4_STATUS = CLOSED
```

后续工作转入 P5 性能评估与论文实验部分，不再在本阶段新增攻击实验。

## 7. 本轮变更与证据

```
reports/P4_CLOSEOUT_SECURITY_ASSESSMENT.md   (新增，唯一变更)
```

- 本轮未运行新测试、未修改 Runtime / Store / Schema / 电路 / 既有测试 / 既有报告。
- **VERIFIED**：本报告引用的提交 SHA、报告路径、测试路径与控制流。
- **REPORTED**：第 4 节列出的本地测试与构建数据，来源为各阶段交付记录。
- **NOT IMPLEMENTED**：第 4 节列出的全部未实现能力。
