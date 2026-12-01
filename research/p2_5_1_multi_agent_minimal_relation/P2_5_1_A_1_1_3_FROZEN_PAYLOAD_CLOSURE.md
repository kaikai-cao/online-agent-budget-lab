# P2_5_1_A_1_1_3_FROZEN_PAYLOAD_CLOSURE

| 项 | 内容 |
|---|---|
| 阶段 | P2.5.1-A.1.1.3 — Frozen-State Continuation & Canonical Payload Persistence Closure |
| 基线提交 | `056dbcf1ca828e9979e35988ad46b0ab12c14e53` |
| 基线分支 | `p2-5-1-a-1-1-2-edge-version-idempotency` |
| 新分支 | `p2-5-1-a-1-1-3-frozen-payload-closure` |
| worktree | `D:\Research\online-agent-budget-lab-p2-5-1-a-1-1-3-frozen-payload-closure` |
| 状态 | `READY_FOR_INDEPENDENT_REVIEW` |
| 范围 | 仅冻结后关闭路径与 canonical payload 持久化的研究设计收敛 |
| 提交 SHA | 见最终交付信息与 Git 记录；本报告不内嵌自身提交 SHA，避免自引用 |

本阶段只修复 A.1.1.2 独立审查发现的两个阻断项：

1. 已经独立提交的 `FREEZE / EXPIRE / REVOKE` 必须能用冻结后的账户版本与边版本继续 `CLOSE_RECLAIM`，不得重复执行冻结 UPDATE；
2. canonical event payload 必须完整、持久化、可重建，使 `event_id` 幂等检查能够逐字段比较全部不可变字段。

预算模型、`R_i` 定义、`A/C/D/L/Q/F/R` 语义、身份、父签名、Issuer、PoP、Scope、DelegationState、O2、Groth16 / PLONK / Halo2、Executor、Journal、Receipt 一律不变。本阶段不实现真实 Allocation Ledger，不声称 SQLite / PostgreSQL 事务测试，不声称形式化证明，不跑 benchmark，不进入 P2.5.1-B。

后续 A.1.1.4 独立审查进一步收紧：本报告 §2 的接收账户分支和 §3 的 canonical payload 字段路径由 A.1.1.4 最终定义；`CLOSE_AFTER_COMMITTED_FREEZE` 必须按 `parent_status` 走互斥 SQL 分支，FROZEN 接收方必须产生独立的 `FREEZE_RECLAIM_INFLOW` 事件。`expected_versions` / `new_versions` 统一为 `accounts` / `edges` 映射，续接链查询按该 schema 解析。其余结论不变。

---

## 0. 结论摘要

- 明确区分三条 SQL 路径：`FREEZE_FIRST_TIME`、`CLOSE_AFTER_COMMITTED_FREEZE`、`COMBINED_FREEZE_THEN_CLOSE`；
- 独立关闭路径必须先验证 `freeze_event_id` 对应的 canonical payload、`payload_digest`、`event_digest`、对象绑定与版本绑定，再使用冻结后版本执行关闭；
- 删除没有 SQL 分支实现的重复冻结 no-op 注释口径，改为有明确 SQL 分支的独立路径；
- 冻结后只允许带原 `freeze_event_id` 的 `FREEZE_RECLAIM_INFLOW` 续接事件改变账户版本；其他更新使原冻结凭据失效；
- `CLOSE_RECLAIM` 使用经连续续接链验证的最新账户版本，以及冻结事件绑定的边版本；
- `allocation_events` 采用持久化方案 A：新增 `canonical_payload BLOB`，保存规范化后的完整不可变 payload UTF-8 字节；
- `payload_digest` 必须从持久化 `canonical_payload` 独立重算；digest 不一致属于 `STORAGE_INTEGRITY_ERROR`，不得降级成普通重试；
- 保留原 15 场景的全部断言，新增 11 个针对性场景，最终输出 `ALL_TWENTY_SIX_SCENARIOS_PASS`。

---

## 1. 只读 Git 门禁与隔离

| 检查项 | 结果 |
|---|---|
| 基线分支本地 HEAD（`refs/heads/p2-5-1-a-1-1-2-edge-version-idempotency`） | `056dbcf1ca828e9979e35988ad46b0ab12c14e53` |
| 基线分支远端 HEAD | `056dbcf1ca828e9979e35988ad46b0ab12c14e53` |
| 目标分支 `p2-5-1-a-1-1-3-frozen-payload-closure` | 创建前不存在 |
| 目标 worktree | 创建前不存在 |
| 所有既有 worktree tracked 状态 | dirty = 0 |
| 主仓库 tracked 状态 | clean |
| 主仓库原有未跟踪文件 | 204 个，未清理、未移动、未覆盖 |
| P2.4.5-B.1.1、P2.5.0、P2.5.0-R1、P2.5.1-A、A.1、A.1.1、A.1.1.1、A.1.1.2 冻结引用 | 本地/远端全部 MATCH |
| 新 worktree HEAD | `056dbcf1ca828e9979e35988ad46b0ab12c14e53` |

门禁未发现冲突；未对旧工作区执行清理、覆盖或修复。

---

## 2. 修复项 A：冻结后关闭路径闭合

### 2.1 三条 SQL 路径

| 路径 | 适用状态 | 动作 | 不得混用 |
|---|---|---|---|
| `FREEZE_FIRST_TIME` | 账户 `ACTIVE`、边 `ACTIVE` | 同事务账户 `ACTIVE→FROZEN`、边 `ACTIVE→SUSPENDED/EXPIRED/REVOKED`、写冻结事件 | 不执行 `CLOSE_RECLAIM` |
| `CLOSE_AFTER_COMMITTED_FREEZE` | 账户 `FROZEN`、边 `SUSPENDED/EXPIRED/REVOKED` | 验证已提交冻结事件，然后直接关闭账户与边、入账、写关闭事件 | 不执行任何 `ACTIVE→FROZEN` 或 `ACTIVE→SUSPENDED/EXPIRED/REVOKED` UPDATE |
| `COMBINED_FREEZE_THEN_CLOSE` | 账户 `ACTIVE`、边 `ACTIVE` | 同事务先冻结再用 `RETURNING` 的冻结后版本关闭 | 仅用于同事务组合，不得当作独立冻结已提交后的路径 |

完整 SQL 模板已写入 `BUDGET_ALLOCATION_AND_CONCURRENCY.md` §8.4、§8.4.1、§8.4.2。每条 UPDATE 均写明原状态、目标状态、expected version、新 version、`changed == 1` 与回滚行为。

### 2.2 冻结凭据验证

`CLOSE_AFTER_COMMITTED_FREEZE` 必须先按 `freeze_event_id` 读取冻结事件，并验证：

1. 事件存在且 `event_type IN ('FREEZE','EXPIRE','REVOKE')`；
2. `canonical_payload` 为合法 UTF-8 且符合其 `canonicalization_version` 的规范化格式；
3. 由 `canonical_payload` 重算 `payload_digest` 并与存储值一致；
4. 由 `payload_digest`、`prev_event_digest`、`event_id` 重算 `event_digest` 并与存储值一致；验签密钥可用时验证 `ledger_signature`；
5. `affected_accounts[0]` 等于当前付款账户；
6. `edge.edge_id`、`edge.parent_allocation_id`、`edge.child_allocation_id` 与当前待关闭对象一致；
7. `edge.new_status IN ('SUSPENDED','EXPIRED','REVOKED')`；
8. `edge.new_edge_version` 等于当前边版本，且 `closed_version IS NULL`；
9. `new_versions.accounts[child]` 是冻结事件写入时的账户版本。

任一步失败均 `ROLLBACK + REJECT_FREEZE_CREDENTIAL`，不得继续关闭。

### 2.3 冻结后账户版本续接

冻结事件的 `new_versions.accounts[child]` 不再被假定为关闭时的当前版本。冻结后状态机只允许一种合法续接：

```text
FREEZE_RECLAIM_INFLOW
  前提：账户已 FROZEN；事件 operation_fields.freeze_event_id = 原冻结事件 ID；
  效果：账户 F-=r, Q+=r, version+=1，status 保持 FROZEN，边状态与边版本不变；
  约束：每次续接都必须追加 canonical payload、payload_digest、event_digest 均有效的事件。
```

以下更新使原冻结凭据失效：

- `CONSUME`、`RESERVE`、`REDELEGATE`、`CANCEL_PENDING`；
- 第二次 `FREEZE / EXPIRE / REVOKE`；
- 无事件的账户版本推进；
- 直接改写 `state_commit`；
- 未引用原 `freeze_event_id` 的回收流入。

账户版本选择规则：

```text
若当前账户版本 == 冻结事件 new_versions.accounts[child]：
  使用冻结事件账户版本作为 CLOSE_RECLAIM 的 CAS 输入；
否则：
  必须存在从 freeze_account_version+1 到 current_account_version 的连续
  FREEZE_RECLAIM_INFLOW 事件链；每条引用同一 freeze_event_id、绑定同一
  child、摘要有效、account version 恰好 +1、edge version 不变；
  全部成立才使用 current_account_version，否则拒绝关闭。
```

`CLOSE_RECLAIM` 的边版本始终使用冻结事件绑定的 `edge.new_edge_version`。旧冻结事件不能用于关闭另一个版本：边版本绑定、账户版本续接链、`freeze_event_id` 写入关闭事件、`closed_version IS NULL` 与账户 `FROZEN` 状态共同构成防线。

---

## 3. 修复项 B：canonical payload 持久化与重建

### 3.1 持久化方案

采用方案 A：`allocation_events` 新增：

```sql
schema_version           TEXT NOT NULL,
canonicalization_version TEXT NOT NULL,
canonical_payload        BLOB NOT NULL, -- 完整不可变 payload 的 UTF-8 canonical bytes
CHECK (length(canonical_payload) > 0),
CHECK (typeof(canonical_payload) = 'blob')
```

不使用 BOM、不附加尾部换行、不依赖数据库文本排序规则。只保存 digest 的方案被明确排除，因为无法逐字段比较全部不可变字段。

### 3.2 payload 覆盖字段与分类

canonical payload 至少包含：`schema_version`、`canonicalization_version`、`event_id`、`event_type`、`freeze_event_id`、`affected_accounts`、`amount`、`expected_versions`、`new_versions`、`before_commits`、`after_commits`、`epoch`、`prev_event_digest`、`edge`（含 `edge_id`、父子账户标识、新旧状态、新旧边版本、`closed_version`）与 `operation_fields`。

| 分类 | 字段 | 处理 |
|---|---|---|
| 不可变业务/链字段 | 上述全部字段，含 `prev_event_digest` | 进入 canonical payload 与幂等比较 |
| 派生摘要字段 | `payload_digest`、`event_digest` | 从持久化 payload 与链字段重算，不作为请求方输入 |
| 签名字段 | `ledger_signature` | 签 `event_digest`，不进入 payload |
| 展示字段 | 无 | 不进入 canonical payload |
| 数据库内部字段 | `rowid`、插入时间、排序规则、物理行号 | 不进入 digest 与幂等比较 |

### 3.3 canonicalization 与兼容策略

- 对象键按 Unicode code point 升序排列；UTF-8、无 BOM、无尾部换行、无多余空白；
- 数组顺序保留语义，`affected_accounts` 固定为 `[付款账户, 接收账户]`；
- 金额、版本、epoch 统一编码为十进制字符串且无前导零，负数不允许；
- missing 与显式 `null` 严格区分；
- 保留 A.1.1.2 的域分隔：

```text
payload_digest = lowerhex(SHA256("p2_5_1_a_1_1_2_event_payload_v1\0" || canonical_payload_bytes))
event_digest  = lowerhex(SHA256("p2_5_1_a_1_1_2_event_chain_v1\0" || payload_digest || "\0" || prev_event_digest || "\0" || event_id))
```

编码未发现明确密码学或编码缺陷，因此不修改域分隔字符串以保持兼容。未知 `canonicalization_version` 必须 `REJECT_CANONICALIZATION_VERSION` 或按该历史版本的显式 normalizer 处理，禁止静默转换；若新增 `v2`，必须使用新域分隔字符串。

### 3.4 幂等检查流程

1. 按 `event_id` 查询已有事件；
2. 不存在：进入正常 CAS 与事件写入；
3. 存在：读取 `canonical_payload`；
4. 校验 UTF-8 与规范化格式；
5. 由持久化 payload 重算 `payload_digest` 并与存储值比较；
6. 由 `payload_digest`、`prev_event_digest`、`event_id` 重算 `event_digest` 并与存储值比较；
7. 将请求 payload 按相同 `canonicalization_version` 规范化；
8. 比较规范化字节与全部不可变业务字段；
9. 完全相同：返回原事件结果，不重复执行状态变更；
10. 任意字段不同：`REJECT_IDEMPOTENCY`；
11. digest 不一致、payload 损坏或无法重建：`STORAGE_INTEGRITY_ERROR`，不得降级成普通重试。

并发 `event_id` 插入由主键唯一约束处理；唯一约束冲突后必须重读原事件并执行完整比较，不得直接当作幂等成功。事件插入时 `canonical_payload`、`payload_digest`、`event_digest`、`ledger_signature` 必须在同一事务原子写入。历史事件升级必须提供显式重建映射；无法重建时标记 `PAYLOAD_MIGRATION_REQUIRED`，不得删除不可变字段或静默覆盖。

---

## 4. 修改文件与一致性检查

| 文件 | 修改内容 |
|---|---|
| `BUDGET_ALLOCATION_AND_CONCURRENCY.md` | 事件表新增 `schema_version`、`canonicalization_version`、`canonical_payload`；§7.5 重写持久化与幂等规则；§8.4 明确组合路径；新增 §8.4.1 `FREEZE_FIRST_TIME` 与 §8.4.2 `CLOSE_AFTER_COMMITTED_FREEZE`；清理状态表中的旧注释式跳过口径 |
| `P2_5_1_A_1_1_2_EDGE_VERSION_IDEMPOTENCY_CLOSURE.md` | 增加说明：§8.4 组合模板只用于同事务组合路径，独立关闭使用 A.1.1.3 路径 |
| `P2_5_1_A_1_1_1_RECLAIM_SQL_STATE_TRANSITION.md` | 必要性修正：§3.1 旧重复冻结 no-op 口径与 A.1.1.3 独立路径直接冲突，改为冻结事件凭据验证 |
| `P2_5_1_A_1_1_RECLAIMED_AMOUNT_SEMANTICS.md` | 必要性修正：§5.4 旧重复冻结口径改为不重复执行 `F→Q` 且必须验证冻结事件；§5.1 补充 A.1.1.3 的 `canonical_payload` 持久化说明，回收语义不变 |
| `P2_5_1_A_1_BUDGET_CONSERVATION_CORRECTION.md` | 必要性修正：状态表旧重复冻结 no-op 口径与 A.1.1.3 直接冲突，改为按 §8.4.2 验证冻结事件 |
| `P2_5_1_A_1_1_3_FROZEN_PAYLOAD_CLOSURE.md` | 新增本报告 |

全局搜索 `FREEZE_FIRST_TIME`、`CLOSE_AFTER_COMMITTED_FREEZE`、`COMBINED_FREEZE_THEN_CLOSE`、`canonical_payload`、`payload_digest`、`event_digest`、`freeze_event_id`、`closed_version`、`REJECT_STALE_FREEZE_CREDENTIAL`、`STORAGE_INTEGRITY_ERROR` 后确认：schema、状态机表、SQL 模板、事件重放规则与幂等流程一致；预算公式、`R_i` 语义与 `A/C/D/L/Q/F/R` 字段未改。

---

## 5. 场景复核结果

### 5.1 保留原 15 场景

A.1.1.2 的 15 个场景未删除、未降低断言。复核脚本直接调用原 A.1.1.2 设计级脚本并验证其输出包含 `ALL_FIFTEEN_SCENARIOS_PASS`。原始输出为：

```text
S1: PASS
S2a: PASS
S2b: PASS
S3: PASS
S4: PASS
S5: PASS
S6: PASS
S7: PASS
S8: PASS
S9: PASS
S10: PASS
S11: PASS
S12: PASS
S13: PASS
S14: PASS
S15: PASS
```

其中 `S2a` / `S2b` 是任务书场景 2 的并发双分支，故 PASS 行数为 16 但场景编号仍为 15。

### 5.2 新增场景 16–26

记法：账户快照为 `(A,C,D,L,Q,F,R)`；`v` 为账户版本；边快照为 `(status, edge_v, closed_v)`。所有场景均验证单账户不变量 `A=D+L+Q+F+R`；涉及关闭的场景另验证全局守恒。

| 场景 | 初始账户/边 | 事件状态 | 操作顺序 | 最终账户/边 | 事件 | 结果 | 摘要校验 | 守恒 |
|---|---|---|---|---|---|---|---|---|
| S16 | root `(100,0,0,100,0,0,0),v7`；B `(100,0,0,0,0,100,0),v5`；边 `ACTIVE,v2` | 无 | `FREEZE_FIRST_TIME(B→root,f=100)` | B `(100,0,0,0,100,0,0),v6,FROZEN`；边 `SUSPENDED,v3` | 冻结事件 1 | COMMIT；无关闭 | freeze payload_digest/event_digest PASS | PASS |
| S17 | 同 S16 冻结后 | 冻结事件 `fz16` 已提交 | `CLOSE_AFTER_COMMITTED_FREEZE(fz16,r=100)` | B `(100,0,0,0,0,0,100),v7,CLOSED`；root.F=100,v8；边 `CLOSED_RECLAIMED,v4,closed=4` | 冻结 1 + 关闭 1 | COMMIT；未重复冻结 UPDATE | 冻结与关闭摘要均 PASS | PASS |
| S18 | 同 S16 冻结后，但 B 未授权变为 `v7` | 冻结事件仍指向 account v6 | 用 `fz16` 关闭 | 不变 | 无新增 | ROLLBACK `REJECT_STALE_FREEZE_CREDENTIAL` | 冻结摘要 PASS；版本链 FAIL | PASS |
| S19a | 同 S16 冻结后 | 冻结事件缺失 | 用不存在 ID 关闭 | 不变 | 无新增 | ROLLBACK `REJECT_FREEZE_CREDENTIAL` | 无事件可校验 | PASS |
| S19b | 同 S16 冻结后，但存储 `payload_digest` 被改成错误值 | 冻结事件摘要损坏 | 用 `fz16` 关闭 | 不变 | 无新增 | ROLLBACK `REJECT_FREEZE_CREDENTIAL` | payload_digest FAIL | PASS |
| S20 | 已有冻结事件 `fz16` | `canonical_payload` 完整 | 相同 event_id、相同完整 payload | 不变 | 仍 1 条 | `NOOP`，返回原事件 | 重算摘要一致 | PASS |
| S21 | 已有冻结事件 `fz16` | 完整 payload | 相同 event_id，`edge.new_status` 改为 `EXPIRED` | 不变 | 仍 1 条 | `REJECT_IDEMPOTENCY` | 原摘要仍有效 | PASS |
| S22 | 已有冻结事件 `fz16` | 完整 payload | 相同 event_id，`operation_fields.basis` 不同 | 不变 | 仍 1 条 | `REJECT_IDEMPOTENCY` | 原摘要仍有效 | PASS |
| S23 | 已有冻结事件 `fz16` | 完整 payload | 相同 event_id，`prev_event_digest` 不同 | 不变 | 仍 1 条 | `REJECT_IDEMPOTENCY` | 原摘要仍有效 | PASS |
| S24 | 已有冻结事件 `fz16`，但存储 digest 被改 | 摘要不一致 | 相同 event_id、相同 payload | 不变 | 仍 1 条 | `STORAGE_INTEGRITY_ERROR`，不得降级重试 | payload_digest FAIL | PASS |
| S25 | 已有冻结事件 `fz16` | 唯一约束已落库 1 条 | 并发插入同 event_id；失败方先同 payload、再不同 `amount` | 不变 | 仍 1 条 | 同 payload `NOOP`；不同 payload `REJECT_IDEMPOTENCY` | 均重算摘要 | PASS |
| S26 | 已有冻结事件 `fz16`（`canonicalization_version=v1`） | 完整 payload | 相同 event_id，请求版本 `v2` | 不变 | 仍 1 条 | `REJECT_CANONICALIZATION_VERSION`，无静默转换 | 不进入 digest 比较 | PASS |

S19 包含“冻结事件缺失”和“event_digest/payload_digest 不匹配”两个子检查，合并计为一个任务书场景；未新增第 27 个场景。

### 5.3 设计级复核输出

```text
S1: PASS
S2a: PASS
S2b: PASS
S3: PASS
S4: PASS
S5: PASS
S6: PASS
S7: PASS
S8: PASS
S9: PASS
S10: PASS
S11: PASS
S12: PASS
S13: PASS
S14: PASS
S15: PASS
S16: PASS
S17: PASS
S18: PASS
S19: PASS
S20: PASS
S21: PASS
S22: PASS
S23: PASS
S24: PASS
S25: PASS
S26: PASS
ALL_TWENTY_SIX_SCENARIOS_PASS
```

若存在失败场景，脚本会直接抛出断言错误；本轮未调整任何预期结果以获得 PASS。

---

## 6. 验证级别与边界

本阶段验证属于设计级状态机脚本验证：

- 验证冻结事件绑定、版本续接链、关闭前置条件与回滚行为；
- 验证 canonical payload 规范化字节、payload_digest、event_digest 与逐字段比较；
- 验证唯一约束冲突后的重读与完整比较；
- 验证账户守恒与边版本推进。

本阶段不是：

- 真实 SQLite / PostgreSQL 实现测试；
- 真实 Allocation Ledger；
- 形式化证明；
- 密码学 soundness / ZK / 匿名性证明；
- ZKP 对当前账本状态的保证；
- benchmark 或论文实验。

未修改预算守恒公式、`R_i` 定义、`A/C/D/L/Q/F/R` 语义、身份/PoP/Scope/DelegationState、O2、证明系统、Executor/Journal/Receipt、任何电路或实现代码。未进入 P2.5.1-B。

最终状态：

```text
P2_5_1_A_1_1_3 = READY_FOR_INDEPENDENT_REVIEW
```
