# P4-A P252 Security Coverage Audit

**Status: AUDIT_COMPLETE / READY_FOR_INDEPENDENT_REVIEW**

本轮为只读安全覆盖审计：未修改 Runtime、Groth16 电路、测试、数据库 Schema 或历史报告。审计方法为源码静态检查 + 现有测试清单映射 + 在本 Worktree 内执行既有 P252 测试作为证据。未新增实验、未做性能测量。

## 1. 固定基线

- 父分支：`research/p3-b2-2-budget-state-consistency`
- 父 SHA：`8aa985ace3c5e436febd5fe14e0d6aa2400d01cb`
- 审计分支：`research/p4-a-p252-security-coverage`
- Worktree：`D:/Research/worktrees/p4-a-p252-security-coverage`
- HEAD：`8aa985ace3c5e436febd5fe14e0d6aa2400d01cb`（`HEAD^` = `f462defd`）
- 工作区：干净

## 2. 系统安全边界图

```
外部输入                          信任根 / 验证                          Runtime 状态
────────────────────────────────────────────────────────────────────────────────────
request(operation_id,tool,         固定 Registry Authority Pin
schema,args,cost,proof_now)  ──►   RegistryRecordV1 校验
proof + 9 个 public inputs         (parent_commit↔key↔key_digest)
                              ──►  固定 Credential Issuer Pin
scope envelope  ─────────────┐     ├─ scope 签名 / 有效期
delegation envelope ─────────┤     ├─ delegation 签名 / quota≤parent / 有效期
credential envelope ─────────┘     └─ credential 签名 / 有效期 / 撤销
                              ──►  四项复合承诺重算 + PI0–PI8 比对
      (parent_scope_commit / delegation_commit /
       attribute_credential_commit / invocation_commit)
                              ──►  固定 VK 的 Groth16 verify
                              ──►  (tool_id,schema_id) 精确匹配注册表
                              ──►  ┌──────────────────────────────────────┐
                                   │ 同一 BEGIN IMMEDIATE 事务              │
                                   │  · operation_id / nullifier 唯一性     │
                                   │  · consumed + cost ≤ quota            │
                                   │  · 写 p252_executions = IN_PROGRESS    │
                                   │  · 写/更新 p252_budget_state           │
                                   └──────────────────────────────────────┘
                              ──►  Handler(args)  ← 事务外执行
                              ──►  complete(SUCCEEDED / FAILED)
                                   · 写入失败 = EXECUTION_STATE_UNCERTAIN
                                   · IN_PROGRESS 永不自动释放
```

Runtime 重算的是**四项复合承诺**：

1. `parent_scope_commit`
2. `delegation_commit`
3. `attribute_credential_commit`
4. `invocation_commit`

`parent_commit`、`child_commit`、`attribute_commit`、`holder_commit` 只作为签名锚点或一致性检查，不属于 Runtime 的“承诺重算”。

边界之外（本系统明确不保证）：

- Handler 的外部副作用与 SQLite 状态不是跨系统原子操作。
- 预算与执行状态保存在同一 SQLite 文件；具备写权限者可同时改写两者。
- 只保证单库、单 delegation；不保证跨库/跨主机全局防重放。
- 不持久化工具结果或独立结果凭证。

## 3. 六个审计目标的覆盖矩阵

状态说明：**IMPLEMENTED** 源码有明确实现；**TESTED** 有针对性测试；**GAP** 存在未覆盖风险；**N/A** 不在当前保证范围。

### S1 证明验证边界

| 检查点 | 实现 | 测试 | 状态 |
| --- | --- | --- | --- |
| 9 个 PI 数量与 Fr 规范性 | `p252_admission.py:106,109` | `test_public_input_count`、`test_invalid_request_integers_rejected` | IMPLEMENTED + TESTED |
| PI0–PI7 与本地重算承诺逐一比对 | `p252_admission.py:210-248` | `test_each_host_public_input_tampered` | IMPLEMENTED + TESTED |
| 固定 VK 的 Groth16 验证 | `p252_admission.py:286` | `test_proof_tampered`、`test_wrong_verifying_key` | IMPLEMENTED + TESTED |
| PI8 Nullifier 只校验格式、不重算 | `p252_admission.py:250-254` | `test_nullifier_tampered_rejected_by_groth16`、`test_nullifier_out_of_field`、`admission_source_does_not_recompute_nullifier` | IMPLEMENTED + TESTED |
| PI8 Nullifier 的 Python 类型严格性 | 当前使用 `isinstance(nullifier, int)`，未排除 bool | 缺少 `True` / `False` 输入测试 | **GAP（类型校验不一致）** |
| `operation_id` 与证明绑定（operation_tag 进入 PI5） | `p252_admission.py:226-228` | 无专门测试（仅 `test_operation_id_format` 覆盖格式） | **GAP（实现存在，测试缺失）** |
| 每次 invoke 恰好调用 verifier 一次 | `p252_dispatch.py:147` 单次调用 | `test_handler_runs_after_full_groth16_verification` 只断言顺序，不断言次数 | **GAP（弱证据）** |

PI8 类型检查的具体情况：

1. PI0–PI7 的规范性检查明确排除了 bool（`p252_admission.py:119-120`：`isinstance(value, bool) or not isinstance(value, int) ...` 直接拒绝）。
2. PI8 当前检查为 `isinstance(nullifier, int) and 0 <= nullifier < c.p`（`p252_admission.py:252`）。
3. Python 中 bool 是 int 的子类，因此 `True`（等于 1）和 `False`（等于 0）能通过该宿主侧类型检查。
4. 这不意味着 Groth16 证明验证被绕过：验证仍会执行，PI8 仍须与证明中的公开输入一致；问题仅是宿主侧类型标签不一致。
5. 建议后续在 Runtime 中统一采用严格整数检查（显式排除 bool），并增加 PI8 的 `True` / `False` 拒绝测试。

### S2 授权对象完整性

| 检查点 | 实现 | 测试 | 状态 |
| --- | --- | --- | --- |
| Registry Authority Pin、`parent_commit↔key_digest` | `p252_registry.py` / `p252_admission.py:118-133` | `test_registry_parent_commit_tampered`、`test_registry_key_digest_mismatch`、`test_registry_unknown_authority` | IMPLEMENTED + TESTED |
| Registry 状态与有效期 | `p252_admission.py:125-133` | `test_registry_not_active`、`test_registry_expired` | IMPLEMENTED + TESTED |
| Scope 签名、active、有效期 | `p252_admission.py:135-190` | `test_scope_signature_tampered`、`test_scope_expired` | IMPLEMENTED + TESTED |
| Delegation 签名、parent/child 锚点、`quota≤parent`、有效期 | `p252_admission.py:155-190` | `test_delegation_signature_tampered`、`test_parent_anchor_mismatch`、`test_child_anchor_mismatch`、`test_delegation_expired` | IMPLEMENTED + TESTED |
| Credential Issuer Pin、签名、有效期、撤销 | `p252_admission.py:135-152` | `test_credential_unknown_issuer`、`test_credential_signature_tampered`、`test_credential_expired`、`test_credential_not_yet_valid`、`test_credential_revoked` | IMPLEMENTED + TESTED |
| attribute / holder 承诺只做签名锚点 | `p252_admission.py` 锚点检查 | `test_issuer_signed_wrong_attribute_commit_still_rejected`、`test_issuer_signed_wrong_holder_commit_still_rejected` | IMPLEMENTED + TESTED |
| 撤销库读/写/元数据完整性 | `p252_credential.py` | R1/R2/R3/R4/R5 共 50+ 项（`test_p252_r1_hardening.py`） | IMPLEMENTED + TESTED |
| 撤销检查与执行之间的 TOCTOU | 撤销只在 admission 内检查一次（`p252_admission.py:141`） | 无测试 | **GAP（设计边界）** |
| Dispatch 层撤销/过期场景 | 继承 admission 结果 | 未在 dispatch 层重复测试 | **GAP（低风险，admission 已覆盖）** |

### S3 工具调用边界

| 检查点 | 实现 | 测试 | 状态 |
| --- | --- | --- | --- |
| 请求精确类型 `type is AdmissionRequest` | `p252_dispatch.py:133` | `test_duck_typed_request_is_rejected`、`test_admission_request_subclass_is_rejected` 等 9 项 | IMPLEMENTED + TESTED |
| `args` 必须是内置 tuple 且对象身份不变 | `p252_dispatch.py:141,207` | `test_list_arguments_are_rejected`、`test_plain_tuple_passes_admission_and_keeps_identity` 等 | IMPLEMENTED + TESTED |
| 注册表冻结、重复键、u64、Handler 可调用 | `p252_dispatch.py:60-130` | `test_duplicate_tool_registration_is_rejected`、`test_registry_mapping_cannot_be_modified` 等 | IMPLEMENTED + TESTED |
| `(tool_id,schema_id)` 精确匹配、无回退 | `p252_dispatch.py:168` | `test_admitted_request_for_unregistered_tool_is_rejected`、`test_same_tool_with_different_schema_is_not_dispatched` | IMPLEMENTED + TESTED |
| Handler 异常 → `TOOL_EXECUTION_FAILED` | `p252_dispatch.py:209-221` | `test_handler_failure_is_reported_as_execution_failure` | IMPLEMENTED + TESTED |
| 执行顺序 Groth16 → Handler | `p252_dispatch.py` | 事件序列断言 `["admission_start","groth16_verify","admission_success","tool_dispatch"]` | IMPLEMENTED + TESTED |
| 不接受外部预计算 `AdmissionResult` | 公开 API 仅 `invoke` | `test_invoke_does_not_accept_precomputed_admission` | IMPLEMENTED + TESTED |
| Handler 返回值别名/可变性 | 直接返回 `tool_result` | 无测试 | **GAP（低风险，结果不持久化）** |
| 外部工具副作用 | 不接入 | — | N/A |

### S4 重放与并发

| 检查点 | 实现 | 测试 | 状态 |
| --- | --- | --- | --- |
| `operation_id` 唯一 | `p252_execution_store.py:37`（PRIMARY KEY） | `test_same_operation_id_is_rejected`、`test_same_operation_with_new_nullifier_is_rejected` | IMPLEMENTED + TESTED |
| Nullifier 唯一 | `p252_execution_store.py:39`（UNIQUE） | `test_same_nullifier_with_new_operation_is_rejected` | IMPLEMENTED + TESTED |
| 双连接并发仅一个成功 | `BEGIN IMMEDIATE`（`p252_execution_store.py:233`） | `test_concurrent_reserve_from_two_instances_has_single_winner`（线程 + Barrier） | IMPLEMENTED + TESTED |
| 重启后 Nullifier 仍生效 | 持久化 | `test_nullifier_survives_restart`、`test_second_store_instance_cannot_replay` | IMPLEMENTED + TESTED |
| 多次 Runtime invariant 级并发 | 同上事务 | 未在 `invoke` 层做并发测试 | **GAP** |
| 跨进程（独立进程）竞争 | SQLite 文件锁理论上覆盖 | 仅线程级测试 | **GAP（证据不足）** |
| 删除/替换数据库后重放 | 不防御 | — | N/A（同库信任边界） |
| 跨数据库/全局防重放 | 未实现 | — | NOT IMPLEMENTED |

### S5 预算一致性

| 检查点 | 实现 | 测试 | 状态 |
| --- | --- | --- | --- |
| 单 delegation 累计消费 | `p252_budget_state`（`p252_execution_store.py:48`） | `test_budget_consumption_accumulates_across_operations` | IMPLEMENTED + TESTED |
| 单次 `cost>quota` 拒绝 | `p252_execution_store.py:227`；admission `COST_EXCEEDS_QUOTA` | `test_cost_above_quota_is_rejected_before_any_write`、`test_cost_exceeds_quota` | IMPLEMENTED + TESTED |
| 累计超额拒绝且无副作用 | 同一事务 | `test_budget_exceeded_is_rejected_without_side_effects`、`test_budget_exhaustion_blocks_handler` | IMPLEMENTED + TESTED |
| 同一 delegation 的 quota 不可改写 | `BUDGET_STATE_CONFLICT` | `test_quota_mismatch_is_rejected` | IMPLEMENTED + TESTED |
| 失败执行不退款 | `complete()` 不触碰预算 | `test_failed_execution_does_not_refund_budget`、`test_failed_handler_still_consumes_budget` | IMPLEMENTED + TESTED |
| 并发扣减只允许额度内成功 | `BEGIN IMMEDIATE` | `test_concurrent_budget_only_one_winner` | IMPLEMENTED + TESTED |
| `consumed` 被下调/篡改 | 无完整性摘要 | 无测试 | **GAP（可被有写权限者静默篡改）** |
| cost/quota 超过 `2^63-1` | `_check_budget_amount` 拒绝 | 无边界测试 | **GAP（实现存在，测试缺失）** |
| parent 级多 Child 总额守恒 | 未实现 | — | NOT IMPLEMENTED |
| 预算表结构/异常数据库 | 仅初始化校验列 | 无篡改测试 | **GAP** |

### S6 故障与异常

| 检查点 | 实现 | 测试 | 状态 |
| --- | --- | --- | --- |
| Handler 异常 → `FAILED` | `p252_dispatch.py:209-221` | `test_handler_failure_persists_failed_state` | IMPLEMENTED + TESTED |
| 终态写入失败 → `EXECUTION_STATE_UNCERTAIN`，保持 `IN_PROGRESS` | `p252_dispatch.py:225-233` | `test_state_write_failure_keeps_nullifier_reserved`（注入式） | IMPLEMENTED + TESTED |
| `IN_PROGRESS` 不自动释放 | 无恢复代码 | 间接验证（重启后仍拒绝） | IMPLEMENTED + TESTED（弱） |
| 真实进程崩溃/`kill -9` | 无恢复 | 无测试 | **GAP（关键证据缺失）** |
| 数据库不可读/损坏（执行库） | 异常映射 `EXECUTION_STATE_FAILURE` | 无测试（撤销库有同类测试） | **GAP** |
| SQLite busy/locked 超时映射 | `busy_timeout=5000` | 无测试 | **GAP（实现存在，测试缺失）** |
| 工具结果持久化/结果凭证 | 未实现 | — | NOT IMPLEMENTED |
| exactly-once 外部副作用 | 未承诺 | — | N/A / NOT IMPLEMENTED |

## 4. 已实现但缺少测试的项目

| 编号 | 项目 | 位置 | 风险 |
| --- | --- | --- | --- |
| I-1 | `operation_id` 替换导致 PI5 重算不一致 | `p252_admission.py:226-228` | 中：逻辑正确但无针对性回归，重构可能破坏 |
| I-2 | verifier 每次 invoke 恰好调用一次 | `p252_dispatch.py:147` | 低：顺序有证据，次数无断言 |
| I-3 | 预算金额 `2^63` 边界拒绝 | `p252_execution_store.py:_check_budget_amount` | 低：fail closed，但未验证 |
| I-4 | `sqlite3.Error` → `EXECUTION_STATE_FAILURE` 映射 | `p252_execution_store.py` 各事务 | 中：未在锁定/磁盘错误下验证 |
| I-5 | 执行库结构异常（缺列/缺表）初始化拒绝 | `p252_execution_store.py:__init__` | 中：无测试 |

## 5. 有测试但安全语义仍不充分

| 编号 | 测试 | 不充分之处 |
| --- | --- | --- |
| W-1 | 并发测试均为同进程线程 + 两个连接 | 未证明独立进程/不同用户下的锁语义与崩溃行为 |
| W-2 | 状态写失败通过子类注入 `complete` 异常 | 未证明真实进程中断、SQLite 提交失败后的磁盘状态 |
| W-3 | dispatch 预算测试通过直接调用 store 预占额度 | 未产生第二份真实 proof，端到端“多 operation 累计耗尽”仍只在 store 层验证 |
| W-4 | 撤销完整性测试覆盖同库摘要 | 摘要仍在同库，无法防御同时改写记录与摘要的攻击者（已在 R1–R5 声明） |
| W-5 | 执行/预算表无任何摘要或外部锚点 | 可被直接 `UPDATE consumed=0` 或 `state='SUCCEEDED'` 而不被检测 |

## 6. 真实安全缺口及影响

| 编号 | 缺口 | 影响 | 建议归属 |
| --- | --- | --- | --- |
| G-1 | `p252_budget_state` 无完整性校验 | 有写权限者可下调 `consumed`，绕过累计预算 | P4-B3 实验；修复需外部锚点，超出 P3 |
| G-2 | `p252_executions` 状态可被直接改写 | 可把 `FAILED/IN_PROGRESS` 改为 `SUCCEEDED`，或清除重放记录 | P4-B3 实验；同库信任边界 |
| G-3 | 无 parent 级多 Child 守恒 | 每个 Child 独立 quota，合计可超过 parent quota（只要单次 ≤ 各自 quota） | P4-B7；P3-B.3 设计 |
| G-4 | 撤销 TOCTOU | admission 通过后、Handler 执行前撤销凭证，仍会执行一次 | P4-B4 实验；是否修复由策略决定 |
| G-5 | 无工具结果凭证 | 无法离线证明“该 SUCCEEDED 对应的工具输出” | 已知边界，Receipt v4 未实现 |
| G-6 | 崩溃后 `IN_PROGRESS` 永久占用预算与 Nullifier | 授权无法重试，系统 fail closed 但可能滞留额度 | 设计选择；需 P4-B2 量化 |
| G-7 | 预算金额受 i64 限制 | 合法 u64 证明若 cost/quota > 2^63-1 会在 Runtime 被 `INVALID_FIELD` 拒绝（与电路 u64 语义不完全一致） | 低概率；需文档化或统一域 |

## 7. NOT IMPLEMENTED 范围

- 全局/跨数据库 Nullifier 防重放。
- Parent / 多 Child 层级 Allocation Ledger 与总额守恒。
- Allocation 容量状态机（RESERVED / COMMITTED / RELEASED）。
- 工具结果持久化、Receipt v4、Authorization v3。
- `IN_PROGRESS` 自动恢复、失败自动重试、预算退款。
- exactly-once 外部副作用。
- 数据库篡改检测（执行/预算表无摘要、无外部锚点）。
- 旧版 Executor / ExecutionStore 与 P252 Runtime 的整合。

## 8. P4-B 候选实验与优先级

| 优先级 | 编号 | 实验 | 目的 |
| --- | --- | --- | --- |
| P0 | P4-B1 | 端到端多 operation 预算耗尽（需真实 proof 生成器） | 证明累计预算在 dispatch 层生效，而非仅 store 层 |
| P0 | P4-B2 | 独立进程并发调用同一 proof + `kill -9` 中断 | 验证 Handler 至多一次、`IN_PROGRESS` 崩溃语义 |
| P1 | P4-B3 | 直接篡改 `consumed` / `state` | 量化同库信任边界，支撑“需要外部锚点”的论文结论 |
| P1 | P4-B4 | 撤销 TOCTOU 时间窗注入 | 量化 admission 后撤销的执行窗口 |
| P2 | P4-B5 | `operation_id` 替换 + 固定 proof | 验证 PI5 绑定与 `PUBLIC_INPUT_MISMATCH` |
| P2 | P4-B6 | cost/quota 接近 `2^63` 与 `u64` 上限 | 验证 Runtime 拒绝边界与语义差异 |
| P3 | P4-B7 | 多 Child 共享 parent quota 场景 | 证明层级守恒尚未实现，界定后续工作 |

## 9. 测试证据（本 Worktree 实际执行）

```
cargo build --release
Finished `release` profile [optimized] target(s) in 33.95s   (exit 0)

$env:PYTHONPATH="$PWD\src"; python -m pytest \
  tests/test_p252_admission.py tests/test_p252_dispatch.py \
  tests/test_p252_execution_store.py tests/test_p252_r1_hardening.py \
  tests/test_p252_envelope_credential.py tests/test_p252_poseidon_vectors.py -q
157 passed, 113 subtests passed in 5.74s   (exit 0)
```

未运行、未声明通过的测试：本轮没有新增测试；未执行全量 `unittest discover`（审计不要求，且不改变结论）。

## 10. 结论

- 证明验证、授权对象、工具分发、防重放、单 delegation 预算这五段链路均有实现与针对性测试，P3 最小闭环具备可审计证据。
- 真正的剩余风险集中在 **Runtime / SQLite 信任边界** 与 **端到端实验证据**，而不是 Groth16 关系本身：执行与预算表可被同库写者篡改、崩溃语义只有注入式证据、并发只有线程级证据、层级守恒未实现。
- 因此 P4 应优先做 P4-B1 / P4-B2，而不是继续扩展 Runtime 功能；P4-B3 用于量化并证明外部锚点的必要性。

## 11. 证据标记

- **VERIFIED**：远端父提交与本次审计报告内容；本次独立审查核对的源码实现、相关代码位置及报告修正内容。
- **REPORTED**：P4-A Worktree 中执行 `cargo build --release` 和 6 组 P252 pytest 的结果（157 passed，113 subtests passed）。该执行记录来自本地交付报告，尚未由独立审查方在同一 Worktree 复跑。
- **NOT IMPLEMENTED**：第 7 节列出的全部能力。

## 12. P4-A-R1 审计勘误

本次仅修正审计报告中的两项遗漏：

1. 补充 PI8 Nullifier 的 Python bool 子类类型校验问题。
2. 将安全边界图中的承诺重算数量修正为四项复合承诺。

本次未修改 Runtime、Groth16 电路、数据库 Schema 或测试文件。
原 P4-A 测试执行证据保持不变。
PI8 类型问题留待后续独立实现任务处理。
