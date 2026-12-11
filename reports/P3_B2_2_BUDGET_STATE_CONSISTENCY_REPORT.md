# P3-B.2.2 Multi-Agent Budget State Consistency Report

**Status: P3_B2_2 = READY_FOR_INDEPENDENT_REVIEW**

本轮在 P3-B.2.1 的执行登记事务内加入**单 delegation 累计预算消费**：同一 `delegation_commit` 的 `consumed` 与执行登记在同一 SQLite 事务中原子更新，`consumed + cost > quota` 时拒绝，Handler 调用为 0。未实现 parent / 多 Child 层级守恒，未实现 Allocation 容量状态机，未引入退款或自动释放。

## 1. 固定父 SHA

- 父分支：`research/p3-b2-1-persistent-replay-guard`
- 父 SHA / 实现基线：`f70e7d5aff800f4ba4cd33902a88449f210f1ec8`

## 2. Phase 0 门禁结果

```
G1 主工作区：仅 3 个历史遗留 untracked；HEAD 30f7a33
G2 现有 Worktree：117 个（未清理、未复用）
G3 parent commit：commit
G4 远端父分支：f70e7d5aff800f4ba4cd33902a88449f210f1ec8  PASS
G5 本地目标分支：不存在（show-ref 退出 128，预期）
G6 远端目标分支：无输出（不存在）PASS
G7 Worktree 路径：False（不存在）PASS
G8 历史基线：12/12 PASS（main、P2-A、P3-A、R1–R5、P3-B.1、R1、R1-R2、P3-B.2.1）
```

无 fetch、无 clean/reset，未修改既有分支。

## 3. Worktree 与分支

- 分支：`research/p3-b2-2-budget-state-consistency`
- Worktree：`D:/Research/worktrees/p3-b2-2-budget-state-consistency`
- 创建后 HEAD：`f70e7d5aff800f4ba4cd33902a88449f210f1ec8`

## 4. 范围冻结（经确认）

- 预算一致性范围：**单 delegation 累计消费**。
- 存储位置：**同库新增 `p252_budget_state` 表**，与 `p252_executions` 在同一 `BEGIN IMMEDIATE` 事务内写入。
- 明确不做：parent / 多 Child 全局守恒、Allocation 容量 RESERVED/COMMITTED、自动退款与额度释放、跨数据库防重放、Receipt v4、exactly-once。

## 5. 修改文件清单

```
src/online_budget/p252_execution_store.py | 101 ++++++++++++++++++++++++++++-
src/online_budget/p252_dispatch.py        |   7 ++-
tests/test_p252_execution_store.py        |  92 +++++++++++++++++++++++++++
tests/test_p252_dispatch.py               |  45 +++++++++++++
4 files changed, 242 insertions(+), 3 deletions(-)
```

另新增本报告。未修改 P3-A、P2-A、Groth16、旧 Executor / ExecutionStore。

## 6. SQLite Schema

```sql
CREATE TABLE IF NOT EXISTS p252_budget_state (
    delegation_commit TEXT PRIMARY KEY,
    quota INTEGER NOT NULL CHECK (quota >= 0),
    consumed INTEGER NOT NULL CHECK (consumed >= 0 AND consumed <= quota),
    updated_at INTEGER NOT NULL
);
```

- `delegation_commit` 是 Fr 元素，使用规范化十进制字符串作主键。
- `CHECK (consumed <= quota)` 在数据库层兜底守恒。
- 初始化同时校验 `p252_executions` 与 `p252_budget_state` 的必需列；只创建/检查本模块的两张表。

## 7. reserve / complete 事务语义

`reserve()` 新增参数 `delegation_commit`、`cost`、`quota`，顺序固定：

1. 校验 operation_id、Nullifier、invocation_commit、proof_digest、admitted_at，以及 cost/quota（非负 64 位整数）。
2. `cost > quota` 直接 `BUDGET_EXCEEDED`，不进入事务、不写任何行。
3. `BEGIN IMMEDIATE`。
4. 检查 `operation_id` / `nullifier` 重放。
5. 读取 `p252_budget_state`：
   - 不存在：插入 `consumed = cost`；
   - 已存在且 `quota` 不同：`BUDGET_STATE_CONFLICT`；
   - `consumed + cost > quota`：`BUDGET_EXCEEDED`；
   - 否则 `consumed += cost`。
6. 插入 `p252_executions` 行（`IN_PROGRESS`）。
7. `COMMIT`。

任一步失败整体回滚：不会留下执行行，也不会增加 `consumed`。

`complete()` 未改变：仅 `IN_PROGRESS → SUCCEEDED/FAILED`，且**不退款**——FAILED 与 SUCCEEDED 的已消费额度相同，符合 B2-3.1“预算消费无退款”的冻结语义。

## 8. cost 与授权的绑定链

```
delegation.quota（已验签的 Delegation Envelope）
        ↑ 电路 R1-C6: d_quota <= parent_quota
request.cost（u64）
        ↑ 电路 R2-C4: cost <= d_quota
PI5 = invocation_commit(tool, schema, args, cost, operation_tag, delegation_commit)
        ↑ Admission 重算并比对
PI3 = delegation_commit
        ↑ Admission 重算并比对
```

Runtime 在 reserve 中使用 `request.cost`、`request.public_inputs[3]`、`delegation.quota`，三者都属于同一次已通过验证的请求/信封，不重新解释成本，也不重算 Nullifier。

## 9. 新增测试

### Store（`tests/test_p252_execution_store.py`，新增 7 项）

| 测试 | 验证 |
| --- | --- |
| `test_budget_consumption_accumulates_across_operations` | 两次不同 operation 累计 `consumed` |
| `test_budget_exceeded_is_rejected_without_side_effects` | 超额拒绝、无执行行、`consumed` 不变 |
| `test_cost_above_quota_is_rejected_before_any_write` | 单次超额在任何写入前拒绝 |
| `test_quota_mismatch_is_rejected` | 同一 delegation 的 quota 被改写 → `BUDGET_STATE_CONFLICT` |
| `test_budget_state_survives_restart` | 重启后 `consumed` 保留并继续生效 |
| `test_failed_execution_does_not_refund_budget` | FAILED 不退款 |
| `test_concurrent_budget_only_one_winner` | 双实例并发、quota=100/cost=60，仅一个成功 |

### Dispatch（`tests/test_p252_dispatch.py`，新增 3 项）

| 测试 | 验证 |
| --- | --- |
| `test_successful_invocation_consumes_delegation_budget` | 成功后 `consumed == request.cost`，`quota == W.delegation.quota` |
| `test_budget_exhaustion_blocks_handler` | 额度耗尽 → `BUDGET_EXCEEDED`，Handler 0，无执行记录 |
| `test_failed_handler_still_consumes_budget` | Handler 失败仍消费成本 |

原有 14 项 Store 测试与 37 项 dispatch 测试全部保留，仅按新签名补充参数。

## 10. 全部测试结果与退出码

```
$env:PYTHONPATH="$PWD\src"; python -m pytest tests/test_p252_execution_store.py -q
21 passed, 13 subtests passed in 0.56s   (exit 0)

$env:PYTHONPATH="$PWD\src"; python -m pytest tests/test_p252_dispatch.py -q
40 passed, 3 subtests passed in 2.51s   (exit 0)

$env:PYTHONPATH="$PWD\src"; python -m pytest tests/test_p252_admission.py tests/test_p252_dispatch.py tests/test_p252_execution_store.py -q
98 passed, 24 subtests passed in 4.27s   (exit 0)

$env:PYTHONPATH="$PWD\src"; python -m unittest discover -s tests -p "test_p252_*.py"
Ran 157 tests in 5.664s — OK   (exit 0)

$env:PYTHONPATH="$PWD\src"; python -m unittest discover -s tests
Ran 2276 tests in 131.539s — OK (skipped=193)   (exit 0)

git diff --check
无输出   (exit 0)
```

运行前执行 `cargo build --release`（Rust 证明适配器），构建成功；未修改 Rust 源文件或测试产物。环境：Windows，Python 3.14.7。

## 11. 提交

- 实现提交：`f462defdcc8688eb6426d5ce0b61fe474ccdc5ad`（`feat(p3-b2): enforce delegation budget consistency`）
- 报告提交：本文件所在提交
- 远端 HEAD：推送后以 `git ls-remote origin refs/heads/research/p3-b2-2-budget-state-consistency` 为准

## 12. 历史基线对照（未变化）

```
origin/main                                            467fa249c2c7f6971dd9f217ce0827e6f7bfc995
origin/research/p2-5-2-private-invocation-proof        76a27707c56aea7ae63d7d1ee08ce8ac7636c6ec
origin/research/p3-a-runtime-proof-admission           20f181d1a4794d346c35674c6e60ec90ed641b93
origin/research/p3-a-r1-runtime-hardening              5512f0d1b6756ab4777a19921c4e2a99f5e9c0f4
origin/research/p3-a-r1-r2-revocation-digest           5d7961c0467ef9f30f5de46c8339bf3b0bbf1ddc
origin/research/p3-a-r1-r3-revocation-write-integrity  4d3abb4881458ce8ad44b654ee6c1213d02a148c
origin/research/p3-a-r1-r4-revocation-meta-integrity   817fa9c4edf90a3e01772a6674be07f0b2ef7b9e
origin/research/p3-a-r1-r5-bootstrap-meta-cardinality  08d6dc16438dfd15da6fd5f2926a37f8e7af8f2e
origin/research/p3-b1-p252-tool-dispatch-gate          e4e54dcac79f13b90759c88b240adcce1012928f
origin/research/p3-b1-r1-immutable-args-guard          03400e414a4bad2546e5014bf537551069c879c3
origin/research/p3-b1-r1-r2-request-type-guard         6043a90c8ecb120e4d5845a6f21adb4ffdfc51f1
origin/research/p3-b2-1-persistent-replay-guard        f70e7d5aff800f4ba4cd33902a88449f210f1ec8
```

## 13. 已知安全边界与未实现能力

- 只保证**同一 `delegation_commit`** 的累计消费不超过其 quota；不保证 parent quota 下多个 Child delegation 的合计守恒。
- 预算在 Admission 后、Handler 前消费，失败不退款；`IN_PROGRESS` 永不自动释放。
- 不实现 Allocation 容量账（RESERVED/COMMITTED/RELEASED）；预算消费与资源分配保持分账。
- 不实现跨 SQLite 数据库的全局防重放；数据库可被有写权限者删除或替换。
- 预算金额受 SQLite 有符号 64 位限制：`cost` / `quota` 超出 `2^63-1` 会以 `INVALID_FIELD` 拒绝（P3-A 的 u64 上限不在此表范围内落地）。
- 不提供 exactly-once 外部副作用。
- 未实现：Receipt v4、Authorization v3、自动恢复、旧版 Executor / ExecutionStore 复用。

## 14. 证据标记

- **VERIFIED**：Phase 0 门禁、Schema、事务顺序、7 项新增 Store 测试、3 项新增 dispatch 测试、157 项 P252 测试、2276 项全量测试、并发实验、`git diff --check`、历史基线 SHA。
- **REPORTED**：成本绑定链、单 delegation 范围说明、安全边界。
- **NOT IMPLEMENTED**：第 13 节列出的全部后续能力。
