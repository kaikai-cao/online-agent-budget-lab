# P3-B.2.1 Persistent Execution Admission & Replay Guard Report

**Status: P3_B2_1 = READY_FOR_INDEPENDENT_REVIEW**

本阶段在 P3-A 完整授权与 P3-B.1 工具分发门禁之间加入独立 SQLite 执行登记：Admission 成功后、Handler 执行前，原子登记 `operation_id` 与 Groth16 Nullifier，使同一授权在同一数据库中不能被重复消费。未实现预算扣减、全局防重放、自动恢复、Receipt v4、exactly-once。

## 1. 固定父 SHA

- 父分支：`research/p3-b1-r1-r2-request-type-guard`
- 父 SHA / 实现基线：`6043a90c8ecb120e4d5845a6f21adb4ffdfc51f1`

## 2. Phase 0 完整结果

```
G1 当前工作区：仅 3 个历史遗留 untracked 目录；HEAD 30f7a33（主分支）
G2 现有 Worktree：116 个（未清理、未复用）
G3 parent commit：commit
G4 远端父分支：6043a90c8ecb120e4d5845a6f21adb4ffdfc51f1
G5 本地新分支：PASS absent
G6 远端新分支：PASS absent
G7 Worktree 路径：PASS absent
G8 历史基线 11/11 PASS：
  main                                            467fa249c2c7f6971dd9f217ce0827e6f7bfc995
  research/p2-5-2-private-invocation-proof        76a27707c56aea7ae63d7d1ee08ce8ac7636c6ec
  research/p3-a-runtime-proof-admission           20f181d1a4794d346c35674c6e60ec90ed641b93
  research/p3-a-r1-runtime-hardening              5512f0d1b6756ab4777a19921c4e2a99f5e9c0f4
  research/p3-a-r1-r2-revocation-digest           5d7961c0467ef9f30f5de46c8339bf3b0bbf1ddc
  research/p3-a-r1-r3-revocation-write-integrity  4d3abb4881458ce8ad44b654ee6c1213d02a148c
  research/p3-a-r1-r4-revocation-meta-integrity   817fa9c4edf90a3e01772a6674be07f0b2ef7b9e
  research/p3-a-r1-r5-bootstrap-meta-cardinality  08d6dc16438dfd15da6fd5f2926a37f8e7af8f2e
  research/p3-b1-p252-tool-dispatch-gate          e4e54dcac79f13b90759c88b240adcce1012928f
  research/p3-b1-r1-immutable-args-guard          03400e414a4bad2546e5014bf537551069c879c3
  research/p3-b1-r1-r2-request-type-guard         6043a90c8ecb120e4d5845a6f21adb4ffdfc51f1
PHASE 0 PASS
```

本轮无 G8 失败，无需 fetch。

## 3. Worktree 与分支

- 分支：`research/p3-b2-1-persistent-replay-guard`
- Worktree：`D:/Research/worktrees/p3-b2-1-persistent-replay-guard`
- 创建后 HEAD：`6043a90c8ecb120e4d5845a6f21adb4ffdfc51f1`

## 4. 修改文件完整清单

```
src/online_budget/p252_execution_store.py  (新增, 282 行)
src/online_budget/p252_dispatch.py         (修改)
tests/test_p252_execution_store.py         (新增, 219 行)
tests/test_p252_dispatch.py                (修改)
reports/P3_B2_1_PERSISTENT_REPLAY_GUARD_REPORT.md (本报告)
```

未修改 P3-A、P2-A、旧版 `executor.py` / `execution_store.py`、README 或其他文件。

## 5. SQLite Schema

```sql
CREATE TABLE IF NOT EXISTS p252_executions (
    operation_id TEXT PRIMARY KEY,
    nullifier TEXT NOT NULL UNIQUE,
    tool_id INTEGER NOT NULL,
    schema_id INTEGER NOT NULL,
    invocation_commit TEXT NOT NULL,
    proof_digest TEXT NOT NULL,
    admitted_at INTEGER NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('IN_PROGRESS', 'SUCCEEDED', 'FAILED')),
    failure_code TEXT
)
```

- Nullifier 与 `invocation_commit` 是 Fr 元素，使用规范化十进制字符串存储，避免 SQLite 有符号 64 位截断。
- `operation_id` 主键唯一；`nullifier` 单独 UNIQUE；`state` 受 CHECK 约束。
- 初始化使用 `CREATE TABLE IF NOT EXISTS`，只校验本表必需列，不触碰同库其他表。
- 连接按调用创建并在 `finally` 中关闭；WAL + `busy_timeout=5000`，避免 Windows 下句柄残留。

## 6. reserve / complete 事务语义

`reserve()`：

1. 校验 `operation_id`（32 位小写 hex）、Fr 范围的 nullifier / invocation_commit、u64 tool/schema、`sha256:<64 hex>` proof_digest、u64 admitted_at；非法输入抛 `INVALID_FIELD`。
2. 在**同一个**连接中执行 `BEGIN IMMEDIATE`，先取写锁。
3. 同一事务内检查 `operation_id` 是否已存在、nullifier 是否已存在；命中即 `REPLAY_DETECTED`。
4. 插入 `IN_PROGRESS` 行并 `COMMIT`。
5. 任一步失败回滚；`sqlite3.IntegrityError`（并发输家）映射 `REPLAY_DETECTED`，其他 `sqlite3.Error` 映射 `EXECUTION_STATE_FAILURE`。

不存在“先 SELECT、再无事务 INSERT”的路径。

`complete()`：

1. 只接受 `SUCCEEDED` / `FAILED`；`SUCCEEDED` 禁止携带 failure_code。
2. `BEGIN IMMEDIATE` 后读取当前状态。
3. 仅允许 `IN_PROGRESS → terminal` 一次；未知 operation 或重复完成均抛 `EXECUTION_STATE_CONFLICT`。
4. 更新状态并提交。

## 7. Dispatch 集成顺序

```
1. type(request) is AdmissionRequest
2. type(request.args) is tuple
3. admit_authorization(...)              # 完整 P3-A + Groth16
4. registry.resolve(tool_id, schema_id)  # 精确匹配
5. store.reserve(...)                    # operation_id + Nullifier，BEGIN IMMEDIATE
6. handler(args)
7. store.complete(SUCCEEDED / FAILED)
8. 返回 P252DispatchResult
```

- `P252ToolRuntime(registry, execution_store)` 强制注入 Store；类型不符抛 `INVALID_EXECUTION_STORE`，不存在退回无防重放模式的路径。
- reserve 使用的 `operation_id`、`invocation_commit`、`nullifier`、`proof_digest`、`verified_at` 全部来自同一个 `AdmissionResult`，Runtime 不重算 Nullifier。
- reserve 失败直接抛 `REPLAY_DETECTED` / `EXECUTION_STATE_CONFLICT` / `EXECUTION_STATE_FAILURE`，不会进入 Handler。
- Handler 正常返回后写 `SUCCEEDED`；若写入失败，抛 `EXECUTION_STATE_UNCERTAIN`，Nullifier 保持已占用、状态保持 `IN_PROGRESS`，既不伪装成功也不允许重试。
- Handler 抛异常后写 `FAILED`（failure_code=`TOOL_EXECUTION_FAILED`），再抛 `TOOL_EXECUTION_FAILED`；若 FAILED 也无法写入，同样抛 `EXECUTION_STATE_UNCERTAIN`。

## 8. 并发实验过程与结果

`test_concurrent_reserve_from_two_instances_has_single_winner`：

- 两个独立 `P252ExecutionStore` 实例共享同一 SQLite 文件。
- 两个线程用 `threading.Barrier` 同时进入 `reserve`，参数完全相同。
- 结果：`sorted(results) == ["OK", "REPLAY_DETECTED"]`，恰好一个成功。

`test_concurrent_distinct_reserves_both_succeed`：

- 同样的双实例并发，但 operation_id 与 Nullifier 均不同。
- 结果：两次均 `OK`，两行均为 `IN_PROGRESS`。

两个实验均通过，退出码 0。

## 9. Handler 执行前后状态证据

| 场景 | Handler 调用 | 执行记录 |
| --- | --- | --- |
| 合法请求 | 1 次 | `SUCCEEDED`，failure_code 为 NULL |
| Handler 抛异常 | 1 次 | `FAILED`，failure_code=`TOOL_EXECUTION_FAILED` |
| 重复请求 | 0 次（第二次） | 原记录不变，`REPLAY_DETECTED` |
| Admission 失败 | 0 次 | 无执行记录 |
| Tool 未注册 | 0 次 | 无执行记录 |
| SUCCEEDED 写入失败 | 1 次 | 保持 `IN_PROGRESS`，再次使用同一 Nullifier 被拒 |

对应测试：`test_execution_record_is_succeeded_after_handler`、`test_handler_failure_persists_failed_state`、`test_replay_of_same_request_is_rejected_before_handler`、`test_admission_failure_creates_no_execution_record`、`test_unregistered_tool_creates_no_execution_record`、`test_state_write_failure_keeps_nullifier_reserved`。

## 10. 全部测试结果与退出码

```
$env:PYTHONPATH="$PWD\src"; python -m pytest tests/test_p252_execution_store.py -q
14 passed, 10 subtests passed in 1.31s   (exit 0)

$env:PYTHONPATH="$PWD\src"; python -m pytest tests/test_p252_admission.py tests/test_p252_dispatch.py tests/test_p252_execution_store.py -q
88 passed, 21 subtests passed in 5.96s   (exit 0)

$env:PYTHONPATH="$PWD\src"; python -m unittest discover -s tests -p "test_p252_*.py"
Ran 147 tests in 8.438s — OK   (exit 0)

$env:PYTHONPATH="$PWD\src"; python -m unittest discover -s tests
Ran 2266 tests in 166.538s — OK (skipped=193)   (exit 0)

git diff --check
无输出   (exit 0)
```

单独运行 `pytest tests/test_p252_dispatch.py -q` 为 `37 passed, 3 subtests`：原有 30 项全部保留，新增 7 项。

运行前按既有流程执行 `cargo build --release`（Rust 证明适配器），构建成功；未修改任何 Rust 源文件或测试产物。环境：Windows，Python 3.14.7。

## 11. 提交

- 实现提交：`e9068484f25fe260986296de5d5d705e1660a5fc`（`feat(p3-b2): add persistent p252 replay guard`）
- 报告提交：本文件所在提交
- 远端 HEAD：推送后以 `git ls-remote origin refs/heads/research/p3-b2-1-persistent-replay-guard` 为准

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
```

## 13. 已知安全边界与未实现能力

- 防重放范围是**单个 SQLite 数据库**；不同数据库、不同主机之间不共享 Nullifier 状态。
- Handler 副作用与数据库状态写入不在同一事务内；不提供 exactly-once。
- `IN_PROGRESS` 永不自动释放、不超时重跑；进程崩溃后该授权保持不可再用（fail closed）。
- 数据库文件本身可由有写权限的攻击者删除或替换；本轮不提供外部单调锚点或数据库完整性证明。
- 未实现：预算扣减与多 Child 全局额度守恒、自动恢复 IN_PROGRESS、自动重试 FAILED、Receipt v4、Authorization v3、外部工具效果证明、旧版 Executor / ExecutionStore 复用。
- `INVALID_FIELD` 用于输入格式校验，`REPLAY_DETECTED` / `EXECUTION_STATE_CONFLICT` / `EXECUTION_STATE_FAILURE` 用于防重放与状态机；`EXECUTION_STATE_UNCERTAIN` 用于 Handler 已执行但终态无法持久化的场景。

## 14. 证据标记

- **VERIFIED**：Phase 0 门禁、Schema、事务顺序、14 项 Store 测试、37 项 dispatch 测试、147 项 P252 测试、2266 项全量测试、并发双实例实验、`git diff --check`、历史基线 SHA。
- **REPORTED**：reserve/complete 语义、状态证据表、安全边界。
- **NOT IMPLEMENTED**：第 13 节列出的全部后续能力。
