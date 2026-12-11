# P4-B2 — Multiprocess Budget Race & Crash Boundary

**Status: READY_FOR_INDEPENDENT_REVIEW**

> P4-B2-R1 修订：为并发实验增加了“真实 Groth16 验证后”的同步屏障，修复实验 B 的 Worker 隔离与 marker 证据问题。Runtime / Store / 电路未改动。

## 1. 实验目标与威胁边界

P4-B1 只验证了顺序调用。本轮验证两个更接近部署的问题：

1. 多个**独立进程**共享同一 SQLite Execution Store 时，预算预留与授权防重放是否仍由 SQLite 写事务保证原子性。
2. 在 Reserve 成功、Handler 已经开始之后进程被操作系统强制终止，系统留下什么状态，以及相同授权能否重试。

威胁边界：

- 攻击者/故障场景是多个独立 Runtime 进程并发竞争同一 delegation 预算，以及执行中崩溃。
- 不覆盖：跨节点协调、自动恢复、`IN_PROGRESS` 租约、exactly-once 外部副作用。
- 不修改 Runtime、Store、Schema；不使用 Python 全局锁、进程间互斥锁或人为串行化。

## 2. 并发进程结构与同步

- 测试文件：`tests/test_p252_multiprocess_crash.py`
- 进程启动方式：`multiprocessing.get_context("spawn")`（Windows 下为独立 Python 解释器）
- 每个 Worker：
  - 自行生成一组 Ed25519 Registry/Scope/Delegation/Credential（quota=250）；
  - 独立创建 `AdmissionClock`（`clock_{index}.db`）与 `CredentialRevocationStore`（`revocations_{index}.db`）；
  - 独立创建 `P252ToolRuntime` 与 `P252ExecutionStore` 实例，但**指向同一个 executions.db**；
  - 使用同一份已生成 VK 与真实 `RustGroth16Verifier`（`CountingVerifier` 仅计数并委托，不是 Mock）；
  - 通过两个 `multiprocessing.Barrier` 同步：
    - **start barrier**：所有进程同时开始调用 `invoke`；
    - **verified barrier**：每个进程的真实 Groth16 验证返回 True 后，才允许继续进入 Clock 记录与 Store Reserve。
  - marker 文件按 Worker index 命名（`operation_{index}.marker`），内容写入 `os.getpid()`；
  - 结果队列回传 `index / pid / outcome / verified / operation_id`。
- 父进程只做结果收集、超时检查、`exitcode` 检查与数据库核验；不存在进程内锁或全局串行化。
- verified barrier 只是测试同步工具，不是生产 Runtime 的锁，也不代替 SQLite 事务互斥。

## 3. 实验 A：三进程争抢同一 delegation 预算

固定：quota=250，cost=100，三份不同 operation（不同 operation_id / nullifier / args / proof）。三个 Worker 的 index 分别为 1、2、3。

| 检查项 | 结果 |
| --- | --- |
| 独立进程数 | 3 |
| Groth16 验证 | 3 次，全部通过，且全部到达 verified barrier |
| Runtime 接受 | 2 |
| `BUDGET_EXCEEDED` | 1 |
| Handler marker | 2 个，名称对应两个 accepted Worker，PID 不同 |
| marker PID 与结果 PID | 逐一相等 |
| `SUCCEEDED` 执行记录 | 2 条 |
| 被拒 operation 记录 | 不存在 |
| 最终 consumed / quota | 200 / 250 |
| Worker exitcode | 全部 0 |

哪两个 operation 成功由真实竞争决定，测试不固定胜者。三份 proof 在通过 verified barrier 前均已由真实 Rust 验证器验证成功；被拒的那次是在预算检查阶段失败，而不是证明无效。

## 4. 实验 B：两进程并发提交同一授权

同一份 `operation_1` proof、同一组 public inputs、同一 operation_id 与 nullifier；两个 Worker 的 index 分别为 **1 和 2**，使用各自的辅助数据库：

```
clock_1.db / revocations_1.db          clock_2.db / revocations_2.db
                 \                         /
                  shared executions.db
```

| 检查项 | 结果 |
| --- | --- |
| 发起进程 | 2 |
| Worker index | 1、2（隔离） |
| Groth16 验证 | 2 次，全部通过，且均到达 verified barrier |
| Runtime 成功 | 1 |
| 另一进程 | `REPLAY_DETECTED` |
| Handler marker | 1 个，文件名等于 accepted Worker 的 index |
| marker PID | 等于 accepted Worker 回传的 PID |
| 被拒 Worker marker | 不存在 |
| 执行记录 | 1 条 `SUCCEEDED` |
| 最终 consumed / quota | 100 / 250 |
| Worker exitcode | 全部 0 |

说明：start barrier 仅保证同时开始；verified barrier 保证两个进程都已经完成真实 Groth16 验证并取得成功，才继续进入 Clock 与 Store 竞争。失败方返回 `REPLAY_DETECTED`，说明它是在自身 Admission/Proof 验证通过之后、进入 Store 竞争时才被拒绝。

## 5. 实验 C：Reserve 后强制终止

### 注入点

Handler 内：

1. 将 `os.getpid()` 写入独立 marker 文件；
2. `started.set()` 通知父进程；
3. `release.wait(120)` 阻塞。

父进程收到 `started` 后立即终止子进程。

### 终止方式（实测）

- API：`multiprocessing.Process.kill()`
- 平台：Windows
- 本环境观测到的 `process.exitcode = -15`
- 不使用 POSIX `SIGKILL` 语义表述；Windows 下由 CPython 以操作系统级终止实现。

### 崩溃前后状态

| 检查项 | 结果 |
| --- | --- |
| 执行记录 state | `IN_PROGRESS` |
| consumed | 100 |
| quota | 250 |
| 原 Handler marker | 存在，PID 与子进程一致 |
| 自动转 `FAILED` | 否 |
| 自动释放预算 | 否 |
| 自动释放 Nullifier | 否 |
| 相同授权重试 | `REPLAY_DETECTED` |
| 第二次 Handler 调用 | 0（marker 仍只有 1 个） |

重试前重新打开 SQLite；WAL 恢复后 `IN_PROGRESS` 记录与预算状态均可见。重试仍执行了 1 次真实 Groth16 验证，随后在 Store 的重放/Nullifier 检查处被拒绝。

## 6. 预算与记录核验方式

- `P252ExecutionStore.get_execution(operation_id)` 读取状态；
- `P252ExecutionStore.get_budget_state(delegation_commit)` 读取 `consumed/quota`；
- delegation_commit 取自 proof 的 PI3（Runtime 已验证其与信封重算一致）。

## 7. 测试命令与结果

```
cargo build --release --bin p4-b1-proof-batch --bin p3-a-runtime-proof-admission
→ exit 0

python -m pytest tests/test_p252_multiprocess_crash.py -v
→ exit 0：3 passed in 3.60s
   test_crash_after_reservation_keeps_in_progress PASSED
   test_three_processes_compete_for_shared_budget PASSED
   test_two_processes_cannot_consume_same_authorization PASSED

python -m pytest tests/test_p252_multiprocess_crash.py -q -s
→ exit 0：3 passed in 3.76s
   crash_termination=Process.kill exit_code=-15 state=IN_PROGRESS consumed=100

python -m pytest tests/test_p252_budget_e2e.py -q
→ exit 0：2 passed in 2.58s

python -m pytest test_p252_admission.py test_p252_dispatch.py \
  test_p252_execution_store.py test_p252_r1_hardening.py \
  test_p252_envelope_credential.py test_p252_poseidon_vectors.py -q
→ exit 0：157 passed, 113 subtests passed in 6.03s

git diff --check → exit 0
```

## 8. 实验局限与未实现能力

- 单机、单 SQLite 文件；结论不覆盖跨节点/跨数据库协调。
- verified barrier 是测试同步机制，只证明“全部验证成功后才竞争”，不改变生产 Runtime 的行为。
- 只证明“SQLite 写事务下预算与重放互斥”和“崩溃后保留不确定状态”，不证明外部工具副作用 exactly-once。
- Handler marker 只说明 Handler **已开始**，不能据此推断外部副作用是否完成，也不能当作“未执行”的证据。
- `IN_PROGRESS` 无租约、无超时回收、无自动补偿；崩溃后的额度会一直占用。
- 并发结果依赖 SQLite 的 `BEGIN IMMEDIATE` 与 5s busy timeout；未测试极端锁竞争或磁盘故障。
- 未覆盖数据库被直接篡改（P4-A 的 G-1/G-2），也未覆盖跨 delegation 额度守恒（G-3）。

## 9. 结论（限定表述）

> 在当前单机、单 SQLite 数据库边界下，多个独立 Runtime 进程共享同一 Execution Store 时，预算预留和授权防重放能够依靠 SQLite 写事务实现并发互斥；在 Reserve 成功后进程被强制终止时，系统保留 `IN_PROGRESS` 和已消耗预算，拒绝相同授权重试，但尚未提供自动恢复机制。

## 10. 变更文件与证据等级

```
tests/test_p252_multiprocess_crash.py           (修改：验证后屏障、Worker 隔离、marker/PID 断言)
reports/P4_B2_MULTIPROCESS_CRASH_BOUNDARY.md    (修改)
```

- **VERIFIED**：测试源码、双屏障同步机制、Worker index 隔离、marker/PID 断言、文件差异、Git 提交结构、报告内容。
- **REPORTED**：本地多进程运行、强制终止实验（`Process.kill`，exitcode=-15）、pytest 输出（3 passed；2 passed；157 passed / 113 subtests）。尚未由独立审查方在同一 Worktree 复跑。
- **NOT IMPLEMENTED**：自动恢复、`IN_PROGRESS` 租约/超时回收、跨节点协调、预算与执行状态防篡改、工具结果凭证、exactly-once 外部副作用。
