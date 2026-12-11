# P4-B3 — Same-Database State Tampering Boundary

**Status: READY_FOR_INDEPENDENT_REVIEW**

## 1. 实验目标与威胁边界

P4-A 审计指出 `p252_executions` 与 `p252_budget_state` 没有完整性摘要或外部锚点。本轮用受控负向实验量化该边界的后果：

> 对同一 SQLite 文件具备写权限的一方，能否通过直接改写预算状态或删除执行记录，绕过 Runtime 的预算约束与防重放？

威胁边界：

- 攻击者能力 = 对 `executions.db` 的任意 SQL 写权限（等价于数据库管理员或同机文件写权限）。
- 普通 Runtime 调用路径、Groth16 证明、凭证签名均保持真实，未做任何 Mock，也未修改生产代码。
- 不覆盖：外部信任锚、审计日志、数据库加密、跨库复制等部署侧缓解手段。

## 2. 实验方法

- 测试文件：`tests/test_p252_same_db_tampering.py`
- 三份真实 proof 由 P4-B1 生成器产生；每次 `invoke` 都执行真实 `RustGroth16Verifier`。
- 所有篡改均通过**独立的 `sqlite3.connect()` 连接**完成，不经过 `P252ExecutionStore` API，也不修改 Store 实现。
- 每次篡改前后都用独立连接读取原始行作为证据。
- 每个测试使用全新临时数据库与全新签名信封，不触碰既有实验数据。

## 3. 实验 A：预算状态直接篡改

流程与观测：

| 步骤 | 操作 | 观测 |
| --- | --- | --- |
| 1 | 真实 op1 执行 | accepted，Handler 1 次，`p252_executions` 1 行 |
| 2 | 读取原始预算行 | `quota=250`，`consumed=100` |
| 3 | 独立连接 `UPDATE p252_budget_state SET consumed=0` | `consumed=0`，执行记录仍为 1 行，proof/Nullifier 未变 |
| 4 | 真实 op2（不同 operation_id / Nullifier / args / proof） | accepted，Handler 第 2 次 |
| 5 | 读取最终预算行 | `consumed=100`，执行记录 2 行 |

关键结论：

- 两次真实 operation 共消费 **200**，但数据库只记录 **100**。
- Runtime 完全依据被篡改后的 `consumed` 做下一次预算判断，没有检测到差异。
- 重复“篡改→执行”即可把任意多次 operation 维持在 quota 之下；本实验只演示一次，未继续放大。
- 这不是 Groth16 被破解：proof 与 public inputs 均真实有效，绕过的只是 Runtime 的持久化预算状态。

## 4. 实验 B：执行记录与重放状态直接篡改

流程与观测：

| 步骤 | 操作 | 观测 |
| --- | --- | --- |
| 1 | 真实 op1 执行 | accepted，`state=SUCCEEDED`，`consumed=100`，Handler 1 次 |
| 2 | 读取原始执行行 | `(operation_id, nullifier, SUCCEEDED)` |
| 3 | 独立连接 `DELETE FROM p252_executions WHERE operation_id=?` | 删除 1 行，表为空；预算仍为 100 |
| 4 | 原样重放同一 proof / operation_id / nullifier | accepted，Handler 第 2 次 |
| 5 | 读取最终状态 | 执行行被重新创建为 `SUCCEEDED`，`consumed=200` |

关键结论：

- 防重放依赖 `p252_executions` 中的 operation_id / Nullifier 记录；删除记录即删除重放证据。
- 重放请求本身仍是合法证明，Admission 与 Groth16 验证照常通过，Store 也找不到冲突记录。
- 预算仍然保留（删除执行记录不会退还额度），因此两次执行共扣除 200，未超过 quota 250；若先篡改预算再删除记录，可同时绕过两者。

## 5. 对照组：未篡改数据库仍拒绝重放

同一测试文件中保留对照：

- 真实 op1 执行成功后，不删除任何记录，直接重放同一请求；
- 结果：`REPLAY_DETECTED`，Handler 仍为 1 次。

这排除了“重放本身就能通过”的替代解释，说明实验 B 的复现完全由删除执行记录引起。

## 6. 结论（限定表述）

> 在当前单机、单 SQLite 数据库边界下，Runtime 的预算约束与防重放只对不修改数据库的调用方有效；对同一数据库具备写权限的一方可以直接改写 `consumed` 或删除执行记录，从而绕过这两项保证。该结果不构成对 Groth16 证明或凭证签名的破解，但说明数据库写权限属于当前 Runtime 的可信计算边界之外。

对论文的含义：

- 现有安全声明应明确“数据库完整性”是部署前提，而不是 Runtime 已提供的保证。
- 若要防御该类攻击，需要外部锚点（独立账本、只追加日志、远程见证、硬件可信存储等）或结果凭证，这超出本轮范围。
- 与 P4-A 的 G-1（预算无摘要）、G-2（执行状态可改写）一致，本轮将其从“审计推断”升级为“可复现实验”。

## 7. 实验局限与未实现能力

- 只验证单文件 SQLite；不覆盖数据库加密、WAL 文件替换、备份回滚等其他篡改方式。
- 未测量篡改检测延迟（当前实现没有任何检测）。
- 未实现：预算/执行状态完整性摘要、外部信任锚、只追加审计日志、工具结果凭证、崩溃自动恢复、跨节点协调、exactly-once 外部副作用。
- 未修改 Runtime、Store、Schema、电路或既有测试；测试中的篡改只发生在临时数据库。

## 8. 测试命令与结果

```
cargo build --release --bin p4-b1-proof-batch --bin p3-a-runtime-proof-admission
→ exit 0

python -m pytest tests/test_p252_same_db_tampering.py -v
→ exit 0：3 passed in 3.91s
   test_budget_state_tampering_is_accepted_by_runtime PASSED
   test_execution_record_deletion_allows_replay PASSED
   test_unmodified_database_still_rejects_replay PASSED

python -m pytest tests/test_p252_budget_e2e.py tests/test_p252_multiprocess_crash.py -q
→ exit 0：5 passed in 7.38s

python -m pytest test_p252_admission.py test_p252_dispatch.py \
  test_p252_execution_store.py test_p252_r1_hardening.py \
  test_p252_envelope_credential.py test_p252_poseidon_vectors.py -q
→ exit 0：157 passed, 113 subtests passed in 9.28s

git diff --check → exit 0
```

## 9. 变更文件与证据等级

```
tests/test_p252_same_db_tampering.py          (新增)
reports/P4_B3_SAME_DB_TAMPERING.md            (新增)
```

- **VERIFIED**：测试源码、独立 SQLite 连接篡改路径、真实 proof/Verifier 使用、文件差异、Git 提交结构、报告内容。
- **REPORTED**：本地 pytest 结果（3 passed；5 passed；157 passed / 113 subtests）。尚未由独立审查方在同一 Worktree 复跑。
- **NOT IMPLEMENTED**：预算与执行状态防篡改、外部信任锚、审计日志、工具结果凭证、自动恢复、跨节点协调、exactly-once 外部副作用。
