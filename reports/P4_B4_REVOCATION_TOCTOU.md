# P4-B4 — Revocation TOCTOU Boundary

**Status: READY_FOR_INDEPENDENT_REVIEW**

## 1. 实验目标与威胁边界

P4-A 审计提出：`admit_authorization()` 在 Groth16 验证之前检查凭证撤销状态，而 Runtime 在 Admission 返回后才 Reserve 并执行 Handler。本轮用确定性方式测量该时序窗口：

> 凭证在 Admission 撤销检查时仍有效、随后在真实 Groth16 验证成功之后、Admission 返回之前被撤销，本次请求是否仍会执行 Handler？

威胁边界：

- 撤销动作通过正式 `CredentialRevocationStore.revoke()` API 完成，未直接改数据库。
- 三次实验均使用真实 proof 与真实 `RustGroth16Verifier`；包装器只做事件记录与“验证成功后撤销”，不伪造验证结果。
- 不覆盖：分布式撤销传播、撤销缓存、跨进程一致性；不修改生产代码。

## 2. 确定性时序构造

不使用随机 `sleep`：

- `RecordingRevocations`：包装真实 Revocation Store，仅记录 `is_revoked` 结果与 `revoke` 写入事件。
- `RevokingVerifier`：先调用内部真实 `RustGroth16Verifier.verify()`；在该调用**已经返回成功之后**，立即通过正式 API 撤销同一凭证；然后把验证结果返回给 Admission。撤销点在密码学验证完成之后、Admission 返回之前。
- `RecordingStore`：`P252ExecutionStore` 子类，仅记录 `reserve` / `complete` 调用顺序（仍是原 Store 实例类型，未改变行为）。

## 3. 实验 A：调用前已撤销（对照组）

| 检查项 | 结果 |
| --- | --- |
| Admission | 拒绝，`ADMISSION_REJECTED`（内部 `CREDENTIAL_REVOKED`） |
| 事件序列 | `["revocation_checked=True"]` |
| Groth16 验证 | 未执行 |
| Handler | 0 次 |
| 执行记录 | 不存在 |
| 预算记录 | 不存在 |

## 4. 实验 B：撤销发生在 Admission 检查之后

事件序列（实际断言值）：

```
revocation_checked=False
groth16_verify
revocation_written
reserve
handler
complete
```

| 检查项 | 结果 |
| --- | --- |
| Groth16 验证 | 真实通过 |
| 撤销写入 | 成功，且在验证之后、Reserve 之前 |
| Runtime 结果 | accepted |
| Handler | 1 次 |
| 执行记录 | `SUCCEEDED` |
| 预算 | consumed=100，quota=250 |
| 最终撤销状态 | `is_revoked(...) == True` |

即：撤销检查返回“未撤销”后，真实 Groth16 验证已经成功、但 Admission 尚未返回时写入的撤销，不会阻止本次 Admission、Reserve 与 Handler 执行。

## 5. 实验 C：窗口关闭后同一凭证的新调用

实验 B 之后，用同一凭证发起另一个 operation：

| 检查项 | 结果 |
| --- | --- |
| Admission | 拒绝，`ADMISSION_REJECTED`（内部 `CREDENTIAL_REVOKED`） |
| 事件序列 | `["revocation_checked=True"]` |
| Handler | 仍为 1 次（未新增） |

说明撤销本身已持久化并生效，窗口只影响“检查与执行之间”的这一次请求。

## 6. 结论（限定表述）

> 在当前实现中，凭证撤销检查位于 Groth16 验证之前，撤销状态在 Reserve 与 Handler 执行前不会再次检查。因此存在一个确定性的 TOCTOU 窗口：请求在撤销检查时合法、在真实 Groth16 验证成功之后、Admission 返回之前被撤销，本次请求仍会执行一次并消耗预算。该窗口不构成 Groth16 或签名验证失效，而是授权状态检查与执行之间的时序边界。

对论文的含义：

- 撤销语义应表述为“在检查时刻生效”，而不是“执行时刻强一致”。
- 若需要执行时刻强一致，需要在 Reserve 事务内或 Handler 前后重新检查撤销状态（或以撤销版本号绑定），这超出本轮范围。

## 7. 实验局限与未实现能力

- 单机、单 SQLite 文件；不覆盖多节点撤销传播延迟。
- 仅测量一次调用窗口；未量化窗口时长与并发规模。
- 未实现：Reserve 时二次撤销检查、撤销版本号绑定、撤销事件审计、自动恢复、跨节点协调、exactly-once 外部副作用。
- 未修改 Runtime / Admission / Store / Revocation Store / 电路 / Schema / 既有测试。

## 8. 测试命令与结果

```
cargo build --release --bin p4-b1-proof-batch --bin p3-a-runtime-proof-admission
→ exit 0

python -m pytest tests/test_p252_revocation_toctou.py -v
→ exit 0：3 passed in 2.26s
   test_revocation_before_call_is_rejected PASSED
   test_revocation_after_admission_check_still_executes PASSED
   test_later_call_with_same_credential_is_rejected PASSED

python -m pytest tests/test_p252_same_db_tampering.py \
  tests/test_p252_budget_e2e.py tests/test_p252_multiprocess_crash.py -q
→ exit 0：8 passed in 7.73s

python -m pytest test_p252_admission.py test_p252_dispatch.py \
  test_p252_execution_store.py test_p252_r1_hardening.py \
  test_p252_envelope_credential.py test_p252_poseidon_vectors.py -q
→ exit 0：157 passed, 113 subtests passed in 7.51s

git diff --check → exit 0
```

## 9. 变更文件与证据等级

```
tests/test_p252_revocation_toctou.py   (新增)
reports/P4_B4_REVOCATION_TOCTOU.md     (新增)
```

- **VERIFIED**：测试源码、确定性事件序列、真实 Verifier 使用、正式 revoke API 调用、文件差异、Git 提交结构、报告内容。
- **REPORTED**：本地 pytest 结果（3 passed；8 passed；157 passed / 113 subtests）。尚未由独立审查方在同一 Worktree 复跑。
- **NOT IMPLEMENTED**：Reserve 时二次撤销检查、撤销版本绑定、撤销审计日志、自动恢复、跨节点协调、exactly-once 外部副作用。
