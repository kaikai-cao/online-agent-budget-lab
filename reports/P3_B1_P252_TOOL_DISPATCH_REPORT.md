# P3-B.1 P252 Tool Dispatch Admission Binding Report

**Status: READY_FOR_INDEPENDENT_REVIEW**

本阶段建立一条独立于旧版 Executor / ExecutionStore 的 P252 执行边界：只有通过 P3-A 完整授权验证的请求，才能按已知 `(tool_id, schema_id)` 调用部署侧注册的进程内 Handler。未实现预算扣减、执行持久化、全局 Nullifier 防重放、Receipt v4 或 exactly-once。

## 1. 固定父 SHA

`08d6dc16438dfd15da6fd5f2926a37f8e7af8f2e`（P3-A-R1-R5 HEAD，远端一致）。

## 2. 分支与 Worktree

- 父分支：`research/p3-a-r1-r5-bootstrap-meta-cardinality`
- 新分支：`research/p3-b1-p252-tool-dispatch-gate`
- Worktree：`D:/Research/worktrees/p3-b1-p252-tool-dispatch-gate`
- 创建后 HEAD：`08d6dc16438dfd15da6fd5f2926a37f8e7af8f2e`
- Phase 0 门禁输出 `PHASE 0 PASS`；未清理或复用任何旧 Worktree。

## 3. 修改文件清单

```
src/online_budget/p252_dispatch.py   (新增)
tests/test_p252_dispatch.py          (新增)
reports/P3_B1_P252_TOOL_DISPATCH_REPORT.md (本报告)
```

未修改 P3-A Admission / Credential / Envelope / Registry / Verifier，未修改 P2-A，未修改 R1–R5 已审查代码，未接入旧版 `executor.py` / `execution_store.py`。

## 4. 实现内容

### 4.1 P252ToolRegistry

- 构造参数为 `Iterable[(tool_id, schema_id, handler)]`，在构造阶段完成校验并冻结为 `MappingProxyType`。
- `tool_id` / `schema_id` 必须是合法 u64；重复键抛 `DUPLICATE_TOOL`；非 callable 抛 `INVALID_HANDLER`。
- 只接受部署侧传入的 Handler；请求不能携带函数、模块名或程序路径。
- `resolve(tool_id, schema_id)` 只做精确匹配，未命中返回 `None`，不存在任何回退。

### 4.2 P252ToolRuntime.invoke

唯一的公开入口，内部强制调用现有 `admit_authorization()`：

1. 不接收外部 `AdmissionResult`；签名中没有 `admission` / `admission_result` 参数。
2. Admission 抛出的任何 `P252AdmissionError` 统一包装为 `P252DispatchError("ADMISSION_REJECTED", ...)`，保留原始异常为 `__cause__`。
3. 仅在 `accepted is True` 后查询注册表。
4. 精确匹配 `(request.tool_id, request.schema_id)`；未注册抛 `TOOL_NOT_REGISTERED`。
5. Handler 直接收到 `request.args`（同一对象，不重建、不重排、不替换）。
6. Handler 抛出的普通异常包装为 `TOOL_EXECUTION_FAILED`，不会被伪装成成功结果。
7. 返回 `P252DispatchResult(operation_id, tool_id, schema_id, admission, tool_result)`，保留完整绑定关系。

`invoke` 的公开 API 只有 `invoke` 本身，没有可供绕过的 `dispatch` 方法。

## 5. 执行路径

```
AdmissionRequest
  -> P252ToolRuntime.invoke
       -> admit_authorization()          # 结构/信任根/签名/时效/四承诺/Groth16
            ├── 失败 -> ADMISSION_REJECTED，Handler 调用次数 0
            └── 成功 -> accepted=True
       -> registry.resolve(tool_id, schema_id)
            ├── 未注册 -> TOOL_NOT_REGISTERED，Handler 调用次数 0
            └── 命中 -> handler(request.args)
                 ├── 异常 -> TOOL_EXECUTION_FAILED
                 └── 成功 -> P252DispatchResult
```

## 6. 测试覆盖（13 项）

| 编号 | 测试方法 | 预期与实际 |
| --- | --- | --- |
| T1 | `test_valid_request_dispatches_registered_tool` | 成功执行，结果绑定 operation_id/tool_id/schema_id |
| T2 | `test_invalid_groth16_proof_never_reaches_handler` | `ADMISSION_REJECTED`，调用次数 0 |
| T3 | `test_bad_credential_signature_never_reaches_handler` | `ADMISSION_REJECTED`，调用次数 0 |
| T4 | `test_scope_without_requested_tool_never_reaches_handler` | `ADMISSION_REJECTED`，调用次数 0 |
| T5 | `test_delegation_tool_mismatch_never_reaches_handler` | `ADMISSION_REJECTED`，调用次数 0 |
| T6 | `test_admitted_request_for_unregistered_tool_is_rejected` | `TOOL_NOT_REGISTERED` |
| T7 | `test_same_tool_with_different_schema_is_not_dispatched` | `TOOL_NOT_REGISTERED`，同 tool 的其他 Handler 调用 0 |
| T8 | `test_duplicate_tool_registration_is_rejected` | 注册阶段 `DUPLICATE_TOOL` |
| T9 | `test_handler_failure_is_reported_as_execution_failure` | `TOOL_EXECUTION_FAILED`，原异常保留 |
| T10 | `test_handler_receives_the_exact_authorized_arguments` | Handler 收到与 `request.args` 同一对象 |
| T11 | `test_handler_runs_after_full_groth16_verification` | 事件顺序 `admission_start → groth16_verify → admission_success → tool_dispatch` |
| T12 | `test_arguments_cannot_be_substituted_after_admission` | 替换参数导致 `ADMISSION_REJECTED`，调用次数 0 |
| 补充 | `test_invoke_does_not_accept_precomputed_admission` | 签名无 `admission` 参数，公开 API 仅 `invoke` |

T11 通过三个真实钩子取证，而非代码注释：

- 测试侧 `admission_start`；
- 包装真实 Rust 验证器的 `TracingVerifier.verify()` 记录 `groth16_verify` 并实际执行 Groth16；
- 继承 `AdmissionClock` 的 `TracingClock.record()` 记录 `admission_success`（Admission 在验证完成后调用）；
- Handler 记录 `tool_dispatch`。

## 7. 测试命令与结果（VERIFIED）

```
$env:PYTHONPATH="$PWD\src"; python -m pytest tests/test_p252_dispatch.py -q
13 passed in 1.58s   (exit 0)

$env:PYTHONPATH="$PWD\src"; python -m pytest tests/test_p252_admission.py tests/test_p252_dispatch.py -q
50 passed, 8 subtests passed in 3.26s   (exit 0)

$env:PYTHONPATH="$PWD\src"; python -m unittest discover -s tests -p "test_p252_*.py"
Ran 109 tests in 5.214s — OK   (exit 0)

$env:PYTHONPATH="$PWD\src"; python -m unittest discover -s tests
Ran 2228 tests in 169.009s — OK (skipped=193)   (exit 0)

git diff --check
无输出   (exit 0)
```

运行前按既有流程执行 `cargo build --release`（Rust 证明适配器），构建成功；未修改任何 Rust 源文件或测试产物。环境：Windows，Python 3.14.7。

新增测试数量：13。未解决问题：无（本任务范围内）。

## 8. 提交

- 父提交：`08d6dc16438dfd15da6fd5f2926a37f8e7af8f2e`
- 实现提交：`490c272e006887b5bbec8c1cdbfa105d928784bb`（`feat(p3-b1): bind tool dispatch to p252 admission`）
- 报告提交：本文件所在提交
- 远端 HEAD：推送后以 `git ls-remote origin refs/heads/research/p3-b1-p252-tool-dispatch-gate` 为准

## 9. 历史基线保持不变（VERIFIED）

```
origin/main                                            467fa249c2c7f6971dd9f217ce0827e6f7bfc995
origin/research/p2-5-2-private-invocation-proof        76a27707c56aea7ae63d7d1ee08ce8ac7636c6ec
origin/research/p3-a-runtime-proof-admission           20f181d1a4794d346c35674c6e60ec90ed641b93
origin/research/p3-a-r1-runtime-hardening              5512f0d1b6756ab4777a19921c4e2a99f5e9c0f4
origin/research/p3-a-r1-r2-revocation-digest           5d7961c0467ef9f30f5de46c8339bf3b0bbf1ddc
origin/research/p3-a-r1-r3-revocation-write-integrity  4d3abb4881458ce8ad44b654ee6c1213d02a148c
origin/research/p3-a-r1-r4-revocation-meta-integrity   817fa9c4edf90a3e01772a6674be07f0b2ef7b9e
origin/research/p3-a-r1-r5-bootstrap-meta-cardinality  08d6dc16438dfd15da6fd5f2926a37f8e7af8f2e
```

## 10. 未实现事项与安全边界

本轮明确未实现：

- 全局 Nullifier 防重放（Runtime 不重算、不消费 Nullifier）。
- ExecutionStore 持久化、跨进程/跨 Runtime 并发控制。
- Budget State Transition、多 Child 全局额度守恒。
- Authorization v3、Receipt v4、外部工具执行效果证明。
- Exactly-once 外部副作用保证。本轮只证明授权门禁约束本地进程内工具分发入口。

安全边界：

- Handler 仅限确定性、进程内、无外部副作用的演示实现（测试中为求和函数）。
- `(tool_id, schema_id, args)` 的绑定来自同一 `AdmissionRequest` 且已由 Admission 与 Groth16 验证；调用方无法在授权后替换。
- 本阶段不提供执行回执、不记录执行状态，也不处理同一请求的重复执行。
- 旧版 Executor / ExecutionStore 未接入本模块，两套授权模型保持隔离。

## 11. 证据标记

- **VERIFIED**：新增源码与测试、13 项 dispatch 测试、109 项 P252 测试、2228 项全量测试、`git diff --check`、历史基线 SHA、T11 事件顺序。
- **REPORTED**：执行路径、注册表封闭性、错误语义与安全边界。
- **NOT IMPLEMENTED**：第 10 节列出的全部后续能力。
