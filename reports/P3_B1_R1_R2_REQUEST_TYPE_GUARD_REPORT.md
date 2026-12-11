# P3-B.1-R1-R2 Request Type Guard Report

**Status: P3_B1_R1_R2 = READY_FOR_INDEPENDENT_REVIEW**

本阶段只修复 `P252ToolRuntime.invoke()` 对请求对象类型的宽松接受问题，并确保 Admission 与 Handler 使用同一份参数对象。未修改 P3-A 的 `AdmissionRequest` / `admit_authorization()`，未修改 Groth16、RegistryRecord、Credential、Scope、Delegation，未引入 Nullifier 防重放、ExecutionStore、预算扣减、Receipt v4 或外部工具执行。

## 1. 固定父 SHA

- 父分支：`research/p3-b1-r1-immutable-args-guard`
- 父 SHA（报告提交）：`03400e414a4bad2546e5014bf537551069c879c3`
- 实现基线（父提交的第一个提交）：`f661cf83632dc8446dab6cac5547d70433776161`

## 2. Phase 0 门禁结果

首次按任务包原样执行时，G1–G7 通过，**G8 失败**：

```
fatal: ambiguous argument 'refs/remotes/origin/research/p2-5-2-private-invocation-proof'
G8 failed: ... expected 76a27707..., got refs/remotes/origin/...
```

只读诊断确认：该分支远端实际值为 `76a27707c56aea7ae63d7d1ee08ce8ac7636c6ec`，仅本地缺少对应 remote-tracking ref；其余 9 个基线 ref 均匹配。按门禁规则停止并汇报，未自行 fetch。

经确认授权一次性 `git fetch origin`（仅更新远端跟踪引用，未修改分支、历史或基线）后，原样重跑 G1–G8，全部通过：

```
G1 当前工作区：仅 3 个历史遗留 untracked 目录
G2 现有 Worktree：115 个（未清理、未复用）
G3 parent commit：commit
G4 远端父分支：03400e414a4bad2546e5014bf537551069c879c3
G5 本地新分支不存在
G6 远端新分支不存在
G7 Worktree 路径不存在
G8 10/10 PASS：
  refs/remotes/origin/main                                            467fa249...
  refs/remotes/origin/research/p2-5-2-private-invocation-proof        76a27707...
  refs/remotes/origin/research/p3-a-runtime-proof-admission           20f181d1...
  refs/remotes/origin/research/p3-a-r1-runtime-hardening              5512f0d1...
  refs/remotes/origin/research/p3-a-r1-r2-revocation-digest           5d7961c0...
  refs/remotes/origin/research/p3-a-r1-r3-revocation-write-integrity  4d3abb48...
  refs/remotes/origin/research/p3-a-r1-r4-revocation-meta-integrity   817fa9c4...
  refs/remotes/origin/research/p3-a-r1-r5-bootstrap-meta-cardinality  08d6dc16...
  refs/remotes/origin/research/p3-b1-p252-tool-dispatch-gate          e4e54dca...
  refs/remotes/origin/research/p3-b1-r1-immutable-args-guard          03400e41...
=== PHASE 0 PASS ===
```

## 3. Worktree 与分支

- 分支：`research/p3-b1-r1-r2-request-type-guard`
- Worktree：`D:/Research/worktrees/p3-b1-r1-r2-request-type-guard`
- 创建后 HEAD：`03400e414a4bad2546e5014bf537551069c879c3`
- 工作区干净（无修改）。

## 4. 修改文件清单

```
src/online_budget/p252_dispatch.py |  22 ++++--
tests/test_p252_dispatch.py        | 146 +++++++++++++++++++++++++++++++++++++
2 files changed, 161 insertions(+), 7 deletions(-)
```

另新增本报告。修改严格限制在允许的 3 个文件内。

## 5. 请求对象检查实现

`P252ToolRuntime.invoke()` 最前面（任何 Admission 工作之前）：

```python
if type(request) is not AdmissionRequest:
    raise P252DispatchError(
        "INVALID_REQUEST_TYPE",
        "request must be an AdmissionRequest",
    )
```

- 使用 `type(request) is AdmissionRequest`，不使用 `isinstance`，因此 `AdmissionRequest` 子类同样被拒绝。
- 检查先于 `args` 读取与 `admit_authorization()`。
- 不做任何对象 → `AdmissionRequest` 的转换。
- 非法请求不会触碰 `request.args`（动态 property 读取次数为 0）、不会调用 verifier、不会调用 Handler。

## 6. args 身份绑定保证

```python
args = request.args
if type(args) is not tuple:
    raise P252DispatchError(
        "INVALID_ARGUMENT_CONTAINER",
        "request.args must be a plain tuple",
    )
```

- `args` 只读取一次，随后不再读取 `request.args`。
- `admit_authorization(request, ...)` 使用原始请求对象；由于 `type(request) is AdmissionRequest` 且 `AdmissionRequest` 为 frozen dataclass，Admission 内部读到的 `request.args` 就是同一个对象。
- Handler 调用改为 `handler(args)`，不再读取 `request.args`。
- 不转换、不复制、不排序、不重排；Handler 收到的对象与请求对象持有的参数为同一实例。

## 7. 新增测试清单及结果（9 项）

| 编号 | 测试方法 | 预期与实际 |
| --- | --- | --- |
| R2-T1 | `test_duck_typed_request_is_rejected` | `INVALID_REQUEST_TYPE`，Handler 0 |
| R2-T2 | `test_custom_object_with_valid_args_is_rejected` | `SimpleNamespace` 携带合法 args，拒绝 |
| R2-T3 | `test_dynamic_args_property_is_never_read` | 拒绝，且 `request.reads == 0` |
| R2-T4 | `test_admission_request_subclass_is_rejected` | `AdmissionRequest` 子类被拒绝 |
| R2-T5 | `test_invalid_request_never_calls_verifier` | `ExplodingVerifier.calls == 0` |
| R2-T6 | `test_invalid_request_never_calls_handler` | Handler 0 |
| R2-T7 | `test_valid_request_passes_real_admission` | 真实 Admission + Groth16 成功 |
| R2-T8 | `test_admission_and_handler_share_argument_object` | `assertIs(request.args, handler_args)` |
| R2-T9 | `test_container_guard_still_rejects_non_tuples` | list / 可变序列 / tuple 子类仍被拒绝 |

## 8. 原有测试保留证据

- 原有 21 项 dispatch 测试全部保留，未删除、未跳过、未修改预期。
- pytest 统计：`21 → 30`，新增恰为 9 项；pytest 子测试 3 项来自 R2-T9 的容器循环。

## 9. 测试命令与真实结果（VERIFIED）

```
$env:PYTHONPATH="$PWD\src"; python -m pytest tests/test_p252_dispatch.py -q
30 passed, 3 subtests passed in 2.27s   (exit 0)

$env:PYTHONPATH="$PWD\src"; python -m pytest tests/test_p252_admission.py tests/test_p252_dispatch.py -q
67 passed, 11 subtests passed in 3.92s   (exit 0)

$env:PYTHONPATH="$PWD\src"; python -m unittest discover -s tests -p "test_p252_*.py"
Ran 126 tests in 5.155s — OK   (exit 0)

$env:PYTHONPATH="$PWD\src"; python -m unittest discover -s tests
Ran 2245 tests in 167.305s — OK (skipped=193)   (exit 0)

git diff --check
无输出   (exit 0)
```

运行前按既有流程执行 `cargo build --release`（Rust 证明适配器），构建成功；未修改任何 Rust 源文件或测试产物。环境：Windows，Python 3.14.7。

新增测试数量：9。未解决问题：无（本任务范围内）。

## 10. 提交

- 实现提交：`2e4eea1111525746e6cc17566831a0687eaaa763`（`fix(p3-b1): enforce admission request type`）
- 报告提交：本文件所在提交
- 远端 HEAD：推送后以 `git ls-remote origin refs/heads/research/p3-b1-r1-r2-request-type-guard` 为准

## 11. 相对父提交的文件差异

```
M src/online_budget/p252_dispatch.py   (+22 / -7)
M tests/test_p252_dispatch.py          (+146)
A reports/P3_B1_R1_R2_REQUEST_TYPE_GUARD_REPORT.md
```

## 12. 历史基线是否变化（VERIFIED）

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
```

无变化。唯一的环境操作是经授权的一次性 `git fetch origin`，仅补齐本地 remote-tracking 引用。

## 13. 未实现功能与已知限制

- 请求类型与容器检查在 Python 对象层面成立；同进程内使用 `object.__setattr__`、直接构造绕过 `invoke` 等反射/内部手段不在防御范围内。
- 五个参数的数值合法性仍由 P3-A Admission 校验；本模块只保证容器与请求类型。
- 未实现：全局 Nullifier 防重放、ExecutionStore、跨进程并发控制、预算扣减与状态转换、Receipt v4、外部工具执行效果证明、exactly-once。
- 本轮只证明：非 `AdmissionRequest` 对象与可变参数容器在 Admission 前被拒绝，且合法请求的 Admission 与 Handler 使用同一参数对象。

## 14. 证据标记

- **VERIFIED**：Phase 0 门禁（含失败与授权 fetch 后的重跑）、源码与测试差异、9 项新增测试、30 项 dispatch 测试、126 项 P252 测试、2245 项全量测试、`git diff --check`、全部历史基线 SHA。
- **REPORTED**：Phase 0 G8 失败原因与处理经过、请求类型与 args 身份绑定实现。
- **NOT IMPLEMENTED**：第 13 节列出的全部后续能力。
