# P3-B.1-R1 Immutable Invocation Arguments Guard Report

**Status: P3_B1_R1 = READY_FOR_INDEPENDENT_REVIEW**

本阶段只修复 `AdmissionRequest.args` 的运行时不可变性与注册表对象不可变性。未修改 P3-A Admission / Credential / Envelope / Registry / Verifier，未修改 P2-A，未接入旧版 Executor / ExecutionStore，未进入 P3-B.2。

## 1. 固定父 SHA

- 父分支：`research/p3-b1-p252-tool-dispatch-gate`
- 父 SHA：`e4e54dcac79f13b90759c88b240adcce1012928f`
- 实现基线（父提交的第一个提交）：`490c272e006887b5bbec8c1cdbfa105d928784bb`
- 报告基线（父提交）：`e4e54dcac79f13b90759c88b240adcce1012928f`

## 2. Phase 0 门禁结果

按任务包原样执行时，脚本指定的 `$Repo = D:/Research/online-agent-budget-lab-fresh` 在 **G3 失败**：

```
fatal: git cat-file: could not get object info
G3 failed
```

诊断：该 clone 停在 `main`（`b0c1e51`），本地对象库没有 R5 / P3-B.1 的提交；但 origin 与远端父分支 `e4e54dc...` 均正确。按任务要求停止并汇报，未执行 fetch 或任何写操作。

经确认后，改用 `$Repo = D:/Research/online-agent-budget-lab`（父提交存在、且此前全部 P3 Worktree 所属仓库），其余门禁项与路径不变，重新执行结果：

```
G1 当前工作区：仅 3 个历史遗留 untracked 目录
G2 现有 Worktree：114 个（未清理、未复用）
G3 parent commit：commit
G4 remote parent：e4e54dcac79f13b90759c88b240adcce1012928f
G5 本地新分支：不存在
G6 远端新分支：不存在
G7 Worktree 路径：不存在
G8 历史基线：9/9 PASS（main、P2-A、P3-A、R1、R1-R2、R1-R3、R1-R4、R1-R5、P3-B.1）
=== PHASE 0 PASS ===
```

新 Worktree 创建后：

```
branch: research/p3-b1-r1-immutable-args-guard
HEAD:   e4e54dcac79f13b90759c88b240adcce1012928f
```

## 3. 修改文件清单

```
src/online_budget/p252_dispatch.py |  23 ++++++-
tests/test_p252_dispatch.py        | 122 +++++++++++++++++++++++++++++++++++++
2 files changed, 143 insertions(+), 2 deletions(-)
```

另新增本报告。未修改任何禁止文件。

## 4. 参数容器检查实现

`P252ToolRuntime.invoke()` 的第一步（早于 `admit_authorization()`）：

```python
if type(request.args) is not tuple:
    raise P252DispatchError(
        "INVALID_ARGUMENT_CONTAINER",
        "request.args must be a plain tuple",
    )
```

- 使用 `type(...) is tuple`，不是 `isinstance`，因此 list、任意可变序列以及 tuple 子类都会被拒绝。
- 不做 list → tuple 的自动转换。
- 拒绝发生在 Admission 和 Groth16 之前，Handler 与 verifier 调用次数均为 0。
- 未修改 P3-A 的 `AdmissionRequest` 或 `admit_authorization()`。

## 5. 注册表不可变性实现

`P252ToolRegistry` 增加：

```python
__slots__ = ("_tools",)
...
object.__setattr__(self, "_tools", MappingProxyType(tools))

def __setattr__(self, name, value):
    raise AttributeError("P252ToolRegistry is immutable")

def __delattr__(self, name):
    raise AttributeError("P252ToolRegistry is immutable")
```

- `MappingProxyType` 阻止修改映射内容（`registry._tools[key] = handler` → `TypeError`）。
- `__slots__` + 阻断 `__setattr__`/`__delattr__` 阻止替换内部映射或挂载替换 Handler（`AttributeError`）。
- 构造参数、`resolve()` 精确匹配语义、`__len__` 均未改变。

## 6. 新增测试与原有测试覆盖

原有 13 项 dispatch 测试全部保留且未修改。新增 8 项：

| 编号 | 测试方法 | 结果 |
| --- | --- | --- |
| R1-T1 | `test_list_arguments_are_rejected` | `INVALID_ARGUMENT_CONTAINER`，Handler 0 |
| R1-T2 | `test_mutable_custom_sequence_arguments_are_rejected` | 拒绝，Handler 0 |
| R1-T3 | `test_tuple_subclass_arguments_are_rejected` | 拒绝 |
| R1-T4 | `test_plain_tuple_passes_admission_and_keeps_identity` | 通过真实 Admission + Groth16 |
| R1-T5 | 同上方法内 `assertIs(self.calls[0], request.args)` | Handler 收到同一对象 |
| R1-T6 | `test_registry_mapping_cannot_be_modified` | `TypeError` |
| R1-T7 | `test_registry_internal_mapping_cannot_be_replaced` | `AttributeError` |
| R1-T8 | `test_registered_handler_cannot_be_replaced` | 映射赋值 `TypeError`；替换 `resolve` / 新增属性 `AttributeError` |
| R1-T9 | `test_invalid_container_never_calls_verifier` | verifier 调用 0，Handler 0 |

R1-T4 与 R1-T5 在同一测试中完成，但报告分别列出两项验收证据。

## 7. 测试命令与真实结果（VERIFIED）

```
$env:PYTHONPATH="$PWD\src"; python -m pytest tests/test_p252_dispatch.py -q
21 passed in 1.91s   (exit 0)

$env:PYTHONPATH="$PWD\src"; python -m pytest tests/test_p252_admission.py tests/test_p252_dispatch.py -q
58 passed, 8 subtests passed in 3.45s   (exit 0)

$env:PYTHONPATH="$PWD\src"; python -m unittest discover -s tests -p "test_p252_*.py"
Ran 117 tests in 4.577s — OK   (exit 0)

$env:PYTHONPATH="$PWD\src"; python -m unittest discover -s tests
Ran 2236 tests in 169.324s — OK (skipped=193)   (exit 0)

git diff --check
无输出   (exit 0)
```

运行前按既有流程执行 `cargo build --release`（Rust 证明适配器），构建成功；未修改任何 Rust 源文件或测试产物。环境：Windows，Python 3.14.7。

新增测试数量：8。未解决问题：无（本任务范围内）。

## 8. 提交

- 实现提交：`f661cf83632dc8446dab6cac5547d70433776161`（`fix(p3-b1): enforce immutable invocation args`）
- 报告提交：本文件所在提交
- 远端 HEAD：推送后以 `git ls-remote origin refs/heads/research/p3-b1-r1-immutable-args-guard` 为准

## 9. 与父提交相比的文件差异

```
M src/online_budget/p252_dispatch.py
M tests/test_p252_dispatch.py
A reports/P3_B1_R1_IMMUTABLE_ARGS_GUARD_REPORT.md
```

源码差异仅包含：`__slots__` + 阻断属性赋值/删除、`object.__setattr__` 写入映射、`invoke` 入口的容器类型检查。

## 10. 历史基线未变化证据（VERIFIED）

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
```

## 11. 已知限制与未实现能力

- 容器检查只保证 `args` 是内置 tuple；五个元素本身的数值合法性仍由 P3-A Admission 校验。
- 注册表不可变性在 Python 对象层面成立；使用 `object.__setattr__` 等反射手段的恶意同进程代码不在防御范围内。
- 未实现：全局 Nullifier 防重放、ExecutionStore 持久化、跨进程并发控制、Budget State Transition、Receipt v4、外部工具执行效果证明、exactly-once。
- 本轮只证明授权门禁与参数不可变性能够约束本地进程内工具分发入口。

## 12. 证据标记

- **VERIFIED**：Phase 0 门禁、源码与测试差异、8 项新增测试、21 项 dispatch 测试、117 项 P252 测试、2236 项全量测试、`git diff --check`、历史基线 SHA。
- **REPORTED**：容器检查与注册表冻结实现、Phase 0 路径选择经过。
- **NOT IMPLEMENTED**：第 11 节列出的全部后续能力。
