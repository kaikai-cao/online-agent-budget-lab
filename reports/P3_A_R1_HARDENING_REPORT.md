# P3-A-R1 Runtime Boundary & Revocation Integrity Report

**Status: READY_FOR_INDEPENDENT_REVIEW**

本任务只修复两个问题：Runtime u64 输入边界与 Credential Revocation Store 读取完整性。未修改 P2-A、未进入 P3-B。

## 1. 固定父 SHA

`20f181d1a4794d346c35674c6e60ec90ed641b93`（`research/p3-a-runtime-proof-admission`，远端一致）。

## 2. 新分支与 Worktree

- 分支：`research/p3-a-r1-runtime-hardening`
- Worktree：`D:/Research/worktrees/p3-a-r1-runtime-hardening`
- 父提交：`20f181d`；创建时工作区干净。

## 3. 修改文件

- `src/online_budget/p252_admission.py`
- `src/online_budget/p252_credential.py`
- `tests/test_p252_r1_hardening.py`（新增）
- `experiments/p3_a_runtime_proof_admission/testdata/.gitattributes`（新增，见第 9 节）
- `reports/P3_A_RUNTIME_ADMISSION_REPORT.md`（追加 R1 说明）
- `reports/P3_A_R1_HARDENING_REPORT.md`

未修改 P2-A、AC-1、P2.5.1、固定 VK/Proof/PI 内容、Poseidon 参数、Nullifier 公式、四项承诺公式。

## 4. u64 输入边界（VERIFIED）

`p252_admission.py` 新增：

```python
U64_MAX = (1 << 64) - 1

def _u64(value, name):
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= U64_MAX:
        raise P252AdmissionError("INVALID_FIELD", f"{name} must be an unsigned 64-bit integer")
```

在 Registry / Envelope / 承诺计算 / Groth16 调用之前，校验：

- `request.args[0..4]`
- `request.cost`
- `request.policy_version`
- `request.proof_now`
- `request.tool_id`
- `request.schema_id`

同时校验 PI0–PI7 为规范域元素（`0 <= value < p`）；PI8 保持既有 `NULLIFIER_INVALID` 错误语义。超范围值一律拒绝，不截断、不取模、不自动转换。

## 5. 有限域别名回归（VERIFIED）

新增测试使用 `alias = W.args[0] + C.p`，确认：

1. `alias > U64_MAX`；
2. `admit_authorization` 返回 `INVALID_FIELD`；
3. `ExplodingVerifier.calls == 0`，Groth16 未被调用；
4. 不返回 `accepted=True`。

## 6. Revocation Store 读取完整性（VERIFIED）

`is_revoked()` 现在在同一个读取事务中：

1. `BEGIN`；
2. 执行 `PRAGMA integrity_check`；
3. 检查 `store_meta` 存在；
4. 重算撤销记录摘要；
5. 与 `integrity_digest` 比较；
6. 通过后才查询撤销状态；
7. `commit`。

`_validate()` 统一处理结构/摘要异常并抛出 `REVOCATION_STORE_CORRUPT`；其他 SQLite 读取异常仍为 `REVOCATION_QUERY_FAILED`，两者都 fail closed。

新增测试：

- 正常撤销 / 未撤销；
- 初始化后删除记录且不更新摘要 → `REVOCATION_STORE_CORRUPT`；
- 修改记录字段且不更新摘要 → 拒绝；
- 删除 `store_meta` → 拒绝；
- 数据库不可读 → 拒绝，不解释为“未撤销”。

## 7. 威胁模型边界

`integrity_digest` 与撤销记录位于同一 SQLite 数据库。它能发现**未同步更新摘要**的意外修改或部分篡改，但**不能**抵御能够同时修改撤销记录与摘要的恶意数据库写入者。本任务没有把它描述成具有外部信任锚的密码学防篡改机制。

## 8. 测试命令与真实结果

```
$env:PYTHONPATH="$PWD\src"; python -m pytest tests/test_p252_admission.py tests/test_p252_envelope_credential.py tests/test_p252_r1_hardening.py -q
53 passed, 75 subtests passed

$env:PYTHONPATH="$PWD\src"; python -m unittest discover -s tests -p "test_p252_*.py"
Ran 58 tests ... OK

$env:PYTHONPATH="$PWD\src"; python -m unittest discover -s tests
Ran 2177 tests ... OK (skipped=193)
```

退出码均为 0。Python 3.14.7；pytest 9.2.0。

## 9. Git diff 摘要

```
 src/online_budget/p252_admission.py  | 28 +++++++++++++++++++++++++---
 src/online_budget/p252_credential.py | 26 ++++++++++++++++++++------
 tests/test_p252_r1_hardening.py      | 168 +++++++++++++++++++++++++++++++++++
 testdata/.gitattributes              |   1 +
```

**`.gitattributes` 说明**：新 Worktree 因 `core.autocrlf=true` 将 testdata JSON 检出为 CRLF，导致固定产物的 SHA-256 与 manifest 不一致；VK/Proof 也存在文本转换风险。新增 `testdata/.gitattributes`（`* -text`）固定这些文件为字节不变，未修改任何产物内容。

## 10. 实现提交 SHA

`f2c3982eb0dde07ec0c4ffd1ea4299c8a9be325f`（`fix(p3-a): harden admission input and revocation checks`）。

## 11. 报告提交 SHA

本文件所在提交（推送后 `git log -1` 可见）。

## 12. 远端分支 SHA

推送后等于本报告提交的 HEAD；最终值以 `git ls-remote origin refs/heads/research/p3-a-r1-runtime-hardening` 为准。

## 13. 未解决问题

- 同库摘要不具备外部信任锚，无法抵御同时改写记录与摘要的攻击者。
- Runtime 仍不做 Nullifier 重算；由 Groth16 约束。
- P3-B 的工具分发、ExecutionStore、Receipt v4 等仍未实现。

## 14. 是否触及 P2-A 或 main

**否。** P2-A 远端仍为 `76a2770`；`main` 仍为 `b0c1e51`；P3-A 原 Worktree 与分支未改动。

## 15. 证据标记

- **VERIFIED**：代码差异、58 项 P252 测试、2177 项全量测试、53 项 pytest 结果、Git 提交。
- **REPORTED**：本报告中的威胁模型边界说明。
- **NOT IMPLEMENTED**：P3-B 与第 13 节列出的内容。
