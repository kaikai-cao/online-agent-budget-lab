# PAPER_M1_1_1_R1_LEASE_ERROR_NORMALIZATION_REPORT

任务：Lease Profile Error Normalization
基线：`ed26e14c9dfe5c5ba5db08ca3c4bf6bf5dc46e78`

## 1. Phase 0 门禁（VERIFIED）

| 检查 | 结果 |
|---|---|
| Worktree HEAD | `ed26e14c9dfe5c5ba5db08ca3c4bf6bf5dc46e78` |
| Parent 对象类型 | `commit` |
| 远端 Parent 分支 | `ed26e14c9dfe5c5ba5db08ca3c4bf6bf5dc46e78` |
| Publish Root | `84fbb342910015acfdc2d293c4f6b5e37a3995a2`，clean |
| 目标分支 | 创建前不存在 |
| 目标 worktree | 创建前不存在 |

worktree：`D:/Research/online-agent-budget-lab-paper-m1-1-1-r1-lease-error-normalization`
分支：`i1-3-paper-m1-1-1-r1-lease-error-normalization`

## 2. 修改文件（VERIFIED）

| 文件 | 原因 |
|---|---|
| `web/runtime_execution.py` | Lease 解析/语义校验异常统一转换为 `RuntimeProfileError`，并修正静态字段来源注释 |
| `tests/test_web_runtime_execution.py` | 新增 Lease 缺失字段、结构非法、语义失败、合法回归、启动期闭环测试 |
| `docs/research/PAPER_M1_1_1_R1_LEASE_ERROR_NORMALIZATION_REPORT.md` | 本报告 |

未修改 `run_web.py`、`grants.py`、Root UUID 校验、Gate、PI13、C1、CLI、Coordinator、Executor、Web Server。

## 3. 异常类型依据（VERIFIED）

`src/online_budget/grants.py`：
- `class GrantError(ValueError)`（第 11 行）。
- `OnlineLeaseGrant.from_dict()` 对字段集合、数组结构、工具项结构错误统一抛 `GrantError`（含内部 `KeyError/TypeError` 转换，第 74-98 行）。
- `validate_online_grant()` 对版本、字段类型、配额、有效期、Gateway、工具、签名统一抛 `GrantError`（第 106-141 行）。

因此仅捕获 `GrantError`，不捕获裸 `Exception`。

## 4. 实现（VERIFIED）

```python
try:
    lease = OnlineLeaseGrant.from_dict(lease_value)
except GrantError as exc:
    raise RuntimeProfileError(
        f"invalid Online Lease Grant configuration: {exc}"
    ) from exc
...
try:
    validate_online_grant(profile.lease)
except GrantError as exc:
    raise RuntimeProfileError(
        f"invalid Online Lease Grant configuration: {exc}"
    ) from exc
```

- `__cause__` 保留原始 `GrantError`。
- 错误信息只包含 Grant 字段诊断，不含任何私钥或密钥材料。
- 未修改 Lease/Grant v2 实现与校验规则。

## 5. 注释修正（VERIFIED）

`_TEMPLATE_STATIC_FIELDS` 上方说明改为：`operation_id` 由调用方按当前 Task 提供；`lease_id` 来自已验证 Lease；`subject_id`/`audience` 来自可信 Profile；`allowed_tools` 在签发时由 Profile 与工具 Schema 构造；`signature_b64` 由签发函数生成。字段分类与模板结构未改变。

## 6. 启动期 Fail-Closed（VERIFIED）

`load_runtime_profiles()` → `RuntimeProfile.from_dict()` 的异常类型现在是可预测的 `RuntimeProfileError`；`run_web.py` 既有捕获逻辑无需修改即可退出。测试断言加载失败时不会创建 `runtime` 目录，因而不会初始化 Executor、不会触发 Coordinator、不会写审计。

## 7. 测试结果

| 命令 | 结果 | 状态 |
|---|---|---|
| `python -m pytest -q tests/test_web_runtime_execution.py` | 23 passed, 31 subtests passed；exit 0 | VERIFIED |
| `python -m pytest -q tests/test_web_task_authorize.py` | 单独运行 collection error（exit 2）：该文件未把 `src` 加入 `sys.path`，为 Parent 既有路径依赖问题；不在本任务白名单，未修改 | NOT_VERIFIED（单独运行） |
| `python -m pytest -q tests/test_web_runtime_e2e.py tests/test_d10_tool_execution.py tests/test_b1_2_agent_allocation_admission.py` | 74 passed；exit 0 | VERIFIED |
| `./run-tests.ps1` | Ran 1616 tests；OK (skipped=64)；exit 0（含 `test_web_task_authorize`） | VERIFIED |

新增覆盖：
- Lease 缺字段 → `RuntimeProfileError`，`__cause__` 为 `GrantError`。
- `allowed_tools` 字典/整数项、`allowed_gateway_ids` 字符串 → 同样转换。
- `quota_limit=0` → 语义校验失败被转换，诊断保留 `quota_limit`。
- 非法 Lease 经 `load_runtime_profiles()` 加载失败且无 runtime 目录。
- 合法 Profile 仍可签发并通过 `validate_execution_grant_v2()`。

## 8. 兼容性（VERIFIED）

Root ID 绑定、Gate 顺序、PI13、Coordinator 准入、Executor 派发均未改变；Grant v2 字段、签名规范化、Digest 与验签规则未改变；合法 Profile 的既有执行测试全部通过。

## 9. Git（VERIFIED）

- Parent：`ed26e14c9dfe5c5ba5db08ca3c4bf6bf5dc46e78`
- Commit / 远端：见交付摘要
- `git diff --check`：无错误
- Worktree：clean
- Publish Root：`84fbb342910015acfdc2d293c4f6b5e37a3995a2`，未修改

## 10. 证据分类

- VERIFIED：源码、实际测试输出、Git 对象。
- REPORTED：无。
- NOT_VERIFIED：`tests/test_web_task_authorize.py` 单独运行（Parent 既有 sys.path 依赖，未在本任务白名单内修复）。
