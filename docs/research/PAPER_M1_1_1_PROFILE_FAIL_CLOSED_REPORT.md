# PAPER_M1_1_1_PROFILE_FAIL_CLOSED_REPORT

任务：Runtime Profile Fail-Closed Validation
基线：`ee8ad1582c1a6702ae11d34f23ebbc072e6c5634`

## 1. Phase 0 门禁（VERIFIED）

| 检查 | 结果 |
|---|---|
| Worktree HEAD | `ee8ad1582c1a6702ae11d34f23ebbc072e6c5634` |
| Parent 类型 | `commit` |
| 远端 M1.1 分支 | `ee8ad1582c1a6702ae11d34f23ebbc072e6c5634` |
| Publish Root | `84fbb342910015acfdc2d293c4f6b5e37a3995a2`，clean |
| 目标分支 | 创建前不存在 |
| 目标 worktree | 创建前不存在 |
| 历史 worktree | 未触碰 |

从 Parent 创建 worktree：`D:/Research/online-agent-budget-lab-paper-m1-1-1-profile-fail-closed`，分支 `i1-3-paper-m1-1-1-profile-fail-closed`。

## 2. 修改文件与原因（VERIFIED）

| 文件 | 原因 |
|---|---|
| `web/runtime_execution.py` | Root UUID 与 Execution Grant Template 静态校验前移到 `RuntimeProfile.from_dict()` |
| `tests/test_web_runtime_execution.py` | 新增 Profile 加载失败闭环测试（Root/模板/文件/无副作用） |
| `docs/research/PAPER_M1_1_1_PROFILE_FAIL_CLOSED_REPORT.md` | 本报告（交付要求） |

未修改 `web/server.py`、`run_web.py`、`agent_runtime.py`、`grants.py`、C1、R_auth、CLI、Coordinator、Executor、前端。

## 3. Root UUID 校验前移（VERIFIED）

`RuntimeProfile.from_dict()` 在返回前执行：

```python
try:
    uuid.UUID(profile.root_id)
except (ValueError, AttributeError, TypeError):
    raise RuntimeProfileError("root_id must be a UUID") from None
```

- 与 `RuntimeProofGate.__post_init__` 使用同一 `uuid.UUID` 解析规则；Gate 仍按规范化值比较，因此大小写兼容。
- 不重写、不生成、不修正 `root_id`（测试断言原样保留）。
- 错误类型复用 `RuntimeProfileError`。

## 4. Grant Template 字段分类与源码依据（VERIFIED）

依据 `src/online_budget/grants.py::issue_execution_grant_v2()` 与 `validate_execution_grant_v2()`：

- 静态（Profile 必需，加载时校验）：`issuer_id`、`grant_id`、`context_digest`、`issued_at`、`expires_at`、`quota_limit`、`nonce`、`parent_authorization_digest`、`parent_authorization_nonce`。
- 运行时生成：`operation_id`（= `task.id`）、`lease_id`（来自 Lease）、`subject_id`/`audience`（Profile）、`allowed_tools`（Profile+工具 schema）、`signature_b64`（签发时生成）。
- 加载校验：字段集合精确匹配（缺字段/多余字段拒绝）；字符串非空；`context_digest` 为 `sha256:<64hex>`；父授权摘要为 64 hex；整数非 bool、`0 <= value < 2^64`；`expires_at > issued_at`；有效期窗口位于 Lease 窗口内；`grant_id`/`issuer_id`/`context_digest`/`quota_limit`/`nonce` 与 Lease 一致；issuer 公钥与私钥配对一致。
- 未修改任何 v2 字段定义、签名规范化或验证语义。

## 5. Fail-Closed 行为（VERIFIED）

- `load_runtime_profiles()` 对文件缺失、JSON 非法、条目非法、重复 `agent_id` 全部抛 `RuntimeProfileError`。
- `run_web.py` 既有逻辑捕获该异常并以退出码 2 终止；本次未修改 `run_web.py`。
- Profile 加载失败发生在构造 `RuntimeExecutionService` 之前，因此不会创建 Executor 数据库、不会触发 Coordinator 消费、不会写审计记录（测试断言 runtime 目录不存在）。
- 请求期行为未改变：Proof/Root 拒绝仍为 403，Profile 与任务不匹配仍为 409，未配置服务仍为 501；未出现 UUID `ValueError` 或 HTTP 500。

## 6. 测试命令与结果

定向（VERIFIED）：

```text
python -m pytest -q tests/test_web_runtime_execution.py tests/test_web_task_authorize.py
23 passed, 28 subtests passed
```

```text
python -m pytest -q tests/test_web_runtime_e2e.py tests/test_d10_tool_execution.py tests/test_b1_2_agent_allocation_admission.py
74 passed
```

全量（VERIFIED）：

```text
./run-tests.ps1
Ran 1611 tests in 96.342s
OK (skipped=64)
```

覆盖：
- 合法 UUID、缺失、空串、非 UUID、非法格式、大小写兼容。
- 模板缺字段/多字段、类型错误、范围错误、与 Lease 不一致、issuer 密钥不配对。
- Profile 文件缺失/非法 JSON/非法 Root/重复 Agent。
- 合法 Profile 仍可签发并被 `validate_execution_grant_v2` 复验。
- 加载失败不创建 runtime 目录（无 Executor/Coordinator 副作用）。

## 7. 兼容性（VERIFIED）

- M1.1 的合法 Profile 模板字段集合与新增校验一致，既有执行测试全部通过。
- Root ID 绑定、Gate 顺序、PI13 校验、Coordinator 准入、Executor 派发均未改动。
- Grant Digest 与签名规范化未改变；测试仍通过原 `validate_execution_grant_v2`。

## 8. Git（VERIFIED）

- Parent：`ee8ad1582c1a6702ae11d34f23ebbc072e6c5634`
- Commit / 远端：见交付摘要
- `git diff --check`：无错误
- Worktree：clean
- Publish Root：`84fbb342910015acfdc2d293c4f6b5e37a3995a2`，未修改

## 9. 证据分类

- VERIFIED：源码、测试命令输出、Git 对象。
- REPORTED：无。
- NOT_VERIFIED：真实 Rust Proof CLI 的 HTTP E2E 仍不在本阶段范围。
