# WEB-1D-DASHBOARD-REAL-BROWSER-E2E-R1

## 0. 结论

在真实 Headless Chromium 中运行既有 `tests/test_web_ui_runtime_wiring.py`：

- 整个文件 **21 个测试全部通过，0 skip**（真实浏览器 opt-in 已启用）。
- **2 个真实 Playwright/Chromium 测试实际执行**：`test_real_browser_authorization_flow`、`test_digest_preview_generation_guard`。
- 正向路径：真实 Rust Proof CLI 返回 `VALID`，页面渲染 `EXECUTED` / `APPROVED`，Coordinator 预算 +1。
- 篡改路径：真实 CLI 返回 `PROOF_INVALID`，页面显示 `403` / `EXECUTION_DENIED`，预算不变。
- Root mismatch：真实 HTTP 验证，未进入 CLI。
- Audit、Logout、Re-login 行为均通过断言。

最终判断：

```text
DASHBOARD_REAL_BROWSER_E2E_PASSED_WITH_GAPS
WEB-1D-DASHBOARD-REAL-BROWSER-E2E-R1 = READY_FOR_INDEPENDENT_REVIEW
```

Gaps 属于证据边界与测试卫生问题（Root mismatch 非 UI 表单驱动；Windows 上临时目录偶发残留），不影响三个核心浏览器路径的真实通过，详见第 5、6 节。

---

## 1. Git 与环境

| 项目 | 值 |
|---|---|
| Repository | `kaikai-cao/online-agent-budget-lab`（公共工作目录 `D:\Research\_publish\online-agent-budget-lab`） |
| Parent SHA | `696624e8668be0260b0fb8172f252428449588ee` |
| Parent 的父提交 | `bfb19840b69de8bebacc34f951aa640833fc6578` |
| Publish Root | `84fbb342910015acfdc2d293c4f6b5e37a3995a2`（未变） |
| Branch | `web-1d-dashboard-real-browser-e2e-r1` |
| Worktree | `D:\Research\online-agent-budget-lab-web-1d-dashboard-real-browser-e2e-r1` |
| Worktree HEAD（交付前） | `696624e8668be0260b0fb8172f252428449588ee` |
| 修改文件 | 仅新增 `docs/research/WEB_1D_DASHBOARD_REAL_BROWSER_E2E.md` |
| Commit SHA | REPORTED：见交付消息（无法在描述自身的提交内容中嵌入自身 SHA；与既有 WEB-1B/WEB-1C 报告一致） |
| Push 结果 | REPORTED：见交付消息（`git ls-remote` 远端 SHA 与本地 HEAD 一致） |

### 环境

| 项目 | 值 |
|---|---|
| Python | 3.14.7 |
| Node | v24.19.0 |
| Playwright（Python） | 1.65.3 |
| Chromium 缓存 | `C:\Users\dell\AppData\Local\ms-playwright\chromium-1208`（145.0.7632.6）、`chromium-1243`（153.0.8010.12） |
| 测试实际选择 | `chromium-1243\chrome-win64\chrome.exe`，版本 **153.0.8010.12**（`_find_chromium()` 取排序后最后一个） |
| Cargo / rustc | 1.98.1 |
| Rust Host Triple | `x86_64-pc-windows-gnu` |
| CARGO_TARGET_DIR | `%TEMP%\web-1d-cargo-target-67b727edfc03425097a1d2637a226ed1`（本次新建，未提交） |
| 绑定地址 | 仅 `127.0.0.1`（Web Gateway 与 Coordinator 均为 `("127.0.0.1", 0)`） |

未自动安装 Playwright、未下载 Chromium、未修改父进程永久环境变量、未使用仓库默认数据库。

---

## 2. 测试结果

命令：

```powershell
$env:PYTHONPATH = "$Repo\src;$Repo"
$env:CARGO_TARGET_DIR = <本次新建的临时目录>
$env:P2_5_1_WEB_UI_E2E = "1"

python -m unittest tests.test_web_ui_runtime_wiring -v
```

| 指标 | 结果 |
|---|---|
| 整个文件测试数 | **21** |
| 通过 | 21 |
| 失败 / 错误 | 0 |
| **Skip** | **0** |
| 真实 Playwright 浏览器测试 | **2**（均 `ok`） |
| Node Harness 测试 | 12（5 Canonical + 4 Argument Contract + 3 Dashboard） |
| 纯静态 UI 断言 | 7（`StaticUiWiringTests`） |
| 本次运行耗时 | `Ran 21 tests in 83.757s`（含冷启动 CLI 构建与 Fixture 导出；wall 84.145s） |
| 浏览器测试单独计时 | 复用同一临时 Cargo Target 目录重跑 `RealBrowserUiEndToEndTests`：`Ran 2 tests in 52.861s`（wall 53.090s），再次 `OK` |

分类明细：

| 测试类 | 数量 | 是否依赖浏览器/Node |
|---|---|---|
| `CanonicalJsonCrossLanguageTests` | 5 | Node 子进程 |
| `ArgumentContractValidationTests` | 4 | Node 子进程 |
| `DashboardTableAlignmentTests` | 3 | Node 子进程 |
| `StaticUiWiringTests` | 7 | 纯文本静态断言 |
| `RealBrowserUiEndToEndTests` | 2 | **真实 Chromium + 真实 Rust CLI 子进程** |

CLI Fixture：

| 项目 | 结果 |
|---|---|
| `cargo metadata` 获取 Target Directory | 成功 |
| Runtime-aligned Fixture 导出（`export_runtime_aligned_fixture`） | 成功（`request.json`、`runtime_bindings.json`、`signer_public_key_hex.txt`、`config/manifest.json`、`config/vk/{o2,r_auth,b318}.bin`） |
| 官方 CLI 构建 `p2-5-1-proof-verify-cli` | 成功 |

运行日志（临时目录，未提交）：`%TEMP%\web-1d-ui-e2e.log`、`%TEMP%\web-1d-ui-e2e-browser-only.log`。

---

## 3. UI 功能矩阵

| 功能 | 驱动方式 | 关键断言 | 结果 |
|---|---|---|---|
| Token 登录 | 浏览器 `#token` + `#login` | 状态栏出现“已从后端加载最新记录” | VERIFIED |
| 后端数据加载 | 浏览器登录后 GET | Agent / Task / Audit 表格由后端数据填充 | VERIFIED |
| 创建 Agent | 浏览器 `#agent-form` | 表格出现 1 行，首列 UUID 与后端 `POST /agents` 返回值完全一致 | VERIFIED |
| 非法 Arguments 拦截 | 浏览器 `#task-form` 提交浮点参数 | 显示“仅支持安全整数”，表格 0 行，CLI 调用 0，预算 0 | VERIFIED |
| 创建 Task + 自动 Digest | 浏览器 `#task-form` | `#task-arguments-digest` 等于 Python `arguments_digest()`（去掉 `sha256:` 前缀），Task 行数 +1 | VERIFIED |
| Task 预填执行区 | 浏览器 Tab 切换 | `#execute-arguments` 含 `INV-M12`，`#execute-task-summary` 含 Task ID | VERIFIED |
| 非法 Execution Arguments 拦截 | 浏览器 `#execute-submit` | 状态栏显示“仅支持安全整数”，结果区隐藏，CLI 调用 0，预算 0 | VERIFIED |
| 有效 Proof Bundle 提交 | 浏览器 `#execute-proof-bundle` + `#execute-submit` | 状态栏“授权执行完成” | VERIFIED |
| 页面执行结果 | 浏览器 `#execute-result` | 同时包含 Task ID、`EXECUTED`、`APPROVED`、`bbbbbbbb-…`、`invoice_review` | VERIFIED |
| 真实 CLI Outcome | 计数包装器 | `calls == 1`、`outcomes == ["VALID"]` | VERIFIED |
| Coordinator 预算 | 直接读取 `coordinator.sqlite3` | `global_used_count == 1` | VERIFIED |
| Audit 显示 | 浏览器 `table[data-table="execution-audit"]` / `audit` Tab | 出现 `AUTHORIZE_TASK` 与 `EXECUTED` | VERIFIED |
| 浏览器持久化 | 页面 `localStorage/sessionStorage/document.cookie` | `{"ls":0,"ss":0,"cookie":""}` | VERIFIED |
| 篡改证明（O2 `approval_tag`） | 浏览器提交 | 页面显示 `403` 与 `EXECUTION_DENIED`，含 UUID，**不含 `APPROVED`** | VERIFIED |
| 篡改证明 CLI Outcome | 计数包装器 | `calls == 2`、`outcomes[-1] == "PROOF_INVALID"` | VERIFIED |
| 篡改后预算 | 直接读取 SQLite | 仍为 `1` | VERIFIED |
| Root mismatch | **真实 HTTP**（非浏览器表单） | `403`、`EXECUTION_DENIED`、CLI 调用数仍为 2、Audit `DENIED` 且 reason 含 `resource_edge_root_id does not match` | VERIFIED（HTTP 层） |
| Logout 清理 | 浏览器 `#logout` | token `""`、Task Arguments `""`、Digest `—`、Execution Arguments `""`、Proof Bundle `""`、Status `""`、结果区 `hidden`、全部 `tbody tr` 为 0 | VERIFIED |
| Re-login | 浏览器再次登录 | Task / Agent 表格行数 > 0（后端持久化记录恢复）；Arguments、Digest、Proof Bundle 均未恢复；storage 合计 0 | VERIFIED |

Digest 竞态保护（`test_digest_preview_generation_guard`）：

| 场景 | 断言 | 结果 |
|---|---|---|
| 正常输入 C1 / C2 | 异步放行后 Digest 与 Python 一致，且无 `bad` 样式 | VERIFIED |
| 旧任务延迟返回覆盖新错误 | 旧合法结果放行后仍保留“仅支持安全整数”，不出现 64 位 hex | VERIFIED |
| 三次快速输入乱序完成 | 仅最新一次（非法输入）结果生效 | VERIFIED |
| 非法 Arguments 不创建 Task | Task 行数 0、CLI 调用 0、预算 0 | VERIFIED |
| Logout 后旧异步任务回填 | Digest 仍为 `—`，Arguments 为空，无 `bad` 样式 | VERIFIED |

---

## 4. 证据边界

| 层次 | 本次证据 | 来源 |
|---|---|---|
| Dashboard UI | **Playwright + 真实 Headless Chromium 153.0.8010.12** | WEB-1D（本文） |
| Web API / Runtime HTTP | 进程内 HTTP Server Thread + 真实 HTTP 请求 | WEB-1B；WEB-1D 复用同一 Harness |
| 独立 `run_web.py` 进程 | 真实独立进程部署 | WEB-1C（不在本次范围） |
| 独立 `run_coordinator.py` 进程 | 真实独立进程部署 | WEB-1C（不在本次范围） |
| 官方 Rust Proof CLI | **真实子进程**（`ProofCliRunner`），正向 `VALID`、篡改 `PROOF_INVALID` | WEB-1B / WEB-1C / WEB-1D |
| 预算、Executor、Audit | 真实 SQLite、真实签名回执、真实 Audit 记录 | WEB-1B / WEB-1C / WEB-1D |

必须保留的事实：

- 本次浏览器测试的 Web Gateway 与 Coordinator 运行在 **Python 测试进程内的 HTTP Server Thread**；只有官方 Rust Proof CLI 是真实独立子进程。
- 因此本文 **不是** `run_web.py` 独立进程的浏览器 E2E。
- 可以表述为：**Dashboard 真实浏览器 UI 路径已通过测试；独立进程部署路径已由 WEB-1C 通过 HTTP E2E 验证。**
- 不可表述为：Dashboard 浏览器已经直接操作 WEB-1C 的独立进程部署实例。

Root mismatch 的证据边界：

- 已通过真实 HTTP 接口验证：`POST /tasks/{id}/authorize` 返回 403，CLI 未被调用，Audit 记录 `DENIED`。
- 该项 **不是** 当前浏览器页面中的直接交互测试，页面没有 Root ID 输入控件（设计上受信字段不可输入）。

---

## 5. 缺陷记录

### 5.1 未发现 UI 功能缺陷

本次 21 个测试全部通过，未观察到按钮失效、状态刷新延迟、Proof Bundle 提交错误、结果错位或虚假 `APPROVED`。

### 5.2 临时目录偶发残留（测试卫生，非 UI 功能）

- 现象：第二次（浏览器单跑）运行结束后，`%TEMP%` 下残留 2 个 `m13a-scenario-*` 目录，内容仅 `coordinator.sqlite3`；同次运行的标准输出出现 `ResourceWarning: unclosed database`。
- 位置：`tests/test_web_ui_runtime_wiring.py` 的 `_budget_used()` 使用 `with sqlite3.connect(...)`，`with` 只提交/回滚，不关闭连接；`addCleanup(shutil.rmtree(..., True))` 的 `ignore_errors=True` 会静默吞掉 Windows 文件占用错误。
- 影响：仅临时目录残留，不影响测试结果与生产行为。
- 处理：本阶段 **未修改测试代码**；已手动删除本次运行创建的两个残留目录（13:55、13:56），未触碰 08:43–09:16 的既有历史目录。建议后续独立 UI 修复任务改为 `contextlib.closing` / 显式 `connection.close()`，并让清理失败可见。

### 5.3 证据表达能力限制

- unittest 不输出单测试耗时，浏览器两个用例的单独耗时来自整类（含 Fixture 导出、CLI 免重编译）重跑，而非逐用例计时。
- Root mismatch 只能在 HTTP 层验证（见第 4 节）。

---

## 6. 临时环境与进程清理

| 对象 | 清理方式 | 结果 |
|---|---|---|
| Fixture 临时目录 `m13a-fixture-*` | 类级 `addClassCleanup(shutil.rmtree)` | 本次创建的两个目录已回收 |
| Scenario 临时目录 `m13a-scenario-*` | `addCleanup(shutil.rmtree)` | 本次 4 个中 2 个回收、2 个因 `coordinator.sqlite3` 句柄残留（见 5.2），已手动删除 |
| 临时 Config / Proof State / Web SQLite / Runtime DB | 位于 Scenario 目录内，随目录删除 | 已回收 |
| Coordinator SQLite | 位于 Scenario 目录内 | 已回收（除 5.2 的残留） |
| Chromium Browser | `addCleanup(browser.close)` + `playwright.stop` | 已关闭，未发现残留 `ms-playwright` chrome 进程 |
| Python HTTP Server Thread | `server.shutdown()` + `server.server_close()` + `thread.join(5)` | 已停止；测试进程退出后无残留测试 Python 进程 |
| Rust Proof CLI 子进程 | `ProofCliRunner` 同步调用，返回即退出 | 无残留 |
| 本次 Cargo Target 目录 | `%TEMP%\web-1d-cargo-target-<GUID>` | 保留在临时目录供复现；未入库、未进入 Git |

未执行任何 `taskkill`、未按端口清理、未触碰既有 8765 端口进程、未清理历史 Worktree 或旧临时数据库。

---

## 7. 最终判断

```text
DASHBOARD_REAL_BROWSER_E2E_PASSED_WITH_GAPS
```

- 核心通过条件满足：Playwright/Chromium 真实执行、有效证明路径通过、篡改证明路径通过、Root mismatch 真实拒绝、Audit 与 Logout/Re-login 通过。
- Gaps：Root mismatch 为 HTTP 层证据而非 UI 表单交互；Windows 临时目录清理存在偶发静默残留（既有测试问题，本阶段未修改）。

```text
WEB-1D-DASHBOARD-REAL-BROWSER-E2E-R1 = READY_FOR_INDEPENDENT_REVIEW
```

停止，不自动开始 S1.4。
