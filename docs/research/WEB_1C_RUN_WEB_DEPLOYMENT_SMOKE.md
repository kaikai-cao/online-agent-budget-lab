# WEB-1C-RUN-WEB-DEPLOYMENT-SMOKE-R1

## 0. 结论

将进程内 Harness 已验证的真实执行链迁移为两个真实独立 Python 服务进程的部署冒烟测试：

```text
run_coordinator.py（独立进程）
        ↑ HTTP
run_web.py（独立进程）
        ↓ Runtime Profile JSON
        ↓ ProofCliRunner -> 官方 Rust Proof CLI（独立子进程）
        ↓ Runtime Proof Gate
        ↓ Coordinator 预算准入
        ↓ TrustedToolExecutor
        ↓ HTTP 执行结果 + Audit
```

- 正向：合法三证明经真实 CLI 验证为 `VALID`，HTTP 200 / `EXECUTED`，Coordinator 预算 `global_used_count = 1`，工具返回 `APPROVED`，Audit `AUTHORIZE_TASK / EXECUTED`。
- 反向：只篡改非 Gate 绑定字段 `o2_public_inputs.approval_tag` 后，Gate 放行、官方 CLI 返回 `PROOF_INVALID`，HTTP 403 / `EXECUTION_DENIED`，预算保持 1，Audit `AUTHORIZE_TASK / DENIED`。

最终判断：

```text
DEPLOYMENT_SMOKE_PASSED
WEB-1C-RUN-WEB-DEPLOYMENT-SMOKE-R1 = READY_FOR_INDEPENDENT_REVIEW
```

本阶段未修改任何生产文件、既有测试、Runtime/Proof Gate、Coordinator/Executor、Groth16 电路或 Manifest/Wire 协议。

---

## 1. Git

| 项目 | 值 |
|---|---|
| Repository | `kaikai-cao/online-agent-budget-lab`（公共工作目录 `D:\Research\_publish\online-agent-budget-lab`） |
| Parent SHA | `bfb19840b69de8bebacc34f951aa640833fc6578` |
| Parent 的父提交 | `20f4882d3d060c0bffde2a835a5998f5d8ef1903` |
| Publish Root | `84fbb342910015acfdc2d293c4f6b5e37a3995a2`（未变） |
| 目标分支 | `web-1c-run-web-deployment-smoke-r1` |
| Worktree | `D:\Research\online-agent-budget-lab-web-1c-run-web-deployment-smoke-r1` |
| Worktree HEAD（交付前） | `bfb19840b69de8bebacc34f951aa640833fc6578` |
| Commit SHA | REPORTED：见交付消息（无法在描述自身的提交内容中嵌入自身 SHA；与 `PAPER_M1_2_B_REAL_HTTP_E2E_REPORT.md` 的处理方式一致） |
| Push 结果 | REPORTED：见交付消息（`git ls-remote --heads origin <branch>` 与本地 HEAD 一致） |

新增文件（白名单，仅此三个）：

```text
tests/test_run_web_startup_config.py
tests/test_run_web_deployment_smoke.py
docs/research/WEB_1C_RUN_WEB_DEPLOYMENT_SMOKE.md
```

### Phase 0 门禁证据

| 门禁 | 结果 |
|---|---|
| Parent 存在且等于固定 SHA | VERIFIED（`git cat-file -e bfb1984…^{commit}` exit 0） |
| Parent 的父提交 = `20f4882…` | VERIFIED |
| Publish Root 对象存在 | VERIFIED（`git cat-file -e 84fbb34…^{commit}` exit 0） |
| 目标本地分支不存在 | VERIFIED（`git branch --list` 空） |
| 目标远端分支不存在 | VERIFIED（`git ls-remote --heads origin` 空） |
| 目标 Worktree 路径不存在 | VERIFIED（`Test-Path` False） |
| 三个目标文件均不存在 | VERIFIED（三个 `Test-Path` 均 False） |
| 源仓库 status 只读观察 | VERIFIED（`git status --short` 空，未清理、未修改） |
| 历史 Worktree 未触碰 | VERIFIED（仅在公共仓库新增本次 Worktree） |
| 未执行 reset / clean / rebase / force push | VERIFIED |

Worktree 创建后 `git rev-parse HEAD` = `bfb1984…`，`git status --short --branch` 干净。

---

## 2. 环境

| 项目 | 值 |
|---|---|
| Python | 3.14.7 |
| Cargo | 1.98.1 (797e8a9bc 2026-08-05) |
| rustc | 1.98.1 (48a229cea 2026-09-01) |
| Rust Host Triple | `x86_64-pc-windows-gnu` |
| Cargo Target Directory | `%TEMP%\web-1c-cargo-target-shared`（临时目录，编译产物不入库） |
| Fixture / Scenario | `%TEMP%\web-1c-deploy-*\fixture`、`%TEMP%\web-1c-scenario-*`（`TemporaryDirectory`/`mkdtemp` 管理） |
| Coordinator 进程 | PID `16976`，loopback 端口 `62528`（单次运行观测值，重跑会变化） |
| Web 进程 | PID `5196`，loopback 端口 `62530`（单次运行观测值，重跑会变化） |
| 绑定地址 | 仅 `127.0.0.1`（双端服务均拒绝非 loopback IP literal） |

未记录、未输出 Token、任何私钥、Manifest signer 材料或完整 Runtime Profile。

---

## 3. 启动配置测试

命令：

```powershell
$env:PYTHONPATH = "$Repo\src;$Repo"
python -m unittest tests.test_run_web_startup_config -v
```

结果：`Ran 16 tests in 0.837s` — `OK`（VERIFIED）。

### 3.1 Proof CLI Loader（12 类）

| # | 用例 | 预期 | 结果 |
|---|---|---|---|
| 1 | 四个变量全部缺失 | 不可得到 Runner | VERIFIED（`None`） |
| 2 | 缺少 `WEB_PROOF_CLI_EXECUTABLE` | `None` | VERIFIED |
| 3 | 缺少 `WEB_PROOF_CLI_CONFIG_DIR` | `None` | VERIFIED |
| 4 | 缺少 `WEB_PROOF_CLI_STATE_DIR` | `None` | VERIFIED |
| 5 | 缺少 `WEB_PROOF_CLI_SIGNER_PUBKEY_HEX` | `None` | VERIFIED |
| 6 | Executable 为相对路径 | 不可得到 Runner | VERIFIED（Loader 将相对路径锚定仓库根目录，无法解析则 fail-closed） |
| 7 | Executable 文件不存在 | `None` | VERIFIED |
| 8 | Config Directory 不存在 | `None` | VERIFIED |
| 9 | State Directory 不存在 | `None` | VERIFIED |
| 10 | Signer 公钥长度错误 | `None` | VERIFIED |
| 11 | Signer 公钥为大写 hex | `None` | VERIFIED |
| 12 | 四项均合法 | 返回 `ProofCliRunner` | VERIFIED（并以当前 Python 可执行文件充当存在的路径；构造 Loader 未启动 CLI，State Directory 保持为空） |

### 3.2 run_web.py 子进程启动失败路径（4 类）

| 用例 | 退出码 | 关键错误信息 | 结果 |
|---|---|---|---|
| 缺少 `WEB_GATEWAY_TOKEN` | 2 | `WEB_GATEWAY_TOKEN … required` | VERIFIED |
| `WEB_RUNTIME_PROFILES` 指向不存在的文件 | 2 | `Runtime Profile configuration is invalid` | VERIFIED |
| `WEB_RUNTIME_PROFILES` 内容非法 JSON | 2 | `Runtime Profile configuration is invalid` | VERIFIED |
| 合法 22 字段 Profile + 四个 Proof CLI 变量缺失 | 2 | `WEB_RUNTIME_PROFILES requires the official proof CLI configuration` | VERIFIED |

- 合法 Profile 在测试函数内动态构建：临时 Ed25519 密钥对、真实 `issue_online_lease_grant` Lease、9 字段 Execution Grant Template、22 字段完整 Profile、临时 `database_dir`；先通过 `load_runtime_profiles` 证明其确实可加载，避免误判。
- 全部子进程使用 `subprocess.run(shell=False)`，独立 env 副本，显式 `PYTHONPATH=<worktree>\src;<worktree>`；父 PowerShell 永久环境变量未修改。
- 断言子进程输出中不包含本次随机 Token 与 Issuer/Gateway/Executor/Coordinator 私钥 hex。

---

## 4. 独立进程部署

测试文件：`tests/test_run_web_deployment_smoke.py`，Opt-in `P2_5_1_RUN_WEB_DEPLOYMENT_SMOKE=1`。

```powershell
$env:P2_5_1_RUN_WEB_DEPLOYMENT_SMOKE = "1"
python -m unittest tests.test_run_web_deployment_smoke -v
```

结果：`Ran 1 test in 81.571s` — `OK`（VERIFIED，真实执行，不是 skipped）。

| 阶段 | 证据 | 状态 |
|---|---|---|
| Cargo Metadata 获取 Target Directory | `cargo metadata --no-deps` → `<CARGO_TARGET_DIR>` | VERIFIED |
| 构建官方 CLI | `<CARGO_TARGET_DIR>\debug\p2-5-1-proof-verify-cli.exe` 存在 | VERIFIED |
| 导出 Runtime-aligned Fixture | `request.json`、`runtime_bindings.json`、`signer_public_key_hex.txt`、`config/manifest.json`、`config/vk/{o2,r_auth,b318}.bin` 全部存在 | VERIFIED |
| Fixture 绑定核对 | root `bbbbbbbb-…`、VK set `vk-main-rauth17-v1`、subject `agent-m12-runtime`、resource `resource-m12-runtime`、arguments `{"invoice_id":"INV-M12"}`、cost `1` | VERIFIED |
| Bootstrap Web（无 Runtime）启动 | `GET /health` → `{"ok":true,"service":"web-gateway"}` | VERIFIED |
| 创建 Agent | `POST /agents` → 201，返回真实 UUID | VERIFIED |
| Bootstrap 进程退出 | `terminate()` + 有界 `wait()`，端口释放 | VERIFIED |
| Coordinator 独立进程启动 | `run_coordinator.py --config <json> --host 127.0.0.1 --port <free>` | VERIFIED |
| Coordinator `/health` | `coordinator_id=coordinator-web-1c`、`global_budget_id=budget-web-1c`、`health` 非空 | VERIFIED |
| Runtime Profile JSON 加载 | 第二个 `run_web.py` 通过 `WEB_RUNTIME_PROFILES` 读取文件；进程未退出即证明加载成功 | VERIFIED |
| Proof CLI 四变量加载 | `WEB_PROOF_CLI_{EXECUTABLE,CONFIG_DIR,STATE_DIR,SIGNER_PUBKEY_HEX}` | VERIFIED |
| Config / State 目录 | Config = fixture `config/`；State = scenario `proof-state/`（测试预创建） | VERIFIED |
| 第二个 Web 独立进程启动 | `GET /health` → ok，PID 与 Coordinator 不同，两端均存活 | VERIFIED |
| Agent 跨进程持久化 | 同一 Web SQLite 路径重启后 `GET /agents` 仍包含该 Agent UUID | VERIFIED |

- 端口通过 `socket.bind(("127.0.0.1", 0))` 申请后立即使用；存在极短的端口竞争窗口，未固定占用 8765。
- Coordinator 配置字段严格对应 `run_coordinator.py` 的读取逻辑：`coordinator_id`、`global_budget_id`、`global_quota_limit`、`coordinator_key_id`、`issuer_public_key_b64`、`coordinator_private_key_b64`、`database_path`、`gateways[]`、`allocation_authority`。
- Lease 由测试用临时 Issuer 私钥真实签发，绑定 `issuer_id`、`grant_id`、`lease_id`、`nonce`、`global_budget_id`、`quota_limit=5`、`issued_at/expires_at`（覆盖本次运行）、`coordinator_audience=coordinator-web-1c`、`allowed_gateway_ids=[gateway-web-1c]`、`subject_id`、`context_digest`、`allowed_tools`（真实 `LocalToolRegistry().schema_hash("invoice_review")`）。
- Execution Grant Template 的 9 个静态字段与 Lease 对齐；`parent_authorization_digest` / `parent_authorization_nonce` 为明确标注的测试材料。

---

## 5. 正向授权（真实 HTTP）

| 项目 | 观测值 | 状态 |
|---|---|---|
| Task 创建 | `POST /tasks` → 201，唯一 Task ID，`assigned_agent_id` 与 Profile `agent_id` 一致 | VERIFIED |
| Task 绑定 | `resource=resource-m12-runtime`、`requested_cost=1`、`arguments_digest=arguments_digest({"invoice_id":"INV-M12"})` | VERIFIED |
| HTTP | 200 | VERIFIED |
| Body `ok` | `true` | VERIFIED |
| Status | `EXECUTED` | VERIFIED |
| Operation ID | 等于 Task ID | VERIFIED |
| Tool name | `invoice_review` | VERIFIED |
| Tool result | `decision = APPROVED` | VERIFIED |
| Executor receipt | `signature_b64` 非空 | VERIFIED |
| Official CLI | 真实执行并返回 `VALID`（非 VALID 时 Gate 必然拒绝，无法到达 `EXECUTED`） | VERIFIED |
| Coordinator budget | `budget_meta.global_used_count = 1` | VERIFIED |
| Audit | `AUTHORIZE_TASK / EXECUTED`，`gate_decision=ALLOW` | VERIFIED |
| CLI 真实进程证据 | State Directory 中生成 `anchor.sqlite3`（只能由真实 CLI 创建） | VERIFIED |
| Audit 不含证明/密钥 | 不含 `o2_proof`、`r_auth_proof`、`b318_proof`、`proof_bundle`，也不含三份证明原文 | VERIFIED |

---

## 6. 密码学拒绝（真实独立进程）

构造：复制同一 Fixture Proof Bundle，仅将 `o2_public_inputs.approval_tag` 改为 `"01" + "00"*31`。该字段不属于 Runtime Gate 比较的四项 terminal binding，因此 Gate 必须放行，拒绝只能来自官方 CLI。

| 项目 | 期望 | 观测值 | 状态 |
|---|---|---|---|
| HTTP | 403 | 403 | VERIFIED |
| Error | `EXECUTION_DENIED` | `EXECUTION_DENIED` | VERIFIED |
| CLI 真实执行 | 是 | Audit reason 含 `PROOF_INVALID`（Gate 放行后由 CLI 语义拒绝） | VERIFIED |
| CLI Outcome | `PROOF_INVALID` | `PROOF_INVALID` | VERIFIED |
| Coordinator budget | 仍为 1 | 1 | VERIFIED |
| Executor dispatch | 不发生 | 403 + `DENIED` + 预算不变（独立进程内无法直接计数 dispatch，属间接证据） | REPORTED |
| Audit | `AUTHORIZE_TASK / DENIED` | `DENIED` | VERIFIED |
| Task | 不得为 `EXECUTED` | `GET /tasks/{id}` 状态 ≠ `EXECUTED` | VERIFIED |

拒绝来源区分：

- 不是 Runtime Gate 拒绝：篡改字段不在 Gate 的四项终态绑定内，`resource_edge_root_id` / `vk_set_id` 均未改变。
- 不是 `400 BAD_REQUEST`：HTTP 状态为 403，说明 wire 格式与请求结构合法。
- 不是 Coordinator 预算拒绝：错误码为 `EXECUTION_DENIED`，且预算未变化。
- 属于官方 CLI 的密码学拒绝：Audit reason 明确包含 `PROOF_INVALID`。

---

## 7. 回归测试

| 命令 | 数量 | 耗时 | 结果 |
|---|---|---|---|
| `python -m unittest tests.test_web_proof_cli tests.test_web_proof_verify tests.test_web_runtime_execution tests.test_web_task_authorize tests.test_web_gateway -v` | 109 | 30.977s | OK（0 失败，0 跳过） |
| `$env:P2_5_1_RUNTIME_HTTP_E2E="1"; python -m unittest tests.test_web_runtime_http_e2e -v` | 14 | 54.467s | OK（0 失败，0 跳过） |
| `python -m unittest tests.test_run_web_startup_config -v` | 16 | 0.837s | OK |
| `python -m unittest tests.test_run_web_deployment_smoke -v`（Opt-in=1） | 1 | 81.571s | OK（真实执行） |

本阶段未重复运行 `test_web_real_proof_cli_e2e`：新增的独立进程测试已真实构建官方 CLI 并使用同一 Runtime-aligned Fixture 完成正向与密码学拒绝验证（见第 4–6 节）。

回归输出中的服务器端 `ConnectionAbortedError` 与 `ResourceWarning` 日志来自既有对抗性用例的正常路径，测试结果均为 `ok`。

---

## 8. 局限性

- 本次是单机 loopback 部署测试，不是生产部署；无 TLS、无反向代理、无多节点。
- 所有密钥（Issuer / Coordinator / Gateway / Executor）均为进程内临时生成的测试密钥，脚本结束即丢弃，不代表生产密钥管理与轮换能力。
- Manifest 使用 Fixture Exporter 生成的既有测试签名配置；本阶段未重新签名 Manifest。
- `parent_authorization_digest` / `parent_authorization_nonce` 是测试材料，不代表真实 Parent 已签署 Delegation；未实现 Web Runtime 的 Parent→Child 密码学委托。
- `cryptographic_authorization_verified` 语义与 WEB-1A 保持一致：本阶段未增加 Delegation 签名验证。
- “未发生 Executor dispatch”在独立进程模型下以 403 / `DENIED` / 预算不变作为证据，未在 Web 进程内插桩计数。
- 端口选择使用“申请后释放再启动”的方式，存在极短竞争窗口。
- 临时目录仅由本测试的 `TemporaryDirectory` / `mkdtemp` 管理，未承诺独立 ACL 加固。

---

## 9. 最终判断

```text
DEPLOYMENT_SMOKE_PASSED
```

依据：真实独立 `run_coordinator.py` 进程、真实独立 `run_web.py` 进程、真实官方 Rust Proof CLI 子进程、有效三证明正向执行与篡改证明密码学拒绝均已完成实际测试并取得独立证据（HTTP 响应、Coordinator SQLite 预算、Web Audit、CLI State Directory）。

```text
WEB-1C-RUN-WEB-DEPLOYMENT-SMOKE-R1 = READY_FOR_INDEPENDENT_REVIEW
```

停止，不自动修复生产代码，不自动进入下一阶段。
