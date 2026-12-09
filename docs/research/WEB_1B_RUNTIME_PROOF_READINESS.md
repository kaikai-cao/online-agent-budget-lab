# WEB-1B — Runtime / Proof CLI Readiness Audit

任务：WEB-1B-RUNTIME-PROOF-READINESS-R1
Parent：`20f4882d3d060c0bffde2a835a5998f5d8ef1903`
Parent 的父提交：`68b79ff32d0edbeb18bd53df6bb25c09c3f2a5b5`
分支：`web-1b-runtime-proof-readiness-r1`
Worktree：`D:\Research\online-agent-budget-lab-web-1b-runtime-proof-readiness-r1`
Publish Root：`84fbb342910015acfdc2d293c4f6b5e37a3995a2`
状态：**READY_WITH_DEPLOYMENT_GAPS**

> 本阶段只做代码审计、运行仓库既有测试和撰写报告。未修改 `web/`、`src/online_budget/`、
> `experiments/` 中任何源码，未修改电路、PI 布局、Proof Gate、CLI Wire Protocol、
> Manifest Schema、VK Registry、Coordinator / Executor 实现；未生成长期密钥或正式部署配置；
> 未提交任何 Fixture、Manifest、State Database 或私钥。

---

## 1. 结论摘要

结论：`READY_WITH_DEPLOYMENT_GAPS`。

| 问题 | 结论 | 状态 |
|---|---|---|
| 1. 官方 Rust Proof CLI 能否在当前 Windows 环境构建和执行 | 可构建（25.63s），可执行并对真实三证明返回 `VALID` | VERIFIED |
| 2. O2 / R_auth / B3.18 三证明能否通过真实 CLI 验证 | 可以；真实 CLI 返回 `VALID`，篡改后返回 `PROOF_INVALID` | VERIFIED |
| 3. HTTP → Runtime → Gate → CLI → Coordinator → Executor 是否有可复现正向/拒绝路径 | 有；HTTP E2E 14/14 通过 | VERIFIED |
| 4. `run_web.py` 环境变量加载部署路径是否完整、可验证 | 加载逻辑完整，但只做了失败路径冒烟检查，完整独立进程部署未实测 | NOT_VERIFIED |
| 5. 独立本地 Web + Coordinator 服务还缺什么 | 见第 8 节 Deployment Gap 清单 | REPORTED |

关键判断：

- 真实证明链路在**测试进程内装配**的完整栈上已经打通，包括正向 `EXECUTED`、密码学拒绝
  `PROOF_INVALID`、Root mismatch、过期 Publisher Key、回滚配置、陈旧 Root 记录、伪造终端
  绑定、伪造 VK Set、三组重放用例。
- 该结果**不能**直接等同于 `run_web.py + WEB_RUNTIME_PROFILES + 四个 WEB_PROOF_CLI_*`
  的独立进程部署已实测。当前仓库没有 `run_web.py` 启动集成测试，E2E 测试自行创建
  `WebGatewayServer`、`CoordinatorHTTPServer`、`RuntimeProfile`、`ProofCliRunner` 与
  `TrustedToolExecutor`。
- 未发现需要本阶段修复的生产代码缺陷；发现的都是“部署路径未实测”的覆盖缺口。

---

## 2. Git 与环境

| 项目 | 值 |
|---|---|
| Repository（公共 Git 工作目录） | `D:\Research\_publish\online-agent-budget-lab` |
| Parent SHA | `20f4882d3d060c0bffde2a835a5998f5d8ef1903` |
| Parent 的父提交 | `68b79ff32d0edbeb18bd53df6bb25c09c3f2a5b5` |
| Parent 提交信息 | `fix(web): align dashboard delegation and task tables` |
| Publish Root | `84fbb342910015acfdc2d293c4f6b5e37a3995a2`（对象存在，未被修改） |
| 目标分支 | `web-1b-runtime-proof-readiness-r1`（创建前本地/远端均不存在） |
| Worktree | `D:\Research\online-agent-budget-lab-web-1b-runtime-proof-readiness-r1` |
| Worktree HEAD | `20f4882d3d060c0bffde2a835a5998f5d8ef1903`（与固定 Parent 一致） |
| Worktree 状态 | clean（交付前仅新增本报告） |
| Python | 3.14.7 |
| Cargo | 1.98.1 (797e8a9bc 2026-08-05) |
| rustc | 1.98.1 (48a229cea 2026-09-01) |
| Rust Target | `x86_64-pc-windows-gnu` |
| OS | Windows（PowerShell 7） |
| Cargo Target Directory | `%TEMP%\web-1b-cargo-target-<guid>`（临时目录，未污染 Worktree） |

Phase 0 门禁结果：Parent 存在且父提交正确；Publish Root 对象存在；目标分支本地与远端均
不存在；目标 Worktree 路径创建前不存在；源仓库 `git status --short` 为空；未清理任何历史
dirty/untracked 文件；未触碰任何历史 Worktree（仅 List，未改动）。

---

## 3. Runtime Profile 字段表

### 3.1 Schema 实际字段数（纠正任务文字）

任务文字称“24 个字段”，但当前源码
`web/runtime_execution.py` 的 `_PROFILE_KEYS` 实际是 **22 个字段**，任务正文逐项列出的
字段清单本身也是 22 项。本报告以源码为准，不因文字计数错误扩展 Schema。

`RuntimeProfile.from_dict()` 使用 `set(value) != _PROFILE_KEYS` 做**严格等值**校验：
缺字段、多字段均抛 `RuntimeProfileError`。

### 3.2 字段明细

| 字段 | 来源 | 验证规则 | 依赖对象 | 已有可复用 Fixture |
|---|---|---|---|---|
| `agent_id` | Web Agent ID（`POST /agents` 生成的 UUID） | 非空字符串；作为 profiles 字典键，重复即拒绝 | Web Agent 记录 | 是（HTTP E2E 通过 HTTP 创建） |
| `subject_id` | 部署配置（Runtime 主体身份） | 非空；必须等于 Lease `subject_id` | Online Lease Grant | 是（`agent-m12-runtime`） |
| `executor_id` | 部署配置（本地 Executor 身份） | 非空字符串 | TrustedToolExecutor | 是（`executor-m12-http`） |
| `root_id` | 可信 Root ID | 非空 + `uuid.UUID()` 可解析；同时作为分配与 Gate 的可信 Root | Root Record / Anchor Store | 是（`bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb`） |
| `scope_id` | 可信资源 Scope ID | 非空字符串 | Allocation Authority（E2E 内构造） | 是（`scope-m12-http`） |
| `resource_id` | 可信资源 ID | 非空；必须等于 Task `resource` | Gate / Executor 资源绑定 | 是（`resource-m12-runtime`） |
| `vk_set_id` | 部署配置 | 非空；必须等于 Proof Bundle 的 `vk_set_id`，且必须在 CLI Manifest 的 `vk_sets` 中存在 | CLI Trusted Config Manifest | 是（`vk-main-rauth17-v1`） |
| `requested_cost` | 部署配置 | 正整数；必须等于 Task `requested_cost` | Gate / Allocation Admission | 是（`1`） |
| `allowed_tools` | 服务端部署策略 | 非空字符串列表；必须是 Lease `allowed_tools` 子集；Task `op` 必须在此列表内 | Online Lease Grant / Tool Registry | 是（`["invoice_review"]`） |
| `coordinator_url` | 部署配置 | 非空字符串（HTTP 客户端不校验 scheme） | OnlineBudgetClient | 是（E2E 分配 loopback 端口） |
| `coordinator_id` | 部署配置 | 非空；必须等于 Lease `coordinator_audience` | Coordinator | 是 |
| `coordinator_key_id` | 部署配置 | 非空；与公钥一起作为可信键表项 | Coordinator 响应的签名 key id | 是 |
| `global_budget_id` | 部署配置 | 非空；必须与 Lease `global_budget_id` 语义一致（由 Coordinator 校验） | Coordinator | 是 |
| `gateway_id` | 部署配置 | 非空；必须在 Lease `allowed_gateway_ids` 中 | Online Lease Grant / Coordinator Gateway 注册表 | 是 |
| `gateway_private_key_hex` | 部署密钥 | 64 位小写 hex，可构造 Ed25519 私钥 | Coordinator 已注册的 Gateway 公钥 | 是（测试内 `Ed25519PrivateKey.generate()`） |
| `coordinator_public_key_hex` | 部署密钥 | 64 位小写 hex，可构造 Ed25519 公钥 | Coordinator 签名验证 | 是（E2E 内生成） |
| `issuer_public_key_hex` | 部署密钥 | 64 位小写 hex；必须与 `issuer_private_key_hex` 匹配 | Lease / Execution Grant 签名验证 | 是（E2E 内生成） |
| `issuer_private_key_hex` | 部署密钥 | 64 位小写 hex；公钥必须匹配 | Lease / Execution Grant 签发 | 是（E2E 内生成） |
| `executor_private_key_hex` | 部署密钥 | 64 位小写 hex | Executor Receipt 签名 | 是（E2E 内生成） |
| `lease_grant` | 部署配置（已签名对象） | `OnlineLeaseGrant.from_dict()` + `validate_online_grant()`；签名由 Adapter 用 `issuer_public_key` 复验 | 签发方（Issuer） | 是（`issue_online_lease_grant`） |
| `execution_grant` | 部署配置（模板，不含签名） | 字段集合必须恰为 `_TEMPLATE_STATIC_FIELDS`（9 项）；`issuer_id`/`grant_id`/`context_digest`/`quota_limit`/`nonce` 必须等于 Lease；有效期必须落在 Lease 窗口内；`parent_authorization_digest` 为 64 位 hex，`parent_authorization_nonce` 非空 | Online Lease Grant + Issuer 私钥 | 是（E2E `_bootstrap` 内构造） |
| `database_dir` | 部署配置 | 相对路径按 profiles 文件所在目录解析；首次执行时 `mkdir(parents=True, exist_ok=True)` | Gateway receipt cache / Executor store | 是（每个场景独立临时目录） |

说明：`gateway_private_key_hex`、`coordinator_public_key_hex`、`issuer_*`、`executor_private_key_hex`
不是“相同测试字符串”，必须由真实 Ed25519 密钥生成；E2E 在测试进程内即时生成，仅存在于临时
目录与内存，不会写入 Git 或日志。

### 3.3 交叉约束核查

| # | 约束 | 源码位置 | 结论 |
|---|---|---|---|
| 1 | Lease `subject_id` == Profile `subject_id` | `RuntimeProfile.from_dict` | VERIFIED |
| 2 | Lease `coordinator_audience` == Profile `coordinator_id` | 同上 | VERIFIED |
| 3 | Profile `gateway_id` ∈ Lease `allowed_gateway_ids` | 同上 | VERIFIED |
| 4 | Profile `allowed_tools` ⊆ Lease 工具集合 | 同上 | VERIFIED |
| 5 | `issuer_private_key_hex` 与 `issuer_public_key_hex` 匹配 | `_validate_execution_grant_template` | VERIFIED |
| 6 | `root_id` 是有效 UUID | `from_dict` | VERIFIED |
| 7 | Execution Grant 模板的 issuer / grant / context digest / 有效期 / quota / nonce 与 Lease 一致 | `_validate_execution_grant_template` | VERIFIED |
| 8 | `parent_authorization_digest` / `parent_authorization_nonce` 语义 | 模板仅做格式校验；签发时原样写入 Execution Grant，由 Adapter / Executor 用 Issuer 公钥验签 | REPORTED：Web 路径不校验其与真实父授权记录的密码学绑定，仅作为已签名字段传递 |
| 9 | Coordinator 信任的 Gateway 公钥与 Profile Gateway 私钥对应 | E2E 用同一 `gateway_key` 构造 Coordinator `gateways={GATEWAY_ID: key.public_key()}` | VERIFIED（测试装配内） |
| 10 | Coordinator ID / Key ID / 公钥绑定 | `OnlineBudgetClient(trusted_coordinator_keys={key_id: pubkey})` + Coordinator 签名 | VERIFIED（测试装配内） |
| 11 | Gate 的 Root / Resource / Cost / VK Set 与 Proof Bundle 可信配置一致 | `RuntimeProofGate` + `RuntimeExecutionService.execute` | VERIFIED |

`RuntimeExecutionService.execute()` 在进入密码学验证前依次校验：`assigned_agent_id` 有 Profile、
`op` ∈ `allowed_tools`、`resource` 匹配、`requested_cost` 匹配；不匹配分别抛
`RuntimeProfileError`，HTTP 层映射为 `409 RUNTIME_PROFILE_REJECTED` 并写 `DENIED` 审计。

---

## 4. Tool Registry 核查

| 项目 | 内容 |
|---|---|
| 实现位置 | `src/online_budget/executor.py::LocalToolRegistry` |
| 可执行工具 | 仅 `invoice_review`（封闭注册表，无其他工具） |
| 注册 Schema | `{"type":"object","additionalProperties":false,"required":["invoice_id"],"properties":{"invoice_id":{"type":"string","minLength":1}}}` |
| Schema hash | `sha256:982212cff93e50062217a988ca673ccb08193b5078e8f0b284210acc46bed613`（本次实测计算） |
| 工具限制方式 | Lease `allowed_tools[].schema_hash` + Profile `allowed_tools` + `TrustedToolExecutor` 校验 `schema_hash` 未漂移 |
| 参数绑定 | HTTP Task 的 `arguments_digest` = `arguments_digest(arguments)`；Gate 用 `terminal_arguments_commit(arguments_digest)` 与 R_auth PI 第 14 位强比较 |
| 既有正向 E2E 复用 | 是；`invoice_review` + `{"invoice_id":"INV-M12"}` 已真实 Dispatch 并返回 `APPROVED` |

未创建新工具，未修改 schema。

---

## 5. Proof CLI 部署说明

### 5.1 构建目标

| 项目 | 值 |
|---|---|
| Cargo Package | `p2-5-1-web-proof-adapter` |
| 官方 Binary | `p2-5-1-proof-verify-cli` |
| 构建命令 | `cargo build --manifest-path experiments/p2_5_1_web_proof_adapter/Cargo.toml --bin p2-5-1-proof-verify-cli` |
| 构建结果 | 成功，`Finished dev profile ... in 25.63s` |
| Binary 路径 | `<CARGO_TARGET_DIR>\debug\p2-5-1-proof-verify-cli.exe` |
| Binary 大小 | 55,707,207 字节（debug，含 debuginfo） |
| 外部文件依赖 | 除仓库内 Rust 源码与 `Cargo.lock` 外无额外外部文件；运行时依赖 `--config-dir` 与 `--state-dir` |
| Rust Target | `x86_64-pc-windows-gnu` |

`Cargo.toml` 还定义了 `p2-5-1-root-projection-cli`，本任务不涉及。

### 5.2 Web Gateway 启动配置（四个环境变量）

| 变量 | 必须 | 校验 |
|---|---|---|
| `WEB_PROOF_CLI_EXECUTABLE` | 是 | 绝对路径且必须是已存在文件 |
| `WEB_PROOF_CLI_CONFIG_DIR` | 是 | 绝对路径且必须是已存在目录 |
| `WEB_PROOF_CLI_STATE_DIR` | 是 | 绝对路径且必须是已存在目录（不会自动创建） |
| `WEB_PROOF_CLI_SIGNER_PUBKEY_HEX` | 是 | 64 位小写十六进制 |

`load_proof_runner_from_env()` 实际行为：

1. 四个变量任一为空/缺失 → 返回 `None`（视为未配置）；
2. 四个都存在但任一不合法（相对路径、文件/目录不存在、Signer 非 64 位小写 hex）→
   `ProofCliConfigError` 被捕获后返回 `None`；
3. 四个都存在且合法 → 返回一个不可变 `ProofCliRunner`。

注意：无配置与配置错误都表现为 `None`，调用方只能看到“未就绪”，无法区分具体原因。

`run_web.py` 启动行为：

- `WEB_GATEWAY_TOKEN` 缺失 → stderr 提示，返回码 2（本次冒烟：`EXIT=2`）。
- 配置了 `WEB_RUNTIME_PROFILES` 但 Proof Runner 为 `None` →
  `WEB_RUNTIME_PROFILES requires the official proof CLI configuration`，返回码 2（源码级 VERIFIED）。
- 未配置 Profiles 且未配置 Proof CLI → 启动 Gateway，但 `/proofs/verify` 返回
  `500 PROOF_RUNTIME_FAILURE`，`/tasks/{id}/authorize` 返回 `501 NOT_IMPLEMENTED`。
  本次冒烟：进程启动 3 秒后仍存活（loopback + 临时 DB），随后强制终止。
- Profiles 文件不存在 → 返回码 2（本次冒烟：`EXIT=2`）。

Rust CLI 内部环境变量：

| 变量 | 设置者 | 用途 |
|---|---|---|
| `P2_5_1_MANIFEST_SIGNER_PUBKEY_HEX` | `ProofCliRunner._environment()` 每个请求注入 | Manifest Ed25519 验签 pin |
| `P2_5_1_REQUEST_ID` | 同上 | 响应与调用方关联 |

这两个变量**不需要**由 Web 使用者长期配置；它们由 Adapter 从 `ProofCliConfig` 派生。

### 5.3 Trusted Config Manifest

- Envelope：`manifest.json` = `{"payload_b64": ..., "signature_b64": ...}`，`deny_unknown_fields`。
- 签名：Ed25519，签名对象是 `payload_b64` **严格 Base64 解码后的原始 payload 字节**，先验签后解析 JSON。
- Trust Anchor：`P2_5_1_MANIFEST_SIGNER_PUBKEY_HEX` 由部署固定，Manifest 不能声明/轮换自己的信任键。
- Payload schema：`schema_version`（必须为 1）、`config_generation`、`files[]`、`vk_sets[]`、
  `root_records[]`、`identity_bindings[]`、`publisher_keys[]`。
- `files[]`：唯一 `path`（禁止绝对路径、`\`、`:`、`..`、空段）；`sha256` 64 位小写 hex；
  `size` canonical u64 十进制；单文件 ≤ 16 MiB，总大小 ≤ 64 MiB；路径逐段拒绝 symlink/junction。
- `vk_sets[]`：每个 set 绑定 `o2_vk_file` / `r_auth_vk_file` / `b318_vk_file`，三份 VK 必须是
  Manifest 已声明文件；VK 采用 Arkworks canonical compressed 解码，拒绝尾随字节与非规范重序列化。
- `root_records[]`：Root ID、`resource_edge_root_le`、`allocation_state_commit_le`、
  `mapping_version`、`map_epoch`、`ledger_state_version`、`publisher_commitment_le`、
  `publisher_key_id`、`root_commitment_le`、64 字节 Ed25519 `signature`。
- `identity_bindings[]`：每个 Root 恰好一条绑定，Root 与绑定集合互为子集（多/少均拒绝）。
- `publisher_keys[]`：`id`、`publisher_commitment_le`、32 字节公钥、`status`（active/revoked）、
  `valid_from` / `valid_until` canonical u64。
- Manifest Fingerprint：对**整个 `manifest.json` 文件字节**做 SHA-256（含签名）；
  与 `config_generation` 一起写入 Anchor Store，后续打开时强绑定。

实际 Fixture 目录结构（由 `export_runtime_aligned_fixture` 实测生成）：

```text
<fixture_root>/
├── request.json                      # 三证明 wire request（真实证明 + PI）
├── runtime_bindings.json             # Runtime canonical BE 终端承诺
├── signer_public_key_hex.txt         # 测试用 Manifest 签名公钥
├── config/                           # 基线可信配置
│   ├── manifest.json
│   └── vk/
│       ├── o2.bin
│       ├── r_auth.bin
│       └── b318.bin
├── config_expired_publisher_key/     # S1.1 攻击变体（publisher valid_until=1）
│   ├── manifest.json
│   └── vk/{o2,r_auth,b318}.bin
└── config_stale_map_epoch/           # S1.1 攻击变体（map_epoch - 1）
    ├── manifest.json
    └── vk/{o2,r_auth,b318}.bin
```

### 5.4 Proof State Directory

| 项目 | 结论 |
|---|---|
| 是否需要预先创建 | 是；`ProofCliConfig` 要求绝对路径且目录已存在；CLI 启动时不会创建它 |
| `anchor.sqlite3` 何时创建 | 每次 CLI 进程启动、配置验签通过后，`SqliteAnchorStore::open_for_manifest()` 打开/初始化 |
| Fingerprint / Generation 绑定 | 空库首次绑定；已有库 fingerprint 不同 → `ConfigBindingMismatch`；generation 不同 → `ConfigGenerationMismatch`；均表现为非零退出 |
| 不同 Manifest/版本隔离 | 一个 State Directory 只服务一个 Manifest fingerprint + generation；切换配置必须换目录 |
| 多 Runtime 测试 | 必须每场景独立 State Directory；HTTP E2E 每个场景各自 `state/` |

`anchor.sqlite3`、真实密钥与运行时状态文件均未提交。

### 5.5 Proof Bundle Wire Protocol

HTTP `/tasks/{id}/authorize` 的 `proof_bundle` 必填且仅允许 9 个顶层字段：

```text
authorization_request_id, o2_proof, r_auth_proof, b318_proof,
o2_public_inputs, r_auth_public_inputs, b318_public_inputs,
vk_set_id, resource_edge_root_id
```

| 集合 | 字段 |
|---|---|
| O2 Public Inputs（5） | `approval_tag`, `request_commit`, `policy_version`(u64), `op_digest`, `nullifier` |
| R_auth Public Inputs（17） | `root_authorization_commit`, `terminal_credential_commitment`, `root_task_commit`, `subtask_commit`, `assignment_commit`, `task_commit`, `parent_agent_commit`, `o2_request_commit`, `o2_policy_version`(u64), `o2_op_digest`, `allocation_state_commit`, `o2_edge_binding_commit`, `resource_edge_root_commit`, `terminal_arguments_commit`, `terminal_requested_cost`, `terminal_exec_agent_commit`, `terminal_resource_commit` |
| B3.18 Public Inputs（3） | `expected_allocation_state_commit`, `expected_o2_request_commit`, `expected_o2_edge_binding_commit` |

编码要求：

- Fr：64 位小写十六进制，canonical **little-endian**（Adapter wire codec）；Python Runtime 承诺为
  canonical big-endian，Gate 仅做比较归一化，不修改发给 CLI 的 payload。
- u64：canonical 十进制字符串 `^(0|[1-9][0-9]*)$`，最多 20 位，范围 `0..=u64::MAX`。
- Proof：标准 Base64，非空，解码后不得为空。
- CLI 输入/输出上限：stdin 8 MiB，stdout 1 MiB；总超时 30 秒；协议版本 `"1"`。
- 语义结果：`VALID` / `PROOF_INVALID` / `ROOT_UNTRUSTED` / `WIRE_ERROR` / `UNKNOWN_VK_SET`；
  进程失败（配置、启动、序列化）为非零退出且 stdout 为空。

未修改 Wire Protocol，也未手工构造伪造 Proof Bundle。

---

## 6. E2E 测试结果

环境：Worktree 内执行；`PYTHONPATH=<worktree>\src;<worktree>`；
`CARGO_TARGET_DIR=%TEMP%\web-1b-cargo-target-48139449667f407586cb139b39df574d`；
所有数据库、密钥、Fixture、State 均在临时目录。

### 6.1 真实 CLI + Fixture E2E

命令：

```powershell
$env:P2_5_1_RUNTIME_FIXTURE_E2E = "1"
python -m unittest tests.test_web_real_proof_cli_e2e -v
```

结果：**8 tests, OK, 104.591s**（VERIFIED）。

覆盖：Fixture 导出（含覆盖保护）、三证明非空、Runtime 终端承诺逐字节一致、
wire canonical LE 与 Runtime BE 同值反序、Root/VK Set 与可信配置一致、
官方 CLI 返回 `VALID`、Gate 接受真实 bundle 且 CLI 收到原始 payload。

### 6.2 完整 Runtime HTTP E2E

命令：

```powershell
$env:P2_5_1_RUNTIME_HTTP_E2E = "1"
python -m unittest tests.test_web_runtime_http_e2e -v
```

结果：**14 tests, OK, 55.822s**（VERIFIED）。

| 用例 | 关键断言 | 状态 |
|---|---|---|
| `test_authorized_http_request_executes_real_tool` | 200 / `EXECUTED` / CLI 1 次 `VALID` / 预算 1 / dispatch 1 / 审计 `EXECUTED` 且无 Proof 字节 | VERIFIED |
| `test_cryptographic_rejection_reaches_cli_without_budget` | CLI 1 次 `PROOF_INVALID` / 403 `EXECUTION_DENIED` / 预算 0 / 无 dispatch / 审计 `DENIED` | VERIFIED |
| `test_root_mismatch_is_rejected_before_cli` | Gate 先拒绝 / CLI 0 次 / 预算 0 / 审计 `DENIED` | VERIFIED |
| `test_expired_publisher_key_is_rejected_by_real_trust_adapter` | CLI `ROOT_UNTRUSTED` / 403 / 预算 0 / 无 dispatch | VERIFIED |
| `test_rolled_back_config_is_rejected_by_anchor_config_binding` | CLI 进程非零退出（ConfigBindingMismatch）/ 403 / 预算不增 | VERIFIED |
| `test_stale_root_record_is_rejected_by_freshness_anchor` | 第二次 `ROOT_UNTRUSTED` / 预算不增 / 无 dispatch | VERIFIED |
| `test_forged_agent_commit_is_rejected_before_cli` | CLI 0 次 / 403 / 审计 `DENIED` | VERIFIED |
| `test_arguments_digest_mismatch_is_rejected_before_runtime` | 400 `BAD_REQUEST` / CLI 0 次 / 审计 `DENIED` | VERIFIED |
| `test_task_cost_mismatch_is_rejected_by_runtime_profile` | 409 `RUNTIME_PROFILE_REJECTED` / CLI 0 次 | VERIFIED |
| `test_task_resource_mismatch_is_rejected_by_runtime_profile` | 409 `RUNTIME_PROFILE_REJECTED` / CLI 0 次 | VERIFIED |
| `test_forged_vk_set_is_rejected_before_cli` | 403 / CLI 0 次 / 审计 `DENIED` | VERIFIED |
| `test_replay_with_same_idempotency_key_does_not_double_execute` | 两次 200 / 预算 1 / dispatch 1 / 审计 2 条均 `EXECUTED` | VERIFIED |
| `test_replay_with_different_idempotency_keys_does_not_double_execute` | 同上 | VERIFIED |
| `test_concurrent_replay_does_not_duplicate_side_effects` | 并发两次 / 预算 1 / dispatch 1 | VERIFIED |

说明：运行期间 Python 3.14 输出了若干 `ResourceWarning: unclosed database`（测试清理顺序导致），
以及畸形请求用例产生的 `ConnectionAbortedError`/`Bad request version` 服务器日志；两者均不影响
测试结果（`OK`）。这两类输出不是失败，但建议后续测试清理阶段处理。

### 6.3 基础回归

命令：

```powershell
python -m unittest tests.test_web_proof_cli tests.test_web_proof_verify `
  tests.test_web_runtime_execution tests.test_web_task_authorize tests.test_web_gateway -v
```

结果：**109 tests, OK, 30.826s**（VERIFIED）。

包含：Proof CLI 协议/超时/超限/环境白名单、`/proofs/verify` 契约、Profile 严格校验与失败闭合、
Gate wire 边界、Task 授权契约、Web Gateway SQLite/幂等/审计/Dashboard 契约。

### 6.4 `run_web.py` 启动冒烟（补充，非仓库既有测试）

| 检查 | 结果 | 状态 |
|---|---|---|
| 缺 `WEB_GATEWAY_TOKEN` | 返回码 2，stderr 明确提示 | VERIFIED |
| `WEB_RUNTIME_PROFILES` 指向不存在文件 | 返回码 2，`Runtime Profile configuration is invalid` | VERIFIED |
| Profiles/Proof CLI 均未配置 | 进程启动并存活（loopback + 临时 DB），随后强制终止 | VERIFIED（仅启动，不验证业务） |
| Profiles 已配置 + Proof CLI 缺失 | 源码检查：返回码 2 | REPORTED（未构造有效 Profile 文件实测） |

以上均在临时目录、随机端口、临时 Token 下完成，未使用仓库默认数据库，未配置 Runtime Profile
或 Proof CLI，未启动正式 Gateway。

---

## 7. 旧报告与新测试的证据关系

旧报告：`docs/research/PAPER_M1_2_REAL_PROOF_CLI_HTTP_E2E_REPORT.md`，状态
`BLOCKED_WITH_EXPLICIT_REASONS`。其阻塞原因（VERIFIED，已由 F1 报告记录）：

- 既有真实证明的四个 terminal public inputs 由 Rust witness 固定（`arguments-001`、cost=50 等），
  与 Python Runtime 用 Profile 重新计算的承诺不一致；
- `RuntimeProofGate.enforce()` 在调用 verifier **之前**强比较这四个字段，因此真实 CLI 永远
  不会被调用，正向路径与真实 CLI 拒绝路径都无法完成。

新证据：

| 旧缺口 | 新实现 | 本次实测 |
|---|---|---|
| terminal PI 与 Runtime 不一致 | `runtime_aligned_fixture_export.rs` 复用既有电路重新证明，只替换四项终端绑定，并导出与本 fixture 同源的签名配置 | VERIFIED：`test_runtime_terminal_bindings_match_byte_for_byte` |
| wire little-endian 与 Runtime big-endian | M1.2-A 的 Gate 比较归一化 | VERIFIED：`test_wire_fields_encode_the_same_field_values` |
| 无法到达真实 CLI | F1 fixture + M1.2-B HTTP E2E | VERIFIED：CLI 返回 `VALID` / `PROOF_INVALID` |
| 完整 HTTP 业务闭环 | `tests/test_web_runtime_http_e2e.py` | VERIFIED：14/14 |

仍然存在的缺口（不能因 Harness 成功而宣称解决）：

- HTTP E2E 在**同一 Python 测试进程**内构造 Gateway/Coordinator/Runtime/CLI/Executor；
  `run_web.py` 独立进程 + `WEB_RUNTIME_PROFILES` + 四个 `WEB_PROOF_CLI_*` 的部署路径
  从未被端到端实测。
- `run_web.py` 没有启动集成测试（仓库内无 `run_web` 相关测试引用）。
- 真实部署所需的密钥生成、信任注册、Manifest 签名、Coordinator 持久化位置等仍待下一阶段。

---

## 8. Deployment Gap 清单与矩阵

### 8.1 差距矩阵

| 项目 | 已有实现 | 已有自动化测试 | 本次真实 E2E 验证 | 独立进程部署验证 | 后续动作 |
|---|---|---|---|---|---|
| Runtime Profile Loader | `load_runtime_profiles` | 是（文件缺失/坏 JSON/非法 UUID/重复 agent/非法 Lease） | 是（Profile 直接构造，非文件加载） | 否 | 增加 `run_web.py` 启动集成测试 |
| Proof CLI Loader | `load_proof_runner_from_env` | 部分（仅合法 env 与非法 signer 两项） | 是（直接构造 Runner） | 否 | 补齐 4 变量的组合/缺失/非法路径测试 |
| Signed Manifest | `config.rs::load_trusted_config` | 是（Rust 单元/集成测试） | 是（真实 CLI 验签） | 否（未通过 env 配置加载） | 部署时生成临时签名 Manifest |
| VK Registry | `TrustedVkRegistry` + Manifest `vk_sets` | 是 | 是 | 否 | 无代码改动，部署配置提供 |
| Root Trust | Root Record + Identity Binding + Anchor Store | 是 | 是（含回滚/陈旧记录攻击） | 否 | 无代码改动 |
| Coordinator | `OnlineBudgetCoordinator` + `CoordinatorHTTPServer` | 是 | 是（真实 loopback HTTP） | 否（测试进程内启动） | 明确独立启动方式/DB 位置/Gateway 注册 |
| Gateway Key Trust | Coordinator `gateways` 映射 + Client 固定 Coordinator 公钥 | 是 | 是 | 否 | 部署时生成并注册三对密钥 |
| Executor | `TrustedToolExecutor` + `LocalToolRegistry` | 是 | 是（真实 dispatch） | 否 | 无代码改动 |
| Web HTTP Authorization | `POST /tasks/{id}/authorize` | 是 | 是 | 否 | `run_web.py` 环境变量装配实测 |
| Audit | Web SQLite 审计 | 是 | 是（`EXECUTED` / `DENIED`） | 否 | 检查独立进程 DB 路径与保留策略 |

### 8.2 独立部署仍缺的配置与步骤（本阶段不生成）

1. **密钥**：Gateway 私钥、Coordinator 密钥对、Issuer 密钥对、Executor 私钥、Manifest 签名密钥。
   需要一次性生成并登记信任关系；私钥只进入受控环境变量/文件，绝不进入 Git。
2. **Lease**：由 Issuer 签发的 Online Lease Grant v4（`subject_id`、`coordinator_audience`、
   `allowed_gateway_ids`、`allowed_tools`、`quota_limit`、有效期、`context_digest`）。
3. **Execution Grant 模板**：9 个静态字段，必须与 Lease 对齐；`parent_authorization_*` 的
   生产来源尚未定义（见 3.3 第 8 项）。
4. **可信 Proof 配置**：Manifest 签名密钥 + `config/manifest.json` + `config/vk/{o2,r_auth,b318}.bin`；
   可由现有 fixture 导出器在临时目录生成，但正式部署需独立生成流程。
5. **Runtime Profiles 文件**：`WEB_RUNTIME_PROFILES` 指向的 JSON 列表，`agent_id` 必须绑定到
   真实 Web Agent UUID（需先 `POST /agents`）。
6. **Proof CLI 四变量**：Executable 绝对路径、Config Dir、State Dir、Signer 公钥 hex。
7. **Coordinator 启动**：`run_coordinator.py` 或等价方式对外提供 loopback HTTP；确定 SQLite
   路径、全局预算、Allocation Authority、Gateway 注册表。
8. **Web Gateway 启动**：`WEB_GATEWAY_TOKEN`、`WEB_DB_PATH`、`WEB_RUNTIME_PROFILES`、四个
   `WEB_PROOF_CLI_*`，且只绑定 loopback。
9. **一致性约束**：Web Task 的 `op` / `resource` / `requested_cost` / `arguments` 必须与
   Runtime Profile 和真实证明的终端 PI 完全一致。

---

## 9. 下一阶段建议（只建议，不执行）

建议的最小后续任务包：

**WEB-1C-RUN-WEB-DEPLOYMENT-SMOKE-R1 — `run_web.py` 独立进程部署实测**

目标：在不修改生产密码学逻辑的前提下，使用独立临时目录、临时密钥和本地 Coordinator，把
M1.2-B 已验证的成功路径迁移为一个通过 `run_web.py` 环境变量启动的独立进程测试。

建议范围：

1. 新增 `tests/test_run_web_deployment_smoke.py`（opt-in，例如
   `P2_5_1_RUN_WEB_DEPLOYMENT_SMOKE=1`）：
   - 用现有 fixture 导出器生成临时 Manifest/VK；
   - 在临时目录生成临时密钥并签发 Lease；
   - 启动本地 Coordinator 与 `run_web.py` 子进程；
   - 通过 HTTP 完成 `POST /agents`、`POST /tasks`、`POST /tasks/{id}/authorize` 正向路径；
   - 断言 200 / `VALID` / 预算扣除 / dispatch / `EXECUTED` 审计。
2. 新增 `tests/test_run_web_startup_config.py`（非 opt-in）：
   - 覆盖 `WEB_RUNTIME_PROFILES` 缺失/非法/合法文件；
   - 覆盖四个 `WEB_PROOF_CLI_*` 的缺失、相对路径、目录不存在、非法 signer；
   - 覆盖“Profiles 已配置但 Runner 缺失 → 启动失败退出码 2”。
3. 可能需要的生产改动（须单独审批）：
   - 若要在子进程中安全注入临时密钥与 Profile，可能需要 `run_web.py` 支持从文件读取
     Profile（现状已支持）与更明确的错误信息区分（Runner 未配置 vs 配置非法）。
   - 预计不需要修改 `web/server.py`、`web/runtime_execution.py`、Rust CLI、电路或协议。

验收标准：独立进程正向路径成功；所有启动失败路径返回码与错误信息准确；不产生长期密钥或
持久化部署配置；回归测试全部通过。

状态：`REQUIRES_NEXT_TASK_APPROVAL`。

---

## 10. 严格边界声明

本阶段未执行以下禁止项：修改 `web/` 生产代码、修改 `src/online_budget/`、修改 `experiments/`
Rust 源码、修改 Groth16 电路与 PI 布局、修改 Runtime Proof Gate、修改 CLI Wire Protocol、
修改 Manifest Schema、修改 VK Registry、修改 Coordinator / Executor 生产实现、生成长期密钥或
正式 Deployment Profile、创建 `.env`、连接远程 Coordinator、启动正式 Web Gateway、提交私钥 /
Fixture / Manifest / State Database、修改旧 M1.2 报告。

未发现需要本阶段修复的生产代码缺陷；所有未验证项均按 `NOT_VERIFIED` / `REPORTED` 标注，
未把跳过的测试报告为通过。

```text
WEB-1B-RUNTIME-PROOF-READINESS-R1 = READY_FOR_INDEPENDENT_REVIEW
```
