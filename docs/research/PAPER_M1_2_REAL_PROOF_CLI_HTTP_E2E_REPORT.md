# PAPER_M1_2_REAL_PROOF_CLI_HTTP_E2E_REPORT

任务：Real Rust Proof CLI HTTP E2E
Parent：`41b9990681ab75c1ba44ef58f15fd9c1514a743e`
状态：**BLOCKED_WITH_EXPLICIT_REASONS**

## 1. Phase 0 门禁（VERIFIED）

| 检查 | 结果 |
|---|---|
| HEAD | `41b9990681ab75c1ba44ef58f15fd9c1514a743e`，类型 `commit` |
| 远端 Parent 分支 | 同名 SHA |
| Publish Root | `84fbb342910015acfdc2d293c4f6b5e37a3995a2`，clean |
| 目标分支 / worktree | 创建前均不存在 |

worktree：`D:/Research/online-agent-budget-lab-paper-m1-2-real-proof-cli-http-e2e`

## 2. 真实 Rust Proof CLI 可用性（VERIFIED）

执行仓库既有真实 CLI E2E：

```powershell
$env:PYTHONPATH="$PWD/src;$PWD"
python tests/run_web_proof_e2e.py
```

实际输出：

```text
[RUN] cargo-metadata: cargo metadata --no-deps --format-version 1 --manifest-path .../p2_5_1_web_proof_adapter/Cargo.toml
[RUN] fixture-export: cargo test --manifest-path ... --test e2e_fixture_export -- --ignored --exact export_fixture_for_python_e2e
[RUN] cli-build: cargo build --manifest-path ... --bin p2-5-1-proof-verify-cli
E2E_PATH_1: HTTP 200 / VALID / default launcher / real Rust CLI
E2E_PATH_2: HTTP 400 / MALFORMED_REQUEST / non-canonical Fr
E2E_RESULT: PASS
```

结论：真实 CLI 可构建、可启动，能对既有三证明 fixture 返回 `VALID`，并能对非法 Fr 返回拒绝。`/proofs/verify` 路径已真实贯通 C1 + O2/R_auth/B318。

## 3. 阻塞点：既有真实证明无法通过 Runtime Gate（VERIFIED）

### 3.1 fixture 实际 public inputs

导出的 `request.json`（真实证明）：

| 字段 | 值 |
|---|---|
| `resource_edge_root_id` | `bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb` |
| `vk_set_id` | `vk-main-rauth17-v1` |
| `terminal_arguments_commit` | `3543cb3fc0466d765bc89909c87a310b3baec6c8ef2f29cf20dd1276d0876325` |
| `terminal_requested_cost` | `0x32`（50） |
| `terminal_exec_agent_commit` | `f4465668d43321e6b0860c7d794a526481e89788746e3873180481833f7e3c04` |
| `terminal_resource_commit` | `891304391cbc4cd29ec6e42f02cb64576b07af3ce0cb34dbf1d87d45ba6cba07` |

### 3.2 Runtime Gate 本地计算值

`RuntimeProofGate.enforce()` 用 Python 承诺重新计算并强比较：

```text
python agent-4      = 043c7e3f8381041873386e748897e88164524a797d0c86b0e62133d4685646f4
python resource-r1  = 07ba6cba457dd8f1db34cbe03caf076b5764cb022fe4c69ed24cbc1c39041389
python args (INV-100) = 570b95bf0c5d228a6a1267b191bf7ffefa44a9701f32404025f041240c99c522
```

三项均与 fixture 值不同；成本也不同（fixture=50，M1.1 Profile=1 可调，但前三项无法对齐）。

### 3.3 根因（源码证据）

- 真实证明的 terminal 字段由 Rust fixture witness 固定：
  - `experiments/p2_5_1_b3_3_1_auth_scope_chain/src/native.rs:828` `arguments_commit = hash_to_fr(DOMAIN_ID, "arguments-001")`
  - `:829` `requested_cost = 50`
  - exec agent 由 `terminal_agent_commit_native()` 取终端凭证 subject commit（`:501-503`）
  - 导出 fixture 的 `resource_commit` 为固定 witness 值（`:826`）
- Runtime 侧承诺由 Python 重新解释输入生成：
  - `src/online_budget/runtime_commitments.py:106-116`：`Agent`/`Resource` 使用 `sha256(domain || 0x00 || identifier) mod r`
  - `src/online_budget/agent_runtime.py`：`terminal_arguments_commit(arguments_digest(...))`
- Gate 在调用 verifier **之前**比较这四个字段，因此既有 fixture 必然被 Gate 拒绝，**真实 CLI 不会被调用**。

因此：
1. 无法在本阶段完成“HTTP 成功 + 真实 CLI 返回 VALID + Coordinator + Executor”的成功路径。
2. 也无法完成“真实 CLI 密码学拒绝经 Runtime 路径”的用例：Gate 会先拒绝，CLI 调用次数始终为 0。

## 4. 需要的唯一最小扩展（REQUIRES AUTHORIZATION）

要满足 M1.2 验收，必须生成一份 **terminal public inputs 与 Runtime 承诺一致**的真实证明。最小方案：

- 在 `experiments/p2_5_1_web_proof_adapter/tests/` 新增一个 `#[ignore]` fixture 导出测试（仅测试代码，不改生产密码学/Rust lib/电路）：
  1. 构造 R_auth witness，并令
     `task.arguments_commit = commit(our JSON arguments)`、
     `task.exec_agent_commit = commit(profile.subject_id)`、
     `task.resource_commit = commit(profile.resource_id)`、
     `task.requested_cost = profile.requested_cost`；
  2. 复用现有 `prove`/`Groth16` 接口重新生成 O2/R_auth/B318 证明；
  3. 复用现有 `default_config()` 导出 VK、Manifest、Root Record/Identity Binding 与 signer 公钥。
- 该扩展只新增测试 fixture 导出文件（可能 1 个 `tests/*.rs`），不修改电路、PI 布局、TrustAdapter、CLI wire protocol 或生产代码。

未获授权前不得实施，故当前状态为 **BLOCKED**。

## 5. 测试与回归

| 项目 | 结果 | 状态 |
|---|---|---|
| 真实 CLI 构建 | `cargo build --bin p2-5-1-proof-verify-cli` 成功（脚本内） | VERIFIED |
| 真实 CLI `/proofs/verify` VALID | `E2E_PATH_1` 通过 | VERIFIED |
| Runtime HTTP 成功路径 | 被 Gate 拦截，CLI 调用 0 | NOT_VERIFIED / BLOCKED |
| Runtime 真实 CLI 拒绝路径 | 无法到达 CLI | NOT_VERIFIED / BLOCKED |
| Root ID mismatch（Gate 层） | 既有 `tests/test_web_runtime_execution.py` 已覆盖（stub verifier），真实 CLI 调用为 0 | VERIFIED（组件级） |

本阶段未修改任何源码、测试或配置；未运行 `run-tests.ps1`（无代码变更）。

## 6. Git

- Parent：`41b9990681ab75c1ba44ef58f15fd9c1514a743e`
- 变更：仅本报告
- Publish Root 未变化

```text
PAPER_M1_2 = BLOCKED_WITH_EXPLICIT_REASONS
```

阻塞原因：既有真实证明的 terminal public inputs 与 Runtime 承诺实现不一致，成功路径与真实 CLI 拒绝路径均无法在“不新增 Rust fixture 生成器”的范围内完成。
