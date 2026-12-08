# PAPER-M1.2-F1 — Runtime-Aligned Real Proof Fixtures

任务：Runtime-Aligned Real Proof Fixtures（授权：`APPROVED — TEST-ONLY FIXTURE GENERATOR`）
Parent：`03539254ddac86b7cf4824768048ddb9278cdcda`
Publish Root：`84fbb342910015acfdc2d293c4f6b5e37a3995a2`
分支：`i1-3-paper-m1-2-f1-runtime-aligned-fixtures`
Worktree：`D:/Research/online-agent-budget-lab-paper-m1-2-f1-runtime-aligned-fixtures`
状态：**PAPER_M1_2_F1 = READY_FOR_INDEPENDENT_REVIEW**

> 本阶段只生成“真实证明 + Runtime 对齐绑定”的测试 fixture。未修改电路、PI 布局、
> TrustAdapter、Root Trust、CLI 协议或生产授权语义；未开始 M1.2 HTTP 集成。
> 第 9 节记录一项影响 M1.2 正向路径的**跨语言编码边界**，需要独立审查决定。

## 1. Phase 0 门禁（VERIFIED）

| 检查 | 实际值 | 结论 |
|---|---|---|
| Parent commit | `03539254ddac86b7cf4824768048ddb9278cdcda` | 与授权一致 |
| Publish Root HEAD | `84fbb342910015acfdc2d293c4f6b5e37a3995a2`，working tree clean | 未变化 |
| 父阶段远端分支 `i1-3-paper-m1-2-real-proof-cli-http-e2e` | `03539254ddac86b7cf4824768048ddb9278cdcda` | 一致 |
| 目标分支 `i1-3-paper-m1-2-f1-runtime-aligned-fixtures` | 创建前远端不存在 | 可创建 |
| 目标 worktree | 创建前不存在 | 从 Parent 新建 |

## 2. 变更清单（白名单）

| 文件 | 类型 |
|---|---|
| `experiments/p2_5_1_web_proof_adapter/tests/common/mod.rs` | 测试辅助：`build_fixture_from_witness`、`runtime_aligned_witness` |
| `experiments/p2_5_1_web_proof_adapter/tests/runtime_aligned_fixture_export.rs` | 新增 `#[ignore]` fixture 导出测试 |
| `tests/test_web_real_proof_cli_e2e.py` | 新增 opt-in 跨语言 / 真实 CLI 验收测试 |
| `docs/research/PAPER_M1_2_F1_RUNTIME_ALIGNED_FIXTURES_REPORT.md` | 本报告 |

没有生产代码（`src/`、`experiments/**/src/`、`web/`）改动。

### 2.1 生成方式

`runtime_aligned_witness()` 以既有 `valid_chain_with_depth(MAX_DEPTH)` 为基底，只替换四项终端绑定，
并重建仍然满足电路约束的凭证链：

1. 把每个 active 深度的 `scope.resource_ids[0]` 替换为 Runtime 资源承诺，保持
   “终端资源 ∈ 终端 Scope”与“子 Scope ⊆ 父 Scope”的成员关系；
2. 把终端凭证 `subject_agent_commit` 替换为 Runtime Agent 承诺；
3. 重新计算 root authorization commit、每级 `parent_credential_commit` 与 delegation edge
   （parent/child agent、parent/child scope commit）；
4. 写入 `task.arguments_commit` / `task.resource_commit` / `task.requested_cost`，再调用既有
   `refresh_request_bindings_native()` 重算 subtask/assignment/task/request 链。

随后复用既有 `prove` / `Groth16` 接口重新生成 O2、R_auth、B318 三份真实证明；配置由
`common_config::ConfigFixture::new(&fixture, fixture.map_epoch)` 从**本 fixture** 导出
（manifest、三份 VK、Root Record、Identity Binding、Publisher Registry、signer 公钥），
保证 Root Record 与本次证明的 `resource_edge_root_commit` 同源。

## 3. Rust fixture 导出（VERIFIED）

```powershell
$dir = Join-Path $env:TEMP ("m12f1-fixture-final-" + [guid]::NewGuid().ToString("N").Substring(0,8))
New-Item -ItemType Directory -Path $dir | Out-Null
$env:P2_5_1_RUNTIME_FIXTURE_DIR = $dir
cargo test --manifest-path experiments/p2_5_1_web_proof_adapter/Cargo.toml `
  --test runtime_aligned_fixture_export -- --ignored --exact export_runtime_aligned_fixture
```

实际输出：

```text
running 1 test
test export_runtime_aligned_fixture ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 47.38s
```

导出目录（本次运行 `%TEMP%\m12f1-fixture-final-f56ded75`）：

```text
3361 request.json
727 runtime_bindings.json
64 signer_public_key_hex.txt
2621 config\manifest.json
536 config\vk\b318.bin
632 config\vk\o2.bin
1208 config\vk\r_auth.bin
```

## 4. 三份真实证明存在性（VERIFIED）

`request.json` 中三份证明均为非空 Base64，解码后长度均为 192 字节（BLS12-381 Groth16
压缩证明：2×G1 + 1×G2）：

```text
{'o2_proof': 192, 'r_auth_proof': 192, 'b318_proof': 192}
```

导出测试同时断言 `!o2_proof.is_empty()`、`!r_auth_proof.is_empty()`、`!b318_proof.is_empty()`。

## 5. 四项 terminal public inputs 的跨语言一致性（VERIFIED）

Python Runtime 由可信上下文重算（`arguments_digest({"invoice_id":"INV-M12"})`、
`agent-m12-runtime`、`resource-m12-runtime`、cost=1）：

| 字段 | Rust fixture（Runtime 规范 BE） | Python Runtime | 结果 |
|---|---|---|---|
| `terminal_arguments_commit` | `3e6bba7590f47ea32e4a5f4a2223d72940e18e420e1975bae96476c6f54ea8b1` | 同左 | 逐字节相等 |
| `terminal_exec_agent_commit` | `3755c48b1dc1edd6725afd6f23b8b4ab095eab9de8dc1b1ddc93e6f4c37bdf29` | 同左 | 逐字节相等 |
| `terminal_resource_commit` | `6ce0aa7157a19d6eb91f50a87d853873572b4f003b9db8830cd4c9235b0db1df` | 同左 | 逐字节相等 |
| `terminal_requested_cost` | `0000000000000000000000000000000000000000000000000000000000000001` | 同左 | 逐字节相等 |

这些值直接取自**已生成证明的 public inputs**（`fixture.r_auth_inputs`），导出测试内
`assert_eq!(runtime_be_hex(...), <常量>)`；没有手工改写 proof bundle 的 public inputs。

官方 Rust CLI wire 使用同一字段值的 canonical **little-endian** 十六进制
（`p2_5_1_web_proof_adapter/src/encoding.rs`）。`request.json` 中四项分别等于上表的字节反转，
例如 `terminal_exec_agent_commit` 的 wire 值为
`29df7bc3f4e693dc1d1bdce89dab5e09abb4b8236ffd5a72d6edc11d8bc45537`。
导出器断言 wire 串严格等于 `encode_canonical_fr_hex(真实 PI)`，即两种编码指向同一域元素。

## 6. Root ID / VK Set 与可信配置一致性（VERIFIED）

| 项 | 值 |
|---|---|
| `resource_edge_root_id` | `bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb` |
| `vk_set_id` | `vk-main-rauth17-v1` |
| manifest `root_records[0].id` | `bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb` |
| manifest `vk_sets[0].id` | `vk-main-rauth17-v1` |

`tests/test_web_real_proof_cli_e2e.py` 解析签名 manifest 的 payload 后逐项断言，这些值即
`common_config` 导出的可信配置（Root Record、VK 文件、Publisher Registry 与 Anchor 状态同源）。

## 7. 官方 Rust CLI 独立验证（VERIFIED）

对上述导出目录直接调用官方 CLI（`ProofCliRunner` 默认 launcher + `p2-5-1-proof-verify-cli`）：

```text
CLI_OUTCOME: VALID request_id: f995f7e3-98dc-4885-97d8-4a36bfa2bdc4
```

opt-in 测试同样包含该步骤（第 8 节）。

## 8. 测试与回归（VERIFIED）

新增 opt-in 测试（默认跳过，避免 `run-tests.ps1` 触发 Cargo）：

```powershell
$env:P2_5_1_RUNTIME_FIXTURE_E2E = "1"
python -m unittest tests.test_web_real_proof_cli_e2e -v
```

```text
test_exported_proofs_are_present_and_non_empty ... ok
test_official_rust_cli_returns_valid ... ok
test_root_and_vk_set_match_trusted_configuration ... ok
test_runtime_terminal_bindings_match_byte_for_byte ... ok
test_wire_fields_encode_the_same_field_values ... ok

Ran 5 tests in 47.968s

OK
```

既有真实 CLI E2E 回归：

```powershell
$env:PYTHONPATH="$PWD/src;$PWD"; python tests/run_web_proof_e2e.py
```

```text
E2E_PATH_1: HTTP 200 / VALID / default launcher / real Rust CLI
E2E_PATH_2: HTTP 400 / MALFORMED_REQUEST / non-canonical Fr
E2E_RESULT: PASS
```

完整 Python 套件（`./run-tests.ps1`）：

```text
Ran 1621 tests in 95.800s

OK (skipped=69)
```

Rust 侧全部 adapter 测试目标编译通过（`cargo test --no-run`），包括
`e2e_fixture_export`、`adapter_boundary`、`cli_protocol`、`config_loader`、
`proof_wire_roundtrip`、`root_projection_e2e`、`typed_public_inputs` 与新增
`runtime_aligned_fixture_export`。

## 9. 关键发现：M1.2 正向路径仍受跨语言 Fr 编码边界阻塞（VERIFIED，需审查决策）

### 9.1 事实

- 官方 Rust CLI 的 canonical Fr wire 编码是 **little-endian** 64 位小写 hex
  （`experiments/p2_5_1_web_proof_adapter/src/encoding.rs`：`decode_canonical_fr_hex` 用
  `Fr::from_le_bytes_mod_order`，`encode_canonical_fr_hex` 用 `to_bytes_le`）。
- Python `RuntimeProofGate` 把 bundle 中这四个 hex 当作 **big-endian** 原始字节
  （`src/online_budget/agent_runtime.py` 的 `_decode_canonical_fr_hex`：`bytes.fromhex`
  后按 big-endian 判 canonical），并与 `terminal_*_commit` 返回的 32 字节 big-endian
  承诺（`src/online_budget/runtime_commitments.py`、`agent_runtime.py`）做 `!=` 逐字节比较。
- 因此**同一个 bundle** 无法同时满足 CLI（LE）与 Gate（BE）的字节比较。
- 复核 M1.2 报告 §3.2 的“值不同”结论：其 fixture 值与 Python 值恰好互为字节反转
  （exec agent `f4465668…3f7e3c04` ↔ Python `043c7e3f…685646f4`；
  resource `891304…ba6cba07` ↔ Python `07ba6cba…ba6cba07` 的逆序）。即 M1.2 的阻塞
  实际是**编码边界**，而非域元素取值不同。

### 9.2 影响

- F1 已交付“域元素层面完全对齐”的真实三证明 fixture，且真实 CLI 返回 `VALID`。
- 但若把该 wire bundle 直接交给 `RuntimeProofGate.enforce()`，四项比较仍会失败，
  且失败发生在 verifier 调用之前。M1.2 §7 的三条真实 HTTP 路径目前无法通过，除非修复编码边界。

### 9.3 需要授权的候选修法（本阶段未实施）

| 方案 | 内容 | 影响面 |
|---|---|---|
| A | Gate 在比较前把 CLI/C1 的 LE hex 转成 Runtime BE（`c1_le_to_runtime_be` 语义） | 生产 Python 4 字段转换 + 单测 |
| B | `/tasks/{id}/authorize` 层保留原 bundle 给 CLI，向 Gate 传入 BE 规范化副本 | 生产 Web 层 + 传入路径 |
| C | 把 CLI wire 的这 4 个字段改为 BE | 修改 CLI 协议（本阶段明确禁止） |

结论：`PAPER_M1_2_F1` 的 fixture 目标已达成；`PAPER_M1_2` 正向路径仍为
`NOT_VERIFIED`，并新增上述明确阻塞项，等待独立审查选择 A/B/C。

## 10. Git（单次提交）

- 仅提交第 2 节白名单文件；未使用 `git add -A`、reset、clean、rebase 或 force push。
- `git diff --check` 与暂存区 whitespace 检查通过。
- 构建产物 `experiments/p2_5_1_web_proof_adapter/target/` 未纳入版本控制，提交前已清理。
- Publish Root `84fbb342910015acfdc2d293c4f6b5e37a3995a2` 未变化。

```text
PAPER_M1_2_F1 = READY_FOR_INDEPENDENT_REVIEW
```

---

# R1 修正记录 — Fixture Exporter 覆盖保护

Parent：`c6e2115a1388ea4f92cc2e04e41b5b05e1aa7c47`
分支：`i1-3-paper-m1-2-f1-r1-export-no-overwrite`
Worktree：`D:/Research/online-agent-budget-lab-paper-m1-2-f1-r1-export-no-overwrite`

## R1.1 Phase 0（VERIFIED / 一项 REPORTED）

| 检查 | 结果 | 状态 |
|---|---|---|
| Parent `c6e2115a…7c47` 存在且为预期提交 | 一致 | VERIFIED |
| 目标分支本地不存在 | `rev-parse` 非零退出 | VERIFIED |
| 目标 worktree 路径不存在 | `Test-Path = False` | VERIFIED |
| Publish Root `84fbb342…a3995a2` clean | HEAD 与 status 一致 | VERIFIED |
| 原 F1 worktree clean | `git status` 无输出，HEAD `c6e2115` | VERIFIED |
| 目标分支远端不存在 | 首次 `ls-remote` 与重试均因 `Connection was reset` 失败 | REPORTED（推送前重新确认，若已存在则停止且不强推） |

未执行任何清理、重置或覆盖性 Git 操作。

## R1.2 变更（仅白名单）

| 文件 | 变更 |
|---|---|
| `experiments/p2_5_1_web_proof_adapter/tests/runtime_aligned_fixture_export.rs` | 新增 `prepare_empty_export_dir()`；导出主体移入 `export_into()`；新增 `guard_tests`（7 个非 ignored 测试） |
| `tests/test_web_real_proof_cli_e2e.py` | 新增“目录不存在仍可导出”与 4 种“已存在文件拒绝且零写入”真实导出器测试 |
| `docs/research/PAPER_M1_2_F1_RUNTIME_ALIGNED_FIXTURES_REPORT.md` | 本节 R1 记录 |

覆盖保护语义（在 `create_dir_all` 与所有 `fs::write` 之前执行）：

- 目录不存在 → 创建后继续；
- 目录存在且为空 → 继续；
- 目录存在且非空 → 立即 panic，不删除、不修改任何条目；
- 路径存在但不是目录（普通文件）→ 立即 panic，文件字节不变。

证明生成逻辑、四项绑定断言、跨语言 BE 校验与 manifest 导出均未改变。

## R1.3 测试（VERIFIED）

Rust 覆盖保护测试：

```text
running 8 tests
test export_runtime_aligned_fixture ... ignored, manual runtime-aligned fixture export for PAPER-M1.2-F1
test guard_tests::empty_directory_is_accepted ... ok
test guard_tests::missing_directory_is_created ... ok
test guard_tests::regular_file_target_is_rejected ... ok
test guard_tests::existing_runtime_bindings_json_is_rejected ... ok
test guard_tests::existing_request_json_is_rejected ... ok
test guard_tests::existing_manifest_is_rejected ... ok
test guard_tests::existing_vk_file_is_rejected ... ok

test result: ok. 7 passed; 0 failed; 1 ignored
```

opt-in 真实导出器测试（`P2_5_1_RUNTIME_FIXTURE_E2E=1`）：

```text
test_export_creates_missing_target_directory ... ok
test_export_rejects_pre_existing_files_without_changes ... ok
test_exported_proofs_are_present_and_non_empty ... ok
test_official_rust_cli_returns_valid ... ok
test_root_and_vk_set_match_trusted_configuration ... ok
test_runtime_terminal_bindings_match_byte_for_byte ... ok
test_wire_fields_encode_the_same_field_values ... ok

Ran 7 tests in 97.353s

OK
```

场景覆盖：

| 场景 | 测试 | 结果 |
|---|---|---|
| 目标目录不存在 | `missing_directory_is_created` + `test_export_creates_missing_target_directory`（真实导出 + 三证明） | VERIFIED |
| 目标目录为空 | `empty_directory_is_accepted` + `setUpClass` 真实导出 | VERIFIED |
| 已有 `request.json` | `existing_request_json_is_rejected` + 真实导出器 subTest | VERIFIED |
| 已有 `runtime_bindings.json` | `existing_runtime_bindings_json_is_rejected` + subTest | VERIFIED |
| 已有 `config/vk/o2.bin` | `existing_vk_file_is_rejected` + subTest | VERIFIED |
| 已有 `config/manifest.json` | `existing_manifest_is_rejected` + subTest | VERIFIED |

拒绝测试均断言：导出器非零退出、原有文件字节完全不变、目录快照（路径 + 目录 + 字节）完全一致、
没有产生任何新文件。

## R1.4 回归（VERIFIED）

```text
E2E_PATH_1: HTTP 200 / VALID / default launcher / real Rust CLI
E2E_PATH_2: HTTP 400 / MALFORMED_REQUEST / non-canonical Fr
E2E_RESULT: PASS

Ran 1623 tests in 94.946s

OK (skipped=71)
```

原 F1 跨语言绑定（四项 BE 逐字节相等）、Root/VK 一致性与真实 CLI `VALID` 均继续通过。
LE/BE 编码边界问题保持原状，未在本阶段处理。

## R1.5 Git

- 仅白名单 3 个文件；单次提交并推送；未使用 `git add -A`、reset、clean、rebase、force push。
- `git diff --check` 与暂存区检查通过。
- 构建产物未入库；worktree clean；Publish Root 未变化。

```text
PAPER_M1_2_F1_R1 = READY_FOR_INDEPENDENT_REVIEW
```
