# P3-A-R1-R3 Revocation Write-Path Integrity Hardening Report

**Status: READY_FOR_INDEPENDENT_REVIEW**

本任务只修复 `CredentialRevocationStore.revoke()` 在写入前未验证数据库完整性的缺口。未修改摘要算法、P2-A、Groth16、Public Inputs、Poseidon 参数、Nullifier 公式、授权关系或 P3-B 内容。

## 1. 固定父 SHA

`5d7961c0467ef9f30f5de46c8339bf3b0bbf1ddc`（P3-A-R1-R2 HEAD，远端一致）。

## 2. 分支与 Worktree

- 基分支：`research/p3-a-r1-r2-revocation-digest`
- 新分支：`research/p3-a-r1-r3-revocation-write-integrity`
- Worktree：`D:/Research/worktrees/p3-a-r1-r3-revocation-write-integrity`
- 创建后 HEAD：`5d7961c0467ef9f30f5de46c8339bf3b0bbf1ddc`
- 原有 P3-A / R1 / R2 Worktree 均未清理、未修改。

## 3. 修复前问题与修复后行为

**修复前**：`revoke()` 在 `BEGIN IMMEDIATE` 后直接 `INSERT OR IGNORE`，随后调用 `_refresh_meta()` 用当前数据库内容重算并覆盖 `integrity_digest`。若数据库记录或摘要此前已被篡改，一次正常撤销写入会把篡改结果重新确认为可信状态，并顺带"修复"摘要。

**修复后**：`revoke()` 在写入任何记录之前，于同一写事务内执行完整验证（结构、`PRAGMA integrity_check`、摘要版本、摘要比对）。任一检查失败即抛 `REVOCATION_STORE_CORRUPT`，事务回滚，不执行插入、不调用 `_refresh_meta()`。只有验证通过后才写入并重算摘要。

## 4. 事务顺序与完整性验证顺序

`revoke()` 源码顺序（已由回归测试断言）：

```
BEGIN IMMEDIATE
  -> _validate(connection)
       -> _require_schema()          # 两表存在且必需列完整
       -> PRAGMA integrity_check     # 必须为 "ok"
       -> store_meta id=1 存在
       -> digest_version == 2
       -> 重算 _digest() 与 integrity_digest 比较
  -> INSERT OR IGNORE INTO credential_revocations
  -> _refresh_meta()                 # 重算并更新摘要
commit（由 connection 上下文管理器提交；异常则回滚）
```

`BEGIN IMMEDIATE` 在验证前取得写锁（RESERVED），因此验证与写入之间的窗口内其他连接无法写入，不存在"验证后、写入前状态被改动"的竞态。验证、写入、摘要更新处于同一事务，失败时整体回滚。

### 新增结构检查

`_require_schema()` 明确检查：

- `credential_revocations` 表存在，且包含 `issuer_id`、`issuer_key_id`、`credential_nonce`、`revoked_at`、`reason`。
- `store_meta` 表存在，且包含 `id`、`integrity_digest`、`digest_version`。

失败统一抛 `REVOCATION_STORE_CORRUPT`，不进入 `_refresh_meta()`。

## 5. 错误码语义

| 情形 | 错误码 |
| --- | --- |
| 表/列缺失、`integrity_check` 失败、`digest_version` 非 2、摘要不匹配 | `REVOCATION_STORE_CORRUPT` |
| 连接失败或其他 SQLite 写入错误 | `REVOCATION_WRITE_FAILED` |
| 非法 `credential_nonce` | `INVALID_FIELD`（既有行为） |

异常不会被吞掉或转换为 `False`。

## 6. 新增回归测试（11 项）

`tests/test_p252_r1_hardening.py` 新增 `RevocationWriteIntegrityTests`：

- `test_normal_revoke_succeeds_and_refreshes_digest`：正常写入成功，摘要与记录一致。
- `test_duplicate_revoke_stays_idempotent`：重复撤销返回 `False`，原记录与摘要不被覆盖。
- `test_deleted_record_without_digest_update_blocks_write`：删除记录但不更新摘要，`revoke()` 失败。
- `test_modified_record_without_digest_update_blocks_write`：修改记录但不更新摘要，`revoke()` 失败。
- `test_modified_digest_blocks_write`：篡改 `integrity_digest`，`revoke()` 失败。
- `test_missing_store_meta_blocks_write`：删除 `store_meta`，`revoke()` 失败，且不会重建该表。
- `test_downgraded_digest_version_blocks_write`：`digest_version=1`，`revoke()` 失败。
- `test_unreadable_database_blocks_write`：注入连接失败，`revoke()` 抛 `REVOCATION_WRITE_FAILED`。
- `test_corrupt_database_file_blocks_write`：数据库文件被替换为垃圾内容，`revoke()` 失败且文件未被改写。
- `test_write_survives_restart`：正常写入后重新打开存储，撤销状态与摘要校验均通过。
- `test_write_transaction_order_is_preserved`：源码顺序断言 `BEGIN IMMEDIATE` → `_validate` → `INSERT` → `_refresh_meta`。

失败场景的断言不仅检查异常，还比较失败前后数据库的 `integrity_digest`、`digest_version` 和完整记录列表，证明失败写入没有刷新摘要、没有自动修复、没有改写记录。

## 7. 测试命令与结果（VERIFIED）

```
$env:PYTHONPATH="$PWD\src"; python -m pytest tests/test_p252_r1_hardening.py -q
32 passed, 76 subtests passed in 2.22s   (exit 0)

$env:PYTHONPATH="$PWD\src"; python -m unittest discover -s tests -p "test_p252_*.py"
Ran 81 tests in 3.429s — OK   (exit 0)

$env:PYTHONPATH="$PWD\src"; python -m unittest discover -s tests
Ran 2200 tests in 184.444s — OK (skipped=193)   (exit 0)

git diff --check
无输出   (exit 0)
```

运行 `test_p252_*.py` 前按既有流程执行了 `cargo build --release`（Rust 证明适配器），构建成功；未修改任何 Rust 源文件或测试产物。环境：Windows，Python 3.14.7。

新增回归测试数量：11。未解决问题：无（本任务范围内）。

## 8. Git diff 文件清单

```
src/online_budget/p252_credential.py |  35 +++++++++
tests/test_p252_r1_hardening.py      | 141 +++++++++++++++++++++++++++++++++++
2 files changed, 176 insertions(+)
```

另新增本报告。未修改 testdata、Rust 适配器、P2-A 或任何其他文件。

## 9. 提交

- 实现提交：`112e8bbdb2d868b7cb10794f04eb87f80388330e`（`fix(p3-a): validate revocation store before writes`）
- 报告提交：本文件所在提交
- 远端分支 SHA：推送后以 `git ls-remote origin refs/heads/research/p3-a-r1-r3-revocation-write-integrity` 为准

## 10. 基线保持不变（VERIFIED）

```
origin/main                                          467fa249c2c7f6971dd9f217ce0827e6f7bfc995
origin/research/p3-a-runtime-proof-admission         20f181d1a4794d346c35674c6e60ec90ed641b93
origin/research/p3-a-r1-runtime-hardening            5512f0d1b6756ab4777a19921c4e2a99f5e9c0f4
origin/research/p3-a-r1-r2-revocation-digest         5d7961c0467ef9f30f5de46c8339bf3b0bbf1ddc
```

P2-A 固定提交 `76a27707c56aea7ae63d7d1ee08ce8ac7636c6ec` 仍存在于上述分支历史中。P2-A / P3-A / R1 / R2 分支与 main 均未修改。

## 11. 威胁模型边界

- 摘要与撤销记录仍在同一 SQLite 数据库中，不具备外部信任锚。
- 本阶段能防止：记录被修改但摘要未同步更新时，正常读取**或写入**路径接受并重新确认篡改结果。
- 不能防御同时修改记录与摘要的恶意数据库写入者；不得将同库摘要描述为密码学防篡改机制。

## 12. 证据标记

- **VERIFIED**：代码差异（源码 + 测试）、11 项新增回归测试、32 项 pytest、81 项 P252 测试、2200 项全量测试、`git diff --check`、基线 SHA。
- **REPORTED**：事务顺序与验证顺序说明、威胁模型边界。
- **NOT IMPLEMENTED**：P3-B、ExecutionStore、工具分发、Receipt v4、全局 Nullifier 防重放、外部摘要信任锚。
