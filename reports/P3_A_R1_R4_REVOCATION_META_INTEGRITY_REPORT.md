# P3-A-R1-R4 Revocation Metadata Cardinality & Schema Integrity Report

**Status: READY_FOR_INDEPENDENT_REVIEW**

本任务只补齐 `CredentialRevocationStore` 对 `store_meta` 的结构与记录数量检查。未修改摘要算法、P2-A、Groth16、Public Inputs、Poseidon 参数、Nullifier 公式、授权关系或 P3-B 内容。

## 1. 固定父 SHA

`4d3abb4881458ce8ad44b654ee6c1213d02a148c`（P3-A-R1-R3 HEAD，远端一致）。

## 2. 分支与 Worktree

- 基分支：`research/p3-a-r1-r3-revocation-write-integrity`
- 新分支：`research/p3-a-r1-r4-revocation-meta-integrity`
- Worktree：`D:/Research/worktrees/p3-a-r1-r4-revocation-meta-integrity`
- 创建后 HEAD：`4d3abb4881458ce8ad44b654ee6c1213d02a148c`
- 旧 Worktree（P2-A / P3-A / R1 / R2 / R3）均未清理、未修改。

## 3. 修改文件清单

```
src/online_budget/p252_credential.py |  58 ++++++++++--
tests/test_p252_r1_hardening.py      | 166 +++++++++++++++++++++++++++++++++++
2 files changed, 215 insertions(+), 9 deletions(-)
```

另新增本报告。未修改其他文件。

## 4. 原问题与修复方案

**原问题（R3 遗留边界）**：`_require_schema()` 只检查 `store_meta` 存在且包含 `id`、`integrity_digest`、`digest_version` 三列；`_validate()` 用 `SELECT ... WHERE id=1` 只读取一条记录，未验证记录总数与 `id` 唯一约束；`_refresh_meta()` 会 `DELETE FROM store_meta` 后重新插入。

因此，若 `store_meta` 被重建成同名但**没有唯一约束**的表，保留一条正确记录并追加一条重复 `id=1` 记录，结构检查与 `integrity_check` 仍可能通过，随后正常 `revoke()` 会把重复元数据直接清理掉，等于自动"修复"了异常状态。

**修复方案**：

- 新增 `_has_unique_id()`：要求 `id` 具备主键（`PRAGMA table_info` 的 pk 标记，且主键列恰为 `["id"]`），或等价的单列唯一索引（`PRAGMA index_list` + `PRAGMA index_info`）。
- 新增 `_require_meta_table()`：`store_meta` 必须存在且 `id` 唯一；在 `_validate()` 与 `_bootstrap_existing()` 中统一调用。
- `_validate()` 改为读取 `SELECT id, integrity_digest, digest_version FROM store_meta LIMIT 2`，要求：恰好 1 行、`id == 1`、`integrity_digest` 为非空字符串、`digest_version == 2`、摘要与重算结果一致。
- 所有异常一律抛 `REVOCATION_STORE_CORRUPT`，不调用 `_refresh_meta()`，不删除重复元数据，不重建表。

## 5. 元数据结构与数量验证规则

`_validate()` 顺序（`is_revoked()` 与 `revoke()` 共用）：

1. `_require_schema()`：
   - `credential_revocations` 表存在且包含五个必需列。
   - `store_meta` 表存在（`_require_meta_table`）。
   - `store_meta.id` 具备主键或等价唯一索引（`_has_unique_id`）。
   - `store_meta` 包含 `id`、`integrity_digest`、`digest_version`。
2. `PRAGMA integrity_check` 必须为 `ok`。
3. `SELECT id, integrity_digest, digest_version FROM store_meta LIMIT 2` 必须恰好返回 1 行。
4. 该行 `id` 必须为 `1`。
5. `integrity_digest` 必须是非空字符串。
6. `digest_version` 必须为 `2`。
7. `integrity_digest` 必须等于按 v2 编码重算的撤销记录摘要。

`is_revoked()` 仍在同一读取事务内完成上述验证与状态查询；`revoke()` 仍在 `BEGIN IMMEDIATE` 后先完成上述验证，再插入记录并刷新摘要。任何失败都在写入前中止，且不会调用 `_refresh_meta()`。

### 与 R1-R2 迁移逻辑的区分

- 迁移前旧结构：`store_meta` 缺少 `digest_version` 列，但必须具备 `id` 主键/唯一约束。
- `_bootstrap_existing()` 先执行 `_require_meta_table()`，确认旧结构合法后才允许 `ALTER TABLE` 补列并按 v2 重编码摘要。
- 结构非法（如缺少唯一 `id`）的旧库在构造阶段即被拒绝，不执行 `ALTER TABLE`、不迁移、不清空。
- 迁移完成后的 v2 结构由 `_validate()` 按第 5 节规则继续验证。

## 6. 新增回归测试（9 项）

`tests/test_p252_r1_hardening.py` 新增 `RevocationMetaIntegrityTests`：

- `test_valid_v2_meta_shape_is_accepted`：正常 v2 结构与单条记录通过读取和写入。
- `test_meta_table_without_unique_id_is_rejected`：重建成无唯一约束的 `store_meta`，`is_revoked()` 与 `revoke()` 均拒绝。
- `test_duplicate_id_one_rows_are_rejected`：无唯一约束 + 两条 `id=1` 记录，双路径拒绝，且失败后仍保留 2 条（未被清理）。
- `test_extra_id_row_is_rejected`：有主键但额外存在 `id=2` 记录，双路径拒绝。
- `test_missing_meta_record_is_rejected`：元数据记录缺失，双路径拒绝，失败后仍为 0 条（未被重建）。
- `test_empty_integrity_digest_is_rejected`：`integrity_digest` 为空字符串，双路径拒绝，失败后原值未被修复。
- `test_valid_v2_meta_survives_restart`：正常 v2 库重新打开后仍通过验证。
- `test_legacy_meta_structure_without_unique_id_is_not_migrated`：旧结构缺少唯一 `id` 时构造失败，未补列、未丢记录。
- `test_legacy_database_with_unique_id_still_migrates`：合法旧库迁移到 v2，记录数不变、版本为 2。

辅助方法 `assert_both_paths_reject()` 对每个异常场景同时断言：

- `is_revoked()` 抛 `REVOCATION_STORE_CORRUPT`；
- `revoke()` 抛 `REVOCATION_STORE_CORRUPT`；
- 失败前后 `store_meta` 全部行与撤销记录列表完全一致（证明未刷新摘要、未删除重复记录、未自动修复）。

最重要的回归场景（无唯一约束 + 正确摘要 + 重复 `id=1`）由 `test_duplicate_id_one_rows_are_rejected` 覆盖。

## 7. 实际测试结果（VERIFIED）

```
$env:PYTHONPATH="$PWD\src"; python -m pytest tests/test_p252_r1_hardening.py -q
41 passed, 76 subtests passed in 2.29s   (exit 0)

$env:PYTHONPATH="$PWD\src"; python -m unittest discover -s tests -p "test_p252_*.py"
Ran 90 tests in 4.585s — OK   (exit 0)

$env:PYTHONPATH="$PWD\src"; python -m unittest discover -s tests
Ran 2209 tests in 170.082s — OK (skipped=193)   (exit 0)

git diff --check
无输出   (exit 0)
```

运行 P252 测试前按既有流程执行 `cargo build --release`（Rust 证明适配器），构建成功；未修改任何 Rust 源文件或测试产物。环境：Windows，Python 3.14.7。

新增回归测试数量：9。未解决问题：无（本任务范围内）。

## 8. 提交

- 实现提交：`812a109c9b8a64397da0480694f32101c2995b75`（`fix(p3-a): enforce revocation metadata cardinality`）
- 报告提交：本文件所在提交
- 远端 HEAD：推送后以 `git ls-remote origin refs/heads/research/p3-a-r1-r4-revocation-meta-integrity` 为准

## 9. 原有基线保持不变（VERIFIED）

```
origin/main                                          467fa249c2c7f6971dd9f217ce0827e6f7bfc995
origin/research/p3-a-runtime-proof-admission         20f181d1a4794d346c35674c6e60ec90ed641b93
origin/research/p3-a-r1-runtime-hardening            5512f0d1b6756ab4777a19921c4e2a99f5e9c0f4
origin/research/p3-a-r1-r2-revocation-digest         5d7961c0467ef9f30f5de46c8339bf3b0bbf1ddc
origin/research/p3-a-r1-r3-revocation-write-integrity 4d3abb4881458ce8ad44b654ee6c1213d02a148c
```

P2-A 固定提交 `76a27707c56aea7ae63d7d1ee08ce8ac7636c6ec` 仍在上述分支历史中。P2-A / P3-A / R1 / R2 / R3 分支与 main 均未修改。

## 10. 威胁模型边界

- 摘要与撤销记录仍在同一 SQLite 数据库中，不具备外部信任锚。
- 本阶段主要保证：数据库结构异常（缺少唯一约束）与元数据记录异常（缺失、重复、空摘要、版本不符）不会被正常读取或写入路径接受，也不会被自动修复或清理。
- 不能防御同时修改撤销记录与摘要的恶意数据库写入者；不得将同库摘要描述为完整的密码学防篡改方案。

## 11. 证据标记

- **VERIFIED**：源码与测试差异、9 项新增回归测试、41 项 pytest、90 项 P252 测试、2209 项全量测试、`git diff --check`、基线 SHA。
- **REPORTED**：元数据结构与数量规则、迁移前后结构区分、威胁模型边界。
- **NOT IMPLEMENTED**：P3-B、ExecutionStore、工具分发、Receipt v4、全局 Nullifier 防重放、外部摘要信任锚。
