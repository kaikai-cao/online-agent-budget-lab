# P3-A-R1-R5 Bootstrap Metadata Cardinality Hardening Report

**Status: READY_FOR_INDEPENDENT_REVIEW**

本任务只修复 `_bootstrap_existing()` 在初始化/迁移路径上未检查 `store_meta` 总行数的缺口。未修改摘要算法、R3 写入事务顺序、R4 唯一约束检查、P2-A、Groth16、Public Inputs、Poseidon 参数、Nullifier 公式或 P3-B 内容。

## 1. 固定父 SHA

`817fa9c4edf90a3e01772a6674be07f0b2ef7b9e`（P3-A-R1-R4 HEAD，远端一致）。

## 2. 新分支与 Worktree

- 基分支：`research/p3-a-r1-r4-revocation-meta-integrity`
- 新分支：`research/p3-a-r1-r5-bootstrap-meta-cardinality`
- Worktree：`D:/Research/worktrees/p3-a-r1-r5-bootstrap-meta-cardinality`
- 创建后 HEAD：`817fa9c4edf90a3e01772a6674be07f0b2ef7b9e`
- 未清理或复用任何旧 Worktree。

## 3. 原问题与修复逻辑

**原问题**：`_bootstrap_existing()` 使用

```sql
SELECT integrity_digest, digest_version FROM store_meta WHERE id=1
```

只检查 `id=1` 的单条记录，未确认 `store_meta` 总行数。若 `id` 有唯一约束、`id=1` 记录正常、同时额外存在 `id=2` 记录，`_require_meta_table()` 仍通过，构造函数可能接受甚至执行旧摘要迁移；运行时 `_validate()` 之后才会拒绝。即"构造函数接受一个随后只能被 `_validate()` 拒绝的数据库"。

**修复逻辑**：抽取 `_read_meta_row()`，供 `_validate()` 与 `_bootstrap_existing()` 共用，统一执行：

- `SELECT id, integrity_digest[, digest_version] FROM store_meta LIMIT 2`；
- 返回行数必须恰好为 1；
- 该行 `id` 必须为 1；
- `integrity_digest` 必须为非空字符串。

`LIMIT 2` 足以发现任意重复行，且不会完整读取被篡改的表。迁移前该检查在任何 `ALTER TABLE` / `UPDATE` 之前执行。

## 4. 迁移前验证顺序

对缺少 `digest_version` 的旧数据库，`_bootstrap_existing()` 顺序为：

1. `PRAGMA integrity_check` 必须为 `ok`。
2. `_require_meta_table()`：`store_meta` 存在，`id` 具备主键或等价唯一约束（R4）。
3. `_read_meta_row()`：总行数恰好 1、`id == 1`、摘要非空。
4. 旧摘要必须等于 `_legacy_digest()` 的计算结果。
5. 全部通过后才执行 `ALTER TABLE store_meta ADD COLUMN digest_version`。
6. 更新为 v2 摘要与版本 2（记录不删除、不重建）。

任一步失败：抛 `REVOCATION_STORE_CORRUPT`，不执行 `ALTER TABLE`、不更新摘要、不删除记录、不重建表。

## 5. 已有 v2 数据库初始化顺序

对已有 `digest_version` 的数据库，`_bootstrap_existing()` 顺序为：

1. `PRAGMA integrity_check`。
2. `_require_meta_table()`（存在 + 唯一 `id`）。
3. `_read_meta_row()`：总行数恰好 1、`id == 1`、摘要非空。
4. `digest_version` 必须为受支持版本（1 走旧摘要迁移，2 为当前版本，其余拒绝）。
5. 摘要必须与对应版本编码下的计算结果一致。

因此存在额外 `id=2` 记录时，构造函数直接拒绝，不再出现"构造通过、运行时才拒绝"的不一致。

## 6. 新增回归测试（6 项）

`tests/test_p252_r1_hardening.py` 新增 `BootstrapMetaCardinalityTests`：

- `test_legacy_database_with_single_meta_row_migrates`：合法旧库迁移成功，单条元数据、版本 2、记录数不变。
- `test_legacy_database_with_extra_id_row_is_rejected`：旧库保留 `id` 唯一约束但存在 `id=1` 与 `id=2`，构造函数拒绝。
- `test_rejected_legacy_database_is_not_migrated`：拒绝后 `digest_version` 列仍不存在，元数据与撤销记录快照完全不变。
- `test_v2_database_with_extra_id_row_is_rejected`：已有 v2 库存在额外 `id=2`，构造函数拒绝。
- `test_rejected_v2_database_keeps_digest_and_rows`：拒绝后摘要与全部记录快照保持不变。
- `test_v2_database_reinitializes_successfully`：正常 v2 库重新初始化仍成功。

关键的旧库测试特意使用 `id INTEGER PRIMARY KEY`（保留唯一约束、仅缺少行数检查），证明本次修复针对的是基数缺口，而不是重复 `id` 检查。R4 的无唯一约束与重复 `id=1` 测试、R1-R2 的合法迁移与篡改旧库测试均继续通过。

## 7. 实际测试结果（VERIFIED）

```
$env:PYTHONPATH="$PWD\src"; python -m pytest tests/test_p252_r1_hardening.py -q
47 passed, 76 subtests passed in 3.07s   (exit 0)

$env:PYTHONPATH="$PWD\src"; python -m unittest discover -s tests -p "test_p252_*.py"
Ran 96 tests in 4.544s — OK   (exit 0)

$env:PYTHONPATH="$PWD\src"; python -m unittest discover -s tests
Ran 2215 tests in 176.904s — OK (skipped=193)   (exit 0)

git diff --check
无输出   (exit 0)
```

运行 P252 测试前按既有流程执行 `cargo build --release`（Rust 证明适配器），构建成功；未修改任何 Rust 源文件或测试产物。环境：Windows，Python 3.14.7。

新增回归测试数量：6。未解决问题：无（本任务范围内）。

## 8. 修改文件清单

```
src/online_budget/p252_credential.py |  67 ++++++++++---------
tests/test_p252_r1_hardening.py      | 126 +++++++++++++++++++++++++++++++++++
2 files changed, 163 insertions(+), 30 deletions(-)
```

另新增本报告。未修改其他文件。

## 9. 提交

- 实现提交：`de3274adfaf63e8d04ef7186de637d260ab168ab`（`fix(p3-a): enforce bootstrap metadata cardinality`）
- 报告提交：本文件所在提交
- 远端 HEAD：推送后以 `git ls-remote origin refs/heads/research/p3-a-r1-r5-bootstrap-meta-cardinality` 为准

## 10. 历史基线保持不变（VERIFIED）

```
origin/main                                            467fa249c2c7f6971dd9f217ce0827e6f7bfc995
origin/research/p3-a-runtime-proof-admission           20f181d1a4794d346c35674c6e60ec90ed641b93
origin/research/p3-a-r1-runtime-hardening              5512f0d1b6756ab4777a19921c4e2a99f5e9c0f4
origin/research/p3-a-r1-r2-revocation-digest           5d7961c0467ef9f30f5de46c8339bf3b0bbf1ddc
origin/research/p3-a-r1-r3-revocation-write-integrity  4d3abb4881458ce8ad44b654ee6c1213d02a148c
origin/research/p3-a-r1-r4-revocation-meta-integrity   817fa9c4edf90a3e01772a6674be07f0b2ef7b9e
```

SHA 归属说明：`20f181d1a4794d346c35674c6e60ec90ed641b93` 是 **P3-A 原始分支** 的提交；**P2-A 固定提交** 为 `76a27707c56aea7ae63d7d1ee08ce8ac7636c6ec`，仍存在于上述分支历史中。二者均未变化。

## 11. 威胁模型边界

- 摘要与撤销记录仍在同一 SQLite 数据库中，不具备外部信任锚。
- 本阶段只保证初始化与迁移路径不会接受或修改结构异常的元数据（缺失、重复、非唯一、空摘要、版本不符）。
- 不能防御同时修改撤销记录与摘要的恶意写入者；不得将同库摘要描述为完整密码学防篡改机制。

## 12. 证据标记

- **VERIFIED**：源码与测试差异、6 项新增回归测试、47 项 pytest、96 项 P252 测试、2215 项全量测试、`git diff --check`、全部历史基线 SHA。
- **REPORTED**：迁移前与 v2 初始化的验证顺序、威胁模型边界。
- **NOT IMPLEMENTED**：P3-B、ExecutionStore、工具分发、Receipt v4、全局 Nullifier 防重放、外部摘要信任锚。
