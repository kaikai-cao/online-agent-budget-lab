# P3-A-R1-R2 Revocation Digest Canonicalization Report

**Status: READY_FOR_INDEPENDENT_REVIEW**

本任务只修复撤销摘要的字段边界歧义，并补齐数据库异常测试。未修改 P2-A、Groth16、Public Inputs、Poseidon 参数或 P3-B 内容。

## 1. 固定父 SHA

`5512f0d1b6756ab4777a19921c4e2a99f5e9c0f4`（P3-A-R1 HEAD，远端一致）。

## 2. 分支与 Worktree

- 分支：`research/p3-a-r1-r2-revocation-digest`
- Worktree：`D:/Research/worktrees/p3-a-r1-r2-revocation-digest`
- 创建后 HEAD：`5512f0d1b6756ab4777a19921c4e2a99f5e9c0f4`
- 原 P3-A-R1 Worktree 保留未动。

## 3. 修改文件

- `src/online_budget/p252_credential.py`
- `tests/test_p252_r1_hardening.py`
- `reports/P3_A_R1_R2_REVOCATION_DIGEST_REPORT.md`（本报告）

## 4. 摘要编码设计（VERIFIED）

摘要版本 2 使用**长度前缀 + 类型标签**，不再使用 `|` 拼接：

```
digest = SHA-256("p252-revocation-digest-v2\n")
for row in rows ORDER BY issuer_id, issuer_key_id, credential_nonce:
    digest += b"T" + len(utf8(issuer_id)) as u64-be + utf8(issuer_id)
    digest += b"T" + len(utf8(issuer_key_id)) as u64-be + utf8(issuer_key_id)
    digest += b"T" + len(utf8(credential_nonce)) as u64-be + utf8(credential_nonce)
    digest += b"I" + revoked_at as signed i64-be
    digest += b"T" + len(utf8(reason)) as u64-be + utf8(reason)
    digest += b"\x00"
```

- 字段顺序固定，覆盖原有五个字段。
- 字符串显式 UTF-8，长度用 8 字节大端。
- 整数显式 `I` 标签 + 8 字节有符号大端；文本字段若被 SQLite 返回非字符串，直接 fail closed。
- 行之间用 `\x00` 分隔；长度前缀本身已消除字段边界歧义。
- 排序规则固定为 `ORDER BY issuer_id, issuer_key_id, credential_nonce`，与插入顺序无关。

## 5. 兼容性结论（VERIFIED）

`store_meta` 新增 `digest_version`：

- 新库直接写入 version 2。
- 旧库（无 `digest_version` 列）先用**旧编码**验证 `integrity_digest`；只有验证通过才执行 `ALTER TABLE` 并重算为 version 2。
- 旧库摘要不匹配时构造失败，**不迁移、不清空、不重建**。
- 初始化后 `_validate()` 只接受 version 2；若数据库被降级为 version 1，读取 fail closed。
- 迁移只更新 `store_meta` 的摘要与版本，不删除任何撤销记录。

因此旧数据库不会被误判为损坏，也不会因升级而放行已撤销凭证；无法安全验证的旧库会停止并报 `REVOCATION_STORE_CORRUPT`。

## 6. 新增测试

字段边界与摘要：

- `test_field_boundary_collision_is_removed`：旧编码碰撞、新编码不同。
- `test_separators_in_each_text_field`：在四个文本字段分别注入 `|`、换行、Unicode。
- `test_separators_and_unicode_remain_unambiguous`：含分隔符与 Unicode 的摘要确定且变化可检测。
- `test_order_is_deterministic`：不同插入顺序产生相同摘要。
- `test_each_of_five_fields_is_covered`：五个字段逐一篡改均失败。

兼容性与迁移：

- `test_legacy_database_migrates_without_losing_rows`：旧库验证通过后迁移，记录数不变，版本为 2。
- `test_tampered_legacy_database_is_not_migrated`：旧摘要错误时构造失败，记录保留。

数据库异常：

- `test_unreadable_database_is_not_false`：注入 SQLite 连接失败，返回 `REVOCATION_QUERY_FAILED`，不返回 `False`。
- `test_missing_revocation_table_fails_closed`。
- `test_missing_meta_fails_closed` / `test_missing_meta_record_fails_closed`。
- `test_broken_column_shape_fails_closed`：字段结构异常。
- `test_read_transaction_order_is_preserved`：`BEGIN` → `_validate` → 查询 → `commit` 的源码顺序。

## 7. 测试命令与结果（VERIFIED）

```
$env:PYTHONPATH="$PWD\src"; python -m pytest tests/test_p252_r1_hardening.py -q
21 passed, 76 subtests passed in 0.64s

$env:PYTHONPATH="$PWD\src"; python -m unittest discover -s tests -p "test_p252*.py"
Ran 70 tests ... OK

$env:PYTHONPATH="$PWD\src"; python -m unittest discover -s tests
Ran 2189 tests ... OK (skipped=193)
```

退出码均为 0。环境：Windows，Python 3.14.7，pytest 9.2.0。

## 8. Git 检查

```
git diff --check          # 无输出
git status --short        # 仅两个允许文件
git diff --stat
 src/online_budget/p252_credential.py | 139 +++++++++++++++++++---
 tests/test_p252_r1_hardening.py      | 215 ++++++++++++++++++++++++++++++
```

未修改 P2-A、main、P3-A-R1 分支或 testdata。

## 9. 提交

- 实现提交：`717cc2bafe431e9ca4a225d40869ab50c84f27e7`（`fix(p252): canonicalize revocation integrity digest`）
- 报告提交：本文件所在提交
- 远端 SHA：推送后等于报告提交 HEAD，最终以 `git ls-remote origin refs/heads/research/p3-a-r1-r2-revocation-digest` 为准

## 10. 已知限制

- 摘要与撤销记录仍在同一 SQLite 数据库，不具备外部信任锚；能同时改写记录与摘要的攻击者不在本机制防护范围内。
- 迁移只接受旧摘要验证通过的库；无法验证的旧库必须人工处理，不会自动重建。
- 未实现 P3-B、全局 Nullifier Store、Receipt v4 或工具分发。

## 11. 证据标记

- **VERIFIED**：代码差异、21 项 pytest、70 项 P252 测试、2189 项全量测试、迁移测试、Git 提交。
- **REPORTED**：威胁模型边界说明。
- **NOT IMPLEMENTED**：P3-B 及第 10 节列出的内容。
