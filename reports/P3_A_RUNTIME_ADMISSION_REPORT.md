# P3-A V3 Runtime Proof Admission Report

**Status: READY_FOR_INDEPENDENT_REVIEW**

本报告只覆盖授权准入。未实现工具分发、Executor 副作用、ExecutionStore、Authorization v3、Receipt v4 或全局 Nullifier 消费。

## 1. Git 基线与分支

| 项 | 值 |
| --- | --- |
| 仓库 | `D:/Research/online-agent-budget-lab-fresh` |
| 固定父提交 | `76a27707c56aea7ae63d7d1ee08ce8ac7636c6ec` |
| P3-A 分支 | `research/p3-a-runtime-proof-admission` |
| Worktree | `D:/Research/worktrees/p3-a-runtime-proof-admission` |
| 主工作区 | 未修改；13 项历史未跟踪内容保持原样 |
| Push | 无 |

## 2. 新增/修改文件

新增：

- `experiments/p3_a_runtime_proof_admission/`（Rust 适配器、testdata、bench、tests）
- `src/online_budget/p252_poseidon.py`
- `src/online_budget/p252_commitments.py`
- `src/online_budget/p252_envelope.py`
- `src/online_budget/p252_registry.py`
- `src/online_budget/p252_credential.py`
- `src/online_budget/admission_clock.py`
- `src/online_budget/p252_verifier.py`
- `src/online_budget/p252_admission.py`
- `tests/p252_helpers.py`
- `tests/test_p252_admission.py`
- `tests/test_p252_envelope_credential.py`
- `tests/test_p252_poseidon_vectors.py`

未修改 P2-A、AC-1、P2.5.1 或旧 Runtime 协议。

## 3. Runtime 信任链

```
部署固定 Registry Authority Pin
        -> 验 RegistryRecordV1 签名 / key_digest / 状态 / 有效期
        -> 取 Parent 公钥
        -> 验 ParentScopeEnvelopeV1 与 DelegationEnvelopeV1
部署固定 Credential Issuer Pin
        -> 验 CredentialEnvelopeV1 签名
        -> 查本地 credential_revocations
        -> 重算 4 项组合承诺
        -> 比较 PI0-PI7
        -> Groth16 验证 PI0-PI8
```

Registry Authority 与 Credential Issuer 是两个独立信任角色，公钥不共用。

## 4. Credential Issuer 信任

- `CredentialIssuerPin(issuer_id, issuer_key_id, public_key, enabled)`。
- 公钥只来自部署配置，不来自 Envelope。
- 未知 Issuer / Key ID、禁用 Issuer、错误签名均拒绝。
- `CredentialEnvelopeV1` 签名覆盖：`credential_version`、`issuer_id`、`issuer_key_id`、`child_commit`、`holder_commit`、`attribute_fields`、`attribute_commit`、`policy_version`、`valid_from`、`valid_until`、`credential_nonce`。
- Issuer 必须自行计算 `attribute_commit`；Runtime 不重算它，只校验签名载荷与组合承诺。
- Issuer 签名不是 Groth16 证明；电路证明的是 `attribute_commit` 对 `clearance + attribute_blinding` 的私有开口。

## 5. 撤销

独立 SQLite 表：

```
credential_revocations(
  issuer_id, issuer_key_id, credential_nonce,
  revoked_at, reason,
  PRIMARY KEY (issuer_id, issuer_key_id, credential_nonce)
)
```

- 使用 `BEGIN IMMEDIATE`、`PRAGMA integrity_check` 和内容摘要。
- 撤销查询失败、表缺失、数据库损坏均 fail closed。
- 已覆盖：正常撤销、重复撤销、重启后仍有效、损坏数据库拒绝。

## 6. Envelope 验证

- `ParentScopeEnvelopeV1`：4 个 `(tool_id, schema_id, enabled)` 槽；严格升序；重复拒绝；禁用槽必须 `(0,0,0)` 且在末尾；Parent 独立签名。
- `DelegationEnvelopeV1`：Parent、Child、Tool、Schema、Quota、有效期、Policy、128-bit nonce；Parent 独立签名。
- 两份 Envelope 必须使用 RegistryRecordV1 确认的同一 Parent 公钥。
- 未复用旧 `ParentDelegation` 的 scope/编码/授权语义。

## 7. 承诺与 Nullifier 责任

Runtime 独立重算：

- `parent_scope_commit`（20 个 Fr）
- `delegation_commit`（11 个 Fr）
- `attribute_credential_commit`（9 个 Fr）
- `invocation_commit`（11 个 Fr）

Runtime 不重算：

- `parent_commit`：与 RegistryRecordV1 锚点比较
- `child_commit`：Credential / Delegation / PI 一致性
- `attribute_commit`、`holder_commit`：Issuer 签名载荷
- `nullifier`：只校验 Fr 编码/数量/顺序，并参与 Groth16

结构性测试 `test_admission_source_does_not_recompute_nullifier` 检查 Admission 模块不调用 Nullifier 公式。

## 8. Poseidon 参数

从 P2-A 实际 `poseidon_parameters()` 导出：

- rate 2、capacity 1、8 full / 57 partial、alpha 17
- ARK / MDS / field modulus 均来自 Arkworks 参数生成
- 参数文件：`testdata/poseidon_parameters.json`
- SHA-256：`cc9584221546dfeb1323f26264614941616d6701896fbe29e73c6ef93efdc4e0`

Python 独立实现 Arkworks `PoseidonSponge` 的 absorb、无填充、permute、squeeze 行为。

## 9. 跨语言向量

- 10 组固定输入，Rust `poseidon` 与 Python 输出逐一一致。
- 9 个 P2-A Public Inputs 由 Python 独立重算，与固定 Rust 产物完全一致（包括 Nullifier 公式对照；Runtime 不使用该重算）。
- 6 项承诺公式与 `public_inputs.json` 的 PI0–PI5 一致。
- 参数文件、VK、Proof、PI 的 SHA-256 与 manifest 一致。

## 10. 固定 Testdata

| 文件 | 大小 | SHA-256 |
| --- | --- | --- |
| `verification_key.bin` | 824 B | `4f879bb7d8b100de4467946a554a8fce12f4755b37e606d496f9009ba0151018` |
| `valid_proof.bin` | 192 B | `d12fe0767f4bb6cdc672664b731e508cdef0984e4f1448797330fd40331eb1c5` |
| `public_inputs.json` | 649 B | `032e6b1f18753b9406ca5b95f1a52b1b79dfe8263ce22948b3a145a2d92359b0` |

Manifest 记录 `parent_p2a_commit = 76a2770`、`circuit_version = p2-5-2-private-invocation-v1`、CSPRNG 一次性 Setup 方法、时间戳与 generator version。该 VK 仅为测试产物，不是生产 trusted setup。

## 11. PI 映射

| PI | 内容 | Runtime |
| --- | --- | --- |
| 0 | parent_commit | 与 RegistryRecordV1 比较 |
| 1 | child_commit | 与 Credential / Delegation 比较 |
| 2 | parent_scope_commit | 重算比较 |
| 3 | delegation_commit | 重算比较 |
| 4 | attribute_credential_commit | 组合重算比较 |
| 5 | invocation_commit | 重算比较 |
| 6 | policy_version | 与三份材料比较 |
| 7 | now | 有效期 + 30 秒新鲜度 |
| 8 | nullifier | 只校验编码，参与 Groth16 |

## 12. 时间与回拨

- 绝对 UTC/Unix 秒；不使用 monotonic clock 判断有效期。
- `AdmissionClock` 注入绝对时钟，持久化 `last_seen_abs`。
- `0 <= current_abs - proof_now <= 30`。
- 准入前检查窗口与回拨，Groth16 验证后再次检查并记录。
- 测试覆盖：过期、未生效、30 秒外、未来时间、回拨。

测试固定时钟为 `1_800_000_500`，因为 P2-A 固定 Witness 的有效期从 `1_800_000_000` 开始；未修改生产时钟。

## 13. 测试命令与原始结果

```
$env:PYTHONPATH="$PWD\src"; python -m unittest discover -s tests -p "test_p252_*.py"
Ran 49 tests ... OK

$env:PYTHONPATH="$PWD\src"; python -m unittest discover -s tests
Ran 2168 tests ... OK (skipped=193)

cargo test --release
1 passed; 0 failed
```

> 全量测试输出包含既有测试的本地 HTTP `ConnectionAbortedError` 日志，但进程退出码为 0，测试结果为 `OK`。

## 14. 性能（本地初步）

环境：Intel Core i7-14700，28 logical cores；Windows；rustc 1.98.1；Python 3.14.7；arkworks 0.5.0。

| 指标 | p50 | p95 |
| --- | --- | --- |
| 完整 Admission（含 Rust 子进程） | 27.943 ms | 28.818 ms |
| Groth16 verify CLI（含子进程） | 17.341 ms | 18.386 ms |
| 4 项承诺重算 | 16.061 ms | 16.784 ms |

这些数字是 Python + 子进程 + 测试产物的初步值，不是生产吞吐或密码学性能结论。

## 15. 安全边界与未实现

- 不执行工具，不产生执行副作用。
- 不实现全局 Nullifier Store、跨 Runtime 防重放、exactly-once。
- 不实现 Budget State Transition 或多 Child 全局额度守恒。
- 不实现 Authorization v3、Receipt v4。
- 不证明 Issuer/Registry 签名由 Groth16 验证。
- 不证明外部工具业务结果。
- 不实现生产 VK 轮换或分布式撤销。
- Poseidon 参数仍为原型参数，未做生产级密码学审计。

## 16. 证据标记

- **VERIFIED**：固定产物验证、49 项 P252 测试、全量 2168 项测试、Rust 固定产物测试、哈希对照、Git 差异。
- **REPORTED**：性能数字由本机 `bench.py` 采集，未做多机重复。
- **NOT IMPLEMENTED**：P3-B 及第 15 节列出的内容。

## 17. Commit

实现提交：`c3285053b8ee9a33e345134c8c9765f83fadaa8a`（`feat(p2.5.2): add P3-A runtime proof admission`）。

本报告以单独 docs 提交记录；最终 HEAD 以 `git log -1` 为准。未 push，未 merge。

## 18. P3-A-R1 加固

后续 `P3-A-R1` 在父提交 `20f181d` 上修复了两个边界问题：

- Invocation 五个参数、`cost`、`policy_version`、`proof_now`、`tool_id`、`schema_id` 现在严格限制在 u64 范围；`bool`、负数、浮点、字符串、超范围整数与域别名均在承诺重算前拒绝，Groth16 不会被调用。
- `CredentialRevocationStore.is_revoked()` 现在在同一读取事务内重新执行 `PRAGMA integrity_check` 与摘要校验，摘要不匹配、`store_meta` 缺失或数据库不可读时 fail closed。

实现提交：`f2c3982eb0dde07ec0c4ffd1ea4299c8a9be325f`。详见 `reports/P3_A_R1_HARDENING_REPORT.md`。
