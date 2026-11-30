# P2.2 — Groth16 授权证明与 Agent IAM 执行链集成验证

## 0. 结论

```text
P2_2_OVERALL           = PASS
RUST_UNIT_TESTS        = 17 passed / 0 failed（8 个 ok 结果行）
SCENARIOS              = 10/10 passed
REAL_GROTH16_VERIFIER  = YES（调用 P2.1.1 verifier::cryptographic_verify）
PAPER_GO               = NO
PRODUCTION_GO          = NO
SECURITY_CLAIM_GO      = NO
```

P2.2 把 P2.1.1 的真实 Groth16 授权证明接入了 S5.2 的 IAM mutation 执行链，
并在可运行实验中回答了核心问题：**一份通过验证的授权证明可以被严格绑定到唯一一次 IAM 操作；
Provider 响应丢失和 Journal 恢复时，同一授权实例可恢复同一操作，但不能授权不同操作。**

这个结论成立有明确前提：字段绑定是「P2.1.1 电路约束 + 确定性桥接编码 + 可信 registry 锚点」的组合，
其中 SHA-256 原像不在电路内证明（见 §5 接口边界）。本阶段不夸大这一点。

## 1. 字段映射（IAM 请求 -> P2.1.1 电路）

| IAM 字段 | 电路字段 | 编码方式 | 是否在电路内证明 |
|---|---|---|---|
| `operation` (AddMember/RemoveMember) | `op` / `authorized_op` | 1 / 2 | 是：op ∈ {1,2} 且 op == authorized_op |
| `group_id` | `target` / `authorized_target` | 受控 registry -> 1/2/3 | 是：target ∈ {1,2,3} 且 target == authorized_target |
| `member_id`, `group_id`, `request_ref`, `request_digest`, scope, `if_match`, approval digest/nonce | `request_ref` (Fr) | SHA256(DOMAIN ‖ 0x00 ‖ canonical_json(全部字段)) mod Fr | 否（编码在电路外，电路证明 Poseidon 关系） |
| approval nonce | `nonce` (Fr, 私有) | SHA256 确定性派生 | 电路内进入 approval_commit/op_digest/nullifier |
| prover 私有种子 | `holder_secret` (Fr, 私有) | SHA256 派生，不入公开输入 | 电路内进入 nullifier |
| approval digest | `approval_id` (公开) | SHA256 -> Fr | 由可信 registry 锚定 |

完整映射由 `src/bridge.rs` 生成并通过 `zkcli map` 输出，任何人可重算复核。
电路约束的 `op_digest = Poseidon(op, target, nonce, request_ref)` 和
`approval_commit = Poseidon(..., request_ref, ...)` 同时包含编码后的 `request_ref`，
因此改动 member_id/group_id/request_ref/operation 都会改变 op_digest 或 approval_commit。

## 2. 执行链绑定

```text
ZKAuthorization -> Journal INTENT -> Provider -> ProviderEvidence -> Journal RESULT -> Receipt
```

门禁顺序严格为：① 从 IAM 请求+审批重算期望公开输入并逐字段比对；
② 调用 P2.1.1 Groth16 verify；③ 仅在 proof 有效后消费 SQLite nullifier；
④ 才允许调用 `RemoteIamCommandExecutor.execute()`。
因此门禁拒绝时 Provider 不会收到请求。

Journal RESULT 中保存完整 Provider 签名事件，`recover_result()` 重新验证
Journal/Receipt/ProviderEvidence/授权实例的一致性；T1 的 audit 显示
Journal 的 operation_id/binding_digest 与授权实例一致（见 raw_runs.json）。

## 3. 场景结果

| 场景 | 预期 | 门禁判定 | 执行状态 | Provider dispatch / mutation | 通过 |
|---|---|---|---|---|---|
| T1 | EXECUTE_SUCCESS | ACCEPT_FIRST | SUCCEEDED | 1/1 | PASS |
| T2 | REJECT_BEFORE_DISPATCH | REJECT_FIELD_BINDING | NOT_EXECUTED | 0/0 | PASS |
| T3 | REJECT_BEFORE_DISPATCH | REJECT_FIELD_BINDING | NOT_EXECUTED | 0/0 | PASS |
| T4 | REJECT_BEFORE_DISPATCH | REJECT_FIELD_BINDING | NOT_EXECUTED | 0/0 | PASS |
| T5 | REJECT_BEFORE_DISPATCH | REJECT_FIELD_BINDING | NOT_EXECUTED | 0/0 | PASS |
| T6 | RECOVERY_NO_SECOND_MUTATION | RECOVERY_ALLOWED | RECOVERED | 1/1 | PASS |
| T7 | RECOVERY_AFTER_RESPONSE_LOST | RECOVERY_ALLOWED | SUCCEEDED | 2/1 | PASS |
| T8 | REJECT_PROOF_REUSE | REJECT_FIELD_BINDING | NOT_EXECUTED | 1/1 | PASS |
| C1 | ONE_ACCEPT_ONE_REJECT | ACCEPT_FIRST, REJECT_OPERATION_MISMATCH | - | nullifier rows=1 | PASS |
| C2 | ALL_RECOVERY_ACCEPTED | ACCEPT_FIRST, RECOVERY_ALLOWED, RECOVERY_ALLOWED, RECOVERY_ALLOWED | - | nullifier rows=- | PASS |

- T2–T5：无效/被替换的授权在 dispatch 前被拒绝，Provider dispatch=0、mutation=0。
- T6：重复提交同一实例 -> RECOVERY_ALLOWED，mutation 仅 1 次，nullifier consume_count=2。
- T7：Provider 已提交但响应丢失（dispatch=2、mutation=1），重试恢复成功且 mutation 仍为 1。
- T8：同一 proof 用于不同操作 -> 拒绝；操作 B 的 Provider dispatch/mutation 均为 0。
- C1：两个不同操作并发竞争同一 nullifier，恰好一个 ACCEPT_FIRST、一个 REJECT_OPERATION_MISMATCH（5/5 轮稳定）。
- C2：同一操作并发恢复 4 次全部接受，consume_count=4（5/5 轮稳定）。

## 4. 性能（原始样本见 raw_runs.json，每路 10 次）

| 路径 | 指标 | 中位数 | min | max | n |
|---|---|---:|---:|---:|---:|
| A 原始 IAM | A_total | 69.1 ms | 64.165 ms | 78.443 ms | 10 |
| B Groth16 门禁 wall | B_gate_wall | 32.591 ms | 30.722 ms | 34.895 ms | 10 |
| B 纯 Groth16 verify | B_groth16_verify | 3.0 ms | 2.0 ms | 3.0 ms | 10 |
| C 完整门禁 wall | C_gate_wall | 37.792 ms | 36.682 ms | 39.833 ms | 10 |
| C 纯 Groth16 verify | C_groth16_verify | 3.0 ms | 2.0 ms | 3.0 ms | 10 |
| C nullifier store | C_nullifier_store | 6.0 ms | 5.0 ms | 6.0 ms | 10 |

密码学原语：setup 136.267 ms，prove 700.241 ms（含 CLI 进程启动），
verify 3 ms，proof 192 bytes。

口径声明：B/C 的 gate wall 时间包含 Rust CLI 进程启动开销，这是桥接的真实成本，
不能等同于纯 Groth16 verify 成本；因此本阶段不声明任何普遍性能优势。

## 5. 接口边界与未实现（诚实声明）

- **SHA-256 原像不在电路内证明**：member_id/group_id/request_digest 经确定性 SHA-256→Fr 编码进入 request_ref，
  电路只证明这些 Fr 值的 Poseidon 关系。桥接编码可复核，但不是 ZK 证明。
- **受控 registry 限制**：电路 target ∈ {1,2,3}，只支持 3 个 group；operation 只支持 AddMember/RemoveMember。
- **审批签名仍在 IAM 层**：Ed25519 审批签名验证由现有 `ApprovalAuthority` 完成，未进电路。
- **ZKP 不是 Provider 执行证明**：Provider evidence 仍是独立信任来源；本原型不把 VerifyAuth 解释为执行成功。
- **nullifier 是 SQLite 单文件事务**：BEGIN IMMEDIATE + 唯一约束保证同进程/多进程单文件串行化，
  不证明分布式原子性或跨地域一致性。
- **并发测试是同机多线程驱动独立 CLI 进程**：不是分布式竞态证明。
- **未实现**：撤销电路、Merkle 状态路径、动态策略隐藏、Halo2 比较、真实 SCIM Provider 部署。
- **证明系统边界**：沿用 P2.1.1 的 Groth16/Poseidon 参数，不声称形式化 soundness/ZK 或生产安全。

## 6. 对五个研究问题的回答

1. **不公开完整身份属性下提供授权验证？** 部分成立：clearance 与 holder_secret 保持私有，
   公开输入只有 5 个 Fr；但 member_id 等并非「ZK 隐藏」，而是经桥接编码后不在公开输入中出现，
   其原像绑定不在电路内证明。
2. **与审批实例/操作摘要/执行证据正确绑定？** 在实验范围内成立：T1–T8 显示字段替换、proof 挪用均在
   dispatch 前被拒；Journal/Receipt/ProviderEvidence 交叉绑定通过。
3. **额外开销？** 纯 verify 中位数 3 ms、nullifier store 5–6 ms；含 CLI 进程启动的门禁 wall 32–38 ms；
   不声明普遍性能优势。
4. **故障恢复中保持授权实例一致性？** 成立：T6/T7/C2 证明同一实例可恢复同一操作且不产生第二次 mutation。
5. **相对原始 IAM 的收益与代价？** 收益：私有属性策略证明、实例级不可挪用（nullifier 绑定 operation_id+binding_digest）、
   可复核字段映射；代价：门禁延迟、受控 registry 限制、SHA-256 编码在电路外、桥接复杂度上升。

## 7. 阶段判断与下一步

```text
P2_2_END_TO_END_PROTOTYPE = PASS（可运行实验，非论文/生产结论）
NEXT = 由用户独立审查后决定：最小电路扩展（把 SHA-256 映射/成员字段纳入电路）
       或 Groth16 vs Halo2 同关系比较
```
