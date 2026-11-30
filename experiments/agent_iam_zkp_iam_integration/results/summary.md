# P2.2.1-T2.1.1 — Runtime Boundary Attack-Test Evidence Fix

## 0. 结论

```text
T2_1_1_OVERALL         = PASS
T2_1_1_C11_REAL_INPUT  = PASS
T2_1_1_C12_REAL_INPUT  = PASS
T2_1_1_EVIDENCE_FIX    = PASS
RUST_TESTS             = 132 passed / 0 failed（T1/T1.1 基线 71 + T2 39 + T2.1 22）
SCENARIOS              = 10/10 passed
VERIFIER_TRUST_ROOT    = PINNED_BY_CLI_CONFIG
ANCHOR_TRUST_ARGS      = PINNED_BY_CLI_STARTUP
ANCHOR_KEYPAIR_BINDING = PASS
TRUSTED_TIME_SOURCE    = CLI_STARTUP_CLOCK
REQUEST_PATH_INJECTION = IGNORED
REQUEST_TIME_INJECTION = IGNORED
ANCHOR_VALIDITY_BOUND  = MIN(APPROVAL_EXPIRY, CREDENTIAL_EXPIRY)
NULLIFIER_DB           = PINNED_BY_CLI_STARTUP
EXECUTION_GATE_CONSUME = MANDATORY
VERIFY_ONLY_PATH       = SEPARATE_BENCHMARK_ONLY
REAL_GROTH16_VERIFIER  = YES（调用 P2.1.1 verifier::cryptographic_verify）
APPROVAL_SIGNATURE     = VERIFIED_BY_AISSUER
ANCHOR_ISSUER          = INDEPENDENT_ED25519
TRUSTED_APPROVAL_ANCHOR= ACHIEVED_IN_EXPERIMENT
P2_2_1_T2_1_1          = PASS（实验范围）
PAPER_GO               = NO
PRODUCTION_GO          = NO
SECURITY_CLAIM_GO      = NO
```

P2.2.1-T2.1 只修复 T2 独立审查发现的运行时信任边界：Anchor Issuer 的
config/trust/secret 不再由普通请求 stdin 决定；Anchor 私钥派生公钥必须与
启动配置固定公钥一致；当前时间由可信 CLI 启动参数/系统时钟提供，普通请求不能回拨；
Anchor 有效期被限制在 Approval 与 Credential 有效期内；Verifier 的 nullifier DB
由启动参数固定，普通 Gate 必须消费，verify-only 仅作为独立 benchmark 路径。
P2.1.1 电路、IAM 原始 14 字段协议和 T2 冻结提交均未改动。

P2.2.1-T2.1.1 只修复 T2.1 独立审查指出的 C11/C12 测试证据缺口：`CliEnv::gate()` 与
`CliEnv::verify()` 不再过滤请求中的 `skip_consume`、`db_path`、`now` 字段，攻击字段被
完整写入真实 `zkcli gate-anchor` 的 stdin；C11/C12 同时断言真实 Nullifier DB 记录与
同操作恢复决策。生产实现、CLI 启动参数信任边界和电路均未改动。

结论成立有明确前提：`config_digest` 仍是本地实验 self-digest，不是独立签名的信任锚；
CLI 进程拆分不是 OS/容器/硬件隔离；Credential 仍公开 tenant/request 上下文。
不声称生产 PKI、形式化 soundness / ZK / 匿名性或普遍性能优势。

## 1. 字段映射（IAM 请求 -> P2.1.1 电路）

| IAM 字段 | 电路字段 | 编码方式 | 是否在电路内证明 |
|---|---|---|---|
| `operation` (AddMember/RemoveMember) | `op` / `authorized_op` | 1 / 2 | 是：op ∈ {1,2} 且 op == authorized_op |
| `group_id` | `target` / `authorized_target` | 受控 registry -> 1/2/3 | 是：target ∈ {1,2,3} 且 target == authorized_target |
| `member_id`, `group_id`, `request_ref`, `request_digest`, scope, `if_match`, approval digest/nonce | `request_ref` (Fr) | SHA256(DOMAIN ‖ 0x00 ‖ canonical_json(全部字段)) mod Fr | 否（编码在电路外，电路证明 Poseidon 关系） |
| approval nonce | `nonce` (Fr, 私有) | SHA256 确定性编码 | 电路内进入 approval_commit/op_digest/nullifier |
| AA 私有属性 witness | 承诺值（公开） | AA 签发进程生成 attribute_blinding；holder 进程生成 holder secrets | 电路重算承诺，witness 不输出 |
| approval digest | `approval_id` (公开) | SHA256 -> Fr | 由 AA 凭证公开输入锚定 |

公开映射由 `zkcli map` 输出；AA 私有 handle 与 holder 私有 witness 分别写入受控本地文件，
只在 prover CLI 进程内合并，不进入 stdout、日志或实验记录。
电路约束的 `op_digest = Poseidon(op, target, nonce, request_ref)` 和
`approval_commit = Poseidon(..., request_ref, ...)` 同时包含编码后的 `request_ref`，
因此改动 member_id/group_id/request_ref/operation 都会改变 op_digest 或 approval_commit。

## 2. 执行链绑定

```text
ZKAuthorization -> Journal INTENT -> Provider -> ProviderEvidence -> Journal RESULT -> Receipt
```

T2.1 门禁顺序严格为：① 从 CLI 启动参数固定 `--verifier-config`、`--anchor-issuer-config`、
`--aa-trust-config`、`--anchor-secret`、`--nullifier-db` 与可信 `--now`；
② 启动即校验 Anchor 私钥派生公钥与配置固定公钥一致；③ 验 Anchor 签名/时间/issuer 并逐字段对齐
Credential、Approval digest 与五个公开输入；④ 验 AA 凭证签名与上下文；
⑤ 调用 P2.1.1 Groth16 verify；⑥ 仅在 proof 有效后消费固定 SQLite nullifier；
⑦ 才调用 `RemoteIamCommandExecutor.execute()`。请求中的 config/trust/secret/db 路径、`now`、
`skip_consume` 均被忽略；verify-only 只走独立 benchmark 命令，不进入执行 Gate。
因此门禁拒绝时 Provider 不会收到请求。

Journal RESULT 中保存完整 Provider 签名事件，`recover_result()` 重新验证
Journal/Receipt/ProviderEvidence/授权实例的一致性；T1 的 audit 显示
Journal 的 operation_id/binding_digest 与授权实例一致（见 raw_runs.json）。

## 3. 场景结果

| 场景 | 预期 | 门禁判定 | 执行状态 | Provider dispatch / mutation | 通过 |
|---|---|---|---|---|---|
| T1 | EXECUTE_SUCCESS | ACCEPT_FIRST | SUCCEEDED | 1/1 | PASS |
| T2 | REJECT_BEFORE_DISPATCH | REJECT_ANCHOR_PUBLIC_INPUT | NOT_EXECUTED | 0/0 | PASS |
| T3 | REJECT_BEFORE_DISPATCH | REJECT_ANCHOR_PUBLIC_INPUT | NOT_EXECUTED | 0/0 | PASS |
| T4 | REJECT_BEFORE_DISPATCH | REJECT_ANCHOR_PUBLIC_INPUT | NOT_EXECUTED | 0/0 | PASS |
| T5 | REJECT_BEFORE_DISPATCH | REJECT_ANCHOR_PUBLIC_INPUT | NOT_EXECUTED | 0/0 | PASS |
| T6 | RECOVERY_NO_SECOND_MUTATION | RECOVERY_ALLOWED | RECOVERED | 1/1 | PASS |
| T7 | RECOVERY_AFTER_RESPONSE_LOST | RECOVERY_ALLOWED | SUCCEEDED | 2/1 | PASS |
| T8 | REJECT_PROOF_REUSE | REJECT_ANCHOR_APPROVAL | NOT_EXECUTED | 1/1 | PASS |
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
| A 原始 IAM | A_total | 102.803 ms | 81.479 ms | 145.47 ms | 10 |
| B Groth16 门禁 wall | B_gate_wall | 35.805 ms | 32.575 ms | 37.441 ms | 10 |
| B 纯 Groth16 verify | B_groth16_verify | 4.0 ms | 3.0 ms | 5.0 ms | 10 |
| B Anchor 签发（含 CLI 启动） | B_anchor_issue | 26.297 ms | 24.887 ms | 27.561 ms | 10 |
| B Anchor 验签 | B_anchor_verify | 3.0 ms | 3.0 ms | 4.0 ms | 10 |
| C 完整门禁 wall | C_gate_wall | 47.392 ms | 42.778 ms | 52.653 ms | 10 |
| C 纯 Groth16 verify | C_groth16_verify | 4.0 ms | 4.0 ms | 4.0 ms | 10 |
| C Anchor 签发（含 CLI 启动） | C_anchor_issue | 26.752 ms | 25.09 ms | 34.371 ms | 10 |
| C Anchor 验签 | C_anchor_verify | 3.0 ms | 2.0 ms | 3.0 ms | 10 |
| C nullifier store | C_nullifier_store | 10.0 ms | 6.0 ms | 16.0 ms | 10 |

密码学原语：setup 149.175 ms，prove 799.217 ms（含 CLI 进程启动），
verify 4 ms，proof 192 bytes。

口径声明：B/C 的 gate wall 时间包含 Rust CLI 进程启动开销，这是桥接的真实成本，
不能等同于纯 Groth16 verify 成本；因此本阶段不声明任何普遍性能优势。

## 5. 接口边界与未实现（诚实声明）

- **SHA-256 原像不在电路内证明**：member_id/group_id/request_digest 经确定性 SHA-256→Fr 编码进入 request_ref，
  电路只证明这些 Fr 值的 Poseidon 关系。桥接编码可复核，但不是 ZK 证明。
- **受控 registry 限制**：电路 target ∈ {1,2,3}，只支持 3 个 group；operation 只支持 AddMember/RemoveMember。
- **审批签名在 Anchor Issuer 验证**：使用原始 IAM 14 字段 payload 的规范 JSON 字节和可信公钥验 Ed25519；签名验证未进电路。
- **信任配置是本地实验配置**：固定路径来自 CLI 启动参数，配置含 self-digest；不是独立签名信任锚，也不是生产 PKI。
- **Anchor Issuer 启动边界**：config/trust/secret 由启动参数固定；私钥派生公钥与配置固定公钥必须一致；请求侧同名路径被忽略。
- **时间边界**：`now` 来自 CLI 启动参数或系统时钟，普通请求字段不能回拨；Anchor 签发与验证使用可信时间。
- **有效期包含**：Anchor 签发时间必须在 Approval/Credential 有效期内，过期不晚于二者最早过期；Verifier 用可信时间复核。
- **Gate 消费边界**：nullifier DB 由启动参数固定；普通 Gate 强制 consume，请求 `skip_consume` 被忽略；verify-only 是独立 benchmark 命令。
- **AA/Prover 隔离是 CLI 进程级**：AA 私钥只在 aa-issue 进程读取；prove 进程只读取公开 Credential 与两个私有 handle。
- **联合键修复**：registry 以 (tenant_id, member_id) 精确匹配；跨 tenant 同名 member 不回退，不匹配返回同一 UnknownSubject。
- **ZKP 不是 Provider 执行证明**：Provider evidence 仍是独立信任来源；本原型不把 VerifyAuth 解释为执行成功。
- **nullifier 是 SQLite 单文件事务**：BEGIN IMMEDIATE + 唯一约束保证同进程/多进程单文件串行化，
  不证明分布式原子性或跨地域一致性。
- **并发测试是同机多线程驱动独立 CLI 进程**：不是分布式竞态证明。
- **未实现**：撤销电路、Merkle 状态路径、动态策略隐藏、Halo2 比较、真实 SCIM Provider 部署。
- **证明系统边界**：沿用 P2.1.1 的 Groth16/Poseidon 参数，不声称形式化 soundness/ZK 或生产安全。

## 6. 对五个研究问题的回答

1. **不公开完整身份属性下提供授权验证？** 部分成立：属性与 holder 秘密保持私有，
   公开输入只有 5 个 Fr；但 member_id 等并非「ZK 隐藏」，而是经桥接编码后不在公开输入中出现，
   其原像绑定不在电路内证明。
2. **与审批实例/操作摘要/执行证据正确绑定？** 在实验范围内成立：T1–T8 显示字段替换、proof 挪用均在
   dispatch 前被拒；Journal/Receipt/ProviderEvidence 交叉绑定通过。
3. **额外开销？** 纯 verify、nullifier store 与门禁 wall 的中位数见第 4 节原始样本；
   gate wall 含 CLI 进程启动开销，不声明普遍性能优势。
4. **故障恢复中保持授权实例一致性？** 成立：T6/T7/C2 证明同一实例可恢复同一操作且不产生第二次 mutation。
5. **相对原始 IAM 的收益与代价？** 收益：私有属性策略证明、实例级不可挪用（nullifier 绑定 operation_id+binding_digest）、
   可复核字段映射；代价：门禁延迟、受控 registry 限制、SHA-256 编码在电路外、桥接复杂度上升。

## 7. 阶段判断与下一步

```text
P2_2_1_T2_1_1           = PASS（实验范围；非论文/生产/形式化安全结论）
T2_1_1_C11_REAL_INPUT   = PASS
T2_1_1_C12_REAL_INPUT   = PASS
ANCHOR_RUNTIME_BOUNDARY = CLOSED_IN_EXPERIMENT
TRUSTED_APPROVAL_ANCHOR = ACHIEVED_IN_EXPERIMENT
NEXT = 等待用户独立审查；未经审查不得进入 T3
```
