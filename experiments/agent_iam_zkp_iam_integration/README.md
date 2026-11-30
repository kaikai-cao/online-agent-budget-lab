# P2.2 — Groth16 × Agent IAM 执行链集成验证

把 P2.1.1 的真实 Groth16 授权证明接入 S5.2 的 IAM mutation 执行链，验证核心命题：

> 一份通过验证的授权证明可以被严格绑定到唯一一次 IAM 操作；Provider 响应丢失和 Journal 恢复时，同一授权实例可恢复同一操作，但不能授权不同操作。

这是**可运行实验原型**，不是论文结论、生产系统或安全证明。

## 1. 目录结构

```text
experiments/agent_iam_zkp_iam_integration/
├── Cargo.toml
├── src/
│   ├── lib.rs
│   ├── bridge.rs          # IAM 请求 -> P2.1.1 电路字段映射（编码层）
│   ├── authorization.rs   # 授权门禁：字段绑定 + P2.1.1 verify + nullifier 消费
│   ├── nullifier_store.rs # SQLite 持久化 nullifier（事务 + 唯一约束）
│   └── bin/zkcli.rs       # JSON CLI 桥接（map/setup/prove/gate/store/init-db）
├── tests/
│   ├── valid_execution.rs
│   ├── invalid_authorization.rs
│   ├── operation_binding.rs
│   ├── recovery.rs
│   └── replay.rs
├── python/
│   ├── zk_gate.py         # 调用 Rust CLI 的薄封装
│   ├── integration.py     # ZK gate x IAM executor 端到端组装
│   ├── scenarios.py       # T1-T8 + 并发场景
│   └── performance.py     # 三路性能比较
├── run_experiment.py      # 主驱动
├── write_summary.py       # 从 raw_runs.json 生成 summary.md
└── results/
    ├── raw_runs.json
    ├── benchmark.csv
    ├── test_output.txt
    ├── summary.md
    └── SHA256SUMS.txt
```

## 2. 依赖与保护边界

只读复用、不修改：

- `experiments/agent_iam_zkp/`（P2.1.1 冻结 Groth16 原型，作为 path dependency 直接调用其 `verifier`、`prover`、`relation`）；
- `experiments/iam_mutation_recovery/`（S5.2 IAM 流程：Approval/Provider/Journal/Receipt/Executor）；
- `src/online_budget/`（canonical 编码）。

所有新增代码仅位于本目录。P2.1、P2.1.1、P2.0、S5.2、main 与冻结实验未改。

## 3. 字段映射（关键接口）

| IAM 字段 | P2.1.1 电路字段 | 编码 | 电路内证明？ |
|---|---|---|---|
| operation AddMember/RemoveMember | `op`/`authorized_op` | 1/2 | 是 |
| group_id | `target`/`authorized_target` | 受控 registry -> 1/2/3 | 是 |
| member_id, group_id, request_ref, request_digest, scope, if_match, approval digest/nonce | `request_ref` (Fr) | SHA256(DOMAIN‖0x00‖canonical_json(all)) mod Fr | **否**：电路证明的是这些 Fr 的 Poseidon 关系，不是 SHA-256 原像 |
| approval nonce | `nonce` (私有 Fr) | SHA256 确定性派生 | 进入 approval_commit/op_digest/nullifier |
| prover seed | `holder_secret` (私有 Fr) | SHA256 派生 | 进入 nullifier，不入公开输入 |
| approval digest | `approval_id` (公开) | SHA256 -> Fr | registry 锚定 |

完整映射可复核：`zkcli map` 输出所有派生值。

**接口边界**：SHA-256 原像不在电路内证明；受控 group registry 仅 3 个 group；operation 仅 AddMember/RemoveMember；Ed25519 审批签名在 IAM 层验证而非电路内。这些都不是本阶段新增的 ZK 声称。

## 4. 门禁与 nullifier 规则

门禁顺序（严格）：

1. 从 IAM 请求 + 审批重算期望公开输入，逐字段比对（`REJECT_FIELD_BINDING`）；
2. 调用 P2.1.1 `cryptographic_verify`（真 Groth16 verify，`REJECT_INVALID_PROOF`）；
3. 仅在 proof 有效后消费 SQLite nullifier；
4. 才调用 `RemoteIamCommandExecutor.execute()`。

nullifier 消费规则（SQLite `BEGIN IMMEDIATE` + PRIMARY KEY + UNIQUE）：

| 情况 | 判定 |
|---|---|
| 首次验证操作 A | `ACCEPT_FIRST` |
| 同 nullifier + 同 operation_id + 同 binding_digest | `RECOVERY_ALLOWED` |
| 同 nullifier + 不同 operation_id | `REJECT_OPERATION_MISMATCH` |
| 同 nullifier + 同 operation_id + 不同 binding_digest | `REJECT_BINDING_MISMATCH` |
| 无效 proof | 不消费 nullifier（verify-first） |

「允许恢复」不是重新授权，而是恢复同一个已授权操作实例。

## 5. 运行方式

```bash
# 1) Rust 单元测试
cargo test --manifest-path experiments/agent_iam_zkp_iam_integration/Cargo.toml --release -- --test-threads=1

# 2) 主实验（T1-T8 + 并发 + 三路性能 + 生成所有结果）
PYTHONPATH="<repo>;<repo>/src" python experiments/agent_iam_zkp_iam_integration/run_experiment.py
```

Windows 下 CLI 二进制为 `target/release/zkcli.exe`，由 `zk_gate.py` 自动定位。

## 6. 当前验收状态

```text
P2_2_OVERALL          = PASS
RUST_UNIT_TESTS       = 17 passed / 0 failed
SCENARIOS             = 10/10 passed（T1-T8 + C1-C2 并发）
REAL_GROTH16_VERIFIER = YES（P2.1.1 verifier::cryptographic_verify）
PAPER_GO              = NO
PRODUCTION_GO         = NO
SECURITY_CLAIM_GO     = NO
```

详细结论见 `results/summary.md`；原始样本见 `results/raw_runs.json`、`results/benchmark.csv`、`results/test_output.txt`。

## 7. 边界声明

- 不声称形式化 soundness / zero-knowledge、生产安全或匿名性；
- 不声称 SHA-256 原像或成员字段在电路内被证明；
- 不把 ZKP 当作 Provider 执行证明；Provider evidence 仍是独立信任源；
- 不声称 Groth16 优于 Halo2/PLONK，不声称普遍性能优势；
- nullifier 一致性限于 SQLite 单文件事务，不证明分布式原子性；
- 未实现撤销电路、Merkle 状态路径、动态策略隐藏、Halo2 比较、真实 SCIM 部署。
