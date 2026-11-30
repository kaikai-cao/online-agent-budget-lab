# P2.1.1 — Minimal Groth16 Authorization Prototype（审批实例绑定修正版）

这是一个**真实可运行**的 Groth16 R1CS 原型，用于验证 P2.0 中 `R_auth` 的最小可实现子关系。它不是模拟证明，也不是生产系统。

P2.1 的工程原型保留；P2.1.1 只修正用户独立审查发现的两个授权语义缺口：

- `clearance` 原先未进入 `approval_commit`，Agent 可以自行选择属性值；
- `request_ref` 原先未进入 `approval_commit`，无法证明该请求引用是审批时确定的值。

## 1. 本原型证明了什么

电路约束一个最小授权关系：

- 私有属性 `clearance` 满足固定策略 `clearance ∈ {3,4,5}`；
- `clearance` 在电路内由带盲化的 `attribute_commit = Poseidon(clearance, attribute_blinding)` 打开；
- `attribute_commit` 与 `request_ref` 都折入 `approval_commit`，因此 prover 不能自行替换已审批的属性值或请求引用；
- 具体 `op` 与 `target` 覆盖授权范围（等于审批承诺中的授权值）；
- 操作摘要 `op_digest` 由 `(op, target, nonce, request_ref)` 通过 Poseidon 绑定；
- nullifier 由 `(nonce, holder_secret)` 绑定，且 holder secret 通过 holder commitment 进入审批承诺；
- verifier 独立使用 Groth16 verify，不读取 prover 的 witness。

公开输入只有 5 个：

```text
approval_id, approval_commit, policy_version, op_digest, nullifier
```

私有 witness 有 13 个字段，身份属性、属性盲化因子、nonce、holder secret、操作和目标字段均不在公开输入中。

## 2. 外部信任锚

`approval_commit` 由 `ApprovalAnchorRegistry` 从外部提供。verifier 检查 `approval_id → approval_commit` 映射，因此：

- authority/registry 负责在生成 `approval_commit` 前验证属性、授权范围与 `request_ref`；
- 本原型只保证 prover 不能偏离 authority 已经承诺的值；
- 该检查是外部信任锚，不是 ZK 电路约束，也不等于电路内验证了凭证签名。

## 3. 明确未实现的内容

以下内容**没有在电路中实现**，也没有用普通判断冒充 ZK 证明：

| 项目 | 状态 | 说明 |
|---|---|---|
| 凭证 / 审批签名验证 | 未进电路 | 使用可信 registry 提供 `approval_commit` |
| 撤销状态 | 未实现 | 无 status root / revocation list |
| Merkle 路径 | 未实现 | 无 key root、status root 或 provider root 路径约束 |
| 动态策略隐藏 | 未实现 | 策略是固定关系 `clearance ∈ {3,4,5}` |
| Provider 执行证明 | 不在本电路 | `R_exec_link` 属于另一条关系，`VerifyAuth` 不等于执行成功 |
| 跨系统原子性 / exactly-once | 不声称 | nullifier ledger 只提供本原型的单次使用检查 |
| 跨进程持久化 nullifier ledger | 未实现 | 当前为内存 `HashSet`，不证明重启恢复或并发原子性 |
| 生产级随机盲化 | 未实现 | fixture 使用固定 blinding 保证可重复，字段按全域标量设计 |

## 4. 技术栈

- Rust 1.98.1
- Arkworks 0.5.x
- Groth16 over BLS12-381
- Poseidon（rate=2, capacity=1, alpha=17, full_rounds=8, partial_rounds=57）
- `ark-r1cs-std` / `ark-groth16` / `ark-crypto-primitives`

Poseidon 参数由 Arkworks Grain LFSR helper 确定性生成；本原型不声称这些参数经过生产级审计。

## 5. 目录结构

```text
experiments/agent_iam_zkp/
├── Cargo.toml
├── Cargo.lock
├── src/
│   ├── lib.rs
│   ├── relation.rs       # 公开输入 / witness / 原生承诺计算
│   ├── circuit.rs        # R1CS 约束
│   ├── prover.rs         # 真实 Groth16 setup/prove
│   ├── verifier.rs       # 独立 verifier + registry + nullifier ledger
│   └── bin/benchmark.rs  # 原始性能数据生成
├── tests/
│   ├── common/mod.rs
│   ├── positive.rs
│   ├── negative.rs
│   └── replay.rs
└── results/
    ├── benchmark.csv
    ├── test_output.txt
    ├── test_report.md
    └── SHA256SUMS.txt
```

## 6. 运行命令

```bash
cargo test --manifest-path experiments/agent_iam_zkp/Cargo.toml --release -- --test-threads=1

P2_1_RESULTS_DIR="<abs>/experiments/agent_iam_zkp/results" \
cargo run --release --manifest-path experiments/agent_iam_zkp/Cargo.toml --bin benchmark
```

`P2_1_RESULTS_DIR` 可省略，默认写入当前工作目录下的 `results/`。

## 7. 当前验收状态

- 正例：2/2 通过；
- 负例：8/8 通过（P2.1 的 6 项 + P2.1.1 新增 2 项）；
- 重放：2/2 通过；
- 合计：12/12 通过；
- 详细结果见 `results/test_report.md` 与 `results/test_output.txt`。

## 8. 边界声明

该原型只说明“一个真实 Groth16 授权关系可以运行，并且审批实例绑定与重放检查可按预期工作”。它不声称：

- soundness / zero-knowledge 的形式化证明；
- 生产安全；
- Groth16 优于 Halo2 / PLONK；
- 已证明 Provider 执行、状态变更或跨系统恢复；
- 已实现 P2.0 `relation_spec.md` 的完整关系。
