# P2.1.1 测试与性能报告

## 1. 结论

```text
P2_1_1_STATUS   = PASS（P2.1 授权语义缺口修正完成）
P2_1_BASELINE   = d95f9fd40e3f08c016f80e5943a3d967245a1b5a（保留，不改写）
BINDING_CLOSURE = PASS
TESTS           = 12 passed / 0 failed / 0 ignored
PAPER_GO        = NO
PRODUCTION_GO   = NO
SECURITY_CLAIM_GO = NO
```

P2.1.1 不否定 P2.1 的工程结论。P2.1 已证明“真实 Groth16 R1CS 原型可运行”；P2.1.1 只修正用户独立审查发现的两个授权语义缺口：

1. `clearance` 原先只在电路内检查策略区间，却没有进入 `approval_commit`，Agent 可以自行选择一个策略允许的属性值。
2. `request_ref` 原先只进入 `op_digest`，没有进入 `approval_commit`，无法证明该请求引用是审批时确定的值。

两者现在都通过电路内约束闭合，并由 verifier 侧的 registry anchor 检查承接。

---

## 2. 修改内容

### 2.1 带盲化的属性承诺

```text
attribute_commit = Poseidon(clearance, attribute_blinding)
```

- `attribute_blinding` 是全域标量 witness 字段；
- `attribute_commit` 在电路内重算并折入 `approval_commit`；
- prover 不能在不改变 `attribute_commit` 的情况下把 `clearance` 从审批承诺中的值替换成另一个值；
- 原型 fixture 使用固定 blinding 值以保证测试可重复，不声称生产级随机性。

### 2.2 request_ref 绑定

```text
approval_commit = Poseidon(
    authorized_op, authorized_target, nonce, policy_version,
    holder_commit, attribute_commit, request_ref
)
```

- `request_ref` 同时保留在 `op_digest = Poseidon(op, target, nonce, request_ref)` 中；
- 因此替换 `request_ref` 会同时破坏操作摘要和审批承诺，auditor 可用 registry 中的 `approval_commit` 拒绝该实例。

### 2.3 公开输入与私有 witness 边界

公开输入仍为 5 个，未增加：

```text
approval_id, approval_commit, policy_version, op_digest, nullifier
```

私有 witness 从 12 个字段增加到 13 个，新增 `attribute_blinding`。`clearance`、`request_ref`、nonce、holder secret、`op`、`target` 仍不在公开输入中。

---

## 3. 测试环境

- 日期：2026-11-30
- Rust：`cargo 1.98.1` / `rustc 1.98.1`
- Arkworks：`0.5.x`
- 证明系统：Groth16 over BLS12-381
- Poseidon：rate=2, capacity=1, alpha=17, full_rounds=8, partial_rounds=57
- 执行模式：`cargo test --release -- --test-threads=1`
- 原始测试输出：`results/test_output.txt`
- 原始性能数据：`results/benchmark.csv`

---

## 4. 测试覆盖

| 类别 | 测试 | 结果 |
|---|---|---|
| 正例 | `positive::valid_authorization_proof_verifies` | PASS |
| 正例 | `positive::public_private_boundary_is_fixed` | PASS（新增检查 `clearance` 与 `attribute_blinding` 仍为私有） |
| 负例（P2.1 保留） | `negative::attribute_policy_failure_is_rejected` | PASS |
| 负例（P2.1 保留） | `negative::scope_violation_is_rejected` | PASS |
| 负例（P2.1 保留） | `negative::operation_digest_replacement_is_rejected` | PASS |
| 负例（P2.1 保留） | `negative::nonce_replacement_is_rejected` | PASS |
| 负例（P2.1 保留） | `negative::witness_modification_is_rejected` | PASS |
| 负例（P2.1 保留） | `negative::public_input_modification_is_rejected` | PASS |
| 负例（P2.1.1 新增） | `negative::self_selected_clearance_is_rejected` | PASS |
| 负例（P2.1.1 新增） | `negative::unapproved_request_ref_is_rejected` | PASS |
| 重放 | `replay::nullifier_replay_is_rejected` | PASS |
| 重放（语义收窄） | `replay::distinct_nonce_is_a_distinct_instance` | PASS |

合计：**12 passed / 0 failed / 0 ignored**。

### 4.1 新增反例的针对性

两个新反例都包含“旧公式反事实”断言：

- 用 P2.1 的旧 `approval_commit` 公式重算，被替换前后的 commitment **相同**；
- 用 P2.1.1 的新公式重算，commitment **不同**；
- 在固定 registry anchor 下，Groth16 full verify 返回 `ProofInvalid`，nullifier ledger 未被消费。

这说明测试命中的正是 P2.1 的两个缺口，而不是依赖其他字段变化间接失败。

### 4.2 重放测试语义收窄

`distinct_nonce_is_a_distinct_instance` 现在明确建模**两个独立审批实例**：

- 不同 `approval_id`；
- 不同审批 nonce 与 `request_ref`；
- 不同 `approval_commit` 与 `nullifier`；
- 两个实例分别注册、分别验证、ledger 中留下两个不同 nullifier。

同一审批重复消费的行为由 `nullifier_replay_is_rejected` 单独刻画，不再由该测试暗示。

---

## 5. 电路规模与性能

### 5.1 基础关系

| 指标 | P2.1 | P2.1.1 |
|---|---:|---:|
| 约束数 | 3,233 | 4,038 |
| R1CS instance variables | 6 | 6 |
| 语义公开输入 | 5 | 5 |
| 语义 witness 字段 | 12 | 13 |
| 压缩 proof 大小 | 192 bytes | 192 bytes |

约束数增加 805，来自新增的 `attribute_commit` Poseidon 开口与折入 `approval_commit` 的额外输入。这里只报告规模变化，不据此声明性能优势。

### 5.2 原始结果摘要

每个 variant 运行 3 次。下表取中位数；完整逐次数据在 `benchmark.csv`。

| variant | extra constraints | 总约束数 | Setup 中位数 | Prove 中位数 | Verify 中位数 | proof bytes |
|---|---:|---:|---:|---:|---:|---:|
| base | 0 | 4,038 | 162 ms | 177 ms | 4 ms | 192 |
| plus_1000 | 1,000 | 6,038 | 204 ms | 212 ms | 4 ms | 192 |
| plus_5000 | 5,000 | 14,038 | 239 ms | 282 ms | 4 ms | 192 |

观察：

- 3 次重复只能作为初步基线，不构成稳定性能结论；
- proof 大小在三个 variant 中均为 192 bytes，符合 Groth16 固定大小证明特征；
- Verify 计时包含 `prepare_verifying_key`，在本机毫秒分辨率下保持 4–5 ms；
- 性能数字仅适用于该机器、该依赖版本与该最小关系。

---

## 6. 已由电路约束的内容

1. `clearance` 的 bit 分解正确性；
2. 策略关系 `clearance ∈ {3,4,5}`；
3. `clearance` 对 `attribute_commit` 的开口；
4. `op ∈ {1,2}`、`target ∈ {1,2,3}` 的良构性；
5. 本次 `op` / `target` 与审批承诺中的授权值相等；
6. `holder_commit = Poseidon(holder_secret, holder_blinding)`；
7. `approval_commit = Poseidon(authorized_op, authorized_target, nonce, policy_version, holder_commit, attribute_commit, request_ref)`；
8. `op_digest = Poseidon(op, target, nonce, request_ref)`；
9. `nullifier = Poseidon(domain, nonce, holder_secret)`；
10. 公开输入与上述电路内计算值逐项相等。

---

## 7. 外部信任锚与未实现边界

### 7.1 外部信任锚

verifier 通过 `ApprovalAnchorRegistry` 解析 `approval_id → approval_commit`。本原型使用 `InMemoryApprovalRegistry`。该检查：

- 是外部 trust anchor，不是 ZK 电路约束；
- 意味着 authority/registry 负责在生成 `approval_commit` 前验证属性、授权范围与 `request_ref`；
- 本原型只保证 prover 不能偏离 authority 已经承诺的值，不保证 authority 的验证本身正确；
- 不构成“凭证签名已在电路内验证”。

### 7.2 未实现

| 项目 | 状态 |
|---|---|
| 电路内凭证签名验证 | 未实现 |
| 撤销状态 / status root | 未实现 |
| Merkle 路径 | 未实现 |
| 动态策略承诺与策略隐藏 | 未实现 |
| Provider 执行证明 / `R_exec_link` | 未实现 |
| 跨系统崩溃恢复 | 未实现 |
| 真实 IAM Provider 集成 | 未实现 |
| 跨进程持久化 nullifier ledger / 并发原子性 | 未实现 |

### 7.3 不声称

- 不声称形式化 soundness 或 zero-knowledge；
- 不声称凭证真实性、撤销状态或 Provider 执行已被证明；
- 不声称 Groth16 优于 Halo2 / PLONK；
- 不声称生产可用或研究论文结论成立。

---

## 8. 阶段判断

```text
P2_1_1_BINDING_CLOSURE = PASS
NEXT_STEP = 由用户独立审查后决定是否进入 P2.2
```

P2.1 工程原型继续保留；P2.1.1 只把“当前声称已经实现的最小授权关系”做正确，不扩展到签名电路、Merkle 路径或撤销机制。
