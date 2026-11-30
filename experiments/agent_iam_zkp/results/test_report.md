# P2.1 测试与性能报告

## 1. 结论

```text
P2_1_STATUS = PASS（最小可运行原型）
PROTOTYPE  = 真实 Groth16 R1CS Setup / Prove / Verify
TESTS      = 10 passed / 0 failed
PAPER_GO   = NO
PRODUCTION_GO = NO
SECURITY_CLAIM_GO = NO
```

本阶段产生了一份真实运行的 Groth16 授权证明原型。证明不是流程模拟，也没有用普通哈希校验、签名验证或 simulated Bulletproof envelope 替代。

---

## 2. 测试环境

- 日期：2026-11-30
- Rust：`cargo 1.98.1` / `rustc 1.98.1`
- Arkworks：`0.5.x`
- 证明系统：Groth16 over BLS12-381
- 执行模式：`cargo test --release -- --test-threads=1`
- 原始测试输出：`results/test_output.txt`
- 原始性能数据：`results/benchmark.csv`

---

## 3. 测试覆盖

| 用户要求 | 测试 | 结果 |
|---|---|---|
| 正确授权、正确操作，验证通过 | `positive::valid_authorization_proof_verifies` | PASS |
| 属性不满足策略 | `negative::attribute_policy_failure_is_rejected` | PASS |
| 操作超出授权范围 | `negative::scope_violation_is_rejected` | PASS |
| operation digest 被替换 | `negative::operation_digest_replacement_is_rejected` | PASS |
| nonce 被替换 | `negative::nonce_replacement_is_rejected` | PASS |
| 重复使用同一 nullifier | `replay::nullifier_replay_is_rejected` | PASS |
| 修改 witness | `negative::witness_modification_is_rejected` | PASS |
| 修改公共输入 | `negative::public_input_modification_is_rejected` | PASS |
| 公私有边界固定 | `positive::public_private_boundary_is_fixed` | PASS |
| 不同 nonce 是不同实例 | `replay::distinct_nonce_is_a_distinct_instance` | PASS |

合计：**10 passed / 0 failed / 0 ignored**。

测试含义：

- 前七个负例均在 Groth16 cryptographic verify 或 verifier 层被拒绝；
- `nullifier_replay_is_rejected` 说明授权 proof 仍可密码学验证，但 verifier 层的 nullifier ledger 阻止二次消费；
- `distinct_nonce_is_a_distinct_instance` 说明同一审批正文但不同 nonce 会产生不同 nullifier，形成不同授权实例。

---

## 4. 电路规模与性能

### 4.1 基础关系

| 指标 | 数值 |
|---|---:|
| 约束数 | 3,233 |
| R1CS instance variables | 6 |
| 语义公开输入 | 5 |
| witness variables | 3,233 |
| 语义 witness 字段 | 12 |
| 压缩 proof 大小 | 192 bytes |

说明：R1CS instance variables 为 6，是因为 Groth16/R1CS instance 包含一个常量变量；对外语义公开输入仍为 5 个。

### 4.2 原始结果摘要

每个 variant 运行 3 次。下表取中位数；完整逐次数据在 `benchmark.csv`。

| variant | extra constraints | 总约束数 | Setup 中位数 | Prove 中位数 | Verify 中位数 | proof bytes |
|---|---:|---:|---:|---:|---:|---:|
| base | 0 | 3,233 | 129 ms | 150 ms | 4 ms | 192 |
| plus_1000 | 1,000 | 5,233 | 150 ms | 182 ms | 4 ms | 192 |
| plus_5000 | 5,000 | 13,233 | 238 ms | 261 ms | 4 ms | 192 |

观察：

- 约束数从 3,233 增至 13,233（约 4.09×），Prove 中位数从 150 ms 增至 261 ms（约 1.74×）；
- Setup 随约束数增长，从 129 ms 增至 238 ms；
- Verify 在本机毫秒分辨率下保持 4 ms，groth16 短证明/快验证特征与预期一致，但本阶段不据此声明普遍性能优势；
- proof 大小在三个 variant 中均为 192 bytes，符合 Groth16 固定大小证明的特征。

### 4.3 计时口径

- Setup、Prove、Verify 使用 `std::time::Instant`；
- Verify 计时包含 `prepare_verifying_key`，不包含测试构造开销；
- 计时单位为毫秒，存在操作系统调度噪声；
- 每次 prove 使用固定 seed 的 `StdRng`，保证可重复；
- 性能数字仅适用于该机器、该依赖版本和该最小关系。

---

## 5. 已由电路约束的内容

1. 私有属性 `clearance` 的 bit 分解正确性；
2. 策略关系 `clearance ∈ {3,4,5}`；
3. `op ∈ {1,2}`、`target ∈ {1,2,3}` 的良构性；
4. 本次 `op` / `target` 与审批承诺中的授权值相等；
5. `holder_commit = Poseidon(holder_secret, holder_blinding)`；
6. `approval_commit = Poseidon(authorized_op, authorized_target, nonce, policy_version, holder_commit)`；
7. `op_digest = Poseidon(op, target, nonce, request_ref)`；
8. `nullifier = Poseidon(domain, nonce, holder_secret)`；
9. 公开输入与上述电路内计算值逐项相等。

---

## 6. 未实现 / 未声称的内容

### 6.1 未实现

| 项目 | 状态 |
|---|---|
| 电路内凭证签名验证 | 未实现 |
| 撤销状态 / status root | 未实现 |
| Merkle 路径 | 未实现 |
| 动态策略承诺与策略隐藏 | 未实现 |
| Provider 执行证明 / `R_exec_link` | 未实现 |
| 跨系统崩溃恢复 | 未实现 |
| 真实 IAM Provider 集成 | 未实现 |

### 6.2 外部信任锚

`public.approval_commit` 的真实来源由 `ApprovalAnchorRegistry` 提供。本原型使用 `InMemoryApprovalRegistry`，verifier 检查 `approval_id → approval_commit` 映射。这个检查：

- 是外部 registry 检查，不是 ZK 电路约束；
- 不构成“凭证签名已在电路内验证”；
- 不声称 issuer/approver 私钥泄露或误签问题已解决。

### 6.3 不声称

- 不声称形式化 soundness 或 zero-knowledge；
- 不声称匿名性；
- 不声称 Groth16 优于 Halo2 / PLONK；
- 不声称已证明 Provider 执行、状态变更或恢复链；
- 不声称生产可用。

---

## 7. 阶段判断

```text
P2.1_MINIMAL_PROTOTYPE = PASS
NEXT_STEP = 由用户决定是否进入 P2.2（路线比较或关系扩展）
```

本阶段已经达到用户设定的核心目标：**先让一份真实 ZKP 授权关系运行起来，并用正负例和性能数据决定下一步。**
