# P4-B1 — End-to-End Multi-Operation Budget Exhaustion

**Status: READY_FOR_INDEPENDENT_REVIEW**

## 1. 实验目的与威胁边界

P4-A 审计指出：预算约束已有 Store 层测试，但缺少“多份真实 Groth16 proof 连续经过完整 Admission → Groth16 Verify → Dispatch → Budget Reservation”的端到端证据。

本实验验证的命题：

> 在当前单 delegation、单 SQLite Runtime 边界下，真实 Groth16 授权的多个不同 operation 可以累计消耗预算，并在预算不足时阻止后续 Handler 调用。

威胁边界：

- 攻击者持有合法凭证与 delegation，试图通过重复/变造请求超额执行工具。
- 三次请求的 proof、public inputs 均由同一测试 Setup 真实生成，未使用 MockVerifier、未复用同一份 proof、未只改 public inputs 冒充新 proof。
- 不覆盖：跨 delegation 总额守恒、跨数据库/跨节点防重放、同时改写数据库记录与摘要的攻击者、外部工具副作用。

## 2. 固定参数与三次 operation

| 项 | 值 |
| --- | --- |
| Delegation quota | 250 |
| 每次 cost | 100 |
| parent / scope / delegation / credential | 三次共用同一套（同一签名信封） |
| tool_id / schema_id | 7 / 9 |

| # | operation_id | operation_tag | args | cost |
| --- | --- | --- | --- | --- |
| 1 | `0123456789abcdef0123456789abcdef` | `0x0123456789abcdef0123456789abcdef` | (11,22,33,44,55) | 100 |
| 2 | `0123456789abcdef0123456789abcdf0` | `0x0123456789abcdef0123456789abcdf0` | (11,22,33,44,66) | 100 |
| 3 | `0123456789abcdef0123456789abcdf1` | `0x0123456789abcdef0123456789abcdf1` | (11,22,33,44,77) | 100 |

每次 operation 的 `operation_tag` 不同，因此 `invocation_commit`（PI5）与 Nullifier（PI8）均不同。

## 3. Proof 生成流程与共享 VK

新增测试用生成器：`experiments/p3_a_runtime_proof_admission/src/bin/p4_b1_proof_batch.rs`。

流程：

1. `Witness::valid()`，设置 `delegation.quota = 250`、`cost = 100`。
2. 取第一组 witness 的 `PublicInputs::from_witness()` 作为 `Circuit::setup_shape()`，执行**一次** `Groth16::setup`。
3. 用同一份 Proving Key 对三组 witness 分别 `Groth16::prove`。
4. 输出 `verification_key.bin`、`operation_{1,2,3}/proof.bin`、`public_inputs.json`、`manifest.json`。
5. Proving Key 不落盘、不提交；Setup 为一次性测试 Setup，**不是生产可信设置**。

Python 端使用生成的 `verification_key.bin` 构造 `RustGroth16Verifier`，三次验证共用同一 VK。

为让 `--bin p4-b1-proof-batch` 与任务包命令一致，`Cargo.toml` 增加了两个显式 `[[bin]]` 条目（原有默认二进制 + 新生成器），未新增依赖、未改依赖版本，`Cargo.lock` 无变化。

## 4. Proof 与 public inputs 摘要（一次代表性生成）

由于 Setup/Prove 使用 CSPRNG，proof 与 VK 的 SHA256 每次运行不同；public inputs 的 SHA256 是确定性的。

| # | proof SHA256 | public inputs SHA256 |
| --- | --- | --- |
| 1 | `fdcf0b8ff72f50cabf620f429382189b78f5d49047db52012b111aacbe0b4736` | `144ba58c24de27b1eb297d00c769e177283a3290a7068f415c6ac5162627aba0` |
| 2 | `a31d01b5008330d04782078e306abb9d1bf0e0ec98eee9f4160c573e3a806023` | `781c261bcc16188f3f1af3ceaff15a752634a44f22deb9e588306f9d70b7a1c1` |
| 3 | `5c702e04d779adee990c642b0bf0d82e5bb539828305c2868c59447610ad1cea` | `51acf7ac2cd6a0ac5ad91ca3dbaaa1c62cfc3fc089add27ffafb6960955ac6c3` |

- Verification key SHA256：`078c4b01ea8b9776f2108eb89dac62fc14507120134f5998ebaab46e6317bf98`
- 每份 proof 长度：192 bytes（BLS12-381 compressed）
- 三份 proof 两两不同；测试内也会实时重新生成并断言 SHA256 互不相同。

## 5. 三次 Admission / Verify / Reservation 结果

| # | Admission | Groth16 Verify | Budget Reservation | Handler |
| --- | --- | --- | --- | --- |
| 1 | accepted | True（真实 Rust 验证器） | 通过，consumed 100 | 执行 |
| 2 | accepted | True（真实 Rust 验证器） | 通过，consumed 200 | 执行 |
| 3 | 预算检查失败 | True（真实 Rust 验证器） | 拒绝：`BUDGET_EXCEEDED` | 未执行 |

- 三次 `verifier.verify()` 调用全部返回 True，说明第三份 proof 本身是有效的；拒绝原因不是“proof 无效”。
- 第三次调用顺序证据：invoke 前清空事件列表，调用后事件恰为 `["groth16_verify"]`，没有 `handler` 事件。

## 6. Handler 实际调用次数

- 恰好 **2 次**。
- 第 1、2 次收到的 args 分别与 manifest 中 operation 1、2 完全一致（逐元素相等）。

## 7. 最终 SQLite 状态

| 项 | 结果 |
| --- | --- |
| operation 1 执行记录 | `SUCCEEDED` |
| operation 2 执行记录 | `SUCCEEDED` |
| operation 3 执行记录 | 不存在 |
| `p252_budget_state.consumed` | 200 |
| `p252_budget_state.quota` | 250 |

预算只在 Reserve 成功时消费；第三次在插入执行记录前即回滚，未产生任何写入。

## 8. 第三次拒绝的位置

```
admission_start
 → 结构与承诺校验
 → Groth16 verify (True)
 → Registry 精确匹配
 → BEGIN IMMEDIATE: 重放检查通过 → 预算检查 200 + 100 > 250
 → BUDGET_EXCEEDED（回滚，无执行记录、无 Handler 调用）
```

因此可以排除“第三份 proof 无效所以没执行”的替代解释。

## 9. 实验限制

- 测试 Setup 由 CSPRNG 一次性生成，**不是生产可信设置**，不构成 ceremony 结论。
- 单 delegation、单 SQLite 文件、单机；不代表跨节点/跨租户的全局预算保证。
- 只验证授权与预算门禁；不验证外部工具的 exactly-once 副作用。
- 未覆盖跨 delegation 额度守恒、跨数据库防重放、预算表被直接篡改（P4-A 的 G-1/G-2/G-3）。
- 本实验不能表述为“证明了所有多 Agent 预算安全性”。

## 10. 测试命令与结果

```
cargo build --release --bin p4-b1-proof-batch
→ exit 0（生成器无 warning；仅有 P2.5.2 库的既有 warning）

python -m pytest tests/test_p252_budget_e2e.py -v
→ exit 0：2 passed in 2.65s
   test_generated_artifacts_are_three_distinct_operations PASSED
   test_three_operations_consume_budget_and_third_is_rejected PASSED

python -m pytest test_p252_admission.py test_p252_dispatch.py \
  test_p252_execution_store.py test_p252_r1_hardening.py \
  test_p252_envelope_credential.py test_p252_poseidon_vectors.py -q
→ exit 0：157 passed, 113 subtests passed in 6.51s

git diff --check
→ exit 0
```

## 11. 变更文件

```
experiments/p3_a_runtime_proof_admission/src/bin/p4_b1_proof_batch.rs   (新增)
experiments/p3_a_runtime_proof_admission/Cargo.toml                    (+9，显式 [[bin]]，无依赖变化)
tests/test_p252_budget_e2e.py                                          (新增)
reports/P4_B1_E2E_MULTI_OPERATION_BUDGET.md                            (新增)
```

未修改 `src/online_budget/`、电路、既有测试、数据库 Schema、历史报告与 main。

## 12. 证据等级

- **VERIFIED**：父提交、分支/Worktree、文件差异、提交结构、报告内容、生成器与测试源码。
- **REPORTED**：本地 Rust 构建、三份 proof 生成、三次真实 Groth16 验证、pytest 结果（2 passed；157 passed/113 subtests）。这些执行记录来自本地交付，尚未由独立审查方在同一 Worktree 复跑。
- **NOT IMPLEMENTED**：跨 delegation 预算守恒、跨数据库/全局防重放、预算与执行状态的防篡改摘要/外部锚点、工具结果凭证、崩溃恢复、exactly-once 外部副作用。
