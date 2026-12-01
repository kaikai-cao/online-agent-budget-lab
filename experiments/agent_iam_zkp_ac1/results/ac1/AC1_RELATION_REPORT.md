# P2.3.2.2-A — AC-1 Groth16 Relation 实现与正确性验证

- 阶段：`P2.3.2.2-A — AC-1 Groth16 Relation Implementation`
- 父提交：`f48d92170b644654547453976d1c0ba4ac5b11a7`
- 分支：`p2-3-2-2-a-ac1-groth16-relation`
- worktree：`D:\Research\online-agent-budget-lab-p2-3-2-2-a-ac1-groth16-relation`
- Relation ID：`p2-3-2-2-a-ac1-v1`
- Schema：`ac1-relation-v1`
- 曲线 / 证明系统：BLS12-381 / Groth16（Arkworks 0.5.0）
- 本阶段只验证密码学关系；未接入生产 IAM mutation、ProviderEvent、Journal、Receipt 或最小化 Anchor。

## 1. 结论摘要

AC-1 新 relation 已作为独立 Rust crate `experiments/agent_iam_zkp_ac1/` 实现并完成真实 Groth16 setup / prove / verify。合法 witness 满足 R1CS 且 verifier 接受；22 个定向负例均使 R1CS 不满足，Arkworks 0.5 的 `Groth16::prove` 因内置 satisfaction assert 直接拒绝生成 proof；另有一个“合法 proof + verifier public input 被篡改”用例证明 verifier 层也会拒绝。旧 VK 拒新 proof、新 VK 拒旧 proof 均成立。

新 relation 约束数为 `8850`，旧 P2.1.1 基线为 `4038`，增加 `4812`（约 `119%`）。新 proof 仍为 `192 B`，但 setup、prove、verify 均显著高于旧基线。本阶段不宣称形式化匿名性、不可关联性、生产安全或性能优势。

## 2. 实现边界与文件

新增独立 crate，不修改旧 Groth16 relation、P2.2/P2.2.1 生产集成路径、ProviderEvent schema、Journal/Receipt、P2.3.1 隐私基线或冻结研究文档。

关键文件：

```text
experiments/agent_iam_zkp_ac1/Cargo.toml
experiments/agent_iam_zkp_ac1/src/lib.rs
experiments/agent_iam_zkp_ac1/src/ac1_relation.rs
experiments/agent_iam_zkp_ac1/src/ac1_witness.rs
experiments/agent_iam_zkp_ac1/src/ac1_public_inputs.rs
experiments/agent_iam_zkp_ac1/src/ac1_circuit.rs
experiments/agent_iam_zkp_ac1/src/ac1_io.rs
experiments/agent_iam_zkp_ac1/src/bin/ac1_benchmark.rs
experiments/agent_iam_zkp_ac1/tests/ac1_relation.rs
experiments/agent_iam_zkp_ac1/tests/ac1_cross_key.rs
experiments/agent_iam_zkp_ac1/results/ac1/*
```

`agent-iam-zkp-ac1` 复用 `agent-iam-zkp` 的 Arkworks 版本、BLS12-381 曲线和 Poseidon 参数；旧 crate 仅通过 path dependency 用于交叉密钥测试，未被修改。

## 3. 字段编码与 domain separation

UTF-8 字段编码到 `Fr`：

```text
encode(domain, value) = Fr::from_le_bytes_mod_order(SHA256(domain || 0x00 || UTF8(value)))
```

字段特定 domain：

- `AC1_FIELD/member_id`
- `AC1_FIELD/group_id`
- `AC1_FIELD/tenant_id`
- `AC1_FIELD/provider_id`
- `AC1_FIELD/client_id`
- `AC1_FIELD/request_ref`
- `AC1_FIELD/approval_digest`

Poseidon 关系 domain：

- `AC1_APPROVAL_TAG_V1`
- `AC1_APPROVAL_DIGEST_V1`
- `AC1_REQUEST_COMMIT_V1`
- `AC1_OP_DIGEST_V1`
- `AC1_NULLIFIER_V1`
- `AC1_IDENTITY_COMMIT_V1`
- `AC1_ATTRIBUTE_COMMIT_V1`
- `AC1_HOLDER_COMMIT_V1`

domain 在电路内作为固定 `Fr` 常量，由 ASCII 字节映射到域元素，并作为 Poseidon 的独立输入元素吸收。字段编码本身在电路外完成；电路不证明 SHA-256 preimage。该外部编码必须由可信签发方在锚定前验证，这是明确的信任边界。

## 4. Public inputs

顺序固定并由测试锁定：

| # | 名称 | 含义 | 电路约束 |
| --- | --- | --- | --- |
| 1 | `approval_tag` | 随机化授权实例标签 | `Poseidon(DOMAIN_APPROVAL, ad, rho_tag)` 等于该 public input |
| 2 | `request_commit` | 当前请求承诺 | `Poseidon(DOMAIN_REQUEST, request_ref, rho_req)` 等于该 public input |
| 3 | `policy_version` | 策略版本 | v1 强制等于 `1`，并折入 `ad` |
| 4 | `op_digest` | 操作摘要 | `Poseidon(DOMAIN_OPERATION, op, target, request_commit, anchor_tag)` 等于该 public input |
| 5 | `nullifier` | 防重放标识 | `Poseidon(DOMAIN_NULLIFIER, approval_nonce, holder_secret)` 等于该 public input |

## 5. Private witness（23 项）

| 字段 | 作用 |
| --- | --- |
| `member_id` | 私有成员身份编码，进入 `identity_commit` |
| `group_id` | 私有组身份编码，进入 `identity_commit` |
| `tenant_id` | 私有租户身份编码，进入 `identity_commit` |
| `provider_id` | 私有服务身份编码，进入 `identity_commit` |
| `client_id` | 私有客户端身份编码，进入 `identity_commit` |
| `identity_blinding` | 身份承诺随机盲因子 |
| `clearance` | 私有属性，v1 策略要求 `{3,4,5}` |
| `bit0` / `bit1` / `bit2` | clearance 位分解 witness |
| `attribute_blinding` | 属性承诺盲因子 |
| `authorized_op` | 被批准操作码，等于 `op` |
| `authorized_target` | 被批准目标码，等于 `target` |
| `approval_digest_fr` | 审批摘要编码，折入 `ad` |
| `approval_nonce` | 审批 nonce，折入 `ad` 与 `nullifier` |
| `holder_secret` | 持有者秘密，折入 `holder_commit` 与 `nullifier` |
| `holder_blinding` | holder commitment 盲因子 |
| `request_ref` | 请求引用编码，折入 `request_commit` |
| `rho_req` | request commitment 随机盲因子 |
| `rho_tag` | approval tag 随机盲因子 |
| `anchor_tag` | 展示级 Anchor tag，折入 `op_digest` |
| `op` | 本次操作码 |
| `target` | 本次目标码 |

身份字段不是仅放在 witness 结构中：五个身份字段与 `identity_blinding` 共同计算 `identity_commit`，后者折入 `ad`，再折入公开 `approval_tag`。修改任一身份字段都会改变公开 `approval_tag` 或使 R1CS 不满足。

## 6. 约束语义

| 约束 | 安全语义 |
| --- | --- |
| `identity_commit = Poseidon(DOMAIN_IDENTITY, member, group, tenant, provider, client, identity_blinding)` | 五个身份字段进入同一个受约束承诺；盲因子防止小熵字段直接枚举 |
| `attribute_commit = Poseidon(DOMAIN_ATTRIBUTE, clearance, attribute_blinding)` | 属性满足策略但不清零披露；属性承诺防止自选自清属性 |
| `holder_commit = Poseidon(DOMAIN_HOLDER, holder_secret, holder_blinding)` | 持有者秘密承诺，进入 `ad` |
| `request_commit = Poseidon(DOMAIN_REQUEST, request_ref, rho_req)` 并等于 public input | 请求绑定；随机盲因子防止请求字段直接枚举 |
| `ad = Poseidon(... approval_digest_fr, identity_commit, attribute_commit, holder_commit, authorized_op, authorized_target, nonce, policy_version, request_commit)` | 授权实例、身份、属性、持有者、请求和策略的联合承诺 |
| `approval_tag = Poseidon(DOMAIN_APPROVAL, ad, rho_tag)` 并等于 public input | 随机化授权实例标签；替换 `ad` 或 `rho_tag` 会破坏绑定 |
| clearance 位分解与 `{3,4,5}` 策略 | 属性满足策略 |
| `op ∈ {1,2}`、`target ∈ {1,2,3}` | 操作/目标编码合法 |
| `op == authorized_op`、`target == authorized_target` | 具体操作在授权范围内 |
| `policy_version == 1` | v1 relation 只接受固定策略版本 |
| `op_digest = Poseidon(DOMAIN_OPERATION, op, target, request_commit, anchor_tag)` 并等于 public input | 操作摘要绑定请求与展示 tag |
| `nullifier = Poseidon(DOMAIN_NULLIFIER, nonce, holder_secret)` 并等于 public input | 同一授权实例产生确定性防重放标识 |

电路未实现：issuer/approver 签名验证、SHA-256 preimage 证明、撤销/过期状态证明、Provider execution linkage。

## 7. 正确性测试结果

测试命令：`cargo test --manifest-path experiments/agent_iam_zkp_ac1/Cargo.toml -- --nocapture`

结果：`4 passed; 0 failed`（lib/bin 0 项，cross-key 1 项，relation 3 项）。

- `ac1_public_input_interface_is_fixed`：5 个 public input 名称、顺序、23 个 witness 字段锁定。
- `ac1_valid_witness_satisfies_relation_and_verifies`：合法 witness R1CS 满足，Groth16 proof 被 verifier 接受。
- `ac1_negative_matrix_is_rejected`：22 个负例全部 R1CS 不满足且 verifier 不接受。
- `ac1_cross_key`：旧 VK 拒新 proof、新 VK 拒旧 proof 均通过。
- `ac1_valid_proof_is_rejected_under_tampered_verifier_public_inputs`：合法 proof 在 verifier public input 被篡改后被拒绝。

### 负例分类口径

Arkworks 0.5 的 `Groth16::prove` 内部断言 `cs.is_satisfied()`。因此矩阵中所有 witness/public 被篡改且 R1CS 不满足的负例表现为：

```text
constraint_satisfied=false, prove_ok=false, verify_ok=false
```

这不表示"verifier 密码学拒绝"，而是"证明生成阶段因 R1CS 不满足而失败"。另设独立用例：

```text
verifier_public_nullifier_tamper: constraint_satisfied=false, prove_ok=true, verify_ok=false
```

即 proof 在原始合法 public inputs 下生成成功，但 verifier 使用篡改后的 public inputs 时拒绝。报告不把两类失败混写。

负例覆盖：member_id、group_id、tenant_id、provider_id、client_id、clearance 策略、授权范围、request_ref、rho_req、approval_nonce、holder_secret、anchor_tag、rho_tag、approval_digest、approval_tag public、request_commit public、op_digest public、nullifier public、policy_version public、public input 顺序交换、跨 domain request_commit 替换、identity_blinding，以及 verifier public nullifier 篡改。

## 8. 真实性能与参数

来源：`results/ac1/benchmark.csv`、`cross_key.json`、`p2-3-2-2-a-ac1-v1-params.json`。

| 指标 | AC-1 新 relation | P2.1.1 冻结基线 |
| --- | --- | --- |
| R1CS constraints | 8850 | 4038 |
| instance variables | 6 | 6 |
| witness variables | 8859 | 4039 |
| public inputs | 5 | 5 |
| witness fields | 23 | 13 |
| proof size | 192 B | 192 B |
| setup | 1457 ms（单次 setup） | 162 ms（中位数） |
| prove | 1529 / 1533 / 1549 ms，中位数 1533 ms | 176–181 ms |
| verify | 45 / 46 / 46 ms，中位数 46 ms | 4–5 ms |

约束增加 `4812`（约 `119%`）；prove 中位数约为旧基线的 `8.6×`，verify 约为 `10×`。这些是本机调试构建实测，只能说明当前原型的成本，不能声称优化后的普遍性能结论。

参数文件已版本化：

```text
p2-3-2-2-a-ac1-v1-pk.bin
p2-3-2-2-a-ac1-v1-vk.bin
p2-3-2-2-a-ac1-v1-params.json
```

PK SHA256：`48c20e2062cdcffe68329e028703a8f6638ad6409f3243e734817ce79d93ac98`
VK SHA256：`3a80764e5a32a13be1bee2138b6840f58aa4d0532213cc003eea48a0d3f0879a`

交叉验证：

```text
old_vk_rejects_new_proof = true
new_vk_rejects_old_proof = true
```

## 9. 验收键

- `AC1_RELATION_IMPLEMENTED=PASS`
- `AC1_PUBLIC_INPUTS_CONSTRAINED=PASS`
- `AC1_PRIVATE_IDENTITY_BINDING=PASS`
- `AC1_REQUEST_OPERATION_BINDING=PASS`
- `AC1_NULLIFIER_CONSTRAINT=PASS`
- `AC1_POLICY_CONSTRAINTS=PASS`
- `AC1_NEGATIVE_TESTS=PASS`
- `AC1_NEW_SETUP_COMPLETED=PASS`
- `AC1_OLD_NEW_KEY_CROSS_TESTS=PASS`
- `AC1_FROZEN_BASELINES_UNMODIFIED=PASS`

## 10. 尚未实现与边界

- 未接入 IAM mutation、ProviderEvent、Journal、Receipt 或最小化 Anchor。
- 未在电路内验证审批/凭证/Anchor 签名。
- 未证明 SHA-256 preimage；字段编码依赖可信签发方在电路外验证。
- 未实现撤销、过期、non-revocation witness 或动态策略隐藏。
- 未实现 P2.3.2.1.1 选定的 `ExecutionLinkRecord` 执行证据链。
- 未声称形式化匿名性、不可关联性、零知识隐藏性或生产安全。
- 未接入 P2.3.2.2-B 的完整性能比较框架；本报告性能数据仅为 A 阶段真实测量。

本阶段结论：AC-1 的核心密码学关系在真实 Groth16 中成立，身份/请求/操作/nullifier 绑定均有受约束路径；下一步只能在独立审查后进入 P2.3.2.2-B 或按用户指定顺序推进。
