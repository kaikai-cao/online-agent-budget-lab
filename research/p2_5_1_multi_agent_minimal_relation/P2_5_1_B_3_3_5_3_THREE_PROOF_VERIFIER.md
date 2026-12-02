# P2.5.1-B.3.3.5.3 — O2 + R_auth + B318 Three-Proof Verification

## 文档状态

```text
阶段：P2.5.1-B.3.3.5.3 — O2 + R_auth + B318 Three-Proof Verification
基线提交：8cfacdede4ba75f958f08195c6a51d059ab4c75f
基线分支：p2-5-1-b-3-3-5-2-r-auth-b318-dual-verifier
新分支：p2-5-1-b-3-3-5-3-three-proof-verifier
worktree：D:/Research/online-agent-budget-lab-p2-5-1-b-3-3-5-3-three-proof-verifier
本阶段唯一提交消息：feat(p2.5.1): integrate o2 r-auth b318 proof verification
最终状态：P2_5_1_B_3_3_5_3 = READY_FOR_INDEPENDENT_REVIEW
```

本阶段在现有 `p2-5-1-b3-cross-proof-verifier` crate 中新增 O2 AC-1、R_auth、B318 三份 Groth16 proof 的独立验证路径。三份证明分别用自己的 prepared verifying key 验证，随后按冻结顺序检查 O2→R_auth 的 request / policy / operation 绑定、R_auth→B318 的三个共享 anchor，以及 R_auth 的 ResourceEdgeMap root commitment 与外部 trusted root 的相等关系。

本阶段不修改三套冻结电路，不做 proof aggregation，不做 recursive proof，不把一个证明嵌入另一个电路。三证明独立验证不等于三证明聚合，也不等于 O2 签名原像或外部 RootRecord 信任机制已由电路证明。

---

## 1. Git 前置门禁与 worktree

```text
主工作区保留三个既有未跟踪目录：
  experiments/e2_3_sink_idempotency/
  experiments/r2_4_phase2_1_witness_increment/
  experiments/r2_4_phase2_2_witness_gated_dispatch/

BASE_SHA=8cfacdede4ba75f958f08195c6a51d059ab4c75f
BASE_PARENT=9343cc5891f95663ba35647498814482bea8f735
BASE_LOCAL_BRANCH=8cfacdede4ba75f958f08195c6a51d059ab4c75f
BASE_REMOTE_BRANCH=8cfacdede4ba75f958f08195c6a51d059ab4c75f
BASE_WORKTREE=8cfacdede4ba75f958f08195c6a51d059ab4c75f
BASE_WORKTREE_STATUS=clean
TARGET_LOCAL_BRANCH=（空）
TARGET_REMOTE_BRANCH=（空）
TARGET_WT_EXISTS=no
```

从固定基线创建独立 worktree 后：

```text
BRANCH=p2-5-1-b-3-3-5-3-three-proof-verifier
HEAD=8cfacdede4ba75f958f08195c6a51d059ab4c75f
PARENT=9343cc5891f95663ba35647498814482bea8f735
STATUS_COUNT=0
```

未在其他实验分支上直接修改，未把主工作区既有未跟踪目录带入新 worktree。

---

## 2. 修改范围与文件白名单

实际修改：

```text
experiments/p2_5_1_b3_cross_proof_verifier/src/lib.rs
experiments/p2_5_1_b3_cross_proof_verifier/tests/r_auth_b318_dual_proof.rs
```

新增：

```text
research/p2_5_1_multi_agent_minimal_relation/P2_5_1_B_3_3_5_3_THREE_PROOF_VERIFIER.md
```

代码差异统计（不含本报告）：

```text
2 files changed, 522 insertions(+), 4 deletions(-)
```

未修改：

```text
Cargo.toml
Cargo.lock
tests/dual_proof_verifier.rs
R_auth circuit/native/host
B318 circuit/native
O2 AC-1 circuit/native
已冻结研究报告
Cargo 依赖版本
```

既有依赖 `agent-iam-zkp-ac1`、`agent-iam-zkp-ac1-perf`、`p2-5-1-b3-groth16-spike`、`p2-5-1-b3-3-1-auth-scope-chain` 在 B.3.3.5.2 已存在，因此无需改 `Cargo.toml` 或 `Cargo.lock`。

---

## 3. 新增 API

新增：

```text
ThreeProofVerificationError
ThreeProofBundle<'a>
O2RAuthB318ThreeProofVerifier
```

`ThreeProofBundle` 只携带三份 proof、三组 typed public inputs 与 trusted root commitment；它不携带 verifying key。`O2RAuthB318ThreeProofVerifier` 内部保存三套独立 prepared VK：

```text
o2_pvk
r_auth_pvk
b318_pvk
```

构造函数：

```text
O2RAuthB318ThreeProofVerifier::new(
    o2_vk: &VerifyingKey<Bls12_381>,
    r_auth_vk: &VerifyingKey<Bls12_381>,
    b318_vk: &VerifyingKey<Bls12_381>,
)
```

验证方法：

```text
verify_three_proof(&self, bundle: &ThreeProofBundle<'_>)
    -> Result<(), ThreeProofVerificationError>
```

错误类型逐项区分：

```text
InvalidO2Proof
InvalidRAuthProof
InvalidB318Proof
O2RequestCommitMismatch
O2PolicyVersionMismatch
O2OpDigestMismatch
AllocationStateCommitMismatch
RAuthB318RequestCommitMismatch
EdgeBindingCommitMismatch
UntrustedResourceEdgeRootCommitment
```

旧 API `DualProofVerifier`、`VerificationError`、`RAuthB318DualProofVerifier`、`RAuthB318VerificationError` 全部保留，未改名、未删除、未弱化。

---

## 4. 公开输入顺序

### 4.1 O2 AC-1

复用 crate 中既有 `O2PublicInputs`，与 `Ac1PublicInputs::as_vec()` 顺序一致：

```text
0 approval_tag
1 request_commit
2 policy_version
3 op_digest
4 nullifier
```

O2 proof 由 `opt_identity_direct::setup()` 与 `opt_identity_direct::prove()` 产生；`opt_identity_direct::verify_raw()` 用于 fixture 自验证。

### 4.2 R_auth

直接复用 `p2_5_1_b3_3_1_auth_scope_chain::native::PublicInputs` 与 `as_vec()`，13 个逻辑公开输入：

```text
0  root_authorization_commit
1  terminal_credential_commitment
2  root_task_commit
3  subtask_commit
4  assignment_commit
5  task_commit
6  parent_agent_commit
7  o2_request_commit
8  o2_policy_version
9  o2_op_digest
10 allocation_state_commit
11 o2_edge_binding_commit
12 resource_edge_root_commit
```

### 4.3 B318

复用 `B318PublicInputs`，3 个逻辑公开输入：

```text
0 expected_allocation_state_commit
1 expected_o2_request_commit
2 expected_o2_edge_binding_commit
```

验证器没有复制 R_auth 或 B318 的公开输入结构。`ThreeProofBundle` 中的 O2 侧使用 crate 既有 `O2PublicInputs`，其字段由 `Ac1PublicInputs::as_vec()` 经 `O2PublicInputs::from_slice()` 投影，不改变基础电路 PI 顺序。

---

## 5. 验证顺序与冻结等式

固定顺序：

```text
1. O2 proof 用 o2_pvk 验证
2. R_auth proof 用 r_auth_pvk 验证
3. B318 proof 用 b318_pvk 验证

4. O2.PI[1]  == R_auth.PI[7]   request_commit
5. O2.PI[2]  == R_auth.PI[8]   policy_version
6. O2.PI[3]  == R_auth.PI[9]   op_digest

7. R_auth.PI[10] == B318.PI[0] allocation_state_commit
8. R_auth.PI[7]  == B318.PI[1] request_commit
9. R_auth.PI[11] == B318.PI[2] o2_edge_binding_commit

10. R_auth.PI[12] == trusted_resource_edge_root_commit
11. 全部通过才返回 Ok(())
```

任何一步失败均 fail-closed。验证器不接受 proof bundle 自带 VK，不交换 VK 槽位，不跳过任何 proof 验证，不把公开输入相等当作 proof 有效性证明。

注意：O2 与 R_auth 两套电路都强制 `policy_version = 1`，因此 `O2PolicyVersionMismatch` 分支理论上不可由两份有效 proof 触发。显式比较仍被保留；错误 policy public input 由 O2 proof verification 首先拒绝，测试断言为 `InvalidO2Proof`。

O2 与 B318 的 request commitment 不做独立直接比较；O2→R_auth 与 R_auth→B318 已形成传递绑定。

---

## 6. 真实三证明 fixture

本阶段最重要的要求是不伪造公开输入相等。fixture 复用并扩展 `tests/r_auth_b318_dual_proof.rs` 中既有 R_auth/B318 fixture 与 `OnceLock`，没有另建一套重复测试框架。

构造顺序：

1. `r_auth_witness()` 由 `valid_chain_with_depth(MAX_DEPTH)` 构造。
2. B318 TV1 account / edge set 给出真实 `allocation_state_commit`。
3. R_auth witness 设置：
   - `request.allocation_state_commit` = B318 allocation state commit；
   - `request.selected_edge_id` = `hash_to_fr(DOMAIN_ID, "edge-a-b")`；
   - `target_edge_binding_nonce` = `Fr::from(20_261_202)`；
4. `refresh_request_bindings_native()` 刷新 R_auth request binding 与 ResourceEdgeMap opening。
5. `public_inputs_native()` 派生 R_auth 13 项公开输入。
6. O2 witness 从 R_auth witness 派生，而不是手写相等 PI：
   ```text
   o2_witness.request_ref = request_ref_native(&r_auth_witness.request)
   o2_witness.rho_req     = r_auth_witness.request.rho_req
   o2_witness.op          = r_auth_witness.request.op
   o2_witness.target      = r_auth_witness.request.target
   o2_witness.anchor_tag  = r_auth_witness.request.anchor_tag
   ```
   AC-1 电路把 `authorized_op` / `authorized_target` 与 `op` / `target` 等式约束，因此 fixture 同步这两个授权字段，避免构造自身不可满足的 O2 witness。
7. `opt_identity_direct::public_inputs_from_witness()` 派生 O2 `Ac1PublicInputs`，再投影为 `O2PublicInputs`。
8. fixture 断言：
   ```text
   O2.request_commit  == R_auth.o2_request_commit
   O2.policy_version  == R_auth.o2_policy_version
   O2.op_digest       == R_auth.o2_op_digest
   R_auth.PI[10]      == B318.PI[0]
   R_auth.PI[7]       == B318.PI[1]
   R_auth.PI[11]      == B318.PI[2]
   ```
9. 三份 proof 使用各自独立 PK/VK 真实 setup、prove、verify。
10. 用真实 proof 调用 `O2RAuthB318ThreeProofVerifier`。

`DOMAIN_REQUEST` 与 `DOMAIN_OPERATION` 由 R_auth native 从 `agent_iam_zkp_ac1::ac1_relation` 再导出；O2 witness 使用同一 AC-1 关系中的 domain 定义。`request_ref_native()` 是 R_auth 既有公开函数，未修改冻结源码。

### 6.1 有效 O2 替代 proof

为验证跨证明逻辑而不是 proof 自身失败，fixture 额外生成两份有效 O2 proof：

1. request mismatch：
   - `o2_witness.request_ref += 1`
   - 重新派生 O2 public inputs
   - 使用同一 O2 PK 生成 proof
   - 先用 O2 VK 独立验证通过
   - 在原 R_auth / B318 proof 不变时返回 `O2RequestCommitMismatch`

2. op digest mismatch：
   - 保持 `request_ref` 与 `rho_req` 不变
   - `o2_witness.anchor_tag += 1`
   - 重新派生 O2 public inputs
   - 使用同一 O2 PK 生成 proof
   - 先用 O2 VK 独立验证通过
   - 保持 `request_commit` 与 `policy_version` 不变，只改变 `op_digest`
   - 返回 `O2OpDigestMismatch`

没有为 policy mismatch 伪造有效 proof，因为电路本身强制 `policy_version = 1`。

### 6.2 保留的 R_auth/B318 有效 proof mismatch fixture

原有三份 B318 有效替代 proof 继续保留：

```text
allocation_state mismatch
request_commit mismatch
edge_binding mismatch
```

它们均使用独立有效 Groth16 proof，而不是篡改 PI 导致 proof 自身先失败。

---

## 7. 测试统计与门禁

执行命令：

```text
cargo fmt --check
cargo clippy --offline --all-targets -- -D warnings
cargo test --offline -- --nocapture
git diff --check
git diff --cached --check
```

最终退出码：

```text
cargo fmt --check                         EXIT=0
cargo clippy --offline --all-targets      EXIT=0
cargo test --offline -- --nocapture       EXIT=0
git diff --check                          EXIT=0
git diff --cached --check                 EXIT=0（提交前）
```

测试统计：

```text
旧 O2+B318 dual_proof_verifier.rs       10 passed / 0 failed
r_auth_b318_dual_proof.rs               21 passed / 0 failed
  ├─ 已有 R_auth+B318                   11 passed / 0 failed
  └─ 本阶段新增三证明                   10 passed / 0 failed
unit tests                               0 passed / 0 failed
doc tests                                0 passed / 0 failed
合计                                    31 passed / 0 failed / 0 ignored
```

新增三证明测试：

```text
three_valid_proofs_with_all_shared_anchors_are_accepted
invalid_o2_proof_is_rejected
three_proof_invalid_r_auth_proof_is_rejected
three_proof_invalid_b318_proof_is_rejected
valid_o2_proof_but_request_mismatch_is_rejected
valid_o2_proof_but_op_digest_mismatch_is_rejected
wrong_o2_policy_version_is_rejected
swapped_o2_verifying_key_is_rejected
wrong_o2_public_input_is_rejected
untrusted_resource_root_is_rejected
```

说明：由于既有 R_auth+B318 测试文件中已有 `invalid_r_auth_proof_is_rejected` 与 `invalid_b318_proof_is_rejected`，新增三证明对应测试使用 `three_proof_` 前缀避免重名；旧测试名称、行为与覆盖率不变。

Clippy 首轮发现新验证方法参数数量为 8，触发 `too_many_arguments`。本阶段未通过 `#[allow(...)]` 放宽 lint，而是新增 typed `ThreeProofBundle`，把 proof / typed PI / trusted root 显式分组。最终 Clippy 无警告通过。

Windows `core.autocrlf=true` 下出现 LF→CRLF 正常提示；未把它当作源码缺陷。

---

## 8. 单次 debug 性能观测

以下为一次 debug 测试运行中的原始观测，不是 Release benchmark，不据此宣称性能优势：

```text
O2_SETUP_MS=2530
O2_PROVE_MS=2618
O2_VERIFY_MS=55

R_AUTH_SETUP_MS=19937
R_AUTH_PROVE_MS=21335
R_AUTH_VERIFY_MS=105

B318_SETUP_MS=2064
B318_PROVE_MS=2035
B318_VERIFY_MS=82

THREE_PROOF_COMBINED_VERIFY_MS=277
R_AUTH_B318_COMBINED_VERIFY_MS=338
```

公开输入数量：

```text
O2 logical public inputs:       5
R_auth logical public inputs:  13
B318 logical public inputs:     3
```

所有 anchor 比较结果在正例中通过，trusted root 比较通过；对应负例均按错误类型 fail-closed。

---

## 9. 信任边界与明确说明

本阶段没有实现或声称实现：

1. O2 SHA256 编码原像验证。AC-1 中的 SHA256 风格字符串到 field 编码仍由 Host / Issuer 负责，不是 R1CS 证明。
2. Publisher signature verification。
3. Publisher key trust / directory。
4. Registry authenticity。
5. `map_epoch` freshness CAS。
6. `ledger_state_version` CAS。
7. `mapping_version` rollback protection。
8. Executor / Journal 集成。
9. proof aggregation 或 recursive SNARK。
10. R_auth + O2 + B318 之外的四证明或三证明聚合电路。
11. soundness、zero-knowledge、anonymity 的形式化证明。
12. 生产级安全或形式化安全。
13. 普遍性能优势。

`trusted_resource_edge_root_commit` 仍须来自外部已经完成信任检查的 RootRecord；本阶段验证器只比较 field equality。它不验证 RootRecord 签名、key trust、epoch 新鲜性、ledger 一致性或回滚防护。

三份 proof 各自验证成功且共享 anchor 相等，说明本验证路径在测试夹具上按冻结关系串通；它不是对协议全局正确性的形式化证明，也不替代冻结电路本身的 soundness / completeness 分析。

---

## 10. 本阶段未完成事项

未完成且不在本阶段范围：

```text
Publisher / Registry / Ledger 生产状态机
map_epoch freshness CAS
ledger_state_version CAS
mapping_version rollback protection
O2 签名原像的 R1CS 内证明
recursive proof
proof aggregation
R_auth + O2 + B318 三证明聚合电路
新增 R1CS 关系或修改三套冻结电路
```

本阶段完成后停止，等待独立审查，不进入 Publisher / Registry / Ledger 后续阶段。
