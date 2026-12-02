# P2.5.1-B.3.3.1.1 — Credential Parent-Link Closure & Adversarial Test Repair

## 文档状态

```text
阶段：P2.5.1-B.3.3.1.1 — Credential Parent-Link Closure & Adversarial Test Repair
基线分支：p2-5-1-b-3-3-1-auth-scope-chain
基线提交：ddc0a48dcb215bea0e1f838a60f7d6a0518757f0
新分支：p2-5-1-b-3-3-1-1-credential-parent-link-closure
worktree：D:/Research/online-agent-budget-lab-p2-5-1-b-3-3-1-1-credential-parent-link-closure
最终状态：P2_5_1_B_3_3_1_1 = READY_FOR_INDEPENDENT_REVIEW
```

本阶段只修复独立审查指出的 Credential Parent-Link 闭合缺口、Root Credential active 标志缺口，以及相应测试夹具的 stale commitment 风险。不推翻 B.3.3.1，不进入 `B.3.3.2`，不修改 O2、B.3.1.8、B.3.1.9、B.3.1.10、B.3.2、Groth16 spike、Poseidon 参数或任何 domain。

修改范围：

```text
experiments/p2_5_1_b3_3_1_auth_scope_chain/src/circuit.rs
experiments/p2_5_1_b3_3_1_auth_scope_chain/tests/auth_scope_chain.rs
research/p2_5_1_multi_agent_minimal_relation/P2_5_1_B_3_3_1_1_CREDENTIAL_PARENT_LINK_CLOSURE.md
```

---

## 1. 原缺口精确解释

B.3.3.1 中 Credential commitment  absorbed 的父凭证字段与 DelegationEdge 提供的父凭证 commitment 是两份不同的 witness：

```text
Credential[i].parent_credential_commit
    进入 credential_commit_i = Poseidon(..., Credential[i].parent_credential_commit, ...)

DelegationEdge[i-1].parent_credential_commit
    进入委托边 witness，但原电路只把它绑定到 cred_commits[i-1]
```

原电路只约束：

```text
DelegationEdge[i-1].parent_credential_commit == cred_commits[i-1]
```

没有约束：

```text
Credential[i].parent_credential_commit == cred_commits[i-1]
```

因此可能出现：

```text
Credential[i].parent_credential_commit = commit(Credential B)
DelegationEdge[i-1].parent_credential_commit = commit(Credential A)
cred_commits[i-1] = commit(Credential A)
```

电路接受，但 Host 若对 Credential 自身字段验签，看到的是另一条父链。这种“两套授权历史”属于真实 R1CS 关系缺失，不是文档表述问题。

另外，B.3.3.1 强制 `Credential[1].active=true` 及后续 active prefix，但未强制 `Credential[0].active=true`；Root Credential 语义上是固定链起点，必须为真。

---

## 2. 新增 R1CS 约束

### 2.1 Credential Parent-Link

对每个 `i = 1..MAX_CREDENTIALS-1`，新增独立的 gated 约束：

```text
active_i * (Credential[i].parent_credential_commit - cred_commits[i-1]) = 0
```

其中：

1. `Credential[i].parent_credential_commit` 是 `CredentialVar.parent_credential_commit`，即 Credential commitment 自身吸收的字段；
2. `cred_commits[i-1]` 是前一条 Credential 在 R1CS 内重算出的 commitment；
3. active gating 保证 inactive padding 行不要求等于真实前一个 Credential；
4. `DelegationEdge[i-1].parent_credential_commit == cred_commits[i-1]` 的原约束继续保留；
5. 两条检查是两个独立 R1CS 检查，不合并 witness。

最终每条 active 边同时成立：

```text
Credential[i].parent_credential_commit            == cred_commits[i-1]
DelegationEdge[i-1].parent_credential_commit      == cred_commits[i-1]
```

Root Credential 继续满足：

```text
Credential[0].parent_credential_commit == ROOT_AUTHORIZATION_COMMIT_calc
ROOT_AUTHORIZATION_COMMIT_calc == expected_root_authorization_commit
```

### 2.2 Root active

新增：

```text
Credential[0].active = true
```

与原有：

```text
Credential[1].active = true
active prefix for i >= 2
```

共同固定整条链起点。

### 2.3 未变内容

本阶段未改变：

```text
Poseidon domain 与字段顺序
Scope 四维非扩张
DelegationState 转换
u64 gadget 用法
公开输入顺序与数量
```

---

## 3. 两套 parent commitment 字段关系图

```text
                     ┌──────────────────────────────┐
                     │  ROOT_AUTHORIZATION_COMMIT   │
                     │  (public input 0)            │
                     └──────────────┬───────────────┘
                                    │
                    Credential[0].parent_credential_commit
                                    │
                                    ▼
                         ┌──────────────────────┐
                         │ Credential[0]        │
                         │ commit = C0          │
                         └──────────┬───────────┘
                                    │
                ┌───────────────────┴───────────────────┐
                │                                       │
Credential[1].parent_credential_commit      DelegationEdge[0].parent_credential_commit
                │                                       │
                └───────────────────┬───────────────────┘
                                    │ both independently enforced == C0
                                    ▼
                         ┌──────────────────────┐
                         │ Credential[1]        │
                         │ commit = C1          │
                         └──────────┬───────────┘
                                    │
                ┌───────────────────┴───────────────────┐
                │                                       │
Credential[2].parent_credential_commit      DelegationEdge[1].parent_credential_commit
                │                                       │
                └───────────────────┬───────────────────┘
                                    │ both independently enforced == C1
                                    ▼
                              ... terminal ...
```

若两条路径指向不同父凭证，R1CS 必须拒绝。

---

## 4. 测试夹具修复

测试文件新增两类明确模式和三个 helper：

### 4.1 Fixed PI 模式

保留原始公开输入，用于证明 commitment-binding 失败：

```text
assert_fixed_pi_unsat
assert_fixed_pi_unsat_at_depth
```

适用于 Root opening 篡改、Root Credential parent/scope 旧 PI 绑定、terminal commitment 旧 PI 绑定、terminal public input 篡改。

### 4.2 Recomputed PI 模式

语义负例先修改 witness，再调用 `refresh_chain_bindings(witness)` 重建所有派生字段，最后通过 `AuthScopeChainCircuit::new(mutated_witness)` 重新计算公开输入：

```text
assert_semantic_unsat
assert_semantic_unsat_at_depth
assert_semantic_unsat_after_refresh
assert_recomputed_pi_unsat
```

`refresh_chain_bindings` 负责：

1. 根据当前 Root opening 重建 Root Credential parent commitment；
2. 按 Credential 顺序重建每个 active child 的 `Credential[i].parent_credential_commit`；
3. 重建每条 active DelegationEdge 的 parent credential、parent agent、child agent、parent scope、child scope；
4. inactive padding 的 parent commitment 与 edge 保持零值；
5. 所有语义负例断言 circuit 的公开输入等于 mutation 后 witness 的 native 公开输入。

关键 parent-link 负例使用 `assert_semantic_unsat_after_refresh`：先刷新所有派生绑定，再篡改目标 parent-link 字段，避免 helper 自动修复待测字段。

---

## 5. 负例模式与失败约束

### 5.1 固定原始 PI 的 commitment-binding 负例

| 测试 | PI 模式 | 失败约束 |
|---|---|---|
| `neg_root_opening_field_changed_with_old_public_commit` | 固定原始 PI | Root opening 重算不等于公开 root |
| `neg_root_credential_parent_commitment_mismatch_with_old_public_commit` | 固定原始 PI | Root Credential parent ≠ root commitment calc |
| `neg_root_credential_scope_differs_from_root_scope` | 固定原始 PI | Root Credential scope 与 root opening 相等约束 |
| `neg_final_credential_commitment_mismatch_with_old_public_commit` | 固定原始 PI | terminal selector 结果不等于旧公开 terminal |
| `neg_terminal_public_input_is_tampered` | 固定原始 PI，仅篡改公开输入 | R1CS public input 约束不满足 |

### 5.2 Credential Parent-Link 与 Root active 负例

| 测试 | PI 模式 | 失败约束 |
|---|---|---|
| `neg_child_credential_parent_link_depth1` | mutation 后重算 PI | 新增 `Credential[1].parent == C0`；DelegationEdge 保持正确，旧实现中该负例会满足 |
| `neg_child_credential_parent_link_intermediate` | mutation 后重算 PI | 新增 `Credential[3].parent == C2` |
| `neg_delegation_edge_parent_link_with_credential_link_correct` | mutation 后重算 PI | 原 DelegationEdge parent 绑定；Credential parent 保持正确 |
| `neg_two_parent_commitments_point_to_different_parents` | mutation 后重算 PI | Credential parent 指向 C2，而 edge parent 指向 C1，两个独立检查冲突 |
| `neg_root_credential_active_is_false` | mutation 后重算 PI | 新增 `Credential[0].active == true` |

### 5.3 其他语义负例

| 分组 | 测试 | PI 模式 | 失败约束 |
|---|---|---|---|
| Chain | `neg_first_delegation_parent_agent_mismatch` | mutation 后重算 PI | edge parent agent 绑定 |
| Chain | `neg_first_delegation_parent_scope_mismatch` | mutation 后重算 PI | edge parent scope 绑定 |
| Chain | `neg_intermediate_parent_commitment_mismatch` | mutation 后重算 PI | edge parent credential 绑定 |
| Chain | `neg_bypass_one_delegation_edge` | mutation 后重算 PI | edge parent 指向非直接 parent |
| Chain | `neg_intermediate_child_agent_mismatch` | mutation 后重算 PI | edge child agent 绑定 |
| Chain | `neg_active_flags_are_not_contiguous` | mutation 后重算 PI | active prefix + terminal selector |
| Chain | `neg_inactive_padding_has_nonzero_field` | mutation 后重算 PI | inactive padding 零约束 |
| Scope | `neg_child_adds_unauthorized_operation` | mutation 后重算 PI | op bit 子集 |
| Scope | `neg_child_adds_unauthorized_target` | mutation 后重算 PI | target bit 子集 |
| Scope | `neg_child_adds_unauthorized_resource` | mutation 后重算 PI | resource membership |
| Scope | `neg_child_adds_unauthorized_role` | mutation 后重算 PI | role bit 子集 |
| Scope | `neg_duplicate_active_resource_id` | mutation 后重算 PI | active resource uniqueness |
| State | `neg_path_depth_does_not_increment` | mutation 后重算 PI | path increment |
| State | `neg_child_expands_max_depth` | mutation 后重算 PI | parent/child max equality |
| State | `neg_remaining_depth_does_not_decrement` | mutation 后重算 PI | remaining decrement |
| State | `neg_remaining_depth_underflows_u64` | mutation 后重算 PI | u64 range |
| State | `neg_path_depth_exceeds_max_depth` | mutation 后重算 PI | path increment / max-path |
| State | `neg_child_expiry_exceeds_parent_expiry` | mutation 后重算 PI | expiry checked subtraction |
| State | `neg_policy_version_is_changed` | mutation 后重算 PI | version equality / version=1 |
| State | `neg_child_cost_cap_increases` | mutation 后重算 PI | cost cap checked subtraction |
| State | `neg_delegation_state_field_exceeds_u64` | mutation 后重算 PI | u64 range |

说明：`neg_path_depth_exceeds_max_depth` 可能同时触发 path increment 与 `max - path` 两类约束；报告不声称唯一可归因。

---

## 6. 修复前后指标

| 指标 | B.3.3.1 修复前 | B.3.3.1.1 修复后 | 增量 |
|---|---:|---:|---:|
| R1CS constraints | 84,445 | 84,454 | +9 |
| R1CS instance variables | 3 | 3 | 0 |
| R1CS witness variables | 82,598 | 82,602 | +4 |
| 测试数 | 30 | 36 | +6 |
| R1CS 负例 | 25 | 31 | +6 |

新增 6 项测试：

```text
neg_child_credential_parent_link_depth1
neg_child_credential_parent_link_intermediate
neg_delegation_edge_parent_link_with_credential_link_correct
neg_two_parent_commitments_point_to_different_parents
neg_root_credential_active_is_false
neg_terminal_public_input_is_tampered
```

约束增量来自新增四条逐边 Credential parent-link gated equality、Root active 固定与相应中间变量；未改变电路形状 across depth。

---

## 7. 完整测试与 Groth16 结果

门禁命令与结果：

```text
cargo fmt --manifest-path experiments/p2_5_1_b3_3_1_auth_scope_chain/Cargo.toml -- --check
  EXIT=0

cargo clippy --offline --manifest-path experiments/p2_5_1_b3_3_1_auth_scope_chain/Cargo.toml \
  --all-targets -- -D warnings
  EXIT=0

cargo test --offline --manifest-path experiments/p2_5_1_b3_3_1_auth_scope_chain/Cargo.toml -- --nocapture
  36 passed / 0 failed / EXIT=0

git diff --check
  EXIT=0
```

测试构成：

```text
正向 / 一致性 / 形状：4
固定 PI commitment-binding 负例：5
mutation 后重算 PI 的语义负例：26
真实 Groth16 setup/prove/verify：1
```

Groth16 实测：

```text
valid proof verify                         = true
changed root public input verify           = false
changed terminal public input verify       = false
GROTH16_SETUP_MS=18097
GROTH16_PROVE_MS=14341
GROTH16_VERIFY_MS=49
```

这些时间为一次 debug build 原始观测，仅说明真实 setup/prove/verify 可执行，不构成性能结论。

---

## 8. Git 门禁与交付

只读门禁：

```text
BASE_TYPE=commit
BASE_LOCAL_HEAD=ddc0a48dcb215bea0e1f838a60f7d6a0518757f0
BASE_REMOTE_HEAD=ddc0a48dcb215bea0e1f838a60f7d6a0518757f0
NEW_LOCAL_BRANCH=（空）
NEW_REMOTE_BRANCH=（空）
TARGET_WT_EXISTS=no
BASE_WT_STATUS=clean
MAIN_STATUS=三个既有未跟踪目录，未触碰
```

worktree 创建后：

```text
BRANCH=p2-5-1-b-3-3-1-1-credential-parent-link-closure
HEAD_PARENT=ddc0a48dcb215bea0e1f838a60f7d6a0518757f0
STATUS=clean
```

本阶段不修改原 B.3.3.1 worktree，不修改任何冻结 B.3.1/B.3.2 实现。

---

## 9. 不声称的内容

本阶段不声称：

```text
1. 完整 R_auth 已实现；
2. Task/Assignment、O2 Request Body、ResourceEdgeMap、PoP/Receipt 已进电路；
3. Ed25519、issuer signature、registry ACTIVE、revocation、trusted clock 已由电路验证；
4. soundness、zero knowledge、匿名性或形式化安全；
5. 生产可用性、普遍性能优势或可作为生产验证器替换；
6. B.3.3.2 已开始。
```

---

## 10. 状态

```text
P2_5_1_B_3_3_1_1 = READY_FOR_INDEPENDENT_REVIEW
P2_5_1_B_3_3_2 = NOT_STARTED
```

完成后立即停止，等待独立审查。
