# P2.5.1-B.3.3.5.1 — ResourceEdgeMap R1CS Implementation

## 文档状态

```text
阶段：P2.5.1-B.3.3.5.1 — ResourceEdgeMap R1CS Implementation
基线提交：ca1ffd25dd6bd538333525f8b828dc1d7702a9b5
基线分支：p2-5-1-b-3-3-5-0-r1-witness-mapping
新分支：p2-5-1-b-3-3-5-1-resource-edge-map-r1cs
worktree：D:/Research/online-agent-budget-lab-p2-5-1-b-3-3-5-1-resource-edge-map-r1cs
最终状态：P2_5_1_B_3_3_5_1 = READY_FOR_INDEPENDENT_REVIEW
```

本阶段把 `P2_5_1_B_3_3_5_0_RESOURCE_EDGE_MAP_CONTRACT.md` 及其 R1 修订冻结的 ResourceEdgeMap 合约落实到 `R_auth_core_v1` 的 Arkworks R1CS 电路，并完成 native 一致性、R1CS 正负例、Host 边界投影与真实 Groth16 setup/prove/verify 验证。

本阶段只实现 ResourceEdgeMap。未实现 DualProofVerifier，未实现 Publisher / Registry / Ledger 的生产级签名与新鲜度机制，未修改 B318，未修改 B.3.1.9 / B.3.2 组合电路，也未修改 B.3.3.1–B.3.3.5.0 已冻结报告。

修改范围严格限定为：

```text
experiments/p2_5_1_b3_3_1_auth_scope_chain/src/native.rs
experiments/p2_5_1_b3_3_1_auth_scope_chain/src/circuit.rs
experiments/p2_5_1_b3_3_1_auth_scope_chain/src/host.rs
experiments/p2_5_1_b3_3_1_auth_scope_chain/src/lib.rs
experiments/p2_5_1_b3_3_1_auth_scope_chain/tests/auth_scope_chain.rs
research/p2_5_1_multi_agent_minimal_relation/P2_5_1_B_3_3_5_1_RESOURCE_EDGE_MAP_R1CS.md
```

---

## 1. Git 前置门禁

```text
BASE_EXISTS=yes
BASE_LOCAL_HEAD=ca1ffd25dd6bd538333525f8b828dc1d7702a9b5
BASE_REMOTE_HEAD=ca1ffd25dd6bd538333525f8b828dc1d7702a9b5
BASE_PARENT=2d41549f8f1e41857dec92e923d0ea74a356418b
TARGET_LOCAL_BRANCH=（空）
TARGET_REMOTE_BRANCH=（空）
TARGET_WT_EXISTS=no
```

独立 worktree 建立后：

```text
BRANCH=p2-5-1-b-3-3-5-1-resource-edge-map-r1cs
HEAD=ca1ffd25dd6bd538333525f8b828dc1d7702a9b5
PARENT=2d41549f8f1e41857dec92e923d0ea74a356418b
STATUS=clean
```

实现前只读核对了冻结合约与当前 `R_auth` 源码，未发现冻结合约与基线源码冲突。

---

## 2. 冻结合约的实际落实

### 2.1 常量与 Poseidon 参数

本阶段未更换 Poseidon 参数族，未新增哈希函数，也未改变 domain 编码。

```text
Curve field: BLS12-381 Fr
Poseidon: rate 2, capacity 1
Full rounds: 8
Partial rounds: 57
Alpha: 17

domain_fr(domain) = Scalar::from_le_bytes_mod_order(domain.as_bytes())
```

新增冻结常量：

```text
D_RESOURCE_EDGE_LEAF        = "P2_5_1_RESOURCE_EDGE_LEAF_V1"
RESOURCE_EDGE_LEAF_SCHEMA   = 1

D_RESOURCE_EDGE_MERKLE_NODE = "P2_5_1_RESOURCE_EDGE_MERKLE_NODE_V1"
RESOURCE_EDGE_MERKLE_SCHEMA = 1

D_RESOURCE_EDGE_EMPTY       = "P2_5_1_RESOURCE_EDGE_EMPTY_V1"
RESOURCE_EDGE_EMPTY_SCHEMA  = 1

D_RESOURCE_EDGE_ROOT_COMMIT = "P2_5_1_RESOURCE_EDGE_ROOT_COMMIT_V1"
RESOURCE_EDGE_ROOT_SCHEMA   = 1

RESOURCE_EDGE_TREE_DEPTH    = 8
RESOURCE_EDGE_TREE_CAPACITY = 256
```

Host canonical signature message 使用独立域：

```text
D_RESOURCE_EDGE_ROOT_RECORD_SIGNATURE = "P2_5_1_RESOURCE_EDGE_ROOT_RECORD_SIGNATURE_V1"
RESOURCE_EDGE_ROOT_RECORD_SIGNATURE_SCHEMA = 1
```

`resource_edge_domains_and_constants_match_frozen_contract` 对常量值逐项断言，避免实现漂移。

### 2.2 ResourceEdgeLeaf

R1CS 内重算，不接受 Host 直接输入 leaf：

```text
resource_edge_leaf =
    Poseidon(
        D_RESOURCE_EDGE_LEAF,
        RESOURCE_EDGE_LEAF_SCHEMA,
        req_allocation_state_commit,
        req_selected_edge_id,
        req_resource_commit,
        mapping_version
    )
```

字段顺序固定为 domain、schema、allocation state、selected edge、resource、mapping version；未引入 leaf-level nonce。

### 2.3 Merkle membership

节点哈希：

```text
H_node(left, right) =
    Poseidon(
        D_RESOURCE_EDGE_MERKLE_NODE,
        RESOURCE_EDGE_MERKLE_SCHEMA,
        left,
        right
    )
```

空叶：

```text
EMPTY_LEAF =
    Poseidon(
        D_RESOURCE_EDGE_EMPTY,
        RESOURCE_EDGE_EMPTY_SCHEMA,
        0
    )
```

固定深度 8，路径 8 个 sibling、8 个方向 bit，LSB 对应 leaf 层，leaf-to-root 计算：

```text
bit_i = 0: left = cur,    right = sibling[i]
bit_i = 1: left = sibling[i], right = cur
cur = H_node(left, right)
assert cur == resource_edge_root
```

R1CS 对每个 `direction_bits[i]` 施加 Boolean 约束；路径长度固定，不是 witness，不是 selector。

canonical builder 在 native 侧实现：

```text
1. 拒绝超过 256 个真实叶；
2. 拒绝真实叶等于 EMPTY_LEAF；
3. 按 32-byte little-endian leaf 编码升序排序；
4. 拒绝重复叶；
5. 前 N 位放真实叶，其余 256 - N 位放 EMPTY_LEAF；
6. path_for(leaf_index) 返回 leaf-to-root 的 sibling 与 direction bits。
```

排序、去重与 empty-leaf 碰撞检查属于 builder / Host 输入完整性责任；R1CS 只验证给定 path 对给定 root 的 membership，不证明 builder 排序正确，也不证明不存在哈希碰撞。

### 2.4 ResourceEdgeRootRecord 与 RootCommit

RootRecord 六字段顺序固定：

```text
resource_edge_root
allocation_state_commit
mapping_version
map_epoch
ledger_state_version
publisher_commitment
```

R1CS 内重算 RootCommit：

```text
resource_edge_root_commit =
    Poseidon(
        D_RESOURCE_EDGE_ROOT_COMMIT,
        RESOURCE_EDGE_ROOT_SCHEMA,
        resource_edge_root,
        req_allocation_state_commit,
        mapping_version,
        map_epoch,
        ledger_state_version,
        publisher_commitment
    )
```

RootCommit 通过 `enforce_equal` 绑定到新增公开输入 `expected_resource_edge_root_commit`。

防 Root A / Root B 脱节的变量同一性约束：

```text
Merkle path 终点 cur == resource_edge_root
RootRecord.resource_edge_root == Merkle path 终点 resource_edge_root
RootRecord.mapping_version == Leaf.mapping_version
RootRecord.allocation_state_commit == req_allocation_state_commit
RootCommit 重算结果 == PI[12]
```

---

## 3. witness 身份与复用边界

本阶段严格保留冻结合约的 witness 身份口径：

```text
req_allocation_state_commit:
    复用现有 Request-side FpVar；
    已通过 enforce_equal(&expected_allocation_state_commit) 绑定 PI[10]；
    Leaf 与 RootRecord 均使用同一 FpVar 句柄。

req_selected_edge_id:
    复用现有 Request-side FpVar；
    继续参与 request_ref、request_commit、C_o2_edge；
    Leaf 复用同一 FpVar 句柄；未创建第二个 edge ID witness。

req_resource_commit:
    复用现有 Request-side FpVar；
    与 Subtask 侧 resource_commit 是两个独立 witness；
    保持既有 req_resource_commit.enforce_equal(&resource_commit)；
    Leaf 使用 req_resource_commit；未创建第三个 resource witness。

mapping_version:
    RootRecord 新增私有 FpVar；
    同一变量同时进入 Leaf 与 RootCommit；
    施加 u64 range 约束。

resource_edge_root:
    新增私有 FpVar；
    同一变量用于 Merkle path 终点与 RootCommit opening。

path_siblings[8]:
    8 个新增私有 FpVar。

direction_bits[8]:
    8 个新增 Boolean witness，并施加 bit 约束。
```

Rust 代码中的 `.clone()` 只复制 `FpVar` / `Boolean` 句柄，不分配新的 witness。数值相同不表示 R1CS 变量身份相同；`resource_commit` 与 `req_resource_commit` 仍通过 equality 约束关联，而不是被合并成单一变量。

本阶段新增的逻辑私有 witness 输入为：

| 类型 | 数量 | 说明 |
|---|---:|---|
| scalar FpVar | 5 | `mapping_version`、`map_epoch`、`ledger_state_version`、`publisher_commitment`、`resource_edge_root` |
| scalar FpVar | 8 | `path_siblings[8]` |
| Boolean witness | 8 | `direction_bits[8]` |
| 合计 | 21 | 不含 gadget 内部辅助 witness |

电路内部因 Poseidon、u64 range 与 mux gadget 产生的额外 witness 变量已计入实际 R1CS 统计。

---

## 4. R_auth 公开输入扩展

PI[0]–PI[11] 保持 B.3.3.4 顺序不变；末尾新增 PI[12]。

```text
0  expected_root_authorization_commit
1  expected_terminal_credential_commitment
2  expected_root_task_commit
3  expected_subtask_commit
4  expected_assignment_commit
5  expected_task_commit
6  expected_parent_agent_commit
7  expected_o2_request_commit
8  expected_o2_policy_version
9  expected_o2_op_digest
10 expected_allocation_state_commit
11 expected_o2_edge_binding_commit
12 expected_resource_edge_root_commit
```

最终为：

```text
13 logical public inputs
14 Arkworks instance variables = 1 implicit one + 13 logical public inputs
```

`PublicInputs::as_vec()`、`AuthScopeChainCircuit::new()`、`with_public_inputs_struct()`、positional constructor 与 `task_public_input_order_is_stable()` 均已同步扩展。

---

## 5. Host 边界实现

Host 侧新增的是必要投影与比较 helper，不是生产级信任机制：

```text
ResourceEdgeVerifierSlice {
    resource_edge_root_commit,
    allocation_state_commit,
    o2_request_commit,
    o2_edge_binding_commit,
}
```

```text
check_resource_edge_root_commit(
    proof_resource_edge_root_commit,
    trusted_resource_edge_root_commit,
) -> Result<(), ResourceEdgeRootCommitError>
```

`resource_edge_root_record_signature_message()` 生成冻结的 canonical external-signature message：

```text
ASCII(D_RESOURCE_EDGE_ROOT_RECORD_SIGNATURE)
|| 0x00
|| u32_le(RESOURCE_EDGE_ROOT_RECORD_SIGNATURE_SCHEMA)
|| fr_le_32(resource_edge_root)
|| fr_le_32(allocation_state_commit)
|| u64_le(mapping_version)
|| u64_le(map_epoch)
|| u64_le(ledger_state_version)
|| fr_le_32(publisher_commitment)
```

该函数在编码前检查三个 u64 字段是否为合法 u64 编码，非法字段返回 `NonU64Field`。这只是 Host 输入规范化；本阶段不验证签名，不检查 publisher key trust，不检查 `map_epoch` 新鲜性，不检查 `ledger_state_version` 与账本一致，不检查 `mapping_version` 回滚，也不实现 Registry CAS 或 Ledger 状态查询。

R1CS 与 Host 的责任边界保持为：

```text
R1CS:
    leaf 重算
    node hash 重算
    Merkle membership
    RootCommit 重算
    u64 range
    FpVar 复用与 equality 绑定

Host / 外部服务:
    publisher signature
    publisher key trust
    map_epoch freshness
    ledger_state_version 一致性
    mapping_version 回滚
    权威 root commitment 与 PI[12] 比较
    canonical signature message 构造
```

---

## 6. 测试与门禁

### 6.1 门禁结果

在当前交付工作区重新执行：

```text
cargo fmt --check EXIT=0
cargo clippy --offline --all-targets -- -D warnings EXIT=0
cargo test --offline -- --nocapture EXIT=0
git diff --check EXIT=0
```

完整测试结果：

```text
test result: ok. 128 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
```

相对 B.3.3.4 的 104 tests，本阶段增加 24 tests。

### 6.2 native / gadget 一致性

8 个专门测试通过：

```text
resource_edge_domains_and_constants_match_frozen_contract
resource_edge_native_and_gadget_leaf_root_commit_agree
resource_edge_native_and_gadget_node_hash_agree
resource_edge_empty_tree_root_matches_gadget_expectation
resource_edge_single_leaf_tree_root_matches_gadget_expectation
resource_edge_non_full_canonical_padding_root_matches_gadget_expectation
resource_edge_full_capacity_tree_root_matches_gadget_expectation
resource_edge_builder_rejects_duplicate_and_empty_leaf
```

覆盖内容：

```text
native leaf  == gadget leaf
native node  == gadget node
native root commit == gadget root commit
empty tree root 一致
single-leaf tree root 一致
non-full canonical padding tree root 一致
full-capacity tree root 一致
duplicate leaf / empty-leaf 输入被 builder 拒绝
```

non-full 与 full-capacity 测试中，目标叶索引按 canonical 32-byte LE 排序后确定，不使用排序前输入位置，避免把 builder 排序规则误当作输入顺序。

### 6.3 Host 边界测试

3 个专门测试通过：

```text
host_resource_edge_projection_and_authority_check
host_resource_edge_signature_message_is_canonical_and_rejects_non_u64
self_consistent_resource_edge_update_is_satisfied_but_host_rejects_untrusted_root
```

第三个测试证明的是：R1CS 自洽成功但 Host 权威比较拒绝不受信任的 root commitment。它不证明签名验证、发布者信任、epoch 新鲜性或账本 CAS。

### 6.4 R1CS 负例

13 个 ResourceEdgeMap R1CS 负例全部满足预期 UNSAT：

```text
neg_resource_edge_request_resource_commit_changed_with_old_map_path
neg_resource_edge_selected_edge_id_changed_with_old_map_path
neg_resource_edge_allocation_state_differs_from_pi10
neg_resource_edge_leaf_and_root_record_mapping_version_diverge_from_path
neg_resource_edge_root_record_root_differs_from_merkle_endpoint
neg_resource_edge_root_commitment_public_input_is_tampered
neg_resource_edge_merkle_sibling_is_tampered
neg_resource_edge_direction_bit_is_flipped
neg_resource_edge_padding_leaf_replaced_with_real_leaf
neg_resource_edge_leaf_field_order_swapped
neg_resource_edge_mapping_version_is_not_u64
neg_resource_edge_map_epoch_is_not_u64
neg_resource_edge_ledger_state_version_is_not_u64
```

这 13 项是 R1CS 负例。Host / 外部服务负例不计入该数字；本阶段未实现冻结合约 §13.4 列出的六类生产级 Host 负例。

### 6.5 Groth16 与公开输入绑定

真实 Groth16 setup / prove / verify 测试通过：

```text
groth16_setup_prove_verify_and_public_input_binding
```

测试内容：

```text
1. native public inputs 派生；
2. ResourceEdgeVerifierSlice 四个字段逐一对照；
3. Groth16 setup；
4. Groth16 prove；
5. Groth16 verify 接受合法 proof；
6. 对 13 个公开输入逐一 +1 篡改，verify 全部拒绝。
```

当前工作区一次 debug 观测：

```text
GROTH16_SETUP_MS=46865
PROVE_MS=59670
VERIFY_MS=133
PUBLIC_INPUTS=13
```

该数值是一次 debug 原始观测，不是 Release benchmark，不构成性能结论，也不声称相对其他构造有性能优势。

---

## 7. 电路规模与相对 B.3.3.4 增量

实测电路指标：

```text
R_AUTH_TASK_BINDING_CONSTRAINTS=99438
INSTANCE_VARS=14
WITNESS_VARS=97518
```

与 B.3.3.4 冻结基线对比：

| 指标 | B.3.3.4 | B.3.3.5.1 | 增量 |
|---|---:|---:|---:|
| R1CS constraints | 93,986 | 99,438 | +5,452 |
| Arkworks instance variables | 13 | 14 | +1 |
| R1CS witness variables | 92,058 | 97,518 | +5,460 |
| logical public inputs | 12 | 13 | +1 |
| tests | 104 | 128 | +24 |

冻结合约 §12 曾估算总增量约 9,000–12,000 constraints；实测为 +5,452 constraints。该差异不改变实现正确性判断，但说明原估算偏保守。实测值以本报告为准；估算值只作查档。

---

## 8. 本阶段完成与未完成

### 已完成

```text
ResourceEdgeMap native 编码
canonical builder / padding / path direction
ResourceEdgeLeaf R1CS 重算
固定深度 8 Merkle membership R1CS
ResourceEdgeRootRecord 六字段 opening
ResourceEdgeRootCommit R1CS 重算
R_auth PI[12] 绑定
现有 witness 复用与 equality 边界保持
Host 权威比较 helper
Host verifier slice 投影
Host canonical signature message 构造
8 个 native/gadget 一致性测试
3 个 Host 边界测试
13 个 R1CS 负例
真实 Groth16 setup/prove/verify
13 个公开输入逐一篡改 verify 失败
```

### 未完成 / 范围外

```text
DualProofVerifier
ResourceEdgeMap 与 B318 的双 proof 组合验证
Publisher signature verification
publisher key trust / directory
map_epoch freshness CAS
ledger_state_version 账本一致性检查
mapping_version 回滚检查
Registry / Ledger 生产级状态机
资源内容真实性或资源语义正确性证明
正式 Release 性能基准
soundness / zero-knowledge / anonymity 证明
生产安全或形式化安全声明
```

---

## 9. 结论

本阶段完成了冻结合约要求的最小 ResourceEdgeMap R1CS 实现，并在独立 worktree、固定基线与白名单范围内完成测试、门禁与真实 Groth16 验证。

本阶段证明的具体关系是：

```text
现有 req_allocation_state_commit（与 PI[10] equality 绑定）
现有 req_selected_edge_id（Request Body 同一 FpVar）
现有 req_resource_commit（与 Subtask 侧 resource_commit 为两个 witness，靠 equality 绑定）
新增 mapping_version / map_epoch / ledger_state_version / publisher_commitment
    ↓
ResourceEdgeLeaf
    ↓
fixed-depth 8 Merkle membership
    ↓
同一 resource_edge_root FpVar
    ↓
ResourceEdgeRootCommit
    ↓
R_auth PI[12]
```

本阶段不声称：

```text
ResourceEdgeMap 的 Registry 语义真实
edge 到 resource 的映射已由外部权威认证
publisher signature 已被 R1CS 验证
map_epoch / ledger_state_version 已由 R1CS 证明新鲜
mapping_version 已由 R1CS 证明未回滚
完整多 Agent 资源授权链已闭合
DualProofVerifier 已接入
soundness / zero-knowledge / anonymity 已证明
生产可用或存在性能优势
```

最终状态：

```text
P2_5_1_B_3_3_5_1 = READY_FOR_INDEPENDENT_REVIEW
```

完成后立即停止，等待独立审查；不进入 B.3.3.5.2、DualProofVerifier 或 Host / Registry / Ledger 后续阶段。
