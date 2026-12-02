# P2.5.1-B.3.3.5.0 — ResourceEdgeMap Contract Freeze

## 文档状态

```text
阶段：P2.5.1-B.3.3.5.0 — ResourceEdgeMap Contract Freeze
R1 修订：P2.5.1-B.3.3.5.0-R1 — ResourceEdgeMap Contract Witness Mapping Clarification
类型：协议级设计与参数冻结；本阶段不写 Rust，不修改电路，不新增测试代码
Repository：kaikai-cao/online-agent-budget-lab
Base SHA：00a6bdb4cb82ec802674e00b9c08f6854d24c61f
Base branch：p2-5-1-b-3-3-4-o2-edge-allocation-binding
Target branch：p2-5-1-b-3-3-5-0-resource-edge-map-contract
Worktree：D:/Research/online-agent-budget-lab-p2-5-1-b-3-3-5-0-resource-edge-map-contract
R1 base SHA：2d41549f8f1e41857dec92e923d0ea74a356418b
R1 branch：p2-5-1-b-3-3-5-0-r1-witness-mapping
R1 worktree：D:/Research/online-agent-budget-lab-p2-5-1-b-3-3-5-0-r1-witness-mapping
文件白名单：research/p2_5_1_multi_agent_minimal_relation/P2_5_1_B_3_3_5_0_RESOURCE_EDGE_MAP_CONTRACT.md
最终状态：P2_5_1_B_3_3_5_0 = READY_FOR_INDEPENDENT_REVIEW
R1 修订状态：P2_5_1_B_3_3_5_0_R1 = READY_FOR_INDEPENDENT_REVIEW
```

本报告只冻结协议语义与后续 R1CS 实现边界。ResourceEdgeMap 电路、gadget、测试、Groth16 proof 均**未实现**。Host 对发布者签名、Registry / Ledger 新鲜度和 CAS 的检查在本报告中只作为外部信任边界描述，不写成 R1CS 已证明性质。

---

## 1. 只读事实基线

本阶段从固定基线只读审查了以下材料，未修改其中任何文件：

```text
research/p2_5_1_multi_agent_minimal_relation/P2_5_1_B_3_3_0_2_AUTH_ANCHOR_ASSIGNMENT_CLOSURE.md
research/p2_5_1_multi_agent_minimal_relation/P2_5_1_B_3_3_4_O2_EDGE_ALLOCATION_BINDING.md
experiments/p2_5_1_b3_3_1_auth_scope_chain/src/circuit.rs
experiments/p2_5_1_b3_3_1_auth_scope_chain/src/native.rs
experiments/p2_5_1_b3_3_1_auth_scope_chain/src/host.rs
experiments/p2_5_1_b3_groth16_spike/src/circuit.rs
experiments/p2_5_1_b3_groth16_spike/src/native.rs
```

从当前源码确认的事实：

```text
R_auth 当前有 12 个逻辑公开输入，Arkworks instance variables = 13
R_auth PI[7]  = expected_o2_request_commit
R_auth PI[8]  = expected_o2_policy_version
R_auth PI[9]  = expected_o2_op_digest
R_auth PI[10] = expected_allocation_state_commit
R_auth PI[11] = expected_o2_edge_binding_commit

B318 PI[0] = expected_allocation_state_commit
B318 PI[1] = expected_o2_request_commit
B318 PI[2] = expected_o2_edge_binding_commit

B318 冻结 O2 Edge Binding：
DOMAIN_O2_REQUEST_EDGE_BINDING = "P2_5_1_O2_REQUEST_EDGE_BINDING_V1"
O2_REQUEST_EDGE_BINDING_SCHEMA = 1

C_o2_edge = Poseidon(
    DOMAIN_O2_REQUEST_EDGE_BINDING,
    schema,
    o2_request_commit,
    target_edge_id,
    target_edge_binding_nonce
)

当前项目 Poseidon 参数族：
BLS12-381 Fr, rate 2, capacity 1,
8 full rounds, 57 partial rounds, alpha 17, skip_matrices 0

domain 编码：
domain_fr(domain) = Scalar::from_le_bytes_mod_order(domain.as_bytes())

Fr 标量编码：
32-byte little-endian canonical bytes
u64 字段编码：
Scalar::from(u64)，离线 canonical 签名消息中使用 u64 LE
```

B.3.3.0.2 中 ResourceEdgeMap 仍标记为 `RECOMMENDED_CANDIDATE`，且 Merkle Tree 参数明确为 `OPEN_NON_BLOCKING`。本阶段把这些候选收口为本报告中的明确合约，供独立审查；不把设计通过审查表述为实现完成或安全证明完成。

---

## 2. 状态标记定义

本报告每个关键参数使用以下状态之一：

```text
FROZEN      ：本阶段冻结为当前 P2.5.1 最小关系合约；后续实现必须遵守，变更需新版本
RECOMMENDED ：推荐值，但依赖尚未冻结的外部 Registry / Ledger 决策
OPEN        ：尚未确定，明确不属于 R1CS 已证明事实
```

---

## 3. ResourceEdgeMap 数据模型

### 3.1 映射目标

本阶段要闭合的链是：

```text
Request.resource_commit
    ↔ ResourceEdgeLeaf
    ↔ MerkleRoot
    ↔ ResourceEdgeRootCommit
```

并同时要求：

```text
allocation_state_commit 使用现有 req_allocation_state_commit，并与 B.3.3.4 的 R_auth PI[10] equality 绑定
selected_edge_id 使用现有 req_selected_edge_id，继续参与 request_ref、request_commit 与 C_o2_edge
resource_commit 使用现有 req_resource_commit；它与 Subtask 侧 resource_commit 是两个已存在的 witness，通过 R1CS equality 绑定
mapping_version 同时进入 Leaf 与 RootCommit
resource_edge_root 同时用于 Merkle membership 与 RootCommit opening
```

### 3.2 数据模型定义

一个 ResourceEdgeMap 条目定义为：

```text
ResourceEdgeMapEntry = (
    allocation_state_commit,
    selected_edge_id,
    resource_commit,
    mapping_version
)
```

其中，按固定基线源码中的实际 R1CS witness 身份写成：

```text
allocation_state_commit :
    使用 circuit.rs 中现有 req_allocation_state_commit
    = FpVar::new_witness(..., request.allocation_state_commit)
    已由 req_allocation_state_commit.enforce_equal(&expected_allocation_state_commit)
    绑定到 R_auth PI[10]

selected_edge_id :
    使用 circuit.rs 中现有 req_selected_edge_id
    = FpVar::new_witness(..., request.selected_edge_id)
    已参与 request_ref、request_commit 与 C_o2_edge

resource_commit :
    ResourceEdgeLeaf 使用 circuit.rs 中现有 req_resource_commit
    = FpVar::new_witness(..., request.resource_commit)
    它不是 Subtask 侧 resource_commit 的同一个 R1CS 变量

    Subtask 侧另有现有 resource_commit
    = FpVar::new_witness(..., task.resource_commit)

    二者关系为 req_resource_commit.enforce_equal(&resource_commit)
    ResourceEdgeLeaf 不得创建第三个独立 resource_commit witness

mapping_version :
    u64，进入 Leaf 与 RootRecord；编码为 Scalar::from(u64)
```

状态：`FROZEN`。

说明：这里的“使用现有变量”指后续 B.3.3.5.1 在 R1CS 内复用已分配的 `FpVar` 句柄；Rust 实现中因多次消费而调用 `.clone()` 只复制句柄，不创建新的 witness。`resource_commit` 的两个现有 witness 只能通过既有 equality 约束保持语义一致，不得写成同一个 R1CS 变量。

说明：本阶段不定义 `resource_commit` 的原始资源字节格式，也不定义 Resource Registry 如何发布该 Fr。当前关系是“给定可信 Registry 发布的 `resource_commit`，证明它属于当前 selected edge 的映射”，不是“证明资源内容本身真实存在”。

---

## 4. A — ResourceEdgeLeaf 冻结

### 4.1 Leaf 公式

```text
resource_edge_leaf =
    Poseidon(
        domain_fr(D_RESOURCE_EDGE_LEAF),
        Scalar::from(RESOURCE_EDGE_LEAF_SCHEMA),
        allocation_state_commit,
        selected_edge_id,
        resource_commit,
        Scalar::from(mapping_version)
    )
```

冻结常量：

```text
D_RESOURCE_EDGE_LEAF = "P2_5_1_RESOURCE_EDGE_LEAF_V1"
RESOURCE_EDGE_LEAF_SCHEMA = 1
```

状态：`FROZEN`。

### 4.2 字段顺序

字段顺序固定为：

```text
0 domain
1 schema
2 allocation_state_commit
3 selected_edge_id
4 resource_commit
5 mapping_version
```

不得交换 `selected_edge_id` 与 `resource_commit`，也不得把 `mapping_version` 放到 commitment 外部。

### 4.3 字段编码

```text
domain              : domain_fr("P2_5_1_RESOURCE_EDGE_LEAF_V1")
schema              : Scalar::from(1u64)
allocation_state_commit : 使用现有 req_allocation_state_commit（已 equality 绑定 PI[10]）
selected_edge_id        : 使用现有 req_selected_edge_id
resource_commit         : 使用现有 req_resource_commit；不得新建第三个 witness
                          Subtask 侧 resource_commit 是另一个 witness，靠既有 equality 绑定
mapping_version         : Scalar::from(u64)，后续 R1CS 必须做 u64 范围约束
```

状态：`FROZEN`。

### 4.4 Leaf-level nonce

本阶段冻结为：

```text
ResourceEdgeLeaf 不引入额外 leaf-level nonce。
```

理由：

1. `request_ref` 已经绑定 Request Body 的全字段；
2. `C_o2_edge` 已经有 B318 冻结的 `target_edge_binding_nonce`；
3. `mapping_version` 已经在 Leaf 与 RootRecord 中出现；
4. 新增未进入 RootRecord 或公开承诺的 nonce 只会制造新的自由 witness 风险。

状态：`FROZEN`。

### 4.5 native / gadget 一致性

后续 B.3.3.5.1 必须同时提供 native 与 gadget 实现，并测试：

```text
resource_edge_leaf_native(...) == gadget_output
```

native 与 gadget 必须使用：

```text
同一 domain
同一 schema
同一字段顺序
同一 Poseidon 参数
同一 u64 编码
```

本阶段尚未实现该测试。

---

## 5. B — Merkle Tree 冻结

### 5.1 Tree hash

节点哈希直接使用当前项目 Poseidon 参数族，并增加独立域分隔：

```text
H_node(left, right) =
    Poseidon(
        domain_fr(D_RESOURCE_EDGE_MERKLE_NODE),
        Scalar::from(RESOURCE_EDGE_MERKLE_SCHEMA),
        left,
        right
    )
```

冻结常量：

```text
D_RESOURCE_EDGE_MERKLE_NODE = "P2_5_1_RESOURCE_EDGE_MERKLE_NODE_V1"
RESOURCE_EDGE_MERKLE_SCHEMA = 1
```

状态：`FROZEN`。

### 5.2 Empty leaf

```text
EMPTY_LEAF =
    Poseidon(
        domain_fr(D_RESOURCE_EDGE_EMPTY),
        Scalar::from(RESOURCE_EDGE_EMPTY_SCHEMA),
        Scalar::from(0u64)
    )
```

冻结常量：

```text
D_RESOURCE_EDGE_EMPTY = "P2_5_1_RESOURCE_EDGE_EMPTY_V1"
RESOURCE_EDGE_EMPTY_SCHEMA = 1
```

状态：`FROZEN`。

Map builder 必须拒绝真实 Leaf 等于 `EMPTY_LEAF`。R1CS 不证明“不存在该碰撞”，这是 Registry / Map builder 的输入完整性责任。

### 5.3 Tree depth 与容量

当前最小原型冻结为固定深度：

```text
RESOURCE_EDGE_TREE_DEPTH = 8
RESOURCE_EDGE_TREE_CAPACITY = 2^8 = 256
```

状态：`FROZEN`，但仅适用于当前 P2.5.1 最小研究原型。

理由：

1. 当前 R_auth 的 `MAX_RESOURCE_SET_CAPACITY = 8`，256 个映射叶已显著大于单请求 scope 的容量；
2. 固定深度 8 使电路形状固定，避免可变深度引入 selector 与路径长度分支；
3. 估算约束规模可控：每增加一层约需要一个 Poseidon node hash，8 层约 6,000–7,000 个附加约束；
4. 若未来确有超过 256 个资源映射的需求，必须定义 `RESOURCE_EDGE_MAP_V2`，不得在同一 V1 关系中动态改深度。

候选与取舍：

| depth | capacity | 估算相对成本 | 判断 |
|---:|---:|---|---|
| 6 | 64 | 最低 | 小于当前需求裕度，不推荐 |
| 8 | 256 | 中等 | 当前原型推荐并冻结 |
| 10 | 1024 | 约 1.25 倍于 depth 8 | 留给 V2 |
| 16 | 65536 | 约 2 倍于 depth 8 | 不宜用于当前最小关系 |

超过 256 的真实容量需求状态：`OPEN`；不得在本合约下隐式扩展。

### 5.4 Leaf index 语义

`leaf_index` 是 ResourceEdgeMap builder 赋予真实叶子的 0-based 位置：

```text
0 <= leaf_index < 256
```

canonical builder 规则：

```text
1. 收集所有真实 ResourceEdgeMapEntry，计算 resource_edge_leaf；
2. 按 leaf 的 32-byte little-endian 编码升序排序；
3. 若发现两个不同条目产生相同 leaf，builder 必须拒绝发布；
4. 前 N 个位置放排序后的真实叶；
5. 其余 256 - N 个位置放 EMPTY_LEAF。
```

状态：`FROZEN`。

边界说明：R1CS 只证明“给定 leaf 在给定 root 的某个 index 上具有有效 Merkle path”，不证明 builder 排序正确，也不证明不存在重复叶。排序与去重由 Registry / Map builder 负责，属于 Host / 数据发布信任边界。

### 5.5 路径方向 bit 编码

```text
path_siblings : [Fr; 8]
direction_bits : [bool; 8]
leaf_index = Σ bit_i * 2^i, i = 0..7
```

方向语义：

```text
bit_i = 0 ：当前节点是左孩子，sibling 是右孩子
bit_i = 1 ：当前节点是右孩子，sibling 是左孩子
```

层级顺序：

```text
i = 0 对应 leaf 层
i = 7 对应 root 下层
```

状态：`FROZEN`。

### 5.6 Root 计算顺序

自底向上：

```text
cur = resource_edge_leaf

for i in 0..7:
    if direction_bits[i] == 0:
        left = cur
        right = path_siblings[i]
    else:
        left = path_siblings[i]
        right = cur
    cur = H_node(left, right)

resource_edge_root = cur
```

状态：`FROZEN`。

### 5.7 空树与单叶树

```text
空树：256 个位置全部为 EMPTY_LEAF，逐层 H_node(EMPTY_LEAF, EMPTY_LEAF) 得到 root。
单叶树：position 0 为真实 leaf，position 1..255 为 EMPTY_LEAF。
非满树：真实叶按 5.4 排序置于前 N 位，其余为 EMPTY_LEAF。
```

状态：`FROZEN`。

### 5.8 可变深度

```text
电路不允许可变深度。
path witness 长度固定为 8。
depth 不是 witness，不是 selector。
```

状态：`FROZEN`。

---

## 6. C — ResourceEdgeRootRecord 冻结

### 6.1 记录结构

```text
ResourceEdgeRootRecord = (
    resource_edge_root,
    allocation_state_commit,
    mapping_version,
    map_epoch,
    ledger_state_version,
    publisher_commitment
)
```

字段顺序固定为以上顺序。状态：`FROZEN`。

### 6.2 进入 root commitment 的字段

全部六个字段都进入 `resource_edge_root_commit`：

```text
resource_edge_root
allocation_state_commit
mapping_version
map_epoch
ledger_state_version
publisher_commitment
```

理由：任何未进入 commitment 的版本、epoch 或发布者字段都可能造成 Root A / Root B 脱节或旧记录重放。

### 6.3 Host 检查但不由 R1CS 证明的字段

以下字段由 Host 检查，但 R1CS 只检查它们进入 commitment：

```text
publisher_commitment      ：发布者身份 / 公钥承诺，Host 必须验证其属于可信发布者集合
map_epoch                 ：映射发布 epoch，Host 必须检查新鲜且未重放
ledger_state_version      ：Allocation Ledger 状态版本，Host 必须检查与当前账本一致
mapping_version           ：Host 必须检查相对上次接受版本没有回滚
```

状态：`FROZEN`，但 Host 检查本身不是 R1CS 保证。

### 6.4 publisher_commitment 来源与语义

冻结语义：

```text
publisher_commitment 是 Trusted Registry / Publisher Directory 发布的 Fr 承诺，
表示在 map_epoch 下被授权发布 ResourceEdgeMap root 的发布者身份或公钥。
R_auth 将其作为 root record opening 的 committed field 处理。
```

状态：`FROZEN`（语义）；具体公钥承诺构造与轮换协议状态：`OPEN`，由 Registry / Host 负责，不属于本 R1CS 合约。

不得写成：

```text
R_auth verifies publisher signature
R_auth proves publisher key trust
```

正确写法：

```text
Host verifies publisher signature/key trust before accepting the proof bundle.
R_auth only proves the signed/committed record fields are consistently opened.
```

### 6.5 多版本与 epoch 规则

```text
同一 allocation_state_commit 可以存在历史 mapping_version；
同一 allocation_state_commit + map_epoch 只能有一个被 Registry 接受的当前 mapping_version；
mapping_version 在同一 allocation_state_commit 下必须单调递增；
map_epoch 在 publisher 域内必须单调递增；
ledger_state_version 必须等于发布时 allocation_state_commit 对应的账本版本。
```

状态：`FROZEN` 为协议要求；实际 CAS / 持久化执行状态：`OPEN`，由 Ledger / Registry 实现。

### 6.6 Root A / Root B 脱节防护

必须同时满足：

```text
1. R_auth 重算 resource_edge_root_commit；
2. resource_edge_root_commit == expected_resource_edge_root_commit；
3. ResourceEdgeRootRecord opening 中的 resource_edge_root 就是 Merkle membership 使用的 root；
4. ResourceEdgeRootRecord opening 中的 allocation_state_commit 使用现有 req_allocation_state_commit，不另行创建独立 allocation_state_commit witness；
5. ResourceEdgeRootRecord opening 中的 mapping_version 就是 Leaf 的同一变量；
6. Host 验证签名覆盖 canonical root record，并比较权威 root commitment 与 R_auth PI[12]。
```

状态：`FROZEN`。

---

## 7. D — ResourceEdgeRootCommit 冻结

### 7.1 公式

```text
resource_edge_root_commit =
    Poseidon(
        domain_fr(D_RESOURCE_EDGE_ROOT_COMMIT),
        Scalar::from(RESOURCE_EDGE_ROOT_SCHEMA),
        resource_edge_root,
        allocation_state_commit,
        Scalar::from(mapping_version),
        Scalar::from(map_epoch),
        Scalar::from(ledger_state_version),
        publisher_commitment
    )
```

冻结常量：

```text
D_RESOURCE_EDGE_ROOT_COMMIT = "P2_5_1_RESOURCE_EDGE_ROOT_COMMIT_V1"
RESOURCE_EDGE_ROOT_SCHEMA = 1
```

状态：`FROZEN`。

### 7.2 字段顺序

```text
0 domain
1 schema
2 resource_edge_root
3 allocation_state_commit
4 mapping_version
5 map_epoch
6 ledger_state_version
7 publisher_commitment
```

不得调整顺序。状态：`FROZEN`。

### 7.3 canonical signature message

Host 签名验证必须使用独立域：

```text
D_RESOURCE_EDGE_ROOT_RECORD_SIGNATURE = "P2_5_1_RESOURCE_EDGE_ROOT_RECORD_SIGNATURE_V1"
RESOURCE_EDGE_ROOT_RECORD_SIGNATURE_SCHEMA = 1
```

canonical bytes：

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

状态：`FROZEN`。

此消息与 Poseidon root commitment 是两种不同编码：前者给 Host 外部签名验证使用，后者进入 R1CS。两者必须由同一 record 字段生成；不得对签名消息字段和 Poseidon 字段采用不同语义。

---

## 8. E — R_auth 关系接入

### 8.1 变量来源表

| 后续关系输入 | 固定基线中的实际 R1CS 变量 | 复用 / 绑定要求 |
|---|---|---|
| Leaf / RootRecord `allocation_state_commit` | `req_allocation_state_commit = FpVar::new_witness(..., request.allocation_state_commit)` | 已 `enforce_equal(&expected_allocation_state_commit)` 绑定 PI[10]；Leaf 与 RootRecord 必须复用该 `FpVar`，不得另建独立 allocation witness |
| Leaf / B318 `selected_edge_id` | `req_selected_edge_id = FpVar::new_witness(..., request.selected_edge_id)` | 已进入 `request_ref`、`request_commit`、`C_o2_edge`；Leaf 必须复用同一 `FpVar`，不得新增语义重复的 edge ID witness |
| Leaf `resource_commit` | `req_resource_commit = FpVar::new_witness(..., request.resource_commit)` | Leaf 必须复用该 `FpVar`；不得创建第三个 resource witness；保留与 Subtask 侧 `resource_commit` 的既有 equality |
| Subtask 侧 `resource_commit` | `resource_commit = FpVar::new_witness(..., task.resource_commit)` | 与 `req_resource_commit` 是两个独立 witness；关系为 `req_resource_commit.enforce_equal(&resource_commit)`，不得写成同一个 R1CS 变量 |
| `mapping_version` | ResourceEdgeRootRecord opening | 同一变量同时进入 Leaf 与 RootCommit |
| `resource_edge_root` | ResourceEdgeRootRecord opening | 同一变量同时进入 RootCommit 与 Merkle path 终点 |
| `map_epoch` | ResourceEdgeRootRecord opening | 进入 RootCommit；Host 检查新鲜度 |
| `ledger_state_version` | ResourceEdgeRootRecord opening | 进入 RootCommit；Host 检查账本版本 |
| `publisher_commitment` | ResourceEdgeRootRecord opening | 进入 RootCommit；Host 检查发布者身份 |
| `path_siblings[8]` | 私有 witness | Merkle path 长度固定 |
| `direction_bits[8]` | 私有 witness | 必须 bit constraint；决定左右孩子 |
| `expected_resource_edge_root_commit` | 新增 R_auth 公开输入 PI[12] | 与重算 RootCommit 相等 |

状态：`FROZEN`。

变量身份约定：

```text
“复用现有变量” = 使用已分配的 FpVar 句柄；因 Rust ownership 需要多次使用时可 .clone()，clone 不是新 witness。
“equality 绑定” = 两个已存在的 witness 通过 enforce_equal 保持数值一致，不表示它们是同一个 R1CS 变量。
不得因为多个字段数值相同，就宣称它们具有相同的 R1CS 变量身份。
```

### 8.2 R1CS 必须约束的关系

后续 B.3.3.5.1 必须实现以下关系。先从固定基线确认的现有变量身份开始：

```text
// 已存在的 Subtask / Request resource witness，二者不是同一 R1CS 变量
resource_commit      = FpVar::new_witness(..., task.resource_commit)
req_resource_commit  = FpVar::new_witness(..., request.resource_commit)
req_resource_commit.enforce_equal(&resource_commit)

// 已存在的 Request Body allocation / edge witness
req_allocation_state_commit = FpVar::new_witness(..., request.allocation_state_commit)
req_selected_edge_id        = FpVar::new_witness(..., request.selected_edge_id)

// 已存在的 B.3.3.4 绑定继续保持
req_allocation_state_commit.enforce_equal(&expected_allocation_state_commit)

// req_selected_edge_id 已进入 request_ref 与 C_o2_edge；不得另建第二个 edge ID witness
```

后续新增关系必须写成：

```text
// Root record opening，必须重算而非 Host 直接输入
resource_edge_root_commit_calc =
    Poseidon(
        D_RESOURCE_EDGE_ROOT_COMMIT,
        schema,
        resource_edge_root,
        req_allocation_state_commit,
        mapping_version,
        map_epoch,
        ledger_state_version,
        publisher_commitment
    )

resource_edge_root_commit_calc == expected_resource_edge_root_commit

// Leaf 使用现有 Request-side FpVar，不创建第三个 resource witness
resource_edge_leaf_calc =
    Poseidon(
        D_RESOURCE_EDGE_LEAF,
        schema,
        req_allocation_state_commit,
        req_selected_edge_id,
        req_resource_commit,
        mapping_version
    )

// Merkle membership 必须使用同一 opened root
cur = resource_edge_leaf_calc
for i in 0..7:
    cur = H_node_by_direction(cur, path_siblings[i], direction_bits[i])
assert cur == resource_edge_root
```

附加约束：

```text
direction_bits[i] ∈ {0, 1}
mapping_version / map_epoch / ledger_state_version 必须是合法 u64 编码
resource_edge_root_commit_calc 不得作为自由 witness 输入
resource_edge_leaf_calc 不得作为自由 witness 输入
保留 req_resource_commit.enforce_equal(&resource_commit)，不得改成共享单一 witness
不得分配第二个 selected_edge_id witness
不得分配第三个 resource_commit witness
不得分配另一个 allocation_state_commit witness
不得用 Host 计算的 root commitment 替代 R1CS 重算
```

实现提示：`req_resource_commit`、`req_selected_edge_id` 与 `req_allocation_state_commit` 在现有电路中已被 Poseidon gadget 消费；后续实现如需同时使用它们，应通过 `.clone()` 复制 `FpVar` 句柄。该 `clone()` 不是新增 witness。

状态：`FROZEN`。

### 8.3 R_auth 内部闭合链

```text
Subtask 侧 resource_commit FpVar ──┐
                                   ├── equality（既有约束，两个不同 witness）
Request 侧 req_resource_commit FpVar ┘
                                   │
                                   ├──> ResourceEdgeLeaf（使用 req_resource_commit）

Request Body req_selected_edge_id ───────────────> ResourceEdgeLeaf
Request Body req_allocation_state_commit ────────> ResourceEdgeLeaf / RootRecord
                                   │
RootRecord.mapping_version ────────┘

ResourceEdgeLeaf ──> MerkleRoot（使用 RootRecord.resource_edge_root 作为终点）

RootRecord fields ──> ResourceEdgeRootCommit ──> R_auth PI[12]
```

---

## 9. F — Host 信任边界

### 9.1 R1CS 负责

```text
resource_edge_root_commit 重算
resource_edge_leaf 重算
Merkle membership
复用 req_allocation_state_commit / req_selected_edge_id / req_resource_commit 作为 Leaf 输入
保留 req_resource_commit 与 Subtask 侧 resource_commit 的既有 equality 绑定
mapping_version 在 Leaf 与 RootRecord 中的同一变量绑定
resource_edge_root 在 RootRecord 与 Merkle path 终点中的同一变量绑定
```

### 9.2 Host 负责

```text
读取 Trusted Registry 发布的 ResourceEdgeRootRecord
验证 publisher signature
验证 publisher key trust / publisher_commitment 来源
检查 map_epoch 新鲜性
检查 ledger_state_version 与当前账本一致
检查 mapping_version 回滚
检查同一 allocation_state_commit / map_epoch 下 root record 唯一
比较权威 root commitment 与 R_auth PI[12]
准备 B318VerifierSlice 与未来 ResourceEdgeVerifierSlice
```

### 9.3 禁止表述

不得写成：

```text
R_auth verifies publisher signature.
R_auth proves map_epoch freshness.
R_auth proves Allocation Ledger CAS.
R_auth proves Registry authenticity.
R_auth proves resource exists.
```

正确表述：

```text
R_auth proves internal consistency between request fields, ResourceEdgeLeaf,
Merkle root, and ResourceEdgeRootCommit. Host and external services supply
authenticity, freshness, and state-authority assumptions.
```

---

## 10. G — 公开输入设计

### 10.1 当前公开输入保持不变

B.3.3.3 / B.3.3.4 已冻结索引 0–11 不得改变：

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
```

### 10.2 新增公开输入

在末尾追加一个公开输入：

```text
12 expected_resource_edge_root_commit
```

因此后续实现后的 R_auth 公开输入为：

```text
13 logical public inputs
14 Arkworks instance variables = 1 implicit one + 13 logical public inputs
```

状态：`FROZEN`。

### 10.3 完整 verifier 对照表

| 系统 / 结构 | 公开输入字段 | 对应来源 |
|---|---|---|
| AC-1 O2 PI[1] | `request_commit` | R_auth PI[7] |
| AC-1 O2 PI[2] | `policy_version` | R_auth PI[8] |
| AC-1 O2 PI[3] | `op_digest` | R_auth PI[9] |
| B318 PI[0] | `expected_allocation_state_commit` | R_auth PI[10] |
| B318 PI[1] | `expected_o2_request_commit` | R_auth PI[7] |
| B318 PI[2] | `expected_o2_edge_binding_commit` | R_auth PI[11] |
| ResourceEdgeMap | `expected_resource_edge_root_commit` | R_auth PI[12] |

建议后续 Host 提供命名投影，不允许 verifier 依赖魔法索引：

```text
ResourceEdgeVerifierSlice = {
    resource_edge_root_commit,
    allocation_state_commit,
    selected_edge_id_commitment_source,   // 来自 R_auth request binding，不作为独立 PI
    o2_request_commit,
    o2_edge_binding_commit,
}
```

本阶段只冻结接口语义，不新增 Rust。

---

## 11. 必须提供的设计分析

### 11.1 ResourceEdgeMap 与 B318 的关系及边界

B318 已证明：

```text
Allocation State commitment
EdgeSet commitment
目标 edge 的 one-hot membership
C_o2_edge 绑定 request_commit、target_edge_id、nonce
```

B318 不证明：

```text
edge 对应哪个 resource_commit
resource_commit 是否属于该 edge 的 ResourceEdgeMap 映射
ResourceEdgeMap root 是否经过发布者签名
map_epoch / mapping_version 是否最新
```

ResourceEdgeMap 本合约要证明：

```text
req_allocation_state_commit（与 PI[10] equality 绑定）
req_selected_edge_id（Request Body 中同一 FpVar）
req_resource_commit（与 Subtask 侧 resource_commit 为两个 witness，靠既有 equality 绑定）
mapping_version（Leaf 与 RootRecord 中同一 FpVar）
属于一个 Merkle root
该 Merkle root 与 ResourceEdgeRootCommit 使用同一 opened resource_edge_root
```

两者不重叠。后续不得用 ResourceEdgeMap membership 替代 B318 EdgeSet membership，也不得用 B318 EdgeSet membership 声称 ResourceEdgeMap 已闭合。

### 11.2 edge 存在但 resource 不匹配

场景：B318 证明 `selected_edge_id` 是 EdgeSet 成员，但 Request 的 `resource_commit` 不属于该 edge 的映射。

处理：

```text
ResourceEdgeLeaf 同时包含 selected_edge_id 与 resource_commit；
若 resource_commit 被替换，leaf 改变；
旧 Merkle path 不再对应 RootRecord 中的 resource_edge_root；
R_auth membership 失败。
```

责任边界：若 Registry 发布了错误映射，R_auth 只能证明“与错误 root 一致”，不能证明映射语义真实；Registry 真实性由 Host 负责。

### 11.3 resource 存在但 allocation state 不匹配

场景：同一个 resource 映射存在于另一个 allocation state 下。

处理：

```text
ResourceEdgeLeaf 与 RootRecord 都包含 allocation_state_commit；
R_auth 复用 request_allocation_state_commit，并绑定到 PI[10]；
不同 allocation state 产生不同 leaf / root record；
R_auth 失败。
```

### 11.4 mapping_version 被回滚

场景：旧 `mapping_version` 的 root 仍然有合法发布者签名。

R1CS 能证明：

```text
旧 root record 内部一致，且旧 leaf 在旧 root 中。
```

R1CS 不能证明：

```text
该版本是当前版本。
```

Host 必须：

```text
检查 mapping_version >= 上次接受版本；
检查 map_epoch 新鲜；
检查 ledger_state_version 与当前账本一致。
```

状态：`OPEN`，由 Host / Ledger 负责。

### 11.5 root commitment 与 Merkle root 脱节

场景：签名认可 Root_A，但 Merkle proof 使用 Root_B。

合约防护：

```text
RootRecord opening 的 resource_edge_root 同时进入：
  1. resource_edge_root_commit
  2. Merkle path 终点比较

若二者不同，至少一个 R1CS 约束失败。
```

Host 还必须比较权威 root commitment 与 R_auth PI[12]，否则可在两个合法但不同 root 之间选择。

### 11.6 旧 map_epoch 被重放

场景：旧 epoch 的 root record 被重新提交。

R1CS 不能识别时间顺序。Host 必须检查：

```text
map_epoch > last_accepted_map_epoch 或满足协议定义的递增规则；
ledger_state_version 与当前 allocation state 一致；
publisher_commitment 在该 epoch 下仍为可信发布者。
```

状态：`OPEN`，由 Host / Ledger / Registry 负责。

### 11.7 叶子字段顺序不一致

防护：

```text
Leaf 字段顺序固定；
RootCommit 字段顺序固定；
canonical signature message 字段顺序固定；
后续测试必须验证 native / gadget 一致；
后续测试必须覆盖交换 selected_edge_id 与 resource_commit 的负例。
```

状态：`FROZEN` 为合约；测试尚未实现。

### 11.8 不同 padding 规则导致 root 不一致

防护：

```text
EMPTY_LEAF domain 固定；
node hash domain 固定；
真实叶排序规则固定；
空位填充位置固定；
固定深度 8；
path 长度固定 8。
```

状态：`FROZEN` 为合约；实现阶段必须提供 canonical builder 与 gadget 的一致性测试。

---

## 12. 约束成本估算

以下为估算，不是实测；实测必须在 B.3.3.5.1 中记录。

基于当前 B.3.3.4 单个 5 字段 Poseidon edge-binding gadget 约带来 807 个约束的观察，估算：

| 组件 | 数量 | 估算成本 |
|---|---:|---:|
| ResourceEdgeLeaf Poseidon | 1 | 约 800–1,100 |
| ResourceEdgeRootCommit Poseidon | 1 | 约 1,000–1,400 |
| Merkle node Poseidon | 8 | 约 6,000–7,000 |
| direction bit / one-hot mux | 8 | 约 100–300 |
| u64 范围检查 | 3 个 u64 字段 | 由既有 gadget 决定 |
| public input 与 equality | 若干 | 低量级 |

预计总增量：

```text
约 9,000–12,000 R1CS constraints
Arkworks instance variables：13 → 14
新增公开输入：1
```

该估算不构成性能结论，也不声称相对其他构造有性能优势。

---

## 13. 后续实现阶段文件范围与测试计划

### 13.1 推荐实现阶段

```text
P2.5.1-B.3.3.5.1 — ResourceEdgeMap R1CS Implementation
```

在独立 worktree 和固定基线上实施；不得修改 B318、B.3.3.1–B.3.3.4 已冻结报告、B.3.1.9 DualProofVerifier、B.3.2 E2E composition。

建议修改范围：

```text
experiments/p2_5_1_b3_3_1_auth_scope_chain/src/native.rs
experiments/p2_5_1_b3_3_1_auth_scope_chain/src/circuit.rs
experiments/p2_5_1_b3_3_1_auth_scope_chain/src/host.rs
experiments/p2_5_1_b3_3_1_auth_scope_chain/src/lib.rs
experiments/p2_5_1_b3_3_1_auth_scope_chain/tests/auth_scope_chain.rs
research/p2_5_1_multi_agent_minimal_relation/P2_5_1_B_3_3_5_1_RESOURCE_EDGE_MAP_R1CS.md
```

若必须新增独立 gadget 文件，应在实施阶段另行说明并纳入白名单。

### 13.2 必备正向测试

```text
native resource_edge_leaf == gadget resource_edge_leaf
native H_node == gadget H_node
native root commit == gadget root commit
empty tree root 一致
single leaf tree root 一致
non-full tree canonical padding root 一致
合法 membership proof 满足 R1CS
合法 R_auth 全关系 proof 满足 R1CS
真实 Groth16 setup / prove / verify 至少一个成功
```

### 13.3 必备 R1CS 负例

```text
resource_commit 被替换
selected_edge_id 被替换但 resource 不变
allocation_state_commit 与 PI[10] 不一致
mapping_version 在 Leaf 与 RootRecord 中不一致
resource_edge_root 在 RootRecord 与 Merkle path 终点中不一致
root commitment PI 被篡改
Merkle sibling 被篡改
direction bit 被翻转
padding leaf 被替换为真实 leaf
叶子字段顺序被交换
u64 字段非法编码
```

### 13.4 Host 负例，必须不计入 R1CS 负例数

```text
publisher signature 无效
publisher_commitment 不属于可信发布者
map_epoch 过期
ledger_state_version 不匹配
mapping_version 回滚
同一 allocation_state / epoch 多个 root record
```

### 13.5 门禁

```text
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --offline
git diff --check
```

必须记录：

```text
constraints
instance variables
witness variables
13 个公开输入的精确顺序
新增私有 witness 类型与数量
native / gadget leaf / node / root commit 一致性
R1CS 负例数
Host 负例数
13 个公开输入逐一篡改后的 verify 结果
真实 Groth16 setup / prove / verify 指标
相对 B.3.3.4 的电路增量
```

---

## 14. 参数状态汇总

| 参数 / 规则 | 状态 | 说明 |
|---|---|---|
| Poseidon 参数族 | `FROZEN` | BLS12-381 Fr, rate 2, capacity 1, 8/57, alpha 17 |
| domain 编码 | `FROZEN` | raw ASCII bytes to Fr LE mod order |
| ResourceEdgeLeaf domain/schema/字段顺序 | `FROZEN` | `P2_5_1_RESOURCE_EDGE_LEAF_V1`, schema 1 |
| leaf-level nonce | `FROZEN` | 不引入 |
| Leaf allocation witness | `FROZEN` | 使用现有 `req_allocation_state_commit`，不新建 allocation witness |
| Leaf edge witness | `FROZEN` | 使用现有 `req_selected_edge_id`，不新建 second edge ID witness |
| Leaf resource witness | `FROZEN` | 使用现有 `req_resource_commit`；Subtask 侧 `resource_commit` 是另一 witness，保留 equality |
| node hash domain/schema | `FROZEN` | `P2_5_1_RESOURCE_EDGE_MERKLE_NODE_V1`, schema 1 |
| EMPTY_LEAF | `FROZEN` | 独立 domain，0 输入 |
| tree depth / capacity | `FROZEN` | depth 8, capacity 256；更大容量需 V2 |
| leaf index 语义 | `FROZEN` | canonical map builder 位置；R1CS 不证明排序 |
| path bits 编码 | `FROZEN` | 8 bits，LSB at leaf level |
| root 计算顺序 | `FROZEN` | leaf-to-root，left/right 由 bit 决定 |
| RootRecord 字段顺序 | `FROZEN` | 六字段固定 |
| RootCommit domain/schema/字段顺序 | `FROZEN` | `P2_5_1_RESOURCE_EDGE_ROOT_COMMIT_V1`, schema 1 |
| canonical signature message | `FROZEN` | 独立 domain 与字段顺序 |
| publisher_commitment 语义 | `FROZEN` | trusted Registry/Publisher Directory 的 Fr 承诺 |
| publisher key commitment 构造与轮换 | `OPEN` | Host / Registry 外部责任 |
| map_epoch / ledger freshness / CAS | `OPEN` | Host / Ledger 外部责任 |
| R_auth PI[12] | `FROZEN` | `expected_resource_edge_root_commit` |
| 不实现 DualProofVerifier | `FROZEN` | 本阶段与其后续实现阶段均不得混入口径 |
| ResourceEdgeMap R1CS 实现 | `NOT_DONE` | 本阶段只有合约 |

---

## 15. 结论

本阶段冻结了 ResourceEdgeMap 的协议级合约，包括 Leaf、Merkle Tree、RootRecord、RootCommit、R_auth 接入、Host 信任边界与公开输入扩展规则。

已冻结的核心关系是：

```text
现有 req_allocation_state_commit（与 PI[10] equality 绑定）
现有 req_selected_edge_id（Request Body 中同一 FpVar）
现有 req_resource_commit（与 Subtask 侧 resource_commit 为两个 witness，靠既有 equality 绑定）
现有 mapping_version FpVar
    ↓
ResourceEdgeLeaf
    ↓
fixed-depth Merkle membership
    ↓
现有 resource_edge_root FpVar
    ↓
ResourceEdgeRootCommit
    ↓
R_auth PI[12]
```

尚未完成：

```text
ResourceEdgeMap R1CS 实现
native / gadget 一致性测试
Merkle membership 负向测试
真实 Groth16 proof
DualProofVerifier
ResourceEdgeMap 与 B318 的双 proof 组合验证
publisher signature 验证
Registry / Ledger 新鲜性与 CAS
资源真实性或资源语义正确性证明
```

本阶段不声称：

```text
ResourceEdgeMap 已实现
edge 与 resource 的真实语义已认证
完整多 Agent 资源授权链已闭合
跨证明验证已完成
soundness / zero-knowledge / 匿名性已证明
生产可用性或性能优势
```

最终状态：

```text
P2_5_1_B_3_3_5_0 = READY_FOR_INDEPENDENT_REVIEW
P2_5_1_B_3_3_5_0_R1 = READY_FOR_INDEPENDENT_REVIEW
P2_5_1_B_3_3_5_1 = NOT_STARTED
```

R1 修订只澄清 witness 身份与语义绑定的区别：复用 `FpVar` 句柄不创建新 witness；两个既有 witness 通过 equality 绑定不等于同一个 R1CS 变量。立即停止；不进入 ResourceEdgeMap R1CS 实现，不进入 DualProofVerifier。
