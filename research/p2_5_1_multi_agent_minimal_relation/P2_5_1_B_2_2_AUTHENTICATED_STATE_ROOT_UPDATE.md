# P2_5_1_B_2_2_AUTHENTICATED_STATE_ROOT_UPDATE

| 项 | 内容 |
|---|---|
| 阶段 | P2.5.1-B.2.2 — Authenticated State Tree Uniqueness & Atomic Root Update |
| 基线提交 | `9478cf5591d98a94e4048a15eb0dd50e149ac8d7` |
| 父提交 | `80b05440de677d5dafe5daf699288c2391b5066d` |
| 基线分支 | `p2-5-1-b-2-1-review-corrections` |
| 新分支 | `p2-5-1-b-2-2-authenticated-state-root-update` |
| worktree | `D:\Research\online-agent-budget-lab-p2-5-1-b-2-2-authenticated-state-root-update` |
| 状态 | `READY_FOR_INDEPENDENT_REVIEW` |
| 范围 | 冻结认证状态树唯一键语义、多账户旧根到新根的批量更新关系、状态服务签名与 Groth16 公开输入绑定 |
| B.2.2.1 基线 | `66c89658d4365d70957d0d4d987605b47476326d` |
| B.2.2.1 分支 | `p2-5-1-b-2-2-1-smt-anchor-canonical-fix` |
| B.2.2.1 worktree | `D:\Research\online-agent-budget-lab-p2-5-1-b-2-2-1-smt-anchor-canonical-fix` |
| 修订状态 | `READY_FOR_INDEPENDENT_REVIEW` |
| 提交 SHA | 见最终 Git 记录；本报告不内嵌自身提交 SHA，避免自引用 |

B.2.2 承接 B.2 与 B.2.1，只解决独立审查发现的两个阻断问题：

1. 普通 Merkle membership 只能证明某个叶存在于某个位置，不能保证同一认证快照中一个账户 ID 只有一个状态；
2. 多个账户各自满足旧根 membership，不能推出新根确实由旧根经过本次合法批量更新得到。

本阶段仍然是设计冻结：不修改 B.1 承诺编码与 TV1–TV9，不推翻 B.2.1 的 `R_h^+`，不写 Groth16 gadget，不实现 Merkle Tree、Allocation Ledger、数据库事务或链上验证器，不进入 B.3。

---

## 0. 结论摘要

- 认证状态树采用 **key-indexed Sparse Merkle Tree（键索引稀疏默克尔树，SMT）** 作为设计主线：路径由账户 ID 的 B.1 `Fr` 映射唯一决定，不允许证明者自选 index；
- 有序认证字典作为候选方案保留比较，但不作为当前主线：它依赖严格有序键与邻居证明，批量插入/关闭语义和隐私边界更复杂；
- 同一快照内的唯一性不是由 Merkle membership 自动推出，而是由四项共同保证：
  1. 255 位全深度键路径；
  2. leaf 绑定完整 key、`allocation_state_commit` 与版本；
  3. 空叶与 CLOSED tombstone 明确区分；
  4. 插入/更新必须执行 key 与版本 CAS，重复 key 或 ID 映射碰撞必须拒绝；
- 冻结 `R_state' = BatchUpdateRoot(R_state, Updates)` 的递归算法：按更新键路径分组自底向上重建；仅当某个子树更新集为空时，旧子树哈希可作为新子树哈希复用；兄弟子树若含更新账户，必须递归重算，不得直接复用旧 sibling；
- `Updates` 必须严格等于本次 `CONSUME(v,x)` 路径账户集合：`{ (ID(u_i), old_leaf_i, new_leaf_i) | i=0..h }`。路径外的账户不得在本证明中变化；若状态服务把多个独立事件合成一个根转移，必须使用显式事件批次关系，不能复用本证明；
- 状态服务签名的旧锚点绑定 `R_state`、版本、epoch、tree identifier、hash-suite identifier；新锚点绑定 `R_state'`、`R_state`、`ledger_version'`、`update_commit` 与 `κ`。`update_commit` 的公开性待 B.3 隐私分析最终确认，不声称它天然隐藏账户身份；宿主验证器在电路外校验签名并把已验证字段与 Groth16 公开输入对齐；Groth16 电路不验证 Ed25519，也不证明当前状态新鲜度；
- 本阶段产出的是可审查的算法/关系规范，不是已实现、已运行或已证明的结论。

---

## 1. 只读门禁与修改范围

### 1.1 Git 门禁

- 基线提交 `9478cf5591d98a94e4048a15eb0dd50e149ac8d7` 存在且类型为 `commit`；
- 父提交核对为 `80b05440de677d5dafe5daf699288c2391b5066d`；
- 远端 `p2-5-1-b-2-1-review-corrections` 与显式基线 SHA 一致；
- 目标分支 `p2-5-1-b-2-2-authenticated-state-root-update` 创建前本地与远端均不存在；
- 目标 worktree `D:\Research\online-agent-budget-lab-p2-5-1-b-2-2-authenticated-state-root-update` 创建前不存在；
- 所有既有 worktree 的 tracked 状态干净；主仓仅保留既有未跟踪根目录 `experiments/e2_3_sink_idempotency/`、`experiments/r2_4_phase2_1_witness_increment/`、`experiments/r2_4_phase2_2_witness_gated_dispatch/`；
- 冻结 refs：B.1、B.2.1、A.1.1.6 与 P2.4.5-B.1.1 对应的本地/远端引用未被移动；
- 从基线创建独立 worktree 后，`HEAD = 9478cf5...`，分支名正确，初始状态干净。

### 1.2 允许修改文件白名单

本阶段只允许修改或新增以下五个文件：

1. 新增 `P2_5_1_B_2_2_AUTHENTICATED_STATE_ROOT_UPDATE.md`；
2. 最小更新 `P2_5_1_B_2_ANCESTOR_PROPAGATION_PROOF_GRANULARITY.md`；
3. 最小更新 `P2_5_1_B_2_1_INDEPENDENT_REVIEW_CORRECTIONS.md`；
4. 最小更新 `BUDGET_ALLOCATION_AND_CONCURRENCY.md` §11 第 2 项；
5. 最小更新 `P2_5_1_A_1_BUDGET_CONSERVATION_CORRECTION.md` §11 第 2 项。

禁止修改 B.1 报告、TV1–TV9、O2/PLONK/Halo2 冻结实现、任何电路代码、真实账本代码或数据库事务实现。

---

## 2. 问题一：认证状态树的唯一键语义

### 2.1 普通 Merkle membership 的缺口

B.2.1 定义了外层叶：

```text
leaf_i = H_leaf(ID_i, allocation_state_commit_i, version_i)
R_state = MerkleRoot({ leaf_i })
```

但仅凭这一形式不足以推出：

```text
同一 snapshot 中，ID_i -> state_i 是单值映射
```

原因如下：

1. 普通 Merkle tree 的 leaf position 可以由证明者选择。若 index 不是 key 的确定性函数，同一 ID 可以被放在不同位置，并分别为每个位置构造 membership witness；
2. 若 leaf 不绑定完整 key，只绑定某个摘要，验证者无法确认 witness 指向的 leaf 确实属于声明的账户；
3. 若空叶没有规范定义，证明者可以构造“看似空叶”的自定义值，或把“账户不存在”与“账户已关闭”混为一谈；
4. 若插入时没有按 key 与 version 做 CAS，重复 key、ID 映射碰撞或旧版本叶都可能被写入树中。

因此，唯一性必须来自树的键索引规则与更新规则，而不是来自“用了 Merkle tree”这一事实。

### 2.2 候选方案 A：Key-indexed Sparse Merkle Tree

定义：

```text
key_i    = ID_Fr_i = hash_to_fr(DOMAIN_ID, allocation_id_i)
path_i   = bits_255(key_i)
leaf_i   = H_leaf(tree_id, hash_suite_id, schema_version, key_i, asc_i, version_i)
R_state  = Root_SMT(path_i -> leaf_i)
```

其中 `asc_i` 是 B.1 冻结的 `allocation_state_commit_i`，`bits_255` 是 BLS12-381 `Fr` 规范整数的 255 位大端表示，不足左侧补零。

关键规则：

- 深度固定为 `D = 255`，路径完全由 key 决定，不存在截断前缀导致的 bucket 碰撞；
- leaf 必须包含完整 key，不只是路径；路径相同但 key 不同的 leaf 直接拒绝；
- 空叶由规范空子树哈希定义，不由证明者提供；
- 账户关闭后保留 CLOSED tombstone leaf，不物理删除；账户 ID 不得复用；
- 插入/更新必须检查当前 leaf 的 key、version 与预期状态；重复 key 或版本不匹配必须拒绝。

### 2.3 候选方案 B：有序认证字典

有序认证字典把快照表示为按 key 规范排序的条目序列：

```text
entries = sorted [ (key_i, asc_i, version_i) ]
R_dict  = AuthenticatedDigest(entries)
```

成员证明通常给出：

```text
prev_key < key_i < next_key
proof_of_position_i
```

唯一性来自严格递增顺序：若出现相邻相同 key，字典无效；插入时也必须证明新 key 位于正确的两个邻居之间。

优点：

- 不需要固定 255 层路径；
- 对静态快照的审计非常直观；
- 若使用平衡认证树，单键证明可做到 `O(log N)`。

限制：

- 插入、删除或关闭会改变有序位置，批量更新可能牵动多个排序位置；
- 邻居证明可能暴露账户 ID 或相对顺序，隐私处理更复杂；
- 若用简单排序数组做认证摘要，批量更新可能退化为 `O(N)` 重算；
- 与 B.2.1 已推荐的“按账户 key 做 membership/update witness”接口相比，批量共享子树重算规则不够直接。

### 2.4 比较与推荐

| 维度 | A：Key-indexed SMT | B：有序认证字典 |
|---|---|---|
| 唯一键来源 | 路径 = key 的 255 位表示；leaf 再绑定完整 key | 严格递增排序与邻居证明 |
| 账户不存在 | 规范空叶 | 相邻 key 区间 |
| 账户关闭 | 保留 CLOSED tombstone | 保留 tombstone；物理删除会破坏历史 ID 约束 |
| 单键证明 | `O(D)`，D=255 | `O(log N)` 或排序数组的 `O(N)` |
| 批量重叠路径 | 天然按 trie 分组，自底向上重算 | 需额外处理排序位置变化 |
| 证明者自选 index | 不可能 | 不可能，但需验证邻居 |
| 隐私 | 路径与 leaf 可私有 | 邻居可能泄露顺序/ID |
| 当前适配性 | 与 B.2.1 recommendation 一致 | 保留为候选，不采用 |

**推荐采用方案 A：255 位 key-indexed Sparse Merkle Tree。**

这不是因为 SMT 本身自动保证唯一性，而是因为 A 能在固定深度下把“key 到位置”的关系写成确定性约束，并把批量更新重算写成可审查的递归关系。

### 2.5 冻结的树参数与编码

沿用 B.1 的 BLS12-381 `Fr` 与 Arkworks Poseidon 参数，不另起哈希族。

| 参数 | 冻结值 |
|---|---|
| field | `ark_bls12_381::Fr` |
| `D` | `255` |
| `bits_255(key)` | `key` 规范整数的小于 `2^255` 的 255 位大端比特串，左侧补零 |
| `schema_version` | `1` |
| `tree_id` | `hash_to_fr(DOMAIN_TREE_ID, stable_tree_identifier)` |
| `hash_suite_id` | `hash_to_fr(DOMAIN_HASH_SUITE, "P2_5_1_POSEIDON_BLS12_381_FR_V1")` |

新增域分隔标签：

```text
DOMAIN_TREE_ID       = "P2_5_1_TREE_ID_V1"
DOMAIN_HASH_SUITE    = "P2_5_1_HASH_SUITE_V1"
DOMAIN_TREE_LEAF     = "P2_5_1_STATE_TREE_LEAF_V1"
DOMAIN_TREE_NODE     = "P2_5_1_STATE_TREE_NODE_V1"
DOMAIN_TREE_EMPTY    = "P2_5_1_STATE_TREE_EMPTY_V1"
DOMAIN_UPDATE_SET    = "P2_5_1_UPDATE_SET_V1"
DOMAIN_STATE_ANCHOR  = "P2_5_1_STATE_ANCHOR_V1"
```

域元素编码沿用 B.1：`Fr::from_le_bytes_mod_order(ASCII bytes)`。

叶哈希：

```text
leaf_i = Poseidon(
  DOMAIN_TREE_LEAF,
  tree_id,
  hash_suite_id,
  schema_version,
  key_i,
  asc_i,
  version_i
)
```

节点哈希带父节点深度标签：

```text
node_d = Poseidon(DOMAIN_TREE_NODE, d, left_child, right_child)
-- d = 0 为根，d = D 为叶层；内部父节点深度 d ∈ [0, D-1]
```

空叶与空子树：

```text
E_D = Poseidon(DOMAIN_TREE_EMPTY, tree_id, hash_suite_id, schema_version)

for d = D-1 down to 0:
    E_d = H_node(d, E_{d+1}, E_{d+1})

R_empty = E_0
```

即：

```text
E_D = H_empty(...)
E_d = H_node(d, E_{d+1}, E_{d+1})    -- 使用父节点自己的深度标签 d
```

递归方向是从叶层 `D` 向根层 `0`。任何实现若写成 `E_d = H_node(d+1, E_{d+1}, E_{d+1})`，空子树哈希的深度标签将与同层真实节点不一致，必须拒绝。

空值与 CLOSED tombstone 严格区分：

```text
empty path            -> E_D
CLOSED account path   -> leaf_i，其 asc_i 内 status=CLOSED
```

不得删除已关闭账户的 leaf，也不得复用已关闭账户的 `allocation_id`。

### 2.6 碰撞、不存在与关闭语义

冻结如下拒绝条件：

```text
ID_FR_COLLISION:
  两个不同 allocation_id 映射到同一 key Fr；状态服务必须拒绝第二个 ID。

KEY_PATH_COLLISION:
  path 相同但 leaf.key 不同；属于编码错误或伪造 witness，验证拒绝。

DUPLICATE_KEY:
  同一更新集合或同一快照中出现两个相同 key；拒绝。

EMPTY_LEAF_FORGED:
  证明者提供的空叶哈希不等于规范 E_D 或对应深度 E_d；拒绝。

EMPTY_SUBTREE_DEPTH_MISMATCH:
  空子树哈希使用 H_node(d+1,...) 或与 prefix 长度 d 不一致；拒绝。

CLOSED_ID_REUSE:
  已关闭 key 的 leaf 被重新初始化为 ACTIVE/PENDING；拒绝。

STALE_VERSION:
  leaf.version 与更新集合中的 expected_version 不一致；拒绝。
```

B.1 的 `hash_to_fr` 是 SHA256-to-Fr，碰撞概率极低但并非由代数结构排除；因此设计层仍要求状态服务在注册新账户时显式检查 key 唯一性，不能把“概率很低”写成“不会发生”。

---

## 3. 问题二：多账户旧根到新根的批量更新关系

### 3.1 必须证明的关系

B.2.1 只要求新路径账户出现在 `R_state'` 中，这还不够。B.2.2 冻结：

```text
R_state' = BatchUpdateRoot(R_state, Updates)
```

其中：

```text
Updates = {
  (ID_i, key_i, old_leaf_i, new_leaf_i,
   old_version_i, new_version_i,
   old_asc_i, new_asc_i)
  | i = 0..h
}
```

并且：

```text
u_0 = 消费节点 v
u_h = 根账户
Updates 必须恰好等于路径账户集合 { u_0, ..., u_h }
```

不允许：

```text
Updates 少包含路径账户；
Updates 多包含与本次 CONSUME 无关的账户；
同一 key 在 Updates 中出现两次；
用两个独立 membership 证明拼接出一个未由 BatchUpdateRoot 定义的 R_state'。
```

若状态服务在一次发布中合并多个独立事件，新锚点必须附带显式事件批次关系，逐个列出所有事件的更新集合；本阶段的单笔 `CONSUME` 关系不得被借用。

### 3.2 合法更新的前置关系

对每个 `i`：

```text
key_i        = ID_Fr(u_i)
old_leaf_i   = H_leaf(tree_id, hash_suite_id, schema_version, key_i, old_asc_i, old_version_i)
new_leaf_i   = H_leaf(tree_id, hash_suite_id, schema_version, key_i, new_asc_i, new_version_i)
new_version_i = checked_u64_add(old_version_i, 1)
```

`old_asc_i` / `new_asc_i` 必须来自 B.2.1 的局部状态更新并通过 B.1 承诺重算。`x>0`、`F_v>=x`、祖先 `L_a>=x`、u64 范围和无回绕继续作为 `R_h^+` 的关系前提，本阶段不削弱。

更新集合摘要：

```text
U_sorted = sort_by_key_ascending(Updates)

update_commit = Poseidon(
  DOMAIN_UPDATE_SET,
  tree_id,
  hash_suite_id,
  schema_version,
  κ,
  count(U_sorted),
  key_0, old_leaf_0, new_leaf_0,
  ...
  key_n, old_leaf_n, new_leaf_n
)
```

`update_commit` 是更新集合的密码学摘要，不等于账户 ID 或路径明文；但它不天然隐藏账户身份，作为可链接摘要仍可能造成跨请求关联。其是否进入最终公开输入集合由 B.3 隐私分析最终确认；在本阶段只冻结计算规则，不冻结为必然公开，也不声称已具备隐私属性。

### 3.3 `BatchUpdateRoot` 算法伪代码

以下伪代码是可审查的关系规范，不是本阶段已实现的 Rust/Go/电路代码。

```text
function BatchUpdateRoot(R_state, Updates, W):
    U = canonicalize(Updates)
    assert len(U) >= 1
    assert pairwise_distinct(U.key)
    assert all key_i = bits_255 path are well formed
    assert all old/new leaf_i == H_leaf(...) as specified in §3.2
    assert all version transitions are checked u64

    (R_old_rebuilt, R_new_rebuilt) = Rebuild(0, "", U, W)

    assert R_old_rebuilt == R_state
    return R_new_rebuilt


function canonicalize(Updates):
    assert no duplicate key
    U = sort Updates by integer value of key ascending
    return U


function Rebuild(d, prefix, U_d, W):
    -- W supplies authenticated old-tree nodes for touched prefixes.
    -- At every internal node the parent hash check binds child hashes.

    if len(U_d) == 0:
        h_old = W.old_subtree_hash(prefix)
        if W.is_empty_subtree(prefix):
            assert h_old == E_d        -- prefix length d, empty subtree hash at depth d
        return (h_old, h_old)          -- no update: new subtree == old subtree

    if d == D:
        assert len(U_d) == 1
        u = U_d[0]

        leaf_old_witness = W.leaf_old(prefix)
        key_witness      = W.key(prefix)
        version_witness  = W.version(prefix)

        assert leaf_old_witness == u.old_leaf
        assert key_witness      == u.key
        assert version_witness  == u.old_version

        return (u.old_leaf, u.new_leaf)

    (left_old, right_old) = W.children(prefix, d)
    assert W.old_subtree_hash(prefix) == H_node(d, left_old, right_old)

    U_left  = { u in U_d | bit_d(u.key) = 0 }
    U_right = { u in U_d | bit_d(u.key) = 1 }

    if len(U_left) == 0:
        left_new = left_old
    else:
        (left_old_rebuilt, left_new) = Rebuild(d + 1, prefix || "0", U_left, W)
        assert left_old_rebuilt == left_old

    if len(U_right) == 0:
        right_new = right_old
    else:
        (right_old_rebuilt, right_new) = Rebuild(d + 1, prefix || "1", U_right, W)
        assert right_old_rebuilt == right_old

    old_hash_rebuilt = H_node(d, left_old, right_old)
    new_hash_rebuilt = H_node(d, left_new, right_new)

    return (old_hash_rebuilt, new_hash_rebuilt)
```

### 3.4 sibling 复用规则

B.2.1 中“ID 两两不同后同一树位置不会被重复更新”的结论保留，但不足以推出 sibling witness 可直接复用。B.2.2 冻结更严格的条件：

```text
允许复用旧 sibling 哈希，当且仅当：
  1. 该 sibling 子树的更新集为空；
  2. 该 sibling 哈希已通过父节点 H_node(d, left, right) == old_hash 校验；
  3. 新子树哈希被设为同一值。

禁止复用旧 sibling 哈希：
  只要该 sibling 子树包含任意一个 Updates 中的账户，
  即使账户 ID 与当前分支不同，也必须递归进入该子树并重算。
```

这直接覆盖独立审查指出的共享子树情形：

```text
更新 A 与 B
A 的 sibling 子树中包含 B
=> A 路径上该层旧 sibling 不可直接复用
=> 必须对 B 所在子树执行 Rebuild
=> 父节点使用重算后的 right_new / left_new
```

### 3.5 电路侧关系约束

电路不“调用”上述递归函数；witness 提供被触及前缀的旧节点、旧叶、新叶和必要 sibling，约束逐层复现该递归。冻结关系为：

```text
B22-C1  Updates 非空且 key 两两不同；
        Set(Updates) = Set(PathAccounts) 是 B.3 强制电路约束，
        不得由 update_commit 或"两个集合各自无重复"自动替代；
B22-C2  每个 old_leaf / new_leaf 由 H_leaf 正确重算；
B22-C3  每个 touched prefix 的旧子树哈希逐层由 H_node 重算到 R_state；
B22-C4  每个 touched prefix 的新子树哈希逐层由 H_node 重算到 R_state'；
B22-C5  更新集为空的 sibling 子树满足 new_hash == old_hash；
B22-C6  更新集非空的 sibling 子树必须递归重算，禁止直接复用旧 sibling；
B22-C7  update_commit 与 sorted Updates 一致；
B22-C8  R_state / R_state' / update_commit / κ 与公开输入一致（公开性见 §4.2）；
B22-C9  B.2.1 的 C1–C12 与整数语义继续成立；
B22-C10 锚点消息按 §4.1.1 的 CANON-B22-V1 逐字节生成，
        签名为 Ed25519.Sign(sk_service, SHA256(canonical_bytes))。
```

状态服务仍负责把 `R_state'` 真正写入账本、执行 CAS、维护事务原子性和事件持久化；上述关系只证明相对于 `R_state` 的批量更新结果等于 `R_state'`。

---

## 4. 问题三：签名、快照版本、旧根、新根与公开输入绑定

### 4.1 锚点结构

旧快照锚点：

```text
A_old_msg = CANON_B22_V1(
  DOMAIN_STATE_ANCHOR,
  tree_id,
  hash_suite_id,
  schema_version,
  "OLD",
  snapshot_id,
  ledger_version,
  epoch,
  R_state
)
message_digest_old = SHA256(A_old_msg)
sig_old = Ed25519.Sign(sk_service, message_digest_old)
```

新快照/转移锚点：

```text
A_new_msg = CANON_B22_V1(
  DOMAIN_STATE_ANCHOR,
  tree_id,
  hash_suite_id,
  schema_version,
  "NEW",
  new_snapshot_id,
  ledger_version',
  epoch',
  prev_snapshot_id = snapshot_id,
  transition_id = κ,
  R_state,
  R_state',
  update_commit
)
message_digest_new = SHA256(A_new_msg)
sig_new = Ed25519.Sign(sk_service, message_digest_new)
```

### 4.1.1 CANON-B22-V1 无歧义字节编码

锚点消息冻结为 `CANON-B22-V1`。字段名本身不进入编码；字段顺序固定为 §4.1 所列顺序，类型标签和长度前缀提供边界，禁止把各字段直接字符串拼接。

每个字段编码为 `FIELD = tag || payload`：

| tag | 类型 | payload |
|---|---|---|
| `0x01` | `BYTES` | `u32be(length) || raw_bytes` |
| `0x02` | `UTF8` | `u32be(byte_length) || strict_utf8_bytes` |
| `0x03` | `U64` | 8 字节大端无符号整数 |
| `0x04` | `U32` | 4 字节大端无符号整数 |
| `0x05` | `FR32` | 32 字节大端规范 `Fr`，必须 `< modulus`；非规范表示拒绝 |
| `0x06` | `DIGEST32` | 32 字节原始 SHA-256 摘要 |
| `0x07` | `SEQ` | `u32be(count) || concat(FIELD(element_i))` |

规则：

```text
CANON_B22_V1(fields) = concat(FIELD(f_i))，按 fields 给定顺序
UTF8 不做 Unicode normalization、不转义、不补 NUL；长度按 UTF-8 字节数
所有 JSON 十进制整数必须先转为 U64/FR32 再编码；不得编码 JSON 文本表示
snapshot_id / prev_snapshot_id 使用 DIGEST32
tree_id / hash_suite_id / R_state / R_state' / κ / update_commit 使用 FR32
schema_version / ledger_version / epoch 使用 U64
DOMAIN_STATE_ANCHOR 与 "OLD"/"NEW" 使用 UTF8
未知字段、缺失字段、额外字段、错误 tag、非规范 FR32 一律拒绝
```

`κ` 的具体语义与字段仍由 B.5 冻结，但其在锚点编码中的**表示**固定为 `FR32`；`transition_id` 与 Groth16 公开输入必须使用同一 `FR32` 字节串，不得让两侧各自解释。

签名与锚点摘要：

```text
canonical_bytes = CANON_B22_V1(A_old_msg 或 A_new_msg 的有序字段)
message_digest  = SHA256(canonical_bytes)                 -- 32 bytes

sig_service = Ed25519.Sign(sk_service, message_digest)    -- pure Ed25519，不是 Ed25519ph

key_id_bytes = CANON_B22_V1([
  UTF8("p2_5_1_state_svc"),
  U32(key_version)
])

anchor_preimage = CANON_B22_V1([
  UTF8(DOMAIN_STATE_ANCHOR),
  BYTES(key_id_bytes),
  BYTES(canonical_bytes)
])

anchor_digest = Fr::from_le_bytes_mod_order(SHA256(anchor_preimage))
```

`key_id || A_*_msg` 这种裸拼接已废止：它无法区分 `("ab","c")` 与 `("a","bc")`。现在 `key_id_bytes` 与 `canonical_bytes` 都作为 `BYTES` 字段进入 `CANON_B22_V1`，边界无歧义。

签名本身不进入 Groth16 电路。宿主验证器固定 `key_id_bytes` 与对应 Ed25519 公钥；验签时从结构化锚点字段重新计算 `canonical_bytes`、`message_digest` 与 `anchor_digest`，任何字段顺序、长度或表示差异都会导致拒绝。

### 4.2 Groth16 推荐公开输入

```text
κ
anchor_old_digest
anchor_new_digest
tree_id
hash_suite_id
schema_version
ledger_version
ledger_version'
epoch
epoch'
R_state
R_state'
update_commit  -- 是否公开待 B.3 隐私分析最终确认，不天然视为匿名
old/new consumer allocation_state_commit
old/new root allocation_state_commit
depth domain (h_max / padding，来自 B.4)
```

私有 witness 包括：

```text
路径 ID 与 ID Fr
路径节点旧/新状态与旧/新 B.1 承诺
父/子边与完整子边数组
每条路径账户的 old/new leaf 与 SMT witness
x 与精确深度 h
```

状态服务签名对象与验签结果由宿主验证器处理，不作为电路内部 witness。

### 4.3 宿主验证器必须执行的绑定检查

```text
assert canonical_old/new_bytes 按 CANON-B22-V1 重算成功，无未知/缺失/额外字段
assert sig_old = Ed25519.Verify(pinned_pk_for_key_id, SHA256(canonical_old_bytes), sig_old)
assert sig_new = Ed25519.Verify(pinned_pk_for_key_id, SHA256(canonical_new_bytes), sig_new)
assert tree_id / hash_suite_id / schema_version 在允许集合内
assert public.R_state  == verified_A_old.R_state
assert public.R_state' == verified_A_new.R_state'
assert public.ledger_version  == verified_A_old.ledger_version
assert public.ledger_version' == verified_A_new.ledger_version'
assert public.epoch  == verified_A_old.epoch
assert public.epoch' == verified_A_new.epoch'
assert verified_A_new.prev_snapshot_id == verified_A_old.snapshot_id
assert verified_A_new.transition_id     == public.κ
assert 若 B.3 选择公开 update_commit，则 verified_A_new.update_commit == public.update_commit；
       若 B.3 选择隐藏，则必须有等价的宿主可见绑定，不能凭空丢弃该字段
assert ledger_version' = ledger_version + 1 且无 u64 回绕
assert anchor_old_digest / anchor_new_digest 与已验证锚点消息一致
assert epoch / version 满足部署方的新鲜度与授权策略
```

上述检查全部在电路外完成。Groth16 verifier 只验证 proof 相对于公开输入成立；它不验证签名，也不读取数据库当前状态。

### 4.4 责任边界

| 层 | 责任 |
|---|---|
| 状态服务 | 维护 key 唯一性、CLOSED tombstone、事务 CAS、发布 `R_state/R_state'`、签发锚点、持久化事件与锚点连续性 |
| 宿主验证器 | 固定签名 key、验签、检查 schema/tree/hash suite、对齐公开输入与已验证锚点、执行版本/epoch 策略 |
| Groth16 电路 | 证明路径关系、B.1 承诺重算、SMT 批量根更新、`update_commit`、整数语义、`R_h^+` 约束；B.3 必须实现 `Set(Updates)=Set(PathAccounts)`，不由 `update_commit` 自动替代 |
| Groth16 verifier | 验证 proof 与公开输入；不验证签名、不证明当前性、不保证账本已原子提交 |
| B.7（未做） | checkpoint、抗回滚、密钥轮换、跨服务新鲜度策略 |

因此，B.2.2 把“签名锚点 + 公开输入 + 批量根更新”连成闭环，但不把状态服务信任根移入电路，也不声称已解决抗回滚。

---

## 5. 收紧后的关系接口 `R_h^{++}`

`R_h^{++}` 只是 B.2.2 对 `R_h^+` 的收紧标签，不替换或推翻 B.2.1：

```text
R_h^{++} = R_h^+
         + key-indexed SMT 的唯一键语义
         + BatchUpdateRoot(R_state, Updates) 的新根确定性
         + update_commit 与路径更新集合闭合
         + Set(Updates)=Set(PathAccounts) 的 B.3 强制电路约束
         + CANON-B22-V1 锚点消息编码与签名算法绑定
         + 签名锚点摘要、版本、epoch 与公开输入绑定
```

公开输入：

```text
κ
anchor_old_digest, anchor_new_digest
tree_id, hash_suite_id, schema_version
ledger_version, ledger_version', epoch, epoch'
R_state, R_state'
update_commit  -- 公开性待 B.3 隐私分析最终确认
old/new consumer allocation_state_commit
old/new root allocation_state_commit
depth domain (h_max / padding, from B.4)
```

私有 witness：

```text
路径 IDs 与 ID Fr 值 u_0..u_h
旧/新账户状态 S_i / T_i
旧/新 B.1 allocation_state_commit_i
旧/新 SMT leaf_i
父/子边与完整子边数组
SMT old/new subtree witnesses
x 与精确深度 h
```

继续保留的约束：

```text
B.2.1 C1–C12：
  锚点策略、旧/新 leaf membership、公开承诺匹配、路径边关系、
  ID 两两不同、同一 κ/x、整数下界、B.1 承诺重算、旧状态归纳前提等。

B.2.2 B22-C1–C10：
  唯一键、批量重算、条件 sibling 复用、update_commit、
  更新集合与路径集合相等（B.3 强制电路约束）、公开输入锚点绑定、
  CANON-B22-V1 签名消息编码。
```

---

## 6. 设计级验收场景

以下场景是设计级审查用例，不表示本阶段已有可运行测试。

| 场景 | 输入/攻击 | 期望拒绝或接受点 |
|---|---|---|
| U1 | 单个消费节点更新 | `BatchUpdateRoot` 返回唯一 `R_state'`，旧根/新根分别等于公开输入 |
| U2 | 两个账户位于不相交 SMT 子树 | 两条路径各自重算；未触及 sibling 保持不变 |
| U3 | 两个账户共享祖先，且一个位于另一个的 sibling 子树 | 含更新的 sibling 必须递归重算；直接复用旧 sibling 导致的根不匹配必须拒绝 |
| U4 | `Updates` 中重复同一 key | `canonicalize` 拒绝 `DUPLICATE_KEY` |
| U5 | 两个不同 raw ID 映射到同一 key Fr | 注册/更新拒绝 `ID_FR_COLLISION` |
| U6 | leaf 路径与 leaf.key 不一致 | `KEY_PATH_COLLISION`，旧根重算失败 |
| U7 | 证明者把路径外账户加入 `Updates` 并修改其 leaf | 更新集合不等于路径集合；`update_commit` 与路径约束失败 |
| U8 | 旧 leaf 来自过期快照 | 旧根重算不等于公开 `R_state`，或宿主锚点版本检查失败 |
| U9 | 证明者直接复用旧 sibling，但该子树中有更新账户 | 新根重算失败；不等于公开 `R_state'` |
| U10 | 已关闭账户被重新初始化 | `CLOSED_ID_REUSE` 拒绝；CLOSED tombstone 不得变成空叶 |
| U11 | 新锚点只签 `R_state'`，未签 `R_state` 或 `κ` | 宿主绑定检查失败；不得把两个独立快照拼接为转移 |
| U12 | 公开 `R_state'`/version 与已验签锚点不一致 | 宿主拒绝；即使 Groth16 proof 验证通过也不得接受 |
| U13 | 两个不同消费共用同一 `κ` | B.2.1 唯一性前提继续保持；状态服务/宿主拒绝重放 |
| U14 | `ledger_version'` 不等于 `ledger_version + 1` | 宿主拒绝；若需事件批次转移必须另立显式关系 |
| U15 | 空树初始化 | 叶层空哈希为 `E_D`，逐层按 `E_d=H_node(d,E_{d+1},E_{d+1})` 计算，空树根必须等于 `E_0` |
| U16 | 单账户树 | 该账户 leaf 沿 255 位路径向上，所有未触及 sibling 必须使用对应深度的 `E_d`，所得根与全量重建一致 |
| U17 | 空 sibling 使用错误深度标签，例如把 `E_d` 写成 `H_node(d+1,E_{d+1},E_{d+1})` | 父节点旧哈希重算失败；`EMPTY_SUBTREE_DEPTH_MISMATCH` 拒绝 |
| U18 | CLOSED tombstone 被当作空叶 `E_D` | `CLOSED_ID_REUSE` / `EMPTY_LEAF_FORGED` 拒绝；CLOSED leaf 必须继续参与非空子树哈希 |

---

## 7. 对既有报告的最小同步

1. B.2 主报告增加 B.2.2 索引，说明 `R_h^+` 继续保留，但 sibling 复用收紧为条件复用；
2. B.2.1 报告增加指针，说明其未解决的 Merkle 参数、leaf hash、树深度和批量根更新关系由 B.2.2 冻结；
3. 两处 A 阶段 §11 第 2 项追加 `B.2.2_AUTHENTICATED_STATE_ROOT_UPDATE_BOUNDARY_CORRECTED`，不改写 B.1/B.2.1 已完成结论；
4. 不修改 B.1 报告、TV1–TV9 或任何冻结实现。

---

## 8. 未解决问题与边界

1. 本阶段没有实现 SMT、BatchUpdateRoot、Poseidon gadget 或任何数据库事务；
2. 没有真实性能数据，也没有固定 Groth16 VK/PK；
3. 不声称 soundness、零知识、匿名性或抗碰撞性来自本阶段的形式化证明；抗碰撞性是哈希函数假设；
4. 不声称 Ed25519 签名在电路内验证；路线 2 的电路内签名验证仍不在主线；
5. 不解决 checkpoint、抗回滚、密钥轮换与跨服务新鲜度；这些仍属于 B.7；
6. B.4 仍需确定 `h_max` / padding；B.5 仍需冻结 `κ` 的精确字段与 Receipt/Journal 绑定；
7. 若未来改变 schema、树深度、leaf hash、node hash 或 ID 映射，必须提升版本并重新冻结测试向量；
8. 本阶段只冻结设计关系，不把设计级伪代码表述为已实现或已验证的协议。

---

## 9. B.2.2.1 修正索引

B.2.2.1 只做独立审查要求的最小修正，不重做 B.2.2：

1. 修正空子树递归：根深度为 `0`，叶深度为 `D=255`；`E_D=H_empty(...)`，从 `d=D-1` 到 `0` 按 `E_d=H_node(d,E_{d+1},E_{d+1})` 计算，空树根为 `E_0`；
2. 新增设计级场景 U15–U18，覆盖空树、单账户树、空 sibling 深度标签错误和 CLOSED tombstone 不得当空叶；
3. 锚点消息冻结为 `CANON-B22-V1`：类型标签、长度前缀、固定大端整数、`FR32`/`DIGEST32` 表示、严格字段顺序、无额外/缺失字段；
4. 裸 `key_id || A_*_msg` 拼接废止，改为把 `key_id_bytes` 与 `canonical_bytes` 作为 `BYTES` 字段再进 `CANON_B22_V1`；
5. 签名算法冻结为 pure Ed25519 over `SHA256(canonical_bytes)`；宿主验证器固定 `key_id_bytes` 与公钥，并重新计算编码和锚点摘要；
6. `Set(Updates)=Set(PathAccounts)` 明确为 B.3 强制电路约束，不能由 `update_commit` 或两个集合各自无重复自动替代；
7. `update_commit` 公开性待 B.3 隐私分析最终确认；它不天然隐藏账户 ID 或路径，也不得被预先宣称匿名。

B.2.2 的 SMT 唯一键模型、`BatchUpdateRoot` 共享路径重算和签名/ZKP 职责分离全部保留；没有实现电路、状态树、账本或签名服务。

最终状态：

```text
P2_5_1_B_2_2 = READY_FOR_INDEPENDENT_REVIEW
P2_5_1_B_2_2_1 = READY_FOR_INDEPENDENT_REVIEW
```

完成后停止，等待独立审查；不进入 B.3，不实现电路、状态树或账本，不擅自开始 B.2.3。
