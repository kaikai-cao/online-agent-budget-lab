# P2.5.1-B.3.0 — Q/R 隐私视图与 Groth16 证明接口冻结

> 阶段性质：设计冻结。本文只冻结证明接口、隐私视图与关系规格，不写 Rust 电路，不实现 gadget，不运行性能实验，不修改 O2 / PLONK / Halo2 冻结实现。
>
> B.3.0 原始基线：`fa5bd859f17d03376a90d63cdd4e620a139f5be9`
>
> B.3.0 提交：`c2614ee881e21493fb590e23e8a6029019fc9d03`
>
> B.3.0.1 修正基线：`c2614ee881e21493fb590e23e8a6029019fc9d03`
>
> B.3.0.1 分支：`p2-5-1-b-3-0-1-anchor-digest-path-binding-fix`
>
> B.3.0.1 worktree：`D:\Research\online-agent-budget-lab-p2-5-1-b-3-0-1-anchor-digest-path-binding-fix`
>
> B.3.0.1 修改范围：仅更新现有文件
>
> `research/p2_5_1_multi_agent_minimal_relation/P2_5_1_B_3_0_PRIVACY_VIEW_PROOF_INTERFACE.md`
>
> 不新增其他文件，不修改 B.1、B.2.2.1、`CANON-B22-V1` 或任何实现代码。
>
> B.3.0.2 修正基线：`1be3257835cff583c54b401a1300316fe0c54f37`
>
> B.3.0.2 分支：`p2-5-1-b-3-0-2-path-edge-membership-binding`
>
> B.3.0.2 worktree：`D:\Research\online-agent-budget-lab-p2-5-1-b-3-0-2-path-edge-membership-binding`
>
> B.3.0.2 修改范围：仅更新同一文档，补充路径边成员索引、全字段相等、同源边数组与 E1–E8 设计级负例。
>
> B.3.0.2 状态：`P2_5_1_B_3_0_2 = READY_FOR_INDEPENDENT_REVIEW`
>
> B.3.0.3 修正基线：`b9a10108b9270efd38d7c81efec6aa6e9423e25b`
>
> B.3.0.3 分支：`p2-5-1-b-3-0-3-normalization-circuit-boundary`
>
> B.3.0.3 worktree：`D:\Research\online-agent-budget-lab-p2-5-1-b-3-0-3-normalization-circuit-boundary`
>
> B.3.0.3 修改范围：仅更新同一文档，澄清 B.1 原始 UTF-8 排序、重复检查与规范化 Fr 数组构造属于宿主输入验证责任；Groth16 电路只对规范化后的 Fr 数组重算 `edge_set_commit` 并证明成员关系。
>
> B.3.0.3 状态：`P2_5_1_B_3_0_3 = READY_FOR_INDEPENDENT_REVIEW`
>
> B.3.0.4 修正基线：`1af48f2c28ba62f9d6f0eee1015eb3e987cfbeec`
>
> B.3.0.4 分支：`p2-5-1-b-3-0-4-edge-id-fr-collision-guard`
>
> B.3.0.4 worktree：`D:\Research\online-agent-budget-lab-p2-5-1-b-3-0-4-edge-id-fr-collision-guard`
>
> B.3.0.4 修改范围：仅更新同一文档，补充宿主规范化阶段的 `edge_id` 到 Fr 映射碰撞拒绝规则与 N 设计级检查场景。
>
> 最终状态：`P2_5_1_B_3_0_4 = READY_FOR_INDEPENDENT_REVIEW`（B.3.0 继续等待独立审查）

---

## 0. 结论摘要

本阶段回答的不是“怎样让电路尽快跑起来”，而是四个更基础的问题：

1. 独立验证者究竟检查哪些公开事实；
2. 证明者掌握哪些私有信息；
3. 电路必须强制哪些关系，才能保证一次 `CONSUME(v,x)` 来自已认证旧状态并产生正确新状态根；
4. `Q_i` / `R_i` 以及 `update_commit`、旧根、新根、`κ` 等字段应如何划分公开与私有边界。

冻结结论如下：

| 编号 | 冻结项 | 决策 |
|---|---|---|
| B3-F1 | `Q_i` / `R_i` 隐私策略 | 采用 **A：不直接披露（witness-only）**，即不向独立验证者直接公开 `Q_i`、`R_i` 或独立 `Q/R` 承诺；`Q/R` 仍作为 B.1 `state_commit_i` 的私有分量进入承诺与电路约束 |
| B3-F2 | 消费金额 `x` | 私有 witness；不作为 Groth16 公开输入 |
| B3-F3 | `update_commit` | **公开输入**；电路内部从私有 `Updates` 重算并强制等于公开值，以闭合“已验签锚点中的 `update_commit` ↔ 电路更新集合”的绑定 |
| B3-F4 | 账户 ID、路径节点、SMT witness、完整 `Updates` | 私有 witness；不直接公开 |
| B3-F5 | `R_state`、`R_state'`、版本、epoch、`κ` 与已确认的 `update_commit` | 公开输入；其跨请求可链接性作为残余泄漏记录，不宣称抗关联 |
| B3-F6 | 宿主验签 | 作为 Groth16 验证前的外部前提；不得写成电路已经证明 Ed25519 / SHA-256 / CANON 编码 |
| B3-F7 | 关系范围 | 单个 `CONSUME(v,x)` 的局部状态转换；不覆盖历史账本正确性、新鲜度、抗回滚、原子提交 |
| B3-F8 | 隐私结论 | 只冻结“字段不直接披露（witness-only）”的接口策略；不宣称零知识、匿名性、不可推断性或抗关联性 |
| B3-F9 | 两类摘要 | `message_digest` 为 32 字节 SHA-256 摘要，仅用于 Ed25519 签名；`anchor_digest` 为 `Fr::from_le_bytes_mod_order(SHA256(anchor_preimage))`；两者均为 Host-only，不进入 `x_pub` 或 `w_priv` |
| B3-F10 | 路径边绑定 | 路径中的父子边必须来自父账户参与 `edge_set_commit` 重算的完整 `edge_set`；不得存在与 `edge_set_commit` 分离的第二套边 witness |
| B3-F11 | 路径边成员关系 | 对每条路径边冻结成员索引 `j_i`、`0 <= j_i < count`、全字段逐项相等与 one-hot 选择器约束；成员关系必须使用 `Cmt-2` 重算 `edge_set_commit` 的同一份边数组 |
| B3-F12 | 边数组规范化责任 | B.1 原始 `edge_id` UTF-8 字节排序、字符串重复检查、字段合法性检查、字符串到 Fr 映射，以及同一父账户完整边数组内的 `edge_id_Fr` 两两不同检查，属于状态服务／宿主规范化责任；不同原始 `edge_id` 映射到相同 Fr 必须拒绝 `ID_FR_COLLISION`。Groth16 电路只对规范化后的 Fr 数组重算 `edge_set_commit` 并证明成员关系，不直接验证原始 UTF-8 字符串排序、原始字符串去重或原始字符串碰撞 |

关键判断：

```text
R_B3 = HostAnchorAcceptance(
         x_pub, A_old, A_new,
         MD_old, MD_new, AD_old, AD_new
       )                                   -- 电路外
       ∧ CircuitRelation_B3(x_pub, w_priv) -- 电路内规格
```

其中：

- `MD_old/MD_new` 表示 `message_digest_old/new`，为 32 字节 SHA-256 摘要；
- `AD_old/AD_new` 表示 `anchor_digest_old/new`，为 BLS12-381 `Fr` 元素；
- `HostAnchorAcceptance` 不是 Groth16 证明的一部分；Groth16 verifier 只验证 proof 相对于公开输入成立；
- B.3.0.3 澄清：宿主按 B.1 规范构造规范化 Fr 边数组属于宿主输入验证责任，是外部事实的一部分；它不新增 Groth16 公开输入，也不把原始 UTF-8 排序／去重移入 `CircuitRelation_B3`；
- 两类摘要均不进入 `x_pub` 或 `w_priv`。

---

## 1. 范围、基线与不变量

### 1.1 本阶段范围

允许：

- 冻结 `Q_i` / `R_i` 的公开/私有视图；
- 冻结完整公开输入与私有 witness 字段矩阵；
- 定义 `R_B3(x_pub, w_priv)=1` 的设计级关系规格；
- 拆分九个必须被后续电路实现满足的子关系；
- 比较 `update_commit` 的四种绑定方案并给出推荐；
- 给出 P1–P10 设计级负例；
- 明确宿主验证器与 Groth16 verifier 的责任边界；
- B.3.0.3：明确 B.1 边数组规范化责任与 Groth16 对规范化 Fr 数组的电路约束边界；
- B.3.0.4：补充 `edge_id` 到 Fr 映射碰撞的宿主拒绝规则，不扩大为全局 `edge_id` 唯一性要求。

禁止并保持不变：

- 不修改 B.1 的 Poseidon 参数、字段顺序、TV1–TV9；
- 不修改 B.2.2.1 的 SMT 深度、空子树递归与 `CANON-B22-V1`；
- 不修改 Groth16、PLONK、Halo2 冻结实验；
- 不写新的 Groth16 gadget；
- 不把设计级约束写成已通过的电路测试；
- 不宣称已实现匿名性、零知识隐私或抗关联性；
- 不为了方便公开输入而直接公开账户 ID、完整路径或全部更新集合；
- 不进入 B.3.1，不做性能实验。

### 1.2 从基线继承的硬约束

#### B.1 状态承诺

`state_commit_i` 仍为 15 个 Poseidon 输入：

```text
0  DOMAIN_STATE_ACCOUNT
1  schema_version
2  allocation_id_i
3  parent_present
4  parent_allocation_id_i
5  A_i
6  C_i
7  D_i
8  L_i
9  Q_i
10 F_i
11 R_i
12 version_i
13 epoch_i
14 status_i
```

`A/C/D/L/Q/F/R` 全部进入承诺边界；本阶段不为隐藏 `Q/R` 而把它们从承诺中移除，也不改变 TV1–TV9。

#### B.2.1 祖先传播关系

继续保留 `R_h^+`：

```text
R_h^+ = R_h
      + 已认证状态快照锚定
      + 路径账户 ID 两两不同
      + x > 0 / F_v >= x / L_a >= x / u64 无回绕
      + 旧状态预算不变量的归纳前提
```

继续保留归纳前提 G1–G4：

```text
G1. Genesis 状态满足 I_tree；
G2. 从 Genesis 到当前快照的每一步有效状态转移都保持 I_tree；
G3. 当前路径账户状态来自该有效历史，并绑定到认证快照 R_state；
G4. 关系只在该历史成立的前提下证明本次 CONSUME 的局部正确性。
```

#### B.2.2.1 状态树与锚点

继续保留：

```text
E_D = Poseidon(DOMAIN_TREE_EMPTY, tree_id, hash_suite_id, schema_version)
E_d = H_node(d, E_{d+1}, E_{d+1})   for d = D-1 .. 0
R_empty = E_0
```

继续保留：

```text
CANON-B22-V1
Ed25519.Sign(sk_service, SHA256(canonical_bytes))
Set(Updates) = Set(PathAccounts)   -- B.3 强制电路约束
```

`update_commit` 的计算规则不变；本阶段只最终确认其公开性。

### 1.3 两类锚点摘要的定义与类型

B.2.2.1 已经区分两类完全不同的摘要。B.3.0.1 必须原样继承，不得混用：

```text
canonical_bytes = CANON_B22_V1(A_old_msg 或 A_new_msg 的有序字段)

message_digest = SHA256(canonical_bytes)                  -- 32 字节 SHA-256 摘要
sig_service    = Ed25519.Sign(sk_service, message_digest) -- pure Ed25519

key_id_bytes = CANON_B22_V1([
  UTF8("p2_5_1_state_svc"),
  U32(key_version)
])

anchor_preimage = CANON_B22_V1([
  UTF8(DOMAIN_STATE_ANCHOR),
  BYTES(key_id_bytes),
  BYTES(canonical_bytes)
])

anchor_digest = Fr::from_le_bytes_mod_order(SHA256(anchor_preimage)) -- Fr 元素
```

冻结区分：

| 名称 | 类型 | 编码 | 用途 | B.3.0.1 接口位置 |
|---|---|---|---|---|
| `message_digest_old/new` | 32 字节 SHA-256 摘要 | `DIGEST32`，原始 32 字节 | Ed25519 签名消息 | Host-only |
| `anchor_digest_old/new` | BLS12-381 `Fr` | `from_le_bytes_mod_order(SHA256(anchor_preimage))`，电路内为 native `Fr` | 锚点规范表示 | Host-only |

明确禁止：

```text
禁止把 message_digest 写为 anchor_digest；
禁止把 anchor_digest 写为 32B SHA-256；
禁止把 32 字节摘要直接取模后声称与原 256 位摘要等价；
禁止把两类摘要塞入 Groth16 公开输入而不定义电路约束。
```

B.2.2.1 §4.2 曾把 `anchor_old_digest` / `anchor_new_digest` 列为推荐公开输入占位名；B.3.0.1 采用独立审查建议的方案 A，将其最终冻结为 Host-only，并从 Groth16 公开输入中移除。这不修改 `CANON-B22-V1`，也不修改 B.2.2.1 的摘要计算规则。

若未来确实要公开摘要，必须另立阶段定义规范 Fr 编码（例如 limb 分解）及其电路约束；本阶段不做。

---

## 2. `Q_i` / `R_i` 隐私方案比较

### 2.1 方案 A：不直接披露（witness-only）

```text
公开：不出现 Q_i、R_i，也不出现独立 Q/R 承诺；
私有：Q_i、R_i 作为 w_priv 分量进入 B.1 state_commit_i 重算；
验证：电路内部强制预算守恒、局部更新方程和范围约束。
```

验证者能够检查：

- 公开承诺与私有状态重算一致；
- 消费节点与祖先节点的预算转移方程成立；
- `Q/R` 虽不可见，但其取值被承诺并在约束中使用；
- 旧根、新根、`update_commit` 与私有更新集合闭合。

验证者不能直接检查：

- 某个账户的 `Q_i` 具体数值；
- 某个账户的 `R_i` 具体数值；
- `Q/R` 在两次请求间是否属于同一账户，除非通过公开承诺链进行外部关联。

泄漏与风险：

- `Q/R` 字段本身不公开；
- B.1 承诺没有随机盲因子，若攻击者拥有低熵辅助信息，仍可能对公开 `allocation_state_commit` 做枚举推断；
- 公开 `R_state`、`R_state'`、`κ`、`update_commit` 仍可能造成跨请求链接；
- 不直接披露（witness-only）不等于零知识，也不等于抗关联。

判定：**采用为主线的接口策略**。原因是它最小化了字段级泄露，同时不修改 B.1 承诺和 TV1–TV9。

### 2.2 方案 B：独立承诺

```text
公开：commit_Q_i、commit_R_i；
私有：Q_i、R_i 及 opening；
验证：需要额外检查 opening 与预算关系。
```

问题：

- 独立承诺本身不证明 `Q_i`、`R_i` 满足 `A_i = D_i + L_i + Q_i + F_i + R_i`；
- 若公开独立承诺，等于给每个账户增加稳定可链接句柄；
- 若承诺带随机盲因子，仍需证明 opening 与 B.1 承诺内部同一份值一致；
- 独立承诺自动等于零知识的说法不成立；
- 增加公开输入面，扩大关联面。

判定：**不采用**。可作为未来审计扩展，但必须另立阶段定义 opening、盲因子和角色权限。

### 2.3 方案 C：聚合承诺

```text
公开：commit(Σ Q_i)、commit(Σ R_i) 或 commit(ΔQ, ΔR)；
私有：逐账户 Q_i、R_i 与聚合 opened values；
验证：需要额外证明聚合值与逐账户值及预算方程一致。
```

问题：

- 聚合承诺不能自动证明预算守恒；
- “总和正确”不能推出每个账户局部更新合法；
- 若聚合值随请求变化，仍可作为跨请求链接维度；
- 若只公开聚合承诺而不公开聚合值，验证者仍无法从承诺本身读出守恒含义，必须依赖电路关系。

判定：**不采用为默认接口**。可作为未来“审计方只看聚合变化”的扩展，但不是 B.3.0 的最小主线。

### 2.4 方案 D：分角色披露

```text
公共验证者：只看冻结公开输入与 proof；
审计方：在受控通道获得 Q/R 或其 opening；
状态服务：持有完整状态；
证明者：持有完整私有 witness。
```

角色能力与泄漏范围：

| 角色 | 能看到 | 能验证 | 不能据此断言 |
|---|---|---|---|
| 公共验证者 | `x_pub`、proof | proof 相对于公开输入成立；宿主已验签的外部事实 | 不知道 `Q/R` 具体值；看不到 Host-only 摘要；不能独立确认账本当前性 |
| 审计方 | 额外披露的 `Q/R` 或 opening | 披露值与承诺/事件一致 | 不能仅凭披露值证明整个历史正确 |
| 状态服务 | 完整旧/新状态、事件、锚点签发材料 | CAS、事务、账本写入 | 不能把“状态已签名”当成“历史必然正确” |
| 证明者 | 完整 witness | 构造 proof | 不能把 witness 中自造的 `Q/R` 当成已认证状态 |

问题：

- 必须定义披露凭证、角色授权、通道安全、撤销与泄漏审计；
- 审计方看到 `Q/R` 后即获得额外信息，不再与公共验证者同视图；
- 该机制不属于 Groth16 proof 本身。

判定：**本阶段不纳入电路接口**。保留为未来 B.6/B.7 审计设计候选，不提前宣称已实现。

### 2.5 冻结结论

```text
B.3.0 采用方案 A：不直接披露（witness-only）作为公开接口基线。
方案 B/C/D 仅作为比较对象，不进入 B.3.0 公开输入集合。
```

该结论只表示“字段不直接公开”，不表示：

```text
零知识 / 匿名性 / 抗关联性 / 不可枚举推断 / 形式化隐私证明
```

---

## 3. 公开输入与私有 witness 字段矩阵

### 3.1 记号

```text
P = [u_0, u_1, ..., u_h]          -- 从根到消费节点的路径账户
u_0 = root                        -- 根账户
u_h = v                           -- 消费节点
S_i = 账户 u_i 的旧状态
T_i = 账户 u_i 的新状态
asc_i = allocation_state_commit_i
key_i = ID_Fr(u_i)
leaf_i = H_leaf(...)
Updates = { (key_i, old_leaf_i, new_leaf_i,
             old_asc_i, new_asc_i,
             old_version_i, new_version_i) | u_i ∈ P }

对 i = 1..h：
  ES_{i-1} = 父账户 u_{i-1} 的完整规范子边数组，长度 m_{i-1} = count
  e_j = (edge_id_j, parent_id_j, child_id_j, status_j, version_j,
         closed_present_j, closed_version_j), j = 0..m_{i-1}-1
  j_i = 路径边 edge_record_i 在 ES_{i-1} 中的成员索引 witness
  sel_{i,j} = one-hot 成员选择器，sel_{i,j}=1 当且仅当 j = j_i
```

`x_pub` 是 Groth16 公开输入；`w_priv` 是证明者私有 witness；`Host-only` 表示宿主验证器可见并在电路外处理，不进入 Groth16 proof 的 witness 或公开输入。

边记录符号说明：B.1 的 `edge_set_commit_i` 在 Poseidon 输入中把父账户 `parent_id` 作为整个边数组的一个字段，而不是在每条边元组中重复编码。B.3.0.2 的逻辑记录 `e_j = (... parent_id_j ...)` 中的 `parent_id_j` 等式，绑定对象是该数组的 B.1 父账户字段与路径父账户 `ID_Fr(u_{i-1})`。这是接口描述，不修改 B.1 编码。父账户 ID 不是新增的第七或第八个逐边 Poseidon 输入；B.1 每条边实际编码仍固定为 `edge_id`、`child_allocation_id`、`edge_status`、`edge_version`、`closed_present`、`closed_version` 六个字段。

B.3.0.3 责任澄清：`ES_{i-1}` 是宿主按 B.1 冻结规则，对原始 `edge_id` 字节完成字典序排序、重复检查并按 `hash_to_fr(domain, value) = Fr::from_le_bytes_mod_order(SHA256(domain_utf8 || 0x00 || value_utf8))` 映射后的规范 Fr 数组。原始 UTF-8 字符串原像不进入 `x_pub` 或 `w_priv`；电路接收的是规范 Fr 数组、`count`、父账户 ID Fr 及必要范围／枚举 witness。路径关系中的七项逻辑字段是对该规范数组和数组级父账户字段的接口展开，不改变 B.1 字段顺序或 Poseidon 输入。

B.3.0.4 碰撞拒绝规则：令 `ID_Fr(raw_edge_id) = hash_to_fr(DOMAIN_ID, raw_edge_id)`。宿主在原始字符串重复检查之后、规范 Fr 数组交付证明生成器之前，还须对同一父账户的完整边数组检查所有 `edge_id_Fr` 两两不同：

```text
raw_edge_id_i != raw_edge_id_j
AND
ID_Fr(raw_edge_id_i) == ID_Fr(raw_edge_id_j)
=> REJECT(ID_FR_COLLISION)
```

原始字符串重复检查与映射后 Fr 碰撞检查是两个独立检查。检查范围至少覆盖同一父账户的完整边集合（旧、新状态均适用，且按 `Cmt-8` 两者相等）；本阶段不把它扩大成跨父账户或全局 `edge_id` 唯一性要求。`child_allocation_id` 的映射碰撞仍按 B.2.2 已冻结的 `ID_FR_COLLISION` 规则处理，不另造规则。B.1 的 SHA-256-to-Fr 映射不变，电路不直接检查原始字符串碰撞。

### 3.2 全局与锚点字段

| 字段 | 来源 | 类型/编码 | `x_pub` | `w_priv` | Host-only | 直接泄漏 | 跨请求关联 | 冻结理由 |
|---|---|---|---|---|---|---|---|---|
| `κ` | B.2.1/B.2.2 | `Fr`；规范 32 字节大端表示，< modulus；电路内 native `Fr` | 是 | 否 | 是，宿主核对 `A_new.transition_id` | 转移标识 | 高：同一 `κ` 可直接链接 | 所有路径账户必须使用同一转移标识 |
| `message_digest_old` / `message_digest_new` | B.2.2.1 | 32 字节 SHA-256 摘要，`DIGEST32`，原始字节 | 否 | 否 | 是 | 无电路可见字段 | Host 内部可关联，不进入 Groth16 公开输入 | Ed25519 签名消息摘要；不是 `anchor_digest` |
| `anchor_digest_old` / `anchor_digest_new` | B.2.2.1 | BLS12-381 `Fr`；`Fr::from_le_bytes_mod_order(SHA256(anchor_preimage))`；规范 32 字节大端表示 | 否 | 否 | 是 | Host 可见锚点句柄 | Host 内部可关联，不进入 Groth16 公开输入 | B.2.2.1 定义的锚点表示；B.3.0.1 冻结为 Host-only |
| `tree_id` | B.2.2 | `Fr`；规范 32 字节大端，< modulus | 是 | 否 | 是 | 树配置 | 低到中 | 锚点与 SMT 编码固定所需 |
| `hash_suite_id` | B.2.2 | `Fr`；规范 32 字节大端，< modulus | 是 | 否 | 是 | 哈希套件配置 | 低 | 防止跨套件重放 |
| `schema_version` | B.1/B.2.2 | `u64`；8 字节大端，电路内 limb/range 检查 | 是 | 否 | 是 | 编码版本 | 低 | 固定承诺与锚点编码版本 |
| `ledger_version` | B.2.2 | `u64`；8 字节大端，电路内 limb/range 检查 | 是 | 否 | 是 | 旧账本版本 | 高：版本序列可排序 | 宿主做版本/新鲜度策略，电路对齐公开值 |
| `ledger_version'` | B.2.2 | `u64`；8 字节大端，电路内 limb/range 检查 | 是 | 否 | 是 | 新账本版本 | 高 | 必须等于 `ledger_version + 1` 且无回绕 |
| `epoch` | B.1/B.2.2 | `u64`；8 字节大端，电路内 limb/range 检查 | 是 | 否 | 是 | 旧 epoch | 中 | 部署方策略字段 |
| `epoch'` | B.2.2 | `u64`；8 字节大端，电路内 limb/range 检查 | 是 | 否 | 是 | 新 epoch | 中 | 部署方策略字段 |
| `snapshot_id` / `new_snapshot_id` / `prev_snapshot_id` | B.2.2 | 按 `CANON-B22-V1` 类型标签编码的字段值 | 否 | 否 | 是 | 快照句柄 | 中 | 仅宿主验签与锚点连续性使用；不作为电路公开输入 |
| `sig_old` / `sig_new` | B.2.2.1 | Ed25519 签名，64 字节 | 否 | 否 | 是 | 无电路可见信息 | 不适用 | 宿主验证，不进入电路 witness |
| `sk_service` | 状态服务 | Ed25519 私钥种子，32 字节 | 否 | 否 | 是，且仅限签名组件 | 绝不进入证明系统 | 不适用 | 私钥永不进入 proof 或公开输入 |
| `R_state` | B.2.2 | `Fr` 根；规范 32 字节大端，< modulus | 是 | 否 | 是 | 旧全局根 | 高 | `BatchUpdateRoot` 与锚点公开绑定所需 |
| `R_state'` | B.2.2 | `Fr` 根；规范 32 字节大端，< modulus | 是 | 否 | 是 | 新全局根 | 高 | 必须证明由旧根经合法更新得到 |
| `update_commit` | B.2.2 | `Fr`；规范 32 字节大端，< modulus | 是 | 同时电路内部重算 | 是，宿主核对 `A_new.update_commit` | 更新集合摘要 | 高 | 冻结为公开输入，闭合签名摘要与电路更新集合 |
| `h_max` / `padding_domain` | B.4 待定 | `u64` / `u64`；各 8 字节大端；具体取值由 B.4 冻结 | 是 | 否 | 是 | 深度配置 | 低 | 关系接口需要上界与域标识；本阶段只冻结类型，不冻结取值 |
| `h`（精确深度） | B.2.1 | 整数；电路内 limb/range 检查 | 否 | 是 | 否 | 不直接公开 | 不适用 | 路径大小属于私有 witness |
| 域分隔常量 `DOMAIN_*` | B.1/B.2.2 | 电路常量，`Fr::from_le_bytes_mod_order(ASCII bytes)` | 否，作为常量 | 否 | 否 | 无 | 不适用 | 不作为变量公开输入 |

### 3.3 承诺接口字段

| 字段 | 来源 | 类型/取值 | `x_pub` | `w_priv` | Host-only | 直接泄漏 | 跨请求关联 | 冻结理由 |
|---|---|---|---|---|---|---|---|---|
| `old_consumer_asc` | B.2.1 | `Fr`；规范 32 字节大端，< modulus | 是 | 同时由 witness 重算 | 否 | 消费节点旧状态承诺 | 高 | C4 要求消费节点公开承诺匹配叶承诺 |
| `new_consumer_asc` | B.2.1 | `Fr`；规范 32 字节大端，< modulus | 是 | 同时由 witness 重算 | 否 | 消费节点新状态承诺 | 高 | 证明局部更新结果 |
| `old_root_asc` | B.2.1 | `Fr`；规范 32 字节大端，< modulus | 是 | 同时由 witness 重算 | 否 | 根账户旧状态承诺 | 中到高 | C4 要求根节点公开承诺匹配叶承诺 |
| `new_root_asc` | B.2.1 | `Fr`；规范 32 字节大端，< modulus | 是 | 同时由 witness 重算 | 否 | 根账户新状态承诺 | 中到高 | 证明祖先传播结果 |
| 中间祖先 `asc_i` | B.1/B.2.1 | `Fr` | 否 | 是 | 否 | 不直接公开 | 不适用 | 通过 SMT 与私有路径约束闭合 |
| `old_asc_i` / `new_asc_i`（全体路径账户） | B.1/B.2.2 | `Fr` | 否 | 是 | 否 | 不直接公开 | 不适用 | 进入 leaf 与 `Updates` |
| `old_leaf_i` / `new_leaf_i` | B.2.2 | `Fr` | 否 | 是 | 否 | 不直接公开 | 不适用 | SMT 成员与批量更新必要 witness |
| `edge_set_commit_i` | B.1 | `Fr` | 否 | 是 | 否 | 不直接公开 | 不适用 | `asc_i` 的组成部分；不公开完整子边数组 |
| `state_commit_i` | B.1 | `Fr` | 否 | 是 | 否 | 不直接公开 | 不适用 | 15 输入重算；`Q/R` 私有进入承诺 |

### 3.4 账户、预算与更新 witness

| 字段 | 来源 | 类型/取值 | `x_pub` | `w_priv` | Host-only | 直接泄漏 | 跨请求关联 | 冻结理由 |
|---|---|---|---|---|---|---|---|---|
| `PathAccounts` 原始账户 ID | B.2.1 | 字符串/ID | 否 | 是 | 否 | 不直接公开 | 不适用 | 防身份泄露；只用映射后的 `key_i` 在电路内工作 |
| `ID_Fr(u_i)` / `key_i` | B.2.2 | `Fr` | 否 | 是 | 否 | 不直接公开 | 不适用 | SMT 唯一键语义与路径绑定 |
| `parent_present_i` / `parent_id_i` | B.1 | bool / `Fr` | 否 | 是 | 否 | 不直接公开 | 不适用 | B.1 承诺分量；路径关系私有检查 |
| `A_i`, `C_i`, `D_i`, `L_i`, `F_i` | B.1/A.1 | `u64` | 否 | 是 | 否 | 不直接公开 | 不适用 | 预算守恒与局部更新必要 witness |
| `Q_i` | B.1/A.1 | `u64` | 否 | 是 | 否 | 不直接公开 | 不适用 | 采用方案 A；仍进入 B.1 15 输入承诺 |
| `R_i` | B.1/A.1 | `u64` | 否 | 是 | 否 | 不直接公开 | 不适用 | 采用方案 A；仍进入 B.1 15 输入承诺 |
| `version_i` / `epoch_i` / `status_i` | B.1 | `u64` / enum | 否 | 是 | 否 | 不直接公开 | 不适用 | B.1 承诺分量；状态枚举不得未知接受 |
| `ES_{i-1}^old` / `ES_{i-1}^new` | B.1/B.2/B.3.0.2/B.3.0.3/B.3.0.4 | 宿主按 B.1 规范排序、字符串去重、映射并拒绝 `edge_id_Fr` 碰撞后的完整 Fr 边数组，长度 `m_{i-1}=count` | 否 | 是 | 否 | 不直接公开 | 不适用 | 唯一一份规范 Fr 数组；同一父账户完整边数组内 `edge_id_Fr` 两两不同；同时供 `Cmt-2` 重算 `edge_set_commit` 与 `PathRelation` 成员关系使用；原始 UTF-8 排序／字符串重复／Fr 碰撞检查均在宿主规范化阶段完成；`CONSUME` 下新旧数组逐字段相等 |
| 路径边记录 `edge_record_i` | B.1/B.2.1/B.3.0.1/B.3.0.2/B.3.0.3 | 逻辑元组：`edge_id`, `parent_id`, `child_id`, `status`, `version`, `closed_present`, `closed_version`；其中 `parent_id` 展开自数组级父账户字段 | 否 | 是 | 否 | 不直接公开 | 不适用 | 必须通过 `j_i` 与全字段相等约束证明是 `ES_{i-1}` 的元素，不得另设独立边 witness；原始字符串原像不是电路 witness |
| 成员索引 `j_i` | B.3.0.2 | 整数；电路内 limb/range 检查 | 否 | 是 | 否 | 不直接公开 | 不适用 | 必须满足 `0 <= j_i < m_{i-1}`；不是宿主未约束数组下标 |
| 成员选择器 `sel_{i,j}` / `is_real_j` | B.3.0.2 | bool；one-hot 与真实行标记 | 否 | 是 | 否 | 不直接公开 | 不适用 | `sel_{i,j}=1` 当且仅当 `j=j_i`；`sel_{i,j} <= is_real_j`；padding 行不得被选中 |
| `x` 消费金额 | B.2.1 | `u64` | 否 | 是 | 否 | 不直接公开 | 不适用 | 隐私策略冻结为私有；仍受范围和下界约束 |
| SMT 路径节点与 sibling 哈希 | B.2.2 | `Fr` 数组 | 否 | 是 | 否 | 不直接公开 | 不适用 | 私有 membership / batch update witness |
| 空子树哈希 `E_d` | B.2.2.1 | 规范常量 | 否 | 作为常量检查 | 否 | 无 | 不适用 | 深度标签固定为 `H_node(d,...)` |
| `CLOSED` tombstone 标记 | A.1.1.x/B.2.2 | enum | 否 | 是 | 是，状态服务维护 | 不直接公开 | 不适用 | 不得把关闭账户视为空叶复用 |
| `Updates`（有序） | B.2.2 | 元组数组 | 否 | 是 | 否 | 不直接公开 | 不适用 | 私有重算 `update_commit` 与根更新 |
| `update_commit_witness` | B.3.0 | `Fr` | 否，公开值同源 | 是 | 否 | 不额外公开 | 不适用 | 必须等于公开 `update_commit` |
| `HostAnchorAcceptance` 结果 | B.2.2.1 | bool | 否 | 否 | 是 | 无电路可见字段 | 不适用 | 外部前提，不得写成电路已证明 |

### 3.5 明确禁止进入 `x_pub` 的字段

```text
PathAccounts 原始账户 ID
key_i / ID_Fr(u_i)
Q_i / R_i 明文或独立公开承诺
x
old/new leaf_i
SMT 路径节点与 sibling 哈希
完整 Updates 元组数组
完整父/子边数组
独立于父账户 edge_set_commit 的第二套路径边 witness
sig_old / sig_new
sk_service
message_digest_old / message_digest_new
anchor_digest_old / anchor_digest_new
snapshot_id / new_snapshot_id / prev_snapshot_id
```

`old/new consumer/root allocation_state_commit` 是例外：它们是 B.2.1 已经冻结的公开承诺接口，不因本阶段隐私策略而移除；但它们不是零知识保证，也不是抗关联保证。

### 3.6 跨请求关联残余风险

即使账户 ID 与路径节点私有，以下公开字段仍可形成关联链：

```text
κ
ledger_version / ledger_version'
epoch / epoch'
R_state / R_state'
update_commit
old/new consumer allocation_state_commit
old/new root allocation_state_commit
```

`message_digest` 与 `anchor_digest` 已从 Groth16 公开输入移除；宿主验证器内部仍可基于这两类摘要建立本地关联，但这不构成公共验证者的链上/证明层关联。

本阶段的处理原则：

1. 为保证宿主已验证锚点与电路更新集合可绑定，`update_commit` 必须公开；
2. 为保证验证者检查状态转换，旧根、新根、版本与 epoch 必须公开；
3. 锚点摘要不作为公开句柄，避免无电路约束的字段进入 `x_pub`；
4. 这些公开字段的可链接性作为残余泄漏明确记录；
5. 本阶段不宣称抗关联；若未来要抗关联，必须另立阶段修改锚点与公开输入结构，并重新定义 `CANON` 版本，不得在本阶段偷偷变更 `CANON-B22-V1`。

---

## 4. 统一关系 `R_B3(x_pub, w_priv)`

### 4.1 关系分层

```text
R_B3(x_pub, w_priv) = 1
  iff HostAnchorAcceptance(
        x_pub, A_old, A_new,
        MD_old, MD_new,
        AD_old, AD_new
      ) = 1
  and CircuitRelation_B3(x_pub, w_priv) = 1
```

其中：

- `MD_old/MD_new` = `message_digest_old/new`，32 字节 SHA-256 摘要；
- `AD_old/AD_new` = `anchor_digest_old/new`，BLS12-381 `Fr` 元素；
- `HostAnchorAcceptance`：宿主验证器在电路外执行，检查 CANON 重算、Ed25519 验签、固定公钥、两类摘要重算、版本/epoch 策略、锚点连续性与公开输入对齐；
- `CircuitRelation_B3`：后续 Groth16 电路必须强制的关系规格；本阶段不实现、不测试、不声称 soundness 或零知识；
- 两类摘要均为 Host-only，不进入 `x_pub` 或 `w_priv`。

`A_old` / `A_new` 是宿主已验证的锚点消息，不作为 Groth16 witness：

```text
A_old_msg = CANON_B22_V1(
  DOMAIN_STATE_ANCHOR, tree_id, hash_suite_id, schema_version,
  "OLD", snapshot_id, ledger_version, epoch, R_state)

A_new_msg = CANON_B22_V1(
  DOMAIN_STATE_ANCHOR, tree_id, hash_suite_id, schema_version,
  "NEW", new_snapshot_id, ledger_version', epoch',
  prev_snapshot_id, transition_id = κ,
  R_state, R_state', update_commit)
```

### 4.2 公开输入 `x_pub`

冻结的 Groth16 公开输入集合：

```text
x_pub = (
  κ,
  tree_id,
  hash_suite_id,
  schema_version,
  ledger_version,
  ledger_version',
  epoch,
  epoch',
  R_state,
  R_state',
  update_commit,
  old_consumer_asc,
  new_consumer_asc,
  old_root_asc,
  new_root_asc,
  h_max,
  padding_domain
)
```

公开输入类型与编码：

| 公开字段 | 类型 | 编码 | 电路内表示 |
|---|---|---|---|
| `κ`, `tree_id`, `hash_suite_id`, `R_state`, `R_state'`, `update_commit` | `Fr` | 规范 32 字节大端，必须 `< modulus` | native `Fr` |
| `old/new consumer_asc`, `old/new root_asc` | `Fr` | 规范 32 字节大端，必须 `< modulus` | native `Fr` |
| `schema_version`, `ledger_version`, `ledger_version'`, `epoch`, `epoch'`, `h_max`, `padding_domain` | `u64` | 8 字节大端 | limb/range 检查后的 u64 语义 |

`h_max` / `padding_domain` 的具体取值由 B.4 冻结；本阶段只冻结其类型、编码与公开接口位置。

B.2.2.1 §4.2 曾把 `anchor_old_digest` / `anchor_new_digest` 列为推荐公开输入占位名；B.3.0.1 采用独立审查建议的方案 A，将其最终冻结为 Host-only，并从上述 `x_pub` 中移除。该决定不修改 B.2.2.1 的 `CANON-B22-V1` 或摘要计算规则。

### 4.3 私有 witness `w_priv`

冻结的私有 witness 集合：

```text
w_priv = (
  PathAccounts 原始 ID 与 ID_Fr 值,
  key_i for all u_i in P,
  exact h,
  x,
  old/new state S_i / T_i for all u_i in P,
  A_i, C_i, D_i, L_i, Q_i, F_i, R_i,
  version_i, epoch_i, status_i,
  parent_present_i, parent_id_i,
  old/new state_commit_i,
  old/new edge_set_commit_i,
  old/new allocation_state_commit_i,
  ES_{i-1}^old / ES_{i-1}^new (same B.1-normalized Fr edge array reused by Cmt-2 and PathRelation;
                             edge_id_Fr values are pairwise distinct within the same parent edge set;
                             raw UTF-8 edge_id strings are not circuit witness),
  edge_record_i for i = 1..h,
  membership index j_i,
  one-hot selectors sel_{i,j} and real-row flags is_real_j,
  old/new leaf_i,
  SMT old/new subtree witnesses and sibling hashes,
  canonical empty subtree constants E_d,
  sorted Updates,
  update_commit_witness
)
```

约束关系：

```text
update_commit_witness = Poseidon(
  DOMAIN_UPDATE_SET, tree_id, hash_suite_id, schema_version, κ,
  count(U_sorted),
  key_0, old_leaf_0, new_leaf_0,
  ...
  key_n, old_leaf_n, new_leaf_n
)

update_commit_witness == x_pub.update_commit
```

这是本阶段解决“签名摘要 ≠ 自动等于电路更新集合”的核心闭合点。

边数组 witness 纪律：对每个父账户状态版本只允许一份 `ES_{i-1}^old` / `ES_{i-1}^new`。`Cmt-2` 与 `PathRelation` 必须引用同一对象；不得为承诺重算与路径成员关系分别提供数组 A/B。该对象必须是宿主按 B.1 规范化后交给证明生成器的 Fr 数组；宿主代码中的原始 UTF-8 数组下标不能替代电路内的 `j_i` 约束，原始字符串排序／去重也不因进入宿主流程而成为 Groth16 已证明性质。

### 4.4 子关系总览

| 子关系 | 作用 | 是否电路内 | 当前状态 |
|---|---|---|---|
| `CommitmentRelation` | B.1 承诺重算、路径边成员关系与公开承诺匹配 | 是 | 规格冻结，未实现 |
| `PathRelation` | 路径、父子边成员索引、ID 唯一、深度域绑定 | 是 | 规格冻结，未实现 |
| `BudgetTransitionRelation` | `CONSUME(v,x)` 局部预算更新与守恒 | 是 | 规格冻结，未实现 |
| `IntegerRangeRelation` | `u64` 范围、正值、下界、无回绕 | 是 | 规格冻结，未实现 |
| `SMTMembershipRelation` | 旧/新叶对旧/新根的成员关系 | 是 | 规格冻结，未实现 |
| `BatchUpdateRelation` | `R_state'` 由 `R_state` 经 `Updates` 确定 | 是 | 规格冻结，未实现 |
| `UpdateSetEqualityRelation` | `Set(Updates)=Set(PathAccounts)` 与 `update_commit` 重算 | 是 | 规格冻结，未实现 |
| `AnchorBindingRelation` | 宿主验签前提与公开字段对齐 | 部分是外部前提 | 规格冻结，未实现 |
| `PrivacyViewRelation` | 公开/私有字段视图策略 | 接口策略 | 规格冻结，未实现为电路约束 |

---

## 5. 九个子关系规格

### 5.1 `CommitmentRelation`

```text
Relation: CommitmentRelation
Inputs:
  x_pub.old_consumer_asc, x_pub.new_consumer_asc,
  x_pub.old_root_asc, x_pub.new_root_asc,
  w_priv.S_i, w_priv.T_i,
  w_priv.ES_i^old, w_priv.ES_i^new,
  w_priv.edge_record_i, w_priv.j_i,
  w_priv.sel_{i,j}, w_priv.is_real_j,
  w_priv.state_commit_i, w_priv.allocation_state_commit_i

Constraints:
  Cmt-1  对每个 u_i ∈ P：
         state_commit_i^old = Poseidon_15(B.1 fields of S_i)
         state_commit_i^new = Poseidon_15(B.1 fields of T_i)

  Cmt-2  对每个 u_i，电路接收宿主按 B.1 规范构造的唯一一份规范化 Fr 数组
         ES_i^old / ES_i^new（原始 edge_id 已按 UTF-8 字节字典序排序、重复 edge_id
         已在宿主规范化阶段拒绝，字段已按 hash_to_fr 映射，且同一父账户完整边数组内
         edge_id_Fr 碰撞已在宿主规范化阶段拒绝），并按 B.1 固定字段顺序
         重算 edge_set_commit_i^old / new；domain、schema_version、
         parent allocation ID、count 以及每条边的 edge_id、child_allocation_id、
         edge_status、edge_version、closed_present、closed_version 均按 B.1 进入 Poseidon。
         原始 UTF-8 字符串排序和原始字符串去重属于宿主规范化责任，不在本电路中执行；
         电路只约束已规范化 Fr 数组的字段合法性、count、enum/可选字段编码与承诺重算。
         closed_present=0 时 closed_version 必须为 0；
         status=CLOSED_RECLAIMED 时按 A.1 冻结规则要求
         closed_present=1 且 closed_version=version；
         其他状态的 closed 语义由 A.1 状态机决定，不得在本关系中被替换。
         本关系不另创排序、padding 或字段编码。

  Cmt-3  allocation_state_commit_i^old/new 按 B.1 由
         allocation_id_i、state_commit_i、edge_set_commit_i 重算。

  Cmt-4  消费节点与根节点的 old/new allocation_state_commit
         必须等于 x_pub 中对应字段。

  Cmt-5  Q_i、R_i 必须以私有 u64 分量进入 Cmt-1，
         不得从承诺输入中移除，也不得另设未约束副本。

  Cmt-6  B.1 TV1–TV9 编码规则保持不变。

  Cmt-7  对 i = 1..h，令 ER_i = edge_record_i，
         ES = Cmt-2 重算 edge_set_commit(u_{i-1}) 所使用的同一份 ES_{i-1}：
         Cmt-7a 0 <= j_i < m_{i-1} = count(ES)，j_i 为电路 witness；
         Cmt-7b sel_{i,j} ∈ {0,1} 且 Σ_j sel_{i,j} = 1；
         Cmt-7b1 Σ_j (j * sel_{i,j}) = j_i，
                将索引 witness 与 one-hot 位置绑定，防止 j_i 与选择器脱钩；
         Cmt-7c is_real_j = 1 当且仅当 j < count(ES)，否则为 0；
                sel_{i,j} <= is_real_j，padding 行不得被选中；
         Cmt-7d 对全部 j，sel_{i,j} 将以下七项逐字段绑定到 ES[j]：
                ER_i.edge_id        = ES[j].edge_id
                ER_i.parent_id      = ES[j].parent_id
                ER_i.child_id       = ES[j].child_id
                ER_i.status         = ES[j].status
                ER_i.version        = ES[j].version
                ER_i.closed_present = ES[j].closed_present
                ER_i.closed_version = ES[j].closed_version；
         上述等式对 Fr/u64/bool/enum 字段均实现为
         sel_{i,j} * (ER_i.field - ES[j].field) = 0；
         u64 字段按 limb/range 约束，bool 字段按 0/1 约束，
         enum 字段另受 Cmt-7g 白名单约束；
         Cmt-7e ES[j].parent_id 与 B.1 edge_set_commit 的父账户字段相等，
                且等于 ID_Fr(u_{i-1})；
         Cmt-7f ER_i.child_id = ID_Fr(u_i)；
         Cmt-7g ER_i.status 必须属于 B.1 edge status 枚举，未知值拒绝；
         Cmt-7h 不存在独立于 ES 的 ER_i 来源或第二套边数组。

  Cmt-8  CONSUME 不修改边集合：
         对每个 u_{i-1}，ES_{i-1}^new = ES_{i-1}^old，
         count、顺序与全部七类字段逐项相等，
         j_i^new = j_i^old，edge_set_commit_i^new = edge_set_commit_i^old；
         路径边在旧、新状态中必须使用同一成员记录与同一 j_i。
```

#### 5.1.1 规范化责任边界（B.3.0.3）

状态服务／宿主规范化阶段负责：

1. 接收原始边记录及其原始 `edge_id` 字节；
2. 按 B.1 冻结规则，以原始 UTF-8 字节字典序升序排序；
3. 按 B.1 冻结规则拒绝重复原始 `edge_id` 与重复记录；
4. 检查记录字段类型、枚举白名单与可选字段编码是否合法；
5. 按 B.1 的 `hash_to_fr(domain, value)` 将字段映射为 Fr 元素；
6. 在映射之后、规范 Fr 数组交付证明生成器之前，增加独立的 `edge_id_Fr` 碰撞检查：同一父账户完整边数组内所有 `edge_id_Fr` 必须两两不同；若 `raw_edge_id_i != raw_edge_id_j` 但 `ID_Fr(raw_edge_id_i) == ID_Fr(raw_edge_id_j)`，拒绝 `ID_FR_COLLISION`；
7. 仅在字符串重复检查与 Fr 碰撞检查均通过后，生成唯一、规范化的 Fr 边数组；碰撞记录不得被静默覆盖、合并或重新排序；
8. 使用该数组计算或提供与 B.1 一致的 `edge_set_commit` native 参考值；
9. 保证交给证明生成器的数组与状态服务用于计算承诺的数组是同一份规范化数据。

这里的“宿主负责规范化”不等于“宿主可以任意决定规范化规则”。排序、去重、字段顺序、ID 映射、可选字段编码和 Poseidon 参数仍由 B.1 冻结契约约束；宿主没有权限静默改用其他规则。原始字符串重复检查与映射后 Fr 碰撞检查是两个独立检查，不能互相替代。碰撞检查至少覆盖同一父账户的完整边集合；旧、新状态均适用且按 `Cmt-8` 相等。本阶段不把它扩大为全局 `edge_id` 唯一性要求。`child_allocation_id` 的映射碰撞仍按 B.2.2 已冻结的 `ID_FR_COLLISION` 规则处理，不另造规则；B.1 的 SHA-256-to-Fr 映射不变。

Groth16 电路接收规范化后的 Fr 数组及必要的 `count`、父账户 ID Fr 等 witness，负责：

1. 按 B.1 固定字段顺序重新计算 `edge_set_commit`；
2. 将重算结果绑定到父账户对应的旧／新状态承诺与 allocation state commitment；
3. 使用 B.3.0.2 已冻结的 `j_i`、one-hot selector 和真实行标记；
4. 约束 `0 <= j_i < count`；
5. 禁止选择 padding 行；
6. 将路径边记录各字段逐项绑定到所选规范数组行；
7. 约束路径边父子 ID 与相邻路径节点 ID 的对应关系；
8. 确保 `CommitmentRelation` 与 `PathRelation` 使用同一份数组 witness；
9. 对 CONSUME 旧、新状态继续使用已冻结的数组相等关系。

接口关系示意如下；这些等式不是已实现的 R1CS gadget，也不是已执行测试：

```text
Groth16 circuit verifies:
    Poseidon(B.1 canonical Fr array) == committed edge_set_commit
    AND
    PathEdge_i == ES[j_i]
    AND
    PathEdge_i.parent_id == ID_Fr(u_{i-1})
    AND
    PathEdge_i.child_id == ID_Fr(u_i)
```

除非未来单独设计并实现字符串原像 witness、SHA256 gadget、字节级比较和相应约束，否则 Groth16 电路不直接接收原始 UTF-8 字符串，不直接验证原始 UTF-8 字节字典序，不直接执行原始字符串 `edge_id` 去重比较，不直接检查不同原始 `edge_id` 到 Fr 的映射碰撞，也不宣称当前电路已证明字符串排序、原始字符串唯一性或 `edge_id_Fr` 两两不同。本阶段不新增电路层 pairwise-distinct gadget；这些属于宿主规范化与输入验证责任。

安全依赖：

1. 电路重算完整规范 Fr 数组的 Poseidon 承诺，并将其绑定到已承诺的 `edge_set_commit`；
2. 路径成员关系绑定的是该承诺所固定的规范化数组，而不是另行提供的独立数组；
3. 该关系依赖于 B.1 的 ID 映射、Poseidon 承诺及相应密码学假设；
4. 宿主规范化规则必须由所有状态服务和证明生成器一致执行；
5. 若不同组件使用不同排序、编码或重复处理规则，必须拒绝证明请求，不得静默转换或自动修复；
6. 不得声称仅凭 Groth16 电路就能证明原始 UTF-8 字符串规范化正确；
7. 同一父账户完整边数组内 `edge_id_Fr` 两两不同由宿主规范化检查保证；当前承诺关系不新增电路层 pairwise-distinct gadget，也不声称 Groth16 已证明原始字符串碰撞不存在。

边界：

- 原始 UTF-8 排序、原始字符串去重和 `edge_id` 到 Fr 的碰撞拒绝是宿主输入验证责任，不是 Groth16 已证明性质；
- 本关系是设计规格，不表示 gadget 已实现；
- `Q/R` 不可见不代表低熵状态不能被枚举推断；
- 公开承诺不是零知识承诺；
- `Cmt-7` 与 `Cmt-8` 的字段相等、one-hot、range 与数组相等都属于后续电路实现必须强制的关系，本阶段不声称已约束或已测试。

### 5.2 `PathRelation`

```text
Relation: PathRelation
Inputs:
  w_priv.PathAccounts, key_i,
  w_priv.edge_record_i, w_priv.j_i,
  与 Cmt-2 同源的 w_priv.ES_{i-1},
  w_priv.sel_{i,j}, w_priv.is_real_j,
  exact h, x_pub.h_max, x_pub.padding_domain, x_pub.κ

Constraints:
  Path-1 u_0 是根账户，parent_present_0 = 0；
  Path-2 对 i = 1..h，父账户为 u_{i-1}，子账户为 u_i：
         ER_i.parent_id = ID_Fr(u_{i-1})
                        = B.1 edge_set_commit 的数组级 parent allocation ID；
         这不是逐边新增的 Poseidon 输入字段；
  Path-2a ER_i.child_id = ID_Fr(u_i)；
  Path-2b 成员索引 j_i 满足 Cmt-7a..Cmt-7h，
          且 ER_i = ES_{i-1}[j_i] 展开为七项字段逐项相等；
  Path-2c sel_{i,j} one-hot、sel_{i,j} <= is_real_j，
          padding 行不得作为 j_i 指向的成员；
  Path-3 ∀i≠j, ID(u_i) ≠ ID(u_j)；
  Path-4 exact h ≤ h_max，padding 路径行不得伪装为真实路径账户；
  Path-5 leaf_i.key = key_i = ID_Fr(u_i)，路径位与 key_i 一致；
  Path-6 所有路径账户使用同一个 x_pub.κ；
  Path-7 路径外账户不得进入 Updates（由 UpdateSetEqualityRelation 联合强制）；
  Path-8 ES_{i-1} 必须是宿主按 B.1 规范化后、Cmt-2 重算
          edge_set_commit(u_{i-1}) 的同一份 Fr 数组；
          禁止独立于该数组的第二套路径边 witness 或未约束选择器；
          电路不接受原始 UTF-8 字符串边数组作为替代 witness；
  Path-9 旧、新路径边按 Cmt-8 使用同一 ER_i、同一 j_i 与同一 ES_{i-1}。
```

边界：

- 深度递增不能替代 ID 两两不同；
- 精确深度 `h` 私有，公开只暴露深度域；
- 路径边与父账户 `edge_set_commit` 的同一性由 `Cmt-7a..h`、`Path-2b/2c/8/9` 联合保证；
- 成员关系绑定的是宿主已按 B.1 规范化的 Fr 数组；原始 UTF-8 排序与字符串去重不属于本关系；
- 本关系不公开账户身份。

后续电路实现注意事项：

- 宿主必须按 B.1 的原始 UTF-8 字节字典序、原始 `edge_id` 字符串重复检查、`hash_to_fr` 映射及同一父账户完整边数组内的 `edge_id_Fr` 两两不同检查生成规范 Fr 数组；电路不接收原始 UTF-8 字符串，不重算 SHA-256 原像，不做字节级排序比较或字符串碰撞检查；
- B.1 的 `edge_set_commit` 是排序后整数组的 Poseidon，不是 Merkle 承诺；电路必须对宿主提供的规范 Fr 数组重算父账户完整边承诺，不能只提供一条边的“成员哈希”；
- `j_i` 必须是受 range 约束的 circuit witness；宿主代码中的数组下标不能替代电路内约束；
- `sel_{i,j}` 必须 one-hot，且不能选中 padding 行；padding 行不得进入 B.1 `edge_set_commit` 的 Poseidon 输入，除非 B.4 另有版本化 schema；
- 七项字段相等中的 `Fr`/`u64`/bool/enum 必须按 B.1 编码逐字段约束，未知 enum 值必须拒绝；
- 旧、新边数组在 `CONSUME` 下按 `Cmt-8` 相等，不能为旧承诺和新承诺提供两个不同数组；
- B.2 明确 `CONSUME` 不修改 `edge_set_commit`；若未来 schema 增加边级剩余额，必须先版本化升级 B.1，不得在本阶段暗中添加；
- 路径边的 `ACTIVE` 业务前置条件仍由宿主状态机负责；本规格只保证路径边来自已承诺边集合且字段不被替换，不声称电路已证明宿主授权策略。

### 5.3 `BudgetTransitionRelation`

范围：单个 `CONSUME(v,x)`。本阶段不把 FREEZE、F→Q、CLOSE_RECLAIM 混入该电路关系。

```text
Relation: BudgetTransitionRelation
Inputs:
  w_priv.S_i, w_priv.T_i, w_priv.x,
  G1–G4 作为外部归纳前提

Let v = u_h, root = u_0.

Constraints:
  Bud-1 消费节点 v：
        F_v' = F_v - x
        C_v' = C_v + x
        D_v' = D_v + x
        L_v' = L_v
        A_v' = A_v
        Q_v' = Q_v
        R_v' = R_v

  Bud-2 每个祖先 a = u_i, i < h：
        D_a' = D_a + x
        L_a' = L_a - x
        A_a' = A_a
        C_a' = C_a
        F_a' = F_a
        Q_a' = Q_a
        R_a' = R_a

  Bud-3 对每个被更新账户：
        A_i = D_i + L_i + Q_i + F_i + R_i
        A_i' = D_i' + L_i' + Q_i' + F_i' + R_i'

  Bud-4 根级守恒按 A.1 冻结公式成立：
        A_root = D_root + Σ_v(F_v + Q_v)
        该全局式在 G1–G4 前提下成立；本关系不枚举全账本账户。

  Bud-5 非路径账户状态在该次 CONSUME 中保持不变。

  Bud-6 version_i' = checked_u64_add(version_i, 1)；
  Bud-7 CONSUME 不修改边集合：按 Cmt-8，ES_i^new = ES_i^old，
        路径边记录、j_i 与 edge_set_commit_i 均保持不变。
```

边界：

- `Q/R` 在 `CONSUME` 中保持不变，但其具体值仍私有进入承诺；
- 旧状态满足预算不变量是归纳前提，不是本阶段已经证明的历史结论；
- 不声称证明完整账本历史正确性。

### 5.4 `IntegerRangeRelation`

```text
Relation: IntegerRangeRelation
Inputs:
  w_priv.x, F_v, L_a, all old/new u64 fields, version_i

Constraints:
  Int-1 x > 0；
  Int-2 F_v >= x；
  Int-3 对每个祖先 a，L_a >= x；
  Int-4 所有 A/C/D/L/Q/F/R/version/epoch 均满足 u64 范围；
  Int-5 所有加法和减法使用 checked u64 语义，不得溢出、下溢或 Fr 回绕；
  Int-6 version_i' = checked_u64_add(version_i, 1)；
  Int-7 ledger_version' = checked_u64_add(ledger_version, 1)。
```

边界：

- `ledger_version` / `ledger_version'` 是公开字段；其连续性由宿主策略检查并在公开输入中对齐；
- 本关系只规定规格，不表示 range gadget 已实现或性能测试已通过。

### 5.5 `SMTMembershipRelation`

```text
Relation: SMTMembershipRelation
Inputs:
  x_pub.R_state, x_pub.R_state',
  x_pub.tree_id, x_pub.hash_suite_id, x_pub.schema_version,
  w_priv.key_i, old_leaf_i, new_leaf_i, SMT paths

Constraints:
  SMT-1 old_leaf_i 对 key_i 的 255 位路径成员于 R_state；
  SMT-2 new_leaf_i 对 key_i 的 255 位路径成员于 R_state'；
  SMT-3 old_leaf_i = H_leaf(tree_id, hash_suite_id, schema_version,
                            key_i, old_asc_i, old_version_i)；
  SMT-4 new_leaf_i = H_leaf(tree_id, hash_suite_id, schema_version,
                            key_i, new_asc_i, new_version_i)；
  SMT-5 key_i 与路径位一致；不一致按 KEY_PATH_COLLISION 拒绝；
  SMT-6 空子树必须使用 E_D 与
         E_d = H_node(d, E_{d+1}, E_{d+1})；
  SMT-7 CLOSED tombstone 不得被当作空叶重新初始化。
```

边界：

- 成员关系证明的是“叶属于某个根”，不单独保证账户 ID 唯一；
- 唯一键语义由 `key_i` 构造和 `BatchUpdateRelation` 联合完成。

### 5.6 `BatchUpdateRelation`

```text
Relation: BatchUpdateRelation
Inputs:
  x_pub.R_state, x_pub.R_state',
  w_priv.Updates, SMT witness nodes

Constraints:
  Batch-1 canonicalize(Updates) 成功：无重复 key，按 key 整数升序；
  Batch-2 对每个 touched prefix，旧子树哈希逐层由 H_node 重算到 R_state；
  Batch-3 对每个 touched prefix，新子树哈希逐层由 H_node 重算到 R_state'；
  Batch-4 R_old_rebuilt == R_state；
  Batch-5 R_new_rebuilt == R_state'；
  Batch-6 sibling 子树更新集为空：new_hash == old_hash；
  Batch-7 sibling 子树更新集非空：必须递归重算，禁止复用旧 sibling；
  Batch-8 空 sibling 使用对应深度 E_d，不得使用错误深度标签。
```

边界：

- 状态服务仍负责把 `R_state'` 真正写入账本；
- 本关系证明的是相对于公开 `R_state` 的批量更新结果等于公开 `R_state'`；
- 不证明当前账本是否已原子提交。

### 5.7 `UpdateSetEqualityRelation`

```text
Relation: UpdateSetEqualityRelation
Inputs:
  w_priv.Updates, w_priv.PathAccounts,
  w_priv.key_i, old_leaf_i, new_leaf_i,
  x_pub.update_commit, x_pub.κ

Constraints:
  Eq-1 Updates 非空；
  Eq-2 Updates.key 两两不同；
  Eq-3 Set(Updates.key) = Set(PathAccounts.key)；
  Eq-4 不存在路径外账户进入 Updates；
  Eq-5 不存在路径账户缺席 Updates；
  Eq-6 U_sorted = sort_by_key_ascending(Updates)；
  Eq-7 update_commit_witness = Poseidon(
          DOMAIN_UPDATE_SET, tree_id, hash_suite_id,
          schema_version, κ, count(U_sorted),
          key_0, old_leaf_0, new_leaf_0,
          ...
          key_n, old_leaf_n, new_leaf_n);
  Eq-8 update_commit_witness == x_pub.update_commit。
```

边界：

- `Set(Updates)=Set(PathAccounts)` 是 B.3 强制电路约束；
- 不能由“两个集合各自无重复”自动替代；
- 不能由“`update_commit` 被签名”自动替代；
- 本阶段不把该规格写成已通过的电路测试。

### 5.8 `AnchorBindingRelation`

该关系分为电路外前提与电路内对齐两部分。

```text
External: HostAnchorAcceptance(
  x_pub, A_old, A_new,
  MD_old, MD_new,
  AD_old, AD_new
) = 1

Host-1  canonical_old/new_bytes 按 CANON-B22-V1 重算成功；
Host-2  无未知、缺失或额外字段；
Host-3  MD_old = SHA256(canonical_old_bytes)，类型为 32 字节 DIGEST32；
Host-4  sig_old = Ed25519.Verify(pinned_pk_for_key_id, MD_old, sig_old)；
Host-5  MD_new = SHA256(canonical_new_bytes)，类型为 32 字节 DIGEST32；
Host-6  sig_new = Ed25519.Verify(pinned_pk_for_key_id, MD_new, sig_new)；
Host-7  tree_id / hash_suite_id / schema_version 在允许集合内；
Host-8  public.R_state == verified_A_old.R_state；
Host-9  public.R_state' == verified_A_new.R_state'；
Host-10 public.ledger_version == verified_A_old.ledger_version；
Host-11 public.ledger_version' == verified_A_new.ledger_version'；
Host-12 public.epoch == verified_A_old.epoch；
Host-13 public.epoch' == verified_A_new.epoch'；
Host-14 verified_A_new.prev_snapshot_id == verified_A_old.snapshot_id；
Host-15 verified_A_new.transition_id == public.κ；
Host-16 verified_A_new.update_commit == public.update_commit；
Host-17 key_id_bytes = CANON_B22_V1([UTF8("p2_5_1_state_svc"), U32(key_version)])；
        anchor_preimage_old/new = CANON_B22_V1([
          UTF8(DOMAIN_STATE_ANCHOR), BYTES(key_id_bytes), BYTES(canonical_old/new_bytes)
        ])；
        AD_old/new = Fr::from_le_bytes_mod_order(SHA256(anchor_preimage_old/new))；
        重算值必须与宿主保存的 anchor_digest_old/new 逐域一致；
Host-18 ledger_version' = ledger_version + 1 且无 u64 回绕；
Host-19 epoch / version 满足部署方的新鲜度与授权策略。

Circuit: AnchorPublicAlignment(x_pub, w_priv) = 1

Anc-1 所有路径账户使用 x_pub.κ；
Anc-2 witness 重算的 update_commit 等于 x_pub.update_commit；
Anc-3 witness 重算的 R_state / R_state' 等于公开值；
Anc-4 witness 重算的 consumer/root asc 等于公开值；
Anc-5 MD_old/MD_new 与 AD_old/AD_new 均不进入 x_pub 或 w_priv；
      电路不验证 Ed25519、不重算 SHA-256、不把它们当作公共句柄；
Anc-6 宿主验签结果不是电路 witness，proof 有效性不依赖 HostAnchorAcceptance。
```

边界：

- `HostAnchorAcceptance` 不是 Groth16 证明性质；
- 锚点摘要为 Host-only，不因为出现在宿主日志中就进入 `x_pub`；
- Groth16 公开输入只保留实际参与电路约束的字段；
- Groth16 verifier 不读签名、不读摘要、不读数据库、不验证当前状态新鲜度；
- 若宿主验签失败，即使 proof 数学上验证通过，也必须拒绝整体请求。

### 5.9 `PrivacyViewRelation`

```text
Relation: PrivacyViewRelation
Type: interface policy, not a cryptographic circuit relation

Constraints:
  Priv-1 x_pub 的字段集合必须等于 §4.2 冻结集合；
  Priv-2 禁止字段集合不得进入 x_pub；
  Priv-3 Q_i / R_i 只能作为 w_priv 分量进入 B.1 state_commit_i 重算；
  Priv-4 x 只能作为 w_priv 分量进入预算关系；
  Priv-5 PathAccounts / key_i / leaf_i / SMT nodes / Updates 不得进入 x_pub；
  Priv-6 update_commit 因绑定需要进入 x_pub，并记录跨请求可链接性；
  Priv-7 公开 consumer/root asc 因 B.2.1 C4 保留，并记录可链接性；
  Priv-8 message_digest / anchor_digest / 签名 / 快照 ID 均为 Host-only；
  Priv-9 路径边必须复用父账户 edge_set_commit 中的同一条边记录；
  Priv-10 本关系不宣称零知识、匿名性或抗关联。
```

边界：

- 这是接口策略，不是“电路已证明隐私”；
- 若未来引入随机盲因子或改变锚点结构，必须另行冻结新的 `CANON` 与公开输入集合。

---

## 6. `update_commit` 绑定方案比较

### 6.1 方案 U1：公开输入

```text
将 update_commit 放入 x_pub；
宿主验证 A_new.update_commit == public.update_commit；
电路从私有 Updates 重算 update_commit_witness == public.update_commit。
```

验证者可检查：

- 宿主已验签锚点中的 `update_commit` 与电路公开输入一致；
- 电路中的私有 `Updates` 重算值与公开输入一致；
- 因此签名摘要与电路更新集合闭合。

泄漏：

- 高跨请求可链接性；
- 可能作为账户集合变化指纹；
- 不泄露账户 ID / Q / R / x 明文。

额外材料：

- 不需要新锚点字段；
- 不需要修改 `CANON-B22-V1`；
- 不需要电路实现 SHA-256 / Ed25519。

是否削弱 `Set(Updates)=Set(PathAccounts)`：

- 不削弱；反而提供公开绑定点。

判定：**采用**。这是当前冻结接口。

### 6.2 方案 U2：私有 witness，由电路内部重算

```text
update_commit 不进入 x_pub；
电路内部计算 update_commit_witness；
宿主仍保存 message_digest_new 与 anchor_digest_new，但二者均为 Host-only。
```

问题：

- 宿主已验签锚点中的 `update_commit` 没有公开对应物；
- 证明者可以把 witness 中的 `Updates` 重算成任意 `update_commit_witness`，而验证者无法知道它是否等于签名锚点中的值；
- `anchor_digest_new` 是 `Fr`，`message_digest_new` 是 32 字节摘要，二者都不进入 `x_pub`，电路也不验证 CANON 字节或 SHA-256；
- 因此存在“签名摘要 ↔ 电路更新集合”断点。

判定：**拒绝为 B.3.0 主线**。除非另立阶段引入电路友好的、带随机盲因子的公开锚点字段，并由宿主验证该字段。

### 6.3 方案 U3：通过签名锚点间接绑定

```text
认为 A_new 已被签名，且宿主保存 anchor_digest_new，
因此不必公开 update_commit。
```

问题：

- 签名的存在只说明状态服务签过某个消息；
- 不说明电路中的 `Updates` 就是该消息里的 `update_commit`；
- 这正是任务书禁止的“锚点被签名 ≠ 其中 `update_commit` 与电路中更新集合天然相等”；
- `anchor_digest_new` 为 Host-only，不能替代公开绑定字段；
- 若额外要求 `verified_A_new.update_commit == public.update_commit`，该方案实际退化为 U1。

判定：**拒绝为独立方案**。

### 6.4 方案 U4：公开事件批次摘要与私有账户更新集合分离

```text
公开：event_batch_digest；
私有：逐账户 Updates；
声称由批次摘要证明 Updates 正确。
```

问题：

- 当前 `CANON-B22-V1` 中可签名的是 `update_commit`，不是电路友好的随机化批次承诺；
- 摘要本身不自动等于逐账户更新集合；
- 若要把批次摘要绑定到电路，必须新增字段与关系：
  - 宿主验证签名覆盖该字段；
  - 电路能从 `Updates` 重算同一字段；
  - 该字段必须进入公开输入或以可验证方式绑定；
- 这些改动会改变锚点编码与公开输入结构，超出 B.3.0 范围。

判定：**保留为未来阶段候选**，不属于 B.3.0 冻结接口。

### 6.5 冻结结论

```text
B.3.0 采用 U1：update_commit 进入公开输入。
```

同时明确：

- 这是为了绑定正确性而接受的隐私代价；
- 不宣称抗关联；
- 任何隐藏 `update_commit` 的方案必须先解决“宿主验签字段 ↔ 电路 witness”可验证等价问题。

---

## 7. P1–P10 设计级负例

> 以下均为设计级审查用例，不表示已有电路测试或运行证据。

| 编号 | 攻击者能力 | 错误方案 | 预期拒绝位置 | 负责关系 | 尚不能阻止的部分 |
|---|---|---|---|---|---|
| P1 | 证明者掌握账户状态并尝试隐藏 `Q/R` 后逃避预算约束 | 只把 `Q/R` 从公开视图移除，但不把它们纳入 B.1 承诺重算和电路约束 | `CommitmentRelation Cmt-5`、`BudgetTransitionRelation Bud-3` | `CommitmentRelation`、`BudgetTransitionRelation` | 验证者仍看不到具体 `Q/R`；只能依赖承诺与电路约束；低熵枚举推断不在本阶段解决 |
| P2 | 观察者收集多次 proof 的公开输入 | 公开 `update_commit`、`κ`、连续根，并宣称系统抗关联 | 关系层面不会拒绝证明；若声称抗关联，则在 `PrivacyViewRelation Priv-6/Priv-10` 的接口审查中拒绝该声明 | `PrivacyViewRelation` | 当前 B.3.0 不提供抗关联；公开字段仍可链接 |
| P3 | 证明者给出正确 `R_state`，但把 `R_state'` 设为任意值 | 跳过 `BatchUpdateRoot` 重算，只声明新根来自某个更新 | `BatchUpdateRelation Batch-4/Batch-5`；公开 `R_state'` 与重算不等 | `BatchUpdateRelation`、`SMTMembershipRelation` | 若状态服务签发了错误新根，宿主验签仍可能通过；历史正确性不在本关系内 |
| P4 | 证明者只提交消费节点，遗漏祖先账户，或使用不在父账户承诺边集中的父子边 | `Updates` 缺少必要祖先；`j_i` 越界、选中 padding 行或 `ER_i` 字段不等于 `ES_{i-1}[j_i]` | `UpdateSetEqualityRelation Eq-5`；`BudgetTransitionRelation Bud-2`；`CommitmentRelation Cmt-7a..h`；`PathRelation Path-2b/2c/8/9` | `UpdateSetEqualityRelation`、`BudgetTransitionRelation`、`PathRelation`、`CommitmentRelation` | 不证明未路径账户的全局账本状态 |
| P5 | 证明者把路径外账户加入 `Updates` 并修改其 leaf，或为路径边提供另一份独立边数组 | 更新集合大于路径账户集合；`Cmt-2` 使用数组 A、`PathRelation` 使用数组 B | `UpdateSetEqualityRelation Eq-4`；`update_commit` 与路径集合不闭合；`PathRelation Path-8`；`CommitmentRelation Cmt-7h` | `UpdateSetEqualityRelation`、`BatchUpdateRelation`、`PathRelation`、`CommitmentRelation` | 若签名锚点也包含该恶意集合，仍需宿主策略判断是否接受该状态服务行为 |
| P6 | 证明者重放/拼接不同快照字段，或把 `message_digest` 当作 `anchor_digest` 使用 | 公开输入 version/epoch/root 与已验签锚点不一致；两类摘要混用；把 Host-only 摘要塞入 `x_pub` | `HostAnchorAcceptance Host-8..Host-19`；`PrivacyViewRelation Priv-8` | `AnchorBindingRelation` 外部前提、`PrivacyViewRelation` | Groth16 verifier 自身不会发现锚点错配或摘要类型错误；必须由宿主拒绝 |
| P7 | 服务方或观察者用相同账户的多次 `update_commit` 做跟踪 | 公开摘要稳定且可跨请求比较，或误以为 Host-only 摘要进入公开输入后仍匿名 | 无 soundness 拒绝点；接口审查记录残余泄漏 | `PrivacyViewRelation` | 当前公开输入结构不抗关联；摘要为 Host-only 不等于公共不可关联；需未来阶段重写锚点/承诺结构 |
| P8 | 证明者隐藏 `x`，但仍试图让余额变化非法通过 | 只隐藏 `x`，不约束 `F_v - x`、`L_a - x` 和 u64 下界 | `IntegerRangeRelation Int-1..Int-3`、`BudgetTransitionRelation Bud-1/Bud-2` | `IntegerRangeRelation`、`BudgetTransitionRelation` | 验证者不学习 `x` 的数值；只验证关系成立 |
| P9 | 实现者把“宿主验签成功”误写成“电路已证明” | 只有签名锚点与 Host-only 摘要，没有合法 Groth16 proof | 宿主应在缺少/无效 proof 时拒绝；Groth16 verifier 对缺失 proof 不输出通过 | `AnchorBindingRelation` 外部前提 + `CircuitRelation_B3` | 签名有效不等于预算合法；本阶段不把验签移入电路 |
| P10 | 证明者修改 witness 中 `Q/R`，试图让旧状态承诺仍匹配 | 用自造 `Q'/R'` 替换旧状态分量 | `CommitmentRelation Cmt-1/Cmt-4/Cmt-5`；公开 consumer/root asc 不匹配 | `CommitmentRelation`、`AnchorBindingRelation` | 若旧状态本身被状态服务错误签名，G1–G3 前提被破坏；本阶段不证明历史审计 |

P4/P5 中“数组同源”与“成员关系”只针对宿主已按 B.1 规范化并交给证明生成器的 Fr 数组。原始 `edge_id` UTF-8 排序、重复字符串检查、字段映射错误与 `edge_id_Fr` 碰撞由宿主规范化阶段和 N1–N8 覆盖；电路不因此获得“原始字符串排序或原始字符串碰撞已证明”的性质。

### 7.1 E1–E8：路径边成员关系设计级负例

> 以下 E1–E8 全部是**设计级审查场景**，不表示已经执行电路测试、已经实现 gadget 或已经完成形式化证明。

| 编号 | 设计级攻击/错误方案 | 被破坏的关系约束 | 预期拒绝位置 | 标签 |
|---|---|---|---|---|
| E1 | `edge_record_i.parent_id` 与父账户 `ID_Fr(u_{i-1})` 不一致 | `Cmt-7e`、`Path-2` 父子账户绑定 | `CommitmentRelation Cmt-7e`；`PathRelation Path-2` | 设计级审查场景，未执行测试 |
| E2 | `edge_record_i.child_id` 与路径子账户 `ID_Fr(u_i)` 不一致 | `Cmt-7f`、`Path-2a` | `CommitmentRelation Cmt-7f`；`PathRelation Path-2a` | 设计级审查场景，未执行测试 |
| E3 | 路径边记录不属于参与 `edge_set_commit` 重算的 `ES_{i-1}` | `Cmt-7a..d`、`Path-2b/Path-8` | 成员索引/选择器与七项字段相等失败 | 设计级审查场景，未执行测试 |
| E4 | `Cmt-2` 使用数组 A，`PathRelation` 使用字段相同但独立的数组 B | 同源边数组唯一性：`Cmt-7h`、`Path-8` | `CommitmentRelation Cmt-7h`；`PathRelation Path-8` | 设计级审查场景，未执行测试 |
| E5 | `j_i` 越界或指向 padding 行 | `Cmt-7a`、`Cmt-7c`、`Path-2c` | range 检查、`sel <= is_real` 或 one-hot 检查失败 | 设计级审查场景，未执行测试 |
| E6 | `CONSUME` 中旧、新边数组发生未经允许的变化 | `Cmt-8`、`Bud-7`、`Path-9` | 新旧数组逐字段相等失败；`edge_set_commit` 变化 | 设计级审查场景，未执行测试 |
| E7 | `status` / `version` / `closed_present` / `closed_version` 任一字段被替换后仍试图通过成员关系 | `Cmt-7d`、`Cmt-7g`、`Cmt-8` | 七项字段相等、enum 白名单或新旧数组相等失败 | 设计级审查场景，未执行测试 |
| E8 | 重复 `edge_id` 或重复记录违反 B.1 冻结规则仍被接受 | `Cmt-2` 所依赖的 B.1 规范化边数组唯一性 | 宿主规范化阶段按 B.1 原始 `edge_id` 字节去重拒绝；电路仅接收规范化 Fr 数组并重算承诺，不重做原始字符串去重 | 设计级审查场景，未执行测试 |

### 7.2 N1–N8：规范化责任设计级检查场景

> 以下均为设计级检查场景，不表示已运行自动化测试、已实现 gadget 或已有电路执行证据。

| 编号 | 场景 | 预期结果 | 责任层 | 状态 |
|---|---|---|---|---|
| N1 | 宿主使用非 B.1 UTF-8 排序 | 规范化阶段拒绝 | 宿主输入验证 | 设计级检查场景，未执行 |
| N2 | 宿主输入重复 `edge_id` | 规范化阶段拒绝 | 宿主输入验证 | 设计级检查场景，未执行 |
| N3 | 两个组件对同一边数组使用不同排序 | 承诺重算不匹配或证明请求拒绝 | 两者共同保证：宿主一致规范化 + 电路承诺重算 | 设计级检查场景，未执行 |
| N4 | 电路使用独立数组计算承诺、路径关系使用另一数组 | 约束拒绝（`Cmt-7h`、`Path-8`） | 电路约束 | 设计级检查场景，未执行 |
| N5 | 电路重算数组承诺与公开／已绑定承诺不一致 | 约束拒绝（`Cmt-2`、`Cmt-3`、`Cmt-4`） | 电路约束 | 设计级检查场景，未执行 |
| N6 | 路径边索引指向 padding 行 | 约束拒绝（`Cmt-7a`、`Cmt-7c`、`Path-2c`） | 电路约束 | 设计级检查场景，未执行 |
| N7 | 宿主提供的字段编码与 B.1 类型规则不一致 | 输入规范化阶段拒绝 | 宿主输入验证 | 设计级检查场景，未执行 |
| N8 | 不同原始 `edge_id` 映射到相同 Fr | 宿主规范化拒绝 `ID_FR_COLLISION`；不发出规范 Fr 数组；不派发证明请求 | 宿主输入验证 | 设计级检查场景，未执行 |

表格末行的详细条件：

```text
raw_edge_id_A != raw_edge_id_B
ID_Fr(raw_edge_id_A) == ID_Fr(raw_edge_id_B)
Expected:
Host normalization rejects ID_FR_COLLISION.
No canonical Fr array is emitted.
No proof request is dispatched.
```

---

## 8. 宿主验证器与 Groth16 verifier 责任边界

| 层 | 责任 | 不做的事 |
|---|---|---|
| 状态服务 | 维护 SMT 唯一键、CLOSED tombstone、CAS、事务原子性、事件持久化、发布 `R_state/R_state'`、签发锚点 | 不把“我签发了状态”包装成电路 soundness |
| 宿主边数组规范化 | 接收原始 `edge_id` 字节，按 B.1 原始 UTF-8 字节字典序排序，拒绝重复原始 `edge_id`，检查字段类型／枚举／可选编码，按 B.1 `hash_to_fr` 映射为 Fr；映射后对同一父账户完整边数组检查所有 `edge_id_Fr` 两两不同并拒绝 `ID_FR_COLLISION`；生成唯一规范数组，计算或提供 `edge_set_commit` native 参考值，并保证状态服务与证明生成器使用同一数组 | 不自行发明排序、编码或去重规则；不静默覆盖、合并或重新排序碰撞记录；不把碰撞检查扩大为全局 `edge_id` 唯一性；不静默转换不同组件的不一致数组；不把原始字符串规范化或碰撞检查说成电路已证明 |
| 宿主验证器 | 固定公钥与 `key_id_bytes`、按 `CANON-B22-V1` 重算、分别重算 `message_digest`（32B）与 `anchor_digest`（`Fr`）、Ed25519 验签、检查 schema/tree/hash suite、检查版本/epoch 策略、对齐公开输入与已验证锚点 | 不证明预算关系；不替代 Groth16 verifier；不把 Host-only 摘要塞入 `x_pub` |
| Groth16 电路 | 对宿主已规范化的 Fr 数组按 B.1 重算 `edge_set_commit`；证明路径边成员索引/one-hot/七项字段相等、路径关系与父账户 `edge_set_commit` 的同源数组绑定、预算转移、整数范围、SMT 成员、批量根更新、更新集合相等、`update_commit` 重算 | 不接收原始 UTF-8 字符串；不验证原始 UTF-8 字节字典序；不执行原始字符串 `edge_id` 去重；不直接检查 `edge_id` 到 Fr 的映射碰撞；不验证 Ed25519；不重算 SHA-256 锚点消息；不读取 `message_digest`/`anchor_digest`；不读数据库；不替宿主证明 `ACTIVE` 业务前置条件 |
| Groth16 verifier | 验证 proof 相对于 `x_pub` 成立 | 不验证签名；不读取两种摘要；不证明当前状态新鲜度；不保证账本已原子提交 |
| 未来 B.6/B.7 | checkpoint、抗回滚、密钥轮换、跨服务新鲜度、审计披露 | 本阶段未实现，不得提前宣称 |

整体接受条件必须是：

```text
宿主边数组规范化检查通过（B.1 规则一致）
AND HostAnchorAcceptance = 1
AND Groth16Verify(proof, x_pub) = 1
AND 宿主策略检查通过
```

宿主边数组规范化检查是电路外输入验证前提，不新增 Groth16 公开输入，也不替代 proof 验证。

任一项失败都必须拒绝，不得互相替代。

---

## 9. 与既有冻结项的一致性

| 冻结项 | 本阶段处理 | 是否改变 |
|---|---|---|
| B.1 `state_commit_i` 15 输入 | `Q/R` 仍作为私有分量进入承诺 | 否 |
| B.1 TV1–TV9 | 不修改、不重解释、不替换 | 否 |
| B.2.1 `R_h^+` C1–C12 | 全部继承 | 否 |
| B.2.1 G1–G4 归纳前提 | 继续作为外部前提 | 否 |
| B.2.2.1 空子树递归 | `E_d = H_node(d, E_{d+1}, E_{d+1})` 不变 | 否 |
| B.2.2.1 `CANON-B22-V1` | 不变；不为隐私偷偷改编码 | 否 |
| B.2.2.1 两类摘要 | `message_digest` 为 32B，`anchor_digest` 为 `Fr`；B.3.0.1 仅最终确定其为 Host-only | 否，仅接口最终化 |
| B.2.2.1 §4.2 摘要占位名 | `anchor_old_digest/new_digest` 从 `x_pub` 移除；不修改 B.2.2.1 正文 | 否，B.3 接口决策 |
| `Set(Updates)=Set(PathAccounts)` | 在 `UpdateSetEqualityRelation` 中冻结为强制关系 | 否，仅细化 |
| 路径父子边与 B.1 边承诺 | 通过 `j_i`、one-hot 选择器、七项字段相等、`Cmt-7a..h`、`Cmt-8`、`Path-2b/2c/8/9` 绑定到 `Cmt-2` 实际重算的同一边数组 | 否，仅细化 |
| B.1 边数组规范化 | 原始 UTF-8 排序、原始 `edge_id` 重复检查、类型／枚举检查、字符串到 Fr 映射及同一父账户完整边数组内 `edge_id_Fr` 两两不同检查属于宿主输入验证；电路只接收规范化 Fr 数组并重算承诺 | 否，仅接口澄清 |
| B.1 `edge_set_commit` 父账户 ID | 父账户 ID 是数组级输入，在路径关系中展开为 `ER_i.parent_id`；不是逐边新增 Poseidon 字段 | 否，仅接口澄清 |
| `update_commit` 公开性 | 由“待 B.3 分析”冻结为“公开输入” | 是，按任务要求完成 |
| O2 / PLONK / Halo2 冻结实验 | 不修改、不引用为 B.3 证据 | 否 |

---

## 10. 设计级自检清单

| 自检项 | 结果 |
|---|---|
| 仅修改一个允许文件（B.3.0.4） | 是 |
| 未修改 B.1 报告、TV1–TV9 | 是 |
| 未修改 B.2.2.1 深度、空子树、`CANON-B22-V1` | 是 |
| 区分 `message_digest`（32B）与 `anchor_digest`（`Fr`） | 是，见 §1.3 |
| 两类摘要均为 Host-only，不进入 `x_pub`/`w_priv` | 是 |
| 所有 Groth16 公开输入都有明确类型和编码 | 是，见 §3.2、§4.2 |
| 路径边具有 `j_i`、one-hot 选择器与七项字段相等约束 | 是，见 `Cmt-7a..h`、`Path-2b/2c` |
| 路径边绑定到 `Cmt-2` 实际重算的同一边数组 | 是，见 `Cmt-7h`、`Path-8` |
| `CONSUME` 下旧、新边集合逐字段相等 | 是，见 `Cmt-8`、`Bud-7`、`Path-9` |
| E1–E8 均为设计级负例并标明拒绝位置 | 是，见 §7.1 |
| 宿主边数组规范化责任明确 | 是，见 §5.1.1、§8 |
| Groth16 电路只处理规范化 Fr 数组，不验证原始 UTF-8 排序／去重 | 是，见 `Cmt-2`、`Path-8`、§5.1.1、§8 |
| B.3.0.2 成员索引、one-hot、七项字段相等与同源数组约束完整保留 | 是，见 `Cmt-7a..h`、`Cmt-8`、`Path-2b/2c/8/9` |
| `parent_id` 数组级绑定与路径级展开关系准确 | 是，见 §3.1、`Path-2` |
| N1–N8 全部为设计级检查场景并标注责任层 | 是，见 §7.2 |
| `edge_id` 到 Fr 映射碰撞由宿主规范化拒绝 `ID_FR_COLLISION` | 是，见 §3.1、§5.1.1、§8 |
| Fr 碰撞检查范围仅限同一父账户完整边数组，未扩大为全局唯一性 | 是 |
| 未把宿主 Fr 碰撞检查描述成 Groth16 电路证明 | 是，见 §5.1.1、§8 |
| 比较了 A/B/C/D 四种 Q/R 隐私方案 | 是 |
| 明确“独立承诺不等于零知识” | 是 |
| 明确“聚合承诺不自动证明预算守恒” | 是 |
| 分角色披露定义验证能力与泄漏范围 | 是 |
| 提供完整字段矩阵 | 是，见 §3 |
| 覆盖 `R_state`、`R_state'`、版本、epoch、`tree_id`、`hash_suite_id`、`κ`、`update_commit`、`PathAccounts`、`old/new_asc_i`、`old/new_leaf_i`、SMT 节点、`Q/R`、`x` | 是 |
| 明确公开字段的跨请求关联风险 | 是，见 §3.6 |
| 定义 `R_B3(x_pub,w_priv)=1` | 是，见 §4 |
| 定义九个子关系 | 是，见 §5 |
| 比较四种 `update_commit` 绑定方案 | 是，见 §6 |
| 明确已验签锚点中的 `update_commit` 不自动等于电路更新集合 | 是，见 §6.3 与 `Eq-8` |
| 给出 P1–P10 负例且锚点相关描述已更新 | 是，见 §7 |
| 每个负例包含攻击者能力、错误方案、拒绝位置、负责关系、残余限制 | 是 |
| 区分宿主验签与 Groth16 verifier | 是，见 §8 |
| 未写 Rust gadget | 是 |
| 未把设计约束写成已通过电路测试 | 是 |
| 未宣称匿名性、零知识、抗关联或形式化隐私证明 | 是 |
| 未进入 B.3.1、未做性能实验 | 是 |

---

## 11. 未解决边界与后续入口

本阶段冻结后仍然开放的问题：

1. `h_max` / padding 策略由 B.4 冻结；
2. 具体 range gadget、Poseidon gadget、SMT path gadget 未实现；
3. 完整账本历史、checkpoint、抗回滚、密钥轮换未证明；
4. `update_commit` 的跨请求可链接性未消除；
5. 低熵状态在公开承诺下的枚举推断风险未量化；
6. 分角色披露与随机化绑定需要另立阶段；
7. 若未来要把 `message_digest` 或 `anchor_digest` 作为 Groth16 公开输入，必须另立阶段定义电路友好编码与约束；
8. 路径边 `ACTIVE` 业务前置条件仍由宿主状态机负责；若要求电路内证明，必须另立接口决定；
9. 本阶段不提供实际 proof、soundness 或零知识结论；
10. 若未来要求电路内证明原始 UTF-8 排序、去重或字符串原像正确性，必须另立阶段设计字符串原像 witness、SHA256 gadget、字节级比较和相应约束；当前规格不声称具备该能力；
11. `edge_id_Fr` 两两不同检查当前仅覆盖同一父账户完整边数组，未扩大为全局 `edge_id` 唯一性；若未来要求电路内检查 `edge_id_Fr` pairwise-distinct 或原始字符串碰撞，必须另立阶段，不得在本阶段实现新 gadget。

这些不是本阶段失败项，而是明确标注的后续边界。

---

## 12. 最终状态

```text
P2_5_1_B_3_0_4 = READY_FOR_INDEPENDENT_REVIEW
```

本文件已包含 B.3.0.1、B.3.0.2、B.3.0.3 与 B.3.0.4 的窄范围修正，等待再次独立审查。完成后停止：不进入 B.3.1，不写电路，不做性能实验。
