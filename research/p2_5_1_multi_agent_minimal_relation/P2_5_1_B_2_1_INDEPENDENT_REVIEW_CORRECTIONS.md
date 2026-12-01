# P2_5_1_B_2_1_INDEPENDENT_REVIEW_CORRECTIONS

| 项 | 内容 |
|---|---|
| 阶段 | P2.5.1-B.2.1 — B.2 Independent Review Corrections |
| 基线提交 | `80b05440de677d5dafe5daf699288c2391b5066d` |
| 基线分支 | `p2-5-1-b-2-ancestor-proof` |
| 父提交 | `9c048d37096e3310d373701267db372981892211` |
| 新分支 | `p2-5-1-b-2-1-review-corrections` |
| worktree | `D:\Research\online-agent-budget-lab-p2-5-1-b-2-1-review-corrections` |
| 状态 | `READY_FOR_INDEPENDENT_REVIEW` |
| 范围 | 只修正 B.2 独立审查发现的证明边界问题，不重做 B.2，不进入 B.3 |
| 提交 SHA | 见最终 Git 记录；本报告不内嵌自身提交 SHA，避免自引用 |

B.2.1 承接 B.2 的 HOLD 审查结论。它不推翻 B.2 的三方案比较，也不改变 `R_h = 全路径私有 witness + 逐边局部关系约束` 这一关系族主线；它只补足四个证明边界：

1. 中间祖先状态必须绑定到经过认证的状态快照，而不是只由证明者提供；
2. 路径账户 ID 必须两两不同；
3. 消费节点和祖先扣减必须具有明确的整数语义与下界；
4. 旧状态满足预算不变量必须包含明确的归纳前提。

本阶段仍是设计冻结阶段：不修改 B.1 承诺编码与测试向量，不写 Groth16 电路，不实现真实 Allocation Ledger，不修改 O2/PLONK/Halo2 冻结实现，不提前引入递归 SNARK，不进入 B.3。

---

## 0. 结论摘要

- 推荐关系族由 `R_h` 收紧为 `R_h^+`：

  ```text
  R_h^+ = R_h
        + 已认证状态快照锚定
        + 路径账户 ID 两两不同
        + x > 0 / F_v >= x / L_a >= x / u64 无回绕
        + 旧状态预算不变量的归纳前提
  ```

- 中间状态认证采用 **路线 1：全局 `AllocationStateRoot` + 私有 Merkle membership witness** 作为设计主线；
- 路线 1 的状态根必须由状态服务以固定密钥签名、checkpoint 或等价机制发布，验证者校验该外部锚点；ZKP 只证明路径账户承诺属于该锚定的状态根；
- 路线 2「可信状态服务快照认证 / 逐账户签名证明」保留为退化部署方案，但不作为当前推荐：它把更多正确性责任交给状态服务签名与快照生成，且在电路内验证 Ed25519 类签名不在当前 Groth16 主线能力范围内；
- 两条路线都不能证明根所对应的账本历史一定正确，也不能证明当前状态新鲜度；它们解决的是“证明者不能自造中间祖先状态”这一具体问题；
- 路径唯一性冻结为强制关系：

  ```text
  ∀i≠j, ID(u_i) ≠ ID(u_j)
  ```

  深度递增只能表达路径位置关系，不能替代账户 ID 两两不同；
- 金额语义冻结为整数 u64 语义：`x>0`、`F_v>=x`、祖先 `L_a>=x`，所有加法和减法必须在 u64 范围内完成，不得依赖 BLS12-381 `Fr` 的模回绕；
- 旧状态正确性前提写为：Genesis 满足预算不变量，且从 Genesis 到当前快照的每一步有效状态转移都保持该不变量。仅证明一次局部转换不能推出历史账本正确；
- 最终结论是设计边界修正 `PASS`，但 B.2 整体仍为 `READY_FOR_INDEPENDENT_REVIEW`，不声称 ZK soundness、匿名性、数据库原子性、状态新鲜度或性能结论。

---

## 1. 只读门禁与修改范围

### 1.1 Git 门禁

- 基线提交存在且类型为 commit：`80b05440de677d5dafe5daf699288c2391b5066d`；
- 父提交核对为 B.1：`9c048d37096e3310d373701267db372981892211`；
- 目标分支 `p2-5-1-b-2-1-review-corrections` 创建前本地不存在；`p2-5-1-b-2-1*` 远端引用不存在；
- 目标 worktree `D:\Research\online-agent-budget-lab-p2-5-1-b-2-1-review-corrections` 创建前不存在；
- 所有现有 worktree tracked 状态干净；主仓既有未跟踪目录未触碰；
- 14 个冻结 refs 与既有远端 SHA 全部匹配；
- 从基线提交创建独立 worktree 后，`HEAD = 80b0544...`，`HEAD^ = 9c048d3...`，`git diff --check HEAD` 无输出。

### 1.2 允许修改的文件

本阶段只允许修改或新增以下四个文件：

1. 新增 `P2_5_1_B_2_1_INDEPENDENT_REVIEW_CORRECTIONS.md`；
2. 更新 `P2_5_1_B_2_ANCESTOR_PROPAGATION_PROOF_GRANULARITY.md`；
3. 最小更新 `BUDGET_ALLOCATION_AND_CONCURRENCY.md` §11 中 B.2 对应项；
4. 最小更新 `P2_5_1_A_1_BUDGET_CONSERVATION_CORRECTION.md` §11 中 B.2 对应项。

禁止修改 B.1 报告、B.1 测试向量、O2/PLONK/Halo2 冻结实现、真实账本或电路代码。

---

## 2. 问题一：中间祖先状态的认证锚点

### 2.1 问题重述

B.1 冻结了三类承诺：

```text
state_commit_i
  = Poseidon(账户自身字段、父账户绑定、A/C/D/L/Q/F/R、version、epoch、status)

edge_set_commit_i
  = Poseidon(parent_id、直接子边数组、count、edge status/version/closed_version)

allocation_state_commit_i
  = Poseidon(domain, schema, allocation_id_i, state_commit_i, edge_set_commit_i)
```

但是 B.1 的 `edge_set_commit_i` 不包含子账户的 `allocation_state_commit`。因此，仅有根账户和消费节点的公开承诺，不足以把路径中每个中间祖先的旧状态绑定到账本中已提交的真实状态。

在路径：

```text
Consumer → B → A → Root
```

中，若 `B` 的旧状态只是证明者私有 witness，证明者可以选择一个满足 `L_B >= x` 的伪造 `B` 状态，并使电路内部关系自洽。独立验证者无法从公开根承诺和消费节点承诺判断该 `B` 是否真实存在。

B.2.1 的结论是：必须增加一个外部认证锚点，并把每个路径账户的 B.1 `allocation_state_commit` 绑定到该锚点。该外部锚点不改变 B.1 编码契约。

### 2.2 路线 1：全局 `AllocationStateRoot`（推荐）

定义外层状态根：

```text
leaf_i      = H_leaf(domain_leaf, ID_i, allocation_state_commit_i, version_i)
R_state     = MerkleRoot({ leaf_i | account i in authenticated snapshot })
```

要求：

- `ID_i` 使用 B.1 的 `hash_to_fr(DOMAIN_ID, allocation_id)` 映射；
- `allocation_state_commit_i` 必须是 B.1 已冻结的派生承诺，不另起一套编码；
- `version_i` 显式进入外层 leaf，便于绑定到快照版本；即使 `state_commit_i` 已包含 version，也保留这一外层绑定以防实现层错配；
- `H_leaf` 与 Merkle combiners 使用独立域分隔标签，不与 B.1 的三个 Poseidon domain 混用；
- 全局根的实际 Merkle 参数、树深度、稀疏/稠密实现和 leaf hash gadget 属于后续实现决策，B.2.1 只冻结语义接口。

状态服务以固定公钥/固定验证配置对如下锚点签名或 checkpoint：

```text
A_snap = Checkpoint(
  snapshot_id,
  R_state,
  ledger_version,
  epoch,
  domain_separator,
  service_signature
)
```

验证者侧：

1. 用固定状态服务公钥校验 `A_snap`；
2. 根据部署策略检查 `ledger_version` / `epoch` 是否可接受；
3. 将 `A_snap` 的摘要或其中的 `R_state` 作为 Groth16 公开输入；
4. 验证者不信任证明者提供的中间祖先状态本身，只验证其属于已认证根。

电路侧最小要求：

- 对路径上每个账户 `u_i`，提供私有 Merkle membership witness；
- 验证 `leaf_i` 在 `R_state` 中，且 `leaf_i` 绑定 `ID(u_i)`、`allocation_state_commit_i^{old}` 和 `version_i`；
- 消费节点与根账户的公开 `allocation_state_commit` 必须与其 leaf 中的承诺完全一致；
- 中间祖先的旧状态不再只是自由选择的私有数据。

推荐的强化关系还绑定新状态根：

```text
R_state' = MerkleRoot({ leaf_i' | updated path accounts use new commitments, others unchanged })
```

因为 `CONSUME` 在当前 B.1 schema 下不改变 `edge_set_commit_i`，被更新账户的 leaf 只因 `state_commit_i` 改变而改变。路径账户 ID 两两不同后，同一树位置不会被重复更新；但这只排除重复叶，不足以推出 sibling witness 可直接复用。B.2.2 将复用条件收紧为：仅当 sibling 子树更新集为空时可复用；若 sibling 子树包含另一个待更新账户，必须递归重算。具体 gadget 与成本留给后续阶段，但语义上要求：

- 旧路径账户承诺属于 `R_state`；
- 新路径账户承诺属于 `R_state'`；
- 非路径 leaf 不变；
- 新根由状态服务发布并进入公开锚点，或由电路按已冻结规则计算后绑定。

这条强化路线解决的不只是“旧状态是否真实”，还包括“新中间状态是否进入新的认证状态”。

### 2.3 路线 2：可信状态服务快照认证（退化方案）

路线 2 不引入独立可验证的全局账户树，而由状态服务直接认证快照或逐账户状态：

```text
A_snap = Sign_sk_service(snapshot_id, epoch, ledger_version, digest_of_snapshot)
cert_i = Sign_sk_service(snapshot_id, ID_i, allocation_state_commit_i, version_i)
```

可有两种实现形态：

1. **快照摘要签名**：验证者校验一个快照摘要签名；证明者再提供快照明细或逐账户记录。若没有密码学成员证明，验证者无法独立确认某条记录确实属于该快照；
2. **逐账户证书签名**：每个路径账户附一份状态服务签名证书。若签名在电路外校验，必须保证证书摘要进入公开输入；若签名在电路内校验，则当前 Groth16 主线没有现成 Ed25519-in-Groth16 gadget，成本和 trusted setup 边界都需要单独研究。

路线 2 的信任假设明显更强：

- 验证者必须信任状态服务签名密钥；
- 验证者必须相信状态服务签发的快照确实来自正确账本；
- 若采用逐账户证书且没有全局承诺，验证者不能独立验证“快照完整性”，只能验证若干账户被服务签发过；
- 若把签名校验移出电路，宿主验证器必须正确执行密钥固定、签名校验和摘要绑定。

因此路线 2 可以作为部署受限时的退化方案，但不能作为当前研究中“独立验证中间祖先状态真实性”的主线。

### 2.4 两路线比较

| 维度 | 路线 1：`AllocationStateRoot` + Merkle witness | 路线 2：可信快照 / 逐账户证书 |
|---|---|---|
| ZKP 证明内容 | 路径账户承诺属于认证根；可进一步证明旧根到新根的 leaf 更新 | 路径账户承诺匹配服务签发证书或快照记录 |
| 验证者信任 | 根发布者/签名密钥正确；哈希抗碰撞；不信任 prover 的中间状态 | 状态服务签名密钥正确且快照生成正确；更强服务信任 |
| 成员完整性 | 密码学可验证，不依赖逐账户签名 | 若没有全局承诺，通常依赖服务或宿主 |
| 隐私 | 路径 witness 可私有；全局根可能成为跨请求关联标识 | 逐账户证书若公开会暴露路径；私有则需更多宿主信任 |
| 电路成本 | `O(h log N)` membership；强化根更新也为 `O(h log N)` | 电路外签名 O(1) 但信任上移；电路内签名为 `O(h)` 且需新 gadget |
| 并发 | 快照 root/version 变化后旧证明失效，服务执行 CAS | 快照版本变化后证书失效，服务执行 CAS |
| 与 B.1 关系 | 外层新增承诺，不改 B.1 编码 | 不改 B.1 编码，但认证语义依赖服务层 |
| 当前推荐 | **采用为设计主线** | 保留为退化方案，不作为主线 |

### 2.5 B.2.1 推荐

推荐采用路线 1，并附加如下信任声明：

```text
路线 1 消除的是“证明者可以任意构造中间祖先状态”的问题。
路线 1 不消除的是：
- 状态服务发布的根是否真实反映账本；
- 快照是否新鲜；
- 数据库事务是否原子提交；
- 历史状态是否由有效转换序列产生。
```

也就是说，路线 1 提供的是相对于已认证快照的成员关系证明，不是对状态服务自身的无条件信任消除。后续 B.7 的 checkpoint / 抗回滚机制可以进一步收紧根发布与新鲜度边界，但本阶段不提前冻结 B.7。

---

## 3. 问题二：路径账户 ID 两两不同

B.2 原文写的是：

```text
深度严格递增，不允许重复节点
```

以及：

```text
深度严格递增，或在 h 较小时做两两不等约束
```

这不足以作为强制关系。深度是路径位置，不是账户身份。证明者可以在不同位置放入同一账户 ID 的不同状态快照，使位置递增但身份重复。

B.2.1 冻结：

```text
P = (u_0, u_1, ..., u_h)
∀i≠j, ID(u_i) ≠ ID(u_j)
```

在电路中，原始 `allocation_id` 经 B.1 `hash_to_fr(DOMAIN_ID, value)` 映射为 Fr，因此实际约束是 ID Fr 两两不等。该约束与 Merkle root 的 key 唯一性互补：

- Merkle root 保证每个 ID 在一个快照中只有一个 leaf；
- 两两不同保证一条证明路径不会重复更新同一个 leaf；
- 若不显式约束，证明者仍可能在路径中重复引用同一 leaf，制造重复传播或覆盖更新。

朴素实现为 `O(h²)` 两两不等约束；B.4 可以在深度上限确定后选择排序、位图或其他优化实现，但不得削弱设计语义。深度递增可以继续保留为路径结构关系，但不能替代 ID 两两不同。

---

## 4. 问题三：金额正值、下界与整数语义

### 4.1 u64 语义

B.1 将账户金额编码为 `Fr::from(v)`，但明确把 64 位范围约束留给后续电路。B.2.1 将该要求纳入关系族：

```text
U = 2^64 - 1
A_i,C_i,D_i,L_i,Q_i,F_i,R_i,x ∈ [0, U]
x ∈ [1, U]              -- 协议禁止零金额消费
F_v >= x                -- 消费节点必须有足够自由余额
L_a >= x, ∀a∈{u_1..u_h} -- 每个祖先必须有足够净额 lien
```

所有比较必须是整数比较，不是域元素序比较。BLS12-381 `Fr` 的模数远大于 `2^64`，因此仅写域方程：

```text
T_0.F = S_0.F - x
```

不能推出整数意义上的非负减法。必须有范围约束和比较约束，保证：

```text
F_v'   = F_v - x >= 0
C_v'   = C_v + x <= U
D_v'   = D_v + x <= U
D_a'   = D_a + x <= U
L_a'   = L_a - x >= 0
```

不得发生整数上溢、下溢或借由 `Fr` 模数的回绕。

### 4.2 状态更新关系

消费节点 `u_0 = v`：

```text
F_v' = F_v - x
C_v' = C_v + x
D_v' = D_v + x
L_v' = L_v
A_v' = A_v, Q_v' = Q_v, R_v' = R_v
```

每个祖先 `u_i, i >= 1`：

```text
D_i' = D_i + x
L_i' = L_i - x
A_i' = A_i, C_i' = C_i, F_i' = F_i, Q_i' = Q_i, R_i' = R_i
```

所有等式同时满足整数范围和域嵌入一致性。版本推进若采用 `version + 1`，同样必须使用 checked-in-u64 语义，不得静默回绕。

### 4.3 与预算守恒的关系

消费节点侧：

```text
Δ(D+L+Q+F+R) = +x + 0 + 0 - x + 0 = 0
```

祖先侧：

```text
Δ(D+L+Q+F+R) = +x - x + 0 + 0 + 0 = 0
```

因此在整数不回绕且下界成立时，单节点守恒 `A_i = D_i + L_i + Q_i + F_i + R_i` 被保持。若缺少 `F_v>=x` 或 `L_a>=x`，域方程仍可能在 `Fr` 中成立，但整数账本已经被破坏。

---

## 5. 问题四：旧状态预算不变量的归纳前提

### 5.1 不变量定义

记账本快照为 `S`。B.2.1 使用 A.1 已冻结的单节点不变量：

```text
I_node(i): A_i = D_i + L_i + Q_i + F_i + R_i
I_tree:    所有账户满足 I_node，且
           A_root = D_root + Σ_{v∈V}(F_v + Q_v)
```

其中 `R_i` 只表示账户 i 自身向直接父账户的累计回收流出，子账户回收流入只计入父账户 `F`，不累计为父账户 `R`。

### 5.2 归纳前提

B.2.1 明确冻结如下前提：

```text
G1. Genesis 状态满足 I_tree；
G2. 从 Genesis 到当前快照的每一步有效状态转移都保持 I_tree；
G3. 当前路径账户状态来自该有效历史，并绑定到认证快照 R_state；
G4. 关系只在该历史成立的前提下证明本次 CONSUME 的局部正确性。
```

### 5.3 归纳保持

A.1 §5 的状态转移表给出各操作：

- `ROOT_INIT` 建立满足 `I_tree` 的 Genesis；
- `RESERVE` / `COMMIT` / `CANCEL_PENDING` / `FREEZE` / `EXPIRE` / `REVOKE` / `CLOSE_RECLAIM` 在设计层保持 `I_tree`；
- `CONSUME(v,x)` 在 `F_v>=x`、祖先 `L_a>=x`、u64 无回绕和新旧承诺正确时保持 `I_tree`。

由 G1 和 G2 归纳得到当前旧状态满足 `I_tree`。B.2 的局部转换证明只证明从这样的旧状态到新状态的一步保持，不单独证明整个账本历史。

### 5.4 边界声明

必须明确：

- 全局状态根或可信快照只能证明状态“被认证”，不能证明其满足 budget invariant；
- 若旧状态来自无效历史但被状态服务错误签名，局部关系仍可能通过；
- 因此，历史正确性仍是状态服务与后续审计机制的责任；
- B.2.1 不声称已经实现历史审计、checkpoint、抗回滚或形式化归纳证明；
- 该归纳前提是后续电路/账本实现必须满足的规范条件，不是本阶段已运行验证的结论。

---

## 6. 收紧后的关系接口 `R_h^+`

```text
Relation:  R_h^+

Public:
  κ                                      -- PropagationAnchor，精确字段由 B.5 冻结
  authenticated_state_anchor A_snap       -- 含 R_state / ledger_version / epoch / signature
  R_state                                -- 旧全局 AllocationStateRoot
  R_state'                               -- 新全局 AllocationStateRoot（强化路线）
  old/new consumer allocation_state_commit
  old/new root allocation_state_commit
  depth domain (h_max / padding, from B.4)

Private witness:
  path IDs and ID Fr values u_0..u_h
  old/new states S_i / T_i for all u_i
  old/new allocation_state_commit_i for all u_i
  parent/child edges and full child edge arrays
  x and exact depth h
  Merkle membership/update witnesses for all u_i

Constraints:
  C1  snapshot anchor is accepted by verifier's fixed authority policy
  C2  every old leaf_i is a member of R_state
  C3  every new leaf_i is a member of R_state' (strengthened route)
  C4  consumer/root public commitments match their leaf commitments
  C5  edge relation is consistent with B.1 edge_set_commit
  C6  ∀i≠j, ID(u_i) ≠ ID(u_j)
  C7  all path nodes use the same κ and x
  C8  x>0, F_v>=x, L_a>=x, u64 range, no overflow/underflow/wrap
  C9  old/new states satisfy §2.1 local update equations
  C10 B.1 state_commit / allocation_state_commit recomputation matches
  C11 old state satisfies I_tree under §5 induction premise
  C12 state service still owns CAS, atomic transaction, freshness and event append
```

C11 是关系输入前提，不声称电路已经在 B.2.1 中证明完整历史。后续实现若选择把部分历史检查放入电路或审计层，必须另立阶段。

---

## 7. B.2 报告的最小同步

本阶段对 B.2 主报告做以下定点修改，不重做原有三方案比较和 S1–S10：

1. §0 增加 B.2.1 修正摘要，说明认证锚点与整数语义；
2. §2.1 增加 `x>0`、`F_v>=x`、u64 范围和无回绕要求；
3. §2.2 将路径账户 ID 两两不同写成强制关系；
4. §2.4 将认证快照锚点加入推荐公开视图；
5. §4.2 将唯一性表述改为 ID 两两不同；
6. §5 增加状态根发布者与验证者责任边界；
7. §8 更新未解决问题：关系语义已修正，精确 Merkle/gadget/h_max 仍待后续；
8. 新增 §10 指向 B.2.1 报告与 `R_h^+`；
9. 两处 A 阶段 §11 待办从仅 `B.2_GRANULARITY_FROZEN` 更新为包含 `B.2.1_ANCHOR_AND_INTEGER_BOUNDARY_CORRECTED`。

---

## 8. 设计级验证场景（保留 S1–S10）

B.2 原有 S1–S10 全部保留。B.2.1 增加如下针对性负例语义：

| 场景 | 攻击/错误 | 期望拒绝点 |
|---|---|---|
| C1 | 证明者构造一个不在认证快照中的中间祖先 `B` 状态 | `R_state` membership 失败 |
| C2 | 证明者提交 `A → B → A → Root` | ID 两两不等约束失败 |
| C3 | 证明者提交 `x=0` | `x>0` 失败 |
| C4 | 证明者提交 `F_v<x` 或某祖先 `L_a<x` | 整数下界比较失败 |
| C5 | `C_v+x`、`D_v+x` 或 `D_a+x` 超过 `2^64-1` | u64 上界检查失败 |
| C6 | 试图用 `Fr` 模回绕表达负余额 | 范围约束拒绝，域方程不能单独通过 |
| C7 | 旧状态不满足 `I_tree` 但局部等式自洽 | 不满足归纳前提，状态服务/后续审计不得接受 |
| C8 | 使用过期快照 root | 验证者锚点策略或状态服务 CAS 拒绝 |

这些是设计级验收语义。本阶段没有实现电路，因此不声称已有可运行测试通过。

---

## 9. 未解决问题与边界

1. B.2.2 已冻结 key-indexed SMT 的 leaf hash、节点 combiner、域分隔标签和 255 位树深度语义；真实树实现、gadget 与运行测试仍未实现；
2. `h_max` / padding 与 `m` 上界仍属于 B.4；
3. `PropagationAnchor` 精确字段、Receipt/Journal 绑定仍属于 B.5；
4. 状态服务签名密钥管理、轮换、checkpoint 与抗回滚仍属于 B.7；
5. 电路内签名验证不在本阶段，路线 2 的 Ed25519-in-Groth16 成本未被证明；
6. B.1 的 `edge_set_commit` 仍不承诺边级剩余额，本阶段未改变；
7. 不声称 ZK soundness、零知识、匿名性、状态新鲜度、数据库原子性或性能优势；
8. 不声称已经实现真实 Allocation Ledger、Groth16 gadget 或完整历史审计。

---

## 10. 最终状态

```text
P2_5_1_B_2_1 = READY_FOR_INDEPENDENT_REVIEW
```

本阶段完成后停止，等待独立审查；不进入 B.3，不修改 Groth16 主线，不引入递归 SNARK。

---

## 11. B.2.2 边界收紧索引

`P2_5_1_B_2_2_AUTHENTICATED_STATE_ROOT_UPDATE.md` 不推翻本报告的 `R_h^+`，只收紧两个后续边界：

1. B.2.1 中“ID 两两不同后不重复更新同一树位置”继续成立；但 sibling witness 不再无条件复用，只有更新集为空的子树可沿用旧哈希；
2. 中间祖先状态认证从“属于 `R_state`/`R_state'` 的语义要求”细化为 key-indexed SMT 与 `BatchUpdateRoot(R_state, Updates)` 的确定性关系，并增加 `update_commit`、签名锚点和公开输入的绑定规则；
3. B.2.2.1 修正空子树递归深度标签与 `CANON-B22-V1` 锚点编码，并把 `Set(Updates)=Set(PathAccounts)` 标为 B.3 强制电路约束；未改变本报告的 `R_h^+`、ID 两两不同、整数语义或归纳前提。

本报告的 C1–C8、路线比较和整数/归纳前提全部保留。
