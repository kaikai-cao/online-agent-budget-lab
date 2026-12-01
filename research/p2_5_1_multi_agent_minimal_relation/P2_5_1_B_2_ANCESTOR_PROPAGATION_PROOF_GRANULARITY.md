# P2_5_1_B_2_ANCESTOR_PROPAGATION_PROOF_GRANULARITY

| 项 | 内容 |
|---|---|
| 阶段 | P2.5.1-B.2 — D/L Ancestor Propagation Proof Granularity |
| 基线提交 | `9c048d37096e3310d373701267db372981892211` |
| 基线分支 | `p2-5-1-b-1-state-commit-contract` |
| 前置状态 | 按任务包，B.1 已通过独立审查；本阶段只读核验 Git 与冻结 refs |
| 新分支 | `p2-5-1-b-2-ancestor-proof` |
| worktree | `D:\Research\online-agent-budget-lab-p2-5-1-b-2-ancestor-proof` |
| 状态 | `B.2.2_STATE_ROOT_UPDATE_BOUNDARY_CORRECTED / READY_FOR_INDEPENDENT_REVIEW` |
| 范围 | 设计冻结：比较并确定 `D/L` 祖先传播的可证明粒度 |
| 提交 SHA | 见最终 Git 记录；本报告不内嵌自身提交 SHA，避免自引用 |

B.2 承接 B.1 已冻结的 `state_commit` / `allocation_state_commit`，不修改承诺编码或测试向量，不实现真实 Allocation Ledger，不写 Groth16 电路。它回答一个设计问题：当 `CONSUME(v,x)` 发生时，如何用可验证关系约束从消费节点到根节点的 `D/L` 传播，同时不把完整账户树作为公开输入。

必须保留的责任边界：ZKP 证明相对于旧承诺的状态转换关系；当前账本状态、唯一消费记录、版本 CAS、事务原子性和事件持久化仍由状态服务负责。

---

## 0. 结论摘要

- 在同一预算关系和隐私目标下比较了全路径证明、逐边增量证明与混合/聚合证明；
- 推荐采用 **方案 A 的主关系形态**：`全路径私有 witness + 逐边局部关系约束`；完整路径不作为公开输入；
- 方案 B 保留为深度较大时的可改进路线，但必须引入跨证明的 `PropagationToken` 接口，并由状态服务强制唯一传播，不能只靠局部电路；
- 方案 C 不作为当前主线：本仓库 Groth16 主线没有递归/聚合基础设施，且 B.4 深度上限尚未确定，无法证明引入递归的工程收益；
- 推荐关系族写成 `R_h`，经 B.2.1 收紧为 `R_h^+`；`h` 为祖先数量，不给 `h` 固定常数；B.4 之后才能冻结 `h_max` / padding 策略；
- 独立审查后由 B.2.1 补足认证锚点与整数语义：中间祖先状态必须绑定到经认证的状态快照，路径账户 ID 必须两两不同，`x>0`、`F_v>=x`、祖先 `L_a>=x` 与 u64 无回绕成为关系前提；
- 推荐路线为全局 `AllocationStateRoot` + 私有 Merkle membership witness，状态根由状态服务签名/checkpoint；可信快照逐账户认证保留为退化方案；
- B.2.2 进一步冻结键索引 SMT 唯一键语义与 `R_state' = BatchUpdateRoot(R_state, Updates)`：不同账户 ID 虽两两不同，仍可能共享祖先/兄弟子树，因此 sibling 只能在更新集为空时复用，含更新的共享子树必须重算；详见 `P2_5_1_B_2_2_AUTHENTICATED_STATE_ROOT_UPDATE.md`；
- 本阶段不声称数据库已原子更新、不证明当前状态新鲜度、不声称 ZK soundness 或隐私强度结论。

---

## 1. 只读基线与不变边界

### 1.1 Git 与 B.1 前置

- 基线提交：`9c048d37096e3310d373701267db372981892211`，父提交 `8dec1598ccbbad2220453d826c615a0994a199bc`；
- B.1 分支本地与远端均为基线 SHA；
- 目标分支与 worktree 创建前均不存在；
- 既有 worktree tracked dirty 数为 0；
- 主仓 tracked clean，204 个既有未跟踪文件未触碰；
- 冻结 refs 全部 MATCH。仓库外脚本 `D:\Research\_b2_gate.py` 输出 `ALL_GATE_CHECKS_PASS=YES`。

### 1.2 B.1 契约事实

B.1 已冻结：

- `state_commit_i` 绑定账户 ID、父账户绑定、`A/C/D/L/Q/F/R`、`version`、`epoch`、`status`；
- `edge_set_commit_i` 绑定父账户的直接子 edge 集合，数组按 `edge_id` UTF-8 字节升序，长度 `count` 入承诺；
- `allocation_state_commit_i = Poseidon(domain, schema, allocation_id, state_commit_i, edge_set_commit_i)`；
- 域为 BLS12-381 `Fr`，复用 Arkworks 0.5 Poseidon 参数与测试向量。

B.2 不修改上述任何字段、顺序、编码和向量。由于 B.1 的边集合字段没有“已消费剩余额”，本阶段不声称 `CONSUME` 会改变 `edge_set_commit_i`；若后续要求提交边级剩余额，必须先经版本化 schema 升级，不得在本阶段暗中添加。

### 1.3 A 阶段更新规则

令消费节点为 `v`，祖先链为 `a_1 = parent(v), ..., a_h = root`。`CONSUME(v,x)` 不得修改以下规则：

```text
消费节点 v:
  F_v' = F_v - x
  C_v' = C_v + x
  D_v' = D_v + x
  L_v' = L_v
  A_v, Q_v, R_v 不变

每个祖先 a:
  D_a' = D_a + x
  L_a' = L_a - x
  A_a, C_a, F_a, Q_a, R_a 不变
  要求 L_a >= x
```

每个成功更新的账户版本推进并生成新的 B.1 `state_commit`。`CONSUME` 的祖先传播必须在同一事务完成；禁止只更新消费节点。

---

## 2. 统一关系与证明接口

### 2.1 符号

```text
P = (u_0, u_1, ..., u_h)
u_0 = v, u_h = root
h = 祖先数量；u_1..u_h 为祖先
S_i = 节点 u_i 的旧状态
T_i = 节点 u_i 的新状态
C_i = B.1 state_commit(S_i)
C_i' = B.1 state_commit(T_i)
E_i = B.1 edge_set_commit(parent = u_i)
κ   = PropagationAnchor（见 §2.3）
```

对 `u_0`：

```text
T_0.F = S_0.F - x
T_0.C = S_0.C + x
T_0.D = S_0.D + x
T_0.L = S_0.L
T_0.A = S_0.A, T_0.Q = S_0.Q, T_0.R = S_0.R
```

对 `i >= 1`：

```text
T_i.D = S_i.D + x
T_i.L = S_i.L - x
T_i.A = S_i.A, T_i.C = S_i.C, T_i.F = S_i.F
T_i.Q = S_i.Q, T_i.R = S_i.R
S_i.L >= x
```

守恒成立的原因：消费节点 `D+x, F-x`，祖先 `D+x, L-x`，因此每个受影响节点仍满足 `A = D + L + Q + F + R`。B.2.1 明确把整数语义写入关系前提：`x>0`、`F_v>=x`、每个祖先 `L_a>=x`，所有金额与余额为 u64，`C_v+x`、`D_v+x`、`D_a+x` 不得上溢，`F_v-x`、`L_a-x` 不得下溢，不得借助 BLS12-381 `Fr` 的模回绕表达负余额。具体 range/comparison gadget 仍属于后续电路实现。

### 2.2 路径关系

对每个相邻节点 `(u_i, u_{i+1})`：

1. `u_{i+1}` 是 `u_i` 的直接父账户；
2. 边 `(u_{i+1}, u_i)` 属于 `E_{i+1}`；
3. 所有节点使用同一个 `x`；
4. 强制满足 `∀i≠j, ID(u_i)≠ID(u_j)`；深度递增只能表达路径位置，不能替代账户 ID 两两不同；
5. `u_h` 的父账户为空或与可信 root 锚点一致。

由于 B.1 的 `edge_set_commit` 是排序后整数组的 Poseidon，不是 Merkle 承诺，电路要证明 membership 必须把父账户的完整子边数组作为私有 witness 并重算 `E_{i+1}`。这不会被公开，但会影响约束规模。

### 2.3 PropagationAnchor 接口

B.5 将冻结 `operation_id` / `consumption_id` / Receipt / Journal 的精确字段绑定。B.2 只定义必要接口，不冻结其哈希格式：

```text
κ = PropagationAnchor(
      consumption_id,
      operation_id 或其现有绑定摘要,
      x,
      consumer identity/state binding,
      consumer old state_commit,
      consumer new state_commit
    )
```

必须满足：

- 同一笔消费的所有传播证明必须携带相同 `κ`；
- 不同消费不能复用同一 `κ`；
- `κ` 必须绑定 `x` 和消费节点，否则同一增量可被跨消费拼接；
- 精确字段与编码留给 B.5。

### 2.4 推荐公开视图（非 B.5 最终集合）

B.2 推荐的**最小公开视图**：

```text
κ
已认证状态快照锚点 A_snap（含 R_state / ledger_version / epoch / 签名或 checkpoint）
R_state 与强化路线中的 R_state'
旧/新消费节点 allocation_state_commit（或其承诺摘要）
旧/新根账户 allocation_state_commit（或其承诺摘要）
深度域参数 h_max / padding 域（最终由 B.4 决定）
```

中间祖先状态必须通过私有 Merkle membership witness 绑定到 `A_snap` 中的 `R_state`，不能再由证明者自由提供而无需外部锚定；强化路线还绑定到更新后的 `R_state'`。完整路径、账户 ID、父账户 ID、子边数组、逐节点旧/新余额、Merkle witness 和精确深度都应作为私有 witness。若后续因审计必须公开其中任何字段，必须单独说明必要性与隐私代价；本阶段的推荐是不公开。

最终公开输入集合仍由 B.3 / B.5 决策，本阶段不冻结。

---

## 3. 三种方案比较

### 3.1 方案 A：全路径证明

**机制**

一个证明覆盖 `u_0 → ... → u_h`：

- witness 包含完整路径节点、旧/新状态、子边数组、边关系、深度与 `x`；
- 对消费节点和每个祖先执行 §2.1 的局部更新约束；
- 对每条相邻边执行 §2.2 的路径与 `edge_set_commit` 一致性检查；
- 所有节点共享同一 `κ` 与同一 `x`。

**完整性保障**

- 路径连续：相邻节点的 parent_id / child_id 与边集合一致；
- 无跳过：若跳过中间祖先，边 membership 与深度递推必然失败；
- 无重复：强制 `∀i≠j, ID(u_i)≠ID(u_j)`；深度递增仅是辅助结构关系，两两不等是强制关系；
- 到根：最后节点父账户为空或其状态锚点等于公开 root 锚点。

**全路径私有 witness ≠ 公开完整路径**

验证者只看到必要的承诺摘要与 `κ`，看不到账户 ID、边 ID、路径节点或余额明细。公开的是“某个满足约束的路径存在”，不是路径本身。

### 3.2 方案 B：逐边增量证明

**机制**

每条父子边一个局部证明，证明：

```text
child consumption delta / upstream token
        ↓
parent D += x, L -= x
        ↓
output token for next edge
```

为避免只证明“父账户可以减 x”，每条局部证明必须绑定：

1. 同一 `κ`；
2. 同一 `x`；
3. 输入 token 中的 child 状态与当前 proof 的 child 侧一致；
4. 当前 parent 的旧/新 B.1 承诺；
5. 输出 token 绑定当前 parent 与 child 的关系。

定义抽象接口：

```text
τ_i = PropagationToken(
        κ, x,
        child_id_commit, parent_id_commit,
        child_old_commit, child_new_commit,
        parent_old_commit, parent_new_commit,
        depth_i
      )
```

下一个证明必须消费 `τ_i` 并输出 `τ_{i+1}`；首 token 绑定消费节点，末 token 绑定根账户。

**必须解决的风险**

- 同一消费生成两条不同路径：电路只能证明 token 链内部一致，不能全局排除分叉；状态服务必须以 `κ` 为键强制唯一传播；
- 跨路径拼接：token 必须绑定父子 ID 承诺与 `κ`，否则一条链的尾部可接到另一条链；
- 重复传播：状态服务必须对每个 `(κ, ancestor_id)` 或等价 propagation claim 做唯一约束；
- 遗漏传播：末 token 必须绑定到公开根承诺，否则链条可提前停止。

### 3.3 方案 C：混合 / 聚合证明

分两类：

1. **非递归批量混合**：一个 Groth16 电路内逐条验证局部转换，实质是方案 A 的模块化书写；
2. **递归或聚合混合**：h 个边证明聚合成一个外层证明，最终只验证聚合结果。

评估：

- 第一类不减少 prover 总约束，只改善代码组织；
- 第二类可把 verifier 成本从 `O(h)` 降到近似 `O(1)`，但需要递归/聚合基础设施、额外 trusted setup 或聚合器信任边界；
- 当前 Groth16/Arkworks 主线没有这样的现成层，B.4 也尚未冻结深度上限；
- 在没有 h 的实际边界和真实成本数据前，不能声称递归收益覆盖工程成本。

### 3.4 统一比较矩阵

令 `h` 为祖先数量，`m` 为单账户直接子边数量上界（仅作符号分析，B.2 不冻结该上界）。

| 维度 | A 全路径 | B 逐边增量 | C 混合/聚合 |
|---|---|---|---|
| 证明数量 | 1 | `h` | `h + 1`（若聚合） |
| prover 约束 | `O(h·m + h²)` membership + distinctness | `O(h·m)`，分散在 h 个证明 | `O(h·m)` + 聚合开销 |
| verifier 成本 | 1 次 | `O(h)` 次 | 近似 1 次，但需聚合层 |
| 公开输入 | 可做到 `O(1)` 摘要 | 未聚合时 `O(h)` token/承诺 | 聚合后 `O(1)`，但信任面扩大 |
| 路径隐私 | 强：路径私有 witness | 较弱：每段证明存在即暴露结构 | 取决于聚合层公开内容 |
| 完整性 | 单证明直接约束 | 需 token 链 + 状态服务唯一性 | 继承 B，再加聚合器边界 |
| 并发冲突 | 旧快照失效需重证 | 冲突边及下游 token 失效需重证 | 同 B，且聚合需重做 |
| 实现复杂度 | 中；深度绑定需 B.4 | 高；链拼接/去重复杂 | 最高；新基础设施 |
| 当前主线适配 | 适配 Groth16 | 适配但要管理 h 证明 | 不适配，需新决策 |

---

## 4. 必须回答的技术问题

### 4.1 正确性

所有祖先的 `D/L` 更新由 §2.1 的等式约束；每个账户新旧状态必须用 B.1 编码重算承诺。预算守恒的旧状态前提是 Genesis 满足 `I_tree`、从 Genesis 到当前快照的每一步有效状态转移都保持 `I_tree`；局部等式只证明一步保持不变量，不能推出历史账本正确。电路不需要证明数据库当前值。

### 4.2 完整性

方案 A 用边 membership、深度递推、认证快照中的 root 锚点与 ID 两两不等保证路径连续、无跳过、无重复。中间祖先必须属于认证 root，不能由证明者自由构造。方案 B 用 token 链保证局部连续，但“没有分叉/重复”必须由状态服务唯一性约束和 ID 两两不等共同兜底。方案 C 继承 B 的问题。

### 4.3 唯一性

B.2 只规定 `PropagationAnchor` 接口：必须绑定消费 ID、操作绑定摘要、`x`、消费节点与消费节点新旧承诺。精确字段留给 B.5。任何方案都不得把“同一个 x”当成唯一性来源。

### 4.4 隐私

方案 A 的完整路径、账户 ID、边 ID、余额均为私有 witness；验证者看到承诺摘要与 `κ`。方案 B 若每条边证明均提交验证，会暴露证明数量与结构，除非聚合。方案 C 可隐藏结构，但引入聚合信任边界。路径深度若作为公开精确值，会泄露授权树深度；推荐用 B.4 后的 `h_max` / padding 域隐藏精确深度。

### 4.5 并发

两个后代同时消费时，共享祖先的旧版本相同。Q1 先提交后，Q2 的旧承诺/版本变旧：

- 方案 A：Q2 的全路径证明基于旧 root/ancestor 承诺，必须在刷新状态后重新生成；
- 方案 B：Q2 在共享祖先处的局部证明及下游 token 全部失效，必须重证；
- 状态服务始终负责 CAS、冲突检测与回滚。

证明不能接受过期状态作为“当前状态”；它只能证明相对于某个旧承诺的转换关系。

### 4.6 失败语义

任一祖先 `L_a < x` 或 CAS 失败：

- 电路层：方案 A 在对应节点失败；方案 B 在对应边证明失败；
- 状态服务层：SQL `AND L >= amount` 与版本 CAS 失败，整个事务回滚；
- 不允许部分传播。ZKP 证明约束正确不等于数据库已原子更新。

### 4.7 复杂度

符号结论见 §3.4。要特别注意：B.1 的 `edge_set_commit` 是扁平数组哈希，边 membership 不是常数证明，而是重算该父账户子边数组，因此方案 A 的边绑定成本是 `O(h·m)`；重复节点检测朴素实现是 `O(h²)`。B.4 未冻结 `m` 与 `h_max`，本阶段不得给出固定常数。

### 4.8 可扩展性

使用关系族 `R_h` 而不是固定深度电路。真正的 Groth16 实现必须在 B.4 之后选择 `h_max` 与 padding 策略。若深度无界，三种方案都不能直接落入固定 VK 的 Groth16 主线，必须显式拒绝“无界深度 + 单 VK”的假设。

---

## 5. ZKP 与状态服务责任边界

| ZKP 证明 | 状态服务 / 验证者 |
|---|---|
| 相对于已认证快照的局部状态转换正确 | 读取当前账本状态 |
| 路径账户承诺属于 `R_state` / `R_state'` | 发布并签名/checkpoint 状态根 |
| 同一笔消费的传播关系一致 | 校验唯一消费记录 |
| 路径关系、父子承诺与 ID 两两不等 | 检查当前版本及 CAS |
| 新旧承诺满足规定更新关系 | 原子更新所有祖先账户 |
| 整数下界、u64 范围与无回绕 | 事务提交、事件持久化、失败回滚 |
| 证明没有违反电路约束 | 验证固定签名策略、epoch/version 新鲜度与快照授权 |

不得把“证明所有祖先的更新关系正确”写成“证明数据库已经原子更新”。

---

## 6. S1–S10 场景分析

下表中的“隐私差异”以推荐最小公开视图为基准。

| 场景 | 方案 A 证明输入 / 输出 | 方案 B / C 差异 | 失败条件 | 隐私泄露差异 |
|---|---|---|---|---|
| S1 一层子账户消费 | witness `[v,p]`、旧/新状态、边集合、`κ,x`；输出 root 新旧承诺 | B 为 1 个边证明；C 无聚合收益 | `F_v<x`、`L_p<x`、边不匹配、版本 stale | A 只暴露摘要；精确 h=1 若公开会泄露浅层结构 |
| S2 三层委托链 | witness 4 节点、3 条边；3 个祖先均 `D+=x,L-=x` | B 需 3 个 token 链接；C 可聚合但需新层 | 任一祖先 `L<x`、任一边 membership 失败、token 断裂 | A 路径隐藏；B 暴露 3 段证明存在性 |
| S3 两兄弟同时消费 | 两个独立全路径证明，共享父账户；状态服务串行 CAS，第二证明需按刷新后的旧承诺重证 | B 在共享父账户处冲突，第二证明及其下游 token 失效 | 同版本 CAS 只能一个成功；`L_parent < x1+x2` 时第二次失败 | 冲突日志可能暴露共享父账户；证明本身不公开路径 |
| S4 不同深度两路径共享根 | 两个证明都绑定 root 旧/新承诺；root CAS 串行化 | B 两条 token 链都终止于 root；后到链需重证 | root 版本 stale；`L_root` 不足 | root 承诺公开但账户 ID 隐藏；不同 h 若公开会泄露深度差 |
| S5 中间祖先版本过期 | 旧快照生成的证明无法匹配公开 root/ancestor 承诺；状态服务 CAS 拒绝 | B 的过期边证明及下游 token 均失效 | `expected_version` 不等于当前版本 | 不因重试公开路径；错误码可能泄露冲突发生 |
| S6 跳过中间祖先 | 相邻边 membership 失败；深度递推断裂 | B 的 token 中 child 不等于上一段 parent，链断裂 | 父账户不等于当前边的 parent | A 不公开尝试跳过的节点 |
| S7 同一消费增量重复传播 | 第二个同 `κ` 证明被状态服务唯一性拒绝；电路无法知道已提交历史 | B 可生成第二 token 链，仍由状态服务拒绝 | `κ` 或 `consumption_id` 重复；同一 ancestor claim 重复 | 重复请求日志由服务掌握，不进入证明公开输入 |
| S8 某祖先 `L<x` | 该节点 `L-x` 下界约束失败 | B 在对应边证明失败 | `L_a<x`；SQL `AND L>=amount` 失败 | 失败不公开具体节点，除非服务错误日志外泄 |
| S9 消费账户冻结或祖先状态不允许 | 消费账户 `status != ACTIVE` 时证明失败；祖先 status 策略见 §8 未决项 | B 首 token 绑定消费账户，失败同样在首段 | `status != ACTIVE`；若祖先状态策略冻结则相应节点失败 | 不公开账户 ID |
| S10 消费证明拼接到另一路径 | `κ` 绑定消费节点，边 membership 与 root 锚点同时改变，拼接失败 | token 绑定父子 ID 承诺与 `κ`，换路径导致 token 不匹配 | 边集合不一致、token child/parent 不匹配 | A 不公开原路径；B 若提交多段证明会暴露拼接结构 |

### 6.1 S3–S5 的重点结论

S3 和 S4 说明：并发冲突成本主要落在状态服务，不因选择增量证明而消失。增量证明只是把冲突定位到某条边，却增加了 token 重签与链重组的复杂度。

S5 说明：任何方案都不能用旧承诺证明当前状态。证明的新鲜度由状态服务读取当前版本并执行 CAS 保证；ZKP 只处理快照上的关系。

---

## 7. 推荐方案与理由

### 7.1 推荐

采用：

```text
R_h = 全路径私有 witness + 逐边局部关系约束
```

具体为：

1. 一个证明覆盖消费节点到根的完整路径；
2. 路径节点、边数组、深度与余额均为私有 witness；
3. 每个节点执行 B.1 承诺重算与 §2.1 更新关系；
4. 每条边执行 parent/child 与 `edge_set_commit` 一致性；
5. 所有节点共享 `κ` 与 `x`；
6. 状态服务以 `κ` 为键强制唯一消费传播，并在单事务内 CAS 更新所有账户。

### 7.2 选择理由

- 与“隐藏完整委托路径、只证明必要授权关系”的既有隐私目标一致；
- 单证明直接看到完整链，完整性、无跳过、无拼接比增量 token 链简单；
- 不需要新增递归/聚合基础设施，不改变当前 Groth16/Arkworks 主线；
- 状态服务并发冲突语义与方案 B 基本相同，但无需管理 h 个证明和 token 链；
- 深度成本线性，可由 B.4 的 `h_max` / padding 明确界定。

### 7.3 不采用方案的具体代价

- **不采用纯增量作为当前主线**：换来局部证明，但必须新增 token 链、全局唯一传播声明、去重、防拼接和多证明验证；在 S3–S5 中这些复杂度并未消失；
- **不采用递归/混合作为当前主线**：当前主线没有可用递归层，B.4 深度上限未定，无法证明 verifier 收益覆盖新增 trusted setup、聚合器信任与审计成本；
- **保留增量与混合的改进空间**：若 B.4 得出较大且固定的深度上界，或后续引入经过审查的聚合层，可重新评估；本阶段不因实现复杂而否定其路线。

---

## 8. 未解决问题与后续接口

1. `h_max` / padding 策略与 `m` 上界属于 B.4，本阶段不冻结；
2. `PropagationAnchor` 的精确字段、哈希与 Receipt/Journal 绑定属于 B.5；
3. `Q/R` 是否独立公开承诺属于 B.3；
4. 祖先账户的 `status` 是否必须参与传播允许条件尚未冻结。A 阶段 SQL 只要求祖先 `L>=x` 并做版本 CAS；若后续要求祖先必须 `ACTIVE`，需作为显式策略变更处理，本阶段不擅自修改；
5. B.1 的 `edge_set_commit` 不提交边级剩余额；若 `CONSUME` 必须改变边承诺，需要 B.4/B.5 先做 schema 版本升级；
6. `x>0`、`F_v>=x`、`L_a>=x`、u64 范围与无回绕已由 B.2.1 写成关系前提；具体 range/comparison gadget 与 `R_h^+` 的 Groth16 实现不在本阶段；
7. 中间祖先状态的认证锚点由 B.2.1 推荐、B.2.2 冻结为 key-indexed SMT：叶哈希、节点哈希、255 位键路径、空叶、CLOSED tombstone 与 `BatchUpdateRoot` 已形成设计规范；签名密钥管理、checkpoint 与抗回滚仍属于 B.7；
8. 本阶段不声称 soundness、ZK、匿名性或性能结论。

### 8.1 后续实现接口

```text
Relation family: R_h^+
Public view:     κ, authenticated state anchor (R_state / R_state'),
                 old/new consumer allocation_state_commit,
                 old/new root allocation_state_commit,
                 depth domain (h_max / padding, from B.4)
Private witness: path nodes and IDs, parent/child edges, full edge arrays,
                 old/new states, old/new per-node commitments,
                 Merkle membership/update witnesses, x, exact depth
State service:   consume record unique(κ), propagation claim unique(κ),
                 CAS all nodes by expected versions, L>=x,
                 atomic transaction and event append
```

---

## 9. 验证级别与边界

本阶段包含：

- 只读 Git 与 B.1 契约审计；
- 三方案机制比较；
- 统一数学关系与证明接口定义；
- S1–S10 场景分析；
- 推荐方案与未解决问题。

本阶段不包含：

- Groth16 电路实现；
- 真实 Allocation Ledger 或数据库事务实现；
- B.3–B.7 独立议题的实现或冻结；
- 递归 SNARK / Nova / 新证明系统；
- 性能 benchmark 或形式化安全证明。

最终状态：

```text
P2_5_1_B_2 = READY_FOR_INDEPENDENT_REVIEW
```

---

## 10. B.2.1 修正索引

独立审查发现的四个边界问题已由 `P2_5_1_B_2_1_INDEPENDENT_REVIEW_CORRECTIONS.md` 修正：

1. 中间祖先状态绑定到已认证状态快照，推荐路线为全局 `AllocationStateRoot` + 私有 Merkle membership witness，状态根由状态服务签名/checkpoint；可信快照逐账户认证保留为退化方案；
2. 路径账户 ID 两两不同 `∀i≠j, ID(u_i)≠ID(u_j)` 成为强制关系；
3. `x>0`、`F_v>=x`、祖先 `L_a>=x`、u64 范围与无整数/域回绕成为关系前提；
4. 旧状态预算不变量的归纳前提明确为：Genesis 满足 `I_tree`，后续每一步有效状态转移保持 `I_tree`，当前路径状态来自该历史并绑定到认证快照。

原有三方案比较与 S1–S10 场景全部保留；本阶段没有实现电路、账本、CAS、签名验证或全局状态树。

---

## 11. B.2.2 修正索引

`P2_5_1_B_2_2_AUTHENTICATED_STATE_ROOT_UPDATE.md` 在不推翻 `R_h^+` 的前提下进一步冻结：

1. 255 位 key-indexed SMT：路径由账户 ID Fr 唯一决定，leaf 绑定完整 key、`allocation_state_commit` 与版本；
2. `R_state' = BatchUpdateRoot(R_state, Updates)` 的递归算法：sibling 仅在其子树更新集为空时可复用，含更新的共享子树必须自底向上重算；
3. `Updates` 必须恰好等于 `CONSUME(v,x)` 的路径账户集合，路径外账户不得在本证明中变化；
4. `update_commit`、锚点摘要、`ledger_version`、`epoch` 与 Groth16 公开输入的宿主绑定规则；
5. B.2.2.1 修正空子树递归深度标签，并冻结 `CANON-B22-V1` 锚点字节编码、pure Ed25519 over SHA-256 签名算法；`Set(Updates)=Set(PathAccounts)` 明确列为 B.3 强制电路约束，`update_commit` 公开性待 B.3 隐私分析。

B.2 的三方案比较、S1–S10 与 B.2.1 的 C1–C8 全部保留；B.2.2/B.2.2.1 没有实现电路、状态树、账本或签名验证。
