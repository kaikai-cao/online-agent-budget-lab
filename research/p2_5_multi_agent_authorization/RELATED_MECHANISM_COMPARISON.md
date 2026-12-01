# P2.5.0 — RELATED MECHANISM COMPARISON

## 0. 比较原则

本文件比较三类可能机制，不因某类机制已有相关工作而直接排除。每类机制都从“能解决什么、不能解决什么、隐私泄露面、成本来源、与现有 O2/Journal/Receipt 的衔接、Groth16/Arkworks 适配性”六个维度分析。

结论只针对研究设计，不声称某机制已被实现、已具备形式化安全或已有性能优势。

---

## 1. 机制 A：基于授权链的证明与验证

### 1.1 基本思想

把委托关系表示为有向链或 DAG：

```text
S --e1--> A --e2--> B --e3--> C
```

每条边携带：

```text
(parent_commit, child_commit, scope_commit, depth, expiry, nonce, signature_or_attestation)
```

证明者证明存在一条从 root authorization 到执行 Agent 的有效路径，且路径上每条边满足非扩张、深度和有效期约束。

### 1.2 能解决的问题

- Delegation Non-Amplification：逐边约束 `Scope_child ⊆ Scope_parent`；
- 委托深度：`path_depth_child = path_depth_parent + 1`、`remaining_delegation_depth_child = remaining_delegation_depth_parent - 1`，且 `path_depth_child ≤ max_depth`；
- 预算分配：可约束 `sum(child_allocations) <= parent_remaining_budget`，防止委托树分配超额；
- 委托来源：路径末端绑定到执行 Agent；
- 撤销：若撤销状态根或 epoch 被纳入边有效性检查，可拒绝已撤销路径上的新执行；
- 审计：可只公开路径承诺或聚合摘要，而非完整路径。

### 1.3 不能解决的问题

- 单独不能保证多个 Agent 的联合动作符合权限交集；
- 单独不能保证共享预算或状态不被并发超额使用；
- 不能证明外部工具实际执行；
- 若状态新鲜度不可信，链有效仍可能是陈旧链。

### 1.4 隐私泄露面

- 若公开完整委托路径，会泄露协作拓扑和角色层级；
- 若公开每条边的稳定 parent/child 标识，可能关联同一 Agent 的多次活动；
- 深度、expiry、scope 边界本身也可能形成指纹；
- 随机化承诺可降低直接泄露，但不等于匿名性。

### 1.5 成本来源

- 路径长度线性影响 witness、constraint 与 verification 输入；
- 若支持 DAG 而非链，需要路径选择或 merkle/path 验证；
- 子集约束成本随 scope 维度增长；
- 撤销检查若引入状态根，需要额外成员/非成员证明。

### 1.6 与现有 O2 / Journal / Receipt 的衔接

- O2 现有五公开输入可作为 root execution binding；
- `approval_tag`、`op_digest`、`nullifier` 已能把 proof 实例与执行链标签连接；
- Receipt v2 可记录 `executor_authorization_digest`，未来可扩展为 delegation path digest；
- Journal 可记录委托边或路径摘要，但不应把 Journal 记录当作委托真实性的密码学证明。

### 1.7 Groth16 / Arkworks 适配性

- 适合做固定深度上限的小规模关系；
- 对任意深度 DAG 会牺牲灵活性或增加约束；
- 与现有 BLS12-381 Fr / Poseidon 编码兼容，但需要定义新 relation id；
- 不应复用 O2 VK 验新关系 proof。

---

## 2. 机制 B：基于权限交集或约束传递的证明

### 2.1 基本思想

每个参与 Agent 持有 scope 承诺，证明最终动作满足所有参与方的约束：

```text
Joint mode:
a ∈ Scope_1 ∩ Scope_2 ∩ ... ∩ Scope_n

Partition mode:
∀ sub_j assigned to A_i: sub_j ∈ Scope_i
且 ⋃ sub_j = τ
```

### 2.2 能解决的问题

- Scope Confinement：联合动作必须在所有参与方允许范围内；
- 单次成本上限：可在明确语义下检查 `single_op_cost ≤ min(single_op_cost_cap_i)`，但这不是共享预算消费；
- 协作越权检测：单个 Agent 合法但组合非法的样本可被拒绝，包括串通 Agent 交换角色或拆分任务；
- 子任务角色约束：可把任务分解和角色绑定纳入证明；
- 与委托链结合后，可表达“委托链给出的最终 scope 再参与交集”。

### 2.3 不能解决的问题

- 单独不能证明委托链非扩张；
- 单独不能处理共享状态的新鲜度、预算消耗或并发冲突；
- 若参与方集合可被替换，交集证明可能绑定错误任务；
- 不能证明所有参与方真实同意，除非同意证据也进入绑定。

### 2.4 隐私泄露面

- 公开参与方集合会暴露协作关系；
- 公开 scope 边界会暴露权限结构；
- 公开子任务列表会暴露任务拆分与角色分工；
- 承诺可隐藏具体集合，但需要额外证明集合关系正确。

### 2.5 成本来源

- 交集/子集检查随参与方数量和 scope 维度增长；
- 集合成员证明比单值 `op=authorized_op` 更昂贵；
- 子任务覆盖检查需要绑定任务列表完整性；
- 若用位向量表达 op/target/role，需要 range 与 Boolean 约束。

### 2.6 与现有 O2 / Journal / Receipt 的衔接

- O2 的 `authorized_op`、`authorized_target` 是单值集合的最小特例；
- `op_digest` 可绑定最终动作摘要；
- `binding_digest` 可绑定任务与参与方集合承诺；
- Journal RESULT 可记录每个子任务结果与最终动作摘要；
- Receipt 可记录参与方 commitment digest，但当前 Receipt v2 无该字段。

### 2.7 Groth16 / Arkworks 适配性

- 小规模固定参与方与固定 scope 维度下适配度高；
- 动态参与方数量会导致电路尺寸变化，可能需要固定上限；
- 与现有 Poseidon / Fr 编码兼容，但需要新 relation id；
- 对“任意子集运算”的通用电路不推荐作为 P2.5.1 第一步。

---

## 3. 机制 C：基于共享状态、承诺或累加器的并发授权验证

### 3.1 基本思想

把共享预算、nullifier 集合、撤销状态或授权状态压缩为状态承诺：

```text
State σ = (version, used, limit, consumed_nullifiers, epoch)
state_root = Commit(σ)
```

执行时证明：

```text
σ 满足约束 ∧ nullifier 未消费 ∧ used + cost ≤ limit
σ' = Update(σ, execution)
```

### 3.2 能解决的问题

- Replay Resistance：nullifier 集合或状态 commitment 可阻止重复消费；
- Concurrency Consistency：状态转移与 nullifier 登记在同一原子边界；
- 撤销/epoch：状态版本或 epoch 可用于拒绝旧状态；
- 审计：可公开 state root 与 transition digest，减少公开明细。

### 3.3 不能解决的问题

- 单独不能证明委托链非扩张；
- 单独不能证明多个 Agent 的联合动作在权限交集内；
- 不能证明状态服务没有被回滚或串通，除非引入额外信任锚；
- 不证明外部工具副作用 exactly-once。

### 3.4 隐私泄露面

- 全局 state root 可能成为跨请求关联标识；
- 版本号、epoch 和消费计数可能泄露活动频率；
- 累加器证明若暴露成员路径，可能泄露参与集合；
- 状态服务本身可能观察到完整访问模式。

### 3.5 成本来源

- 状态更新和成员/非成员证明成本；
- 并发冲突处理与 CAS / 事务开销；
- 状态根新鲜度验证开销；
- 累加器设计复杂度与可信设置假设。

### 3.6 与现有 O2 / Journal / Receipt 的衔接

- 现有 nullifier store 是本地 SQLite 实现，不是全局状态机制；
- D11.3 中已有“状态更新与 nullifier 登记原子完成”的设计经验，但其 Poseidon 参数与 O2 不是同一套，不得混用；
- Coordinator Receipt 已绑定 `request_digest`，可承载 state transition digest；
- Journal 可记录状态版本变化，但不能替代状态服务新鲜度。

### 3.7 Groth16 / Arkworks 适配性

- 固定大小状态和小规模 nullifier 集合可实现；
- 大规模动态累加器可能不适合作为第一版；
- 与现有 O2 关系不同，必须独立定义 relation id；
- 若状态根来自外部服务，验证端仍需信任服务公钥与新鲜度策略。

---

## 4. 三类机制横向比较

| 维度 | A 授权链 | B 权限交集 | C 共享状态/累加器 |
|---|---|---|---|
| Delegation Non-Amplification | 强 | 弱，需与 A 组合 | 不直接解决 |
| Scope Confinement | 弱，需与 B 组合 | 强 | 不直接解决 |
| Replay Resistance | 弱 | 弱 | 强 |
| Concurrency Consistency | 不解决 | 不解决 | 强，但依赖状态新鲜度 |
| 撤销传播 | 中等，需状态根/epoch | 弱 | 中等至强，需状态服务 |
| 隐私主要风险 | 委托路径泄露 | 参与方/任务/scope 泄露 | state root 与访问模式泄露 |
| 主要成本来源 | 路径长度、子集约束 | 参与方数、scope 维度、任务覆盖 | 状态更新、成员证明、CAS |
| 与 O2 单步关系距离 | 中 | 近 | 远 |
| 与 Journal/Receipt 衔接 | 记录 path digest | 记录 participation/task digest | 记录 state transition digest |
| Groth16/Arkworks 第一版适配 | 固定深度可行 | 固定规模可行 | 小规模状态可行，大规模慎用 |

---

## 5. 有文献证据的相关工作比较

前面的 §1–§4 是**机制类别比较**：按能力、隐私面、成本与集成方式比较抽象机制。本节是**有文献证据的相关工作比较**：只列可核验原始论文或正式项目规范，并说明它们实际解决的问题、机制、限制与本研究目标的差异。两类比较不能互相替代。

| 来源 | 类别 | 实际解决的问题与机制 | 限制 | 与 P2.5 目标的差异 |
|---|---|---|---|---|
| Birgisson et al., *Macaroons: Cookies with Contextual Caveats for Decentralized Authorization in the Cloud*, NDSS 2014, DOI `10.14722/ndss.2014.23212`（[NDSS 页面](https://www.ndss-symposium.org/ndss2014/ndss-2014-programme/macaroons-cookies-contextual-caveats-decentralized-authorization-cloud/)） | 委托授权链 / 能力衰减 | 使用 chained-HMAC 承载 bearer credential；caveats 对权限做 attenuation 与 contextual confinement，支持去中心化委托。论文给出授权逻辑形式化与原型评估。 | 依赖服务方检查 caveats；HMAC 凭据本身不提供 ZK 隐私；bearer 模型需要防窃取；不定义多 Agent 权限交集、共享预算或委托路径隐私证明；新鲜度是 caveat/检查上下文问题，不是 ZK 时间证明。 | P2.5 目标是隐藏完整委托路径的同时证明 Scope 非扩张与协作约束，并绑定执行证据；macaroon 提供委托/衰减语义参照，但不能直接回答我们的隐私与审计问题。 |
| Camenisch & Lysyanskaya, *A Signature Scheme with Efficient Protocols*, SCN 2002, LNCS 2576, pp. 268–289, DOI `10.1007/3-540-36413-7_20`（[Springer 原始条目](https://link.springer.com/chapter/10.1007/3-540-36413-7_20)） | 隐私保护授权 / 匿名凭据 | 提出可对承诺值签发签名、并证明知道承诺值上签名的协议；是电子现金、群签名、匿名凭据系统的构造块；安全性基于 Strong RSA。 | 原文本身不是多 Agent 委托协议；不定义权限子集、任务交集、预算树或状态重放；Strong RSA 与具体效率口径不同于我们的 BLS12-381/Poseidon/Groth16 原型。 | 可借鉴“承诺属性 + 证明持有签名/凭据”的隐私模式来隐藏 scope 细节，但仍需为委托非扩张、权限交集与执行绑定定义新关系，不能把其匿名凭据结论外推为我们的系统结论。 |
| *Zcash Protocol Specification*（Sapling/NU6，§3.9 Nullifier Sets；[NU6 规范](https://zips.z.cash/protocol/nu6.pdf)） | 共享状态防重放 / nullifier 协议 | note commitment 表示可花费对象；每个 note 关联唯一 nullifier；共识规则要求 nullifier 在交易内与有效链上不得重复，从而阻止双花；nullifier 是否已出现是在 zk-SNARK 外检查。 | 面向支付 UTXO/notes 与共识状态；不处理 Agent 委托、任务角色或权限交集；traceability set 与隐私性质来自特定协议设计，不等于我们的授权隐私；部分版本涉及 trusted setup。 | 可为 E3 提供“承诺 + 唯一 nullifier + 链/状态服务检查”的参照，但我们的共享预算与撤销状态服务需要独立信任假设；不能把 Zcash 的双花防护表述为 P2.5 的并发授权一致性已经成立。 |
| 本地项目规范 `docs/D11.3_A_PRIVATE_BUDGET_STATE_PROTOCOL.md` | 内部项目规范，非外部论文 | 定义私有预算状态、nullifier 登记与状态指针更新的原子边界，记录 CAS/事务与崩溃一致性要求。 | 属于本项目内部设计文档，不是同行评审论文；其 Poseidon 参数与 O2 的 BLS12-381/Poseidon 配置不同，不得混用；不解决委托链或权限交集。 | 可用于 E3 状态模块的工程约束参照；与 A+B 关系并列，不应提前并入最小授权关系。 |

这些工作说明相关机制已有可核验基础，但不构成本研究“已有解决方案”的结论。P2.5 的差异在于：同时处理委托非扩张、协作权限组合、最小审计视图，并明确哪些性质来自密码学关系、哪些来自状态服务与信任根。本阶段不声称新颖性或贡献优先级已经成立。

---

## 6. 衔接 O2、Journal 与 Receipt 的共同约束

无论选择哪类机制，都必须遵守：

1. O2 冻结关系不得被改写；扩展应定义新 relation id。
2. 五公开输入顺序与编码不得改变。
3. 不得把 SHA256→Fr 编码说成电路内证明。
4. 执行链标签不由 Groth16 proof 直接证明。
5. Receipt 验签不等于执行真实性。
6. Journal 记录不等于状态新鲜度或全局一致性。
7. 不得声称形式化 soundness、ZK、匿名性或普遍性能优势。
8. 不得复用 P2.4.5 性能数字来宣称多 Agent 机制更高效。

---

## 7. 初步研究判断（非最终决策）

- 机制 A 直接命中“委托权限是否扩张”，是最基础的问题；
- 机制 B 直接命中“多个 Agent 各自合法不代表组合合法”，是协作场景的核心问题；
- 机制 C 直接命中并发和撤销，但引入状态服务与新鲜度假设，容易扩大研究范围；
- 三者并非互斥；真正的研究问题是如何以最小关系覆盖 A+B 的必要部分，并把 C 作为独立可替换模块；
- 最终选择留到 `P2_5_0_DECISION_REPORT.md`，且需经独立审查。
