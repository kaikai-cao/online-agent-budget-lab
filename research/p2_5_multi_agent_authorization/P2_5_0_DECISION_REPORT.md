# P2.5.0 — DECISION REPORT

## 0. 阶段状态

| 项 | 值 |
|---|---|
| 阶段 | P2.5.0 Multi-Agent Authorization Model and Research Problem Definition |
| 基线 | `e38f037eb86adbf9dadf7c6eb4e83762de314326` |
| R1 修正基线 | `ebd97c47c2a711cad01849d5cd2ae9aa2701a313` |
| 交付 | 六份研究文档，仅新增于 `research/p2_5_multi_agent_authorization/` |
| 实现 | 未实现协议、电路或业务代码 |
| 实验 | 未运行 benchmark、未生成新实验数据 |
| 决策状态 | `P2_5_0_MODEL_FROZEN_PENDING_INDEPENDENT_REVIEW` |
| 停止点 | 推送后停止，等待独立审查；不进入 P2.5.1 |

---

## 1. 对三个核心问题的回答

### 1.1 委托权限是否会扩张？

当前 O2 没有委托维度，因此无法回答。
在 P2.5.0-R1 模型中，该问题被拆为两层：

```text
Scope 层：
∀ edge(parent → child): Scope_child ⊆ Scope_parent

DelegationState 层：
path_depth_child = path_depth_parent + 1
remaining_delegation_depth_child = remaining_delegation_depth_parent - 1
expiry_child ≤ expiry_parent
policy_version_child = policy_version_parent
```

Scope 只比较 `op_set`、`target_set`、`resource_set`、`role_set`；深度、有效期、预算和策略版本属于委托状态，不再写入 Scope 子集关系。可验证判据还包括委托边必须绑定 parent/child/scope 承诺、nonce、issuer/signer，并能通过电路内签名验证或可信签发方 attestation 验证。伪造或字段不匹配的委托边必须拒绝。
这是多 Agent 授权最基础的问题，应作为 P2.5.1 的第一研究对象。

### 1.2 协作权限如何组合？

当前 O2 只验证单 Agent 的单值 `op=authorized_op`、`target=authorized_target`，不能表达“多个 Agent 各自合法但组合违法”。
P2.5.0 明确区分两种模式：

- joint action：动作必须属于所有参与方 scope 的交集；
- partitioned subtask：每个子任务必须由具备相应 scope/role 的 Agent 执行，且任务分解完整绑定。

不能把 union 默认当成合法组合，也不能把所有协作场景都压成交集。R1 进一步明确：`single_op_cost ≤ min(single_op_cost_cap_i)` 只约束单次操作成本；委托树预算分配需满足 `sum(child_allocations) <= parent_remaining_budget`；共享预算的实际并发消费属于 E3 状态模块。逐边 `child_budget <= parent_budget` 不足以声明全局预算守恒。

### 1.3 独立验证者究竟需要看到什么？

P2.5.0 不声称形式化隐私。可操作的最小证据集应围绕：

- root authorization commitment；
- delegation scope / path commitment；
- task 或 joint action digest；
- execution binding；
- state/version commitment（若涉及并发）；
- Receipt / Journal digest。

验证者不需要完整身份表和完整委托路径；但必须拥有足够绑定来检测篡改、越权、旧状态和错误执行关联。该张力由 E4 评估。

---

## 2. 推荐进入 P2.5.1 的核心问题

### 2.1 推荐问题

**优先验证“Scope 非扩张 + 委托状态转换 + 权限交集/任务分解约束 + 委托凭据真实性”的最小可验证关系。**

即：

```text
root authorization
→ bounded delegation chain with Scope non-amplification
  and DelegationState transitions
→ verified delegation credential / attestation binding
→ joint action intersection or partitioned subtask binding
  with single-op cost cap and sibling allocation checks
→ execution binding digest
```

暂不把完整共享预算消费状态、撤销状态机或大规模累加器塞入同一关系。委托树分配约束进入最小关系；实际并发消费仍归 E3 状态模块。

### 2.2 理由

1. 这两个问题直接对应 P2.5 的三个核心关注点中的前两个，并且是第三个问题“最小审计视图”的前提。
2. 它们与现有 O2 的距离最近：O2 已有单值授权范围、Poseidon 绑定和公开输入最小化经验。
3. 它们可以通过明确的负例语料验证：Scope 扩张、depth/remaining 伪造、凭据伪造、兄弟预算分配超额、union 冒充 intersection、串通角色互换都能构造成可复现攻击样本。
4. 并发与撤销需要状态新鲜度假设，若过早合并，会混淆密码学约束与系统假设。
5. 不把全部目标塞进一个巨大电路，符合当前研究节奏与可审查性要求。

### 2.3 候选研究贡献（尚未证明）

若后续实验成立，可能形成以下贡献：

- 一个区分委托链、权限组合与并发状态的多 Agent 授权语义框架；
- 一个隐藏完整委托路径但证明 non-amplification 与 scope confinement 的最小关系；
- 一套可复现的攻击样本与合法样本语料，用于区分单 Agent 合法性与组合合法性；
- 一个把 verifier 可见信息最小化与审计充分性同时评估的实验方法。

以上仅为候选贡献。已有 macaroon、匿名凭据与 nullifier 协议分别覆盖委托衰减、隐私凭据与防重放的部分问题；本阶段只把它们作为可核验参照，不声称新颖性、形式化安全、优于已有方案或论文可发表性。

---

## 3. 暂不解决的问题

以下问题在 P2.5.0 中定义但不进入 P2.5.1 第一版核心：

| 问题 | 暂缓原因 |
|---|---|
| 全局分布式防重放 | 现有 E0/E1.7 明确不保证；需要独立状态边界与信任锚 |
| 外部工具 exactly-once | 需要工具端幂等或 fencing，不属于 ZK 关系本身 |
| 管理员级回滚检测 | 需要单调锚点或外部信任域 |
| 完整撤销状态机 | O2 排除撤销；E0 记录密钥轮换/撤销未实现 |
| 大规模状态累加器 | 成本高且引入状态新鲜度假设，会扩大研究范围 |
| 递归证明 / 多后端递归 | 无本阶段证据支持，且不应从 P2.4.5 性能数据外推 |
| 形式化 soundness / ZK / 匿名性证明 | 超出 P2.5.0 和当前工程证据范围 |

---

## 4. 机制取舍

| 机制 | P2.5.1 角色 |
|---|---|
| A 授权链证明 | 进入最小核心，作为 Scope non-amplification、DelegationState 转换、委托凭据真实性与兄弟预算分配的主要候选 |
| B 权限交集/约束传递 | 进入最小核心，作为协作组合判据与 `single_op_cost_cap` 约束的主要候选 |
| C 共享状态/承诺/累加器 | 保留为独立模块候选；E3 先行设计，但不阻塞 A+B 的最小验证 |
| Journal / Receipt | 作为执行证据绑定层；不得升级为执行真实性证明 |
| Groth16 / Arkworks | 可作为第一版原型后端候选，但关系扩展必须定义新 relation id，不得复用 O2 VK |

这不是排除 C，而是避免把状态新鲜度、撤销和并发复杂度提前绑入最小关系。

---

## 5. 验收标准对照

| 用户验收项 | 本阶段交付对应 |
|---|---|
| 明确区分单 Agent 与多 Agent 授权 | `MULTI_AGENT_AUTHORIZATION_MODEL.md` §1–§7；`SYSTEM_BASELINE_AUDIT.md` §5 |
| 委托、权限交集、并发、撤销语义无明显歧义 | `MULTI_AGENT_AUTHORIZATION_MODEL.md` §3–§6 |
| 威胁模型覆盖恶意 Agent、委托者、协作方、执行服务 | `THREAT_MODEL_AND_SECURITY_GOALS.md` §2 |
| 安全目标有可测试判据 | `THREAT_MODEL_AND_SECURITY_GOALS.md` §3；`EXPERIMENT_DESIGN.md` E1–E4 |
| 机制比较考虑优势与不足，不因已有工作直接否定 | `RELATED_MECHANISM_COMPARISON.md` §1–§6 |
| 实验设计支持后续实现与对照评估 | `EXPERIMENT_DESIGN.md` §0–§7 |
| 明确最值得进入 P2.5.1 的核心问题与暂不解决问题 | 本报告 §2–§4 |

---

## 6. 冻结边界

P2.5.0 不修改以下内容：

- O2 冻结关系 `p2-3-2-2-b-ac1-identity-direct-v1`；
- 五公开输入顺序与编码；
- 23 witness 字段语义；
- Poseidon 参数与域分离；
- policy v1 约束；
- Groth16 / PLONK / Halo2-derived 冻结实现；
- P2.4.1–P2.4.5 报告、协议、测试向量与 benchmark 证据；
- Receipt、Journal、ExecutionStore、Coordinator、Executor 实现；
- 任何生产或实验代码。

P2.5.1 若需要新关系，必须定义新 relation id，不得声称 O2 VK 可验证新关系 proof。

---

## 7. 独立审查建议关注点

建议独立审查优先检查：

1. 权限子集关系是否覆盖所有关键维度；
2. joint action 与 partitioned subtask 是否被混淆；
3. 撤销传播是否错误地把 proof 当成状态新鲜度；
4. E1/E2 攻击样本是否足以区分“单 Agent 合法”与“组合合法”；
5. E4 是否避免把最小化视图夸大为形式化匿名性；
6. P2.5.1 推荐问题是否仍然保持足够小、可实现、可否定。

---

## 8. 结论

P2.5.0 完成了研究问题冻结与实验设计，没有产生新的密码学实现、性能数据或安全证明。

本阶段建议进入下一阶段的核心问题是：

> **在隐藏完整委托路径的前提下，能否以最小可验证关系证明委托权限不扩张，并证明多 Agent 联合动作或任务分解满足权限交集/角色约束？**

推送后停止，等待独立审查；不自动进入 P2.5.1。
