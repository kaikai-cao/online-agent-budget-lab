# P2_5_1_A_DESIGN_DECISION

| 项 | 内容 |
|---|---|
| 阶段 | P2.5.1-A / A.1 预算层级守恒修正 |
| 基线 | P2.5.1-A: `f4c795a37d30abf99b4efd18171dbca77f879667`；A.1: `11f09acbc695f63a360c45425790b31b846cd0b` |
| 状态 | 设计完成，等待独立审查；未实现电路、协议或业务代码 |
| 交付 | 六份研究文档，仅新增于 `research/p2_5_1_multi_agent_minimal_relation/` |

本阶段完成了 P2.5.0-R1 独立审查后遗留的两个核心设计问题：**兄弟节点并发分配预算**和**Agent 凭证持有者绑定**。结论是三层必须分开：

| 层次 | 核心问题 | 本阶段选择 |
|---|---|---|
| 授权正确性 | 子 Agent 是否真的有权执行 | Scope 非扩张 + DelegationState 转换 + 委托凭证承诺一致性，进入新 Groth16 关系 |
| 身份持有性 | 当前调用者是否持有子 Agent 凭证密钥 | Agent 公钥绑定 + 链外 PoP，不进入当前最小电路 |
| 全局状态正确性 | B/C 并发分配后是否超额 | Allocation Ledger + 版本化原子 CAS，不交给 ZKP 单独解决 |

本阶段只形成设计决策，不声称已实现、不声称形式化安全、不声称性能结论。

---

## 1. 最终设计选择

### D1：保留 Scope 与 DelegationState 的二分

```text
Scope_i = (op_set_i, target_set_i, resource_set_i, role_set_i)
```

`path_depth`、`max_depth`、`remaining_delegation_depth`、`expiry`、`policy_version`、`single_op_cost_cap`、`allocation`、`remaining_budget`、nonce 与 issuer 字段全部属于 DelegationState/凭据，不再写入 Scope 子集关系。

理由：P2.5.0-R1 已确认这是避免“深度/预算/时间与权限集合混在一起”的必要语义边界。

### D2：采用“父签名 + 可信 Issuer 背书 + 链外 PoP”

- 父 Agent 用注册私钥签委托边；
- Delegation Issuer 验证父子身份、Scope 非扩张、DelegationState 转换与 nonce，签发 attestation；
- 子 Agent 在执行时对 `credential_commit || request_commit || exec_nonce || epoch` 做 PoP；
- 新电路只绑定承诺，不验证 Ed25519 签名。

理由：当前 O2 电路不证明签名或 SHA256 原像（`O2_RELATION_SPEC.md:62-67`），仓库已有成熟链外验签边界；最小设计不应先把签名方案纳入 Groth16。电路内签名验证作为后续对照路线保留。

### D3：凭证绑定 Child Agent 公钥，不绑定“凭证文件”

凭证包含 `child_commit = Commit(agent_id_child, public_key_child_commit, key_id_child)`；没有对应私钥者复制凭证不能通过 PoP。若 Agent 主动共享私钥，PoP 无法区分真实持有者；系统不声称能阻止主动泄露。

### D4：Allocation Ledger 采用“原子服务 + 版本 CAS + 修正层级不变量 + 追加式事件链”

选择一个分层组合，而非单选：

```text
BEGIN IMMEDIATE / 等价原子事务
  + expected_version CAS
  + F >= amount / L >= amount / Q >= r 显式余额条件
  + A = D + L + Q + F + R 层级账户不变量
  + 消费时祖先 D/L 原子传播、回收时自底向上结算
  + append-only AllocationEvent
  + allocation_state_commit 被新 proof 绑定
```

100/80/80 反例的解决方式是：B 与 C 都读 v=7，但只有一个能以 expected_version=7 且 `F>=amount` 成功写入；另一个收到 `REJECT_STATE`，刷新到 v=8 后看到余额 20，80 的请求被拒绝。ZKP 即使证明“在 v=7 下 80≤100”，也不能覆盖状态已变为 v=8 的事实。

B 已消费 30、A 试图回收剩余额时，消费与回收竞争同一账户版本与余额：回收先成功则 B 关闭且只能回收 70；消费先成功则 B 版本推进、只能回收剩余 50。不存在“消费 20 后又回收 70”的合法路径。

### D5：先支持 Partitioned Subtask，Joint Action 保留扩展接口

- Partitioned Subtask 与树形委托、单 Agent PoP、单 operation 执行链契合；
- Joint Action 需要交集、完整参与者集合、多方批准摘要、多账户锁，复杂度明显更高；
- 最小版保留 `participant_set_commit`、`approval_digest_set_commit`、`intersection_scope_commit`、`multi_party_allocation_lock_commit` 语义，但不实现。

### D6：新 Groth16 关系与 O2 冻结关系分离

- O2 五公开输入 `approval_tag, request_commit, policy_version, op_digest, nullifier` 与 23 witness 字段不变；
- 新关系使用新 relation id 与新 VK，不复用 O2 VK；
- 新关系可绑定 O2 摘要，但不修改 O2 定义，不重新开启 P2.4.5 证明系统选型；
- 本阶段不编写电路。

### D7：ZKP 只承担局部关系，不承担新鲜度/原子性/执行真实性

进入新关系：

- Scope 四维非扩张；
- DelegationState 深度、remaining、expiry、policy version、cost cap 转换；
- `credential_commit`、`task_commit`、`allocation_state_commit` 与 O2 摘要绑定；
- Partition 子任务覆盖与角色匹配；
- 相对于某个 `allocation_state_commit` 的修正层级守恒局部关系，包括 `A=D+L+Q+F+R`、`Σ child_allocations <= F_parent` 与消费时 `D/L` 更新的局部一致性。

不进入新关系或不能由证明推出：

- 签名/PoP 有效性；
- 当前 epoch 是否为最新；
- Allocation Ledger 当前版本；
- 并发冲突处理；
- 外部工具真实执行；
- 全局防重放、exactly-once、私钥不可共享。

### D8：明确公开承认信任假设

必须信任：Agent Registry、Delegation Issuer、Allocation Ledger 服务、权威时钟/epoch、Verifier 配置与 Setup/VK、Journal 签名权威。任意 Agent 子集可以串通，但这些信任根不在“Agent 串通”范围内；若信任根失陷，结论必须重新声明。

---

## 2. 替代方案与未选择原因

| 方案 | 优点 | 未作为最小方案的原因 |
|---|---|---|
| 电路内 Ed25519/签名验证 | 减少链外 Issuer 责任 | 当前 O2 不含签名 relation；需新位分解和密钥生命周期，偏离先定义语义的目标 |
| 纯可信 Issuer 背书 | 电路成本低 | 不能单独证明 Scope/状态转换；且不能替代 PoP |
| 不可导出密钥 HSM/TEE | 可削弱私钥共享风险 | 当前仓库明确未实现；引入硬件/Attestation 信任根 |
| 只靠 CAS 不做 Allocation Ledger | 实现简单 | 历史分配不可重放审计，撤销/回收追踪困难 |
| 只靠追加式 Ledger 不做 CAS | 可审计 | 不能阻止并发基于同一旧状态分配 |
| 把预算一致性全交给 ZKP | 可隐藏额度 | ZKP 不提供当前版本、原子写入或冲突处理 |
| 先做 Joint Action | 研究问题本身重要 | 多方批准与多账户锁复杂度高，当前执行链是单 operation 模式 |
| 修改 O2 公开输入 | 可一次性容纳新字段 | 冻结关系禁止改名/重排/增减；应建新 relation |

---

## 3. 六份文档衔接

| 文档 | 负责的问题 |
|---|---|
| `MINIMAL_AUTHORIZATION_RELATION.md` | Agent 身份、委托边、Scope/DelegationState、数据结构、非扩张公式、三类示例 |
| `TRUST_BOUNDARY_AND_HOLDER_BINDING.md` | 签发者/验证者、Holder Binding、PoP、串通、私钥共享边界、凭证生命周期 |
| `BUDGET_ALLOCATION_AND_CONCURRENCY.md` | A.1 修正账户不变量、分配/消费/冻结/回收状态转移、递归守恒、100/80/80、并发回收、schema、CAS、ZKP/状态责任 |
| `P2_5_1_A_1_BUDGET_CONSERVATION_CORRECTION.md` | A.1 主报告：根因、方案比较、数值案例、并发分析、修正结论 |
| `JOINT_ACTION_AND_PARTITIONED_SUBTASK.md` | 两种协作模式的形式化差异与最小实现选择 |
| `PROOF_RELATION_AND_SYSTEM_INTEGRATION.md` | 端到端九步、公开/私有/链下字段、现有代码复用判断、审计视图 |
| 本文档 | 设计决策、替代方案、未解决问题与下一阶段建议 |

---

## 4. 未解决问题

1. `Commit(...)` 的具体 Poseidon 域分隔常量、字段顺序与集合编码；
2. 新 relation 的最终公开输入集合/顺序与 witness 顺序；
3. `state_version` 是否公开以及 `state_commit` 与可信 freshness attestation 的关系；
4. PoP 验签事实如何进入审计视图，是否产生独立 attestation；
5. Agent Registry 与 Delegation Issuer 是否合并；
6. 撤销、key rotation、epoch 发布的最小状态机；
7. 消费时祖先 `D/L` 传播在电路中的约束粒度，以及 `Q/R` 是否进入公开承诺视图；
8. Allocation Ledger 的事件签名密钥、checkpoint 与抗回滚策略；
9. Journal / Receipt / Ledger 之间的跨库一致性与 outbox/saga 设计；
10. Joint Action 的多方批准与多账户锁；
11. O2 proof 与新 proof 的组合方式：独立外层验证、执行层串联或递归证明；
12. 完整形式化 soundness/ZK/匿名性论证；
13. 性能测量与成本结论；本阶段不推测。

---

## 5. P2.5.1-B 建议范围

建议下一阶段只做**关系冻结与负例语料设计**，不直接写电路：

1. 冻结 `P2_5_1_MINIMAL_MULTI_AGENT_V0` 的 relation id、公开输入和 witness 顺序；
2. 给出 Scope 集合承诺与 DelegationState 字段编码；
3. 给出 C1–C6 的逐项约束草案；
4. 定义正负例：合法委托、Scope 扩张、深度重置、凭据伪造、PoP 缺失、stale state、兄弟超额分配、角色错配、Joint 隐瞒参与方；
5. 以 A.1 修正不变量 `A=D+L+Q+F+R` 为准定义 Allocation Ledger 最小 schema 与事件链字段；
6. 给出 O2 摘要与新关系绑定的接口，但不修改 O2；
7. 明确 PoP/attestation 验签事实的审计格式；
8. 给出进入 Groth16 实现前的研究风险清单。

---

## 6. 最终决策表述

```text
P2_5_1_A_DESIGN_DECISION = CONDITIONAL GO (design only)
P2_5_1_A_1_BUDGET_MODEL  = CORRECTED (design only)

条件：
- 仅在“研究设计已完成、未实现、未测性能、未证明安全性质”的意义上通过；
- 不得把父签名/PoP/Issuer attestation/Receipt 验签合并为授权正确性证明；
- 不得把 Allocation Ledger 的原子性归因于 ZKP；
- 预算守恒以 `A=D+L+Q+F+R` 与 `A_root=D_root+Σ(F_v+Q_v)` 为准，不再使用原始重载的 `A=U+L+F`；`R` 只统计账户自身向直接父账户的回收流出，子账户回收流入只增加父账户 `F`；
- 不得复用 O2 VK 或修改冻结 O2 关系；
- 不得从本设计推导全局防重放、执行真实性、私钥不可共享或形式化隐私结论。
```

提交后停止，等待独立审查；不得自行进入 P2.5.1-B。
