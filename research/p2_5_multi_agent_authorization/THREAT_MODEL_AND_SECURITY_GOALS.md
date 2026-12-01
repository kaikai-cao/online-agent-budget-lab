# P2.5.0 — THREAT MODEL AND SECURITY GOALS

## 0. 文档定位

本文件把 P2.5.0 的核心研究问题转化为攻击者、安全目标与可验证判据。所有目标均表述为**待验证的研究目标**，不是已证安全性质。

---

## 1. 保护资产

| 资产 | 说明 | 现有基线证据 |
|---|---|---|
| 原始授权 | Approval / Credential / Anchor 所表达的授权实例 | `O2_RELATION_SPEC.md`、`TRUST_BOUNDARY.md` |
| 权限范围 | `authorized_op`、`authorized_target` 及未来 scope 集合 | `POLICY_V1.md`；`opt_identity_direct.rs` |
| 委托关系 | 谁把什么权限委托给谁、何时、 depth 与 expiry | 当前仓库未实现 |
| 执行绑定 | `operation_id`、`binding_digest`、`execution_link_tag` | `o2_agent_iam_integration/src/tags.rs` |
| 共享状态 | 预算、state version、consumed nullifier 集合 | `coordinator.py`、`d11_3_c_coordinator/src/state_store.rs` |
| 执行证据 | Receipt、Journal RESULT、ProviderEvent / LinkRecord | `execution_receipts.py`、`journal.py`、`command_executor.py` |
| 隐私 | 身份、委托路径、协作关系、活动轨迹 | O2 私有 witness 与 SanitizedAnchor 最小化边界 |

---

## 2. 攻击者模型

| 攻击者 | 能力假设 | 目标 | 现有基线中相关边界 |
|---|---|---|---|
| 恶意 Agent | 持有自身密钥与合法凭据；可构造任意请求参数、重放旧消息 | 扩大权限、伪造授权、重复执行、冒用其他 Agent | `ExecutorAuthorization` 绑定参数摘要；但无 agent/delegation 维度 |
| 恶意委托者 | 拥有一个合法 scope，可签发委托声明 | 委托超出自身权限的范围、增加 depth、延长 expiry | 当前无委托结构；需新机制 |
| 恶意协作方 | 参与同一任务，持有自身合法授权 | 利用其他 Agent 授权越权；把 union 冒充为 intersection；替换子任务列表 | 当前无任务分解/权限交集语义 |
| 恶意或好奇执行服务 | 能观察请求、proof、Receipt、Journal、执行标签；可能控制本地存储快照 | 关联身份、请求、协作轨迹；回滚状态；重复 dispatch | Receipt 自签；本地 SQLite 幂等；E0 明确不保证抗回滚/全局防重放 |
| 外部审计者 | 获得 verifier 可见证据与公开输入；无私有 witness | 验证授权与执行事实，但不应获得不必要敏感信息 | O2 五公开输入 + SanitizedAnchor；执行标签仍可产生关联面 |

不假设攻击者可以破坏所有可信根：Anchor Issuer 签名密钥、Verifier 固定配置和 Groth16 VK 仍属于当前信任模型；若假设其失陷，结论必须重新声明。

---

## 3. 安全目标与可验证判据

### 3.1 Authorization Soundness

| 项 | 内容 |
|---|---|
| 攻击场景 | Agent 提交不在原始授权范围内的 `op`/`target`，或篡改公开输入 |
| 机制需求 | 证明存在合法 witness 使冻结授权关系成立；Verifier 固定 relation_id 与 VK |
| 可验证判据 | 合法样本验证通过；越权 `op`/`target`、错误 `authorized_op`/`authorized_target`、篡改公开输入全部拒绝 |
| 保证类别 | 密码学保证的**目标**，依赖 R1CS 关系正确、Setup/VK 可信；本阶段不声称形式化 soundness |
| 当前 O2 覆盖 | 单 Agent 单值范围已覆盖；多 Agent 根授权覆盖未定义 |

### 3.2 Delegation Non-Amplification

| 项 | 内容 |
|---|---|
| 攻击场景 | B 从 A 接收有限权限后委托给 C 时增加 `op`、`target`、资源、预算或角色 |
| 机制需求 | 每条委托边证明 `Scope_child ⊆ Scope_parent`，绑定 parent/child 身份、depth、expiry 与 nonce |
| 可验证判据 | 所有严格缩小或相等子集的样本通过；任一扩张字段的样本拒绝；depth 超过 `D_max` 或 expiry 晚于父节点拒绝 |
| 保证类别 | 密码学关系约束 + 信任锚假设；身份真伪仍由签名/Anchor 层承担 |
| 当前 O2 覆盖 | 否；当前只有 `op=authorized_op` 与 `target=authorized_target` |

### 3.3 Scope Confinement

| 项 | 内容 |
|---|---|
| 攻击场景 | 多个 Agent 各自合法，但联合动作不在共同允许范围内；或一个 Agent 使用另一个 Agent 的授权 |
| 机制需求 | 显式区分 joint action 与 partitioned subtask；joint 使用权限交集，partition 使用角色绑定与子任务覆盖检查 |
| 可验证判据 | 联合动作必须满足所有参与方 scope 交集；子任务模式每个子任务由具备相应 scope 的 Agent 执行；缺失参与方或替换子任务列表拒绝 |
| 保证类别 | 密码学关系约束 + 任务描述完整性假设；如果任务列表由不可信方提供，需额外绑定 |
| 当前 O2 覆盖 | 否 |

### 3.4 Replay Resistance

| 项 | 内容 |
|---|---|
| 攻击场景 | 同一 approval/nullifier 用于不同 operation、不同 binding 或不同 Agent |
| 机制需求 | nullifier 与 binding/operation 绑定；消费记录原子更新；同实例重试恢复原 Receipt |
| 可验证判据 | 同 nullifier 不同 op/binding 拒绝；同 nullifier 同 op/binding 只恢复原 Receipt；跨 Agent 重放按同样规则拒绝 |
| 保证类别 | 工程/系统保证为主；本地 SQLite 不等价于全局防重放 |
| 当前 O2 覆盖 | 部分；O2 nullifier + 本地消费，E0 明确不是分布式全局防重放 |

### 3.5 Concurrency Consistency

| 项 | 内容 |
|---|---|
| 攻击场景 | 两个 Agent 同时消耗同一预算或同一 approval；使用旧 state root 提交 |
| 机制需求 | 状态版本、nullifier 登记与预算消耗在同一原子边界；状态根新鲜度由可信状态服务或审计策略保证 |
| 可验证判据 | 并发样本中总成本不超过 limit；同一 nullifier 最多一个成功转移；旧版本或回滚快照被拒绝 |
| 保证类别 | 密码学承诺 + 状态服务系统假设；不能由 proof 单独保证新鲜度 |
| 当前 O2 覆盖 | 弱；现有 A1 同库串行化与 D11.3 状态协议，但 E0 不保证全局一致性 |

### 3.6 Privacy

| 项 | 内容 |
|---|---|
| 攻击场景 | 好奇执行服务或审计者通过 `approval_tag`、`nullifier`、`operation_id`、委托标签关联 Agent 身份与协作轨迹 |
| 机制需求 | 非必要身份、委托路径和协作关系不进入公开输入；公开值采用随机化承诺或最小化视图；避免稳定标识进入 Verifier-facing 载荷 |
| 可验证判据 | 公开字段数量与内容受控；在给定模拟攻击者知识下，不能从公开视图唯一恢复完整委托链或身份；移除稳定字段后审计仍可通过 |
| 保证类别 | 工程缓解与可测泄露面；本阶段不声称形式化 ZK、匿名性或不可关联性 |
| 当前 O2 覆盖 | 部分；身份是私有 witness，SanitizedAnchor 移除 credential_id/digest，但没有委托链隐私模型 |

### 3.7 Auditability

| 项 | 内容 |
|---|---|
| 攻击场景 | 审计者被要求验证授权与执行，但收到过少信息无法验证，或收到过多信息造成泄露 |
| 机制需求 | 固定 verifier 可见证据集：root authorization commitment、delegation scope commitment、execution binding、state/version commitment、Receipt/Journal digest |
| 可验证判据 | 合法证据可验证通过；篡改任一绑定字段、公开输入、Receipt 或 Journal 摘要拒绝；所需字段之外不要求身份/完整协作图 |
| 保证类别 | 系统可验证性目标；不是“审计者一定能发现所有现实世界造假” |
| 当前 O2 覆盖 | 部分；O2 proof + Anchor + 执行标签 + Receipt/Journal 构成基础，但多 Agent 委托审计未定义 |

---

## 4. 目标之间的张力

| 张力 | 说明 | 研究处理方式 |
|---|---|---|
| 可审计 vs 隐私 | 验证委托链越精细，越容易暴露协作关系 | 用 scope/path commitment 与最小化公开实例；把“需要看到什么”作为 E4 实验变量 |
| 委托不扩张 vs 表达力 | 子集约束越严格，动态协作与策略组合越难表达 | 明确 scope 维度，区分 joint 与 partition 模式 |
| 并发一致性 vs 隐私 | 全局状态根可能成为可追踪标识 | 研究随机化/一次性 state commitment；不声称匿名性 |
| 撤销 vs 历史可审计 | 撤销后历史证据仍需可验证 | 区分“撤销后的新执行”与“已原子提交的历史事实” |
| 单电路化 vs 研究清晰性 | 把所有目标塞进一个巨大电路会掩盖假设 | 分模块比较，优先冻结委托不扩张与权限交集的最小问题 |

---

## 5. 保证类别汇总

| 类别 | 可声称内容 | 不可声称内容 |
|---|---|---|
| 密码学关系约束 | 在定义的关系和可信 Setup/验证配置下，拒绝不满足约束的 witness | 不自动等于形式化 soundness、ZK、匿名性 |
| 系统假设 | 状态服务、时钟、issuer 配置、Journal 信任域提供新鲜度或记录完整性 | 不自动等于分布式全局一致性、抗回滚或 exactly-once |
| 工程缓解 | 确定性绑定、本地幂等、Receipt/Journal 交叉检查、最小化公开字段 | 不等于外部工具执行真实性或不可追踪性 |

---

## 6. 当前基线映射结论

1. 当前 O2 对 Authorization Soundness 提供单 Agent 单值范围证据。
2. 当前系统对 Replay Resistance 只提供本地 nullifier 与幂等证据。
3. 对 Delegation Non-Amplification、Scope Confinement、并发一致性的多 Agent 版本尚无直接证据。
4. Privacy 与 Auditability 只能表述为可测泄露面和最小化证据集目标，不能表述为形式化隐私证明。
5. 上述目标能否同时满足，是 P2.5.1 及后续实验要回答的问题；本阶段不提前给出结论。
