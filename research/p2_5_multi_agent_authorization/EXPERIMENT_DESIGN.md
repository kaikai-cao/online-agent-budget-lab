# P2.5.0 — EXPERIMENT DESIGN

## 0. 设计原则

本文件只设计后续实验，不填写任何虚构结果。所有数值指标均为“待测量”或“预期输出类型”，不是实验结论。

实验目标：

- 验证多 Agent 授权模型中的关键判据是否可实现；
- 通过攻击样本区分“单个 Agent 合法”与“组合行为合法”；
- 评估并发状态机制能否阻止重复执行和预算超限；
- 评估 verifier 可见信息的最小化与审计充分性之间的张力。

P2.5.0 不运行实验、不实现电路、不创建 benchmark 数据。

---

## 1. 通用实验口径

### 1.1 输入生成

- 所有合法样本从明确定义的 witness/scope/delegation/task/state fixture 生成；
- 所有攻击样本由合法样本做单字段或组合字段扰动得到；
- 每个样本标注唯一 `case_id`、`variant_id`、攻击类型和期望判定；
- 随机性使用固定 seed 列表，便于复现；不得用“随机看起来合理”代替显式生成规则。

### 1.2 判定口径

| 判定 | 含义 |
|---|---|
| `ACCEPT` | 合法样本通过全部验证判据 |
| `REJECT_RELATION` | 关系约束不满足 |
| `REJECT_BINDING` | 授权/请求/任务/执行绑定不一致 |
| `REJECT_STATE` | 状态、nullifier、epoch 或 version 不满足 |
| `REJECT_TRUST` | issuer/key/VK/config 信任根错误 |
| `INCONCLUSIVE` | 实验实现或证据不足，不能判定；不得改写为通过 |

### 1.3 测量指标

- 功能：`accepted`、`rejected`、按拒绝原因分类计数；
- 正确性：合法样本假阴性与攻击样本假阳性；
- 规模：witness 数、public input 数、constraint/gate/row 数（按后端分别记录，不跨后端排名）；
- 成本：proof generation / verification latency 与 artifact size（若后续实现并测量）；
- 隐私：verifier 可见字段数、payload 字节数、可链接标识数量、模拟攻击者链接成功率；
- 状态：accepted transitions、total spent、version monotonicity、nullifier uniqueness。

---

## 2. E1：委托链深度与权限约束传递

### 2.1 研究假设

- H1：逐边 non-amplification 与固定深度上限可以拒绝所有权限扩张样本；
- H0：若只检查末端 Agent 权限而不检查路径，扩张样本可能被接受。

### 2.2 实验变量

| 变量 | 取值 |
|---|---|
| `path_depth` | `0, 1, 2, 3, 5`；根 `max_depth = 3`，`remaining_delegation_depth` 随路径递减 |
| Scope 权限变化 | equal、strict-narrow、widen-op、widen-target、widen-resource、widen-role |
| DelegationState 变化 | path_depth 重置、remaining 增大、expiry 逆序、policy_version 不一致、single_op_cost_cap 扩张 |
| 预算分配 | `sum(child_allocations) <= parent_remaining_budget` 合法/超额；嵌套 `remaining_budget` 传递正确/错误 |
| 委托关系 | 单一链、跨分支、跳过父节点 |
| 时间来源 | 可信时钟/可信 epoch 合法；无可信时钟或陈旧 epoch 不可判定 |
| 凭据 | 合法签名/attestation、伪造签名、parent/child/scope 承诺不匹配、nonce 重用 |
| 撤销 | 无撤销、祖先被撤销、仅末端被撤销；撤销 epoch 新鲜/陈旧 |

### 2.3 对照组

- 控制组：`path_depth=0`，root authorization 直接执行；
- 合法组：每条边 Scope 严格缩小或等于父 Scope，`path_depth ≤ max_depth`、`remaining_delegation_depth ≥ 0`、expiry/预算分配正确、凭据可验证；
- 攻击组：Scope 扩张、path_depth 重置或 remaining 增大、expiry 扩大、policy_version 不一致、兄弟预算分配超额、凭据伪造或 nonce 重用、撤销祖先仍在路径中。

### 2.4 输入规模与生成

- Agent 数：`2..6`；
- Scope 维度固定为 `op_set`、`target_set`、`resource_set`、`role_set`；DelegationState 另列 `path_depth`、`remaining_delegation_depth`、`expiry`、`policy_version`、`single_op_cost_cap`、`allocation`、`remaining_budget` 与凭据字段；
- 每个变量组合生成至少 3 个 fixture 变体，改变 blinding/nonce 但不改变语义；
- 合法与攻击样本数量在后续实现时固定写入清单。

### 2.5 成功 / 失败 / 攻击样本

- 成功：完整合法委托链执行；
- 失败：root 不存在、路径断裂、签名/VK 错误；
- 攻击：子节点 Scope 扩张、path_depth 重置或 remaining 增大、expiry 逆序、策略版本不一致、single_op_cost_cap 扩张、兄弟分配超额、伪造凭据/nonce 重用、祖先撤销、跳过父节点继承。

### 2.6 预期输出

- 合法链输出 `ACCEPT`；
- 所有扩张与绕过样本输出 `REJECT_RELATION` 或 `REJECT_BINDING`；
- 记录不同深度下的规模与成本曲线，但不做跨后端排名。

### 2.7 能支持或否定什么

- 支持：委托权限扩张可以被局部约束捕获；
- 否定：如果扩张样本被接受，说明 scope 子集或路径绑定不完整；
- 不能证明：形式化 soundness 或通用匿名性。

---

## 3. E2：多 Agent 权限交集与协作越权检测

### 3.1 研究假设

- H1：把参与方 scope 与任务分解显式绑定后，可以拒绝“各自合法但组合非法”的样本；
- H0：仅验证每个 Agent 单独授权无法阻止协作越权。

### 3.2 实验变量

| 变量 | 取值 |
|---|---|
| 参与方数量 | `n = 2, 3, 5` |
| 组合模式 | joint action、partitioned subtask |
| scope 组合 | intersection 合法、union 合法但 intersection 非法、单方合法多方非法 |
| 任务结构 | 单动作、2 子任务、5 子任务 |
| 参与方集合 | 固定、缺失一方、替换一方、增加未授权方 |
| 串通行为 | 无串通、共享授权材料、交换角色/凭据、拆分或替换任务清单、组合合法权限执行未授权动作 |
| 成本语义 | `single_op_cost` 合法/超过 `min(single_op_cost_cap_i)`；不将其计为共享预算消费 |

### 3.3 对照组

- 单 Agent 基线：仅一个 Agent 执行同一动作；
- 合法交集组：最终动作属于所有参与方 scope；
- 合法分解组：每个子任务由具备对应角色的 Agent 执行；
- 攻击组：用 union 冒充 intersection、替换子任务列表、缺失必需参与方、串通交换角色/凭据、把多个合法权限组合成未授权动作。

### 3.4 输入规模与生成

- 每个 Agent 的 scope 以位向量或固定字段集合表示；
- 子任务列表由 root task digest 固定；
- 攻击样本只改变一个字段，避免无法归因；
- 记录参与方承诺与任务摘要，不公开完整身份表。

### 3.5 成功 / 失败 / 攻击样本

- 成功：joint 或 partition 模式下合法任务执行；
- 失败：任务摘要不匹配、参与方签名错误；
- 攻击：某 Agent 使用其他 Agent 的角色、最终动作仅在 union 中、子任务列表被替换、串通共享授权材料或组合合法权限执行未授权动作。

### 3.6 预期输出

- 合法交集与合法分解样本 `ACCEPT`；
- union 冒充 intersection、角色错配、参与方缺失样本 `REJECT_BINDING` 或 `REJECT_RELATION`；
- 输出参与方数量、scope 维度与规模/成本变化。

### 3.7 能支持或否定什么

- 支持：组合语义必须显式进入关系，而不是由单 Agent 合法性隐含；
- 否定：若交集样本可通过而 union 攻击也通过，说明组合约束未闭合；
- 不能证明：所有协作场景都适合交集模型。

---

## 4. E3：并发授权资源使用与状态一致性

### 4.1 研究假设

- H1：状态版本、nullifier 与预算消耗在同一原子边界内可以阻止并发超额使用；
- H0：仅依赖本地幂等或单条 receipt 无法阻止跨 Agent 重复消费。

### 4.2 实验变量

| 变量 | 取值 |
|---|---|
| 并发请求数 | `K = 2, 4, 8, 16` |
| 预算上限 | `limit = 10`，成本 `cost ∈ {1,2,5}`；区分 `single_op_cost_cap`、委托树 `allocation` 与共享状态 `used` |
| 委托树分配 | `sum(child_allocations) <= parent_remaining_budget` 合法/超额；嵌套 `remaining_budget` 正确/错误 |
| 状态 | 当前 version、旧 version、回滚快照 |
| nullifier | 全新、同 nullifier 同 binding、同 nullifier 不同 binding |
| 存储 | 同库、独立库、模拟回滚库 |

### 4.3 对照组

- 串行基线：请求顺序执行；
- 同库并发：共享 SQLite 事务串行化；
- 独立库并发：无共享事务；
- 状态根组：使用提交 state root；
- 陈旧状态组：使用旧 state root。

### 4.4 输入规模与生成

- 每个请求生成唯一 `operation_id` 与 binding，除刻意构造的重放样本；
- 并发用固定 barrier 或调度脚本启动；
- 记录 started_at、finished_at、state version、nullifier、binding；
- 不引入外部真实 API。

### 4.5 成功 / 失败 / 攻击样本

- 成功：预算内请求成功，状态版本单调递增；
- 失败：预算不足、binding 错误；
- 攻击：双花、同 nullifier 不同 binding、旧 state root、回滚快照后重放、兄弟节点分配总额超过父剩余预算。

### 4.6 预期输出

- 成功请求总成本不超过 `limit`；
- 同 nullifier 不同 binding 至多一个成功；
- 独立库或回滚场景不得被标为全局防重放通过；
- 委托树分配超额在委托阶段拒绝；若分配合法但并发消费超额，则归因于状态模块而非 A+B 关系；
- 输出 accepted transitions、冲突拒绝数、版本单调性和延迟分布。

### 4.7 能支持或否定什么

- 支持：并发一致性需要原子状态转移与 nullifier 登记；
- 否定：若并发样本出现超额消费，说明状态边界不完整；
- 不能证明：外部工具 at-most-once、抗管理员级回滚或形式化线性一致性。

---

## 5. E4：授权隐私与审计信息泄露评估

### 5.1 研究假设

- H1：通过承诺和最小化公开实例，可以在保持审计判定能力的同时减少直接身份/协作关系泄露；
- H0：若审计必须看到完整委托路径，则隐私目标与审计目标冲突严重。

### 5.2 实验变量

| 变量 | 取值 |
|---|---|
| 可见模式 | 完整路径、路径承诺、scope 承诺、最小化 verifier 视图 |
| 公开字段 | O2 五输入、delegation root、scope commitment、task digest、state root |
| 攻击者知识 | 仅公开视图、已知部分 Agent 集合、已知部分 scope、观察多次执行 |
| 审计任务 | 验证合法、检测篡改、检测撤销后执行、检测越权组合 |

### 5.3 对照组

- 完整披露基线：审计者获得完整身份与委托路径；
- 最小化组：只获得验证所需承诺与摘要；
- 过度隐藏组：缺少必要绑定，审计无法完成。

### 5.4 输入规模与生成

- Agent 数 `3..8`；
- 每个 Agent 生成稳定标识与随机化视图；
- 构造多次执行轨迹，包含重复 Agent、重复 scope 与不同 blinding；
- 攻击者模拟只使用公开视图与显式给定的背景知识；可额外给定串通 Agent 集合合并后的观察视图。

### 5.5 成功 / 失败 / 攻击样本

- 成功：最小化视图下审计判定与完整披露基线一致；
- 失败：必要绑定缺失导致审计无法判定；
- 攻击：通过公开 tag 关联同一 Agent、通过 scope 边界枚举恢复权限、通过版本号推断活动频率。

### 5.6 预期输出

- verifier payload 字段数与字节数；
- 可链接标识数量；
- 模拟攻击者链接成功率；
- 审计判定一致性；
- 明确列出仍可推断的信息，不写“完全匿名”。

### 5.7 能支持或否定什么

- 支持：审计信息可以最小化，且不必然要求完整委托路径；
- 否定：若最小化视图无法完成篡改检测，则说明公开字段不足；
- 不能证明：形式化 ZK、匿名性或不可关联性。

---

## 6. 实验之间的依赖关系

```text
E1 委托不扩张 ─┐
               ├─> 组合最小关系候选 ─> E4 隐私/审计评估
E2 权限交集 ───┘

E3 并发状态 ───> 独立模块候选，不阻塞 E1/E2 的最小模型验证
```

- E1 与 E2 是 P2.5.1 的核心前置实验；
- E3 可在独立状态模块中研究，不应阻塞最小授权关系的定义；
- E4 贯穿所有机制，不应最后才补。

---

## 7. 禁止事项

- 不提前填写任何 PASS / FAIL 结果；
- 不把模拟链接成功率写成形式化隐私证明；
- 不跨证明系统做性能排名；
- 不复用 P2.4.5 性能数字作为多 Agent 实验结果；
- 不把 Receipt/Journal 验签写成执行真实性；
- 不在本阶段实现电路或创建新 benchmark 数据。
