# BUDGET_ALLOCATION_AND_CONCURRENCY

| 项 | 内容 |
|---|---|
| 阶段 | P2.5.1-A — 最小多 Agent 授权关系与信任边界设计 |
| 基线 | `f4c795a37d30abf99b4efd18171dbca77f879667` |
| 状态 | 研究设计，未实现电路、协议或业务代码 |
| 主题 | 预算守恒、Allocation Ledger、状态版本、并发更新、撤销与回收 |

本文档把 P2.5.0-R1 的预算层级转化为可实现的机制。核心原则是：**密码学证明可以约束局部授权关系，但不能替代状态新鲜性、原子性和并发一致性。** 父节点 A 有 100 预算、B 和 C 同时各申请 80 的反例必须靠版本化原子状态更新解决，不能靠两个独立局部 ZKP 各自通过来解决。

---

## 1. 三种预算语义必须分开

| 语义 | 字段 | 含义 | 是否等于实际消费 |
|---|---|---|---|
| 单次操作成本上限 | `single_op_cost_cap_i` | 一次动作允许的最大成本，属于 DelegationState | 否 |
| 委托树预算预留/分配 | `allocation_i`、`remaining_budget_i` | 父节点向子节点划出的额度，属于委托状态/Allocation Ledger | 否 |
| 共享预算实际消费 | `State.used` | 执行成功后原子扣减的实际使用量 | 是 |

沿用 P2.5.0-R1：`State σ = (version, used, limit, consumed_nullifiers, epoch)`；`State.used` 与 `allocation_i/remaining_budget_i` 不同，见 `research/p2_5_multi_agent_authorization/MULTI_AGENT_AUTHORIZATION_MODEL.md:250-284`。逐边 `child_budget <= parent_budget` 不足以保证全局预算守恒，兄弟节点分配约束为：

```text
sum(child_allocations) <= parent_remaining_budget
```

---

## 2. Allocation Ledger 数据模型

### 2.1 节点预算账户

```text
AllocationAccount_i = (
  node_id,                 -- parent allocation id 或 root budget id
  allocation_id,           -- 本账户自身的分配记录 id
  parent_allocation_id,    -- 根节点为空
  A_i,                     -- 本节点总分配额度
  U_i,                     -- 本节点自身已实际消费
  L_i,                     -- 已锁定给子节点或回收流程的额度
  F_i,                     -- 当前可自由分配余额
  version_i,               -- 本账户状态版本
  epoch_i,                 -- 最近可信状态更新时间
  state_commit_i           -- Commit(A_i, U_i, L_i, F_i, version_i, epoch_i)
)
```

守恒不变量：

```text
A_i = U_i + L_i + F_i
F_i >= 0
```

其中 `L_i` 包括：

- 状态为 `PENDING` 或 `COMMITTED` 的子节点分配；
- 已过期/撤销但尚未完成 `RECLAIM` 的冻结额度。

因此 `available_i = F_i`。任何新分配必须从 `F_i` 扣减并转入 `L_i`；任何实际消费必须从 `L_i` 或 `F_i` 中扣除合法部分并转入 `U_i`，不得改变 `A_i` 总额。

### 2.2 分配事件

```text
AllocationEvent = (
  event_id,
  event_type,              -- RESERVE / COMMIT / CONSUME / EXPIRE / REVOKE / RECLAIM
  parent_allocation_id,
  child_allocation_id,
  amount,
  expected_parent_version,
  new_parent_version,
  credential_commit,
  operation_id,            -- CONSUME 时绑定
  epoch,
  prev_event_digest,
  event_digest,
  ledger_signature
)
```

Allocation Ledger 是追加式事件序列。每条事件必须由状态服务签名，且 `event_digest` 覆盖全部字段；事件链以 `prev_event_digest` 串联，便于审计重放。

### 2.3 子节点分配状态机

```text
PENDING → COMMITTED → CONSUMED
                ↘ EXPIRED → RECLAIMED
                ↘ REVOKED → RECLAIMED
```

- `PENDING`：已锁定额度但尚未完成执行绑定；
- `COMMITTED`：分配生效，可用于执行；
- `CONSUMED`：已与某次 `operation_id` 绑定并完成实际消费；
- `EXPIRED` / `REVOKED`：不再允许新执行，但未消费部分不能立即被父节点和子节点同时视为可用；
- `RECLAIMED`：父节点通过版本化事件正式回收未消费额度，状态才回到 `F_parent`。

---

## 3. 预算守恒关系

### 3.1 同级分配

对父节点 `p` 的同一次状态版本 `v`：

```text
Σ amount(child_i) <= F_parent(v)
```

每个子分配写入后：

```text
F_parent' = F_parent - amount(child)
L_parent' = L_parent + amount(child)
A_parent = U_parent + L_parent' + F_parent'
```

### 3.2 嵌套委托

子节点 `c` 的额度 `A_c` 来自父节点分配：

```text
A_c = amount(parent → child)
F_c = A_c - U_c - L_c
Σ amount(grandchild_j) <= F_c
```

可递归写成：

```text
child.remaining_budget = child.allocation - sum(grandchild_allocations)
```

但这只描述分配层；实际消费必须额外更新 `U_child`，不能把 `remaining_budget` 当成可重复消费的“余额副本”。

### 3.3 实际消费

对一次合法执行：

```text
cost <= single_op_cost_cap_exec
cost <= F_executor_or_allocation_available
U_i' = U_i + cost
F_i' = F_i - cost        -- 若从本节点自由余额直接消费
```

若消费来自某条 `COMMITTED` 的子分配，则该分配转为 `CONSUMED`，`L_parent` 减少，`U_child` 增加。必须在同一版本化事务中完成，不能先消费后补记。

### 3.4 撤销、过期与回收

- 已 `CONSUMED` 的部分不回收；已提交 Receipt 不因之后撤销自动消失。
- 只有 `EXPIRED`/`REVOKED` 且未消费的额度可回收。
- 回收事件必须绑定被回收的 `child_allocation_id`、`amount`、父节点 `expected_version` 与 `new_version`。
- 回收完成后，`L_parent -= amount`、`F_parent += amount`；子节点状态标记 `RECLAIMED`，不得再用于 PoP 或执行。
- 回收与新分配必须在同一原子边界竞争； stale version 的回收请求必须失败。

---

## 4. 100 / 80 / 80 并发反例

### 4.1 场景

```text
父 Agent A：A_A = 100，U_A = 0，L_A = 0，F_A = 100，version = 7
子 Agent B 请求 allocation = 80，expected_version = 7
子 Agent C 请求 allocation = 80，expected_version = 7
```

若 B 和 C 各自读取版本 7 的旧状态，分别做局部检查 `80 <= 100`，都可能通过。若没有版本化原子更新，就会形成 160 的超额分配。

### 4.2 本设计的处理

Allocation Ledger 对父节点账户使用 `BEGIN IMMEDIATE` 或等价的 CAS 事务：

```text
UPDATE allocation_accounts
SET F = F - :amount, L = L + :amount, version = version + 1
WHERE allocation_id = :parent AND version = :expected_version
```

并要求 `rowcount/changed == 1`，否则拒绝。

时序：

| 步骤 | B 请求 | C 请求 | Ledger 状态 |
|---|---|---|---|
| 1 | 读取 v=7，F=100 | 读取 v=7，F=100 | v=7，F=100 |
| 2 | 提交 RESERVE(B,80,expected=7) | — | v=8，F=20，L=80，B=COMMITTED |
| 3 | — | 提交 RESERVE(C,80,expected=7) | CAS 失败：`REJECT_STATE` 版本冲突 |
| 4 | — | 重新读取 v=8，F=20 | 20 < 80，拒绝 `REJECT_STATE` |
| 5 | 可选：C 改为 20 并使用 expected=8 | — | v=9，F=0，L=100 |

最终分配总额最多 100，不会是 160。若 C 的 proof 仍然基于 v=7，即使证明“80 ≤ 100 at v=7”也无效，因为执行门禁会检查 `state_version` 是否为当前版本并拒绝 stale proof。

### 4.3 必须同时具备的条件

1. 请求携带 `expected_parent_version`；
2. 状态服务原子检查 version 与 `F >= amount`；
3. 更新时把 version 推进，并把分配事件写入同一事务；
4. 冲突请求返回明确 `REJECT_STATE` 和当前版本，调用方必须刷新后重新评估；
5. 证明中绑定 `allocation_state_commit` 或 `state_version`，使 stale proof 不能自动适配新状态。

缺少任一条都不能声称解决并发超额分配。

---

## 5. 机制比较与选择

| 方案 | 实际优点 | 限制 | 本阶段判断 |
|---|---|---|---|
| 中心化原子分配服务 | 语义直接；可复用现有 SQLite `BEGIN IMMEDIATE` 与主键唯一约束；容易审计 | 单点可用性与信任；多服务扩展复杂 | **作为基础层选择** |
| 版本号 CAS / 乐观并发 | 适合多请求竞争；冲突可检测；与 D11.3 `cas_commit` 同构 | 调用方必须处理冲突和重试；stale proof 需显式拒绝 | **与中心化服务组合选择** |
| 追加式 Allocation Ledger | 历史分配可重放；事件链可审计 | 仅追加本身不阻止并发写入；需要 CAS/锁保证顺序 | **作为审计层选择** |
| 承诺状态 + ZKP | 可隐藏具体额度/路径；可证明局部守恒关系 | 不提供当前版本、原子写入或新鲜度；仍需状态服务 | 作为隐私扩展，不作为并发解决方案 |
| 两阶段预留 + TTL | 可处理跨服务协调；超时可回收 | 实现复杂；悬挂预留与时钟依赖带来新状态 | P2.5.1-B 评估，不进入最小版 |
| 分布式共识 / 工具端 fencing | 可扩展到多状态服务或执行资源 | 当前仓库未实现；复杂度高 | 未来路线，不选入最小版 |

最终最小设计不是五选一，而是分层组合：

```text
原子服务（顺序与互斥）
  + 版本 CAS（拒绝 stale 更新）
  + Allocation Ledger（历史可审计）
  + ZKP 承诺绑定（局部关系可验证）
```

---

## 6. 谁维护状态、怎样验证历史

### 6.1 状态维护者

- 由可信 Allocation Ledger Service 维护 `AllocationAccount` 与事件链；
- 当前仓库没有 Allocation Ledger；可参考但不得直接冒充复用：
  - `src/online_budget/coordinator.py:410-500`：D10 消费路径以 `BEGIN IMMEDIATE`、quota 检查和 CAS 式 `used_count` 更新提交；
  - `experiments/d11_3_c_coordinator/src/state_store.rs:610-666`：`cas_commit` 比较 `C_old`、检查 nullifier、版本 `checked_add(1)`、条件 UPDATE 并校验 `changed == 1`；
  - `src/online_budget/execution_store.py:31-35,92-138`：`operation_id` 主键与内容敏感冲突检测。
- 这些机制证明“当前代码库具备可借鉴的并发控制原语”，但不证明“多 Agent 分配已经实现”。

### 6.2 历史验证

独立审计者可以：

1. 从 genesis 事件开始重放 `AllocationEvent`；
2. 验证 `prev_event_digest` 链与 `ledger_signature`；
3. 验证每个事件的 `expected_parent_version` 与重放出的当前版本一致；
4. 验证 `A = U + L + F` 不变量；
5. 验证每条 `CONSUME` 关联的 `operation_id` 唯一且对应 Receipt/Journal 记录存在。

没有外部单调锚点时，管理员级数据库与密钥联合回滚仍无法检测；当前 E0 明确不提供抗回滚保证，见 `docs/E0_TRUST_ASSUMPTIONS_FREEZE.md:303-311`。外部 checkpoint 是未来增强，不在本阶段声称具备。

---

## 7. ZKP 与状态服务的责任边界

| 责任 | ZKP 可承担 | 状态服务必须承担 |
|---|---|---|
| Scope 四维非扩张 | 是，约束集合承诺/位向量关系 | 否 |
| 深度/expiry/policy/cost cap 转换 | 是，约束字段关系 | 提供可信 epoch 与撤销状态 |
| 委托凭证承诺一致性 | 是，约束 `credential_commit` 与字段 | 验签父签名与 Issuer attestation |
| `sum(child_allocations) <= parent_available_at_version` | 可证明局部关系相对于某个承诺状态成立 | 证明该 version 是当前版本，并原子写入 |
| 并发冲突处理 | 否 | 是，CAS / 锁 / 冲突响应 |
| nullifier 唯一消费 | 可证明 witness 中 nullifier 与请求绑定 | 在共享状态中原子登记；当前仅本地边界 |
| 历史分配记录 | 可证明某事件摘要被绑定 | 维护追加式 ledger 与签名链 |
| 执行真实性 | 否 | 也不由 Journal/Receipt 证明 |

---

## 8. 错误与重试策略

| 错误 | 触发 | 处理 |
|---|---|---|
| `REJECT_RELATION` | Scope/深度/状态转换不满足 | 不重试，修改委托语义后重新签发 |
| `REJECT_BINDING` | credential/task/allocation 承诺不匹配 | 不重试，重新构建请求 |
| `REJECT_TRUST` | 父签名、Issuer attestation、PoP 验签失败 | 不重试，进入审计 |
| `REJECT_STATE` | version 冲突、预算不足、过期/撤销/已回收 | 刷新状态；仅预算不足或版本冲突可重新评估 |
| `INCONCLUSIVE` | epoch/状态服务不可得或链不可验证 | 停止执行，等待可信服务恢复 |

---

## 9. 待 P2.5.1-B 明确

1. `AllocationAccount` 的精确字段编码与 `state_commit` 域分隔；
2. 单一父账户 CAS 与多账户 joint lock 的 schema；
3. `PENDING` 的 TTL、超时释放与幂等键；
4. 事件链签名密钥与 checkpoint 策略；
5. 证明中公开 `state_version` 还是 `state_commit`，以及隐私代价；
6. 与 O2 nullifier 本地消费的组合顺序；
7. 冲突重试是否重新生成 proof，以及 stale proof 的失效标记；
8. 撤销/回收与已提交 Journal 事件的对账规则。
