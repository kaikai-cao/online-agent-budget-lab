# P1 — 方法定义与架构边界

## 1. 研究问题与范围

本研究问题表述为：

> 在 Agent 发起的高影响 IAM 变更中，Hybrid Architecture 能否同时保留 Desired-State Reconciliation 的目标状态管理能力，以及 Command-Driven Execution 的操作实例级授权、审计和恢复能力？

这是一个待验证问题，不是预设结论。P1 只整理 E.1–E.3 已有证据，不新增实验、不修改实现、不引入 ZKP/Halo2/Groth16。

研究场景限定为本地 SQLite SCIM Group-membership Provider Simulator 上的成员资格变更：

- `MemberPresent(M, G)` / `MemberAbsent(M, G)`；
- 强 ETag 作为 If-Match 前置条件；
- Ed25519 签名审批；
- Journal INTENT / RESULT；
- Provider 签名事件与 ExecutionReceipt；
- 故障注入：Provider 提交前崩溃、提交后响应丢失、审批撤销/消费竞态、外部 ETag 漂移。

所有结果都来自本地模拟器，不代表真实企业 SCIM 部署、分布式事务、形式化安全或生产性能。

## 2. 三种架构

| 架构 | 核心职责 | 操作实例级证据 | 本研究中的证据来源 |
|---|---|---|---|
| Command-Driven | 接收具体操作请求，验证审批，消费 nonce，调用 Provider，写 Journal 并验证 Provider evidence | 有 | E.1、E.1.1、E.1.1.1；E.2 的 COMMAND 双臂/多场景 |
| Desired-State | 观察当前状态，判断目标是否满足，构造具体请求；目标已满足时可跳过执行 | 不天然具备 | E.2 的 DESIRED 系列；E.2.1 生命周期个案 |
| Hybrid | Desired-State 负责观察与目标判断；一切实际 IAM mutation 交给 Command Executor 执行 | 有，前提是执行路径不被绕过 | E.3 源码边界审计 + H1–H4 运行时调用栈 |

Hybrid 不是把两种模式简单拼接。它的关键分工是：

1. Reconciler 只读状态、判断目标、构造请求；
2. Reconciler 不直接调用 `ProviderSimulator.dispatch()`；
3. 实际 mutation 只经 `RemoteIamCommandExecutor.execute()`；
4. Command Executor 重新验证请求与审批绑定、消费 nonce、写 INTENT、调用 Provider、验证 Provider evidence、写 RESULT；
5. Desired-State 的观察结果不得冒充一次已授权的状态变更证据。

## 3. 概念定义

### 3.1 Target satisfaction

`target_satisfied` 表示在某个观察点，目标成员资格谓词是否成立。它只描述状态：

\[
\text{target\_satisfied} = \mathbf{1}[\text{member} \in \text{group.members}]
\]

对 `MemberAbsent` 则取反。目标成立可能来自本次操作、历史操作、外部主体，或从未需要操作。因此：

> **Target satisfied ≠ 本次审批成功执行，更 ≠ 本次审批导致了状态变化。**

### 3.2 Approval consumption

`approval_consumed` 表示审批 nonce 是否在 `approval_consumption` 账本中有消费记录。审批注册表中的 `status` 与消费账本是独立字段；审批可仍显示 `ACTIVE`，但其 nonce 已被消费，因而不能再授权新的请求实例。

未消费也不等于可任意复用：如果请求摘要、ETag、成员、操作或 request_ref 改变，旧审批仍会因上下文不匹配而失败。

### 3.3 Approval-caused mutation

`approval_caused_mutation` 表示本次被测量的授权实例是否导致了实际状态变化。它必须由操作链证据支持，不能从 `target_satisfied` 推导。

NO_CHANGE、CONFLICT、REJECTED、已满足目标后的跳过，都不构成 approval-caused mutation。

### 3.4 Provider dispatch 与 State mutation

- `provider_dispatch`：向 Provider 发起操作的次数。
- `state_mutation`：Provider 状态实际改变的次数。

一次状态变更可以伴随多次 dispatch，例如响应丢失后的重试；这是 at-least-once 请求投递加幂等状态变更，不是重复 mutation。

### 3.5 Journal INTENT / RESULT

- INTENT：操作实例开始执行的持久化记录；
- RESULT：操作结果、Provider 证据和签名收据的持久化记录。

同一 `operation_id` 的 INTENT 在 Journal adapter 中最多一条。重试同一操作复用该 INTENT，不制造第二个操作实例。

### 3.6 Provider Evidence

`provider_evidence` 指经过验证的 Provider 签名事件，且事件字段必须与具体请求和审批绑定，包括：

- `request_ref` / `request_digest`
- `txn` / `jti`
- `operation` / `member_id` / `group_id`
- `outcome` / `reason_code`
- `version_before` / `version_after`
- tenant / client / endpoint_scope

仅有签名但语义字段不匹配，不能算有效证据。

### 3.7 Recovery

本研究中的 recovery 指**对原操作实例的结果恢复**，即使用原 `operation_id`、原请求承诺和原 Provider 证据恢复结果，而不是重新创建一个操作。

Desired-State 在响应丢失后通过再次观察发现目标已满足，这解释了最终状态，但不等于恢复了原 Journal RESULT。论文中必须区分：

- `RECOVERED_ORIGINAL_RESULT`
- `STATE_SATISFIED_WITHOUT_ORIGINAL_JOURNAL_RESULT`

## 4. 信任边界

### 4.1 Command-Driven

可信部分：

- Command Executor 正确执行审批验证、消费、Journal 和 Provider evidence 校验；
- Provider 本地数据库事务与签名密钥实现符合模拟器定义。

不可信/不假设部分：

- 不假设真实企业 SCIM 部署；
- 不假设跨系统分布式事务；
- 不假设 exactly-once 投递；
- 不假设外部响应一定可达。

### 4.2 Desired-State

可信部分：

- 能读取 Provider 状态；
- 能依据目标谓词决定是否构造请求。

不天然具备：

- 目标满足不产生审批消费；
- 目标满足不产生 Journal RESULT；
- 观察行为不证明因果归属。

### 4.3 Hybrid

Hybrid 的可信边界由 E.3 检查：

- Reconciler 源码中没有 `provider.dispatch`；
- 所有目标 mutation 的 dispatch 调用栈都包含 Command Executor `execute` 帧；
- Provider evidence 由 Command Executor 验证后写入 Journal RESULT；
- 旧审批在 ETag 漂移后不能绑定新请求。

范围外：

- 不声称形式化 soundness；
- 不声称匿名性或隐私；
- 不声称 ZKP 必要性；
- 不声称生产可用或性能优势。

## 5. 研究假设（待证伪）

- **H1（观察/执行分离）**：Desired-State 的目标满足判断不天然消费审批，也不天然产生操作实例证据。
- **H2（实例证据）**：Command-Driven 执行能保留实例级 Journal 与 Provider evidence，并在响应丢失后恢复原操作结果。
- **H3（边界保持）**：Hybrid 在所有实际 mutation 上保持 Command Executor 路径，同时保留 Desired-State 避免无意义操作的能力。
- **H4（生命周期安全）**：未消费的旧审批不能在外部状态漂移后被重绑到新的 ETag 请求。

这些假设目前分别有 E.2/E.2.1/E.3 的支持，但 H3 的三架构公平比较尚未完成。

## 6. 指标口径

见 `metric_dictionary.json`。核心原则是：

1. `NOT_MEASURED` 不得写成 0；
2. 组件测试次数不得写成独立实验样本数；
3. `target_satisfied`、`approval_consumed`、`approval_caused_mutation` 必须分列；
4. `provider_dispatch` 与 `state_mutation` 必须分列；
5. `provider_evidence` 只有在验签并完成语义绑定后才记为 `VERIFIED`；
6. `recovery_outcome` 区分原结果恢复与仅状态观察满足。
