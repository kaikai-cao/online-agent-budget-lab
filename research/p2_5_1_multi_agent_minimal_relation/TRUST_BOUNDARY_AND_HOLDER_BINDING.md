# TRUST_BOUNDARY_AND_HOLDER_BINDING

| 项 | 内容 |
|---|---|
| 阶段 | P2.5.1-A / A.1 预算层级守恒修正 |
| 基线 | P2.5.1-A: `f4c795a37d30abf99b4efd18171dbca77f879667`；A.1: `11f09acbc695f63a360c45425790b31b846cd0b` |
| 状态 | 研究设计，未实现电路、协议或业务代码 |
| 主题 | 凭证真实性、Agent Holder Binding、PoP、串谋假设与信任边界 |

本文档回答：谁签发凭证、如何验证凭证来自可信签发者、凭证如何绑定子 Agent 公钥、执行时如何证明持有私钥、凭证被复制或 Agent 主动共享私钥时系统能提供什么保证。本阶段不声称已实现，也不声称密码学能阻止持有者主动泄露私钥。

---

## 1. 四种身份关系的严格区分

| 概念 | 形式 | 回答的问题 | 失败时表现 |
|---|---|---|---|
| 身份认证 | `Registry(agent_id) → public_key, key_id, status, epoch` | 这个 Agent 的公钥是什么、当前是否活跃 | 未知/撤销 Agent 不能注册为新委托或被授权执行 |
| 委托授权 | `DelegationCredential(parent → child, scope, state)` | 子 Agent 是否获得某个有限权限 | 越权 Scope、深度绕过、expiry 延长、伪造父签名均拒绝 |
| 持有者证明 | `PoP(sk_child, credential_commit || request_commit || exec_nonce || epoch)` | 当前调用者是否控制子 Agent 私钥 | 仅有凭证文件但无私钥者不能通过执行门禁 |
| 实际执行授权 | `ExecutionAuthorization + request_commit + binding_digest` | 某个具体操作是否可按既有执行链调用 | 请求字段不匹配、预算/幂等失败、Receipt 验签失败 |

不能用“凭证签名正确”替代“PoP 正确”；也不能用“PoP 正确”替代“操作在授权范围内”；Receipt 自签更不能替代外部工具执行真实性。

---

## 2. 谁签发、谁验证

### 2.1 推荐的最小方案

本阶段选择：

> **父 Agent 签名委托边 + 可信 Delegation Issuer 背书 + 链外 PoP + 证明中绑定承诺。**

流程：

1. Agent Registry 注册并维护 `agent_id → public_key_commit, key_id, status, registry_epoch`。
2. 父 Agent 用注册私钥对委托边摘要签名：
   `sig_parent = Sign(sk_parent, parent_commit || child_commit || scope_commit || state_commit || nonce)`。
3. Delegation Issuer 验证：
   - 父/子 Agent 身份与状态；
   - 父签名；
   - Scope 四维非扩张；
   - DelegationState 转换；
   - nonce 未重用；
   - 当前策略版本与 epoch。
4. Issuer 签发 `issuer_attestation`：
   `Att = Sign(sk_issuer, credential_commit || issuer_id || issuer_epoch)`。
5. 执行时，子 Agent 对当前请求做 PoP：
   `pop = Sign(sk_child, credential_commit || request_commit || exec_nonce || epoch)`。
6. 新 Groth16 关系绑定 `credential_commit`、`request_commit`、`task_commit`、`allocation_id/state_version` 等承诺；不在电路内验证 Ed25519 签名。

### 2.2 为什么不选纯电路内签名验证作为最小方案

- 当前 O2 冻结关系只证明 Scalar 上 Poseidon 关系与编码后的字段关系，**不证明 SHA256 原像或签名**，见 `experiments/cross_proof_system_spec/O2_RELATION_SPEC.md:62-67`。
- 仓库已有 Ed25519 验签边界（ExecutorAuthorization / Receipt），没有已冻结的电路内 Ed25519 relation。
- 把签名方案、密钥生命周期与位分解纳入 Groth16 会显著扩大新 relation，不符合“先把状态模型、信任边界和证明关系定义正确”的阶段目标。
- 这不否认电路内签名验证的价值；它作为 P2.5.1-B 之后的对照路线保留。

### 2.3 可信签发者背书的责任

Issuer 不是证明者。它承担：

- 验证父签名与父子身份；
- 验证委托边语义；
- 防止 nonce 重用；
- 在发现伪造或撤销时对 attestation 停止背书。

Issuer 不承担：

- 证明子 Agent 私钥未导出；
- 证明 Allocation Ledger 当前版本最新；
- 证明外部工具执行；
- 证明 ZKP soundness 或隐私。

若 Issuer 失陷并与恶意 Agent 串通，可以签发错误 attestation；此时本文档的安全结论必须重新声明。

---

## 3. Holder Binding 与 PoP 协议

### 3.1 绑定对象

凭证绑定的是子 Agent 公钥承诺，而不是临时会话标识：

```text
child_commit = Commit(agent_id_child, public_key_child_commit, key_id_child)
```

凭证本身必须包含 `child_commit`，且 Issuer attestation 覆盖 `credential_commit`。复制凭证文本不会自动复制 `sk_child`。

### 3.2 PoP 挑战

```text
challenge = credential_commit || request_commit || exec_nonce || epoch
pop_signature = Sign(sk_child, challenge)
Verify(public_key_child, pop_signature, challenge) = ACCEPT
```

要求：

- `exec_nonce` 一次一用，绑定到 `operation_id`；
- `epoch` 来自可信时钟/epoch 服务；
- `request_commit` 包含操作、参数摘要、task、`allocation_id`/`allocation_state_commit` 与 agent 字段；
- PoP 由链外执行门禁验证，结果可作为审计事实记录，但不作为 Groth16 proof 的一部分。

### 3.3 能阻止什么

| 场景 | 是否通过 | 原因 |
|---|---|---|
| 攻击者复制凭证文件但无 `sk_child` | 拒绝 | PoP 验签失败 |
| 攻击者重放旧 PoP 到新请求 | 拒绝 | `request_commit`/`exec_nonce`/`epoch` 改变 |
| 恶意 Agent 把凭证交给另一个 Agent，但不出借私钥 | 拒绝 | 新 Agent 无法生成有效 PoP |
| 子 Agent 私钥被窃取 | 可能通过 | 持有私钥者能通过 PoP；需要密钥保护/轮换机制 |
| 子 Agent 主动把私钥共享给兄弟 Agent | 可能通过 | PoP 只证明密钥控制，不证明密钥唯一持有 |
| 父签名正确但子 Scope 扩张 | 拒绝 | Issuer 与新关系均检查 Scope 非扩张 |
| Issuer 被攻陷并签发错误 attestation | 当前模型不覆盖 | 属于可信根失陷，结论需重新声明 |

---

## 4. 机制比较

| 方案 | 机制 | 信任假设 | 隐私泄露面 | 成本/复杂度 | 本阶段判断 |
|---|---|---|---|---|---|
| 签名凭证 + 公钥绑定 + PoP | 父/Issuer 签凭证；执行时验证对请求挑战的签名 | 信任 Registry、Issuer、验签服务；不信任普通调用 Agent | 若公开 `agent_id`/公钥会泄露身份；可先公开承诺 | 链外验签成熟；新电路只处理承诺 | **选为最小方案** |
| 电路内签名验证 | 在 Groth16/Poseidon 友好签名中验证委托签名或 PoP | 信任电路与 setup；减少 Issuer 的链外背书责任 | 仍可能泄露路径/签名者可链接性，需承诺化 | 需新签名 relation、位分解和密钥生命周期；成本高 | 保留为后续对照，不选入最小版 |
| 可信签发者背书 | Issuer 验证后只发短时 attestation，证明中只绑定摘要 | 额外信任 Issuer 正确验证与撤销 | attestation 若含稳定标识会可链接；需最小化公开字段 | 链外简单，电路成本低 | 与方案 1 组合使用，不单独承担 PoP |
| 不可导出密钥（HSM/TEE/硬件钱包） | 私钥保存在受保护硬件，签名不出设备 | 信任硬件/安全 enclave/供应商与 Attestation | 硬件身份和环境度量可能可链接 | 部署与运维复杂；当前仓库明确未实现 | 不作为当前假设；未来可叠加 |

选择理由：当前系统已有 Ed25519 执行授权与 Receipt 验签边界，但没有电路内签名 relation；用链外签名验证承担身份认证和 PoP，用新 Groth16 关系承担委托/协作/承诺一致性，能把研究重点放在“授权语义是否正确”和“状态是否新鲜”，而不是先扩大密码学工程量。

---

## 5. 串谋与信任根

### 5.1 允许串通

沿用 P2.5.0-R1：任意 Agent 子集可串通，包括父子节点、同任务协作方、不同子任务承担者。它们可以：

- 共享授权材料；
- 交换角色或凭证；
- 拆分/替换任务清单；
- 把各自合法权限组合成未授权动作；
- 同时向父节点申请预算以制造超额分配。

### 5.2 仍假设可信的根

- Agent Registry 的身份注册与状态发布；
- Delegation Issuer 的 attestation 密钥与验证逻辑；
- Verifier 固定配置与 Setup/VK；
- 权威时钟 / epoch 服务；
- Allocation Ledger 的版本与原子更新服务；
- Journal 签名权威。

不能把“Agent 之间可串通”写成“所有信任根都可串通”。若任一信任根失陷，安全目标必须重新声明。

### 5.3 主动共享私钥的边界

系统能保证：在没有私钥的情况下，复制凭证不能通过 PoP；凭证承诺与请求绑定后，不能把一次合法 PoP 重放到另一个请求。

系统不能保证：在 Agent 主动共享或导出私钥时，阻止另一个持有者使用该密钥；区分同一私钥背后的真实人类/进程身份；在没有硬件保护时检测私钥复制。若要削弱这一风险，需要外部不可导出密钥假设与密钥轮换/撤销机制，当前阶段未实现，也不声称具备。

---

## 6. 凭证生命周期

| 状态 | 含义 | 允许动作 |
|---|---|---|
| `ISSUED` | Issuer 已背书，未绑定 Allocation Ledger 账户 | 可申请 allocation；不可执行 |
| `ALLOCATED` | 已绑定有效 `allocation_id` 与当前 `allocation_state_commit` | 可生成 PoP 与证明 |
| `SUSPENDED` | Registry/Issuer/状态服务标记挂起 | 不可新执行；已提交 Receipt 不自动消失 |
| `REVOKED` | 凭证或 Agent 被撤销 | 不可新执行；净额 `L+Q+F` 按版本化规则自底向上回收 |
| `EXPIRED` | `epoch > expiry` | 不可新执行；净额 `L+Q+F` 按版本化规则自底向上回收 |
| `CONSUMED` | nonce 或 allocation 已用于某次原子提交 | 不可重用；重试按幂等规则恢复原 Receipt |

状态转换由可信服务发布并经 epoch/ledger version 检查；冻结、回收与自底向上结算的具体账本语义见 `BUDGET_ALLOCATION_AND_CONCURRENCY.md`。ZKP 不提供时间新鲜度，也不自动判断某个撤销是否已生效。

---

## 7. 对 P2.5.1-B 的输入

1. 定义 `parent_commit`、`child_commit`、`credential_commit` 的精确 Poseidon 域与字段顺序；
2. 定义 PoP challenge 的 canonical encoding 与 nonce 存储；
3. 决定 Issuer attestation 是否作为私有 witness、公开承诺还是链下验签事实；
4. 定义 Registry / Issuer 撤销状态如何进入执行门禁；
5. 设计错误码：`REJECT_TRUST`、`REJECT_BINDING`、`REJECT_STATE`、`REJECT_RELATION`；
6. 评估未来电路内签名验证路线与当前链外验签路线的成本/信任差异；不提前得出性能结论。
