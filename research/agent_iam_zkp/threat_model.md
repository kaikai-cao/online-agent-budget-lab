# P2.0 — Agent-IAM ZKP 威胁模型与信任边界

## 0. 范围声明

本威胁模型服务于 P2.0 问题定义：

> 独立审计者能否验证 Agent 的某次具体 IAM 变更获得正确授权，同时减少对敏感身份和策略信息的依赖，并且不破坏操作实例级审计与恢复？

它只描述将要进入 P2.1 最小原型的目标系统，不描述已实现系统已经具备的性质。

本文件不声称：

- 授权证明证明 Provider 已执行；
- 零知识证明自动提供匿名性；
- Journal 与 Provider 之间具备跨系统原子性；
- 当前冻结实验具备 anti-rollback 或 exactly-once；
- ZKP 方案优于普通数字签名或 BBS。

---

## 1. 系统角色与信息流

```text
Issuer / Policy Authority
  | 签发凭证、发布策略承诺和状态根
  v
Approval Authority ──签发──> SignedApproval
  |                              |
  |                              v
  |                         Agent / Prover
  |                              | 生成 π_auth
  |                              v
  |                        Auditor / Verifier
  |                              | 检查 nullifier 账本
  |                              v
  |                     Authorization decision
  |
  +----(非同一证明路径)----> Command Executor
                                  |
                                  v
                         Provider Simulator / IAM Provider
                                  |
                                  v
                  ProviderEvent + Journal RESULT + Receipt
                                  |
                                  v
                          Recovery / Audit path
```

关键边界：

1. **授权路径**：Issuer / Approval → Agent → `π_auth` → Auditor。
2. **执行路径**：Command Executor → Provider → signed event → Journal/Receipt。
3. **桥接路径**：`id_op`、`h_bind`、`h_req`、`nul_appr` 等公开句柄把两条路径关联起来。

三条路径不能合并为“一次证明”。特别是：

\[
VerifyAuth = 1 \nRightarrow ProviderExecuted
\]

---

## 2. 受保护资产

| 资产 | 说明 | 泄露/篡改后果 |
|---|---|---|
| Agent 身份标识 | `agent_id`、DID、内部主体 ID | 跨请求画像，暴露组织角色 |
| 审批者身份 | issuer/approver 公钥或身份 | 推断审批链、责任人和组织结构 |
| 私有属性 | role、clearance、department、budget 等 | 敏感画像；小集合下可被推断 |
| 策略参数 | 阈值、成员集合、白名单、scope 规则 | 攻击者可绕过边界或推断主体 |
| 审批 nonce | `approval_nonce` | 可跨上下文链接审批；泄露后可协助重放 |
| nullifier 秘密 | `sk_null` | 泄露后可伪造 nullifier 或链接不同上下文 |
| IAM 操作字段 | `member_id`、`group_id`、`endpoint_scope`、`if_match` | 暴露目标对象与变更时序 |
| Provider 签名密钥 | Provider event 签名权 | 可伪造执行证据 |
| Issuer/Approver 密钥 | 凭证/审批签发权 | 可伪造授权证据 |
| Journal RESULT / Receipt | 恢复与审计证据 | 篡改可破坏实例归属 |
| 公开句柄 | `h_req`、`id_op`、`h_bind`、`nul_appr` | 本身设计为可公开，但会引入可链接性 |

---

## 3. 实体与信任假设

### 3.1 Issuer / Policy Authority

- **信任**：在签发凭证时正确核验属性；发布的策略承诺和状态根按其语义维护。
- **不信任点**：
  - 不应看到每一次 Agent 执行的具体操作实例；
  - 其私钥泄露或误签不在 ZKP 关系内自动解决；
  - 策略撤销的及时性取决于状态根更新频率。

### 3.2 Approval Authority

- **信任**：只对满足策略的具体请求签发审批。
- **不信任点**：
  - 不把审批内容本身公开给审计者；
  - 审批能绑定到具体 `approval_nonce` 和 `request_ref`；
  - 审批撤销与消费需要线性化；否则会出现 TOCTOU。

### 3.3 Agent / Prover

- **完全不可信**。
- 控制全部 witness，可能：
  - 伪造属性；
  - 替换请求字段；
  - 复用他人凭证或审批；
  - 重放旧 proof；
  - 提供有效授权证明但搭配错误 Provider event；
  - 试图选择有利的 nullifier。

### 3.4 Command Executor

- 执行路径上的受控组件。
- 本原型中它负责验审批、消费 nonce、dispatch、验证 Provider 证据、写 Journal。
- 在 P2 目标中，它不应被 `π_auth` 单独驱动而跳过执行证据检查。

### 3.5 IAM Provider

- **半可信**：拥有签名密钥，能产出看似自洽的 ProviderEvent。
- 可能：
  - 签出与实际状态变更不符的事件；
  - 重放事件；
  - 对同一请求签出不同 `txn` / `jti`；
  - 遗漏事件或响应丢失。
- 因此 Provider 签名必须做语义绑定，不能只验签。

### 3.6 Auditor / Verifier

- **honest-but-curious**。
- 能获得公开输入、proof、nullifier 账本、Journal/Receipt 证据。
- 目标是在验证授权与执行关联的同时尽量少看敏感字段。
- 不能假设审计者会忽略公开句柄带来的链接性。

### 3.7 Ledger / Nullifier Store

- 提供 nullifier 查询和写入。
- P2.0 不假设跨 Provider / Journal / Ledger 的原子提交。
- “验证成功”不等于“已消费”；消费必须由账本写入语义定义。

---

## 4. 攻击面

### A1 — 伪造授权

攻击者尝试在没有有效凭证/审批时生成 `π_auth`。

防御目标：

- 授权公钥 Merkle 成员性；
- 凭证签名验证；
- 审批签名验证；
- 策略满足关系。

### A2 — 审批实例替换

两份审批正文相同但 `approval_nonce` 或 `request_ref` 不同。攻击者尝试把 A 的 proof 用到 B。

防御目标：

- `h_appr` 覆盖审批对象和签名；
- `id_op` 覆盖 `h_appr` 与 `request_ref`；
- `h_bind` 覆盖 `h_req`、operation、member/group；
- 所有字段逐项相等，而非只比较内容摘要。

### A3 — 请求字段替换 / ETag 漂移

外部主体改变 group ETag 后，旧审批仍被用于新请求。

防御目标：

- `h_req = H(canonical(Q))` 包含 `if_match`；
- ETag 变化导致 `h_req` 变化；
- 旧审批的 `request_digest` 不再匹配。

### A4 — 重放

攻击者重复使用同一 proof 或同一审批多次 dispatch。

防御目标：

- `nul_appr` 由凭证绑定的秘密与审批 nonce 派生；
- 验证方检查并消费 nullifier；
- 明确 `tag_ctx` 决定跨上下文可链接/不可链接策略。

### A5 — 凭证共享与身份盗用

攻击者借用他人凭证或 nonce。

防御目标：

- `holder_commitment` 绑定 `sk_null`；
- credential key binding；
- 可通过撤销/状态根失效；
- 不宣称完全不可转移（nonce/secret 共享仍可能）。

### A6 — 属性与策略推断

审计者或被授权 verifier 通过多次合法证明推断私有属性。

防御目标：

- 隐藏属性与策略参数；
- 限制公开结果语义；
- 对 membership/小范围谓词做泄露说明；
- 不允许把失败 proof 当作可靠属性信息。

### A7 — Provider 伪证

Provider 签名有效，但事件字段与本次请求不一致。

防御目标：

- `R_exec_link` 逐字段绑定；
- `event_type` 与 `outcome` 语义一致；
- Provider key root 验证；
- 不把裸签名当作执行证据。

### A8 — Recovery 证据错配

Journal RESULT、Receipt、ProviderEvent 分属不同操作实例。

防御目标：

- `receipt.operation_id == id_op`；
- `receipt.binding_digest == h_bind`；
- `receipt.result == journal_result.result`；
- `journal_result.provider_event_digest == e_digest`。

### A9 — 授权/执行混同

审计者看到 `VerifyAuth=1` 就宣布“操作已经执行”。

防御目标：

- 显式分离 `AuthorizedInstance`、`ExecutedInstance`、`AuditableInstance`；
- 报告中禁止把 `ALLOW_EXECUTED` 与 authorization proof 混写；
- `NO_CHANGE / CONFLICT / REJECTED` 不得记为状态变更。

### A10 — 状态新鲜度攻击

使用旧状态根、旧策略承诺或旧撤销列表证明。

防御目标：

- `RT_status`、`C_pol`、`t_now` 的新鲜度策略由验证方定义；
- P2.1 必须记录 root 版本来源；
- 不声称仅靠 proof 可以解决外部状态回滚。

### A11 — 证明系统实现侧信道

错误的可信设置、弱 Fiat–Shamir、非规范编码、未约束 witness 等。

防御目标：

- P2.1 必须固定证明系统版本；
- 所有公开输入必须进入 transcript；
- 使用确定性 canonical encoding；
- 负例必须覆盖“摘要相同但底层字段不同”的情况。

---

## 5. 安全性质定义

### P1 — 授权可靠性（soundness target）

若 `VerifyAuth(x,w)=1`，则存在有效授权公钥签发的凭证与审批，且策略满足、范围覆盖、请求摘要一致。

P2.0 只定义目标；P2.1 前不得声称成立。

### P2 — 操作实例绑定

`id_op`、`h_bind`、`h_req` 覆盖审批身份、请求身份和具体字段。不同 nonce/request_ref/if_match 的实例不可互换。

### P3 — 单次使用 / 重放检测

在给定 `tag_ctx` 下，同一 `nul_appr` 被账本接受不超过一次。

注意：这是账本语义与证明绑定的组合性质，不是 ZKP 单独性质。

### P4 — 隐私（zero-knowledge target）

除泄露函数 `L_auth` 外，proof 不泄露 `w_auth` 中字段。

P2.0 只定义泄露函数；P2.1 前不得声称已证明。

### P5 — 选择性披露与最小暴露

审计者无需看到身份、策略参数、审批 nonce 和明文请求字段，也能验证必要关系。

### P6 — 执行证据分离

授权 proof 和执行证据分别验证；二者都成立且 cross-binding 成立时，才可声明“该实例既获授权且有执行证据”。

### P7 — 恢复兼容

公开句柄足以从 Journal RESULT / Receipt / ProviderEvent 中恢复同一操作实例，避免破坏 E.1.1.1 已有的交叉绑定成果。

---

## 6. 明确非目标

以下不属于 P2.0/P2.1 最小原型的声称范围：

1. 证明 Provider 实际执行了 IAM mutation；
2. 跨 Provider、Journal、Ledger 的原子性或 exactly-once；
3. 防御网络层时间/地址/交易对手方链接；
4. 解决 issuer 私钥泄露或恶意签发；
5. 实现完整可配置的策略编译器；
6. 支持所有 BBS / Macaroon / ABAC / XACML 语义；
7. 生产环境性能优势；
8. 形式化安全证明或匿名性证明。

---

## 7. 与现有 E1–E3 证据的关系

现有非 ZK 原型已经提供：

- `VerifyApprovalBeforeDispatch()`；
- `consume_approval()` 与撤销线性化；
- `VerifyProviderEvidenceForRequest()`；
- Journal RESULT 中完整 ProviderEvent 落盘；
- Receipt / Journal RESULT 交叉绑定；
- Hybrid 执行边界验证。

P2 要做的是把这些检查中的一部分变为可审计的隐私保持证明关系，同时保留剩余执行证据检查。它不是替换现有原型，也不是把现有原型重新解释为安全证明。

---

## 8. P2.1 前必须回答的开放问题

| 问题 | 为什么重要 |
|---|---|
| nullifier 是全局一次性还是按 `tag_ctx` 一次性？ | 决定防重放与跨审计域不可链接的取舍 |
| issuer 签名在电路内还是电路外？ | 决定成本、信任和链接性 |
| 状态根由谁发布、多久更新？ | 决定撤销/策略新鲜度 |
| Provider event 是否增加 `operation_id`/`binding_digest` 字段？ | 决定执行证据能否私有化关联 |
| 审计者是否需要看到 `policy_version`？ | 决定策略版本是否可链接 |
| 失败证明是否可见？ | 可见失败可能泄露属性或策略信息 |

在这些冻结点确定前，P2.1 可以构建最小原型，但不能宣布方案定型。
