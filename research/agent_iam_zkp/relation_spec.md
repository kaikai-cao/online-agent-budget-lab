# P2.0 — 操作实例绑定的 ZK Relation 规范（设计目标）

## 0. 状态与边界

本文定义的是 **P2.0 设计目标**，不是已实现电路，也不是已证明安全的协议。

- 尚未选择具体证明系统、曲线、哈希电路实现或签名方案；
- 尚未运行 P2.1 原型；
- 不声称 soundness、zero-knowledge、匿名性、原子性或性能优势；
- 不修改 `src/online_budget` 与 E1–E3 实验；
- 不把授权证明解释为 Provider 执行证据。

本文的直接目标是给出一组精确到公开输入、私有见证和逐条检查的关系，使 P2.1 可以按同一口径实现最小原型。

---

## 1. 记号和现有字段对齐

### 1.1 哈希与承诺

- `CANON(m)`：确定性规范编码，沿用现有 `canonical_json_bytes` 语义。
- `H_d(m) = SHA-256(domain_d || CANON(m))`，结果记为 32 字节摘要。
- `Com(m; r)`：具有隐藏性的承诺；具体方案在 P2.1 冻结。
- `VerifySig(pk, m, σ)`：签名验证谓词；若放在电路外，必须显式记录信任边界变化。
- `MerkleVerify(root, leaf, path)`：Merkle 成员验证谓词。
- `PRF(k, m)`：伪随机函数；用于派生不可区分但可查账的 nullifier。

### 1.2 与现有实验一致的域

P2.1 应尽量复用现有域字符串，避免只看摘要就误以为是同一绑定：

```text
REQUEST_DOMAIN          = "iam-mutation-request-v1"
COMMAND_BINDING_DOMAIN  = "iam-mutation-command-binding-v1"
APPROVAL_DOMAIN         = "iam-mutation-approval-v1"
OPERATION_DOMAIN        = "iam-mutation-operation-v1"
STATUS_DOMAIN           = "iam-mutation-status-v1"
NULLIFIER_DOMAIN        = "iam-mutation-nullifier-v1"
```

现有实现中：

```text
request_digest = canonical_digest(REQUEST_DOMAIN, Q.payload())

operation_id = canonical_digest(
    OPERATION_DOMAIN,
    {"approval_digest": h_appr, "request_ref": Q.request_ref},
)

binding_digest = canonical_digest(
    COMMAND_BINDING_DOMAIN,
    {
        "operation_id": operation_id,
        "approval_digest": h_appr,
        "request_ref": Q.request_ref,
        "request_digest": request_digest,
        "operation": Q.operation,
        "member_id": Q.member_id,
        "group_id": Q.group_id,
    },
)
```

P2.1 若改变任何域或字段集合，必须在报告中标注为**与冻结实验不同口径**，不能悄悄替换。

### 1.3 请求与审批字段

请求 `Q` 对齐 `MutationRequest`：

```text
Q = (
  provider_id,
  tenant_id,
  client_id,
  endpoint_scope,
  request_ref,
  member_id,
  group_id,
  operation,
  if_match,
)
```

其中 `operation ∈ {AddMember, RemoveMember}`。

审批 `A` 对齐 `SignedApproval.payload`：

```text
A = (
  issuer,
  agent_id,
  provider_id,
  tenant_id,
  member_id,
  group_id,
  operation,
  request_ref,
  request_digest,
  approval_nonce,
  policy_version,
  issued_at,
  expires_at,
  status,
)
```

审批对象还包含签名 `σ_A`。本文用：

```text
h_appr = H_OBJ({"payload": A, "signature_b64": σ_A})
```

表示现有 `approval_digest` 的抽象形式。

---

## 2. 主关系：`R_auth`

### 2.1 目标语义

`R_auth` 证明的是：

> 存在一个有效的凭证、一个满足的策略、一个有效且未撤销的审批，以及一个具体请求，使得该审批确实授权了这个请求实例；同时只公开审计所需的句柄，不公开身份、策略细节和请求明文字段。

它**不证明** Provider 执行了该请求，也不证明状态已经改变。

### 2.2 公开输入 `x_auth`

```text
x_auth = (
  RT_key,       // 授权的 issuer / approver 公钥 Merkle root
  C_pol,        // 策略参数承诺
  h_req,        // 请求摘要 request_digest
  id_op,        // 操作实例句柄 operation_id
  h_bind,       // 命令绑定句柄 binding_digest
  nul_appr,     // 审批 nullifier
  t_now,        // 验证时刻或 epoch
  RT_status,    // 撤销/状态列表 root
  tag_ctx,      // 验证上下文域，例如审计器域或租户域标签
)
```

### 2.3 私有见证 `w_auth`

```text
w_auth = (
  cred,         // (attrs, σ_C, pk_I, path_I, sk_null, r_holder)
  pol,          // (params_pol, r_pol)
  approval,     // (A, σ_A, pk_A, path_A)
  Q,            // 完整 MutationRequest 字段
  status_path,  // 审批/凭证状态路径
  aux,          // 谓词所需辅助值，例如集合成员路径、范围辅助数据
)
```

其中 `attrs` 至少包含：

```text
attrs = (
  agent_id,
  role,
  scopes,
  policy_version,
  holder_commitment,
  expires_at,
  ...
)
```

### 2.4 检查项

`R_auth(x_auth, w_auth)=1` 当且仅当以下全部成立。

#### C1 — 授权公钥成员性

```text
MerkleVerify(RT_key, ("issuer", pk_I), path_I) = 1
MerkleVerify(RT_key, ("approver", pk_A), path_A) = 1
```

作用：审计者不需要看到本次用了哪个 issuer/approver 公钥，只需信任公开 root。

#### C2 — 凭证有效性

```text
VerifySig(pk_I, CANON(attrs), σ_C) = 1
attrs.holder_commitment = Com(sk_null; r_holder)
```

作用：证明凭证由授权 issuer 签发，并把 nullifier 秘密绑定到凭证持有人。若 issuer 签名验证成本过高，P2.1 可采用 commit-and-prove 变体，但必须在报告中记录签名验证被移出电路的信任与链接代价。

#### C3 — 策略承诺与策略满足

```text
C_pol = Com(params_pol; r_pol)
PolicySatisfied(params_pol, attrs, t_now, aux) = 1
```

`PolicySatisfied` 至少支持：

- 属性相等；
- 数值范围；
- 集合成员；
- 有效期/时间条件。

作用：审计者只看到 `C_pol`，不看到完整策略参数或私有属性。

#### C4 — 范围覆盖

```text
ScopeCovers(
  attrs.scopes,
  Q.operation,
  Q.provider_id,
  Q.tenant_id,
  Q.client_id,
  Q.endpoint_scope,
  Q.member_id,
  Q.group_id,
  Q.if_match,
) = 1
```

作用：防止“凭证满足策略但权限不覆盖本次具体操作对象”。

#### C5 — 请求摘要绑定

```text
h_req = H_REQUEST(CANON(Q))
```

该检查使得任何 `request_ref`、`if_match`、`operation`、`member_id`、`group_id` 等字段变化都会改变公开句柄 `h_req`。

#### C6 — 审批真实性与实例一致

```text
VerifySig(pk_A, CANON(A), σ_A) = 1

A.agent_id       = attrs.agent_id
A.provider_id    = Q.provider_id
A.tenant_id      = Q.tenant_id
A.member_id      = Q.member_id
A.group_id       = Q.group_id
A.operation      = Q.operation
A.request_ref    = Q.request_ref
A.request_digest = h_req
A.policy_version = params_pol.version
A.status         = "ACTIVE"
A.issued_at <= t_now < A.expires_at
```

作用：两份内容相同但 `approval_nonce` 或 `request_ref` 不同的审批，不能互相替代；任何字段替换都会导致检查失败。

#### C7 — 状态有效性

```text
MerkleVerify(
  RT_status,
  ("approval", h_appr, A.status, A.expires_at),
  status_path,
) = 1
```

作用：支持撤销/过期检查，而不公开具体审批内容。仅靠 ZK proof 本身不等于撤销机制；`RT_status` 的新鲜度由验证方策略决定。

#### C8 — 操作句柄与绑定句柄

```text
h_appr   = H_OBJ({"payload": A, "signature_b64": σ_A})

id_op    = H_OP({
  "approval_digest": h_appr,
  "request_ref": A.request_ref,
})

h_bind   = H_BIND({
  "operation_id": id_op,
  "approval_digest": h_appr,
  "request_ref": A.request_ref,
  "request_digest": h_req,
  "operation": A.operation,
  "member_id": A.member_id,
  "group_id": A.group_id,
})
```

公开 `id_op` 与 `h_bind` 必须与计算值逐字节相等。

#### C9 — nullifier 派生

```text
nul_appr = PRF(sk_null, NULLIFIER_DOMAIN || tag_ctx || A.approval_nonce || h_appr)
```

要求：

- 同一审批、同一 `tag_ctx` 只能产生同一个 `nul_appr`；
- 不同审批 nonce 产生不同 nullifier；
- 不同 `tag_ctx` 可选择产生不同 nullifier，以支持跨审计域不可链接；
- 验证者只检查 `nul_appr` 是否在账本中，不看到 `approval_nonce`。

这是设计选择而非免费性质：若要求全局一次性消费，则不能同时提供跨上下文完全不可链接。

---

## 3. 公开信息与泄露函数

### 3.1 公开输入泄露

审计者看到：

```text
RT_key, C_pol, h_req, id_op, h_bind, nul_appr, t_now, RT_status, tag_ctx
```

不直接看到：

```text
agent_id, issuer, approver, member_id, group_id,
provider_id, tenant_id, client_id, endpoint_scope,
if_match, approval_nonce, approval payload, policy params,
credential attributes, provider event details
```

### 3.2 不可避免或协议设计的链接性

必须明确写入 P2.1 报告：

1. 同一审批实例复用同一 `id_op` / `h_bind` / `nul_appr`，这是实例审计所需；
2. 相同请求字段会产生相同 `h_req`，若请求在多个审计域复用则可链接；
3. `t_now` 的粒度越细，侧信道链接越强；
4. `tag_ctx` 若固定，跨审计域可链接；若变化，需另外定义全局防重放策略；
5. Merkle root 的版本变化可能泄露策略/状态更新频率；
6. 网络层、提交者地址、调用时间不在本关系内，ZK 不能自动隐藏。

### 3.3 泄露函数（P2.0 定义）

\[
L_{\text{auth}}(A,Q,cred,pol)
=
(h_{req}, id_{op}, h_{bind}, nul_{appr}, t_{now}, C_{pol}, RT_{key}, RT_{status}, tag_{ctx})
\]

P2.1 若要声称 zero-knowledge，应证明模拟观点与真实观点在该泄露函数下不可区分；P2.0 不作此声称。

---

## 4. 执行证据关系：`R_exec_link`

### 4.1 为什么必须独立

授权证明只回答：

> 这次请求实例是否有有效审批？

它不能回答：

> Provider 是否真的执行了这次请求？

因此 P2.0 明确禁止写成：

\[
R_{\text{auth}}(x,w)=1 \Rightarrow E
\]

也不能把 `VerifyAuth` 的成功输出当作 `ALLOW_EXECUTED` 的唯一依据。

### 4.2 执行证据公开输入

```text
x_exec = (
  id_op,
  h_bind,
  h_req,
  RT_provider,
  e_digest,
  journal_result_digest,
)
```

### 4.3 私有见证

```text
w_exec = (
  E,             // ProviderEvent payload
  σ_E,           // ProviderEvent signature
  pk_E, path_E,  // Provider key and membership path
  R,             // ProviderResponse
  receipt,       // ExecutionReceipt
  journal_result // Journal RESULT envelope
)
```

### 4.4 检查项

`R_exec_link(x_exec,w_exec)=1` 当且仅当：

```text
E.operation_id    = id_op
E.binding_digest  = h_bind
E.request_digest  = h_req

MerkleVerify(RT_provider, pk_E, path_E) = 1
VerifySig(pk_E, CANON(E), σ_E) = 1

E.event_type ∈ {STATE_CHANGE_SET, DECISION_EVIDENCE}
E.outcome ∈ {APPLIED, NO_CHANGE, CONFLICT, REJECTED}

receipt.operation_id   = id_op
receipt.binding_digest = h_bind
receipt.result         = journal_result.result

journal_result.provider_event_digest = e_digest
e_digest = H_EVENT(E, σ_E)
```

其中：

- `outcome = APPLIED` 且 `event_type = STATE_CHANGE_SET` 才能记为“有状态变更执行证据”；
- `NO_CHANGE / CONFLICT / REJECTED` 使用 `DECISION_EVIDENCE`，只能记为“有决策证据”，不能记为“已执行状态变更”。

### 4.5 与现有冻结实验的关系

现有 E.1.1 / E.1.1.1 的非 ZK 实现已经检查了：

- Provider 签名；
- request_ref、request_digest、tenant/client/scope；
- txn、jti；
- operation、member/group；
- outcome、reason_code、version_before/after；
- Receipt 与 Journal RESULT 的交叉一致。

P2.1 若要让审计者隐藏请求明文字段，需要额外定义 Provider event 中 `operation_id` / `binding_digest` 的公开句柄，或提供等价的电路内重算路径。该扩展属于 P2.1 设计任务，不能声称已在冻结实验中存在。

---

## 5. 组合语义

定义三个独立谓词：

```text
AuthorizedInstance =
    VerifyAuth(x_auth, π_auth) = 1
    ∧ NullifierLedger.nul_appr not consumed

ExecutedInstance =
    VerifyExec(x_exec, π_exec or non-ZK checks) = 1
    ∧ E.outcome = APPLIED

AuditableInstance =
    AuthorizedInstance
    ∧ ExecutedInstance
    ∧ receipt/journal cross-binding = 1
```

必须保持：

```text
AuthorizedInstance ⇏ ExecutedInstance
ExecutedInstance   ⇏ AuthorizedInstance
```

后者同样重要：Provider 可以签出自洽但未被审批授权的事件；现有 B.1.1 E2.2 已给出过这类反例的形态。

---

## 6. P2.1 最小负例清单

P2.1 至少应实现或等价覆盖以下负例：

| 编号 | 负例 | 期望失败点 |
|---|---|---|
| N1 | 相同内容、不同 `approval_nonce` 的两份审批互换 | `h_appr`、`id_op`、`nul_appr` 不一致 |
| N2 | 相同内容、不同 `request_ref` 的两份审批互换 | `h_req`、`id_op` 不一致 |
| N3 | ETag 变化后复用旧审批 | `h_req` 变化，C6 失败 |
| N4 | 审批在证明前被撤销 | C7 状态根检查失败 |
| N5 | 同一 nullifier 第二次提交 | 账本拒绝 |
| N6 | 有效 `π_auth` 搭配另一请求的 Provider event | `R_exec_link` 中 `h_req`/`h_bind` 不一致 |
| N7 | Provider 签名有效但 event 字段被替换 | `R_exec_link` 字段检查失败 |
| N8 | Receipt 与 Journal RESULT 的 `result` 不同 | cross-binding 失败 |
| N9 | `outcome=NO_CHANGE` 却声称状态已变更 | outcome 语义检查失败 |
| N10 | 用凭证有效但 scope 不覆盖的 Agent 证明 | C4 失败 |
| N11 | 策略满足但审批中 `policy_version` 不同 | C6 失败 |
| N12 | nullifier 由可任意选择的公开随机值给出 | C2/C9 绑定失败 |

---

## 7. 成本与实现风险（P2.0 只记录，不测量）

主要成本来源预计为：

1. 电路内签名验证（issuer + approver + 可选 Provider）；
2. `SHA-256` 或 SNARK-friendly 哈希的域分离编码；
3. Merkle 路径验证（key root、status root、provider root）；
4. 策略谓词，尤其 membership；
5. nullifier PRF；
6. 见证生成时明文请求的规范化。

可考虑的降成本路线：

- 采用 commit-and-prove，把 issuer authenticity check 移出电路；但必须记录链上验签带来的链接性与信任边界变化；
- 使用 SNARK-friendly 签名/哈希；但 P2.1 的证明不能自动推广到生产 Ed25519；
- 单 issuer、单谓词、单策略版本的最小原型；不追求通用策略编译器。

在拿到 P2.1 实测前，不写任何“更快 / 更便宜 / 可扩展”的结论。

---

## 8. 冻结口径

本规范冻结以下判断：

1. `R_auth` 与 `R_exec_link` 是两个不同关系；
2. 授权证明不得单独推出执行；
3. `h_req`、`id_op`、`h_bind`、`nul_appr` 是操作实例级公开句柄；
4. 请求字段与审批字段必须逐项绑定，不能只比较摘要；
5. nullifier 必须先有凭证/持有人秘密绑定，否则可任意选择，无法防重放；
6. 本文件是设计目标，尚未实现、尚未测试、尚未证明。
