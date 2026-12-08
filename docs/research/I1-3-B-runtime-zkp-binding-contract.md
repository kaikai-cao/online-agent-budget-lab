# I1.3-B-DESIGN-001 — Runtime ↔ ZKP Binding Contract

- 状态：设计稿（冻结候选），未实现、未修改任何电路、源码或测试
- 固定父提交：`20052debf32bac62f2456c9ae29254e7df2fa902`
- Publish root HEAD：`84fbb342910015acfdc2d293c4f6b5e37a3995a2`
- 本文件是唯一变更

---

## 1. 背景与问题定义

I1.3-A 在尝试把 P2.5.1 三证明验证链接入 `AgentToolRuntime` 的 Allocation Admission 路径时报告：

```text
I1_3_A_IMPL_001 = BLOCKED_BINDING_CONTRACT_MISSING
```

原因是：通过验证的三证明只对一组抽象 Fr 承诺负责；现有代码中不存在把这些承诺映射到
Runtime 的 Agent 身份、Lease/Grant、operation_id、tool/schema、arguments_digest、
resource_root、scope、amount 的任何前像契约。若直接实现门控，只能做到"证明有效 +
`authorization_request_id` 相同"，这正是被禁止的伪绑定。

本文件回答三个问题：

1. 当前 O2 / R_auth / B318 到底约束了什么（逐项给出源码证据）。
2. 要让"证明对应当前调用"成立，需要什么样的规范化上下文与前像契约。
3. 电路扩展（路线 A）、Host 签名绑定（路线 B）与混合（路线 C）分别能提供什么保证、代价如何。

结论先行：**要实现密码学意义上的绑定，必须扩展电路（`CIRCUIT_EXTENSION_REQUIRED = YES`）；
在此之前只能做 Host 层签名绑定，且必须明确标注它不是 ZKP 证明。**

---

## 2. 源码审计证据（固定基线）

| 组件 | 路径 | 审计结论 |
|---|---|---|
| Runtime 入口 | `src/online_budget/agent_runtime.py:36-130` | `run_tool_call()` 依次执行：授权校验 → `ToolCallBinding` → `consume_with_allocation()` → `execute()`；无任何证明输入 |
| Allocation 参数 | `src/online_budget/agent_runtime.py:16-33` | `RuntimeAllocationAdmission{resource_root_id, scope_id, amount}` 为部署侧不可变字符串/正整数；与 proof 无关联 |
| Allocation 消费 | `src/online_budget/agent_runtime.py:113-123` | 有 admission 时强制走 `consume_with_allocation`，不存在静默回退；请求摘要只含 `ToolCallBinding` 与 Executor Authorization |
| Proof Service 字段白名单 | `web/proof_service.py:46-90` | HTTP 200 允许 `VALID/PROOF_INVALID/ROOT_UNTRUSTED`；请求必需字段仅 9 个顶层项与 5/13/3 个 Fr 字段 |
| Proof Service 校验 | `web/proof_service.py:165-217` | 严格白名单；未知字段拒绝；非 200 语义的 outcome 转为错误 |
| CLI 运行器 | `web/proof_cli.py:191-303`, `374-470` | 每请求一进程；`ProofCliConfig{executable, config_dir, state_dir, signer_public_key_hex}`；超时/越界/协议错误全部 fail closed |
| 三证明 wire | `experiments/p2_5_1_web_proof_adapter/src/wire.rs:13-47` | O2 5 字段、R_auth 13 字段、B318 3 字段；`deny_unknown_fields` |
| outcome 映射 | `experiments/p2_5_1_web_proof_adapter/src/cli.rs:63-82` | `VALID/PROOF_INVALID/ROOT_UNTRUSTED/WIRE_ERROR/UNKNOWN_VK_SET` 一一映射 |
| O2 电路 | `experiments/halo2_o2_relation/src/lib.rs:777-952` | 见 §4.1 |
| O2 witness | `experiments/agent_iam_zkp_ac1/src/ac1_witness.rs:39-81` | 全部为自由 witness 标量，无签名材料 |
| O2 public inputs | `experiments/agent_iam_zkp_ac1/src/ac1_public_inputs.rs:16-20` | `approval_tag/request_commit/policy_version/op_digest/nullifier` |
| R_auth 电路 | `experiments/p2_5_1_b3_3_1_auth_scope_chain/src/circuit.rs:399-413, 616-627, 1072-1138, 1214-1218` | 见 §4.2 |
| R_auth 宿主校验 | `experiments/p2_5_1_b3_3_1_auth_scope_chain/src/host.rs:74-96, 108-133, 162-179` | 字段搬运与 root commit 比较；无 Runtime 字段 |
| Root Trust | `experiments/p2_5_1_c1_resource_edge_root_trust/src/verifier_adapter.rs:24-140` | 验证 root record 签名、freshness、按 scope 的防回滚锚点 |
| B318 | `experiments/p2_5_1_b3_e2e_composition/src/lib.rs:49-106` | `expected_*` 三字段取自 R_auth 承诺；成员关系电路 |
| 真实 E2E | `tests/run_web_proof_e2e.py:135-200` | cargo fixture export + cargo build + 真实 CLI + HTTP 200/VALID 已验证 |
| 项目自身结论 | `docs/research/B2-3-0-resource-allocation-contract.md:234, 292` | 三证明 public inputs 与 Coordinator 预算状态"无任何绑定"；计数/门控应留在宿主 |

---

## 3. Runtime 调用上下文定义

### 3.1 字段与可信来源

| 字段 | 语义 | 可信来源 | 前端可否提供 | 当前绑定状态 |
|---|---|---|---|---|
| `agent_subject` | 当前 Agent 的可信身份（Subject ID） | Web Backend 会话认证 + Agent 注册表 | 否（前端只能给意图） | `UNBOUND` |
| `lease_id` | 当前授权租约 | 服务端授权存储 | 否 | `UNBOUND` |
| `grant_id` | 当前执行授权 | 服务端授权存储 | 否 | `UNBOUND` |
| `operation_id` | 本次操作标识（幂等键） | 服务端生成 | 否 | `UNBOUND` |
| `tool_name` | 工具名 | 服务端工具注册表 | 否 | `UNBOUND` |
| `tool_schema_hash` | 工具接口/版本摘要 | 服务端注册表 | 否 | `UNBOUND` |
| `arguments_digest` | 参数规范化摘要 | Runtime `ToolCallBinding` | 否 | `UNBOUND` |
| `resource_root_id` | 分配资源根 | 部署配置 `RuntimeAllocationAdmission` | 否 | `UNBOUND` |
| `scope_id` | 分配范围 | 同上 | 否 | `UNBOUND` |
| `amount` | 本次额度 | 同上 | 否 | `UNBOUND` |
| `allocation_state_commit` | Allocation 状态承诺 | 可信分配状态机 | 否 | `UNBOUND`（证明侧存在同名字段，但无前像契约） |
| `request_lifecycle_id` | 请求生命周期/防重放标识 | Backend 生成 | 否 | `UNBOUND` |

分类依据：`UNBOUND` 指"不存在可被代码验证的关系"，不是"字段不存在"。`authorization_request_id`
两侧都存在，但它只是 UUID 关联，按任务约束记为 `AUDIT_ONLY`，不得当作绑定。

### 3.2 为什么不能"拼一个 JSON 再叫它绑定"

- 证明系统只看到 Fr 标量；拼接结果必须经确定性的 hash-to-field 才可比较。
- 若没有电路关系把该标量纳入已验证的关系式，Host 端"相等"只能证明两边都用了同一个字节串，
  不能证明该字节串对应被授权的操作。
- 因此契约必须同时规定：**前像编码**（Host 可独立重算）与**电路中的使用位置**（不可被旁路）。

---

## 4. 现有证明绑定关系审计

### 4.1 O2（`halo2_o2_relation/src/lib.rs`）

电路内实际计算的承诺（`lib.rs:920, 941-952`）：

```text
request_commit = H(AC1_REQUEST_COMMIT_V1,  request_ref, rho_req)
approval_tag   = H(AC1_APPROVAL_TAG_V1,      ad, rho_tag)
op_digest      = H(AC1_OP_DIGEST_V1,         op, target, request_commit, anchor_tag)
nullifier      = H(AC1_NULLIFIER_V1,         approval_nonce, holder_secret)
```

- `policy_version` 被约束为常量 1（`lib.rs:802, 950`）。
- `op` 与 `authorized_op`、`target` 与 `authorized_target` 之间存在等式/查找约束（`lib.rs:878, 883`），
  即 **CIRCUIT_CONSTRAINED**：被证明的操作必须落在 witness 声明的授权操作集合内。
- 4 个承诺被显式约束到实例列（`lib.rs:948-952`），因此 public inputs 与 witness 一致。

但：

| 判断 | 结论 |
|---|---|
| 是否包含 Agent 身份？ | 否。witness 只有 `holder_secret`、`member_id` 等自由标量（`ac1_witness.rs:39-81`），无 subject、无签名、无注册表 |
| 是否包含 Lease/Grant/operation_id？ | 否 |
| 是否包含 tool_name / schema / arguments？ | 否。`op`、`target` 是抽象标量，没有定义与工具调用的前像关系 |
| 是否绑定资源范围/额度？ | 否 |
| `op_digest` 能否从 Runtime 字段重算？ | **不能**。前像中的 `op`、`target`、`anchor_tag` 均无 Runtime 定义 |

结论：O2 证明的是"存在一组 witness 满足上述内部关系"，**不是**"当前 Agent 对当前工具调用获得了授权"。
仅凭 `holder_secret` 就可以自行生成满足关系的 witness，因此 O2 单独不具备身份认证能力。

### 4.2 R_auth（`p2_5_1_b3_3_1_auth_scope_chain`）

Public inputs（`circuit.rs:399-413`）：`root_authorization_commit`、`terminal_credential_commitment`、
`root_task_commit`、`subtask_commit`、`assignment_commit`、`task_commit`、`parent_agent_commit`、
`o2_request_commit`、`o2_policy_version`、`o2_op_digest`、`allocation_state_commit`、
`o2_edge_binding_commit`、`resource_edge_root_commit`。

电路关系：

- `expected_o2_request_commit` / `expected_o2_op_digest` 与由 witness 重算的值相等（`circuit.rs:1113-1138`）。
- `expected_allocation_state_commit` 与 witness 中的 `request.allocation_state_commit` 相等（`circuit.rs:1072-1078`）。
  注意：这只是"公开值与 witness 相同"，**不约束该值的语义**。
- `resource_edge_root_commit` 由边集合重算并约束等于公开值（`circuit.rs:1214-1218`）。
- 凭证链：`subject_agent_commit`、`parent_credential_commit`、`issuer_commitment`、`delegation_state`、
  `scope` 等作为 witness 参与链式承诺（`circuit.rs:332-368`）。

| 判断 | 结论 |
|---|---|
| 是否在电路内验证签发者签名？ | 未发现；凭证链是承诺链 |
| 是否把 `subject_agent_commit` 映射到 Runtime `agent_subject`？ | 否，不存在映射表或约束 |
| `allocation_state_commit` 是否表达"当前 scope/amount"？ | 否，前像未定义 |
| `resource_edge_root_commit` 是否等同 `RuntimeAllocationAdmission.resource_root_id`？ | 否，前者是 Fr，后者是宿主字符串；映射不存在 |

Root Trust 单独承担：受信 ResourceEdgeRoot 的签名、freshness 与按 scope 防回滚
（`verifier_adapter.rs:24-140`）。这是 **HOST_VERIFIED**，且**不是** Agent 身份认证。

### 4.3 B318（`p2_5_1_b3_e2e_composition`）

- Public inputs 仅 3 个 `expected_*`（`wire.rs:42-47`）。
- 三值在 Host 侧由 R_auth 的公开值构造（`e2e_composition/src/lib.rs:100-103`；
  `host.rs:88-96, 121-133`），因此 B318 的作用是"在同一组承诺上闭合一致性"。
- 它不引入任何 Runtime 语义。

### 4.4 三证明共享承诺的实际情况

Host / Rust Adapter 侧的一致性检查（`host.rs:74-96`、`cli.rs:63-82`）确认：

```text
O2.request_commit      == R_auth.o2_request_commit      (HOST_VERIFIED)
O2.op_digest           == R_auth.o2_op_digest           (HOST_VERIFIED)
B318.expected_*        == R_auth.*                      (HOST_VERIFIED)
R_auth.resource_edge_root_commit == 受信 root 承诺        (HOST_VERIFIED + Root Trust)
```

这保证了"三份证明说的是同一组抽象承诺"，但**没有**任何一步把这组承诺与 Runtime 上下文连起来。

### 4.5 关系分类汇总

| 关系 | 分类 |
|---|---|
| `op`/`target` ∈ witness 声明的授权集合 | `CIRCUIT_CONSTRAINED` |
| O2 的四个承诺与 public inputs 一致 | `CIRCUIT_CONSTRAINED` |
| R_auth 凭证链/scope/delegation 关系 | `CIRCUIT_CONSTRAINED` |
| R_auth `allocation_state_commit` 与公开值一致 | `CIRCUIT_CONSTRAINED`（无语义） |
| R_auth `resource_edge_root_commit` 重算一致 | `CIRCUIT_CONSTRAINED` |
| 三证明共享承诺一致性 | `HOST_VERIFIED` |
| 受信 ResourceEdgeRoot 签名/新鲜度/防回滚 | `HOST_VERIFIED` |
| `authorization_request_id` 关联 | `AUDIT_ONLY` |
| Agent/Lease/Grant/operation/tool/schema/args/root/scope/amount ↔ 证明 | `UNBOUND` |

---

## 5. 承诺前像与编码规范候选

### 5.1 目标

Host 能由真实调用上下文独立重算 `call_commit`；电路必须把该值纳入已验证关系，使"任何被接受的
证明都只对这一个调用成立"。

### 5.2 `RuntimeCallContextV1` 规范编码

采用**固定顺序 TLV**（禁止裸拼接、禁止 Canonical JSON）：

```text
version          u8        0x01                        tag=1
agent_subject    str       ASCII [a-z0-9._-]{1,128}     tag=2
lease_id         str       ASCII 同上                   tag=3
grant_id         str       ASCII 同上                   tag=4
operation_id     str       ASCII 同上                   tag=5
tool_name        str       ASCII 同上                   tag=6
tool_schema_hash bytes32   原始 32 字节                 tag=7
arguments_digest bytes32   原始 32 字节                 tag=8
resource_root_id str       ASCII 同上                   tag=9
scope_id         str       ASCII 同上                   tag=10
amount           u64BE     0 < amount < 2^64            tag=11
allocation_state_commit bytes32 原始 32 字节            tag=12
lifecycle_id     bytes16   随机/单调请求标识            tag=13
```

编码规则：

- 每条记录 `tag(u8) || len(u16BE) || value`；tag 必须严格升序、不可重复、不可缺失；
- 未知 tag、零长度（bytes32 类除外）、非法 UTF-8/非 ASCII、尾随字节 → 拒绝；
- 版本号参与哈希，未来升级以 `version` + 新域分隔符区分。

摘要：

```text
call_commit_bytes = SHA-256("OA-RUNTIME-CALL-CONTEXT-v1\0" || TLV_bytes)
call_commit       = int(call_commit_bytes, "big") mod r        # r = BLS12-381 scalar field
```

Hash-to-Field 规则必须两侧一致（Python 与 Rust 使用同一约简方式），并提供固定测试向量；
对外传输的 Fr 使用 32 字节大端十六进制且必须 `< r`（非规范值拒绝）。

### 5.3 子承诺（便于分证明绑定）

```text
identity_commit   = SHA-256("OA-RT-IDENTITY-v1\0"   || TLV(tag=2..4))
operation_commit  = SHA-256("OA-RT-OPERATION-v1\0"  || TLV(tag=4..8))
allocation_commit = SHA-256("OA-RT-ALLOCATION-v1\0" || TLV(tag=9..12))
```

碰撞/歧义分析：TLV + 长度前缀消除了字符串拼接的字段边界歧义；tag 集合固定消除了重排序攻击；
域分隔符不同则三类承诺互不可替换。剩余风险是 SHA-256 碰撞与 Hash-to-Field 约简偏置，二者在
BLS12-381 标量域下可忽略，但必须在测试向量中固定。

### 5.4 与现有承诺的衔接

- `operation_commit` 必须进入 O2 的 `op_digest` 前像（新增一项），且 `op`/`target` 仍须与
  `authorized_op`/`authorized_target` 保持约束——这样"工具/参数 → op"的语义由 Host 定义，
  而"op 在授权集合内"由电路证明。
- `identity_commit` 必须与 R_auth 的终端凭证承诺建立等式（见 §6.1）。
- `allocation_commit` 必须与 R_auth 的 `allocation_state_commit` 建立等式，并让
  `resource_edge_root_commit` 继续由 Root Trust 校验。

---

## 6. 路线比较

### 6.1 路线 A：扩展 ZKP 约束

最小可行扩展（建议命名为 `p2_5_1_v2`）：

| 证明 | 新增公开输入 | 新增约束 | 目的 |
|---|---|---|---|
| O2 | `runtime_operation_commit` | `op_digest = H(D_OP, op, target, request_commit, anchor_tag, runtime_operation_commit)`，`op∈authorized_op`、`target∈authorized_target` 保持 | 证明只对本次工具/参数承诺成立 |
| R_auth | `runtime_identity_commit`、`runtime_allocation_commit`、`terminal_subject_commit` | `H(D_ID, subject_agent_commit) == runtime_identity_commit`；`allocation_state_commit == runtime_allocation_commit` | 绑定 Agent 身份承诺与分配状态 |
| B318 | `expected_runtime_call_commit` | 等于 R_auth/O2 中的对应值 | 三证明闭合到同一调用 |

Host 侧新增检查（不可省略）：用 §5.2 重算 `call_commit`，与三份 public inputs 中的
`runtime_*` 字段逐一比较；任一不等 → 拒绝。**没有这一步，新增公开输入只是多了几个可自由填写的标量。**

影响：

- 需要重新生成 Verification Key、更新 `vk_set_id`、更新 wire 白名单（`proof_service.py:52-90`）
  与 fixture exporter（`tests/run_web_proof_e2e.py:135-200`）。
- 证明生成时间与 proof size 预计只有小幅增加（新增 1-2 个 public input + 常数级约束），
  但必须以实测为准（见 §11 未决项）。
- 需要一次电路复核（新增承诺是否被正确纳入约束、是否存在旁路）。

安全边界：真正达到"证明对应当前调用"；但 **Agent 身份的根仍在 Host 注册表**
（`agent_subject ↔ subject_agent_commit` 的登记），电路只证明该承诺参与了链。这一信任假设必须写明。

### 6.2 路线 B：Host 签名绑定记录

```text
RuntimeBindingRecordV1 {
  version, operation_id, call_commit, authorization_request_id,
  vk_set_id, proof_bundle_digest, allocation_commit,
  issued_at, expires_at, binding_key_id, signature
}
```

- 由可信 Backend 的绑定密钥签名；Proof Service 在返回 `VALID` 前校验该记录，Runtime 在消费预算前再校验。
- 防重放：`UNIQUE(operation_id)`、`call_commit` 单调/一次性、`lifecycle_id` 入库；
  `expires_at` 短窗口；失败返回 `STORAGE_FAILURE`/`UNKNOWN`，不得降级为通过。
- 安全性：等价于 Host 访问控制 + 审计；**Host 失陷即可把任意有效证明绑定到任意调用**。
  因此不得宣称具备电路级保证。

### 6.3 路线 C：混合（推荐）

```text
C-1（可立即实现）：Host 签名绑定记录 + 明确标注 HOST_VERIFIED
C-2（需授权）：按 §6.1 扩展电路，用 runtime_* public inputs 达成 CIRCUIT_CONSTRAINED
```

C-1 解决"Proof Service 返回 VALID 是否对应当前调用"的工程闭环，C-2 解决"密码学上是否成立"。
两者的绑定语义统一使用 §5.2 的 `call_commit`，因此 C-2 落地时无需推翻 C-1 的接口。

### 6.4 对比

| 维度 | A | B | C |
|---|---|---|---|
| 证明字段被电路约束 | 是 | 否 | 是（C-2） |
| 身份保证 | 电路承诺 + Host 注册表 | Host 密钥 | 同 A |
| 依赖 Host 失陷 | 仍依赖注册表 | 完全依赖 | 分阶段 |
| 改动范围 | 电路/VK/白名单/fixture | 新增签名记录与校验 | 先 B 后 A |
| 工程风险 | 高（需电路审计） | 低 | 中（分阶段可控） |
| 结论 | 目标态 | 过渡态 | **推荐** |

---

## 7. Web Backend 与 Runtime 职责划分

```text
Frontend（仅意图）
  → Web Backend：会话认证 → agent_subject；加载 lease/grant；生成 operation_id/lifecycle_id
  → Runtime：构造 ToolCallBinding；计算 arguments_digest；组 RuntimeCallContext
  → Proof Service：三证明 + Root Trust；校验 runtime_* 与 call_commit；返回 outcome
  → Budget Admission：仅在 gate 通过后消费
  → TrustedToolExecutor：执行
  → Audit：记录 call_commit、outcome、receipt
```

必须遵守：

- 前端传入的 `agent_id`、tool 参数、amount 一律不可信；Backend 只接受"意图"，身份/租约/额度从
  服务端存储读取。
- `arguments_digest` 由 Runtime 用 `ToolCallBinding` 的规范化结果计算，Backend 不得代算后跳过绑定。
- Proof Service 只接受带 `call_commit` 的请求；`HTTP 200` 必须再检查 `outcome == VALID`；
  `PROOF_INVALID` → 拒绝（403）；`ROOT_UNTRUSTED` → 拒绝且与 `PROOF_INVALID` 区分（503/审计告警）。
- 超时、CLI 崩溃、配置错误、非法响应 → fail closed，不得降级为"无证明执行"。
- 重试：以 `operation_id + call_commit` 幂等；已接受结果复用原记录，不重复消费预算。

---

## 8. 威胁模型与攻击分析

| # | 场景 | 前提/能力 | 当前能否阻止 | 责任层 | 需要的约束 | 验证方式 |
|---|---|---|---|---|---|---|
| 1 | A 复用 B 的证明 | 持有 B 的 bundle | 否（无身份绑定） | 电路 + Host | `runtime_identity_commit` + 注册表 | A 的 call_commit ≠ proof 的 runtime_* → 拒绝 |
| 2 | 同一 Agent 跨 operation 复用 | 持有旧 bundle | 否 | 电路 + Host | `runtime_operation_commit`（含 operation_id） | 改 operation_id 后 gate 拒绝 |
| 3 | 修改 tool_name | 修改请求 | 否 | 电路 | `operation_commit` 含 tool_name | 改 tool → 重算 call_commit 不等 |
| 4 | 修改 schema hash | 修改注册表 | 否 | 电路 + Host | `operation_commit` 含 schema hash | 改 schema → 拒绝 |
| 5 | 修改 arguments | 改参数 | 否 | 电路 | `operation_commit` 含 arguments_digest | 改参数 → 拒绝 |
| 6 | 修改 amount/scope | 改部署配置 | 否 | 电路 | `runtime_allocation_commit` | 改额度/范围 → 拒绝 |
| 7 | 旧 Allocation 状态 | 旧证明 | 部分（Root Trust 防回滚） | Root Trust + 电路 | `allocation_state_commit` 进入 `allocation_commit` | 旧状态 → 拒绝/告警 |
| 8 | 替换 resource root | 替换 bundle | 部分（受信 root 比较） | Root Trust | `resource_edge_root_commit` 与受信 root 相等 | 替换 root → `ROOT_UNTRUSTED` |
| 9 | 跨 Web 请求复用绑定记录 | 重放记录 | 否（当前无记录） | Host 存储 | `UNIQUE(operation_id, call_commit)` | 重放 → `CONFLICT` |
| 10 | 重放已接受证明 | 重放请求 | 否（无状态门控） | Host 存储 | operation_id 幂等 + 一次性 lifecycle | 第二次 → `EXACT_DUPLICATE`，不消费 |
| 11 | 绑定记录与 Runtime 上下文不一致 | 篡改记录 | 否（当前无记录） | Host 签名 | 签名覆盖 `call_commit` | 篡改 → 签名失败 |
| 12 | Proof Service 超时/不可用 | 制造故障 | 是（fail closed，若实现正确） | Runtime | 异常 → 拒绝，禁止回退 | 注入超时 → 无预算消费 |

所有"拒绝"场景的验收必须同时断言：`global_used_count` 不变、`allocation_used_count` 不变、
`dispatches` 不变。

---

## 9. 兼容性与性能影响

- 现有 `verify_iam_pipeline()`、`AgentToolRuntime` 无 admission 时的路径不受影响（`agent_runtime.py:113-123`）。
- 路线 A 会改变 `vk_set_id`、wire 字段白名单与 fixture；Web API 请求体需加 `runtime_*` 字段，
  旧 bundle 必须拒绝（fail closed）。
- 三证明验证当前已是"每请求一进程"（`proof_cli.py:295-470`），新增 1-2 个 public input 对
  CLI 启动/验证时间影响可忽略；证明生成成本变化需实测。
- `allocation_state_commit` 的语义扩展会影响分配状态机（Coordinator）；需独立授权。

---

## 10. 推荐方案

**推荐路线 C，分两阶段：**

1. C-1（立即可做，Host 级）：实现 `RuntimeBindingRecordV1` + Proof Service/Runtime 校验 +
   幂等存储；所有输出明确标注 `HOST_VERIFIED`，不得描述为 ZKP 绑定。
2. C-2（需单独授权）：按 §6.1 扩展 O2/R_auth/B318 与 Host 比较逻辑，达到
   `CIRCUIT_CONSTRAINED`；同步更新 `vk_set_id`、wire 白名单、fixture 与 E2E。

`CIRCUIT_EXTENSION_REQUIRED = YES`（对"密码学绑定"这一目标）。

---

## 11. 未决问题（需进一步证据）

1. `NEEDS_FURTHER_EVIDENCE`：R_auth 的 `root_authorization_commit` 在部署中如何取得、由谁签发、
   是否已有可复用的注册表；这决定 `identity_commit` 的信任根。
2. `NEEDS_FURTHER_EVIDENCE`：O2 的 `op`/`target` 在既有业务语义中是否已有映射（例如 op 编号表）；
   若已有，可减少电路改造量。
3. 电路新增 public input 的实测影响（证明时间、proof size、内存）——需在实验环境测量。
4. Hash-to-Field 的跨语言一致性测试向量尚未固定（Python `% r` 与 Rust 实现必须逐字节一致）。
5. `allocation_state_commit` 的前像由分配状态机定义，需与 Coordinator 所有者共同冻结。
6. 是否允许"旧 bundle 在过渡期继续通过 Host 绑定执行"——涉及降级风险，建议默认拒绝。

---

## 12. 后续实现独立授权清单

| 授权项 | 内容 | 前置 |
|---|---|---|
| AUTH-C1 | `RuntimeBindingRecordV1` 生成/校验、存储、幂等、fail-closed 测试 | 本文件通过评审 |
| AUTH-C2-O2 | O2 v2：新增 `runtime_operation_commit` 并纳入 `op_digest` | 电路评审 |
| AUTH-C2-RAUTH | R_auth v2：新增 `runtime_identity_commit`、`runtime_allocation_commit`、`terminal_subject_commit` | 同上 |
| AUTH-C2-B318 | B318 v2：新增 `expected_runtime_call_commit` | 同上 |
| AUTH-C2-WEB | wire/proof_service 白名单扩展、`vk_set_id` 升级、fixture 重建 | 电路冻结后 |
| AUTH-C2-RT | Runtime 接入：gate 顺序固定为 授权 → 证明 → `prepare_tool_call` → 预算消费 | C1 完成 |

以上任何一项均不得在未获授权时实施；本文件不包含实现代码、不修改任何冻结材料。

---

## 13. 本阶段自检

- 仅新增本文档，未修改源码、测试、电路、witness、public inputs、Rust Adapter 或 Web API。
- 所有关键判断均附固定基线的路径与行号；未使用其他版本行号冒充。
- 未把字段同名、UUID 相同或 Root Trust 描述为密码学绑定。
- 未宣称 Host-only 方案具备电路级保证。
