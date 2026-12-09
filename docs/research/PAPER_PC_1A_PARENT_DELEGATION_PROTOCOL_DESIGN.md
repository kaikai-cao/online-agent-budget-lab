# PAPER-PC-1A — ParentDelegation Protocol Design & Freeze R1

**Type:** 只读源码审计 + 协议设计 + 文档交付。未修改任何生产代码、测试代码、电路、Proof Public Inputs、Grant v2 序列化或 OpenAPI 合同，未运行代码测试。

**Evidence classes:** `SOURCE_VERIFIED` / `TEST_VERIFIED` / `REAL_E2E_VERIFIED` / `REPORTED` / `NOT_VERIFIED` / `PROPOSED`。

---

## 1. Executive Summary

S1.2 / S1.3 已确认：当前系统在**电路层**证明了一条凭据链的身份、深度与 Scope 关系（C3），但在 **Web Runtime 层**没有任何可信的 Parent → Child 授权。`delegations` 表是未签名的 HTTP CRUD 记录，`cryptographic_authorization_verified` 恒为 `false`；Child 执行时使用哪份 `Runtime Profile` 只由 `Task.assigned_agent_id` 决定；`parent_authorization_digest` / `parent_authorization_nonce` 是 Issuer 签名的**不透明常量**，从未被解析、验签或消费；`parent_agent_commit` 与 `root_authorization_commit` 两个 R_auth 公开输入完全不被 Runtime Gate 检查。

因此，回答任务书的核心问题：

> 如何让 Parent 使用其可信私钥，明确授权特定 Child 在指定资源、工具、权限范围和预算约束下执行任务，并使 Runtime 在 Proof Gate、Coordinator 预算准入和 Executor Dispatch 之前验证这份授权？

**推荐 Option B：独立 `ParentDelegation` 签名凭证 + 独立可信 Parent Key Registry。**

最小可行版本（v1）：

1. Parent 用 Registry 注册的 Ed25519 私钥签署一份固定字段、固定二进制编码的 `ParentDelegation` 信封。
2. Runtime 在 Proof Gate 之前完成六步校验：Task→Delegation 解析、Registry 信任查找、Parent 签名验证、有效期/撤销检查、Child 身份绑定、Scope/Cost 检查。
3. 在既有 `RuntimeProofGate` 中新增两个**Host 侧**相等性检查：R_auth PI1 `root_authorization_commit` 必须等于部署可信锚，PI7 `parent_agent_commit` 必须等于已验证 Delegation 的 Parent commitment。
4. R_auth 17 个 Public Inputs、Auth Scope Chain 电路、Groth16 Setup、Grant v2 Schema、官方 Rust Proof CLI **全部保持不变**，无需重新 Setup。
5. v1 只支持 Direct Parent → Child（`path_depth = 1`）；完整多跳链验证留到 v2。这属于工程阶段限制，不得对外表述为已实现 depth 1–4 Runtime 链。

关键取舍：**不把 Web `agents` 表、`public_key_ref`、客户端提交的 `agent_commitment` 当作信任根**；Parent 公钥只能来自部署信任基础设施（Registry），Registry 本身只证明"某 Agent 的某 Key 在某时段可信"，**不是** Parent 对 Child 的授权凭证。授权凭证只能是 Parent 私钥签名的那封信封。

最终状态：

```text
PAPER-PC-1A-PARENT-DELEGATION-PROTOCOL-DESIGN-R1 = READY_FOR_INDEPENDENT_REVIEW
```

---

## 2. 固定 Parent 与 Git Gate 证据

| 项目 | 值 | 状态 |
|---|---|---|
| Repository | `kaikai-cao/online-agent-budget-lab` | SOURCE_VERIFIED |
| 公共工作目录 | `D:\Research\_publish\online-agent-budget-lab` | SOURCE_VERIFIED |
| 固定 Parent SHA | `46e4f510d5c1e8339acf14988b1ab7c6b83602f8` | SOURCE_VERIFIED |
| Parent 的父提交 | `696624e8668be0260b0fb8172f252428449588ee` | SOURCE_VERIFIED |
| Publish Root | `84fbb342910015acfdc2d293c4f6b5e37a3995a2` | SOURCE_VERIFIED |
| Publish Root 是 Parent 祖先 | `merge-base --is-ancestor` exit 0 | SOURCE_VERIFIED |
| 目标本地分支 | 不存在 | SOURCE_VERIFIED |
| 目标远端分支 | 不存在（`ls-remote` 空） | SOURCE_VERIFIED |
| 目标 Worktree | 不存在（创建前） | SOURCE_VERIFIED |
| 报告路径 | 不存在（创建前） | SOURCE_VERIFIED |
| 源仓库 status | 干净 | SOURCE_VERIFIED |
| Branch | `paper-pc-1a-parent-delegation-protocol-design-r1` | SOURCE_VERIFIED |
| Worktree | `D:\Research\online-agent-budget-lab-paper-pc-1a-parent-delegation-protocol-design-r1` | SOURCE_VERIFIED |
| Commit SHA | REPORTED：见交付消息（无法把自身 SHA 嵌入自身内容） | REPORTED |
| Push | REPORTED：见交付消息（远端 SHA 与本地 HEAD 一致） | REPORTED |

未执行 `reset` / `clean` / `rebase` / force push；未修改 Publish Root；未触碰任何历史 Worktree。

---

## 3. 当前协议与源码事实

### 3.1 Web Agent：没有可信身份绑定

| 事实 | 证据 | 状态 |
|---|---|---|
| Agent 记录只保存 `public_key_ref` 字符串 | `web/server.py:381-398`（389） | SOURCE_VERIFIED |
| `agent_commitment` 由 HTTP 客户端任意提交，仅做 hex 格式校验，可以为 `null` | `web/server.py:390`；`web/validation.py:54-64` | SOURCE_VERIFIED |
| 数据表没有公钥字节、密钥指纹、有效期或注册者字段 | `web/store.py:21-30` | SOURCE_VERIFIED |
| Runtime Profile 不读取 `agents` 表；Profile 只按 `agent_id` 静态加载 | `web/runtime_execution.py:326-347,361-365` | SOURCE_VERIFIED |
| 全仓库无任何代码把 `public_key_ref` 解析为 Ed25519 公钥或验证其签名 | 源码检索（`public_key_ref` 仅出现于 Web 层校验/存储） | SOURCE_VERIFIED |

结论：**Agent ID、`agent_commitment` 与真实公钥之间不存在可信绑定**。HTTP 请求体中的任何身份字段都不能作为授权依据。

### 3.2 Web Delegation：CRUD 记录，不是凭证

| 事实 | 证据 | 状态 |
|---|---|---|
| `delegations` 表字段：`credential_id`、`parent_credential_commitment`、`path_depth`、`remaining_depth`、`max_depth`、`expiry`、`policy_version`、`cost_cap`、`scope_json`、`status` | `web/store.py:31-46` | SOURCE_VERIFIED |
| 无签名字段、无 Parent Key ID、无 Child commitment、无 `issued_at`、无 nonce | `web/store.py:31-46` | SOURCE_VERIFIED |
| 创建时 `status` 固定为 `DRAFT`，没有状态机或激活路径 | `web/server.py:454` | SOURCE_VERIFIED |
| 未提供 `parent_credential_commitment` 时，服务端用 `sha256("P2_5_1_WEB1A_UNVERIFIED_PARENT_CREDENTIAL_REF_V1" || credential_id)` 自造 | `web/server.py:429-435` | SOURCE_VERIFIED |
| 响应投影固定 `record_created=true`、`cryptographic_authorization_verified=false` | `web/server.py:400-413` | SOURCE_VERIFIED |
| 列表/详情接口返回同一投影 | `web/server.py:547-570` | SOURCE_VERIFIED |
| Scope 仅含 `op[] / target[] / resource[] / role[]`，不含 Tool Schema Hash、不含预算 | `web/validation.py:122-137` | SOURCE_VERIFIED |
| 无删除/撤销/激活路由（仅 POST 创建与 GET 读取） | `web/server.py:663-666` 路由与 `_create_delegation` | SOURCE_VERIFIED |

结论：Web Delegation 是**业务记录**，不是密码学授权凭证，也没有撤销语义。

### 3.3 Web Task：与 Delegation 无关联

| 事实 | 证据 | 状态 |
|---|---|---|
| `tasks` 表无 `delegation_id` 字段 | `web/store.py:47-64` | SOURCE_VERIFIED |
| `assigned_agent_id` 可为空，只检查 Agent 存在性 | `web/server.py:469-481` | SOURCE_VERIFIED |
| `parent_task_id` 只用于继承 `root_task_commitment` 并计算 subtask/assignment commitment | `web/server.py:478-520` | SOURCE_VERIFIED |
| Authorize 路径按 Task → `assigned_agent_id` → Profile 执行，全程不查询 `delegations` | `web/server.py:228-289`；`web/runtime_execution.py:404-422` | SOURCE_VERIFIED |
| 返回体同样声明 `cryptographic_authorization_verified=false` | `web/server.py:540-542` | SOURCE_VERIFIED |

结论：同一 Child 可以存在任意多个 Delegation，Task 无法确定唯一 Parent Authorization；任何 Agent 都可以被指派为 `assigned_agent_id`，与 Delegation 无关。

### 3.4 Grant v2 / Executor Authorization

| 事实 | 证据 | 状态 |
|---|---|---|
| Execution Grant v2 字段固定 16 项，含 `parent_authorization_digest`、`parent_authorization_nonce` | `src/online_budget/grants.py:243-248` | SOURCE_VERIFIED |
| `parent_authorization_digest` 只校验"64 位小写 hex"，无语义解析 | `src/online_budget/grants.py:259-261` | SOURCE_VERIFIED |
| Issuer 签名覆盖包含这两个字段的整个 unsigned payload | `src/online_budget/grants.py:275-281,303-324` | SOURCE_VERIFIED |
| 两个字段的值来自部署 Profile 模板（测试中为 `sha256(b"parent-m12-ui")` 与 `"parent-nonce-m12-ui"`），Runtime 原样传入 | `web/runtime_execution.py:50-60,168-175,318-321` | SOURCE_VERIFIED |
| Profile 的 22 个字段中没有 Parent Agent ID、没有 Parent 公钥、没有 Parent 签名 | `web/runtime_execution.py:62-85,184-207` | SOURCE_VERIFIED |
| Executor Authorization 由同一 Issuer 签名，绑定 lease/grant/executor/arguments digest，不涉及 Parent | `src/online_budget/executor_authorization.py:26-35,285-362` | SOURCE_VERIFIED |

结论：`parent_authorization_digest` / `nonce` 是 **Issuer 对不透明常量的背书**，既不证明 Parent 签名，也不能阻止 Issuer 单方面为一个未授权 Child 签发 Grant。把它们当作 Parent Authorization 会构成对 Grant v2 的语义偷换。

### 3.5 Runtime 执行顺序与 Proof Gate 实际绑定

`web/runtime_execution.py:404-453` → `src/online_budget/agent_runtime.py:280-371`：

1. 按 `task.assigned_agent_id` 取 Profile（`runtime_execution.py:411-412`）。
2. 校验 `task.op ∈ profile.allowed_tools`、`task.resource == profile.resource_id`、`task.requested_cost == profile.requested_cost`（`:414-419`）。
3. 用 Profile 模板现签 Execution Grant（`:421`）。
4. 构造 `RuntimeProofGate(resource_id, requested_cost, vk_set_id, trusted_root_id)`（`:424-430`）。
5. `run_tool_call`：构建 ToolCallBinding → **Proof Gate** → Executor Authorization → 预算准入 → 预算回执 → Dispatch（`agent_runtime.py:280-371`）。

Proof Gate 实际只比较：

- `resource_edge_root_id` 是否为可信 Root UUID（`agent_runtime.py:209-233`）；
- `vk_set_id` 是否为固定集合（`:169-172`）；
- 4 个 terminal binding：arguments / requested_cost / exec_agent_commit / resource_commit（`:178-194`）；
- 之后调用官方 CLI 并要求 `outcome == "VALID"`（`:195-207`）。

**Gate 从不读取 `parent_agent_commit`、`root_authorization_commit`、`terminal_credential_commitment`，也不查询任何 Delegation。**

### 3.6 R_auth 17 个 Public Inputs 与电路能力

`experiments/p2_5_1_b3_3_1_auth_scope_chain/src/native.rs:310-333`：

| 逻辑序号 | 字段 | 当前 Runtime Gate 是否检查 |
|---|---|---|
| 1–13 | `root_authorization_commit`、`terminal_credential_commitment`、`root_task_commit`、`subtask_commit`、`assignment_commit`、`task_commit`、`parent_agent_commit`、`o2_request_commit`、`o2_policy_version`、`o2_op_digest`、`allocation_state_commit`、`o2_edge_binding_commit`、`resource_edge_root_commit` | 否（仅 `resource_edge_root_id` 是另一字段，不是 PI13） |
| 14 | `terminal_arguments_commit` | 是 |
| 15 | `terminal_requested_cost` | 是 |
| 16 | `terminal_exec_agent_commit` | 是 |
| 17 | `terminal_resource_commit` | 是 |

电路内部约束（`experiments/p2_5_1_b3_3_1_auth_scope_chain/src/circuit.rs:541-615`）：

- `child.path_depth = parent.path_depth + 1`；
- `child.remaining_depth + 1 = parent.remaining_depth`；
- `parent.max_depth == child.max_depth`；
- `child.expiry <= parent.expiry`；
- `child.single_op_cost_cap <= parent.single_op_cost_cap`；
- `policy_version == 1`（`:613`）。

`single_op_cost_cap` 的命名（`native.rs:106`）明确指向**单次操作成本上限**，这是后续预算语义设计的重要依据。

### 3.7 `parent_task_assignment_message` 实际能力

`experiments/p2_5_1_b3_3_1_auth_scope_chain/src/host.rs`：

- 模块头明确写出："This module does not verify signatures and is not part of the R1CS relation"（`:3`）。
- 常量：`PARENT_TASK_ASSIGNMENT_DOMAIN = b"P2_5_1_PARENT_TASK_ASSIGNMENT_V1"`（`:12`）、`SCHEMA = 1`（`:13`）。
- 函数（`:187-205`）构造字节串：

```text
ASCII(domain) || 0x00 || u32le(schema) ||
parent_agent_commit_fr_le_32 || subtask_commit_fr_le_32 || assignment_commit_fr_le_32
```

逐条回答任务书的六个问题：

| 问题 | 事实 | 状态 |
|---|---|---|
| 1. 构造了什么签名消息 | 上述 3 个 Fr 元素 + domain + schema 的确定性字节串 | SOURCE_VERIFIED |
| 2. 是否执行签名 | 否。只返回 `Vec<u8>` | SOURCE_VERIFIED |
| 3. 是否执行签名验证 | 否。模块注释明确说明不验签 | SOURCE_VERIFIED |
| 4. 是否有可信 Parent 公钥映射 | 否。仓库中不存在该映射 | SOURCE_VERIFIED |
| 5. 是否被 Web Runtime 实际调用 | 否。全仓库仅 `host.rs` 定义与 `tests/auth_scope_chain.rs:529-556` 单测引用，无任何 Python/Web 调用 | SOURCE_VERIFIED |
| 6. 能否作为 ParentDelegation 基础组件 | 可作为**消息编码先例**（domain separation + 定长 Fr + LE），但不能直接复用为 Delegation 信封：它只有 3 个 commitment，没有身份、Scope、预算、有效期、Nonce 与签名 | PROPOSED |

### 3.8 必须保留的 S1.2 / S1.3 结论

| 结论 | 证据 | 状态 |
|---|---|---|
| Web Delegation CRUD 不是密码学授权凭证 | `docs/research/PAPER_S1_2_PARENT_CHILD_RUNTIME_BINDING_REPORT.md:48-50,69-85` | REPORTED（本阶段源码复核一致） |
| `parent_authorization_digest` / `nonce` 未完成 Parent 授权对象解析与消费 | 同上 `:100-112,138`；`grants.py:259-261` | SOURCE_VERIFIED |
| R_auth 的 Parent / Root commitment 未与 Runtime 可信 Parent 授权记录绑定 | 同上 `:203-210`；`agent_runtime.py:150-207` | SOURCE_VERIFIED |
| C3 当前仅能主张电路层身份链、深度与 Scope 关系 | `docs/research/PAPER_S1_3_SECURITY_EVIDENCE_MATRIX.md:26-31,154-177` | REPORTED |
| Parent signature trust anchor 为 `NOT_VERIFIED` | 同上 `:176` | REPORTED |

---

## 4. 四种方案比较

### Option A — 仅保留 Circuit-Level Multi-Agent

- **做法**：维持现状，C3 只报告电路层 `TEST_VERIFIED`（S1.3 当前立场）。
- **优点**：零改动、零兼容风险。
- **不足**：
  1. 电路证明的是"存在一条内部一致的凭据链"，不是"真实 Parent 同意"；`parent_agent_commit` 是证明者自选 witness（`circuit.rs:634-635`）。
  2. Runtime 仍可为一个从未被任何 Parent 授权的 Child 执行任务；Web Delegation 与执行路径完全脱钩（`web/runtime_execution.py:404-422` 无 Delegation 查询）。
  3. 无法回答论文核心问题：Parent 的授权意图在系统中不可验证。
- **定位**：对照基线，不足以满足系统研究目标。保留为"若论文只主张 C1/C2 + 电路层 C3"的退路。

### Option B — 独立 ParentDelegation 签名凭证（推荐）

- **做法**：Parent 私钥签署独立信封；Runtime 通过独立 Registry 验证签名，并把验证结果与 Task、Profile、R_auth PI1/PI7 绑定。
- **前提问题与回答**：
  - Parent 公钥可信注册：由部署 Registry Authority 签发 Registry 文档，Runtime 只信任 pinned authority key（见第 7 节）。
  - 轮换：同一 `agent_id` 可有多条 `(key_id, not_before, not_after)` 条目；旧签名在旧键有效窗口内仍可验证。
  - 撤销：Registry 内按 `delegation_serial` 的撤销列表；Runtime 重载 Registry 后立即生效（传播上界见 OPEN_DECISION）。
  - **禁止**把 Web Agent CRUD 当作信任根。
- **优点**：授权真实性来源唯一（Parent 私钥）；不改 Grant v2、不改电路、不重新 Setup；可与现有 Gate 前置串联。
- **代价**：新增 Registry 运维面、信封编码、Task→Delegation 绑定与撤销状态。

### Option C — 扩展现有 Execution Grant v2 语义

- **做法**：让 Issuer 对 Parent Authorization Envelope 签名或背书。
- **分析**：
  1. **改变既有含义**：`parent_authorization_digest` 目前是无语义常量；要求它等于真实凭证 commitment 会给字段追加新语义，属于协议语义变更。
  2. **Issuer 被迫担保**：Issuer 已能单方面为任意 Child 签 Grant；若它同时"背书 Parent 授权"，则 Parent 同意退化为对 Issuer 的信任，违背"Parent 使用其可信私钥授权"的目标。
  3. **影响 Executor Authorization**：其 payload 绑定 `execution_grant_digest`（`executor_authorization.py:26-35`）；Grant 语义变化会连带影响签名与缓存失效逻辑。
  4. **版本升级**：若坚持，必须升 Grant 版本并同步 Coordinator、CLI、测试夹具，不能静默修改 v2。
  5. **兼容性**：现有 Profile/测试/Fixture 全部使用常量值，需要迁移。
- **结论**：不推荐作为 v1；列为备选的长期间接方案，必须先有独立版本决策。

### Option D — 仅将 Parent 身份和 Scope 固定在 Runtime Profile

- **做法**：在 22 字段 Profile 中增加 `parent_agent_id` / `parent_agent_commitment`，部署时配置。
- **分析**：这只能表达"部署方声明该 Child 属于某 Parent"，属于**配置策略**，不是 Parent 本人签署的授权；任何人只要能改 Profile 文件就能改变"Parent"。
- **结论**：可作为辅助的部署约束字段，但**不得称为 Parent Authorization**；不能单独满足目标。

### 推荐

**Option B**。理由：唯一能在不破坏 17 PI、电路、Grant v2 与 CLI 的前提下，把"Parent 真实同意"变成 Runtime 可验证事实的方案；其余方案分别是基线（A）、语义偷换（C）与配置冒充授权（D）。

---

## 5. 推荐架构

```text
Deployment Trust Infrastructure
  ├── Parent Key Registry（由 Registry Authority 签名）
  ├── Root Authorization Anchor（root_id → root_authorization_commit）
  └── Revocation List（按 delegation_serial）

Parent (holds Ed25519 key Kp registered in Registry)
  └── signs  ParentDelegation Envelope  ──►  stored verbatim (Web store / file)
                                                │
Child Task (assigned_agent_id = Child) ─────────┤
                                                ▼
Runtime (before Proof Gate)
  1 Task Lookup
  2 Delegation Resolution (task.delegation_id)
  3 Parent Key Trust Lookup (Registry)
  4 Parent Signature Verification (Ed25519)
  5 Validity / Revocation
  6 Child Identity Binding
  7 Task Scope / Cost Check
  8 R_auth Parent / Root Commitment Binding (host-side)
  9 Existing Runtime Proof Gate (4 terminal bindings + Root + VK set)
 10 Official Rust Proof CLI (VALID / PROOF_INVALID / ...)
 11 Coordinator Budget Admission
 12 Executor Dispatch
 13 Audit
```

设计原则：

- Registry 只回答"某 Agent 的某 Key 在某时段是否可信"，不回答"是否授权"。
- 授权只来自信封签名；Task 只通过 `delegation_id` 引用一份具体凭证。
- 所有失败都在 **CLI 之前**发生，除协议明确要求由 CLI 判定的密码学结果外不浪费证明验证成本。
- Runtime 不接受请求体中的 Parent ID / commitment / 公钥作为输入。

---

## 6. ParentDelegation Envelope 规范（PROPOSED）

### 6.1 身份与信任根定义

| 概念 | 定义 | 来源 |
|---|---|---|
| Parent Agent ID | Registry 中登记的 Agent UUID | Registry |
| Parent Agent Commitment | Registry 条目给出的 32 字节 commitment（lowercase hex 64） | Registry |
| Child Agent ID | Task.assigned_agent_id 对应的 Agent UUID | Web Task + Registry |
| Child Agent Commitment | Registry 条目给出的 Child commitment | Registry |
| Parent Key ID | Registry 条目中的稳定键标识 | Registry |
| Parent Ed25519 公钥 | Registry 条目中的 32 字节原始公钥 | Registry |
| Parent Key Registry | 见第 7 节 | 部署信任基础设施 |
| 有效期 / 撤销 / 轮换 | 见第 7 节 | Registry |

谁有权注册：只有持有 pinned Registry Authority 私钥的部署 IAM/运维流程。Web `POST /agents` **无权**写入 Registry；Agent CRUD 与 Registry 之间没有自动同步。

### 6.2 字段表

所有字段按下列固定顺序进入签名消息。整数一律 `u64le`；字符串为 `u32le(len) || UTF-8`；列表为 `u32le(count) || 元素`（元素按字节序升序、去重，拒绝重复）。`Fr` 为 32 字节小端规范编码。

| # | 字段 | 类型 | 必填 | 规范化 | 进签名 | 进 Credential Commitment | 进电路已有 commitment | 持久化 |
|---|---|---|---|---|---|---|---|---|
| 1 | `domain` | string | 是 | 常量 `P2_5_1_PARENT_DELEGATION_V1` | 是（前缀） | 是（前缀） | 否 | 是（原样） |
| 2 | `schema_version` | u32 | 是 | 必须为 1 | 是 | 是 | 否 | 是 |
| 3 | `delegation_id` | UUID | 是 | 小写规范 UUID | 是 | 是 | 否 | 是 |
| 4 | `delegation_serial` | 16 字节随机 | 是 | lowercase hex 32 | 是 | 是 | 否 | 是（唯一索引） |
| 5 | `parent_agent_id` | UUID | 是 | 小写规范 | 是 | 是 | 间接（commitment） | 是 |
| 6 | `parent_agent_commitment` | 32 字节 | 是 | lowercase hex 64 | 是 | 是 | 是（PI7 来源） | 是 |
| 7 | `parent_key_id` | string | 是 | 非空，长度 ≤ 128 | 是 | 是 | 否 | 是 |
| 8 | `child_agent_id` | UUID | 是 | 小写规范 | 是 | 是 | 间接（commitment） | 是 |
| 9 | `child_agent_commitment` | 32 字节 | 是 | lowercase hex 64 | 是 | 是 | 否 | 是 |
| 10 | `child_credential_commitment` | 32 字节 | 是 | lowercase hex 64 | 是 | 是 | 是（PI2 目标值） | 是 |
| 11 | `root_id` | UUID | 是 | 小写规范 | 是 | 是 | 否 | 是 |
| 12 | `root_authorization_commit` | 32 字节 Fr | 是 | 小端 32 字节 hex | 是 | 是 | 是（PI1 目标值） | 是 |
| 13 | `scope` | object | 是 | 见 6.3 | 是 | 是 | 是（scope commitment 输入） | 是 |
| 14 | `tool_name` | string | 是 | 非空，≤ 128 | 是 | 是 | 否 | 是 |
| 15 | `tool_schema_hash` | `sha256:<64hex>` | 是 | 小写 | 是 | 是 | 否 | 是 |
| 16 | `policy_version` | u64 | 是 | 必须为 1 | 是 | 是 | 是 | 是 |
| 17 | `path_depth` | u64 | 是 | v1 必须为 1 | 是 | 是 | 是 | 是 |
| 18 | `max_depth` | u64 | 是 | 1–4 | 是 | 是 | 是 | 是 |
| 19 | `remaining_depth` | u64 | 是 | 必须等于 `max_depth - path_depth` | 是 | 是 | 是 | 是 |
| 20 | `cost_cap` | u64 | 是 | 单次调用上限，≥ 1 | 是 | 是 | 是（single_op_cost_cap） | 是 |
| 21 | `issued_at` | u64 | 是 | Unix 秒 | 是 | 是 | 否 | 是 |
| 22 | `not_before` | u64 | 是 | Unix 秒 | 是 | 是 | 否 | 是 |
| 23 | `expires_at` | u64 | 是 | Unix 秒 > not_before | 是 | 是 | 是（expiry） | 是 |
| 24 | `credential_nonce` | 16 字节随机 | 是 | lowercase hex 32 | 是 | 是 | 否 | 是 |
| 25 | `signature_algorithm` | string | 是 | 常量 `ed25519` | 是 | 是 | 否 | 是 |
| 26 | `parent_signature` | 64 字节 | 是 | base64（与现有 grants 风格一致） | **否** | **否** | 否 | 是 |

> 注：字段 12 使用 32 字节 Fr 编码，是为了与 R_auth PI1 的标量表示直接比较；实现时必须明确"小端规范 Fr"并拒绝 ≥ 模数的非规范编码。

### 6.3 Scope 规范化

```text
scope = {
  "op":       sorted unique UTF-8 strings,
  "target":   sorted unique UTF-8 strings,
  "resource": sorted unique UTF-8 strings,
  "role":     sorted unique UTF-8 strings | null
}
```

编码：`u32le(count)` + 每个元素 `u32le(len) || bytes`。禁止空数组以外的隐式通配；`role = null` 表示"不限角色"，`role = []` 非法（fail-closed）。

### 6.4 签名消息编码（完整定义）

```text
signing_message =
    ASCII("P2_5_1_PARENT_DELEGATION_V1")   // domain separation
 || 0x00                                   // 域分隔符
 || u32le(1)                               // schema_version
 || u32le(25)                              // 参与签名的字段数
 || TLV(field 3) ... || TLV(field 25)      // 按上表顺序

TLV(u64)   = u64le(value)
TLV(str)   = u32le(len(utf8)) || utf8
TLV(bytes) = u32le(len) || raw
TLV(scope) = u32le(4) || TLV(op) || TLV(target) || TLV(resource)
             || (role is null ? 0xFF : TLV(role))
```

- 签名算法：Ed25519（与仓库现有 `cryptography` / Rust `ed25519-dalek` 一致）。
- 编码是二进制而非 JSON，避免"对 JSON 排序"的实现分歧；不依赖浮点或空白。
- 解码端必须拒绝：长度前缀溢出、重复字段、非升序列表、非规范 Fr、非 UTF-8、字段数不符。
- 参考向量必须写入实现阶段的测试（见第 15 节 T1）。

### 6.5 Credential Commitment

```text
credential_commitment =
  sha256( ASCII("P2_5_1_PARENT_DELEGATION_COMMIT_V1") || 0x00 || signing_message )
```

输出 64 位小写 hex（不带 `sha256:` 前缀），以便未来与 Grant v2 的 `parent_authorization_digest` 对齐。

**v1 明确不把该值写入 Grant v2**（见第 13 节 `OPEN_DECISION O-1`），避免静默改变冻结字段的语义。

### 6.6 持久化

- 凭证原文（含签名）必须**原样保存**；不得重新序列化后再验签。
- 建议新增表 `parent_delegation_credentials`：`delegation_id`（PK）、`delegation_serial`（UNIQUE）、`credential_json`、`credential_commitment`、`received_at`。
- 现有 `delegations` 表可保留为展示/索引层，但其 `status` 不构成授权状态；授权有效性只由信封 + Registry + 撤销决定。

---

## 7. Parent Key Registry 与信任模型（PROPOSED）

### 7.1 Registry 文档

```json
{
  "registry_revision": 42,
  "authority_key_id": "registry-authority-1",
  "issued_at": 1796000000,
  "entries": [
    {
      "agent_id": "…",
      "agent_commitment": "…64hex…",
      "key_id": "parent-key-7",
      "public_key_hex": "…64hex…",
      "not_before": 1795000000,
      "not_after": 1827000000,
      "revoked_at": null
    }
  ],
  "revoked_delegations": [
    {"delegation_serial": "…32hex…", "revoked_at": 1796100000, "reason": "parent_request"}
  ],
  "signature_b64": "…"
}
```

签名对象为除 `signature_b64` 外的 canonical JSON（沿用 `canonical_json_bytes`），由 pinned Registry Authority Ed25519 私钥签名。

### 7.2 Runtime 信任规则

1. Registry Authority 公钥指纹**离线**固定在 Runtime 配置（与现有 pinned VK set / trusted root 同一模式）。
2. 拒绝：签名无效、`registry_revision` 小于已见值（回滚攻击）、`issued_at` 超出允许时钟偏移。
3. 条目查找键：`(agent_id, key_id)`；必须校验 `agent_commitment` 与条目一致。
4. 有效期：`not_before ≤ envelope.issued_at < not_after`，且 `now < envelope.expires_at`。
5. 撤销：若 `delegation_serial` 出现在 `revoked_delegations`，立即拒绝；若条目 `revoked_at != null` 且 `revoked_at ≤ now`，该键不可再验证新请求。
6. 轮换：新增第二条 `(agent_id, key_id')`；旧键保留到 `not_after`。旧 Delegation 在旧键有效窗口内、且信封未过期时仍有效。
7. 最大陈旧度：Runtime 每次 authorize 重新加载 Registry（或 mtime 变化即重载）。若采用缓存，必须声明上界 ≤ 30 秒 —— 该上界为 `OPEN_DECISION O-2`。

### 7.3 安全边界

- Registry 被攻破 ⇒ 攻击者可注册自己的键 ⇒ 系统退化为 Registry 信任。**这是与现有 Issuer 信任同一等级的部署信任假设**，必须在论文中显式声明。
- Registry **不**证明授权；即使 Registry 完全可信，没有 Parent 签名仍然没有授权。
- Web CRUD、`public_key_ref`、客户端 `agent_commitment` 一律不进入信任链。

---

## 8. Task / Delegation 绑定方式（PROPOSED）

### 8.1 方案比较

| 方案 | 机制 | 歧义风险 | 评价 |
|---|---|---|---|
| A. 显式 `Task.delegation_id` | Task 创建时写入具体凭证 ID | 无（唯一引用） | **推荐 v1** |
| B. 由 Parent Task → Child Task 推导 | 查父 Task 的 assigned agent，再找该 Parent→Child 的 Delegation | 同一对 Parent/Child 有多份凭证时歧义 | 仅作辅助校验 |
| C. 由请求体指定 Delegation | authorize body 增加字段 | 请求方可任意选择，等同自授权 | **禁止** |

### 8.2 推荐数据关联

1. `tasks` 新增 `delegation_id TEXT`（可为空，但启用 ParentDelegation 策略时必填）。
2. Runtime 解析链：`task.id → task.delegation_id → credential → parent/child`。
3. 强一致约束：
   - `task.assigned_agent_id == credential.child_agent_id`；
   - `profile.agent_id == task.assigned_agent_id`；
   - `credential.child_agent_commitment == Registry[child_agent_id].agent_commitment`；
   - `credential.parent_agent_id/commitment == Registry[parent_key_id] 条目`。
4. 同一 Child 存在多份有效 Delegation 时，**只有 Task 显式引用的那一份**生效；不允许运行时"搜索任意可用授权"。
5. 已存在 Task 不得在 authorize 时替换 `delegation_id`；创建后不可变。

### 8.3 为什么不能只凭请求方指定 Parent ID

请求体中的 `parent_agent_id` 没有签名，任何调用者都能填写。绑定必须落在**已持久化的 Task 记录 + 已验证凭证**上，而不是请求参数。

---

## 9. Scope / Budget / Replay 语义

### 9.1 Task 字段与 Parent Scope

| Task 字段 | 检查 | 失败结果 |
|---|---|---|
| `op` | 必须等于 `credential.tool_name`，且 `op ∈ scope.op` | 403 `SCOPE_VIOLATION` |
| `target` | `target ∈ scope.target` | 403 `SCOPE_VIOLATION` |
| `resource` | `resource ∈ scope.resource` 且 `== profile.resource_id` | 403 / 409（保持现有 Profile 语义） |
| `role` | `role == null` 或 `∈ scope.role` | 403 `SCOPE_VIOLATION` |
| Tool Schema | `registry.schema_hash(op) == credential.tool_schema_hash` | 403 `TOOL_SCHEMA_MISMATCH` |
| `requested_cost` | `≤ credential.cost_cap` 且 `== profile.requested_cost` | 403 `COST_EXCEEDED` / 409（Profile 既有语义） |

`Child Scope ⊆ Parent Scope` 在 v1 由上述"Task 请求 ∈ 单一 Delegation 授权集合"直接实现；多跳时按路径逐层求交集（见第 10 节）。

### 9.2 `cost_cap` 语义（消除歧义）

**v1 定义：`cost_cap` 是单次调用的最高成本**，不是生命周期累计预算。

依据：

- 电路字段名为 `single_op_cost_cap`（`native.rs:106`），且约束"子 ≤ 父"（`circuit.rs:599-605`）；
- 现有 Profile 校验要求 `task.requested_cost == profile.requested_cost`（`runtime_execution.py:418-419`），是单次语义；
- 累计额度语义需要新的持久状态与原子扣减，属于协议扩展而非现有电路语义。

因此 v1 明确：

- 不存在"Delegation 剩余预算"字段；`remaining_depth` 只是深度余量，不是预算；
- 累计预算由 Coordinator 的 Lease/Global Quota 承担（全局聚合），与 Parent 单次上限**不是同一概念**；
- 若未来需要 Parent 级累计预算，必须新增 `delegation_budget_limit`、`delegation_budget_used`，并定义：持久化在 Runtime/Coordinator 侧、`UPDATE … WHERE used + amount <= limit` 原子扣减、并发串行化、按 `(delegation_serial, task_id)` 幂等、失败回滚/额度恢复、与 Lease Quota 的正交关系。该扩展为 `OPEN_DECISION O-3`。

### 9.3 Nonce / Replay / Revocation

| 问题 | v1 语义 | 状态 |
|---|---|---|
| `delegation_serial` 是否唯一 | 是；Registry/存储唯一索引 | PROPOSED |
| `credential_nonce` 是凭证标识还是一次性随机数 | 凭证级随机数，用于区分轮换/重签，不是一次性 token | PROPOSED |
| 同一 Delegation 是否允许多次合法调用 | 允许；它是授权而非一次性票据 | PROPOSED |
| 同一 Task 重放是否重复消费额度 | v1 依赖 Coordinator 的 `operation_id` 幂等与 Executor receipt 缓存；本阶段未复核其并发语义，列为 `OPEN_DECISION O-4` | PROPOSED / NOT_VERIFIED |
| 同一授权请求并发提交 | 若并发到达，必须由 Coordinator 幂等/预算状态串行化；Web 层 authorize 路径当前没有 idempotency 记录（`web/server.py:228-289` 直接执行） | SOURCE_VERIFIED（Web 无幂等）+ OPEN_DECISION |
| Parent 撤销后多久必须拒绝 | Registry 重载后立即；缓存上界 ≤ 30s（`O-2`） | PROPOSED |
| 已执行 Task 是否允许再次执行 | v1 未新增"一次性执行"语义，按现有幂等机制处理 | OPEN_DECISION `O-4` |
| 密钥轮换后旧 Delegation | 旧键 `not_after` 前且信封未过期时仍有效；之后拒绝 | PROPOSED |

**明确声明**：现有 Profile 中的静态 `nonce` / `parent_authorization_nonce` **不是** Replay Protection；本设计不会把它们包装成防重放机制。

---

## 10. Multi-Hop 处理

```text
Root Parent ──signs──► Delegation(A)  ──signs──► Delegation(B)  ──signs──► Delegation(C)
   (root)                 Agent A                   Agent B                   Agent C
```

### 10.1 每跳语义（v2 目标）

| 项目 | 规则 |
|---|---|
| 谁签名 | 每一跳的 Direct Parent 用自己的 Registry 注册键签名 |
| 谁验证 | Runtime 从 Child 的 Direct Parent 逐跳向上验证到 Root |
| Parent Key 可信来源 | 每跳 `parent_key_id` 均需在 Registry 中可查且当时有效 |
| Commitment 连接 | `Delegation(n).child_credential_commitment == Delegation(n+1).parent_credential_commitment`（需新增字段） |
| Scope 收缩 | 每跳 `scope_n ⊇ scope_{n+1}`，最终 Child Scope = 路径交集 |
| Budget 收缩 | `cost_cap_n ≥ cost_cap_{n+1}`；`expires_at` 逐层不增；`max_depth` 一致、`path_depth` 逐层 +1 |
| Proof 关联 | R_auth PI1 = Root Authorization Anchor；PI2 = 末端 credential commitment；PI7 = Direct Parent commitment |

### 10.2 v1 决策

**v1 只实现 Direct Parent → Child（`path_depth = 1`）**：

- 信封字段仍保留 `path_depth` / `max_depth` / `remaining_depth`，与电路字段对齐；
- Runtime 收到 `path_depth != 1` 的信封时返回 `DELEGATION_DEPTH_UNSUPPORTED`；
- 不得声称已实现 depth 1–4 的 Runtime 签名链验证。

这是工程阶段性限制，`OPEN_DECISION O-5` 记录 v2 时间点。

---

## 11. Runtime / Proof Gate 接入顺序（PROPOSED）

严格顺序（任何一步失败即拒绝，后续步骤不执行）：

| # | 步骤 | 失败码示例 | CLI 调用 | 预算 Δ | Dispatch Δ |
|---|---|---|---|---|---|
| 1 | Task Lookup | 404 | 0 | 0 | 0 |
| 2 | Delegation Resolution（`task.delegation_id`） | `DELEGATION_MISSING` | 0 | 0 | 0 |
| 3 | Parent Key Trust Lookup（Registry） | `PARENT_KEY_UNKNOWN` | 0 | 0 | 0 |
| 4 | Parent Signature Verification | `PC_SIGNATURE_INVALID` | 0 | 0 | 0 |
| 5 | Validity / Revocation | `CREDENTIAL_EXPIRED` / `CREDENTIAL_REVOKED` | 0 | 0 | 0 |
| 6 | Child Identity Binding | `CHILD_MISMATCH` / `PARENT_COMMITMENT_MISMATCH` | 0 | 0 | 0 |
| 7 | Task Scope / Cost Check | `SCOPE_VIOLATION` / `COST_EXCEEDED` | 0 | 0 | 0 |
| 8 | R_auth PI1/PI7 Binding（host-side） | `ROOT_ANCHOR_MISMATCH` / `PARENT_PI_MISMATCH` | 0 | 0 | 0 |
| 9 | Existing Runtime Proof Gate | `EXECUTION_DENIED`（含 PROOF_INVALID 等） | 1 | 0 | 0 |
| 10 | Official Rust Proof CLI | outcome ≠ VALID | 1 | 0 | 0 |
| 11 | Coordinator Budget Admission | 预算冲突 | 1 | +cost 或 0 | 0 |
| 12 | Executor Dispatch | dispatch 失败 | 1 | 已扣 | 0/1 |
| 13 | Audit | — | — | — | — |

对任务书 7 个问题的逐条回答：

1. **Parent 签名验证必须在预算消费和工具执行之前**：是，步骤 4 < 11 < 12。
2. **无效 Parent Authorization 不得调用 Proof CLI**：是，步骤 2–8 全部在 CLI 之前；无需把 Parent 验证放进 CLI。
3. **Parent/Child Commitment 必须来自可信映射**：是，来自 Registry + 已验证信封，不来自请求体或 `agents` 表。
4. **Proof 中 `parent_agent_commit` 必须与已验证 Parent 一致**：是，步骤 8 把 PI7 与信封/Registry 比较。
5. **`root_authorization_commit` 必须有可信来源**：是，Runtime 配置中的 Root Authorization Anchor（`root_id → PI1`）；不得仅凭 Proof 自证。
6. **17 个 Public Inputs 是否可保持不变**：可以。新增检查全部是 Host 侧相等性比较，与现有 `_check_root_id` 模式一致（`agent_runtime.py:209-233`）。
7. **是否可只改 Host/Runtime Gate 而不重新 Groth16 Setup**：可以。电路、VK、Manifest、17 PI 顺序均不变；需在实现阶段用现有 Fixture 回归证明。

若未来选择把 PI1/PI7 改为由电路直接约束到"已签名凭证"的 commitment，则属于**显式协议升级**（新电路 + 新 VK + 新 Manifest），必须单独评审，不得混入本方案。

---

## 12. PC-1..PC-9 安全攻击矩阵（PROPOSED）

约定：所有行均为启用 ParentDelegation 策略后的目标行为；`CLI` 表示官方 Rust Proof CLI 调用次数；`Budget Δ` 为 Coordinator `global_used_count` 变化；`Dispatch Δ` 为 Executor 工具调用次数。

| 攻击 | 构造输入 | 拒绝层 | CLI | Budget Δ | Dispatch Δ | Audit | 预期错误码 | 需真实 E2E |
|---|---|---|---|---|---|---|---|---|
| PC-1 伪造 Parent Signature | 保留信封字段，替换签名为任意 64 字节 | 步骤 4 验签 | 0 | 0 | 0 | DENIED | `PC_SIGNATURE_INVALID` | 是 |
| PC-2 替换 Child Agent | Task.assigned_agent_id 改为另一 Agent，或信封 child 与实际 Profile 不同 | 步骤 6 身份绑定 | 0 | 0 | 0 | DENIED | `CHILD_MISMATCH` | 是 |
| PC-3 替换 Parent Agent | 改 `parent_agent_id` / `parent_agent_commitment` / `parent_key_id` 为另一注册键 | 步骤 3/4/6（签名覆盖身份字段，换键即验签失败或 commitment 不符） | 0 | 0 | 0 | DENIED | `PARENT_KEY_UNKNOWN` / `PARENT_COMMITMENT_MISMATCH` | 是 |
| PC-4 扩大 Tool / Resource Scope | Task.op/target/resource/role 不在信封 scope 内，或 schema hash 不符 | 步骤 7 | 0 | 0 | 0 | DENIED | `SCOPE_VIOLATION` / `TOOL_SCHEMA_MISMATCH` | 是 |
| PC-5 提高 Requested Cost | `requested_cost > cost_cap` | 步骤 7 | 0 | 0 | 0 | DENIED | `COST_EXCEEDED` | 是 |
| PC-6 过期 Delegation | `now >= expires_at` 或 `issued_at < not_before` | 步骤 5 | 0 | 0 | 0 | DENIED | `CREDENTIAL_EXPIRED` | 是 |
| PC-7 撤销后的 Delegation | Registry 含该 `delegation_serial` 的撤销项 | 步骤 5 | 0 | 0 | 0 | DENIED | `CREDENTIAL_REVOKED` | 是（需构造 Registry 状态） |
| PC-8 重放或并发重复消费 | 同一 Task 重复 authorize / 并发 N 次 | 步骤 11 幂等/预算状态 | 1（每次） | 0 或 +1（取决于幂等实现） | 0 或 1 | 重复请求应记录 `IDEMPOTENT_REPLAY` 或 `DENIED` | `REPLAY_CONFLICT` | **部分不可构造**：v1 依赖现有 Coordinator/Executor 幂等，语义待 `O-4` 冻结 |
| PC-9 多跳链路替换或跳过中间 Parent | 构造 depth=2 链并替换中间 commitment | 步骤 5/6（v1 直接拒绝 depth>1） | 0 | 0 | 0 | DENIED | `DELEGATION_DEPTH_UNSUPPORTED` | **v1 不可构造完整链攻击**；v2 需要 `CHAIN_INVALID` |

诚实边界：

- PC-7 需要引入 Registry 撤销状态后才能构造；当前仓库没有撤销存储。
- PC-8 的并发语义当前未验证（`web/server.py:228-289` 无 authorize 幂等记录）；不得声称已测试。
- PC-9 在 v1 被"不支持多跳"直接拒绝，这**不是**链验证通过。
- 以上全部为设计预期，未运行任何测试（本阶段禁止运行代码测试）。

---

## 13. 兼容性与最小实现白名单

### 13.1 判断表

| 项目 | 处理建议 | 依据 |
|---|---|---|
| R_auth 17 PI | **保持**（顺序、语义、数量不变） | 新增绑定均为 Host 侧比较；改 PI 需新 VK/Manifest |
| Auth Scope Chain Circuit | **保持** | 现有约束已覆盖深度/Scope/成本单调性；Parent 真实性不在电路内 |
| Execution Grant v2 | **保持**（Schema 与签名语义不变） | `grants.py:243-281`；v1 不重定义 `parent_authorization_digest`（`O-1`） |
| Web `delegations` 表 | 保留展示层；新增 `parent_delegation_credentials` 存储签名原文 | 现有表无签名字段（`store.py:31-46`） |
| Agent Public Key Trust | **新增独立 Registry** | 现有 `public_key_ref` 不可信（`server.py:389`） |
| Runtime Profile | 新增可信 Registry / Root Anchor 配置（独立文件或扩展 profile 引用），**不把 Parent 身份当作授权** | `runtime_execution.py:62-85` |
| RuntimeProofGate | 新增 PI1/PI7 绑定策略 + 前置 Delegation 校验 | `agent_runtime.py:150-207` |
| Coordinator | **不修改**（v1 不引入 Parent 累计预算） | `O-3` 若需要再单独立项 |
| Executor | **不修改** | 授权在 Dispatch 前完成 |
| Dashboard | 增加 Delegation 凭证提交/展示为后续增强；v1 可仅 API | 本阶段不改 UI |

### 13.2 最小实现白名单建议（本阶段不创建）

必须新增：

```text
src/online_budget/parent_delegation.py     # 信封编码/解码/验签/commitment
src/online_budget/parent_registry.py       # Registry 文档验签/查找/回滚保护
tests/test_parent_delegation.py            # 单元 + 参考向量 + 负向
tests/test_parent_registry.py
tests/test_web_parent_delegation_e2e.py    # 真实 HTTP + 真实 CLI 的 PC-1..PC-7
```

必须修改：

```text
web/server.py            # Task 接受 delegation_id；创建时持久化；authorize 传递
web/store.py             # tasks.delegation_id；parent_delegation_credentials 表
web/runtime_execution.py # 解析 Delegation、Registry 配置、前置校验
src/online_budget/agent_runtime.py  # RuntimeProofGate PI1/PI7 绑定
web/spec/openapi.yaml    # Task.delegation_id 与错误码（C.0 扩展）
```

冻结、不得修改：

```text
src/online_budget/grants.py
src/online_budget/executor_authorization.py
experiments/p2_5_1_b3_3_1_auth_scope_chain/**   # 电路 / native / host
experiments/p2_5_1_web_proof_adapter/**          # CLI / Manifest / VK
src/online_budget/coordinator.py
src/online_budget/executor.py
tests/test_web_runtime_http_e2e.py / test_run_web_*.py 等既有验收
```

---

## 14. 风险、限制与未决问题

| 编号 | 类型 | 内容 | 处理 |
|---|---|---|---|
| O-1 | OPEN_DECISION | 是否把 `credential_commitment` 写入 Grant v2 的 `parent_authorization_digest` | v1 不做，避免语义变更；需要时单独版本决策 |
| O-2 | OPEN_DECISION | Registry 缓存/撤销传播上界（建议 ≤ 30s） | 需与部署运维确认 |
| O-3 | OPEN_DECISION | 是否需要 Parent 级累计预算（含原子扣减、幂等、回滚） | v1 采用单次 `cost_cap` |
| O-4 | OPEN_DECISION | 同一 Task 重放/并发的幂等归属（Web / Coordinator / Executor） | 需在实现阶段用真实并发测试冻结 |
| O-5 | OPEN_DECISION | 多跳签名链的实现时点 | v1 仅 depth=1 |
| O-6 | OPEN_DECISION | Root Authorization Anchor 的运营方与轮换 | 建议与 Registry 同一信任域 |
| R-1 | 风险 | Registry 被攻破等价于 Parent 身份被攻破 | 论文显式声明信任假设 |
| R-2 | 风险 | 二进制编码实现分歧 | 必须提供跨语言参考向量测试 |
| R-3 | 限制 | 本阶段未实现、未测试任何协议行为 | 全部设计标记 `PROPOSED` |
| R-4 | 限制 | Web `delegations` 现有 `DRAFT` 状态无状态机 | v1 不以 status 判定有效性 |
| R-5 | 限制 | 未验证 Coordinator/Executor 的并发幂等细节 | 见 `O-4`，不得声称已验证 |

---

## 15. 下一阶段实现任务拆分（PROPOSED）

| 阶段 | 任务 | 验收 |
|---|---|---|
| T1 | `parent_delegation.py`：编码/解码/验签/commitment + 固定测试向量 | 单元测试覆盖全部字段、非规范输入拒绝、签名篡改拒绝 |
| T2 | `parent_registry.py`：Registry 验签、revision 回滚、条目有效期、撤销列表 | 单元 + 负向（PC-3/PC-6/PC-7 单元级） |
| T3 | Web：`tasks.delegation_id`、凭证存储、Task 创建/authorize 集成 | 真实 HTTP 测试；创建后不可变；缺失/错配拒绝 |
| T4 | Runtime：Delegation 前置校验（步骤 2–7）+ Gate PI1/PI7 绑定（步骤 8） | 现有 109 回归不退化；真实 CLI 正向仍 `VALID`；PC-1..PC-5 E2E 403 且 CLI 0 |
| T5 | 真实 E2E：PC-1..PC-7 + 正向 EXECUTED/预算 +1 | 复用现有双进程/浏览器 Harness；报告区分 VERIFIED |
| T6 | 文档与 OpenAPI 同步；冻结 Grant v2 与 17 PI 的兼容性声明 | 独立评审 |

每阶段必须单独提交、单独报告；不得把 T3–T4 合并成一次"大改"。

---

## 16. 最终状态

```text
PAPER-PC-1A-PARENT-DELEGATION-PROTOCOL-DESIGN-R1
= READY_FOR_INDEPENDENT_REVIEW
```

本阶段未实现 ParentDelegation，未修改任何生产/测试/电路/Grant/OpenAPI 文件，未运行代码测试。完成后停止，不自动开始实现或 S1.4。
