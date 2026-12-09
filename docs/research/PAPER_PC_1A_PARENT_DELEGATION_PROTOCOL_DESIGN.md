# PAPER-PC-1A — ParentDelegation Protocol Design & Freeze

**当前版本：R2（Corrections）** ｜ **R1 基线：** `3d556950e0f68ce557bf0e73280ccde587a6fb04`

**Type:** 只读源码复核 + 协议语义修订 + 文档交付。未修改任何生产代码、测试代码、电路、Native、Groth16 Setup、VK、Manifest、Grant v2、Proof Public Inputs、OpenAPI 或 WEB-1A～WEB-1D 验收文件，未运行任何代码测试。

**Evidence classes:** `SOURCE_VERIFIED` / `TEST_VERIFIED` / `REAL_E2E_VERIFIED` / `REPORTED` / `NOT_VERIFIED` / `PROPOSED`。

---

## 0. R2 修订记录

### 0.1 修订元数据

| 项目 | 值 |
|---|---|
| R2 Parent SHA | `3d556950e0f68ce557bf0e73280ccde587a6fb04` |
| Parent 的父提交 | `46e4f510d5c1e8339acf14988b1ab7c6b83602f8` |
| Branch | `paper-pc-1a-r2-parent-delegation-protocol-design` |
| Worktree | `D:\Research\online-agent-budget-lab-paper-pc-1a-r2-parent-delegation-protocol-design` |
| 唯一修改文件 | `docs/research/PAPER_PC_1A_PARENT_DELEGATION_PROTOCOL_DESIGN.md` |
| 变更性质 | 只修订设计报告，不实现、不测试 |

### 0.2 R2 主要变更

| # | 变更 | 涉及章节 |
|---|---|---|
| 1 | 增加 PI1 / PI2 / PI7 / PI16 四元绑定闭环，补上 **PI2 Host 侧比较** | §3.9、§5、§11 |
| 2 | 统一三类 commitment（Agent Fr / Credential Fr / Envelope SHA-256），Envelope 摘要改名为 `parent_delegation_digest` | §3.10、§6 |
| 3 | 修正时间语义：`not_before <= now < expires_at`；修正 PC-6 | §9.4、§12 |
| 4 | 修正 Role / Scope：`role=null` 不绕过非空集合；定义 Web 字符串 ↔ 电路枚举映射边界 | §3.11、§9.1 |
| 5 | Registry 增加专属 Domain、revision 持久化、回滚保护、有效期、最大陈旧度、撤销发布权 | §7 |
| 6 | 重写 Envelope 编码为**固定顺序、类型已知的 Canonical Binary Encoding**，消除字段数歧义 | §6.4、§6.6 |
| 7 | O-2 关闭为可执行设计；O-4 定义 v1 并发/幂等语义与新增状态；O-6 定义 Anchor 机制并列出预实现阻塞 | §9.4、§14 |
| 8 | 攻击矩阵扩展为 PC-1..PC-19 | §12 |
| 9 | T1–T6 更新，标出 BLOCKED 子项 | §15 |

### 0.3 独立审查响应矩阵

| 审查项 | 结论 | 处理位置 | 状态 |
|---|---|---|---|
| PI1/PI2/PI7/PI16 绑定闭环，不可遗漏 PI2 | 已补齐四元绑定；PI2 采用 Host 侧等值比较；PI2 opening 的完整重算不可在 v1 无新增组件时完成 | §3.9、§11 | **FIXED（等值比较）/ PRE_IMPLEMENTATION_BLOCKER P-1（opening 重算）** |
| Commitment 类型统一，禁止把 SHA-256 当 PI2 | 三类值分表定义，Envelope 摘要更名 | §3.10、§6.5 | **FIXED** |
| 时间语义与 PC-6 | 明确开闭区间、时钟偏差、Key 有效期覆盖 `issued_at` | §9.4、§12 | **FIXED** |
| Role / Scope 语义 | `role=null` 仅表示 Parent 不限制；Task 仍必须给出枚举内角色；null 不得绕过 | §9.1、§9.2 | **FIXED（Host）/ OPEN_DECISION O-8（无角色任务）/ P-3（标签宇宙）** |
| Registry 新鲜度与撤销闭环 | 增加 Domain、revision 持久化、有效期、陈旧 fail-closed、撤销发布权 | §7 | **FIXED（设计）** |
| Envelope 编码与存储修订 | 改为固定顺序 Canonical Binary Encoding；定义 wire 容器与原始字节保存 | §6.4、§6.6 | **FIXED** |
| O-2 / O-4 / O-6 | O-2 关闭；O-4 给出 v1 状态机；O-6 给出 Anchor 机制并区分两套 Authority | §14 | **FIXED（O-2/O-4）、FIXED（O-6 机制）/ P-2（首个 Anchor 供给）** |
| 攻击矩阵更新 | 扩展 PC-10..PC-19，全部 PROPOSED | §12 | **FIXED** |
| T1–T6 更新 | 新增 PI2、四元约束、revision 持久化、Scope 映射、并发状态、Anchor | §15 | **FIXED** |

R1 仍保留为本报告的历史设计背景；所有 R2 新增或修改处以 **[R2]** 标注。

---

## 1. Executive Summary

S1.2 / S1.3 已确认：R_auth Auth Scope Chain 只在**电路层**证明一条凭据链的身份、深度与 Scope 关系（C3）；Web Runtime 层没有可信的 Parent → Child 授权。`delegations` 表是未签名 CRUD；`cryptographic_authorization_verified` 恒为 `false`；`Task.assigned_agent_id` 直接决定 Profile；`parent_authorization_digest` / `nonce` 是 Issuer 背书的不透明常量；R_auth 的 `parent_agent_commit`、`root_authorization_commit`、`terminal_credential_commitment` 完全不被 Runtime Gate 检查。

R2 在 R1 的 Option B 基础上补齐四个绑定：

```text
PI1  root_authorization_commit      ← 部署 Root Authorization Anchor（可信配置）
PI2  terminal_credential_commitment ← ParentDelegation 签署的 child_terminal_credential_commitment
PI7  parent_agent_commit            ← Registry 中已验证的 Parent Agent Commitment
PI16 terminal_exec_agent_commit     ← Registry 中已验证的 Child Agent Commitment / Profile subject
```

四者中，PI1 / PI7 / PI16 可在 v1 完整 Host 侧校验；**PI2 可以做等值比较，但"从 opening 重算 credential commitment"需要新增验证组件，列为 `PRE_IMPLEMENTATION_BLOCKER P-1`**，不得用假设掩盖。

推荐方案仍为 **Option B：独立签名信封 + 独立 Parent Key Registry**。R_auth 17 PI、电路、Groth16 Setup、VK、Manifest、Grant v2、官方 CLI 全部保持；无需重新 Setup。v1 仅支持 Direct Parent → Child（`path_depth = 1`）。

最终状态：

```text
PAPER-PC-1A-R2-PARENT-DELEGATION-PROTOCOL-DESIGN = READY_FOR_INDEPENDENT_REVIEW
```

---

## 2. 固定 Parent 与 Git Gate 证据

| 项目 | 值 | 状态 |
|---|---|---|
| Repository | `kaikai-cao/online-agent-budget-lab` | SOURCE_VERIFIED |
| 固定 Parent SHA | `3d556950e0f68ce557bf0e73280ccde587a6fb04` | SOURCE_VERIFIED |
| Parent 的父提交 | `46e4f510d5c1e8339acf14988b1ab7c6b83602f8` | SOURCE_VERIFIED |
| Publish Root | `84fbb342910015acfdc2d293c4f6b5e37a3995a2` | SOURCE_VERIFIED |
| Publish Root 是 Parent 祖先 | `merge-base --is-ancestor` exit 0 | SOURCE_VERIFIED |
| 目标本地/远端分支 | 均不存在 | SOURCE_VERIFIED |
| 目标 Worktree | 创建前不存在 | SOURCE_VERIFIED |
| 源报告 | 存在于 Parent tree（`git show 3d55695:docs/...` 可读） | SOURCE_VERIFIED |
| 源仓库 status | 干净 | SOURCE_VERIFIED |
| Commit SHA | REPORTED：见交付消息 | REPORTED |
| Push | REPORTED：见交付消息（远端 = 本地 HEAD） | REPORTED |

未执行 `reset` / `clean` / `rebase` / force push；未修改 Publish Root 或历史 Worktree。

---

## 3. 当前协议与源码事实

### 3.1 Web Agent：没有可信身份绑定

| 事实 | 证据 | 状态 |
|---|---|---|
| Agent 只保存 `public_key_ref` 字符串 | `web/server.py:381-398`（389） | SOURCE_VERIFIED |
| `agent_commitment` 由 HTTP 客户端提交，仅 hex 校验，可为 `null` | `web/server.py:390`；`web/validation.py:54-64` | SOURCE_VERIFIED |
| 表无公钥字节、指纹、有效期、注册者 | `web/store.py:21-30` | SOURCE_VERIFIED |
| 全仓库无 `public_key_ref → 公钥` 解析或验签 | 全局 `.py` 检索仅存储/展示引用 | SOURCE_VERIFIED |

结论：Agent ID、`agent_commitment` 与真实公钥之间**没有可信绑定**。

### 3.2 Web Delegation：CRUD 记录

| 事实 | 证据 | 状态 |
|---|---|---|
| 字段：`credential_id`、`parent_credential_commitment`、`path_depth`、`remaining_depth`、`max_depth`、`expiry`、`policy_version`、`cost_cap`、`scope_json`、`status` | `web/store.py:31-46` | SOURCE_VERIFIED |
| 无签名、无 Parent Key ID、无 Child commitment、无 `issued_at`、无 nonce | 同上 | SOURCE_VERIFIED |
| `status` 固定 `DRAFT`，无状态机 | `web/server.py:454` | SOURCE_VERIFIED |
| 缺少 `parent_credential_commitment` 时服务端用 `sha256("P2_5_1_WEB1A_UNVERIFIED_PARENT_CREDENTIAL_REF_V1" || credential_id)` 自造 | `web/server.py:429-435` | SOURCE_VERIFIED |
| 响应投影恒 `record_created=true`、`cryptographic_authorization_verified=false` | `web/server.py:400-413,547-570` | SOURCE_VERIFIED |
| Scope 仅 `op[] / target[] / resource[] / role[]`，无 Tool Schema、无预算 | `web/validation.py:122-137` | SOURCE_VERIFIED |
| 无删除/撤销/激活路由 | `web/server.py:663-666` | SOURCE_VERIFIED |

### 3.3 Web Task：与 Delegation 无关联

| 事实 | 证据 | 状态 |
|---|---|---|
| `tasks` 无 `delegation_id` | `web/store.py:47-64` | SOURCE_VERIFIED |
| `assigned_agent_id` 可为空，只检查存在性 | `web/server.py:469-481` | SOURCE_VERIFIED |
| `parent_task_id` 只用于继承 `root_task_commitment` 与计算 commitment | `web/server.py:478-520` | SOURCE_VERIFIED |
| Authorize 按 Task → `assigned_agent_id` → Profile，不查询 Delegation | `web/server.py:228-289`；`web/runtime_execution.py:404-422` | SOURCE_VERIFIED |
| Task 响应同样 `cryptographic_authorization_verified=false` | `web/server.py:540-542` | SOURCE_VERIFIED |
| Task 有可选 `role`（可为 null） | `web/server.py:475`；`web/store.py:59` | SOURCE_VERIFIED |

### 3.4 Grant v2 / Executor Authorization

| 事实 | 证据 | 状态 |
|---|---|---|
| 16 字段，含 `parent_authorization_digest` / `nonce` | `src/online_budget/grants.py:243-248` | SOURCE_VERIFIED |
| digest 仅校验 64 位小写 hex，无语义 | `grants.py:259-261` | SOURCE_VERIFIED |
| Issuer 签名覆盖整个 unsigned payload | `grants.py:275-281,303-324` | SOURCE_VERIFIED |
| 两值来自部署 Profile 模板，Runtime 原样传入 | `web/runtime_execution.py:50-60,168-175,318-321` | SOURCE_VERIFIED |
| Profile 22 字段无 Parent ID、公钥、签名 | `web/runtime_execution.py:62-85,184-207` | SOURCE_VERIFIED |
| Executor Authorization 由同一 Issuer 签发，不涉及 Parent | `src/online_budget/executor_authorization.py:26-35,285-362` | SOURCE_VERIFIED |

### 3.5 Runtime 执行顺序与 Gate 实际绑定

`web/runtime_execution.py:404-453` → `src/online_budget/agent_runtime.py:280-371`：

1. `task.assigned_agent_id` → Profile（`:411-412`）。
2. `op ∈ allowed_tools`、`resource == profile.resource_id`、`requested_cost == profile.requested_cost`（`:414-419`）。
3. 用 Profile 模板现签 Execution Grant（`:421`）。
4. 构造 Proof Gate（`:424-430`）。
5. `run_tool_call`：Binding → Proof Gate → Executor Authorization → 预算准入 → 回执 → Dispatch（`agent_runtime.py:280-371`）。

Gate 仅比较：

- `resource_edge_root_id` 可信 UUID（`agent_runtime.py:209-233`）；
- `vk_set_id` 固定集合（`:169-172`）；
- 4 个 terminal binding：arguments / requested_cost / exec_agent_commit / resource_commit（`:178-194`）；
- CLI `outcome == "VALID"`（`:195-207`）。

**Gate 不读取 PI1 / PI2 / PI7，也不查询 Delegation。**

### 3.6 R_auth 17 个 Public Inputs

`experiments/p2_5_1_b3_3_1_auth_scope_chain/src/native.rs:310-333`：

| PI | 字段 | 电路内来源 | 当前 Gate |
|---|---|---|---|
| 1 | `root_authorization_commit` | root witness 的 Poseidon 哈希（`circuit.rs:664-678`） | 不检查 |
| 2 | `terminal_credential_commitment` | 终端 credential 的 Poseidon 哈希（`circuit.rs:934`） | 不检查 |
| 3–6 | root/subtask/assignment/task commit | witness | 不检查 |
| 7 | `parent_agent_commit` | 终端 credential 的**前一跳 subject**（`circuit.rs:908-915,935`） | 不检查 |
| 8–13 | o2 / allocation / edge / resource root commit | witness | 不检查 |
| 14 | `terminal_arguments_commit` | binding | 检查 |
| 15 | `terminal_requested_cost` | binding | 检查 |
| 16 | `terminal_exec_agent_commit` | 终端 subject（`circuit.rs:1091-1109`） | 检查 |
| 17 | `terminal_resource_commit` | binding | 检查 |

### 3.7 `parent_task_assignment_message` 实际能力

`host.rs:3` 明确"不验签、不属于 R1CS 关系"；`:12-13` 定义 domain `P2_5_1_PARENT_TASK_ASSIGNMENT_V1` 与 schema 1；`:187-205` 只构造 `domain || 0x00 || u32le(schema) || 3×Fr`。

| 问题 | 事实 | 状态 |
|---|---|---|
| 构造什么消息 | 3 个 Fr + domain + schema 的确定性字节串 | SOURCE_VERIFIED |
| 是否签名 / 验签 | 均为否 | SOURCE_VERIFIED |
| 可信 Parent 公钥映射 | 不存在 | SOURCE_VERIFIED |
| 是否被 Web Runtime 调用 | 否（仅 `host.rs` 与 `tests/auth_scope_chain.rs:529-556`） | SOURCE_VERIFIED |
| 可复用性 | 仅可复用其 domain separation 先例 | PROPOSED |

### 3.8 S1.2 / S1.3 保留结论

| 结论 | 证据 | 状态 |
|---|---|---|
| Web Delegation CRUD 不是密码学授权凭证 | `PAPER_S1_2_...:48-50,69-85` | REPORTED，源码复核一致 |
| `parent_authorization_digest` / `nonce` 未解析、未消费 | 同上 `:100-112,138`；`grants.py:259-261` | SOURCE_VERIFIED |
| Parent / Root commitment 未绑定可信记录 | 同上 `:203-210`；`agent_runtime.py:150-207` | SOURCE_VERIFIED |
| C3 仅电路层身份链、深度、Scope | `PAPER_S1_3_...:26-31,154-177` | REPORTED |
| Parent signature trust anchor 为 `NOT_VERIFIED` | 同上 `:176` | REPORTED |

### 3.9 [R2] PI1 / PI2 / PI7 / PI16 的精确含义

| PI | 精确含义（源码） | 可信值来源（本设计） | 新协议检查 |
|---|---|---|---|
| PI1 | root credential 的 Poseidon commitment：`root subject / root scope / root state / root issuer / root epoch / root nonce`（`native.rs:458-469`；`circuit.rs:664-678`） | **Trusted Root Authorization Anchor**（部署配置） | `PI1 == anchor[root_id]`，且 `anchor.root_commit == ParentDelegation.root_authorization_commit` |
| PI2 | 终端 credential 的 Poseidon commitment：`subject / parent_credential_commit / scope_commit / state_commit / issuer / epoch / nonce`（`native.rs:440-456,480-492`；`circuit.rs:934`） | ParentDelegation 签署的 `child_terminal_credential_commitment` | **新增 Host 等值比较**；opening 重算见 `P-1` |
| PI7 | 终端 credential **直接前一跳**的 `subject_agent_commit`（`native.rs:505-509`；`circuit.rs:908-915,935`） | Registry 中已验证的 Parent Agent Commitment | `PI7 == delegation.parent_agent_commitment == registry[parent_key_id].agent_commitment` |
| PI16 | 终端 credential 的 `subject_agent_commit`（`native.rs:501-503`；`circuit.rs:1091-1109`） | Registry 中已验证的 Child Agent Commitment / Profile subject | `PI16 == delegation.child_agent_commitment == registry[child_agent_id].agent_commitment == profile.subject_id 的 Agent Commitment` |

必须确认的四点（逐条）：

1. **PI2 确实等于电路终端 Credential Commitment**：`circuit.rs:934` `selected.enforce_equal(&expected_terminal)`，`selected` 来自 credential selector；`native.rs:480-492` 给出终端 credential commitment 定义。SOURCE_VERIFIED。
2. **PI7 确实是 Direct Parent Agent Commitment**：`circuit.rs:908-915` 构造 `selected_parent_agent = Σ selector_i · cred[i-1].subject_agent_commit`，`:935` 与 PI7 相等。SOURCE_VERIFIED。
3. **PI16 与终端 credential subject 有电路约束**：`circuit.rs:1091-1109` `req_exec_agent_commit == selected_exec_agent`，`selected_exec_agent = Σ selector_i · cred[i].subject_agent_commit`。SOURCE_VERIFIED。
4. **PI1 不是自证**：PI1 只由 witness 计算（`circuit.rs:664-678`），电路内没有外部锚；必须由 Host 用部署 Anchor 校验，否则证明者可以自选 root。SOURCE_VERIFIED。

> `P-1`：Host 只能比较 PI2 与 Parent 签署值；若要证明"该 commitment 对应的 credential 的 scope/state 就是信封明文字段"，需要重算 Poseidon。Python 侧没有 Poseidon 实现，Rust 侧也没有"输入 opening 输出 commitment"的 Host Helper。这一点必须作为预实现阻塞解决，见 §14。

### 3.10 [R2] 三类值：Agent Commitment / Credential Commitment / Envelope Digest

| 类型 | 语义 | 算法 | Domain | 模数/字节序 | 是否 PI | 允许非规范 |
|---|---|---|---|---|---|---|
| **Agent Commitment**（Fr） | 把 Agent 标识（agent_id 字符串）映射为 R_auth Fr | `SHA256(domain ∥ 0x00 ∥ utf8(label))`，按 **little-endian** 解释后 mod Fr；wire 输出 **32 字节 big-endian 小写 hex** | `P2_5_1_AGENT_COMMIT_V1`（`src/online_budget/runtime_commitments.py:77`；Rust `native.rs:54-60`） | BLS12-381 Fr；BE hex | PI7 / PI16 的目标值 | 否；≥ 模数拒绝 |
| **Child Terminal Credential Commitment**（Fr） | 终端 credential 的 Poseidon commitment | `Poseidon(domain_fr(DOMAIN_AGENT_CREDENTIAL), 1, subject, parent_credential_commit, scope_commit, state_commit, issuer, epoch, nonce)`（`native.rs:440-456`） | `P2_5_1_AGENT_CREDENTIAL_V1`（`native.rs:28`） | Fr；BE hex | **PI2** | 否 |
| **ParentDelegation Digest**（SHA-256，非 Fr） | 对签名消息的 SHA-256，仅用于存储、索引、幂等 | `SHA256(ASCII("P2_5_1_PARENT_DELEGATION_DIGEST_V1") ∥ 0x00 ∥ signed_message)` | `P2_5_1_PARENT_DELEGATION_DIGEST_V1` | SHA-256 32 字节 | **不是任何 PI** | 不适用 |

关键约束：

- **R1 的 `credential_commitment` 一律更名 `parent_delegation_digest`**，避免与 PI2 混淆。
- Parent Agent Commitment 必须使用 `P2_5_1_AGENT_COMMIT_V1`，与 `runtime_commitments.terminal_exec_agent_commit` 及 Rust `agent_commit` 完全一致（`runtime_commitments.py:106-126`；`p2_5_1_b3_groth16_spike/src/native.rs:80-86`）。
- Child Agent Commitment 必须是 Child 的 Agent Commitment，而不是 Child Credential Commitment；二者不可互换。
- **禁止**把 `parent_delegation_digest` 当作 PI2、PI7 或 PI16 比较。
- 不引入新的承诺算法；Poseidon 参数由现有电路 crate 定义，Host 若需重算必须复用同一实现（`P-1`）。

### 3.11 [R2] Web 字符串与电路枚举的真实边界

| 电路事实 | 证据 | 状态 |
|---|---|---|
| `OP_UNIVERSE = 2`、`TARGET_UNIVERSE = 3`、`ROLE_UNIVERSE = 2` | `native.rs:20-22` | SOURCE_VERIFIED |
| `ROLE_ANALYZE_BIT = 0`、`ROLE_EXECUTE_BIT = 1` | `native.rs:24-25` | SOURCE_VERIFIED |
| `role_id` 只能是 0 或 1，且必须命中 selected scope 的 role bit | `circuit.rs:969-991` | SOURCE_VERIFIED |
| Scope 子集约束 `child ⊆ parent` | `circuit.rs:234-237` | SOURCE_VERIFIED |
| 仓库中**没有** op/target 字符串到 id 的标签映射 | 全局检索无映射表 | SOURCE_VERIFIED |
| Web Task 的 `op` / `target` / `role` 是任意字符串（role 可 null） | `web/server.py:469-481`；`web/store.py:47-64` | SOURCE_VERIFIED |
| Task 的 op/target/role **没有**进入 Gate 的 4 个 terminal binding | `agent_runtime.py:178-194` | SOURCE_VERIFIED |

结论：

- 当前 **Web Task 上下文与 Proof 内 Task 上下文并未完整绑定**；只有 arguments / cost / exec-agent / resource 四项被绑定。不得默认两者相同。
- ParentDelegation 的 Scope 在 v1 **只做 Host-side trusted enforcement**，本身没有被直接电路化。
- op/target 标签宇宙未在源码中定义 → `P-3`。

---

## 4. 四种方案比较（R1 结论保留）

### Option A — 仅 Circuit-Level Multi-Agent

- 电路只证明内部一致的凭据链，`parent_agent_commit` 是证明者自选 witness；Runtime 与 Web Delegation 完全脱钩（`web/runtime_execution.py:404-422`）。
- 无法回答"真实 Parent 是否同意"。作为对照基线，不满足系统目标。

### Option B — 独立 ParentDelegation 签名凭证（推荐）

- Parent 私钥签署独立信封；Runtime 通过独立 Registry 验签，并把结果绑定到 PI1 / PI2 / PI7 / PI16。
- 需回答公钥注册、轮换、撤销；**Web CRUD 不作为信任根**。
- 不改 Grant v2、不改电路、不重新 Setup。

### Option C — 扩展现有 Execution Grant v2 语义

- 给 `parent_authorization_digest` 追加"真实凭证 commitment"语义，等于改变冻结字段含义。
- Issuer 被迫成为 Parent 授权真实性担保方；影响 Executor Authorization 的 `execution_grant_digest` 与缓存。
- 若坚持，必须升版本并迁移全部 Fixture；不得静默修改。
- 结论：不采用。

### Option D — 仅将 Parent 身份和 Scope 固定在 Runtime Profile

- 只是部署配置，任何能改 Profile 的人都能改"Parent"；不是 Parent 本人签署的授权。
- 可作为辅助部署约束，**不得称为 Parent Authorization**。

### 推荐

Option B。理由同 R1：唯一能在冻结电路与 Grant v2 的前提下，把"Parent 真实同意"变成 Runtime 可验证事实。

---

## 5. [R2] 推荐架构

```text
Deployment Trust Infrastructure
  ├── Parent Key Registry（Registry Authority 签名，独立 Domain）
  ├── Root Authorization Anchor（Root Authority 签名，独立于 Registry Authority）
  └── Revocation（Registry Authority 或 Parent 签名）

Parent (Ed25519 key registered in Registry)
  └── signs ParentDelegation Envelope
          │  (child_terminal_credential_commitment 等全部字段)
          ▼
Child Task (assigned_agent_id = Child, delegation_id 唯一)
          │
          ▼
Runtime（Proof Gate 之前）
  1 Task Lookup
  2 Delegation Resolution
  3 Registry Verification（含 revision / freshness）
  4 Parent Signature Verification
  5 Validity / Revocation（not_before / expires_at / key 状态）
  6 Parent + Child Identity Binding（PI7 / PI16 目标）
  7 Task Scope / Cost Check（Host-side）
  8 PI1 / PI2 / PI7 Trusted Binding（Host-side）
  9 Existing 4 Terminal Binding Checks
 10 Official Rust Proof CLI
 11 Coordinator Budget Admission
 12 Executor Dispatch
 13 Audit
```

原则：

- Registry 只证明密钥归属；授权只来自信封签名。
- PI1 只来自部署 Anchor，绝不从 Proof 或信封"自证"。
- PI2 只与 Parent 签署的 terminal credential commitment 比较，绝不与 Envelope Digest 比较。
- 所有失败均在 CLI / 预算 / Dispatch 之前。

---

## 6. ParentDelegation Envelope 规范（PROPOSED）

### 6.1 身份与信任根

| 概念 | 定义 | 来源 |
|---|---|---|
| Parent Agent ID | Registry 登记的 Agent UUID | Registry |
| Parent Agent Commitment | `P2_5_1_AGENT_COMMIT_V1` 映射值 | Registry |
| Child Agent ID | `Task.assigned_agent_id` | Web Task + Registry |
| Child Agent Commitment | 同上映射值 | Registry |
| Parent Key ID | Registry 稳定键标识 | Registry |
| Parent Ed25519 公钥 | 32 字节原始公钥 | Registry |
| Parent Key Registry | §7 | 部署信任基础设施 |
| 有效期 / 撤销 / 轮换 | §7、§9.4 | Registry |

只有 Registry Authority 可登记；Web `POST /agents` 无权写 Registry。

### 6.2 字段表（R2 修订）

签名覆盖字段 3–25，共 **23** 个；`parent_signature` 不参与签名。

| # | 字段 | 类型 | 必填 | 规范化 | 进签名 | 进 Digest | 对应 PI | 持久化 |
|---|---|---|---|---|---|---|---|---|
| 1 | `domain` | string | 是 | `P2_5_1_PARENT_DELEGATION_V1` | 前缀 | 前缀 | — | wire |
| 2 | `schema_version` | u32 | 是 | 1 | 是 | 是 | — | wire |
| 3 | `delegation_id` | UUID | 是 | 小写规范 | 是 | 是 | — | DB |
| 4 | `delegation_serial` | 16B | 是 | lowercase hex 32 | 是 | 是 | — | DB UNIQUE |
| 5 | `parent_agent_id` | UUID | 是 | 小写规范 | 是 | 是 | — | DB |
| 6 | `parent_agent_commitment` | Fr | 是 | BE hex 64 | 是 | 是 | PI7 目标 | DB |
| 7 | `parent_key_id` | string | 是 | ≤128 | 是 | 是 | — | DB |
| 8 | `child_agent_id` | UUID | 是 | 小写规范 | 是 | 是 | — | DB |
| 9 | `child_agent_commitment` | Fr | 是 | BE hex 64 | 是 | 是 | PI16 目标 | DB |
| 10 | `child_terminal_credential_commitment` | Fr | 是 | BE hex 64 | 是 | 是 | **PI2** | DB |
| 11 | `root_id` | UUID | 是 | 小写规范 | 是 | 是 | — | DB |
| 12 | `root_authorization_commit` | Fr | 是 | BE hex 64 | 是 | 是 | PI1 目标 | DB |
| 13 | `scope` | object | 是 | §6.3 | 是 | 是 | — | DB |
| 14 | `tool_name` | string | 是 | ≤128 | 是 | 是 | — | DB |
| 15 | `tool_schema_hash` | `sha256:<64hex>` | 是 | 小写 | 是 | 是 | — | DB |
| 16 | `policy_version` | u64 | 是 | 1 | 是 | 是 | 电路常量 | DB |
| 17 | `path_depth` | u64 | 是 | v1 = 1 | 是 | 是 | 电路 | DB |
| 18 | `max_depth` | u64 | 是 | 1–4 | 是 | 是 | 电路 | DB |
| 19 | `remaining_depth` | u64 | 是 | `max_depth-path_depth` | 是 | 是 | 电路 | DB |
| 20 | `cost_cap` | u64 | 是 | ≥1，单次调用 | 是 | 是 | 电路（single_op） | DB |
| 21 | `issued_at` | u64 | 是 | Unix 秒 | 是 | 是 | — | DB |
| 22 | `not_before` | u64 | 是 | Unix 秒 | 是 | 是 | — | DB |
| 23 | `expires_at` | u64 | 是 | > not_before | 是 | 是 | 电路（expiry） | DB |
| 24 | `credential_nonce` | 16B | 是 | lowercase hex 32 | 是 | 是 | — | DB |
| 25 | `signature_algorithm` | string | 是 | `ed25519` | 是 | 是 | — | DB |
| 26 | `parent_signature` | 64B | 是 | base64 | **否** | **否** | — | wire |

### 6.3 Scope 规范化

```text
scope = {
  "op":       sorted unique UTF-8 strings,
  "target":   sorted unique UTF-8 strings,
  "resource": sorted unique UTF-8 strings,
  "role":     sorted unique UTF-8 strings | null
}
```

- `role = null`：`0x00` 标签；否则 `0x01 || 列表`。
- `role = []` 非法；`op/target/resource` 空列表非法（父授权必须有明确集合）。
- 字符串必须是 UTF-8，按原始字节升序，重复即拒绝；不做 Unicode 归一化。

### 6.4 [R2] 签名消息编码（固定顺序 Canonical Binary Encoding）

**不再使用"字段数 + 带 ID 的 TLV"**。R2 采用**固定顺序、类型已知**的编码：

```text
signed_message =
    ASCII("P2_5_1_PARENT_DELEGATION_V1")
 || 0x00
 || u32le(1)                    // schema_version
 || F3 || F4 || ... || F25      // 严格按上表顺序，无字段 ID、无字段计数
```

编码规则：

| 类型 | 编码 |
|---|---|
| UUID / string | `u32le(len(utf8)) || utf8` |
| u64 | `u64le`，必须 < 2^64 |
| 16B nonce / serial | `u32le(16) || 16 bytes`（固定长度亦保留前缀，便于审计） |
| Fr | `u32le(32) || 32 bytes`，big-endian 规范编码，数值必须 < Fr 模数 |
| scope | `u32le(4)` 之后依次编码 op / target / resource / role；role 为 `0x00` 或 `0x01 || list` |
| list | `u32le(count) || 元素`（count ≤ 1024） |

容器（持久化与传输的完整 wire）：

```text
wire = u32le(len(signed_message)) || signed_message || 64-byte signature
```

- 签名算法：Ed25519。
- 编解码必须是**同一实现**；验签前禁止"解析成 JSON 再序列化"。
- 解码器必须拒绝：尾部多余字节、长度前缀溢出、`signed_message` 长度不符、列表未排序/重复、非法 UTF-8、非规范 Fr、域/Schema 不符、字段级类型错误。
- 不做 Unicode 归一化；ID 必须与 Registry 字节级一致。

### 6.5 [R2] ParentDelegation Digest

```text
parent_delegation_digest =
    sha256( ASCII("P2_5_1_PARENT_DELEGATION_DIGEST_V1") || 0x00 || signed_message )
```

- 32 字节小写 hex（64 字符）。
- **只用于存储、索引与幂等**；不是 Fr，不进入任何 PI 比较。
- 与 `child_terminal_credential_commitment`（PI2）没有任何替换关系。

### 6.6 [R2] 持久化

推荐表 `parent_delegation_credentials`：

| 列 | 类型 | 说明 |
|---|---|---|
| `delegation_id` | TEXT PK | 信封字段 |
| `delegation_serial` | TEXT UNIQUE | 唯一 |
| `credential_wire` | BLOB | **完整 wire**（长度 + signed_message + signature），验签直接用它 |
| `parent_delegation_digest` | TEXT | §6.5 |
| `child_terminal_credential_commitment` | TEXT | PI2 目标值 |
| `received_at` | TEXT | 接收时间（非协议时间） |

- 可选保存 `credential_json` 仅作展示；**绝不能用它重建签名输入**。
- 验签必须从 `credential_wire` 解析出 `signed_message` 原字节。
- Web `delegations` 表保留为展示层，其 `status` 不构成授权状态。

---

## 7. [R2] Parent Key Registry 与信任模型

### 7.1 Registry 文档与 Domain

```json
{
  "domain": "P2_5_1_PARENT_KEY_REGISTRY_V1",
  "registry_revision": 42,
  "authority_key_id": "registry-authority-1",
  "issued_at": 1796000000,
  "valid_until": 1796000300,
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

- 签名对象：除 `signature_b64` 外的 canonical JSON，**并显式包含** `domain` 字段（专属 Domain Separation），由 Registry Authority Ed25519 签名。
- Registry Authority 公钥指纹离线固定在 Runtime 配置。

### 7.2 登记授权流程

1. 部署 IAM 核验 Agent 身份（人工或组织流程），生成 `(agent_id, agent_commitment, key_id, public_key)` 条目。
2. 登记时必须提供 **Parent Key Proof of Possession**：签名消息 `P2_5_1_PARENT_KEY_POP_V1 || 0x00 || agent_id || key_id || public_key`。
3. PoP 只证明申请者持有私钥，**不证明身份真实性**；身份真实性仍由 Registry Authority 的登记行为背书。
4. Registry Authority 发布新 revision；Runtime 只接受其签名。

### 7.3 Runtime 信任与新鲜度（关闭 O-2）

1. **revision 持久化**：`runtime_state/registry_revision.json` 记录 `{revision, digest, accepted_at}`；接受新文档前先原子写入并 fsync。
2. **回滚保护**：启动时加载已持久化最大 revision；拒绝 `revision < persisted`；拒绝 `revision == persisted` 但 `digest` 不同。
3. **有效期**：`issued_at <= now < valid_until`；`now >= valid_until` → `REGISTRY_STALE`。
4. **最大陈旧度**：`now - issued_at <= MAX_REGISTRY_AGE`（v1 = 300 秒）；超限 fail closed。
5. **文件 mtime 只作为重载提示**，绝不作为版本或撤销证明。
6. **缓存上限**：v1 每次 authorize 重载 Registry；若实现缓存，撤销传播上界 = `MAX_REGISTRY_AGE`（≤ 300 秒），并在 Audit 记录所用 revision。
7. **旧文件恢复 / 同 revision 不同内容**：由 §7.3.2 拒绝。
8. **Authority Key 轮换**：pin 文件同时保留新旧 Authority 公钥；双签窗口内新旧签名均可接受；旧键 `not_after` 后拒绝。

### 7.4 撤销

- 谁有权发布：**Registry Authority**（权威签名）或**该 Delegation 的 Parent**（用 Registry 已登记键签名）。
- Parent 直接提交的撤销消息：`P2_5_1_PARENT_DELEGATION_REVOCATION_V1 || 0x00 || delegation_serial || revoked_at`，Runtime 验签后写入本地撤销表，立即生效。
- 通过 Registry 发布的撤销：随 revision 生效，传播上界 300 秒。
- 同一 serial 多次撤销：保留最大 `revoked_at`；不得"取消撤销"。

### 7.5 安全边界

- Registry 被攻破 ⇒ 攻击者可登记自己的键。这是与现有 Issuer 同级的部署信任假设，必须在论文显式声明。
- Registry 不证明授权；没有 Parent 签名仍然没有授权。
- Web CRUD、`public_key_ref`、客户端 `agent_commitment` 永不进入信任链。

---

## 8. Task / Delegation 绑定方式（PROPOSED）

| 方案 | 机制 | 歧义 | 评价 |
|---|---|---|---|
| A. 显式 `Task.delegation_id` | 创建时写入 | 无 | **推荐 v1** |
| B. 由父 Task 推导 | 查父 Task 的 assigned agent | 同一对 Parent/Child 多份凭证时歧义 | 辅助校验 |
| C. 请求体指定 | authorize body 增加字段 | 调用方可任意选择 | **禁止** |

约束：

1. `tasks.delegation_id TEXT` 新增；启用策略时必填、创建后不可变。
2. `task.assigned_agent_id == credential.child_agent_id == profile.agent_id`。
3. `credential.child_agent_commitment == registry[child].agent_commitment == PI16`。
4. `credential.parent_agent_commitment == registry[parent_key_id].agent_commitment == PI7`。
5. 同一 Child 多份凭证时，仅 Task 显式引用的一份生效；运行时不得"自动搜索可用授权"。

---

## 9. Scope / Budget / Replay 语义

### 9.1 [R2] Role 语义

- `scope.role = null`：Parent 不限制角色。
- `scope.role` 非空：Task **必须**提供一个明确角色且属于该集合。
- `Task.role = null` **不得**绕过非空集合；v1 对 delegated task 直接拒绝 `role = null`（`ROLE_REQUIRED`）。
- 电路没有"无角色"编码：`role_id ∈ {0,1}` 且必须命中 selected role bit（`circuit.rs:969-991`）。因此 v1 delegated task 只接受 `"analyze"`（0）与 `"execute"`（1）。
- 若未来需要"无角色任务"，必须新增电路表示 → `OPEN_DECISION O-8`，v1 不支持。
- Web `role` 是任意字符串，当前无枚举校验；实现阶段必须在 Host 增加白名单，未知值 fail closed。

### 9.2 [R2] Scope 映射边界

| Web 字段 | 电路概念 | 映射 | 状态 |
|---|---|---|---|
| `Task.op` | `op_id ∈ [0, OP_UNIVERSE=2)` | 部署 `scope_label_registry`：`op_label → op_id` | 标签未定义 → `P-3` |
| `Task.target` | `target_id ∈ [0, TARGET_UNIVERSE=3)` | 同上 | `P-3` |
| `Task.resource` | `resource_commit` = `P2_5_1_ID_V1` | 直接映射（`runtime_commitments.py:129-141`） | SOURCE_VERIFIED |
| `Task.role` | `role_id ∈ {0,1}` | `analyze→0`、`execute→1`（`native.rs:24-25`） | SOURCE_VERIFIED |
| `tool_name` | 无直接电路字段 | 必须等于 `Task.op` 且命中 `allowed_tools` | Host-side |
| `tool_schema_hash` | 无电路字段 | 与 Registry 中 tool schema 比对 | Host-side |

必须明确：**ParentDelegation Scope 在 v1 是 Host-side trusted enforcement**，尚未电路化。Proof 内 Task 上下文与 Web Task 上下文只共享 4 个 terminal binding；不得默认完全一致（§3.11）。

### 9.3 Cost 语义（R1 保留）

`cost_cap` = **单次调用上限**（与 `single_op_cost_cap` 命名、`circuit.rs:599-605` 一致）。不存在"Delegation 剩余预算"；累计预算由 Coordinator 全局配额承担，与 Parent 单次上限正交。累计预算扩展为 `OPEN_DECISION O-3`。

### 9.4 [R2] 时间语义

```text
not_before <= now < expires_at          // 可用窗口，右开
issued_at  < expires_at                 // 签发必须早于失效
issued_at <= now + MAX_CLOCK_SKEW       // 允许小幅未来签发（v1: 60s）
registry.issued_at <= now < registry.valid_until
registry key.not_before <= delegation.issued_at < key.not_after
```

- `not_before`：实际生效时间；`now < not_before` → `CREDENTIAL_NOT_YET_VALID`。
- `expires_at`：严格排他上界；`now >= expires_at` → `CREDENTIAL_EXPIRED`。
- `issued_at` 允许未来时间，但不得超过 `MAX_CLOCK_SKEW`；超过 → `CREDENTIAL_ISSUED_IN_FUTURE`。
- Parent Key 有效期必须覆盖**签发时间** `issued_at`；Key 在 `now` 被撤销 → 拒绝（与签发时间无关）。
- 轮换后旧 Delegation：旧键 `not_after` 前且信封未过期仍有效。
- Registry 时间戳与本机偏差：按 `MAX_CLOCK_SKEW` 容忍；`valid_until` 过期 fail closed。

### 9.5 [R2] Replay / 并发（关闭 O-4 设计）

v1 期望语义（必须由新增状态保证，不能只依赖 Coordinator/Executor）：

```text
Same task + same payload:
    one logical operation, one budget consumption, one dispatch,
    repeated response is the stored result (idempotent)

Same task + different payload:
    reject 409 CONFLICT

Concurrent duplicate authorization:
    one dispatch, one budget consumption
```

实现位置：Web SQLite 新增 `authorization_attempts`：

| 列 | 说明 |
|---|---|
| `task_id` UNIQUE | 一次授权一条 |
| `payload_digest` | `sha256(arguments_digest ∥ proof_bundle_digest)` |
| `state` | `RECEIVED / GATE_PASSED / BUDGET_CONSUMED / DISPATCHED / COMPLETED / FAILED` |
| `response_json` | 完成后的稳定响应 |
| `updated_at` | 状态时间 |

流程：

1. `INSERT ... ON CONFLICT(task_id)`：已存在且 `payload_digest` 不同 → 409 CONFLICT；相同且 `COMPLETED` → 返回存储响应；相同且进行中 → 等待或将当前状态返回 409 `IN_PROGRESS`。
2. 状态机推进到 `BUDGET_CONSUMED` 后失败：重试返回终态失败，**不得重复消费**。
3. 未到 `BUDGET_CONSUMED` 的失败：允许重试。
4. 该状态机是 v1 新增组件；不得声称现有 Coordinator/Executor 幂等已满足上述语义（`NOT_VERIFIED`）。

---

## 10. Multi-Hop 处理

每跳规则（v2 目标）：Direct Parent 签名；Runtime 逐跳验签到 Root；`child_credential_commitment` 连接下一跳 `parent_credential_commitment`；Scope 逐层求交；`cost_cap` / `expires_at` 不增；`path_depth` 逐层 +1；PI1 = Root Anchor，PI2 = 末端 credential，PI7 = Direct Parent，PI16 = 末端 Child。

v1 决策：**仅 Direct Parent → Child（`path_depth = 1`）**；`path_depth != 1` → `DELEGATION_DEPTH_UNSUPPORTED`。不得声称实现 depth 1–4 链验证。

---

## 11. [R2] Runtime / Proof Gate 接入顺序

| # | 步骤 | 失败码 | CLI | Budget Δ | Dispatch Δ |
|---|---|---|---|---|---|
| 1 | Task Lookup | 404 | 0 | 0 | 0 |
| 2 | Delegation Resolution | `DELEGATION_MISSING` | 0 | 0 | 0 |
| 3 | Registry Trust + Freshness + Revision | `PARENT_KEY_UNKNOWN` / `REGISTRY_STALE` / `REGISTRY_ROLLBACK` | 0 | 0 | 0 |
| 4 | Parent Signature | `PC_SIGNATURE_INVALID` | 0 | 0 | 0 |
| 5 | Validity / Revocation | `CREDENTIAL_NOT_YET_VALID` / `CREDENTIAL_EXPIRED` / `CREDENTIAL_REVOKED` | 0 | 0 | 0 |
| 6 | Parent + Child Identity Binding | `PARENT_COMMITMENT_MISMATCH` / `CHILD_MISMATCH` | 0 | 0 | 0 |
| 7 | Task Scope / Cost | `SCOPE_VIOLATION` / `ROLE_REQUIRED` / `COST_EXCEEDED` | 0 | 0 | 0 |
| 8 | PI1 / PI2 / PI7 Trusted Binding | `ROOT_ANCHOR_MISMATCH` / `PI2_MISMATCH` / `PI7_MISMATCH` / `PI16_MISMATCH` | 0 | 0 | 0 |
| 9 | Existing 4 Terminal Bindings | `EXECUTION_DENIED` | 0 | 0 | 0 |
| 10 | Official Rust CLI | outcome ≠ VALID | 1 | 0 | 0 |
| 11 | Coordinator Budget | 预算冲突 | 1 | +cost / 0 | 0 |
| 12 | Executor Dispatch | dispatch 失败 | 1 | 已扣 | 0/1 |
| 13 | Audit | — | — | — | — |

补充：

1. 步骤 2–9 全部在预算与 Dispatch 之前。
2. PI2 检查在步骤 8；**PI2 的 opening 重算**受 `P-1` 阻塞，但等值比较可先实现。
3. PI1 只与部署 Anchor 比较，绝不与信封单独比较。
4. 17 PI 与 4 terminal binding 保持不变；无需重新 Setup。

---

## 12. [R2] PC-1..PC-19 安全攻击矩阵（全部 PROPOSED）

| 攻击 | 构造 | 拒绝层 | CLI | Budget Δ | Dispatch Δ | Audit | 错误码 | 测试级别 |
|---|---|---|---|---|---|---|---|---|
| PC-1 伪造 Parent Signature | 替换 64B 签名 | 步骤 4 | 0 | 0 | 0 | DENIED | `PC_SIGNATURE_INVALID` | 单元 + 真实 HTTP |
| PC-2 替换 Child Agent | 改 Task.assigned_agent_id 或信封 child | 步骤 6 | 0 | 0 | 0 | DENIED | `CHILD_MISMATCH` | 真实 HTTP |
| PC-3 替换 Parent Agent | 改 parent id / commitment / key_id | 步骤 3–4 | 0 | 0 | 0 | DENIED | `PARENT_KEY_UNKNOWN` / `PARENT_COMMITMENT_MISMATCH` | 真实 HTTP |
| PC-4 扩大 Tool/Resource Scope | op/target/resource/role 越界 | 步骤 7 | 0 | 0 | 0 | DENIED | `SCOPE_VIOLATION` | 真实 HTTP |
| PC-5 提高 Requested Cost | `> cost_cap` | 步骤 7 | 0 | 0 | 0 | DENIED | `COST_EXCEEDED` | 真实 HTTP |
| PC-6 过期 / 未生效 Delegation | `now >= expires_at` 或 `now < not_before` | 步骤 5 | 0 | 0 | 0 | DENIED | `CREDENTIAL_EXPIRED` / `CREDENTIAL_NOT_YET_VALID` | 单元 + 真实 HTTP |
| PC-7 撤销后使用 | 撤销表命中 serial | 步骤 5 | 0 | 0 | 0 | DENIED | `CREDENTIAL_REVOKED` | 需 Registry 夹具 |
| PC-8 重放 / 并发重复 | 同 Task 重复或并发 | 步骤 11 + `authorization_attempts` | 0/1 | 0/+1（仅首次） | 0/1（仅首次） | 重复为 `IDEMPOTENT_REPLAY` / `CONFLICT` | `REPLAY_CONFLICT` / `IN_PROGRESS` | 并发 E2E（需新增状态） |
| PC-9 多跳替换 / 跳过中间 | depth>1 链 | 步骤 2/3 | 0 | 0 | 0 | DENIED | `DELEGATION_DEPTH_UNSUPPORTED` | v1 不可构造完整链 |
| PC-10 PI2 不一致 | Proof 的 PI2 ≠ 信封 `child_terminal_credential_commitment` | 步骤 8 | 0 | 0 | 0 | DENIED | `PI2_MISMATCH` | 真实 HTTP |
| PC-11 PI7 不一致 | PI7 ≠ Registry Parent commitment | 步骤 6/8 | 0 | 0 | 0 | DENIED | `PI7_MISMATCH` | 真实 HTTP |
| PC-12 PI16 绑定错误 | PI16 ≠ Child commitment / Profile subject | 步骤 6/8 | 0 | 0 | 0 | DENIED | `PI16_MISMATCH` | 真实 HTTP |
| PC-13 `not_before` 之前访问 | `now < not_before` | 步骤 5 | 0 | 0 | 0 | DENIED | `CREDENTIAL_NOT_YET_VALID` | 单元 + 真实 HTTP |
| PC-14 Restricted Role + `Task.role=null` | scope.role 非空，Task.role=null | 步骤 7 | 0 | 0 | 0 | DENIED | `ROLE_REQUIRED` | 真实 HTTP |
| PC-15 Registry revision 回滚 | 旧 revision 文件替换 | 步骤 3 | 0 | 0 | 0 | DENIED | `REGISTRY_ROLLBACK` | 单元 |
| PC-16 Registry 长时间陈旧 | `now >= valid_until` 或 age > 300s | 步骤 3 | 0 | 0 | 0 | DENIED | `REGISTRY_STALE` | 单元 |
| PC-17 Scope / 电路枚举不一致 | 标签映射缺失或越界 | 步骤 7 | 0 | 0 | 0 | DENIED | `SCOPE_ENUM_MISMATCH` | 单元 + 真实 HTTP |
| PC-18 同 Task 并发重复 | 两个并发 authorize | 步骤 11 + 状态机 | 0/1 | 0/+1 | 0/1 | 首次 EXECUTED，重复 `IN_PROGRESS`/`IDEMPOTENT_REPLAY` | `REPLAY_CONFLICT` | 并发 E2E |
| PC-19 Root Anchor 替换 | PI1 ≠ anchor，或 anchor 被替换为旧版本 | 步骤 3/8 | 0 | 0 | 0 | DENIED | `ROOT_ANCHOR_MISMATCH` | 单元 + 真实 HTTP |

诚实边界：

- PC-7 / PC-15 / PC-16 / PC-19 需要 Registry/Anchor 夹具；当前仓库没有这些状态。
- PC-8 / PC-18 需要新增 `authorization_attempts` 后才能测试；在此之前为 `NOT_VERIFIED`。
- PC-9 在 v1 被"不支持多跳"直接拒绝，不是链验证通过。
- 全部结果均为设计预期，**未运行任何测试**。

---

## 13. 兼容性与最小实现白名单

| 项目 | 建议 | 依据 |
|---|---|---|
| R_auth 17 PI | **保持** | 新增绑定全为 Host 侧 |
| Auth Scope Chain Circuit | **保持** | Parent 真实性不在电路内 |
| Execution Grant v2 | **保持** | v1 不重定义 `parent_authorization_digest`（O-1） |
| Web `delegations` 表 | 保留展示；新增 `parent_delegation_credentials` | §6.6 |
| Agent Public Key Trust | 新增独立 Registry | §7 |
| Runtime Profile | 新增 Registry/Anchor 配置引用；不把 Parent 身份当授权 | §5 |
| RuntimeProofGate | 新增 PI1/PI2/PI7/PI16 绑定 | §11 |
| Coordinator | 不修改（v1 无 Parent 累计预算） | O-3 |
| Executor | 不修改 | 授权在 Dispatch 前 |
| Dashboard | 后续增强 | 本阶段不改 |

最小实现白名单（本阶段不创建）：

```text
必须新增：
  src/online_budget/parent_delegation.py
  src/online_budget/parent_registry.py
  src/online_budget/root_anchor.py
  tests/test_parent_delegation.py
  tests/test_parent_registry.py
  tests/test_root_anchor.py
  tests/test_web_parent_delegation_e2e.py

必须修改：
  web/server.py
  web/store.py
  web/runtime_execution.py
  src/online_budget/agent_runtime.py
  web/spec/openapi.yaml

冻结（不得修改）：
  src/online_budget/grants.py
  src/online_budget/executor_authorization.py
  src/online_budget/coordinator.py
  src/online_budget/executor.py
  experiments/p2_5_1_b3_3_1_auth_scope_chain/**
  experiments/p2_5_1_web_proof_adapter/**
  既有 WEB-1A～WEB-1D 验收文件
```

---

## 14. [R2] 风险、限制与未决问题

| 编号 | 类型 | 内容 | 状态 |
|---|---|---|---|
| O-1 | OPEN_DECISION | 是否把 `parent_delegation_digest` 写入 Grant v2 的 `parent_authorization_digest` | v1 不做 |
| O-2 | **FIXED** | Registry freshness：`valid_until` + `MAX_REGISTRY_AGE=300s` + revision 持久化，超限 fail closed | 关闭 |
| O-3 | OPEN_DECISION | Parent 级累计预算 | v1 不做 |
| O-4 | **FIXED（设计）** | 同 Task 幂等/并发：新增 `authorization_attempts` 状态机 | 实现见 T3/T4 |
| O-5 | OPEN_DECISION | 多跳实现时点 | v1 仅 depth=1 |
| O-6 | **FIXED（机制）** | Root Authorization Anchor：独立 Root Authority、独立签名、revision + 有效期 + 回滚保护 | 首个 Anchor 供给见 P-2 |
| O-7 | OPEN_DECISION | op/target 标签宇宙（`OP_UNIVERSE=2`、`TARGET_UNIVERSE=3` 无标签定义） | 见 P-3 |
| O-8 | OPEN_DECISION | "无角色任务"是否需要电路表示 | v1 不支持 |
| P-1 | **PRE_IMPLEMENTATION_BLOCKER** | PI2 opening 重算：Host 无 Poseidon；需新增 Rust Helper 或扩展 CLI 模式 | 阻塞 T4b |
| P-2 | **PRE_IMPLEMENTATION_BLOCKER** | 首个 `root_authorization_commit` Anchor 的生成与签署仪式（现有部署没有该值） | 阻塞 T5 的 PC-19 |
| P-3 | **PRE_IMPLEMENTATION_BLOCKER** | op/target 字符串 ↔ 电路 id 的正式映射表未定义 | 阻塞 T4 的 PC-17 |
| R-1 | 风险 | Registry 被攻破等价于 Parent 身份被攻破 | 论文声明 |
| R-2 | 风险 | 二进制编码实现分歧 | 参考向量测试 |
| R-3 | 限制 | 本阶段未实现、未测试 | 全部 PROPOSED |
| R-4 | 限制 | Web `delegations.status` 无状态机 | v1 不依赖 |
| R-5 | 限制 | Web Task 与 Proof Task 仅 4 项绑定 | Host-side 限制 |

---

## 15. [R2] 下一阶段实现任务拆分

| 阶段 | 任务 | 状态 | 验收 |
|---|---|---|---|
| T1 | `parent_delegation.py`：固定顺序编码/解码/验签/digest + 参考向量 | 可开始 | 全字段、非规范输入拒绝、签名篡改拒绝 |
| T2 | `parent_registry.py`：Domain 验签、revision 持久化、有效期、陈旧、撤销 | 可开始 | 单元覆盖 PC-3/PC-7/PC-15/PC-16 |
| T2b | `root_anchor.py`：Anchor 文档验签、revision、有效期、独立 Authority | 可开始（值供给见 P-2） | 单元覆盖 PC-19 机制部分 |
| T3 | Web：`tasks.delegation_id`、`parent_delegation_credentials`、`authorization_attempts` | 可开始 | 真实 HTTP；创建后不可变；并发单派发 |
| T4a | Runtime：Delegation 前置校验 + PI1/PI7/PI16 绑定 | 可开始 | 109 回归不退化；正向仍 VALID |
| T4b | Runtime：PI2 等值比较 | 可开始 | PC-10 |
| T4c | Runtime：PI2 opening 重算 | **BLOCKED（P-1）** | 需先冻结 Rust Helper / CLI 模式 |
| T4d | Scope 标签映射 | **BLOCKED（P-3）** | 需先冻结 op/target 标签表 |
| T5 | 真实 E2E：PC-1..PC-7、PC-10..PC-14、PC-17、PC-19 | 部分 BLOCKED（P-1/P-2/P-3） | 报告区分 VERIFIED |
| T6 | 文档与 OpenAPI 同步；冻结兼容性声明 | 可开始 | 独立评审 |

---

## 16. 最终状态

```text
PAPER-PC-1A-R2-PARENT-DELEGATION-PROTOCOL-DESIGN
= READY_FOR_INDEPENDENT_REVIEW
```

本阶段未实现 ParentDelegation，未修改任何生产/测试/电路/Grant/OpenAPI 文件，未运行代码测试。完成后停止，不自动进入 T1，也不开始 S1.4。
