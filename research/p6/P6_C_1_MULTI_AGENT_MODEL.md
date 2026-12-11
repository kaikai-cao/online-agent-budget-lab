# P6-C-1 — 最小 Multi-Agent 协作授权模型与攻击语义冻结

```text
阶段：P6-C-1 — Minimal Multi-Agent Collaboration Model & Attack Semantics Freeze
Repo：kaikai-cao/online-agent-budget-lab
来源工作仓：D:\Research\recovery\online-agent-budget-lab-p6-a-r2
Parent SHA：93286cf3d096d860b0a37914810245536ef1e82d
Parent 唯一父提交：72bdc655dcb35f879fa259e71c543f39ddf22b7a
Branch：research/p6-c-1-multi-agent-model-freeze
Worktree：D:\Research\worktrees\p6-c-1-multi-agent-model-freeze
类型：DESIGN ONLY · 不改密码学实现 · 不实现攻击 · 不改源码/测试/schema/wire
目标状态：READY_FOR_INDEPENDENT_REVIEW
唯一允许修改文件：本文件（research/p6/P6_C_1_MULTI_AGENT_MODEL.md）
```

> **本阶段定位**：把 P6-C-0 找到的缺口变成一个明确、可实现、可验证的研究模型，并冻结攻击语义。本文只做设计与规格冻结，不进入实现。文中对现有代码的引用是只读核对（证据标签 `VERIFIED`）；本文定义的模型、检查与攻击语义均为设计冻结（证据标签 `DESIGNED`），**不代表已实现、已证明或已测试**。不声称任何 ZK 组合安全、递归证明、聚合证明、跨 Agent 隐私或层级预算性质。

---

## 证据等级与口径约定

| 标签 | 含义 |
| --- | --- |
| `VERIFIED` | 本阶段只读核对了指定文件，陈述的是当前代码中确实存在的字段/约束/检查。 |
| `DESIGNED` | 本阶段新冻结的规格；尚未实现、尚未测试。 |
| `NOT_CLAIMED` | 明确不声称的性质（避免把设计误读为已证安全）。 |
| `BLOCKED` | 需要超出本阶段边界才能定案的事项，已记录但不自行扩范围。 |

两个必须保持分离的口径：

1. **单证明内部绑定**（已由现有 R_auth R1CS 约束）与**跨 Agent 组合关系**（本阶段新增的可信组合层，非 ZK 证明）必须分离，不能笼统称"协作关系由 ZK 保证"。
2. **三证明组合的精确结构**沿用 P6-A-R3 冻结口径：**6 项跨证明公共输入相等检查 + 1 项 R_auth `resource_edge_root_commit` 对 trusted root 的独立锚点比较**；后者不是"第七项跨证明等式"（`VERIFIED`：`experiments/p2_5_1_b3_cross_proof_verifier/src/lib.rs:444-472`）。

---

## 1. 研究问题与范围

核心问题（本阶段要回答）：

> 怎样让两个**各自拥有有效授权**的 Agent，只有在它们**确实属于同一个合法协作任务**、且**分别执行被授权的子任务**时，才能通过组合验证？

本阶段冻结的研究主张边界：

- 主张的对象是"**独立授权证明能否共同满足一个更高层的协作授权策略**"，不是"把两份证明拼在一起"，也不是单纯身份认证（`DESIGNED`）。
- 研究问题从单 Agent 的授权真实性，提升到：独立授权证明 → 共同任务绑定 → 多主体关系验证 → 组合授权安全 → Runtime 实际执行约束（`DESIGNED`）。
- 主线仍是 Groth16 三证明组合验证 + Multi-Agent 协作授权 + Runtime 攻击实验；本阶段**不转向 IAM，不做 Halo2**。

范围内：最小模型、委托/任务/身份/预算关系、`CollaborationManifest`、六证明组合结构、跨 Agent 检查清单、MA-01~MA-12 攻击语义、Host/ZKP 边界、复用与新增边界。

范围外（明确 `NOT_CLAIMED` / 非目标，见 §12）：电路修改、递归/聚合证明、任意 N Agent、多跳委托、层级预算、串谋可证安全、生产装配、攻击实现、性能测量。

---

## 2. 最小 Multi-Agent 协作模型

### 2.1 参与者与关系

```text
Parent Agent P  ──授权──>  Child Agent A  ──执行──>  Subtask A
       │
       └────授权────────>  Child Agent B  ──执行──>  Subtask B

Subtask A ┐
          ├── 同属 Root Task T（相同 root_task_commit）
Subtask B ┘

Multi-Agent Composition Verifier：验证两条授权关系 + 共同任务 + 参与者集合
```

| 对象 | 要求 | 标签 |
| --- | --- | --- |
| Parent P | 一个共同的授权主体；两份委托的 `parent_agent_commitment` 相同 | `DESIGNED` |
| Child A | 与 P 不同的独立 Agent 身份（独立 Lease / Execution Grant） | `DESIGNED` |
| Child B | 与 P、A 均不同的独立 Agent 身份 | `DESIGNED` |
| Root Task T | 两个子任务的共同根任务，单一 `root_task_commit` | `DESIGNED` |
| Subtask A/B | 不同的任务承诺与分配承诺（`subtask_commit`、`assignment_commit` 均不同） | `DESIGNED` |
| Authorization | P 分别授权 A、B 执行各自子任务，两份独立签名凭证 | `DESIGNED` |

第一版固定**两个 Child**，不做任意 N Agent 的通用协议（`DESIGNED`）。

### 2.2 委托模型：保留 ParentDelegation v1 单跳

- P→A 与 P→B 各一份独立签名的 ParentDelegation v1 凭证；两份均使用现有单跳 wire（`VERIFIED`：`src/online_budget/parent_delegation.py:181-218,43`，domain `P2_5_1_PARENT_DELEGATION_V1`）。
- 不要求 A 再委托 B；不修改 `remaining_depth`；不支持委托树或递归证明。
- 现有 v1 已强制 `path_depth=1, max_depth=1, remaining_depth=0, policy_version=1`（`VERIFIED`：`parent_delegation.py:244-251`）。本阶段**刻意不扩张**这些深度语义。

### 2.3 关键设计事实：`root_task_commit` 不承诺参与者集合

这是本阶段必须明确、且直接影响 manifest 设计的事实：

- `root_task_commit` 在电路中是**外部 witness 输入**（`VERIFIED`：`native.rs:172,760,822`，测试构造为 `hash_to_fr(..., "root-task-001")`），它只是一个根任务标签承诺，**没有承诺任何参与者集合**。
- 现有 R_auth 已提供逐子任务的强绑定（`VERIFIED`：`native.rs:511-547`）：
  - `subtask_commit = Poseidon(root_task_commit, subtask_index, op, target, resource_commit, role_id, arguments_commit, requested_cost)`
  - `assignment_commit = Poseidon(subtask_commit, terminal_credential_commit, terminal_agent_commit, assignment_nonce)` —— **已把 subtask、终端凭证、终端 Agent、nonce 绑定在一起**
  - `task_commit = Poseidon(root_task_commit, subtask_commit, assignment_commit, task_nonce)`
- 结论：现有 commitment 足以把"**单个 Agent 的**身份/任务/分配"绑进电路（`VERIFIED`），但不足以表达"**完整协作参与者集合恰好是 {A,B}**"。这一缺口由 `CollaborationManifest`（§4）补齐，而不是修改 R_auth 电路。

> 停止条件自查：此项属于"发现现有 commitment 语义需补充"，而非"无法支持所设计的绑定"——manifest 的每条参与者条目都能落到现有 R_auth 公开输入上（§4.3）。因此**不触发停止条件**；后续实现若省略 manifest 签名校验而直接可信数据库行，则应判为 NO-GO（见 §8.4）。

---

## 3. 身份、委托、Task、Resource、Budget 关系

### 3.1 身份链

| 环节 | 现有机制（VERIFIED） | 本阶段用途（DESIGNED） |
| --- | --- | --- |
| Agent 身份承诺 | `agents.agent_commitment`（`store.py:21-30`）；`terminal_exec_agent_commit(subject_id)`（`runtime_commitments`） | 作为 Child A/B 的终端 Agent 承诺，进入 R_auth PI[15] |
| Parent 委托凭证 | Ed25519 签名 wire（`parent_delegation.py:531-540`） | P→A、P→B 各一份 |
| Registry 信任 | `verify_parent_delegation_against_registry`（`parent_registry.py:1236-1290`）校验签名、key 时间窗、key/serial 撤销 | 两份凭证的真实性与当前有效性 |
| Runtime 委托预检 | `verify_parent_delegation_runtime`（`parent_delegation_runtime.py:288-424`）核对 delegation_id、身份承诺、scope、cost_cap、tool | 把凭证身份绑定到 Proof Gate 的可信 PI |
| Proof Gate | `RuntimeProofGate`（`agent_runtime.py:147-187,221-277`）从可信后端重算 terminal bindings 并比对 R_auth PI | 每份三证明的终端身份/任务绑定 |

### 3.2 Task 关系

- 两个子任务共享 `root_task_commit`（R_auth PI[2]），各自独立 `subtask_commit`（PI[3]）与 `assignment_commit`（PI[4]）（`VERIFIED`：`native.rs:311-333,511-547`）。
- 不允许 A 执行 B 的子任务：`assignment_commit` 已含 `terminal_agent_commit`，故 A 的凭证/身份无法打开 B 的 assignment（电路层 `VERIFIED`；组合层再显式核对 PI[3]/PI[4]/PI[15] 对应一致，`DESIGNED`）。
- 不允许不同 Root Task 的子任务拼接：组合层要求 A.PI[2] == B.PI[2] == manifest.root_task_commit（`DESIGNED`）。

### 3.3 Resource 关系

- 每份三证明各自带 trusted Resource Edge Root 锚点比较（R_auth PI[12] vs trusted root，`VERIFIED`：`lib.rs:464-472`）。
- 第一版**不要求** A、B 使用同一资源根；但同一个 root task 下的资源使用需由 manifest 的 `resource_scope` 策略约束（策略字段见 §4.2，`DESIGNED`）。这是策略层约束，不是电路约束。

### 3.4 Budget 关系：第一版不扩张

继续使用现有机制（`VERIFIED`：`coordinator.py`/`grants.py`/`adapter.py` 的 reservation 原子扣减、operation 唯一绑定、结算与释放、`LeaseInactive` 撤销检查）：

- 全局预算上限；
- 每 Lease 独立 quota；
- reservation 原子扣减；
- operation 唯一绑定；
- 结算与释放。

第一版研究问题：两个 Agent 各自拥有有效预算时，能否在同一 Root Task 协作范围内正确执行（`DESIGNED`）。**不声称**已实现 Parent 给多个 Child 分配共享额度的层级预算模型。层级预算作为后续扩展，待 P6-C-3 或实验结果证明必要时再决定（`DESIGNED`）。

---

## 4. CollaborationManifest 设计

### 4.1 结构与定位

`CollaborationManifest` 是待冻结的设计结构，**不是现有实现**（`DESIGNED`，`BLOCKED`：实现属后续阶段）：

```text
CollaborationManifest
├── manifest_id                     // UUID，唯一标识
├── schema_version                  // 固定版本（建议 1）
├── root_task_commit                // 共同根任务承诺（绑定 R_auth PI[2]）
├── parent_agent_commit             // 授权主体承诺（绑定 R_auth PI[6]）
├── participant_count               // 固定 2（组合器强制）
├── resource_scope                  // 允许的资源根集合/策略（策略层）
├── not_before / expires_at         // 协作有效窗口
├── manifest_nonce                  // 防重放
└── participants[]
    ├── child_agent_commit          // 绑定对应 R_auth PI[15]
    ├── subtask_commit              // 绑定对应 R_auth PI[3]
    ├── assignment_commit           // 绑定对应 R_auth PI[4]
    └── authorization_reference     // 绑定 delegation_id / parent_delegation_digest
```

manifest 需回答：谁授权（parent_agent_commit + 签名）、预期几个 Child（participant_count=2）、每个 Child 应执行哪个子任务（participants[i]）、提交的证明是否覆盖完整参与者集合（集合相等检查）、是否有未授权 Agent 混入（参与者条目白名单）。

### 4.2 可信来源（信任根）——明确职责

**不能仅凭数据库中存在一份 Manifest 就认定其可信**（任务包硬约束）。本阶段冻结的信任模型（`DESIGNED`）：

```text
部署侧 pinned 协作授权公钥（trust root，与 WEB_PARENT_DELEGATION_CONFIG /
trusted ResourceEdgeRoot record 同构的可信配置）
   │  签名
   ▼
CollaborationManifest  ── 计算 ──> manifest_digest（可信锚点）
   │                                   │
   │ 验签 + 时间窗 + schema + nonce     │ 作为组合验证器的可信参数
   ▼                                   ▼
VerifiedCollaborationManifest   ──> Multi-Agent Composition Verifier
```

- 签名者属于信任根（与已有 Registry / Resource Root 信任根同类），**不在**被攻击的 Agent 串谋范围内（对齐 `P2.5` 的既有威胁模型：信任根不参与串通）。
- 部署侧通过 pinned 公钥验签；manifest 谓词（schema、时间窗、nonce、participant_count）fail closed。
- `manifest_digest` 是组合验证器的**可信参数**，来自已验签 manifest；它**不是**证明的公开输入（第一版不新增 PI，见 §10）。
- 与现有信任链同构：`Pinned Publisher Registry → RootRecord signature → VerifiedRootRecord → Three-Proof Verifier`（`VERIFIED`，见 P6-B-1 记录）。collaboration 侧为 `pinned collaborator key → manifest signature → VerifiedCollaborationManifest → Composition Verifier`。

> 停止条件自查：manifest 可信来源**已明确**（部署侧 pinned trust root 验签，与既有信任根同构）。因此**不触发停止条件**。

### 4.3 manifest 承诺与 R_auth 公开输入的绑定

下表是 manifest 每条字段落到现有 R_auth 公开输入的精确映射（索引为 `as_vec()` 的 0-based 位置，`VERIFIED`：`native.rs:311-356`；注意三证明 verifier 也用 0-based PI 索引，`lib.rs:444-472`）：

| manifest 字段 | 绑定目标（R_auth 公开输入） | 性质 |
| --- | --- | --- |
| `root_task_commit` | A.PI[2] == B.PI[2] == manifest.root_task_commit | 跨 Agent 相等（组合层） |
| `parent_agent_commit` | A.PI[6] == B.PI[6] == manifest.parent_agent_commit | 跨 Agent 相等（组合层） |
| `participants[i].child_agent_commit` | 对应证明的 PI[15]（即 `terminal_exec_agent_commit`，logical input 16） | 逐条目对应 |
| `participants[i].subtask_commit` | 对应证明的 PI[3] | 逐条目对应 |
| `participants[i].assignment_commit` | 对应证明的 PI[4] | 逐条目对应 |
| `authorization_reference` | `delegation_id` / `parent_delegation_digest`，由 `verify_parent_delegation_runtime` 的 context 核对 | Host 委托层 |

**关键诚实点**：manifest 的每条参与者条目都能绑到现有公开输入（`VERIFIED` 支撑），因此不需新增电路公共输入；但"完整集合恰好是这两条"这一性质由**已签名 manifest + 组合器强制 participant_count==2 + 一一对应**共同给出，属可信层语义，不是某个 R1CS 电路直接约束（`DESIGNED`，`NOT_CLAIMED`：不声称 ZK 证明集合完整性）。

---

## 5. 六证明组合验证结构

### 5.1 单 Child 内部验证（沿用 P6-B，不改）

每个 Child 的 (O2, R_auth, B318) 三证明独立通过现有 `ThreeProofVerifier`（`VERIFIED`：`lib.rs:357-366,436-472`）：

- O2.PI[1] == R_auth.PI[7]（request_commit）
- O2.PI[2] == R_auth.PI[8]（policy_version）
- O2.PI[3] == R_auth.PI[9]（op_digest）
- R_auth.PI[10] == B318.PI[0]（allocation_state_commit）
- R_auth.PI[7] == B318.PI[1]（o2_request_commit）
- R_auth.PI[11] == B318.PI[2]（o2_edge_binding_commit）
- R_auth.PI[12] == trusted resource_edge_root_commit（**独立锚点比较**，非跨证明等式）

`ThreeProofBundle` 只带 proofs + typed inputs + trusted root commit，**不带 VK**（VK 由 verifier 内置，`VERIFIED`：`lib.rs:353-366`）。

### 5.2 双 Agent 组合结构

```mermaid
flowchart TB
    subgraph A[Child A 三证明]
        O2A[O2-A proof+PI] --> V3A[ThreeProofVerifier-A]
        RA[R_auth-A proof+PI] --> V3A
        B318A[B318-A proof+PI] --> V3A
        RootA[trusted RootRecord A] --> V3A
    end
    subgraph B[Child B 三证明]
        O2B[O2-B proof+PI] --> V3B[ThreeProofVerifier-B]
        RB[R_auth-B proof+PI] --> V3B
        B318B[B318-B proof+PI] --> V3B
        RootB[trusted RootRecord B] --> V3B
    end
    subgraph M[可信协作授权层]
        MK[pinned collaborator key] --> MV[验签 manifest]
        MF[CollaborationManifest] --> MV
        MV --> VMD[VerifiedCollaborationManifest + manifest_digest]
    end
    V3A -->|A 通过 + A 的 R_auth PI| COMP[Multi-Agent Composition Verifier]
    V3B -->|B 通过 + B 的 R_auth PI| COMP
    VMD -->|可信参数| COMP
    COMP -->|全部相等/不等/绑定检查通过| OK[ACCEPT 组合授权]
    COMP -->|任一失败 fail closed| REJ[REJECT]
```

组合验证器的输入是：**两份已独立通过的三证明的公开输入** + **已验签的 `VerifiedCollaborationManifest`**。它不重新做 Groth16 verify（由各自的 `ThreeProofVerifier` 完成），只做跨 Agent 关系核对（`DESIGNED`）。

### 5.3 委托真实性并行校验

每份三证明进入组合器前，对应任务须通过 `verify_parent_delegation_runtime`（`VERIFIED`：`parent_delegation_runtime.py:288-424`）得到 `VerifiedParentDelegationContext`，提供可信 parent/child commitment 与终端凭证承诺，供 Proof Gate 核对 PI[2]/PI[7]/PI[15]/PI[1]（logical）（`VERIFIED`：`agent_runtime.py:221-277`）。组合层再核对两条委托的 parent commitment 相同、child 不同（`DESIGNED`）。

---

## 6. 跨 Agent 关系检查清单

以下全部为 `DESIGNED`，由 Multi-Agent Composition Verifier 在可信层执行；标 `[ZK]` 的表示该项在**单证明内**已由 R_auth R1CS 约束支撑（`VERIFIED`），组合层做的是跨两份证明的核对。

| # | 检查项 | 要求 | 执行位置 |
| --- | --- | --- | --- |
| C1 | Parent 身份 | A.PI[6] == B.PI[6] == manifest.parent_agent_commit | 组合层（可信） |
| C2 | Root Task | A.PI[2] == B.PI[2] == manifest.root_task_commit | 组合层（可信）；PI[2] 单证明内 [ZK] 存在 |
| C3 | Child 身份不同 | A.PI[15] != B.PI[15]，且均 != PI[6] | 组合层（可信）；PI[15] 单证明内 [ZK] 存在 |
| C4 | Subtask 不同 | A.PI[3] != B.PI[3] | 组合层（可信）；PI[3] 单证明内 [ZK] 存在 |
| C5 | Assignment 不同 | A.PI[4] != B.PI[4] | 组合层（可信）；PI[4] 单证明内 [ZK] 存在 |
| C6 | Agent-Task 绑定 | 每份 assignment_commit 含对应 terminal_agent_commit [ZK]；组合层核对 PI[3]/PI[4]/PI[15] 与 manifest 条目一一对应 | 电路 [ZK] + 组合层 |
| C7 | 请求绑定 | 每份三证明内部 6 项相等 + trusted root 锚点通过 | 各 ThreeProofVerifier（`VERIFIED`） |
| C8 | 授权完整性 | 两份 ParentDelegation v1 由 registry 验签、未撤销、时间有效；authorization_reference 匹配 | Host 委托层（`VERIFIED`）+ 组合层 |
| C9 | 完整参与者集合 | participant_count == 2；manifest participants 与两份凭证/两份证明一一对应，无多余/缺失 | 组合层（可信） |
| C10 | 委托父相同子不同 | 两条委托 parent_agent_commitment 相同、child_agent_commitment 不同 | 组合层（可信） |
| C11 | manifest 有效性 | 验签通过、schema/时间窗/nonce 有效、manifest_digest 匹配 | 组合层（可信） |

> 关键决策：**不能只检查两份证明都有效就认定协作关系有效**。A、B 各自证明有效但 B 属另一个 Root Task，或 A/B 的 assignment 被互换，组合验证必须拒绝（由 C2/C4/C5/C6/C9 覆盖）。

---

## 7. MA-01 ~ MA-12 攻击模型

约定：攻击者能力默认可控制自己持有的 wire、proof、公开输入呈现与数据库写权限，**但不在信任根内**（不能伪造 pinned collaborator key / registry key / trusted RootRecord 签名，对齐 P2.5 威胁模型）。"检测位置"指 fail closed 发生处。

| ID | 场景 | 攻击者能力与前提 | 攻击输入 | 拒绝原因 / 检测位置 | 测试方法 | 第一版 |
| --- | --- | --- | --- | --- | --- | --- |
| MA-01 | A 使用 B 的身份或授权 | 持 A 凭证，冒充 B 的 child 身份 | B 的 `child_agent_commitment`/终端身份 + A 的证明 | 委托 child 身份与 Runtime subject 承诺不一致；`CHILD_MISMATCH`/PI[15] 不符 → Host 委托层 + Proof Gate（`VERIFIED` 机制） | 用 B 身份提交 A 凭证，断言拒绝 | 纳入 |
| MA-02 | Parent/Child 身份替换 | 篡改委托 envelope 中 parent/child commitment | 替换后的 ParentDelegation wire | registry 验签失败或 `PARENT_COMMITMENT_MISMATCH`/`CHILD_COMMITMENT_MISMATCH` → `parent_delegation_runtime`（`VERIFIED`） | 重签/篡改 wire，断言拒绝 | 纳入 |
| MA-03 | Child 执行超出自身 Scope 的任务 | 合法凭证，任务 op/target/resource 越界 | Scope 外 Task 字段 | `_check_scope` / `SCOPE_VIOLATION` → Host 委托层（`VERIFIED`：`parent_delegation_runtime.py:272-285`） | 构造 Scope 外任务，断言拒绝 | 纳入 |
| MA-04 | A/B 的 Subtask 互换 | 两份合法证明，互换 subtask/assignment 归属 | A 的 PI[3]/PI[4] 配 B 的 PI[15] | assignment_commit 含 terminal_agent [ZK]；组合层 C6 一一对应失败 → 组合层 + 单证明 R_auth | 互换两份 assignment，断言拒绝 | 纳入（核心） |
| MA-05 | 混入另一 Root Task 的资源证明 | 持有另一个 root task 的合法三证明 | B' 的 PI[2] != A.PI[2]/manifest.root_task_commit | C2 相等检查失败 → 组合层；单证明 trusted root 锚点另检 | 跨 root task 拼两份证明，断言拒绝 | 纳入（核心） |
| MA-06 | 多 Agent 预算超各自或全局上限 | 两个有效 Lease，累计超 quota/全局上限 | 超额 cost_cap / 并发 reservation | 现有 reservation 原子扣减、cost_cap 检查 → Budget 层（`VERIFIED`） | 叠加两份超上限执行，断言拒绝 | 纳入 |
| MA-07 | 重放已消费操作或重复扣费 | 重放同一 operation / delegation serial | 已用 operation_id / serial | operation 唯一绑定 + serial 撤销 + idempotency → Budget/委托层（`VERIFIED`） | 重复提交已消费 operation，断言拒绝 | 纳入 |
| MA-08 | 未授权参与者混入协作集合或替换分支 | 增加第三个 Child C 或替换 participants 条目 | manifest 中出现未授权条目 / participant_count>2 | manifest 验签失败（签名者不在信任根）或 C9 集合检查失败 → 组合层 | 伪造/篡改 manifest，断言拒绝 | 纳入 |
| MA-09 | A/B 各自证明有效但组合关系不一致 | 两份**各自完全合法**的三证明，但 parent/root/subtask/assignment 跨证明不一致 | 合法 A + 合法 B，但 A.PI[2]!=B.PI[2] 或 parent 不同或 child 相同 | C1/C2/C3/C4/C5/C9 跨 Agent 检查失败 → 组合层 | 构造两组独立合法证明但不同 root/父/相同 child，断言拒绝 | 纳入（**第一版核心场景**） |
| MA-10 | 两个 Agent 串谋绕过任务分配 | A、B 合谋交换凭证/证明以绕过分配 | 合谋构造的一致性 wire | 信任根不参与串通；合谋只能重排**已各自合法**的证明，无法伪造 manifest 签名或 C6 绑定；能同时满足全部检查的组合在策略上视为合法协作 → 组合层 + 信任根 | 记录为对抗基线；第一版不做可证安全声明 | 暂缓（第二版研究） |
| MA-11 | Parent/Child 撤销后继续执行 | 已撤销的 key/serial/Lease | 撤销后的 delegation 或 lease | `PARENT_KEY_REVOKED`/serial revocation（`parent_registry.py:1284-1290`）、`LeaseInactive`（`coordinator.py:569`）→ 委托层 + Budget 层（`VERIFIED`） | 撤销后提交，断言拒绝 | 纳入 |
| MA-12 | 多 Agent 并发改变授权状态 | 并发撤销/更新委托与 manifest | 并发状态变更下的 execute | fail closed：`VerifiedParentDelegationContext` 快照 + 撤销检查 + 明确原子状态；无确定结论时拒绝 → 委托层/组合层 | 并发变更测试，断言拒绝或进入明确原子状态 | 纳入（fail closed） |

**MA-09 详细展开**（第一版核心研究场景）：

```text
前提：A、B 各自拥有有效 ParentDelegation v1 凭证、有效三证明、有效 Lease。
攻击者目标：让两份"各自合法"的证明通过组合验证，但二者不属于同一协作策略。
攻击变体：
  (a) A.PI[2] != B.PI[2]           → C2 拒绝（不同 Root Task）
  (b) A.PI[6] != B.PI[6]           → C1 拒绝（不同 Parent）
  (c) A.PI[15] == B.PI[15]         → C3 拒绝（同一 Child 冒充两个参与者）
  (d) A.PI[3] == B.PI[3]           → C4 拒绝（Subtask 未分离）
  (e) 组合与 manifest 条目不对号    → C6/C9 拒绝
判定：任一变体 fail closed 即通过测试；只有当 A、B 与 manifest 完全一一对应时才 ACCEPT。
诚实边界：本场景由"已验证 proof 的公开输入 + 已签名 manifest + 可信组合器"判定，
         不是 ZK 直接证明跨 Agent 关系（NOT_CLAIMED）。
```

---

## 8. Host 与 ZKP 的安全职责边界

### 8.1 分层职责表

| 检查 | 可信执行位置 | 是否进入证明公开输入/电路 | 说明 |
| --- | --- | --- | --- |
| O2/R_auth/B318 各自关系与跨证明 6 项相等 | Rust `ThreeProofVerifier`（内置 VK） | 是（现有 PI） | 密码学验证，`VERIFIED` |
| R_auth resource root 锚点 | `check_resource_edge_root_commit` + trusted RootRecord 链 | R_auth.PI[12] 已在 | 独立锚点，非跨证明等式 |
| 单 Agent 身份/任务/分配绑定 | R_auth R1CS（`assignment_commit` 含 agent） | 是（PI[2,3,4,6,15] 已在） | `[ZK]` `VERIFIED` |
| ParentDelegation 真实性/撤销/时间 | Host 委托层（registry + revocation） | 否（Host 信任层） | `VERIFIED` |
| Runtime Proof Gate 终端绑定 | Host（可信后端重算） | 比对现有 PI | `VERIFIED` |
| manifest 验签/时间窗/nonce | Host（pinned collaborator key） | 否（可信参数 manifest_digest） | `DESIGNED` |
| 跨 Agent 相等/不等/集合检查 | 组合验证器（可信 Host 代码） | **否**（第一版不新增 PI） | `DESIGNED`，见 §8.2 |
| 预算原子扣减/撤销 | Budget/Coordinator（可信） | 否 | `VERIFIED` |

### 8.2 关键诚实边界

1. 第一版的**跨 Agent 组合关系是"可信 Host 层 + 已验证 proof 的公开输入 + 已签名 manifest"的判定**，不是递归/聚合 ZK 证明，也不是"电路直接证明协作关系"（`NOT_CLAIMED`）。
2. 因此安全保证依赖：①三份 proof 的 Groth16 验证；②manifest 签名者与 Registry/RootRecord 信任根诚实；③组合器代码正确且 fail closed。三者缺一不可；**不把全部保证交给一个无明确可信边界的 Host 函数**——manifest 验签与 trusted root 锚点给出了显式信任根（`DESIGNED`）。
3. 单证明内的身份/任务绑定确有 R1CS 支撑（`VERIFIED`），所以 A 不能用 B 的 assignment（MA-01/04 有电路层 backing），但"集合恰好是 {A,B}"只能由已签名 manifest 提供（`NOT_CLAIMED`：这不是 ZK 性质）。
4. 若未来要求"跨 Agent 关系也由 ZK 证明"，需要递归/聚合或新增承诺并修改电路——明确超出第一版（§12、`BLOCKED`）。

### 8.3 fail-closed 原则

任一检查失败（验签、时间窗、集合不等、委托撤销、预算冲突、状态不确定）一律 REJECT，不返回部分成功，不回退到"仅凭两份证明有效即通过"。

### 8.4 实现期 NO-GO 触发条件（供 C-2 遵守）

- 若实现跳过 manifest 验签而直接信任数据库中的 manifest 行 → NO-GO。
- 若组合器接受 bundle 自带的 VK 或 trusted root → NO-GO（沿用 `ThreeProofBundle` 不带 VK 的既定边界）。
- 若把 C1~C11 中任何一项降级为"两份证明有效即视为通过" → NO-GO。

---

## 9. 现有代码复用分析

| 能力 | 现有实现（VERIFIED） | 复用方式（DESIGNED） |
| --- | --- | --- |
| 单 Agent 三证明验证 | `experiments/p2_5_1_b3_cross_proof_verifier/src/lib.rs`（`ThreeProofVerifier`，O2 5PI / R_auth 17PI / B318 3PI） | 两组各调用一次，**不重写** |
| R_auth 身份/任务/分配承诺 | `experiments/p2_5_1_b3_3_1_auth_scope_chain/src/native.rs:311-356,511-547` | 直接复用 PI[2,3,4,6,15]，**不改电路** |
| trusted root 链 | `p2_5_1_c1_resource_edge_root_trust` + `check_resource_edge_root_commit` | 每组各自锚定 |
| ParentDelegation v1 wire/验签 | `src/online_budget/parent_delegation.py`、`parent_registry.py:1236-1290` | P→A、P→B 各一份 |
| Runtime 委托预检/Proof Gate | `parent_delegation_runtime.py:288-424`、`agent_runtime.py:147-277` | 每条执行路径各跑一次 |
| 预算/reservation/撤销 | `coordinator.py`、`grants.py`、`adapter.py`、`store.py` | 两条 Lease 各自独立 |
| DB schema | `store.py:21-64` agents/delegations/tasks + `:161` parent_delegation_credentials | 复用 tasks 的 root_task/subtask/assignment/assigned_agent 字段 |
| 真实 Groth16 fixture + CLI | P6-B-2 冻结的 fixture/CLI（三证明） | 两组各自生成/验证（具体命令在 C-2/C-3 定义） |

明确结论：**现有三证明 verifier 不应重写**；P6-B-1 已确认 Trusted Root Anchor 完整实现，本阶段 `NO_CHANGE_REQUIRED`；无需新增电路公共输入即可落地 manifest 绑定（§4.3）。

---

## 10. 新增模块与修改文件预测

> 以下均为**预测**（`DESIGNED` / `BLOCKED`），本阶段不实施、不创建、不修改。

| 项 | 预测 | 是否本阶段实施 |
| --- | --- | --- |
| 新增公共输入 | 否（复用现有 R_auth PI；manifest_digest 为可信参数） | 否 |
| 修改 R_auth 电路 | 否 | 否 |
| 修改 O2 / B318 | 否 | 否 |
| 新增组合验证 crate | 建议新增独立 crate（工作名 `p6_c1_multi_agent_composition`），依赖三证明 verifier，不修改三个电路 crate | 否 |
| 修改 Runtime Gate | 需新增组合层入口（在 RuntimeExecutionService 或独立 composition gate），消费两份已验证证明 + manifest | 否 |
| 修改 DB schema | 需新增 `collaboration_manifests` 表（manifest_id、manifest_digest、signed_manifest、字段、状态）及 task→manifest 关联 | 否 |
| manifest 签名工具 | 需部署侧签名/验签工具与 pinned key 配置 | 否 |
| 复用 P6-B-2 fixture/CLI | 是 | 否（C-2/C-3 用） |

---

## 11. 第一版实现范围

冻结的决策表（逐项，不允许"未来再研究"）：

| 决策 | 冻结选择 |
| --- | --- |
| Agent 数量 | 固定两个 Child |
| 委托深度 | 保留 ParentDelegation v1 单跳（remaining_depth=0） |
| Root Task | 一个共同根任务（相同 root_task_commit） |
| Task 分配 | 每个 Child 一个独立 Subtask |
| 身份绑定 | 每份 R_auth 独立绑定终端 Agent（PI[15]） |
| 证明组合 | 两组 O2 + R_auth + B318（六份证明，各自三证明验证） |
| 跨 Agent 验证 | 新增可信组合验证层（非 ZK 递归/聚合） |
| 完整参与者集合 | 设计 CollaborationManifest（pinned trust root 验签） |
| 共享预算 | 第一版不实现层级预算（每 Lease 独立 + 全局上限） |
| 串谋模型 | 第一版暂缓（MA-10 记录为对抗基线，不做可证安全声明） |
| Halo2 | 不在本阶段考虑 |

第一版实现一个最小闭环：两条单跳委托 + 两组三证明 + 一个已签名 manifest + 一个可信组合器（C1~C11）+ 双 Lease 预算 + MA-01~09/11/12 攻击测试。组合关系判定为 Host+签名保证（`NOT_CLAIMED`：非 ZK 组合证明）。

---

## 12. 非目标与暂缓事项

- **非目标**：修改 O2/R_auth/B318 电路；新增证明公开输入；递归/聚合证明；可信集合完整性的 ZK 证明；任意 N Agent 通用协议；多跳委托/委托树；层级预算；生产 Gateway 装配；Halo2 对照。
- **暂缓**：MA-10 串谋可证安全（第二版研究）；manifest 撤销/轮换机制细节；跨 root task 的资源共享策略；资源根是否要求 A/B 一致（第一版不要求，见 §3.3）。
- **BLOCKED**：所有 §10 的实现项（属 C-2/C-3 边界）；per-participant resource_scope 的规范化编码（若后续实验证明必要）。
- 不修改 `src/`、`web/`、`experiments/`、schema、wire、任何电路；不触碰历史阶段 worktree；不启动 C-2。

---

## 13. P6-C-2 衔接建议

C-2（攻击测试设计与实现）在本冻结模型上的建议顺序：

1. **先建组合器负例骨架**：以 MA-09 为核心，构造两组各自合法但跨关系不一致的三证明，验证 C1/C2/C3/C4/C5/C9 逐一 fail closed（不依赖 manifest 签名即可测相等/不等）。
2. **再接 manifest 信任层**：实现 pinned collaborator key 验签 + manifest_digest 计算，覆盖 MA-08（未授权混入）、MA-05（跨 root task）。
3. **复用而非重写**：三证明验证直接调用 `ThreeProofVerifier`；每组用 P6-B-2 的 fixture/CLI 生成真实 Groth16 证明（本阶段未运行，属 C-2）。
4. **委托与预算层负例**：MA-01/02/03/11/12 走现有 `parent_delegation_runtime` / `RuntimeProofGate` / budget 路径，尽量复用现有测试夹具。
5. **明确断言边界**：每个攻击测试断言"REJECT + 具体错误码/检查项"，并显式记录"组合关系是 Host+签名判定，非 ZK 证明"。
6. **C-2 不越界**：不引入电路修改、不新增 PI、不改 wire；若测试暴露 manifest 语义无法支持某绑定，回到本冻结文档修订，而非就地改实现。

---

## 修订与验收记录

| 项 | 值 |
| --- | --- |
| Parent SHA | `93286cf3d096d860b0a37914810245536ef1e82d` |
| Parent 唯一父提交 | `72bdc655dcb35f879fa259e71c543f39ddf22b7a`（门禁核对通过） |
| 门禁 | 来源仓 clean、Parent 对象存在、唯一父提交正确、目标分支不存在、目标 worktree 路径不存在——五项全通过 |
| 允许修改文件数 | 1（本文件） |
| 停止条件自查 | 未触发（commitment 缺口由 manifest 补齐；manifest 信任根明确；完整集合可确定；无需改源码/schema/wire 即可完成设计） |
| 目标状态 | `READY_FOR_INDEPENDENT_REVIEW` |
| 下一阶段 | P6-C-2（不自动启动） |
